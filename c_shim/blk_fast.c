#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <linux/kvm.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define BHV_MAX_FAST_BLK 16
#define BHV_URING_ENTRIES 128

// Thin OS/KVM syscall + atomic slot shim for the Blood virtio-blk worker thread.
// All virtio-blk protocol logic, descriptor walking, INDIRECT_DESC parsing, and
// request dispatch live in src/virtio_blk.blood.
typedef struct {
    _Atomic uint32_t active;
    int32_t vm_fd;
    int32_t disk_fd;
    int32_t kick_fd;
    int32_t irq_fd;
    uint32_t irq;
    uint32_t readonly;
    uint8_t *disk_map;
    uint64_t disk_size;
    uint64_t desc_gpa;
    uint64_t avail_gpa;
    uint64_t used_gpa;
    uint16_t qsize;
    _Atomic uint16_t next_avail;
    _Atomic uint16_t next_used;
    _Atomic uint32_t irq_status;
    // Batched io_uring submission ring (zero external liburing dependency)
    int32_t uring_fd;
    uint32_t uring_fixed_file;
    uint32_t sq_mask;
    uint32_t cq_mask;
    uint32_t *sq_tail;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    uint32_t uring_pending;
    uint32_t uring_inflight;
    struct iovec batch_iovs[BHV_URING_ENTRIES][16];
} bhv_fast_blk_t;

static bhv_fast_blk_t g_fast_blk[BHV_MAX_FAST_BLK];

// Overflow-safe GPA -> guest-RAM offset translation rejecting the 3..4 GiB PCI/MMIO hole
// and any wraparound or cross-hole spans.
static inline int gpa_to_off_checked(uint64_t gpa, uint64_t len, uint64_t mem_size, uint64_t *out_off) {
    if (len > mem_size) return -1;
    if (gpa > UINT64_MAX - len) return -1;
    uint64_t end_gpa = gpa + len;
    if (gpa >= 0xc0000000ULL && gpa < 0x100000000ULL) return -1;
    if (gpa < 0xc0000000ULL && end_gpa > 0xc0000000ULL) return -1;
    uint64_t off = (gpa >= 0x100000000ULL) ? (gpa - 0x40000000ULL) : gpa;
    if (off > mem_size || len > mem_size - off) return -1;
    *out_off = off;
    return 0;
}

int32_t bhv_test_gpa_checked(uint64_t gpa, uint64_t len, uint64_t mem_size) {
    uint64_t off = 0;
    return gpa_to_off_checked(gpa, len, mem_size, &off);
}

int32_t bhv_blk_fast_activate(
    uint32_t slot, uint32_t qidx, int32_t vm_fd, int32_t disk_fd, uint32_t irq, uint32_t readonly,
    uint8_t *ram, uint64_t mem_size, uint64_t mmio_gpa,
    uint64_t desc_gpa, uint64_t avail_gpa, uint64_t used_gpa, uint16_t qsize,
    uint16_t next_avail, uint16_t next_used, const char *serial
) {
    (void)ram;
    (void)serial;
    if (slot >= BHV_MAX_FAST_BLK || qsize == 0 || (qsize & (qsize - 1U)) != 0) return -1;
    uint64_t tmp_off = 0;
    if (gpa_to_off_checked(desc_gpa,  (uint64_t)qsize * 16ULL, mem_size, &tmp_off) < 0) return -1;
    if (gpa_to_off_checked(avail_gpa, 6ULL + (uint64_t)qsize * 2ULL, mem_size, &tmp_off) < 0) return -1;
    if (gpa_to_off_checked(used_gpa,  6ULL + (uint64_t)qsize * 8ULL, mem_size, &tmp_off) < 0) return -1;

    bhv_fast_blk_t *b = &g_fast_blk[slot];
    if (atomic_load_explicit(&b->active, memory_order_acquire)) return 0;

    int kick_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int irq_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (kick_fd < 0 || irq_fd < 0) {
        if (kick_fd >= 0) close(kick_fd);
        if (irq_fd >= 0) close(irq_fd);
        return -1;
    }

    struct kvm_ioeventfd ioev;
    memset(&ioev, 0, sizeof(ioev));
    ioev.datamatch = (uint64_t)qidx;
    ioev.addr = mmio_gpa + 0x50ULL; // VIRTIO_MMIO_QUEUE_NOTIFY
    ioev.len = 4;
    ioev.fd = kick_fd;
    ioev.flags = KVM_IOEVENTFD_FLAG_DATAMATCH;
    if (ioctl(vm_fd, KVM_IOEVENTFD, &ioev) < 0) {
        close(kick_fd);
        close(irq_fd);
        return -1;
    }

    struct kvm_irqfd irqfd;
    memset(&irqfd, 0, sizeof(irqfd));
    irqfd.fd = (uint32_t)irq_fd;
    irqfd.gsi = irq;
    if (ioctl(vm_fd, KVM_IRQFD, &irqfd) < 0) {
        ioev.flags |= KVM_IOEVENTFD_FLAG_DEASSIGN;
        ioctl(vm_fd, KVM_IOEVENTFD, &ioev);
        close(kick_fd);
        close(irq_fd);
        return -1;
    }

    b->vm_fd = vm_fd;
    b->disk_fd = disk_fd;
    b->kick_fd = kick_fd;
    b->irq_fd = irq_fd;
    b->irq = irq;
    b->readonly = readonly;
    b->disk_map = NULL;
    b->disk_size = 0;
    struct stat st;
    if (fstat(disk_fd, &st) == 0 && st.st_size > 0) {
        b->disk_size = (uint64_t)st.st_size;
        if (st.st_size <= (off_t)(16ULL * 1024 * 1024 * 1024)) {
            // Map strictly PROT_READ: writes always go through pwritev()
            void *dm = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, disk_fd, 0);
            if (dm != MAP_FAILED) {
                b->disk_map = (uint8_t *)dm;
            }
        }
    }
    b->desc_gpa = desc_gpa;
    b->avail_gpa = avail_gpa;
    b->used_gpa = used_gpa;
    b->qsize = qsize;
    b->uring_fd = -1;
    b->uring_fixed_file = 0;
    b->uring_pending = 0;
    b->uring_inflight = 0;
    // Initialize a 128-entry io_uring ring with registered fixed disk FD
    // (avoid IORING_REGISTER_BUFFERS on guest RAM so sparse RAM stays unpinned/demand-paged!)
    struct io_uring_params up;
    memset(&up, 0, sizeof(up));
    int ufd = (int)syscall(SYS_io_uring_setup, BHV_URING_ENTRIES, &up);
    if (ufd >= 0) {
        size_t sq_sz = up.sq_off.array + up.sq_entries * sizeof(uint32_t);
        size_t cq_sz = up.cq_off.cqes + up.cq_entries * sizeof(struct io_uring_cqe);
        size_t ring_sz = (sq_sz > cq_sz) ? sq_sz : cq_sz;
        void *sq_ptr = mmap(NULL, ring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ufd, IORING_OFF_SQ_RING);
        void *sqes = mmap(NULL, up.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ufd, IORING_OFF_SQES);
        if (sq_ptr != MAP_FAILED && sqes != MAP_FAILED) {
            b->uring_fd = ufd;
            int32_t reg_fd = disk_fd;
            if (syscall(SYS_io_uring_register, ufd, IORING_REGISTER_FILES, &reg_fd, 1) == 0) {
                b->uring_fixed_file = 1;
            }
            b->sq_mask = *(uint32_t *)((uint8_t *)sq_ptr + up.sq_off.ring_mask);
            b->cq_mask = *(uint32_t *)((uint8_t *)sq_ptr + up.cq_off.ring_mask);
            b->sq_tail = (uint32_t *)((uint8_t *)sq_ptr + up.sq_off.tail);
            b->sq_array = (uint32_t *)((uint8_t *)sq_ptr + up.sq_off.array);
            b->cq_head = (uint32_t *)((uint8_t *)sq_ptr + up.cq_off.head);
            b->cq_tail = (uint32_t *)((uint8_t *)sq_ptr + up.cq_off.tail);
            b->cqes = (struct io_uring_cqe *)((uint8_t *)sq_ptr + up.cq_off.cqes);
            b->sqes = (struct io_uring_sqe *)sqes;
        } else {
            if (sq_ptr != MAP_FAILED) munmap(sq_ptr, ring_sz);
            if (sqes != MAP_FAILED) munmap(sqes, up.sq_entries * sizeof(struct io_uring_sqe));
            close(ufd);
        }
    }
    atomic_store_explicit(&b->next_avail, next_avail, memory_order_release);
    atomic_store_explicit(&b->next_used, next_used, memory_order_release);
    atomic_store_explicit(&b->irq_status, 0, memory_order_release);
    atomic_store_explicit(&b->active, 1, memory_order_release);
    return 0;
}

uint32_t bhv_blk_slot_is_active(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].active, memory_order_acquire);
}

uint64_t bhv_blk_slot_get_u64(uint32_t slot, uint32_t field) {
    if (slot >= BHV_MAX_FAST_BLK) return 0;
    const bhv_fast_blk_t *b = &g_fast_blk[slot];
    switch (field) {
        case 0: return b->desc_gpa;
        case 1: return b->avail_gpa;
        case 2: return b->used_gpa;
        case 3: return (uint64_t)b->qsize;
        case 4: return b->disk_size;
        default: return 0;
    }
}

int32_t bhv_blk_wait_kick(uint32_t slot, int32_t timeout_ms) {
    if (slot >= BHV_MAX_FAST_BLK) return -1;
    int fd = g_fast_blk[slot].kick_fd;
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return 0;
    uint64_t val = 0;
    ssize_t r = read(fd, &val, sizeof(val));
    (void)r;
    return 1;
}

void bhv_blk_signal_irq(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK) return;
    bhv_fast_blk_t *b = &g_fast_blk[slot];
    atomic_fetch_or_explicit(&b->irq_status, 1U, memory_order_release);
    uint64_t one = 1;
    ssize_t w = write(b->irq_fd, &one, sizeof(one));
    (void)w;
}

int32_t bhv_blk_read_guest(const uint8_t *ram, uint64_t mem_size, uint64_t gpa, uint8_t *dst, uint64_t len) {
    uint64_t off = 0;
    if (gpa_to_off_checked(gpa, len, mem_size, &off) < 0) return -1;
    if (len > 0) memcpy(dst, ram + off, (size_t)len);
    return 0;
}

int32_t bhv_blk_batch_flush(uint32_t slot);

int32_t bhv_blk_do_io(
    uint32_t slot, uint8_t *ram, uint64_t mem_size,
    const uint64_t *gpas, const uint32_t *lens, uint32_t count,
    uint64_t file_off, uint32_t is_write
) {
    if (slot >= BHV_MAX_FAST_BLK || count == 0 || count > 512) return -1;
    bhv_fast_blk_t *b = &g_fast_blk[slot];
    struct iovec iov[512];
    uint32_t niov = 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t off = 0;
        if (gpa_to_off_checked(gpas[i], (uint64_t)lens[i], mem_size, &off) < 0) return -1;
        uint8_t *base = ram + off;
        if (niov > 0 && ((uint8_t *)iov[niov - 1].iov_base + iov[niov - 1].iov_len) == base) {
            iov[niov - 1].iov_len += (size_t)lens[i];
        } else {
            iov[niov].iov_base = base;
            iov[niov].iov_len = (size_t)lens[i];
            niov++;
        }
        total += (uint64_t)lens[i];
    }
    if (file_off > b->disk_size || total > b->disk_size - file_off) return -1;
    if (is_write) {
        if (b->readonly) return -1;
        // Non-blocking async io_uring submission: use IORING_OP_WRITE_FIXED for coalesced
        // single-segment writes (zero get_user_pages!) or IORING_OP_WRITEV for scatter-gather.
        if (b->uring_fd >= 0 && niov <= 16) {
            if (b->uring_pending + b->uring_inflight >= (BHV_URING_ENTRIES - 2)) {
                (void)bhv_blk_batch_flush(slot);
            }
            uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)b->sq_tail, memory_order_relaxed);
            uint32_t idx = tail & b->sq_mask;
            struct io_uring_sqe *sqe = &b->sqes[idx];
            memset(sqe, 0, sizeof(*sqe));
            memcpy(b->batch_iovs[idx], iov, niov * sizeof(struct iovec));
            sqe->opcode = IORING_OP_WRITEV;
            sqe->addr = (uint64_t)(uintptr_t)b->batch_iovs[idx];
            sqe->len = niov;
            if (b->uring_fixed_file) {
                sqe->flags = IOSQE_FIXED_FILE;
                sqe->fd = 0;
            } else {
                sqe->fd = b->disk_fd;
            }
            sqe->off = file_off;
            b->sq_array[idx] = idx;
            atomic_store_explicit((_Atomic uint32_t *)b->sq_tail, tail + 1, memory_order_release);
            b->uring_pending++;
            // Pipeline: submit non-blockingly at 32 SQEs so NVMe/kernel executes in parallel
            // while Blood keeps parsing the rest of the avail ring!
            if (b->uring_pending >= 32) {
                long sr = syscall(SYS_io_uring_enter, b->uring_fd, b->uring_pending, 0, 0, NULL, 0);
                if (sr > 0) {
                    b->uring_inflight += (uint32_t)sr;
                    b->uring_pending -= (uint32_t)sr;
                }
            }
            return 0;
        }
        ssize_t n = pwritev(b->disk_fd, iov, (int)niov, (off_t)file_off);
        return (n < 0) ? -1 : 0;
    } else {
        if (b->uring_pending > 0 || b->uring_inflight > 0) (void)bhv_blk_batch_flush(slot);
        if (b->disk_map) {
            uint64_t cur = file_off;
            for (uint32_t i = 0; i < niov; i++) {
                memcpy(iov[i].iov_base, b->disk_map + cur, iov[i].iov_len);
                cur += iov[i].iov_len;
            }
            return 0;
        }
        ssize_t n = preadv(b->disk_fd, iov, (int)niov, (off_t)file_off);
        return (n < 0) ? -1 : 0;
    }
}

int32_t bhv_blk_batch_flush(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK) return 0;
    bhv_fast_blk_t *b = &g_fast_blk[slot];
    uint32_t total = b->uring_pending + b->uring_inflight;
    if (b->uring_fd < 0 || total == 0) return 0;
    uint32_t to_submit = b->uring_pending;
    b->uring_pending = 0;
    b->uring_inflight = 0;
    long r = syscall(SYS_io_uring_enter, b->uring_fd, to_submit, total, IORING_ENTER_GETEVENTS, NULL, 0);
    if (r < 0) return -1;
    uint32_t head = atomic_load_explicit((_Atomic uint32_t *)b->cq_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)b->cq_tail, memory_order_acquire);
    int32_t err = 0;
    while (head != tail) {
        if (b->cqes[head & b->cq_mask].res < 0) err = -1;
        head++;
    }
    atomic_store_explicit((_Atomic uint32_t *)b->cq_head, head, memory_order_release);
    return err;
}

void bhv_blk_slot_set_indices(uint32_t slot, uint16_t next_avail, uint16_t next_used) {
    if (slot >= BHV_MAX_FAST_BLK) return;
    atomic_store_explicit(&g_fast_blk[slot].next_avail, next_avail, memory_order_release);
    atomic_store_explicit(&g_fast_blk[slot].next_used, next_used, memory_order_release);
}

uint32_t bhv_blk_fast_irq_status(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !atomic_load_explicit(&g_fast_blk[slot].active, memory_order_acquire)) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].irq_status, memory_order_acquire);
}

void bhv_blk_fast_irq_ack(uint32_t slot, uint32_t ack) {
    if (slot >= BHV_MAX_FAST_BLK || !atomic_load_explicit(&g_fast_blk[slot].active, memory_order_acquire)) return;
    atomic_fetch_and_explicit(&g_fast_blk[slot].irq_status, ~ack, memory_order_release);
}

uint16_t bhv_blk_fast_get_next_avail(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !atomic_load_explicit(&g_fast_blk[slot].active, memory_order_acquire)) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].next_avail, memory_order_acquire);
}

uint16_t bhv_blk_fast_get_next_used(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !atomic_load_explicit(&g_fast_blk[slot].active, memory_order_acquire)) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].next_used, memory_order_acquire);
}
