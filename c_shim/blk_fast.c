#define _GNU_SOURCE
#include <errno.h>
#include <linux/kvm.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

extern uint32_t bhv_is_shutdown(void);
extern uint32_t bhv_is_paused(void);
extern int32_t bhv_seccomp_install_blk_thread(void);

#define BHV_MAX_FAST_BLK 8
#define VRING_DESC_F_NEXT 1U
#define VRING_DESC_F_INDIRECT 4U
#define VIRTIO_BLK_T_IN 0U
#define VIRTIO_BLK_T_OUT 1U
#define VIRTIO_BLK_T_FLUSH 4U
#define VIRTIO_BLK_T_GET_ID 8U

typedef struct {
    int32_t active;
    int32_t vm_fd;
    int32_t disk_fd;
    int32_t kick_fd;
    int32_t irq_fd;
    uint32_t irq;
    uint32_t readonly;
    uint8_t *ram;
    uint64_t mem_size;
    uint8_t *disk_map;
    uint64_t disk_size;
    uint64_t desc_gpa;
    uint64_t avail_gpa;
    uint64_t used_gpa;
    uint16_t qsize;
    _Atomic uint16_t next_avail;
    _Atomic uint16_t next_used;
    _Atomic uint32_t irq_status;
    char serial[21];
    pthread_t thread;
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

static inline uint16_t ld_u16_acq(const uint8_t *p) {
    return atomic_load_explicit((const _Atomic uint16_t *)p, memory_order_acquire);
}
static inline void st_u16_rel(uint8_t *p, uint16_t v) {
    atomic_store_explicit((_Atomic uint16_t *)p, v, memory_order_release);
}
static inline void st_u32_rel(uint8_t *p, uint32_t v) {
    atomic_store_explicit((_Atomic uint32_t *)p, v, memory_order_release);
}

static uint32_t handle_one_req(bhv_fast_blk_t *b, uint16_t head) {
    if (head >= b->qsize) return 0;
    uint64_t tbl_off = 0;
    uint32_t tbl_count = b->qsize;
    if (gpa_to_off_checked(b->desc_gpa, (uint64_t)tbl_count * 16ULL, b->mem_size, &tbl_off) < 0) return 0;

    uint64_t h_off = tbl_off + (uint64_t)head * 16ULL;
    uint64_t h_addr; uint32_t h_len; uint16_t h_flags, h_next;
    memcpy(&h_addr, b->ram + h_off, 8);
    memcpy(&h_len,  b->ram + h_off + 8, 4);
    memcpy(&h_flags,b->ram + h_off + 12, 2);
    memcpy(&h_next, b->ram + h_off + 14, 2);

    // Support VIRTIO_RING_F_INDIRECT_DESC with overflow-safe bounds check
    if (h_flags & VRING_DESC_F_INDIRECT) {
        uint64_t ind_off = 0;
        if (h_len < 32U || (h_len & 15U) != 0) return 0;
        if (gpa_to_off_checked(h_addr, (uint64_t)h_len, b->mem_size, &ind_off) < 0) return 0;
        tbl_off = ind_off;
        tbl_count = h_len / 16U;
        memcpy(&h_addr, b->ram + tbl_off, 8);
        memcpy(&h_len,  b->ram + tbl_off + 8, 4);
        memcpy(&h_flags,b->ram + tbl_off + 12, 2);
        memcpy(&h_next, b->ram + tbl_off + 14, 2);
    }

    uint64_t h_hva = 0;
    if (h_len < 16U || gpa_to_off_checked(h_addr, 16ULL, b->mem_size, &h_hva) < 0) return 0;

    uint32_t req_type; uint64_t sector;
    memcpy(&req_type, b->ram + h_hva, 4);
    memcpy(&sector,   b->ram + h_hva + 8, 8);

    struct iovec iov[512];
    uint32_t niov = 0;
    uint64_t status_off = b->mem_size;
    uint64_t total_data = 0;

    uint16_t flags = h_flags;
    uint16_t next = h_next;
    uint32_t steps = 0;
    while ((flags & VRING_DESC_F_NEXT) && steps < 513) {
        if (next >= tbl_count) return 0;
        uint64_t d_off = tbl_off + (uint64_t)next * 16ULL;
        uint64_t d_addr; uint32_t d_len; uint16_t d_flags, d_next;
        memcpy(&d_addr, b->ram + d_off, 8);
        memcpy(&d_len,  b->ram + d_off + 8, 4);
        memcpy(&d_flags,b->ram + d_off + 12, 2);
        memcpy(&d_next, b->ram + d_off + 14, 2);

        if (!(d_flags & VRING_DESC_F_NEXT)) {
            uint64_t s_off = 0;
            if (d_len >= 1U && gpa_to_off_checked(d_addr, 1ULL, b->mem_size, &s_off) == 0) {
                status_off = s_off;
            }
            break;
        }
        uint64_t d_hva = 0;
        if (gpa_to_off_checked(d_addr, (uint64_t)d_len, b->mem_size, &d_hva) < 0) {
            return 0;
        }
        uint8_t *base = b->ram + d_hva;
        // Coalesce contiguous guest-RAM segments to reduce iovec count & memcpy calls
        if (niov > 0 && ((uint8_t *)iov[niov - 1].iov_base + iov[niov - 1].iov_len) == base) {
            iov[niov - 1].iov_len += (size_t)d_len;
        } else if (niov < 512) {
            iov[niov].iov_base = base;
            iov[niov].iov_len = (size_t)d_len;
            niov++;
        } else {
            return 0;
        }
        total_data += (uint64_t)d_len;
        flags = d_flags;
        next = d_next;
        steps++;
    }

    uint8_t status = 0; // OK
    uint32_t written = 1; // status byte
    if (req_type == VIRTIO_BLK_T_IN) {
        if (sector > b->disk_size / 512ULL || total_data > b->disk_size - sector * 512ULL) {
            status = 1;
        } else if (niov > 0) {
            uint64_t file_off = sector * 512ULL;
            if (b->disk_map) {
                uint64_t cur = file_off;
                for (uint32_t i = 0; i < niov; i++) {
                    memcpy(iov[i].iov_base, b->disk_map + cur, iov[i].iov_len);
                    cur += iov[i].iov_len;
                }
                written += (uint32_t)total_data;
            } else {
                ssize_t n = preadv(b->disk_fd, iov, (int)niov, (off_t)file_off);
                if (n < 0) status = 1; else written += (uint32_t)total_data;
            }
        }
    } else if (req_type == VIRTIO_BLK_T_OUT) {
        if (b->readonly || sector > b->disk_size / 512ULL || total_data > b->disk_size - sector * 512ULL) {
            status = 1;
        } else if (niov > 0) {
            uint64_t file_off = sector * 512ULL;
            // pwritev allocates contiguous extents/shmem pages in a single syscall instead of
            // triggering per-4KiB page faults on sparse mmap files, while staying coherent
            // with zero-syscall PROT_READ mmap reads.
            ssize_t n = pwritev(b->disk_fd, iov, (int)niov, (off_t)file_off);
            if (n < 0) status = 1;
        }
    } else if (req_type == VIRTIO_BLK_T_FLUSH) {
        if (!b->readonly) {
            if (fdatasync(b->disk_fd) < 0) status = 1;
        }
    } else if (req_type == VIRTIO_BLK_T_GET_ID) {
        if (niov > 0) {
            size_t cap = iov[0].iov_len < 20 ? iov[0].iov_len : 20;
            memset(iov[0].iov_base, 0, cap);
            size_t slen = strlen(b->serial);
            if (slen > cap) slen = cap;
            memcpy(iov[0].iov_base, b->serial, slen);
            written += (uint32_t)cap;
        }
    } else {
        status = 2; // UNSUPP
    }

    if (status_off < b->mem_size) {
        b->ram[status_off] = status;
    }
    return written;
}

static void *blk_fast_worker(void *arg) {
    bhv_fast_blk_t *b = (bhv_fast_blk_t *)arg;
    // Lock down this worker thread to an 11-syscall Seccomp-BPF allowlist
    (void)bhv_seccomp_install_blk_thread();

    uint64_t avail_off = 0, used_off = 0;
    if (gpa_to_off_checked(b->avail_gpa, 4ULL + (uint64_t)b->qsize * 2ULL, b->mem_size, &avail_off) < 0 ||
        gpa_to_off_checked(b->used_gpa,  4ULL + (uint64_t)b->qsize * 8ULL, b->mem_size, &used_off) < 0) {
        return NULL;
    }

    struct pollfd pfd = { .fd = b->kick_fd, .events = POLLIN, .revents = 0 };
    while (!bhv_is_shutdown()) {
        if (bhv_is_paused()) {
            usleep(200);
            continue;
        }
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0) continue;
        uint64_t val = 0;
        ssize_t r = read(b->kick_fd, &val, sizeof(val));
        (void)r;

        uint16_t na = atomic_load_explicit(&b->next_avail, memory_order_relaxed);
        uint16_t nu = atomic_load_explicit(&b->next_used, memory_order_relaxed);
        int did = 0;
        for (;;) {
            uint16_t avail_idx = ld_u16_acq(b->ram + avail_off + 2ULL);
            if (avail_idx == na) break;
            uint16_t head = ld_u16_acq(b->ram + avail_off + 4ULL + (uint64_t)(na % b->qsize) * 2ULL);
            na++;
            uint32_t written = handle_one_req(b, head);
            uint64_t elem = used_off + 4ULL + (uint64_t)(nu % b->qsize) * 8ULL;
            st_u32_rel(b->ram + elem, (uint32_t)head);
            st_u32_rel(b->ram + elem + 4ULL, written);
            nu++;
            did = 1;
        }
        if (did) {
            atomic_store_explicit(&b->next_avail, na, memory_order_release);
            atomic_store_explicit(&b->next_used, nu, memory_order_release);
            st_u16_rel(b->ram + used_off + 2ULL, nu);
            atomic_fetch_or_explicit(&b->irq_status, 1U, memory_order_release);
            uint64_t one = 1;
            ssize_t w = write(b->irq_fd, &one, sizeof(one));
            (void)w;
        }
    }
    return NULL;
}

int32_t bhv_blk_fast_activate(
    uint32_t slot, int32_t vm_fd, int32_t disk_fd, uint32_t irq, uint32_t readonly,
    uint8_t *ram, uint64_t mem_size, uint64_t mmio_gpa,
    uint64_t desc_gpa, uint64_t avail_gpa, uint64_t used_gpa, uint16_t qsize,
    uint16_t next_avail, uint16_t next_used, const char *serial
) {
    if (slot >= BHV_MAX_FAST_BLK || qsize == 0 || (qsize & (qsize - 1U)) != 0) return -1;
    uint64_t tmp_off = 0;
    if (gpa_to_off_checked(desc_gpa,  (uint64_t)qsize * 16ULL, mem_size, &tmp_off) < 0) return -1;
    if (gpa_to_off_checked(avail_gpa, 4ULL + (uint64_t)qsize * 2ULL, mem_size, &tmp_off) < 0) return -1;
    if (gpa_to_off_checked(used_gpa,  4ULL + (uint64_t)qsize * 8ULL, mem_size, &tmp_off) < 0) return -1;
    bhv_fast_blk_t *b = &g_fast_blk[slot];
    if (b->active) return 0;

    int kick_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int irq_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (kick_fd < 0 || irq_fd < 0) {
        if (kick_fd >= 0) close(kick_fd);
        if (irq_fd >= 0) close(irq_fd);
        return -1;
    }

    struct kvm_ioeventfd ioev;
    memset(&ioev, 0, sizeof(ioev));
    ioev.datamatch = 0;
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

    memset(b, 0, sizeof(*b));
    b->active = 1;
    b->vm_fd = vm_fd;
    b->disk_fd = disk_fd;
    b->kick_fd = kick_fd;
    b->irq_fd = irq_fd;
    b->irq = irq;
    b->readonly = readonly;
    b->ram = ram;
    b->mem_size = mem_size;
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
    atomic_store(&b->next_avail, next_avail);
    atomic_store(&b->next_used, next_used);
    atomic_store(&b->irq_status, 0);
    if (serial) strncpy(b->serial, serial, 20);
    pthread_create(&b->thread, NULL, blk_fast_worker, b);
    return 0;
}

uint32_t bhv_blk_fast_irq_status(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !g_fast_blk[slot].active) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].irq_status, memory_order_acquire);
}

void bhv_blk_fast_irq_ack(uint32_t slot, uint32_t ack) {
    if (slot >= BHV_MAX_FAST_BLK || !g_fast_blk[slot].active) return;
    atomic_fetch_and_explicit(&g_fast_blk[slot].irq_status, ~ack, memory_order_release);
}

uint16_t bhv_blk_fast_get_next_avail(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !g_fast_blk[slot].active) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].next_avail, memory_order_acquire);
}

uint16_t bhv_blk_fast_get_next_used(uint32_t slot) {
    if (slot >= BHV_MAX_FAST_BLK || !g_fast_blk[slot].active) return 0;
    return atomic_load_explicit(&g_fast_blk[slot].next_used, memory_order_acquire);
}
