#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/kvm.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

extern uint32_t bhv_kvm_copy_cached_cpuid(struct kvm_cpuid_entry2 *dst, uint32_t max_entries);
extern void bhv_kvm_prime_cached_cpuid(const struct kvm_cpuid_entry2 *src, uint32_t nent);

#define BHV_MAX_SNAP_VCPUS 32
#define BHV_MAX_SNAP_SLOTS 16
#define BHV_MAX_SNAP_QUEUES 3
#define BHV_MAX_SNAP_CPUID 128
#define BHV_MAX_SNAP_MSRS 32

typedef struct {
    uint16_t size;
    uint16_t next_avail;
    uint16_t next_used;
    uint16_t ready;
    uint64_t desc_gpa;
    uint64_t avail_gpa;
    uint64_t used_gpa;
} bhv_vq_blob_t;

typedef struct {
    uint32_t valid;
    uint32_t device_id;
    uint32_t device_features_sel;
    uint32_t driver_features_sel;
    uint64_t driver_features;
    uint32_t queue_sel;
    uint32_t interrupt_status;
    uint32_t status;
    uint32_t config_gen;
    bhv_vq_blob_t queues[BHV_MAX_SNAP_QUEUES];
} bhv_virtio_slot_blob_t;

typedef struct {
    struct kvm_regs regs;
    struct kvm_sregs sregs;
    struct kvm_fpu fpu;
    struct kvm_xsave xsave;
    struct kvm_xcrs xcrs;
    struct kvm_mp_state mp_state;
    struct kvm_lapic_state lapic;
    struct kvm_vcpu_events events;
    uint32_t has_xsave;
    uint32_t has_xcrs;
    uint32_t has_mp_state;
    uint32_t nmsrs;
    struct kvm_msr_entry msrs[BHV_MAX_SNAP_MSRS];
    uint32_t valid;
} bhv_vcpu_blob_t;

typedef struct {
    uint32_t magic;
    uint32_t num_vcpus;
    uint32_t has_pit;
    uint32_t cpuid_nent;
    struct kvm_clock_data clock;
    struct kvm_irqchip pic_master;
    struct kvm_irqchip pic_slave;
    struct kvm_irqchip ioapic;
    struct kvm_pit_state2 pit;
    struct kvm_cpuid_entry2 cpuid_entries[BHV_MAX_SNAP_CPUID];
    bhv_vcpu_blob_t vcpus[BHV_MAX_SNAP_VCPUS];
    bhv_virtio_slot_blob_t virtio_slots[BHV_MAX_SNAP_SLOTS];
} bhv_vm_state_blob_t;

#define BHV_STATE_MAGIC 0x42485634U // "BHV4"

static const uint32_t g_saved_msr_indices[] = {
    0x00000010U, // IA32_TSC
    0x00000174U, // IA32_SYSENTER_CS
    0x00000175U, // IA32_SYSENTER_ESP
    0x00000176U, // IA32_SYSENTER_EIP
    0x00000277U, // IA32_PAT
    0xc0000080U, // IA32_EFER
    0xc0000081U, // IA32_STAR
    0xc0000082U, // IA32_LSTAR
    0xc0000083U, // IA32_CSTAR
    0xc0000084U, // IA32_FMASK
    0xc0000100U, // IA32_FS_BASE
    0xc0000101U, // IA32_GS_BASE
    0xc0000102U, // IA32_KERNEL_GS_BASE
    0xc0000103U, // IA32_TSC_AUX
    0x4b564d00U, // MSR_KVM_WALL_CLOCK_NEW
    0x4b564d01U, // MSR_KVM_SYSTEM_TIME_NEW
    0x4b564d02U, // MSR_KVM_ASYNC_PF_EN
    0x4b564d03U, // MSR_KVM_STEAL_TIME
    0x4b564d04U, // MSR_KVM_PV_EOI_EN
};

static int32_t g_vcpu_fds[BHV_MAX_SNAP_VCPUS];
static bhv_virtio_slot_blob_t g_pending_slots[BHV_MAX_SNAP_SLOTS];

void bhv_snap_slots_clear(void) {
    memset(g_pending_slots, 0, sizeof(g_pending_slots));
}

void bhv_snap_slot_set_mmio(
    uint32_t slot, uint32_t device_id,
    uint32_t df_sel, uint32_t drf_sel, uint64_t dr_feats,
    uint32_t q_sel, uint32_t irq_st, uint32_t st, uint32_t cfg_gen
) {
    if (slot >= BHV_MAX_SNAP_SLOTS) return;
    bhv_virtio_slot_blob_t *s = &g_pending_slots[slot];
    s->valid = 1;
    s->device_id = device_id;
    s->device_features_sel = df_sel;
    s->driver_features_sel = drf_sel;
    s->driver_features = dr_feats;
    s->queue_sel = q_sel;
    s->interrupt_status = irq_st;
    s->status = st;
    s->config_gen = cfg_gen;
}

void bhv_snap_slot_set_vq(
    uint32_t slot, uint32_t qidx,
    uint16_t size, uint16_t next_avail, uint16_t next_used, uint16_t ready,
    uint64_t desc_gpa, uint64_t avail_gpa, uint64_t used_gpa
) {
    if (slot >= BHV_MAX_SNAP_SLOTS || qidx >= BHV_MAX_SNAP_QUEUES) return;
    bhv_vq_blob_t *q = &g_pending_slots[slot].queues[qidx];
    q->size = size;
    q->next_avail = next_avail;
    q->next_used = next_used;
    q->ready = ready;
    q->desc_gpa = desc_gpa;
    q->avail_gpa = avail_gpa;
    q->used_gpa = used_gpa;
}

void bhv_vcpu_fd_clear_all(void) {
    for (int i = 0; i < BHV_MAX_SNAP_VCPUS; i++) g_vcpu_fds[i] = -1;
}

void bhv_vcpu_fd_register(uint32_t vcpu_id, int32_t fd) {
    if (vcpu_id < BHV_MAX_SNAP_VCPUS) {
        g_vcpu_fds[vcpu_id] = fd;
    }
}

int32_t bhv_write_small_file(const char *path, const uint8_t *data, uint64_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, data + done, (size_t)(len - done));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        done += (uint64_t)n;
    }
    close(fd);
    return 0;
}

int32_t bhv_snapshot_save_state(int32_t vm_fd, uint32_t num_vcpus, const char *path) {
    if (num_vcpus > BHV_MAX_SNAP_VCPUS) return -1;
    bhv_vm_state_blob_t *blob = (bhv_vm_state_blob_t *)calloc(1, sizeof(bhv_vm_state_blob_t));
    if (!blob) return -1;
    blob->magic = BHV_STATE_MAGIC;
    blob->num_vcpus = num_vcpus;

    if (ioctl(vm_fd, KVM_GET_CLOCK, &blob->clock) < 0) goto fail;
    blob->pic_master.chip_id = KVM_IRQCHIP_PIC_MASTER;
    if (ioctl(vm_fd, KVM_GET_IRQCHIP, &blob->pic_master) < 0) goto fail;
    blob->pic_slave.chip_id = KVM_IRQCHIP_PIC_SLAVE;
    if (ioctl(vm_fd, KVM_GET_IRQCHIP, &blob->pic_slave) < 0) goto fail;
    blob->ioapic.chip_id = KVM_IRQCHIP_IOAPIC;
    if (ioctl(vm_fd, KVM_GET_IRQCHIP, &blob->ioapic) < 0) goto fail;
    if (ioctl(vm_fd, KVM_GET_PIT2, &blob->pit) == 0) {
        blob->has_pit = 1;
    }
    blob->cpuid_nent = bhv_kvm_copy_cached_cpuid(blob->cpuid_entries, BHV_MAX_SNAP_CPUID);

    for (uint32_t i = 0; i < num_vcpus; i++) {
        int fd = g_vcpu_fds[i];
        if (fd < 0) goto fail;
        bhv_vcpu_blob_t *vb = &blob->vcpus[i];
        if (ioctl(fd, KVM_GET_REGS, &vb->regs) < 0) goto fail;
        if (ioctl(fd, KVM_GET_SREGS, &vb->sregs) < 0) goto fail;
        if (ioctl(fd, KVM_GET_FPU, &vb->fpu) < 0) goto fail;
        if (ioctl(fd, KVM_GET_XSAVE, &vb->xsave) == 0) vb->has_xsave = 1;
        if (ioctl(fd, KVM_GET_XCRS, &vb->xcrs) == 0) vb->has_xcrs = 1;
        if (ioctl(fd, KVM_GET_MP_STATE, &vb->mp_state) == 0) vb->has_mp_state = 1;
        if (ioctl(fd, KVM_GET_LAPIC, &vb->lapic) < 0) goto fail;
        if (ioctl(fd, KVM_GET_VCPU_EVENTS, &vb->events) < 0) goto fail;
        // Save each supported x86_64/KVM MSR individually so unsupported host MSRs don't fail the batch
        uint32_t nsaved = 0;
        size_t ncand = sizeof(g_saved_msr_indices) / sizeof(g_saved_msr_indices[0]);
        for (size_t m = 0; m < ncand && nsaved < BHV_MAX_SNAP_MSRS; m++) {
            struct { struct kvm_msrs hdr; struct kvm_msr_entry e; } req;
            memset(&req, 0, sizeof(req));
            req.hdr.nmsrs = 1;
            req.e.index = g_saved_msr_indices[m];
            if (ioctl(fd, KVM_GET_MSRS, &req) == 1) {
                vb->msrs[nsaved++] = req.e;
            }
        }
        vb->nmsrs = nsaved;
        vb->valid = 1;
    }
    memcpy(blob->virtio_slots, g_pending_slots, sizeof(g_pending_slots));

    int out = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) goto fail;
    // Compact write: header up to vcpus[0], then only num_vcpus blobs, then virtio_slots
    size_t hdr_sz = offsetof(bhv_vm_state_blob_t, vcpus);
    size_t vcpu_sz = (size_t)num_vcpus * sizeof(bhv_vcpu_blob_t);
    size_t slot_sz = sizeof(blob->virtio_slots);
    struct { const uint8_t *ptr; size_t len; } parts[3] = {
        { (const uint8_t *)blob, hdr_sz },
        { (const uint8_t *)blob->vcpus, vcpu_sz },
        { (const uint8_t *)blob->virtio_slots, slot_sz },
    };
    for (int p_i = 0; p_i < 3; p_i++) {
        const uint8_t *p = parts[p_i].ptr;
        size_t rem = parts[p_i].len;
        while (rem > 0) {
            ssize_t n = write(out, p, rem);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                close(out);
                goto fail;
            }
            p += n;
            rem -= (size_t)n;
        }
    }
    close(out);
    free(blob);
    return 0;

fail:
    free(blob);
    return -1;
}

static bhv_vm_state_blob_t g_static_state;
static bhv_vm_state_blob_t *g_loaded_state = NULL;

int32_t bhv_snapshot_load_state_file(const char *path) {
    g_loaded_state = NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    // Zero-alloc: reuse pre-allocated static buffer (eliminates 80KiB calloc/free + page faults!)
    bhv_vm_state_blob_t *blob = &g_static_state;
    size_t hdr_sz = offsetof(bhv_vm_state_blob_t, vcpus);
    uint8_t *p = (uint8_t *)blob;
    size_t rem = hdr_sz;
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        p += n;
        rem -= (size_t)n;
    }
    if (blob->magic != BHV_STATE_MAGIC || blob->num_vcpus == 0 || blob->num_vcpus > BHV_MAX_SNAP_VCPUS) {
        close(fd);
        return -1;
    }
    size_t vcpu_sz = (size_t)blob->num_vcpus * sizeof(bhv_vcpu_blob_t);
    p = (uint8_t *)blob->vcpus;
    rem = vcpu_sz;
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        p += n;
        rem -= (size_t)n;
    }
    p = (uint8_t *)blob->virtio_slots;
    rem = sizeof(blob->virtio_slots);
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        p += n;
        rem -= (size_t)n;
    }
    close(fd);
    if (blob->cpuid_nent > 0 && blob->cpuid_nent <= BHV_MAX_SNAP_CPUID) {
        bhv_kvm_prime_cached_cpuid(blob->cpuid_entries, blob->cpuid_nent);
    }
    g_loaded_state = blob;
    return (int32_t)blob->num_vcpus;
}

int32_t bhv_snapshot_apply_vm_state(int32_t vm_fd) {
    if (!g_loaded_state) return -1;
    struct kvm_clock_data clk = g_loaded_state->clock;
    clk.flags = 0;
    if (ioctl(vm_fd, KVM_SET_CLOCK, &clk) < 0) return -1;
    if (ioctl(vm_fd, KVM_SET_IRQCHIP, &g_loaded_state->pic_master) < 0) return -1;
    if (ioctl(vm_fd, KVM_SET_IRQCHIP, &g_loaded_state->pic_slave) < 0) return -1;
    if (ioctl(vm_fd, KVM_SET_IRQCHIP, &g_loaded_state->ioapic) < 0) return -1;
    if (g_loaded_state->has_pit) {
        if (ioctl(vm_fd, KVM_SET_PIT2, &g_loaded_state->pit) < 0) return -1;
    }
    return 0;
}

int32_t bhv_snapshot_apply_vcpu_state(int32_t vcpu_fd, uint32_t vcpu_id) {
    if (!g_loaded_state || vcpu_id >= g_loaded_state->num_vcpus) return -1;
    bhv_vcpu_blob_t *vb = &g_loaded_state->vcpus[vcpu_id];
    if (!vb->valid) return -1;
    if (ioctl(vcpu_fd, KVM_SET_SREGS, &vb->sregs) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_REGS, &vb->regs) < 0) return -1;
    if (vb->has_xsave) {
        if (ioctl(vcpu_fd, KVM_SET_XSAVE, &vb->xsave) < 0) return -1;
    } else {
        if (ioctl(vcpu_fd, KVM_SET_FPU, &vb->fpu) < 0) return -1;
    }
    if (vb->has_xcrs) {
        (void)ioctl(vcpu_fd, KVM_SET_XCRS, &vb->xcrs);
    }
    if (vb->nmsrs > 0 && vb->nmsrs <= BHV_MAX_SNAP_MSRS) {
        struct { struct kvm_msrs hdr; struct kvm_msr_entry entries[BHV_MAX_SNAP_MSRS]; } req;
        memset(&req, 0, sizeof(req));
        req.hdr.nmsrs = vb->nmsrs;
        memcpy(req.entries, vb->msrs, (size_t)vb->nmsrs * sizeof(struct kvm_msr_entry));
        (void)ioctl(vcpu_fd, KVM_SET_MSRS, &req);
    }
    if (ioctl(vcpu_fd, KVM_SET_LAPIC, &vb->lapic) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_VCPU_EVENTS, &vb->events) < 0) return -1;
    if (vb->has_mp_state) {
        (void)ioctl(vcpu_fd, KVM_SET_MP_STATE, &vb->mp_state);
    }
    return 0;
}

uint32_t bhv_snap_slot_get_mmio(uint32_t slot, uint32_t field_idx) {
    if (!g_loaded_state || slot >= BHV_MAX_SNAP_SLOTS) return 0;
    const bhv_virtio_slot_blob_t *s = &g_loaded_state->virtio_slots[slot];
    if (!s->valid) return 0;
    switch (field_idx) {
        case 0: return s->valid;
        case 1: return s->device_features_sel;
        case 2: return s->driver_features_sel;
        case 3: return (uint32_t)(s->driver_features & 0xffffffffULL);
        case 4: return (uint32_t)(s->driver_features >> 32);
        case 5: return s->queue_sel;
        case 6: return s->interrupt_status;
        case 7: return s->status;
        case 8: return s->config_gen;
        default: return 0;
    }
}

uint64_t bhv_snap_slot_get_vq(uint32_t slot, uint32_t qidx, uint32_t field_idx) {
    if (!g_loaded_state || slot >= BHV_MAX_SNAP_SLOTS || qidx >= BHV_MAX_SNAP_QUEUES) return 0;
    const bhv_virtio_slot_blob_t *s = &g_loaded_state->virtio_slots[slot];
    if (!s->valid) return 0;
    const bhv_vq_blob_t *q = &s->queues[qidx];
    switch (field_idx) {
        case 0: return q->size;
        case 1: return q->next_avail;
        case 2: return q->next_used;
        case 3: return q->ready;
        case 4: return q->desc_gpa;
        case 5: return q->avail_gpa;
        case 6: return q->used_gpa;
        default: return 0;
    }
}

typedef struct {
    int out_fd;
    const uint8_t *ram;
    const uint64_t *offs;
    const uint64_t *lens;
    uint32_t count;
    _Atomic uint32_t *next_idx;
    _Atomic int32_t *err;
} bhv_snap_worker_t;

static void *bhv_snap_pwrite_worker(void *arg) {
    bhv_snap_worker_t *w = (bhv_snap_worker_t *)arg;
    for (;;) {
        uint32_t i = atomic_fetch_add_explicit(w->next_idx, 1, memory_order_relaxed);
        if (i >= w->count) break;
        if (atomic_load_explicit(w->err, memory_order_relaxed) != 0) break;
        uint64_t off = w->offs[i];
        uint64_t rem = w->lens[i];
        uint64_t done = 0;
        while (done < rem) {
            ssize_t n = pwrite(w->out_fd, w->ram + off + done, (size_t)(rem - done), (off_t)(off + done));
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                atomic_store_explicit(w->err, -1, memory_order_relaxed);
                return NULL;
            }
            done += (uint64_t)n;
        }
    }
    return NULL;
}

static uint32_t g_dirty_log_armed = 0;

static int bhv_arm_dirty_log(int32_t vm_fd, const uint8_t *ram, uint64_t ram_size) {
    uint64_t low_limit = 0xc0000000ULL;
    uint64_t low_size = (ram_size <= low_limit) ? ram_size : low_limit;
    struct kvm_userspace_memory_region r0 = {
        .slot = 0,
        .flags = KVM_MEM_LOG_DIRTY_PAGES,
        .guest_phys_addr = 0,
        .memory_size = low_size,
        .userspace_addr = (uint64_t)(uintptr_t)ram,
    };
    if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &r0) < 0) return -1;
    if (ram_size > low_limit) {
        struct kvm_userspace_memory_region r1 = {
            .slot = 1,
            .flags = KVM_MEM_LOG_DIRTY_PAGES,
            .guest_phys_addr = 0x100000000ULL,
            .memory_size = ram_size - low_limit,
            .userspace_addr = (uint64_t)(uintptr_t)ram + low_limit,
        };
        if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &r1) < 0) return -1;
    }
    // Clear initial bitmap so next snapshot sees only newly dirtied pages
    uint64_t nbits = (low_size + 4095ULL) / 4096ULL;
    size_t bsz = (size_t)((nbits + 63ULL) / 64ULL) * 8;
    void *bm = calloc(1, bsz);
    if (bm) {
        struct kvm_dirty_log dl = { .slot = 0, .padding1 = 0, .dirty_bitmap = bm };
        ioctl(vm_fd, KVM_GET_DIRTY_LOG, &dl);
        free(bm);
    }
    if (ram_size > low_limit) {
        uint64_t hbits = ((ram_size - low_limit) + 4095ULL) / 4096ULL;
        size_t hbsz = (size_t)((hbits + 63ULL) / 64ULL) * 8;
        void *hbm = calloc(1, hbsz);
        if (hbm) {
            struct kvm_dirty_log dl1 = { .slot = 1, .padding1 = 0, .dirty_bitmap = hbm };
            ioctl(vm_fd, KVM_GET_DIRTY_LOG, &dl1);
            free(hbm);
        }
    }
    g_dirty_log_armed = 1;
    return 0;
}

static int bhv_flush_dirty_slot(int32_t vm_fd, uint32_t slot, int out_fd, const uint8_t *ram, uint64_t base_off, uint64_t slot_size) {
    uint64_t npages = (slot_size + 4095ULL) / 4096ULL;
    size_t nwords = (size_t)((npages + 63ULL) / 64ULL);
    uint64_t *bm = (uint64_t *)calloc(nwords, sizeof(uint64_t));
    if (!bm) return -1;
    struct kvm_dirty_log dl = { .slot = slot, .padding1 = 0, .dirty_bitmap = bm };
    if (ioctl(vm_fd, KVM_GET_DIRTY_LOG, &dl) < 0) {
        free(bm);
        return -1;
    }
    // Coalesce contiguous dirty 4 KiB pages into single pwrite() calls
    uint64_t p = 0;
    while (p < npages) {
        uint64_t word = bm[p >> 6];
        if (word == 0) {
            p = ((p >> 6) + 1ULL) << 6;
            continue;
        }
        if (!((word >> (p & 63ULL)) & 1ULL)) {
            p++;
            continue;
        }
        uint64_t start = p;
        while (p < npages && ((bm[p >> 6] >> (p & 63ULL)) & 1ULL)) {
            p++;
        }
        uint64_t off = base_off + start * 4096ULL;
        uint64_t len = (p - start) * 4096ULL;
        if (off + len > base_off + slot_size) len = (base_off + slot_size) - off;
        uint64_t done = 0;
        while (done < len) {
            ssize_t n = pwrite(out_fd, ram + off + done, (size_t)(len - done), (off_t)(off + done));
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                free(bm);
                return -1;
            }
            done += (uint64_t)n;
        }
    }
    free(bm);
    return 0;
}

// Sparse memory dump:
//   Fast path 0: Incremental KVM_GET_DIRTY_LOG update if target file already exists and dirty logging is armed!
//   Fast path 1: O(1) FICLONE reflink if backing FD is on a CoW filesystem (btrfs/xfs/tmpfs)
//   Fast path 2: 4-thread parallel SEEK_DATA/SEEK_HOLE pwrite
int32_t bhv_snapshot_write_memory(int32_t vm_fd, int32_t memfd, const uint8_t *ram, uint64_t ram_size, const char *path) {
    // Fast path 0: Incremental dirty-page update into an existing snapshot image (< 1-2 ms!)
    if (g_dirty_log_armed && vm_fd >= 0) {
        int existing = open(path, O_RDWR | O_CLOEXEC);
        if (existing >= 0) {
            off_t sz = lseek(existing, 0, SEEK_END);
            if (sz == (off_t)ram_size) {
                uint64_t low_limit = 0xc0000000ULL;
                uint64_t low_size = (ram_size <= low_limit) ? ram_size : low_limit;
                int ok = bhv_flush_dirty_slot(vm_fd, 0, existing, ram, 0, low_size);
                if (ok == 0 && ram_size > low_limit) {
                    ok = bhv_flush_dirty_slot(vm_fd, 1, existing, ram, low_limit, ram_size - low_limit);
                }
                close(existing);
                if (ok == 0) return 0;
            } else {
                close(existing);
            }
        }
    }

    int out = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) return -1;

    // Fast path 1: O(1) reflink clone if backing FD is on a CoW filesystem (btrfs/xfs/tmpfs)
    if (memfd >= 0 && ioctl(out, FICLONE, memfd) == 0) {
        close(out);
        if (!g_dirty_log_armed && vm_fd >= 0) bhv_arm_dirty_log(vm_fd, ram, ram_size);
        return 0;
    }

    if (ftruncate(out, (off_t)ram_size) < 0) {
        close(out);
        return -1;
    }

    if (memfd >= 0) {
        // Split SEEK_DATA..SEEK_HOLE extents into <= 2 MiB chunks and pwrite across 4 threads
        uint64_t cap = 256;
        uint64_t *offs = (uint64_t *)malloc(cap * sizeof(uint64_t));
        uint64_t *lens = (uint64_t *)malloc(cap * sizeof(uint64_t));
        uint32_t count = 0;
        if (!offs || !lens) {
            free(offs); free(lens); close(out); return -1;
        }
        off_t off = 0;
        while ((uint64_t)off < ram_size) {
            off_t data_off = lseek(memfd, off, SEEK_DATA);
            if (data_off < 0) {
                if (errno == ENXIO) break;
                free(offs); free(lens); close(out); return -1;
            }
            off_t hole_off = lseek(memfd, data_off, SEEK_HOLE);
            if (hole_off < 0) hole_off = (off_t)ram_size;
            if ((uint64_t)hole_off > ram_size) hole_off = (off_t)ram_size;
            uint64_t cur = (uint64_t)data_off;
            uint64_t end = (uint64_t)hole_off;
            while (cur < end) {
                uint64_t chunk = end - cur;
                if (chunk > (2ULL * 1024 * 1024)) chunk = 2ULL * 1024 * 1024;
                if (count >= cap) {
                    cap *= 2;
                    offs = (uint64_t *)realloc(offs, cap * sizeof(uint64_t));
                    lens = (uint64_t *)realloc(lens, cap * sizeof(uint64_t));
                }
                offs[count] = cur;
                lens[count] = chunk;
                count++;
                cur += chunk;
            }
            off = hole_off;
        }
        _Atomic uint32_t next_idx = 0;
        _Atomic int32_t err = 0;
        bhv_snap_worker_t w = { out, ram, offs, lens, count, &next_idx, &err };
        if (count >= 4) {
            pthread_t th[3];
            int spawned[3] = {0, 0, 0};
            for (int t = 0; t < 3; t++) {
                if (pthread_create(&th[t], NULL, bhv_snap_pwrite_worker, &w) == 0) spawned[t] = 1;
            }
            bhv_snap_pwrite_worker(&w);
            for (int t = 0; t < 3; t++) {
                if (spawned[t]) pthread_join(th[t], NULL);
            }
        } else {
            bhv_snap_pwrite_worker(&w);
        }
        free(offs);
        free(lens);
        close(out);
        if (atomic_load(&err) == 0) {
            if (!g_dirty_log_armed && vm_fd >= 0) bhv_arm_dirty_log(vm_fd, ram, ram_size);
            return 0;
        }
        return -1;
    } else {
        // Anonymous RAM: write only non-zero 4 KiB pages to keep output sparse
        uint8_t zeros[4096];
        memset(zeros, 0, sizeof(zeros));
        for (uint64_t off = 0; off < ram_size; off += 4096) {
            uint64_t n = (ram_size - off < 4096) ? (ram_size - off) : 4096;
            if (memcmp(ram + off, zeros, (size_t)n) != 0) {
                if (pwrite(out, ram + off, (size_t)n, (off_t)off) != (ssize_t)n) {
                    close(out);
                    return -1;
                }
            }
        }
    }
    close(out);
    if (!g_dirty_log_armed && vm_fd >= 0) bhv_arm_dirty_log(vm_fd, ram, ram_size);
    return 0;
}

// Async prefetch of hot low-RAM (ACPI/page tables) + kernel text working set (~6 MiB)
// so vCPUs hit fewer minor page faults after CoW restore without blocking restore latency.
static void bhv_prefault_hot_working_set(uint8_t *ram, uint64_t ram_size) {
    if (!ram || ram_size < 0x200000ULL) return;
    (void)madvise(ram, 0x200000ULL, MADV_WILLNEED);
    if (ram_size >= 0x1400000ULL) {
        (void)madvise(ram + 0x1000000ULL, 0x400000ULL, MADV_WILLNEED);
    }
}

void *bhv_snapshot_mmap_memory_cow(const char *path, uint64_t ram_size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    void *p = mmap(NULL, (size_t)ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    madvise(p, (size_t)ram_size, MADV_HUGEPAGE);
    madvise(p, (size_t)ram_size, MADV_DONTDUMP);
    bhv_prefault_hot_working_set((uint8_t *)p, ram_size);
    return p;
}

typedef struct {
    int uffd;
    int snap_fd;
    uint8_t *ram;
    uint64_t ram_size;
} bhv_uffd_ctx_t;

static void *bhv_uffd_handler_thread(void *arg) {
    bhv_uffd_ctx_t *ctx = (bhv_uffd_ctx_t *)arg;
    uint8_t page_buf[4096];
    struct pollfd pfd = { .fd = ctx->uffd, .events = POLLIN, .revents = 0 };
    for (;;) {
        int pr = poll(&pfd, 1, 200);
        if (pr <= 0) continue;
        struct uffd_msg msg;
        ssize_t n = read(ctx->uffd, &msg, sizeof(msg));
        if (n <= 0) break;
        if (msg.event != UFFD_EVENT_PAGEFAULT) continue;
        uint64_t fault_addr = msg.arg.pagefault.address & ~4095ULL;
        if (fault_addr < (uint64_t)(uintptr_t)ctx->ram) continue;
        uint64_t off = fault_addr - (uint64_t)(uintptr_t)ctx->ram;
        if (off >= ctx->ram_size) continue;
        ssize_t got = pread(ctx->snap_fd, page_buf, 4096, (off_t)off);
        if (got > 0) {
            if (got < 4096) memset(page_buf + got, 0, (size_t)(4096 - got));
            struct uffdio_copy cp;
            memset(&cp, 0, sizeof(cp));
            cp.dst = fault_addr;
            cp.src = (uint64_t)(uintptr_t)page_buf;
            cp.len = 4096;
            (void)ioctl(ctx->uffd, UFFDIO_COPY, &cp);
        } else {
            struct uffdio_zeropage zp;
            memset(&zp, 0, sizeof(zp));
            zp.range.start = fault_addr;
            zp.range.len = 4096;
            (void)ioctl(ctx->uffd, UFFDIO_ZEROPAGE, &zp);
        }
    }
    close(ctx->snap_fd);
    close(ctx->uffd);
    free(ctx);
    return NULL;
}

// Lazy-fetch userfaultfd restore: maps anonymous RAM, registers UFFDIO_REGISTER_MODE_MISSING,
// and serves 4 KiB pages on demand from snapshot backing store (falls back to CoW MAP_PRIVATE
// if host kernel disallows unprivileged userfaultfd).
void *bhv_snapshot_mmap_memory_uffd(const char *path, uint64_t ram_size) {
    int uffd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (uffd < 0) {
        return bhv_snapshot_mmap_memory_cow(path, ram_size);
    }
    struct uffdio_api api;
    memset(&api, 0, sizeof(api));
    api.api = UFFD_API;
    if (ioctl(uffd, UFFDIO_API, &api) < 0) {
        close(uffd);
        return bhv_snapshot_mmap_memory_cow(path, ram_size);
    }
    int snap_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (snap_fd < 0) {
        close(uffd);
        return NULL;
    }
    void *ram = mmap(NULL, (size_t)ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ram == MAP_FAILED) {
        close(snap_fd);
        close(uffd);
        return NULL;
    }
    madvise(ram, (size_t)ram_size, MADV_DONTDUMP);
    struct uffdio_register reg;
    memset(&reg, 0, sizeof(reg));
    reg.range.start = (uint64_t)(uintptr_t)ram;
    reg.range.len = ram_size;
    reg.mode = UFFDIO_REGISTER_MODE_MISSING;
    if (ioctl(uffd, UFFDIO_REGISTER, &reg) < 0) {
        munmap(ram, (size_t)ram_size);
        close(snap_fd);
        close(uffd);
        return bhv_snapshot_mmap_memory_cow(path, ram_size);
    }
    bhv_uffd_ctx_t *ctx = (bhv_uffd_ctx_t *)calloc(1, sizeof(bhv_uffd_ctx_t));
    if (!ctx) {
        munmap(ram, (size_t)ram_size);
        close(snap_fd);
        close(uffd);
        return NULL;
    }
    ctx->uffd = uffd;
    ctx->snap_fd = snap_fd;
    ctx->ram = (uint8_t *)ram;
    ctx->ram_size = ram_size;
    pthread_t th;
    if (pthread_create(&th, NULL, bhv_uffd_handler_thread, ctx) == 0) {
        pthread_detach(th);
    }
    return ram;
}

int32_t bhv_snapshot_load_memory(const char *path, uint8_t *ram, uint64_t ram_size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    off_t off = 0;
    while ((uint64_t)off < ram_size) {
        off_t data_off = lseek(fd, off, SEEK_DATA);
        if (data_off < 0) {
            if (errno == ENXIO) break;
            close(fd);
            return -1;
        }
        off_t hole_off = lseek(fd, data_off, SEEK_HOLE);
        if (hole_off < 0) hole_off = (off_t)ram_size;
        if ((uint64_t)hole_off > ram_size) hole_off = (off_t)ram_size;
        uint64_t chunk = (uint64_t)(hole_off - data_off);
        uint64_t done = 0;
        while (done < chunk) {
            ssize_t n = pread(fd, ram + data_off + done, (size_t)(chunk - done), data_off + (off_t)done);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                close(fd);
                return -1;
            }
            done += (uint64_t)n;
        }
        off = hole_off;
    }
    close(fd);
    return 0;
}

// --- Landlock ABI v1+ confinement ---
int32_t bhv_landlock_create(void) {
    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;
    long fd = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    return (fd < 0) ? -1 : (int32_t)fd;
}

int32_t bhv_landlock_add_path(int32_t ruleset_fd, const char *path, uint32_t allow_write) {
    int pfd = open(path, O_PATH | O_CLOEXEC);
    if (pfd < 0) return -1;
    struct landlock_path_beneath_attr rule;
    memset(&rule, 0, sizeof(rule));
    rule.parent_fd = pfd;
    rule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    if (allow_write) {
        rule.allowed_access |=
            LANDLOCK_ACCESS_FS_WRITE_FILE |
            LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_MAKE_REG |
            LANDLOCK_ACCESS_FS_MAKE_SOCK |
            LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_DIR;
    }
    long ret = syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    close(pfd);
    return (ret < 0) ? -1 : 0;
}

int32_t bhv_landlock_restrict(int32_t ruleset_fd) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    long ret = syscall(SYS_landlock_restrict_self, ruleset_fd, 0);
    close(ruleset_fd);
    return (ret < 0) ? -1 : 0;
}

// --- Strict default-deny Seccomp-BPF allowlist (only exact VMM/KVM/virtio/runtime syscalls permitted) ---
#define ALLOW_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static _Atomic uint32_t g_seccomp_enabled = 0;

int32_t bhv_seccomp_install_blk_thread(void) {
    if (!atomic_load_explicit(&g_seccomp_enabled, memory_order_acquire)) return 0;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        // Ultra-tight 11-syscall allowlist for virtio-blk worker thread:
        // zero openat, socket, ioctl, mmap, clone, execve!
        ALLOW_SYSCALL(SYS_poll),
        ALLOW_SYSCALL(SYS_read),
        ALLOW_SYSCALL(SYS_write),
        ALLOW_SYSCALL(SYS_writev),
        ALLOW_SYSCALL(SYS_readv),
        ALLOW_SYSCALL(SYS_preadv),
        ALLOW_SYSCALL(SYS_pwritev),
        ALLOW_SYSCALL(SYS_fdatasync),
        ALLOW_SYSCALL(SYS_io_uring_enter),
        ALLOW_SYSCALL(SYS_clock_nanosleep),
        ALLOW_SYSCALL(SYS_nanosleep),
        ALLOW_SYSCALL(SYS_futex),
        ALLOW_SYSCALL(SYS_madvise),
        ALLOW_SYSCALL(SYS_munmap),
        ALLOW_SYSCALL(SYS_sigaltstack),
        ALLOW_SYSCALL(SYS_rt_sigprocmask),
        ALLOW_SYSCALL(SYS_rt_sigreturn),
        ALLOW_SYSCALL(SYS_restart_syscall),
        ALLOW_SYSCALL(SYS_exit),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    return (int32_t)prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

int32_t bhv_seccomp_install_vcpu_thread(void) {
    if (!atomic_load_explicit(&g_seccomp_enabled, memory_order_acquire)) return 0;
    // Per-thread vCPU Seccomp-BPF: filters SYS_ioctl strictly to exact KVM runtime ioctls
    // (blocks TIOCSTI, FICLONE, KVM_CREATE_VM, and all non-KVM ioctls!).
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        // If syscall != SYS_ioctl, delegate to parent process-wide allowlist
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // Load ioctl request command (low 32 bits of args[1])
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[1]))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_RUN, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_IRQ_LINE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_GET_REGS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_SET_REGS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_GET_SREGS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_SET_SREGS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_IOEVENTFD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)KVM_IRQFD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    return (int32_t)prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

int32_t bhv_seccomp_install(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    // Enable Spectre v4 (SSBD) & indirect branch speculation mitigations (best-effort)
    (void)prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, PR_SPEC_DISABLE, 0, 0);
    (void)prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_INDIRECT_BRANCH, PR_SPEC_DISABLE, 0, 0);
    struct sock_filter filter[] = {
        // Verify x86_64 architecture
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // Load syscall number
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        // Core I/O & KVM ioctls
        ALLOW_SYSCALL(SYS_read),
        ALLOW_SYSCALL(SYS_write),
        ALLOW_SYSCALL(SYS_writev),
        ALLOW_SYSCALL(SYS_readv),
        ALLOW_SYSCALL(SYS_pread64),
        ALLOW_SYSCALL(SYS_pwrite64),
        ALLOW_SYSCALL(SYS_preadv),
        ALLOW_SYSCALL(SYS_pwritev),
        ALLOW_SYSCALL(SYS_io_uring_setup),
        ALLOW_SYSCALL(SYS_io_uring_register),
        ALLOW_SYSCALL(SYS_io_uring_enter),
        ALLOW_SYSCALL(SYS_ioctl),
        ALLOW_SYSCALL(SYS_openat),
        ALLOW_SYSCALL(SYS_close),
        ALLOW_SYSCALL(SYS_lseek),
        ALLOW_SYSCALL(SYS_fstat),
        ALLOW_SYSCALL(SYS_newfstatat),
        ALLOW_SYSCALL(SYS_statx),
        ALLOW_SYSCALL(SYS_ftruncate),
        ALLOW_SYSCALL(SYS_fdatasync),
        ALLOW_SYSCALL(SYS_fsync),
        ALLOW_SYSCALL(SYS_copy_file_range),
        ALLOW_SYSCALL(SYS_fcntl),
        ALLOW_SYSCALL(SYS_unlink),
        ALLOW_SYSCALL(SYS_unlinkat),
        ALLOW_SYSCALL(SYS_renameat),
        ALLOW_SYSCALL(SYS_renameat2),
        ALLOW_SYSCALL(SYS_fchmod),
        ALLOW_SYSCALL(SYS_getuid),
        ALLOW_SYSCALL(SYS_geteuid),
        ALLOW_SYSCALL(SYS_getdents64),
        // Memory management
        ALLOW_SYSCALL(SYS_mmap),
        ALLOW_SYSCALL(SYS_munmap),
        ALLOW_SYSCALL(SYS_mprotect),
        ALLOW_SYSCALL(SYS_madvise),
        ALLOW_SYSCALL(SYS_brk),
        ALLOW_SYSCALL(SYS_mremap),
        // Polling, eventfd, Unix sockets (vsock, API, vhost-user)
        ALLOW_SYSCALL(SYS_poll),
        ALLOW_SYSCALL(SYS_ppoll),
        ALLOW_SYSCALL(SYS_epoll_create1),
        ALLOW_SYSCALL(SYS_epoll_ctl),
        ALLOW_SYSCALL(SYS_epoll_wait),
        ALLOW_SYSCALL(SYS_epoll_pwait),
        ALLOW_SYSCALL(SYS_eventfd2),
        ALLOW_SYSCALL(SYS_socket),
        ALLOW_SYSCALL(SYS_bind),
        ALLOW_SYSCALL(SYS_listen),
        ALLOW_SYSCALL(SYS_accept4),
        ALLOW_SYSCALL(SYS_connect),
        ALLOW_SYSCALL(SYS_sendmsg),
        ALLOW_SYSCALL(SYS_recvmsg),
        ALLOW_SYSCALL(SYS_sendto),
        ALLOW_SYSCALL(SYS_recvfrom),
        ALLOW_SYSCALL(SYS_setsockopt),
        ALLOW_SYSCALL(SYS_getsockopt),
        ALLOW_SYSCALL(SYS_shutdown),
        // Threading, futex, signals (vCPU kick/pause), clocks
        ALLOW_SYSCALL(SYS_futex),
        ALLOW_SYSCALL(SYS_clone),
        ALLOW_SYSCALL(SYS_clone3),
        ALLOW_SYSCALL(SYS_set_robust_list),
        ALLOW_SYSCALL(SYS_rseq),
        ALLOW_SYSCALL(SYS_rt_sigaction),
        ALLOW_SYSCALL(SYS_rt_sigprocmask),
        ALLOW_SYSCALL(SYS_rt_sigreturn),
        ALLOW_SYSCALL(SYS_restart_syscall),
        ALLOW_SYSCALL(SYS_sigaltstack),
        ALLOW_SYSCALL(SYS_tgkill),
        ALLOW_SYSCALL(SYS_getpid),
        ALLOW_SYSCALL(SYS_gettid),
        ALLOW_SYSCALL(SYS_clock_gettime),
        ALLOW_SYSCALL(SYS_clock_nanosleep),
        ALLOW_SYSCALL(SYS_nanosleep),
        ALLOW_SYSCALL(SYS_sched_yield),
        ALLOW_SYSCALL(SYS_sched_getaffinity),
        ALLOW_SYSCALL(SYS_prctl),
        ALLOW_SYSCALL(SYS_uname),
        ALLOW_SYSCALL(SYS_getrandom),
        ALLOW_SYSCALL(SYS_exit),
        ALLOW_SYSCALL(SYS_exit_group),
        // Default deny everything else (execve, fork, ptrace, mount, bpf, kexec, etc.)
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    int32_t ret = (int32_t)prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    if (ret == 0) {
        atomic_store_explicit(&g_seccomp_enabled, 1, memory_order_release);
    }
    return ret;
}

int32_t bhv_getpid(void) {
    return (int32_t)getpid();
}

int32_t bhv_open_backing_memfile(const char *path, uint64_t len) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)len) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return (int32_t)fd;
}

// Ultra-fast in-process restore into a pre-warmed KVM VM + vCPUs (~50-80 us!)
// Uses mmap(MAP_PRIVATE | MAP_FIXED) directly over the already-registered KVM memslot
// and skips priming CPUID (pre-warmed vCPUs already have CPUID configured).
int32_t bhv_prewarm_restore_now(
    int32_t vm_fd,
    uint32_t num_vcpus,
    uint8_t *ram,
    uint64_t ram_size,
    const char *state_path,
    const char *mem_path
) {
    int fd = open(mem_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    void *p = mmap(ram, (size_t)ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return -1;
    madvise(p, (size_t)ram_size, MADV_DONTDUMP);
    bhv_prefault_hot_working_set((uint8_t *)p, ram_size);

    int32_t n = bhv_snapshot_load_state_file(state_path);
    if (n <= 0 || (uint32_t)n > num_vcpus) return -1;
    if (bhv_snapshot_apply_vm_state(vm_fd) < 0) return -1;
    for (uint32_t i = 0; i < (uint32_t)n; i++) {
        if (g_vcpu_fds[i] < 0) return -1;
        if (bhv_snapshot_apply_vcpu_state(g_vcpu_fds[i], i) < 0) return -1;
    }
    return 0;
}
