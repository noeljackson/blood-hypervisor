#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/kvm.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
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

#define BHV_MAX_SNAP_VCPUS 32
#define BHV_MAX_SNAP_SLOTS 16
#define BHV_MAX_SNAP_QUEUES 3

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
    struct kvm_lapic_state lapic;
    struct kvm_vcpu_events events;
    uint32_t valid;
} bhv_vcpu_blob_t;

typedef struct {
    uint32_t magic;
    uint32_t num_vcpus;
    struct kvm_clock_data clock;
    struct kvm_irqchip pic_master;
    struct kvm_irqchip pic_slave;
    struct kvm_irqchip ioapic;
    struct kvm_pit_state2 pit;
    bhv_vcpu_blob_t vcpus[BHV_MAX_SNAP_VCPUS];
    bhv_virtio_slot_blob_t virtio_slots[BHV_MAX_SNAP_SLOTS];
} bhv_vm_state_blob_t;

#define BHV_STATE_MAGIC 0x42485632U // "BHV2"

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
    if (ioctl(vm_fd, KVM_GET_PIT2, &blob->pit) < 0) goto fail;

    for (uint32_t i = 0; i < num_vcpus; i++) {
        int fd = g_vcpu_fds[i];
        if (fd < 0) goto fail;
        if (ioctl(fd, KVM_GET_REGS, &blob->vcpus[i].regs) < 0) goto fail;
        if (ioctl(fd, KVM_GET_SREGS, &blob->vcpus[i].sregs) < 0) goto fail;
        if (ioctl(fd, KVM_GET_FPU, &blob->vcpus[i].fpu) < 0) goto fail;
        if (ioctl(fd, KVM_GET_LAPIC, &blob->vcpus[i].lapic) < 0) goto fail;
        if (ioctl(fd, KVM_GET_VCPU_EVENTS, &blob->vcpus[i].events) < 0) goto fail;
        blob->vcpus[i].valid = 1;
    }
    memcpy(blob->virtio_slots, g_pending_slots, sizeof(g_pending_slots));

    int out = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) goto fail;
    const uint8_t *p = (const uint8_t *)blob;
    size_t rem = sizeof(bhv_vm_state_blob_t);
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
    close(out);
    free(blob);
    return 0;

fail:
    free(blob);
    return -1;
}

static bhv_vm_state_blob_t *g_loaded_state = NULL;

int32_t bhv_snapshot_load_state_file(const char *path) {
    if (g_loaded_state) {
        free(g_loaded_state);
        g_loaded_state = NULL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    bhv_vm_state_blob_t *blob = (bhv_vm_state_blob_t *)calloc(1, sizeof(bhv_vm_state_blob_t));
    if (!blob) {
        close(fd);
        return -1;
    }
    uint8_t *p = (uint8_t *)blob;
    size_t rem = sizeof(bhv_vm_state_blob_t);
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            free(blob);
            return -1;
        }
        p += n;
        rem -= (size_t)n;
    }
    close(fd);
    if (blob->magic != BHV_STATE_MAGIC) {
        free(blob);
        return -1;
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
    if (ioctl(vm_fd, KVM_SET_PIT2, &g_loaded_state->pit) < 0) return -1;
    return 0;
}

int32_t bhv_snapshot_apply_vcpu_state(int32_t vcpu_fd, uint32_t vcpu_id) {
    if (!g_loaded_state || vcpu_id >= g_loaded_state->num_vcpus) return -1;
    bhv_vcpu_blob_t *vb = &g_loaded_state->vcpus[vcpu_id];
    if (!vb->valid) return -1;
    if (ioctl(vcpu_fd, KVM_SET_SREGS, &vb->sregs) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_REGS, &vb->regs) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_FPU, &vb->fpu) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_LAPIC, &vb->lapic) < 0) return -1;
    if (ioctl(vcpu_fd, KVM_SET_VCPU_EVENTS, &vb->events) < 0) return -1;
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

// Sparse memory dump using SEEK_DATA/SEEK_HOLE on memfd (or non-zero 4KiB page scan)
int32_t bhv_snapshot_write_memory(int32_t memfd, const uint8_t *ram, uint64_t ram_size, const char *path) {
    int out = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) return -1;
    if (ftruncate(out, (off_t)ram_size) < 0) {
        close(out);
        return -1;
    }

    if (memfd >= 0) {
        off_t off = 0;
        while ((uint64_t)off < ram_size) {
            off_t data_off = lseek(memfd, off, SEEK_DATA);
            if (data_off < 0) {
                if (errno == ENXIO) break;
                close(out);
                return -1;
            }
            off_t hole_off = lseek(memfd, data_off, SEEK_HOLE);
            if (hole_off < 0) hole_off = (off_t)ram_size;
            if ((uint64_t)hole_off > ram_size) hole_off = (off_t)ram_size;
            uint64_t chunk = (uint64_t)(hole_off - data_off);
            uint64_t written = 0;
            while (written < chunk) {
                ssize_t n = pwrite(out, ram + data_off + written, (size_t)(chunk - written), data_off + (off_t)written);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    close(out);
                    return -1;
                }
                written += (uint64_t)n;
            }
            off = hole_off;
        }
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
    return 0;
}

void *bhv_snapshot_mmap_memory_cow(const char *path, uint64_t ram_size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    void *p = mmap(NULL, (size_t)ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    madvise(p, (size_t)ram_size, MADV_HUGEPAGE);
    return p;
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

// --- Seccomp-BPF confinement (blocks dangerous host-escape syscalls with EPERM) ---
#define DENY_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

int32_t bhv_seccomp_install(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    struct sock_filter filter[] = {
        // Verify x86_64 architecture
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // Load syscall number
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        DENY_SYSCALL(SYS_execve),
        DENY_SYSCALL(SYS_execveat),
        DENY_SYSCALL(SYS_fork),
        DENY_SYSCALL(SYS_vfork),
        DENY_SYSCALL(SYS_ptrace),
        DENY_SYSCALL(SYS_mount),
        DENY_SYSCALL(SYS_umount2),
        DENY_SYSCALL(SYS_chroot),
        DENY_SYSCALL(SYS_pivot_root),
        DENY_SYSCALL(SYS_kexec_load),
        DENY_SYSCALL(SYS_init_module),
        DENY_SYSCALL(SYS_finit_module),
        DENY_SYSCALL(SYS_delete_module),
        DENY_SYSCALL(SYS_reboot),
        DENY_SYSCALL(SYS_bpf),
        DENY_SYSCALL(SYS_userfaultfd),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    return (int32_t)prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

int32_t bhv_getpid(void) {
    return (int32_t)getpid();
}
