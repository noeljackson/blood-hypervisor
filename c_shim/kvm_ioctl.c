#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

int32_t bhv_open_ro(const char *path) {
    return (int32_t)open(path, O_RDONLY | O_CLOEXEC);
}

int64_t bhv_pread_buf(int32_t fd, uint8_t *dst, uint64_t len, uint64_t file_off) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, dst + done, (size_t)(len - done), (off_t)(file_off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int32_t bhv_open_rw(const char *path) {
    return (int32_t)open(path, O_RDWR | O_CLOEXEC);
}

int32_t bhv_close(int32_t fd) {
    return (int32_t)close(fd);
}

int32_t bhv_ioctl_val(int32_t fd, uint64_t req, uint64_t arg) {
    return (int32_t)ioctl(fd, (unsigned long)req, (unsigned long)arg);
}

int32_t bhv_ioctl_ptr(int32_t fd, uint64_t req, void *arg) {
    return (int32_t)ioctl(fd, (unsigned long)req, arg);
}

void *bhv_mmap_anon(uint64_t len) {
    void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    // Enable 2 MiB Transparent Huge Pages and exclude guest RAM from host core dumps
    madvise(p, (size_t)len, MADV_HUGEPAGE);
    madvise(p, (size_t)len, MADV_DONTDUMP);
    return p;
}

void *bhv_mmap_fd(int32_t fd, uint64_t len) {
    void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return NULL;
    madvise(p, (size_t)len, MADV_HUGEPAGE);
    madvise(p, (size_t)len, MADV_DONTDUMP);
    return p;
}

int32_t bhv_munmap(void *addr, uint64_t len) {
    return (int32_t)munmap(addr, (size_t)len);
}

// Reclaim guest RAM pages back to the host OS (virtio-balloon inflate / free-page reporting).
// Rejects PCI/MMIO hole GPAs and uint64 wraparound; requires page-aligned len.
int32_t bhv_madvise_dontneed_guest(uint8_t *ram, uint64_t mem_size, uint64_t gpa, uint64_t len) {
    if (!ram || len == 0 || (len & 4095ULL) != 0 || (gpa & 4095ULL) != 0) return -1;
    if (len > mem_size || gpa > UINT64_MAX - len) return -1;
    if (gpa >= 0xc0000000ULL && gpa < 0x100000000ULL) return -1;
    if (gpa < 0xc0000000ULL && gpa + len > 0xc0000000ULL) return -1;
    uint64_t off = (gpa >= 0x100000000ULL) ? (gpa - 0x40000000ULL) : gpa;
    if (off > mem_size || len > mem_size - off) return -1;
    return (int32_t)madvise(ram + off, (size_t)len, MADV_DONTNEED);
}

int32_t bhv_kvm_init_vm_x86(int32_t vm_fd) {
    // 64-bit PVH/long-mode Linux 7.4 uses kvm-clock + LAPIC/IOAPIC (no legacy 8254 PIT or real-mode TSS).
    // Skipping TSS/IDENTITY_MAP/PIT2 saves ~130us on every cold boot/restore and avoids SRCU tail spikes!
    if (ioctl(vm_fd, KVM_CREATE_IRQCHIP) < 0) {
        return -1;
    }
    return 0;
}

static struct kvm_cpuid2 *g_cached_cpuid = NULL;

uint32_t bhv_kvm_copy_cached_cpuid(struct kvm_cpuid_entry2 *dst, uint32_t max_entries) {
    if (!g_cached_cpuid) return 0;
    uint32_t n = g_cached_cpuid->nent;
    if (n > max_entries) n = max_entries;
    memcpy(dst, g_cached_cpuid->entries, (size_t)n * sizeof(struct kvm_cpuid_entry2));
    return n;
}

void bhv_kvm_prime_cached_cpuid(const struct kvm_cpuid_entry2 *src, uint32_t nent) {
    if (nent == 0 || nent > 256) return;
    size_t sz = sizeof(struct kvm_cpuid2) + 256 * sizeof(struct kvm_cpuid_entry2);
    struct kvm_cpuid2 *tmp = (struct kvm_cpuid2 *)calloc(1, sz);
    if (!tmp) return;
    tmp->nent = nent;
    memcpy(tmp->entries, src, (size_t)nent * sizeof(struct kvm_cpuid_entry2));
    if (g_cached_cpuid) free(g_cached_cpuid);
    g_cached_cpuid = tmp;
}

int32_t bhv_kvm_setup_cpuid(int32_t kvm_fd, int32_t vcpu_fd, uint32_t vcpu_id, uint32_t num_vcpus) {
    const uint32_t max_entries = 256;
    size_t sz = sizeof(struct kvm_cpuid2) + max_entries * sizeof(struct kvm_cpuid_entry2);
    if (!g_cached_cpuid) {
        struct kvm_cpuid2 *tmp = (struct kvm_cpuid2 *)calloc(1, sz);
        if (!tmp) {
            errno = ENOMEM;
            return -1;
        }
        tmp->nent = max_entries;
        if (ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, tmp) < 0) {
            int saved = errno;
            free(tmp);
            errno = saved;
            return -1;
        }
        g_cached_cpuid = tmp;
    }
    struct kvm_cpuid2 *cpuid = (struct kvm_cpuid2 *)malloc(sz);
    if (!cpuid) {
        errno = ENOMEM;
        return -1;
    }
    memcpy(cpuid, g_cached_cpuid, sizeof(struct kvm_cpuid2) + g_cached_cpuid->nent * sizeof(struct kvm_cpuid_entry2));
    for (uint32_t i = 0; i < cpuid->nent; i++) {
        struct kvm_cpuid_entry2 *e = &cpuid->entries[i];
        if (e->function == 0x1) {
            e->ebx = (e->ebx & 0x0000ffffU) | ((num_vcpus & 0xffU) << 16) | ((vcpu_id & 0xffU) << 24);
            e->ecx |= (1U << 31); // HYPERVISOR
        } else if (e->function == 0xb || e->function == 0x1f) {
            e->edx = vcpu_id;
        } else if (e->function == 0x8000001eU) {
            // AMD extended APIC ID
            e->eax = vcpu_id;
        }
    }
    int ret = ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid);
    int saved = errno;
    free(cpuid);
    errno = saved;
    return (int32_t)ret;
}

int32_t bhv_kvm_irq_line(int32_t vm_fd, uint32_t irq, uint32_t level) {
    struct kvm_irq_level il;
    il.irq = irq;
    il.level = level;
    return (int32_t)ioctl(vm_fd, KVM_IRQ_LINE, &il);
}

static uint8_t g_stdout_buf[512];
static size_t g_stdout_len = 0;
static int g_serial_fd = 1;

int32_t bhv_serial_open_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    g_serial_fd = fd;
    return 0;
}

void bhv_flush_stdout(void) {
    if (g_stdout_len > 0) {
        ssize_t r = write(g_serial_fd, g_stdout_buf, g_stdout_len);
        (void)r;
        g_stdout_len = 0;
    }
}

int32_t bhv_write_stdout_byte(uint8_t b) {
    g_stdout_buf[g_stdout_len++] = b;
    if (b == '\n' || g_stdout_len >= sizeof(g_stdout_buf)) {
        bhv_flush_stdout();
    }
    return 0;
}

void bhv_memcpy_to_guest(uint8_t *dst, const uint8_t *src, uint64_t len) {
    if (len > 0) {
        memcpy(dst, src, (size_t)len);
    }
}

void bhv_memset_guest(uint8_t *dst, uint8_t val, uint64_t len) {
    if (len > 0) {
        memset(dst, (int)val, (size_t)len);
    }
}

int64_t bhv_pwrite_buf(int32_t fd, const uint8_t *src, uint64_t len, uint64_t file_off) {
    ssize_t n = pwrite(fd, src, (size_t)len, (off_t)file_off);
    return (n < 0) ? -1 : (int64_t)n;
}
