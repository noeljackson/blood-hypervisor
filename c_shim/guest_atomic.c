#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

static inline uint64_t gpa_to_off(uint64_t gpa) {
    return (gpa >= 0x100000000ULL) ? (gpa - 0x40000000ULL) : gpa;
}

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

uint16_t bhv_atomic_load_u16_acq_at(const uint8_t *base, uint64_t off) {
    return atomic_load_explicit((const _Atomic uint16_t *)(base + gpa_to_off(off)), memory_order_acquire);
}

void bhv_atomic_store_u16_rel_at(uint8_t *base, uint64_t off, uint16_t val) {
    atomic_store_explicit((_Atomic uint16_t *)(base + gpa_to_off(off)), val, memory_order_release);
}

uint32_t bhv_atomic_load_u32_acq_at(const uint8_t *base, uint64_t off) {
    return atomic_load_explicit((const _Atomic uint32_t *)(base + gpa_to_off(off)), memory_order_acquire);
}

void bhv_atomic_store_u32_rel_at(uint8_t *base, uint64_t off, uint32_t val) {
    atomic_store_explicit((_Atomic uint32_t *)(base + gpa_to_off(off)), val, memory_order_release);
}

uint64_t bhv_atomic_load_u64_acq_at(const uint8_t *base, uint64_t off) {
    return atomic_load_explicit((const _Atomic uint64_t *)(base + gpa_to_off(off)), memory_order_acquire);
}

void bhv_atomic_store_u64_rel_at(uint8_t *base, uint64_t off, uint64_t val) {
    atomic_store_explicit((_Atomic uint64_t *)(base + gpa_to_off(off)), val, memory_order_release);
}

void bhv_memcpy_from_guest_at(uint8_t *dst, const uint8_t *base, uint64_t off, uint64_t len) {
    if (len > 0) {
        memcpy(dst, base + gpa_to_off(off), (size_t)len);
    }
}

void bhv_memcpy_to_guest_at(uint8_t *base, uint64_t off, const uint8_t *src, uint64_t len) {
    if (len > 0) {
        memcpy(base + gpa_to_off(off), src, (size_t)len);
    }
}

uint8_t bhv_ptr_read_u8(const uint8_t *base, uint64_t off) {
    return base[gpa_to_off(off)];
}

void bhv_ptr_write_u8(uint8_t *base, uint64_t off, uint8_t val) {
    base[gpa_to_off(off)] = val;
}

uint16_t bhv_ptr_read_u16_le(const uint8_t *base, uint64_t off) {
    uint16_t v;
    memcpy(&v, base + gpa_to_off(off), sizeof(v));
    return v;
}

uint32_t bhv_ptr_read_u32_le(const uint8_t *base, uint64_t off) {
    uint32_t v;
    memcpy(&v, base + gpa_to_off(off), sizeof(v));
    return v;
}

uint64_t bhv_ptr_read_u64_le(const uint8_t *base, uint64_t off) {
    uint64_t v;
    memcpy(&v, base + gpa_to_off(off), sizeof(v));
    return v;
}

void bhv_ptr_write_u32_le(uint8_t *base, uint64_t off, uint32_t val) {
    memcpy(base + gpa_to_off(off), &val, sizeof(val));
}

void bhv_ptr_write_u64_le(uint8_t *base, uint64_t off, uint64_t val) {
    memcpy(base + gpa_to_off(off), &val, sizeof(val));
}

int32_t bhv_open_disk(const char *path, uint32_t readonly, uint32_t direct) {
    int flags = (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    if (direct) {
        int fd = open(path, flags | O_DIRECT);
        if (fd >= 0) return (int32_t)fd;
        if (errno != EINVAL) return -1;
    }
    return (int32_t)open(path, flags);
}

int64_t bhv_file_size(int32_t fd) {
    off_t sz = lseek(fd, 0, SEEK_END);
    return (sz < 0) ? -1 : (int64_t)sz;
}

int64_t bhv_pread_to_guest(int32_t fd, uint8_t *guest_base, uint64_t gpa, uint64_t len, uint64_t file_off) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, guest_base + gpa + done, (size_t)(len - done), (off_t)(file_off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            memset(guest_base + gpa + done, 0, (size_t)(len - done));
            return (int64_t)len;
        }
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int64_t bhv_pwrite_from_guest(int32_t fd, const uint8_t *guest_base, uint64_t gpa, uint64_t len, uint64_t file_off) {
    uint64_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, guest_base + gpa + done, (size_t)(len - done), (off_t)(file_off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (uint64_t)n;
    }
    return (int64_t)done;
}

int32_t bhv_fdatasync(int32_t fd) {
    return (int32_t)fdatasync(fd);
}

int64_t bhv_read_fd_to_guest(int32_t fd, uint8_t *guest_base, uint64_t gpa, uint64_t len) {
    ssize_t n = read(fd, guest_base + gpa_to_off(gpa), (size_t)len);
    return (n < 0) ? -1 : (int64_t)n;
}

// Vectored single-syscall scatter-gather block I/O directly to/from guest RAM
int64_t bhv_blk_rw_iov(
    int32_t fd,
    uint8_t *guest_base,
    uint64_t mem_size,
    const uint64_t *gpas,
    const uint32_t *lens,
    uint32_t count,
    uint64_t file_off,
    uint32_t is_write
) {
    if (count == 0) return 0;
    if (count > 128) count = 128;
    struct iovec iov[128];
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t off = 0;
        if (gpa_to_off_checked(gpas[i], (uint64_t)lens[i], mem_size, &off) < 0) return -1;
        iov[i].iov_base = guest_base + off;
        iov[i].iov_len = (size_t)lens[i];
        total += (uint64_t)lens[i];
    }
    ssize_t n = is_write
        ? pwritev(fd, iov, (int)count, (off_t)file_off)
        : preadv(fd, iov, (int)count, (off_t)file_off);
    return (n < 0) ? -1 : (int64_t)n;
}
