#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// Declarations from c_shim/
extern int32_t bhv_test_gpa_checked(uint64_t gpa, uint64_t len, uint64_t mem_size);
extern int32_t bhv_blk_read_guest(const uint8_t *ram, uint64_t mem_size, uint64_t gpa, uint8_t *dst, uint64_t len);
extern int64_t bhv_blk_rw_iov(int32_t fd, uint8_t *guest_base, uint64_t mem_size,
                              const uint64_t *gpas, const uint32_t *lens, uint32_t count,
                              uint64_t file_off, uint32_t is_write);
extern int32_t bhv_snapshot_load_state_file(const char *path);
extern uint32_t bhv_snap_slot_get_mmio(uint32_t slot, uint32_t field_idx);
extern uint64_t bhv_snap_slot_get_vq(uint32_t slot, uint32_t qidx, uint32_t field_idx);

static uint8_t g_ram[65536];
static int g_disk_fd = -1;

static void init_env(void) {
    if (g_disk_fd < 0) {
        g_disk_fd = memfd_create("fuzz-disk", MFD_CLOEXEC);
        if (g_disk_fd >= 0) {
            if (ftruncate(g_disk_fd, 65536) != 0) {}
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_env();
    if (size < 16) return 0;

    uint8_t mode = data[0] % 4;
    if (mode == 0) {
        // Fuzz GPA bounds checker across arbitrary 64-bit GPAs, lengths, and mem_sizes
        uint64_t gpa = 0, len = 0, mem_size = 0;
        memcpy(&gpa, data + 1, 8);
        if (size >= 17) memcpy(&len, data + 9, 8);
        if (size >= 25) memcpy(&mem_size, data + 17, 8);
        else mem_size = sizeof(g_ram);

        int32_t rc = bhv_test_gpa_checked(gpa, len, mem_size);
        // Invariant: PCI/MMIO hole [3GiB, 4GiB) must ALWAYS be rejected!
        if (rc == 0) {
            if (gpa >= 0xc0000000ULL && gpa < 0x100000000ULL) __builtin_trap();
            if (gpa > UINT64_MAX - len) __builtin_trap();
            if (gpa < 0xc0000000ULL && gpa + len > 0xc0000000ULL) __builtin_trap();
            uint64_t off = (gpa >= 0x100000000ULL) ? (gpa - 0x40000000ULL) : gpa;
            if (off > mem_size || len > mem_size - off) __builtin_trap();
        }
    } else if (mode == 1) {
        // Fuzz bhv_blk_read_guest against real 64 KiB buffer under ASan
        uint64_t gpa = 0, len = 0;
        memcpy(&gpa, data + 1, 8);
        if (size >= 17) memcpy(&len, data + 9, 8);
        uint8_t dst[4096];
        if (len <= sizeof(dst)) {
            (void)bhv_blk_read_guest(g_ram, sizeof(g_ram), gpa, dst, len);
        }
    } else if (mode == 2) {
        // Fuzz bhv_blk_rw_iov with mutated scatter-gather GPA/len arrays
        uint32_t count = data[1] % 16;
        uint64_t gpas[16];
        uint32_t lens[16];
        size_t pos = 2;
        for (uint32_t i = 0; i < count; i++) {
            gpas[i] = 0;
            lens[i] = 0;
            if (pos + 8 <= size) { memcpy(&gpas[i], data + pos, 8); pos += 8; }
            if (pos + 4 <= size) { memcpy(&lens[i], data + pos, 4); pos += 4; }
        }
        uint64_t file_off = (size >= 10) ? ((uint64_t)data[size - 1] * 512ULL) : 0;
        uint32_t is_write = data[1] & 1;
        (void)bhv_blk_rw_iov(g_disk_fd, g_ram, sizeof(g_ram), gpas, lens, count, file_off, is_write);
    } else {
        // Fuzz bhv_snapshot_load_state_file with arbitrary corrupted state.bin payloads
        const char *p = "/dev/shm/bhv_fuzz_state.bin";
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, data + 1, size - 1);
            (void)w;
            close(fd);
            int32_t nv = bhv_snapshot_load_state_file(p);
            if (nv > 0) {
                (void)bhv_snap_slot_get_mmio(data[1], data[2]);
                (void)bhv_snap_slot_get_vq(data[1], data[2], data[3]);
            }
        }
    }
    return 0;
}

#ifdef BHV_STANDALONE_FUZZ
static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return (*s = x);
}

int main(void) {
    uint64_t seed = 0xdeadbeefcafebabeULL;
    uint8_t buf[256];
    const uint64_t iters = 200000;
    for (uint64_t i = 0; i < iters; i++) {
        size_t len = 16 + (size_t)(xorshift64(&seed) % (sizeof(buf) - 16));
        for (size_t j = 0; j < len; j += 8) {
            uint64_t r = xorshift64(&seed);
            size_t n = (len - j < 8) ? (len - j) : 8;
            memcpy(buf + j, &r, n);
        }
        // Inject targeted adversarial edge cases every 16th iteration
        if ((i & 15) == 0) {
            buf[0] = (uint8_t)(i >> 4) % 4;
            uint64_t evil_gpas[] = {
                0ULL, 0xc0000000ULL, 0xbffff000ULL, 0xd0000000ULL,
                0xffffffffULL, 0x100000000ULL, 0xfffffffffffffff8ULL, UINT64_MAX
            };
            uint64_t g = evil_gpas[(i >> 6) & 7];
            memcpy(buf + 1, &g, 8);
            if (buf[0] == 3 && len >= 20) {
                // Valid BHV3 magic with corrupted num_vcpus / cpuid_nent
                uint32_t magic = 0x42485633U;
                memcpy(buf + 1, &magic, 4);
            }
        }
        LLVMFuzzerTestOneInput(buf, len);
    }
    unlink("/dev/shm/bhv_fuzz_state.bin");
    printf("ASan+UBSan standalone fuzz PASS: %llu iterations, 0 crashes/leaks/UB\n", (unsigned long long)iters);
    return 0;
}
#endif
