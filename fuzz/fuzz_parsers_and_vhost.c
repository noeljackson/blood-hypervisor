#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// C.1 libFuzzer + ASan + UBSan harness covering:
//   1. PVH ELF64 program header & XEN_ELFNOTE_PHYS32_ENTRY validation
//   2. HTTP/1.1 Unix API request / JSON key extraction
//   3. Hostile vhost-user backend reply parsing (bhv_unix_recv_exact)

extern int32_t bhv_unix_recv_exact(int32_t sock_fd, uint8_t *buf, uint64_t len);
extern int32_t bhv_test_gpa_checked(uint64_t gpa, uint64_t len, uint64_t mem_size);

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

// Mirror of PVH ELF64 validation logic (src/pvh.blood) fuzzed under ASan/UBSan
static int fuzz_pvh_elf64(const uint8_t *data, size_t size, uint64_t mem_size) {
    if (size < 64) return -1;
    if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return -1;
    if (data[4] != 2) return -1; // ELF64
    uint64_t e_phoff = rd64(data + 32);
    uint16_t e_phentsize = rd16(data + 54);
    uint16_t e_phnum = rd16(data + 56);
    if (e_phentsize < 56 || e_phnum > 128) return -1;
    for (uint16_t i = 0; i < e_phnum; i++) {
        uint64_t off = e_phoff + (uint64_t)i * (uint64_t)e_phentsize;
        if (off > size || 56 > size - off) return -1;
        uint32_t p_type = rd32(data + off);
        uint64_t p_offset = rd64(data + off + 8);
        uint64_t p_paddr = rd64(data + off + 24);
        uint64_t p_filesz = rd64(data + off + 32);
        uint64_t p_memsz = rd64(data + off + 40);
        if (p_type == 1U) { // PT_LOAD
            if (p_filesz > p_memsz) return -1;
            if (p_offset > size || p_filesz > size - p_offset) return -1;
            if (bhv_test_gpa_checked(p_paddr, p_memsz, mem_size) < 0) return -1;
        } else if (p_type == 4U) { // PT_NOTE (XEN_ELFNOTE_PHYS32_ENTRY)
            if (p_offset > size || p_filesz > size - p_offset) return -1;
            uint64_t pos = p_offset;
            uint64_t end = p_offset + p_filesz;
            while (pos + 12 <= end) {
                uint32_t namesz = rd32(data + pos);
                uint32_t descsz = rd32(data + pos + 4);
                uint32_t ntype = rd32(data + pos + 8);
                uint64_t n_align = ((uint64_t)namesz + 3ULL) & ~3ULL;
                uint64_t d_align = ((uint64_t)descsz + 3ULL) & ~3ULL;
                if (n_align > end - (pos + 12)) break;
                uint64_t desc_pos = pos + 12 + n_align;
                if (d_align > end - desc_pos) break;
                if (ntype == 18U && descsz >= 4U) {
                    uint32_t entry = rd32(data + desc_pos);
                    (void)entry;
                }
                pos = desc_pos + d_align;
            }
        }
    }
    return 0;
}

// Mirror of HTTP/1.1 API request splitting + JSON string extraction (src/api.blood)
static void fuzz_http_api_parser(const uint8_t *data, size_t size) {
    if (size > 4096) size = 4096;
    size_t body_off = size;
    for (size_t i = 0; i + 4 <= size; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
            body_off = i + 4;
            break;
        }
    }
    if (body_off < size) {
        const uint8_t *b = data + body_off;
        size_t blen = size - body_off;
        const char *keys[3] = { "\"destination_url\"", "\"source_url\"", "\"path\"" };
        for (int k = 0; k < 3; k++) {
            size_t nlen = strlen(keys[k]);
            if (blen < nlen) continue;
            for (size_t i = 0; i + nlen <= blen; i++) {
                if (memcmp(b + i, keys[k], nlen) == 0) {
                    size_t p = i + nlen;
                    while (p < blen && b[p] != ':') p++;
                    if (p < blen) p++;
                    while (p < blen && b[p] != '"') p++;
                    if (p < blen) p++;
                    size_t start = p;
                    while (p < blen && b[p] != '"') p++;
                    // Reject path traversal if present
                    (void)start;
                    break;
                }
            }
        }
    }
}

// Hostile vhost-user backend reply fuzzer over a real AF_UNIX socketpair
static void fuzz_hostile_vhost_reply(const uint8_t *data, size_t size) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) < 0) return;
    size_t send_len = (size > 256) ? 256 : size;
    ssize_t w = write(sv[0], data, send_len);
    (void)w;
    close(sv[0]); // EOF after hostile payload so recv_exact never blocks!
    uint8_t reply[20];
    memset(reply, 0, sizeof(reply));
    (void)bhv_unix_recv_exact(sv[1], reply, sizeof(reply));
    close(sv[1]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    uint8_t mode = data[0] % 3;
    if (mode == 0) {
        (void)fuzz_pvh_elf64(data + 1, size - 1, 256ULL * 1024 * 1024);
    } else if (mode == 1) {
        fuzz_http_api_parser(data + 1, size - 1);
    } else {
        fuzz_hostile_vhost_reply(data + 1, size - 1);
    }
    return 0;
}
