#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

uint16_t bhv_atomic_load_u16_acq(const uint8_t *addr) {
    return atomic_load_explicit((const _Atomic uint16_t *)addr, memory_order_acquire);
}

void bhv_atomic_store_u16_rel(uint8_t *addr, uint16_t val) {
    atomic_store_explicit((_Atomic uint16_t *)addr, val, memory_order_release);
}

uint32_t bhv_atomic_load_u32_acq(const uint8_t *addr) {
    return atomic_load_explicit((const _Atomic uint32_t *)addr, memory_order_acquire);
}

void bhv_atomic_store_u32_rel(uint8_t *addr, uint32_t val) {
    atomic_store_explicit((_Atomic uint32_t *)addr, val, memory_order_release);
}

uint64_t bhv_atomic_load_u64_acq(const uint8_t *addr) {
    return atomic_load_explicit((const _Atomic uint64_t *)addr, memory_order_acquire);
}

void bhv_atomic_store_u64_rel(uint8_t *addr, uint64_t val) {
    atomic_store_explicit((_Atomic uint64_t *)addr, val, memory_order_release);
}

void bhv_memcpy_from_guest(uint8_t *dst, const uint8_t *src, uint64_t len) {
    if (len > 0) {
        memcpy(dst, src, (size_t)len);
    }
}

uint8_t bhv_ptr_read_u8(const uint8_t *base, uint64_t off) {
    return base[off];
}

void bhv_ptr_write_u8(uint8_t *base, uint64_t off, uint8_t val) {
    base[off] = val;
}

uint16_t bhv_ptr_read_u16_le(const uint8_t *base, uint64_t off) {
    uint16_t v;
    memcpy(&v, base + off, sizeof(v));
    return v;
}

uint32_t bhv_ptr_read_u32_le(const uint8_t *base, uint64_t off) {
    uint32_t v;
    memcpy(&v, base + off, sizeof(v));
    return v;
}

uint64_t bhv_ptr_read_u64_le(const uint8_t *base, uint64_t off) {
    uint64_t v;
    memcpy(&v, base + off, sizeof(v));
    return v;
}

void bhv_ptr_write_u32_le(uint8_t *base, uint64_t off, uint32_t val) {
    memcpy(base + off, &val, sizeof(val));
}

void bhv_ptr_write_u64_le(uint8_t *base, uint64_t off, uint64_t val) {
    memcpy(base + off, &val, sizeof(val));
}
