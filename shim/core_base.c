// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// shim/core_base.c - Minimal crypto-free C11 primitives for wing_core and wing_spar.
// Provides wing_mulhi_u64, wing_memchr, DSE-immune zeroization, CT value barriers, and CT copy.

#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(_MSC_VER)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#endif

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} wing_bytes_rw;
typedef struct {
    const uint8_t *data;
    int64_t len;
} wing_bytes_ro;
typedef struct {
    uint16_t *data;
    int64_t len;
} wing_u16_rw;
typedef struct {
    uint32_t *data;
    int64_t len;
} wing_u32_rw;
typedef struct {
    uint64_t *data;
    int64_t len;
} wing_u64_rw;
typedef struct {
    int32_t *data;
    int64_t len;
} wing_i32_rw;
#pragma pack(pop)

_Static_assert(sizeof(wing_bytes_rw) == sizeof(void *) + sizeof(int64_t), "wing_bytes_rw ABI mismatch");
_Static_assert(offsetof(wing_bytes_rw, len) == sizeof(void *), "wing_bytes_rw len offset mismatch");
_Static_assert(sizeof(wing_bytes_ro) == sizeof(void *) + sizeof(int64_t), "wing_bytes_ro ABI mismatch");
_Static_assert(sizeof(wing_u16_rw) == sizeof(void *) + sizeof(int64_t), "wing_u16_rw ABI mismatch");
_Static_assert(sizeof(wing_u32_rw) == sizeof(void *) + sizeof(int64_t), "wing_u32_rw ABI mismatch");
_Static_assert(sizeof(wing_u64_rw) == sizeof(void *) + sizeof(int64_t), "wing_u64_rw ABI mismatch");
_Static_assert(sizeof(wing_i32_rw) == sizeof(void *) + sizeof(int64_t), "wing_i32_rw ABI mismatch");

uint64_t wing_mulhi_u64(uint64_t a, uint64_t b) {
#if defined(__SIZEOF_INT128__)
    return (uint64_t)(((unsigned __int128)a * (unsigned __int128)b) >> 64);
#elif defined(_MSC_VER) && defined(_M_X64)
    return __umulh(a, b);
#else
    uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
    uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t cy = ((p0 >> 32) + (uint32_t)p1 + (uint32_t)p2) >> 32;
    return p3 + (p1 >> 32) + (p2 >> 32) + cy;
#endif
}

// High-speed vectorized byte search using platform memchr (AVX2 / SSE2)
int64_t wing_memchr(wing_bytes_ro slice, uint8_t b) {
    if (!slice.data || slice.len <= 0) return -1;
    const void *p = memchr(slice.data, b, (size_t)slice.len);
    if (!p) return -1;
    return (int64_t)((const uint8_t *)p - slice.data);
}

static inline void wing_zeroize_raw(void *ptr, size_t byte_len) {
    if (!ptr || byte_len == 0) return;
#if defined(_MSC_VER)
    SecureZeroMemory(ptr, byte_len);
#elif defined(__STDC_LIB_EXT1__)
    memset_s(ptr, (rsize_t)byte_len, 0, (rsize_t)byte_len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t len = byte_len;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

// Cryptographically secure memory zeroization immune to dead-store elimination (DSE).
void wing_secure_zeroize(wing_bytes_rw slice) {
    if (!slice.data || slice.len <= 0) return;
    wing_zeroize_raw(slice.data, (size_t)slice.len);
}

void wing_secure_zeroize_u16(wing_u16_rw slice) {
    if (!slice.data || slice.len <= 0 || (uint64_t)slice.len > SIZE_MAX / sizeof(uint16_t)) return;
    wing_zeroize_raw(slice.data, (size_t)slice.len * sizeof(uint16_t));
}

void wing_secure_zeroize_u32(wing_u32_rw slice) {
    if (!slice.data || slice.len <= 0 || (uint64_t)slice.len > SIZE_MAX / sizeof(uint32_t)) return;
    wing_zeroize_raw(slice.data, (size_t)slice.len * sizeof(uint32_t));
}

void wing_secure_zeroize_u64(wing_u64_rw slice) {
    if (!slice.data || slice.len <= 0 || (uint64_t)slice.len > SIZE_MAX / sizeof(uint64_t)) return;
    wing_zeroize_raw(slice.data, (size_t)slice.len * sizeof(uint64_t));
}

void wing_secure_zeroize_i32(wing_i32_rw slice) {
    if (!slice.data || slice.len <= 0 || (uint64_t)slice.len > SIZE_MAX / sizeof(int32_t)) return;
    wing_zeroize_raw(slice.data, (size_t)slice.len * sizeof(int32_t));
}

// Compiler value barriers preventing -O2/-O3 from turning CT bitmasks into conditional branches.
uint8_t wing_ct_barrier_u8(uint8_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(v));
    return v;
#else
    volatile uint8_t tmp = v;
    return tmp;
#endif
}

uint32_t wing_ct_barrier_u32(uint32_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(v));
    return v;
#else
    volatile uint32_t tmp = v;
    return tmp;
#endif
}

uint64_t wing_ct_barrier_u64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : "+r"(v));
    return v;
#else
    volatile uint64_t tmp = v;
    return tmp;
#endif
}

// Constant-time byte copy (length-only branches, SIMD/ERMS accelerated via memmove)
void wing_ct_copy_bytes(wing_bytes_rw dst, wing_bytes_ro src) {
    if (!dst.data || !src.data) return;
    int64_t len = dst.len < src.len ? dst.len : src.len;
    if (len <= 0) return;
    memmove(dst.data, src.data, (size_t)len);
}
