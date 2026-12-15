// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// shim/simd.c - SIMD, cryptographic, and platform CSPRNG primitives for goose-wing
// Provides vectorized WebSocket unmasking, UTF-8/ASCII fast scan, CRLF detection,
// CRC32/Adler32/DEFLATE, SHA-256/HMAC/HKDF, X25519/Ed25519/P-256, and CSPRNG/STEK helpers.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#else
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/auxv.h>
#include <sys/random.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#if defined(_M_ARM64)
#include <arm64_neon.h>
#endif
#elif defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <immintrin.h>
#elif defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#if defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif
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

static inline void wing_cpu_pause(void) {
#if defined(_MSC_VER)
#if defined(_M_ARM64) || defined(_M_ARM)
    __yield();
#else
    _mm_pause();
#endif
#elif defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

static inline int wing_atomic_load_acq_i32(const volatile int *p) {
#if defined(_MSC_VER)
#if defined(_M_ARM64) || defined(_M_ARM)
    int v = __iso_volatile_load32((const volatile __int32 *)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#else
    int v = *(const volatile int *)p;
    _ReadWriteBarrier();
    return v;
#endif
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

static inline void wing_atomic_store_rel_i32(volatile int *p, int val) {
#if defined(_MSC_VER)
#if defined(_M_ARM64) || defined(_M_ARM)
    __dmb(_ARM64_BARRIER_ISH);
    __iso_volatile_store32((volatile __int32 *)p, val);
#else
    _ReadWriteBarrier();
    *(volatile int *)p = val;
#endif
#else
    __atomic_store_n(p, val, __ATOMIC_RELEASE);
#endif
}

static inline int wing_atomic_cas_i32(volatile int *p, int expected, int desired) {
#if defined(_MSC_VER)
    return _InterlockedCompareExchange((volatile long *)p, (long)desired, (long)expected) == (long)expected;
#else
    return __atomic_compare_exchange_n(p, &expected, desired, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
#endif
}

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

#if defined(__GNUC__) || defined(__clang__)
#define WING_SIMD_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define WING_SIMD_NOINLINE __declspec(noinline)
#else
#define WING_SIMD_NOINLINE
#endif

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

/* =========================================================================
 * SIMD Checksum Intrinsics: CRC-32 IEEE (x86 VPCLMUL/PCLMUL, ARM64 CRC32) &
 * Adler-32 (AVX2 / SSSE3) with runtime capability dispatch + scalar fallback.
 * ========================================================================= */

#if defined(__GNUC__) || defined(__clang__)
#define WING_SIMD_TARGET_PCLMUL __attribute__((target("sse2,ssse3,sse4.1,pclmul")))
#define WING_SIMD_TARGET_SSSE3 __attribute__((target("sse2,ssse3")))
#define WING_SIMD_TARGET_AVX2 __attribute__((target("avx2")))
#define WING_SIMD_TARGET_VPCLMUL __attribute__((target("avx2,pclmul,vpclmulqdq")))
#define WING_SIMD_TARGET_SHA __attribute__((target("sse2,ssse3,sse4.1,sha")))
#define WING_SIMD_TARGET_BMI2_ADX __attribute__((target("bmi2,adx")))
#else
#define WING_SIMD_TARGET_PCLMUL
#define WING_SIMD_TARGET_SSSE3
#define WING_SIMD_TARGET_AVX2
#define WING_SIMD_TARGET_VPCLMUL
#define WING_SIMD_TARGET_SHA
#define WING_SIMD_TARGET_BMI2_ADX
#endif

#define WING_CAP_SSSE3 (1 << 0)
#define WING_CAP_PCLMUL (1 << 1)
#define WING_CAP_AVX2 (1 << 2)
#define WING_CAP_VPCLMUL (1 << 3)
#define WING_CAP_BMI1 (1 << 4)
#define WING_CAP_SHA (1 << 5)
#define WING_CAP_BMI2 (1 << 6)
#define WING_CAP_ADX (1 << 7)

#if defined(__x86_64__) || defined(_M_X64)
static inline int wing_compress_cpu_caps(void) {
#if defined(__GNUC__) || defined(__clang__)
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (v >= 0) return v;
    int caps = 0;
#if defined(__x86_64__) || defined(_M_X64)
    if (__builtin_cpu_supports("ssse3")) caps |= WING_CAP_SSSE3;
    if (__builtin_cpu_supports("sse4.1") && __builtin_cpu_supports("pclmul")) caps |= WING_CAP_PCLMUL;
    if (__builtin_cpu_supports("bmi")) caps |= WING_CAP_BMI1;
    if (__builtin_cpu_supports("avx2")) {
        caps |= WING_CAP_AVX2;
        if (__builtin_cpu_supports("vpclmulqdq") && (caps & WING_CAP_PCLMUL)) {
            caps |= WING_CAP_VPCLMUL;
        }
    }
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_max(0, NULL) >= 7) {
        __cpuid_count(7, 0, eax, ebx, ecx, edx);
        if ((ebx & (1u << 29)) && __builtin_cpu_supports("sse4.1")) caps |= WING_CAP_SHA;
        if (ebx & (1u << 8)) caps |= WING_CAP_BMI2;
        if (ebx & (1u << 19)) caps |= WING_CAP_ADX;
    }
#endif
    __atomic_store_n(&cached, caps, __ATOMIC_RELAXED);
    return caps;
#elif defined(_MSC_VER) && defined(_M_X64)
    static volatile long cached = -1;
    long v = _InterlockedCompareExchange(&cached, -1, -1);
    if (v >= 0) return (int)v;
    int caps = 0;
    int info[4] = {0};
    __cpuid(info, 0);
    int max_leaf = info[0];
    if (max_leaf >= 1) {
        __cpuid(info, 1);
        int has_xsave = (info[2] & (1 << 26)) != 0;
        int has_osxsave = (info[2] & (1 << 27)) != 0;
        int has_avx = (info[2] & (1 << 28)) != 0;
        int has_ssse3 = (info[2] & (1 << 9)) != 0;
        int has_sse41 = (info[2] & (1 << 19)) != 0;
        int has_pclmul = (info[2] & (1 << 1)) != 0;
        if (has_ssse3) caps |= WING_CAP_SSSE3;
        if (has_sse41 && has_pclmul) caps |= WING_CAP_PCLMUL;
        if (max_leaf >= 7) {
            int info7[4] = {0};
            __cpuidex(info7, 7, 0);
            if (info7[1] & (1 << 3)) caps |= WING_CAP_BMI1;
            if ((info7[1] & (1 << 29)) && has_sse41) caps |= WING_CAP_SHA;
            if (info7[1] & (1 << 8)) caps |= WING_CAP_BMI2;
            if (info7[1] & (1 << 19)) caps |= WING_CAP_ADX;
            if (has_xsave && has_osxsave && has_avx) {
                uint64_t xcr0 = _xgetbv(0);
                if ((xcr0 & 0x6ULL) == 0x6ULL) {
                    if (info7[1] & (1 << 5)) caps |= WING_CAP_AVX2;
                    if ((caps & (WING_CAP_AVX2 | WING_CAP_PCLMUL)) == (WING_CAP_AVX2 | WING_CAP_PCLMUL) &&
                        (info7[2] & (1 << 10))) {
                        caps |= WING_CAP_VPCLMUL;
                    }
                }
            }
        }
    }
    _InterlockedExchange(&cached, (long)caps);
    return caps;
#else
    return 0;
#endif
}
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#define WING_ARM_CAP_CRC32 (1 << 0)
#define WING_ARM_CAP_SHA2 (1 << 1)

static inline int wing_arm64_cpu_caps(void) {
    static volatile int cached = -1;
    int v = wing_atomic_load_acq_i32(&cached);
    if (v >= 0) return v;
    int caps = 0;
#if defined(_WIN32)
#ifdef PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE
    if (IsProcessorFeaturePresent(PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE)) caps |= WING_ARM_CAP_CRC32;
#endif
#ifdef PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE
    if (IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)) caps |= WING_ARM_CAP_SHA2;
#endif
#elif defined(__APPLE__)
    int val = 0;
    size_t sz = sizeof(val);
    if (sysctlbyname("hw.optional.armv8_crc32", &val, &sz, NULL, 0) == 0 && val) caps |= WING_ARM_CAP_CRC32;
    val = 0;
    sz = sizeof(val);
    if (sysctlbyname("hw.optional.arm.FEAT_SHA256", &val, &sz, NULL, 0) == 0 && val) caps |= WING_ARM_CAP_SHA2;
#elif defined(__linux__)
    unsigned long hwcap = getauxval(16);                /* AT_HWCAP */
    if (hwcap & (1UL << 7)) caps |= WING_ARM_CAP_CRC32; /* HWCAP_CRC32 */
    if (hwcap & (1UL << 6)) caps |= WING_ARM_CAP_SHA2;  /* HWCAP_SHA2 */
#endif
    wing_atomic_store_rel_i32(&cached, caps);
    return caps;
}
#endif

/* Reflected GF(2) folding constants for IEEE 802.3 CRC-32 (0xEDB88320):
 * P(x) = 0x104C11DB7, rk(n) = bit_reflect(x^n mod P(x), 33) */
#define WING_CRC32_P_REFL 0x1db710641ULL
#define WING_CRC32_MU_REFL 0x1f7011641ULL
#define WING_CRC32_RK64 0x163cd6124ULL
#define WING_CRC32_RK96 0x0ccaa009eULL
#define WING_CRC32_RK160 0x1751997d0ULL
#define WING_CRC32_RK224 0x15a546366ULL
#define WING_CRC32_RK288 0x0f1da05aaULL
#define WING_CRC32_RK480 0x1c6e41596ULL
#define WING_CRC32_RK544 0x154442bd4ULL
#define WING_CRC32_RK992 0x14a7fe880ULL
#define WING_CRC32_RK1056 0x1e88ef372ULL

static uint32_t wing_crc32_tables[8][256];

static void wing_populate_crc32_tables(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320U & -(c & 1U));
        wing_crc32_tables[0][i] = c;
    }
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = wing_crc32_tables[0][i];
        for (int t = 1; t < 8; t++) {
            c = wing_crc32_tables[0][c & 0xFFU] ^ (c >> 8);
            wing_crc32_tables[t][i] = c;
        }
    }
}

#if defined(_WIN32)
static INIT_ONCE wing_crc32_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK wing_crc32_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    wing_populate_crc32_tables();
    return TRUE;
}
#elif defined(__GNUC__) || defined(__clang__)
static volatile int wing_crc32_tables_ready = 0;
#else
static int wing_crc32_tables_ready = 0;
#endif

static inline void wing_crc32_ensure_tables(void) {
#if defined(_WIN32)
    (void)InitOnceExecuteOnce(&wing_crc32_once, wing_crc32_init_cb, NULL, NULL);
#elif defined(__GNUC__) || defined(__clang__)
    if (__atomic_load_n(&wing_crc32_tables_ready, __ATOMIC_ACQUIRE) == 2) return;
    int expected = 0;
    if (__atomic_compare_exchange_n(&wing_crc32_tables_ready, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        wing_populate_crc32_tables();
        __atomic_store_n(&wing_crc32_tables_ready, 2, __ATOMIC_RELEASE);
        return;
    }
    while (__atomic_load_n(&wing_crc32_tables_ready, __ATOMIC_ACQUIRE) != 2) {
        wing_cpu_pause();
    }
#else
    if (wing_crc32_tables_ready == 2) return;
    wing_populate_crc32_tables();
    wing_crc32_tables_ready = 2;
#endif
}

static inline uint32_t wing_le32_load(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t wing_crc32_scalar_tail(uint32_t crc, const uint8_t *p, int64_t len) {
    wing_crc32_ensure_tables();
    while (len >= 8) {
        uint32_t lo = wing_le32_load(p);
        uint32_t hi = wing_le32_load(p + 4);
        lo ^= crc;
        crc = wing_crc32_tables[7][lo & 0xFFU] ^ wing_crc32_tables[6][(lo >> 8) & 0xFFU] ^
              wing_crc32_tables[5][(lo >> 16) & 0xFFU] ^ wing_crc32_tables[4][lo >> 24] ^
              wing_crc32_tables[3][hi & 0xFFU] ^ wing_crc32_tables[2][(hi >> 8) & 0xFFU] ^
              wing_crc32_tables[1][(hi >> 16) & 0xFFU] ^ wing_crc32_tables[0][hi >> 24];
        p += 8;
        len -= 8;
    }
    for (int64_t i = 0; i < len; i++) {
        crc = wing_crc32_tables[0][(crc ^ p[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc;
}

#if defined(__x86_64__) || defined(_M_X64)
WING_SIMD_TARGET_PCLMUL
static inline uint32_t wing_crc32_reduce128(__m128i x0) {
    const __m128i rk_64_96 = _mm_set_epi64x((int64_t)WING_CRC32_RK64, (int64_t)WING_CRC32_RK96);
    const __m128i k_barrett = _mm_set_epi64x((int64_t)WING_CRC32_P_REFL, (int64_t)WING_CRC32_MU_REFL);
    const __m128i mask32 = _mm_set_epi32(0, 0, 0, -1);

    __m128i p1 = _mm_xor_si128(_mm_clmulepi64_si128(x0, rk_64_96, 0x00), _mm_srli_si128(x0, 8));
    __m128i p2 = _mm_clmulepi64_si128(_mm_and_si128(p1, mask32), rk_64_96, 0x10);
    __m128i v64 = _mm_xor_si128(p2, _mm_srli_si128(p1, 4));

    __m128i t1 = _mm_clmulepi64_si128(_mm_and_si128(v64, mask32), k_barrett, 0x00);
    __m128i t2 = _mm_clmulepi64_si128(_mm_and_si128(t1, mask32), k_barrett, 0x10);
    __m128i res = _mm_xor_si128(v64, t2);
    return (uint32_t)_mm_extract_epi32(res, 1);
}

WING_SIMD_TARGET_PCLMUL
static uint32_t wing_crc32_pclmul(uint32_t initial, const uint8_t *p, int64_t len) {
    uint32_t crc = initial ^ 0xFFFFFFFFU;
    if (len >= 64) {
        __m128i x0 = _mm_loadu_si128((const __m128i *)(p));
        __m128i x1 = _mm_loadu_si128((const __m128i *)(p + 16));
        __m128i x2 = _mm_loadu_si128((const __m128i *)(p + 32));
        __m128i x3 = _mm_loadu_si128((const __m128i *)(p + 48));
        x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128((int)crc));
        p += 64;
        len -= 64;

        const __m128i k512 = _mm_set_epi64x((int64_t)WING_CRC32_RK480, (int64_t)WING_CRC32_RK544);
        while (len >= 64) {
            __m128i y0 = _mm_loadu_si128((const __m128i *)(p));
            __m128i y1 = _mm_loadu_si128((const __m128i *)(p + 16));
            __m128i y2 = _mm_loadu_si128((const __m128i *)(p + 32));
            __m128i y3 = _mm_loadu_si128((const __m128i *)(p + 48));

            x0 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x0, k512, 0x00), _mm_clmulepi64_si128(x0, k512, 0x11)), y0);
            x1 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x1, k512, 0x00), _mm_clmulepi64_si128(x1, k512, 0x11)), y1);
            x2 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x2, k512, 0x00), _mm_clmulepi64_si128(x2, k512, 0x11)), y2);
            x3 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x3, k512, 0x00), _mm_clmulepi64_si128(x3, k512, 0x11)), y3);
            p += 64;
            len -= 64;
        }

        const __m128i k128 = _mm_set_epi64x((int64_t)WING_CRC32_RK96, (int64_t)WING_CRC32_RK160);
        x1 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k128, 0x00), _mm_clmulepi64_si128(x0, k128, 0x11)),
                           x1);
        x2 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1, k128, 0x00), _mm_clmulepi64_si128(x1, k128, 0x11)),
                           x2);
        x3 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2, k128, 0x00), _mm_clmulepi64_si128(x2, k128, 0x11)),
                           x3);

        while (len >= 16) {
            __m128i y = _mm_loadu_si128((const __m128i *)p);
            x3 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x3, k128, 0x00), _mm_clmulepi64_si128(x3, k128, 0x11)), y);
            p += 16;
            len -= 16;
        }
        crc = wing_crc32_reduce128(x3);
    } else if (len >= 16) {
        __m128i x0 = _mm_loadu_si128((const __m128i *)p);
        x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128((int)crc));
        p += 16;
        len -= 16;
        const __m128i k128 = _mm_set_epi64x((int64_t)WING_CRC32_RK96, (int64_t)WING_CRC32_RK160);
        while (len >= 16) {
            __m128i y = _mm_loadu_si128((const __m128i *)p);
            x0 = _mm_xor_si128(
                _mm_xor_si128(_mm_clmulepi64_si128(x0, k128, 0x00), _mm_clmulepi64_si128(x0, k128, 0x11)), y);
            p += 16;
            len -= 16;
        }
        crc = wing_crc32_reduce128(x0);
    }
    if (len > 0) {
        crc = wing_crc32_scalar_tail(crc, p, len);
    }
    return crc ^ 0xFFFFFFFFU;
}

WING_SIMD_TARGET_VPCLMUL
static uint32_t wing_crc32_vpclmul(uint32_t initial, const uint8_t *p, int64_t len) {
    if (len < 128) return wing_crc32_pclmul(initial, p, len);

    uint32_t crc = initial ^ 0xFFFFFFFFU;
    __m256i x0 = _mm256_loadu_si256((const __m256i *)(p));
    __m256i x1 = _mm256_loadu_si256((const __m256i *)(p + 32));
    __m256i x2 = _mm256_loadu_si256((const __m256i *)(p + 64));
    __m256i x3 = _mm256_loadu_si256((const __m256i *)(p + 96));
    x0 = _mm256_xor_si256(x0, _mm256_zextsi128_si256(_mm_cvtsi32_si128((int)crc)));
    p += 128;
    len -= 128;

    const __m256i k1024 = _mm256_set_epi64x((int64_t)WING_CRC32_RK992, (int64_t)WING_CRC32_RK1056,
                                            (int64_t)WING_CRC32_RK992, (int64_t)WING_CRC32_RK1056);
    while (len >= 128) {
        __m256i y0 = _mm256_loadu_si256((const __m256i *)(p));
        __m256i y1 = _mm256_loadu_si256((const __m256i *)(p + 32));
        __m256i y2 = _mm256_loadu_si256((const __m256i *)(p + 64));
        __m256i y3 = _mm256_loadu_si256((const __m256i *)(p + 96));

        x0 = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_clmulepi64_epi128(x0, k1024, 0x00), _mm256_clmulepi64_epi128(x0, k1024, 0x11)), y0);
        x1 = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_clmulepi64_epi128(x1, k1024, 0x00), _mm256_clmulepi64_epi128(x1, k1024, 0x11)), y1);
        x2 = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_clmulepi64_epi128(x2, k1024, 0x00), _mm256_clmulepi64_epi128(x2, k1024, 0x11)), y2);
        x3 = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_clmulepi64_epi128(x3, k1024, 0x00), _mm256_clmulepi64_epi128(x3, k1024, 0x11)), y3);
        p += 128;
        len -= 128;
    }

    const __m256i k512 = _mm256_set_epi64x((int64_t)WING_CRC32_RK480, (int64_t)WING_CRC32_RK544,
                                           (int64_t)WING_CRC32_RK480, (int64_t)WING_CRC32_RK544);
    x0 = _mm256_xor_si256(
        _mm256_xor_si256(_mm256_clmulepi64_epi128(x0, k512, 0x00), _mm256_clmulepi64_epi128(x0, k512, 0x11)), x2);
    x1 = _mm256_xor_si256(
        _mm256_xor_si256(_mm256_clmulepi64_epi128(x1, k512, 0x00), _mm256_clmulepi64_epi128(x1, k512, 0x11)), x3);

    const __m256i k256 = _mm256_set_epi64x((int64_t)WING_CRC32_RK224, (int64_t)WING_CRC32_RK288,
                                           (int64_t)WING_CRC32_RK224, (int64_t)WING_CRC32_RK288);
    x0 = _mm256_xor_si256(
        _mm256_xor_si256(_mm256_clmulepi64_epi128(x0, k256, 0x00), _mm256_clmulepi64_epi128(x0, k256, 0x11)), x1);

    while (len >= 32) {
        __m256i y = _mm256_loadu_si256((const __m256i *)p);
        x0 = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_clmulepi64_epi128(x0, k256, 0x00), _mm256_clmulepi64_epi128(x0, k256, 0x11)), y);
        p += 32;
        len -= 32;
    }

    __m128i lo = _mm256_castsi256_si128(x0);
    __m128i hi = _mm256_extracti128_si256(x0, 1);
    const __m128i k128 = _mm_set_epi64x((int64_t)WING_CRC32_RK96, (int64_t)WING_CRC32_RK160);
    __m128i s =
        _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(lo, k128, 0x00), _mm_clmulepi64_si128(lo, k128, 0x11)), hi);

    while (len >= 16) {
        __m128i y = _mm_loadu_si128((const __m128i *)p);
        s = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(s, k128, 0x00), _mm_clmulepi64_si128(s, k128, 0x11)), y);
        p += 16;
        len -= 16;
    }

    crc = wing_crc32_reduce128(s);
    if (len > 0) crc = wing_crc32_scalar_tail(crc, p, len);
    return crc ^ 0xFFFFFFFFU;
}

WING_SIMD_TARGET_SSSE3
static uint32_t wing_adler32_ssse3(uint32_t initial, const uint8_t *p, int64_t len) {
    uint64_t s1 = (uint64_t)(initial & 0xFFFFU) % 65521U;
    uint64_t s2 = (uint64_t)((initial >> 16) & 0xFFFFU) % 65521U;

    const __m128i zero = _mm_setzero_si128();
    const __m128i ones16 = _mm_set1_epi16(1);
    const __m128i weights = _mm_set_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);

    while (len >= 16) {
        int64_t blocks = len >> 4;
        if (blocks > 347) blocks = 347; /* 347 * 16 = 5552 NMAX */

        __m128i vs1 = zero;
        __m128i vs2_prefix = zero;
        __m128i vs2_w = zero;

        for (int64_t b = 0; b < blocks; b++) {
            __m128i v = _mm_loadu_si128((const __m128i *)p);
            vs2_prefix = _mm_add_epi32(vs2_prefix, vs1);
            vs1 = _mm_add_epi32(vs1, _mm_sad_epu8(v, zero));
            __m128i prod = _mm_maddubs_epi16(v, weights);
            vs2_w = _mm_add_epi32(vs2_w, _mm_madd_epi16(prod, ones16));
            p += 16;
        }
        len -= blocks << 4;

        uint64_t sum1 =
            (uint64_t)(uint32_t)_mm_cvtsi128_si32(vs1) + (uint64_t)(uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(vs1, 8));
        uint64_t sum_prefix = (uint64_t)(uint32_t)_mm_cvtsi128_si32(vs2_prefix) +
                              (uint64_t)(uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(vs2_prefix, 8));
        __m128i w = _mm_add_epi32(vs2_w, _mm_srli_si128(vs2_w, 8));
        w = _mm_add_epi32(w, _mm_srli_si128(w, 4));
        uint64_t sum_w = (uint64_t)(uint32_t)_mm_cvtsi128_si32(w);

        s2 = (s2 + ((uint64_t)blocks << 4) * s1 + (sum_prefix << 4) + sum_w) % 65521U;
        s1 = (s1 + sum1) % 65521U;
    }

    while (len > 0) {
        s1 += *p++;
        if (s1 >= 65521U) s1 -= 65521U;
        s2 += s1;
        if (s2 >= 65521U) s2 -= 65521U;
        len--;
    }
    return (uint32_t)((s2 << 16) | s1);
}

WING_SIMD_TARGET_AVX2
static uint32_t wing_adler32_avx2(uint32_t initial, const uint8_t *p, int64_t len) {
    if (len < 32) return wing_adler32_ssse3(initial, p, len);

    uint64_t s1 = (uint64_t)(initial & 0xFFFFU) % 65521U;
    uint64_t s2 = (uint64_t)((initial >> 16) & 0xFFFFU) % 65521U;

    const __m256i zero = _mm256_setzero_si256();
    const __m256i ones16 = _mm256_set1_epi16(1);
    const __m256i weights = _mm256_set_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
                                            22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32);

    while (len >= 32) {
        int64_t blocks = len >> 5;
        if (blocks > 173) blocks = 173; /* 173 * 32 = 5536 <= 5552 NMAX */

        __m256i vs1 = zero;
        __m256i vs2_prefix = zero;
        __m256i vs2_w = zero;

        for (int64_t b = 0; b < blocks; b++) {
            __m256i v = _mm256_loadu_si256((const __m256i *)p);
            vs2_prefix = _mm256_add_epi32(vs2_prefix, vs1);
            vs1 = _mm256_add_epi32(vs1, _mm256_sad_epu8(v, zero));
            __m256i prod = _mm256_maddubs_epi16(v, weights);
            vs2_w = _mm256_add_epi32(vs2_w, _mm256_madd_epi16(prod, ones16));
            p += 32;
        }
        len -= blocks << 5;

        __m128i s1_128 = _mm_add_epi32(_mm256_castsi256_si128(vs1), _mm256_extracti128_si256(vs1, 1));
        uint64_t sum1 =
            (uint64_t)(uint32_t)_mm_extract_epi32(s1_128, 0) + (uint64_t)(uint32_t)_mm_extract_epi32(s1_128, 2);

        __m128i p_128 = _mm_add_epi32(_mm256_castsi256_si128(vs2_prefix), _mm256_extracti128_si256(vs2_prefix, 1));
        uint64_t sum_prefix =
            (uint64_t)(uint32_t)_mm_extract_epi32(p_128, 0) + (uint64_t)(uint32_t)_mm_extract_epi32(p_128, 2);

        __m128i w_128 = _mm_add_epi32(_mm256_castsi256_si128(vs2_w), _mm256_extracti128_si256(vs2_w, 1));
        w_128 = _mm_add_epi32(w_128, _mm_srli_si128(w_128, 8));
        w_128 = _mm_add_epi32(w_128, _mm_srli_si128(w_128, 4));
        uint64_t sum_w = (uint64_t)(uint32_t)_mm_cvtsi128_si32(w_128);

        s2 = (s2 + ((uint64_t)blocks << 5) * s1 + (sum_prefix << 5) + sum_w) % 65521U;
        s1 = (s1 + sum1) % 65521U;
    }

    while (len > 0) {
        s1 += *p++;
        if (s1 >= 65521U) s1 -= 65521U;
        s2 += s1;
        if (s2 >= 65521U) s2 -= 65521U;
        len--;
    }
    return (uint32_t)((s2 << 16) | s1);
}
#endif

#if defined(__ARM_FEATURE_CRC32) || (defined(_MSC_VER) && defined(_M_ARM64))
static inline uint64_t wing_le64_load_arm64(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint32_t wing_crc32_arm64(uint32_t initial, const uint8_t *p, int64_t len) {
    uint32_t crc = initial ^ 0xFFFFFFFFU;
    while (len >= 8) {
        uint64_t v = wing_le64_load_arm64(p);
        crc = __crc32d(crc, v);
        p += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t v32 = wing_le32_load(p);
        crc = __crc32w(crc, v32);
        p += 4;
        len -= 4;
    }
    while (len > 0) {
        crc = __crc32b(crc, *p++);
        len--;
    }
    return crc ^ 0xFFFFFFFFU;
}
#endif

uint32_t wing_simd_crc32_update(uint32_t initial, wing_bytes_ro slice) {
    if (!slice.data || slice.len <= 0) return initial;
#if defined(__x86_64__) || defined(_M_X64)
    int caps = wing_compress_cpu_caps();
    if ((caps & WING_CAP_VPCLMUL) && slice.len >= 128) {
        return wing_crc32_vpclmul(initial, slice.data, slice.len);
    }
    if ((caps & WING_CAP_PCLMUL) && slice.len >= 16) {
        return wing_crc32_pclmul(initial, slice.data, slice.len);
    }
#elif defined(__ARM_FEATURE_CRC32) || (defined(_MSC_VER) && defined(_M_ARM64))
    if (wing_arm64_cpu_caps() & WING_ARM_CAP_CRC32) {
        return wing_crc32_arm64(initial, slice.data, slice.len);
    }
#endif
    return wing_crc32_scalar_tail(initial ^ 0xFFFFFFFFU, slice.data, slice.len) ^ 0xFFFFFFFFU;
}

uint32_t wing_simd_adler32_update(uint32_t initial, wing_bytes_ro slice) {
    if (!slice.data || slice.len <= 0) return initial;
#if defined(__x86_64__) || defined(_M_X64)
    int caps = wing_compress_cpu_caps();
    if ((caps & WING_CAP_AVX2) && slice.len >= 32) {
        return wing_adler32_avx2(initial, slice.data, slice.len);
    }
    if ((caps & WING_CAP_SSSE3) && slice.len >= 16) {
        return wing_adler32_ssse3(initial, slice.data, slice.len);
    }
#endif
    uint32_t s1 = (initial & 0xFFFFU) % 65521U;
    uint32_t s2 = ((initial >> 16) & 0xFFFFU) % 65521U;
    const uint8_t *p = slice.data;
    int64_t len = slice.len;
    while (len > 0) {
        int64_t chunk = len > 5552 ? 5552 : len;
        len -= chunk;
        while (chunk >= 16) {
            for (int k = 0; k < 16; k++) {
                s1 += p[k];
                s2 += s1;
            }
            p += 16;
            chunk -= 16;
        }
        while (chunk-- > 0) {
            s1 += *p++;
            s2 += s1;
        }
        s1 %= 65521U;
        s2 %= 65521U;
    }
    return (s2 << 16) | s1;
}

/* =========================================================================
 * SIMD-Accelerated Deflate Level-1 Fast Encoder (RFC 1951 Fixed + Stored)
 * ========================================================================= */

#if defined(__x86_64__) || defined(_M_X64)
static uint16_t wing_fix_lit_pack[288];
static uint32_t wing_fix_len_pack[259];
static uint32_t wing_fix_dist_fast[513];
static uint8_t wing_rev5_lut[32];
static volatile int wing_fix_enc_ready = 0;

static inline uint32_t wing_bitrev_u32(uint32_t v, int bits) {
    uint32_t r = 0;
    for (int i = 0; i < bits; i++) {
        r = (r << 1) | (v & 1U);
        v >>= 1;
    }
    return r;
}

static void wing_populate_fix_enc_tables(void) {
    for (uint32_t s = 0; s <= 143; s++)
        wing_fix_lit_pack[s] = (uint16_t)((wing_bitrev_u32(0x30U + s, 8) << 4) | 8U);
    for (uint32_t s = 144; s <= 255; s++)
        wing_fix_lit_pack[s] = (uint16_t)((wing_bitrev_u32(0x190U + (s - 144U), 9) << 4) | 9U);
    for (uint32_t s = 256; s <= 279; s++)
        wing_fix_lit_pack[s] = (uint16_t)((wing_bitrev_u32(s - 256U, 7) << 4) | 7U);
    for (uint32_t s = 280; s <= 287; s++)
        wing_fix_lit_pack[s] = (uint16_t)((wing_bitrev_u32(0xC0U + (s - 280U), 8) << 4) | 8U);

    static const uint16_t lbase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                       31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t lextra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                       2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    for (int idx = 0; idx < 29; idx++) {
        uint32_t sym = 257U + (uint32_t)idx;
        uint32_t p = wing_fix_lit_pack[sym];
        uint32_t sbits = p & 0xFU;
        uint32_t scode = p >> 4;
        uint32_t eb = lextra[idx];
        uint32_t count = (idx == 28) ? 1U : (1U << eb);
        for (uint32_t k = 0; k < count; k++) {
            uint32_t mlen = lbase[idx] + k;
            if (mlen <= 258) {
                wing_fix_len_pack[mlen] = (sbits + eb) | ((scode | (k << sbits)) << 5);
            }
        }
    }

    for (uint32_t d = 0; d < 32; d++) {
        wing_rev5_lut[d] = (uint8_t)wing_bitrev_u32(d, 5);
    }

    static const uint16_t dbase[30] = {1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                       33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                       1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t dextra[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                       6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    for (int idx = 0; idx < 18; idx++) {
        uint32_t eb = dextra[idx];
        uint32_t cnt = 1U << eb;
        uint32_t rev = wing_rev5_lut[idx];
        for (uint32_t k = 0; k < cnt; k++) {
            uint32_t dist = dbase[idx] + k;
            if (dist <= 512) {
                wing_fix_dist_fast[dist] = (5U + eb) | ((rev | (k << 5)) << 5);
            }
        }
    }
}

#if defined(_MSC_VER)
static INIT_ONCE wing_fix_enc_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK wing_fix_enc_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    wing_populate_fix_enc_tables();
    return TRUE;
}
#endif

static void wing_init_fix_enc_tables(void) {
#if defined(_MSC_VER)
    (void)InitOnceExecuteOnce(&wing_fix_enc_once, wing_fix_enc_init_cb, NULL, NULL);
#elif defined(__GNUC__) || defined(__clang__)
    if (__atomic_load_n(&wing_fix_enc_ready, __ATOMIC_ACQUIRE) == 2) return;
    int expected = 0;
    if (__atomic_compare_exchange_n(&wing_fix_enc_ready, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        wing_populate_fix_enc_tables();
        __atomic_store_n(&wing_fix_enc_ready, 2, __ATOMIC_RELEASE);
        return;
    }
    while (__atomic_load_n(&wing_fix_enc_ready, __ATOMIC_ACQUIRE) != 2) {
#if defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#endif
    }
#else
    if (wing_fix_enc_ready == 2) return;
    wing_populate_fix_enc_tables();
    wing_fix_enc_ready = 2;
#endif
}

static inline uint32_t wing_bsr_u32(uint32_t d) {
#if defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanReverse(&idx, d);
    return (uint32_t)idx;
#else
    return 31U - (uint32_t)__builtin_clz(d);
#endif
}

static inline int wing_ctz_u64(uint64_t v) {
#if defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanForward64(&idx, v);
    return (int)idx;
#else
    return __builtin_ctzll(v);
#endif
}

static inline void wing_bw_put(uint64_t *bits, int *bc, uint32_t val, int nb, uint8_t *dst, int64_t *out_idx) {
    *bits |= ((uint64_t)val) << *bc;
    *bc += nb;
    if (*bc >= 32) {
        uint32_t w = (uint32_t)(*bits);
        memcpy(dst + *out_idx, &w, 4);
        *out_idx += 4;
        *bits >>= 32;
        *bc -= 32;
    }
}

static inline void wing_emit_dist_fast(uint32_t dist, uint64_t *bits, int *bc, uint8_t *dst, int64_t *out_idx) {
    if (dist <= 512U) {
        uint32_t dp = wing_fix_dist_fast[dist];
        wing_bw_put(bits, bc, dp >> 5, (int)(dp & 31U), dst, out_idx);
        return;
    }
    uint32_t d = dist - 1U;
    uint32_t msb = wing_bsr_u32(d);
    uint32_t code = (msb << 1) | ((d >> (msb - 1U)) & 1U);
    uint32_t eb = msb - 1U;
    uint32_t extra = d & ((1U << eb) - 1U);
    uint32_t comb = (uint32_t)wing_rev5_lut[code] | (extra << 5);
    wing_bw_put(bits, bc, comb, (int)(5U + eb), dst, out_idx);
}

#if defined(__GNUC__) || defined(__clang__)
#define WING_SIMD_TARGET_AVX2_BMI __attribute__((target("avx2,bmi")))
#else
#define WING_SIMD_TARGET_AVX2_BMI
#endif

WING_SIMD_TARGET_AVX2_BMI
static inline int32_t wing_extend_match_avx2(const uint8_t *p, const uint8_t *c, int64_t rem_limit) {
    int64_t max_l = rem_limit < 258 ? rem_limit : 258;
    int64_t l = 4;
    if (l + 8 <= max_l) {
        uint64_t va, vb;
        memcpy(&va, p + l, 8);
        memcpy(&vb, c + l, 8);
        uint64_t diff = va ^ vb;
        if (diff != 0) return (int32_t)(l + (wing_ctz_u64(diff) >> 3));
        l = 12;
    }
    while (l + 32 <= max_l) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(p + l));
        __m256i vb = _mm256_loadu_si256((const __m256i *)(c + l));
        uint32_t eq = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(va, vb));
        uint32_t neq = ~eq;
        if (neq != 0) return (int32_t)(l + (int64_t)_tzcnt_u32(neq));
        l += 32;
    }
    while (l + 8 <= max_l) {
        uint64_t va, vb;
        memcpy(&va, p + l, 8);
        memcpy(&vb, c + l, 8);
        uint64_t diff = va ^ vb;
        if (diff != 0) return (int32_t)(l + (wing_ctz_u64(diff) >> 3));
        l += 8;
    }
    while (l < max_l && p[l] == c[l])
        l++;
    return (int32_t)l;
}

#define WING_LZ_HASH_MUL 0x1E35A7BDU

WING_SIMD_TARGET_AVX2_BMI
static int64_t wing_deflate_l1_chunk_avx2(const uint8_t *src, int64_t chunk_start, int64_t chunk_end, int is_final,
                                          uint32_t *head, int64_t head_len, uint64_t *bit_state, uint8_t *dst,
                                          int64_t dst_cap) {
    int64_t chunk_len = chunk_end - chunk_start;
    if (chunk_len < 0 || chunk_len > 65535) return -1;
    if (bit_state[1] > 31ULL) return -1;
    uint64_t bits = bit_state[0];
    int bc = (int)bit_state[1];
    int64_t out_idx = 0;
    int64_t stored_bytes = ((bc + 3 + 7) >> 3) + 4 + chunk_len;
    if (dst_cap < stored_bytes + 8) return -1;

    if (chunk_len == 0) {
        wing_bw_put(&bits, &bc, (uint32_t)(is_final ? 1U : 0U), 3, dst, &out_idx);
        while (bc >= 8) {
            dst[out_idx++] = (uint8_t)bits;
            bits >>= 8;
            bc -= 8;
        }
        if (bc > 0) {
            dst[out_idx++] = (uint8_t)bits;
            bits = 0;
            bc = 0;
        }
        dst[out_idx++] = 0;
        dst[out_idx++] = 0;
        dst[out_idx++] = 0xFF;
        dst[out_idx++] = 0xFF;
        bit_state[0] = bits;
        bit_state[1] = (uint64_t)bc;
        return out_idx;
    }

    uint32_t h_mask = (uint32_t)(head_len - 1);
    uint32_t h_shift = 32U - wing_bsr_u32((uint32_t)head_len);
    uint64_t saved_bits = bits;
    int saved_bc = bc;
    wing_bw_put(&bits, &bc, (uint32_t)(is_final ? 3U : 2U), 3, dst, &out_idx);

    int64_t pos = chunk_start;
    int64_t limit = chunk_end - 12;
    int64_t probe_mark = chunk_start + 2048;
    uint32_t miss = 32;
    uint32_t matches = 0;
    int bail_stored = 0;

    while (pos <= limit) {
        uint32_t v;
        memcpy(&v, src + pos, 4);
        uint32_t h = ((v * WING_LZ_HASH_MUL) >> h_shift) & h_mask;
        int64_t cand_p1 = (int64_t)head[h];
        head[h] = (uint32_t)(pos + 1);
        int64_t cand = cand_p1 - 1;
        int64_t dist = pos - cand;
        if (cand_p1 > 0 && dist > 0 && dist <= 32768) {
            uint32_t cv;
            memcpy(&cv, src + cand, 4);
            if (cv == v) {
                if (out_idx >= stored_bytes) {
                    bail_stored = 1;
                    break;
                }
                miss = 32;
                matches++;
                int32_t mlen = wing_extend_match_avx2(src + pos, src + cand, chunk_end - pos);
                uint32_t lp = wing_fix_len_pack[mlen];
                wing_bw_put(&bits, &bc, lp >> 5, (int)(lp & 31U), dst, &out_idx);
                wing_emit_dist_fast((uint32_t)dist, &bits, &bc, dst, &out_idx);
                pos += mlen;
                if (mlen <= 16 && pos <= limit) {
                    uint32_t av;
                    memcpy(&av, src + pos - 2, 4);
                    head[((av * WING_LZ_HASH_MUL) >> h_shift) & h_mask] = (uint32_t)(pos - 1);
                }
                continue;
            }
        }
        if (matches == 0 && pos >= probe_mark) {
            bail_stored = 1;
            break;
        }
        miss++;
        int64_t step = (int64_t)(miss >> 5);
        int64_t stop = pos + step;
        if (stop > limit + 1) stop = limit + 1;
        while (pos < stop) {
            if (out_idx >= stored_bytes) {
                bail_stored = 1;
                break;
            }
            uint16_t lit_p = wing_fix_lit_pack[src[pos++]];
            wing_bw_put(&bits, &bc, lit_p >> 4, (int)(lit_p & 15U), dst, &out_idx);
        }
        if (bail_stored) break;
    }

    if (!bail_stored) {
        while (pos < chunk_end) {
            if (out_idx >= stored_bytes) {
                bail_stored = 1;
                break;
            }
            uint16_t lit_p = wing_fix_lit_pack[src[pos++]];
            wing_bw_put(&bits, &bc, lit_p >> 4, (int)(lit_p & 15U), dst, &out_idx);
        }
    }
    if (!bail_stored) {
        if (out_idx >= stored_bytes) {
            bail_stored = 1;
        } else {
            wing_bw_put(&bits, &bc, 0U, 7, dst, &out_idx);
            while (bc >= 8) {
                if (out_idx >= dst_cap) {
                    bail_stored = 1;
                    break;
                }
                dst[out_idx++] = (uint8_t)bits;
                bits >>= 8;
                bc -= 8;
            }
            if (!bail_stored) {
                int64_t emitted_bytes = out_idx + ((bc - saved_bc + 7) >> 3);
                if (emitted_bytes >= stored_bytes) bail_stored = 1;
            }
        }
    }

    if (bail_stored) {
        out_idx = 0;
        bits = saved_bits;
        bc = saved_bc;
        wing_bw_put(&bits, &bc, (uint32_t)(is_final ? 1U : 0U), 3, dst, &out_idx);
        while (bc >= 8) {
            dst[out_idx++] = (uint8_t)bits;
            bits >>= 8;
            bc -= 8;
        }
        if (bc > 0) {
            dst[out_idx++] = (uint8_t)bits;
            bits = 0;
            bc = 0;
        }
        uint16_t blen = (uint16_t)chunk_len;
        uint16_t bnlen = (uint16_t)(~blen);
        memcpy(dst + out_idx, &blen, 2);
        memcpy(dst + out_idx + 2, &bnlen, 2);
        memcpy(dst + out_idx + 4, src + chunk_start, (size_t)chunk_len);
        out_idx += 4 + chunk_len;
    }

    if (is_final && bc > 0) {
        dst[out_idx++] = (uint8_t)bits;
        bits = 0;
        bc = 0;
    }
    bit_state[0] = bits;
    bit_state[1] = (uint64_t)bc;
    return out_idx;
}
#endif

int64_t wing_simd_deflate_l1_chunk(wing_bytes_ro src, int64_t chunk_start, int64_t chunk_end, int32_t is_final,
                                   wing_u32_rw head, wing_u64_rw bit_state, wing_bytes_rw dst) {
    if (!head.data || head.len < 64 || head.len > (1LL << 30) || (head.len & (head.len - 1)) != 0) return -1;
    if (!bit_state.data || bit_state.len < 2 || bit_state.data[1] > 31ULL) return -1;
    if (!dst.data || dst.len <= 0) return -1;
    if (chunk_start < 0 || chunk_end < chunk_start || chunk_end > src.len) return -1;
    if (chunk_end > chunk_start && !src.data) return -1;
#if defined(__x86_64__) || defined(_M_X64)
    if ((wing_compress_cpu_caps() & (WING_CAP_AVX2 | WING_CAP_BMI1)) == (WING_CAP_AVX2 | WING_CAP_BMI1)) {
        wing_init_fix_enc_tables();
        return wing_deflate_l1_chunk_avx2(src.data, chunk_start, chunk_end, is_final, head.data, head.len,
                                          bit_state.data, dst.data, dst.len);
    }
#else
    (void)is_final;
#endif
    return -2;
}

#if defined(_WIN32)
typedef LONG(WINAPI *wing_bcrypt_gen_random_fn)(void *, unsigned char *, unsigned long, unsigned long);
typedef BOOLEAN(WINAPI *wing_rtl_gen_random_fn)(void *, unsigned long);

static HMODULE wing_win_load_sys32_dll(const char *dll_name) {
    HMODULE h = LoadLibraryExA(dll_name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (h != NULL) return h;
    char full_path[MAX_PATH + 64];
    UINT n = GetSystemDirectoryA(full_path, MAX_PATH);
    size_t dlen = strlen(dll_name);
    if (n == 0 || n >= MAX_PATH || n + 1 + dlen >= sizeof(full_path)) return NULL;
    if (full_path[n - 1] != '\\' && full_path[n - 1] != '/') full_path[n++] = '\\';
    memcpy(full_path + n, dll_name, dlen + 1);
    return LoadLibraryA(full_path);
}

static int32_t wing_win32_random_bytes(uint8_t *dst, int64_t len) {
    static wing_bcrypt_gen_random_fn cached_bcrypt = NULL;
    static wing_rtl_gen_random_fn cached_rtl = NULL;
    static volatile int init_state = 0;

    if (!dst || len <= 0) return 0;

    if (wing_atomic_load_acq_i32(&init_state) != 2) {
        if (wing_atomic_cas_i32(&init_state, 0, 1)) {
            wing_bcrypt_gen_random_fn b_fn = NULL;
            wing_rtl_gen_random_fn r_fn = NULL;
            HMODULE h_bcrypt = wing_win_load_sys32_dll("bcrypt.dll");
            if (h_bcrypt) {
                FARPROC p = GetProcAddress(h_bcrypt, "BCryptGenRandom");
                if (p) memcpy(&b_fn, &p, sizeof(b_fn));
            }
            if (!b_fn) {
                HMODULE h_advapi = wing_win_load_sys32_dll("advapi32.dll");
                if (h_advapi) {
                    FARPROC p = GetProcAddress(h_advapi, "SystemFunction036");
                    if (p) memcpy(&r_fn, &p, sizeof(r_fn));
                }
            }
            cached_bcrypt = b_fn;
            cached_rtl = r_fn;
            wing_atomic_store_rel_i32(&init_state, 2);
        } else {
            while (wing_atomic_load_acq_i32(&init_state) != 2) {
                wing_cpu_pause();
            }
        }
    }

    int64_t off = 0;
    while (off < len) {
        int64_t rem = len - off;
        unsigned long chunk = (rem > 0x40000000LL) ? 0x40000000UL : (unsigned long)rem;
        if (cached_bcrypt) {
            if (cached_bcrypt(NULL, dst + off, chunk, 0x00000002UL) != 0) return 0;
        } else if (cached_rtl) {
            if (!cached_rtl(dst + off, chunk)) return 0;
        } else {
            return 0;
        }
        off += (int64_t)chunk;
    }
    return 1;
}
#endif

int32_t wing_os_random_bytes(wing_bytes_rw dst) {
    if (!dst.data || dst.len <= 0) return 0;
#if defined(_WIN32)
    return wing_win32_random_bytes(dst.data, dst.len);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(dst.data, (size_t)dst.len);
    return 1;
#elif defined(__linux__)
    int64_t off = 0;
    while (off < dst.len) {
        ssize_t n = getrandom(dst.data + off, (size_t)(dst.len - off), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (n == 0) return 0;
        off += (int64_t)n;
    }
    return 1;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int64_t off = 0;
    while (off < dst.len) {
        ssize_t n = read(fd, dst.data + off, (size_t)(dst.len - off));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (n == 0) {
            close(fd);
            return 0;
        }
        off += (int64_t)n;
    }
    close(fd);
    return 1;
#endif
}

#if defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
extern __attribute__((weak)) int64_t lit_prof_enter(wing_bytes_ro name);
extern __attribute__((weak)) void lit_prof_leave(int64_t span_tok);

int64_t wing_prof_enter(wing_bytes_ro name) { return lit_prof_enter ? lit_prof_enter(name) : -1; }

void wing_prof_leave(int64_t span_tok) {
    if (lit_prof_leave) lit_prof_leave(span_tok);
}
#elif !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
__attribute__((weak)) int64_t lit_prof_enter(wing_bytes_ro name) {
    (void)name;
    return -1;
}

__attribute__((weak)) void lit_prof_leave(int64_t span_tok) { (void)span_tok; }

int64_t wing_prof_enter(wing_bytes_ro name) { return lit_prof_enter(name); }

void wing_prof_leave(int64_t span_tok) { lit_prof_leave(span_tok); }
#else
int64_t wing_prof_enter(wing_bytes_ro name) {
    (void)name;
    return -1;
}

void wing_prof_leave(int64_t span_tok) { (void)span_tok; }
#endif

uint64_t wing_rdtsc(void) {
#if defined(_MSC_VER) && defined(_M_ARM64)
    return (uint64_t)_ReadStatusReg(ARM64_CNTVCT);
#elif defined(_MSC_VER) || defined(__x86_64__) || defined(__i386__)
    return (uint64_t)__rdtsc();
#elif defined(__aarch64__)
    uint64_t v = 0;
    __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    return 0;
#endif
}

#if !defined(WING_CTGRIND_VALGRIND)
void wing_ct_declassify(wing_bytes_ro s) { (void)s; }

uint8_t wing_ct_declassify_u8(uint8_t v) { return v; }
#endif

/* =========================================================================
 * Hardware SHA-256 (x86-64 SHA-NI / ARM64 ARMv8-Crypto) + HMAC / HKDF
 * ========================================================================= */

#if !defined(__TINYC__) &&                                                                                             \
    (defined(__SIZEOF_INT128__) || ((defined(__x86_64__) || defined(_M_X64) || defined(_M_ARM64)) &&                   \
                                    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))))
static const uint32_t wing_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t wing_be32_load(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, 4);
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return v;
#elif defined(_MSC_VER)
    return (uint32_t)_byteswap_ulong((unsigned long)v);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(v);
#else
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
#endif
}

static inline void wing_be32_store(uint8_t *p, uint32_t v) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    memcpy(p, &v, 4);
#elif defined(_MSC_VER)
    uint32_t be = (uint32_t)_byteswap_ulong((unsigned long)v);
    memcpy(p, &be, 4);
#elif defined(__GNUC__) || defined(__clang__)
    uint32_t be = __builtin_bswap32(v);
    memcpy(p, &be, 4);
#else
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
#endif
}

static inline uint32_t wing_ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void wing_sha256_blocks_scalar(uint32_t h[8], const uint8_t *p, int64_t nblocks) {
    uint32_t w[64] = {0};
    uint32_t st[8] = {0};
    uint32_t tmp[6] = {0};
    for (int64_t b = 0; b < nblocks; b++, p += 64) {
        for (int i = 0; i < 16; i++)
            w[i] = wing_be32_load(p + 4 * i);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = wing_ror32(w[i - 15], 7) ^ wing_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = wing_ror32(w[i - 2], 17) ^ wing_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        for (int i = 0; i < 8; i++)
            st[i] = h[i];
        for (int i = 0; i < 64; i++) {
            tmp[0] = wing_ror32(st[4], 6) ^ wing_ror32(st[4], 11) ^ wing_ror32(st[4], 25);
            tmp[1] = (st[4] & st[5]) ^ (~st[4] & st[6]);
            tmp[2] = st[7] + tmp[0] + tmp[1] + wing_sha256_k[i] + w[i];
            tmp[3] = wing_ror32(st[0], 2) ^ wing_ror32(st[0], 13) ^ wing_ror32(st[0], 22);
            tmp[4] = (st[0] & st[1]) ^ (st[0] & st[2]) ^ (st[1] & st[2]);
            tmp[5] = tmp[3] + tmp[4];
            st[7] = st[6];
            st[6] = st[5];
            st[5] = st[4];
            st[4] = st[3] + tmp[2];
            st[3] = st[2];
            st[2] = st[1];
            st[1] = st[0];
            st[0] = tmp[2] + tmp[5];
        }
        for (int i = 0; i < 8; i++)
            h[i] += st[i];
    }
    wing_zeroize_raw(w, sizeof(w));
    wing_zeroize_raw(st, sizeof(st));
    wing_zeroize_raw(tmp, sizeof(tmp));
}

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
static WING_SIMD_TARGET_SHA void wing_sha256_blocks_shani(uint32_t state[8], const uint8_t *data, int64_t nblocks) {
    const __m128i shuf_mask = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    __m128i tmp = _mm_loadu_si128((const __m128i *)&state[0]);
    __m128i state1 = _mm_loadu_si128((const __m128i *)&state[4]);
    tmp = _mm_shuffle_epi32(tmp, 0xB1);
    state1 = _mm_shuffle_epi32(state1, 0x1B);
    __m128i state0 = _mm_alignr_epi8(tmp, state1, 8);
    state1 = _mm_blend_epi16(state1, tmp, 0xF0);

    for (int64_t blk = 0; blk < nblocks; blk++, data += 64) {
        __m128i abef_save = state0;
        __m128i cdgh_save = state1;

        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 0)), shuf_mask);
        __m128i msg = _mm_add_epi32(msg0, _mm_set_epi32(0xe9b5dba5, 0xb5c0fbcf, 0x71374491, 0x428a2f98));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 16)), shuf_mask);
        msg = _mm_add_epi32(msg1, _mm_set_epi32(0xab1c5ed5, 0x923f82a4, 0x59f111f1, 0x3956c25b));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);

        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 32)), shuf_mask);
        msg = _mm_add_epi32(msg2, _mm_set_epi32(0x550c7dc3, 0x243185be, 0x12835b01, 0xd807aa98));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);

        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 48)), shuf_mask);
        msg = _mm_add_epi32(msg3, _mm_set_epi32(0xc19bf174, 0x9bdc06a7, 0x80deb1fe, 0x72be5d74));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        tmp = _mm_alignr_epi8(msg3, msg2, 4);
        msg0 = _mm_add_epi32(msg0, tmp);
        msg0 = _mm_sha256msg2_epu32(msg0, msg3);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);

#define WING_SHA_QUAD(m0, m1, m2, m3, k0, k1, k2, k3)                                                                  \
    do {                                                                                                               \
        msg = _mm_add_epi32((m0), _mm_set_epi32((int)(k3), (int)(k2), (int)(k1), (int)(k0)));                          \
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);                                                           \
        tmp = _mm_alignr_epi8((m0), (m3), 4);                                                                          \
        (m1) = _mm_add_epi32((m1), tmp);                                                                               \
        (m1) = _mm_sha256msg2_epu32((m1), (m0));                                                                       \
        msg = _mm_shuffle_epi32(msg, 0x0E);                                                                            \
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);                                                           \
        (m3) = _mm_sha256msg1_epu32((m3), (m0));                                                                       \
    } while (0)

        WING_SHA_QUAD(msg0, msg1, msg2, msg3, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu);
        WING_SHA_QUAD(msg1, msg2, msg3, msg0, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau);
        WING_SHA_QUAD(msg2, msg3, msg0, msg1, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u);
        WING_SHA_QUAD(msg3, msg0, msg1, msg2, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u);
        WING_SHA_QUAD(msg0, msg1, msg2, msg3, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u);
        WING_SHA_QUAD(msg1, msg2, msg3, msg0, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u);
        WING_SHA_QUAD(msg2, msg3, msg0, msg1, 0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u);
        WING_SHA_QUAD(msg3, msg0, msg1, msg2, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u);
        WING_SHA_QUAD(msg0, msg1, msg2, msg3, 0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u);
        WING_SHA_QUAD(msg1, msg2, msg3, msg0, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u);
#undef WING_SHA_QUAD

        msg = _mm_add_epi32(msg2, _mm_set_epi32(0x8cc70208, 0x84c87814, 0x78a5636f, 0x748f82ee));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        tmp = _mm_alignr_epi8(msg2, msg1, 4);
        msg3 = _mm_add_epi32(msg3, tmp);
        msg3 = _mm_sha256msg2_epu32(msg3, msg2);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        msg = _mm_add_epi32(msg3, _mm_set_epi32(0xc67178f2, 0xbef9a3f7, 0xa4506ceb, 0x90befffa));
        state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
        msg = _mm_shuffle_epi32(msg, 0x0E);
        state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    tmp = _mm_shuffle_epi32(state0, 0x1B);
    state1 = _mm_shuffle_epi32(state1, 0xB1);
    state0 = _mm_blend_epi16(tmp, state1, 0xF0);
    state1 = _mm_alignr_epi8(state1, tmp, 8);
    _mm_storeu_si128((__m128i *)&state[0], state0);
    _mm_storeu_si128((__m128i *)&state[4], state1);
}
#endif

#if (defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2))) ||                        \
    (defined(_MSC_VER) && defined(_M_ARM64))
static void wing_sha256_blocks_armv8(uint32_t state[8], const uint8_t *data, int64_t nblocks) {
    uint32x4_t s0 = vld1q_u32(&state[0]);
    uint32x4_t s1 = vld1q_u32(&state[4]);
    for (int64_t blk = 0; blk < nblocks; blk++, data += 64) {
        uint32x4_t s0_save = s0;
        uint32x4_t s1_save = s1;
#if defined(__AARCH64EB__) || defined(__ARMEB__)
        uint32x4_t w0 = vld1q_u32((const uint32_t *)(data + 0));
        uint32x4_t w1 = vld1q_u32((const uint32_t *)(data + 16));
        uint32x4_t w2 = vld1q_u32((const uint32_t *)(data + 32));
        uint32x4_t w3 = vld1q_u32((const uint32_t *)(data + 48));
#else
        uint32x4_t w0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data + 0)));
        uint32x4_t w1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data + 16)));
        uint32x4_t w2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data + 32)));
        uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(data + 48)));
#endif
        for (int r = 0; r < 64; r += 16) {
            uint32x4_t t, prev;
            t = vaddq_u32(w0, vld1q_u32(&wing_sha256_k[r + 0]));
            prev = s0;
            s0 = vsha256hq_u32(s0, s1, t);
            s1 = vsha256h2q_u32(s1, prev, t);
            if (r < 48) w0 = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);

            t = vaddq_u32(w1, vld1q_u32(&wing_sha256_k[r + 4]));
            prev = s0;
            s0 = vsha256hq_u32(s0, s1, t);
            s1 = vsha256h2q_u32(s1, prev, t);
            if (r < 48) w1 = vsha256su1q_u32(vsha256su0q_u32(w1, w2), w3, w0);

            t = vaddq_u32(w2, vld1q_u32(&wing_sha256_k[r + 8]));
            prev = s0;
            s0 = vsha256hq_u32(s0, s1, t);
            s1 = vsha256h2q_u32(s1, prev, t);
            if (r < 48) w2 = vsha256su1q_u32(vsha256su0q_u32(w2, w3), w0, w1);

            t = vaddq_u32(w3, vld1q_u32(&wing_sha256_k[r + 12]));
            prev = s0;
            s0 = vsha256hq_u32(s0, s1, t);
            s1 = vsha256h2q_u32(s1, prev, t);
            if (r < 48) w3 = vsha256su1q_u32(vsha256su0q_u32(w3, w0), w1, w2);
        }
        s0 = vaddq_u32(s0, s0_save);
        s1 = vaddq_u32(s1, s1_save);
    }
    vst1q_u32(&state[0], s0);
    vst1q_u32(&state[4], s1);
}
#endif

static inline int wing_sha256_hw_ready(void) {
#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64)) &&                                                 \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
    return (wing_compress_cpu_caps() & WING_CAP_SHA) != 0;
#elif (defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2))) ||                      \
    (defined(_MSC_VER) && defined(_M_ARM64))
    return (wing_arm64_cpu_caps() & WING_ARM_CAP_SHA2) != 0;
#else
    return 0;
#endif
}

static inline void wing_sha256_compress_any(uint32_t state[8], const uint8_t *data, int64_t nblocks) {
    if (nblocks <= 0) return;
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
    if (wing_compress_cpu_caps() & WING_CAP_SHA) {
        wing_sha256_blocks_shani(state, data, nblocks);
        return;
    }
#elif (defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2))) ||                      \
    (defined(_MSC_VER) && defined(_M_ARM64))
    if (wing_arm64_cpu_caps() & WING_ARM_CAP_SHA2) {
        wing_sha256_blocks_armv8(state, data, nblocks);
        return;
    }
#endif
    wing_sha256_blocks_scalar(state, data, nblocks);
}

static void wing_sha256_raw(const uint8_t *data, int64_t len, uint8_t out32[32]) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    int64_t full = len >> 6;
    if (full > 0) wing_sha256_compress_any(h, data, full);
    int64_t rem = len & 63;
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    if (rem > 0) memcpy(tail, data + (full << 6), (size_t)rem);
    tail[rem] = 0x80;
    int64_t tblocks = (rem >= 56) ? 2 : 1;
    uint64_t bits = (uint64_t)len << 3;
    int64_t len_off = tblocks * 64 - 8;
    for (int i = 0; i < 8; i++)
        tail[len_off + i] = (uint8_t)(bits >> (56 - 8 * i));
    wing_sha256_compress_any(h, tail, tblocks);
    for (int i = 0; i < 8; i++)
        wing_be32_store(out32 + 4 * i, h[i]);
    wing_zeroize_raw(tail, sizeof(tail));
    wing_zeroize_raw(h, sizeof(h));
}

static void wing_hmac_sha256_raw(const uint8_t *key, int64_t key_len, const uint8_t *p1, int64_t l1, const uint8_t *p2,
                                 int64_t l2, const uint8_t *p3, int64_t l3, uint8_t out32[32]) {
    uint8_t kbuf[64];
    memset(kbuf, 0, sizeof(kbuf));
    if (key_len > 64) {
        wing_sha256_raw(key, key_len, kbuf);
    } else if (key_len > 0) {
        memcpy(kbuf, key, (size_t)key_len);
    }
    uint8_t pad[64];
    for (int i = 0; i < 64; i++)
        pad[i] = kbuf[i] ^ 0x36u;

    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    wing_sha256_compress_any(h, pad, 1);

    uint8_t blk[128];
    int64_t used = 0;
    uint64_t total = 64;
    const uint8_t *pts[3] = {p1, p2, p3};
    int64_t lens[3] = {l1, l2, l3};
    for (int s = 0; s < 3; s++) {
        const uint8_t *src = pts[s];
        int64_t n = lens[s];
        if (!src || n <= 0) continue;
        total += (uint64_t)n;
        if (used > 0) {
            int64_t need = 64 - used;
            int64_t take = n < need ? n : need;
            memcpy(blk + used, src, (size_t)take);
            used += take;
            src += take;
            n -= take;
            if (used == 64) {
                wing_sha256_compress_any(h, blk, 1);
                used = 0;
            }
        }
        int64_t nb = n >> 6;
        if (nb > 0) {
            wing_sha256_compress_any(h, src, nb);
            src += nb << 6;
            n &= 63;
        }
        if (n > 0) {
            memcpy(blk, src, (size_t)n);
            used = n;
        }
    }
    memset(blk + used, 0, (size_t)(128 - used));
    blk[used] = 0x80;
    int64_t tblocks = (used >= 56) ? 2 : 1;
    uint64_t bits = total << 3;
    int64_t len_off = tblocks * 64 - 8;
    for (int i = 0; i < 8; i++)
        blk[len_off + i] = (uint8_t)(bits >> (56 - 8 * i));
    wing_sha256_compress_any(h, blk, tblocks);

    uint8_t inner[32];
    for (int i = 0; i < 8; i++)
        wing_be32_store(inner + 4 * i, h[i]);

    for (int i = 0; i < 64; i++)
        pad[i] = kbuf[i] ^ 0x5cu;
    uint32_t oh[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    wing_sha256_compress_any(oh, pad, 1);
    memset(blk, 0, 64);
    memcpy(blk, inner, 32);
    blk[32] = 0x80;
    uint64_t obits = 96ULL << 3;
    for (int i = 0; i < 8; i++)
        blk[56 + i] = (uint8_t)(obits >> (56 - 8 * i));
    wing_sha256_compress_any(oh, blk, 1);
    for (int i = 0; i < 8; i++)
        wing_be32_store(out32 + 4 * i, oh[i]);

    wing_zeroize_raw(kbuf, sizeof(kbuf));
    wing_zeroize_raw(pad, sizeof(pad));
    wing_zeroize_raw(blk, sizeof(blk));
    wing_zeroize_raw(inner, sizeof(inner));
    wing_zeroize_raw(h, sizeof(h));
    wing_zeroize_raw(oh, sizeof(oh));
}
#endif

int64_t wing_sha256_blocks_hw(uint32_t *state, wing_bytes_ro blocks) {
    if (!state || !blocks.data || blocks.len < 64) return 0;
#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64)) &&                                                 \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
    if (wing_compress_cpu_caps() & WING_CAP_SHA) {
        int64_t nb = blocks.len >> 6;
        wing_sha256_blocks_shani(state, blocks.data, nb);
        return nb << 6;
    }
#elif (defined(__aarch64__) && (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_SHA2))) ||                      \
    (defined(_MSC_VER) && defined(_M_ARM64))
    if (wing_arm64_cpu_caps() & WING_ARM_CAP_SHA2) {
        int64_t nb = blocks.len >> 6;
        wing_sha256_blocks_armv8(state, blocks.data, nb);
        return nb << 6;
    }
#endif
    return 0;
}

int32_t wing_sha256_oneshot_hw(wing_bytes_ro data, wing_bytes_rw out32) {
    if (!out32.data || out32.len < 32 || data.len < 0 || (data.len > 0 && !data.data)) return 0;
    if (wing_sha256_hw_ready()) {
        wing_sha256_raw(data.data, data.len, out32.data);
        return 1;
    }
    return 0;
}

int32_t wing_hmac_sha256_hw(wing_bytes_ro key, wing_bytes_ro p1, wing_bytes_ro p2, wing_bytes_ro p3,
                            wing_bytes_rw out32) {
    if (!out32.data || out32.len < 32 || key.len < 0 || (key.len > 0 && !key.data)) return 0;
    if (p1.len < 0 || (p1.len > 0 && !p1.data) || p2.len < 0 || (p2.len > 0 && !p2.data) || p3.len < 0 ||
        (p3.len > 0 && !p3.data)) {
        return 0;
    }
    if (wing_sha256_hw_ready()) {
        wing_hmac_sha256_raw(key.data, key.len, p1.data, p1.len, p2.data, p2.len, p3.data, p3.len, out32.data);
        return 1;
    }
    return 0;
}

int32_t wing_hkdf_expand_sha256_hw(wing_bytes_ro prk, wing_bytes_ro info, wing_bytes_rw out) {
    if (!prk.data || prk.len < 32 || !out.data || out.len <= 0 || out.len > 255 * 32) return 0;
    if (info.len < 0 || (info.len > 0 && !info.data)) return 0;
    if (wing_sha256_hw_ready()) {
        uint8_t prev[32];
        int64_t prev_len = 0;
        int64_t pos = 0;
        uint8_t ctr = 1;
        while (pos < out.len) {
            wing_hmac_sha256_raw(prk.data, prk.len, prev, prev_len, info.data, info.len, &ctr, 1, prev);
            prev_len = 32;
            int64_t rem = out.len - pos;
            int64_t take = rem < 32 ? rem : 32;
            memcpy(out.data + pos, prev, (size_t)take);
            pos += take;
            ctr++;
        }
        wing_zeroize_raw(prev, sizeof(prev));
        return 1;
    }
    return 0;
}

/* =========================================================================
 * Constant-time 5x51-bit Curve25519 / X25519 (RFC 7748) + 32x8 Edwards Niels
 * fixed-basepoint table with BMI2+ADX dispatch
 * ========================================================================= */

#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
typedef unsigned __int128 wing_u128;

#if defined(__GNUC__) || defined(__clang__)
#define WING_ALWAYS_INLINE static inline __attribute__((always_inline))
#define WING_NOINLINE static __attribute__((noinline))
#else
#define WING_ALWAYS_INLINE static inline
#define WING_NOINLINE static
#endif

WING_ALWAYS_INLINE uint64_t wing_le64_load(const uint8_t *p) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#if defined(_MSC_VER)
    uint64_t v = 0;
    memcpy(&v, p, 8);
    return (uint64_t)_byteswap_uint64(v);
#elif defined(__GNUC__) || defined(__clang__)
    uint64_t v = 0;
    memcpy(&v, p, 8);
    return __builtin_bswap64(v);
#else
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
#endif
#else
    uint64_t v = 0;
    memcpy(&v, p, 8);
    return v;
#endif
}

WING_ALWAYS_INLINE void wing_le64_store(uint8_t *p, uint64_t v) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#if defined(_MSC_VER)
    uint64_t le = (uint64_t)_byteswap_uint64(v);
    memcpy(p, &le, 8);
#elif defined(__GNUC__) || defined(__clang__)
    uint64_t le = __builtin_bswap64(v);
    memcpy(p, &le, 8);
#else
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
#endif
#else
    memcpy(p, &v, 8);
#endif
}

WING_ALWAYS_INLINE uint64_t wing_be64_load(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, 8);
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return v;
#elif defined(_MSC_VER)
    return (uint64_t)_byteswap_uint64(v);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(v);
#else
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
#endif
}

WING_ALWAYS_INLINE void wing_be64_store(uint8_t *p, uint64_t v) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    memcpy(p, &v, 8);
#elif defined(_MSC_VER)
    uint64_t be = (uint64_t)_byteswap_uint64(v);
    memcpy(p, &be, 8);
#elif defined(__GNUC__) || defined(__clang__)
    uint64_t be = __builtin_bswap64(v);
    memcpy(p, &be, 8);
#else
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
#endif
}

#define FE51_MASK 0x7ffffffffffffULL

WING_ALWAYS_INLINE void fe51_add(uint64_t r[5], const uint64_t a[5], const uint64_t b[5]) {
    r[0] = a[0] + b[0];
    r[1] = a[1] + b[1];
    r[2] = a[2] + b[2];
    r[3] = a[3] + b[3];
    r[4] = a[4] + b[4];
}

WING_ALWAYS_INLINE void fe51_sub_lazy(uint64_t r[5], const uint64_t a[5], const uint64_t b[5]) {
    r[0] = a[0] + 0xfffffffffffdaULL - b[0];
    r[1] = a[1] + 0xffffffffffffeULL - b[1];
    r[2] = a[2] + 0xffffffffffffeULL - b[2];
    r[3] = a[3] + 0xffffffffffffeULL - b[3];
    r[4] = a[4] + 0xffffffffffffeULL - b[4];
}

WING_ALWAYS_INLINE void fe51_sub(uint64_t r[5], const uint64_t a[5], const uint64_t b[5]) {
    uint64_t v0 = a[0] + 0x7ffffffffffed0ULL - b[0];
    uint64_t v1 = a[1] + 0x7ffffffffffff0ULL - b[1];
    uint64_t v2 = a[2] + 0x7ffffffffffff0ULL - b[2];
    uint64_t v3 = a[3] + 0x7ffffffffffff0ULL - b[3];
    uint64_t v4 = a[4] + 0x7ffffffffffff0ULL - b[4];
    r[0] = (v0 & FE51_MASK) + 19ULL * (v4 >> 51);
    r[1] = (v1 & FE51_MASK) + (v0 >> 51);
    r[2] = (v2 & FE51_MASK) + (v1 >> 51);
    r[3] = (v3 & FE51_MASK) + (v2 >> 51);
    r[4] = (v4 & FE51_MASK) + (v3 >> 51);
}

WING_ALWAYS_INLINE void fe51_mul(uint64_t r[5], const uint64_t f[5], const uint64_t g[5]) {
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    uint64_t g1_19 = 19ULL * g1, g2_19 = 19ULL * g2, g3_19 = 19ULL * g3, g4_19 = 19ULL * g4;

    wing_u128 c0 = (wing_u128)f0 * g0 + (wing_u128)f1 * g4_19 + (wing_u128)f2 * g3_19 + (wing_u128)f3 * g2_19 +
                   (wing_u128)f4 * g1_19;
    wing_u128 c1 =
        (wing_u128)f0 * g1 + (wing_u128)f1 * g0 + (wing_u128)f2 * g4_19 + (wing_u128)f3 * g3_19 + (wing_u128)f4 * g2_19;
    wing_u128 c2 =
        (wing_u128)f0 * g2 + (wing_u128)f1 * g1 + (wing_u128)f2 * g0 + (wing_u128)f3 * g4_19 + (wing_u128)f4 * g3_19;
    wing_u128 c3 =
        (wing_u128)f0 * g3 + (wing_u128)f1 * g2 + (wing_u128)f2 * g1 + (wing_u128)f3 * g0 + (wing_u128)f4 * g4_19;
    wing_u128 c4 =
        (wing_u128)f0 * g4 + (wing_u128)f1 * g3 + (wing_u128)f2 * g2 + (wing_u128)f3 * g1 + (wing_u128)f4 * g0;

    uint64_t r0 = (uint64_t)c0 & FE51_MASK;
    c1 += (uint64_t)(c0 >> 51);
    uint64_t r1 = (uint64_t)c1 & FE51_MASK;
    c2 += (uint64_t)(c1 >> 51);
    uint64_t r2 = (uint64_t)c2 & FE51_MASK;
    c3 += (uint64_t)(c2 >> 51);
    uint64_t r3 = (uint64_t)c3 & FE51_MASK;
    c4 += (uint64_t)(c3 >> 51);
    uint64_t r4 = (uint64_t)c4 & FE51_MASK;
    uint64_t s0 = r0 + 19ULL * (uint64_t)(c4 >> 51);
    r[0] = s0 & FE51_MASK;
    r[1] = r1 + (s0 >> 51);
    r[2] = r2;
    r[3] = r3;
    r[4] = r4;
}

WING_ALWAYS_INLINE void fe51_sqr(uint64_t r[5], const uint64_t f[5]) {
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t f0_2 = 2ULL * f0, f1_2 = 2ULL * f1;
    uint64_t f3_19 = 19ULL * f3, f4_19 = 19ULL * f4;
    uint64_t f3_38 = 38ULL * f3, f4_38 = 38ULL * f4;

    wing_u128 c0 = (wing_u128)f0 * f0 + (wing_u128)f1 * f4_38 + (wing_u128)f2 * f3_38;
    wing_u128 c1 = (wing_u128)f0_2 * f1 + (wing_u128)f2 * f4_38 + (wing_u128)f3 * f3_19;
    wing_u128 c2 = (wing_u128)f0_2 * f2 + (wing_u128)f1 * f1 + (wing_u128)f3 * f4_38;
    wing_u128 c3 = (wing_u128)f0_2 * f3 + (wing_u128)f1_2 * f2 + (wing_u128)f4 * f4_19;
    wing_u128 c4 = (wing_u128)f0_2 * f4 + (wing_u128)f1_2 * f3 + (wing_u128)f2 * f2;

    uint64_t r0 = (uint64_t)c0 & FE51_MASK;
    c1 += (uint64_t)(c0 >> 51);
    uint64_t r1 = (uint64_t)c1 & FE51_MASK;
    c2 += (uint64_t)(c1 >> 51);
    uint64_t r2 = (uint64_t)c2 & FE51_MASK;
    c3 += (uint64_t)(c2 >> 51);
    uint64_t r3 = (uint64_t)c3 & FE51_MASK;
    c4 += (uint64_t)(c3 >> 51);
    uint64_t r4 = (uint64_t)c4 & FE51_MASK;
    uint64_t s0 = r0 + 19ULL * (uint64_t)(c4 >> 51);
    r[0] = s0 & FE51_MASK;
    r[1] = r1 + (s0 >> 51);
    r[2] = r2;
    r[3] = r3;
    r[4] = r4;
}

WING_ALWAYS_INLINE void fe51_mul_a24(uint64_t r[5], const uint64_t f[5]) {
    const uint64_t a24 = 121665ULL;
    wing_u128 c0 = (wing_u128)f[0] * a24;
    wing_u128 c1 = (wing_u128)f[1] * a24;
    wing_u128 c2 = (wing_u128)f[2] * a24;
    wing_u128 c3 = (wing_u128)f[3] * a24;
    wing_u128 c4 = (wing_u128)f[4] * a24;
    uint64_t r0 = (uint64_t)c0 & FE51_MASK;
    c1 += (uint64_t)(c0 >> 51);
    uint64_t r1 = (uint64_t)c1 & FE51_MASK;
    c2 += (uint64_t)(c1 >> 51);
    uint64_t r2 = (uint64_t)c2 & FE51_MASK;
    c3 += (uint64_t)(c2 >> 51);
    uint64_t r3 = (uint64_t)c3 & FE51_MASK;
    c4 += (uint64_t)(c3 >> 51);
    uint64_t r4 = (uint64_t)c4 & FE51_MASK;
    uint64_t s0 = r0 + 19ULL * (uint64_t)(c4 >> 51);
    r[0] = s0 & FE51_MASK;
    r[1] = r1 + (s0 >> 51);
    r[2] = r2;
    r[3] = r3;
    r[4] = r4;
}

WING_ALWAYS_INLINE void fe51_sqrn(uint64_t r[5], const uint64_t a[5], int n) {
    memcpy(r, a, 40);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 1
#endif
    for (int i = 0; i < n; i++)
        fe51_sqr(r, r);
}

WING_ALWAYS_INLINE void fe51_inv_body(uint64_t out[5], const uint64_t z[5]) {
    uint64_t z2[5], z9[5], z11[5], z_5_0[5], z_10_0[5], z_20_0[5], z_40_0[5], z_50_0[5], z_100_0[5], t[5];
    fe51_sqr(z2, z);
    fe51_sqrn(t, z2, 2);
    fe51_mul(z9, t, z);
    fe51_mul(z11, z9, z2);
    fe51_sqr(t, z11);
    fe51_mul(z_5_0, t, z9);
    fe51_sqrn(t, z_5_0, 5);
    fe51_mul(z_10_0, t, z_5_0);
    fe51_sqrn(t, z_10_0, 10);
    fe51_mul(z_20_0, t, z_10_0);
    fe51_sqrn(t, z_20_0, 20);
    fe51_mul(z_40_0, t, z_20_0);
    fe51_sqrn(t, z_40_0, 10);
    fe51_mul(z_50_0, t, z_10_0);
    fe51_sqrn(t, z_50_0, 50);
    fe51_mul(z_100_0, t, z_50_0);
    fe51_sqrn(t, z_100_0, 100);
    fe51_mul(t, t, z_100_0);
    fe51_sqrn(t, t, 50);
    fe51_mul(t, t, z_50_0);
    fe51_sqrn(t, t, 5);
    fe51_mul(out, t, z11);
    wing_zeroize_raw(z2, sizeof(z2));
    wing_zeroize_raw(z9, sizeof(z9));
    wing_zeroize_raw(z11, sizeof(z11));
    wing_zeroize_raw(z_5_0, sizeof(z_5_0));
    wing_zeroize_raw(z_10_0, sizeof(z_10_0));
    wing_zeroize_raw(z_20_0, sizeof(z_20_0));
    wing_zeroize_raw(z_40_0, sizeof(z_40_0));
    wing_zeroize_raw(z_50_0, sizeof(z_50_0));
    wing_zeroize_raw(z_100_0, sizeof(z_100_0));
    wing_zeroize_raw(t, sizeof(t));
}

WING_NOINLINE void fe51_inv_gen(uint64_t out[5], const uint64_t z[5]) { fe51_inv_body(out, z); }
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
WING_NOINLINE WING_SIMD_TARGET_BMI2_ADX void fe51_inv_bmi2(uint64_t out[5], const uint64_t z[5]) {
    fe51_inv_body(out, z);
}
#endif
static inline void fe51_inv(uint64_t out[5], const uint64_t z[5]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        fe51_inv_bmi2(out, z);
        return;
    }
#endif
    fe51_inv_gen(out, z);
}

WING_ALWAYS_INLINE void fe51_frombytes(uint64_t r[5], const uint8_t s[32]) {
    uint64_t l0 = wing_le64_load(s + 0);
    uint64_t l1 = wing_le64_load(s + 8);
    uint64_t l2 = wing_le64_load(s + 16);
    uint64_t l3 = wing_le64_load(s + 24);
    r[0] = l0 & FE51_MASK;
    r[1] = ((l0 >> 51) | (l1 << 13)) & FE51_MASK;
    r[2] = ((l1 >> 38) | (l2 << 26)) & FE51_MASK;
    r[3] = ((l2 >> 25) | (l3 << 39)) & FE51_MASK;
    r[4] = (l3 >> 12) & FE51_MASK;
}

WING_ALWAYS_INLINE void fe51_tobytes(uint8_t out[32], const uint64_t h[5]) {
    uint64_t t0 = h[0], t1 = h[1], t2 = h[2], t3 = h[3], t4 = h[4];
    for (int i = 0; i < 2; i++) {
        t1 += t0 >> 51;
        t0 &= FE51_MASK;
        t2 += t1 >> 51;
        t1 &= FE51_MASK;
        t3 += t2 >> 51;
        t2 &= FE51_MASK;
        t4 += t3 >> 51;
        t3 &= FE51_MASK;
        t0 += 19ULL * (t4 >> 51);
        t4 &= FE51_MASK;
    }
    uint64_t q = (t0 + 19ULL) >> 51;
    q = (t1 + q) >> 51;
    q = (t2 + q) >> 51;
    q = (t3 + q) >> 51;
    q = wing_ct_barrier_u64((t4 + q) >> 51);
    t0 += 19ULL * q;
    t1 += t0 >> 51;
    t0 &= FE51_MASK;
    t2 += t1 >> 51;
    t1 &= FE51_MASK;
    t3 += t2 >> 51;
    t2 &= FE51_MASK;
    t4 += t3 >> 51;
    t3 &= FE51_MASK;
    t4 &= FE51_MASK;

    wing_le64_store(out + 0, t0 | (t1 << 51));
    wing_le64_store(out + 8, (t1 >> 13) | (t2 << 38));
    wing_le64_store(out + 16, (t2 >> 26) | (t3 << 25));
    wing_le64_store(out + 24, (t3 >> 39) | (t4 << 12));
}

WING_ALWAYS_INLINE void fe51_cswap(uint64_t swap, uint64_t a[5], uint64_t b[5]) {
    uint64_t mask = wing_ct_barrier_u64(0ULL - (swap & 1ULL));
    for (int i = 0; i < 5; i++) {
        uint64_t t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

WING_ALWAYS_INLINE void wing_x25519_core(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t e[32];
    memcpy(e, scalar, 32);
    e[0] &= 248u;
    e[31] &= 127u;
    e[31] |= 64u;

    uint64_t x1[5], x2[5] = {1, 0, 0, 0, 0}, z2[5] = {0, 0, 0, 0, 0}, x3[5], z3[5] = {1, 0, 0, 0, 0};
    fe51_frombytes(x1, point);
    memcpy(x3, x1, sizeof(x1));

    uint64_t A[5], AA[5], B[5], BB[5], E[5], C[5], D[5], DA[5], CB[5], T[5];
    uint64_t swap = 0;
    for (int t = 254; t >= 0; t--) {
        uint64_t k_t = (uint64_t)((e[t >> 3] >> (t & 7)) & 1u);
        swap ^= k_t;
        fe51_cswap(swap, x2, x3);
        fe51_cswap(swap, z2, z3);
        swap = k_t;

        fe51_add(A, x2, z2);
        fe51_sqr(AA, A);
        fe51_sub_lazy(B, x2, z2);
        fe51_sqr(BB, B);
        fe51_sub_lazy(E, AA, BB);
        fe51_add(C, x3, z3);
        fe51_sub_lazy(D, x3, z3);
        fe51_mul(DA, D, A);
        fe51_mul(CB, C, B);
        fe51_add(T, DA, CB);
        fe51_sqr(x3, T);
        fe51_sub_lazy(T, DA, CB);
        fe51_sqr(T, T);
        fe51_mul(z3, x1, T);
        fe51_mul(x2, AA, BB);
        fe51_mul_a24(T, E);
        fe51_add(T, AA, T);
        fe51_mul(z2, E, T);
    }
    fe51_cswap(swap, x2, x3);
    fe51_cswap(swap, z2, z3);

    fe51_inv(z2, z2);
    fe51_mul(x2, x2, z2);
    fe51_tobytes(out, x2);

    wing_zeroize_raw(e, sizeof(e));
    wing_zeroize_raw(x1, sizeof(x1));
    wing_zeroize_raw(x2, sizeof(x2));
    wing_zeroize_raw(z2, sizeof(z2));
    wing_zeroize_raw(x3, sizeof(x3));
    wing_zeroize_raw(z3, sizeof(z3));
    wing_zeroize_raw(A, sizeof(A));
    wing_zeroize_raw(AA, sizeof(AA));
    wing_zeroize_raw(B, sizeof(B));
    wing_zeroize_raw(BB, sizeof(BB));
    wing_zeroize_raw(E, sizeof(E));
    wing_zeroize_raw(C, sizeof(C));
    wing_zeroize_raw(D, sizeof(D));
    wing_zeroize_raw(DA, sizeof(DA));
    wing_zeroize_raw(CB, sizeof(CB));
    wing_zeroize_raw(T, sizeof(T));
}

/* Precomputed 32 x 8 Edwards25519 Niels fixed-basepoint table for ultra-fast x25519_base(scalar):
 * tbl[j][d-1] = (y+x, y-x, 2*d*x*y) for d * 16^(2*j) * B, j = 0..31, d = 1..8 (~30.7 KiB in L1d). */
typedef struct {
    uint64_t ypx[5];
    uint64_t ymx[5];
    uint64_t xy2d[5];
} ed25519_niels;

typedef struct {
    uint64_t x[5], y[5], z[5], t[5];
} ed25519_ext;

static const uint64_t ED25519_2D[5] = {0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL, 0x6738cc7407977ULL,
                                       0x2406d9dc56dffULL};
static const uint64_t ED25519_BX[5] = {0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL, 0x1ff60527118feULL,
                                       0x216936d3cd6e5ULL};
static const uint64_t ED25519_BY[5] = {0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL, 0x3333333333333ULL,
                                       0x6666666666666ULL};
static const uint64_t ED25519_BT[5] = {0x68ab3a5b7dda3ULL, 0x00eea2a5eadbbULL, 0x2af8df483c27eULL, 0x332b375274732ULL,
                                       0x67875f0fd78b7ULL};

static ed25519_niels g_ed25519_base_tbl[32][8];
static int g_ed25519_base_ready = 0;

static inline void ed25519_ext_dbl(ed25519_ext *r, const ed25519_ext *p) {
    uint64_t a[5], b[5], c[5], e[5], g[5], f[5], h[5], t[5];
    fe51_sqr(a, p->x);
    fe51_sqr(b, p->y);
    fe51_sqr(c, p->z);
    fe51_add(c, c, c);
    fe51_add(t, p->x, p->y);
    fe51_sqr(e, t);
    fe51_add(g, a, b);
    fe51_sub(e, e, g);
    fe51_sub(h, b, a);
    fe51_sub(f, c, h);
    fe51_mul(r->x, e, f);
    fe51_mul(r->y, g, h);
    fe51_mul(r->t, e, g);
    fe51_mul(r->z, f, h);
}

static inline void ed25519_ext_add(ed25519_ext *r, const ed25519_ext *p, const ed25519_ext *q) {
    uint64_t ypx1[5], ymx1[5], ypx2[5], ymx2[5], a[5], b[5], c[5], d[5], e[5], f[5], g[5], h[5];
    fe51_sub(ymx1, p->y, p->x);
    fe51_add(ypx1, p->y, p->x);
    fe51_sub(ymx2, q->y, q->x);
    fe51_add(ypx2, q->y, q->x);
    fe51_mul(a, ymx1, ymx2);
    fe51_mul(b, ypx1, ypx2);
    fe51_mul(c, p->t, q->t);
    fe51_mul(c, c, ED25519_2D);
    fe51_mul(d, p->z, q->z);
    fe51_add(d, d, d);
    fe51_sub(e, b, a);
    fe51_sub(f, d, c);
    fe51_add(g, d, c);
    fe51_add(h, b, a);
    fe51_mul(r->x, e, f);
    fe51_mul(r->y, g, h);
    fe51_mul(r->t, e, h);
    fe51_mul(r->z, f, g);
}

WING_ALWAYS_INLINE void ed25519_add_niels(ed25519_ext *r, const ed25519_ext *p, const ed25519_niels *q) {
    uint64_t ypx[5], ymx[5], a[5], b[5], c[5], d[5], e[5], f[5], g[5], h[5];
    fe51_sub_lazy(ymx, p->y, p->x);
    fe51_add(ypx, p->y, p->x);
    fe51_mul(a, ymx, q->ymx);
    fe51_mul(b, ypx, q->ypx);
    fe51_mul(c, p->t, q->xy2d);
    fe51_add(d, p->z, p->z);
    fe51_sub_lazy(e, b, a);
    fe51_sub_lazy(f, d, c);
    fe51_add(g, d, c);
    fe51_add(h, b, a);
    fe51_mul(r->x, e, f);
    fe51_mul(r->y, g, h);
    fe51_mul(r->t, e, h);
    fe51_mul(r->z, f, g);
}

static void ed25519_init_base_table_once(void) {
    if (wing_atomic_load_acq_i32(&g_ed25519_base_ready) == 2) return;
    if (!wing_atomic_cas_i32(&g_ed25519_base_ready, 0, 1)) {
        while (wing_atomic_load_acq_i32(&g_ed25519_base_ready) != 2) {
            wing_cpu_pause();
        }
        return;
    }

    ed25519_ext base;
    memcpy(base.x, ED25519_BX, 40);
    memcpy(base.y, ED25519_BY, 40);
    memset(base.z, 0, 40);
    base.z[0] = 1;
    memcpy(base.t, ED25519_BT, 40);

    ed25519_ext pts[32][8];
    for (int j = 0; j < 32; j++) {
        pts[j][0] = base;
        for (int d = 1; d < 8; d++) {
            ed25519_ext_add(&pts[j][d], &pts[j][d - 1], &base);
        }
        for (int s = 0; s < 8; s++)
            ed25519_ext_dbl(&base, &base);
    }

    /* Batch invert all 256 Z coordinates -> affine Niels form (y+x, y-x, 2dxy). */
    uint64_t pref[256][5];
    memcpy(pref[0], pts[0][0].z, 40);
    for (int i = 1; i < 256; i++)
        fe51_mul(pref[i], pref[i - 1], pts[i / 8][i % 8].z);
    uint64_t inv_all[5];
    fe51_inv(inv_all, pref[255]);
    for (int i = 255; i >= 0; i--) {
        uint64_t zinv[5], ax[5], ay[5], xy[5];
        if (i > 0) {
            fe51_mul(zinv, inv_all, pref[i - 1]);
            fe51_mul(inv_all, inv_all, pts[i / 8][i % 8].z);
        } else {
            memcpy(zinv, inv_all, 40);
        }
        fe51_mul(ax, pts[i / 8][i % 8].x, zinv);
        fe51_mul(ay, pts[i / 8][i % 8].y, zinv);
        fe51_add(g_ed25519_base_tbl[i / 8][i % 8].ypx, ay, ax);
        fe51_sub(g_ed25519_base_tbl[i / 8][i % 8].ymx, ay, ax);
        fe51_mul(xy, ax, ay);
        fe51_mul(g_ed25519_base_tbl[i / 8][i % 8].xy2d, xy, ED25519_2D);
    }

    wing_atomic_store_rel_i32(&g_ed25519_base_ready, 2);
}

WING_ALWAYS_INLINE void ed25519_select_niels(ed25519_niels *out, int pos, int8_t b) {
    uint32_t bneg32 = (uint32_t)((uint8_t)b >> 7);
    uint32_t mask = 0U - bneg32;
    uint32_t bu = (uint32_t)(int32_t)b;
    uint64_t bneg = (uint64_t)bneg32;
    uint64_t babs = (uint64_t)((bu ^ mask) - mask);
    /* Start with identity Niels (1, 1, 0). */
    memset(out, 0, sizeof(*out));
    out->ypx[0] = 1;
    out->ymx[0] = 1;
    for (uint64_t i = 1; i <= 8; i++) {
        uint64_t diff = babs ^ i;
        uint64_t eq = wing_ct_barrier_u64(((diff | (0ULL - diff)) >> 63) ^ 1ULL);
        uint64_t m = 0ULL - eq;
        for (int k = 0; k < 5; k++) {
            out->ypx[k] ^= m & (out->ypx[k] ^ g_ed25519_base_tbl[pos][i - 1].ypx[k]);
            out->ymx[k] ^= m & (out->ymx[k] ^ g_ed25519_base_tbl[pos][i - 1].ymx[k]);
            out->xy2d[k] ^= m & (out->xy2d[k] ^ g_ed25519_base_tbl[pos][i - 1].xy2d[k]);
        }
    }
    /* Negate point in Niels form: swap (ypx, ymx) and negate xy2d. */
    uint64_t neg_xy2d[5], zero[5] = {0, 0, 0, 0, 0};
    fe51_sub(neg_xy2d, zero, out->xy2d);
    fe51_cswap(bneg, out->ypx, out->ymx);
    uint64_t nm = wing_ct_barrier_u64(0ULL - (bneg & 1ULL));
    for (int k = 0; k < 5; k++)
        out->xy2d[k] ^= nm & (out->xy2d[k] ^ neg_xy2d[k]);
    wing_zeroize_raw(neg_xy2d, sizeof(neg_xy2d));
}

WING_ALWAYS_INLINE void wing_x25519_base_core(uint8_t out[32], const uint8_t scalar[32]) {
    uint8_t e[32];
    memcpy(e, scalar, 32);
    e[0] &= 248u;
    e[31] &= 127u;
    e[31] |= 64u;

    int8_t digits[64];
    for (int i = 0; i < 32; i++) {
        digits[2 * i] = (int8_t)(e[i] & 15u);
        digits[2 * i + 1] = (int8_t)(e[i] >> 4);
    }
    int8_t carry = 0;
    for (int i = 0; i < 63; i++) {
        digits[i] += carry;
        carry = (int8_t)((digits[i] + 8) >> 4);
        digits[i] -= (int8_t)(carry * 16);
    }
    digits[63] += carry;

    ed25519_ext acc = {{0, 0, 0, 0, 0}, {1, 0, 0, 0, 0}, {1, 0, 0, 0, 0}, {0, 0, 0, 0, 0}};
    ed25519_niels t;
    for (int j = 0; j < 32; j++) {
        ed25519_select_niels(&t, j, digits[2 * j + 1]);
        ed25519_add_niels(&acc, &acc, &t);
    }
    for (int s = 0; s < 4; s++)
        ed25519_ext_dbl(&acc, &acc);
    for (int j = 0; j < 32; j++) {
        ed25519_select_niels(&t, j, digits[2 * j]);
        ed25519_add_niels(&acc, &acc, &t);
    }

    /* Birational map from Edwards (Y : Z) to Montgomery u = (Z + Y) / (Z - Y) mod p. */
    uint64_t num[5], den[5], inv_den[5], u[5];
    fe51_add(num, acc.z, acc.y);
    fe51_sub(den, acc.z, acc.y);
    fe51_inv(inv_den, den);
    fe51_mul(u, num, inv_den);
    fe51_tobytes(out, u);

    wing_zeroize_raw(e, sizeof(e));
    wing_zeroize_raw(digits, sizeof(digits));
    wing_zeroize_raw(&acc, sizeof(acc));
    wing_zeroize_raw(&t, sizeof(t));
    wing_zeroize_raw(num, sizeof(num));
    wing_zeroize_raw(den, sizeof(den));
    wing_zeroize_raw(inv_den, sizeof(inv_den));
    wing_zeroize_raw(u, sizeof(u));
}

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
static WING_SIMD_TARGET_BMI2_ADX void wing_x25519_bmi2(uint8_t out[32], const uint8_t scalar[32],
                                                       const uint8_t point[32]) {
    wing_x25519_core(out, scalar, point);
}
static WING_SIMD_TARGET_BMI2_ADX void wing_x25519_base_bmi2(uint8_t out[32], const uint8_t scalar[32]) {
    wing_x25519_base_core(out, scalar);
}
#endif

static void wing_x25519_dispatch(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        wing_x25519_bmi2(out, scalar, point);
        return;
    }
#endif
    wing_x25519_core(out, scalar, point);
}

static void wing_x25519_base_dispatch(uint8_t out[32], const uint8_t scalar[32]) {
    ed25519_init_base_table_once();
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        wing_x25519_base_bmi2(out, scalar);
        return;
    }
#endif
    wing_x25519_base_core(out, scalar);
}
#endif /* __SIZEOF_INT128__ */

int32_t wing_x25519_scalarmult(wing_bytes_ro scalar, wing_bytes_ro point, wing_bytes_rw out) {
    if (!scalar.data || scalar.len != 32 || !point.data || point.len != 32 || !out.data || out.len != 32) return 0;
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    wing_x25519_dispatch(out.data, scalar.data, point.data);
    return 1;
#else
    return 0;
#endif
}

int32_t wing_x25519_base(wing_bytes_ro scalar, wing_bytes_rw out) {
    if (!scalar.data || scalar.len != 32 || !out.data || out.len != 32) return 0;
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    wing_x25519_base_dispatch(out.data, scalar.data);
    return 1;
#else
    return 0;
#endif
}

int32_t wing_x25519_shared(wing_bytes_ro scalar, wing_bytes_ro point, wing_bytes_rw out) {
    if (!scalar.data || scalar.len != 32 || !point.data || point.len != 32 || !out.data || out.len != 32) return 0;
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    wing_x25519_dispatch(out.data, scalar.data, point.data);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++)
        acc |= out.data[i];
    if (wing_ct_barrier_u8(acc) == 0) {
        wing_zeroize_raw(out.data, 32);
        return -1;
    }
    return 1;
#else
    return 0;
#endif
}

/* =========================================================================
 * Constant-time 4x64-bit NIST P-256 (secp256r1) with 65x8 Booth basepoint
 * table, addition-chain inversions, and RFC 6979 deterministic ECDSA sign
 * ========================================================================= */

#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)

static const uint64_t P256_P[4] = {0xffffffffffffffffULL, 0x00000000ffffffffULL, 0x0000000000000000ULL,
                                   0xffffffff00000001ULL};
static const uint64_t P256_ONE_M[4] = {0x0000000000000001ULL, 0xffffffff00000000ULL, 0xffffffffffffffffULL,
                                       0x00000000fffffffeULL};
static const uint64_t P256_RR[4] = {0x0000000000000003ULL, 0xfffffffbffffffffULL, 0xfffffffffffffffeULL,
                                    0x00000004fffffffdULL};
static const uint64_t P256_B_M[4] = {0xd89cdf6229c4bddfULL, 0xacf005cd78843090ULL, 0xe5a220abf7212ed6ULL,
                                     0xdc30061d04874834ULL};
static const uint64_t P256_GX_M[4] = {0x79e730d418a9143cULL, 0x75ba95fc5fedb601ULL, 0x79fb732b77622510ULL,
                                      0x18905f76a53755c6ULL};
static const uint64_t P256_GY_M[4] = {0xddf25357ce95560aULL, 0x8b4ab8e4ba19e45cULL, 0xd2e88688dd21f325ULL,
                                      0x8571ff1825885d85ULL};
static const uint64_t P256_N[4] = {0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL, 0xffffffffffffffffULL,
                                   0xffffffff00000000ULL};
static const uint64_t P256_N_ONE_M[4] = {0x0c46353d039cdaafULL, 0x4319055258e8617bULL, 0x0000000000000000ULL,
                                         0x00000000ffffffffULL};
static const uint64_t P256_N_RR[4] = {0x83244c95be79eea2ULL, 0x4699799c49bd6fa6ULL, 0x2845b2392b6bec59ULL,
                                      0x66e12d94f3d95620ULL};
static const uint64_t P256_N0I = 0xccd1c8aaee00bc4fULL;

typedef struct {
    uint64_t x[4];
    uint64_t y[4];
} p256_affine;

typedef struct {
    uint64_t x[4];
    uint64_t y[4];
    uint64_t z[4];
} p256_jac;

WING_ALWAYS_INLINE uint64_t p256_is_zero(const uint64_t a[4]) {
    uint64_t z = a[0] | a[1] | a[2] | a[3];
    return wing_ct_barrier_u64(((z | (0ULL - z)) >> 63) ^ 1ULL);
}

WING_ALWAYS_INLINE void p256_cmov4(uint64_t r[4], const uint64_t a[4], uint64_t cond) {
    uint64_t mask = wing_ct_barrier_u64(0ULL - (cond & 1ULL));
    r[0] ^= mask & (r[0] ^ a[0]);
    r[1] ^= mask & (r[1] ^ a[1]);
    r[2] ^= mask & (r[2] ^ a[2]);
    r[3] ^= mask & (r[3] ^ a[3]);
}

WING_ALWAYS_INLINE void p256_fe_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    wing_u128 s = (wing_u128)a[0] + b[0];
    uint64_t s0 = (uint64_t)s;
    s = (s >> 64) + a[1] + b[1];
    uint64_t s1 = (uint64_t)s;
    s = (s >> 64) + a[2] + b[2];
    uint64_t s2 = (uint64_t)s;
    s = (s >> 64) + a[3] + b[3];
    uint64_t s3 = (uint64_t)s;
    uint64_t carry = (uint64_t)(s >> 64);

    wing_u128 d = (wing_u128)s0 - P256_P[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)s1 - P256_P[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)s2 - P256_P[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)s3 - P256_P[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);

    uint64_t use_d = wing_ct_barrier_u64((carry | (bw ^ 1ULL)) & 1ULL);
    uint64_t mask = 0ULL - use_d;
    r[0] = s0 ^ (mask & (s0 ^ d0));
    r[1] = s1 ^ (mask & (s1 ^ d1));
    r[2] = s2 ^ (mask & (s2 ^ d2));
    r[3] = s3 ^ (mask & (s3 ^ d3));
}

WING_ALWAYS_INLINE void p256_fe_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    wing_u128 d = (wing_u128)a[0] - b[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[1] - b[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[2] - b[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[3] - b[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);

    uint64_t mask = wing_ct_barrier_u64(0ULL - (bw & 1ULL));
    wing_u128 s = (wing_u128)d0 + (P256_P[0] & mask);
    r[0] = (uint64_t)s;
    s = (s >> 64) + d1 + (P256_P[1] & mask);
    r[1] = (uint64_t)s;
    s = (s >> 64) + d2 + (P256_P[2] & mask);
    r[2] = (uint64_t)s;
    r[3] = (uint64_t)((s >> 64) + d3 + (P256_P[3] & mask));
}

WING_ALWAYS_INLINE void p256_fe_neg(uint64_t r[4], const uint64_t a[4]) {
    uint64_t zero[4] = {0, 0, 0, 0};
    p256_fe_sub(r, zero, a);
}

WING_ALWAYS_INLINE void p256_fe_dbl(uint64_t r[4], const uint64_t a[4]) { p256_fe_add(r, a, a); }

WING_ALWAYS_INLINE void p256_mont_reduce(uint64_t r[4], const uint64_t t[8]) {
    uint64_t w0 = t[0], w1 = t[1], w2 = t[2], w3 = t[3];
    uint64_t w4 = t[4], w5 = t[5], w6 = t[6], w7 = t[7];
    uint64_t c_hi = 0;

    for (int i = 0; i < 4; i++) {
        uint64_t u = w0;
        wing_u128 p3u = (wing_u128)u * 0xffffffff00000001ULL;
        wing_u128 s;
        s = (wing_u128)w1 + (u << 32);
        w0 = (uint64_t)s;
        s = (s >> 64) + w2 + (u >> 32);
        w1 = (uint64_t)s;
        s = (s >> 64) + w3 + (uint64_t)p3u;
        w2 = (uint64_t)s;
        s = (s >> 64) + w4 + (uint64_t)(p3u >> 64);
        w3 = (uint64_t)s;
        uint64_t cy = (uint64_t)(s >> 64);
        s = (wing_u128)w5 + cy;
        w4 = (uint64_t)s;
        cy = (uint64_t)(s >> 64);
        s = (wing_u128)w6 + cy;
        w5 = (uint64_t)s;
        cy = (uint64_t)(s >> 64);
        s = (wing_u128)w7 + cy;
        w6 = (uint64_t)s;
        cy = (uint64_t)(s >> 64);
        s = (wing_u128)c_hi + cy;
        w7 = (uint64_t)s;
        c_hi = 0;
        if (i == 3) c_hi = w4; /* carry past 2^256 sits in w4 after 4 shifts */
    }
    /* After 4 iterations, result is (w0, w1, w2, w3) + w4 * 2^256 (w4 is 0 or 1). */
    wing_u128 d = (wing_u128)w0 - P256_P[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)w1 - P256_P[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)w2 - P256_P[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)w3 - P256_P[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);

    uint64_t use_d = wing_ct_barrier_u64((c_hi | (bw ^ 1ULL)) & 1ULL);
    uint64_t mask = 0ULL - use_d;
    r[0] = w0 ^ (mask & (w0 ^ d0));
    r[1] = w1 ^ (mask & (w1 ^ d1));
    r[2] = w2 ^ (mask & (w2 ^ d2));
    r[3] = w3 ^ (mask & (w3 ^ d3));
}

WING_ALWAYS_INLINE void p256_fe_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    uint64_t t[8];
    wing_u128 acc;

    acc = (wing_u128)a[0] * b[0];
    t[0] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)a[1] * b[0];
    t[1] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)a[2] * b[0];
    t[2] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)a[3] * b[0];
    t[3] = (uint64_t)acc;
    t[4] = (uint64_t)(acc >> 64);

    acc = (wing_u128)t[1] + (wing_u128)a[0] * b[1];
    t[1] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[2] + (wing_u128)a[1] * b[1];
    t[2] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[3] + (wing_u128)a[2] * b[1];
    t[3] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[4] + (wing_u128)a[3] * b[1];
    t[4] = (uint64_t)acc;
    t[5] = (uint64_t)(acc >> 64);

    acc = (wing_u128)t[2] + (wing_u128)a[0] * b[2];
    t[2] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[3] + (wing_u128)a[1] * b[2];
    t[3] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[4] + (wing_u128)a[2] * b[2];
    t[4] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[5] + (wing_u128)a[3] * b[2];
    t[5] = (uint64_t)acc;
    t[6] = (uint64_t)(acc >> 64);

    acc = (wing_u128)t[3] + (wing_u128)a[0] * b[3];
    t[3] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[4] + (wing_u128)a[1] * b[3];
    t[4] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[5] + (wing_u128)a[2] * b[3];
    t[5] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[6] + (wing_u128)a[3] * b[3];
    t[6] = (uint64_t)acc;
    t[7] = (uint64_t)(acc >> 64);

    p256_mont_reduce(r, t);
}

WING_ALWAYS_INLINE void p256_fe_sqr(uint64_t r[4], const uint64_t a[4]) {
    uint64_t t[8];
    wing_u128 acc;

    acc = (wing_u128)a[0] * a[1];
    t[1] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)a[0] * a[2];
    t[2] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)a[0] * a[3];
    t[3] = (uint64_t)acc;
    t[4] = (uint64_t)(acc >> 64);

    acc = (wing_u128)t[3] + (wing_u128)a[1] * a[2];
    t[3] = (uint64_t)acc;
    acc >>= 64;
    acc += (wing_u128)t[4] + (wing_u128)a[1] * a[3];
    t[4] = (uint64_t)acc;
    t[5] = (uint64_t)(acc >> 64);

    acc = (wing_u128)t[5] + (wing_u128)a[2] * a[3];
    t[5] = (uint64_t)acc;
    t[6] = (uint64_t)(acc >> 64);

    t[7] = t[6] >> 63;
    t[6] = (t[6] << 1) | (t[5] >> 63);
    t[5] = (t[5] << 1) | (t[4] >> 63);
    t[4] = (t[4] << 1) | (t[3] >> 63);
    t[3] = (t[3] << 1) | (t[2] >> 63);
    t[2] = (t[2] << 1) | (t[1] >> 63);
    t[1] = (t[1] << 1);

    wing_u128 d0 = (wing_u128)a[0] * a[0];
    wing_u128 d1 = (wing_u128)a[1] * a[1];
    wing_u128 d2 = (wing_u128)a[2] * a[2];
    wing_u128 d3 = (wing_u128)a[3] * a[3];

    t[0] = (uint64_t)d0;
    acc = (d0 >> 64) + t[1];
    t[1] = (uint64_t)acc;
    acc = (acc >> 64) + t[2] + (uint64_t)d1;
    t[2] = (uint64_t)acc;
    acc = (acc >> 64) + t[3] + (d1 >> 64);
    t[3] = (uint64_t)acc;
    acc = (acc >> 64) + t[4] + (uint64_t)d2;
    t[4] = (uint64_t)acc;
    acc = (acc >> 64) + t[5] + (d2 >> 64);
    t[5] = (uint64_t)acc;
    acc = (acc >> 64) + t[6] + (uint64_t)d3;
    t[6] = (uint64_t)acc;
    t[7] = (uint64_t)((acc >> 64) + t[7] + (d3 >> 64));

    p256_mont_reduce(r, t);
}

WING_ALWAYS_INLINE void p256_fe_from_mont(uint64_t r[4], const uint64_t a[4]) {
    uint64_t t[8] = {a[0], a[1], a[2], a[3], 0, 0, 0, 0};
    p256_mont_reduce(r, t);
}

WING_ALWAYS_INLINE void p256_fe_sqrn(uint64_t r[4], const uint64_t a[4], int n) {
    memcpy(r, a, 32);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 1
#endif
    for (int i = 0; i < n; i++)
        p256_fe_sqr(r, r);
}

/* Optimal 255-sqr + 13-mul addition chain for a^(p - 2) mod p (in Montgomery form). */
WING_ALWAYS_INLINE void p256_fe_inv_body(uint64_t out[4], const uint64_t a[4]) {
    uint64_t a2[4], a4[4], a8[4], a16[4], a32[4], t[4];
    p256_fe_sqr(t, a);
    p256_fe_mul(a2, t, a);
    p256_fe_sqrn(t, a2, 2);
    p256_fe_mul(a4, t, a2);
    p256_fe_sqrn(t, a4, 4);
    p256_fe_mul(a8, t, a4);
    p256_fe_sqrn(t, a8, 8);
    p256_fe_mul(a16, t, a8);
    p256_fe_sqrn(t, a16, 16);
    p256_fe_mul(a32, t, a16);

    p256_fe_sqrn(t, a32, 32);
    p256_fe_mul(t, t, a);   /* 0xffffffff_00000001 */
    p256_fe_sqrn(t, t, 96); /* << 96 */
    p256_fe_sqrn(t, t, 32);
    p256_fe_mul(t, t, a32); /* ...ffffffff */
    p256_fe_sqrn(t, t, 32);
    p256_fe_mul(t, t, a32); /* ...ffffffff_ffffffff */
    p256_fe_sqrn(t, t, 16);
    p256_fe_mul(t, t, a16);
    p256_fe_sqrn(t, t, 8);
    p256_fe_mul(t, t, a8);
    p256_fe_sqrn(t, t, 4);
    p256_fe_mul(t, t, a4);
    p256_fe_sqrn(t, t, 2);
    p256_fe_mul(t, t, a2);
    p256_fe_sqrn(t, t, 2);
    p256_fe_mul(out, t, a);
    wing_zeroize_raw(a2, sizeof(a2));
    wing_zeroize_raw(a4, sizeof(a4));
    wing_zeroize_raw(a8, sizeof(a8));
    wing_zeroize_raw(a16, sizeof(a16));
    wing_zeroize_raw(a32, sizeof(a32));
    wing_zeroize_raw(t, sizeof(t));
}

WING_NOINLINE void p256_fe_inv_gen(uint64_t out[4], const uint64_t a[4]) { p256_fe_inv_body(out, a); }
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
WING_NOINLINE WING_SIMD_TARGET_BMI2_ADX void p256_fe_inv_bmi2(uint64_t out[4], const uint64_t a[4]) {
    p256_fe_inv_body(out, a);
}
#endif
static inline void p256_fe_inv(uint64_t out[4], const uint64_t a[4]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        p256_fe_inv_bmi2(out, a);
        return;
    }
#endif
    p256_fe_inv_gen(out, a);
}

/* Scalar arithmetic mod n (P-256 group order) using CIOS Montgomery multiplication. */
WING_ALWAYS_INLINE void p256_sc_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    wing_u128 s = (wing_u128)a[0] + b[0];
    uint64_t s0 = (uint64_t)s;
    s = (s >> 64) + a[1] + b[1];
    uint64_t s1 = (uint64_t)s;
    s = (s >> 64) + a[2] + b[2];
    uint64_t s2 = (uint64_t)s;
    s = (s >> 64) + a[3] + b[3];
    uint64_t s3 = (uint64_t)s;
    uint64_t carry = (uint64_t)(s >> 64);

    wing_u128 d = (wing_u128)s0 - P256_N[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)s1 - P256_N[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)s2 - P256_N[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)s3 - P256_N[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);

    uint64_t mask = wing_ct_barrier_u64(0ULL - ((carry | (bw ^ 1ULL)) & 1ULL));
    r[0] = s0 ^ (mask & (s0 ^ d0));
    r[1] = s1 ^ (mask & (s1 ^ d1));
    r[2] = s2 ^ (mask & (s2 ^ d2));
    r[3] = s3 ^ (mask & (s3 ^ d3));
}

WING_ALWAYS_INLINE void p256_sc_cond_sub_n(uint64_t r[4], const uint64_t a[4]) {
    wing_u128 d = (wing_u128)a[0] - P256_N[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[1] - P256_N[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[2] - P256_N[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[3] - P256_N[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    uint64_t mask = wing_ct_barrier_u64(0ULL - ((bw ^ 1ULL) & 1ULL));
    r[0] = a[0] ^ (mask & (a[0] ^ d0));
    r[1] = a[1] ^ (mask & (a[1] ^ d1));
    r[2] = a[2] ^ (mask & (a[2] ^ d2));
    r[3] = a[3] ^ (mask & (a[3] ^ d3));
}

WING_ALWAYS_INLINE void p256_sc_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    uint64_t t[5] = {0, 0, 0, 0, 0};
    uint64_t t5 = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t bi = b[i];
        wing_u128 acc = (wing_u128)t[0] + (wing_u128)a[0] * bi;
        t[0] = (uint64_t)acc;
        acc >>= 64;
        acc += (wing_u128)t[1] + (wing_u128)a[1] * bi;
        t[1] = (uint64_t)acc;
        acc >>= 64;
        acc += (wing_u128)t[2] + (wing_u128)a[2] * bi;
        t[2] = (uint64_t)acc;
        acc >>= 64;
        acc += (wing_u128)t[3] + (wing_u128)a[3] * bi;
        t[3] = (uint64_t)acc;
        acc >>= 64;
        acc += t[4];
        t[4] = (uint64_t)acc;
        t5 = (uint64_t)(acc >> 64);

        uint64_t m = t[0] * P256_N0I;
        acc = (wing_u128)t[0] + (wing_u128)m * P256_N[0];
        acc >>= 64;
        acc += (wing_u128)t[1] + (wing_u128)m * P256_N[1];
        t[0] = (uint64_t)acc;
        acc >>= 64;
        acc += (wing_u128)t[2] + (wing_u128)m * P256_N[2];
        t[1] = (uint64_t)acc;
        acc >>= 64;
        acc += (wing_u128)t[3] + (wing_u128)m * P256_N[3];
        t[2] = (uint64_t)acc;
        acc >>= 64;
        acc += t[4];
        t[3] = (uint64_t)acc;
        t[4] = t5 + (uint64_t)(acc >> 64);
    }
    wing_u128 d = (wing_u128)t[0] - P256_N[0];
    uint64_t d0 = (uint64_t)d;
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)t[1] - P256_N[1] - bw;
    uint64_t d1 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)t[2] - P256_N[2] - bw;
    uint64_t d2 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)t[3] - P256_N[3] - bw;
    uint64_t d3 = (uint64_t)d;
    bw = (uint64_t)(d >> 127);
    uint64_t mask = wing_ct_barrier_u64(0ULL - ((t[4] | (bw ^ 1ULL)) & 1ULL));
    r[0] = t[0] ^ (mask & (t[0] ^ d0));
    r[1] = t[1] ^ (mask & (t[1] ^ d1));
    r[2] = t[2] ^ (mask & (t[2] ^ d2));
    r[3] = t[3] ^ (mask & (t[3] ^ d3));
    wing_zeroize_raw(t, sizeof(t));
}

WING_ALWAYS_INLINE void p256_sc_sqrn(uint64_t r[4], const uint64_t a[4], int n) {
    memcpy(r, a, 32);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 1
#endif
    for (int i = 0; i < n; i++)
        p256_sc_mul(r, r, r);
}

/* Constant-time windowed addition chain for a^(n - 2) mod n (252 sqr + 51 mul, public exponent). */
WING_ALWAYS_INLINE void p256_sc_inv_body(uint64_t out[4], const uint64_t a[4]) {
    uint64_t tbl[16][4];
    memcpy(tbl[0], P256_N_ONE_M, 32);
    memcpy(tbl[1], a, 32);
    for (int i = 2; i < 16; i++)
        p256_sc_mul(tbl[i], tbl[i - 1], a);

    uint64_t a8[4], a16[4], a32[4], t[4];
    p256_sc_sqrn(t, tbl[15], 4);
    p256_sc_mul(a8, t, tbl[15]);
    p256_sc_sqrn(t, a8, 8);
    p256_sc_mul(a16, t, a8);
    p256_sc_sqrn(t, a16, 16);
    p256_sc_mul(a32, t, a16);

    /* Upper 128 bits of n - 2: 0xffffffff_00000000_ffffffff_ffffffff */
    p256_sc_sqrn(t, a32, 32);
    p256_sc_sqrn(t, t, 32);
    p256_sc_mul(t, t, a32);
    p256_sc_sqrn(t, t, 32);
    p256_sc_mul(t, t, a32);

    /* Lower 128 bits of n - 2: 0xbce6faada7179e84_f3b9cac2fc63254f */
    static const uint8_t lo_nibs[32] = {
        0xb, 0xc, 0xe, 0x6, 0xf, 0xa, 0xa, 0xd, 0xa, 0x7, 0x1, 0x7, 0x9, 0xe, 0x8, 0x4,
        0xf, 0x3, 0xb, 0x9, 0xc, 0xa, 0xc, 0x2, 0xf, 0xc, 0x6, 0x3, 0x2, 0x5, 0x4, 0xf,
    };
    for (int i = 0; i < 32; i++) {
        p256_sc_sqrn(t, t, 4);
        p256_sc_mul(t, t, tbl[lo_nibs[i]]);
    }
    memcpy(out, t, 32);
    wing_zeroize_raw(tbl, sizeof(tbl));
    wing_zeroize_raw(a8, sizeof(a8));
    wing_zeroize_raw(a16, sizeof(a16));
    wing_zeroize_raw(a32, sizeof(a32));
    wing_zeroize_raw(t, sizeof(t));
}

WING_NOINLINE void p256_sc_inv_gen(uint64_t out[4], const uint64_t a[4]) { p256_sc_inv_body(out, a); }
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
WING_NOINLINE WING_SIMD_TARGET_BMI2_ADX void p256_sc_inv_bmi2(uint64_t out[4], const uint64_t a[4]) {
    p256_sc_inv_body(out, a);
}
#endif
static inline void p256_sc_inv(uint64_t out[4], const uint64_t a[4]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        p256_sc_inv_bmi2(out, a);
        return;
    }
#endif
    p256_sc_inv_gen(out, a);
}

/* Jacobian point doubling (a = -3, dbl-2001-b): handles infinity (Z == 0) automatically. */
WING_ALWAYS_INLINE void p256_point_double(p256_jac *r, const p256_jac *p) {
    uint64_t delta[4], gamma[4], beta[4], alpha[4], t1[4], t2[4];
    p256_fe_sqr(delta, p->z);
    p256_fe_sqr(gamma, p->y);
    p256_fe_mul(beta, p->x, gamma);

    p256_fe_sub(t1, p->x, delta);
    p256_fe_add(t2, p->x, delta);
    p256_fe_mul(alpha, t1, t2);
    p256_fe_dbl(t1, alpha);
    p256_fe_add(alpha, alpha, t1); /* 3 * (X - Z^2) * (X + Z^2) */

    p256_fe_add(t1, p->y, p->z);
    p256_fe_sqr(t1, t1);
    p256_fe_sub(t1, t1, gamma);
    p256_fe_sub(r->z, t1, delta); /* (Y + Z)^2 - Y^2 - Z^2 = 2 Y Z */

    p256_fe_dbl(beta, beta); /* 2 beta */
    p256_fe_dbl(beta, beta); /* 4 beta */
    p256_fe_dbl(t2, beta);   /* 8 beta */
    p256_fe_sqr(r->x, alpha);
    p256_fe_sub(r->x, r->x, t2); /* alpha^2 - 8 beta */

    p256_fe_sub(t1, beta, r->x);
    p256_fe_mul(t1, alpha, t1);
    p256_fe_sqr(gamma, gamma); /* gamma^2 */
    p256_fe_dbl(gamma, gamma);
    p256_fe_dbl(gamma, gamma);
    p256_fe_dbl(gamma, gamma); /* 8 gamma^2 */
    p256_fe_sub(r->y, t1, gamma);
}

/* Constant-time mixed Jacobian + Affine addition (for disjoint basepoint windows where P != +-Q). */
WING_ALWAYS_INLINE void p256_point_add_affine_disjoint(p256_jac *r, const p256_jac *p, const uint64_t qx[4],
                                                       const uint64_t qy[4], uint64_t q_is_inf) {
    uint64_t z1z1[4], u2[4], s2[4], h[4], rr[4], hh[4], hhh[4], v[4], t[4];
    uint64_t p_is_inf = p256_is_zero(p->z);

    p256_fe_sqr(z1z1, p->z);
    p256_fe_mul(u2, qx, z1z1);
    p256_fe_mul(s2, p->z, z1z1);
    p256_fe_mul(s2, s2, qy);

    p256_fe_sub(h, u2, p->x);
    p256_fe_sub(rr, s2, p->y);

    p256_fe_sqr(hh, h);
    p256_fe_mul(hhh, hh, h);
    p256_fe_mul(v, p->x, hh);

    p256_jac out;
    p256_fe_sqr(out.x, rr);
    p256_fe_sub(out.x, out.x, hhh);
    p256_fe_dbl(t, v);
    p256_fe_sub(out.x, out.x, t);

    p256_fe_sub(t, v, out.x);
    p256_fe_mul(out.y, rr, t);
    p256_fe_mul(t, p->y, hhh);
    p256_fe_sub(out.y, out.y, t);

    p256_fe_mul(out.z, p->z, h);

    /* If p_is_inf: out = (qx, qy, 1). If q_is_inf: out = p. */
    p256_cmov4(out.x, qx, p_is_inf);
    p256_cmov4(out.y, qy, p_is_inf);
    p256_cmov4(out.z, P256_ONE_M, p_is_inf);

    p256_cmov4(out.x, p->x, q_is_inf);
    p256_cmov4(out.y, p->y, q_is_inf);
    p256_cmov4(out.z, p->z, q_is_inf);

    *r = out;
}

/* Constant-time general Jacobian + Jacobian addition (handles P==inf, Q==inf, P==Q, P==-Q). */
WING_ALWAYS_INLINE void p256_point_add(p256_jac *r, const p256_jac *p, const p256_jac *q) {
    uint64_t p_inf = p256_is_zero(p->z);
    uint64_t q_inf = p256_is_zero(q->z);

    uint64_t z1z1[4], z2z2[4], u1[4], u2[4], s1[4], s2[4], h[4], rr[4], hh[4], hhh[4], v[4], t[4];
    p256_fe_sqr(z1z1, p->z);
    p256_fe_sqr(z2z2, q->z);
    p256_fe_mul(u1, p->x, z2z2);
    p256_fe_mul(u2, q->x, z1z1);
    p256_fe_mul(s1, q->z, z2z2);
    p256_fe_mul(s1, p->y, s1);
    p256_fe_mul(s2, p->z, z1z1);
    p256_fe_mul(s2, q->y, s2);

    p256_fe_sub(h, u2, u1);
    p256_fe_sub(rr, s2, s1);

    uint64_t h_zero = p256_is_zero(h);
    uint64_t r_zero = p256_is_zero(rr);
    uint64_t is_dbl = h_zero & r_zero & (p_inf ^ 1ULL) & (q_inf ^ 1ULL);

    p256_jac dbl;
    p256_point_double(&dbl, p);

    p256_fe_sqr(hh, h);
    p256_fe_mul(hhh, hh, h);
    p256_fe_mul(v, u1, hh);

    p256_jac out;
    p256_fe_sqr(out.x, rr);
    p256_fe_sub(out.x, out.x, hhh);
    p256_fe_dbl(t, v);
    p256_fe_sub(out.x, out.x, t);

    p256_fe_sub(t, v, out.x);
    p256_fe_mul(out.y, rr, t);
    p256_fe_mul(t, s1, hhh);
    p256_fe_sub(out.y, out.y, t);

    p256_fe_mul(t, p->z, q->z);
    p256_fe_mul(out.z, t, h);

    p256_cmov4(out.x, dbl.x, is_dbl);
    p256_cmov4(out.y, dbl.y, is_dbl);
    p256_cmov4(out.z, dbl.z, is_dbl);

    p256_cmov4(out.x, q->x, p_inf);
    p256_cmov4(out.y, q->y, p_inf);
    p256_cmov4(out.z, q->z, p_inf);

    p256_cmov4(out.x, p->x, q_inf);
    p256_cmov4(out.y, p->y, q_inf);
    p256_cmov4(out.z, p->z, q_inf);

    *r = out;
}

/* Precomputed 65 x 8 signed-Booth affine basepoint table: tbl[w][d-1] = d * 2^(4w) * G (33.3 KiB). */
static p256_affine g_p256_base_tbl[65][8];
static int g_p256_base_ready = 0;

static void p256_init_base_table_once(void) {
    if (wing_atomic_load_acq_i32(&g_p256_base_ready) == 2) return;
    if (!wing_atomic_cas_i32(&g_p256_base_ready, 0, 1)) {
        while (wing_atomic_load_acq_i32(&g_p256_base_ready) != 2) {
            wing_cpu_pause();
        }
        return;
    }

    p256_jac base;
    memcpy(base.x, P256_GX_M, 32);
    memcpy(base.y, P256_GY_M, 32);
    memcpy(base.z, P256_ONE_M, 32);

    p256_jac pts[65][8];
    for (int w = 0; w < 65; w++) {
        pts[w][0] = base;
        for (int d = 1; d < 8; d++) {
            p256_point_add(&pts[w][d], &pts[w][d - 1], &base);
        }
        p256_point_double(&base, &base);
        p256_point_double(&base, &base);
        p256_point_double(&base, &base);
        p256_point_double(&base, &base);
    }

    /* Montgomery batch inversion of all 520 Z-coordinates (1 inversion instead of 520!). */
    uint64_t pref[520][4];
    memcpy(pref[0], pts[0][0].z, 32);
    for (int i = 1; i < 520; i++) {
        p256_fe_mul(pref[i], pref[i - 1], pts[i / 8][i % 8].z);
    }
    uint64_t inv_all[4];
    p256_fe_inv(inv_all, pref[519]);
    for (int i = 519; i >= 0; i--) {
        uint64_t zinv[4], z2[4], z3[4];
        if (i > 0) {
            p256_fe_mul(zinv, inv_all, pref[i - 1]);
            p256_fe_mul(inv_all, inv_all, pts[i / 8][i % 8].z);
        } else {
            memcpy(zinv, inv_all, 32);
        }
        p256_fe_sqr(z2, zinv);
        p256_fe_mul(z3, z2, zinv);
        p256_fe_mul(g_p256_base_tbl[i / 8][i % 8].x, pts[i / 8][i % 8].x, z2);
        p256_fe_mul(g_p256_base_tbl[i / 8][i % 8].y, pts[i / 8][i % 8].y, z3);
    }

    wing_atomic_store_rel_i32(&g_p256_base_ready, 2);
}

WING_ALWAYS_INLINE void p256_mul_base_core(p256_jac *out, const uint64_t k[4]) {
    p256_jac acc = {{0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    uint64_t qx[4] = {0, 0, 0, 0}, qy[4] = {0, 0, 0, 0}, neg_y[4] = {0, 0, 0, 0};
    for (int w = 0; w < 65; w++) {
        unsigned in5;
        if (w == 0) {
            in5 = (unsigned)((k[0] & 0xFULL) << 1);
        } else {
            int bit = 4 * w - 1;
            int limb = bit >> 6;
            int off = bit & 63;
            uint64_t v = (limb < 4) ? (k[limb] >> off) : 0ULL;
            if (off > 59 && limb + 1 < 4) v |= k[limb + 1] << (64 - off);
            in5 = (unsigned)(v & 0x1FULL);
        }
        uint64_t sign = (uint64_t)(in5 >> 4);
        uint64_t smask = 0ULL - sign;
        uint64_t d = ((31ULL - in5) & smask) | ((uint64_t)in5 & ~smask);
        d = (d >> 1) + (d & 1ULL);
        uint64_t q_inf = wing_ct_barrier_u64(((d | (0ULL - d)) >> 63) ^ 1ULL);

        memset(qx, 0, sizeof(qx));
        memset(qy, 0, sizeof(qy));
        for (uint64_t idx = 1; idx <= 8; idx++) {
            uint64_t diff = d ^ idx;
            uint64_t eq = wing_ct_barrier_u64(((diff | (0ULL - diff)) >> 63) ^ 1ULL);
            uint64_t m = 0ULL - eq;
            for (int j = 0; j < 4; j++) {
                qx[j] |= g_p256_base_tbl[w][idx - 1].x[j] & m;
                qy[j] |= g_p256_base_tbl[w][idx - 1].y[j] & m;
            }
        }
        p256_fe_neg(neg_y, qy);
        p256_cmov4(qy, neg_y, sign);
        p256_point_add_affine_disjoint(&acc, &acc, qx, qy, q_inf);
    }
    *out = acc;
    wing_zeroize_raw(&acc, sizeof(acc));
    wing_zeroize_raw(qx, sizeof(qx));
    wing_zeroize_raw(qy, sizeof(qy));
    wing_zeroize_raw(neg_y, sizeof(neg_y));
}

WING_NOINLINE void p256_mul_base_gen(p256_jac *out, const uint64_t k[4]) { p256_mul_base_core(out, k); }
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
WING_NOINLINE WING_SIMD_TARGET_BMI2_ADX void p256_mul_base_bmi2(p256_jac *out, const uint64_t k[4]) {
    p256_mul_base_core(out, k);
}
#endif
static inline void p256_mul_base(p256_jac *out, const uint64_t k[4]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        p256_mul_base_bmi2(out, k);
        return;
    }
#endif
    p256_mul_base_gen(out, k);
}

WING_ALWAYS_INLINE void p256_mul_var_core(p256_jac *out, const uint64_t k[4], const uint64_t px_m[4],
                                          const uint64_t py_m[4]) {
    /* Precompute 1P..8P in Jacobian coordinates for signed 4-bit Booth window. */
    p256_jac tbl[8];
    memcpy(tbl[0].x, px_m, 32);
    memcpy(tbl[0].y, py_m, 32);
    memcpy(tbl[0].z, P256_ONE_M, 32);
    for (int d = 1; d < 8; d++) {
        p256_point_add(&tbl[d], &tbl[d - 1], &tbl[0]);
    }

    p256_jac acc = {{0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}};
    p256_jac q;
    uint64_t neg_y[4] = {0, 0, 0, 0};
    for (int w = 64; w >= 0; w--) {
        if (w < 64) {
            p256_point_double(&acc, &acc);
            p256_point_double(&acc, &acc);
            p256_point_double(&acc, &acc);
            p256_point_double(&acc, &acc);
        }
        unsigned in5;
        if (w == 0) {
            in5 = (unsigned)((k[0] & 0xFULL) << 1);
        } else {
            int bit = 4 * w - 1;
            int limb = bit >> 6;
            int off = bit & 63;
            uint64_t v = (limb < 4) ? (k[limb] >> off) : 0ULL;
            if (off > 59 && limb + 1 < 4) v |= k[limb + 1] << (64 - off);
            in5 = (unsigned)(v & 0x1FULL);
        }
        uint64_t sign = (uint64_t)(in5 >> 4);
        uint64_t smask = 0ULL - sign;
        uint64_t d = ((31ULL - in5) & smask) | ((uint64_t)in5 & ~smask);
        d = (d >> 1) + (d & 1ULL);

        memset(&q, 0, sizeof(q));
        for (uint64_t idx = 1; idx <= 8; idx++) {
            uint64_t diff = d ^ idx;
            uint64_t eq = wing_ct_barrier_u64(((diff | (0ULL - diff)) >> 63) ^ 1ULL);
            uint64_t m = 0ULL - eq;
            for (int j = 0; j < 4; j++) {
                q.x[j] |= tbl[idx - 1].x[j] & m;
                q.y[j] |= tbl[idx - 1].y[j] & m;
                q.z[j] |= tbl[idx - 1].z[j] & m;
            }
        }
        p256_fe_neg(neg_y, q.y);
        p256_cmov4(q.y, neg_y, sign);
        p256_point_add(&acc, &acc, &q);
    }
    *out = acc;
    wing_zeroize_raw(tbl, sizeof(tbl));
    wing_zeroize_raw(&acc, sizeof(acc));
    wing_zeroize_raw(&q, sizeof(q));
    wing_zeroize_raw(neg_y, sizeof(neg_y));
}

WING_NOINLINE void p256_mul_var_gen(p256_jac *out, const uint64_t k[4], const uint64_t px_m[4],
                                    const uint64_t py_m[4]) {
    p256_mul_var_core(out, k, px_m, py_m);
}
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
WING_NOINLINE WING_SIMD_TARGET_BMI2_ADX void p256_mul_var_bmi2(p256_jac *out, const uint64_t k[4],
                                                               const uint64_t px_m[4], const uint64_t py_m[4]) {
    p256_mul_var_core(out, k, px_m, py_m);
}
#endif
static inline void p256_mul_var(p256_jac *out, const uint64_t k[4], const uint64_t px_m[4], const uint64_t py_m[4]) {
#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
    if ((wing_compress_cpu_caps() & (WING_CAP_BMI2 | WING_CAP_ADX)) == (WING_CAP_BMI2 | WING_CAP_ADX)) {
        p256_mul_var_bmi2(out, k, px_m, py_m);
        return;
    }
#endif
    p256_mul_var_gen(out, k, px_m, py_m);
}

WING_ALWAYS_INLINE int p256_scalar_valid(const uint64_t k[4]) {
    if (p256_is_zero(k)) return 0;
    wing_u128 d = (wing_u128)k[0] - P256_N[0];
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)k[1] - P256_N[1] - bw;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)k[2] - P256_N[2] - bw;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)k[3] - P256_N[3] - bw;
    bw = (uint64_t)(d >> 127);
    return (int)wing_ct_barrier_u64(bw & 1ULL);
}

WING_ALWAYS_INLINE int p256_fe_lt_p(const uint64_t a[4]) {
    wing_u128 d = (wing_u128)a[0] - P256_P[0];
    uint64_t bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[1] - P256_P[1] - bw;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[2] - P256_P[2] - bw;
    bw = (uint64_t)(d >> 127);
    d = (wing_u128)a[3] - P256_P[3] - bw;
    bw = (uint64_t)(d >> 127);
    return (int)(bw & 1ULL);
}

WING_ALWAYS_INLINE void p256_load_be(uint64_t out[4], const uint8_t in[32]) {
    out[3] = wing_be64_load(in + 0);
    out[2] = wing_be64_load(in + 8);
    out[1] = wing_be64_load(in + 16);
    out[0] = wing_be64_load(in + 24);
}

WING_ALWAYS_INLINE void p256_store_be(uint8_t out[32], const uint64_t in[4]) {
    wing_be64_store(out + 0, in[3]);
    wing_be64_store(out + 8, in[2]);
    wing_be64_store(out + 16, in[1]);
    wing_be64_store(out + 24, in[0]);
}

static int32_t wing_p256_pubkey_core(const uint8_t priv[32], uint8_t out65[65]) {
    uint64_t k[4];
    p256_load_be(k, priv);
    if (!p256_scalar_valid(k)) {
        wing_zeroize_raw(k, sizeof(k));
        return -1;
    }
    p256_jac pt;
    p256_mul_base(&pt, k);
    wing_zeroize_raw(k, sizeof(k));
    if (p256_is_zero(pt.z)) {
        wing_zeroize_raw(&pt, sizeof(pt));
        return -1;
    }

    uint64_t zinv[4], z2[4], z3[4], x[4], y[4];
    p256_fe_inv(zinv, pt.z);
    p256_fe_sqr(z2, zinv);
    p256_fe_mul(z3, z2, zinv);
    p256_fe_mul(x, pt.x, z2);
    p256_fe_mul(y, pt.y, z3);
    p256_fe_from_mont(x, x);
    p256_fe_from_mont(y, y);

    out65[0] = 0x04;
    p256_store_be(out65 + 1, x);
    p256_store_be(out65 + 33, y);
    wing_zeroize_raw(&pt, sizeof(pt));
    wing_zeroize_raw(zinv, sizeof(zinv));
    wing_zeroize_raw(z2, sizeof(z2));
    wing_zeroize_raw(z3, sizeof(z3));
    wing_zeroize_raw(x, sizeof(x));
    wing_zeroize_raw(y, sizeof(y));
    return 1;
}

static int32_t wing_p256_ecdh_core(const uint8_t priv[32], const uint8_t peer65[65], uint8_t out32[32]) {
    if (peer65[0] != 0x04) return -1;
    int32_t ret = -1;
    uint64_t k[4] = {0}, px[4] = {0}, py[4] = {0};
    uint64_t px_m[4] = {0}, py_m[4] = {0}, lhs[4] = {0}, rhs[4] = {0};
    uint64_t x2[4] = {0}, x3[4] = {0}, three_x[4] = {0};
    uint64_t zinv[4] = {0}, z2[4] = {0}, x[4] = {0};
    p256_jac res;
    memset(&res, 0, sizeof(res));

    p256_load_be(k, priv);
    p256_load_be(px, peer65 + 1);
    p256_load_be(py, peer65 + 33);
    if (!p256_scalar_valid(k) || !p256_fe_lt_p(px) || !p256_fe_lt_p(py)) {
        goto cleanup;
    }
    p256_fe_mul(px_m, px, P256_RR);
    p256_fe_mul(py_m, py, P256_RR);
    /* Validate peer point lies on y^2 = x^3 - 3x + b mod p. */
    p256_fe_sqr(lhs, py_m);
    p256_fe_sqr(x2, px_m);
    p256_fe_mul(x3, x2, px_m);
    p256_fe_dbl(three_x, px_m);
    p256_fe_add(three_x, three_x, px_m);
    p256_fe_sub(rhs, x3, three_x);
    p256_fe_add(rhs, rhs, P256_B_M);
    if (((lhs[0] ^ rhs[0]) | (lhs[1] ^ rhs[1]) | (lhs[2] ^ rhs[2]) | (lhs[3] ^ rhs[3])) != 0) {
        goto cleanup;
    }
    p256_mul_var(&res, k, px_m, py_m);
    wing_zeroize_raw(k, sizeof(k));
    if (p256_is_zero(res.z)) {
        goto cleanup;
    }

    p256_fe_inv(zinv, res.z);
    p256_fe_sqr(z2, zinv);
    p256_fe_mul(x, res.x, z2);
    p256_fe_from_mont(x, x);
    p256_store_be(out32, x);
    ret = 1;

cleanup:
    wing_zeroize_raw(k, sizeof(k));
    wing_zeroize_raw(px, sizeof(px));
    wing_zeroize_raw(py, sizeof(py));
    wing_zeroize_raw(px_m, sizeof(px_m));
    wing_zeroize_raw(py_m, sizeof(py_m));
    wing_zeroize_raw(lhs, sizeof(lhs));
    wing_zeroize_raw(rhs, sizeof(rhs));
    wing_zeroize_raw(x2, sizeof(x2));
    wing_zeroize_raw(x3, sizeof(x3));
    wing_zeroize_raw(three_x, sizeof(three_x));
    wing_zeroize_raw(&res, sizeof(res));
    wing_zeroize_raw(zinv, sizeof(zinv));
    wing_zeroize_raw(z2, sizeof(z2));
    wing_zeroize_raw(x, sizeof(x));
    return ret;
}

static int32_t wing_p256_ecdsa_sign_core(const uint8_t priv[32], const uint8_t *msg, int64_t msg_len,
                                         uint8_t out64[64]) {
    uint64_t d[4];
    p256_load_be(d, priv);
    if (!p256_scalar_valid(d)) {
        wing_zeroize_raw(d, sizeof(d));
        return -1;
    }

    uint8_t digest[32], h1_oct[32];
    wing_sha256_raw(msg, msg_len, digest);
    uint64_t z[4];
    p256_load_be(z, digest);
    p256_sc_cond_sub_n(z, z);
    p256_store_be(h1_oct, z);

    /* RFC 6979 Section 3.2 HMAC-DRBG (SHA-256). */
    uint8_t V[32], K[32], bx[64];
    memset(V, 0x01, 32);
    memset(K, 0x00, 32);
    memcpy(bx, priv, 32);
    memcpy(bx + 32, h1_oct, 32);

    const uint8_t b0 = 0x00, b1 = 0x01;
    wing_hmac_sha256_raw(K, 32, V, 32, &b0, 1, bx, 64, K);
    wing_hmac_sha256_raw(K, 32, V, 32, NULL, 0, NULL, 0, V);
    wing_hmac_sha256_raw(K, 32, V, 32, &b1, 1, bx, 64, K);
    wing_hmac_sha256_raw(K, 32, V, 32, NULL, 0, NULL, 0, V);

    uint64_t d_m[4], z_m[4];
    p256_sc_mul(d_m, d, P256_N_RR);
    p256_sc_mul(z_m, z, P256_N_RR);

    uint64_t k[4] = {0}, zinv[4] = {0}, z2[4] = {0}, rx[4] = {0}, r_sc[4] = {0};
    uint64_t k_m[4] = {0}, kinv_m[4] = {0}, r_m[4] = {0}, rd_m[4] = {0}, num_m[4] = {0}, s_m[4] = {0}, s_sc[4] = {0};
    p256_jac Rpt;
    memset(&Rpt, 0, sizeof(Rpt));

    int32_t ret = -1;
    for (int attempt = 0; attempt < 64; attempt++) {
        wing_hmac_sha256_raw(K, 32, V, 32, NULL, 0, NULL, 0, V);
        p256_load_be(k, V);
        if (p256_scalar_valid(k)) {
            p256_mul_base(&Rpt, k);
            if (!p256_is_zero(Rpt.z)) {
                p256_fe_inv(zinv, Rpt.z);
                p256_fe_sqr(z2, zinv);
                p256_fe_mul(rx, Rpt.x, z2);
                p256_fe_from_mont(rx, rx);
                p256_sc_cond_sub_n(r_sc, rx);
                if (!p256_is_zero(r_sc)) {
                    static const uint64_t one[4] = {1, 0, 0, 0};
                    p256_sc_mul(k_m, k, P256_N_RR);
                    p256_sc_inv(kinv_m, k_m);
                    p256_sc_mul(r_m, r_sc, P256_N_RR);
                    p256_sc_mul(rd_m, r_m, d_m);
                    p256_sc_add(num_m, z_m, rd_m);
                    p256_sc_mul(s_m, kinv_m, num_m);
                    p256_sc_mul(s_sc, s_m, one);
                    wing_zeroize_raw(k_m, sizeof(k_m));
                    wing_zeroize_raw(kinv_m, sizeof(kinv_m));
                    wing_zeroize_raw(r_m, sizeof(r_m));
                    wing_zeroize_raw(rd_m, sizeof(rd_m));
                    wing_zeroize_raw(num_m, sizeof(num_m));
                    if (!p256_is_zero(s_sc)) {
                        p256_store_be(out64, r_sc);
                        p256_store_be(out64 + 32, s_sc);
                        ret = 1;
                        break;
                    }
                }
            }
        }
        wing_zeroize_raw(k, sizeof(k));
        wing_zeroize_raw(&Rpt, sizeof(Rpt));
        wing_zeroize_raw(zinv, sizeof(zinv));
        wing_zeroize_raw(z2, sizeof(z2));
        wing_zeroize_raw(rx, sizeof(rx));
        wing_zeroize_raw(r_sc, sizeof(r_sc));
        wing_zeroize_raw(s_m, sizeof(s_m));
        wing_zeroize_raw(s_sc, sizeof(s_sc));
        wing_hmac_sha256_raw(K, 32, V, 32, &b0, 1, NULL, 0, K);
        wing_hmac_sha256_raw(K, 32, V, 32, NULL, 0, NULL, 0, V);
    }

    wing_zeroize_raw(k, sizeof(k));
    wing_zeroize_raw(&Rpt, sizeof(Rpt));
    wing_zeroize_raw(zinv, sizeof(zinv));
    wing_zeroize_raw(z2, sizeof(z2));
    wing_zeroize_raw(rx, sizeof(rx));
    wing_zeroize_raw(r_sc, sizeof(r_sc));
    wing_zeroize_raw(k_m, sizeof(k_m));
    wing_zeroize_raw(kinv_m, sizeof(kinv_m));
    wing_zeroize_raw(r_m, sizeof(r_m));
    wing_zeroize_raw(rd_m, sizeof(rd_m));
    wing_zeroize_raw(num_m, sizeof(num_m));
    wing_zeroize_raw(s_m, sizeof(s_m));
    wing_zeroize_raw(s_sc, sizeof(s_sc));
    wing_zeroize_raw(digest, sizeof(digest));
    wing_zeroize_raw(h1_oct, sizeof(h1_oct));
    wing_zeroize_raw(z, sizeof(z));
    wing_zeroize_raw(z_m, sizeof(z_m));
    wing_zeroize_raw(d, sizeof(d));
    wing_zeroize_raw(d_m, sizeof(d_m));
    wing_zeroize_raw(V, sizeof(V));
    wing_zeroize_raw(K, sizeof(K));
    wing_zeroize_raw(bx, sizeof(bx));
    return ret;
}
#endif /* __SIZEOF_INT128__ */

int32_t wing_p256_pubkey(wing_bytes_ro priv, wing_bytes_rw out65) {
    if (!priv.data || priv.len != 32 || !out65.data || out65.len != 65) return 0;
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    p256_init_base_table_once();
    return wing_p256_pubkey_core(priv.data, out65.data);
#else
    return 0;
#endif
}

int32_t wing_p256_ecdh(wing_bytes_ro priv, wing_bytes_ro peer65, wing_bytes_rw out32) {
    if (!priv.data || priv.len != 32 || !peer65.data || peer65.len != 65 || !out32.data || out32.len != 32) return 0;
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    return wing_p256_ecdh_core(priv.data, peer65.data, out32.data);
#else
    return 0;
#endif
}

int32_t wing_p256_ecdsa_sign(wing_bytes_ro priv, wing_bytes_ro msg, wing_bytes_rw out64) {
    if (!priv.data || priv.len != 32 || !out64.data || out64.len != 64 || msg.len < 0 || (msg.len > 0 && !msg.data)) {
        return 0;
    }
#if defined(__SIZEOF_INT128__) && !defined(__TINYC__)
    p256_init_base_table_once();
    return wing_p256_ecdsa_sign_core(priv.data, msg.data, msg.len, out64.data);
#else
    return 0;
#endif
}

/* Process-wide PureGoose stateless session ticket key (4B key_name + 32B AES-256-GCM key)
 * shared across all worker threads so SO_REUSEPORT resumptions succeed on any worker. */
static uint8_t g_pure_stek_shared[36];
static volatile int g_pure_stek_state = 0; /* 0 = empty, 1 = writing, 2 = ready */

int32_t wing_pure_stek_get_or_init(wing_bytes_ro seed36, wing_bytes_rw out36) {
    if (!out36.data || out36.len < 36) return 0;
    for (;;) {
        int st = wing_atomic_load_acq_i32(&g_pure_stek_state);
        if (st == 2) {
            if (!wing_atomic_cas_i32(&g_pure_stek_state, 2, 3)) {
                wing_cpu_pause();
                continue;
            }
            memcpy(out36.data, g_pure_stek_shared, 36);
            wing_atomic_store_rel_i32(&g_pure_stek_state, 2);
            return 1;
        }
        if (st == 0) {
            if (!seed36.data || seed36.len < 36) return 0;
            if (wing_atomic_cas_i32(&g_pure_stek_state, 0, 1)) {
                memcpy(g_pure_stek_shared, seed36.data, 36);
                memcpy(out36.data, g_pure_stek_shared, 36);
                wing_atomic_store_rel_i32(&g_pure_stek_state, 2);
                return 1;
            }
        }
        wing_cpu_pause();
    }
}

int32_t wing_pure_stek_rotate(wing_bytes_ro key36) {
    if (!key36.data || key36.len < 36) return 0;
    for (;;) {
        int st = wing_atomic_load_acq_i32(&g_pure_stek_state);
        if (st == 0 || st == 2) {
            if (wing_atomic_cas_i32(&g_pure_stek_state, st, 1)) {
                memcpy(g_pure_stek_shared, key36.data, 36);
                wing_atomic_store_rel_i32(&g_pure_stek_state, 2);
                return 1;
            }
        }
        wing_cpu_pause();
    }
}
