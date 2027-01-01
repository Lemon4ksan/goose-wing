// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Dynamically-loaded sans-IO TLS backend C shim for goose-wing.
// Loads OpenSSL/BoringSSL (cross-platform) and Windows Schannel (secur32.dll)
// at runtime with zero link-time OpenSSL or Secur32 library dependencies.
// Optional override:
//   - Runtime path: WING_OPENSSL_LIB / WING_CRYPTO_LIB environment variables.

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>
#elif !defined(__wasm__)
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define WING_TLS_KIND_PURE 0
#define WING_TLS_KIND_OPENSSL 1
#define WING_TLS_KIND_SCHANNEL 2
#define WING_TLS_KIND_SECURE_TRANSPORT 3
#define WING_TLS_KIND_AUTO 4
#define WING_TLS_KIND_SYSTEM_ONLY 5

#define WING_TLS_MIN_TLS13 0
#define WING_TLS_MIN_TLS12 1

#define WING_TLS_FLAG_INSECURE_SKIP_VERIFY 1
#define WING_TLS_FLAG_NO_SYSTEM_ROOTS 2
#define WING_TLS_FLAG_NO_SESSION_TICKETS 4
#define WING_TLS_FLAG_REQUIRE_ALPN_MATCH 8
#define WING_TLS_FLAG_REQUIRE_CLIENT_CERT 16
#define WING_TLS_FLAG_SERVER_IS_IP_LITERAL 32
#define WING_TLS_FLAG_ENABLE_PQ_HYBRID 64
#define WING_TLS_FLAG_STRICT_SNI 128
#define WING_TLS_FLAG_NO_SESSION_CACHE 256
#define WING_TLS_FLAG_OPTIONAL_CLIENT_CERT 512

#define WING_TLS_ST_OK 0
#define WING_TLS_ST_WANT_READ 1
#define WING_TLS_ST_WANT_WRITE 2
#define WING_TLS_ST_CLOSED 3
#define WING_TLS_ST_UNAVAILABLE 4
#define WING_TLS_ST_HS_ERR 5
#define WING_TLS_ST_VERIFY_ERR 6
#define WING_TLS_ST_ERR 7
#define WING_TLS_ST_UNEXPECTED_EOF 8

#define WING_TLS_EPS_CHUNKS 64
#define WING_TLS_EPS_CHUNK_SIZE 1024
#define WING_TLS_MAX_HANDLES 65535
#define WING_TLS_MAX_CTX_HANDLES 256
#define WING_TLS_CTX_SHARDS 16
#define WING_TLS_CLI_SESS_CACHE_CAP 64
#define WING_TLS_MAX_BUF_CAP (4 * 1024 * 1024)

#if defined(_MSC_VER)
#include <intrin.h>
static int32_t wing_atomic_load_i32(const volatile int32_t *p) {
#if defined(_M_ARM64) || defined(_M_ARM)
    int32_t v = (int32_t)__iso_volatile_load32((const volatile __int32 *)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#else
    int32_t v = *p;
    _ReadWriteBarrier();
    return v;
#endif
}
static void wing_atomic_store_i32(volatile int32_t *p, int32_t v) {
#if defined(_M_ARM64) || defined(_M_ARM)
    __dmb(_ARM64_BARRIER_ISH);
    __iso_volatile_store32((volatile __int32 *)p, (__int32)v);
#else
    _ReadWriteBarrier();
    *p = v;
#endif
}
static int32_t wing_atomic_add_i32(volatile int32_t *p, int32_t d) {
    return (int32_t)_InterlockedExchangeAdd((volatile long *)p, (long)d) + d;
}
static uint32_t wing_atomic_fetch_add_u32(volatile uint32_t *p, uint32_t d) {
    return (uint32_t)_InterlockedExchangeAdd((volatile long *)p, (long)d);
}
static void *wing_atomic_load_ptr(void *const volatile *p) {
#if defined(_M_ARM64)
    void *v = (void *)(uintptr_t)__iso_volatile_load64((const volatile __int64 *)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#elif defined(_M_ARM)
    void *v = (void *)(uintptr_t)__iso_volatile_load32((const volatile __int32 *)p);
    __dmb(_ARM64_BARRIER_ISH);
    return v;
#else
    void *v = *p;
    _ReadWriteBarrier();
    return v;
#endif
}
static void wing_atomic_store_ptr(void *volatile *p, void *v) {
#if defined(_M_ARM64)
    __dmb(_ARM64_BARRIER_ISH);
    __iso_volatile_store64((volatile __int64 *)p, (__int64)(uintptr_t)v);
#elif defined(_M_ARM)
    __dmb(_ARM64_BARRIER_ISH);
    __iso_volatile_store32((volatile __int32 *)p, (__int32)(uintptr_t)v);
#else
    _ReadWriteBarrier();
    *p = v;
#endif
}
#elif defined(__GNUC__) || defined(__clang__)
static int32_t wing_atomic_load_i32(const volatile int32_t *p) {
    return __atomic_load_n((const int32_t *)p, __ATOMIC_ACQUIRE);
}
static void wing_atomic_store_i32(volatile int32_t *p, int32_t v) {
    __atomic_store_n((int32_t *)p, v, __ATOMIC_RELEASE);
}
static int32_t wing_atomic_add_i32(volatile int32_t *p, int32_t d) {
    return __atomic_add_fetch((int32_t *)p, d, __ATOMIC_ACQ_REL);
}
static uint32_t wing_atomic_fetch_add_u32(volatile uint32_t *p, uint32_t d) {
    return __atomic_fetch_add((uint32_t *)p, d, __ATOMIC_RELAXED);
}
static void *wing_atomic_load_ptr(void *const volatile *p) { return __atomic_load_n((void **)p, __ATOMIC_ACQUIRE); }
static void wing_atomic_store_ptr(void *volatile *p, void *v) { __atomic_store_n((void **)p, v, __ATOMIC_RELEASE); }
#else
static int32_t wing_atomic_load_i32(const volatile int32_t *p) { return *p; }
static void wing_atomic_store_i32(volatile int32_t *p, int32_t v) { *p = v; }
static int32_t wing_atomic_add_i32(volatile int32_t *p, int32_t d) {
    int32_t v = *p + d;
    *p = v;
    return v;
}
static uint32_t wing_atomic_fetch_add_u32(volatile uint32_t *p, uint32_t d) {
    uint32_t old = *p;
    *p = old + d;
    return old;
}
static void *wing_atomic_load_ptr(void *const volatile *p) { return *p; }
static void wing_atomic_store_ptr(void *volatile *p, void *v) { *p = v; }
#endif

#pragma pack(push, 1)
typedef struct {
    const uint8_t *data;
    int64_t len;
} wing_tls_ro;

typedef struct {
    uint8_t *data;
    int64_t len;
} wing_tls_rw;
#pragma pack(pop)

static void wing_tls_zeroize(volatile void *ptr, size_t len) {
    if (ptr == NULL || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++)
        p[i] = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

static int clamp_i32(int64_t n) {
    if (n <= 0) return 0;
    return n > 0x7FFFFFFF ? 0x7FFFFFFF : (int)n;
}

static int load_fn_sym(void *dst, const void *src) {
    if (src == NULL) return 0;
    memcpy(dst, &src, sizeof(void *));
    return 1;
}

#if !defined(__wasm__)
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} tls_buf_t;

static int tls_buf_append(tls_buf_t *b, const uint8_t *src, size_t n) {
    if (n == 0) return 1;
    if (src == NULL || n > WING_TLS_MAX_BUF_CAP || b->len > WING_TLS_MAX_BUF_CAP - n) return 0;
    size_t need = b->len + n;
    if (need > b->cap) {
        size_t ncap = b->cap ? b->cap : 4096;
        while (ncap < need)
            ncap *= 2;
        if (ncap > WING_TLS_MAX_BUF_CAP) ncap = need;
        uint8_t *nb = (uint8_t *)malloc(ncap);
        if (nb == NULL) return 0;
        if (b->data != NULL) {
            if (b->len > 0) memcpy(nb, b->data, b->len);
            wing_tls_zeroize(b->data, b->cap);
            free(b->data);
        }
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 1;
}

static void tls_buf_consume(tls_buf_t *b, size_t n) {
    if (n == 0 || b->len == 0) return;
    if (n >= b->len) {
        wing_tls_zeroize(b->data, b->len);
        b->len = 0;
        return;
    }
    size_t rem = b->len - n;
    memmove(b->data, b->data + n, rem);
    wing_tls_zeroize(b->data + rem, n);
    b->len = rem;
}

static void tls_buf_free(tls_buf_t *b) {
    if (b->data != NULL) {
        wing_tls_zeroize(b->data, b->cap);
        free(b->data);
    }
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}
#endif

/* ---- OpenSSL / BoringSSL Driver (Dynamic or Direct-Link) --------------- */

#define OSSL_SSL_ERROR_NONE 0
#define OSSL_SSL_ERROR_WANT_READ 2
#define OSSL_SSL_ERROR_WANT_WRITE 3
#define OSSL_SSL_ERROR_ZERO_RETURN 6
#define OSSL_SSL_VERIFY_NONE 0
#define OSSL_SSL_VERIFY_PEER 1
#define OSSL_SSL_VERIFY_FAIL_IF_NO_PEER_CERT 2
#define OSSL_CTRL_EXTRA_CHAIN_CERT 14
#define OSSL_CTRL_MODE 33
#define OSSL_CTRL_SET_SESS_CACHE_MODE 44
#define OSSL_CTRL_SET_SNI 55
#define OSSL_CTRL_GET_TLSEXT_TICKET_KEYS 58
#define OSSL_CTRL_SET_TLSEXT_TICKET_KEYS 59
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB 63
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG 64
#define OSSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP 71
#define OSSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS 83
#define OSSL_CTRL_CHAIN_CERT 89
#define OSSL_CTRL_SET_GROUPS_LIST 92
#define WING_MAX_OCSP_STAPLE_LEN 4096
#define OSSL_CTRL_SET_MIN_PROTO_VERSION 123
#define OSSL_CTRL_GET_NEGOTIATED_GROUP 134
#define OSSL_MODE_RELEASE_BUFFERS 0x00000010L
#define OSSL_SESS_CACHE_OFF 0x0000L
#define OSSL_SESS_CACHE_CLIENT 0x0001L
#define OSSL_SESS_CACHE_SERVER 0x0002L
#define OSSL_SESS_CACHE_NO_INTERNAL 0x0300L
#define OSSL_TLSEXT_NAMETYPE_HOST_NAME 0
#define OSSL_TLSEXT_TYPE_SERVER_NAME 0
#define OSSL_TLSEXT_TYPE_ALPN 16
#define OSSL_CLIENT_HELLO_ERROR 0
#define OSSL_CLIENT_HELLO_SUCCESS 1
#define OSSL_TLS1_AD_UNRECOGNIZED_NAME 112
#define OSSL_TLS1_2_VERSION 0x0303
#define OSSL_TLS1_3_VERSION 0x0304
#define OSSL_FILETYPE_PEM 1
#define OSSL_BIO_CTRL_PENDING 10
#define WING_OSSL_MAX_WBIO_PENDING 65536L
#define OSSL_TLSEXT_ERR_OK 0
#define OSSL_TLSEXT_ERR_ALERT_FATAL 2
#define OSSL_TLSEXT_ERR_NOACK 3
#define OSSL_MAX_SID_CTX_LENGTH 32u
#define OSSL_SSL_OP_IGNORE_UNEXPECTED_EOF 0x00000080ULL
#define OSSL_SSL_OP_NO_TICKET 0x00004000ULL

typedef int (*ossl_alpn_cb_t)(void *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                              unsigned int inlen, void *arg);
typedef int (*ossl_client_hello_cb_t)(void *ssl, int *al, void *arg);
typedef int (*ossl_new_sess_cb_t)(void *ssl, void *sess);
typedef void (*ossl_keylog_cb_t)(const void *ssl, const char *line);
typedef int (*ossl_ticket_key_evp_cb_t)(void *ssl, unsigned char *key_name, unsigned char *iv, void *cctx, void *hctx,
                                        int enc);
typedef void (*ossl_void_cb_t)(void);
typedef int (*ossl_status_cb_t)(void *ssl, void *arg);

typedef struct {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} wing_ossl_param_t;

typedef struct {
    int probed;
    int available;
    int is_boringssl;
    int is_awslc;
    int quic_crypto_available;
    int quic_tls_mode; /* 0=none, 1=BoringSSL/AWS-LC SSL_set_quic_method, 2=OpenSSL 3.5+ SSL_set_quic_tls_cbs */
    int ssl_ex_idx;
    unsigned long version_num;
    unsigned long (*OpenSSL_version_num)(void);
    const char *(*OpenSSL_version)(int);
    const void *(*TLS_client_method)(void);
    const void *(*TLS_server_method)(void);
    void *(*SSL_CTX_new)(const void *);
    void (*SSL_CTX_free)(void *);
    int (*SSL_CTX_up_ref)(void *);
    long (*SSL_CTX_ctrl)(void *, int, long, void *);
    long (*SSL_CTX_callback_ctrl)(void *, int, ossl_void_cb_t);
    int (*SSL_CTX_set_ocsp_response)(void *, const uint8_t *, size_t);
    int (*SSL_CTX_set_min_proto_version)(void *, uint16_t);
    int (*SSL_CTX_set1_groups_list)(void *, const char *);
    uint32_t (*SSL_CTX_set_mode)(void *, uint32_t);
    int (*SSL_CTX_set_session_cache_mode)(void *, int);
    int (*SSL_CTX_add_extra_chain_cert)(void *, void *);
    int (*SSL_CTX_clear_extra_chain_certs)(void *);
    void (*SSL_CTX_set1_cert_store)(void *, void *);
    int (*SSL_CTX_set_tlsext_ticket_keys)(void *, const void *, size_t);
    uint64_t (*SSL_CTX_set_options)(void *, uint64_t);
    uint64_t (*SSL_CTX_clear_options)(void *, uint64_t);
    int (*SSL_CTX_set_cipher_list)(void *, const char *);
    int (*SSL_CTX_set_strict_cipher_list)(void *, const char *);
    int (*SSL_CTX_set1_tls13_ciphers)(void *, const uint16_t *, const uint32_t *, size_t);
    int (*SSL_CTX_set_num_tickets)(void *, size_t);
    int (*SSL_CTX_set_session_id_context)(void *, const unsigned char *, unsigned int);
    int (*SSL_CTX_set_tlsext_ticket_key_evp_cb)(void *, ossl_ticket_key_evp_cb_t);
    void (*SSL_CTX_sess_set_new_cb)(void *, ossl_new_sess_cb_t);
    void (*SSL_CTX_set_client_hello_cb)(void *, ossl_client_hello_cb_t, void *);
    void (*SSL_CTX_set_select_certificate_cb)(void *, int (*)(const void *));
    void (*SSL_CTX_set_keylog_callback)(void *, ossl_keylog_cb_t);
    void *(*SSL_CTX_get_cert_store)(const void *);
    int (*SSL_CTX_set_default_verify_paths)(void *);
    int (*SSL_CTX_load_verify_locations)(void *, const char *, const char *);
    void (*SSL_CTX_set_verify)(void *, int, void *);
    int (*SSL_CTX_use_certificate_chain_file)(void *, const char *);
    int (*SSL_CTX_use_PrivateKey_file)(void *, const char *, int);
    int (*SSL_CTX_use_certificate)(void *, void *);
    int (*SSL_CTX_use_PrivateKey)(void *, void *);
    int (*SSL_use_certificate)(void *, void *);
    int (*SSL_use_PrivateKey)(void *, void *);
    int (*SSL_add1_chain_cert)(void *, void *);
    int (*SSL_clear_chain_certs)(void *);
    int (*SSL_CTX_check_private_key)(const void *);
    void (*SSL_CTX_set_alpn_select_cb)(void *, ossl_alpn_cb_t, void *);
    void *(*SSL_new)(void *);
    void (*SSL_free)(void *);
    void *(*SSL_set_SSL_CTX)(void *, void *);
    void (*SSL_set_post_handshake_auth)(void *, int);
    int (*SSL_key_update)(void *, int);
    int (*SSL_set_ex_data)(void *, int, void *);
    void *(*SSL_get_ex_data)(const void *, int);
    int (*SSL_client_hello_get0_ext)(void *, unsigned int, const unsigned char **, size_t *);
    int (*SSL_early_callback_ctx_extension_get)(const void *, uint16_t, const unsigned char **, size_t *);
    const char *(*SSL_get_servername)(const void *, const int);
    int (*SSL_set_session)(void *, void *);
    int (*SSL_session_reused)(const void *);
    void (*SSL_SESSION_free)(void *);
    int (*SSL_SESSION_up_ref)(void *);
    void *(*SSL_SESSION_dup)(const void *);
    int (*i2d_SSL_SESSION)(void *, unsigned char **);
    void *(*d2i_SSL_SESSION)(void **, const unsigned char **, long);
    void (*SSL_set_connect_state)(void *);
    void (*SSL_set_accept_state)(void *);
    void (*SSL_set_bio)(void *, void *, void *);
    int (*SSL_do_handshake)(void *);
    int (*SSL_read)(void *, void *, int);
    int (*SSL_write)(void *, const void *, int);
    int (*SSL_shutdown)(void *);
    int (*SSL_get_error)(const void *, int);
    long (*SSL_ctrl)(void *, int, long, void *);
    int (*SSL_set_tlsext_host_name)(void *, const char *);
    int (*SSL_set1_host)(void *, const char *);
    void *(*SSL_get0_param)(void *);
    int (*X509_VERIFY_PARAM_set1_ip_asc)(void *, const char *);
    void *(*d2i_X509)(void **, const unsigned char **, long);
    int (*i2d_X509)(void *, unsigned char **);
    void *(*SSL_get1_peer_certificate)(void *);
    void *(*SSL_get_peer_cert_chain)(const void *);
    int (*OPENSSL_sk_num)(const void *);
    void *(*OPENSSL_sk_value)(const void *, int);
    void *(*CRYPTO_malloc)(size_t, const char *, int);
    void (*CRYPTO_free)(void *, const char *, int);
    int (*X509_STORE_add_cert)(void *, void *);
    int (*X509_check_private_key)(const void *, const void *);
    void (*X509_free)(void *);
    void *(*PEM_read_bio_X509)(void *, void **, void *, void *);
    void *(*PEM_read_bio_PrivateKey)(void *, void **, void *, void *);
    void (*EVP_PKEY_free)(void *);
    const void *(*EVP_aes_256_cbc)(void);
    int (*EVP_CipherInit_ex)(void *, const void *, void *, const unsigned char *, const unsigned char *, int);
    int (*EVP_MAC_CTX_set_params)(void *, const wing_ossl_param_t *);
    const void *(*EVP_sha256)(void);
    void *(*EVP_MD_CTX_new)(void);
    void (*EVP_MD_CTX_free)(void *);
    int (*EVP_DigestInit_ex)(void *, const void *, void *);
    int (*EVP_DigestUpdate)(void *, const void *, size_t);
    int (*EVP_DigestFinal_ex)(void *, unsigned char *, unsigned int *);
    void *(*EVP_CIPHER_CTX_new)(void);
    void (*EVP_CIPHER_CTX_free)(void *);
    int (*EVP_CIPHER_CTX_reset)(void *);
    int (*EVP_CIPHER_CTX_ctrl)(void *, int, int, void *);
    int (*EVP_CIPHER_CTX_set_padding)(void *, int);
    int (*EVP_EncryptInit_ex)(void *, const void *, void *, const unsigned char *, const unsigned char *);
    int (*EVP_EncryptUpdate)(void *, unsigned char *, int *, const unsigned char *, int);
    int (*EVP_EncryptFinal_ex)(void *, unsigned char *, int *);
    int (*EVP_DecryptInit_ex)(void *, const void *, void *, const unsigned char *, const unsigned char *);
    int (*EVP_DecryptUpdate)(void *, unsigned char *, int *, const unsigned char *, int);
    int (*EVP_DecryptFinal_ex)(void *, unsigned char *, int *);
    const void *(*EVP_aes_128_gcm)(void);
    const void *(*EVP_aes_256_gcm)(void);
    const void *(*EVP_aes_128_ecb)(void);
    const void *(*EVP_aes_256_ecb)(void);
    const void *(*EVP_sha384)(void);
    unsigned char *(*HMAC)(const void *, const void *, int, const unsigned char *, size_t, unsigned char *,
                           unsigned int *);
    int (*FIPS_mode)(void);
    int (*EVP_default_properties_is_fips_enabled)(void *);
    const void *(*SSL_get_current_cipher)(const void *);
    unsigned long (*SSL_CIPHER_get_id)(const void *);
    int (*SSL_CTX_set_ciphersuites)(void *, const char *);
    int (*SSL_set_quic_method)(void *, const void *);
    int (*SSL_provide_quic_data)(void *, int, const uint8_t *, size_t);
    int (*SSL_set_quic_transport_params)(void *, const uint8_t *, size_t);
    void (*SSL_get_peer_quic_transport_params)(const void *, const uint8_t **, size_t *);
    int (*SSL_process_quic_post_handshake)(void *);
    int (*SSL_set_quic_tls_cbs)(void *, const void *, void *);
    int (*SSL_set_quic_tls_transport_params)(void *, const unsigned char *, size_t);
    int (*RAND_bytes)(unsigned char *, int);
    void (*ERR_clear_error)(void);
    int (*SSL_set_alpn_protos)(void *, const unsigned char *, unsigned int);
    void (*SSL_get0_alpn_selected)(const void *, const unsigned char **, unsigned int *);
    const char *(*SSL_get0_group_name)(void *);
    const char *(*OBJ_nid2sn)(int);
    long (*SSL_get_verify_result)(const void *);
    const void *(*BIO_s_mem)(void);
    void *(*BIO_new)(const void *);
    void *(*BIO_new_mem_buf)(const void *, int);
    int (*BIO_free)(void *);
    int (*BIO_write)(void *, const void *, int);
    int (*BIO_read)(void *, void *, int);
    long (*BIO_ctrl)(void *, int, long, void *);
} ossl_api_t;

static ossl_api_t g_ossl;

#if !defined(__wasm__)
#ifdef _WIN32
#ifndef BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE
#define BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE 0x00000001u
#endif
#ifndef BASE_SEARCH_PATH_PERMANENT
#define BASE_SEARCH_PATH_PERMANENT 0x00008000u
#endif
#ifndef LOAD_LIBRARY_SEARCH_APPLICATION_DIR
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x00000200u
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif
#ifndef LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS 0x00001000u
#endif
#ifndef LOAD_WITH_ALTERED_SEARCH_PATH
#define LOAD_WITH_ALTERED_SEARCH_PATH 0x00000008u
#endif

static INIT_ONCE g_dll_harden_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK wing_win_harden_dll_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    typedef BOOL(WINAPI * pfn_SetDllDirectoryW)(LPCWSTR);
    typedef BOOL(WINAPI * pfn_SetSearchPathMode)(DWORD);
    typedef BOOL(WINAPI * pfn_SetDefaultDllDirectories)(DWORD);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32 != NULL) {
        pfn_SetDllDirectoryW pfn_sdd = NULL;
        pfn_SetSearchPathMode pfn_spm = NULL;
        pfn_SetDefaultDllDirectories pfn_sddd = NULL;
        if (load_fn_sym(&pfn_sdd, (const void *)(uintptr_t)GetProcAddress(k32, "SetDllDirectoryW"))) {
            (void)pfn_sdd(L"");
        }
        if (load_fn_sym(&pfn_spm, (const void *)(uintptr_t)GetProcAddress(k32, "SetSearchPathMode"))) {
            (void)pfn_spm(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT);
        }
        if (load_fn_sym(&pfn_sddd, (const void *)(uintptr_t)GetProcAddress(k32, "SetDefaultDllDirectories"))) {
            (void)pfn_sddd(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        }
    }
    return TRUE;
}

static void wing_win_harden_dll_search(void) {
    InitOnceExecuteOnce(&g_dll_harden_once, wing_win_harden_dll_once_cb, NULL, NULL);
}

static void *dyn_open_system32(const char *name) {
    if (name == NULL || name[0] == '\0') return NULL;
    wing_win_harden_dll_search();
    wchar_t wname[256];
    size_t i = 0;
    while (name[i] != '\0') {
        unsigned char c = (unsigned char)name[i];
        if (i >= 255 || c >= 0x80 || c == '\\' || c == '/') return NULL;
        wname[i] = (wchar_t)c;
        i++;
    }
    wname[i] = L'\0';
    return (void *)LoadLibraryExW(wname, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
}

static void *dyn_open_system32_any(const char *const *names) {
    for (size_t i = 0; names[i] != NULL; i++) {
        void *h = dyn_open_system32(names[i]);
        if (h != NULL) return h;
    }
    return NULL;
}
#endif

static void dyn_close_lib(void *lib) {
    if (lib == NULL) return;
#ifdef _WIN32
    FreeLibrary((HMODULE)lib);
#else
    dlclose(lib);
#endif
}

static void *dyn_open_one(const char *name) {
    if (name == NULL || name[0] == '\0') return NULL;
#ifdef _WIN32
    wing_win_harden_dll_search();
    if (strchr(name, '\\') != NULL || strchr(name, '/') != NULL) {
        return (void *)LoadLibraryExA(name, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    return (void *)LoadLibraryExA(name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}

static void *dyn_open_any(const char *const *names) {
    for (size_t i = 0; names[i] != NULL; i++) {
        void *h = dyn_open_one(names[i]);
        if (h != NULL) return h;
    }
    return NULL;
}

static void *dyn_sym(void *lib, const char *name) {
    if (lib == NULL) return NULL;
#ifdef _WIN32
    FARPROC p = GetProcAddress((HMODULE)lib, name);
    return (void *)(uintptr_t)p;
#else
    return dlsym(lib, name);
#endif
}

static void *dyn_open_sibling(const char *sibling_path, const char *const *names) {
    if (sibling_path == NULL || sibling_path[0] == '\0') return NULL;
    const char *slash1 = strrchr(sibling_path, '/');
    const char *slash2 = strrchr(sibling_path, '\\');
    const char *sep = (slash2 != NULL && (slash1 == NULL || slash2 > slash1)) ? slash2 : slash1;
    if (sep == NULL) return NULL;
    size_t dir_len = (size_t)(sep - sibling_path) + 1;
    for (size_t i = 0; names[i] != NULL; i++) {
        const char *cand = names[i];
        if (strchr(cand, '/') != NULL || strchr(cand, '\\') != NULL) continue;
        size_t clen = strlen(cand);
        if (dir_len + clen >= 4096) continue;
        char full[4096];
        memcpy(full, sibling_path, dir_len);
        memcpy(full + dir_len, cand, clen + 1);
        void *h = dyn_open_one(full);
        if (h != NULL) return h;
    }
    return NULL;
}

static void ossl_probe_impl(void) {
    g_ossl.probed = 1;
    g_ossl.ssl_ex_idx = -1;
#ifdef _WIN32
    wing_win_harden_dll_search();
    static const char *const ssl_names[] = {"libssl-3-x64.dll", "libssl-3.dll", NULL};
    static const char *const cry_names[] = {"libcrypto-3-x64.dll", "libcrypto-3.dll", NULL};
#elif defined(__APPLE__)
    static const char *const ssl_names[] = {"libssl.3.dylib",
                                            "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
                                            "/opt/homebrew/lib/libssl.3.dylib",
                                            "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
                                            "/usr/local/lib/libssl.3.dylib",
                                            "/opt/local/lib/libssl.3.dylib",
                                            NULL};
    static const char *const cry_names[] = {"libcrypto.3.dylib",
                                            "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
                                            "/opt/homebrew/lib/libcrypto.3.dylib",
                                            "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
                                            "/usr/local/lib/libcrypto.3.dylib",
                                            "/opt/local/lib/libcrypto.3.dylib",
                                            NULL};
#else
    static const char *const ssl_names[] = {"libssl.so.3", "libssl.so", NULL};
    static const char *const cry_names[] = {"libcrypto.so.3", "libcrypto.so", NULL};
#endif
    const char *env_cry = getenv("WING_CRYPTO_LIB");
    const char *env_ssl = getenv("WING_OPENSSL_LIB");
    void *clib = dyn_open_one(env_cry);
    void *slib = dyn_open_one(env_ssl);
    if (slib != NULL && clib == NULL) {
        clib = dyn_open_sibling(env_ssl, cry_names);
    }
    if (slib == NULL) {
        for (size_t i = 0; ssl_names[i] != NULL; i++) {
            slib = dyn_open_one(ssl_names[i]);
            if (slib != NULL) {
                if (clib == NULL && cry_names[i] != NULL) {
                    clib = dyn_open_one(cry_names[i]);
                }
                break;
            }
        }
    }
    if (slib == NULL) {
        dyn_close_lib(clib);
        return;
    }
    int clib_owned = (clib != NULL);
    if (clib == NULL) {
        clib = dyn_open_any(cry_names);
        clib_owned = (clib != NULL);
    }
    if (clib == NULL) clib = slib;

    int ok = 1;
    void *ver_sym = dyn_sym(clib, "OpenSSL_version_num");
    if (ver_sym == NULL) ver_sym = dyn_sym(slib, "OpenSSL_version_num");
    ok &= load_fn_sym(&g_ossl.OpenSSL_version_num, ver_sym);
    void *ver_str_sym = dyn_sym(clib, "OpenSSL_version");
    if (ver_str_sym == NULL) ver_str_sym = dyn_sym(slib, "OpenSSL_version");
    (void)load_fn_sym(&g_ossl.OpenSSL_version, ver_str_sym);
    if (dyn_sym(clib, "AWSLC_version") != NULL) {
        g_ossl.is_awslc = 1;
        g_ossl.is_boringssl = 1;
    }
    if (dyn_sym(clib, "BORINGSSL_self_test") != NULL) g_ossl.is_boringssl = 1;
    if (g_ossl.OpenSSL_version != NULL) {
        const char *vs = g_ossl.OpenSSL_version(0);
        if (vs != NULL) {
            if (strstr(vs, "AWS-LC") != NULL) {
                g_ossl.is_awslc = 1;
                g_ossl.is_boringssl = 1;
            } else if (strstr(vs, "BoringSSL") != NULL) {
                g_ossl.is_boringssl = 1;
            }
        }
    }
    if (ok) {
        g_ossl.version_num = g_ossl.OpenSSL_version_num();
        unsigned long min_ver = g_ossl.is_boringssl ? 0x10100000UL : 0x30000000UL;
        if (g_ossl.version_num < min_ver) {
            ok = 0;
        }
    }
    ok &= load_fn_sym(&g_ossl.TLS_client_method, dyn_sym(slib, "TLS_client_method"));
    ok &= load_fn_sym(&g_ossl.TLS_server_method, dyn_sym(slib, "TLS_server_method"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_new, dyn_sym(slib, "SSL_CTX_new"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_free, dyn_sym(slib, "SSL_CTX_free"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_up_ref, dyn_sym(slib, "SSL_CTX_up_ref"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_min_proto_version, dyn_sym(slib, "SSL_CTX_set_min_proto_version"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set1_groups_list, dyn_sym(slib, "SSL_CTX_set1_groups_list"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_mode, dyn_sym(slib, "SSL_CTX_set_mode"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_session_cache_mode, dyn_sym(slib, "SSL_CTX_set_session_cache_mode"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_add_extra_chain_cert, dyn_sym(slib, "SSL_CTX_add_extra_chain_cert"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_clear_extra_chain_certs, dyn_sym(slib, "SSL_CTX_clear_extra_chain_certs"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set1_cert_store, dyn_sym(slib, "SSL_CTX_set1_cert_store"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_tlsext_ticket_keys, dyn_sym(slib, "SSL_CTX_set_tlsext_ticket_keys"));
    if (g_ossl.is_boringssl) {
        (void)load_fn_sym(&g_ossl.SSL_CTX_ctrl, dyn_sym(slib, "SSL_CTX_ctrl"));
        if (g_ossl.SSL_CTX_ctrl == NULL) {
            ok &= (g_ossl.SSL_CTX_set_min_proto_version != NULL && g_ossl.SSL_CTX_set1_groups_list != NULL);
        }
    } else {
        ok &= load_fn_sym(&g_ossl.SSL_CTX_ctrl, dyn_sym(slib, "SSL_CTX_ctrl"));
    }
    (void)load_fn_sym(&g_ossl.SSL_CTX_callback_ctrl, dyn_sym(slib, "SSL_CTX_callback_ctrl"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_ocsp_response, dyn_sym(slib, "SSL_CTX_set_ocsp_response"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_options, dyn_sym(slib, "SSL_CTX_set_options"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_clear_options, dyn_sym(slib, "SSL_CTX_clear_options"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_set_cipher_list, dyn_sym(slib, "SSL_CTX_set_cipher_list"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_strict_cipher_list, dyn_sym(slib, "SSL_CTX_set_strict_cipher_list"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set1_tls13_ciphers, dyn_sym(slib, "SSL_CTX_set1_tls13_ciphers"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_num_tickets, dyn_sym(slib, "SSL_CTX_set_num_tickets"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_session_id_context, dyn_sym(slib, "SSL_CTX_set_session_id_context"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_tlsext_ticket_key_evp_cb,
                      dyn_sym(slib, "SSL_CTX_set_tlsext_ticket_key_evp_cb"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_sess_set_new_cb, dyn_sym(slib, "SSL_CTX_sess_set_new_cb"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_client_hello_cb, dyn_sym(slib, "SSL_CTX_set_client_hello_cb"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_select_certificate_cb, dyn_sym(slib, "SSL_CTX_set_select_certificate_cb"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_keylog_callback, dyn_sym(slib, "SSL_CTX_set_keylog_callback"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_get_cert_store, dyn_sym(slib, "SSL_CTX_get_cert_store"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_set_default_verify_paths, dyn_sym(slib, "SSL_CTX_set_default_verify_paths"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_load_verify_locations, dyn_sym(slib, "SSL_CTX_load_verify_locations"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_set_verify, dyn_sym(slib, "SSL_CTX_set_verify"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_use_certificate_chain_file, dyn_sym(slib, "SSL_CTX_use_certificate_chain_file"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_use_PrivateKey_file, dyn_sym(slib, "SSL_CTX_use_PrivateKey_file"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_use_certificate, dyn_sym(slib, "SSL_CTX_use_certificate"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_use_PrivateKey, dyn_sym(slib, "SSL_CTX_use_PrivateKey"));
    (void)load_fn_sym(&g_ossl.SSL_use_certificate, dyn_sym(slib, "SSL_use_certificate"));
    (void)load_fn_sym(&g_ossl.SSL_use_PrivateKey, dyn_sym(slib, "SSL_use_PrivateKey"));
    (void)load_fn_sym(&g_ossl.SSL_add1_chain_cert, dyn_sym(slib, "SSL_add1_chain_cert"));
    (void)load_fn_sym(&g_ossl.SSL_clear_chain_certs, dyn_sym(slib, "SSL_clear_chain_certs"));
    ok &= load_fn_sym(&g_ossl.SSL_CTX_check_private_key, dyn_sym(slib, "SSL_CTX_check_private_key"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_alpn_select_cb, dyn_sym(slib, "SSL_CTX_set_alpn_select_cb"));
    ok &= load_fn_sym(&g_ossl.SSL_new, dyn_sym(slib, "SSL_new"));
    ok &= load_fn_sym(&g_ossl.SSL_free, dyn_sym(slib, "SSL_free"));
    (void)load_fn_sym(&g_ossl.SSL_set_SSL_CTX, dyn_sym(slib, "SSL_set_SSL_CTX"));
    (void)load_fn_sym(&g_ossl.SSL_set_post_handshake_auth, dyn_sym(slib, "SSL_set_post_handshake_auth"));
    (void)load_fn_sym(&g_ossl.SSL_key_update, dyn_sym(slib, "SSL_key_update"));
    (void)load_fn_sym(&g_ossl.SSL_set_ex_data, dyn_sym(slib, "SSL_set_ex_data"));
    (void)load_fn_sym(&g_ossl.SSL_get_ex_data, dyn_sym(slib, "SSL_get_ex_data"));
    (void)load_fn_sym(&g_ossl.SSL_client_hello_get0_ext, dyn_sym(slib, "SSL_client_hello_get0_ext"));
    (void)load_fn_sym(&g_ossl.SSL_early_callback_ctx_extension_get,
                      dyn_sym(slib, "SSL_early_callback_ctx_extension_get"));
    (void)load_fn_sym(&g_ossl.SSL_get_servername, dyn_sym(slib, "SSL_get_servername"));
    (void)load_fn_sym(&g_ossl.SSL_set_session, dyn_sym(slib, "SSL_set_session"));
    (void)load_fn_sym(&g_ossl.SSL_session_reused, dyn_sym(slib, "SSL_session_reused"));
    (void)load_fn_sym(&g_ossl.SSL_SESSION_free, dyn_sym(slib, "SSL_SESSION_free"));
    (void)load_fn_sym(&g_ossl.SSL_SESSION_up_ref, dyn_sym(slib, "SSL_SESSION_up_ref"));
    (void)load_fn_sym(&g_ossl.SSL_SESSION_dup, dyn_sym(slib, "SSL_SESSION_dup"));
    (void)load_fn_sym(&g_ossl.i2d_SSL_SESSION, dyn_sym(slib, "i2d_SSL_SESSION"));
    (void)load_fn_sym(&g_ossl.d2i_SSL_SESSION, dyn_sym(slib, "d2i_SSL_SESSION"));
    ok &= load_fn_sym(&g_ossl.SSL_set_connect_state, dyn_sym(slib, "SSL_set_connect_state"));
    ok &= load_fn_sym(&g_ossl.SSL_set_accept_state, dyn_sym(slib, "SSL_set_accept_state"));
    ok &= load_fn_sym(&g_ossl.SSL_set_bio, dyn_sym(slib, "SSL_set_bio"));
    ok &= load_fn_sym(&g_ossl.SSL_do_handshake, dyn_sym(slib, "SSL_do_handshake"));
    ok &= load_fn_sym(&g_ossl.SSL_read, dyn_sym(slib, "SSL_read"));
    ok &= load_fn_sym(&g_ossl.SSL_write, dyn_sym(slib, "SSL_write"));
    (void)load_fn_sym(&g_ossl.SSL_shutdown, dyn_sym(slib, "SSL_shutdown"));
    ok &= load_fn_sym(&g_ossl.SSL_get_error, dyn_sym(slib, "SSL_get_error"));
    (void)load_fn_sym(&g_ossl.SSL_set_tlsext_host_name, dyn_sym(slib, "SSL_set_tlsext_host_name"));
    if (g_ossl.is_boringssl) {
        (void)load_fn_sym(&g_ossl.SSL_ctrl, dyn_sym(slib, "SSL_ctrl"));
        if (g_ossl.SSL_ctrl == NULL) {
            ok &= (g_ossl.SSL_set_tlsext_host_name != NULL);
        }
    } else {
        ok &= load_fn_sym(&g_ossl.SSL_ctrl, dyn_sym(slib, "SSL_ctrl"));
    }
    ok &= load_fn_sym(&g_ossl.SSL_set1_host, dyn_sym(slib, "SSL_set1_host"));
    ok &= load_fn_sym(&g_ossl.SSL_get0_param, dyn_sym(slib, "SSL_get0_param"));
    ok &= load_fn_sym(&g_ossl.X509_VERIFY_PARAM_set1_ip_asc, dyn_sym(clib, "X509_VERIFY_PARAM_set1_ip_asc"));
    (void)load_fn_sym(&g_ossl.d2i_X509, dyn_sym(clib, "d2i_X509"));
    (void)load_fn_sym(&g_ossl.i2d_X509, dyn_sym(clib, "i2d_X509"));
    void *sym_peer = dyn_sym(slib, "SSL_get1_peer_certificate");
    if (sym_peer == NULL) sym_peer = dyn_sym(slib, "SSL_get_peer_certificate");
    (void)load_fn_sym(&g_ossl.SSL_get1_peer_certificate, sym_peer);
    (void)load_fn_sym(&g_ossl.SSL_get_peer_cert_chain, dyn_sym(slib, "SSL_get_peer_cert_chain"));
    void *sym_sk_num = dyn_sym(clib, "OPENSSL_sk_num");
    if (sym_sk_num == NULL) sym_sk_num = dyn_sym(clib, "sk_num");
    (void)load_fn_sym(&g_ossl.OPENSSL_sk_num, sym_sk_num);
    void *sym_sk_val = dyn_sym(clib, "OPENSSL_sk_value");
    if (sym_sk_val == NULL) sym_sk_val = dyn_sym(clib, "sk_value");
    (void)load_fn_sym(&g_ossl.OPENSSL_sk_value, sym_sk_val);
    (void)load_fn_sym(&g_ossl.CRYPTO_malloc, dyn_sym(clib, "CRYPTO_malloc"));
    (void)load_fn_sym(&g_ossl.CRYPTO_free, dyn_sym(clib, "CRYPTO_free"));
    (void)load_fn_sym(&g_ossl.X509_STORE_add_cert, dyn_sym(clib, "X509_STORE_add_cert"));
    (void)load_fn_sym(&g_ossl.X509_check_private_key, dyn_sym(clib, "X509_check_private_key"));
    (void)load_fn_sym(&g_ossl.X509_free, dyn_sym(clib, "X509_free"));
    (void)load_fn_sym(&g_ossl.PEM_read_bio_X509, dyn_sym(clib, "PEM_read_bio_X509"));
    (void)load_fn_sym(&g_ossl.PEM_read_bio_PrivateKey, dyn_sym(clib, "PEM_read_bio_PrivateKey"));
    (void)load_fn_sym(&g_ossl.EVP_PKEY_free, dyn_sym(clib, "EVP_PKEY_free"));
    (void)load_fn_sym(&g_ossl.EVP_aes_256_cbc, dyn_sym(clib, "EVP_aes_256_cbc"));
    (void)load_fn_sym(&g_ossl.EVP_CipherInit_ex, dyn_sym(clib, "EVP_CipherInit_ex"));
    (void)load_fn_sym(&g_ossl.EVP_MAC_CTX_set_params, dyn_sym(clib, "EVP_MAC_CTX_set_params"));
    (void)load_fn_sym(&g_ossl.EVP_sha256, dyn_sym(clib, "EVP_sha256"));
    void *sym_md_new = dyn_sym(clib, "EVP_MD_CTX_new");
    if (sym_md_new == NULL) sym_md_new = dyn_sym(clib, "EVP_MD_CTX_create");
    (void)load_fn_sym(&g_ossl.EVP_MD_CTX_new, sym_md_new);
    void *sym_md_free = dyn_sym(clib, "EVP_MD_CTX_free");
    if (sym_md_free == NULL) sym_md_free = dyn_sym(clib, "EVP_MD_CTX_destroy");
    (void)load_fn_sym(&g_ossl.EVP_MD_CTX_free, sym_md_free);
    (void)load_fn_sym(&g_ossl.EVP_DigestInit_ex, dyn_sym(clib, "EVP_DigestInit_ex"));
    (void)load_fn_sym(&g_ossl.EVP_DigestUpdate, dyn_sym(clib, "EVP_DigestUpdate"));
    (void)load_fn_sym(&g_ossl.EVP_DigestFinal_ex, dyn_sym(clib, "EVP_DigestFinal_ex"));
    int qc_ok = 1;
    qc_ok &= load_fn_sym(&g_ossl.EVP_CIPHER_CTX_new, dyn_sym(clib, "EVP_CIPHER_CTX_new"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_CIPHER_CTX_free, dyn_sym(clib, "EVP_CIPHER_CTX_free"));
    (void)load_fn_sym(&g_ossl.EVP_CIPHER_CTX_reset, dyn_sym(clib, "EVP_CIPHER_CTX_reset"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_CIPHER_CTX_ctrl, dyn_sym(clib, "EVP_CIPHER_CTX_ctrl"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_CIPHER_CTX_set_padding, dyn_sym(clib, "EVP_CIPHER_CTX_set_padding"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_EncryptInit_ex, dyn_sym(clib, "EVP_EncryptInit_ex"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_EncryptUpdate, dyn_sym(clib, "EVP_EncryptUpdate"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_EncryptFinal_ex, dyn_sym(clib, "EVP_EncryptFinal_ex"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_DecryptInit_ex, dyn_sym(clib, "EVP_DecryptInit_ex"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_DecryptUpdate, dyn_sym(clib, "EVP_DecryptUpdate"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_DecryptFinal_ex, dyn_sym(clib, "EVP_DecryptFinal_ex"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_aes_128_gcm, dyn_sym(clib, "EVP_aes_128_gcm"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_aes_256_gcm, dyn_sym(clib, "EVP_aes_256_gcm"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_aes_128_ecb, dyn_sym(clib, "EVP_aes_128_ecb"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_aes_256_ecb, dyn_sym(clib, "EVP_aes_256_ecb"));
    qc_ok &= load_fn_sym(&g_ossl.EVP_sha384, dyn_sym(clib, "EVP_sha384"));
    qc_ok &= load_fn_sym(&g_ossl.HMAC, dyn_sym(clib, "HMAC"));
    (void)load_fn_sym(&g_ossl.FIPS_mode, dyn_sym(clib, "FIPS_mode"));
    (void)load_fn_sym(&g_ossl.EVP_default_properties_is_fips_enabled,
                      dyn_sym(clib, "EVP_default_properties_is_fips_enabled"));
    (void)load_fn_sym(&g_ossl.SSL_get_current_cipher, dyn_sym(slib, "SSL_get_current_cipher"));
    (void)load_fn_sym(&g_ossl.SSL_CIPHER_get_id, dyn_sym(slib, "SSL_CIPHER_get_id"));
    (void)load_fn_sym(&g_ossl.SSL_CTX_set_ciphersuites, dyn_sym(slib, "SSL_CTX_set_ciphersuites"));
    int qm1 = 1;
    qm1 &= load_fn_sym(&g_ossl.SSL_set_quic_method, dyn_sym(slib, "SSL_set_quic_method"));
    qm1 &= load_fn_sym(&g_ossl.SSL_provide_quic_data, dyn_sym(slib, "SSL_provide_quic_data"));
    qm1 &= load_fn_sym(&g_ossl.SSL_set_quic_transport_params, dyn_sym(slib, "SSL_set_quic_transport_params"));
    qm1 &= load_fn_sym(&g_ossl.SSL_get_peer_quic_transport_params, dyn_sym(slib, "SSL_get_peer_quic_transport_params"));
    (void)load_fn_sym(&g_ossl.SSL_process_quic_post_handshake, dyn_sym(slib, "SSL_process_quic_post_handshake"));
    int qm2 = 1;
    qm2 &= load_fn_sym(&g_ossl.SSL_set_quic_tls_cbs, dyn_sym(slib, "SSL_set_quic_tls_cbs"));
    qm2 &= load_fn_sym(&g_ossl.SSL_set_quic_tls_transport_params, dyn_sym(slib, "SSL_set_quic_tls_transport_params"));
    (void)load_fn_sym(&g_ossl.RAND_bytes, dyn_sym(clib, "RAND_bytes"));
    qc_ok &= (g_ossl.EVP_sha256 != NULL && g_ossl.RAND_bytes != NULL);
    (void)load_fn_sym(&g_ossl.ERR_clear_error, dyn_sym(clib, "ERR_clear_error"));
    ok &= load_fn_sym(&g_ossl.SSL_set_alpn_protos, dyn_sym(slib, "SSL_set_alpn_protos"));
    ok &= load_fn_sym(&g_ossl.SSL_get0_alpn_selected, dyn_sym(slib, "SSL_get0_alpn_selected"));
    (void)load_fn_sym(&g_ossl.SSL_get0_group_name, dyn_sym(slib, "SSL_get0_group_name"));
    (void)load_fn_sym(&g_ossl.OBJ_nid2sn, dyn_sym(clib, "OBJ_nid2sn"));
    ok &= load_fn_sym(&g_ossl.SSL_get_verify_result, dyn_sym(slib, "SSL_get_verify_result"));
    ok &= load_fn_sym(&g_ossl.BIO_s_mem, dyn_sym(clib, "BIO_s_mem"));
    ok &= load_fn_sym(&g_ossl.BIO_new, dyn_sym(clib, "BIO_new"));
    (void)load_fn_sym(&g_ossl.BIO_new_mem_buf, dyn_sym(clib, "BIO_new_mem_buf"));
    (void)load_fn_sym(&g_ossl.BIO_free, dyn_sym(clib, "BIO_free"));
    ok &= load_fn_sym(&g_ossl.BIO_write, dyn_sym(clib, "BIO_write"));
    ok &= load_fn_sym(&g_ossl.BIO_read, dyn_sym(clib, "BIO_read"));
    ok &= load_fn_sym(&g_ossl.BIO_ctrl, dyn_sym(clib, "BIO_ctrl"));

    if (ok) {
        int (*pfn_crypto_ex)(int, long, void *, void *, void *, void *) = NULL;
        int (*pfn_ssl_ex)(long, void *, void *, void *, void *) = NULL;
        if (load_fn_sym(&pfn_crypto_ex, dyn_sym(clib, "CRYPTO_get_ex_new_index"))) {
            /* CRYPTO_EX_INDEX_SSL == 0 across OpenSSL 1.1.x and 3.x */
            g_ossl.ssl_ex_idx = pfn_crypto_ex(0, 0, NULL, NULL, NULL, NULL);
        } else if (load_fn_sym(&pfn_ssl_ex, dyn_sym(slib, "SSL_get_ex_new_index"))) {
            g_ossl.ssl_ex_idx = pfn_ssl_ex(0, NULL, NULL, NULL, NULL);
        }
    } else {
        if (clib_owned && clib != slib) dyn_close_lib(clib);
        dyn_close_lib(slib);
    }

    g_ossl.available = ok;
    g_ossl.quic_crypto_available = (ok && qc_ok) ? 1 : 0;
    if (ok && qc_ok) {
        if (qm1 && g_ossl.SSL_CIPHER_get_id != NULL) {
            g_ossl.quic_tls_mode = 1;
        } else if (qm2 && g_ossl.SSL_get_current_cipher != NULL && g_ossl.SSL_CIPHER_get_id != NULL) {
            g_ossl.quic_tls_mode = 2;
        }
    }
}

#ifdef _WIN32
static INIT_ONCE g_ossl_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK ossl_probe_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    ossl_probe_impl();
    return TRUE;
}

static int ossl_probe(void) {
    InitOnceExecuteOnce(&g_ossl_once, ossl_probe_once_cb, NULL, NULL);
    return g_ossl.available;
}
#else
static pthread_once_t g_ossl_once = PTHREAD_ONCE_INIT;

static int ossl_probe(void) {
    pthread_once(&g_ossl_once, ossl_probe_impl);
    return g_ossl.available;
}
#endif
#else
static int ossl_probe(void) { return 0; }
#endif

/* ---- Windows Schannel Dynamic Driver (secur32.dll) --------------------- */

#ifdef _WIN32
#ifndef SECBUFFER_APPLICATION_PROTOCOLS
#define SECBUFFER_APPLICATION_PROTOCOLS 18
#endif
#ifndef SECPKG_ATTR_APPLICATION_PROTOCOL
#define SECPKG_ATTR_APPLICATION_PROTOCOL 35
#endif
#ifndef SCH_USE_STRONG_CRYPTO
#define SCH_USE_STRONG_CRYPTO 0x00400000
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SCHANNEL_SHUTDOWN
#define SCHANNEL_SHUTDOWN 1
#endif
#ifndef CERT_E_REVOKED
#define CERT_E_REVOKED ((SECURITY_STATUS)0x800B010CL)
#endif
#ifndef CRYPT_E_REVOKED
#define CRYPT_E_REVOKED ((SECURITY_STATUS)0x80092010L)
#endif
#ifndef SEC_E_CERT_UNKNOWN
#define SEC_E_CERT_UNKNOWN ((SECURITY_STATUS)0x80090327L)
#endif

typedef struct {
    DWORD cAlpnIds;
    void *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    void *pDisabledCrypto;
    DWORD dwFlags;
} wing_sch_tls_params_t;

typedef struct {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    PCCERT_CONTEXT *paCred;
    HCERTSTORE hRootStore;
    DWORD cMappers;
    void **aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    wing_sch_tls_params_t *pTlsParameters;
} wing_sch_cred_v5_t;

typedef struct {
    int probed;
    int available;
    ACQUIRE_CREDENTIALS_HANDLE_FN_A AcquireCredentialsHandleA;
    FREE_CREDENTIALS_HANDLE_FN FreeCredentialsHandle;
    INITIALIZE_SECURITY_CONTEXT_FN_A InitializeSecurityContextA;
    DELETE_SECURITY_CONTEXT_FN DeleteSecurityContext;
    FREE_CONTEXT_BUFFER_FN FreeContextBuffer;
    QUERY_CONTEXT_ATTRIBUTES_FN_A QueryContextAttributesA;
    ENCRYPT_MESSAGE_FN EncryptMessage;
    DECRYPT_MESSAGE_FN DecryptMessage;
    SECURITY_STATUS(SEC_ENTRY *ApplyControlToken)(PCtxtHandle, PSecBufferDesc);
} schannel_api_t;

static schannel_api_t g_sch;
static INIT_ONCE g_sch_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK schannel_probe_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    g_sch.probed = 1;
    static const char *const names[] = {"secur32.dll", "security.dll", NULL};
    void *lib = dyn_open_system32_any(names);
    if (lib == NULL) return TRUE;
    int ok = 1;
    ok &= load_fn_sym(&g_sch.AcquireCredentialsHandleA, dyn_sym(lib, "AcquireCredentialsHandleA"));
    ok &= load_fn_sym(&g_sch.FreeCredentialsHandle, dyn_sym(lib, "FreeCredentialsHandle"));
    ok &= load_fn_sym(&g_sch.InitializeSecurityContextA, dyn_sym(lib, "InitializeSecurityContextA"));
    ok &= load_fn_sym(&g_sch.DeleteSecurityContext, dyn_sym(lib, "DeleteSecurityContext"));
    ok &= load_fn_sym(&g_sch.FreeContextBuffer, dyn_sym(lib, "FreeContextBuffer"));
    ok &= load_fn_sym(&g_sch.QueryContextAttributesA, dyn_sym(lib, "QueryContextAttributesA"));
    ok &= load_fn_sym(&g_sch.EncryptMessage, dyn_sym(lib, "EncryptMessage"));
    ok &= load_fn_sym(&g_sch.DecryptMessage, dyn_sym(lib, "DecryptMessage"));
    (void)load_fn_sym(&g_sch.ApplyControlToken, dyn_sym(lib, "ApplyControlToken"));
    if (!ok) dyn_close_lib(lib);
    g_sch.available = ok;
    return TRUE;
}

static int schannel_probe(void) {
    InitOnceExecuteOnce(&g_sch_once, schannel_probe_once_cb, NULL, NULL);
    return g_sch.available;
}
#else
static int schannel_probe(void) { return 0; }
#endif

/* ---- macOS SecureTransport Dynamic Driver (TLS 1.2 opt-in fallback) ---- */

#ifdef __APPLE__
#define ST_SSL_CLIENT_SIDE 1
#define ST_SSL_STREAM_TYPE 0
#define ST_TLS_PROTOCOL_12 8
#define ST_OPT_BREAK_ON_SERVER_AUTH 0
#define ST_ERR_SUCCESS 0
#define ST_ERR_WOULD_BLOCK (-9803)
#define ST_ERR_CLOSED_GRACEFUL (-9805)
#define ST_ERR_XCERT_CHAIN_INVALID (-9807)
#define ST_ERR_UNKNOWN_ROOT_CERT (-9812)
#define ST_ERR_NO_ROOT_CERT (-9813)
#define ST_ERR_CERT_EXPIRED (-9814)
#define ST_ERR_CERT_NOT_YET_VALID (-9815)
#define ST_ERR_CLOSED_NO_NOTIFY (-9816)
#define ST_ERR_PEER_AUTH_COMPLETED (-9841)
#define ST_ERR_HOSTNAME_MISMATCH (-9843)

typedef int32_t st_osstatus_t;
typedef st_osstatus_t (*st_read_fn_t)(const void *conn, void *data, size_t *data_len);
typedef st_osstatus_t (*st_write_fn_t)(const void *conn, const void *data, size_t *data_len);

typedef struct {
    int probed;
    int available;
    void *(*SSLCreateContext)(void *, int, int);
    st_osstatus_t (*SSLSetIOFuncs)(void *, st_read_fn_t, st_write_fn_t);
    st_osstatus_t (*SSLSetConnection)(void *, const void *);
    st_osstatus_t (*SSLSetPeerDomainName)(void *, const char *, size_t);
    st_osstatus_t (*SSLSetProtocolVersionMin)(void *, int);
    st_osstatus_t (*SSLSetSessionOption)(void *, int, uint8_t);
    st_osstatus_t (*SSLSetALPNProtocols)(void *, const void *);
    st_osstatus_t (*SSLCopyALPNProtocols)(void *, const void **);
    st_osstatus_t (*SSLHandshake)(void *);
    st_osstatus_t (*SSLRead)(void *, void *, size_t, size_t *);
    st_osstatus_t (*SSLWrite)(void *, const void *, size_t, size_t *);
    st_osstatus_t (*SSLClose)(void *);
    const void *(*CFArrayCreate)(void *, const void **, long, void *);
    long (*CFArrayGetCount)(const void *);
    const void *(*CFArrayGetValueAtIndex)(const void *, long);
    const void *(*CFStringCreateWithCString)(void *, const char *, uint32_t);
    uint8_t (*CFStringGetCString)(const void *, char *, long, uint32_t);
    void (*CFRelease)(const void *);
} secure_transport_api_t;

static secure_transport_api_t g_st;
static pthread_once_t g_st_once = PTHREAD_ONCE_INIT;

static void secure_transport_probe_impl(void) {
    g_st.probed = 1;
    static const char *const sec_names[] = {"/System/Library/Frameworks/Security.framework/Security",
                                            "/System/Library/Frameworks/Security.framework/Versions/A/Security", NULL};
    static const char *const cf_names[] = {"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", NULL};
    void *slib = dyn_open_any(sec_names);
    if (slib == NULL) return;
    void *cflib = dyn_open_any(cf_names);
    if (cflib == NULL) cflib = slib;

    int ok = 1;
    ok &= load_fn_sym(&g_st.SSLCreateContext, dyn_sym(slib, "SSLCreateContext"));
    ok &= load_fn_sym(&g_st.SSLSetIOFuncs, dyn_sym(slib, "SSLSetIOFuncs"));
    ok &= load_fn_sym(&g_st.SSLSetConnection, dyn_sym(slib, "SSLSetConnection"));
    ok &= load_fn_sym(&g_st.SSLSetPeerDomainName, dyn_sym(slib, "SSLSetPeerDomainName"));
    ok &= load_fn_sym(&g_st.SSLSetProtocolVersionMin, dyn_sym(slib, "SSLSetProtocolVersionMin"));
    ok &= load_fn_sym(&g_st.SSLSetSessionOption, dyn_sym(slib, "SSLSetSessionOption"));
    (void)load_fn_sym(&g_st.SSLSetALPNProtocols, dyn_sym(slib, "SSLSetALPNProtocols"));
    (void)load_fn_sym(&g_st.SSLCopyALPNProtocols, dyn_sym(slib, "SSLCopyALPNProtocols"));
    ok &= load_fn_sym(&g_st.SSLHandshake, dyn_sym(slib, "SSLHandshake"));
    ok &= load_fn_sym(&g_st.SSLRead, dyn_sym(slib, "SSLRead"));
    ok &= load_fn_sym(&g_st.SSLWrite, dyn_sym(slib, "SSLWrite"));
    ok &= load_fn_sym(&g_st.SSLClose, dyn_sym(slib, "SSLClose"));
    (void)load_fn_sym(&g_st.CFArrayCreate, dyn_sym(cflib, "CFArrayCreate"));
    (void)load_fn_sym(&g_st.CFArrayGetCount, dyn_sym(cflib, "CFArrayGetCount"));
    (void)load_fn_sym(&g_st.CFArrayGetValueAtIndex, dyn_sym(cflib, "CFArrayGetValueAtIndex"));
    (void)load_fn_sym(&g_st.CFStringCreateWithCString, dyn_sym(cflib, "CFStringCreateWithCString"));
    (void)load_fn_sym(&g_st.CFStringGetCString, dyn_sym(cflib, "CFStringGetCString"));
    ok &= load_fn_sym(&g_st.CFRelease, dyn_sym(cflib, "CFRelease"));
    g_st.available = ok;
}

static int secure_transport_probe(void) {
    pthread_once(&g_st_once, secure_transport_probe_impl);
    return g_st.available;
}
#else
static int secure_transport_probe(void) { return 0; }
#endif

/* ---- Unified Endpoint Handle Table ------------------------------------- */

typedef struct wing_ossl_srv_ctx wing_ossl_srv_ctx_t;
typedef struct wing_ossl_cli_ctx wing_ossl_cli_ctx_t;

typedef struct {
    int in_use;
    int closing;
    uint32_t refcount;
    uint32_t generation;
    size_t slot_chunk;
#ifdef _WIN32
    SRWLOCK io_lock;
#elif !defined(__wasm__)
    pthread_mutex_t io_lock;
    int io_lock_init;
#endif
    int kind;
    int is_server;
    int insecure_skip_verify;
    int use_system_roots;
    int no_session_tickets;
    int require_alpn_match;
    int require_client_cert;
    int optional_client_cert;
    int server_is_ip_literal;
    int enable_pq_hybrid;
    int is_acme_alpn;
    int session_reused;
    int min_version;
    int established;
    int closed;
    uint16_t port;
    char sni[257];
    char *keylog_file;
    uint8_t alpn_wire[64];
    size_t alpn_wire_len;
    uint8_t selected_alpn[64];
    size_t selected_alpn_len;
    /* OpenSSL state */
    wing_ossl_srv_ctx_t *shared_srv_ctx;
    wing_ossl_cli_ctx_t *shared_cli_ctx;
    void *ossl_ctx;
    void *ossl_ssl;
    void *ossl_rbio;
    void *ossl_wbio;
    uint8_t *ep_ocsp_der;
    size_t ep_ocsp_len;
    int has_ep_ocsp_override;
    int sni_matched;
    uint8_t ticket_policy_hash[OSSL_MAX_SID_CTX_LENGTH];
    int has_ticket_policy;
#ifdef _WIN32
    /* Schannel state */
    CredHandle cred;
    CtxtHandle ctxt;
    int has_cred;
    int has_ctxt;
    int renegotiating;
    SecPkgContext_StreamSizes stream_sizes;
    tls_buf_t sch_in;
    tls_buf_t sch_out;
    tls_buf_t sch_app;
#endif
#ifdef __APPLE__
    /* SecureTransport state */
    void *st_ctx;
    int st_write_blocked;
    tls_buf_t st_in;
    tls_buf_t st_out;
#endif
} wing_tls_ep_t;

typedef struct {
#ifdef _WIN32
    SRWLOCK lock;
#elif !defined(__wasm__)
    pthread_mutex_t lock;
#endif
    wing_tls_ep_t **slots;
    unsigned int cursor;
    uint32_t next_gen;
    char pad[64];
} wing_eps_chunk_t;

static wing_eps_chunk_t g_eps_chunks[WING_TLS_EPS_CHUNKS];
static volatile uint32_t g_eps_chunk_rr = 0;

static void wing_tls_ep_destroy(wing_tls_ep_t *ep);
static void ossl_srv_ctx_unref(wing_ossl_srv_ctx_t *sctx);
static void ossl_cli_ctx_unref(wing_ossl_cli_ctx_t *cctx);

#ifdef _WIN32
static SRWLOCK g_keylog_lock = SRWLOCK_INIT;
static SRWLOCK g_ticket_key_lock = SRWLOCK_INIT;
static INIT_ONCE g_eps_chunks_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK eps_chunks_init_cb(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o;
    (void)p;
    (void)c;
    for (int i = 0; i < WING_TLS_EPS_CHUNKS; i++)
        InitializeSRWLock(&g_eps_chunks[i].lock);
    return TRUE;
}
static void eps_ensure_init(void) { InitOnceExecuteOnce(&g_eps_chunks_once, eps_chunks_init_cb, NULL, NULL); }
static void eps_chunk_lock(size_t chunk) { AcquireSRWLockExclusive(&g_eps_chunks[chunk].lock); }
static void eps_chunk_unlock(size_t chunk) { ReleaseSRWLockExclusive(&g_eps_chunks[chunk].lock); }
static void keylog_lock(void) { AcquireSRWLockExclusive(&g_keylog_lock); }
static void keylog_unlock(void) { ReleaseSRWLockExclusive(&g_keylog_lock); }
static void ticket_key_lock(void) { AcquireSRWLockExclusive(&g_ticket_key_lock); }
static void ticket_key_unlock(void) { ReleaseSRWLockExclusive(&g_ticket_key_lock); }
static void ep_io_lock(wing_tls_ep_t *ep) { AcquireSRWLockExclusive(&ep->io_lock); }
static void ep_io_unlock(wing_tls_ep_t *ep) { ReleaseSRWLockExclusive(&ep->io_lock); }
#elif !defined(__wasm__)
static pthread_mutex_t g_keylog_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ticket_key_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_eps_chunks_once = PTHREAD_ONCE_INIT;
static void eps_chunks_init_impl(void) {
    for (int i = 0; i < WING_TLS_EPS_CHUNKS; i++)
        pthread_mutex_init(&g_eps_chunks[i].lock, NULL);
}
static void eps_ensure_init(void) { pthread_once(&g_eps_chunks_once, eps_chunks_init_impl); }
static void eps_chunk_lock(size_t chunk) { pthread_mutex_lock(&g_eps_chunks[chunk].lock); }
static void eps_chunk_unlock(size_t chunk) { pthread_mutex_unlock(&g_eps_chunks[chunk].lock); }
static void keylog_lock(void) { pthread_mutex_lock(&g_keylog_lock); }
static void keylog_unlock(void) { pthread_mutex_unlock(&g_keylog_lock); }
static void ticket_key_lock(void) { pthread_mutex_lock(&g_ticket_key_lock); }
static void ticket_key_unlock(void) { pthread_mutex_unlock(&g_ticket_key_lock); }
static void ep_io_lock(wing_tls_ep_t *ep) { pthread_mutex_lock(&ep->io_lock); }
static void ep_io_unlock(wing_tls_ep_t *ep) { pthread_mutex_unlock(&ep->io_lock); }
#else
static void eps_ensure_init(void) {}
static void eps_chunk_lock(size_t chunk) { (void)chunk; }
static void eps_chunk_unlock(size_t chunk) { (void)chunk; }
static void keylog_lock(void) {}
static void keylog_unlock(void) {}
static void ticket_key_lock(void) {}
static void ticket_key_unlock(void) {}
static void ep_io_lock(wing_tls_ep_t *ep) { (void)ep; }
static void ep_io_unlock(wing_tls_ep_t *ep) { (void)ep; }
#endif

static int decode_ep_handle(int64_t handle, size_t *out_slot, uint32_t *out_gen) {
    if (handle <= 0) return 0;
    uint64_t h = (uint64_t)handle;
    uint64_t idx1 = h & 0xFFFFU;
    uint32_t gen = (uint32_t)(h >> 16);
    if (idx1 < 1 || idx1 > WING_TLS_MAX_HANDLES || gen == 0) return 0;
    *out_slot = (size_t)(idx1 - 1);
    *out_gen = gen;
    return 1;
}

static int64_t register_ep_handle(wing_tls_ep_t *ep) {
    eps_ensure_init();
    unsigned int start_chunk =
        (unsigned int)(wing_atomic_fetch_add_u32(&g_eps_chunk_rr, 1U) & (WING_TLS_EPS_CHUNKS - 1U));
    for (unsigned int cstep = 0; cstep < (unsigned int)WING_TLS_EPS_CHUNKS; cstep++) {
        size_t chunk = (size_t)((start_chunk + cstep) & (WING_TLS_EPS_CHUNKS - 1U));
        size_t lim = (chunk == WING_TLS_EPS_CHUNKS - 1) ? (WING_TLS_EPS_CHUNK_SIZE - 1) : WING_TLS_EPS_CHUNK_SIZE;
        eps_chunk_lock(chunk);
        if (g_eps_chunks[chunk].slots == NULL) {
            g_eps_chunks[chunk].slots = (wing_tls_ep_t **)calloc(WING_TLS_EPS_CHUNK_SIZE, sizeof(wing_tls_ep_t *));
        }
        if (g_eps_chunks[chunk].slots != NULL) {
            unsigned int cur = g_eps_chunks[chunk].cursor;
            for (unsigned int step = 0; step < (unsigned int)lim; step++) {
                unsigned int local = (cur + step) % (unsigned int)lim;
                if (g_eps_chunks[chunk].slots[local] == NULL) {
                    g_eps_chunks[chunk].next_gen = (g_eps_chunks[chunk].next_gen + 1U) & 0x7FFFFFFFU;
                    if (g_eps_chunks[chunk].next_gen == 0U) g_eps_chunks[chunk].next_gen = 1U;
                    uint32_t gen = g_eps_chunks[chunk].next_gen;
                    ep->generation = gen;
                    ep->slot_chunk = chunk;
                    g_eps_chunks[chunk].slots[local] = ep;
                    g_eps_chunks[chunk].cursor = (local + 1U) % (unsigned int)lim;
                    eps_chunk_unlock(chunk);
                    size_t slot = (chunk * WING_TLS_EPS_CHUNK_SIZE) + (size_t)local;
                    return (int64_t)(((uint64_t)gen << 16) | (uint64_t)(slot + 1));
                }
            }
        }
        eps_chunk_unlock(chunk);
    }
    return -1;
}

static wing_tls_ep_t *acquire_ep(int64_t handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ep_handle(handle, &slot, &gen)) return NULL;
    eps_ensure_init();
    size_t chunk = slot / WING_TLS_EPS_CHUNK_SIZE;
    size_t local = slot % WING_TLS_EPS_CHUNK_SIZE;
    eps_chunk_lock(chunk);
    wing_tls_ep_t *ep = (g_eps_chunks[chunk].slots != NULL) ? g_eps_chunks[chunk].slots[local] : NULL;
    if (ep != NULL && ep->in_use && !ep->closing && ep->generation == gen && ep->refcount < UINT32_MAX) {
        ep->refcount++;
    } else {
        ep = NULL;
    }
    eps_chunk_unlock(chunk);
    return ep;
}

static void release_ep(wing_tls_ep_t *ep) {
    if (ep == NULL) return;
    int should_destroy = 0;
    size_t chunk = ep->slot_chunk;
    eps_chunk_lock(chunk);
    if (ep->refcount > 0) ep->refcount--;
    if (ep->refcount == 0 && ep->closing) should_destroy = 1;
    eps_chunk_unlock(chunk);
    if (should_destroy) wing_tls_ep_destroy(ep);
}

static int copy_cstr_ro(char *dst, size_t cap, wing_tls_ro src) {
    if (dst == NULL || cap == 0) return 0;
    dst[0] = '\0';
    if (src.data == NULL || src.len == 0) return 1;
    if (src.len < 0) return 0;
    size_t n = (size_t)src.len;
    if (n >= cap) return 0;
    if (memchr(src.data, '\0', n) != NULL) return 0;
    memcpy(dst, src.data, n);
    dst[n] = '\0';
    return 1;
}

static char *dup_cstr_ro(wing_tls_ro src, size_t max_len) {
    if (src.data == NULL || src.len <= 0) return NULL;
    size_t n = (size_t)src.len;
    if (n > max_len || memchr(src.data, '\0', n) != NULL) return NULL;
    char *p = (char *)malloc(n + 1);
    if (p == NULL) return NULL;
    memcpy(p, src.data, n);
    p[n] = '\0';
    return p;
}

static void free_zero_cstr(char **pp) {
    if (pp == NULL || *pp == NULL) return;
    size_t n = strlen(*pp);
    wing_tls_zeroize(*pp, n + 1);
    free(*pp);
    *pp = NULL;
}

static uint64_t wing_fnv1a_64(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static size_t wing_norm_domain(const uint8_t *src, size_t len, char *dst, size_t dst_cap) {
    if (dst == NULL || dst_cap < 2 || src == NULL || len == 0) {
        if (dst != NULL && dst_cap > 0) dst[0] = '\0';
        return 0;
    }
    while (len > 0 && src[len - 1] == '.')
        len--;
    if (len == 0 || len >= dst_cap) {
        dst[0] = '\0';
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c == '\0' || c <= 0x20 || c >= 0x7F) {
            dst[0] = '\0';
            return 0;
        }
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a' - 'A'));
        dst[i] = (char)c;
    }
    dst[len] = '\0';
    return len;
}

static size_t ossl_parse_ch_sni_norm(const unsigned char *ext, size_t ext_len, char *dst, size_t dst_cap) {
    if (ext == NULL || ext_len < 5) return 0;
    size_t list_len = ((size_t)ext[0] << 8) | (size_t)ext[1];
    if (list_len + 2 > ext_len) return 0;
    size_t off = 2;
    size_t end = 2 + list_len;
    while (off + 3 <= end) {
        unsigned char ntype = ext[off];
        size_t nlen = ((size_t)ext[off + 1] << 8) | (size_t)ext[off + 2];
        off += 3;
        if (off + nlen > end) return 0;
        if (ntype == OSSL_TLSEXT_NAMETYPE_HOST_NAME) {
            return wing_norm_domain(ext + off, nlen, dst, dst_cap);
        }
        off += nlen;
    }
    return 0;
}

static int ossl_ch_alpn_contains(const unsigned char *ext, size_t ext_len, const char *proto, size_t plen) {
    if (ext == NULL || ext_len < 3 || proto == NULL || plen == 0) return 0;
    size_t list_len = ((size_t)ext[0] << 8) | (size_t)ext[1];
    if (list_len + 2 > ext_len) return 0;
    size_t off = 2;
    size_t end = 2 + list_len;
    while (off < end) {
        size_t clen = ext[off++];
        if (clen == 0 || off + clen > end) return 0;
        if (clen == plen && memcmp(ext + off, proto, plen) == 0) return 1;
        off += clen;
    }
    return 0;
}

/* ---- Process-wide Shared OpenSSL Session Ticket Keys ------------------- */

static uint8_t g_ossl_ticket_keys80[80];
static uint8_t g_ossl_ticket_keys48[48];
static uint8_t g_ossl_prev_ticket_keys80[80];
static int g_ossl_ticket_keys_init = 0;
static int g_ossl_ticket_keys_has_prev = 0;

static int ossl_evp_sha256_ready(void) {
    return g_ossl.EVP_sha256 != NULL && g_ossl.EVP_MD_CTX_new != NULL && g_ossl.EVP_MD_CTX_free != NULL &&
           g_ossl.EVP_DigestInit_ex != NULL && g_ossl.EVP_DigestUpdate != NULL && g_ossl.EVP_DigestFinal_ex != NULL;
}

static int ossl_sha256_parts(const void *p0, size_t l0, const void *p1, size_t l1, const void *p2, size_t l2,
                             uint8_t out32[32]) {
    if (!ossl_evp_sha256_ready()) return 0;
    void *ctx = g_ossl.EVP_MD_CTX_new();
    if (ctx == NULL) return 0;
    unsigned int out_len = 0;
    int ok = g_ossl.EVP_DigestInit_ex(ctx, g_ossl.EVP_sha256(), NULL) == 1 &&
             (l0 == 0 || g_ossl.EVP_DigestUpdate(ctx, p0, l0) == 1) &&
             (l1 == 0 || g_ossl.EVP_DigestUpdate(ctx, p1, l1) == 1) &&
             (l2 == 0 || g_ossl.EVP_DigestUpdate(ctx, p2, l2) == 1) &&
             g_ossl.EVP_DigestFinal_ex(ctx, out32, &out_len) == 1 && out_len == 32u;
    g_ossl.EVP_MD_CTX_free(ctx);
    return ok ? 1 : 0;
}

static int ossl_derive_policy_ticket_keys80(const uint8_t base80[80],
                                            const uint8_t policy_hash[OSSL_MAX_SID_CTX_LENGTH], uint8_t out80[80]) {
    uint8_t name_digest[32];
    int ok =
        ossl_sha256_parts("wing-tls-tkt-name-v1", 20, base80, 16, policy_hash, OSSL_MAX_SID_CTX_LENGTH, name_digest) &&
        ossl_sha256_parts("wing-tls-tkt-hmac-v1", 20, base80 + 16, 32, policy_hash, OSSL_MAX_SID_CTX_LENGTH,
                          out80 + 16) &&
        ossl_sha256_parts("wing-tls-tkt-aes-v1", 19, base80 + 48, 32, policy_hash, OSSL_MAX_SID_CTX_LENGTH, out80 + 48);
    if (ok) memcpy(out80, name_digest, 16);
    wing_tls_zeroize(name_digest, sizeof(name_digest));
    return ok;
}

static int ossl_derive_policy_ticket_keys48(const uint8_t base48[48],
                                            const uint8_t policy_hash[OSSL_MAX_SID_CTX_LENGTH], uint8_t out48[48]) {
    uint8_t d0[32], d1[32], d2[32];
    int ok =
        ossl_sha256_parts("wing-tls-tkt48-name-v1", 22, base48, 16, policy_hash, OSSL_MAX_SID_CTX_LENGTH, d0) &&
        ossl_sha256_parts("wing-tls-tkt48-hmac-v1", 22, base48 + 16, 16, policy_hash, OSSL_MAX_SID_CTX_LENGTH, d1) &&
        ossl_sha256_parts("wing-tls-tkt48-aes-v1", 21, base48 + 32, 16, policy_hash, OSSL_MAX_SID_CTX_LENGTH, d2);
    if (ok) {
        memcpy(out48, d0, 16);
        memcpy(out48 + 16, d1, 16);
        memcpy(out48 + 32, d2, 16);
    }
    wing_tls_zeroize(d0, sizeof(d0));
    wing_tls_zeroize(d1, sizeof(d1));
    wing_tls_zeroize(d2, sizeof(d2));
    return ok;
}

static int ossl_compute_server_policy_digest(int require_client_cert, int optional_client_cert, const char *ca_file,
                                             uint8_t out32[OSSL_MAX_SID_CTX_LENGTH]) {
    static const unsigned char tag[] = "wing-tls-srv-v1";
    uint8_t auth_mode = require_client_cert ? 2u : (optional_client_cert ? 1u : 0u);
    if (auth_mode == 0u) {
        uint8_t hdr[2] = {0u, 0u};
        return ossl_sha256_parts(tag, sizeof(tag), hdr, sizeof(hdr), NULL, 0, out32);
    }
    if (ca_file == NULL || ca_file[0] == '\0' || !ossl_evp_sha256_ready()) return 0;
    FILE *fp = fopen(ca_file, "rb");
    if (fp == NULL) return 0;
    void *ctx = g_ossl.EVP_MD_CTX_new();
    if (ctx == NULL) {
        fclose(fp);
        return 0;
    }
    uint8_t hdr[2] = {auth_mode, 1u};
    int ok = g_ossl.EVP_DigestInit_ex(ctx, g_ossl.EVP_sha256(), NULL) == 1 &&
             g_ossl.EVP_DigestUpdate(ctx, tag, sizeof(tag)) == 1 && g_ossl.EVP_DigestUpdate(ctx, hdr, sizeof(hdr)) == 1;
    uint8_t buf[4096];
    uint64_t total_bytes = 0;
    while (ok) {
        size_t n = fread(buf, 1, sizeof(buf), fp);
        if (n > 0) {
            ok = g_ossl.EVP_DigestUpdate(ctx, buf, n) == 1;
            total_bytes += (uint64_t)n;
        }
        if (n < sizeof(buf)) {
            if (ferror(fp)) ok = 0;
            break;
        }
    }
    wing_tls_zeroize(buf, sizeof(buf));
    fclose(fp);
    unsigned int out_len = 0;
    if (ok && total_bytes > 0) {
        uint8_t len_be[8];
        for (size_t i = 0; i < 8; i++)
            len_be[i] = (uint8_t)(total_bytes >> (56 - 8 * i));
        ok = g_ossl.EVP_DigestUpdate(ctx, len_be, sizeof(len_be)) == 1 &&
             g_ossl.EVP_DigestFinal_ex(ctx, out32, &out_len) == 1 && out_len == 32u;
    } else {
        ok = 0;
    }
    g_ossl.EVP_MD_CTX_free(ctx);
    return ok ? 1 : 0;
}

static int ossl_ensure_ticket_keys_locked(void) {
    if (g_ossl_ticket_keys_init) return 1;
    uint8_t raw[80];
    int ok = (g_ossl.RAND_bytes != NULL && g_ossl.RAND_bytes(raw, (int)sizeof(raw)) == 1);
    if (!ok) {
        wing_tls_zeroize(raw, sizeof(raw));
        return 0;
    }
    memcpy(g_ossl_ticket_keys80, raw, 80);
    memcpy(g_ossl_ticket_keys48 + 0, raw + 0, 16);
    memcpy(g_ossl_ticket_keys48 + 16, raw + 16, 16);
    memcpy(g_ossl_ticket_keys48 + 32, raw + 48, 16);
    wing_tls_zeroize(raw, sizeof(raw));
    g_ossl_ticket_keys_init = 1;
    return 1;
}

static int ossl_ct_eq_16(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

static int ossl_ticket_key_evp_cb(void *ssl, unsigned char *key_name, unsigned char *iv, void *cctx, void *hctx,
                                  int enc) {
    if (ssl == NULL || key_name == NULL || iv == NULL || cctx == NULL || hctx == NULL ||
        g_ossl.EVP_aes_256_cbc == NULL || g_ossl.EVP_CipherInit_ex == NULL || g_ossl.EVP_MAC_CTX_set_params == NULL ||
        g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) {
        return -1;
    }
    const wing_tls_ep_t *ep = (const wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
    if (ep == NULL || !ep->has_ticket_policy) {
        return -1;
    }
    uint8_t cur80[80];
    uint8_t prev80[80];
    int has_prev = 0;
    int ready = 0;
    ticket_key_lock();
    ready = ossl_ensure_ticket_keys_locked();
    if (ready) {
        memcpy(cur80, g_ossl_ticket_keys80, 80);
        has_prev = g_ossl_ticket_keys_has_prev;
        if (has_prev) memcpy(prev80, g_ossl_prev_ticket_keys80, 80);
    }
    ticket_key_unlock();
    if (!ready) {
        wing_tls_zeroize(cur80, sizeof(cur80));
        wing_tls_zeroize(prev80, sizeof(prev80));
        return -1;
    }
    uint8_t eff_cur80[80];
    uint8_t eff_prev80[80];
    int deriv_ok = ossl_derive_policy_ticket_keys80(cur80, ep->ticket_policy_hash, eff_cur80);
    wing_tls_zeroize(cur80, sizeof(cur80));
    if (deriv_ok && has_prev) {
        deriv_ok = ossl_derive_policy_ticket_keys80(prev80, ep->ticket_policy_hash, eff_prev80);
    }
    wing_tls_zeroize(prev80, sizeof(prev80));
    if (!deriv_ok) {
        wing_tls_zeroize(eff_cur80, sizeof(eff_cur80));
        wing_tls_zeroize(eff_prev80, sizeof(eff_prev80));
        return -1;
    }
    uint8_t hmac_key[32];
    uint8_t aes_key[32];
    int ret = 0;
    if (enc == 1) {
        memcpy(key_name, eff_cur80, 16);
        memcpy(hmac_key, eff_cur80 + 16, 32);
        memcpy(aes_key, eff_cur80 + 48, 32);
        int rng_ok = (g_ossl.RAND_bytes != NULL && g_ossl.RAND_bytes(iv, 16) == 1);
        ret = rng_ok ? 1 : -1;
    } else if (ossl_ct_eq_16(key_name, eff_cur80)) {
        memcpy(hmac_key, eff_cur80 + 16, 32);
        memcpy(aes_key, eff_cur80 + 48, 32);
        ret = 2;
    } else if (has_prev && ossl_ct_eq_16(key_name, eff_prev80)) {
        memcpy(hmac_key, eff_prev80 + 16, 32);
        memcpy(aes_key, eff_prev80 + 48, 32);
        ret = 2;
    }
    wing_tls_zeroize(eff_cur80, sizeof(eff_cur80));
    wing_tls_zeroize(eff_prev80, sizeof(eff_prev80));
    if (ret <= 0) {
        wing_tls_zeroize(hmac_key, sizeof(hmac_key));
        wing_tls_zeroize(aes_key, sizeof(aes_key));
        return ret;
    }
    wing_ossl_param_t mac_params[3];
    mac_params[0].key = "digest";
    mac_params[0].data_type = 4u; /* OSSL_PARAM_UTF8_STRING */
    mac_params[0].data = (void *)"SHA256";
    mac_params[0].data_size = 6;
    mac_params[0].return_size = 0;
    mac_params[1].key = "key";
    mac_params[1].data_type = 5u; /* OSSL_PARAM_OCTET_STRING */
    mac_params[1].data = hmac_key;
    mac_params[1].data_size = 32;
    mac_params[1].return_size = 0;
    mac_params[2].key = NULL;
    mac_params[2].data_type = 0;
    mac_params[2].data = NULL;
    mac_params[2].data_size = 0;
    mac_params[2].return_size = 0;
    if (g_ossl.EVP_CipherInit_ex(cctx, g_ossl.EVP_aes_256_cbc(), NULL, aes_key, iv, enc) != 1 ||
        g_ossl.EVP_MAC_CTX_set_params(hctx, mac_params) != 1) {
        ret = -1;
    }
    wing_tls_zeroize(hmac_key, sizeof(hmac_key));
    wing_tls_zeroize(aes_key, sizeof(aes_key));
    return ret;
}

static int ossl_apply_server_session_policy(void *ssl_ctx, int no_session_tickets,
                                            const uint8_t policy_hash[OSSL_MAX_SID_CTX_LENGTH]) {
    if (ssl_ctx == NULL || policy_hash == NULL) return 0;
    // Defense(mTLS PSK Resumption Isolation): scope both session_id_context and ticket encryption
    // keys to (client_auth_mode, CA bundle bytes). Without this, a TLS 1.3 PSK ticket minted by a
    // None/Optional server or a different client CA can resume on a Required mTLS server in the
    // same process without presenting or re-verifying a valid client certificate.
    if (g_ossl.SSL_CTX_set_session_id_context != NULL &&
        g_ossl.SSL_CTX_set_session_id_context(ssl_ctx, policy_hash, OSSL_MAX_SID_CTX_LENGTH) != 1) {
        if (g_ossl.SSL_CTX_set_options != NULL) {
            (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
        }
        return 0;
    }
    if (no_session_tickets) return 1;
    if (g_ossl.SSL_CTX_set_tlsext_ticket_key_evp_cb != NULL && g_ossl.EVP_aes_256_cbc != NULL &&
        g_ossl.EVP_CipherInit_ex != NULL && g_ossl.EVP_MAC_CTX_set_params != NULL && g_ossl.SSL_get_ex_data != NULL &&
        g_ossl.ssl_ex_idx >= 0) {
        ticket_key_lock();
        int ready = ossl_ensure_ticket_keys_locked();
        ticket_key_unlock();
        if (!ready) {
            if (g_ossl.SSL_CTX_set_options != NULL) {
                (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
            }
            return 1;
        }
        if (g_ossl.SSL_CTX_set_tlsext_ticket_key_evp_cb(ssl_ctx, ossl_ticket_key_evp_cb) != 1) {
            if (g_ossl.SSL_CTX_set_options != NULL) {
                (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
            }
            return 0;
        }
        return 1;
    }
    long klen = 0;
    if (g_ossl.SSL_CTX_set_tlsext_ticket_keys != NULL && g_ossl.is_boringssl) {
        klen = 48;
    } else if (g_ossl.SSL_CTX_ctrl != NULL) {
        klen = g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_SET_TLSEXT_TICKET_KEYS, 0, NULL);
    }
    if (klen != 48 && klen != 80) return 1;
    uint8_t tmp[80];
    uint8_t derived[80];
    ticket_key_lock();
    int ready = ossl_ensure_ticket_keys_locked();
    if (ready) {
        if (klen == 80) {
            memcpy(tmp, g_ossl_ticket_keys80, 80);
        } else {
            memcpy(tmp, g_ossl_ticket_keys48, 48);
        }
    }
    ticket_key_unlock();
    if (!ready) {
        if (g_ossl.SSL_CTX_set_options != NULL) {
            (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
        }
        return 1;
    }
    int deriv_ok = (klen == 80) ? ossl_derive_policy_ticket_keys80(tmp, policy_hash, derived)
                                : ossl_derive_policy_ticket_keys48(tmp, policy_hash, derived);
    wing_tls_zeroize(tmp, sizeof(tmp));
    if (!deriv_ok) {
        wing_tls_zeroize(derived, sizeof(derived));
        if (g_ossl.SSL_CTX_set_options != NULL) {
            (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
        }
        return 0;
    }
    int set_ok = 0;
    if (g_ossl.SSL_CTX_set_tlsext_ticket_keys != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        set_ok = (g_ossl.SSL_CTX_set_tlsext_ticket_keys(ssl_ctx, derived, (size_t)klen) == 1);
    } else if (g_ossl.SSL_CTX_ctrl != NULL) {
        set_ok = (g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_SET_TLSEXT_TICKET_KEYS, klen, derived) == 1);
    }
    wing_tls_zeroize(derived, sizeof(derived));
    if (!set_ok) {
        if (g_ossl.SSL_CTX_set_options != NULL) {
            (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
        }
        return 0;
    }
    return 1;
}

/* ---- Shared Server / Client Context Types ------------------------------ */

typedef struct {
    char *domain;
    size_t domain_len;
    uint64_t hash;
    void *ssl_ctx;
} wing_sni_bucket_t;

typedef struct wing_sni_table {
    wing_sni_bucket_t *buckets;
    size_t cap;
    size_t count;
    struct wing_sni_table *next_retired;
} wing_sni_table_t;

typedef struct {
    char *domain;
    size_t domain_len;
    uint64_t hash;
    void *ssl_ctx;
} wing_acme_entry_t;

typedef struct {
    uint8_t *der;
    size_t len;
} wing_ossl_ocsp_box_t;

typedef struct {
    char *domain;
    size_t domain_len;
    uint64_t hash;
    wing_ossl_ocsp_box_t *box;
} wing_sni_ocsp_entry_t;

struct wing_ossl_srv_ctx {
    uint32_t handle_refs;
    volatile int32_t total_refs;
    uint32_t generation;
    size_t slot_idx;
#ifdef _WIN32
    SRWLOCK edit_lock;
    SRWLOCK acme_lock;
    SRWLOCK ocsp_lock;
#elif !defined(__wasm__)
    pthread_mutex_t edit_lock;
    pthread_mutex_t acme_lock;
    pthread_mutex_t ocsp_lock;
#endif
    int min_version;
    int no_session_tickets;
    int require_alpn_match;
    int require_client_cert;
    int optional_client_cert;
    int enable_pq_hybrid;
    int strict_sni;
    volatile int32_t has_default_cert;
    volatile int32_t published;
    uint8_t alpn_wire[64];
    size_t alpn_wire_len;
    char groups[128];
    char *ca_file;
    char *keylog_file;
    uint8_t ticket_policy_hash[OSSL_MAX_SID_CTX_LENGTH];
    int has_ticket_policy;
    void *volatile default_ssl_ctx;
    void *volatile sni_table; /* wing_sni_table_t * */
    wing_sni_table_t *retired_tables;
    void **owned_sni_ctxs;
    size_t owned_sni_len;
    size_t owned_sni_cap;
    char **owned_sni_domains;
    size_t owned_dom_len;
    size_t owned_dom_cap;
    volatile int32_t acme_count;
    wing_acme_entry_t *acme_entries;
    size_t acme_len;
    size_t acme_cap;
    wing_ossl_ocsp_box_t *default_ocsp;
    wing_sni_ocsp_entry_t *sni_ocsp_entries;
    size_t sni_ocsp_len;
    size_t sni_ocsp_cap;
};

typedef struct {
    char sni[257];
    uint16_t port;
    uint8_t alpn_wire[64];
    size_t alpn_wire_len;
    uint64_t hash;
    void *sess;
    uint64_t seq;
} wing_cli_sess_entry_t;

struct wing_ossl_cli_ctx {
    uint32_t handle_refs;
    volatile int32_t total_refs;
    uint32_t generation;
    size_t slot_idx;
#ifdef _WIN32
    SRWLOCK edit_lock;
    SRWLOCK sess_lock;
#elif !defined(__wasm__)
    pthread_mutex_t edit_lock;
    pthread_mutex_t sess_lock;
#endif
    int min_version;
    int insecure_skip_verify;
    int use_system_roots;
    int enable_session_cache;
    int enable_pq_hybrid;
    uint8_t alpn_wire[64];
    size_t alpn_wire_len;
    char groups[128];
    int keylog_cb_active;
    char *keylog_file;
    void *ssl_ctx;
    uint64_t sess_seq;
    wing_cli_sess_entry_t sess_cache[WING_TLS_CLI_SESS_CACHE_CAP];
};

static int alpn_select_from_wire(const uint8_t *srv_wire, size_t srv_len, int require_match, const unsigned char **out,
                                 unsigned char *outlen, const unsigned char *in, unsigned int inlen) {
    if (srv_len == 0 || in == NULL || inlen == 0) {
        return require_match ? OSSL_TLSEXT_ERR_ALERT_FATAL : OSSL_TLSEXT_ERR_NOACK;
    }
    size_t si = 0;
    while (si < srv_len) {
        unsigned int slen = srv_wire[si++];
        if (slen == 0 || slen > srv_len - si) break;
        const unsigned char *sproto = srv_wire + si;
        size_t ci = 0;
        while (ci < inlen) {
            unsigned int clen = in[ci++];
            if (clen == 0 || clen > inlen - ci) break;
            if (clen == slen && memcmp(in + ci, sproto, slen) == 0) {
                *out = in + ci;
                *outlen = (unsigned char)clen;
                return OSSL_TLSEXT_ERR_OK;
            }
            ci += clen;
        }
        si += slen;
    }
    return require_match ? OSSL_TLSEXT_ERR_ALERT_FATAL : OSSL_TLSEXT_ERR_NOACK;
}

static int ossl_alpn_select_cb(void *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                               unsigned int inlen, void *arg) {
    (void)ssl;
    const wing_tls_ep_t *ep = (const wing_tls_ep_t *)arg;
    if (ep == NULL) return OSSL_TLSEXT_ERR_NOACK;
    return alpn_select_from_wire(ep->alpn_wire, ep->alpn_wire_len, ep->require_alpn_match, out, outlen, in, inlen);
}

static int ossl_shared_alpn_select_cb(void *ssl, const unsigned char **out, unsigned char *outlen,
                                      const unsigned char *in, unsigned int inlen, void *arg) {
    const wing_ossl_srv_ctx_t *sctx = (const wing_ossl_srv_ctx_t *)arg;
    if (sctx == NULL) return OSSL_TLSEXT_ERR_NOACK;
    if (ssl != NULL && g_ossl.SSL_get_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        const wing_tls_ep_t *ep = (const wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
        if (ep != NULL && ep->is_acme_alpn) {
            static const uint8_t acme_wire[] = {10, 'a', 'c', 'm', 'e', '-', 't', 'l', 's', '/', '1'};
            return alpn_select_from_wire(acme_wire, sizeof(acme_wire), 1, out, outlen, in, inlen);
        }
    }
    return alpn_select_from_wire(sctx->alpn_wire, sctx->alpn_wire_len, sctx->require_alpn_match, out, outlen, in,
                                 inlen);
}

static void ossl_keylog_cb(const void *ssl, const char *line) {
    if (ssl == NULL || line == NULL || line[0] == '\0' || g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) {
        return;
    }
    const wing_tls_ep_t *ep = (const wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
    if (ep == NULL) return;
    const char *path = ep->keylog_file;
    if ((path == NULL || path[0] == '\0') && ep->shared_srv_ctx != NULL) path = ep->shared_srv_ctx->keylog_file;
    if ((path == NULL || path[0] == '\0') && ep->shared_cli_ctx != NULL) path = ep->shared_cli_ctx->keylog_file;
    if (path == NULL || path[0] == '\0') return;
    size_t n = strlen(line);
    keylog_lock();
#ifdef _WIN32
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        if (GetFileInformationByHandle(h, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
            DWORD written = 0;
            (void)WriteFile(h, line, (DWORD)n, &written, NULL);
            if (line[n - 1] != '\n') {
                const char nl = '\n';
                (void)WriteFile(h, &nl, 1, &written, NULL);
            }
        }
        CloseHandle(h);
    }
#elif !defined(__wasm__)
    int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, 0600);
    if (fd >= 0) {
        struct stat st_info;
        if (fstat(fd, &st_info) == 0 && S_ISREG(st_info.st_mode)) {
            (void)fchmod(fd, 0600);
            size_t off = 0;
            while (off < n) {
                ssize_t w = write(fd, line + off, n - off);
                if (w <= 0) break;
                off += (size_t)w;
            }
            if (off == n && line[n - 1] != '\n') {
                const char nl = '\n';
                ssize_t wn = write(fd, &nl, 1);
                (void)wn;
            }
        }
        close(fd);
    }
#endif
    keylog_unlock();
}

static int32_t ossl_map_err(wing_tls_ep_t *ep, int ret, int is_hs) {
    int err = g_ossl.SSL_get_error(ep->ossl_ssl, ret);
    if (err == OSSL_SSL_ERROR_WANT_READ) return WING_TLS_ST_WANT_READ;
    if (err == OSSL_SSL_ERROR_WANT_WRITE) return WING_TLS_ST_WANT_WRITE;
    if (err == OSSL_SSL_ERROR_ZERO_RETURN) {
        ep->closed = 1;
        return WING_TLS_ST_CLOSED;
    }
    if (is_hs && g_ossl.SSL_get_verify_result != NULL && g_ossl.SSL_get_verify_result(ep->ossl_ssl) != 0) {
        return WING_TLS_ST_VERIFY_ERR;
    }
    return is_hs ? WING_TLS_ST_HS_ERR : WING_TLS_ST_ERR;
}

static void ossl_cleanup_ep(wing_tls_ep_t *ep) {
    free_zero_cstr(&ep->keylog_file);
    if (ep->ep_ocsp_der != NULL) {
        wing_tls_zeroize(ep->ep_ocsp_der, ep->ep_ocsp_len);
        free(ep->ep_ocsp_der);
        ep->ep_ocsp_der = NULL;
    }
    ep->ep_ocsp_len = 0;
    int is_shared = (ep->shared_srv_ctx != NULL || ep->shared_cli_ctx != NULL);
    if (!is_shared && ep->ossl_ctx != NULL && g_ossl.SSL_CTX_set_keylog_callback != NULL) {
        g_ossl.SSL_CTX_set_keylog_callback(ep->ossl_ctx, NULL);
    }
    if (ep->ossl_ssl != NULL) {
        g_ossl.SSL_free(ep->ossl_ssl);
        ep->ossl_ssl = NULL;
        ep->ossl_rbio = NULL;
        ep->ossl_wbio = NULL;
    } else {
        if (ep->ossl_rbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(ep->ossl_rbio);
        if (ep->ossl_wbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(ep->ossl_wbio);
        ep->ossl_rbio = NULL;
        ep->ossl_wbio = NULL;
    }
    if (!is_shared) {
        if (ep->ossl_ctx != NULL) {
            g_ossl.SSL_CTX_free(ep->ossl_ctx);
        }
    }
    ep->ossl_ctx = NULL;
    if (ep->shared_srv_ctx != NULL) {
        ossl_srv_ctx_unref(ep->shared_srv_ctx);
        ep->shared_srv_ctx = NULL;
    }
    if (ep->shared_cli_ctx != NULL) {
        ossl_cli_ctx_unref(ep->shared_cli_ctx);
        ep->shared_cli_ctx = NULL;
    }
    if (g_ossl.ERR_clear_error != NULL) {
        g_ossl.ERR_clear_error();
    }
}

static int ossl_configure_client_host(wing_tls_ep_t *ep) {
    if (ep->sni[0] == '\0') {
        return ep->insecure_skip_verify ? WING_TLS_ST_OK : WING_TLS_ST_VERIFY_ERR;
    }
    if (ep->server_is_ip_literal) {
        /* RFC 6066 Section 3: literal IPv4 and IPv6 addresses are not permitted in TLS SNI. */
        if (ep->insecure_skip_verify) return WING_TLS_ST_OK;
        if (g_ossl.SSL_get0_param == NULL || g_ossl.X509_VERIFY_PARAM_set1_ip_asc == NULL) {
            return WING_TLS_ST_VERIFY_ERR;
        }
        void *param = g_ossl.SSL_get0_param(ep->ossl_ssl);
        if (param == NULL || g_ossl.X509_VERIFY_PARAM_set1_ip_asc(param, ep->sni) != 1) {
            return WING_TLS_ST_VERIFY_ERR;
        }
        return WING_TLS_ST_OK;
    }
    if (g_ossl.SSL_set_tlsext_host_name != NULL && (g_ossl.is_boringssl || g_ossl.SSL_ctrl == NULL)) {
        (void)g_ossl.SSL_set_tlsext_host_name(ep->ossl_ssl, ep->sni);
    } else if (g_ossl.SSL_ctrl != NULL) {
        (void)g_ossl.SSL_ctrl(ep->ossl_ssl, OSSL_CTRL_SET_SNI, 0, ep->sni);
    }
    if (!ep->insecure_skip_verify && g_ossl.SSL_set1_host(ep->ossl_ssl, ep->sni) != 1) {
        return WING_TLS_ST_VERIFY_ERR;
    }
    return WING_TLS_ST_OK;
}

#ifdef _WIN32
static int ossl_load_win_root_store(void *ssl_ctx);
#endif

static int alpn_wire_contains_h2(const uint8_t *wire, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t plen = wire[i++];
        if (plen == 0 || (size_t)plen > len - i) break;
        if (plen == 2 && wire[i] == 'h' && wire[i + 1] == '2') return 1;
        i += plen;
    }
    return 0;
}

static int ossl_ctx_set_min_proto(void *ssl_ctx, long min_proto) {
    if (g_ossl.SSL_CTX_set_min_proto_version != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        return g_ossl.SSL_CTX_set_min_proto_version(ssl_ctx, (uint16_t)min_proto) == 1;
    }
    if (g_ossl.SSL_CTX_ctrl != NULL) {
        return g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_SET_MIN_PROTO_VERSION, min_proto, NULL) == 1;
    }
    return 0;
}

static int ossl_ctx_set_groups(void *ssl_ctx, const char *groups) {
    if (g_ossl.SSL_CTX_set1_groups_list != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        return g_ossl.SSL_CTX_set1_groups_list(ssl_ctx, groups) == 1;
    }
    if (g_ossl.SSL_CTX_ctrl != NULL) {
        return g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_SET_GROUPS_LIST, 0, (void *)groups) == 1;
    }
    return 0;
}

static void ossl_ctx_set_cache_mode(void *ssl_ctx, long mode) {
    if (g_ossl.SSL_CTX_set_session_cache_mode != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        (void)g_ossl.SSL_CTX_set_session_cache_mode(ssl_ctx, (int)mode);
    } else if (g_ossl.SSL_CTX_ctrl != NULL) {
        (void)g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_SET_SESS_CACHE_MODE, mode, NULL);
    }
}

static int ossl_configure_ctx_common(void *ssl_ctx, int is_server, int min_version, int no_session_tickets,
                                     int enable_pq_hybrid, const uint8_t *alpn_wire, size_t alpn_wire_len) {
    long min_proto = (min_version == WING_TLS_MIN_TLS12) ? OSSL_TLS1_2_VERSION : OSSL_TLS1_3_VERSION;
    if (!ossl_ctx_set_min_proto(ssl_ctx, min_proto)) {
        return 0;
    }
    if (g_ossl.SSL_CTX_clear_options != NULL) {
        (void)g_ossl.SSL_CTX_clear_options(ssl_ctx, OSSL_SSL_OP_IGNORE_UNEXPECTED_EOF);
    }
    if (g_ossl.SSL_CTX_set_mode != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        (void)g_ossl.SSL_CTX_set_mode(ssl_ctx, (uint32_t)OSSL_MODE_RELEASE_BUFFERS);
    } else if (g_ossl.SSL_CTX_ctrl != NULL) {
        (void)g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_MODE, OSSL_MODE_RELEASE_BUFFERS, NULL);
    }
    if (min_version == WING_TLS_MIN_TLS12 || alpn_wire_contains_h2(alpn_wire, alpn_wire_len)) {
        if (g_ossl.SSL_CTX_set_cipher_list == NULL ||
            g_ossl.SSL_CTX_set_cipher_list(
                ssl_ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!RC4:!3DES:!CBC:!SHA1") != 1) {
            return 0;
        }
    }
    int groups_ok = 0;
    if (enable_pq_hybrid && (g_ossl.is_boringssl || g_ossl.version_num >= 0x30500000UL)) {
        groups_ok = ossl_ctx_set_groups(ssl_ctx, "X25519MLKEM768:X25519:P-256:P-384");
        if (!groups_ok && g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
    }
    if (!groups_ok) {
        if (!ossl_ctx_set_groups(ssl_ctx, "X25519:P-256:P-384") && g_ossl.ERR_clear_error != NULL) {
            g_ossl.ERR_clear_error();
        }
    }
    if (no_session_tickets) {
        if (g_ossl.SSL_CTX_set_options != NULL) {
            (void)g_ossl.SSL_CTX_set_options(ssl_ctx, OSSL_SSL_OP_NO_TICKET);
        }
        if (g_ossl.SSL_CTX_set_num_tickets != NULL) {
            (void)g_ossl.SSL_CTX_set_num_tickets(ssl_ctx, 0);
        }
        if (is_server) {
            ossl_ctx_set_cache_mode(ssl_ctx, OSSL_SESS_CACHE_OFF);
        }
    } else if (is_server) {
        ossl_ctx_set_cache_mode(ssl_ctx, OSSL_SESS_CACHE_SERVER | OSSL_SESS_CACHE_NO_INTERNAL);
        if (g_ossl.SSL_CTX_set_num_tickets != NULL) {
            (void)g_ossl.SSL_CTX_set_num_tickets(ssl_ctx, 1);
        }
    }
    return 1;
}

static void ossl_clear_extra_chain_certs(void *ssl_ctx) {
    if (g_ossl.SSL_CTX_clear_extra_chain_certs != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
        (void)g_ossl.SSL_CTX_clear_extra_chain_certs(ssl_ctx);
    } else if (g_ossl.SSL_CTX_ctrl != NULL) {
        (void)g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS, 0, NULL);
    }
}

static int ossl_verify_cert_key_pair(void *leaf, void *pkey) {
    if (g_ossl.X509_check_private_key != NULL) {
        return g_ossl.X509_check_private_key(leaf, pkey) == 1;
    }
    const void *meth = g_ossl.TLS_client_method != NULL ? g_ossl.TLS_client_method() : NULL;
    void *tmp_ctx = (meth != NULL && g_ossl.SSL_CTX_new != NULL) ? g_ossl.SSL_CTX_new(meth) : NULL;
    if (tmp_ctx == NULL) return 0;
    int match_ok = (g_ossl.SSL_CTX_use_certificate(tmp_ctx, leaf) == 1) &&
                   (g_ossl.SSL_CTX_use_PrivateKey(tmp_ctx, pkey) == 1) &&
                   (g_ossl.SSL_CTX_check_private_key(tmp_ctx) == 1);
    g_ossl.SSL_CTX_free(tmp_ctx);
    return match_ok;
}

static int ossl_load_cert_key_pem(void *ssl_ctx, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    if (ssl_ctx == NULL || cert_pem.data == NULL || cert_pem.len <= 0 || cert_pem.len > 1024 * 1024 ||
        key_pem.data == NULL || key_pem.len <= 0 || key_pem.len > 256 * 1024) {
        return 0;
    }
    if (g_ossl.BIO_new_mem_buf == NULL || g_ossl.PEM_read_bio_X509 == NULL || g_ossl.PEM_read_bio_PrivateKey == NULL ||
        g_ossl.SSL_CTX_use_certificate == NULL || g_ossl.SSL_CTX_use_PrivateKey == NULL || g_ossl.X509_free == NULL ||
        g_ossl.EVP_PKEY_free == NULL || g_ossl.BIO_free == NULL) {
        return 0;
    }
    void *cbio = g_ossl.BIO_new_mem_buf(cert_pem.data, (int)cert_pem.len);
    if (cbio == NULL) return 0;
    void *leaf = g_ossl.PEM_read_bio_X509(cbio, NULL, NULL, NULL);
    void *chain[16];
    int chain_n = 0;
    if (leaf != NULL) {
        for (int chain_i = 0; chain_i < 16; chain_i++) {
            void *ca = g_ossl.PEM_read_bio_X509(cbio, NULL, NULL, NULL);
            if (ca == NULL) {
                if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
                break;
            }
            chain[chain_n++] = ca;
        }
    }
    g_ossl.BIO_free(cbio);
    if (leaf == NULL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        return 0;
    }

    void *kbio = g_ossl.BIO_new_mem_buf(key_pem.data, (int)key_pem.len);
    void *pkey = (kbio != NULL) ? g_ossl.PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
    if (kbio != NULL) g_ossl.BIO_free(kbio);

    /* Validate (leaf, pkey) before mutating ssl_ctx so a bad pair leaves ssl_ctx intact. */
    int ok = (pkey != NULL) && ossl_verify_cert_key_pair(leaf, pkey);
    if (ok) {
        ok = (g_ossl.SSL_CTX_use_certificate(ssl_ctx, leaf) == 1) &&
             (g_ossl.SSL_CTX_use_PrivateKey(ssl_ctx, pkey) == 1) && (g_ossl.SSL_CTX_check_private_key(ssl_ctx) == 1);
    }
    if (ok) {
        ossl_clear_extra_chain_certs(ssl_ctx);
        for (int i = 0; i < chain_n; i++) {
            int added = 0;
            if (g_ossl.SSL_CTX_add_extra_chain_cert != NULL && (g_ossl.is_boringssl || g_ossl.SSL_CTX_ctrl == NULL)) {
                added = (g_ossl.SSL_CTX_add_extra_chain_cert(ssl_ctx, chain[i]) == 1);
            } else if (g_ossl.SSL_CTX_ctrl != NULL) {
                added = (g_ossl.SSL_CTX_ctrl(ssl_ctx, OSSL_CTRL_EXTRA_CHAIN_CERT, 0, chain[i]) == 1);
            }
            if (!added) {
                ok = 0;
                break;
            }
            chain[i] = NULL; /* Ownership transferred to ssl_ctx */
        }
    }
    g_ossl.X509_free(leaf);
    if (pkey != NULL) g_ossl.EVP_PKEY_free(pkey);
    for (int i = 0; i < chain_n; i++) {
        if (chain[i] != NULL) g_ossl.X509_free(chain[i]);
    }
    if (!ok && g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
    return ok;
}

static int ossl_ssl_set_cert_key_pem(void *ssl, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    if (ssl == NULL || cert_pem.data == NULL || cert_pem.len <= 0 || cert_pem.len > 1024 * 1024 ||
        key_pem.data == NULL || key_pem.len <= 0 || key_pem.len > 256 * 1024) {
        return 0;
    }
    if (g_ossl.BIO_new_mem_buf == NULL || g_ossl.PEM_read_bio_X509 == NULL || g_ossl.PEM_read_bio_PrivateKey == NULL ||
        g_ossl.SSL_use_certificate == NULL || g_ossl.SSL_use_PrivateKey == NULL || g_ossl.X509_free == NULL ||
        g_ossl.EVP_PKEY_free == NULL || g_ossl.BIO_free == NULL) {
        return 0;
    }
    void *cbio = g_ossl.BIO_new_mem_buf(cert_pem.data, (int)cert_pem.len);
    if (cbio == NULL) return 0;
    void *leaf = g_ossl.PEM_read_bio_X509(cbio, NULL, NULL, NULL);
    void *chain[16];
    int chain_n = 0;
    if (leaf != NULL) {
        for (int chain_i = 0; chain_i < 16; chain_i++) {
            void *ca = g_ossl.PEM_read_bio_X509(cbio, NULL, NULL, NULL);
            if (ca == NULL) {
                if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
                break;
            }
            chain[chain_n++] = ca;
        }
    }
    g_ossl.BIO_free(cbio);
    if (leaf == NULL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        return 0;
    }
    void *kbio = g_ossl.BIO_new_mem_buf(key_pem.data, (int)key_pem.len);
    void *pkey = (kbio != NULL) ? g_ossl.PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL) : NULL;
    if (kbio != NULL) g_ossl.BIO_free(kbio);

    int ok = (pkey != NULL) && ossl_verify_cert_key_pair(leaf, pkey);
    if (ok) {
        ok = (g_ossl.SSL_use_certificate(ssl, leaf) == 1) && (g_ossl.SSL_use_PrivateKey(ssl, pkey) == 1);
    }
    if (ok) {
        if (g_ossl.SSL_clear_chain_certs != NULL) (void)g_ossl.SSL_clear_chain_certs(ssl);
        for (int i = 0; i < chain_n; i++) {
            int added = 0;
            if (g_ossl.SSL_add1_chain_cert != NULL) {
                added = (g_ossl.SSL_add1_chain_cert(ssl, chain[i]) == 1);
            } else if (g_ossl.SSL_ctrl != NULL) {
                added = (g_ossl.SSL_ctrl(ssl, OSSL_CTRL_CHAIN_CERT, 1, chain[i]) == 1);
            }
            if (!added) {
                ok = 0;
                break;
            }
        }
    }
    g_ossl.X509_free(leaf);
    if (pkey != NULL) g_ossl.EVP_PKEY_free(pkey);
    for (int i = 0; i < chain_n; i++) {
        if (chain[i] != NULL) g_ossl.X509_free(chain[i]);
    }
    if (!ok && g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
    return ok;
}

static int ossl_load_ca_pem(void *ssl_ctx, wing_tls_ro ca_pem) {
    if (ssl_ctx == NULL || ca_pem.data == NULL || ca_pem.len <= 0 || ca_pem.len > 4 * 1024 * 1024) return 0;
    if (g_ossl.SSL_CTX_get_cert_store == NULL || g_ossl.BIO_new_mem_buf == NULL || g_ossl.PEM_read_bio_X509 == NULL ||
        g_ossl.X509_STORE_add_cert == NULL || g_ossl.X509_free == NULL || g_ossl.BIO_free == NULL) {
        return 0;
    }
    void *store = g_ossl.SSL_CTX_get_cert_store(ssl_ctx);
    if (store == NULL) return 0;
    void *bio = g_ossl.BIO_new_mem_buf(ca_pem.data, (int)ca_pem.len);
    if (bio == NULL) return 0;
    int loaded = 0;
    for (int i = 0; i < 512; i++) {
        void *x = g_ossl.PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (x == NULL) {
            if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
            break;
        }
        if (g_ossl.X509_STORE_add_cert(store, x) == 1) {
            loaded++;
        } else if (g_ossl.ERR_clear_error != NULL) {
            g_ossl.ERR_clear_error();
        }
        g_ossl.X509_free(x);
    }
    g_ossl.BIO_free(bio);
    return loaded > 0;
}

static unsigned char *ossl_alloc_ocsp_copy(const uint8_t *der, size_t len) {
    if (der == NULL || len == 0 || g_ossl.CRYPTO_malloc == NULL || g_ossl.CRYPTO_free == NULL) return NULL;
    unsigned char *buf = (unsigned char *)g_ossl.CRYPTO_malloc(len, __FILE__, __LINE__);
    if (buf == NULL) return NULL;
    memcpy(buf, der, len);
    return buf;
}

static int ossl_ep_status_req_cb(void *ssl, void *arg) {
    wing_tls_ep_t *ep = (wing_tls_ep_t *)arg;
    if (ssl == NULL || ep == NULL || ep->ep_ocsp_der == NULL || ep->ep_ocsp_len == 0) {
        return OSSL_TLSEXT_ERR_NOACK;
    }
    if (g_ossl.SSL_ctrl == NULL) return OSSL_TLSEXT_ERR_NOACK;
    unsigned char *copy = ossl_alloc_ocsp_copy(ep->ep_ocsp_der, ep->ep_ocsp_len);
    if (copy == NULL) return OSSL_TLSEXT_ERR_NOACK;
    if (g_ossl.SSL_ctrl(ssl, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, (long)ep->ep_ocsp_len, copy) != 1) {
        g_ossl.CRYPTO_free(copy, __FILE__, __LINE__);
        return OSSL_TLSEXT_ERR_NOACK;
    }
    return OSSL_TLSEXT_ERR_OK;
}

static int ossl_open_ep(wing_tls_ep_t *ep, wing_tls_ro ca_file, wing_tls_ro cert_pem_file, wing_tls_ro key_pem_file) {
    if (!ossl_probe()) return WING_TLS_ST_UNAVAILABLE;
    char ca_buf[4096];
    char cert_buf[4096];
    char key_buf[4096];
    if (!copy_cstr_ro(ca_buf, sizeof(ca_buf), ca_file) || !copy_cstr_ro(cert_buf, sizeof(cert_buf), cert_pem_file) ||
        !copy_cstr_ro(key_buf, sizeof(key_buf), key_pem_file)) {
        return WING_TLS_ST_ERR;
    }
    const void *meth = ep->is_server ? g_ossl.TLS_server_method() : g_ossl.TLS_client_method();
    if (meth == NULL) return WING_TLS_ST_ERR;
    ep->ossl_ctx = g_ossl.SSL_CTX_new(meth);
    if (ep->ossl_ctx == NULL) return WING_TLS_ST_ERR;

    if (!ossl_configure_ctx_common(ep->ossl_ctx, ep->is_server, ep->min_version, ep->no_session_tickets,
                                   ep->enable_pq_hybrid, ep->alpn_wire, ep->alpn_wire_len)) {
        ossl_cleanup_ep(ep);
        return WING_TLS_ST_ERR;
    }

    /* Load PEM certificate chain + private key for both server endpoints and mTLS clients. */
    int has_cert = cert_buf[0] != '\0';
    int has_key = key_buf[0] != '\0';
    if (has_cert != has_key) {
        ossl_cleanup_ep(ep);
        return WING_TLS_ST_HS_ERR;
    }
    if (has_cert && has_key) {
        if (g_ossl.SSL_CTX_use_certificate_chain_file(ep->ossl_ctx, cert_buf) != 1 ||
            g_ossl.SSL_CTX_use_PrivateKey_file(ep->ossl_ctx, key_buf, OSSL_FILETYPE_PEM) != 1 ||
            g_ossl.SSL_CTX_check_private_key(ep->ossl_ctx) != 1) {
            ossl_cleanup_ep(ep);
            return WING_TLS_ST_HS_ERR;
        }
    }

    if (ep->is_server) {
        if (ep->require_client_cert || ep->optional_client_cert) {
            if (ca_buf[0] == '\0' || g_ossl.SSL_CTX_load_verify_locations(ep->ossl_ctx, ca_buf, NULL) != 1) {
                ossl_cleanup_ep(ep);
                return WING_TLS_ST_VERIFY_ERR;
            }
            int vmode = ep->require_client_cert ? (OSSL_SSL_VERIFY_PEER | OSSL_SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                                                : OSSL_SSL_VERIFY_PEER;
            g_ossl.SSL_CTX_set_verify(ep->ossl_ctx, vmode, NULL);
        }
        if (!ossl_compute_server_policy_digest(ep->require_client_cert, ep->optional_client_cert, ca_buf,
                                               ep->ticket_policy_hash)) {
            ossl_cleanup_ep(ep);
            return WING_TLS_ST_VERIFY_ERR;
        }
        ep->has_ticket_policy = 1;
        if (!ossl_apply_server_session_policy(ep->ossl_ctx, ep->no_session_tickets, ep->ticket_policy_hash)) {
            ossl_cleanup_ep(ep);
            return WING_TLS_ST_ERR;
        }
        if ((ep->alpn_wire_len > 0 || ep->require_alpn_match) && g_ossl.SSL_CTX_set_alpn_select_cb != NULL) {
            g_ossl.SSL_CTX_set_alpn_select_cb(ep->ossl_ctx, ossl_alpn_select_cb, ep);
        }
        if (g_ossl.SSL_CTX_callback_ctrl != NULL && g_ossl.SSL_CTX_ctrl != NULL) {
            (void)g_ossl.SSL_CTX_callback_ctrl(ep->ossl_ctx, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                                               (ossl_void_cb_t)ossl_ep_status_req_cb);
            (void)g_ossl.SSL_CTX_ctrl(ep->ossl_ctx, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, ep);
        }
    } else if (ep->insecure_skip_verify) {
        g_ossl.SSL_CTX_set_verify(ep->ossl_ctx, OSSL_SSL_VERIFY_NONE, NULL);
    } else {
        if (ca_buf[0] != '\0') {
            if (g_ossl.SSL_CTX_load_verify_locations(ep->ossl_ctx, ca_buf, NULL) != 1) {
                ossl_cleanup_ep(ep);
                return WING_TLS_ST_VERIFY_ERR;
            }
        } else if (ep->use_system_roots) {
            int roots_ok = (g_ossl.SSL_CTX_set_default_verify_paths(ep->ossl_ctx) == 1);
#ifdef _WIN32
            if (ossl_load_win_root_store(ep->ossl_ctx)) roots_ok = 1;
#endif
            if (!roots_ok) {
                if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
                ossl_cleanup_ep(ep);
                return WING_TLS_ST_VERIFY_ERR;
            }
        }
        g_ossl.SSL_CTX_set_verify(ep->ossl_ctx, OSSL_SSL_VERIFY_PEER, NULL);
    }

    void *ssl = g_ossl.SSL_new(ep->ossl_ctx);
    void *rbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    void *wbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    if (ssl == NULL || rbio == NULL || wbio == NULL) {
        if (ssl != NULL) g_ossl.SSL_free(ssl);
        if (rbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(rbio);
        if (wbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(wbio);
        ossl_cleanup_ep(ep);
        return WING_TLS_ST_ERR;
    }
    ep->ossl_ssl = ssl;
    ep->ossl_rbio = rbio;
    ep->ossl_wbio = wbio;
    g_ossl.SSL_set_bio(ep->ossl_ssl, ep->ossl_rbio, ep->ossl_wbio);
    if (g_ossl.SSL_set_post_handshake_auth != NULL) {
        g_ossl.SSL_set_post_handshake_auth(ep->ossl_ssl, 0);
    }
    if (g_ossl.SSL_set_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        (void)g_ossl.SSL_set_ex_data(ep->ossl_ssl, g_ossl.ssl_ex_idx, ep);
    }

    if (ep->is_server) {
        g_ossl.SSL_set_accept_state(ep->ossl_ssl);
    } else {
        g_ossl.SSL_set_connect_state(ep->ossl_ssl);
        int host_st = ossl_configure_client_host(ep);
        if (host_st != WING_TLS_ST_OK) {
            ossl_cleanup_ep(ep);
            return host_st;
        }
        if (ep->alpn_wire_len > 0) {
            (void)g_ossl.SSL_set_alpn_protos(ep->ossl_ssl, ep->alpn_wire, (unsigned int)ep->alpn_wire_len);
        }
    }
    return WING_TLS_ST_OK;
}

#ifdef _WIN32
#ifndef SCH_CRED_REVOCATION_CHECK_CACHE_ONLY
#define SCH_CRED_REVOCATION_CHECK_CACHE_ONLY 0x00004000
#endif
static int schannel_open_ep(wing_tls_ep_t *ep) {
    if (!schannel_probe()) return WING_TLS_ST_UNAVAILABLE;
    if (ep->is_server) return WING_TLS_ST_UNAVAILABLE;
    if (!ep->insecure_skip_verify && !ep->use_system_roots) return WING_TLS_ST_VERIFY_ERR;
    if (!ep->insecure_skip_verify && ep->sni[0] == '\0') return WING_TLS_ST_VERIFY_ERR;
    DWORD flags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    flags |= ep->insecure_skip_verify ? (SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_IGNORE_NO_REVOCATION_CHECK |
                                         SCH_CRED_IGNORE_REVOCATION_OFFLINE)
                                      : (SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_REVOCATION_CHECK_CHAIN |
                                         SCH_CRED_REVOCATION_CHECK_CACHE_ONLY | SCH_CRED_IGNORE_NO_REVOCATION_CHECK |
                                         SCH_CRED_IGNORE_REVOCATION_OFFLINE);

    wing_sch_tls_params_t tp;
    memset(&tp, 0, sizeof(tp));
    tp.grbitDisabledProtocols = (ep->min_version == WING_TLS_MIN_TLS12)
                                    ? ~(DWORD)(SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT)
                                    : ~(DWORD)SP_PROT_TLS1_3_CLIENT;
    wing_sch_cred_v5_t cred5;
    memset(&cred5, 0, sizeof(cred5));
    cred5.dwVersion = 5;
    cred5.dwFlags = flags;
    cred5.cTlsParameters = 1;
    cred5.pTlsParameters = &tp;

    TimeStamp ts;
    SECURITY_STATUS ss = g_sch.AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL,
                                                         &cred5, NULL, NULL, &ep->cred, &ts);
    if (ss != SEC_E_OK && ep->min_version == WING_TLS_MIN_TLS12) {
        /* Fallback to SCHANNEL_CRED v4 on Windows 10 builds without SCH_CREDENTIALS v5. */
        SCHANNEL_CRED cred4;
        memset(&cred4, 0, sizeof(cred4));
        cred4.dwVersion = SCHANNEL_CRED_VERSION;
        cred4.dwFlags = flags;
        cred4.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
        ss = g_sch.AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cred4, NULL,
                                             NULL, &ep->cred, &ts);
        if (ss != SEC_E_OK) {
            cred4.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
            ss = g_sch.AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cred4,
                                                 NULL, NULL, &ep->cred, &ts);
        }
    }
    if (ss != SEC_E_OK) {
        return (ep->min_version == WING_TLS_MIN_TLS13) ? WING_TLS_ST_UNAVAILABLE : WING_TLS_ST_HS_ERR;
    }
    ep->has_cred = 1;
    return WING_TLS_ST_OK;
}

static int32_t schannel_step_hs(wing_tls_ep_t *ep) {
    if (ep->established && !ep->renegotiating) return WING_TLS_ST_OK;
    SecBuffer in_bufs[2];
    SecBufferDesc in_desc;
    SecBufferDesc *in_ptr = NULL;
    uint8_t alpn_ext[80];
    int used_in_token = 0;

    if (!ep->has_ctxt) {
        if (ep->alpn_wire_len > 0 && ep->alpn_wire_len <= 64) {
            uint32_t list_sz = (uint32_t)ep->alpn_wire_len;
            uint32_t total_sz = 4 + 2 + list_sz;
            uint32_t ext_id = 2; /* SecApplicationProtocolNegotiationExt_ALPN */
            uint16_t list_u16 = (uint16_t)list_sz;
            memcpy(alpn_ext + 0, &total_sz, 4);
            memcpy(alpn_ext + 4, &ext_id, 4);
            memcpy(alpn_ext + 8, &list_u16, 2);
            memcpy(alpn_ext + 10, ep->alpn_wire, list_sz);
            in_bufs[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
            in_bufs[0].cbBuffer = 4 + total_sz;
            in_bufs[0].pvBuffer = alpn_ext;
            in_desc.ulVersion = SECBUFFER_VERSION;
            in_desc.cBuffers = 1;
            in_desc.pBuffers = in_bufs;
            in_ptr = &in_desc;
        }
    } else {
        if (ep->sch_in.len == 0) {
            if (ep->renegotiating != 1) return WING_TLS_ST_WANT_READ;
            in_bufs[0].BufferType = SECBUFFER_EMPTY;
            in_bufs[0].cbBuffer = 0;
            in_bufs[0].pvBuffer = NULL;
            in_bufs[1].BufferType = SECBUFFER_EMPTY;
            in_bufs[1].cbBuffer = 0;
            in_bufs[1].pvBuffer = NULL;
            in_desc.ulVersion = SECBUFFER_VERSION;
            in_desc.cBuffers = 2;
            in_desc.pBuffers = in_bufs;
            in_ptr = &in_desc;
            ep->renegotiating = 2;
        } else {
            in_bufs[0].BufferType = SECBUFFER_TOKEN;
            in_bufs[0].cbBuffer = (unsigned long)ep->sch_in.len;
            in_bufs[0].pvBuffer = ep->sch_in.data;
            in_bufs[1].BufferType = SECBUFFER_EMPTY;
            in_bufs[1].cbBuffer = 0;
            in_bufs[1].pvBuffer = NULL;
            in_desc.ulVersion = SECBUFFER_VERSION;
            in_desc.cBuffers = 2;
            in_desc.pBuffers = in_bufs;
            in_ptr = &in_desc;
            used_in_token = 1;
            if (ep->renegotiating == 1) ep->renegotiating = 2;
        }
    }

    SecBuffer out_buf;
    out_buf.BufferType = SECBUFFER_TOKEN;
    out_buf.cbBuffer = 0;
    out_buf.pvBuffer = NULL;
    SecBufferDesc out_desc;
    out_desc.ulVersion = SECBUFFER_VERSION;
    out_desc.cBuffers = 1;
    out_desc.pBuffers = &out_buf;

    ULONG flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    if (ep->insecure_skip_verify) flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
    ULONG out_flags = 0;
    TimeStamp ts;
    SEC_CHAR *target = NULL;
    if (ep->sni[0] != '\0') {
        target = (SEC_CHAR *)ep->sni;
    } else if (!ep->insecure_skip_verify) {
        return WING_TLS_ST_VERIFY_ERR;
    }

    SECURITY_STATUS ss = g_sch.InitializeSecurityContextA(&ep->cred, ep->has_ctxt ? &ep->ctxt : NULL, target, flags, 0,
                                                          0, in_ptr, 0, &ep->ctxt, &out_desc, &out_flags, &ts);
    if (!ep->has_ctxt && (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED)) ep->has_ctxt = 1;
    if (out_buf.pvBuffer != NULL && out_buf.cbBuffer > 0) {
        int app_ok = tls_buf_append(&ep->sch_out, (const uint8_t *)out_buf.pvBuffer, out_buf.cbBuffer);
        g_sch.FreeContextBuffer(out_buf.pvBuffer);
        if (!app_ok) return WING_TLS_ST_ERR;
    }
    if (used_in_token && ss != SEC_E_INCOMPLETE_MESSAGE) {
        size_t extra = (in_bufs[1].BufferType == SECBUFFER_EXTRA) ? (size_t)in_bufs[1].cbBuffer : 0;
        if (extra <= ep->sch_in.len) tls_buf_consume(&ep->sch_in, ep->sch_in.len - extra);
    }
    if (ss == SEC_E_OK) {
        if (ep->min_version == WING_TLS_MIN_TLS13) {
            SecPkgContext_ConnectionInfo conn_info;
            memset(&conn_info, 0, sizeof(conn_info));
            if (g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_CONNECTION_INFO, &conn_info) != SEC_E_OK ||
                (conn_info.dwProtocol & SP_PROT_TLS1_3_CLIENT) == 0) {
                return WING_TLS_ST_HS_ERR;
            }
        }
        ep->established = 1;
        ep->renegotiating = 0;
        (void)g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_STREAM_SIZES, &ep->stream_sizes);
        uint8_t proto_info[272];
        memset(proto_info, 0, sizeof(proto_info));
        if (g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_APPLICATION_PROTOCOL, proto_info) == SEC_E_OK) {
            uint32_t nego_status = 0;
            memcpy(&nego_status, proto_info, 4);
            uint8_t plen = proto_info[8];
            if (nego_status == 1 && plen > 0 && plen <= 64) {
                memcpy(ep->selected_alpn, proto_info + 9, plen);
                ep->selected_alpn_len = plen;
            }
        }
        return WING_TLS_ST_OK;
    }
    if (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) return WING_TLS_ST_WANT_READ;
    if (ss == SEC_E_UNTRUSTED_ROOT || ss == SEC_E_CERT_EXPIRED || ss == SEC_E_WRONG_PRINCIPAL || ss == CERT_E_REVOKED ||
        ss == CRYPT_E_REVOKED || ss == SEC_E_CERT_UNKNOWN) {
        return WING_TLS_ST_VERIFY_ERR;
    }
    return WING_TLS_ST_HS_ERR;
}

static int64_t schannel_write_app(wing_tls_ep_t *ep, wing_tls_ro plain, int32_t *out_st) {
    if (!ep->established || ep->stream_sizes.cbMaximumMessage == 0) {
        *out_st = WING_TLS_ST_ERR;
        return 0;
    }
    if (ep->renegotiating) {
        int32_t hst = schannel_step_hs(ep);
        if (hst != WING_TLS_ST_OK) {
            *out_st = (hst == WING_TLS_ST_WANT_READ && ep->sch_out.len > 0) ? WING_TLS_ST_WANT_WRITE : hst;
            return 0;
        }
    }
    size_t chunk = (size_t)plain.len;
    if (chunk > ep->stream_sizes.cbMaximumMessage) chunk = ep->stream_sizes.cbMaximumMessage;
    size_t total = (size_t)ep->stream_sizes.cbHeader + chunk + (size_t)ep->stream_sizes.cbTrailer;
    if (total > WING_TLS_MAX_BUF_CAP || ep->sch_out.len > WING_TLS_MAX_BUF_CAP - total) {
        *out_st = WING_TLS_ST_WANT_WRITE;
        return 0;
    }
    uint8_t *msg = (uint8_t *)malloc(total);
    if (msg == NULL) {
        *out_st = WING_TLS_ST_ERR;
        return 0;
    }
    memcpy(msg + ep->stream_sizes.cbHeader, plain.data, chunk);

    SecBuffer bufs[4];
    bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
    bufs[0].cbBuffer = ep->stream_sizes.cbHeader;
    bufs[0].pvBuffer = msg;
    bufs[1].BufferType = SECBUFFER_DATA;
    bufs[1].cbBuffer = (unsigned long)chunk;
    bufs[1].pvBuffer = msg + ep->stream_sizes.cbHeader;
    bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
    bufs[2].cbBuffer = ep->stream_sizes.cbTrailer;
    bufs[2].pvBuffer = msg + ep->stream_sizes.cbHeader + chunk;
    bufs[3].BufferType = SECBUFFER_EMPTY;
    bufs[3].cbBuffer = 0;
    bufs[3].pvBuffer = NULL;
    SecBufferDesc desc = {SECBUFFER_VERSION, 4, bufs};

    SECURITY_STATUS ss = g_sch.EncryptMessage(&ep->ctxt, 0, &desc, 0);
    int ok = (ss == SEC_E_OK) &&
             tls_buf_append(&ep->sch_out, msg, (size_t)bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer);
    wing_tls_zeroize(msg, total);
    free(msg);
    if (!ok) {
        *out_st = WING_TLS_ST_ERR;
        return 0;
    }
    *out_st = WING_TLS_ST_OK;
    return (int64_t)chunk;
}

static int64_t schannel_read_app(wing_tls_ep_t *ep, wing_tls_rw dst, int32_t *out_st) {
    if (ep->sch_app.len > 0) {
        size_t take = ep->sch_app.len < (size_t)dst.len ? ep->sch_app.len : (size_t)dst.len;
        memcpy(dst.data, ep->sch_app.data, take);
        tls_buf_consume(&ep->sch_app, take);
        *out_st = WING_TLS_ST_OK;
        return (int64_t)take;
    }
    if (ep->renegotiating) {
        int32_t hst = schannel_step_hs(ep);
        if (hst != WING_TLS_ST_OK) {
            *out_st = (hst == WING_TLS_ST_WANT_READ && ep->sch_out.len > 0) ? WING_TLS_ST_WANT_WRITE : hst;
            return 0;
        }
    }
    while (ep->sch_in.len > 0 && ep->sch_app.len == 0) {
        size_t before_len = ep->sch_in.len;
        SecBuffer bufs[4];
        memset(bufs, 0, sizeof(bufs));
        bufs[0].BufferType = SECBUFFER_DATA;
        bufs[0].cbBuffer = (unsigned long)ep->sch_in.len;
        bufs[0].pvBuffer = ep->sch_in.data;
        bufs[1].BufferType = SECBUFFER_EMPTY;
        bufs[2].BufferType = SECBUFFER_EMPTY;
        bufs[3].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc desc = {SECBUFFER_VERSION, 4, bufs};

        SECURITY_STATUS ss = g_sch.DecryptMessage(&ep->ctxt, &desc, 0, NULL);
        if (ss == SEC_E_INCOMPLETE_MESSAGE) {
            *out_st = WING_TLS_ST_WANT_READ;
            return 0;
        }
        if (ss == SEC_I_CONTEXT_EXPIRED) {
            ep->closed = 1;
            *out_st = WING_TLS_ST_CLOSED;
            return 0;
        }
        if (ss == SEC_I_RENEGOTIATE) {
            size_t extra_len = 0;
            for (int i = 0; i < 4; i++) {
                if (bufs[i].BufferType == SECBUFFER_EXTRA) {
                    extra_len = bufs[i].cbBuffer;
                }
            }
            if (extra_len <= ep->sch_in.len) tls_buf_consume(&ep->sch_in, ep->sch_in.len - extra_len);
            ep->renegotiating = 1;
            int32_t hst = schannel_step_hs(ep);
            if (hst == WING_TLS_ST_OK) {
                continue;
            }
            *out_st = (hst == WING_TLS_ST_WANT_READ && ep->sch_out.len > 0) ? WING_TLS_ST_WANT_WRITE : hst;
            return 0;
        }
        if (ss != SEC_E_OK) {
            *out_st = WING_TLS_ST_ERR;
            return 0;
        }

        size_t extra_len = 0;
        for (int i = 0; i < 4; i++) {
            if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0) {
                int ok_app = tls_buf_append(&ep->sch_app, (const uint8_t *)bufs[i].pvBuffer, bufs[i].cbBuffer);
                wing_tls_zeroize(bufs[i].pvBuffer, bufs[i].cbBuffer);
                if (!ok_app) {
                    tls_buf_consume(&ep->sch_in, ep->sch_in.len);
                    *out_st = WING_TLS_ST_ERR;
                    return 0;
                }
            } else if (bufs[i].BufferType == SECBUFFER_EXTRA) {
                extra_len = bufs[i].cbBuffer;
            }
        }
        if (extra_len <= ep->sch_in.len) tls_buf_consume(&ep->sch_in, ep->sch_in.len - extra_len);
        if (ep->sch_app.len == 0 && ep->sch_in.len == before_len) {
            break;
        }
    }
    if (ep->sch_app.len == 0) {
        *out_st = ep->sch_out.len > 0 ? WING_TLS_ST_WANT_WRITE : WING_TLS_ST_WANT_READ;
        return 0;
    }
    size_t take = ep->sch_app.len < (size_t)dst.len ? ep->sch_app.len : (size_t)dst.len;
    memcpy(dst.data, ep->sch_app.data, take);
    tls_buf_consume(&ep->sch_app, take);
    *out_st = WING_TLS_ST_OK;
    return (int64_t)take;
}

static int32_t schannel_shutdown(wing_tls_ep_t *ep) {
    if (!ep->has_ctxt || g_sch.ApplyControlToken == NULL) return WING_TLS_ST_OK;
    if (ep->sch_out.len > WING_TLS_MAX_BUF_CAP - 256) {
        return WING_TLS_ST_WANT_WRITE;
    }
    DWORD shut_type = SCHANNEL_SHUTDOWN;
    SecBuffer tok_buf;
    tok_buf.BufferType = SECBUFFER_TOKEN;
    tok_buf.cbBuffer = sizeof(shut_type);
    tok_buf.pvBuffer = &shut_type;
    SecBufferDesc tok_desc;
    tok_desc.ulVersion = SECBUFFER_VERSION;
    tok_desc.cBuffers = 1;
    tok_desc.pBuffers = &tok_buf;
    if (g_sch.ApplyControlToken(&ep->ctxt, &tok_desc) != SEC_E_OK) {
        return WING_TLS_ST_ERR;
    }
    SecBuffer out_buf;
    out_buf.BufferType = SECBUFFER_TOKEN;
    out_buf.cbBuffer = 0;
    out_buf.pvBuffer = NULL;
    SecBufferDesc out_desc;
    out_desc.ulVersion = SECBUFFER_VERSION;
    out_desc.cBuffers = 1;
    out_desc.pBuffers = &out_buf;
    ULONG flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                  ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
    if (ep->insecure_skip_verify) flags |= ISC_REQ_MANUAL_CRED_VALIDATION;
    ULONG out_flags = 0;
    TimeStamp ts;
    SEC_CHAR *target = ep->sni[0] != '\0' ? (SEC_CHAR *)ep->sni : NULL;
    SECURITY_STATUS ss = g_sch.InitializeSecurityContextA(&ep->cred, &ep->ctxt, target, flags, 0, 0, NULL, 0, &ep->ctxt,
                                                          &out_desc, &out_flags, &ts);
    if (out_buf.pvBuffer != NULL) {
        int app_ok = 1;
        if (out_buf.cbBuffer > 0) {
            app_ok = tls_buf_append(&ep->sch_out, (const uint8_t *)out_buf.pvBuffer, out_buf.cbBuffer);
        }
        g_sch.FreeContextBuffer(out_buf.pvBuffer);
        if (!app_ok) return WING_TLS_ST_WANT_WRITE;
    }
    if (ss == SEC_E_OK || ss == SEC_I_CONTEXT_EXPIRED || ss == SEC_I_CONTINUE_NEEDED) {
        return WING_TLS_ST_OK;
    }
    return WING_TLS_ST_ERR;
}
#endif

#ifdef __APPLE__
static st_osstatus_t st_io_read(const void *conn, void *data, size_t *data_len) {
    wing_tls_ep_t *ep = (wing_tls_ep_t *)(uintptr_t)conn;
    size_t want = *data_len;
    if (want == 0) return ST_ERR_SUCCESS;
    if (ep == NULL || ep->st_in.len == 0) {
        *data_len = 0;
        return ST_ERR_WOULD_BLOCK;
    }
    size_t take = ep->st_in.len < want ? ep->st_in.len : want;
    memcpy(data, ep->st_in.data, take);
    tls_buf_consume(&ep->st_in, take);
    *data_len = take;
    return take < want ? ST_ERR_WOULD_BLOCK : ST_ERR_SUCCESS;
}

static st_osstatus_t st_io_write(const void *conn, const void *data, size_t *data_len) {
    wing_tls_ep_t *ep = (wing_tls_ep_t *)(uintptr_t)conn;
    size_t n = *data_len;
    if (n == 0) return ST_ERR_SUCCESS;
    if (ep == NULL || !tls_buf_append(&ep->st_out, (const uint8_t *)data, n)) {
        if (ep != NULL) ep->st_write_blocked = 1;
        *data_len = 0;
        return ST_ERR_WOULD_BLOCK;
    }
    return ST_ERR_SUCCESS;
}

static int32_t st_map_err(const wing_tls_ep_t *ep, st_osstatus_t st, int is_hs) {
    if (st == ST_ERR_SUCCESS) return WING_TLS_ST_OK;
    if (st == ST_ERR_WOULD_BLOCK) {
        return (ep != NULL && ep->st_write_blocked) ? WING_TLS_ST_WANT_WRITE : WING_TLS_ST_WANT_READ;
    }
    if (st == ST_ERR_CLOSED_GRACEFUL) return WING_TLS_ST_CLOSED;
    if (st == ST_ERR_CLOSED_NO_NOTIFY) return WING_TLS_ST_UNEXPECTED_EOF;
    if (st == ST_ERR_XCERT_CHAIN_INVALID || st == ST_ERR_UNKNOWN_ROOT_CERT || st == ST_ERR_NO_ROOT_CERT ||
        st == ST_ERR_CERT_EXPIRED || st == ST_ERR_CERT_NOT_YET_VALID || st == ST_ERR_HOSTNAME_MISMATCH) {
        return WING_TLS_ST_VERIFY_ERR;
    }
    return is_hs ? WING_TLS_ST_HS_ERR : WING_TLS_ST_ERR;
}

static void st_cleanup_ep(wing_tls_ep_t *ep) {
    if (ep->st_ctx != NULL) {
        (void)g_st.SSLClose(ep->st_ctx);
        g_st.CFRelease(ep->st_ctx);
        ep->st_ctx = NULL;
    }
    tls_buf_free(&ep->st_in);
    tls_buf_free(&ep->st_out);
}

static int st_open_ep(wing_tls_ep_t *ep) {
    if (!secure_transport_probe()) return WING_TLS_ST_UNAVAILABLE;
    /* SecureTransport supports up to TLS 1.2 only: require explicit TlsMinVersion.Tls12 opt-in. */
    if (ep->is_server || ep->min_version != WING_TLS_MIN_TLS12) return WING_TLS_ST_UNAVAILABLE;
    if (!ep->insecure_skip_verify && !ep->use_system_roots) return WING_TLS_ST_VERIFY_ERR;
    if (!ep->insecure_skip_verify && (ep->sni[0] == '\0' || ep->server_is_ip_literal)) return WING_TLS_ST_VERIFY_ERR;
    ep->st_ctx = g_st.SSLCreateContext(NULL, ST_SSL_CLIENT_SIDE, ST_SSL_STREAM_TYPE);
    if (ep->st_ctx == NULL) return WING_TLS_ST_ERR;
    if (g_st.SSLSetIOFuncs(ep->st_ctx, st_io_read, st_io_write) != ST_ERR_SUCCESS ||
        g_st.SSLSetConnection(ep->st_ctx, (const void *)ep) != ST_ERR_SUCCESS ||
        g_st.SSLSetProtocolVersionMin(ep->st_ctx, ST_TLS_PROTOCOL_12) != ST_ERR_SUCCESS) {
        st_cleanup_ep(ep);
        return WING_TLS_ST_ERR;
    }
    if (ep->sni[0] != '\0' && !ep->server_is_ip_literal) {
        if (g_st.SSLSetPeerDomainName(ep->st_ctx, ep->sni, strlen(ep->sni)) != ST_ERR_SUCCESS) {
            st_cleanup_ep(ep);
            return WING_TLS_ST_ERR;
        }
    }
    if (ep->alpn_wire_len > 0 && g_st.SSLSetALPNProtocols != NULL && g_st.CFArrayCreate != NULL &&
        g_st.CFStringCreateWithCString != NULL) {
        const void *cf_strs[16] = {NULL};
        long n_strs = 0;
        size_t pos = 0;
        while (pos < ep->alpn_wire_len && n_strs < 16) {
            uint8_t plen = ep->alpn_wire[pos++];
            if (plen == 0 || plen > ep->alpn_wire_len - pos || plen >= 64) {
                n_strs = -1;
                break;
            }
            char proto[65];
            memcpy(proto, ep->alpn_wire + pos, plen);
            proto[plen] = '\0';
            pos += plen;
            const void *cs = g_st.CFStringCreateWithCString(NULL, proto, 0x08000100u /* kCFStringEncodingUTF8 */);
            if (cs == NULL) {
                n_strs = -1;
                break;
            }
            cf_strs[n_strs++] = cs;
        }
        const void *arr = (n_strs > 0) ? g_st.CFArrayCreate(NULL, cf_strs, n_strs, NULL) : NULL;
        st_osstatus_t alpn_st = (arr != NULL) ? g_st.SSLSetALPNProtocols(ep->st_ctx, arr) : -1;
        if (arr != NULL) g_st.CFRelease(arr);
        for (long i = 0; i < 16; i++) {
            if (cf_strs[i] != NULL) g_st.CFRelease(cf_strs[i]);
        }
        if (alpn_st != ST_ERR_SUCCESS) {
            st_cleanup_ep(ep);
            return WING_TLS_ST_ERR;
        }
    }
    if (ep->insecure_skip_verify) {
        (void)g_st.SSLSetSessionOption(ep->st_ctx, ST_OPT_BREAK_ON_SERVER_AUTH, 1);
    }
    return WING_TLS_ST_OK;
}

static int32_t st_step_hs(wing_tls_ep_t *ep) {
    if (ep->established) return WING_TLS_ST_OK;
    for (int i = 0; i < 4; i++) {
        ep->st_write_blocked = 0;
        st_osstatus_t st = g_st.SSLHandshake(ep->st_ctx);
        if (st == ST_ERR_PEER_AUTH_COMPLETED && ep->insecure_skip_verify) continue;
        if (st == ST_ERR_SUCCESS) {
            if (!ep->insecure_skip_verify && (ep->sni[0] == '\0' || ep->server_is_ip_literal)) {
                return WING_TLS_ST_VERIFY_ERR;
            }
            ep->established = 1;
            if (g_st.SSLCopyALPNProtocols != NULL && g_st.CFArrayGetCount != NULL &&
                g_st.CFArrayGetValueAtIndex != NULL && g_st.CFStringGetCString != NULL) {
                const void *arr = NULL;
                if (g_st.SSLCopyALPNProtocols(ep->st_ctx, &arr) == ST_ERR_SUCCESS && arr != NULL) {
                    if (g_st.CFArrayGetCount(arr) > 0) {
                        const void *first = g_st.CFArrayGetValueAtIndex(arr, 0);
                        char buf[65];
                        if (first != NULL && g_st.CFStringGetCString(first, buf, sizeof(buf), 0x08000100u)) {
                            size_t slen = strlen(buf);
                            if (slen > 0 && slen <= 64) {
                                memcpy(ep->selected_alpn, buf, slen);
                                ep->selected_alpn_len = slen;
                            }
                        }
                    }
                    g_st.CFRelease(arr);
                }
            }
            return WING_TLS_ST_OK;
        }
        return st_map_err(ep, st, 1);
    }
    return WING_TLS_ST_WANT_READ;
}

static int64_t st_write_app(wing_tls_ep_t *ep, wing_tls_ro plain, int32_t *out_st) {
    size_t processed = 0;
    ep->st_write_blocked = 0;
    st_osstatus_t st = g_st.SSLWrite(ep->st_ctx, plain.data, (size_t)plain.len, &processed);
    if (processed > 0) {
        *out_st = WING_TLS_ST_OK;
        return (int64_t)processed;
    }
    if (st == ST_ERR_CLOSED_GRACEFUL || st == ST_ERR_CLOSED_NO_NOTIFY) ep->closed = 1;
    *out_st = st_map_err(ep, st, 0);
    return 0;
}

static int64_t st_read_app(wing_tls_ep_t *ep, wing_tls_rw dst, int32_t *out_st) {
    size_t processed = 0;
    ep->st_write_blocked = 0;
    st_osstatus_t st = g_st.SSLRead(ep->st_ctx, dst.data, (size_t)dst.len, &processed);
    if (processed > 0) {
        *out_st = WING_TLS_ST_OK;
        return (int64_t)processed;
    }
    if (st == ST_ERR_CLOSED_GRACEFUL || st == ST_ERR_CLOSED_NO_NOTIFY) ep->closed = 1;
    *out_st = st_map_err(ep, st, 0);
    return 0;
}
#endif

/* ---- Public Exported C ABI for tls/backend.goose ----------------------- */

int32_t wing_tls_backend_available(int32_t kind) {
    if (kind == WING_TLS_KIND_PURE || kind == WING_TLS_KIND_AUTO) return 1;
    if (kind == WING_TLS_KIND_SYSTEM_ONLY) return ossl_probe() || schannel_probe();
    if (kind == WING_TLS_KIND_OPENSSL) return ossl_probe();
    if (kind == WING_TLS_KIND_SCHANNEL) return schannel_probe();
    if (kind == WING_TLS_KIND_SECURE_TRANSPORT) return secure_transport_probe();
    return 0;
}

static void wing_tls_ep_destroy(wing_tls_ep_t *ep) {
    if (ep == NULL) return;
    if (ep->kind == WING_TLS_KIND_OPENSSL) {
        ossl_cleanup_ep(ep);
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        if (ep->has_ctxt) g_sch.DeleteSecurityContext(&ep->ctxt);
        if (ep->has_cred) g_sch.FreeCredentialsHandle(&ep->cred);
        tls_buf_free(&ep->sch_in);
        tls_buf_free(&ep->sch_out);
        tls_buf_free(&ep->sch_app);
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        st_cleanup_ep(ep);
    }
#endif
#if !defined(_WIN32) && !defined(__wasm__)
    if (ep->io_lock_init) {
        pthread_mutex_destroy(&ep->io_lock);
        ep->io_lock_init = 0;
    }
#endif
    wing_tls_zeroize(ep, sizeof(*ep));
    free(ep);
}

int64_t wing_tls_backend_open(int32_t kind, int32_t is_server, int32_t insecure_skip_verify, int32_t min_version,
                              wing_tls_ro server_name, wing_tls_ro alpn_wire, wing_tls_ro ca_file,
                              wing_tls_ro cert_pem_file, wing_tls_ro key_pem_file, int32_t *out_status,
                              int32_t *out_active_kind) {
    int resolved = kind;
    int has_pem_files = (ca_file.len > 0) || (cert_pem_file.len > 0) || (key_pem_file.len > 0);
    if (kind == WING_TLS_KIND_AUTO || kind == WING_TLS_KIND_SYSTEM_ONLY) {
        if (ossl_probe())
            resolved = WING_TLS_KIND_OPENSSL;
        else if (!is_server && !has_pem_files && schannel_probe())
            resolved = WING_TLS_KIND_SCHANNEL;
        else {
            *out_status = WING_TLS_ST_UNAVAILABLE;
            *out_active_kind = WING_TLS_KIND_PURE;
            return -1;
        }
    }

    wing_tls_ep_t *ep = (wing_tls_ep_t *)calloc(1, sizeof(wing_tls_ep_t));
    if (ep == NULL) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
#ifdef _WIN32
    InitializeSRWLock(&ep->io_lock);
#elif !defined(__wasm__)
    if (pthread_mutex_init(&ep->io_lock, NULL) != 0) {
        free(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    ep->io_lock_init = 1;
#endif
    ep->in_use = 1;
    ep->closing = 0;
    ep->refcount = 0;
    ep->kind = resolved;
    ep->is_server = is_server ? 1 : 0;
    ep->insecure_skip_verify = (insecure_skip_verify & WING_TLS_FLAG_INSECURE_SKIP_VERIFY) != 0 ? 1 : 0;
    ep->use_system_roots = (insecure_skip_verify & WING_TLS_FLAG_NO_SYSTEM_ROOTS) == 0 ? 1 : 0;
    ep->no_session_tickets = (insecure_skip_verify & WING_TLS_FLAG_NO_SESSION_TICKETS) != 0 ? 1 : 0;
    ep->require_alpn_match = (insecure_skip_verify & WING_TLS_FLAG_REQUIRE_ALPN_MATCH) != 0 ? 1 : 0;
    ep->require_client_cert = (insecure_skip_verify & WING_TLS_FLAG_REQUIRE_CLIENT_CERT) != 0 ? 1 : 0;
    ep->optional_client_cert =
        (!ep->require_client_cert && (insecure_skip_verify & WING_TLS_FLAG_OPTIONAL_CLIENT_CERT) != 0) ? 1 : 0;
    ep->server_is_ip_literal = (insecure_skip_verify & WING_TLS_FLAG_SERVER_IS_IP_LITERAL) != 0 ? 1 : 0;
    ep->enable_pq_hybrid = (insecure_skip_verify & WING_TLS_FLAG_ENABLE_PQ_HYBRID) != 0 ? 1 : 0;
    ep->min_version = (min_version == WING_TLS_MIN_TLS12) ? WING_TLS_MIN_TLS12 : WING_TLS_MIN_TLS13;
    if (!copy_cstr_ro(ep->sni, sizeof(ep->sni), server_name)) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_VERIFY_ERR;
        return -1;
    }
    if (alpn_wire.len < 0 || alpn_wire.len > 64 || (alpn_wire.len > 0 && alpn_wire.data == NULL)) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    if (alpn_wire.len > 0) {
        size_t n = (size_t)alpn_wire.len;
        memcpy(ep->alpn_wire, alpn_wire.data, n);
        ep->alpn_wire_len = n;
    }

    int st = WING_TLS_ST_UNAVAILABLE;
    if (resolved == WING_TLS_KIND_OPENSSL) st = ossl_open_ep(ep, ca_file, cert_pem_file, key_pem_file);
#ifdef _WIN32
    else if (resolved == WING_TLS_KIND_SCHANNEL)
        st = has_pem_files ? WING_TLS_ST_UNAVAILABLE : schannel_open_ep(ep);
#endif
#ifdef __APPLE__
    else if (resolved == WING_TLS_KIND_SECURE_TRANSPORT)
        st = has_pem_files ? WING_TLS_ST_UNAVAILABLE : st_open_ep(ep);
#endif
    if (st != WING_TLS_ST_OK) {
        wing_tls_ep_destroy(ep);
        *out_status = st;
        return -1;
    }

    int64_t handle = register_ep_handle(ep);
    if (handle <= 0) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    *out_status = WING_TLS_ST_OK;
    *out_active_kind = resolved;
    return handle;
}

void wing_tls_backend_close(int64_t handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ep_handle(handle, &slot, &gen)) return;
    eps_ensure_init();
    size_t chunk = slot / WING_TLS_EPS_CHUNK_SIZE;
    size_t local = slot % WING_TLS_EPS_CHUNK_SIZE;
    wing_tls_ep_t *ep = NULL;
    int should_destroy = 0;
    eps_chunk_lock(chunk);
    wing_tls_ep_t *cand = (g_eps_chunks[chunk].slots != NULL) ? g_eps_chunks[chunk].slots[local] : NULL;
    if (cand != NULL && cand->generation == gen) {
        g_eps_chunks[chunk].slots[local] = NULL;
        cand->closing = 1;
        ep = cand;
        if (ep->refcount == 0) should_destroy = 1;
    }
    eps_chunk_unlock(chunk);
    if (should_destroy) wing_tls_ep_destroy(ep);
}

int64_t wing_tls_backend_feed_wire(int64_t handle, wing_tls_ro ct, int32_t *out_status) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return 0;
    }
    int64_t res = 0;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (ct.data == NULL || ct.len <= 0) {
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        int n = g_ossl.BIO_write(ep->ossl_rbio, ct.data, clamp_i32(ct.len));
        st = (n >= 0) ? WING_TLS_ST_OK : WING_TLS_ST_ERR;
        res = n > 0 ? (int64_t)n : 0;
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        if (!tls_buf_append(&ep->sch_in, ct.data, (size_t)ct.len)) {
            st = WING_TLS_ST_ERR;
        } else {
            st = WING_TLS_ST_OK;
            res = ct.len;
        }
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        if (!tls_buf_append(&ep->st_in, ct.data, (size_t)ct.len)) {
            st = WING_TLS_ST_ERR;
        } else {
            st = WING_TLS_ST_OK;
            res = ct.len;
        }
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    *out_status = st;
    return res;
}

int64_t wing_tls_backend_drain_wire(int64_t handle, wing_tls_rw dst, int32_t *out_status) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return 0;
    }
    int64_t res = 0;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (dst.data == NULL || dst.len <= 0) {
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        long pend = g_ossl.BIO_ctrl(ep->ossl_wbio, OSSL_BIO_CTRL_PENDING, 0, NULL);
        st = WING_TLS_ST_OK;
        if (pend > 0) {
            int n = g_ossl.BIO_read(ep->ossl_wbio, dst.data, clamp_i32(dst.len));
            res = n > 0 ? (int64_t)n : 0;
        }
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        st = WING_TLS_ST_OK;
        if (ep->sch_out.len > 0) {
            size_t take = ep->sch_out.len < (size_t)dst.len ? ep->sch_out.len : (size_t)dst.len;
            memcpy(dst.data, ep->sch_out.data, take);
            tls_buf_consume(&ep->sch_out, take);
            res = (int64_t)take;
        }
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        st = WING_TLS_ST_OK;
        if (ep->st_out.len > 0) {
            size_t take = ep->st_out.len < (size_t)dst.len ? ep->st_out.len : (size_t)dst.len;
            memcpy(dst.data, ep->st_out.data, take);
            tls_buf_consume(&ep->st_out, take);
            res = (int64_t)take;
        }
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    *out_status = st;
    return res;
}

int32_t wing_tls_backend_step_handshake(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (ep->established
#ifdef _WIN32
               && !(ep->kind == WING_TLS_KIND_SCHANNEL && ep->renegotiating)
#endif
    ) {
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        int r = g_ossl.SSL_do_handshake(ep->ossl_ssl);
        if (r == 1) {
            ep->established = 1;
            if (g_ossl.SSL_session_reused != NULL) {
                ep->session_reused = g_ossl.SSL_session_reused(ep->ossl_ssl) != 0 ? 1 : 0;
            }
            if (ep->is_server && ep->sni[0] == '\0' && g_ossl.SSL_get_servername != NULL) {
                const char *sn = g_ossl.SSL_get_servername(ep->ossl_ssl, OSSL_TLSEXT_NAMETYPE_HOST_NAME);
                if (sn != NULL && sn[0] != '\0') {
                    (void)wing_norm_domain((const uint8_t *)sn, strlen(sn), ep->sni, sizeof(ep->sni));
                }
            }
            const unsigned char *alpn = NULL;
            unsigned int alen = 0;
            g_ossl.SSL_get0_alpn_selected(ep->ossl_ssl, &alpn, &alen);
            if (alpn != NULL && alen > 0) {
                size_t n = alen < 64 ? (size_t)alen : 64;
                memcpy(ep->selected_alpn, alpn, n);
                ep->selected_alpn_len = n;
            }
            st = WING_TLS_ST_OK;
        } else {
            st = ossl_map_err(ep, r, 1);
        }
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        st = schannel_step_hs(ep);
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        st = st_step_hs(ep);
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    return st;
}

int32_t wing_tls_backend_key_update(int64_t handle, int32_t request_update) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (!ep->established) {
        st = WING_TLS_ST_HS_ERR;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL && g_ossl.SSL_key_update != NULL && g_ossl.SSL_do_handshake != NULL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        if (g_ossl.SSL_key_update(ep->ossl_ssl, request_update ? 1 : 0) != 1) {
            st = WING_TLS_ST_ERR;
        } else {
            int r = g_ossl.SSL_do_handshake(ep->ossl_ssl);
            st = (r == 1) ? WING_TLS_ST_OK : ossl_map_err(ep, r, 0);
        }
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return st;
}

int64_t wing_tls_backend_write_app(int64_t handle, wing_tls_ro plain, int32_t *out_status) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return 0;
    }
    int64_t res = 0;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (!ep->established) {
        st = WING_TLS_ST_HS_ERR;
    } else if (plain.data == NULL || plain.len <= 0) {
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        if (ep->ossl_wbio != NULL && g_ossl.BIO_ctrl != NULL &&
            g_ossl.BIO_ctrl(ep->ossl_wbio, OSSL_BIO_CTRL_PENDING, 0, NULL) >= WING_OSSL_MAX_WBIO_PENDING) {
            st = WING_TLS_ST_WANT_WRITE;
        } else {
            if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
            int n = g_ossl.SSL_write(ep->ossl_ssl, plain.data, clamp_i32(plain.len));
            if (n > 0) {
                st = WING_TLS_ST_OK;
                res = (int64_t)n;
            } else {
                st = ossl_map_err(ep, n, 0);
            }
        }
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        res = schannel_write_app(ep, plain, &st);
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        res = st_write_app(ep, plain, &st);
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    *out_status = st;
    return res;
}

int64_t wing_tls_backend_read_app(int64_t handle, wing_tls_rw dst, int32_t *out_status) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return 0;
    }
    int64_t res = 0;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (!ep->established) {
        st = WING_TLS_ST_HS_ERR;
    } else if (dst.data == NULL || dst.len <= 0) {
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        int n = g_ossl.SSL_read(ep->ossl_ssl, dst.data, clamp_i32(dst.len));
        if (n > 0) {
            st = WING_TLS_ST_OK;
            res = (int64_t)n;
        } else {
            st = ossl_map_err(ep, n, 0);
        }
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        res = schannel_read_app(ep, dst, &st);
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        res = st_read_app(ep, dst, &st);
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    *out_status = st;
    return res;
}

int64_t wing_tls_backend_selected_alpn(int64_t handle, wing_tls_rw dst) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int64_t res = 0;
    ep_io_lock(ep);
    if (dst.data != NULL && dst.len > 0 && ep->selected_alpn_len > 0) {
        size_t n = ep->selected_alpn_len < (size_t)dst.len ? ep->selected_alpn_len : (size_t)dst.len;
        memcpy(dst.data, ep->selected_alpn, n);
        res = (int64_t)n;
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

static int32_t ossl_group_name_to_iana(const char *name) {
    if (name == NULL || name[0] == '\0') return 0;
    if (strcmp(name, "X25519MLKEM768") == 0) return 0x11EC;
    if (strcmp(name, "X25519") == 0) return 0x001D;
    if (strcmp(name, "P-256") == 0 || strcmp(name, "secp256r1") == 0 || strcmp(name, "prime256v1") == 0) {
        return 0x0017;
    }
    if (strcmp(name, "P-384") == 0 || strcmp(name, "secp384r1") == 0) return 0x0018;
    if (strcmp(name, "SecP256r1MLKEM768") == 0) return 0x11EB;
    if (strcmp(name, "SecP384r1MLKEM1024") == 0) return 0x11ED;
    if (strcmp(name, "X25519Kyber768Draft00") == 0) return 0x6399;
    return 0;
}

int32_t wing_tls_backend_selected_group(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int32_t res = 0;
    ep_io_lock(ep);
    if (ep->established && ep->kind == WING_TLS_KIND_OPENSSL && ep->ossl_ssl != NULL) {
        const char *gname = NULL;
        if (g_ossl.SSL_get0_group_name != NULL) {
            gname = g_ossl.SSL_get0_group_name(ep->ossl_ssl);
        }
        if (gname == NULL && g_ossl.SSL_ctrl != NULL && g_ossl.OBJ_nid2sn != NULL) {
            int nid = (int)g_ossl.SSL_ctrl(ep->ossl_ssl, OSSL_CTRL_GET_NEGOTIATED_GROUP, 0, NULL);
            if (nid > 0) gname = g_ossl.OBJ_nid2sn(nid);
        }
        res = ossl_group_name_to_iana(gname);
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int32_t wing_tls_backend_is_established(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    ep_io_lock(ep);
    int32_t res = (!ep->closed && ep->established) ? 1 : 0;
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int64_t wing_tls_backend_pending_wire(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int64_t res = 0;
    ep_io_lock(ep);
    if (ep->kind == WING_TLS_KIND_OPENSSL) {
        long pend = g_ossl.BIO_ctrl(ep->ossl_wbio, OSSL_BIO_CTRL_PENDING, 0, NULL);
        res = pend > 0 ? (int64_t)pend : 0;
    }
#ifdef _WIN32
    else if (ep->kind == WING_TLS_KIND_SCHANNEL) {
        res = (int64_t)ep->sch_out.len;
    }
#endif
#ifdef __APPLE__
    else if (ep->kind == WING_TLS_KIND_SECURE_TRANSPORT) {
        res = (int64_t)ep->st_out.len;
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int32_t wing_tls_backend_shutdown(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_OK;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (ep->established && ep->kind == WING_TLS_KIND_OPENSSL && g_ossl.SSL_shutdown != NULL) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        int r = g_ossl.SSL_shutdown(ep->ossl_ssl);
        if (r < 0) st = ossl_map_err(ep, r, 0);
    }
#ifdef _WIN32
    else if (ep->established && ep->kind == WING_TLS_KIND_SCHANNEL) {
        st = schannel_shutdown(ep);
    }
#endif
#ifdef __APPLE__
    else if (ep->established && ep->kind == WING_TLS_KIND_SECURE_TRANSPORT && ep->st_ctx != NULL &&
             g_st.SSLClose != NULL) {
        ep->st_write_blocked = 0;
        st_osstatus_t sst = g_st.SSLClose(ep->st_ctx);
        if (sst != ST_ERR_SUCCESS && sst != ST_ERR_CLOSED_GRACEFUL) {
            st = st_map_err(ep, sst, 0);
        }
    }
#endif
    ep_io_unlock(ep);
    release_ep(ep);
    return st;
}

static void srv_edit_lock(wing_ossl_srv_ctx_t *c);
static void srv_edit_unlock(wing_ossl_srv_ctx_t *c);
static void cli_edit_lock(wing_ossl_cli_ctx_t *c);
static void cli_edit_unlock(wing_ossl_cli_ctx_t *c);

int32_t wing_tls_backend_set_keylog(int64_t handle, wing_tls_ro path) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_OK;
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (path.data == NULL || path.len <= 0) {
        free_zero_cstr(&ep->keylog_file);
        int is_shared = (ep->shared_srv_ctx != NULL || ep->shared_cli_ctx != NULL);
        if (!is_shared && ep->kind == WING_TLS_KIND_OPENSSL && ep->ossl_ctx != NULL &&
            g_ossl.SSL_CTX_set_keylog_callback != NULL) {
            g_ossl.SSL_CTX_set_keylog_callback(ep->ossl_ctx, NULL);
        }
        st = WING_TLS_ST_OK;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL) {
        if (ep->ossl_ctx == NULL || ep->ossl_ssl == NULL || g_ossl.SSL_CTX_set_keylog_callback == NULL ||
            g_ossl.SSL_set_ex_data == NULL || g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) {
            st = WING_TLS_ST_UNAVAILABLE;
        } else {
            char *dup = dup_cstr_ro(path, 4095);
            if (dup == NULL) {
                st = WING_TLS_ST_ERR;
            } else {
                free_zero_cstr(&ep->keylog_file);
                ep->keylog_file = dup;
                (void)g_ossl.SSL_set_ex_data(ep->ossl_ssl, g_ossl.ssl_ex_idx, ep);
                if (ep->shared_srv_ctx != NULL) {
                    srv_edit_lock(ep->shared_srv_ctx);
                    g_ossl.SSL_CTX_set_keylog_callback(ep->ossl_ctx, ossl_keylog_cb);
                    srv_edit_unlock(ep->shared_srv_ctx);
                } else if (ep->shared_cli_ctx != NULL) {
                    cli_edit_lock(ep->shared_cli_ctx);
                    ep->shared_cli_ctx->keylog_cb_active = 1;
                    g_ossl.SSL_CTX_set_keylog_callback(ep->ossl_ctx, ossl_keylog_cb);
                    if (ep->shared_cli_ctx->ssl_ctx != NULL && ep->shared_cli_ctx->ssl_ctx != ep->ossl_ctx) {
                        g_ossl.SSL_CTX_set_keylog_callback(ep->shared_cli_ctx->ssl_ctx, ossl_keylog_cb);
                    }
                    cli_edit_unlock(ep->shared_cli_ctx);
                } else {
                    g_ossl.SSL_CTX_set_keylog_callback(ep->ossl_ctx, ossl_keylog_cb);
                }
                st = WING_TLS_ST_OK;
            }
        }
    } else {
        st = WING_TLS_ST_UNAVAILABLE;
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return st;
}

/* ---- OS System Root CA Lookup (Windows Crypt32 dynamic loader) --------- */

#ifdef _WIN32
typedef HCERTSTORE(WINAPI *pfn_CertOpenSystemStoreA)(HCRYPTPROV_LEGACY, LPCSTR);
typedef PCCERT_CONTEXT(WINAPI *pfn_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
typedef BOOL(WINAPI *pfn_CertCloseStore)(HCERTSTORE, DWORD);
typedef PCCERT_CONTEXT(WINAPI *pfn_CertFindCertificateInStore)(HCERTSTORE, DWORD, DWORD, DWORD, const void *,
                                                               PCCERT_CONTEXT);
typedef BOOL(WINAPI *pfn_CertFreeCertificateContext)(PCCERT_CONTEXT);
typedef BOOL(WINAPI *pfn_CertGetEnhancedKeyUsage)(PCCERT_CONTEXT, DWORD, PCERT_ENHKEY_USAGE, DWORD *);

typedef struct {
    int available;
    pfn_CertOpenSystemStoreA CertOpenSystemStoreA;
    pfn_CertEnumCertificatesInStore CertEnumCertificatesInStore;
    pfn_CertCloseStore CertCloseStore;
    pfn_CertFindCertificateInStore CertFindCertificateInStore;
    pfn_CertFreeCertificateContext CertFreeCertificateContext;
    pfn_CertGetEnhancedKeyUsage CertGetEnhancedKeyUsage;
} wing_crypt32_t;

static INIT_ONCE g_crypt32_once = INIT_ONCE_STATIC_INIT;
static wing_crypt32_t g_crypt32 = {0};

static BOOL CALLBACK crypt32_init_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    HMODULE h = (HMODULE)dyn_open_system32("crypt32.dll");
    if (h == NULL) return TRUE;
    if (!load_fn_sym(&g_crypt32.CertOpenSystemStoreA, GetProcAddress(h, "CertOpenSystemStoreA")) ||
        !load_fn_sym(&g_crypt32.CertEnumCertificatesInStore, GetProcAddress(h, "CertEnumCertificatesInStore")) ||
        !load_fn_sym(&g_crypt32.CertCloseStore, GetProcAddress(h, "CertCloseStore")) ||
        !load_fn_sym(&g_crypt32.CertFindCertificateInStore, GetProcAddress(h, "CertFindCertificateInStore")) ||
        !load_fn_sym(&g_crypt32.CertFreeCertificateContext, GetProcAddress(h, "CertFreeCertificateContext")) ||
        !load_fn_sym(&g_crypt32.CertGetEnhancedKeyUsage, GetProcAddress(h, "CertGetEnhancedKeyUsage"))) {
        FreeLibrary(h);
        return TRUE;
    }
    g_crypt32.available = 1;
    return TRUE;
}

static int crypt32_ensure_loaded(void) {
    InitOnceExecuteOnce(&g_crypt32_once, crypt32_init_once_cb, NULL, NULL);
    return g_crypt32.available;
}

static int crypt32_allows_server_auth(PCCERT_CONTEXT ctx) {
    DWORD cb = 0;
    SetLastError(0);
    if (!g_crypt32.CertGetEnhancedKeyUsage(ctx, 0, NULL, &cb)) {
        return GetLastError() == (DWORD)CRYPT_E_NOT_FOUND ? 1 : 0;
    }
    if (cb == 0) {
        return GetLastError() == (DWORD)CRYPT_E_NOT_FOUND ? 1 : 0;
    }
    uint8_t stack_buf[1024];
    uint8_t *buf = stack_buf;
    if (cb > sizeof(stack_buf)) {
        if (cb > 65536) return 0;
        buf = (uint8_t *)malloc(cb);
        if (buf == NULL) return 0;
    }
    int allowed = 0;
    SetLastError(0);
    if (g_crypt32.CertGetEnhancedKeyUsage(ctx, 0, (PCERT_ENHKEY_USAGE)buf, &cb)) {
        PCERT_ENHKEY_USAGE usage = (PCERT_ENHKEY_USAGE)buf;
        if (usage->cUsageIdentifier == 0) {
            allowed = (GetLastError() == (DWORD)CRYPT_E_NOT_FOUND) ? 1 : 0;
        } else {
            for (DWORD i = 0; i < usage->cUsageIdentifier; i++) {
                const char *oid = usage->rgpszUsageIdentifier[i];
                if (oid != NULL && (strcmp(oid, "1.3.6.1.5.5.7.3.1") == 0 || strcmp(oid, "2.5.29.37.0") == 0)) {
                    allowed = 1;
                    break;
                }
            }
        }
    }
    if (buf != stack_buf) free(buf);
    return allowed;
}

static int ossl_load_win_root_store(void *ssl_ctx) {
    if (ssl_ctx == NULL || g_ossl.SSL_CTX_get_cert_store == NULL || g_ossl.d2i_X509 == NULL ||
        g_ossl.X509_STORE_add_cert == NULL || g_ossl.X509_free == NULL || g_ossl.ERR_clear_error == NULL) {
        return 0;
    }
    if (!crypt32_ensure_loaded()) return 0;
    void *store = g_ossl.SSL_CTX_get_cert_store(ssl_ctx);
    if (store == NULL) return 0;
    HCERTSTORE hStore = g_crypt32.CertOpenSystemStoreA(0, "ROOT");
    if (hStore == NULL) return 0;
    HCERTSTORE hDisallowed = g_crypt32.CertOpenSystemStoreA(0, "Disallowed");
    if (hDisallowed == NULL) {
        g_crypt32.CertCloseStore(hStore, 0);
        return 0;
    }

    int loaded = 0;
    PCCERT_CONTEXT ctx = NULL;
    while ((ctx = g_crypt32.CertEnumCertificatesInStore(hStore, ctx)) != NULL) {
        if ((ctx->dwCertEncodingType & X509_ASN_ENCODING) == 0) continue;
        if (ctx->pbCertEncoded == NULL || ctx->cbCertEncoded == 0) continue;
        PCCERT_CONTEXT hit =
            g_crypt32.CertFindCertificateInStore(hDisallowed, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, ctx, NULL);
        if (hit != NULL) {
            g_crypt32.CertFreeCertificateContext(hit);
            continue;
        }
        if (!crypt32_allows_server_auth(ctx)) continue;
        const unsigned char *der = (const unsigned char *)ctx->pbCertEncoded;
        void *x509 = g_ossl.d2i_X509(NULL, &der, (long)ctx->cbCertEncoded);
        if (x509 != NULL) {
            if (g_ossl.X509_STORE_add_cert(store, x509) == 1) {
                loaded++;
            } else {
                g_ossl.ERR_clear_error();
            }
            g_ossl.X509_free(x509);
        } else {
            g_ossl.ERR_clear_error();
        }
    }
    g_crypt32.CertCloseStore(hDisallowed, 0);
    g_crypt32.CertCloseStore(hStore, 0);
    return loaded;
}
#endif

#if defined(__APPLE__)
static int der_read_tlv(const uint8_t *buf, size_t len, size_t *pos, uint8_t expected_tag, size_t *out_tlv_start,
                        size_t *out_val_start, size_t *out_val_end) {
    size_t p = *pos;
    if (p + 2 > len) return 0;
    uint8_t tag = buf[p];
    if (expected_tag != 0 && tag != expected_tag) return 0;
    size_t tlv_start = p;
    p++;
    uint8_t l0 = buf[p++];
    size_t vlen = 0;
    if ((l0 & 0x80u) == 0) {
        vlen = l0;
    } else {
        size_t n = l0 & 0x7Fu;
        if (n == 0 || n > 4 || p + n > len) return 0;
        for (size_t i = 0; i < n; i++)
            vlen = (vlen << 8) | buf[p++];
    }
    if (vlen > len - p) return 0;
    *out_tlv_start = tlv_start;
    *out_val_start = p;
    *out_val_end = p + vlen;
    *pos = p + vlen;
    return 1;
}

static int der_extract_cert_subject_tlv(const uint8_t *der, size_t der_len, const uint8_t **out_subj,
                                        size_t *out_subj_len) {
    size_t pos = 0, ts = 0, vs = 0, ve = 0;
    if (!der_read_tlv(der, der_len, &pos, 0x30u, &ts, &vs, &ve)) return 0;
    pos = vs;
    if (!der_read_tlv(der, ve, &pos, 0x30u, &ts, &vs, &ve)) return 0;
    pos = vs;
    if (pos < ve && der[pos] == 0xA0u) {
        size_t ver_ts = 0, ver_vs = 0, ver_ve = 0;
        if (!der_read_tlv(der, ve, &pos, 0xA0u, &ver_ts, &ver_vs, &ver_ve)) return 0;
    }
    for (int step = 0; step < 4; step++) {
        size_t dummy_ts = 0, dummy_vs = 0, dummy_end = 0;
        if (!der_read_tlv(der, ve, &pos, 0, &dummy_ts, &dummy_vs, &dummy_end)) return 0;
    }
    size_t s_ts = 0, s_vs = 0, s_ve = 0;
    if (!der_read_tlv(der, ve, &pos, 0x30u, &s_ts, &s_vs, &s_ve)) return 0;
    *out_subj = der + s_ts;
    *out_subj_len = s_ve - s_ts;
    return 1;
}

typedef int32_t (*sec_copy_anchors_fn)(const void **);
typedef const void *(*sec_cert_copy_data_fn)(const void *);
typedef long (*cf_array_get_count_fn)(const void *);
typedef const void *(*cf_array_get_val_fn)(const void *, long);
typedef const uint8_t *(*cf_data_get_ptr_fn)(const void *);
typedef long (*cf_data_get_len_fn)(const void *);
typedef void (*cf_release_fn)(const void *);

typedef struct {
    int probed;
    int available;
    sec_copy_anchors_fn SecTrustCopyAnchorCertificates;
    sec_cert_copy_data_fn SecCertificateCopyData;
    cf_array_get_count_fn CFArrayGetCount;
    cf_array_get_val_fn CFArrayGetValueAtIndex;
    cf_data_get_ptr_fn CFDataGetBytePtr;
    cf_data_get_len_fn CFDataGetLength;
    cf_release_fn CFRelease;
} wing_mac_roots_api_t;

static wing_mac_roots_api_t g_mac_roots;
static pthread_once_t g_mac_roots_once = PTHREAD_ONCE_INIT;

static void mac_roots_probe_impl(void) {
    g_mac_roots.probed = 1;
    static const char *const sec_names[] = {"/System/Library/Frameworks/Security.framework/Security",
                                            "/System/Library/Frameworks/Security.framework/Versions/A/Security", NULL};
    static const char *const cf_names[] = {"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", NULL};
    void *slib = dyn_open_any(sec_names);
    if (slib == NULL) return;
    void *cflib = dyn_open_any(cf_names);
    if (cflib == NULL) cflib = slib;
    int ok = 1;
    ok &= load_fn_sym(&g_mac_roots.SecTrustCopyAnchorCertificates, dyn_sym(slib, "SecTrustCopyAnchorCertificates"));
    ok &= load_fn_sym(&g_mac_roots.SecCertificateCopyData, dyn_sym(slib, "SecCertificateCopyData"));
    ok &= load_fn_sym(&g_mac_roots.CFArrayGetCount, dyn_sym(cflib, "CFArrayGetCount"));
    ok &= load_fn_sym(&g_mac_roots.CFArrayGetValueAtIndex, dyn_sym(cflib, "CFArrayGetValueAtIndex"));
    ok &= load_fn_sym(&g_mac_roots.CFDataGetBytePtr, dyn_sym(cflib, "CFDataGetBytePtr"));
    ok &= load_fn_sym(&g_mac_roots.CFDataGetLength, dyn_sym(cflib, "CFDataGetLength"));
    ok &= load_fn_sym(&g_mac_roots.CFRelease, dyn_sym(cflib, "CFRelease"));
    g_mac_roots.available = ok;
}
#endif

/* Looks up trusted root CA certificates in the OS root store whose DER Subject
 * Name TLV equals `subject_der_tlv`, excluding certificates in Windows
 * `"Disallowed"` or restricted away from TLS ServerAuth EKU. Packs matches as
 * `[u32_be len][der]` into `out_buf` and stores bytes written in `*out_written`.
 * Returns matched count (>= 0) on native OS stores, or -1 on Unix where
 * Goose scans standard system PEM bundle paths instead. */
int32_t wing_tls_system_roots_by_subject(wing_tls_ro subject_der_tlv, wing_tls_rw out_buf, int32_t *out_written) {
    if (out_written != NULL) *out_written = 0;
    if (subject_der_tlv.data == NULL || subject_der_tlv.len <= 0 || out_buf.data == NULL || out_buf.len < 8) {
        return 0;
    }
#ifdef _WIN32
    if (!crypt32_ensure_loaded()) return -1;
    HCERTSTORE hStore = g_crypt32.CertOpenSystemStoreA(0, "ROOT");
    if (hStore == NULL) return -1;
    HCERTSTORE hDisallowed = g_crypt32.CertOpenSystemStoreA(0, "Disallowed");
    if (hDisallowed == NULL) {
        g_crypt32.CertCloseStore(hStore, 0);
        return -1;
    }

    int32_t count = 0;
    size_t pos = 0;
    size_t cap = (size_t)out_buf.len;
    size_t target_len = (size_t)subject_der_tlv.len;
    PCCERT_CONTEXT ctx = NULL;
    while ((ctx = g_crypt32.CertEnumCertificatesInStore(hStore, ctx)) != NULL) {
        if (count >= 8) continue;
        if ((ctx->dwCertEncodingType & X509_ASN_ENCODING) == 0 || ctx->pCertInfo == NULL) continue;
        if (ctx->pCertInfo->Subject.pbData == NULL || ctx->pbCertEncoded == NULL) continue;
        if ((size_t)ctx->pCertInfo->Subject.cbData != target_len) continue;
        if (memcmp(ctx->pCertInfo->Subject.pbData, subject_der_tlv.data, target_len) != 0) continue;
        PCCERT_CONTEXT hit =
            g_crypt32.CertFindCertificateInStore(hDisallowed, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, ctx, NULL);
        if (hit != NULL) {
            g_crypt32.CertFreeCertificateContext(hit);
            continue;
        }
        if (!crypt32_allows_server_auth(ctx)) continue;
        size_t der_len = (size_t)ctx->cbCertEncoded;
        if (der_len == 0 || der_len > 16384 || pos + 4 + der_len > cap) continue;
        out_buf.data[pos + 0] = (uint8_t)((der_len >> 24) & 0xFF);
        out_buf.data[pos + 1] = (uint8_t)((der_len >> 16) & 0xFF);
        out_buf.data[pos + 2] = (uint8_t)((der_len >> 8) & 0xFF);
        out_buf.data[pos + 3] = (uint8_t)(der_len & 0xFF);
        memcpy(out_buf.data + pos + 4, ctx->pbCertEncoded, der_len);
        pos += 4 + der_len;
        count++;
    }
    g_crypt32.CertCloseStore(hDisallowed, 0);
    g_crypt32.CertCloseStore(hStore, 0);
    if (out_written != NULL) *out_written = (int32_t)pos;
    return count;
#elif defined(__APPLE__)
    pthread_once(&g_mac_roots_once, mac_roots_probe_impl);
    if (!g_mac_roots.available) return -1;
    const void *anchors = NULL;
    if (g_mac_roots.SecTrustCopyAnchorCertificates(&anchors) != 0 || anchors == NULL) return -1;

    int32_t count = 0;
    size_t pos = 0;
    size_t cap = (size_t)out_buf.len;
    size_t target_len = (size_t)subject_der_tlv.len;
    long n = g_mac_roots.CFArrayGetCount(anchors);
    for (long i = 0; i < n && count < 8; i++) {
        const void *cert = g_mac_roots.CFArrayGetValueAtIndex(anchors, i);
        if (cert == NULL) continue;
        const void *cf_der = g_mac_roots.SecCertificateCopyData(cert);
        if (cf_der == NULL) continue;
        const uint8_t *der = g_mac_roots.CFDataGetBytePtr(cf_der);
        long der_l = g_mac_roots.CFDataGetLength(cf_der);
        const uint8_t *subj_tlv = NULL;
        size_t subj_len = 0;
        if (der != NULL && der_l > 0 && (size_t)der_l <= 16384 &&
            der_extract_cert_subject_tlv(der, (size_t)der_l, &subj_tlv, &subj_len) && subj_len == target_len &&
            memcmp(subj_tlv, subject_der_tlv.data, target_len) == 0) {
            size_t der_sz = (size_t)der_l;
            if (pos + 4 + der_sz <= cap) {
                out_buf.data[pos + 0] = (uint8_t)((der_sz >> 24) & 0xFF);
                out_buf.data[pos + 1] = (uint8_t)((der_sz >> 16) & 0xFF);
                out_buf.data[pos + 2] = (uint8_t)((der_sz >> 8) & 0xFF);
                out_buf.data[pos + 3] = (uint8_t)(der_sz & 0xFF);
                memcpy(out_buf.data + pos + 4, der, der_sz);
                pos += 4 + der_sz;
                count++;
            }
        }
        g_mac_roots.CFRelease(cf_der);
    }
    g_mac_roots.CFRelease(anchors);
    if (out_written != NULL) *out_written = (int32_t)pos;
    return count;
#else
    (void)subject_der_tlv;
    (void)out_buf;
    return -1;
#endif
}

#ifdef _WIN32
#ifndef SECPKG_ATTR_REMOTE_CERT_CONTEXT
#define SECPKG_ATTR_REMOTE_CERT_CONTEXT 0x53
#endif
#endif

int64_t wing_tls_backend_peer_cert_der(int64_t handle, wing_tls_rw dst) {
    if (dst.data == NULL || dst.len <= 0) return 0;
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int64_t res = 0;
    ep_io_lock(ep);
    if (!ep->closed && ep->established) {
        if (ep->kind == WING_TLS_KIND_OPENSSL && g_ossl.SSL_get1_peer_certificate != NULL && g_ossl.i2d_X509 != NULL &&
            g_ossl.X509_free != NULL) {
            void *cert = g_ossl.SSL_get1_peer_certificate(ep->ossl_ssl);
            if (cert != NULL) {
                int der_len = g_ossl.i2d_X509(cert, NULL);
                if (der_len > 0 && (int64_t)der_len <= dst.len) {
                    unsigned char *p = (unsigned char *)dst.data;
                    if (g_ossl.i2d_X509(cert, &p) == der_len) {
                        res = (int64_t)der_len;
                    }
                }
                g_ossl.X509_free(cert);
            }
        }
#ifdef _WIN32
        else if (ep->kind == WING_TLS_KIND_SCHANNEL && ep->has_ctxt && g_sch.QueryContextAttributesA != NULL &&
                 crypt32_ensure_loaded()) {
            PCCERT_CONTEXT peer_ctx = NULL;
            SECURITY_STATUS sec_st =
                g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer_ctx);
            if (sec_st == SEC_E_OK && peer_ctx != NULL) {
                if (peer_ctx->pbCertEncoded != NULL && peer_ctx->cbCertEncoded > 0 &&
                    (int64_t)peer_ctx->cbCertEncoded <= dst.len) {
                    memcpy(dst.data, peer_ctx->pbCertEncoded, (size_t)peer_ctx->cbCertEncoded);
                    res = (int64_t)peer_ctx->cbCertEncoded;
                }
                g_crypt32.CertFreeCertificateContext(peer_ctx);
            }
        }
#endif
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

static void wing_write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

int32_t wing_tls_backend_has_peer_cert(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int32_t has = 0;
    ep_io_lock(ep);
    if (!ep->closed && ep->established) {
        if (ep->kind == WING_TLS_KIND_OPENSSL && g_ossl.SSL_get1_peer_certificate != NULL && g_ossl.X509_free != NULL) {
            void *cert = g_ossl.SSL_get1_peer_certificate(ep->ossl_ssl);
            if (cert != NULL) {
                has = 1;
                g_ossl.X509_free(cert);
            }
        }
#ifdef _WIN32
        else if (ep->kind == WING_TLS_KIND_SCHANNEL && ep->has_ctxt && g_sch.QueryContextAttributesA != NULL &&
                 crypt32_ensure_loaded()) {
            PCCERT_CONTEXT peer_ctx = NULL;
            if (g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer_ctx) == SEC_E_OK &&
                peer_ctx != NULL) {
                has = (peer_ctx->pbCertEncoded != NULL && peer_ctx->cbCertEncoded > 0) ? 1 : 0;
                g_crypt32.CertFreeCertificateContext(peer_ctx);
            }
        }
#endif
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return has;
}

int64_t wing_tls_backend_peer_cert_chain_der(int64_t handle, wing_tls_rw dst) {
    if (dst.data == NULL || dst.len < 8) return 0;
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int64_t res = 0;
    ep_io_lock(ep);
    if (!ep->closed && ep->established) {
        if (ep->kind == WING_TLS_KIND_OPENSSL && g_ossl.SSL_get1_peer_certificate != NULL && g_ossl.i2d_X509 != NULL &&
            g_ossl.X509_free != NULL) {
            void *cert = g_ossl.SSL_get1_peer_certificate(ep->ossl_ssl);
            if (cert != NULL) {
                int leaf_len = g_ossl.i2d_X509(cert, NULL);
                if (leaf_len > 0 && leaf_len <= 8192 && (int64_t)(8 + leaf_len) <= dst.len) {
                    uint8_t *base = (uint8_t *)dst.data;
                    uint8_t *leaf_bytes = base + 8;
                    unsigned char *p = (unsigned char *)leaf_bytes;
                    if (g_ossl.i2d_X509(cert, &p) == leaf_len) {
                        wing_write_be32(base + 4, (uint32_t)leaf_len);
                        size_t off = 8 + (size_t)leaf_len;
                        uint32_t count = 1;
                        if (g_ossl.SSL_get_peer_cert_chain != NULL && g_ossl.OPENSSL_sk_num != NULL &&
                            g_ossl.OPENSSL_sk_value != NULL) {
                            void *sk = g_ossl.SSL_get_peer_cert_chain(ep->ossl_ssl);
                            int sk_n = (sk != NULL) ? g_ossl.OPENSSL_sk_num(sk) : 0;
                            for (int i = 0; i < sk_n && i < 16 && count < 4; i++) {
                                void *xc = g_ossl.OPENSSL_sk_value(sk, i);
                                if (xc == NULL) continue;
                                int dlen = g_ossl.i2d_X509(xc, NULL);
                                if (dlen <= 0) continue;
                                if (off + 4 + (size_t)dlen > (size_t)dst.len) break;
                                unsigned char *ep_p = (unsigned char *)(base + off + 4);
                                if (g_ossl.i2d_X509(xc, &ep_p) != dlen) break;
                                if (i == 0 && dlen == leaf_len &&
                                    memcmp(base + off + 4, leaf_bytes, (size_t)leaf_len) == 0) {
                                    continue;
                                }
                                if (dlen > 4096) break;
                                wing_write_be32(base + off, (uint32_t)dlen);
                                off += 4 + (size_t)dlen;
                                count++;
                            }
                        }
                        wing_write_be32(base, count);
                        res = (int64_t)off;
                    }
                }
                g_ossl.X509_free(cert);
            }
        }
#ifdef _WIN32
        else if (ep->kind == WING_TLS_KIND_SCHANNEL && ep->has_ctxt && g_sch.QueryContextAttributesA != NULL &&
                 crypt32_ensure_loaded()) {
            PCCERT_CONTEXT peer_ctx = NULL;
            SECURITY_STATUS sec_st =
                g_sch.QueryContextAttributesA(&ep->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer_ctx);
            if (sec_st == SEC_E_OK && peer_ctx != NULL) {
                if (peer_ctx->pbCertEncoded != NULL && peer_ctx->cbCertEncoded > 0 && peer_ctx->cbCertEncoded <= 8192 &&
                    (int64_t)(8 + peer_ctx->cbCertEncoded) <= dst.len) {
                    uint8_t *base = (uint8_t *)dst.data;
                    wing_write_be32(base, 1U);
                    wing_write_be32(base + 4, (uint32_t)peer_ctx->cbCertEncoded);
                    memcpy(base + 8, peer_ctx->pbCertEncoded, (size_t)peer_ctx->cbCertEncoded);
                    res = (int64_t)(8 + peer_ctx->cbCertEncoded);
                }
                g_crypt32.CertFreeCertificateContext(peer_ctx);
            }
        }
#endif
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int32_t wing_tls_backend_set_ocsp_response(int64_t handle, wing_tls_ro ocsp_der) {
    if (ocsp_der.len < 0 || ocsp_der.len > WING_MAX_OCSP_STAPLE_LEN || (ocsp_der.len > 0 && ocsp_der.data == NULL)) {
        return WING_TLS_ST_ERR;
    }
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_UNAVAILABLE;
    uint8_t *new_der = NULL;
    size_t new_len = (size_t)ocsp_der.len;
    if (new_len > 0) {
        new_der = (uint8_t *)malloc(new_len);
        if (new_der == NULL) {
            release_ep(ep);
            return WING_TLS_ST_ERR;
        }
        memcpy(new_der, ocsp_der.data, new_len);
    }
    ep_io_lock(ep);
    if (ep->closed) {
        st = WING_TLS_ST_CLOSED;
    } else if (ep->kind == WING_TLS_KIND_OPENSSL && ep->is_server) {
        if (ep->ep_ocsp_der != NULL) {
            wing_tls_zeroize(ep->ep_ocsp_der, ep->ep_ocsp_len);
            free(ep->ep_ocsp_der);
        }
        ep->ep_ocsp_der = new_der;
        ep->ep_ocsp_len = new_len;
        ep->has_ep_ocsp_override = 1;
        new_der = NULL;
        if (g_ossl.is_boringssl && ep->shared_srv_ctx == NULL && ep->ossl_ctx != NULL &&
            g_ossl.SSL_CTX_set_ocsp_response != NULL) {
            const uint8_t *resp_ptr = (ep->ep_ocsp_len > 0) ? ep->ep_ocsp_der : (const uint8_t *)"";
            (void)g_ossl.SSL_CTX_set_ocsp_response(ep->ossl_ctx, resp_ptr, ep->ep_ocsp_len);
        }
        st = WING_TLS_ST_OK;
    }
    ep_io_unlock(ep);
    if (new_der != NULL) {
        wing_tls_zeroize(new_der, new_len);
        free(new_der);
    }
    release_ep(ep);
    return st;
}

/* ---- Shared OpenSSL Server Context (SNI + ACME TLS-ALPN-01) ------------ */

#ifdef _WIN32
static SRWLOCK g_srv_ctx_locks[WING_TLS_CTX_SHARDS];
static SRWLOCK g_cli_ctx_locks[WING_TLS_CTX_SHARDS];
static INIT_ONCE g_ctx_locks_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK ctx_locks_init_cb(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o;
    (void)p;
    (void)c;
    for (int i = 0; i < WING_TLS_CTX_SHARDS; i++) {
        InitializeSRWLock(&g_srv_ctx_locks[i]);
        InitializeSRWLock(&g_cli_ctx_locks[i]);
    }
    return TRUE;
}
static void ctx_locks_ensure_init(void) { InitOnceExecuteOnce(&g_ctx_locks_once, ctx_locks_init_cb, NULL, NULL); }
static void srv_shard_lock(size_t s) { AcquireSRWLockExclusive(&g_srv_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void srv_shard_unlock(size_t s) { ReleaseSRWLockExclusive(&g_srv_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void cli_shard_lock(size_t s) { AcquireSRWLockExclusive(&g_cli_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void cli_shard_unlock(size_t s) { ReleaseSRWLockExclusive(&g_cli_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void srv_edit_lock(wing_ossl_srv_ctx_t *c) { AcquireSRWLockExclusive(&c->edit_lock); }
static void srv_edit_unlock(wing_ossl_srv_ctx_t *c) { ReleaseSRWLockExclusive(&c->edit_lock); }
static void srv_acme_lock(wing_ossl_srv_ctx_t *c) { AcquireSRWLockExclusive(&c->acme_lock); }
static void srv_acme_unlock(wing_ossl_srv_ctx_t *c) { ReleaseSRWLockExclusive(&c->acme_lock); }
static void srv_ocsp_lock(wing_ossl_srv_ctx_t *c) { AcquireSRWLockExclusive(&c->ocsp_lock); }
static void srv_ocsp_unlock(wing_ossl_srv_ctx_t *c) { ReleaseSRWLockExclusive(&c->ocsp_lock); }
static void cli_edit_lock(wing_ossl_cli_ctx_t *c) { AcquireSRWLockExclusive(&c->edit_lock); }
static void cli_edit_unlock(wing_ossl_cli_ctx_t *c) { ReleaseSRWLockExclusive(&c->edit_lock); }
static void cli_sess_lock(wing_ossl_cli_ctx_t *c) { AcquireSRWLockExclusive(&c->sess_lock); }
static void cli_sess_unlock(wing_ossl_cli_ctx_t *c) { ReleaseSRWLockExclusive(&c->sess_lock); }
#elif !defined(__wasm__)
static pthread_mutex_t g_srv_ctx_locks[WING_TLS_CTX_SHARDS];
static pthread_mutex_t g_cli_ctx_locks[WING_TLS_CTX_SHARDS];
static pthread_once_t g_ctx_locks_once = PTHREAD_ONCE_INIT;
static void ctx_locks_init_impl(void) {
    for (int i = 0; i < WING_TLS_CTX_SHARDS; i++) {
        pthread_mutex_init(&g_srv_ctx_locks[i], NULL);
        pthread_mutex_init(&g_cli_ctx_locks[i], NULL);
    }
}
static void ctx_locks_ensure_init(void) { pthread_once(&g_ctx_locks_once, ctx_locks_init_impl); }
static void srv_shard_lock(size_t s) { pthread_mutex_lock(&g_srv_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void srv_shard_unlock(size_t s) { pthread_mutex_unlock(&g_srv_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void cli_shard_lock(size_t s) { pthread_mutex_lock(&g_cli_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void cli_shard_unlock(size_t s) { pthread_mutex_unlock(&g_cli_ctx_locks[s & (WING_TLS_CTX_SHARDS - 1)]); }
static void srv_edit_lock(wing_ossl_srv_ctx_t *c) { pthread_mutex_lock(&c->edit_lock); }
static void srv_edit_unlock(wing_ossl_srv_ctx_t *c) { pthread_mutex_unlock(&c->edit_lock); }
static void srv_acme_lock(wing_ossl_srv_ctx_t *c) { pthread_mutex_lock(&c->acme_lock); }
static void srv_acme_unlock(wing_ossl_srv_ctx_t *c) { pthread_mutex_unlock(&c->acme_lock); }
static void srv_ocsp_lock(wing_ossl_srv_ctx_t *c) { pthread_mutex_lock(&c->ocsp_lock); }
static void srv_ocsp_unlock(wing_ossl_srv_ctx_t *c) { pthread_mutex_unlock(&c->ocsp_lock); }
static void cli_edit_lock(wing_ossl_cli_ctx_t *c) { pthread_mutex_lock(&c->edit_lock); }
static void cli_edit_unlock(wing_ossl_cli_ctx_t *c) { pthread_mutex_unlock(&c->edit_lock); }
static void cli_sess_lock(wing_ossl_cli_ctx_t *c) { pthread_mutex_lock(&c->sess_lock); }
static void cli_sess_unlock(wing_ossl_cli_ctx_t *c) { pthread_mutex_unlock(&c->sess_lock); }
#else
static void ctx_locks_ensure_init(void) {}
static void srv_shard_lock(size_t s) { (void)s; }
static void srv_shard_unlock(size_t s) { (void)s; }
static void cli_shard_lock(size_t s) { (void)s; }
static void cli_shard_unlock(size_t s) { (void)s; }
static void srv_edit_lock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void srv_edit_unlock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void srv_acme_lock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void srv_acme_unlock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void srv_ocsp_lock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void srv_ocsp_unlock(wing_ossl_srv_ctx_t *c) { (void)c; }
static void cli_edit_lock(wing_ossl_cli_ctx_t *c) { (void)c; }
static void cli_edit_unlock(wing_ossl_cli_ctx_t *c) { (void)c; }
static void cli_sess_lock(wing_ossl_cli_ctx_t *c) { (void)c; }
static void cli_sess_unlock(wing_ossl_cli_ctx_t *c) { (void)c; }
#endif

static wing_ossl_srv_ctx_t *g_srv_ctxs[WING_TLS_MAX_CTX_HANDLES];
static uint32_t g_srv_ctx_gens[WING_TLS_MAX_CTX_HANDLES];
static wing_ossl_cli_ctx_t *g_cli_ctxs[WING_TLS_MAX_CTX_HANDLES];
static uint32_t g_cli_ctx_gens[WING_TLS_MAX_CTX_HANDLES];

static int decode_ctx_handle(int64_t handle, size_t *out_slot, uint32_t *out_gen) {
    if (handle <= 0) return 0;
    uint64_t h = (uint64_t)handle;
    uint64_t idx1 = h & 0xFFFFU;
    uint32_t gen = (uint32_t)(h >> 16);
    if (idx1 < 1 || idx1 > WING_TLS_MAX_CTX_HANDLES || gen == 0) return 0;
    *out_slot = (size_t)(idx1 - 1);
    *out_gen = gen;
    return 1;
}

static void *sni_table_find_exact(const wing_sni_table_t *tbl, const char *dom, size_t len, uint64_t hash) {
    if (tbl == NULL || tbl->buckets == NULL || tbl->cap == 0 || tbl->count == 0) return NULL;
    size_t mask = tbl->cap - 1;
    size_t pos = (size_t)hash & mask;
    for (size_t step = 0; step < tbl->cap; step++) {
        const wing_sni_bucket_t *b = &tbl->buckets[(pos + step) & mask];
        if (b->domain == NULL) return NULL;
        if (b->hash == hash && b->domain_len == len && memcmp(b->domain, dom, len) == 0) {
            return b->ssl_ctx;
        }
    }
    return NULL;
}

static void *sni_table_lookup(const wing_sni_table_t *tbl, const char *dom, size_t len) {
    if (tbl == NULL || tbl->count == 0 || dom == NULL || len == 0) return NULL;
    void *ctx = sni_table_find_exact(tbl, dom, len, wing_fnv1a_64(dom, len));
    if (ctx != NULL) return ctx;
    const char *dot = (const char *)memchr(dom, '.', len);
    if (dot == NULL) return NULL;
    size_t dot_off = (size_t)(dot - dom);
    if (dot_off == 0 || dot_off + 1 >= len) return NULL;
    size_t suffix_len = len - dot_off;
    if (suffix_len + 1 >= 256) return NULL;
    char wild[257];
    wild[0] = '*';
    memcpy(wild + 1, dot, suffix_len);
    wild[suffix_len + 1] = '\0';
    return sni_table_find_exact(tbl, wild, suffix_len + 1, wing_fnv1a_64(wild, suffix_len + 1));
}

static int sni_table_put(wing_sni_table_t *tbl, char *dom, size_t len, uint64_t hash, void *ssl_ctx) {
    size_t mask = tbl->cap - 1;
    size_t pos = (size_t)hash & mask;
    for (size_t step = 0; step < tbl->cap; step++) {
        wing_sni_bucket_t *b = &tbl->buckets[(pos + step) & mask];
        if (b->domain == NULL) {
            b->domain = dom;
            b->domain_len = len;
            b->hash = hash;
            b->ssl_ctx = ssl_ctx;
            tbl->count++;
            return 1;
        }
        if (b->hash == hash && b->domain_len == len && memcmp(b->domain, dom, len) == 0) {
            b->ssl_ctx = ssl_ctx;
            return 1;
        }
    }
    return 0;
}

static wing_sni_table_t *sni_table_clone_or_grow(const wing_sni_table_t *old_tbl, size_t min_cap) {
    size_t cap = (old_tbl != NULL && old_tbl->cap >= 16) ? old_tbl->cap : 16;
    while (cap < min_cap || (old_tbl != NULL && (old_tbl->count + 1) * 10 >= cap * 7)) {
        cap *= 2;
    }
    wing_sni_table_t *nt = (wing_sni_table_t *)calloc(1, sizeof(wing_sni_table_t));
    if (nt == NULL) return NULL;
    nt->buckets = (wing_sni_bucket_t *)calloc(cap, sizeof(wing_sni_bucket_t));
    if (nt->buckets == NULL) {
        free(nt);
        return NULL;
    }
    nt->cap = cap;
    if (old_tbl != NULL && old_tbl->buckets != NULL) {
        for (size_t i = 0; i < old_tbl->cap; i++) {
            const wing_sni_bucket_t *b = &old_tbl->buckets[i];
            if (b->domain != NULL) {
                (void)sni_table_put(nt, b->domain, b->domain_len, b->hash, b->ssl_ctx);
            }
        }
    }
    return nt;
}

static int srv_ctx_track_owned(wing_ossl_srv_ctx_t *sctx, void *ssl_ctx, char *dom) {
    if (ssl_ctx != NULL) {
        if (sctx->owned_sni_len == sctx->owned_sni_cap) {
            size_t ncap = sctx->owned_sni_cap ? sctx->owned_sni_cap * 2 : 16;
            void **nv = (void **)realloc(sctx->owned_sni_ctxs, ncap * sizeof(void *));
            if (nv == NULL) return 0;
            sctx->owned_sni_ctxs = nv;
            sctx->owned_sni_cap = ncap;
        }
        sctx->owned_sni_ctxs[sctx->owned_sni_len++] = ssl_ctx;
    }
    if (dom != NULL) {
        if (sctx->owned_dom_len == sctx->owned_dom_cap) {
            size_t ncap = sctx->owned_dom_cap ? sctx->owned_dom_cap * 2 : 16;
            char **nd = (char **)realloc(sctx->owned_sni_domains, ncap * sizeof(char *));
            if (nd == NULL) return 0;
            sctx->owned_sni_domains = nd;
            sctx->owned_dom_cap = ncap;
        }
        sctx->owned_sni_domains[sctx->owned_dom_len++] = dom;
    }
    return 1;
}

static int ossl_client_hello_cb(void *ssl, int *al, void *arg) {
    wing_ossl_srv_ctx_t *sctx = (wing_ossl_srv_ctx_t *)arg;
    if (sctx == NULL || ssl == NULL) return OSSL_CLIENT_HELLO_SUCCESS;
    wing_tls_ep_t *ep = NULL;
    if (g_ossl.SSL_get_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        ep = (wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
    }
    char sni_norm[257];
    sni_norm[0] = '\0';
    size_t sni_len = 0;
    if (g_ossl.SSL_client_hello_get0_ext != NULL) {
        const unsigned char *ext = NULL;
        size_t ext_len = 0;
        if (g_ossl.SSL_client_hello_get0_ext(ssl, OSSL_TLSEXT_TYPE_SERVER_NAME, &ext, &ext_len) == 1) {
            sni_len = ossl_parse_ch_sni_norm(ext, ext_len, sni_norm, sizeof(sni_norm));
        }
    }
    if (ep != NULL) {
        if (sni_len > 0) {
            memcpy(ep->sni, sni_norm, sni_len + 1);
        } else {
            ep->sni[0] = '\0';
        }
    }
    if (wing_atomic_load_i32(&sctx->acme_count) > 0 && sni_len > 0 && g_ossl.SSL_client_hello_get0_ext != NULL &&
        g_ossl.SSL_set_SSL_CTX != NULL) {
        const unsigned char *alpn_ext = NULL;
        size_t alpn_len = 0;
        if (g_ossl.SSL_client_hello_get0_ext(ssl, OSSL_TLSEXT_TYPE_ALPN, &alpn_ext, &alpn_len) == 1 &&
            ossl_ch_alpn_contains(alpn_ext, alpn_len, "acme-tls/1", 10)) {
            uint64_t h = wing_fnv1a_64(sni_norm, sni_len);
            srv_acme_lock(sctx);
            for (size_t i = 0; i < sctx->acme_len; i++) {
                const wing_acme_entry_t *e = &sctx->acme_entries[i];
                if (e->ssl_ctx != NULL && e->hash == h && e->domain_len == sni_len &&
                    memcmp(e->domain, sni_norm, sni_len) == 0) {
                    (void)g_ossl.SSL_set_SSL_CTX(ssl, e->ssl_ctx);
                    if (ep != NULL) ep->is_acme_alpn = 1;
                    srv_acme_unlock(sctx);
                    return OSSL_CLIENT_HELLO_SUCCESS;
                }
            }
            srv_acme_unlock(sctx);
        }
    }
    wing_sni_table_t *tbl = (wing_sni_table_t *)wing_atomic_load_ptr(&sctx->sni_table);
    if (tbl != NULL && tbl->count > 0 && sni_len > 0 && g_ossl.SSL_set_SSL_CTX != NULL) {
        void *matched = sni_table_lookup(tbl, sni_norm, sni_len);
        if (matched != NULL) {
            (void)g_ossl.SSL_set_SSL_CTX(ssl, matched);
            if (ep != NULL) ep->sni_matched = 1;
            return OSSL_CLIENT_HELLO_SUCCESS;
        }
    }
    if (sctx->strict_sni || wing_atomic_load_i32(&sctx->has_default_cert) == 0) {
        if (al != NULL) *al = OSSL_TLS1_AD_UNRECOGNIZED_NAME;
        return OSSL_CLIENT_HELLO_ERROR;
    }
    return OSSL_CLIENT_HELLO_SUCCESS;
}

static void ossl_ocsp_box_free(wing_ossl_ocsp_box_t *box) {
    if (box == NULL) return;
    if (box->der != NULL) {
        wing_tls_zeroize(box->der, box->len);
        free(box->der);
    }
    free(box);
}

static wing_ossl_ocsp_box_t *ossl_ocsp_box_new(wing_tls_ro ocsp_der) {
    if (ocsp_der.len <= 0 || ocsp_der.data == NULL || ocsp_der.len > WING_MAX_OCSP_STAPLE_LEN) return NULL;
    wing_ossl_ocsp_box_t *box = (wing_ossl_ocsp_box_t *)calloc(1, sizeof(wing_ossl_ocsp_box_t));
    if (box == NULL) return NULL;
    box->len = (size_t)ocsp_der.len;
    box->der = (uint8_t *)malloc(box->len);
    if (box->der == NULL) {
        free(box);
        return NULL;
    }
    memcpy(box->der, ocsp_der.data, box->len);
    return box;
}

static const wing_ossl_ocsp_box_t *srv_ocsp_find_exact_locked(const wing_ossl_srv_ctx_t *sctx, const char *dom,
                                                              size_t len, uint64_t h) {
    for (size_t i = 0; i < sctx->sni_ocsp_len; i++) {
        const wing_sni_ocsp_entry_t *e = &sctx->sni_ocsp_entries[i];
        if (e->hash == h && e->domain_len == len && memcmp(e->domain, dom, len) == 0) {
            return e->box;
        }
    }
    return NULL;
}

static const wing_ossl_ocsp_box_t *srv_ocsp_lookup_locked(const wing_ossl_srv_ctx_t *sctx, const char *dom, size_t len,
                                                          int allow_default) {
    if (dom != NULL && len > 0 && sctx->sni_ocsp_len > 0) {
        const wing_ossl_ocsp_box_t *box = srv_ocsp_find_exact_locked(sctx, dom, len, wing_fnv1a_64(dom, len));
        if (box != NULL) return box;
        const char *dot = (const char *)memchr(dom, '.', len);
        if (dot != NULL) {
            size_t dot_off = (size_t)(dot - dom);
            if (dot_off > 0 && dot_off + 1 < len) {
                size_t suffix_len = len - dot_off;
                if (suffix_len + 1 < 256) {
                    char wild[257];
                    wild[0] = '*';
                    memcpy(wild + 1, dot, suffix_len);
                    wild[suffix_len + 1] = '\0';
                    box = srv_ocsp_find_exact_locked(sctx, wild, suffix_len + 1, wing_fnv1a_64(wild, suffix_len + 1));
                    if (box != NULL) return box;
                }
            }
        }
    }
    return allow_default ? sctx->default_ocsp : NULL;
}

static int ossl_srv_status_req_cb(void *ssl, void *arg) {
    wing_ossl_srv_ctx_t *sctx = (wing_ossl_srv_ctx_t *)arg;
    if (ssl == NULL || sctx == NULL || g_ossl.SSL_ctrl == NULL) return OSSL_TLSEXT_ERR_NOACK;
    wing_tls_ep_t *ep = NULL;
    if (g_ossl.SSL_get_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        ep = (wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
        if (ep != NULL && ep->has_ep_ocsp_override) {
            return ossl_ep_status_req_cb(ssl, ep);
        }
        if (ep != NULL && ep->is_acme_alpn) {
            return OSSL_TLSEXT_ERR_NOACK;
        }
    }
    char sni_norm[257];
    sni_norm[0] = '\0';
    size_t sni_len = 0;
    const char *sname =
        g_ossl.SSL_get_servername != NULL ? g_ossl.SSL_get_servername(ssl, OSSL_TLSEXT_NAMETYPE_HOST_NAME) : NULL;
    if (sname != NULL && sname[0] != '\0') {
        sni_len = wing_norm_domain((const uint8_t *)sname, strlen(sname), sni_norm, sizeof(sni_norm));
    } else if (ep != NULL && ep->sni[0] != '\0') {
        sni_len = wing_norm_domain((const uint8_t *)ep->sni, strlen(ep->sni), sni_norm, sizeof(sni_norm));
    }
    int allow_default = (ep != NULL && ep->sni_matched) ? 0 : 1;
    srv_ocsp_lock(sctx);
    const wing_ossl_ocsp_box_t *box = srv_ocsp_lookup_locked(sctx, sni_norm, sni_len, allow_default);
    unsigned char *copy = (box != NULL && box->len > 0) ? ossl_alloc_ocsp_copy(box->der, box->len) : NULL;
    size_t copy_len = (copy != NULL) ? box->len : 0;
    srv_ocsp_unlock(sctx);
    if (copy == NULL || copy_len == 0) return OSSL_TLSEXT_ERR_NOACK;
    if (g_ossl.SSL_ctrl(ssl, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, (long)copy_len, copy) != 1) {
        g_ossl.CRYPTO_free(copy, __FILE__, __LINE__);
        return OSSL_TLSEXT_ERR_NOACK;
    }
    return OSSL_TLSEXT_ERR_OK;
}

static void ossl_srv_ctx_destroy(wing_ossl_srv_ctx_t *sctx) {
    if (sctx == NULL) return;
    wing_sni_table_t *cur = (wing_sni_table_t *)sctx->sni_table;
    if (cur != NULL) {
        free(cur->buckets);
        free(cur);
    }
    wing_sni_table_t *ret = sctx->retired_tables;
    while (ret != NULL) {
        wing_sni_table_t *nxt = ret->next_retired;
        free(ret->buckets);
        free(ret);
        ret = nxt;
    }
    for (size_t i = 0; i < sctx->owned_sni_len; i++) {
        if (sctx->owned_sni_ctxs[i] != NULL) g_ossl.SSL_CTX_free(sctx->owned_sni_ctxs[i]);
    }
    free(sctx->owned_sni_ctxs);
    for (size_t i = 0; i < sctx->owned_dom_len; i++) {
        free(sctx->owned_sni_domains[i]);
    }
    free(sctx->owned_sni_domains);
    for (size_t i = 0; i < sctx->acme_len; i++) {
        if (sctx->acme_entries[i].ssl_ctx != NULL) g_ossl.SSL_CTX_free(sctx->acme_entries[i].ssl_ctx);
        free(sctx->acme_entries[i].domain);
    }
    free(sctx->acme_entries);
    for (size_t i = 0; i < sctx->sni_ocsp_len; i++) {
        free(sctx->sni_ocsp_entries[i].domain);
        ossl_ocsp_box_free(sctx->sni_ocsp_entries[i].box);
    }
    free(sctx->sni_ocsp_entries);
    ossl_ocsp_box_free(sctx->default_ocsp);
    void *def_ctx = wing_atomic_load_ptr(&sctx->default_ssl_ctx);
    if (def_ctx != NULL) g_ossl.SSL_CTX_free(def_ctx);
    free_zero_cstr(&sctx->ca_file);
    free_zero_cstr(&sctx->keylog_file);
#if !defined(_WIN32) && !defined(__wasm__)
    pthread_mutex_destroy(&sctx->edit_lock);
    pthread_mutex_destroy(&sctx->acme_lock);
    pthread_mutex_destroy(&sctx->ocsp_lock);
#endif
    free(sctx);
}

static void ossl_srv_ctx_unref(wing_ossl_srv_ctx_t *sctx) {
    if (sctx == NULL) return;
    if (wing_atomic_add_i32(&sctx->total_refs, -1) == 0) {
        ossl_srv_ctx_destroy(sctx);
    }
}

static wing_ossl_srv_ctx_t *acquire_srv_ctx(int64_t handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(handle, &slot, &gen)) return NULL;
    ctx_locks_ensure_init();
    srv_shard_lock(slot);
    wing_ossl_srv_ctx_t *sctx = g_srv_ctxs[slot];
    if (sctx != NULL && sctx->generation == gen && sctx->handle_refs > 0) {
        (void)wing_atomic_add_i32(&sctx->total_refs, 1);
    } else {
        sctx = NULL;
    }
    srv_shard_unlock(slot);
    return sctx;
}

static void *ossl_build_server_ssl_ctx(wing_ossl_srv_ctx_t *sctx, int is_default,
                                       uint8_t out_policy_hash[OSSL_MAX_SID_CTX_LENGTH]) {
    const void *meth = g_ossl.TLS_server_method();
    if (meth == NULL) return NULL;
    void *ctx = g_ossl.SSL_CTX_new(meth);
    if (ctx == NULL) return NULL;
    if (!ossl_configure_ctx_common(ctx, 1, sctx->min_version, sctx->no_session_tickets, sctx->enable_pq_hybrid,
                                   sctx->alpn_wire, sctx->alpn_wire_len)) {
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    char gbuf[128];
    srv_edit_lock(sctx);
    memcpy(gbuf, sctx->groups, sizeof(gbuf));
    srv_edit_unlock(sctx);
    if (gbuf[0] != '\0' && !ossl_ctx_set_groups(ctx, gbuf)) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    if (sctx->require_client_cert || sctx->optional_client_cert) {
        if (sctx->ca_file == NULL || g_ossl.SSL_CTX_load_verify_locations(ctx, sctx->ca_file, NULL) != 1) {
            g_ossl.SSL_CTX_free(ctx);
            return NULL;
        }
        int vmode = sctx->require_client_cert ? (OSSL_SSL_VERIFY_PEER | OSSL_SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                                              : OSSL_SSL_VERIFY_PEER;
        g_ossl.SSL_CTX_set_verify(ctx, vmode, NULL);
    }
    uint8_t policy_hash[OSSL_MAX_SID_CTX_LENGTH];
    if (!ossl_compute_server_policy_digest(sctx->require_client_cert, sctx->optional_client_cert, sctx->ca_file,
                                           policy_hash)) {
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    if (sctx->has_ticket_policy && memcmp(sctx->ticket_policy_hash, policy_hash, sizeof(policy_hash)) != 0) {
        // Defense(mTLS PSK Resumption Isolation): refuse to mix SNI/ACME sub-contexts with a
        // mutated CA bundle under the same TlsServerCtx handle.
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    if (!ossl_apply_server_session_policy(ctx, sctx->no_session_tickets, policy_hash)) {
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    if (out_policy_hash != NULL) {
        memcpy(out_policy_hash, policy_hash, sizeof(policy_hash));
    }
    if (g_ossl.SSL_CTX_set_alpn_select_cb != NULL) {
        g_ossl.SSL_CTX_set_alpn_select_cb(ctx, ossl_shared_alpn_select_cb, sctx);
    }
    if (is_default && g_ossl.SSL_CTX_set_client_hello_cb != NULL) {
        g_ossl.SSL_CTX_set_client_hello_cb(ctx, ossl_client_hello_cb, sctx);
    }
    if (g_ossl.SSL_CTX_callback_ctrl != NULL && g_ossl.SSL_CTX_ctrl != NULL) {
        (void)g_ossl.SSL_CTX_callback_ctrl(ctx, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                                           (ossl_void_cb_t)ossl_srv_status_req_cb);
        (void)g_ossl.SSL_CTX_ctrl(ctx, OSSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, 0, sctx);
    }
    if (is_default && g_ossl.is_boringssl && g_ossl.SSL_CTX_set_ocsp_response != NULL) {
        srv_ocsp_lock(sctx);
        if (sctx->default_ocsp != NULL && sctx->default_ocsp->len > 0) {
            (void)g_ossl.SSL_CTX_set_ocsp_response(ctx, sctx->default_ocsp->der, sctx->default_ocsp->len);
        }
        srv_ocsp_unlock(sctx);
    }
    if (sctx->keylog_file != NULL && g_ossl.SSL_CTX_set_keylog_callback != NULL) {
        g_ossl.SSL_CTX_set_keylog_callback(ctx, ossl_keylog_cb);
    }
    return ctx;
}

static int32_t srv_ctx_insert_sni_ctx(wing_ossl_srv_ctx_t *sctx, const char *norm_dom, size_t norm_len, void *sub_ctx) {
    char *dom_dup = (char *)malloc(norm_len + 1);
    if (dom_dup == NULL) return WING_TLS_ST_ERR;
    memcpy(dom_dup, norm_dom, norm_len + 1);
    uint64_t h = wing_fnv1a_64(dom_dup, norm_len);

    srv_edit_lock(sctx);
    if (!srv_ctx_track_owned(sctx, sub_ctx, dom_dup)) {
        srv_edit_unlock(sctx);
        free(dom_dup);
        return WING_TLS_ST_ERR;
    }
    wing_sni_table_t *cur = (wing_sni_table_t *)wing_atomic_load_ptr(&sctx->sni_table);
    int is_pub = wing_atomic_load_i32(&sctx->published);
    if (!is_pub && cur != NULL && (cur->count + 1) * 10 < cur->cap * 7) {
        (void)sni_table_put(cur, dom_dup, norm_len, h, sub_ctx);
        srv_edit_unlock(sctx);
        return WING_TLS_ST_OK;
    }
    wing_sni_table_t *nt = sni_table_clone_or_grow(cur, 16);
    if (nt == NULL) {
        srv_edit_unlock(sctx);
        return WING_TLS_ST_ERR;
    }
    (void)sni_table_put(nt, dom_dup, norm_len, h, sub_ctx);
    wing_atomic_store_ptr(&sctx->sni_table, nt);
    if (cur != NULL) {
        if (!is_pub) {
            free(cur->buckets);
            free(cur);
        } else {
            cur->next_retired = sctx->retired_tables;
            sctx->retired_tables = cur;
        }
    }
    srv_edit_unlock(sctx);
    return WING_TLS_ST_OK;
}

int64_t wing_tls_server_ctx_create(int32_t min_version, int32_t flags, wing_tls_ro alpn_wire, wing_tls_ro ca_file,
                                   wing_tls_ro cert_pem_file, wing_tls_ro key_pem_file, wing_tls_ro keylog_file,
                                   int32_t *out_status) {
    if (!ossl_probe()) {
        *out_status = WING_TLS_ST_UNAVAILABLE;
        return -1;
    }
    if (alpn_wire.len < 0 || alpn_wire.len > 64 || (alpn_wire.len > 0 && alpn_wire.data == NULL)) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    char cert_buf[4096];
    char key_buf[4096];
    if (!copy_cstr_ro(cert_buf, sizeof(cert_buf), cert_pem_file) ||
        !copy_cstr_ro(key_buf, sizeof(key_buf), key_pem_file)) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    int has_cert = cert_buf[0] != '\0';
    int has_key = key_buf[0] != '\0';
    if (has_cert != has_key) {
        *out_status = WING_TLS_ST_HS_ERR;
        return -1;
    }
    wing_ossl_srv_ctx_t *sctx = (wing_ossl_srv_ctx_t *)calloc(1, sizeof(wing_ossl_srv_ctx_t));
    if (sctx == NULL) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
#ifdef _WIN32
    InitializeSRWLock(&sctx->edit_lock);
    InitializeSRWLock(&sctx->acme_lock);
    InitializeSRWLock(&sctx->ocsp_lock);
#elif !defined(__wasm__)
    pthread_mutex_init(&sctx->edit_lock, NULL);
    pthread_mutex_init(&sctx->acme_lock, NULL);
    pthread_mutex_init(&sctx->ocsp_lock, NULL);
#endif
    sctx->handle_refs = 1;
    sctx->total_refs = 1;
    sctx->min_version = (min_version == WING_TLS_MIN_TLS12) ? WING_TLS_MIN_TLS12 : WING_TLS_MIN_TLS13;
    sctx->no_session_tickets = (flags & WING_TLS_FLAG_NO_SESSION_TICKETS) != 0 ? 1 : 0;
    sctx->require_alpn_match = (flags & WING_TLS_FLAG_REQUIRE_ALPN_MATCH) != 0 ? 1 : 0;
    sctx->require_client_cert = (flags & WING_TLS_FLAG_REQUIRE_CLIENT_CERT) != 0 ? 1 : 0;
    sctx->optional_client_cert =
        (!sctx->require_client_cert && (flags & WING_TLS_FLAG_OPTIONAL_CLIENT_CERT) != 0) ? 1 : 0;
    sctx->enable_pq_hybrid = (flags & WING_TLS_FLAG_ENABLE_PQ_HYBRID) != 0 ? 1 : 0;
    sctx->strict_sni = (flags & WING_TLS_FLAG_STRICT_SNI) != 0 ? 1 : 0;
    if (alpn_wire.len > 0) {
        memcpy(sctx->alpn_wire, alpn_wire.data, (size_t)alpn_wire.len);
        sctx->alpn_wire_len = (size_t)alpn_wire.len;
    }
    if (ca_file.len > 0) {
        sctx->ca_file = dup_cstr_ro(ca_file, 4095);
        if (sctx->ca_file == NULL) {
            ossl_srv_ctx_destroy(sctx);
            *out_status = WING_TLS_ST_ERR;
            return -1;
        }
    }
    if (keylog_file.len > 0) {
        sctx->keylog_file = dup_cstr_ro(keylog_file, 4095);
        if (sctx->keylog_file == NULL) {
            ossl_srv_ctx_destroy(sctx);
            *out_status = WING_TLS_ST_ERR;
            return -1;
        }
    }
    int want_client_cert = sctx->require_client_cert || sctx->optional_client_cert;
    uint8_t policy_hash[OSSL_MAX_SID_CTX_LENGTH];
    void *def_ctx = ossl_build_server_ssl_ctx(sctx, 1, policy_hash);
    if (def_ctx == NULL) {
        ossl_srv_ctx_destroy(sctx);
        *out_status = want_client_cert ? WING_TLS_ST_VERIFY_ERR : WING_TLS_ST_ERR;
        return -1;
    }
    memcpy(sctx->ticket_policy_hash, policy_hash, sizeof(sctx->ticket_policy_hash));
    sctx->has_ticket_policy = 1;
    wing_atomic_store_ptr(&sctx->default_ssl_ctx, def_ctx);
    if (has_cert && has_key) {
        if (g_ossl.SSL_CTX_use_certificate_chain_file(def_ctx, cert_buf) != 1 ||
            g_ossl.SSL_CTX_use_PrivateKey_file(def_ctx, key_buf, OSSL_FILETYPE_PEM) != 1 ||
            g_ossl.SSL_CTX_check_private_key(def_ctx) != 1) {
            ossl_srv_ctx_destroy(sctx);
            *out_status = WING_TLS_ST_HS_ERR;
            return -1;
        }
        wing_atomic_store_i32(&sctx->has_default_cert, 1);
    }

    ctx_locks_ensure_init();
    for (size_t i = 0; i < WING_TLS_MAX_CTX_HANDLES; i++) {
        srv_shard_lock(i);
        if (g_srv_ctxs[i] == NULL) {
            g_srv_ctx_gens[i] = (g_srv_ctx_gens[i] + 1U) & 0x7FFFFFFFU;
            if (g_srv_ctx_gens[i] == 0U) g_srv_ctx_gens[i] = 1U;
            sctx->generation = g_srv_ctx_gens[i];
            sctx->slot_idx = i;
            g_srv_ctxs[i] = sctx;
            uint32_t gen = sctx->generation;
            srv_shard_unlock(i);
            *out_status = WING_TLS_ST_OK;
            return (int64_t)(((uint64_t)gen << 16) | (uint64_t)(i + 1));
        }
        srv_shard_unlock(i);
    }
    ossl_srv_ctx_destroy(sctx);
    *out_status = WING_TLS_ST_ERR;
    return -1;
}

int32_t wing_tls_server_ctx_set_groups(int64_t ctx_handle, wing_tls_ro groups) {
    char gbuf[128];
    if (!copy_cstr_ro(gbuf, sizeof(gbuf), groups) || gbuf[0] == '\0') return WING_TLS_ST_ERR;
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    srv_edit_lock(sctx);
    int ok = 0;
    if (wing_atomic_load_i32(&sctx->published) == 0) {
        void *def_ctx = wing_atomic_load_ptr(&sctx->default_ssl_ctx);
        ok = (def_ctx != NULL && ossl_ctx_set_groups(def_ctx, gbuf));
        for (size_t i = 0; ok && i < sctx->owned_sni_len; i++) {
            if (sctx->owned_sni_ctxs[i] != NULL) ok = ossl_ctx_set_groups(sctx->owned_sni_ctxs[i], gbuf);
        }
        if (ok) {
            memcpy(sctx->groups, gbuf, sizeof(sctx->groups));
        } else if (g_ossl.ERR_clear_error != NULL) {
            g_ossl.ERR_clear_error();
        }
    }
    srv_edit_unlock(sctx);
    ossl_srv_ctx_unref(sctx);
    return ok ? WING_TLS_ST_OK : WING_TLS_ST_ERR;
}

int32_t wing_tls_server_ctx_set_default_cert_pem(int64_t ctx_handle, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    void *new_ctx = ossl_build_server_ssl_ctx(sctx, 1, NULL);
    if (new_ctx == NULL) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    if (!ossl_load_cert_key_pem(new_ctx, cert_pem, key_pem)) {
        g_ossl.SSL_CTX_free(new_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_HS_ERR;
    }
    srv_edit_lock(sctx);
    void *old_ctx = wing_atomic_load_ptr(&sctx->default_ssl_ctx);
    if (old_ctx != NULL && !srv_ctx_track_owned(sctx, old_ctx, NULL)) {
        srv_edit_unlock(sctx);
        g_ossl.SSL_CTX_free(new_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    wing_atomic_store_ptr(&sctx->default_ssl_ctx, new_ctx);
    wing_atomic_store_i32(&sctx->has_default_cert, 1);
    srv_edit_unlock(sctx);
    ossl_srv_ctx_unref(sctx);
    return WING_TLS_ST_OK;
}

int32_t wing_tls_server_ctx_add_sni_cert_pem(int64_t ctx_handle, wing_tls_ro domain, wing_tls_ro cert_pem,
                                             wing_tls_ro key_pem) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    char norm[257];
    size_t nlen = (domain.data != NULL && domain.len > 0)
                      ? wing_norm_domain(domain.data, (size_t)domain.len, norm, sizeof(norm))
                      : 0;
    if (nlen == 0) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    void *sub_ctx = ossl_build_server_ssl_ctx(sctx, 0, NULL);
    if (sub_ctx == NULL) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    if (!ossl_load_cert_key_pem(sub_ctx, cert_pem, key_pem)) {
        g_ossl.SSL_CTX_free(sub_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_HS_ERR;
    }
    int32_t st = srv_ctx_insert_sni_ctx(sctx, norm, nlen, sub_ctx);
    if (st != WING_TLS_ST_OK) {
        /* If track_owned failed before recording sub_ctx, free it only if not tracked. */
        int tracked = 0;
        srv_edit_lock(sctx);
        for (size_t i = 0; i < sctx->owned_sni_len; i++) {
            if (sctx->owned_sni_ctxs[i] == sub_ctx) tracked = 1;
        }
        srv_edit_unlock(sctx);
        if (!tracked) g_ossl.SSL_CTX_free(sub_ctx);
    }
    ossl_srv_ctx_unref(sctx);
    return st;
}

int32_t wing_tls_server_ctx_add_sni_cert_file(int64_t ctx_handle, wing_tls_ro domain, wing_tls_ro cert_file,
                                              wing_tls_ro key_file) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    char norm[257];
    char cbuf[4096];
    char kbuf[4096];
    size_t nlen = (domain.data != NULL && domain.len > 0)
                      ? wing_norm_domain(domain.data, (size_t)domain.len, norm, sizeof(norm))
                      : 0;
    if (nlen == 0 || !copy_cstr_ro(cbuf, sizeof(cbuf), cert_file) || !copy_cstr_ro(kbuf, sizeof(kbuf), key_file) ||
        cbuf[0] == '\0' || kbuf[0] == '\0') {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    void *sub_ctx = ossl_build_server_ssl_ctx(sctx, 0, NULL);
    if (sub_ctx == NULL) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    if (g_ossl.SSL_CTX_use_certificate_chain_file(sub_ctx, cbuf) != 1 ||
        g_ossl.SSL_CTX_use_PrivateKey_file(sub_ctx, kbuf, OSSL_FILETYPE_PEM) != 1 ||
        g_ossl.SSL_CTX_check_private_key(sub_ctx) != 1) {
        g_ossl.SSL_CTX_free(sub_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_HS_ERR;
    }
    int32_t st = srv_ctx_insert_sni_ctx(sctx, norm, nlen, sub_ctx);
    if (st != WING_TLS_ST_OK) {
        int tracked = 0;
        srv_edit_lock(sctx);
        for (size_t i = 0; i < sctx->owned_sni_len; i++) {
            if (sctx->owned_sni_ctxs[i] == sub_ctx) tracked = 1;
        }
        srv_edit_unlock(sctx);
        if (!tracked) g_ossl.SSL_CTX_free(sub_ctx);
    }
    ossl_srv_ctx_unref(sctx);
    return st;
}

int32_t wing_tls_server_ctx_set_acme_cert_pem(int64_t ctx_handle, wing_tls_ro domain, wing_tls_ro cert_pem,
                                              wing_tls_ro key_pem) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    char norm[257];
    size_t nlen = (domain.data != NULL && domain.len > 0)
                      ? wing_norm_domain(domain.data, (size_t)domain.len, norm, sizeof(norm))
                      : 0;
    if (nlen == 0) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    void *acme_ctx = ossl_build_server_ssl_ctx(sctx, 0, NULL);
    if (acme_ctx == NULL) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    if (!ossl_load_cert_key_pem(acme_ctx, cert_pem, key_pem)) {
        g_ossl.SSL_CTX_free(acme_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_HS_ERR;
    }
    uint64_t h = wing_fnv1a_64(norm, nlen);
    srv_acme_lock(sctx);
    for (size_t i = 0; i < sctx->acme_len; i++) {
        wing_acme_entry_t *e = &sctx->acme_entries[i];
        if (e->hash == h && e->domain_len == nlen && memcmp(e->domain, norm, nlen) == 0) {
            void *old_ctx = e->ssl_ctx;
            e->ssl_ctx = acme_ctx;
            srv_acme_unlock(sctx);
            if (old_ctx != NULL) g_ossl.SSL_CTX_free(old_ctx);
            ossl_srv_ctx_unref(sctx);
            return WING_TLS_ST_OK;
        }
    }
    if (sctx->acme_len == sctx->acme_cap) {
        size_t ncap = sctx->acme_cap ? sctx->acme_cap * 2 : 8;
        wing_acme_entry_t *ne = (wing_acme_entry_t *)realloc(sctx->acme_entries, ncap * sizeof(wing_acme_entry_t));
        if (ne == NULL) {
            srv_acme_unlock(sctx);
            g_ossl.SSL_CTX_free(acme_ctx);
            ossl_srv_ctx_unref(sctx);
            return WING_TLS_ST_ERR;
        }
        sctx->acme_entries = ne;
        sctx->acme_cap = ncap;
    }
    char *dom_dup = (char *)malloc(nlen + 1);
    if (dom_dup == NULL) {
        srv_acme_unlock(sctx);
        g_ossl.SSL_CTX_free(acme_ctx);
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    memcpy(dom_dup, norm, nlen + 1);
    wing_acme_entry_t *slot = &sctx->acme_entries[sctx->acme_len++];
    slot->domain = dom_dup;
    slot->domain_len = nlen;
    slot->hash = h;
    slot->ssl_ctx = acme_ctx;
    wing_atomic_store_i32(&sctx->acme_count, (int32_t)sctx->acme_len);
    srv_acme_unlock(sctx);
    ossl_srv_ctx_unref(sctx);
    return WING_TLS_ST_OK;
}

int32_t wing_tls_server_ctx_clear_acme_cert(int64_t ctx_handle, wing_tls_ro domain) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return 0;
    char norm[257];
    size_t nlen = (domain.data != NULL && domain.len > 0)
                      ? wing_norm_domain(domain.data, (size_t)domain.len, norm, sizeof(norm))
                      : 0;
    if (nlen == 0) {
        ossl_srv_ctx_unref(sctx);
        return 0;
    }
    uint64_t h = wing_fnv1a_64(norm, nlen);
    void *old_ctx = NULL;
    char *old_dom = NULL;
    int removed = 0;
    srv_acme_lock(sctx);
    for (size_t i = 0; i < sctx->acme_len; i++) {
        wing_acme_entry_t *e = &sctx->acme_entries[i];
        if (e->hash == h && e->domain_len == nlen && memcmp(e->domain, norm, nlen) == 0) {
            old_ctx = e->ssl_ctx;
            old_dom = e->domain;
            sctx->acme_entries[i] = sctx->acme_entries[sctx->acme_len - 1];
            sctx->acme_len--;
            wing_atomic_store_i32(&sctx->acme_count, (int32_t)sctx->acme_len);
            removed = 1;
            break;
        }
    }
    srv_acme_unlock(sctx);
    if (old_ctx != NULL) g_ossl.SSL_CTX_free(old_ctx);
    free(old_dom);
    ossl_srv_ctx_unref(sctx);
    return removed;
}

int32_t wing_tls_server_ctx_set_default_ocsp_response(int64_t ctx_handle, wing_tls_ro ocsp_der) {
    if (ocsp_der.len < 0 || ocsp_der.len > WING_MAX_OCSP_STAPLE_LEN || (ocsp_der.len > 0 && ocsp_der.data == NULL)) {
        return WING_TLS_ST_ERR;
    }
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    wing_ossl_ocsp_box_t *new_box = NULL;
    if (ocsp_der.len > 0) {
        new_box = ossl_ocsp_box_new(ocsp_der);
        if (new_box == NULL) {
            ossl_srv_ctx_unref(sctx);
            return WING_TLS_ST_ERR;
        }
    }
    srv_ocsp_lock(sctx);
    wing_ossl_ocsp_box_t *old_box = sctx->default_ocsp;
    sctx->default_ocsp = new_box;
    if (g_ossl.is_boringssl && g_ossl.SSL_CTX_set_ocsp_response != NULL) {
        void *def_ctx = wing_atomic_load_ptr(&sctx->default_ssl_ctx);
        if (def_ctx != NULL) {
            const uint8_t *resp_ptr = (new_box != NULL) ? new_box->der : (const uint8_t *)"";
            size_t resp_len = (new_box != NULL) ? new_box->len : 0;
            (void)g_ossl.SSL_CTX_set_ocsp_response(def_ctx, resp_ptr, resp_len);
        }
    }
    srv_ocsp_unlock(sctx);
    ossl_ocsp_box_free(old_box);
    ossl_srv_ctx_unref(sctx);
    return WING_TLS_ST_OK;
}

int32_t wing_tls_server_ctx_set_sni_ocsp_response(int64_t ctx_handle, wing_tls_ro domain, wing_tls_ro ocsp_der) {
    if (ocsp_der.len < 0 || ocsp_der.len > WING_MAX_OCSP_STAPLE_LEN || (ocsp_der.len > 0 && ocsp_der.data == NULL)) {
        return WING_TLS_ST_ERR;
    }
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) return WING_TLS_ST_CLOSED;
    char norm[257];
    size_t nlen = (domain.data != NULL && domain.len > 0)
                      ? wing_norm_domain(domain.data, (size_t)domain.len, norm, sizeof(norm))
                      : 0;
    if (nlen == 0) {
        ossl_srv_ctx_unref(sctx);
        return WING_TLS_ST_ERR;
    }
    uint64_t h = wing_fnv1a_64(norm, nlen);
    wing_ossl_ocsp_box_t *new_box = NULL;
    if (ocsp_der.len > 0) {
        new_box = ossl_ocsp_box_new(ocsp_der);
        if (new_box == NULL) {
            ossl_srv_ctx_unref(sctx);
            return WING_TLS_ST_ERR;
        }
    }
    wing_ossl_ocsp_box_t *old_box = NULL;
    char *old_dom = NULL;
    int32_t st = WING_TLS_ST_OK;
    srv_ocsp_lock(sctx);
    size_t found_idx = sctx->sni_ocsp_len;
    for (size_t i = 0; i < sctx->sni_ocsp_len; i++) {
        wing_sni_ocsp_entry_t *e = &sctx->sni_ocsp_entries[i];
        if (e->hash == h && e->domain_len == nlen && memcmp(e->domain, norm, nlen) == 0) {
            found_idx = i;
            break;
        }
    }
    if (new_box == NULL) {
        if (found_idx < sctx->sni_ocsp_len) {
            old_box = sctx->sni_ocsp_entries[found_idx].box;
            old_dom = sctx->sni_ocsp_entries[found_idx].domain;
            sctx->sni_ocsp_entries[found_idx] = sctx->sni_ocsp_entries[sctx->sni_ocsp_len - 1];
            sctx->sni_ocsp_len--;
        }
    } else if (found_idx < sctx->sni_ocsp_len) {
        old_box = sctx->sni_ocsp_entries[found_idx].box;
        sctx->sni_ocsp_entries[found_idx].box = new_box;
        new_box = NULL;
    } else {
        if (sctx->sni_ocsp_len == sctx->sni_ocsp_cap) {
            size_t ncap = sctx->sni_ocsp_cap ? sctx->sni_ocsp_cap * 2 : 8;
            wing_sni_ocsp_entry_t *ne =
                (wing_sni_ocsp_entry_t *)realloc(sctx->sni_ocsp_entries, ncap * sizeof(wing_sni_ocsp_entry_t));
            if (ne == NULL) {
                st = WING_TLS_ST_ERR;
            } else {
                sctx->sni_ocsp_entries = ne;
                sctx->sni_ocsp_cap = ncap;
            }
        }
        if (st == WING_TLS_ST_OK) {
            char *dom_dup = (char *)malloc(nlen + 1);
            if (dom_dup == NULL) {
                st = WING_TLS_ST_ERR;
            } else {
                memcpy(dom_dup, norm, nlen + 1);
                wing_sni_ocsp_entry_t *slot = &sctx->sni_ocsp_entries[sctx->sni_ocsp_len++];
                slot->domain = dom_dup;
                slot->domain_len = nlen;
                slot->hash = h;
                slot->box = new_box;
                new_box = NULL;
            }
        }
    }
    if (st == WING_TLS_ST_OK && g_ossl.is_boringssl && g_ossl.SSL_CTX_set_ocsp_response != NULL) {
        wing_sni_table_t *tbl = (wing_sni_table_t *)wing_atomic_load_ptr(&sctx->sni_table);
        if (tbl != NULL) {
            void *sub_ctx = sni_table_lookup(tbl, norm, nlen);
            if (sub_ctx != NULL) {
                const uint8_t *resp_ptr = (ocsp_der.len > 0) ? (const uint8_t *)ocsp_der.data : (const uint8_t *)"";
                (void)g_ossl.SSL_CTX_set_ocsp_response(sub_ctx, resp_ptr, (size_t)ocsp_der.len);
            }
        }
    }
    srv_ocsp_unlock(sctx);
    ossl_ocsp_box_free(old_box);
    ossl_ocsp_box_free(new_box);
    free(old_dom);
    ossl_srv_ctx_unref(sctx);
    return st;
}

int64_t wing_tls_server_ctx_open_endpoint(int64_t ctx_handle, int32_t *out_status) {
    wing_ossl_srv_ctx_t *sctx = acquire_srv_ctx(ctx_handle);
    if (sctx == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return -1;
    }
    if (wing_atomic_load_i32(&sctx->published) == 0) {
        srv_edit_lock(sctx);
        wing_atomic_store_i32(&sctx->published, 1);
        srv_edit_unlock(sctx);
    }
    wing_tls_ep_t *ep = (wing_tls_ep_t *)calloc(1, sizeof(wing_tls_ep_t));
    if (ep == NULL) {
        ossl_srv_ctx_unref(sctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
#ifdef _WIN32
    InitializeSRWLock(&ep->io_lock);
#elif !defined(__wasm__)
    if (pthread_mutex_init(&ep->io_lock, NULL) != 0) {
        free(ep);
        ossl_srv_ctx_unref(sctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    ep->io_lock_init = 1;
#endif
    void *def_ctx = wing_atomic_load_ptr(&sctx->default_ssl_ctx);
    ep->in_use = 1;
    ep->kind = WING_TLS_KIND_OPENSSL;
    ep->is_server = 1;
    ep->min_version = sctx->min_version;
    ep->shared_srv_ctx = sctx; /* Transfers our acquired ref to ep */
    memcpy(ep->ticket_policy_hash, sctx->ticket_policy_hash, sizeof(ep->ticket_policy_hash));
    ep->has_ticket_policy = sctx->has_ticket_policy;
    ep->ossl_ctx = def_ctx;

    void *ssl = g_ossl.SSL_new(def_ctx);
    void *rbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    void *wbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    if (ssl == NULL || rbio == NULL || wbio == NULL) {
        if (ssl != NULL) g_ossl.SSL_free(ssl);
        if (rbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(rbio);
        if (wbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(wbio);
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    ep->ossl_ssl = ssl;
    ep->ossl_rbio = rbio;
    ep->ossl_wbio = wbio;
    g_ossl.SSL_set_bio(ep->ossl_ssl, ep->ossl_rbio, ep->ossl_wbio);
    if (g_ossl.SSL_set_post_handshake_auth != NULL) {
        g_ossl.SSL_set_post_handshake_auth(ep->ossl_ssl, 0);
    }
    if (g_ossl.SSL_set_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        (void)g_ossl.SSL_set_ex_data(ep->ossl_ssl, g_ossl.ssl_ex_idx, ep);
    }
    g_ossl.SSL_set_accept_state(ep->ossl_ssl);

    int64_t handle = register_ep_handle(ep);
    if (handle <= 0) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    *out_status = WING_TLS_ST_OK;
    return handle;
}

int64_t wing_tls_server_ctx_retain(int64_t ctx_handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(ctx_handle, &slot, &gen)) return -1;
    ctx_locks_ensure_init();
    int64_t res = -1;
    srv_shard_lock(slot);
    wing_ossl_srv_ctx_t *sctx = g_srv_ctxs[slot];
    if (sctx != NULL && sctx->generation == gen && sctx->handle_refs > 0 && sctx->handle_refs < UINT32_MAX) {
        sctx->handle_refs++;
        res = ctx_handle;
    }
    srv_shard_unlock(slot);
    return res;
}

void wing_tls_server_ctx_close(int64_t ctx_handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(ctx_handle, &slot, &gen)) return;
    ctx_locks_ensure_init();
    wing_ossl_srv_ctx_t *drop = NULL;
    srv_shard_lock(slot);
    wing_ossl_srv_ctx_t *sctx = g_srv_ctxs[slot];
    if (sctx != NULL && sctx->generation == gen && sctx->handle_refs > 0) {
        sctx->handle_refs--;
        if (sctx->handle_refs == 0) {
            g_srv_ctxs[slot] = NULL;
            drop = sctx;
        }
    }
    srv_shard_unlock(slot);
    if (drop != NULL) ossl_srv_ctx_unref(drop);
}

/* ---- Shared OpenSSL Client Context (Per-Target + Session Resumption) --- */

static uint64_t cli_sess_cache_key(const char *norm, size_t nlen, uint16_t port, const uint8_t *alpn_wire,
                                   size_t alpn_len) {
    uint64_t h = wing_fnv1a_64(norm, nlen);
    uint8_t pbytes[2] = {(uint8_t)(port >> 8), (uint8_t)(port & 0xFFu)};
    for (int i = 0; i < 2; i++) {
        h ^= pbytes[i];
        h *= 1099511628211ULL;
    }
    for (size_t i = 0; i < alpn_len; i++) {
        h ^= alpn_wire[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int ossl_cli_new_sess_cb(void *ssl, void *sess) {
    if (ssl == NULL || sess == NULL || g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) return 0;
    const wing_tls_ep_t *ep = (const wing_tls_ep_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
    if (ep == NULL || ep->shared_cli_ctx == NULL || !ep->shared_cli_ctx->enable_session_cache) return 0;
    if (ep->sni[0] == '\0') return 0;
    wing_ossl_cli_ctx_t *cctx = ep->shared_cli_ctx;
    char norm[257];
    size_t nlen = wing_norm_domain((const uint8_t *)ep->sni, strlen(ep->sni), norm, sizeof(norm));
    if (nlen == 0) return 0;
    uint64_t h = cli_sess_cache_key(norm, nlen, ep->port, ep->alpn_wire, ep->alpn_wire_len);

    void *stored = sess;
    int took_orig = 1;
    if (g_ossl.SSL_SESSION_dup != NULL) {
        /* Duplicate so SSL_free() without SSL_shutdown cannot mark the cached session non-resumable. */
        stored = g_ossl.SSL_SESSION_dup(sess);
        if (stored == NULL) return 0;
        took_orig = 0;
    } else if (g_ossl.i2d_SSL_SESSION != NULL && g_ossl.d2i_SSL_SESSION != NULL) {
        int der_len = g_ossl.i2d_SSL_SESSION(sess, NULL);
        if (der_len > 0 && der_len <= 65536) {
            uint8_t stack_buf[4096];
            uint8_t *heap_buf = NULL;
            uint8_t *buf = stack_buf;
            if ((size_t)der_len > sizeof(stack_buf)) {
                heap_buf = (uint8_t *)malloc((size_t)der_len);
                buf = heap_buf;
            }
            if (buf != NULL) {
                unsigned char *wr = buf;
                int wrote = g_ossl.i2d_SSL_SESSION(sess, &wr);
                if (wrote == der_len) {
                    const unsigned char *rd = buf;
                    void *cloned = g_ossl.d2i_SSL_SESSION(NULL, &rd, (long)wrote);
                    if (cloned != NULL) {
                        stored = cloned;
                        took_orig = 0;
                    }
                }
                wing_tls_zeroize(buf, (size_t)der_len);
                free(heap_buf);
            }
        }
        if (took_orig) return 0;
    }

    void *evicted = NULL;
    cli_sess_lock(cctx);
    int dst_idx = -1;
    uint64_t oldest_seq = UINT64_MAX;
    for (int i = 0; i < WING_TLS_CLI_SESS_CACHE_CAP; i++) {
        if (cctx->sess_cache[i].sess == NULL) {
            dst_idx = i;
            break;
        }
        if (cctx->sess_cache[i].seq < oldest_seq) {
            oldest_seq = cctx->sess_cache[i].seq;
            dst_idx = i;
        }
    }
    if (dst_idx >= 0) {
        evicted = cctx->sess_cache[dst_idx].sess;
        memcpy(cctx->sess_cache[dst_idx].sni, norm, nlen + 1);
        cctx->sess_cache[dst_idx].port = ep->port;
        cctx->sess_cache[dst_idx].alpn_wire_len = ep->alpn_wire_len;
        if (ep->alpn_wire_len > 0) memcpy(cctx->sess_cache[dst_idx].alpn_wire, ep->alpn_wire, ep->alpn_wire_len);
        cctx->sess_cache[dst_idx].hash = h;
        cctx->sess_cache[dst_idx].sess = stored;
        cctx->sess_cache[dst_idx].seq = ++cctx->sess_seq;
    }
    cli_sess_unlock(cctx);
    if (dst_idx < 0 && !took_orig && g_ossl.SSL_SESSION_free != NULL) {
        g_ossl.SSL_SESSION_free(stored);
    }
    if (evicted != NULL && g_ossl.SSL_SESSION_free != NULL) g_ossl.SSL_SESSION_free(evicted);
    return (dst_idx >= 0 && took_orig) ? 1 : 0;
}

static void *cli_ctx_pop_session(wing_ossl_cli_ctx_t *cctx, const char *sni, uint16_t port, const uint8_t *alpn_wire,
                                 size_t alpn_len) {
    if (cctx == NULL || !cctx->enable_session_cache || sni == NULL || sni[0] == '\0') return NULL;
    char norm[257];
    size_t nlen = wing_norm_domain((const uint8_t *)sni, strlen(sni), norm, sizeof(norm));
    if (nlen == 0) return NULL;
    uint64_t h = cli_sess_cache_key(norm, nlen, port, alpn_wire, alpn_len);

    void *found = NULL;
    cli_sess_lock(cctx);
    int best = -1;
    uint64_t best_seq = 0;
    for (int i = 0; i < WING_TLS_CLI_SESS_CACHE_CAP; i++) {
        wing_cli_sess_entry_t *e = &cctx->sess_cache[i];
        if (e->sess != NULL && e->hash == h && e->port == port && e->alpn_wire_len == alpn_len &&
            (alpn_len == 0 || memcmp(e->alpn_wire, alpn_wire, alpn_len) == 0) && strcmp(e->sni, norm) == 0 &&
            e->seq >= best_seq) {
            best_seq = e->seq;
            best = i;
        }
    }
    if (best >= 0) {
        found = cctx->sess_cache[best].sess;
        cctx->sess_cache[best].sess = NULL;
        cctx->sess_cache[best].sni[0] = '\0';
        cctx->sess_cache[best].port = 0;
        cctx->sess_cache[best].alpn_wire_len = 0;
        cctx->sess_cache[best].hash = 0;
        cctx->sess_cache[best].seq = 0;
    }
    cli_sess_unlock(cctx);
    return found;
}

static void ossl_cli_ctx_destroy(wing_ossl_cli_ctx_t *cctx) {
    if (cctx == NULL) return;
    for (int i = 0; i < WING_TLS_CLI_SESS_CACHE_CAP; i++) {
        if (cctx->sess_cache[i].sess != NULL && g_ossl.SSL_SESSION_free != NULL) {
            g_ossl.SSL_SESSION_free(cctx->sess_cache[i].sess);
            cctx->sess_cache[i].sess = NULL;
        }
    }
    if (cctx->ssl_ctx != NULL) g_ossl.SSL_CTX_free(cctx->ssl_ctx);
    free_zero_cstr(&cctx->keylog_file);
#if !defined(_WIN32) && !defined(__wasm__)
    pthread_mutex_destroy(&cctx->edit_lock);
    pthread_mutex_destroy(&cctx->sess_lock);
#endif
    free(cctx);
}

static void ossl_cli_ctx_unref(wing_ossl_cli_ctx_t *cctx) {
    if (cctx == NULL) return;
    if (wing_atomic_add_i32(&cctx->total_refs, -1) == 0) {
        ossl_cli_ctx_destroy(cctx);
    }
}

static wing_ossl_cli_ctx_t *acquire_cli_ctx(int64_t handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(handle, &slot, &gen)) return NULL;
    ctx_locks_ensure_init();
    cli_shard_lock(slot);
    wing_ossl_cli_ctx_t *cctx = g_cli_ctxs[slot];
    if (cctx != NULL && cctx->generation == gen && cctx->handle_refs > 0) {
        (void)wing_atomic_add_i32(&cctx->total_refs, 1);
    } else {
        cctx = NULL;
    }
    cli_shard_unlock(slot);
    return cctx;
}

int64_t wing_tls_client_ctx_create(int32_t min_version, int32_t flags, wing_tls_ro alpn_wire, wing_tls_ro ca_file,
                                   wing_tls_ro cert_pem_file, wing_tls_ro key_pem_file, wing_tls_ro keylog_file,
                                   int32_t *out_status) {
    if (!ossl_probe()) {
        *out_status = WING_TLS_ST_UNAVAILABLE;
        return -1;
    }
    if (alpn_wire.len < 0 || alpn_wire.len > 64 || (alpn_wire.len > 0 && alpn_wire.data == NULL)) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    char ca_buf[4096];
    char cert_buf[4096];
    char key_buf[4096];
    if (!copy_cstr_ro(ca_buf, sizeof(ca_buf), ca_file) || !copy_cstr_ro(cert_buf, sizeof(cert_buf), cert_pem_file) ||
        !copy_cstr_ro(key_buf, sizeof(key_buf), key_pem_file)) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    int has_cert = cert_buf[0] != '\0';
    int has_key = key_buf[0] != '\0';
    if (has_cert != has_key) {
        *out_status = WING_TLS_ST_HS_ERR;
        return -1;
    }
    wing_ossl_cli_ctx_t *cctx = (wing_ossl_cli_ctx_t *)calloc(1, sizeof(wing_ossl_cli_ctx_t));
    if (cctx == NULL) {
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
#ifdef _WIN32
    InitializeSRWLock(&cctx->edit_lock);
    InitializeSRWLock(&cctx->sess_lock);
#elif !defined(__wasm__)
    pthread_mutex_init(&cctx->edit_lock, NULL);
    pthread_mutex_init(&cctx->sess_lock, NULL);
#endif
    cctx->handle_refs = 1;
    cctx->total_refs = 1;
    cctx->min_version = (min_version == WING_TLS_MIN_TLS12) ? WING_TLS_MIN_TLS12 : WING_TLS_MIN_TLS13;
    cctx->insecure_skip_verify = (flags & WING_TLS_FLAG_INSECURE_SKIP_VERIFY) != 0 ? 1 : 0;
    cctx->use_system_roots = (flags & WING_TLS_FLAG_NO_SYSTEM_ROOTS) == 0 ? 1 : 0;
    cctx->enable_session_cache = (flags & WING_TLS_FLAG_NO_SESSION_CACHE) == 0 ? 1 : 0;
    cctx->enable_pq_hybrid = (flags & WING_TLS_FLAG_ENABLE_PQ_HYBRID) != 0 ? 1 : 0;
    if (alpn_wire.len > 0) {
        memcpy(cctx->alpn_wire, alpn_wire.data, (size_t)alpn_wire.len);
        cctx->alpn_wire_len = (size_t)alpn_wire.len;
    }
    if (keylog_file.len > 0) {
        cctx->keylog_file = dup_cstr_ro(keylog_file, 4095);
        if (cctx->keylog_file == NULL) {
            ossl_cli_ctx_destroy(cctx);
            *out_status = WING_TLS_ST_ERR;
            return -1;
        }
    }

    const void *meth = g_ossl.TLS_client_method();
    if (meth == NULL || (cctx->ssl_ctx = g_ossl.SSL_CTX_new(meth)) == NULL) {
        ossl_cli_ctx_destroy(cctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    if (!ossl_configure_ctx_common(cctx->ssl_ctx, 0, cctx->min_version, !cctx->enable_session_cache,
                                   cctx->enable_pq_hybrid, cctx->alpn_wire, cctx->alpn_wire_len)) {
        ossl_cli_ctx_destroy(cctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    if (has_cert && has_key) {
        if (g_ossl.SSL_CTX_use_certificate_chain_file(cctx->ssl_ctx, cert_buf) != 1 ||
            g_ossl.SSL_CTX_use_PrivateKey_file(cctx->ssl_ctx, key_buf, OSSL_FILETYPE_PEM) != 1 ||
            g_ossl.SSL_CTX_check_private_key(cctx->ssl_ctx) != 1) {
            ossl_cli_ctx_destroy(cctx);
            *out_status = WING_TLS_ST_HS_ERR;
            return -1;
        }
    }
    if (cctx->insecure_skip_verify) {
        g_ossl.SSL_CTX_set_verify(cctx->ssl_ctx, OSSL_SSL_VERIFY_NONE, NULL);
    } else {
        if (ca_buf[0] != '\0') {
            if (g_ossl.SSL_CTX_load_verify_locations(cctx->ssl_ctx, ca_buf, NULL) != 1) {
                ossl_cli_ctx_destroy(cctx);
                *out_status = WING_TLS_ST_VERIFY_ERR;
                return -1;
            }
        } else if (cctx->use_system_roots) {
            int roots_ok = (g_ossl.SSL_CTX_set_default_verify_paths(cctx->ssl_ctx) == 1);
#ifdef _WIN32
            if (ossl_load_win_root_store(cctx->ssl_ctx)) roots_ok = 1;
#endif
            if (!roots_ok) {
                if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
                ossl_cli_ctx_destroy(cctx);
                *out_status = WING_TLS_ST_VERIFY_ERR;
                return -1;
            }
        }
        g_ossl.SSL_CTX_set_verify(cctx->ssl_ctx, OSSL_SSL_VERIFY_PEER, NULL);
    }
    if (cctx->enable_session_cache && g_ossl.SSL_CTX_sess_set_new_cb != NULL) {
        ossl_ctx_set_cache_mode(cctx->ssl_ctx, OSSL_SESS_CACHE_CLIENT | OSSL_SESS_CACHE_NO_INTERNAL);
        g_ossl.SSL_CTX_sess_set_new_cb(cctx->ssl_ctx, ossl_cli_new_sess_cb);
    }
    if (cctx->keylog_file != NULL && g_ossl.SSL_CTX_set_keylog_callback != NULL) {
        cctx->keylog_cb_active = 1;
        g_ossl.SSL_CTX_set_keylog_callback(cctx->ssl_ctx, ossl_keylog_cb);
    }

    ctx_locks_ensure_init();
    for (size_t i = 0; i < WING_TLS_MAX_CTX_HANDLES; i++) {
        cli_shard_lock(i);
        if (g_cli_ctxs[i] == NULL) {
            g_cli_ctx_gens[i] = (g_cli_ctx_gens[i] + 1U) & 0x7FFFFFFFU;
            if (g_cli_ctx_gens[i] == 0U) g_cli_ctx_gens[i] = 1U;
            cctx->generation = g_cli_ctx_gens[i];
            cctx->slot_idx = i;
            g_cli_ctxs[i] = cctx;
            uint32_t gen = cctx->generation;
            cli_shard_unlock(i);
            *out_status = WING_TLS_ST_OK;
            return (int64_t)(((uint64_t)gen << 16) | (uint64_t)(i + 1));
        }
        cli_shard_unlock(i);
    }
    ossl_cli_ctx_destroy(cctx);
    *out_status = WING_TLS_ST_ERR;
    return -1;
}

static void *ossl_build_client_ssl_ctx_cow(const wing_ossl_cli_ctx_t *cctx, void *old_ctx) {
    const void *meth = g_ossl.TLS_client_method();
    if (meth == NULL) return NULL;
    void *ctx = g_ossl.SSL_CTX_new(meth);
    if (ctx == NULL) return NULL;
    if (!ossl_configure_ctx_common(ctx, 0, cctx->min_version, !cctx->enable_session_cache, cctx->enable_pq_hybrid,
                                   cctx->alpn_wire, cctx->alpn_wire_len)) {
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    if (cctx->groups[0] != '\0' && !ossl_ctx_set_groups(ctx, cctx->groups)) {
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        g_ossl.SSL_CTX_free(ctx);
        return NULL;
    }
    void *store = g_ossl.SSL_CTX_get_cert_store(old_ctx);
    if (store != NULL) {
        g_ossl.SSL_CTX_set1_cert_store(ctx, store);
    }
    g_ossl.SSL_CTX_set_verify(ctx, cctx->insecure_skip_verify ? OSSL_SSL_VERIFY_NONE : OSSL_SSL_VERIFY_PEER, NULL);
    if (cctx->enable_session_cache && g_ossl.SSL_CTX_sess_set_new_cb != NULL) {
        ossl_ctx_set_cache_mode(ctx, OSSL_SESS_CACHE_CLIENT | OSSL_SESS_CACHE_NO_INTERNAL);
        g_ossl.SSL_CTX_sess_set_new_cb(ctx, ossl_cli_new_sess_cb);
    }
    if ((cctx->keylog_file != NULL || cctx->keylog_cb_active) && g_ossl.SSL_CTX_set_keylog_callback != NULL) {
        g_ossl.SSL_CTX_set_keylog_callback(ctx, ossl_keylog_cb);
    }
    return ctx;
}

int32_t wing_tls_client_ctx_set_groups(int64_t ctx_handle, wing_tls_ro groups) {
    char gbuf[128];
    if (!copy_cstr_ro(gbuf, sizeof(gbuf), groups) || gbuf[0] == '\0') return WING_TLS_ST_ERR;
    wing_ossl_cli_ctx_t *cctx = acquire_cli_ctx(ctx_handle);
    if (cctx == NULL) return WING_TLS_ST_CLOSED;
    cli_edit_lock(cctx);
    int ok = (cctx->ssl_ctx != NULL && ossl_ctx_set_groups(cctx->ssl_ctx, gbuf));
    if (ok) {
        memcpy(cctx->groups, gbuf, sizeof(cctx->groups));
    } else if (g_ossl.ERR_clear_error != NULL) {
        g_ossl.ERR_clear_error();
    }
    cli_edit_unlock(cctx);
    ossl_cli_ctx_unref(cctx);
    return ok ? WING_TLS_ST_OK : WING_TLS_ST_ERR;
}

int32_t wing_tls_client_ctx_add_ca_pem(int64_t ctx_handle, wing_tls_ro ca_pem) {
    wing_ossl_cli_ctx_t *cctx = acquire_cli_ctx(ctx_handle);
    if (cctx == NULL) return WING_TLS_ST_CLOSED;
    cli_edit_lock(cctx);
    int ok = ossl_load_ca_pem(cctx->ssl_ctx, ca_pem);
    cli_edit_unlock(cctx);
    ossl_cli_ctx_unref(cctx);
    return ok ? WING_TLS_ST_OK : WING_TLS_ST_VERIFY_ERR;
}

int32_t wing_tls_client_ctx_set_client_cert_pem(int64_t ctx_handle, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    wing_ossl_cli_ctx_t *cctx = acquire_cli_ctx(ctx_handle);
    if (cctx == NULL) return WING_TLS_ST_CLOSED;
    int32_t st = WING_TLS_ST_HS_ERR;
    void *old_ctx = NULL;
    cli_edit_lock(cctx);
    if (cctx->ssl_ctx != NULL && g_ossl.SSL_CTX_get_cert_store != NULL && g_ossl.SSL_CTX_set1_cert_store != NULL) {
        void *new_ctx = ossl_build_client_ssl_ctx_cow(cctx, cctx->ssl_ctx);
        if (new_ctx == NULL) {
            st = WING_TLS_ST_ERR;
        } else if (!ossl_load_cert_key_pem(new_ctx, cert_pem, key_pem)) {
            g_ossl.SSL_CTX_free(new_ctx);
            st = WING_TLS_ST_HS_ERR;
        } else {
            old_ctx = cctx->ssl_ctx;
            cctx->ssl_ctx = new_ctx;
            st = WING_TLS_ST_OK;
        }
    } else if (ossl_load_cert_key_pem(cctx->ssl_ctx, cert_pem, key_pem)) {
        st = WING_TLS_ST_OK;
    }
    cli_edit_unlock(cctx);
    if (old_ctx != NULL) {
        /* Existing SSL* handles retain their own SSL_CTX refcount via SSL_new(). */
        g_ossl.SSL_CTX_free(old_ctx);
    }
    ossl_cli_ctx_unref(cctx);
    return st;
}

int64_t wing_tls_client_ctx_open_endpoint(int64_t ctx_handle, wing_tls_ro server_name, int32_t is_ip_literal,
                                          wing_tls_ro alpn_wire, int32_t *out_status) {
    wing_ossl_cli_ctx_t *cctx = acquire_cli_ctx(ctx_handle);
    if (cctx == NULL) {
        *out_status = WING_TLS_ST_CLOSED;
        return -1;
    }
    if (alpn_wire.len < 0 || alpn_wire.len > 64 || (alpn_wire.len > 0 && alpn_wire.data == NULL)) {
        ossl_cli_ctx_unref(cctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    wing_tls_ep_t *ep = (wing_tls_ep_t *)calloc(1, sizeof(wing_tls_ep_t));
    if (ep == NULL) {
        ossl_cli_ctx_unref(cctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
#ifdef _WIN32
    InitializeSRWLock(&ep->io_lock);
#elif !defined(__wasm__)
    if (pthread_mutex_init(&ep->io_lock, NULL) != 0) {
        free(ep);
        ossl_cli_ctx_unref(cctx);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    ep->io_lock_init = 1;
#endif
    ep->in_use = 1;
    ep->kind = WING_TLS_KIND_OPENSSL;
    ep->is_server = 0;
    ep->min_version = cctx->min_version;
    ep->insecure_skip_verify = cctx->insecure_skip_verify;
    ep->server_is_ip_literal = is_ip_literal ? 1 : 0;
    ep->shared_cli_ctx = cctx; /* Transfers acquired ref */
    if (!copy_cstr_ro(ep->sni, sizeof(ep->sni), server_name)) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_VERIFY_ERR;
        return -1;
    }
    if (alpn_wire.len > 0) {
        memcpy(ep->alpn_wire, alpn_wire.data, (size_t)alpn_wire.len);
        ep->alpn_wire_len = (size_t)alpn_wire.len;
    } else if (cctx->alpn_wire_len > 0) {
        memcpy(ep->alpn_wire, cctx->alpn_wire, cctx->alpn_wire_len);
        ep->alpn_wire_len = cctx->alpn_wire_len;
    }

    cli_edit_lock(cctx);
    void *cli_ssl_ctx = cctx->ssl_ctx;
    ep->ossl_ctx = cli_ssl_ctx;
    void *ssl = g_ossl.SSL_new(cli_ssl_ctx);
    cli_edit_unlock(cctx);
    void *rbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    void *wbio = g_ossl.BIO_new(g_ossl.BIO_s_mem());
    if (ssl == NULL || rbio == NULL || wbio == NULL) {
        if (ssl != NULL) g_ossl.SSL_free(ssl);
        if (rbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(rbio);
        if (wbio != NULL && g_ossl.BIO_free != NULL) g_ossl.BIO_free(wbio);
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    ep->ossl_ssl = ssl;
    ep->ossl_rbio = rbio;
    ep->ossl_wbio = wbio;
    g_ossl.SSL_set_bio(ep->ossl_ssl, ep->ossl_rbio, ep->ossl_wbio);
    if (g_ossl.SSL_set_post_handshake_auth != NULL) {
        g_ossl.SSL_set_post_handshake_auth(ep->ossl_ssl, 0);
    }
    if (g_ossl.SSL_set_ex_data != NULL && g_ossl.ssl_ex_idx >= 0) {
        (void)g_ossl.SSL_set_ex_data(ep->ossl_ssl, g_ossl.ssl_ex_idx, ep);
    }
    g_ossl.SSL_set_connect_state(ep->ossl_ssl);
    int host_st = ossl_configure_client_host(ep);
    if (host_st != WING_TLS_ST_OK) {
        wing_tls_ep_destroy(ep);
        *out_status = host_st;
        return -1;
    }
    if (ep->alpn_wire_len > 0) {
        (void)g_ossl.SSL_set_alpn_protos(ep->ossl_ssl, ep->alpn_wire, (unsigned int)ep->alpn_wire_len);
    }
    if (cctx->enable_session_cache && g_ossl.SSL_set_session != NULL && g_ossl.SSL_SESSION_free != NULL) {
        void *sess = cli_ctx_pop_session(cctx, ep->sni, ep->port, ep->alpn_wire, ep->alpn_wire_len);
        if (sess != NULL) {
            (void)g_ossl.SSL_set_session(ep->ossl_ssl, sess);
            g_ossl.SSL_SESSION_free(sess);
        }
    }

    int64_t handle = register_ep_handle(ep);
    if (handle <= 0) {
        wing_tls_ep_destroy(ep);
        *out_status = WING_TLS_ST_ERR;
        return -1;
    }
    *out_status = WING_TLS_ST_OK;
    return handle;
}

int64_t wing_tls_client_ctx_retain(int64_t ctx_handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(ctx_handle, &slot, &gen)) return -1;
    ctx_locks_ensure_init();
    int64_t res = -1;
    cli_shard_lock(slot);
    wing_ossl_cli_ctx_t *cctx = g_cli_ctxs[slot];
    if (cctx != NULL && cctx->generation == gen && cctx->handle_refs > 0 && cctx->handle_refs < UINT32_MAX) {
        cctx->handle_refs++;
        res = ctx_handle;
    }
    cli_shard_unlock(slot);
    return res;
}

void wing_tls_client_ctx_close(int64_t ctx_handle) {
    size_t slot = 0;
    uint32_t gen = 0;
    if (!decode_ctx_handle(ctx_handle, &slot, &gen)) return;
    ctx_locks_ensure_init();
    wing_ossl_cli_ctx_t *drop = NULL;
    cli_shard_lock(slot);
    wing_ossl_cli_ctx_t *cctx = g_cli_ctxs[slot];
    if (cctx != NULL && cctx->generation == gen && cctx->handle_refs > 0) {
        cctx->handle_refs--;
        if (cctx->handle_refs == 0) {
            g_cli_ctxs[slot] = NULL;
            drop = cctx;
        }
    }
    cli_shard_unlock(slot);
    if (drop != NULL) ossl_cli_ctx_unref(drop);
}

/* ---- Endpoint Inspection & Process-Wide Ticket Key Helpers ------------- */

int64_t wing_tls_backend_client_sni(int64_t handle, wing_tls_rw dst) {
    if (dst.data == NULL || dst.len <= 0) return 0;
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    int64_t res = 0;
    ep_io_lock(ep);
    if (!ep->closed && ep->is_server && ep->kind == WING_TLS_KIND_OPENSSL) {
        if (ep->sni[0] == '\0' && ep->ossl_ssl != NULL && g_ossl.SSL_get_servername != NULL) {
            const char *sn = g_ossl.SSL_get_servername(ep->ossl_ssl, OSSL_TLSEXT_NAMETYPE_HOST_NAME);
            if (sn != NULL && sn[0] != '\0') {
                (void)wing_norm_domain((const uint8_t *)sn, strlen(sn), ep->sni, sizeof(ep->sni));
            }
        }
        size_t slen = strlen(ep->sni);
        if (slen > 0) {
            size_t take = slen < (size_t)dst.len ? slen : (size_t)dst.len;
            memcpy(dst.data, ep->sni, take);
            res = (int64_t)take;
        }
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int32_t wing_tls_backend_session_reused(int64_t handle) {
    wing_tls_ep_t *ep = acquire_ep(handle);
    if (ep == NULL) return 0;
    ep_io_lock(ep);
    int32_t res = 0;
    if (!ep->closed && ep->kind == WING_TLS_KIND_OPENSSL) {
        if (ep->session_reused) {
            res = 1;
        } else if (ep->established && ep->ossl_ssl != NULL && g_ossl.SSL_session_reused != NULL) {
            ep->session_reused = g_ossl.SSL_session_reused(ep->ossl_ssl) != 0 ? 1 : 0;
            res = ep->session_reused;
        }
    }
    ep_io_unlock(ep);
    release_ep(ep);
    return res;
}

int32_t wing_tls_openssl_supports_mlkem(void) {
    if (!ossl_probe()) return 0;
    return (g_ossl.is_boringssl || g_ossl.version_num >= 0x30500000UL) ? 1 : 0;
}

int32_t wing_tls_set_process_ticket_keys(wing_tls_ro keys) {
    if (keys.data == NULL || (keys.len != 48 && keys.len != 80)) return 0;
    uint8_t next80[80];
    uint8_t next48[48];
    if (keys.len == 80) {
        memcpy(next80, keys.data, 80);
        memcpy(next48 + 0, keys.data + 0, 16);
        memcpy(next48 + 16, keys.data + 16, 16);
        memcpy(next48 + 32, keys.data + 48, 16);
    } else {
        if (!ossl_probe()) return 0;
        memcpy(next48, keys.data, 48);
        /* Expand 48B key into distinct domain-separated 32B HMAC and AES-256 keys. */
        memcpy(next80, keys.data, 16);
        int ok_exp = ossl_sha256_parts("wing-tls-ticket-hmac-v1", 23, keys.data, 48, NULL, 0, next80 + 16) &&
                     ossl_sha256_parts("wing-tls-ticket-aes-v1", 22, keys.data, 48, NULL, 0, next80 + 48);
        if (!ok_exp) {
            wing_tls_zeroize(next80, sizeof(next80));
            wing_tls_zeroize(next48, sizeof(next48));
            return 0;
        }
    }
    ticket_key_lock();
    if (g_ossl_ticket_keys_init) {
        memcpy(g_ossl_prev_ticket_keys80, g_ossl_ticket_keys80, 80);
        g_ossl_ticket_keys_has_prev = 1;
    }
    memcpy(g_ossl_ticket_keys80, next80, 80);
    memcpy(g_ossl_ticket_keys48, next48, 48);
    g_ossl_ticket_keys_init = 1;
    ticket_key_unlock();
    wing_tls_zeroize(next80, sizeof(next80));
    wing_tls_zeroize(next48, sizeof(next48));
    return 1;
}

/* ---- Native QUIC Packet Crypto & QUIC-TLS (RFC 9001, Issue #100) ------- */

#define WING_EVP_CTRL_GCM_SET_IVLEN 0x9
#define WING_EVP_CTRL_GCM_GET_TAG 0x10
#define WING_EVP_CTRL_GCM_SET_TAG 0x11

#define WING_QUIC_TLS_ST_WANT_MORE 0
#define WING_QUIC_TLS_ST_NEED_SNI 1
#define WING_QUIC_TLS_ST_ESTABLISHED 2
#define WING_QUIC_TLS_ST_ERROR (-1)

#define WING_QUIC_TLS_MAX_SLOTS 4096
#define WING_QUIC_TLS_MAX_SECRETS 16

#define WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND 2001
#define WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD 2002
#define WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD 2003
#define WING_OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET 2004
#define WING_OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS 2005
#define WING_OSSL_FUNC_SSL_QUIC_TLS_ALERT 2006

#if defined(__wasm__)

int32_t wing_quic_crypto_available(void) { return 0; }
int32_t wing_quic_tls_available(void) { return 0; }
int32_t wing_quic_crypto_fips_active(void) { return 0; }
int32_t wing_quic_crypto_rand_bytes(wing_tls_rw dst) {
    if (dst.data != NULL && dst.len > 0) wing_tls_zeroize(dst.data, (size_t)dst.len);
    return 0;
}
int64_t wing_quic_crypto_hkdf_extract(int32_t hash_id, wing_tls_ro salt, wing_tls_ro ikm, wing_tls_rw out) {
    (void)hash_id;
    (void)salt;
    (void)ikm;
    (void)out;
    return 0;
}
int32_t wing_quic_crypto_hkdf_expand_label(int32_t hash_id, wing_tls_ro secret, wing_tls_ro label, wing_tls_ro ctx,
                                           wing_tls_rw out) {
    (void)hash_id;
    (void)secret;
    (void)label;
    (void)ctx;
    (void)out;
    return 0;
}
int32_t wing_quic_crypto_aead_seal(uint16_t cipher_suite, wing_tls_ro key, wing_tls_ro nonce, wing_tls_ro aad,
                                   wing_tls_rw ct_inplace, wing_tls_rw out_tag16) {
    (void)cipher_suite;
    (void)key;
    (void)nonce;
    (void)aad;
    (void)ct_inplace;
    (void)out_tag16;
    return 0;
}
int32_t wing_quic_crypto_aead_open(uint16_t cipher_suite, wing_tls_ro key, wing_tls_ro nonce, wing_tls_ro aad,
                                   wing_tls_ro ct, wing_tls_ro tag16, wing_tls_rw out_pt) {
    (void)cipher_suite;
    (void)key;
    (void)nonce;
    (void)aad;
    (void)ct;
    (void)tag16;
    if (out_pt.data != NULL && out_pt.len > 0) wing_tls_zeroize(out_pt.data, (size_t)out_pt.len);
    return 0;
}
int32_t wing_quic_crypto_hp_mask(uint16_t cipher_suite, wing_tls_ro hp_key, wing_tls_ro sample16,
                                 wing_tls_rw out_mask5) {
    (void)cipher_suite;
    (void)hp_key;
    (void)sample16;
    (void)out_mask5;
    return 0;
}
int64_t wing_quic_crypto_hp_mask_batch(uint16_t cipher_suite, wing_tls_ro hp_key, wing_tls_ro samples, int64_t count,
                                       wing_tls_rw out_masks) {
    (void)cipher_suite;
    (void)hp_key;
    (void)samples;
    (void)count;
    (void)out_masks;
    return 0;
}
int64_t wing_quic_tls_open_client(wing_tls_ro sni, wing_tls_ro alpn_wire, wing_tls_ro local_tp, wing_tls_ro trust_pem,
                                  int32_t use_system_roots, int32_t insecure_skip_verify, uint16_t preferred_group) {
    (void)sni;
    (void)alpn_wire;
    (void)local_tp;
    (void)trust_pem;
    (void)use_system_roots;
    (void)insecure_skip_verify;
    (void)preferred_group;
    return 0;
}
int64_t wing_quic_tls_open_server(wing_tls_ro alpn_wire, wing_tls_ro local_tp, int32_t defer_sni, wing_tls_ro cert_pem,
                                  wing_tls_ro key_pem, int32_t enable_pq_hybrid) {
    (void)alpn_wire;
    (void)local_tp;
    (void)defer_sni;
    (void)cert_pem;
    (void)key_pem;
    (void)enable_pq_hybrid;
    return 0;
}
void wing_quic_tls_close(int64_t handle) { (void)handle; }
int32_t wing_quic_tls_set_credentials_pem(int64_t handle, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    (void)handle;
    (void)cert_pem;
    (void)key_pem;
    return WING_QUIC_TLS_ST_ERROR;
}
int32_t wing_quic_tls_start(int64_t handle) {
    (void)handle;
    return WING_QUIC_TLS_ST_ERROR;
}
int32_t wing_quic_tls_provide_crypto(int64_t handle, int32_t level, wing_tls_ro data) {
    (void)handle;
    (void)level;
    (void)data;
    return WING_QUIC_TLS_ST_ERROR;
}
int64_t wing_quic_tls_drain_crypto(int64_t handle, int32_t level, wing_tls_rw dst) {
    (void)handle;
    (void)level;
    (void)dst;
    return 0;
}
int64_t wing_quic_tls_take_secret(int64_t handle, int32_t *out_level, int32_t *out_is_write, uint16_t *out_cipher,
                                  wing_tls_rw out_sec) {
    (void)handle;
    (void)out_level;
    (void)out_is_write;
    (void)out_cipher;
    (void)out_sec;
    return 0;
}
int64_t wing_quic_tls_peer_tp(int64_t handle, wing_tls_rw dst) {
    (void)handle;
    (void)dst;
    return 0;
}
int64_t wing_quic_tls_negotiated_alpn(int64_t handle, wing_tls_rw dst) {
    (void)handle;
    (void)dst;
    return 0;
}
int64_t wing_quic_tls_client_sni(int64_t handle, wing_tls_rw dst) {
    (void)handle;
    (void)dst;
    return 0;
}
int32_t wing_quic_tls_selected_group(int64_t handle) {
    (void)handle;
    return 0;
}
int32_t wing_quic_tls_last_alert(int64_t handle) {
    (void)handle;
    return 0;
}

#else

int32_t wing_quic_crypto_available(void) {
    if (!ossl_probe()) return 0;
    return g_ossl.quic_crypto_available ? 1 : 0;
}

int32_t wing_quic_tls_available(void) {
    if (!ossl_probe()) return 0;
    return (g_ossl.quic_crypto_available && g_ossl.quic_tls_mode != 0) ? 1 : 0;
}

int32_t wing_quic_crypto_fips_active(void) {
    if (!ossl_probe()) return 0;
    if (g_ossl.FIPS_mode != NULL) {
        return g_ossl.FIPS_mode() != 0 ? 1 : 0;
    }
    if (g_ossl.EVP_default_properties_is_fips_enabled != NULL) {
        return g_ossl.EVP_default_properties_is_fips_enabled(NULL) != 0 ? 1 : 0;
    }
    return 0;
}

int32_t wing_quic_crypto_rand_bytes(wing_tls_rw dst) {
    if (dst.data == NULL || dst.len <= 0) return 0;
    if (!ossl_probe() || !g_ossl.quic_crypto_available || g_ossl.RAND_bytes == NULL) {
        wing_tls_zeroize(dst.data, (size_t)dst.len);
        return 0;
    }
    int64_t off = 0;
    while (off < dst.len) {
        int64_t rem = dst.len - off;
        int chunk = rem > 0x7FFFFFFF ? 0x7FFFFFFF : (int)rem;
        if (g_ossl.RAND_bytes(dst.data + off, chunk) != 1) {
            wing_tls_zeroize(dst.data, (size_t)dst.len);
            return 0;
        }
        off += chunk;
    }
    return 1;
}

static const void *quic_evp_md(int32_t hash_id, int *out_hlen) {
    if (hash_id == 0) {
        *out_hlen = 32;
        return g_ossl.EVP_sha256();
    }
    if (hash_id == 1) {
        *out_hlen = 48;
        return g_ossl.EVP_sha384();
    }
    return NULL;
}

int64_t wing_quic_crypto_hkdf_extract(int32_t hash_id, wing_tls_ro salt, wing_tls_ro ikm, wing_tls_rw out) {
    if (!ossl_probe() || !g_ossl.quic_crypto_available || out.data == NULL) return 0;
    int hlen = 0;
    const void *md = quic_evp_md(hash_id, &hlen);
    if (md == NULL || out.len < hlen) return 0;
    uint8_t zero_salt[48];
    memset(zero_salt, 0, sizeof(zero_salt));
    const uint8_t *s_ptr = (salt.data != NULL && salt.len > 0) ? salt.data : zero_salt;
    int s_len = (salt.data != NULL && salt.len > 0) ? clamp_i32(salt.len) : hlen;
    const uint8_t *i_ptr = (ikm.data != NULL && ikm.len > 0) ? ikm.data : zero_salt;
    size_t i_len = (ikm.data != NULL && ikm.len > 0) ? (size_t)ikm.len : 0;
    unsigned int olen = 0;
    if (g_ossl.HMAC(md, s_ptr, s_len, i_ptr, i_len, out.data, &olen) == NULL || (int)olen != hlen) {
        wing_tls_zeroize(out.data, (size_t)hlen);
        return 0;
    }
    return (int64_t)hlen;
}

int32_t wing_quic_crypto_hkdf_expand_label(int32_t hash_id, wing_tls_ro secret, wing_tls_ro label, wing_tls_ro ctx,
                                           wing_tls_rw out) {
    if (!ossl_probe() || !g_ossl.quic_crypto_available || out.data == NULL || out.len <= 0 || out.len > 65535) {
        return 0;
    }
    if (secret.data == NULL || secret.len <= 0) return 0;
    if (label.len < 0 || label.len > 249 || ctx.len < 0 || ctx.len > 255) return 0;
    int hlen = 0;
    const void *md = quic_evp_md(hash_id, &hlen);
    if (md == NULL) return 0;
    if (out.len > 255 * hlen) return 0;

    uint8_t info[2 + 1 + 6 + 255 + 1 + 255];
    size_t pos = 0;
    uint16_t olen_u16 = (uint16_t)out.len;
    info[pos++] = (uint8_t)(olen_u16 >> 8);
    info[pos++] = (uint8_t)(olen_u16 & 0xFF);
    info[pos++] = (uint8_t)(6 + label.len);
    memcpy(info + pos, "tls13 ", 6);
    pos += 6;
    if (label.len > 0 && label.data != NULL) {
        memcpy(info + pos, label.data, (size_t)label.len);
        pos += (size_t)label.len;
    }
    info[pos++] = (uint8_t)ctx.len;
    if (ctx.len > 0 && ctx.data != NULL) {
        memcpy(info + pos, ctx.data, (size_t)ctx.len);
        pos += (size_t)ctx.len;
    }

    uint8_t t[48];
    uint8_t hmac_in[48 + sizeof(info) + 1];
    size_t t_len = 0;
    int64_t written = 0;
    uint8_t counter = 1;
    int ok = 1;

    while (written < out.len) {
        size_t mlen = 0;
        if (t_len > 0) {
            memcpy(hmac_in, t, t_len);
            mlen += t_len;
        }
        memcpy(hmac_in + mlen, info, pos);
        mlen += pos;
        hmac_in[mlen++] = counter++;
        unsigned int md_len = 0;
        if (g_ossl.HMAC(md, secret.data, clamp_i32(secret.len), hmac_in, mlen, t, &md_len) == NULL ||
            (int)md_len != hlen) {
            ok = 0;
            break;
        }
        t_len = (size_t)hlen;
        int64_t take = out.len - written;
        if (take > hlen) take = hlen;
        memcpy(out.data + written, t, (size_t)take);
        written += take;
    }

    wing_tls_zeroize(t, sizeof(t));
    wing_tls_zeroize(hmac_in, sizeof(hmac_in));
    wing_tls_zeroize(info, sizeof(info));
    if (!ok) wing_tls_zeroize(out.data, (size_t)out.len);
    return ok ? 1 : 0;
}

static const void *quic_evp_gcm_cipher(uint16_t cipher_suite, int64_t *out_key_len) {
    if (cipher_suite == 0x1301) {
        *out_key_len = 16;
        return g_ossl.EVP_aes_128_gcm();
    }
    if (cipher_suite == 0x1302) {
        *out_key_len = 32;
        return g_ossl.EVP_aes_256_gcm();
    }
    return NULL;
}

static const void *quic_evp_ecb_cipher(uint16_t cipher_suite, int64_t *out_key_len) {
    if (cipher_suite == 0x1301) {
        *out_key_len = 16;
        return g_ossl.EVP_aes_128_ecb();
    }
    if (cipher_suite == 0x1302) {
        *out_key_len = 32;
        return g_ossl.EVP_aes_256_ecb();
    }
    return NULL;
}

int32_t wing_quic_crypto_aead_seal(uint16_t cipher_suite, wing_tls_ro key, wing_tls_ro nonce, wing_tls_ro aad,
                                   wing_tls_rw ct_inplace, wing_tls_rw out_tag16) {
    if (!ossl_probe() || !g_ossl.quic_crypto_available) return 0;
    int64_t expected_klen = 0;
    const void *cipher = quic_evp_gcm_cipher(cipher_suite, &expected_klen);
    if (cipher == NULL || key.data == NULL || key.len != expected_klen) return 0;
    if (nonce.data == NULL || nonce.len != 12) return 0;
    if (out_tag16.data == NULL || out_tag16.len < 16) return 0;
    if (ct_inplace.len < 0 || ct_inplace.len > 0x7FFFFFFF) return 0;
    if (aad.len < 0 || aad.len > 0x7FFFFFFF) return 0;

    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (ctx == NULL) return 0;
    int ok = 1;
    int outl = 0;
    int finl = 0;
    ok &= (g_ossl.EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1);
    ok &= (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, WING_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1);
    ok &= (g_ossl.EVP_EncryptInit_ex(ctx, NULL, NULL, key.data, nonce.data) == 1);
    if (ok && aad.len > 0 && aad.data != NULL) {
        ok &= (g_ossl.EVP_EncryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) == 1);
    }
    if (ok && ct_inplace.len > 0 && ct_inplace.data != NULL) {
        ok &= (g_ossl.EVP_EncryptUpdate(ctx, ct_inplace.data, &outl, ct_inplace.data, (int)ct_inplace.len) == 1);
        ok &= (outl == (int)ct_inplace.len);
    }
    if (ok) {
        uint8_t dummy[16];
        ok &= (g_ossl.EVP_EncryptFinal_ex(ctx, dummy, &finl) == 1);
        wing_tls_zeroize(dummy, sizeof(dummy));
    }
    if (ok) {
        ok &= (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, WING_EVP_CTRL_GCM_GET_TAG, 16, out_tag16.data) == 1);
    }
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok) wing_tls_zeroize(out_tag16.data, 16);
    return ok ? 1 : 0;
}

int32_t wing_quic_crypto_aead_open(uint16_t cipher_suite, wing_tls_ro key, wing_tls_ro nonce, wing_tls_ro aad,
                                   wing_tls_ro ct, wing_tls_ro tag16, wing_tls_rw out_pt) {
    if (!ossl_probe() || !g_ossl.quic_crypto_available) {
        if (out_pt.data != NULL && out_pt.len > 0) wing_tls_zeroize(out_pt.data, (size_t)out_pt.len);
        return 0;
    }
    int64_t expected_klen = 0;
    const void *cipher = quic_evp_gcm_cipher(cipher_suite, &expected_klen);
    if (cipher == NULL || key.data == NULL || key.len != expected_klen || nonce.data == NULL || nonce.len != 12 ||
        tag16.data == NULL || tag16.len != 16 || ct.len < 0 || ct.len > 0x7FFFFFFF || out_pt.len < ct.len ||
        aad.len < 0 || aad.len > 0x7FFFFFFF) {
        if (out_pt.data != NULL && out_pt.len > 0) wing_tls_zeroize(out_pt.data, (size_t)out_pt.len);
        return 0;
    }
    if (ct.len > 0 && (ct.data == NULL || out_pt.data == NULL)) return 0;

    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        if (out_pt.data != NULL && ct.len > 0) wing_tls_zeroize(out_pt.data, (size_t)ct.len);
        return 0;
    }
    int ok = 1;
    int outl = 0;
    int finl = 0;
    uint8_t tag_copy[16];
    memcpy(tag_copy, tag16.data, 16);
    ok &= (g_ossl.EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1);
    ok &= (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, WING_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1);
    ok &= (g_ossl.EVP_DecryptInit_ex(ctx, NULL, NULL, key.data, nonce.data) == 1);
    if (ok && aad.len > 0 && aad.data != NULL) {
        ok &= (g_ossl.EVP_DecryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) == 1);
    }
    if (ok && ct.len > 0) {
        ok &= (g_ossl.EVP_DecryptUpdate(ctx, out_pt.data, &outl, ct.data, (int)ct.len) == 1);
        ok &= (outl == (int)ct.len);
    }
    if (ok) {
        ok &= (g_ossl.EVP_CIPHER_CTX_ctrl(ctx, WING_EVP_CTRL_GCM_SET_TAG, 16, tag_copy) == 1);
    }
    if (ok) {
        uint8_t dummy[16];
        ok &= (g_ossl.EVP_DecryptFinal_ex(ctx, dummy, &finl) > 0);
        wing_tls_zeroize(dummy, sizeof(dummy));
    }
    wing_tls_zeroize(tag_copy, sizeof(tag_copy));
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    if (!ok && out_pt.data != NULL && ct.len > 0) {
        wing_tls_zeroize(out_pt.data, (size_t)ct.len);
    }
    return ok ? 1 : 0;
}

int32_t wing_quic_crypto_hp_mask(uint16_t cipher_suite, wing_tls_ro hp_key, wing_tls_ro sample16,
                                 wing_tls_rw out_mask5) {
    if (!ossl_probe() || !g_ossl.quic_crypto_available) return 0;
    int64_t expected_klen = 0;
    const void *cipher = quic_evp_ecb_cipher(cipher_suite, &expected_klen);
    if (cipher == NULL || hp_key.data == NULL || hp_key.len != expected_klen || sample16.data == NULL ||
        sample16.len != 16 || out_mask5.data == NULL || out_mask5.len < 5) {
        return 0;
    }
    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (ctx == NULL) return 0;
    uint8_t block[32];
    int outl = 0;
    int finl = 0;
    int ok = 1;
    ok &= (g_ossl.EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key.data, NULL) == 1);
    ok &= (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
    if (ok) ok &= (g_ossl.EVP_EncryptUpdate(ctx, block, &outl, sample16.data, 16) == 1 && outl == 16);
    if (ok) ok &= (g_ossl.EVP_EncryptFinal_ex(ctx, block + outl, &finl) == 1);
    if (ok) memcpy(out_mask5.data, block, 5);
    wing_tls_zeroize(block, sizeof(block));
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    return ok ? 1 : 0;
}

int64_t wing_quic_crypto_hp_mask_batch(uint16_t cipher_suite, wing_tls_ro hp_key, wing_tls_ro samples, int64_t count,
                                       wing_tls_rw out_masks) {
    if (count <= 0 || !ossl_probe() || !g_ossl.quic_crypto_available) return 0;
    if (count > 0x7FFFFFFF / 16) return 0;
    int64_t expected_klen = 0;
    const void *cipher = quic_evp_ecb_cipher(cipher_suite, &expected_klen);
    if (cipher == NULL || hp_key.data == NULL || hp_key.len != expected_klen) return 0;
    if (samples.data == NULL || samples.len < count * 16) return 0;
    if (out_masks.data == NULL || out_masks.len < count * 5) return 0;

    void *ctx = g_ossl.EVP_CIPHER_CTX_new();
    if (ctx == NULL) return 0;
    int ok = 1;
    ok &= (g_ossl.EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key.data, NULL) == 1);
    ok &= (g_ossl.EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
    uint8_t block[32];
    int64_t done = 0;
    if (ok) {
        for (int64_t i = 0; i < count; i++) {
            int outl = 0;
            if (g_ossl.EVP_EncryptUpdate(ctx, block, &outl, samples.data + i * 16, 16) != 1 || outl != 16) {
                break;
            }
            memcpy(out_masks.data + i * 5, block, 5);
            done++;
        }
    }
    wing_tls_zeroize(block, sizeof(block));
    g_ossl.EVP_CIPHER_CTX_free(ctx);
    return done;
}

typedef struct {
    int32_t level;
    int32_t is_write;
    uint16_t cipher_suite;
    uint8_t secret[48];
    int32_t secret_len;
} wing_quic_secret_entry_t;

typedef struct {
    int in_use;
    int is_server;
    int defer_sni;
    int enable_pq_hybrid;
    int has_creds;
    int sni_paused;
    int established;
    int failed;
    int last_alert;
    int ossl35_tx_level;
    int ossl35_rx_level;
    int rx_rcd_active;
    int rx_rcd_level;
    size_t rx_rcd_len;
    uint16_t cipher_suite;
    uint16_t selected_group;
    void *ctx;
    void *ssl;
    char client_sni[256];
    uint8_t offered_alpn[256];
    size_t offered_alpn_len;
    uint8_t negotiated_alpn[256];
    size_t negotiated_alpn_len;
    uint8_t local_tp[2048];
    size_t local_tp_len;
    uint8_t peer_tp[2048];
    size_t peer_tp_len;
    tls_buf_t tx_buf[4];
    tls_buf_t rx_stage[4];
    wing_quic_secret_entry_t sec_q[WING_QUIC_TLS_MAX_SECRETS];
    int sec_head;
    int sec_count;
} wing_quic_tls_slot_t;

typedef struct {
    int (*set_read_secret)(void *ssl, int level, const void *cipher, const uint8_t *secret, size_t secret_len);
    int (*set_write_secret)(void *ssl, int level, const void *cipher, const uint8_t *secret, size_t secret_len);
    int (*add_handshake_data)(void *ssl, int level, const uint8_t *data, size_t len);
    int (*flush_flight)(void *ssl);
    int (*send_alert)(void *ssl, int level, uint8_t alert);
} wing_ssl_quic_method_t;

typedef struct {
    int function_id;
    void (*function)(void);
} wing_ossl_dispatch_t;

#ifdef _WIN32
static SRWLOCK g_quic_tls_lock = SRWLOCK_INIT;
static void quic_tls_lock(void) { AcquireSRWLockExclusive(&g_quic_tls_lock); }
static void quic_tls_unlock(void) { ReleaseSRWLockExclusive(&g_quic_tls_lock); }
#else
static pthread_mutex_t g_quic_tls_lock = PTHREAD_MUTEX_INITIALIZER;
static void quic_tls_lock(void) { pthread_mutex_lock(&g_quic_tls_lock); }
static void quic_tls_unlock(void) { pthread_mutex_unlock(&g_quic_tls_lock); }
#endif

static wing_quic_tls_slot_t *g_quic_tls_slots[WING_QUIC_TLS_MAX_SLOTS];

static int quic_tls_push_secret(wing_quic_tls_slot_t *s, int level, int is_write, uint16_t cipher_suite,
                                const uint8_t *secret, size_t secret_len) {
    if (s == NULL || level < 0 || level > 3 || secret == NULL) return 0;
    if (cipher_suite != 0x1301 && cipher_suite != 0x1302) {
        s->failed = 1;
        s->last_alert = 40; /* handshake_failure */
        return 0;
    }
    size_t expected = (cipher_suite == 0x1302) ? 48 : 32;
    if (secret_len != expected || s->sec_count >= WING_QUIC_TLS_MAX_SECRETS) {
        s->failed = 1;
        s->last_alert = 80; /* internal_error */
        return 0;
    }
    int idx = (s->sec_head + s->sec_count) % WING_QUIC_TLS_MAX_SECRETS;
    wing_quic_secret_entry_t *e = &s->sec_q[idx];
    memset(e, 0, sizeof(*e));
    e->level = (int32_t)level;
    e->is_write = is_write ? 1 : 0;
    e->cipher_suite = cipher_suite;
    memcpy(e->secret, secret, secret_len);
    e->secret_len = (int32_t)secret_len;
    s->sec_count++;
    s->cipher_suite = cipher_suite;
    if (is_write)
        s->ossl35_tx_level = level;
    else
        s->ossl35_rx_level = level;
    return 1;
}

static uint16_t quic_cipher_id_from_ptr(const void *cipher) {
    if (cipher == NULL || g_ossl.SSL_CIPHER_get_id == NULL) return 0;
    return (uint16_t)(g_ossl.SSL_CIPHER_get_id(cipher) & 0xFFFFUL);
}

static wing_quic_tls_slot_t *quic_slot_from_ssl(const void *ssl) {
    if (ssl == NULL || g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) return NULL;
    return (wing_quic_tls_slot_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
}

static int quic_m1_set_read_secret(void *ssl, int level, const void *cipher, const uint8_t *secret, size_t secret_len) {
    wing_quic_tls_slot_t *s = quic_slot_from_ssl(ssl);
    return quic_tls_push_secret(s, level, 0, quic_cipher_id_from_ptr(cipher), secret, secret_len);
}

static int quic_m1_set_write_secret(void *ssl, int level, const void *cipher, const uint8_t *secret,
                                    size_t secret_len) {
    wing_quic_tls_slot_t *s = quic_slot_from_ssl(ssl);
    return quic_tls_push_secret(s, level, 1, quic_cipher_id_from_ptr(cipher), secret, secret_len);
}

static int quic_m1_add_handshake_data(void *ssl, int level, const uint8_t *data, size_t len) {
    wing_quic_tls_slot_t *s = quic_slot_from_ssl(ssl);
    if (s == NULL || level < 0 || level > 3) return 0;
    return tls_buf_append(&s->tx_buf[level], data, len);
}

static int quic_m1_flush_flight(void *ssl) {
    (void)ssl;
    return 1;
}

static int quic_m1_send_alert(void *ssl, int level, uint8_t alert) {
    (void)level;
    wing_quic_tls_slot_t *s = quic_slot_from_ssl(ssl);
    if (s != NULL) {
        s->failed = 1;
        s->last_alert = (int)alert;
    }
    return 1;
}

static const wing_ssl_quic_method_t g_wing_quic_m1_method = {
    quic_m1_set_read_secret, quic_m1_set_write_secret, quic_m1_add_handshake_data,
    quic_m1_flush_flight,    quic_m1_send_alert,
};

static int quic_m2_crypto_send(void *ssl, const unsigned char *buf, size_t buf_len, size_t *consumed, void *arg) {
    (void)ssl;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s == NULL || consumed == NULL) return 0;
    int lvl = s->ossl35_tx_level;
    if (lvl < 0 || lvl > 3) return 0;
    if (!tls_buf_append(&s->tx_buf[lvl], buf, buf_len)) return 0;
    *consumed = buf_len;
    return 1;
}

static int quic_m2_crypto_recv_rcd(void *ssl, const unsigned char **buf, size_t *bytes_read, void *arg) {
    (void)ssl;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s == NULL || buf == NULL || bytes_read == NULL) return 0;
    int lvl = s->ossl35_rx_level;
    if (lvl < 0 || lvl > 3) return 0;
    if (s->rx_stage[lvl].len == 0) {
        *buf = NULL;
        *bytes_read = 0;
        return 1;
    }
    *buf = s->rx_stage[lvl].data;
    *bytes_read = s->rx_stage[lvl].len;
    s->rx_rcd_active = 1;
    s->rx_rcd_level = lvl;
    s->rx_rcd_len = s->rx_stage[lvl].len;
    return 1;
}

static int quic_m2_crypto_release_rcd(void *ssl, size_t bytes_read, void *arg) {
    (void)ssl;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s == NULL) return 0;
    int lvl = s->rx_rcd_active ? s->rx_rcd_level : s->ossl35_rx_level;
    if (lvl < 0 || lvl > 3) return 0;
    if (bytes_read > 0) {
        tls_buf_consume(&s->rx_stage[lvl], bytes_read);
    }
    s->rx_rcd_active = 0;
    s->rx_rcd_level = 0;
    s->rx_rcd_len = 0;
    return 1;
}

static int quic_m2_yield_secret(void *ssl, uint32_t prot_level, int direction, const unsigned char *secret,
                                size_t secret_len, void *arg) {
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    uint16_t cs = 0;
    if (g_ossl.SSL_get_current_cipher != NULL) {
        cs = quic_cipher_id_from_ptr(g_ossl.SSL_get_current_cipher(ssl));
    }
    if (cs == 0) {
        cs = (secret_len == 48) ? 0x1302 : 0x1301;
    }
    return quic_tls_push_secret(s, (int)prot_level, direction != 0, cs, secret, secret_len);
}

static int quic_m2_got_transport_params(void *ssl, const unsigned char *params, size_t params_len, void *arg) {
    (void)ssl;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s == NULL) return 0;
    if (params_len > sizeof(s->peer_tp)) return 0;
    if (params_len > 0 && params != NULL) {
        memcpy(s->peer_tp, params, params_len);
    }
    s->peer_tp_len = params_len;
    return 1;
}

static int quic_m2_alert(void *ssl, unsigned char alert_code, void *arg) {
    (void)ssl;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s != NULL) {
        s->failed = 1;
        s->last_alert = (int)alert_code;
    }
    return 1;
}

static const wing_ossl_dispatch_t g_wing_quic_m2_dispatch[] = {
    {WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))quic_m2_crypto_send},
    {WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))quic_m2_crypto_recv_rcd},
    {WING_OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))quic_m2_crypto_release_rcd},
    {WING_OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))quic_m2_yield_secret},
    {WING_OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))quic_m2_got_transport_params},
    {WING_OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))quic_m2_alert},
    {0, NULL},
};

static int quic_tls_client_hello_cb(void *ssl, int *al, void *arg) {
    (void)al;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)arg;
    if (s == NULL) return 1;
    if (s->client_sni[0] == '\0') {
        size_t sni_len = 0;
        if (g_ossl.SSL_client_hello_get0_ext != NULL) {
            const unsigned char *ext = NULL;
            size_t ext_len = 0;
            if (g_ossl.SSL_client_hello_get0_ext(ssl, OSSL_TLSEXT_TYPE_SERVER_NAME, &ext, &ext_len) == 1) {
                sni_len = ossl_parse_ch_sni_norm(ext, ext_len, s->client_sni, sizeof(s->client_sni));
            }
        }
        if (sni_len == 0 && g_ossl.SSL_get_servername != NULL) {
            const char *sn = g_ossl.SSL_get_servername(ssl, OSSL_TLSEXT_NAMETYPE_HOST_NAME);
            if (sn != NULL && sn[0] != '\0') {
                (void)wing_norm_domain((const uint8_t *)sn, strlen(sn), s->client_sni, sizeof(s->client_sni));
            }
        }
    }
    if (s->defer_sni && !s->has_creds) {
        s->sni_paused = 1;
        return -1; /* SSL_CLIENT_HELLO_RETRY */
    }
    return 1;
}

static int quic_tls_select_cert_cb(const void *ch) {
    if (ch == NULL || g_ossl.SSL_get_ex_data == NULL || g_ossl.ssl_ex_idx < 0) return 1;
    void *ssl = *(void *const *)ch;
    if (ssl == NULL) return 1;
    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)g_ossl.SSL_get_ex_data(ssl, g_ossl.ssl_ex_idx);
    if (s == NULL) return 1;
    if (s->client_sni[0] == '\0' && g_ossl.SSL_early_callback_ctx_extension_get != NULL) {
        const uint8_t *ext = NULL;
        size_t ext_len = 0;
        if (g_ossl.SSL_early_callback_ctx_extension_get(ch, OSSL_TLSEXT_TYPE_SERVER_NAME, &ext, &ext_len) == 1) {
            (void)ossl_parse_ch_sni_norm(ext, ext_len, s->client_sni, sizeof(s->client_sni));
        }
    }
    if (s->defer_sni && !s->has_creds) {
        s->sni_paused = 1;
        return 0; /* ssl_select_cert_retry */
    }
    return 1; /* ssl_select_cert_success */
}

static void quic_tls_capture_post_hs(wing_quic_tls_slot_t *s) {
    if (s == NULL || s->ssl == NULL) return;
    if (g_ossl.SSL_get0_alpn_selected != NULL) {
        const unsigned char *alpn = NULL;
        unsigned int alen = 0;
        g_ossl.SSL_get0_alpn_selected(s->ssl, &alpn, &alen);
        if (alpn != NULL && alen > 0 && alen <= sizeof(s->negotiated_alpn)) {
            memcpy(s->negotiated_alpn, alpn, alen);
            s->negotiated_alpn_len = (size_t)alen;
        }
    }
    if (g_ossl.quic_tls_mode == 1 && g_ossl.SSL_get_peer_quic_transport_params != NULL) {
        const uint8_t *tp = NULL;
        size_t tp_len = 0;
        g_ossl.SSL_get_peer_quic_transport_params(s->ssl, &tp, &tp_len);
        if (tp != NULL && tp_len > 0 && tp_len <= sizeof(s->peer_tp)) {
            memcpy(s->peer_tp, tp, tp_len);
            s->peer_tp_len = tp_len;
        }
    }
    if (g_ossl.SSL_get0_group_name != NULL) {
        const char *gn = g_ossl.SSL_get0_group_name(s->ssl);
        if (gn != NULL) {
            if (strcmp(gn, "X25519") == 0 || strcmp(gn, "x25519") == 0)
                s->selected_group = 0x001D;
            else if (strcmp(gn, "P-256") == 0 || strcmp(gn, "prime256v1") == 0 || strcmp(gn, "secp256r1") == 0)
                s->selected_group = 0x0017;
            else if (strcmp(gn, "P-384") == 0 || strcmp(gn, "secp384r1") == 0)
                s->selected_group = 0x0018;
            else if (strcmp(gn, "X25519MLKEM768") == 0)
                s->selected_group = 0x11EC;
        }
    }
}

static void quic_tls_slot_destroy(wing_quic_tls_slot_t *s) {
    if (s == NULL) return;
    if (s->ssl != NULL && g_ossl.SSL_free != NULL) g_ossl.SSL_free(s->ssl);
    if (s->ctx != NULL && g_ossl.SSL_CTX_free != NULL) g_ossl.SSL_CTX_free(s->ctx);
    for (int i = 0; i < 4; i++) {
        tls_buf_free(&s->tx_buf[i]);
        tls_buf_free(&s->rx_stage[i]);
    }
    wing_tls_zeroize(s, sizeof(*s));
    free(s);
}

static int64_t quic_tls_slot_register(wing_quic_tls_slot_t *s) {
    quic_tls_lock();
    for (int i = 0; i < WING_QUIC_TLS_MAX_SLOTS; i++) {
        if (g_quic_tls_slots[i] == NULL) {
            g_quic_tls_slots[i] = s;
            quic_tls_unlock();
            return (int64_t)(i + 1);
        }
    }
    quic_tls_unlock();
    return 0;
}

static wing_quic_tls_slot_t *quic_tls_slot_get_locked(int64_t handle) {
    if (handle <= 0 || handle > WING_QUIC_TLS_MAX_SLOTS) return NULL;
    return g_quic_tls_slots[handle - 1];
}

static int quic_tls_attach_methods(wing_quic_tls_slot_t *s, wing_tls_ro local_tp) {
    if (local_tp.len < 0 || (size_t)local_tp.len > sizeof(s->local_tp)) return 0;
    s->local_tp_len = 0;
    if (local_tp.len > 0 && local_tp.data != NULL) {
        memcpy(s->local_tp, local_tp.data, (size_t)local_tp.len);
        s->local_tp_len = (size_t)local_tp.len;
    }
    if (g_ossl.quic_tls_mode == 1) {
        if (g_ossl.SSL_set_quic_method(s->ssl, &g_wing_quic_m1_method) != 1) return 0;
        if (s->local_tp_len > 0) {
            if (g_ossl.SSL_set_quic_transport_params(s->ssl, s->local_tp, s->local_tp_len) != 1) return 0;
        }
        return 1;
    }
    if (g_ossl.quic_tls_mode == 2) {
        if (g_ossl.SSL_set_quic_tls_cbs(s->ssl, g_wing_quic_m2_dispatch, s) != 1) return 0;
        if (s->local_tp_len > 0) {
            if (g_ossl.SSL_set_quic_tls_transport_params(s->ssl, s->local_tp, s->local_tp_len) != 1) return 0;
        }
        return 1;
    }
    return 0;
}

static int quic_tls_drive_locked(wing_quic_tls_slot_t *s) {
    if (s->failed) return WING_QUIC_TLS_ST_ERROR;
    if (s->established) return WING_QUIC_TLS_ST_ESTABLISHED;
    if (s->sni_paused && !s->has_creds) return WING_QUIC_TLS_ST_NEED_SNI;
    s->sni_paused = 0;

    int prev_rx_level = s->ossl35_rx_level;
    int rc = g_ossl.SSL_do_handshake(s->ssl);
    if (g_ossl.quic_tls_mode == 2 && s->ossl35_rx_level != prev_rx_level && prev_rx_level >= 0 && prev_rx_level < 4 &&
        s->rx_stage[prev_rx_level].len > 0) {
        /* RFC 9001 Section 4.1.3: Reject trailing CRYPTO data left at a superseded encryption level. */
        s->established = 0;
        s->failed = 1;
        s->last_alert = 10; /* unexpected_message */
        if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
        return WING_QUIC_TLS_ST_ERROR;
    }
    if (rc == 1) {
        quic_tls_capture_post_hs(s);
        if (s->offered_alpn_len > 0 && s->negotiated_alpn_len == 0) {
            /* RFC 9001 Section 8.1: Require ALPN negotiation when ALPN is configured. */
            s->established = 0;
            s->failed = 1;
            s->last_alert = 120; /* no_application_protocol */
            return WING_QUIC_TLS_ST_ERROR;
        }
        s->established = 1;
        return WING_QUIC_TLS_ST_ESTABLISHED;
    }
    int err = g_ossl.SSL_get_error(s->ssl, rc);
    if (s->sni_paused && !s->has_creds) {
        return WING_QUIC_TLS_ST_NEED_SNI;
    }
    if (err == OSSL_SSL_ERROR_WANT_READ || err == OSSL_SSL_ERROR_WANT_WRITE) {
        return WING_QUIC_TLS_ST_WANT_MORE;
    }
    s->failed = 1;
    if (s->last_alert == 0) s->last_alert = 40;
    if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
    return WING_QUIC_TLS_ST_ERROR;
}

static int quic_tls_configure_fips_ctx(void *ctx) {
    static const char aead_suites[] = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";
    static const uint16_t tls13_ids[2] = {0x1301, 0x1302};
    if (!ossl_ctx_set_min_proto(ctx, OSSL_TLS1_3_VERSION)) return 0;
    if (g_ossl.SSL_CTX_set_ciphersuites != NULL) {
        return g_ossl.SSL_CTX_set_ciphersuites(ctx, aead_suites) == 1 ? 1 : 0;
    }
    if (g_ossl.SSL_CTX_set1_tls13_ciphers != NULL) {
        return g_ossl.SSL_CTX_set1_tls13_ciphers(ctx, tls13_ids, NULL, 2) == 1 ? 1 : 0;
    }
    /* Fail closed when TLS 1.3 cipher restriction is unavailable. */
    return 0;
}

static int quic_tls_server_alpn_cb(void *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                                   unsigned int inlen, void *arg) {
    (void)ssl;
    const wing_quic_tls_slot_t *s = (const wing_quic_tls_slot_t *)arg;
    if (s == NULL || s->offered_alpn_len == 0) return OSSL_TLSEXT_ERR_NOACK;
    if (in == NULL || inlen == 0) return OSSL_TLSEXT_ERR_ALERT_FATAL;
    size_t si = 0;
    while (si < s->offered_alpn_len) {
        uint8_t sl = s->offered_alpn[si++];
        if (sl == 0 || sl > s->offered_alpn_len - si) break;
        size_t ci = 0;
        while (ci < inlen) {
            uint8_t cl = in[ci++];
            if (cl == 0 || cl > inlen - ci) break;
            if (cl == sl && memcmp(in + ci, s->offered_alpn + si, sl) == 0) {
                *out = in + ci;
                *outlen = cl;
                return OSSL_TLSEXT_ERR_OK;
            }
            ci += cl;
        }
        si += sl;
    }
    return OSSL_TLSEXT_ERR_ALERT_FATAL;
}

static int quic_looks_like_ip_literal(const char *s) {
    if (s == NULL || s[0] == '\0') return 0;
    int has_colon = 0;
    int dot_count = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        if (c == ':') {
            has_colon = 1;
        } else if (c == '.') {
            dot_count++;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    if (has_colon) return 1;
    if (dot_count == 3) {
        for (size_t i = 0; s[i] != '\0'; i++) {
            char c = s[i];
            if (c != '.' && !(c >= '0' && c <= '9')) return 0;
        }
        return 1;
    }
    return 0;
}

int64_t wing_quic_tls_open_client(wing_tls_ro sni, wing_tls_ro alpn_wire, wing_tls_ro local_tp, wing_tls_ro trust_pem,
                                  int32_t use_system_roots, int32_t insecure_skip_verify, uint16_t preferred_group) {
    if (!wing_quic_tls_available()) return 0;
    if (g_ossl.ssl_ex_idx < 0 || local_tp.len > 2048 || alpn_wire.len > 255) return 0;
    if (sni.len < 0 || sni.len >= (int64_t)sizeof(((wing_quic_tls_slot_t *)0)->client_sni)) return 0;
    if (sni.len > 0 && (sni.data == NULL || memchr(sni.data, 0, (size_t)sni.len) != NULL)) return 0;
    if (!insecure_skip_verify && sni.len == 0) return 0;

    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)calloc(1, sizeof(wing_quic_tls_slot_t));
    if (s == NULL) return 0;
    s->in_use = 1;
    s->ctx = g_ossl.SSL_CTX_new(g_ossl.TLS_client_method());
    if (s->ctx == NULL || !quic_tls_configure_fips_ctx(s->ctx)) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    if (preferred_group == 0x0017)
        (void)ossl_ctx_set_groups(s->ctx, "P-256");
    else if (preferred_group == 0x0018)
        (void)ossl_ctx_set_groups(s->ctx, "P-384");
    else if (preferred_group == 0x11EC)
        (void)ossl_ctx_set_groups(s->ctx, "X25519MLKEM768:P-256:X25519");
    else
        (void)ossl_ctx_set_groups(s->ctx, "P-256:P-384:X25519");

    if (insecure_skip_verify) {
        g_ossl.SSL_CTX_set_verify(s->ctx, OSSL_SSL_VERIFY_NONE, NULL);
    } else {
        g_ossl.SSL_CTX_set_verify(s->ctx, OSSL_SSL_VERIFY_PEER, NULL);
        if (trust_pem.len > 0 && trust_pem.data != NULL) {
            if (!ossl_load_ca_pem(s->ctx, trust_pem)) {
                quic_tls_slot_destroy(s);
                return 0;
            }
        }
        if (use_system_roots) {
#ifdef _WIN32
            (void)ossl_load_win_root_store(s->ctx);
#else
            (void)g_ossl.SSL_CTX_set_default_verify_paths(s->ctx);
#endif
        }
    }

    s->ssl = g_ossl.SSL_new(s->ctx);
    if (s->ssl == NULL) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    (void)g_ossl.SSL_set_ex_data(s->ssl, g_ossl.ssl_ex_idx, s);
    g_ossl.SSL_set_connect_state(s->ssl);
    if (sni.len > 0) {
        memcpy(s->client_sni, sni.data, (size_t)sni.len);
        s->client_sni[sni.len] = '\0';
        int is_ip = quic_looks_like_ip_literal(s->client_sni);
        if (is_ip) {
            /* RFC 6066 Section 3: Do not send literal IP addresses in TLS SNI. */
            if (!insecure_skip_verify) {
                if (g_ossl.SSL_get0_param == NULL || g_ossl.X509_VERIFY_PARAM_set1_ip_asc == NULL) {
                    quic_tls_slot_destroy(s);
                    return 0;
                }
                void *param = g_ossl.SSL_get0_param(s->ssl);
                if (param == NULL || g_ossl.X509_VERIFY_PARAM_set1_ip_asc(param, s->client_sni) != 1) {
                    quic_tls_slot_destroy(s);
                    return 0;
                }
            }
        } else {
            if (g_ossl.SSL_set_tlsext_host_name != NULL && (g_ossl.is_boringssl || g_ossl.SSL_ctrl == NULL)) {
                (void)g_ossl.SSL_set_tlsext_host_name(s->ssl, s->client_sni);
            } else if (g_ossl.SSL_ctrl != NULL) {
                (void)g_ossl.SSL_ctrl(s->ssl, OSSL_CTRL_SET_SNI, 0, s->client_sni);
            }
            if (!insecure_skip_verify && g_ossl.SSL_set1_host(s->ssl, s->client_sni) != 1) {
                quic_tls_slot_destroy(s);
                return 0;
            }
        }
    }
    if (alpn_wire.len > 0 && alpn_wire.data != NULL) {
        memcpy(s->offered_alpn, alpn_wire.data, (size_t)alpn_wire.len);
        s->offered_alpn_len = (size_t)alpn_wire.len;
        (void)g_ossl.SSL_set_alpn_protos(s->ssl, alpn_wire.data, (unsigned int)alpn_wire.len);
    }
    if (!quic_tls_attach_methods(s, local_tp)) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    int64_t handle = quic_tls_slot_register(s);
    if (handle <= 0) quic_tls_slot_destroy(s);
    return handle;
}

static int quic_tls_configure_server_ctx(void *ctx, wing_quic_tls_slot_t *s, wing_tls_ro cert_pem,
                                         wing_tls_ro key_pem) {
    if (ctx == NULL || s == NULL || !quic_tls_configure_fips_ctx(ctx)) return 0;
    int tickets_disabled = 0;
    if (g_ossl.SSL_CTX_set_options != NULL) {
        (void)g_ossl.SSL_CTX_set_options(ctx, OSSL_SSL_OP_NO_TICKET);
        tickets_disabled = 1;
    }
    if (g_ossl.SSL_CTX_set_num_tickets != NULL) {
        if (g_ossl.SSL_CTX_set_num_tickets(ctx, 0) != 1) return 0;
        tickets_disabled = 1;
    }
    if (!tickets_disabled) return 0;
    if (s->enable_pq_hybrid && (g_ossl.is_boringssl || g_ossl.version_num >= 0x30500000UL)) {
        if (!ossl_ctx_set_groups(ctx, "X25519MLKEM768:P-256:P-384:X25519")) {
            (void)ossl_ctx_set_groups(ctx, "P-256:P-384:X25519");
        }
    } else {
        (void)ossl_ctx_set_groups(ctx, "P-256:P-384:X25519");
    }
    if (cert_pem.len > 0 && key_pem.len > 0) {
        if (!ossl_load_cert_key_pem(ctx, cert_pem, key_pem)) return 0;
    }
    if (g_ossl.SSL_CTX_set_client_hello_cb != NULL) {
        g_ossl.SSL_CTX_set_client_hello_cb(ctx, quic_tls_client_hello_cb, s);
    } else if (g_ossl.SSL_CTX_set_select_certificate_cb != NULL) {
        g_ossl.SSL_CTX_set_select_certificate_cb(ctx, quic_tls_select_cert_cb);
    }
    if (g_ossl.SSL_CTX_set_alpn_select_cb != NULL) {
        g_ossl.SSL_CTX_set_alpn_select_cb(ctx, quic_tls_server_alpn_cb, s);
    }
    return 1;
}

int64_t wing_quic_tls_open_server(wing_tls_ro alpn_wire, wing_tls_ro local_tp, int32_t defer_sni, wing_tls_ro cert_pem,
                                  wing_tls_ro key_pem, int32_t enable_pq_hybrid) {
    if (!wing_quic_tls_available()) return 0;
    if (g_ossl.ssl_ex_idx < 0 || local_tp.len > 2048 || alpn_wire.len > 255) return 0;
    if (!defer_sni && (cert_pem.len <= 0 || key_pem.len <= 0)) return 0;
    int can_defer_install =
        (g_ossl.SSL_use_certificate != NULL && g_ossl.SSL_use_PrivateKey != NULL) || g_ossl.SSL_set_SSL_CTX != NULL;
    if (defer_sni && (!can_defer_install || (g_ossl.SSL_CTX_set_client_hello_cb == NULL &&
                                             g_ossl.SSL_CTX_set_select_certificate_cb == NULL))) {
        return 0;
    }

    wing_quic_tls_slot_t *s = (wing_quic_tls_slot_t *)calloc(1, sizeof(wing_quic_tls_slot_t));
    if (s == NULL) return 0;
    s->in_use = 1;
    s->is_server = 1;
    s->defer_sni = defer_sni ? 1 : 0;
    s->enable_pq_hybrid = enable_pq_hybrid ? 1 : 0;
    if (alpn_wire.len > 0 && alpn_wire.data != NULL) {
        memcpy(s->offered_alpn, alpn_wire.data, (size_t)alpn_wire.len);
        s->offered_alpn_len = (size_t)alpn_wire.len;
    }
    s->ctx = g_ossl.SSL_CTX_new(g_ossl.TLS_server_method());
    if (s->ctx == NULL || !quic_tls_configure_server_ctx(s->ctx, s, cert_pem, key_pem)) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    if (cert_pem.len > 0 && key_pem.len > 0) {
        s->has_creds = 1;
    }
    s->ssl = g_ossl.SSL_new(s->ctx);
    if (s->ssl == NULL) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    (void)g_ossl.SSL_set_ex_data(s->ssl, g_ossl.ssl_ex_idx, s);
    g_ossl.SSL_set_accept_state(s->ssl);
    if (!quic_tls_attach_methods(s, local_tp)) {
        quic_tls_slot_destroy(s);
        return 0;
    }
    int64_t handle = quic_tls_slot_register(s);
    if (handle <= 0) quic_tls_slot_destroy(s);
    return handle;
}

void wing_quic_tls_close(int64_t handle) {
    wing_quic_tls_slot_t *s = NULL;
    quic_tls_lock();
    if (handle > 0 && handle <= WING_QUIC_TLS_MAX_SLOTS) {
        s = g_quic_tls_slots[handle - 1];
        g_quic_tls_slots[handle - 1] = NULL;
    }
    quic_tls_unlock();
    if (s != NULL) quic_tls_slot_destroy(s);
}

int32_t wing_quic_tls_set_credentials_pem(int64_t handle, wing_tls_ro cert_pem, wing_tls_ro key_pem) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    if (s == NULL || !s->is_server || cert_pem.len <= 0 || key_pem.len <= 0) {
        if (s != NULL) {
            s->failed = 1;
            s->last_alert = 40;
        }
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    if (g_ossl.SSL_use_certificate != NULL && g_ossl.SSL_use_PrivateKey != NULL) {
        if (!ossl_ssl_set_cert_key_pem(s->ssl, cert_pem, key_pem)) {
            s->failed = 1;
            s->last_alert = 40;
            quic_tls_unlock();
            return WING_QUIC_TLS_ST_ERROR;
        }
        s->has_creds = 1;
        int st = quic_tls_drive_locked(s);
        quic_tls_unlock();
        return st;
    }
    if (g_ossl.SSL_set_SSL_CTX == NULL) {
        s->failed = 1;
        s->last_alert = 40;
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    void *new_ctx = g_ossl.SSL_CTX_new(g_ossl.TLS_server_method());
    if (new_ctx == NULL || !quic_tls_configure_server_ctx(new_ctx, s, cert_pem, key_pem) ||
        g_ossl.SSL_set_SSL_CTX(s->ssl, new_ctx) == NULL) {
        if (new_ctx != NULL && g_ossl.SSL_CTX_free != NULL) g_ossl.SSL_CTX_free(new_ctx);
        s->failed = 1;
        s->last_alert = 40;
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    if (s->ctx != NULL && g_ossl.SSL_CTX_free != NULL) {
        g_ossl.SSL_CTX_free(s->ctx);
    }
    s->ctx = new_ctx;
    s->has_creds = 1;
    int st = quic_tls_drive_locked(s);
    quic_tls_unlock();
    return st;
}

int32_t wing_quic_tls_start(int64_t handle) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    if (s == NULL || s->is_server) {
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    int st = quic_tls_drive_locked(s);
    quic_tls_unlock();
    return st;
}

int32_t wing_quic_tls_provide_crypto(int64_t handle, int32_t level, wing_tls_ro data) {
    if (level < 0 || level > 3) return WING_QUIC_TLS_ST_ERROR;
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    if (s == NULL) {
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    if (s->failed) {
        quic_tls_unlock();
        return WING_QUIC_TLS_ST_ERROR;
    }
    if (data.len > 0 && data.data != NULL) {
        if (g_ossl.quic_tls_mode == 1) {
            if (g_ossl.SSL_provide_quic_data(s->ssl, level, data.data, (size_t)data.len) != 1) {
                s->failed = 1;
                if (s->last_alert == 0) s->last_alert = 40;
                quic_tls_unlock();
                return WING_QUIC_TLS_ST_ERROR;
            }
        } else {
            /* RFC 9001 Section 4.1.3 & 4.2: Reject CRYPTO data delivered at the wrong encryption level. */
            if (level != s->ossl35_rx_level) {
                s->failed = 1;
                s->last_alert = 10; /* unexpected_message */
                quic_tls_unlock();
                return WING_QUIC_TLS_ST_ERROR;
            }
            if (!tls_buf_append(&s->rx_stage[level], data.data, (size_t)data.len)) {
                s->failed = 1;
                s->last_alert = 80;
                quic_tls_unlock();
                return WING_QUIC_TLS_ST_ERROR;
            }
        }
    }
    int st;
    if (s->established) {
        if (g_ossl.quic_tls_mode == 1 && g_ossl.SSL_process_quic_post_handshake != NULL) {
            if (g_ossl.SSL_process_quic_post_handshake(s->ssl) != 1) {
                s->failed = 1;
                if (s->last_alert == 0) s->last_alert = 10;
                st = WING_QUIC_TLS_ST_ERROR;
            } else {
                st = WING_QUIC_TLS_ST_ESTABLISHED;
            }
        } else if (g_ossl.quic_tls_mode == 2 && data.len > 0) {
            unsigned char dummy = 0;
            int rc = g_ossl.SSL_read(s->ssl, &dummy, 1);
            if (rc > 0) {
                st = WING_QUIC_TLS_ST_ESTABLISHED;
            } else {
                int err = g_ossl.SSL_get_error(s->ssl, rc);
                if (err == OSSL_SSL_ERROR_WANT_READ || err == OSSL_SSL_ERROR_WANT_WRITE) {
                    st = WING_QUIC_TLS_ST_ESTABLISHED;
                } else {
                    s->failed = 1;
                    if (s->last_alert == 0) s->last_alert = 10;
                    if (g_ossl.ERR_clear_error != NULL) g_ossl.ERR_clear_error();
                    st = WING_QUIC_TLS_ST_ERROR;
                }
            }
        } else {
            st = WING_QUIC_TLS_ST_ESTABLISHED;
        }
    } else {
        st = quic_tls_drive_locked(s);
    }
    quic_tls_unlock();
    return st;
}

int64_t wing_quic_tls_drain_crypto(int64_t handle, int32_t level, wing_tls_rw dst) {
    if (level < 0 || level > 3 || dst.data == NULL || dst.len <= 0) return 0;
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    if (s == NULL || s->tx_buf[level].len == 0) {
        quic_tls_unlock();
        return 0;
    }
    size_t n = s->tx_buf[level].len;
    if (n > (size_t)dst.len) n = (size_t)dst.len;
    memcpy(dst.data, s->tx_buf[level].data, n);
    tls_buf_consume(&s->tx_buf[level], n);
    quic_tls_unlock();
    return (int64_t)n;
}

int64_t wing_quic_tls_take_secret(int64_t handle, int32_t *out_level, int32_t *out_is_write, uint16_t *out_cipher,
                                  wing_tls_rw out_sec) {
    if (out_level == NULL || out_is_write == NULL || out_cipher == NULL || out_sec.data == NULL) return 0;
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    if (s == NULL || s->sec_count <= 0) {
        quic_tls_unlock();
        return 0;
    }
    wing_quic_secret_entry_t *e = &s->sec_q[s->sec_head];
    int64_t slen = (int64_t)e->secret_len;
    if (out_sec.len < slen) {
        quic_tls_unlock();
        return 0;
    }
    *out_level = e->level;
    *out_is_write = e->is_write;
    *out_cipher = e->cipher_suite;
    memcpy(out_sec.data, e->secret, (size_t)slen);
    wing_tls_zeroize(e, sizeof(*e));
    s->sec_head = (s->sec_head + 1) % WING_QUIC_TLS_MAX_SECRETS;
    s->sec_count--;
    quic_tls_unlock();
    return slen;
}

static int64_t copy_out_rw(const uint8_t *src, size_t src_len, wing_tls_rw dst) {
    if (src == NULL || src_len == 0 || dst.data == NULL || dst.len <= 0) return 0;
    size_t n = src_len < (size_t)dst.len ? src_len : (size_t)dst.len;
    memcpy(dst.data, src, n);
    return (int64_t)n;
}

int64_t wing_quic_tls_peer_tp(int64_t handle, wing_tls_rw dst) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    int64_t n = (s != NULL) ? copy_out_rw(s->peer_tp, s->peer_tp_len, dst) : 0;
    quic_tls_unlock();
    return n;
}

int64_t wing_quic_tls_negotiated_alpn(int64_t handle, wing_tls_rw dst) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    int64_t n = (s != NULL && s->established) ? copy_out_rw(s->negotiated_alpn, s->negotiated_alpn_len, dst) : 0;
    quic_tls_unlock();
    return n;
}

int64_t wing_quic_tls_client_sni(int64_t handle, wing_tls_rw dst) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    int64_t n = (s != NULL) ? copy_out_rw((const uint8_t *)s->client_sni, strlen(s->client_sni), dst) : 0;
    quic_tls_unlock();
    return n;
}

int32_t wing_quic_tls_selected_group(int64_t handle) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    int32_t g = (s != NULL) ? (int32_t)s->selected_group : 0;
    quic_tls_unlock();
    return g;
}

int32_t wing_quic_tls_last_alert(int64_t handle) {
    quic_tls_lock();
    wing_quic_tls_slot_t *s = quic_tls_slot_get_locked(handle);
    int32_t a = (s != NULL) ? (int32_t)s->last_alert : 0;
    quic_tls_unlock();
    return a;
}

#endif /* !defined(__wasm__) */
