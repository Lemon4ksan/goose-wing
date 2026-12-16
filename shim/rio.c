// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Windows Registered I/O (RIO) Kernel-Bypass C Shim.
// Queries the RIO Extension Function Table via SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER,
// manages page-locked registered memory buffers, RIONotify events, and IPv4/IPv6 AcceptEx RIO sockets.
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif

#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Goose emits all structs and slice headers under #pragma pack(push, 1).
#pragma pack(push, 1)
typedef struct {
    int32_t status;
    uint32_t bytes_transferred;
    uint64_t socket_context;
    uint64_t request_context;
} WING_RIO_RESULT_SLICE_ITEM;

_Static_assert(sizeof(WING_RIO_RESULT_SLICE_ITEM) == 24, "WING_RIO_RESULT_SLICE_ITEM must match Goose RioResult (24B)");

typedef struct {
    const char *data;
    int64_t len;
} wing_rio_str_ro;

typedef struct {
    uint8_t *data;
    int64_t len;
} wing_rio_bytes_rw;

typedef struct {
    WING_RIO_RESULT_SLICE_ITEM *data;
    int64_t len;
} wing_rio_results_rw;
#pragma pack(pop)

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#ifndef SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER
#define SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER _WSAIORW(IOC_WS2, 36)
#endif

#ifndef WSA_FLAG_REGISTERED_IO
#define WSA_FLAG_REGISTERED_IO 0x100
#endif

#ifndef SO_UPDATE_ACCEPT_CONTEXT
#define SO_UPDATE_ACCEPT_CONTEXT 0x700B
#endif

#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 27
#endif

static const GUID k_rio_guid = {0x8509E081, 0x96DD, 0x4005, {0xB1, 0x65, 0x9E, 0x2E, 0xE8, 0xC7, 0x9E, 0x3F}};
static const GUID k_acceptex_guid = {0xB5367DF1, 0xCBAC, 0x11CF, {0x95, 0xCA, 0x00, 0x80, 0x5F, 0x48, 0xA1, 0x92}};

typedef void *WING_RIO_BUFFERID;
#define WING_RIO_INVALID_BUFFERID_32 ((uintptr_t)0xFFFFFFFFUL)
#define WING_RIO_INVALID_BUFFERID_64 (~(uintptr_t)0)
#ifndef RIO_INVALID_CQ
#define RIO_INVALID_CQ ((void *)0)
#endif
#ifndef RIO_INVALID_RQ
#define RIO_INVALID_RQ ((void *)0)
#endif
#define WING_RIO_CORRUPT_CQ 0xFFFFFFFFUL

typedef void *WING_RIO_CQ;
typedef void *WING_RIO_RQ;

typedef struct _WING_RIO_BUF {
    WING_RIO_BUFFERID BufferId;
    ULONG Offset;
    ULONG Length;
} WING_RIO_BUF;

typedef struct _WING_RIO_RESULT {
    LONG Status;
    ULONG BytesTransferred;
    ULONGLONG ConnectionCorrelation;
    ULONGLONG RequestCorrelation;
} WING_RIO_RESULT;

_Static_assert(sizeof(WING_RIO_RESULT) == 24, "WING_RIO_RESULT must be 24 bytes");

typedef struct _WING_RIO_NOTIFICATION_COMPLETION {
    int Type; // RIO_EVENT_COMPLETION = 1
    union {
        struct {
            HANDLE EventHandle;
            BOOL NotifyReset;
        } Event;
        struct {
            HANDLE IocpHandle;
            PVOID CompletionKey;
            PVOID Overlapped;
        } Iocp;
    };
} WING_RIO_NOTIFICATION_COMPLETION;

typedef BOOL(PASCAL *WING_LPFN_RIORECEIVE)(WING_RIO_RQ SocketQueue, WING_RIO_BUF *pData, ULONG DataBufferCount,
                                           DWORD Flags, PVOID RequestContext);
typedef BOOL(PASCAL *WING_LPFN_RIOSEND)(WING_RIO_RQ SocketQueue, WING_RIO_BUF *pData, ULONG DataBufferCount,
                                        DWORD Flags, PVOID RequestContext);
typedef BOOL(PASCAL *WING_LPFN_RIOSENDEX)(WING_RIO_RQ SocketQueue, WING_RIO_BUF *pData, ULONG DataBufferCount,
                                          WING_RIO_BUF *pLocalAddress, WING_RIO_BUF *pRemoteAddress,
                                          WING_RIO_BUF *pControlContext, WING_RIO_BUF *pFlags, DWORD Flags,
                                          PVOID RequestContext);
typedef WING_RIO_RQ(PASCAL *WING_LPFN_RIOCREATEREQUESTQUEUE)(SOCKET Socket, ULONG MaxOutstandingReceive,
                                                             ULONG MaxReceiveDataBuffers, ULONG MaxOutstandingSend,
                                                             ULONG MaxSendDataBuffers, WING_RIO_CQ ReceiveCQ,
                                                             WING_RIO_CQ SendCQ, PVOID SocketContext);

typedef struct _WING_RIO_EXTENSION_FUNCTION_TABLE {
    DWORD cbSize;
    WING_LPFN_RIORECEIVE RIOReceive;
    int(PASCAL *RIOReceiveEx)(WING_RIO_RQ SocketQueue, WING_RIO_BUF *pData, ULONG DataBufferCount,
                              WING_RIO_BUF *pLocalAddress, WING_RIO_BUF *pRemoteAddress, WING_RIO_BUF *pControlContext,
                              WING_RIO_BUF *pFlags, DWORD Flags, PVOID RequestContext);
    WING_LPFN_RIOSEND RIOSend;
    WING_LPFN_RIOSENDEX RIOSendEx;
    void(PASCAL *RIOCloseCompletionQueue)(WING_RIO_CQ CQ);
    WING_RIO_CQ(PASCAL *RIOCreateCompletionQueue)(DWORD QueueSize, void *NotificationCompletion);
    WING_LPFN_RIOCREATEREQUESTQUEUE RIOCreateRequestQueue;
    ULONG(PASCAL *RIODequeueCompletion)(WING_RIO_CQ CQ, WING_RIO_RESULT *Array, ULONG ArraySize);
    void(PASCAL *RIODeregisterBuffer)(WING_RIO_BUFFERID BufferId);
    INT(PASCAL *RIONotify)(WING_RIO_CQ CQ);
    WING_RIO_BUFFERID(PASCAL *RIORegisterBuffer)(PCHAR DataBuffer, DWORD DataLength);
    BOOL(PASCAL *RIOResizeCompletionQueue)(WING_RIO_CQ CQ, DWORD QueueSize);
    BOOL(PASCAL *RIOResizeRequestQueue)(WING_RIO_RQ SocketQueue, DWORD MaxOutstandingReceive, DWORD MaxOutstandingSend);
} WING_RIO_EXTENSION_FUNCTION_TABLE;

typedef BOOL(PASCAL *WING_LPFN_ACCEPTEX)(SOCKET sListenSocket, SOCKET sAcceptSocket, PVOID lpOutputBuffer,
                                         DWORD dwReceiveDataLength, DWORD dwLocalAddressLength,
                                         DWORD dwRemoteAddressLength, LPDWORD lpdwBytesReceived,
                                         LPOVERLAPPED lpOverlapped);

#define WING_RIO_MAX_CQS 256
#define WING_RIO_MAX_REG_BUFS 1024
#define WING_RIO_MAX_LISTENERS 64
#define WING_RIO_ACCEPT_SLOTS 256
#define WING_RIO_MAX_INFLIGHT 4096
#define WING_RIO_MAX_RQS 1024
#define WING_RIO_ACCEPT_ADDR_LEN ((DWORD)(sizeof(struct sockaddr_storage) + 16))

typedef struct {
    WING_RIO_CQ cq;
    HANDLE ev;
    int armed;
    int corrupt;
    int closing;
    uint32_t refcount;
} wing_rio_cq_slot;

typedef struct {
    uint64_t buf_id;
    uint32_t len;
    uint32_t refcount;
    int closing;
} wing_rio_reg_buf_entry;

typedef struct {
    uint64_t rq_id;
    uint64_t recv_cq;
    uint64_t send_cq;
    int64_t sock_fd;
    int in_use;
} wing_rio_rq_entry;

typedef struct {
    uint64_t wrapper_ctx;
    uint64_t user_req_ctx;
    uint64_t buf_id;
    uint64_t rq_id;
    uint64_t recv_cq;
    uint64_t send_cq;
    int64_t sock_fd;
    int in_use;
    int is_send;
} wing_rio_inflight_req;

static WING_RIO_EXTENSION_FUNCTION_TABLE g_rio;
static WING_LPFN_ACCEPTEX g_acceptex = NULL;
static wing_rio_cq_slot g_rio_cqs[WING_RIO_MAX_CQS];
static wing_rio_reg_buf_entry g_rio_reg_bufs[WING_RIO_MAX_REG_BUFS];
static wing_rio_rq_entry g_rio_rqs[WING_RIO_MAX_RQS];
static wing_rio_inflight_req g_rio_inflight[WING_RIO_MAX_INFLIGHT];
static int g_rio_cqs_hwm = 0;
static int g_rio_reg_bufs_hwm = 0;
static int g_rio_rqs_hwm = 0;
static uint32_t g_rio_inflight_gen = 1;
static uint32_t g_rio_inflight_cursor = 0;
static SRWLOCK g_rio_cqs_lock = SRWLOCK_INIT;
static SRWLOCK g_rio_reg_lock = SRWLOCK_INIT;
static SRWLOCK g_rio_inflight_lock = SRWLOCK_INIT;
static SRWLOCK g_rio_listeners_lock = SRWLOCK_INIT;
static SRWLOCK g_rio_accept_lock = SRWLOCK_INIT;
static INIT_ONCE g_rio_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE g_rio_hs_lock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_rio_hs_cs;
static int g_rio_available = 0;
static LARGE_INTEGER g_rio_qpc_freq = {0};

static BOOL CALLBACK init_rio_hs_cs_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_rio_hs_cs);
    return TRUE;
}

void wing_rio_hs_lock(void) {
    InitOnceExecuteOnce(&g_rio_hs_lock_once, init_rio_hs_cs_cb, NULL, NULL);
    EnterCriticalSection(&g_rio_hs_cs);
}

void wing_rio_hs_unlock(void) {
    InitOnceExecuteOnce(&g_rio_hs_lock_once, init_rio_hs_cs_cb, NULL, NULL);
    LeaveCriticalSection(&g_rio_hs_cs);
}

static int cq_id_is_tracked_locked(uint64_t cq_id) {
    if (cq_id == 0) return 0;
    WING_RIO_CQ cq = (WING_RIO_CQ)(uintptr_t)cq_id;
    for (int i = 0; i < WING_RIO_MAX_CQS; i++) {
        if (g_rio_cqs[i].cq == cq && !g_rio_cqs[i].closing) {
            return 1;
        }
    }
    return 0;
}

static int rq_has_inflight_locked(uint64_t rq_id) {
    for (int i = 0; i < WING_RIO_MAX_INFLIGHT; i++) {
        if (g_rio_inflight[i].in_use && g_rio_inflight[i].rq_id == rq_id) {
            return 1;
        }
    }
    return 0;
}

static int reserve_rio_rq_slot(int64_t sock_fd, uint64_t recv_cq, uint64_t send_cq) {
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    int free_idx = -1;
    for (int i = 0; i < WING_RIO_MAX_RQS; i++) {
        if (!g_rio_rqs[i].in_use) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        int stale =
            (!cq_id_is_tracked_locked(g_rio_rqs[i].recv_cq) && !cq_id_is_tracked_locked(g_rio_rqs[i].send_cq)) ||
            (g_rio_rqs[i].sock_fd == sock_fd);
        if (stale && !rq_has_inflight_locked(g_rio_rqs[i].rq_id)) {
            memset(&g_rio_rqs[i], 0, sizeof(g_rio_rqs[i]));
            if (free_idx < 0) free_idx = i;
        }
    }
    if (free_idx >= 0) {
        g_rio_rqs[free_idx].rq_id = 0;
        g_rio_rqs[free_idx].recv_cq = recv_cq;
        g_rio_rqs[free_idx].send_cq = send_cq;
        g_rio_rqs[free_idx].sock_fd = sock_fd;
        g_rio_rqs[free_idx].in_use = 1;
        if (free_idx + 1 > g_rio_rqs_hwm) {
            g_rio_rqs_hwm = free_idx + 1;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    return free_idx;
}

static void commit_rio_rq_slot(int slot_idx, uint64_t rq_id) {
    if (slot_idx < 0 || slot_idx >= WING_RIO_MAX_RQS) return;
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    if (rq_id != 0) {
        g_rio_rqs[slot_idx].rq_id = rq_id;
    } else {
        memset(&g_rio_rqs[slot_idx], 0, sizeof(g_rio_rqs[slot_idx]));
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
}

static void retire_rio_rqs_for_cq(uint64_t cq_id) {
    if (cq_id == 0) return;
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    for (int i = 0; i < g_rio_rqs_hwm; i++) {
        if (g_rio_rqs[i].in_use && (g_rio_rqs[i].recv_cq == cq_id || g_rio_rqs[i].send_cq == cq_id) &&
            !rq_has_inflight_locked(g_rio_rqs[i].rq_id)) {
            memset(&g_rio_rqs[i], 0, sizeof(g_rio_rqs[i]));
        }
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
}

static uint64_t alloc_rio_inflight(uint64_t rq_id, uint64_t buf_id, uint64_t user_req_ctx, int is_send) {
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    uint64_t recv_cq = 0;
    uint64_t send_cq = 0;
    int64_t sock_fd = 0;
    for (int i = 0; i < g_rio_rqs_hwm; i++) {
        if (g_rio_rqs[i].in_use && g_rio_rqs[i].rq_id == rq_id) {
            recv_cq = g_rio_rqs[i].recv_cq;
            send_cq = g_rio_rqs[i].send_cq;
            sock_fd = g_rio_rqs[i].sock_fd;
            break;
        }
    }
    uint64_t wctx = 0;
    for (uint32_t step = 0; step < WING_RIO_MAX_INFLIGHT; step++) {
        uint32_t idx = (g_rio_inflight_cursor + step) % WING_RIO_MAX_INFLIGHT;
        if (!g_rio_inflight[idx].in_use) {
            g_rio_inflight_gen = (g_rio_inflight_gen + 1U) & 0x7FFFFU;
            if (g_rio_inflight_gen == 0U) g_rio_inflight_gen = 1U;
            wctx = ((uint64_t)g_rio_inflight_gen << 13) | (uint64_t)(idx + 1U);
            g_rio_inflight[idx].wrapper_ctx = wctx;
            g_rio_inflight[idx].user_req_ctx = user_req_ctx;
            g_rio_inflight[idx].buf_id = buf_id;
            g_rio_inflight[idx].rq_id = rq_id;
            g_rio_inflight[idx].recv_cq = recv_cq;
            g_rio_inflight[idx].send_cq = send_cq;
            g_rio_inflight[idx].sock_fd = sock_fd;
            g_rio_inflight[idx].is_send = is_send;
            g_rio_inflight[idx].in_use = 1;
            g_rio_inflight_cursor = (idx + 1U) % WING_RIO_MAX_INFLIGHT;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
    return wctx;
}

static int retire_rio_inflight(uint64_t wrapper_ctx, ULONGLONG *out_user_ctx, uint64_t *out_buf_id) {
    uint32_t idx1 = (uint32_t)(wrapper_ctx & 0x1FFFU);
    if (idx1 == 0 || idx1 > WING_RIO_MAX_INFLIGHT) {
        return 0;
    }
    uint32_t idx = idx1 - 1U;
    int matched = 0;
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    if (g_rio_inflight[idx].in_use && g_rio_inflight[idx].wrapper_ctx == wrapper_ctx) {
        *out_user_ctx = (ULONGLONG)g_rio_inflight[idx].user_req_ctx;
        *out_buf_id = g_rio_inflight[idx].buf_id;
        memset(&g_rio_inflight[idx], 0, sizeof(g_rio_inflight[idx]));
        matched = 1;
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
    return matched;
}

static int record_rio_reg_buf(uint64_t buf_id, uint32_t len) {
    AcquireSRWLockExclusive(&g_rio_reg_lock);
    int free_idx = -1;
    for (int i = 0; i < WING_RIO_MAX_REG_BUFS; i++) {
        if (g_rio_reg_bufs[i].buf_id == buf_id && !g_rio_reg_bufs[i].closing) {
            g_rio_reg_bufs[i].len = len;
            ReleaseSRWLockExclusive(&g_rio_reg_lock);
            return 1;
        }
        if (free_idx < 0 && g_rio_reg_bufs[i].buf_id == 0 && !g_rio_reg_bufs[i].closing &&
            g_rio_reg_bufs[i].refcount == 0) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        g_rio_reg_bufs[free_idx].buf_id = buf_id;
        g_rio_reg_bufs[free_idx].len = len;
        g_rio_reg_bufs[free_idx].refcount = 0;
        g_rio_reg_bufs[free_idx].closing = 0;
        if (free_idx + 1 > g_rio_reg_bufs_hwm) {
            g_rio_reg_bufs_hwm = free_idx + 1;
        }
        ReleaseSRWLockExclusive(&g_rio_reg_lock);
        return 1;
    }
    ReleaseSRWLockExclusive(&g_rio_reg_lock);
    return 0;
}

static int acquire_rio_reg_buf(uint64_t buf_id, uint32_t *out_len) {
    if (buf_id == 0) return 0;
    AcquireSRWLockExclusive(&g_rio_reg_lock);
    for (int i = 0; i < g_rio_reg_bufs_hwm; i++) {
        if (g_rio_reg_bufs[i].buf_id == buf_id && !g_rio_reg_bufs[i].closing) {
            if (g_rio_reg_bufs[i].refcount == UINT32_MAX) {
                ReleaseSRWLockExclusive(&g_rio_reg_lock);
                return 0;
            }
            g_rio_reg_bufs[i].refcount++;
            *out_len = g_rio_reg_bufs[i].len;
            ReleaseSRWLockExclusive(&g_rio_reg_lock);
            return 1;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_reg_lock);
    return 0;
}

static void release_rio_reg_buf_n(uint64_t buf_id, uint32_t count) {
    if (buf_id == 0 || count == 0) return;
    int should_deregister = 0;
    AcquireSRWLockExclusive(&g_rio_reg_lock);
    for (int i = 0; i < g_rio_reg_bufs_hwm; i++) {
        if (g_rio_reg_bufs[i].buf_id == buf_id) {
            if (g_rio_reg_bufs[i].refcount >= count) {
                g_rio_reg_bufs[i].refcount -= count;
            } else {
                g_rio_reg_bufs[i].refcount = 0;
            }
            if (g_rio_reg_bufs[i].refcount == 0 && g_rio_reg_bufs[i].closing) {
                g_rio_reg_bufs[i].buf_id = 0;
                g_rio_reg_bufs[i].len = 0;
                g_rio_reg_bufs[i].closing = 0;
                should_deregister = 1;
            }
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_reg_lock);
    if (should_deregister && g_rio.RIODeregisterBuffer) {
        g_rio.RIODeregisterBuffer((WING_RIO_BUFFERID)(uintptr_t)buf_id);
    }
}

static void release_rio_reg_buf(uint64_t buf_id) { release_rio_reg_buf_n(buf_id, 1); }

static void retire_rio_inflight_batch(WING_RIO_RESULT *batch, ULONG n) {
    if (n == 0) return;
    uint64_t bufs[256];
    ULONG n_bufs = 0;
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    for (ULONG k = 0; k < n; k++) {
        uint64_t wrapper_ctx = (uint64_t)batch[k].RequestCorrelation;
        uint32_t idx1 = (uint32_t)(wrapper_ctx & 0x1FFFU);
        if (idx1 == 0 || idx1 > WING_RIO_MAX_INFLIGHT) {
            continue;
        }
        uint32_t idx = idx1 - 1U;
        if (g_rio_inflight[idx].in_use && g_rio_inflight[idx].wrapper_ctx == wrapper_ctx) {
            batch[k].RequestCorrelation = (ULONGLONG)g_rio_inflight[idx].user_req_ctx;
            uint64_t bid = g_rio_inflight[idx].buf_id;
            g_rio_inflight[idx].in_use = 0;
            g_rio_inflight[idx].wrapper_ctx = 0;
            g_rio_inflight[idx].buf_id = 0;
            g_rio_inflight[idx].rq_id = 0;
            if (bid != 0 && n_bufs < 256) {
                bufs[n_bufs++] = bid;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);
    if (n_bufs == 0) return;
    ULONG i = 0;
    while (i < n_bufs) {
        uint64_t cur = bufs[i];
        uint32_t run = 1;
        while (i + run < n_bufs && bufs[i + run] == cur) {
            run++;
        }
        release_rio_reg_buf_n(cur, run);
        i += run;
    }
}

static wing_rio_cq_slot *find_rio_cq_slot_locked(WING_RIO_CQ cq) {
    if (!cq) return NULL;
    for (int i = 0; i < g_rio_cqs_hwm; i++) {
        if (g_rio_cqs[i].cq == cq) {
            return &g_rio_cqs[i];
        }
    }
    return NULL;
}

static wing_rio_cq_slot *acquire_rio_cq_slot(WING_RIO_CQ cq) {
    if (!cq) return NULL;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    wing_rio_cq_slot *slot = find_rio_cq_slot_locked(cq);
    if (slot != NULL && !slot->closing && slot->refcount < UINT32_MAX) {
        slot->refcount++;
    } else {
        slot = NULL;
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    return slot;
}

static int retire_rio_inflight(uint64_t wrapper_ctx, ULONGLONG *out_user_ctx, uint64_t *out_buf_id);

static void drain_and_cancel_rio_cq(WING_RIO_CQ cq) {
    if (cq == NULL || !g_rio.RIODequeueCompletion) return;
    uint64_t cq_id = (uint64_t)(uintptr_t)cq;
    WING_RIO_RESULT batch[256];
    for (int pass = 0; pass < 64; pass++) {
        ULONG n = g_rio.RIODequeueCompletion(cq, batch, 256);
        if (n == WING_RIO_CORRUPT_CQ || n == 0) break;
        for (ULONG k = 0; k < n; k++) {
            uint64_t buf_to_release = 0;
            if (retire_rio_inflight((uint64_t)batch[k].RequestCorrelation, &batch[k].RequestCorrelation,
                                    &buf_to_release)) {
                if (buf_to_release != 0) release_rio_reg_buf(buf_to_release);
            }
        }
        if (n < 256) break;
    }

    int64_t cancel_socks[64];
    int n_socks = 0;
    AcquireSRWLockExclusive(&g_rio_inflight_lock);
    for (int i = 0; i < WING_RIO_MAX_INFLIGHT && n_socks < 64; i++) {
        if (g_rio_inflight[i].in_use && ((!g_rio_inflight[i].is_send && g_rio_inflight[i].recv_cq == cq_id) ||
                                         (g_rio_inflight[i].is_send && g_rio_inflight[i].send_cq == cq_id))) {
            int64_t s = g_rio_inflight[i].sock_fd;
            if (s > 0) {
                int dup = 0;
                for (int j = 0; j < n_socks; j++) {
                    if (cancel_socks[j] == s) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) cancel_socks[n_socks++] = s;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_rio_inflight_lock);

    for (int i = 0; i < n_socks; i++) {
        (void)CancelIoEx((HANDLE)(uintptr_t)cancel_socks[i], NULL);
    }

    for (int wait_pass = 0; wait_pass < 16; wait_pass++) {
        int any_drained = 0;
        for (;;) {
            ULONG n = g_rio.RIODequeueCompletion(cq, batch, 256);
            if (n == WING_RIO_CORRUPT_CQ || n == 0) break;
            any_drained = 1;
            for (ULONG k = 0; k < n; k++) {
                uint64_t buf_to_release = 0;
                if (retire_rio_inflight((uint64_t)batch[k].RequestCorrelation, &batch[k].RequestCorrelation,
                                        &buf_to_release)) {
                    if (buf_to_release != 0) release_rio_reg_buf(buf_to_release);
                }
            }
            if (n < 256) break;
        }
        int remaining = 0;
        AcquireSRWLockExclusive(&g_rio_inflight_lock);
        for (int i = 0; i < WING_RIO_MAX_INFLIGHT; i++) {
            if (g_rio_inflight[i].in_use && ((!g_rio_inflight[i].is_send && g_rio_inflight[i].recv_cq == cq_id) ||
                                             (g_rio_inflight[i].is_send && g_rio_inflight[i].send_cq == cq_id))) {
                remaining = 1;
                break;
            }
        }
        ReleaseSRWLockExclusive(&g_rio_inflight_lock);
        if (!remaining) break;
        if (!any_drained) SwitchToThread();
    }
    retire_rio_rqs_for_cq(cq_id);
}

static void release_rio_cq_slot(wing_rio_cq_slot *slot) {
    if (!slot) return;
    WING_RIO_CQ close_cq = NULL;
    HANDLE close_ev = NULL;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    if (slot->refcount > 0) slot->refcount--;
    if (slot->refcount == 0 && slot->closing) {
        close_cq = slot->cq;
        close_ev = slot->ev;
        slot->cq = NULL;
        slot->ev = NULL;
        slot->armed = 0;
        slot->corrupt = 0;
        slot->closing = 0;
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (close_cq != NULL && g_rio.RIOCloseCompletionQueue) {
        drain_and_cancel_rio_cq(close_cq);
        g_rio.RIOCloseCompletionQueue(close_cq);
    }
    if (close_ev != NULL) CloseHandle(close_ev);
}

static BOOL CALLBACK init_rio_table_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;

    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        g_rio_available = 0;
        return TRUE;
    }

    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_REGISTERED_IO | WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
        if (s == INVALID_SOCKET) {
            g_rio_available = 0;
            return TRUE;
        }
    }

    memset(&g_rio, 0, sizeof(g_rio));
    g_rio.cbSize = sizeof(g_rio);

    GUID functionTableId = k_rio_guid;
    DWORD bytes = 0;
    int rc = WSAIoctl(s, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER, &functionTableId, sizeof(functionTableId), &g_rio,
                      sizeof(g_rio), &bytes, NULL, NULL);

    GUID acceptexId = k_acceptex_guid;
    DWORD ax_bytes = 0;
    (void)WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &acceptexId, sizeof(acceptexId), &g_acceptex,
                   sizeof(g_acceptex), &ax_bytes, NULL, NULL);

    closesocket(s);

    QueryPerformanceFrequency(&g_rio_qpc_freq);
    if (rc == 0 && g_rio.cbSize >= sizeof(g_rio) && g_rio.RIORegisterBuffer != NULL) {
        g_rio_available = 1;
    } else {
        g_rio_available = 0;
    }
    return TRUE;
}

static int init_rio_table(void) {
    InitOnceExecuteOnce(&g_rio_once, init_rio_table_once_cb, NULL, NULL);
    return g_rio_available ? 0 : -1;
}

#ifndef ENOSYS
#define ENOSYS 38
#endif
#ifndef EINVAL
#define EINVAL 22
#endif

int32_t wing_rio_probe(void) {
    if (init_rio_table() == 0) {
        return 0;
    }
    return -ENOSYS;
}

int32_t wing_rio_available(void) {
    init_rio_table();
    return g_rio_available;
}

static uint64_t wing_rio_register_buffer(void *buf, uint32_t len) {
    if (init_rio_table() != 0) {
        return 0;
    }
    if (!buf || len == 0 || !g_rio.RIORegisterBuffer) {
        return 0;
    }
    WING_RIO_BUFFERID id = g_rio.RIORegisterBuffer((char *)buf, len);
    uintptr_t raw = (uintptr_t)id;
    if (raw == 0 || raw == WING_RIO_INVALID_BUFFERID_32 || raw == WING_RIO_INVALID_BUFFERID_64) {
        return 0;
    }
    if (!record_rio_reg_buf((uint64_t)raw, len)) {
        if (g_rio.RIODeregisterBuffer) {
            g_rio.RIODeregisterBuffer(id);
        }
        return 0;
    }
    return (uint64_t)raw;
}

uint64_t wing_rio_register_slice(wing_rio_bytes_rw buf) {
    if (!buf.data || buf.len <= 0 || buf.len > 0x7FFFFFFFLL) {
        return 0;
    }
    return wing_rio_register_buffer(buf.data, (uint32_t)buf.len);
}

void wing_rio_deregister_buffer(uint64_t buf_id) {
    uintptr_t raw = (uintptr_t)buf_id;
    if (init_rio_table() != 0 || raw == 0 || raw == WING_RIO_INVALID_BUFFERID_32 ||
        raw == WING_RIO_INVALID_BUFFERID_64 || !g_rio.RIODeregisterBuffer) {
        return;
    }
    int should_deregister = 0;
    AcquireSRWLockExclusive(&g_rio_reg_lock);
    for (int i = 0; i < g_rio_reg_bufs_hwm; i++) {
        if (g_rio_reg_bufs[i].buf_id == buf_id && !g_rio_reg_bufs[i].closing) {
            if (g_rio_reg_bufs[i].refcount == 0) {
                g_rio_reg_bufs[i].buf_id = 0;
                g_rio_reg_bufs[i].len = 0;
                should_deregister = 1;
            } else {
                g_rio_reg_bufs[i].closing = 1;
            }
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_reg_lock);
    if (should_deregister) {
        g_rio.RIODeregisterBuffer((WING_RIO_BUFFERID)raw);
    }
}

uint64_t wing_rio_create_cq(uint32_t queue_size) {
    if (init_rio_table() != 0) {
        return 0;
    }
    if (queue_size == 0 || !g_rio.RIOCreateCompletionQueue) {
        return 0;
    }

    // Manual-reset event paired with NotifyReset = TRUE:
    // Windows atomically resets EventHandle inside RIONotify and immediately signals it
    // if the CQ is non-empty, closing the ResetEvent + WSAEINVAL lost-wakeup race.
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev == NULL) {
        return 0;
    }

    WING_RIO_NOTIFICATION_COMPLETION notif;
    memset(&notif, 0, sizeof(notif));
    notif.Type = 1; // RIO_EVENT_COMPLETION
    notif.Event.EventHandle = ev;
    notif.Event.NotifyReset = TRUE;

    WING_RIO_CQ cq = g_rio.RIOCreateCompletionQueue(queue_size, &notif);
    if (cq == NULL || (uintptr_t)cq == (uintptr_t)RIO_INVALID_CQ) {
        CloseHandle(ev);
        return 0;
    }

    int slot_idx = -1;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    for (int i = 0; i < WING_RIO_MAX_CQS; i++) {
        if (g_rio_cqs[i].cq == NULL && !g_rio_cqs[i].closing && g_rio_cqs[i].refcount == 0) {
            slot_idx = i;
            g_rio_cqs[i].cq = cq;
            g_rio_cqs[i].ev = ev;
            g_rio_cqs[i].armed = 0;
            g_rio_cqs[i].corrupt = 0;
            g_rio_cqs[i].closing = 0;
            g_rio_cqs[i].refcount = 0;
            if (i + 1 > g_rio_cqs_hwm) {
                g_rio_cqs_hwm = i + 1;
            }
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (slot_idx < 0) {
        if (g_rio.RIOCloseCompletionQueue) g_rio.RIOCloseCompletionQueue(cq);
        CloseHandle(ev);
        return 0;
    }
    return (uint64_t)(uintptr_t)cq;
}

void wing_rio_close_cq(uint64_t cq_id) {
    if (init_rio_table() != 0 || cq_id == 0 || !g_rio.RIOCloseCompletionQueue) {
        return;
    }
    WING_RIO_CQ cq = (WING_RIO_CQ)(uintptr_t)cq_id;
    WING_RIO_CQ close_cq = NULL;
    HANDLE close_ev = NULL;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    wing_rio_cq_slot *slot = find_rio_cq_slot_locked(cq);
    if (slot && !slot->closing) {
        if (slot->refcount == 0) {
            close_cq = slot->cq;
            close_ev = slot->ev;
            slot->cq = NULL;
            slot->ev = NULL;
            slot->armed = 0;
            slot->corrupt = 0;
            slot->closing = 0;
        } else {
            slot->closing = 1;
            if (slot->ev != NULL) {
                (void)SetEvent(slot->ev);
            }
        }
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (close_cq != NULL) {
        drain_and_cancel_rio_cq(close_cq);
        g_rio.RIOCloseCompletionQueue(close_cq);
    }
    if (close_ev != NULL) CloseHandle(close_ev);
}

static int64_t dequeue_rio_cq_locked(WING_RIO_CQ cq, wing_rio_cq_slot *slot, wing_rio_results_rw dst,
                                     int *out_corrupt) {
    WING_RIO_RESULT aligned_batch[256];
    int64_t total = 0;
    *out_corrupt = 0;
    if (slot->closing || slot->corrupt) {
        *out_corrupt = 1;
        return 0;
    }
    while (total < dst.len) {
        ULONG cap = (dst.len - total > 256) ? 256 : (ULONG)(dst.len - total);
        ULONG n = g_rio.RIODequeueCompletion(cq, aligned_batch, cap);
        if (n == WING_RIO_CORRUPT_CQ) {
            slot->corrupt = 1;
            *out_corrupt = 1;
            break;
        }
        if (n == 0) {
            break;
        }
        retire_rio_inflight_batch(aligned_batch, n);
        memcpy(dst.data + total, aligned_batch, (size_t)n * sizeof(WING_RIO_RESULT));
        total += (int64_t)n;
        if (n < cap) {
            break;
        }
    }
    if (!(*out_corrupt) && total > 0) {
        slot->armed = 0;
    }
    return total;
}

static int arm_rio_notify_locked(WING_RIO_CQ cq, wing_rio_cq_slot *slot) {
    if (slot->closing || slot->ev == NULL || slot->corrupt) {
        return -1;
    }
    // Always invoke RIONotify: with NotifyReset=TRUE, RIONotify atomically resets EventHandle
    // and re-arms notification (immediately signaling if the CQ is already non-empty), or
    // returns WSAEALREADY (10037) / WSAEINVAL harmlessly when a notification is already pending.
    INT rc = g_rio.RIONotify(cq);
    if (rc == ERROR_SUCCESS || rc == WSAEALREADY || rc == WSAEINVAL) {
        slot->armed = 1;
        return 0;
    }
    slot->armed = 0;
    return -1;
}

int32_t wing_rio_wait_cq(uint64_t cq_id, int32_t timeout_ms) {
    if (init_rio_table() != 0 || cq_id == 0 || !g_rio.RIONotify) {
        return -1;
    }
    WING_RIO_CQ cq = (WING_RIO_CQ)(uintptr_t)cq_id;
    wing_rio_cq_slot *slot = acquire_rio_cq_slot(cq);
    if (!slot) {
        return -1;
    }

    HANDLE ev = NULL;
    int prep_err = 0;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    if (arm_rio_notify_locked(cq, slot) != 0) {
        prep_err = 1;
    } else {
        ev = slot->ev;
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (prep_err) {
        release_rio_cq_slot(slot);
        return -1;
    }

    DWORD wait_ms = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;
    DWORD w = WaitForSingleObject(ev, wait_ms);

    int32_t ret = -1;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    if (slot->closing || slot->corrupt) {
        ret = -1;
    } else if (w == WAIT_OBJECT_0) {
        slot->armed = 0;
        ret = 1;
    } else if (w == WAIT_TIMEOUT) {
        ret = 0;
    } else {
        slot->armed = 0;
        ret = -1;
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    release_rio_cq_slot(slot);
    return ret;
}

int32_t wing_rio_dequeue_slice(uint64_t cq_id, wing_rio_results_rw dst) {
    if (init_rio_table() != 0) {
        return 0;
    }
    if (!cq_id || !dst.data || dst.len <= 0 || !g_rio.RIODequeueCompletion) {
        return 0;
    }

    WING_RIO_CQ cq = (WING_RIO_CQ)(uintptr_t)cq_id;
    int corrupt = 0;
    int64_t total = 0;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    wing_rio_cq_slot *slot = find_rio_cq_slot_locked(cq);
    if (!slot || slot->closing) {
        corrupt = 1;
    } else {
        total = dequeue_rio_cq_locked(cq, slot, dst, &corrupt);
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    return corrupt ? -1 : (int32_t)total;
}

int32_t wing_rio_dequeue_or_wait(uint64_t cq_id, wing_rio_results_rw dst, int32_t timeout_ms) {
    if (init_rio_table() != 0) {
        return 0;
    }
    if (!cq_id || !dst.data || dst.len <= 0 || !g_rio.RIODequeueCompletion || !g_rio.RIONotify) {
        return 0;
    }

    WING_RIO_CQ cq = (WING_RIO_CQ)(uintptr_t)cq_id;
    int corrupt = 0;
    int64_t total = 0;
    wing_rio_cq_slot *slot = NULL;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    slot = find_rio_cq_slot_locked(cq);
    if (!slot || slot->closing || slot->refcount == UINT32_MAX) {
        corrupt = 1;
        slot = NULL;
    } else {
        total = dequeue_rio_cq_locked(cq, slot, dst, &corrupt);
        if (!corrupt && total == 0 && timeout_ms != 0) {
            slot->refcount++;
        } else {
            slot = NULL;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (corrupt || total > 0 || timeout_ms == 0 || !slot) {
        return corrupt ? -1 : (int32_t)total;
    }

    // Bounded QPC-timed adaptive spin (~150 us) so fast loopback completions avoid a 15.625 ms timer tick.
    LARGE_INTEGER t0, now;
    QueryPerformanceCounter(&t0);
    int64_t spin_limit = g_rio_qpc_freq.QuadPart / 6666; // ~150 us
    if (spin_limit < 1) spin_limit = 1;
    int spin_iters = 0;
    for (;;) {
        for (int k = 0; k < 16; k++) {
            YieldProcessor();
        }
        AcquireSRWLockExclusive(&g_rio_cqs_lock);
        total = dequeue_rio_cq_locked(cq, slot, dst, &corrupt);
        ReleaseSRWLockExclusive(&g_rio_cqs_lock);
        if (corrupt || total > 0) {
            release_rio_cq_slot(slot);
            return corrupt ? -1 : (int32_t)total;
        }
        spin_iters++;
        if (spin_iters == 32) {
            SwitchToThread();
        }
        QueryPerformanceCounter(&now);
        if ((now.QuadPart - t0.QuadPart) >= spin_limit || spin_iters >= 2048) {
            break;
        }
    }

    HANDLE ev = NULL;
    int prep_err = 0;
    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    if (arm_rio_notify_locked(cq, slot) != 0) {
        prep_err = 1;
    } else {
        ev = slot->ev;
        total = dequeue_rio_cq_locked(cq, slot, dst, &corrupt);
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    if (prep_err || corrupt || total > 0) {
        release_rio_cq_slot(slot);
        return (prep_err || corrupt) ? -1 : (int32_t)total;
    }

    DWORD wait_ms = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;
    DWORD w = WaitForSingleObject(ev, wait_ms);

    AcquireSRWLockExclusive(&g_rio_cqs_lock);
    if (slot->closing || slot->corrupt) {
        corrupt = 1;
    } else {
        if (w == WAIT_OBJECT_0) {
            slot->armed = 0;
        } else if (w != WAIT_TIMEOUT) {
            slot->armed = 0;
            corrupt = 1;
        }
        if (!corrupt) {
            total = dequeue_rio_cq_locked(cq, slot, dst, &corrupt);
        }
    }
    ReleaseSRWLockExclusive(&g_rio_cqs_lock);
    release_rio_cq_slot(slot);
    return corrupt ? -1 : (int32_t)total;
}

uint64_t wing_rio_create_rq_ctx(int64_t sock_fd, uint32_t max_recv, uint32_t max_send, uint64_t recv_cq,
                                uint64_t send_cq, uint64_t sock_ctx) {
    if (init_rio_table() != 0) {
        return 0;
    }
    if (sock_fd <= 0 || recv_cq == 0 || send_cq == 0 || !g_rio.RIOCreateRequestQueue) {
        return 0;
    }
    int rq_slot = reserve_rio_rq_slot(sock_fd, recv_cq, send_cq);
    if (rq_slot < 0) {
        return 0;
    }
    WING_RIO_RQ rq =
        g_rio.RIOCreateRequestQueue((SOCKET)sock_fd, max_recv, 1, max_send, 1, (WING_RIO_CQ)(uintptr_t)recv_cq,
                                    (WING_RIO_CQ)(uintptr_t)send_cq, (PVOID)(uintptr_t)sock_ctx);
    if ((uintptr_t)rq == (uintptr_t)RIO_INVALID_RQ) {
        commit_rio_rq_slot(rq_slot, 0);
        return 0;
    }
    uint64_t rq_id = (uint64_t)(uintptr_t)rq;
    commit_rio_rq_slot(rq_slot, rq_id);
    return rq_id;
}

int32_t wing_rio_post_recv(uint64_t rq_id, uint64_t buf_id, uint32_t offset, uint32_t length, uint64_t req_ctx) {
    if (init_rio_table() != 0 || rq_id == 0 || buf_id == 0 || !g_rio.RIOReceive) {
        return -1;
    }
    uint32_t reg_len = 0;
    if (!acquire_rio_reg_buf(buf_id, &reg_len)) {
        return -EINVAL;
    }
    if (offset > reg_len || length > reg_len - offset) {
        release_rio_reg_buf(buf_id);
        return -EINVAL;
    }
    uint64_t wctx = alloc_rio_inflight(rq_id, buf_id, req_ctx, 0);
    if (wctx == 0) {
        release_rio_reg_buf(buf_id);
        return -16; /* -EBUSY */
    }
    WING_RIO_BUF buf;
    buf.BufferId = (WING_RIO_BUFFERID)(uintptr_t)buf_id;
    buf.Offset = offset;
    buf.Length = length;
    BOOL ok = g_rio.RIOReceive((WING_RIO_RQ)(uintptr_t)rq_id, &buf, 1, 0, (PVOID)(uintptr_t)wctx);
    if (!ok) {
        int32_t rc = (int32_t)WSAGetLastError();
        ULONGLONG dummy_ctx = 0;
        uint64_t dummy_buf = 0;
        if (retire_rio_inflight(wctx, &dummy_ctx, &dummy_buf) && dummy_buf != 0) {
            release_rio_reg_buf(dummy_buf);
        } else {
            release_rio_reg_buf(buf_id);
        }
        return rc;
    }
    return 0;
}

int32_t wing_rio_post_send(uint64_t rq_id, uint64_t buf_id, uint32_t offset, uint32_t length, uint64_t req_ctx) {
    if (init_rio_table() != 0 || rq_id == 0 || buf_id == 0 || !g_rio.RIOSend) {
        return -1;
    }
    uint32_t reg_len = 0;
    if (!acquire_rio_reg_buf(buf_id, &reg_len)) {
        return -EINVAL;
    }
    if (offset > reg_len || length > reg_len - offset) {
        release_rio_reg_buf(buf_id);
        return -EINVAL;
    }
    uint64_t wctx = alloc_rio_inflight(rq_id, buf_id, req_ctx, 1);
    if (wctx == 0) {
        release_rio_reg_buf(buf_id);
        return -16; /* -EBUSY */
    }
    WING_RIO_BUF buf;
    buf.BufferId = (WING_RIO_BUFFERID)(uintptr_t)buf_id;
    buf.Offset = offset;
    buf.Length = length;
    BOOL ok = g_rio.RIOSend((WING_RIO_RQ)(uintptr_t)rq_id, &buf, 1, 0, (PVOID)(uintptr_t)wctx);
    if (!ok) {
        int32_t rc = (int32_t)WSAGetLastError();
        ULONGLONG dummy_ctx = 0;
        uint64_t dummy_buf = 0;
        if (retire_rio_inflight(wctx, &dummy_ctx, &dummy_buf) && dummy_buf != 0) {
            release_rio_reg_buf(dummy_buf);
        } else {
            release_rio_reg_buf(buf_id);
        }
        return rc;
    }
    return 0;
}

typedef struct {
    SOCKET lsock;
    int family;
    int active;
} wing_rio_listener_entry;

static wing_rio_listener_entry g_rio_listeners[WING_RIO_MAX_LISTENERS];

static void record_rio_listener(SOCKET s, int family) {
    AcquireSRWLockExclusive(&g_rio_listeners_lock);
    int free_idx = -1;
    for (int i = 0; i < WING_RIO_MAX_LISTENERS; i++) {
        if (g_rio_listeners[i].active && g_rio_listeners[i].lsock == s) {
            g_rio_listeners[i].family = family;
            ReleaseSRWLockExclusive(&g_rio_listeners_lock);
            return;
        }
        if (!g_rio_listeners[i].active && free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        g_rio_listeners[free_idx].lsock = s;
        g_rio_listeners[free_idx].family = family;
        g_rio_listeners[free_idx].active = 1;
    }
    ReleaseSRWLockExclusive(&g_rio_listeners_lock);
}

static void remove_rio_listener(SOCKET s) {
    AcquireSRWLockExclusive(&g_rio_listeners_lock);
    for (int i = 0; i < WING_RIO_MAX_LISTENERS; i++) {
        if (g_rio_listeners[i].active && g_rio_listeners[i].lsock == s) {
            g_rio_listeners[i].active = 0;
            g_rio_listeners[i].lsock = 0;
            g_rio_listeners[i].family = 0;
        }
    }
    ReleaseSRWLockExclusive(&g_rio_listeners_lock);
}

int64_t wing_rio_listen(wing_rio_str_ro host, uint16_t port, int32_t backlog) {
    if (init_rio_table() != 0) {
        return -1;
    }

    char host_str[128];
    if (host.len < 0 || host.len >= (int64_t)sizeof(host_str)) {
        return -1;
    }
    if (host.len > 0) {
        if (host.data == NULL || memchr(host.data, '\0', (size_t)host.len) != NULL) {
            return -1;
        }
        memcpy(host_str, host.data, (size_t)host.len);
        host_str[host.len] = '\0';
    } else {
        host_str[0] = '\0';
    }

    const char *h = host_str;
    size_t hlen = strlen(h);
    char stripped[128];
    if (hlen >= 2 && h[0] == '[' && h[hlen - 1] == ']') {
        memcpy(stripped, h + 1, hlen - 2);
        stripped[hlen - 2] = '\0';
        h = stripped;
    }

    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    int addr_len = 0;
    int family = AF_INET;

    struct in6_addr addr6;
    struct in_addr addr4;
    if (h[0] == '\0' || strcmp(h, "0.0.0.0") == 0) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr.s_addr = INADDR_ANY;
        addr_len = (int)sizeof(struct sockaddr_in);
    } else if (strcmp(h, "localhost") == 0) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr_len = (int)sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET, h, &addr4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = addr4;
        addr_len = (int)sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, h, &addr6) == 1) {
        family = AF_INET6;
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = addr6;
        addr_len = (int)sizeof(struct sockaddr_in6);
    } else {
        return -1;
    }

    SOCKET s = WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_REGISTERED_IO | WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        return -1;
    }
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&opt, sizeof(opt));
    if (family == AF_INET6) {
        int v6only = (strcmp(h, "::") == 0) ? 0 : 1;
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof(v6only));
    }

    if (bind(s, (struct sockaddr *)&ss, addr_len) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    if (listen(s, backlog > 0 ? backlog : 128) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    record_rio_listener(s, family);
    return (int64_t)s;
}

static int query_socket_family(SOCKET s) {
    AcquireSRWLockShared(&g_rio_listeners_lock);
    for (int i = 0; i < WING_RIO_MAX_LISTENERS; i++) {
        if (g_rio_listeners[i].active && g_rio_listeners[i].lsock == s) {
            int fam = g_rio_listeners[i].family;
            ReleaseSRWLockShared(&g_rio_listeners_lock);
            return fam;
        }
    }
    ReleaseSRWLockShared(&g_rio_listeners_lock);
    struct sockaddr_storage ss;
    int len = (int)sizeof(ss);
    memset(&ss, 0, sizeof(ss));
    if (getsockname(s, (struct sockaddr *)&ss, &len) == 0 && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
        return (int)ss.ss_family;
    }
    return AF_INET;
}

static int64_t finalize_rio_accepted_socket(SOCKET lsock, SOCKET asock) {
    (void)setsockopt(asock, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&lsock, sizeof(lsock));
    int nodelay = 1;
    (void)setsockopt(asock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
    u_long nonblock = 1;
    (void)ioctlsocket(asock, FIONBIO, &nonblock);
    return (int64_t)asock;
}

typedef struct {
    SOCKET lsock;
    SOCKET asock;
    HANDLE ev;
    OVERLAPPED ov;
    uint8_t addr_buf[WING_RIO_ACCEPT_ADDR_LEN * 2];
    int in_use;
    int pending;
    int busy;
    int cancel_req;
} wing_rio_accept_slot;

static wing_rio_accept_slot g_rio_accept_slots[WING_RIO_ACCEPT_SLOTS];
static int g_rio_accept_hwm = 0;

int32_t wing_rio_is_listener(int64_t sock_fd) {
    if (sock_fd <= 0) {
        return 0;
    }
    SOCKET s = (SOCKET)sock_fd;
    struct sockaddr_storage ss;
    int len = (int)sizeof(ss);
    if (getsockname(s, (struct sockaddr *)&ss, &len) != 0) {
        remove_rio_listener(s);
        return 0;
    }
    int accept_conn = 0;
    int opt_len = (int)sizeof(accept_conn);
    if (getsockopt(s, SOL_SOCKET, SO_ACCEPTCONN, (char *)&accept_conn, &opt_len) == 0 && !accept_conn) {
        remove_rio_listener(s);
        return 0;
    }
    WSAPOLLFD pfd;
    pfd.fd = s;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    if (WSAPoll(&pfd, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK) {
        record_rio_listener(s, (ss.ss_family == AF_INET6) ? AF_INET6 : AF_INET);
        return 1;
    }
    remove_rio_listener(s);
    return 0;
}

// Tears down an accept slot that the caller exclusively owns (slot->busy == 1).
// Cancels in-flight AcceptEx I/O if requested and waits for kernel retirement before zeroing the slot.
static void retire_rio_accept_slot_owned(wing_rio_accept_slot *slot, int cancel_io) {
    SOCKET lsock = slot->lsock;
    int was_pending = slot->pending;
    if (cancel_io && was_pending && lsock != INVALID_SOCKET && lsock != 0) {
        CancelIoEx((HANDLE)lsock, &slot->ov);
        DWORD bytes = 0;
        DWORD flags = 0;
        while (!HasOverlappedIoCompleted(&slot->ov)) {
            if (!WSAGetOverlappedResult(lsock, &slot->ov, &bytes, TRUE, &flags)) {
                int err = WSAGetLastError();
                if (err != WSA_IO_INCOMPLETE && err != WSA_IO_PENDING) {
                    break;
                }
                SwitchToThread();
            }
        }
    }
    HANDLE ev = slot->ev;
    SOCKET asock = slot->asock;
    AcquireSRWLockExclusive(&g_rio_accept_lock);
    memset(slot, 0, sizeof(*slot));
    ReleaseSRWLockExclusive(&g_rio_accept_lock);
    if (ev != NULL) {
        CloseHandle(ev);
    }
    if (asock != INVALID_SOCKET && asock != 0) {
        closesocket(asock);
    }
}

int32_t wing_rio_cancel_accept(int64_t listen_fd) {
    int32_t cancelled = 0;
    int cancel_all = (listen_fd <= 0);
    SOCKET lsock = cancel_all ? 0 : (SOCKET)listen_fd;

    if (cancel_all) {
        AcquireSRWLockExclusive(&g_rio_listeners_lock);
        memset(g_rio_listeners, 0, sizeof(g_rio_listeners));
        ReleaseSRWLockExclusive(&g_rio_listeners_lock);
    } else {
        remove_rio_listener(lsock);
    }

    for (int i = 0; i < WING_RIO_ACCEPT_SLOTS; i++) {
        wing_rio_accept_slot *slot = &g_rio_accept_slots[i];
        int waited_poller = 0;
        for (;;) {
            AcquireSRWLockExclusive(&g_rio_accept_lock);
            if (!slot->in_use || (!cancel_all && slot->lsock != lsock)) {
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                if (waited_poller) cancelled++;
                break;
            }
            if (slot->busy) {
                slot->cancel_req = 1;
                if (slot->pending && slot->lsock != INVALID_SOCKET && slot->lsock != 0) {
                    CancelIoEx((HANDLE)slot->lsock, &slot->ov);
                }
                waited_poller = 1;
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                SwitchToThread();
                continue;
            }
            slot->busy = 1;
            slot->cancel_req = 1;
            ReleaseSRWLockExclusive(&g_rio_accept_lock);
            retire_rio_accept_slot_owned(slot, 1);
            cancelled++;
            break;
        }
    }
    return cancelled;
}

static void reset_rio_accept_slot_preserve_ev_locked(wing_rio_accept_slot *slot) {
    HANDLE persist_ev = slot->ev;
    memset(slot, 0, sizeof(*slot));
    slot->asock = INVALID_SOCKET;
    slot->ev = persist_ev;
}

int64_t wing_rio_poll_accept(int64_t listen_fd, int32_t timeout_ms) {
    if (init_rio_table() != 0 || listen_fd <= 0 || !g_acceptex) {
        return -1;
    }
    SOCKET lsock = (SOCKET)listen_fd;
    int family = 0;

    for (int attempt = 0; attempt < 2; attempt++) {
        wing_rio_accept_slot *slot = NULL;
        int already_pending = 0;
        int cancelling = 0;

        AcquireSRWLockExclusive(&g_rio_accept_lock);
        for (int i = 0; i < g_rio_accept_hwm; i++) {
            if (g_rio_accept_slots[i].in_use && g_rio_accept_slots[i].lsock == lsock) {
                if (g_rio_accept_slots[i].cancel_req) {
                    cancelling = 1;
                    slot = NULL;
                    break;
                }
                if (!g_rio_accept_slots[i].busy) {
                    slot = &g_rio_accept_slots[i];
                    slot->busy = 1;
                    already_pending = slot->pending;
                    break;
                }
            }
        }
        if (!slot && !cancelling) {
            for (int i = 0; i < WING_RIO_ACCEPT_SLOTS; i++) {
                if (!g_rio_accept_slots[i].in_use) {
                    slot = &g_rio_accept_slots[i];
                    HANDLE persist_ev = slot->ev;
                    memset(slot, 0, sizeof(*slot));
                    slot->ev = persist_ev;
                    slot->in_use = 1;
                    slot->busy = 1;
                    slot->lsock = lsock;
                    slot->asock = INVALID_SOCKET;
                    if (i + 1 > g_rio_accept_hwm) {
                        g_rio_accept_hwm = i + 1;
                    }
                    break;
                }
            }
        }
        ReleaseSRWLockExclusive(&g_rio_accept_lock);

        if (cancelling) return -1;
        if (!slot) return -1;

        if (!already_pending) {
            if (family == 0) {
                family = query_socket_family(lsock);
            }
            SOCKET asock =
                WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_REGISTERED_IO | WSA_FLAG_OVERLAPPED);
            if (asock == INVALID_SOCKET) {
                retire_rio_accept_slot_owned(slot, 0);
                return -1;
            }
            SetHandleInformation((HANDLE)asock, HANDLE_FLAG_INHERIT, 0);
            HANDLE ev = slot->ev;
            if (ev == NULL) {
                ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (ev == NULL) {
                    closesocket(asock);
                    retire_rio_accept_slot_owned(slot, 0);
                    return -1;
                }
            } else {
                ResetEvent(ev);
            }

            AcquireSRWLockExclusive(&g_rio_accept_lock);
            int cancelled_early = slot->cancel_req;
            if (!cancelled_early) {
                slot->asock = asock;
                slot->ev = ev;
                memset(&slot->ov, 0, sizeof(slot->ov));
                slot->ov.hEvent = ev;
            }
            ReleaseSRWLockExclusive(&g_rio_accept_lock);
            if (cancelled_early) {
                slot->ev = ev;
                closesocket(asock);
                retire_rio_accept_slot_owned(slot, 0);
                return -1;
            }

            DWORD bytes = 0;
            BOOL ok = g_acceptex(lsock, asock, slot->addr_buf, 0, WING_RIO_ACCEPT_ADDR_LEN, WING_RIO_ACCEPT_ADDR_LEN,
                                 &bytes, &slot->ov);
            if (ok) {
                AcquireSRWLockExclusive(&g_rio_accept_lock);
                int was_cancelled = slot->cancel_req;
                reset_rio_accept_slot_preserve_ev_locked(slot);
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                if (was_cancelled) {
                    closesocket(asock);
                    return -1;
                }
                return finalize_rio_accepted_socket(lsock, asock);
            }
            int err = WSAGetLastError();
            if (err == WSAECONNRESET) {
                AcquireSRWLockExclusive(&g_rio_accept_lock);
                int was_cancelled = slot->cancel_req;
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                retire_rio_accept_slot_owned(slot, 0);
                if (was_cancelled) return -1;
                continue;
            }
            if (err != WSA_IO_PENDING) {
                retire_rio_accept_slot_owned(slot, 0);
                return -1;
            }
            AcquireSRWLockExclusive(&g_rio_accept_lock);
            slot->pending = 1;
            int cancel_now = slot->cancel_req;
            ReleaseSRWLockExclusive(&g_rio_accept_lock);
            if (cancel_now) {
                retire_rio_accept_slot_owned(slot, 1);
                return -1;
            }
        }

        DWORD wait_ms = (timeout_ms < 0) ? 0 : (DWORD)timeout_ms;
        if (wait_ms == 0) {
            if (!HasOverlappedIoCompleted(&slot->ov)) {
                AcquireSRWLockExclusive(&g_rio_accept_lock);
                int cancel_now = slot->cancel_req;
                if (!cancel_now) slot->busy = 0;
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                if (cancel_now) {
                    retire_rio_accept_slot_owned(slot, 1);
                    return -1;
                }
                return 0;
            }
        } else {
            DWORD w = WaitForSingleObject(slot->ev, wait_ms);
            if (w == WAIT_TIMEOUT) {
                AcquireSRWLockExclusive(&g_rio_accept_lock);
                int cancel_now = slot->cancel_req;
                if (!cancel_now) slot->busy = 0;
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                if (cancel_now) {
                    retire_rio_accept_slot_owned(slot, 1);
                    return -1;
                }
                return 0;
            }
            if (w != WAIT_OBJECT_0) {
                retire_rio_accept_slot_owned(slot, 1);
                return -1;
            }
        }

        DWORD bytes = 0;
        DWORD flags = 0;
        if (!WSAGetOverlappedResult(lsock, &slot->ov, &bytes, FALSE, &flags)) {
            int oerr = WSAGetLastError();
            if (oerr == WSA_IO_INCOMPLETE) {
                AcquireSRWLockExclusive(&g_rio_accept_lock);
                int cancel_now = slot->cancel_req;
                if (!cancel_now) slot->busy = 0;
                ReleaseSRWLockExclusive(&g_rio_accept_lock);
                if (cancel_now) {
                    retire_rio_accept_slot_owned(slot, 1);
                    return -1;
                }
                return 0;
            }
            AcquireSRWLockExclusive(&g_rio_accept_lock);
            int was_cancelled = slot->cancel_req;
            ReleaseSRWLockExclusive(&g_rio_accept_lock);
            retire_rio_accept_slot_owned(slot, 0);
            if (oerr == WSAECONNRESET && !was_cancelled) {
                continue;
            }
            return -1;
        }

        AcquireSRWLockExclusive(&g_rio_accept_lock);
        SOCKET accepted = slot->asock;
        int was_cancelled = slot->cancel_req;
        reset_rio_accept_slot_preserve_ev_locked(slot);
        ReleaseSRWLockExclusive(&g_rio_accept_lock);

        if (was_cancelled) {
            if (accepted != INVALID_SOCKET && accepted != 0) closesocket(accepted);
            return -1;
        }
        return finalize_rio_accepted_socket(lsock, accepted);
    }
    return -1;
}

#else

#ifndef ENOSYS
#define ENOSYS 38
#endif
#ifndef EINVAL
#define EINVAL 22
#endif

#ifndef WING_NO_PTHREAD_FALLBACK
#if !defined(__wasm__)
#include <pthread.h>
static pthread_mutex_t g_rio_hs_mutex;
static pthread_once_t g_rio_hs_mutex_once = PTHREAD_ONCE_INIT;

static void init_rio_hs_mutex_cb(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_rio_hs_mutex, &attr);
    pthread_mutexattr_destroy(&attr);
}

void wing_rio_hs_lock(void) {
    pthread_once(&g_rio_hs_mutex_once, init_rio_hs_mutex_cb);
    pthread_mutex_lock(&g_rio_hs_mutex);
}

void wing_rio_hs_unlock(void) {
    pthread_once(&g_rio_hs_mutex_once, init_rio_hs_mutex_cb);
    pthread_mutex_unlock(&g_rio_hs_mutex);
}
#else
void wing_rio_hs_lock(void) {}
void wing_rio_hs_unlock(void) {}
#endif
#endif

// Non-Windows platform stubs
int32_t wing_rio_probe(void) { return -ENOSYS; }
int32_t wing_rio_available(void) { return 0; }
uint64_t wing_rio_register_slice(wing_rio_bytes_rw buf) {
    (void)buf;
    return 0;
}
void wing_rio_deregister_buffer(uint64_t buf_id) { (void)buf_id; }
uint64_t wing_rio_create_cq(uint32_t queue_size) {
    (void)queue_size;
    return 0;
}
void wing_rio_close_cq(uint64_t cq_id) { (void)cq_id; }
int32_t wing_rio_wait_cq(uint64_t cq_id, int32_t timeout_ms) {
    (void)cq_id;
    (void)timeout_ms;
    return -ENOSYS;
}
int32_t wing_rio_dequeue_slice(uint64_t cq_id, wing_rio_results_rw dst) {
    (void)cq_id;
    (void)dst;
    return 0;
}
int32_t wing_rio_dequeue_or_wait(uint64_t cq_id, wing_rio_results_rw dst, int32_t timeout_ms) {
    (void)cq_id;
    (void)dst;
    (void)timeout_ms;
    return 0;
}
uint64_t wing_rio_create_rq_ctx(int64_t sock_fd, uint32_t max_recv, uint32_t max_send, uint64_t recv_cq,
                                uint64_t send_cq, uint64_t sock_ctx) {
    (void)sock_fd;
    (void)max_recv;
    (void)max_send;
    (void)recv_cq;
    (void)send_cq;
    (void)sock_ctx;
    return 0;
}
int32_t wing_rio_post_recv(uint64_t rq_id, uint64_t buf_id, uint32_t offset, uint32_t length, uint64_t req_ctx) {
    (void)rq_id;
    (void)buf_id;
    (void)offset;
    (void)length;
    (void)req_ctx;
    return -ENOSYS;
}
int32_t wing_rio_post_send(uint64_t rq_id, uint64_t buf_id, uint32_t offset, uint32_t length, uint64_t req_ctx) {
    (void)rq_id;
    (void)buf_id;
    (void)offset;
    (void)length;
    (void)req_ctx;
    return -ENOSYS;
}
int64_t wing_rio_listen(wing_rio_str_ro host, uint16_t port, int32_t backlog) {
    (void)host;
    (void)port;
    (void)backlog;
    return -ENOSYS;
}
int32_t wing_rio_is_listener(int64_t sock_fd) {
    (void)sock_fd;
    return 0;
}
int64_t wing_rio_poll_accept(int64_t listen_fd, int32_t timeout_ms) {
    (void)listen_fd;
    (void)timeout_ms;
    return -ENOSYS;
}
int32_t wing_rio_cancel_accept(int64_t listen_fd) {
    (void)listen_fd;
    return 0;
}

#endif
