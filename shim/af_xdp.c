// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Linux AF_XDP (XSK) Kernel-Bypass C Shim.
// Enables direct zero-copy packet exchange between userspace UMEM and NIC hardware rings
// without passing through the Linux network stack, plus a cross-platform UMEM loopback ring.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EBADF
#define EBADF 9
#endif
#ifndef EBUSY
#define EBUSY 16
#endif
#ifndef ENOMEM
#define ENOMEM 12
#endif
#ifndef ENOENT
#define ENOENT 2
#endif
#ifndef ENOSYS
#define ENOSYS 38
#endif

#pragma pack(push, 1)
typedef struct {
    const void *data;
    int64_t len;
} wing_xdp_ro_slice;

typedef struct {
    void *data;
    int64_t len;
} wing_xdp_rw_slice;

struct wing_xdp_desc {
    uint64_t addr;
    uint32_t len;
    uint32_t options;
};
#pragma pack(pop)

_Static_assert(sizeof(wing_xdp_ro_slice) == sizeof(const void *) + sizeof(int64_t), "wing_xdp_ro_slice must be packed");
_Static_assert(offsetof(wing_xdp_ro_slice, len) == sizeof(const void *), "wing_xdp_ro_slice.len must follow data");
_Static_assert(sizeof(wing_xdp_rw_slice) == sizeof(void *) + sizeof(int64_t), "wing_xdp_rw_slice must be packed");
_Static_assert(offsetof(wing_xdp_rw_slice, len) == sizeof(void *), "wing_xdp_rw_slice.len must follow data");
_Static_assert(sizeof(struct wing_xdp_desc) == 16, "wing_xdp_desc must be 16 bytes");

#if defined(__linux__)

#define WING_XSK_MAX_FRAME_BYTES 2048U
#define WING_XSK_MAX_SOCKETS 16
#define WING_XSK_LOOPBACK_FD_BASE 1000000

static int validate_umem_span(const uint8_t *base, uint64_t umem_len, uint32_t chunk_size, uint64_t addr,
                              uint64_t span_len) {
    if (!base || umem_len == 0) {
        return 0;
    }
    uint64_t max_frame = WING_XSK_MAX_FRAME_BYTES;
    if (chunk_size > 0 && chunk_size < max_frame) {
        max_frame = chunk_size;
    }
    if (span_len > max_frame || addr > umem_len || span_len > (umem_len - addr)) {
        return 0;
    }
    if (chunk_size > 0) {
        uint64_t off_in_chunk = addr % (uint64_t)chunk_size;
        if (span_len > (uint64_t)chunk_size - off_in_chunk) {
            return 0;
        }
    }
    return 1;
}

static int validate_umem_fill_offset(const uint8_t *base, uint64_t umem_len, uint32_t chunk_size, uint64_t offset) {
    if (!validate_umem_span(base, umem_len, chunk_size, offset, 0)) {
        return 0;
    }
    if (chunk_size > 0) {
        if ((offset % (uint64_t)chunk_size) != 0 || (uint64_t)chunk_size > umem_len ||
            offset > umem_len - (uint64_t)chunk_size) {
            return 0;
        }
    }
    return 1;
}
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>
#include <errno.h>

#ifndef IFLA_EXT_MASK
#define IFLA_EXT_MASK 29
#endif
#ifndef RTEXT_FILTER_XDP
#define RTEXT_FILTER_XDP (1U << 3)
#endif
#ifndef IFLA_XDP
#define IFLA_XDP 43
#endif
#ifndef IFLA_XDP_ATTACHED
#define IFLA_XDP_ATTACHED 2
#endif
#ifndef IFLA_XDP_PROG_ID
#define IFLA_XDP_PROG_ID 4
#endif
#ifndef XDP_ATTACHED_NONE
#define XDP_ATTACHED_NONE 0
#endif

#ifndef AF_XDP
#define AF_XDP 44
#endif

#ifndef SOL_XDP
#define SOL_XDP 283
#endif

#ifndef XDP_MMAP_OFFSETS
#define XDP_MMAP_OFFSETS 1
#endif
#ifndef XDP_RX_RING
#define XDP_RX_RING 2
#endif
#ifndef XDP_TX_RING
#define XDP_TX_RING 3
#endif
#ifndef XDP_UMEM_REG
#define XDP_UMEM_REG 4
#endif
#ifndef XDP_UMEM_FILL_RING
#define XDP_UMEM_FILL_RING 5
#endif
#ifndef XDP_UMEM_COMPLETION_RING
#define XDP_UMEM_COMPLETION_RING 6
#endif

#ifndef XDP_PGOFF_RX_RING
#define XDP_PGOFF_RX_RING 0ULL
#endif
#ifndef XDP_PGOFF_TX_RING
#define XDP_PGOFF_TX_RING 0x80000000ULL
#endif
#ifndef XDP_UMEM_PGOFF_FILL_RING
#define XDP_UMEM_PGOFF_FILL_RING 0x100000000ULL
#endif
#ifndef XDP_UMEM_PGOFF_COMPLETION_RING
#define XDP_UMEM_PGOFF_COMPLETION_RING 0x180000000ULL
#endif

#ifndef XDP_SHARED_UMEM
#define XDP_SHARED_UMEM (1 << 0)
#endif
#ifndef XDP_COPY
#define XDP_COPY (1 << 1)
#endif
#ifndef XDP_ZEROCOPY
#define XDP_ZEROCOPY (1 << 2)
#endif
#ifndef XDP_USE_NEED_WAKEUP
#define XDP_USE_NEED_WAKEUP (1 << 3)
#endif
#ifndef XDP_RING_NEED_WAKEUP
#define XDP_RING_NEED_WAKEUP (1 << 0)
#endif

struct wing_xdp_umem_reg {
    uint64_t addr;
    uint64_t len;
    uint32_t chunk_size;
    uint32_t headroom;
    uint32_t flags;
};

struct wing_sockaddr_xdp {
    uint16_t sxdp_family;
    uint16_t sxdp_flags;
    uint32_t sxdp_ifindex;
    uint32_t sxdp_queue_id;
    uint32_t sxdp_shared_umem_fd;
};

struct wing_xdp_ring_offset {
    uint64_t producer;
    uint64_t consumer;
    uint64_t desc;
    uint64_t flags;
};

struct wing_xdp_mmap_offsets {
    struct wing_xdp_ring_offset rx;
    struct wing_xdp_ring_offset tx;
    struct wing_xdp_ring_offset fr;
    struct wing_xdp_ring_offset cr;
};

typedef struct {
    void *map_ptr;
    size_t map_sz;
    uint32_t *producer;
    uint32_t *consumer;
    uint32_t *flags;
    void *descs;
    uint32_t mask;
} wing_xsk_ring_view;

typedef struct {
    int64_t xsk_fd;
    int32_t in_use;
    int32_t state; /* 0 = free, 1 = active, 2 = closing */
    uint32_t refcount;
    int32_t mapped;
    int32_t need_wakeup;
    uint8_t *umem_base;
    uint64_t umem_len;
    uint32_t chunk_size;
    uint32_t rx_entries;
    uint32_t tx_entries;
    uint32_t fill_entries;
    uint32_t comp_entries;
    wing_xsk_ring_view fill;
    wing_xsk_ring_view comp;
    wing_xsk_ring_view rx;
    wing_xsk_ring_view tx;
} wing_xsk_ctx;

static wing_xsk_ctx g_xsk_sockets[WING_XSK_MAX_SOCKETS];
static pthread_mutex_t g_xsk_lock = PTHREAD_MUTEX_INITIALIZER;

static wing_xsk_ctx *find_xsk_ctx_locked(int64_t xsk_fd) {
    if (xsk_fd < 0 || xsk_fd >= WING_XSK_LOOPBACK_FD_BASE) return NULL;
    for (int i = 0; i < WING_XSK_MAX_SOCKETS; i++) {
        if (g_xsk_sockets[i].in_use && g_xsk_sockets[i].state != 2 && g_xsk_sockets[i].xsk_fd == xsk_fd) {
            return &g_xsk_sockets[i];
        }
    }
    return NULL;
}

static wing_xsk_ctx *ensure_xsk_ctx_locked(int64_t xsk_fd, int *out_is_new) {
    if (out_is_new) *out_is_new = 0;
    if (xsk_fd < 0 || xsk_fd >= WING_XSK_LOOPBACK_FD_BASE) return NULL;
    wing_xsk_ctx *existing = find_xsk_ctx_locked(xsk_fd);
    if (existing) return existing;
    for (int i = 0; i < WING_XSK_MAX_SOCKETS; i++) {
        if (!g_xsk_sockets[i].in_use && __atomic_load_n(&g_xsk_sockets[i].refcount, __ATOMIC_ACQUIRE) == 0) {
            memset(&g_xsk_sockets[i], 0, sizeof(g_xsk_sockets[i]));
            __atomic_store_n(&g_xsk_sockets[i].xsk_fd, xsk_fd, __ATOMIC_RELAXED);
            g_xsk_sockets[i].in_use = 1;
            __atomic_store_n(&g_xsk_sockets[i].state, 1, __ATOMIC_RELEASE);
            if (out_is_new) *out_is_new = 1;
            return &g_xsk_sockets[i];
        }
    }
    return NULL;
}

static void release_new_xsk_ctx_locked(wing_xsk_ctx *ctx, int is_new) {
    if (ctx && is_new && __atomic_load_n(&ctx->refcount, __ATOMIC_ACQUIRE) == 0) {
        __atomic_store_n(&ctx->state, 0, __ATOMIC_SEQ_CST);
        memset(ctx, 0, sizeof(*ctx));
        ctx->xsk_fd = -1;
    }
}

static wing_xsk_ctx *acquire_xsk_ctx(int64_t xsk_fd, int require_mapped) {
    if (xsk_fd < 0 || xsk_fd >= WING_XSK_LOOPBACK_FD_BASE) return NULL;
    for (int i = 0; i < WING_XSK_MAX_SOCKETS; i++) {
        wing_xsk_ctx *ctx = &g_xsk_sockets[i];
        if (__atomic_load_n(&ctx->state, __ATOMIC_ACQUIRE) != 1 ||
            __atomic_load_n(&ctx->xsk_fd, __ATOMIC_RELAXED) != xsk_fd) {
            continue;
        }
        uint32_t prev = __atomic_fetch_add(&ctx->refcount, 1U, __ATOMIC_ACQ_REL);
        if (prev < UINT32_MAX - 1U && __atomic_load_n(&ctx->state, __ATOMIC_ACQUIRE) == 1 &&
            __atomic_load_n(&ctx->xsk_fd, __ATOMIC_RELAXED) == xsk_fd &&
            (!require_mapped || __atomic_load_n(&ctx->mapped, __ATOMIC_ACQUIRE) != 0)) {
            return ctx;
        }
        __atomic_sub_fetch(&ctx->refcount, 1U, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void release_xsk_ctx(wing_xsk_ctx *ctx) {
    if (!ctx) return;
    __atomic_sub_fetch(&ctx->refcount, 1U, __ATOMIC_RELEASE);
}

static void unmap_xsk_ring(wing_xsk_ring_view *r) {
    if (r->map_ptr && r->map_ptr != MAP_FAILED) {
        munmap(r->map_ptr, r->map_sz);
    }
    memset(r, 0, sizeof(*r));
}

static int map_one_xsk_ring(int fd, uint32_t entries, size_t elem_sz, uint64_t pgoff,
                            const struct wing_xdp_ring_offset *off, int has_flags, wing_xsk_ring_view *out) {
    if (entries == 0 || elem_sz == 0 || (uint64_t)off->desc > (uint64_t)SIZE_MAX ||
        (size_t)entries > (SIZE_MAX - (size_t)off->desc) / elem_sz) {
        return -ENOMEM;
    }
    size_t sz = (size_t)off->desc + (size_t)entries * elem_sz;
    if (has_flags) {
        if ((uint64_t)off->flags > (uint64_t)(SIZE_MAX - sizeof(uint32_t))) {
            return -ENOMEM;
        }
        if ((size_t)off->flags + sizeof(uint32_t) > sz) {
            sz = (size_t)off->flags + sizeof(uint32_t);
        }
    }
    if ((uint64_t)off->producer > (uint64_t)(sz - sizeof(uint32_t)) ||
        (uint64_t)off->consumer > (uint64_t)(sz - sizeof(uint32_t))) {
        return -EINVAL;
    }
    void *ptr = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, (off_t)pgoff);
    if (ptr == MAP_FAILED) {
        return -errno;
    }
    uint8_t *base = (uint8_t *)ptr;
    out->map_ptr = ptr;
    out->map_sz = sz;
    out->producer = (uint32_t *)(base + off->producer);
    out->consumer = (uint32_t *)(base + off->consumer);
    out->flags = has_flags ? (uint32_t *)(base + off->flags) : NULL;
    out->descs = (void *)(base + off->desc);
    out->mask = entries - 1;
    return 0;
}

int32_t wing_af_xdp_mmap_rings(int64_t xsk_fd, uint32_t entries) {
    if (xsk_fd < 0 || entries == 0 || (entries & (entries - 1)) != 0) {
        return -EINVAL;
    }
    struct wing_xdp_mmap_offsets off;
    memset(&off, 0, sizeof(off));
    socklen_t optlen = sizeof(off);
    if (getsockopt((int)xsk_fd, SOL_XDP, XDP_MMAP_OFFSETS, &off, &optlen) < 0) {
        return -errno;
    }
    if (optlen < (socklen_t)sizeof(off)) {
        return -ENOSYS;
    }
    int has_flags = 1;

    pthread_mutex_lock(&g_xsk_lock);
    int is_new = 0;
    wing_xsk_ctx *ctx = ensure_xsk_ctx_locked(xsk_fd, &is_new);
    if (!ctx) {
        pthread_mutex_unlock(&g_xsk_lock);
        return -ENOMEM;
    }
    if (ctx->mapped || ctx->refcount > 0) {
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -EBUSY;
    }
    if ((ctx->fill_entries != 0 && ctx->fill_entries != entries) ||
        (ctx->comp_entries != 0 && ctx->comp_entries != entries) ||
        (ctx->rx_entries != 0 && ctx->rx_entries != entries) || (ctx->tx_entries != 0 && ctx->tx_entries != entries)) {
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -EINVAL;
    }

    if (map_one_xsk_ring((int)xsk_fd, entries, sizeof(uint64_t), XDP_UMEM_PGOFF_FILL_RING, &off.fr, has_flags,
                         &ctx->fill) < 0 ||
        map_one_xsk_ring((int)xsk_fd, entries, sizeof(uint64_t), XDP_UMEM_PGOFF_COMPLETION_RING, &off.cr, has_flags,
                         &ctx->comp) < 0 ||
        map_one_xsk_ring((int)xsk_fd, entries, sizeof(struct wing_xdp_desc), XDP_PGOFF_RX_RING, &off.rx, has_flags,
                         &ctx->rx) < 0 ||
        map_one_xsk_ring((int)xsk_fd, entries, sizeof(struct wing_xdp_desc), XDP_PGOFF_TX_RING, &off.tx, has_flags,
                         &ctx->tx) < 0) {
        unmap_xsk_ring(&ctx->fill);
        unmap_xsk_ring(&ctx->comp);
        unmap_xsk_ring(&ctx->rx);
        unmap_xsk_ring(&ctx->tx);
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -ENOMEM;
    }
    __atomic_store_n(&ctx->mapped, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_xsk_lock);
    return 0;
}

int32_t wing_af_xdp_fill_push_batch(int64_t xsk_fd, const uint64_t *addrs, uint32_t count) {
    if (!addrs || count == 0) return 0;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) return -EBADF;
    uint32_t prod = *ctx->fill.producer;
    uint32_t cons = __atomic_load_n(ctx->fill.consumer, __ATOMIC_ACQUIRE);
    uint32_t free_slots = (ctx->fill.mask + 1U) - (prod - cons);
    uint32_t to_push = count < free_slots ? count : free_slots;
    uint32_t pushed = 0;
    uint64_t *ring = (uint64_t *)ctx->fill.descs;
    for (uint32_t i = 0; i < to_push; i++) {
        if (!validate_umem_fill_offset(ctx->umem_base, ctx->umem_len, ctx->chunk_size, addrs[i])) {
            if (pushed == 0) {
                release_xsk_ctx(ctx);
                return -EINVAL;
            }
            break;
        }
        ring[(prod + pushed) & ctx->fill.mask] = addrs[i];
        pushed++;
    }
    if (pushed > 0) {
        __atomic_store_n(ctx->fill.producer, prod + pushed, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (__atomic_load_n(&ctx->need_wakeup, __ATOMIC_ACQUIRE) && ctx->fill.flags &&
            (__atomic_load_n(ctx->fill.flags, __ATOMIC_RELAXED) & XDP_RING_NEED_WAKEUP) != 0) {
            (void)recvfrom((int)xsk_fd, NULL, 0, MSG_DONTWAIT, NULL, NULL);
        }
    }
    release_xsk_ctx(ctx);
    return (int32_t)pushed;
}

int32_t wing_af_xdp_tx_submit_batch(int64_t xsk_fd, const struct wing_xdp_desc *descs, uint32_t count) {
    if (!descs || count == 0) return 0;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) return -EBADF;
    uint32_t prod = *ctx->tx.producer;
    uint32_t cons = __atomic_load_n(ctx->tx.consumer, __ATOMIC_ACQUIRE);
    uint32_t free_slots = (ctx->tx.mask + 1U) - (prod - cons);
    uint32_t to_push = count < free_slots ? count : free_slots;
    uint32_t pushed = 0;
    struct wing_xdp_desc *ring = (struct wing_xdp_desc *)ctx->tx.descs;
    for (uint32_t i = 0; i < to_push; i++) {
        if (!validate_umem_span(ctx->umem_base, ctx->umem_len, ctx->chunk_size, descs[i].addr,
                                (uint64_t)descs[i].len)) {
            if (pushed == 0) {
                release_xsk_ctx(ctx);
                return -EINVAL;
            }
            break;
        }
        ring[(prod + pushed) & ctx->tx.mask] = descs[i];
        pushed++;
    }
    if (pushed > 0) {
        __atomic_store_n(ctx->tx.producer, prod + pushed, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (!__atomic_load_n(&ctx->need_wakeup, __ATOMIC_ACQUIRE) || !ctx->tx.flags ||
            (__atomic_load_n(ctx->tx.flags, __ATOMIC_RELAXED) & XDP_RING_NEED_WAKEUP) != 0) {
            (void)sendto((int)xsk_fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
        }
    }
    release_xsk_ctx(ctx);
    return (int32_t)pushed;
}

int32_t wing_af_xdp_rx_poll_batch(int64_t xsk_fd, struct wing_xdp_desc *descs_out, uint32_t max_count) {
    if (!descs_out || max_count == 0) return 0;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) return 0;
    uint32_t cons = *ctx->rx.consumer;
    uint32_t prod = __atomic_load_n(ctx->rx.producer, __ATOMIC_ACQUIRE);
    uint32_t avail = prod - cons;
    uint32_t n = avail < max_count ? avail : max_count;
    struct wing_xdp_desc *ring = (struct wing_xdp_desc *)ctx->rx.descs;
    for (uint32_t i = 0; i < n; i++) {
        descs_out[i] = ring[(cons + i) & ctx->rx.mask];
    }
    if (n > 0) {
        __atomic_store_n(ctx->rx.consumer, cons + n, __ATOMIC_RELEASE);
    }
    release_xsk_ctx(ctx);
    return (int32_t)n;
}

int32_t wing_af_xdp_complete_pop_batch(int64_t xsk_fd, uint64_t *addrs_out, uint32_t max_count) {
    if (!addrs_out || max_count == 0) return 0;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) return 0;
    uint32_t cons = *ctx->comp.consumer;
    uint32_t prod = __atomic_load_n(ctx->comp.producer, __ATOMIC_ACQUIRE);
    uint32_t avail = prod - cons;
    uint32_t n = avail < max_count ? avail : max_count;
    uint64_t *ring = (uint64_t *)ctx->comp.descs;
    for (uint32_t i = 0; i < n; i++) {
        addrs_out[i] = ring[(cons + i) & ctx->comp.mask];
    }
    if (n > 0) {
        __atomic_store_n(ctx->comp.consumer, cons + n, __ATOMIC_RELEASE);
    }
    release_xsk_ctx(ctx);
    return (int32_t)n;
}

int32_t wing_af_xdp_fill_push(int64_t xsk_fd, uint64_t umem_offset) {
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) {
        return -EBADF;
    }
    if (!validate_umem_fill_offset(ctx->umem_base, ctx->umem_len, ctx->chunk_size, umem_offset)) {
        release_xsk_ctx(ctx);
        return -EINVAL;
    }
    uint32_t prod = *ctx->fill.producer;
    uint32_t cons = __atomic_load_n(ctx->fill.consumer, __ATOMIC_ACQUIRE);
    if ((prod - cons) > ctx->fill.mask) {
        release_xsk_ctx(ctx);
        return -EBUSY;
    }
    uint64_t *ring = (uint64_t *)ctx->fill.descs;
    ring[prod & ctx->fill.mask] = umem_offset;
    __atomic_store_n(ctx->fill.producer, prod + 1, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&ctx->need_wakeup, __ATOMIC_ACQUIRE) && ctx->fill.flags &&
        (__atomic_load_n(ctx->fill.flags, __ATOMIC_RELAXED) & XDP_RING_NEED_WAKEUP) != 0) {
        (void)recvfrom((int)xsk_fd, NULL, 0, MSG_DONTWAIT, NULL, NULL);
    }
    release_xsk_ctx(ctx);
    return 0;
}

int32_t wing_af_xdp_tx_submit(int64_t xsk_fd, uint64_t addr, uint32_t len, uint32_t options) {
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx) {
        return -EBADF;
    }
    if (!validate_umem_span(ctx->umem_base, ctx->umem_len, ctx->chunk_size, addr, (uint64_t)len)) {
        release_xsk_ctx(ctx);
        return -EINVAL;
    }
    uint32_t prod = *ctx->tx.producer;
    uint32_t cons = __atomic_load_n(ctx->tx.consumer, __ATOMIC_ACQUIRE);
    if ((prod - cons) > ctx->tx.mask) {
        release_xsk_ctx(ctx);
        return -EBUSY;
    }
    struct wing_xdp_desc *ring = (struct wing_xdp_desc *)ctx->tx.descs;
    uint32_t idx = prod & ctx->tx.mask;
    ring[idx].addr = addr;
    ring[idx].len = len;
    ring[idx].options = options;
    __atomic_store_n(ctx->tx.producer, prod + 1, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&ctx->need_wakeup, __ATOMIC_ACQUIRE) || !ctx->tx.flags ||
        (__atomic_load_n(ctx->tx.flags, __ATOMIC_RELAXED) & XDP_RING_NEED_WAKEUP) != 0) {
        (void)sendto((int)xsk_fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
    }
    release_xsk_ctx(ctx);
    return 0;
}

int32_t wing_af_xdp_rx_poll(int64_t xsk_fd, uint64_t *addr_out, uint32_t *len_out, uint32_t *options_out) {
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx || !addr_out || !len_out || !options_out) {
        release_xsk_ctx(ctx);
        return 0;
    }
    uint32_t cons = *ctx->rx.consumer;
    uint32_t prod = __atomic_load_n(ctx->rx.producer, __ATOMIC_ACQUIRE);
    if (cons == prod) {
        release_xsk_ctx(ctx);
        return 0;
    }
    struct wing_xdp_desc *ring = (struct wing_xdp_desc *)ctx->rx.descs;
    uint32_t idx = cons & ctx->rx.mask;
    *addr_out = ring[idx].addr;
    *len_out = ring[idx].len;
    *options_out = ring[idx].options;
    __atomic_store_n(ctx->rx.consumer, cons + 1, __ATOMIC_RELEASE);
    release_xsk_ctx(ctx);
    return 1;
}

int32_t wing_af_xdp_complete_pop(int64_t xsk_fd, uint64_t *addr_out) {
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 1);
    if (!ctx || !addr_out) {
        release_xsk_ctx(ctx);
        return 0;
    }
    uint32_t cons = *ctx->comp.consumer;
    uint32_t prod = __atomic_load_n(ctx->comp.producer, __ATOMIC_ACQUIRE);
    if (cons == prod) {
        release_xsk_ctx(ctx);
        return 0;
    }
    uint64_t *ring = (uint64_t *)ctx->comp.descs;
    *addr_out = ring[cons & ctx->comp.mask];
    __atomic_store_n(ctx->comp.consumer, cons + 1, __ATOMIC_RELEASE);
    release_xsk_ctx(ctx);
    return 1;
}

int32_t wing_af_xdp_probe(void) {
    int s = socket(AF_XDP, SOCK_RAW, 0);
    if (s < 0) {
        return -errno;
    }
    close(s);
    return 0;
}

int64_t wing_af_xdp_create_socket(void) {
    int s = socket(AF_XDP, SOCK_RAW, 0);
    if (s < 0) {
        return -errno;
    }
    return (int64_t)s;
}

int32_t wing_af_xdp_register_umem(int64_t xsk_fd, uint64_t addr, uint64_t len, uint32_t chunk_size, uint32_t headroom) {
    if (xsk_fd < 0) {
        return -EBADF;
    }
    if (addr == 0 || len == 0 || chunk_size < 2048 || (chunk_size & (chunk_size - 1)) != 0 || headroom >= chunk_size ||
        (len % (uint64_t)chunk_size) != 0 || addr > (uint64_t)UINTPTR_MAX) {
        return -EINVAL;
    }
    pthread_mutex_lock(&g_xsk_lock);
    int is_new = 0;
    wing_xsk_ctx *ctx = ensure_xsk_ctx_locked(xsk_fd, &is_new);
    if (!ctx) {
        pthread_mutex_unlock(&g_xsk_lock);
        return -ENOMEM;
    }
    if (ctx->refcount > 0) {
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -EBUSY;
    }

    struct wing_xdp_umem_reg mr;
    memset(&mr, 0, sizeof(mr));
    mr.addr = addr;
    mr.len = len;
    mr.chunk_size = chunk_size;
    mr.headroom = headroom;

    if (setsockopt((int)xsk_fd, SOL_XDP, XDP_UMEM_REG, &mr, sizeof(mr)) < 0) {
        int err = errno;
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -err;
    }
    ctx->umem_base = (uint8_t *)(uintptr_t)addr;
    ctx->umem_len = len;
    ctx->chunk_size = chunk_size;
    pthread_mutex_unlock(&g_xsk_lock);
    return 0;
}

int32_t wing_af_xdp_set_ring_size(int64_t xsk_fd, int32_t ring_opt, uint32_t entries) {
    if (xsk_fd < 0) {
        return -EBADF;
    }
    if (entries == 0 || (entries & (entries - 1)) != 0) {
        return -EINVAL;
    }
    if (ring_opt != XDP_RX_RING && ring_opt != XDP_TX_RING && ring_opt != XDP_UMEM_FILL_RING &&
        ring_opt != XDP_UMEM_COMPLETION_RING) {
        return -EINVAL;
    }
    pthread_mutex_lock(&g_xsk_lock);
    int is_new = 0;
    wing_xsk_ctx *ctx = ensure_xsk_ctx_locked(xsk_fd, &is_new);
    if (!ctx) {
        pthread_mutex_unlock(&g_xsk_lock);
        return -ENOMEM;
    }
    if (ctx->mapped || ctx->refcount > 0) {
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -EBUSY;
    }
    if (setsockopt((int)xsk_fd, SOL_XDP, ring_opt, &entries, sizeof(entries)) < 0) {
        int err = errno;
        release_new_xsk_ctx_locked(ctx, is_new);
        pthread_mutex_unlock(&g_xsk_lock);
        return -err;
    }
    if (ring_opt == XDP_RX_RING) ctx->rx_entries = entries;
    if (ring_opt == XDP_TX_RING) ctx->tx_entries = entries;
    if (ring_opt == XDP_UMEM_FILL_RING) ctx->fill_entries = entries;
    if (ring_opt == XDP_UMEM_COMPLETION_RING) ctx->comp_entries = entries;
    pthread_mutex_unlock(&g_xsk_lock);
    return 0;
}

static int wing_af_xdp_has_attached_program(uint32_t ifindex) {
    if (ifindex == 0) return 0;
    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (nl < 0) return 0;
    struct {
        struct nlmsghdr nlh;
        struct ifinfomsg ifm;
        struct rtattr rta;
        uint32_t ext_mask;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = sizeof(req);
    req.nlh.nlmsg_type = RTM_GETLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = 1;
    req.ifm.ifi_family = AF_UNSPEC;
    req.ifm.ifi_index = (int)ifindex;
    req.rta.rta_type = IFLA_EXT_MASK;
    req.rta.rta_len = (uint16_t)RTA_LENGTH(sizeof(uint32_t));
    req.ext_mask = RTEXT_FILTER_XDP;
    if (send(nl, &req, sizeof(req), 0) < 0) {
        close(nl);
        return 0;
    }
    uint8_t buf[4096];
    ssize_t n = recv(nl, buf, sizeof(buf), 0);
    close(nl);
    if (n <= 0) return 0;
    int attached = 0;
    for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (size_t)n); nh = NLMSG_NEXT(nh, n)) {
        if (nh->nlmsg_type == NLMSG_ERROR || nh->nlmsg_type == NLMSG_DONE) break;
        if (nh->nlmsg_type != RTM_NEWLINK) continue;
        struct ifinfomsg *ifm = (struct ifinfomsg *)NLMSG_DATA(nh);
        int attr_len = (int)IFLA_PAYLOAD(nh);
        for (struct rtattr *rta = IFLA_RTA(ifm); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
            if (rta->rta_type != IFLA_XDP) continue;
            int xlen = (int)RTA_PAYLOAD(rta);
            for (struct rtattr *xr = (struct rtattr *)RTA_DATA(rta); RTA_OK(xr, xlen); xr = RTA_NEXT(xr, xlen)) {
                if (xr->rta_type == IFLA_XDP_ATTACHED && RTA_PAYLOAD(xr) >= sizeof(uint8_t)) {
                    if (*(const uint8_t *)RTA_DATA(xr) != XDP_ATTACHED_NONE) attached = 1;
                } else if (xr->rta_type == IFLA_XDP_PROG_ID && RTA_PAYLOAD(xr) >= sizeof(uint32_t)) {
                    if (*(const uint32_t *)RTA_DATA(xr) > 0U) attached = 1;
                }
            }
        }
    }
    return attached;
}

int32_t wing_af_xdp_bind(int64_t xsk_fd, uint32_t ifindex, uint32_t queue_id, uint32_t flags) {
    if (xsk_fd < 0) {
        return -EBADF;
    }
    if (!wing_af_xdp_has_attached_program(ifindex)) {
        return -ENOENT;
    }
    pthread_mutex_lock(&g_xsk_lock);
    wing_xsk_ctx *ctx = find_xsk_ctx_locked(xsk_fd);
    if (!ctx) {
        pthread_mutex_unlock(&g_xsk_lock);
        return -ENOMEM;
    }
    struct wing_sockaddr_xdp sxdp;
    memset(&sxdp, 0, sizeof(sxdp));
    sxdp.sxdp_family = AF_XDP;
    sxdp.sxdp_flags = (uint16_t)flags;
    sxdp.sxdp_ifindex = ifindex;
    sxdp.sxdp_queue_id = queue_id;

    if (bind((int)xsk_fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) < 0) {
        int err = errno;
        pthread_mutex_unlock(&g_xsk_lock);
        return -err;
    }
    __atomic_store_n(&ctx->need_wakeup, (flags & XDP_USE_NEED_WAKEUP) != 0 ? 1 : 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_xsk_lock);
    return 0;
}

int32_t wing_af_xdp_umem_write(int64_t xsk_fd, uint64_t addr, wing_xdp_ro_slice src) {
    if (!src.data || src.len < 0) return -EINVAL;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 0);
    uint8_t *base = ctx ? ctx->umem_base : NULL;
    uint64_t umem_len = ctx ? ctx->umem_len : 0;
    uint32_t chunk_size = ctx ? ctx->chunk_size : 0;
    if (!validate_umem_span(base, umem_len, chunk_size, addr, (uint64_t)src.len)) {
        release_xsk_ctx(ctx);
        return -EINVAL;
    }
    if (src.len > 0) {
        memcpy(base + addr, src.data, (size_t)src.len);
    }
    release_xsk_ctx(ctx);
    return 0;
}

int32_t wing_af_xdp_umem_read(int64_t xsk_fd, uint64_t addr, uint32_t frame_len, wing_xdp_rw_slice dst) {
    if (!dst.data || dst.len < (int64_t)frame_len) return -EINVAL;
    wing_xsk_ctx *ctx = acquire_xsk_ctx(xsk_fd, 0);
    uint8_t *base = ctx ? ctx->umem_base : NULL;
    uint64_t umem_len = ctx ? ctx->umem_len : 0;
    uint32_t chunk_size = ctx ? ctx->chunk_size : 0;
    if (!validate_umem_span(base, umem_len, chunk_size, addr, (uint64_t)frame_len)) {
        release_xsk_ctx(ctx);
        return -EINVAL;
    }
    if (frame_len > 0) {
        memcpy(dst.data, base + addr, (size_t)frame_len);
    }
    release_xsk_ctx(ctx);
    return (int32_t)frame_len;
}

void wing_af_xdp_close(int64_t xsk_fd) {
    if (xsk_fd >= 0) {
        int already_closing = 0;
        pthread_mutex_lock(&g_xsk_lock);
        wing_xsk_ctx *ctx = NULL;
        if (xsk_fd < WING_XSK_LOOPBACK_FD_BASE) {
            for (int i = 0; i < WING_XSK_MAX_SOCKETS; i++) {
                if (g_xsk_sockets[i].in_use && g_xsk_sockets[i].xsk_fd == xsk_fd) {
                    if (g_xsk_sockets[i].state == 2) {
                        already_closing = 1;
                    } else {
                        ctx = &g_xsk_sockets[i];
                    }
                    break;
                }
            }
        }
        if (ctx) {
            __atomic_store_n(&ctx->state, 2, __ATOMIC_SEQ_CST);
            while (__atomic_load_n(&ctx->refcount, __ATOMIC_ACQUIRE) > 0) {
                pthread_mutex_unlock(&g_xsk_lock);
                sched_yield();
                pthread_mutex_lock(&g_xsk_lock);
            }
            unmap_xsk_ring(&ctx->fill);
            unmap_xsk_ring(&ctx->comp);
            unmap_xsk_ring(&ctx->rx);
            unmap_xsk_ring(&ctx->tx);
            memset(ctx, 0, sizeof(*ctx));
            ctx->xsk_fd = -1;
        }
        pthread_mutex_unlock(&g_xsk_lock);
        if (!already_closing) {
            close((int)xsk_fd);
        }
    }
}

#else

int32_t wing_af_xdp_probe(void) { return -ENOSYS; }
int64_t wing_af_xdp_create_socket(void) { return -ENOSYS; }
int32_t wing_af_xdp_register_umem(int64_t xsk_fd, uint64_t addr, uint64_t len, uint32_t chunk_size, uint32_t headroom) {
    (void)xsk_fd;
    (void)addr;
    (void)len;
    (void)chunk_size;
    (void)headroom;
    return -ENOSYS;
}
int32_t wing_af_xdp_set_ring_size(int64_t xsk_fd, int32_t ring_opt, uint32_t entries) {
    (void)xsk_fd;
    (void)ring_opt;
    (void)entries;
    return -ENOSYS;
}
int32_t wing_af_xdp_bind(int64_t xsk_fd, uint32_t ifindex, uint32_t queue_id, uint32_t flags) {
    (void)xsk_fd;
    (void)ifindex;
    (void)queue_id;
    (void)flags;
    return -ENOSYS;
}
int32_t wing_af_xdp_mmap_rings(int64_t xsk_fd, uint32_t entries) {
    (void)xsk_fd;
    (void)entries;
    return -ENOSYS;
}

int32_t wing_af_xdp_fill_push_batch(int64_t xsk_fd, const uint64_t *addrs, uint32_t count) {
    (void)xsk_fd;
    (void)addrs;
    (void)count;
    return -ENOSYS;
}

int32_t wing_af_xdp_tx_submit_batch(int64_t xsk_fd, const struct wing_xdp_desc *descs, uint32_t count) {
    (void)xsk_fd;
    (void)descs;
    (void)count;
    return -ENOSYS;
}

int32_t wing_af_xdp_rx_poll_batch(int64_t xsk_fd, struct wing_xdp_desc *descs_out, uint32_t max_count) {
    (void)xsk_fd;
    (void)descs_out;
    (void)max_count;
    return 0;
}

int32_t wing_af_xdp_complete_pop_batch(int64_t xsk_fd, uint64_t *addrs_out, uint32_t max_count) {
    (void)xsk_fd;
    (void)addrs_out;
    (void)max_count;
    return 0;
}

int32_t wing_af_xdp_fill_push(int64_t xsk_fd, uint64_t umem_offset) {
    (void)xsk_fd;
    (void)umem_offset;
    return -ENOSYS;
}

int32_t wing_af_xdp_tx_submit(int64_t xsk_fd, uint64_t addr, uint32_t len, uint32_t options) {
    (void)xsk_fd;
    (void)addr;
    (void)len;
    (void)options;
    return -ENOSYS;
}

int32_t wing_af_xdp_rx_poll(int64_t xsk_fd, uint64_t *addr_out, uint32_t *len_out, uint32_t *options_out) {
    (void)xsk_fd;
    (void)addr_out;
    (void)len_out;
    (void)options_out;
    return 0;
}

int32_t wing_af_xdp_complete_pop(int64_t xsk_fd, uint64_t *addr_out) {
    (void)xsk_fd;
    (void)addr_out;
    return 0;
}

int32_t wing_af_xdp_umem_write(int64_t xsk_fd, uint64_t addr, wing_xdp_ro_slice src) {
    (void)xsk_fd;
    (void)addr;
    (void)src;
    return -EBADF;
}

int32_t wing_af_xdp_umem_read(int64_t xsk_fd, uint64_t addr, uint32_t frame_len, wing_xdp_rw_slice dst) {
    (void)xsk_fd;
    (void)addr;
    (void)frame_len;
    (void)dst;
    return -EBADF;
}

void wing_af_xdp_close(int64_t xsk_fd) { (void)xsk_fd; }

#endif
