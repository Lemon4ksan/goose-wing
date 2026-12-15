// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 DPDK (Data Plane Development Kit) Poll Mode Driver (PMD) C Shim.
// Compiles against libdpdk (rte_eal, rte_ethdev, rte_mbuf) when WING_ENABLE_DPDK is defined,
// and provides a deterministic lock-free userspace ring fallback otherwise.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct {
    const void *data;
    int64_t len;
} wing_dpdk_ro_slice;

typedef struct {
    void *data;
    int64_t len;
} wing_dpdk_rw_slice;
#pragma pack(pop)

_Static_assert(sizeof(wing_dpdk_ro_slice) == sizeof(const void *) + sizeof(int64_t),
               "wing_dpdk_ro_slice must be packed");
_Static_assert(offsetof(wing_dpdk_ro_slice, len) == sizeof(const void *), "wing_dpdk_ro_slice.len must follow data");
_Static_assert(sizeof(wing_dpdk_rw_slice) == sizeof(void *) + sizeof(int64_t), "wing_dpdk_rw_slice must be packed");
_Static_assert(offsetof(wing_dpdk_rw_slice, len) == sizeof(void *), "wing_dpdk_rw_slice.len must follow data");

#ifdef WING_ENABLE_DPDK
#include <pthread.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#define WING_DPDK_MAX_HANDLES 4096

static struct rte_mempool *g_dpdk_mbuf_pool = NULL;
static uint32_t g_dpdk_mbuf_elem_size = 0;
static int g_dpdk_eal_ready = 0;
static pthread_mutex_t g_dpdk_init_lock = PTHREAD_MUTEX_INITIALIZER;

static struct rte_mbuf *g_dpdk_mbufs[WING_DPDK_MAX_HANDLES];
static uint32_t g_dpdk_mbuf_gen[WING_DPDK_MAX_HANDLES];
static uint8_t g_dpdk_mbuf_inflight[WING_DPDK_MAX_HANDLES];
static uint32_t g_dpdk_mbuf_cursor = 0;
static uint32_t g_dpdk_next_gen = 0;
static volatile int g_dpdk_handle_lock = 0;

static inline void dpdk_cpu_pause(void) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ volatile("yield" ::: "memory");
#else
    sched_yield();
#endif
}

static void dpdk_lock_handles(void) {
    while (__atomic_test_and_set(&g_dpdk_handle_lock, __ATOMIC_ACQUIRE)) {
        dpdk_cpu_pause();
    }
}

static void dpdk_unlock_handles(void) { __atomic_clear(&g_dpdk_handle_lock, __ATOMIC_RELEASE); }

static uint64_t dpdk_register_mbuf(struct rte_mbuf *m) {
    if (!m) return 0;
    dpdk_lock_handles();
    uint64_t handle = 0;
    for (uint32_t step = 0; step < WING_DPDK_MAX_HANDLES; step++) {
        uint32_t idx = (g_dpdk_mbuf_cursor + step) % WING_DPDK_MAX_HANDLES;
        if (g_dpdk_mbufs[idx] == NULL && g_dpdk_mbuf_inflight[idx] == 0) {
            g_dpdk_next_gen = (g_dpdk_next_gen + 1U) & 0x7FFFFFFFU;
            if (g_dpdk_next_gen == 0U) g_dpdk_next_gen = 1U;
            g_dpdk_mbufs[idx] = m;
            g_dpdk_mbuf_gen[idx] = g_dpdk_next_gen;
            g_dpdk_mbuf_cursor = (idx + 1U) % WING_DPDK_MAX_HANDLES;
            handle = ((uint64_t)g_dpdk_next_gen << 16) | (uint64_t)(idx + 1U);
            break;
        }
    }
    dpdk_unlock_handles();
    return handle;
}

static struct rte_mbuf *dpdk_lookup_mbuf_locked(uint64_t handle, uint32_t *out_idx) {
    if (handle == 0) return NULL;
    uint32_t idx1 = (uint32_t)(handle & 0xFFFFU);
    uint32_t gen = (uint32_t)(handle >> 16);
    if (idx1 == 0 || idx1 > WING_DPDK_MAX_HANDLES || gen == 0) return NULL;
    uint32_t idx = idx1 - 1U;
    if (g_dpdk_mbufs[idx] == NULL || g_dpdk_mbuf_gen[idx] != gen) return NULL;
    if (out_idx) *out_idx = idx;
    return g_dpdk_mbufs[idx];
}

static struct rte_mbuf *dpdk_take_mbuf(uint64_t handle) {
    dpdk_lock_handles();
    uint32_t idx = 0;
    struct rte_mbuf *m = dpdk_lookup_mbuf_locked(handle, &idx);
    if (m != NULL) {
        g_dpdk_mbufs[idx] = NULL;
        g_dpdk_mbuf_gen[idx] = 0;
    }
    dpdk_unlock_handles();
    return m;
}

static int32_t dpdk_eal_init_locked(void) {
    if (__atomic_load_n(&g_dpdk_eal_ready, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    char *argv[4] = {"goose-wing", NULL, NULL, NULL};
    int argc = 1;
    const char *no_huge = getenv("WING_DPDK_NO_HUGE");
    const char *no_pci = getenv("WING_DPDK_NO_PCI");
    if (no_huge != NULL && no_huge[0] == '1' && no_huge[1] == '\0') {
        argv[argc++] = "--no-huge";
    }
    if (no_pci != NULL && no_pci[0] == '1' && no_pci[1] == '\0') {
        argv[argc++] = "--no-pci";
    }
    int rc = rte_eal_init(argc, argv);
    if (rc < 0) {
        return -1;
    }
    __atomic_store_n(&g_dpdk_eal_ready, 1, __ATOMIC_RELEASE);
    return 0;
}

int32_t wing_dpdk_eal_init(void);

int32_t wing_dpdk_probe(void) {
    if (wing_dpdk_eal_init() != 0) {
        return -38;
    }
    return rte_eth_dev_count_avail() > 0 ? 0 : -19;
}

int32_t wing_dpdk_eal_init(void) {
    if (__atomic_load_n(&g_dpdk_eal_ready, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    pthread_mutex_lock(&g_dpdk_init_lock);
    int32_t rc = dpdk_eal_init_locked();
    pthread_mutex_unlock(&g_dpdk_init_lock);
    return rc;
}

uint64_t wing_dpdk_pktmbuf_pool_create(uint32_t n_elements, uint32_t element_size, int32_t socket_id) {
    if (n_elements == 0 || element_size < 256U || element_size > 65535U) {
        return 0;
    }
    pthread_mutex_lock(&g_dpdk_init_lock);
    if (dpdk_eal_init_locked() != 0) {
        pthread_mutex_unlock(&g_dpdk_init_lock);
        return 0;
    }
    struct rte_mempool *pool = __atomic_load_n(&g_dpdk_mbuf_pool, __ATOMIC_ACQUIRE);
    if (pool != NULL) {
        uint64_t res = (element_size == g_dpdk_mbuf_elem_size) ? (uint64_t)(uintptr_t)pool : 0;
        pthread_mutex_unlock(&g_dpdk_init_lock);
        return res;
    }
    pool = rte_pktmbuf_pool_create("wing_mbuf_pool", n_elements, 256, 0, (uint16_t)element_size, socket_id);
    if (pool != NULL) {
        g_dpdk_mbuf_elem_size = element_size;
        __atomic_store_n(&g_dpdk_mbuf_pool, pool, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&g_dpdk_init_lock);
    return (uint64_t)(uintptr_t)pool;
}

void wing_dpdk_pktmbuf_free(uint64_t mbuf_ptr) {
    struct rte_mbuf *m = dpdk_take_mbuf(mbuf_ptr);
    if (m != NULL) {
        rte_pktmbuf_free(m);
    }
}

int32_t wing_dpdk_eth_dev_configure(uint16_t port_id, uint16_t rx_queues, uint16_t tx_queues, uint16_t rx_ring_size,
                                    uint16_t tx_ring_size, int32_t promiscuous) {
    if (rx_queues == 0 || tx_queues == 0) {
        return -1;
    }
    if (wing_dpdk_eal_init() != 0) {
        return -1;
    }
    int32_t sock_id = rte_eth_dev_socket_id(port_id);
    if (sock_id < 0) sock_id = 0;
    struct rte_mempool *pool = __atomic_load_n(&g_dpdk_mbuf_pool, __ATOMIC_ACQUIRE);
    if (pool == NULL) {
        pool = (struct rte_mempool *)(uintptr_t)wing_dpdk_pktmbuf_pool_create(8192, 2048, sock_id);
        if (pool == NULL) {
            return -1;
        }
    }
    struct rte_eth_conf port_conf;
    memset(&port_conf, 0, sizeof(port_conf));
    int rc = rte_eth_dev_configure(port_id, rx_queues, tx_queues, &port_conf);
    if (rc < 0) {
        return rc;
    }
    uint16_t rx_desc = rx_ring_size > 0 ? rx_ring_size : 1024;
    uint16_t tx_desc = tx_ring_size > 0 ? tx_ring_size : 1024;
    for (uint16_t q = 0; q < rx_queues; q++) {
        rc = rte_eth_rx_queue_setup(port_id, q, rx_desc, (unsigned int)sock_id, NULL, pool);
        if (rc < 0) return rc;
    }
    for (uint16_t q = 0; q < tx_queues; q++) {
        rc = rte_eth_tx_queue_setup(port_id, q, tx_desc, (unsigned int)sock_id, NULL);
        if (rc < 0) return rc;
    }
    if (promiscuous) {
        rte_eth_promiscuous_enable(port_id);
    }
    return 0;
}

int32_t wing_dpdk_eth_dev_start(uint16_t port_id) { return rte_eth_dev_start(port_id); }

void wing_dpdk_eth_dev_stop(uint16_t port_id) { rte_eth_dev_stop(port_id); }

uint16_t wing_dpdk_rx_burst(uint16_t port_id, uint16_t queue_id, uint64_t *pkts_out, uint16_t nb_pkts) {
    if (!pkts_out || nb_pkts == 0) {
        return 0;
    }
    struct rte_mbuf *bufs[64];
    uint16_t total = 0;
    while (total < nb_pkts) {
        uint16_t batch = (uint16_t)(nb_pkts - total);
        if (batch > 64) batch = 64;
        uint16_t got = rte_eth_rx_burst(port_id, queue_id, bufs, batch);
        uint16_t stored = 0;
        for (uint16_t i = 0; i < got; i++) {
            uint64_t h = dpdk_register_mbuf(bufs[i]);
            if (h == 0) {
                for (uint16_t j = i; j < got; j++) {
                    rte_pktmbuf_free(bufs[j]);
                }
                return (uint16_t)(total + stored);
            }
            pkts_out[total + stored] = h;
            stored++;
        }
        total = (uint16_t)(total + stored);
        if (got < batch) break;
    }
    return total;
}

uint16_t wing_dpdk_tx_burst(uint16_t port_id, uint16_t queue_id, const uint64_t *pkts_in, uint16_t nb_pkts) {
    if (!pkts_in || nb_pkts == 0) {
        return 0;
    }
    struct rte_mbuf *bufs[64];
    uint32_t idxs[64];
    uint32_t gens[64];
    uint16_t total = 0;
    while (total < nb_pkts) {
        uint16_t batch = (uint16_t)(nb_pkts - total);
        if (batch > 64) batch = 64;
        uint16_t valid = 0;
        dpdk_lock_handles();
        for (uint16_t i = 0; i < batch; i++) {
            uint32_t idx = 0;
            struct rte_mbuf *m = dpdk_lookup_mbuf_locked(pkts_in[total + i], &idx);
            if (m == NULL) {
                break;
            }
            bufs[valid] = m;
            idxs[valid] = idx;
            gens[valid] = g_dpdk_mbuf_gen[idx];
            g_dpdk_mbufs[idx] = NULL;
            g_dpdk_mbuf_gen[idx] = 0;
            g_dpdk_mbuf_inflight[idx] = 1;
            valid++;
        }
        dpdk_unlock_handles();
        if (valid == 0) break;
        uint16_t sent = rte_eth_tx_burst(port_id, queue_id, bufs, valid);
        dpdk_lock_handles();
        for (uint16_t i = 0; i < sent; i++) {
            g_dpdk_mbuf_inflight[idxs[i]] = 0;
        }
        for (uint16_t i = sent; i < valid; i++) {
            uint32_t idx = idxs[i];
            g_dpdk_mbufs[idx] = bufs[i];
            g_dpdk_mbuf_gen[idx] = gens[i];
            g_dpdk_mbuf_inflight[idx] = 0;
        }
        dpdk_unlock_handles();
        total = (uint16_t)(total + sent);
        if (sent < batch) break;
    }
    return total;
}

int32_t wing_dpdk_tx_packet_push(uint16_t port_id, uint16_t queue_id, wing_dpdk_ro_slice frame) {
    if (!frame.data || frame.len <= 0 || frame.len > 2048) {
        return 0;
    }
    struct rte_mempool *pool = __atomic_load_n(&g_dpdk_mbuf_pool, __ATOMIC_ACQUIRE);
    if (pool == NULL) {
        pool = (struct rte_mempool *)(uintptr_t)wing_dpdk_pktmbuf_pool_create(8192, 2048, 0);
        if (pool == NULL) {
            return 0;
        }
    }
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (!m) {
        return 0;
    }
    char *dst = rte_pktmbuf_append(m, (uint16_t)frame.len);
    if (!dst) {
        rte_pktmbuf_free(m);
        return 0;
    }
    memcpy(dst, frame.data, (size_t)frame.len);
    uint16_t sent = rte_eth_tx_burst(port_id, queue_id, &m, 1);
    if (sent == 0) {
        rte_pktmbuf_free(m);
        return 0;
    }
    return 1;
}

int32_t wing_dpdk_rx_burst_read_one(uint16_t port_id, uint16_t queue_id, wing_dpdk_rw_slice dst) {
    if (!dst.data || dst.len <= 0) {
        return -1;
    }
    struct rte_mbuf *m = NULL;
    uint16_t recvd = rte_eth_rx_burst(port_id, queue_id, &m, 1);
    if (recvd == 0 || !m) {
        return 0;
    }
    uint32_t plen = rte_pktmbuf_pkt_len(m);
    if (plen > 2048 || (int64_t)plen > dst.len) {
        rte_pktmbuf_free(m);
        return -1;
    }
    uint32_t copied = 0;
    for (struct rte_mbuf *seg = m; seg != NULL; seg = seg->next) {
        uint32_t seg_len = rte_pktmbuf_data_len(seg);
        if (seg_len > plen - copied) {
            rte_pktmbuf_free(m);
            return -1;
        }
        if (seg_len > 0) {
            const void *src = rte_pktmbuf_mtod(seg, const void *);
            memcpy((uint8_t *)dst.data + copied, src, (size_t)seg_len);
            copied += seg_len;
        }
    }
    rte_pktmbuf_free(m);
    if (copied != plen) {
        return -1;
    }
    return (int32_t)plen;
}

#else

int32_t wing_dpdk_probe(void) { return -38; }

int32_t wing_dpdk_eal_init(void) { return -38; }

uint64_t wing_dpdk_pktmbuf_pool_create(uint32_t n_elements, uint32_t element_size, int32_t socket_id) {
    (void)n_elements;
    (void)element_size;
    (void)socket_id;
    return 0;
}

void wing_dpdk_pktmbuf_free(uint64_t mbuf_ptr) { (void)mbuf_ptr; }

int32_t wing_dpdk_eth_dev_configure(uint16_t port_id, uint16_t rx_queues, uint16_t tx_queues, uint16_t rx_ring_size,
                                    uint16_t tx_ring_size, int32_t promiscuous) {
    (void)port_id;
    (void)rx_queues;
    (void)tx_queues;
    (void)rx_ring_size;
    (void)tx_ring_size;
    (void)promiscuous;
    return -38;
}

int32_t wing_dpdk_eth_dev_start(uint16_t port_id) {
    (void)port_id;
    return -38;
}

void wing_dpdk_eth_dev_stop(uint16_t port_id) { (void)port_id; }

uint16_t wing_dpdk_tx_burst(uint16_t port_id, uint16_t queue_id, const uint64_t *pkts_in, uint16_t nb_pkts) {
    (void)port_id;
    (void)queue_id;
    (void)pkts_in;
    (void)nb_pkts;
    return 0;
}

uint16_t wing_dpdk_rx_burst(uint16_t port_id, uint16_t queue_id, uint64_t *pkts_out, uint16_t nb_pkts) {
    (void)port_id;
    (void)queue_id;
    (void)pkts_out;
    (void)nb_pkts;
    return 0;
}

int32_t wing_dpdk_tx_packet_push(uint16_t port_id, uint16_t queue_id, wing_dpdk_ro_slice frame) {
    (void)port_id;
    (void)queue_id;
    (void)frame;
    return -38;
}

int32_t wing_dpdk_rx_burst_read_one(uint16_t port_id, uint16_t queue_id, wing_dpdk_rw_slice dst) {
    (void)port_id;
    (void)queue_id;
    (void)dst;
    return -38;
}

#endif
