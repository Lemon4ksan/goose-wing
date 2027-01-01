// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 DPDK (Data Plane Development Kit) Poll Mode Driver (PMD) Interface.
// Maps NIC PCIe BAR registers directly into userspace for line-rate 100G/200G packet processing.
// ============================================================================
// DPDK Poll Mode Driver (net/driver/dpdk.goose)
// ----------------------------------------------------------------------------
//   EAL init -> mempool -> configure/start port -> rx_burst / tx_burst
//   native shim/dpdk.c bindings + DpdkLoopbackPort fallback
//
// Usage:
//   let code = net_internal::native_dpdk_probe();
//   let dev = net_internal::new_dpdk_device();
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import net.driver.types;

namespace core = wing_core;

// Native C bindings from shim/dpdk.c
extern fn native_dpdk_probe() -> i32 = "wing_dpdk_probe";
extern fn native_dpdk_eal_init() -> i32 = "wing_dpdk_eal_init";
extern fn native_dpdk_pktmbuf_pool_create(
    n_elements:   u32,
    element_size: u32,
    socket_id:    i32,
) -> u64 = "wing_dpdk_pktmbuf_pool_create";
extern fn native_dpdk_eth_dev_configure(
    port_id:      u16,
    rx_queues:    u16,
    tx_queues:    u16,
    rx_ring_size: u16,
    tx_ring_size: u16,
    promiscuous:  i32,
) -> i32 = "wing_dpdk_eth_dev_configure";
extern fn native_dpdk_eth_dev_start(port_id: u16) -> i32 = "wing_dpdk_eth_dev_start";
extern fn native_dpdk_eth_dev_stop(port_id: u16) = "wing_dpdk_eth_dev_stop";
extern fn native_dpdk_rx_burst(
    port_id:  u16,
    queue_id: u16,
    pkts_out: u64&,
    nb_pkts:  u16,
) -> u16 = "wing_dpdk_rx_burst";
extern fn native_dpdk_tx_burst(
    port_id:  u16,
    queue_id: u16,
    pkts_in:  const u64&,
    nb_pkts:  u16,
) -> u16 = "wing_dpdk_tx_burst";
extern fn native_dpdk_tx_packet_push(
    port_id:  u16,
    queue_id: u16,
    frame:    const u8[:],
) -> i32 = "wing_dpdk_tx_packet_push";
extern fn native_dpdk_rx_burst_read_one(
    port_id:  u16,
    queue_id: u16,
    dst:      u8[:],
) -> i32 = "wing_dpdk_rx_burst_read_one";
extern fn native_dpdk_pktmbuf_free(mbuf_ptr: u64) = "wing_dpdk_pktmbuf_free";

struct DpdkPortConfig {
    port_id:        u16  = 0,
    rx_queues:      u16  = 1,
    tx_queues:      u16  = 1,
    rx_ring_size:   u16  = 1024,
    tx_ring_size:   u16  = 1024,
    promiscuous:    bool = true,
    allow_loopback: bool = false,
}

struct DpdkMempool {
    pool_handle:  u64  = 0,
    n_elements:   u32  = 8192,
    element_size: u32  = 2048,
    socket_id:    i32  = 0,
    is_created:   bool = false,
}

struct DpdkDevice {
    port_id:        u16  = 0,
    is_initialized: bool = false,
    is_started:     bool = false,
    allow_loopback: bool = false,
    rx_burst_size:  u32  = 32,
    tx_burst_size:  u32  = 32,
}

const DPDK_MAX_PORTS:     i64 = 16;
const DPDK_RING_CAP:      i64 = 256;
const DPDK_PKT_RING_CAP:  i64 = 64;
const DPDK_MAX_FRAME_LEN: i64 = 2048;

struct DpdkLoopbackPort {
    rx_queues:      u16          = 0,
    tx_queues:      u16          = 0,
    rx_ring_size:   u16          = 0,
    tx_ring_size:   u16          = 0,
    promiscuous:    bool         = false,
    configured:     bool         = false,
    started:        bool         = false,
    allow_loopback: bool         = false,
    mbuf_ring:      u64[256]     = [0; 256],
    head:           i64          = 0,
    tail:           i64          = 0,
    count:          i64          = 0,
    pkt_data:       u8[2048][64] = [[0; 2048]; 64],
    pkt_len:        u16[64]      = [0; 64],
    pkt_head:       i64          = 0,
    pkt_tail:       i64          = 0,
    pkt_count:      i64          = 0,
}

var g_dpdk_hw_mode:   i32                   = -1;
var g_dpdk_next_pool: i64                   = 0xD0001000;
var g_dpdk_lb_ports:  DpdkLoopbackPort[>..] = [];

fn ensure_dpdk_lb_port(pid: i64) -> bool {
    guard pid >= 0 && pid < DPDK_MAX_PORTS else { return false; }
    for _ in DPDK_MAX_PORTS {
        guard g_dpdk_lb_ports.len <= pid else { return true; }
        g_dpdk_lb_ports.push(DpdkLoopbackPort { .. });
    }
    return pid < g_dpdk_lb_ports.len;
}

fn dpdk_is_hardware() -> bool {
    if g_dpdk_hw_mode < 0 {
        g_dpdk_hw_mode = if native_dpdk_eal_init() == 0 { 1 } else { 0 };
    }
    return g_dpdk_hw_mode == 1;
}

fn new_dpdk_device(port_id: u16 = 0) -> DpdkDevice {
    return DpdkDevice {
        port_id:        port_id,
        is_initialized: false,
        is_started:     false,
        rx_burst_size:  32,
        tx_burst_size:  32,
    };
}

fn dpdk_create_mempool(
    n_elements:     u32  = 8192,
    element_size:   u32  = 2048,
    allow_loopback: bool = false,
) -> DpdkMempool {
    let handle = block {
        if dpdk_is_hardware() {
            break native_dpdk_pktmbuf_pool_create(n_elements, element_size, 0);
        }
        guard allow_loopback else { break 0; }
        guard n_elements > 0 && element_size > 0 && element_size <= 65535 else {
            break 0;
        }
        let h = g_dpdk_next_pool as u64;
        g_dpdk_next_pool = goose_core::add_sat_i64(g_dpdk_next_pool, 0x1000);
        break h;
    };
    return DpdkMempool {
        pool_handle:  handle,
        n_elements:   n_elements,
        element_size: element_size,
        socket_id:    0,
        is_created:   handle != 0,
    };
}

fn dpdk_init_port(dev: DpdkDevice&, cfg: const DpdkPortConfig&) -> i32 {
    let pid = cfg.port_id as i64;
    guard pid >= 0 && pid < DPDK_MAX_PORTS && cfg.rx_queues > 0 && cfg.tx_queues > 0 else {
        return -1;
    }
    let use_hw = dpdk_is_hardware();
    if use_hw {
        let eal_rc = native_dpdk_eal_init();
        guard eal_rc == 0 else { return eal_rc; }
        let prom_flag: i32 = if cfg.promiscuous { 1 } else { 0 };
        let rc = native_dpdk_eth_dev_configure(
            cfg.port_id,
            cfg.rx_queues,
            cfg.tx_queues,
            cfg.rx_ring_size,
            cfg.tx_ring_size,
            prom_flag,
        );
        guard rc == 0 else { return rc; }
    } else {
        guard cfg.allow_loopback else { return -38; }
    }
    guard ensure_dpdk_lb_port(pid) else { return -1; }
    guard pid >= 0 && pid < g_dpdk_lb_ports.len else { return -1; }
    g_dpdk_lb_ports[pid] = DpdkLoopbackPort {
        rx_queues:      cfg.rx_queues,
        tx_queues:      cfg.tx_queues,
        rx_ring_size:   cfg.rx_ring_size,
        tx_ring_size:   cfg.tx_ring_size,
        promiscuous:    cfg.promiscuous,
        configured:     true,
        allow_loopback: !use_hw && cfg.allow_loopback,
        ..
    };
    dev.port_id = cfg.port_id;
    dev.is_initialized = true;
    dev.is_started = false;
    dev.allow_loopback = !use_hw && cfg.allow_loopback;
    return 0;
}

fn dpdk_start_port(dev: DpdkDevice&) -> i32 {
    guard dev.is_initialized else { return -1; }
    let pid = dev.port_id as i64;
    guard pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len && g_dpdk_lb_ports[pid].configured else {
        return -1;
    }
    if dpdk_is_hardware() {
        let rc = native_dpdk_eth_dev_start(dev.port_id);
        guard rc == 0 else { return rc; }
    } else {
        guard dev.allow_loopback && g_dpdk_lb_ports[pid].allow_loopback else { return -38; }
    }
    g_dpdk_lb_ports[pid].started = true;
    dev.is_started = true;
    return 0;
}

fn dpdk_stop_port(dev: DpdkDevice&) {
    if dev.is_initialized {
        if dpdk_is_hardware() {
            native_dpdk_eth_dev_stop(dev.port_id);
        }
        let pid = dev.port_id as i64;
        if pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len {
            let st .= g_dpdk_lb_ports[pid];
            st.started = false;
            st.configured = false;
            st.head = 0;
            st.tail = 0;
            st.count = 0;
            st.pkt_head = 0;
            st.pkt_tail = 0;
            st.pkt_count = 0;
        }
    }
    dev.is_started = false;
    dev.is_initialized = false;
}

fn dpdk_tx_burst(dev: const DpdkDevice&, queue_id: u16, mbufs: const u64[:]) -> u16 {
    let pid = dev.port_id as i64;
    guard dev.is_started && mbufs.len > 0 && pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len else {
        return 0;
    }
    let st .= g_dpdk_lb_ports[pid];
    guard st.started && queue_id < st.tx_queues else { return 0; }
    let nb = min(mbufs.len, 64) as u16;
    if dpdk_is_hardware() {
        return native_dpdk_tx_burst(dev.port_id, queue_id, mbufs[0], nb);
    }
    guard dev.allow_loopback && st.allow_loopback else { return 0; }
    var sent: i64 = 0;
    let max_send = min(nb as i64, mbufs.len);
    while sent < max_send && st.count < DPDK_RING_CAP {
        let tail = st.tail % DPDK_RING_CAP;
        st.mbuf_ring[tail] = mbufs[sent];
        st.tail = (tail + 1) % DPDK_RING_CAP;
        st.count += 1;
        sent += 1;
    }
    return sent as u16;
}

fn dpdk_free_mbuf(mbuf: u64) {
    if mbuf != 0 && dpdk_is_hardware() {
        native_dpdk_pktmbuf_free(mbuf);
    }
}

fn dpdk_rx_burst(dev: const DpdkDevice&, queue_id: u16, out_mbufs: u64[..32]&, max_pkts: u16 = 32) -> u16 {
    let pid = dev.port_id as i64;
    guard dev.is_started && max_pkts > 0 && pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len else {
        return 0;
    }
    let st .= g_dpdk_lb_ports[pid];
    guard st.started && queue_id < st.rx_queues else { return 0; }
    out_mbufs.clear();
    let limit = min(max_pkts as i64, 32);
    if dpdk_is_hardware() {
        var tmp: u64[32] = [0; 32];
        let n = native_dpdk_rx_burst(dev.port_id, queue_id, tmp[0], limit as u16);
        let safe_n = min(n as i64, 32);
        for i in safe_n {
            let _ = out_mbufs.try_push(tmp[i]);
        }
        return safe_n as u16;
    }
    guard dev.allow_loopback && st.allow_loopback else { return 0; }
    var recvd: i64 = 0;
    while recvd < limit && st.count > 0 {
        let head = st.head % DPDK_RING_CAP;
        let _ = out_mbufs.try_push(st.mbuf_ring[head]);
        st.head = (head + 1) % DPDK_RING_CAP;
        st.count -= 1;
        recvd += 1;
    }
    return recvd as u16;
}

// Cache-line isolated DPDK poll-mode staging ring context (`rte_ring` / `rte_eth_dev_tx_buffer`).
struct DpdkContext {
    port_id:          u16     = 0,
    queue_id:         u16     = 0,
    rx_count:         u32     = 0,
    rx_burst:         u64[64] = [0; 64],
    _pad_rx:          u64[4]  = [0; 4],
    tx_count:         u32     = 0,
    tx_burst:         u64[64] = [0; 64],
    _pad_tx:          u64[4]  = [0; 4],
    rx_packets_total: u64     = 0,
    tx_packets_total: u64     = 0,
    tx_dropped_total: u64     = 0,
}

// Stages a burst of mbuf pointers into `ctx.tx_burst` using bounded contiguous slice copying.
fn dpdk_stage_tx_burst(ctx: DpdkContext&, mbufs: const u64[:]) -> u32 {
    guard mbufs.len > 0 else { return 0; }
    var idx = min(ctx.tx_count as i64, 64);
    var staged: i64 = 0;
    for m in mbufs {
        guard idx >= 0 && idx < 64 else { break; }
        ctx.tx_burst[idx] = m;
        idx += 1;
        staged += 1;
    }
    ctx.tx_count = idx as u32;
    return staged as u32;
}

// Enqueues a raw L2 Ethernet frame into a started DPDK port queue (`rte_eth_tx_burst` or loopback ring).
fn dpdk_tx_packet_push(port_id: u16, queue_id: u16, frame: const u8[:]) -> bool {
    guard frame.len > 0 && frame.len <= DPDK_MAX_FRAME_LEN else { return false; }
    let pid = port_id as i64;
    guard pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len else { return false; }
    let st .= g_dpdk_lb_ports[pid];
    guard st.started && queue_id < st.tx_queues else { return false; }
    if dpdk_is_hardware() {
        return native_dpdk_tx_packet_push(port_id, queue_id, frame) > 0;
    }
    guard st.allow_loopback else { return false; }
    guard st.pkt_count < DPDK_PKT_RING_CAP else { return false; }
    let idx = st.pkt_tail % DPDK_PKT_RING_CAP;
    st.pkt_data[idx][..frame.len].copy_from(frame);
    st.pkt_len[idx] = frame.len as u16;
    st.pkt_tail = (idx + 1) % DPDK_PKT_RING_CAP;
    st.pkt_count += 1;
    return true;
}

inline fn dpdk_read_one_frame(
    port_id:  u16,
    queue_id: u16,
    use_hw:   bool,
    st:       DpdkLoopbackPort&,
    item:     u8[..2048]&,
) -> bool {
    if use_hw {
        item.resize(2048, 0);
        let n = native_dpdk_rx_burst_read_one(port_id, queue_id, item[..]);
        guard n > 0 && n <= 2048 else { return false; }
        item.resize(n as i64);
        return true;
    }
    guard st.pkt_count > 0 else { return false; }
    let idx = st.pkt_head % DPDK_PKT_RING_CAP;
    let plen = min(st.pkt_len[idx] as i64, 2048);
    guard item.try_append(st.pkt_data[idx][..plen]) else { return false; }
    st.pkt_head = (idx + 1) % DPDK_PKT_RING_CAP;
    st.pkt_count -= 1;
    return true;
}

// Drains up to 32 raw L2 Ethernet frames from a DPDK port queue into `out_frames`.
fn dpdk_rx_burst_read(port_id: u16, queue_id: u16, out_frames: u8[..2048][..32]&) -> u32 {
    out_frames.clear();
    let pid = port_id as i64;
    guard pid >= 0 && pid < DPDK_MAX_PORTS && pid < g_dpdk_lb_ports.len else { return 0; }
    let st .= g_dpdk_lb_ports[pid];
    guard st.started && queue_id < st.rx_queues else { return 0; }
    let use_hw = dpdk_is_hardware();
    if !use_hw {
        guard st.allow_loopback else { return 0; }
    }
    var count: i64 = 0;
    for _ in 32 {
        var item: u8[..2048] = [];
        guard dpdk_read_one_frame(port_id, queue_id, use_hw, st, item) else { break; }
        guard out_frames.try_push(item) else { break; }
        count += 1;
    }
    return count as u32;
}
