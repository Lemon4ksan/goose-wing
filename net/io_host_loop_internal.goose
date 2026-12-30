// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Event dispatch and backend poll loops for net::Host.

// ============================================================================
// net::Host Event Loop Ordering, Re-Entrancy, and Completion Ownership
//
//   1. dispatch_host_wakes   snapshot pending=len; emit [0..pending];
//                            shift [pending..len] left (keeps re-entrant wakes)
//   2. dispatch_host_timers  reschedule/retire slot BEFORE callback runs
//   3. dispatch_virtual_links
//        snapshot virt_head list -> batch[]
//        drain_virtual_slot: emit Writable -> re-check slot (slot, gen) -> RX
//   4. backend poll (epoll shards / kqueue / RIO / io_uring)
//        epoll shards: drain all with timeout 0, else wait <= 5 ms on shard 0
//        io_uring CQE -> host_match_any_uring_tag (reject CANCEL_TAG, gen==0)
//          |-- Closing -> handle_closing_uring_cqe (close stray accept fd,
//          |              finalize only once all 7 inflight flags clear)
//          |-- RECV    -> recycle pbuf bid on EVERY exit; re-arm if F_MORE==0
//          +-- SEND    -> F_MORE sets tx_notif_pending; partial re-arm and
//                         Writable wait until !tx_inflight && !tx_notif_pending
//
// Usage:
//   net_internal::dispatch_host_wakes(host, driver, a, b, count);
//   net_internal::poll_uring_backend(host, driver, a, b, rx, timeout_ms, count);
// ============================================================================

namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import net.driver;
import .tcp;
import .transport;
import .internal;
import .io_host;
import .io_host_internal;

namespace core = wing_core;
namespace net = wing_net;

struct UnusedHostArg {}

inline fn dispatch_host_ctx_event<D>(
    driver: D&,
    host:   net::Host&,
    _a:     UnusedHostArg&,
    _b:     UnusedHostArg&,
    ev:     const core::LinkEvent&,
) {
    core::on_link_event(driver, host, ev);
}

inline fn emit_host_event<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    ev:     const core::LinkEvent&,
    count:  i32&,
) {
    driver.dispatch_host_ctx_event(host, arg_a, arg_b, ev);
    count = goose_core::add_sat_i64(count, 1) as i32;
}

inline fn host_slot_still_valid(host: const net::Host&, slot: i64, gen: u16) -> bool {
    return host.is_open && slot >= 0 && slot < host.links.len &&
        host.links[slot].in_use && host.links[slot].gen == gen;
}

// Defense(reentrant-wake-loss): Snapshots pending = host.wake_queue.len before
// dispatch and shifts [pending..len] down afterward instead of calling clear().
// Unconditional clear drops wakes enqueued re-entrantly by event callbacks.
fn dispatch_host_wakes<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    count:  i32&,
) {
    let pending = host.wake_queue.len;
    guard pending > 0 else { return; }
    for i in pending {
        guard host.is_open && i < host.wake_queue.len else { break; }
        let tok = host.wake_queue[i];
        let ev = core::LinkEvent {
            kind:  core::LinkEventKind.Wake,
            tag:   tok.slot,
            token: tok,
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
    guard host.is_open else { return; }
    if host.wake_queue.len <= pending {
        host.wake_queue.clear();
        return;
    }
    let rem = host.wake_queue.len - pending;
    guard rem > 0 && pending >= 0 && pending + rem <= host.wake_queue.len else {
        host.wake_queue.clear();
        return;
    }
    for j in rem {
        let src = pending + j;
        guard j >= 0 && j < host.wake_queue.len && src >= 0 && src < host.wake_queue.len else { break; }
        host.wake_queue[j] = host.wake_queue[src];
    }
    host.wake_queue.resize(rem);
}

inline fn reschedule_or_retire_host_timer(host: net::Host&, slot: i64, now_ns: u64) {
    guard slot >= 0 && slot < host.timers.len else { return; }
    if host.timers[slot].interval_ns > 0 {
        host.timers[slot].deadline_ns = goose_core::add_sat_u64(now_ns, host.timers[slot].interval_ns);
        return;
    }
    host.timers[slot].active = false;
    host.timers[slot].timer_id = 0;
    host.timers[slot].next_free = host.free_timer_head;
    host.free_timer_head = slot as i32;
    if host.active_timers > 0 {
        host.active_timers -= 1;
    }
}

// Defense(timer-double-fire): Reschedules interval timers or retires one-shot
// timers onto free_timer_head before invoking emit_host_event so callbacks cannot
// re-fire the same timer or observe an inconsistent active timer entry.
fn dispatch_host_timers<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    now_ns: u64,
    count:  i32&,
) {
    guard host.active_timers > 0 else { return; }
    let n_timers = host.timers.len;
    for i in n_timers {
        guard host.is_open && i < host.timers.len else { break; }
        guard host.timers[i].active && now_ns >= host.timers[i].deadline_ns else { continue; }
        let tid = host.timers[i].timer_id;
        let tag = host.timers[i].tag;
        let owner = host.timers[i].owner;
        reschedule_or_retire_host_timer(host, i, now_ns);
        let ev = core::LinkEvent {
            kind:     core::LinkEventKind.Timer,
            link:     core::make_io_link(owner, 1, 0),
            tag:      tag,
            timer_id: tid,
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
}

// Defense(reentrant-slot-reuse): Captures gen before emitting Writable and re-checks
// host_slot_still_valid(host, slot, gen) immediately after so a callback closing or
// recycling the slot cannot cause RX drain against the wrong link.
fn drain_virtual_slot<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    count:  i32&,
) {
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    let gen = host.links[slot].gen;
    let link = host_slot_link(host, slot);
    let pidx = host.links[slot].virtual_pair as i64;
    guard pidx >= 0 && pidx < net::g_virtual_pipes.len else { return; }
    let is_b = host.links[slot].is_b_end;
    if host.links[slot].want_write {
        let tx_avail = if is_b {
            core::available(net::g_virtual_pipes[pidx].b_to_a)
        } else {
            core::available(net::g_virtual_pipes[pidx].a_to_b)
        };
        if tx_avail > 0 {
            host.links[slot].want_write = false;
            let ev = core::LinkEvent {
                kind: core::LinkEventKind.Writable, link: link, tag: host.links[slot].tag, ..
            };
            emit_host_event(host, driver, arg_a, arg_b, ev, count);
            guard host_slot_still_valid(host, slot, gen) else { return; }
        }
    }
    guard host.is_open && slot >= 0 && slot < host.links.len &&
          !host.links[slot].rx_paused && host.rx_scratch.len > 0 else { return; }
    let rc = net::virtual_pipe_recv(pidx as u16, is_b, host.rx_scratch[..]);
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    if rc > 0 {
        let rlen = min(rc as i64, host.rx_scratch.len);
        guard rlen >= 0 && rlen <= host.rx_scratch.len else { return; }
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Data,
            link: link,
            tag:  host.links[slot].tag,
            data: host.rx_scratch[..rlen],
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    } else if rc == 0 && !host.links[slot].virtual_eof_sent {
        host.links[slot].virtual_eof_sent = true;
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Eof, link: link, tag: host.links[slot].tag, ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    } else if rc == -1 {
        let tag = host.links[slot].tag;
        release_host_slot(host, slot);
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Closed,
            link: link,
            tag:  tag,
            err:  core::IoError.Closed,
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
}

inline fn drain_virtual_batch<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    count:  i32&,
) {
    let n_batch = host.virt_batch.len;
    for i in n_batch {
        guard host.is_open && i < host.virt_batch.len else { break; }
        let slot: i64 = host.virt_batch[i];
        if slot >= 0 && slot < host.links.len &&
           host.links[slot].in_use && host.links[slot].kind == LinkKind.Virtual {
            drain_virtual_slot(host, driver, arg_a, arg_b, slot, count);
        }
    }
}

inline fn snapshot_virtual_batch(host: net::Host&, start_cur: i64, links_len: i64) -> i64 {
    host.virt_batch.clear();
    let lim = min(links_len, host.links.len);
    var cur = start_cur;
    while cur >= 0 && cur < lim {
        guard cur < host.links.len && host.links[cur].in_use && host.links[cur].kind == LinkKind.Virtual else { break; }
        guard host.virt_batch.try_push(cur as i32) else { return cur; }
        cur = host.links[cur].virt_next;
    }
    return -1;
}

// Invariant(virtual-link-snapshot): Snapshots the virt_head intrusive list into
// host.virt_batch before dispatch so callbacks adding or removing virtual links
// during event delivery do not corrupt traversal and polls allocate zero memory.
fn dispatch_virtual_links<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    count:  i32&,
) {
    guard host.virt_head >= 0 else { return; }
    let links_len = host.links.len;
    var cur: i64 = host.virt_head;
    while cur >= 0 && host.is_open {
        cur = snapshot_virtual_batch(host, cur, links_len);
        drain_virtual_batch(host, driver, arg_a, arg_b, count);
    }
    if host.is_open {
        host.virt_batch.clear();
    }
}

fn handle_accepted_fd<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    l_slot: i64,
    l_gen:  u16,
    cfd:    i64,
    is_rio: bool,
    count:  i32&,
) {
    guard host.is_open && l_slot >= 0 && l_slot < host.links.len else {
        net::tcp_close(cfd);
        return;
    }
    let owner = host.links[l_slot].owner;
    let tag = host.links[l_slot].tag;
    let kind = host.links[l_slot].kind;
    let c_slot = alloc_host_slot(host, owner, tag, kind);
    guard c_slot >= 0 && c_slot < host.links.len else {
        net::tcp_close(cfd);
        return;
    }
    if !is_rio {
        let _ = net::tcp_set_nonblocking(cfd, true);
    }
    host.links[c_slot].fd = cfd;
    host.links[c_slot].state = LinkSlotState.Open;
    if is_rio && c_slot < NET_HOST_ACCEL_SLOTS && host.rio_cq != 0 {
        let c_link = host_slot_link(host, c_slot);
        let rq = native_rio_create_rq_ctx(cfd, 16, 16, host.rio_cq, host.rio_cq, c_link.raw);
        if rq != 0 {
            host.links[c_slot].rio_rq = rq;
            host.links[c_slot].is_rio = true;
            if !post_rio_slot_recv(host, c_slot) {
                release_host_slot(host, c_slot);
                return;
            }
        } else {
            let _ = net::tcp_set_nonblocking(cfd, true);
            sync_slot_interest(host, c_slot);
        }
    } else {
        sync_slot_interest(host, c_slot);
    }
    let ev = core::LinkEvent {
        kind:     core::LinkEventKind.Accepted,
        link:     host_slot_link(host, c_slot),
        listener: core::make_io_link(owner, l_gen, l_slot as u32),
        tag:      tag,
        ..
    };
    emit_host_event(host, driver, arg_a, arg_b, ev, count);
}

fn accept_ready_listener<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    gen:    u16,
    count:  i32&,
) {
    guard host_slot_still_valid(host, slot, gen) && slot >= 0 && slot < host.links.len else { return; }
    let lfd = host.links[slot].fd;
    let is_rio = host.links[slot].is_rio;
    for _ in 16 {
        guard host_slot_still_valid(host, slot, gen) && slot >= 0 && slot < host.links.len else { break; }
        let cfd = if is_rio {
            native_rio_poll_accept(lfd, 0)
        } else {
            net::tcp_accept_nonblocking(lfd)
        };
        if cfd <= 0 { break; }
        handle_accepted_fd(host, driver, arg_a, arg_b, slot, gen, cfd, is_rio, count);
    }
}

fn finish_connecting_slot<D, CtxA, CtxB>(
    host:     net::Host&,
    driver:   D&,
    arg_a:    CtxA&,
    arg_b:    CtxB&,
    slot:     i64,
    gen:      u16,
    ev_flags: u32,
    count:    i32&,
) {
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    let link = host_slot_link(host, slot);
    let tag = host.links[slot].tag;
    let has_err = (ev_flags & core::POLL_ERROR) != 0;
    if !has_err && tcp_connect_finish(host.links[slot].fd) {
        host.links[slot].state = LinkSlotState.Open;
        sync_slot_interest(host, slot);
        let ev = core::LinkEvent { kind: core::LinkEventKind.Connected, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return;
    }
    var os_err = native_tcp_last_error();
    if os_err == 0 {
        let st = net::tcp_connect_status(host.links[slot].fd);
        if st == 1 { os_err = 111; } else if st == 2 { os_err = 101; } else if st == 3 { os_err = 110; }
    }
    host.last_errno = os_err;
    release_host_slot(host, slot);
    let closed_ev = core::LinkEvent {
        kind: core::LinkEventKind.Closed,
        link: link,
        tag:  tag,
        err:  io_error_from_errno(os_err),
        ..
    };
    emit_host_event(host, driver, arg_a, arg_b, closed_ev, count);
}

fn step_socket_read<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    gen:    u16,
    count:  i32&,
) -> bool {
    guard host_slot_still_valid(host, slot, gen) &&
          slot >= 0 && slot < host.links.len &&
          !host.links[slot].rx_paused &&
          host.rx_scratch.len > 0 else {
        return false;
    }
    let link = host_slot_link(host, slot);
    let tag = host.links[slot].tag;
    let fd = host.links[slot].fd;
    let recvd = net::tcp_recv_nonblocking_slice(fd, host.rx_scratch[..]);
    guard slot >= 0 && slot < host.links.len else { return false; }
    if recvd > 0 {
        let rlen = min(recvd as i64, host.rx_scratch.len);
        guard rlen >= 0 && rlen <= host.rx_scratch.len else { return false; }
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Data,
            link: link,
            tag:  tag,
            data: host.rx_scratch[..rlen],
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return recvd >= NET_HOST_RX_CAP && host_slot_still_valid(host, slot, gen);
    }
    if recvd == 0 {
        host.links[slot].eof_received = true;
        sync_slot_interest(host, slot);
        let ev = core::LinkEvent { kind: core::LinkEventKind.Eof, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return false;
    }
    if recvd == -2 { return false; }
    let os_err = native_tcp_last_error();
    host.last_errno = os_err;
    release_host_slot(host, slot);
    let closed_ev = core::LinkEvent {
        kind: core::LinkEventKind.Closed,
        link: link,
        tag:  tag,
        err:  io_error_from_errno(os_err),
        ..
    };
    emit_host_event(host, driver, arg_a, arg_b, closed_ev, count);
    return false;
}

fn drain_ready_socket_reads<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    gen:    u16,
    count:  i32&,
) {
    for _ in 4 {
        if !step_socket_read(host, driver, arg_a, arg_b, slot, gen, count) {
            break;
        }
    }
}

// Invariant(half-close-preservation): Preserves slots on POLL_HANGUP while
// POLL_WRITE is active or unread bytes remain (!rx_paused && !eof_received); closes
// only on POLL_ERROR when paused/EOF or POLL_HANGUP without POLL_WRITE after EOF.
fn handle_readiness_slot_event<D, CtxA, CtxB>(
    host:     net::Host&,
    driver:   D&,
    arg_a:    CtxA&,
    arg_b:    CtxB&,
    slot:     i64,
    gen:      u16,
    ev_flags: u32,
    count:    i32&,
) {
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    if host.links[slot].state == LinkSlotState.Listening {
        accept_ready_listener(host, driver, arg_a, arg_b, slot, gen, count);
        return;
    }
    if host.links[slot].state == LinkSlotState.Connecting {
        finish_connecting_slot(host, driver, arg_a, arg_b, slot, gen, ev_flags, count);
        return;
    }
    guard host.links[slot].state == LinkSlotState.Open else { return; }
    let link = host_slot_link(host, slot);
    let tag = host.links[slot].tag;
    if (ev_flags & core::POLL_WRITE) != 0 && host.links[slot].want_write {
        host.links[slot].want_write = false;
        sync_slot_interest(host, slot);
        let ev = core::LinkEvent { kind: core::LinkEventKind.Writable, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        guard host_slot_still_valid(host, slot, gen) else { return; }
    }
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    let no_poll_write = (ev_flags & core::POLL_WRITE) == 0;
    let is_fatal_err = (ev_flags & core::POLL_ERROR) != 0 &&
        (host.links[slot].rx_paused || host.links[slot].eof_received);
    let is_hangup_after_eof = (ev_flags & core::POLL_HANGUP) != 0 &&
        no_poll_write && host.links[slot].eof_received;
    if is_fatal_err || is_hangup_after_eof {
        close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        return;
    }
    if (ev_flags & core::POLL_HANGUP) != 0 && host.links[slot].rx_paused && !host.links[slot].eof_received {
        let had_want_write = host.links[slot].want_write;
        host.links[slot].eof_received = true;
        sync_slot_interest(host, slot);
        let ev = core::LinkEvent { kind: core::LinkEventKind.Eof, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        if had_want_write && no_poll_write && host_slot_still_valid(host, slot, gen) {
            close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        }
        return;
    }
    if (ev_flags & (core::POLL_READ | core::POLL_HANGUP | core::POLL_ERROR)) != 0 &&
       !host.links[slot].rx_paused && !host.links[slot].eof_received {
        drain_ready_socket_reads(host, driver, arg_a, arg_b, slot, gen, count);
    }
}

fn poll_single_epoll_shard<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    shard_fd:   i64,
    timeout_ms: i64,
    count:      i32&,
) -> i32 {
    var raw_fds:    i64[256] = [0; 256];
    var raw_udata:  u64[256] = [0; 256];
    var raw_events: u32[256] = [0; 256];
    let t_clamped = min(max(timeout_ms, -1), 2147483647) as i32;
    let n = epoll_wait_events_direct(shard_fd, raw_fds[..], raw_udata[..], raw_events[..], t_clamped);
    guard n > 0 else { return 0; }
    let limit = min(n as i64, 256);
    for k in limit {
        guard host.is_open else { break; }
        let link = core::IoLink { raw: raw_udata[k] };
        let slot, ok = host_match_link(host, link);
        guard ok && slot >= 0 && slot < host.links.len else { continue; }
        handle_readiness_slot_event(
            host, driver, arg_a, arg_b, slot, core::io_link_gen(link), raw_events[k], count,
        );
    }
    return n;
}

// Quirk(multi-shard-poll): Drains every non-empty shard with timeout 0 first, then
// sleeps at most 5 ms on the first non-empty shard only if all shards returned 0.
// Prevents a blocking wait on shard 0 from starving sockets on higher shards.
inline fn poll_multi_epoll_shards<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    timeout_ms: i64,
    count:      i32&,
) {
    var total_ready:   i64 = 0;
    var wait_shard_fd: i64 = -1;
    let n_shards = host.epfd_shards.len;
    for i in n_shards {
        guard host.is_open && i < host.epfd_shards.len else { return; }
        guard host.epfd_shards[i].count > 0 else { continue; }
        if wait_shard_fd < 0 {
            wait_shard_fd = host.epfd_shards[i].fd;
        }
        let n = poll_single_epoll_shard(
            host, driver, arg_a, arg_b, host.epfd_shards[i].fd, 0, count,
        );
        total_ready += n as i64;
    }
    guard host.is_open && total_ready == 0 && timeout_ms != 0 else { return; }
    let wait_ms = if timeout_ms < 0 { 5 } else { max(min(timeout_ms, 5), 1) };
    if wait_shard_fd >= 0 {
        let _ = poll_single_epoll_shard(
            host, driver, arg_a, arg_b, wait_shard_fd, wait_ms, count,
        );
    } else {
        sleep_ms(wait_ms);
    }
}

fn poll_epoll_backend<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    timeout_ms: i64,
    count:      i32&,
) {
    if host.epfd_count <= 0 || host.epfd_shards.len == 0 {
        if host.rio_cq == 0 && timeout_ms != 0 {
            let wait_ms = if timeout_ms < 0 { 5 } else { min(timeout_ms, 5) };
            sleep_ms(wait_ms);
        }
        return;
    }
    if host.epfd_shards.len == 1 {
        let _ = poll_single_epoll_shard(
            host, driver, arg_a, arg_b, host.epfd_shards[0].fd, timeout_ms, count,
        );
        return;
    }
    poll_multi_epoll_shards(host, driver, arg_a, arg_b, timeout_ms, count);
}

fn dispatch_single_kevent<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    kev:    const Kevent&,
    count:  i32&,
) {
    guard (kev.flags & HOST_KQ_EV_ERROR) == 0 else { return; }
    let link = core::IoLink { raw: kev.udata };
    let slot, ok = host_match_link(host, link);
    guard ok && slot >= 0 && slot < host.links.len else { return; }
    var flags: u32 = core::POLL_NONE;
    if kev.filter == EVFILT_READ { flags |= core::POLL_READ; }
    if kev.filter == EVFILT_WRITE { flags |= core::POLL_WRITE; }
    if (kev.flags & EV_EOF) != 0 {
        flags |= core::POLL_HANGUP;
        if kev.fflags != 0 { flags |= core::POLL_ERROR; }
    }
    handle_readiness_slot_event(host, driver, arg_a, arg_b, slot, core::io_link_gen(link), flags, count);
}

fn poll_kqueue_backend<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    timeout_ms: i64,
    count:      i32&,
) {
    guard host.kq_fd >= 0 else { return; }
    var kev_out: Kevent[64] = [Kevent { .. }; 64];
    let t_ns = timeout_ms_to_ns(timeout_ms);
    let n = kqueue_poll_slice(host.kq_fd, host.kq_changes[..], kev_out[..], t_ns);
    host.kq_changes.clear();
    guard n > 0 else { return; }
    let limit = min(n as i64, 64);
    for k in limit {
        guard host.is_open else { break; }
        dispatch_single_kevent(host, driver, arg_a, arg_b, kev_out[k], count);
    }
}

fn dispatch_single_rio_result<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    res:    const RioResult&,
    count:  i32&,
) {
    let link = core::IoLink { raw: res.socket_context };
    let slot, is_closing, ok_any = host_match_any_link(host, link);
    guard ok_any && slot >= 0 && slot < host.links.len else { return; }
    if res.request_context == HOST_RIO_REQ_TX {
        host.links[slot].tx_inflight = false;
        host.links[slot].tx_sent_off = 0;
        host.links[slot].tx_pending_len = 0;
        if is_closing {
            finalize_closing_host_slot(host, slot);
            return;
        }
        let tag = host.links[slot].tag;
        if res.status != 0 {
            host.last_errno = res.status;
            release_host_slot(host, slot);
            let ev = core::LinkEvent {
                kind: core::LinkEventKind.Closed,
                link: link,
                tag:  tag,
                err:  io_error_from_rio_status(res.status),
                ..
            };
            emit_host_event(host, driver, arg_a, arg_b, ev, count);
            return;
        }
        if host.links[slot].want_write {
            host.links[slot].want_write = false;
            let ev = core::LinkEvent { kind: core::LinkEventKind.Writable, link: link, tag: tag, .. };
            emit_host_event(host, driver, arg_a, arg_b, ev, count);
        }
        return;
    }
    guard res.request_context == HOST_RIO_REQ_RX else { return; }
    host.links[slot].rx_inflight = false;
    if is_closing {
        finalize_closing_host_slot(host, slot);
        return;
    }
    let tag = host.links[slot].tag;
    if res.status != 0 {
        host.last_errno = res.status;
        release_host_slot(host, slot);
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Closed,
            link: link,
            tag:  tag,
            err:  io_error_from_rio_status(res.status),
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return;
    }
    if res.bytes_transferred == 0 {
        host.links[slot].eof_received = true;
        let ev = core::LinkEvent { kind: core::LinkEventKind.Eof, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return;
    }
    let rx_off = host_rio_rx_offset(slot) as i64;
    let rx_len = min(res.bytes_transferred as i64, NET_HOST_ACCEL_CHUNK);
    let rx_end = goose_core::add_sat_i64(rx_off, rx_len);
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    let gen = host.links[slot].gen;
    if rx_off >= 0 && rx_off <= rx_end && rx_end <= host.accel_slab.len {
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Data, link: link, tag: tag, data: host.accel_slab[rx_off..rx_end], ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
    if host_slot_still_valid(host, slot, gen) &&
       slot >= 0 && slot < host.links.len &&
       !host.links[slot].rx_paused {
        let _ = post_rio_slot_recv(host, slot);
    }
}

// Defense(rio-cq-teardown): Releases all active RIO link slots before calling
// native_rio_close_cq(host.rio_cq) and zeroing rio_cq so corrupt-CQ recovery leaves
// no live link referencing a closed completion queue.
inline fn close_corrupt_rio_links<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    count:  i32&,
) {
    for i in host.links.len {
        guard host.is_open && i < host.links.len else { break; }
        guard host.links[i].is_rio else { continue; }
        // Defense(corrupt-rio-quarantine-leak): Clear inflight RIO flags before
        // release/finalize because host.rio_cq is corrupt and closed right after
        // this loop, so no future completion can drain quarantined Closing slots.
        if host.links[i].state == LinkSlotState.Closing && !host.links[i].in_use {
            host.links[i].rx_inflight = false;
            host.links[i].tx_inflight = false;
            finalize_closing_host_slot(host, i);
            continue;
        }
        guard host.links[i].in_use else { continue; }
        let link = host_slot_link(host, i);
        let tag = host.links[i].tag;
        host.links[i].rx_inflight = false;
        host.links[i].tx_inflight = false;
        release_host_slot(host, i);
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Closed, link: link, tag: tag, err: core::IoError.Closed, ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
    if host.rio_cq != 0 {
        native_rio_close_cq(host.rio_cq);
        host.rio_cq = 0;
    }
}

inline fn io_error_from_rio_status(status: i32) -> core::IoError {
    if status == 0 { return core::IoError.None; }
    if status == 10035 || status == 258 { return core::IoError.WouldBlock; }
    if status == 10055 || status == 8 { return core::IoError.BufferFull; }
    if status == 10022 || status == 10014 || status == 87 { return core::IoError.InvalidArgument; }
    return core::IoError.Closed;
}

inline fn drain_or_wait_rio_cq(
    host:        net::Host&,
    timeout_ms:  i64,
    rio_results: RioResult[..64]&,
) -> i32 {
    let n = rio_drain_completions(host.rio_cq, rio_results);
    guard n == 0 && timeout_ms != 0 else { return n; }
    let wait_ms: i32 = if timeout_ms < 0 { 5 } else { min(timeout_ms, 5) as i32 };
    guard rio_wait_cq(host.rio_cq, wait_ms) >= 0 else { return -1; }
    return rio_drain_completions(host.rio_cq, rio_results);
}

fn poll_rio_backend<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    timeout_ms: i64,
    count:      i32&,
) {
    guard host.rio_cq != 0 else { return; }
    let n_links = host.links.len;
    for i in n_links {
        guard host.is_open && i < host.links.len else { break; }
        if host.links[i].in_use && host.links[i].is_rio && host.links[i].state == LinkSlotState.Listening {
            accept_ready_listener(host, driver, arg_a, arg_b, i, host.links[i].gen, count);
        }
    }
    guard host.is_open && host.rio_cq != 0 else { return; }
    var rio_results: RioResult[..64] = [];
    let n = drain_or_wait_rio_cq(host, timeout_ms, rio_results);
    if n < 0 {
        close_corrupt_rio_links(host, driver, arg_a, arg_b, count);
        return;
    }
    for k in rio_results.len {
        guard host.is_open && k >= 0 && k < rio_results.len else { break; }
        dispatch_single_rio_result(host, driver, arg_a, arg_b, rio_results[k], count);
    }
}

// Defense(closing-cqe-fd-leak): Drains late CQEs for Closing slots across RECV,
// SEND, ACCEPT, CONNECT, and POLL_W, sets tx_notif_pending on F_MORE, closes any
// stray accepted fd (cqe.res > 0 on ACCEPT), and calls finalize_closing_host_slot
// so the slot is recycled only once all 7 inflight flags clear.
inline fn handle_closing_uring_cqe(host: net::Host&, op: u64, slot: i64, cqe: const UringCqe&) {
    guard slot >= 0 && slot < host.links.len else { return; }
    if op == HOST_URING_OP_RECV {
        if (cqe.flags & URING_CQE_F_MORE) == 0 {
            host.links[slot].rx_armed = false;
            host.links[slot].rx_canceling = false;
        }
    } else if op == HOST_URING_OP_SEND {
        if (cqe.flags & URING_CQE_F_NOTIF) != 0 {
            host.links[slot].tx_notif_pending = false;
        } else {
            host.links[slot].tx_inflight = false;
            host.links[slot].tx_sent_off = 0;
            host.links[slot].tx_pending_len = 0;
            if (cqe.flags & URING_CQE_F_MORE) != 0 {
                host.links[slot].tx_notif_pending = true;
            }
        }
        if !host.links[slot].tx_inflight && !host.links[slot].tx_notif_pending {
            release_host_uring_tx_buf(host, slot);
        }
    } else if op == HOST_URING_OP_ACCEPT {
        if (cqe.flags & URING_CQE_F_MORE) == 0 {
            host.links[slot].accept_armed = false;
        }
        if cqe.res > 0 {
            net::tcp_close(cqe.res);
        }
    } else if op == HOST_URING_OP_CONNECT {
        host.links[slot].connect_armed = false;
    } else if op == HOST_URING_OP_POLL_W {
        host.links[slot].poll_w_armed = false;
        host.links[slot].poll_w_canceling = false;
    }
    finalize_closing_host_slot(host, slot);
}

inline fn close_host_slot_and_emit<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    count:  i32&,
) {
    guard slot >= 0 && slot < host.links.len else { return; }
    let link = host_slot_link(host, slot);
    let tag = host.links[slot].tag;
    host.links[slot].tx_sent_off = 0;
    host.links[slot].tx_pending_len = 0;
    release_host_slot(host, slot);
    let closed_ev = core::LinkEvent {
        kind: core::LinkEventKind.Closed, link: link, tag: tag, err: core::IoError.Closed, ..
    };
    emit_host_event(host, driver, arg_a, arg_b, closed_ev, count);
}

inline fn emit_host_writable_if_wanted<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    count:  i32&,
) {
    guard slot >= 0 && slot < host.links.len && host.links[slot].want_write else { return; }
    host.links[slot].want_write = false;
    host.links[slot].epoll_mask &= ~net::EPOLL_WRITE;
    let ev = core::LinkEvent {
        kind: core::LinkEventKind.Writable,
        link: host_slot_link(host, slot),
        tag:  host.links[slot].tag,
        ..
    };
    emit_host_event(host, driver, arg_a, arg_b, ev, count);
}

// Defense(zerocopy-notif-lifetime): Sets tx_notif_pending on URING_CQE_F_MORE until
// the matching URING_CQE_F_NOTIF arrives. Partial-TX re-arm and Writable signaling
// both wait for !tx_inflight && !tx_notif_pending so slab bytes stay intact while
// pinned by the kernel.
fn dispatch_uring_send_cqe<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    cqe:    const UringCqe&,
    count:  i32&,
) {
    guard slot >= 0 && slot < host.links.len else { return; }
    if (cqe.flags & URING_CQE_F_NOTIF) != 0 {
        host.links[slot].tx_notif_pending = false;
        guard !host.links[slot].tx_inflight else { return; }
        if host.links[slot].tx_pending_len > 0 {
            if rearm_uring_partial_tx(host, slot) < 0 {
                release_host_uring_tx_buf(host, slot);
                close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
            }
            return;
        }
        release_host_uring_tx_buf(host, slot);
        emit_host_writable_if_wanted(host, driver, arg_a, arg_b, slot, count);
        return;
    }
    host.links[slot].tx_inflight = false;
    if (cqe.flags & URING_CQE_F_MORE) != 0 {
        host.links[slot].tx_notif_pending = true;
    }
    if cqe.res <= 0 {
        if !host.links[slot].tx_notif_pending {
            release_host_uring_tx_buf(host, slot);
        }
        close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        return;
    }
    let pending = host.links[slot].tx_pending_len as i64;
    let sent = min(cqe.res as i64, pending);
    let rem = pending - sent;
    if rem > 0 {
        host.links[slot].tx_sent_off = ((host.links[slot].tx_sent_off as i64) + sent) as u16;
        host.links[slot].tx_pending_len = rem as u16;
        if !host.links[slot].tx_notif_pending && rearm_uring_partial_tx(host, slot) < 0 {
            release_host_uring_tx_buf(host, slot);
            close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        }
        return;
    }
    host.links[slot].tx_sent_off = 0;
    host.links[slot].tx_pending_len = 0;
    if !host.links[slot].tx_notif_pending {
        release_host_uring_tx_buf(host, slot);
        emit_host_writable_if_wanted(host, driver, arg_a, arg_b, slot, count);
    }
}

// Defense(pbuf-leak-enobufs): Recycles bid via uring_recycle_pbuf on every exit
// (out-of-range slot, ENOBUFS/ECANCELED, EOF, error, and post-copy). Skipping any
// branch permanently leaks provided buffers until reads fail with ENOBUFS.
//
// Invariant(uring-multishot-rearm): Clears rx_armed/rx_canceling and re-arms via
// sync_slot_interest only when URING_CQE_F_MORE == 0 on valid, unpaused, non-EOF
// slots, preventing duplicate SQEs and silent read stalls.
fn dispatch_uring_recv_cqe<D, CtxA, CtxB>(
    host:    net::Host&,
    driver:  D&,
    arg_a:   CtxA&,
    arg_b:   CtxB&,
    slot:    i64,
    gen:     u16,
    cqe:     const UringCqe&,
    has_buf: bool,
    bid:     u16,
    count:   i32&,
) {
    guard slot >= 0 && slot < host.links.len else {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        return;
    }
    if (cqe.flags & URING_CQE_F_MORE) == 0 {
        host.links[slot].rx_armed = false;
        host.links[slot].rx_canceling = false;
    }
    let link = host_slot_link(host, slot);
    let tag = host.links[slot].tag;
    if cqe.res == URING_ERR_ENOBUFS || cqe.res == URING_ERR_ECANCELED {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        host.links[slot].rx_armed = false;
        host.links[slot].rx_canceling = false;
        host.links[slot].epoll_mask &= ~net::EPOLL_READ;
        if host.links[slot].in_use && host.links[slot].gen == gen &&
            !host.links[slot].rx_paused && !host.links[slot].eof_received {
            sync_slot_interest(host, slot);
        }
        return;
    }
    if cqe.res == 0 {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        host.links[slot].eof_received = true;
        host.links[slot].epoll_mask &= ~net::EPOLL_READ;
        let ev = core::LinkEvent { kind: core::LinkEventKind.Eof, link: link, tag: tag, .. };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
        return;
    }
    if cqe.res < 0 {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        host.last_errno = -cqe.res;
        release_host_slot(host, slot);
        let closed_ev = core::LinkEvent {
            kind: core::LinkEventKind.Closed,
            link: link,
            tag:  tag,
            err:  io_error_from_uring_res(cqe.res),
            ..
        };
        emit_host_event(host, driver, arg_a, arg_b, closed_ev, count);
        return;
    }
    var copied: i32 = 0;
    if has_buf {
        copied = uring_read_pbuf(host.uring_pbuf, bid, cqe.res, host.rx_scratch[..]);
        uring_recycle_pbuf(host.uring_pbuf, bid);
    }
    if copied > 0 {
        let clen = min(copied as i64, host.rx_scratch.len);
        let ev = core::LinkEvent {
            kind: core::LinkEventKind.Data, link: link, tag: tag, data: host.rx_scratch[..clen], ..
        };
        emit_host_event(host, driver, arg_a, arg_b, ev, count);
    }
    if (cqe.flags & URING_CQE_F_MORE) == 0 &&
        host_slot_still_valid(host, slot, gen) &&
        slot >= 0 && slot < host.links.len &&
        !host.links[slot].rx_paused &&
        !host.links[slot].eof_received {
        host.links[slot].epoll_mask &= ~net::EPOLL_READ;
        sync_slot_interest(host, slot);
    }
}

// Invariant(uring-accept-rearm): Treats Linux -4 (EINTR), -11 (EAGAIN), -71
// (EPROTO), and -103 (ECONNABORTED) as transient so dispatch_uring_accept_cqe
// re-arms multishot accept when F_MORE == 0 instead of dropping the listener.
inline fn is_transient_uring_accept_err(res: i32) -> bool {
    return res == -4 || res == -11 || res == -71 || res == -103;
}

fn dispatch_uring_accept_cqe<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    gen:    u16,
    cqe:    const UringCqe&,
    count:  i32&,
) {
    guard slot >= 0 && slot < host.links.len else { return; }
    if (cqe.flags & URING_CQE_F_MORE) == 0 {
        host.links[slot].accept_armed = false;
    }
    if cqe.res > 0 {
        handle_accepted_fd(host, driver, arg_a, arg_b, slot, gen, cqe.res as i64, false, count);
    }
    let should_rearm = cqe.res > 0 || is_transient_uring_accept_err(cqe.res);
    if (cqe.flags & URING_CQE_F_MORE) == 0 && should_rearm &&
        host_slot_still_valid(host, slot, gen) &&
        slot >= 0 && slot < host.links.len &&
        host.links[slot].state == LinkSlotState.Listening {
        host.links[slot].epoll_mask = 0;
        sync_slot_interest(host, slot);
    }
}

fn dispatch_uring_poll_w_cqe<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    slot:   i64,
    cqe:    const UringCqe&,
    count:  i32&,
) {
    guard slot >= 0 && slot < host.links.len else { return; }
    host.links[slot].poll_w_armed = false;
    host.links[slot].poll_w_canceling = false;
    if cqe.res == URING_ERR_ECANCELED {
        if host.links[slot].want_write || host.links[slot].tx_pending_len > 0 {
            sync_slot_interest(host, slot);
        }
        return;
    }
    if cqe.res < 0 {
        close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        return;
    }
    let revents = cqe.res as u32;
    let has_out = (revents & 4) != 0;
    let has_fatal = (revents & (8 | 32)) != 0 || ((revents & 16) != 0 && !has_out);
    if has_fatal {
        close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        return;
    }
    guard has_out else { return; }
    if host.links[slot].tx_pending_len > 0 && !host.links[slot].tx_inflight &&
        !host.links[slot].tx_notif_pending {
        if rearm_uring_partial_tx(host, slot) < 0 {
            close_host_slot_and_emit(host, driver, arg_a, arg_b, slot, count);
        }
        return;
    }
    emit_host_writable_if_wanted(host, driver, arg_a, arg_b, slot, count);
}

// Defense(aba-uring-tag): Matches CQEs via host_match_any_uring_tag (rejecting
// CANCEL_TAG and gen == 0), routes Closing slots to handle_closing_uring_cqe, and
// recycles any attached pbuf bid on unmatched, Closing, or non-RECV completions.
fn dispatch_uring_cqe<D, CtxA, CtxB>(
    host:   net::Host&,
    driver: D&,
    arg_a:  CtxA&,
    arg_b:  CtxB&,
    cqe:    const UringCqe&,
    count:  i32&,
) {
    let has_buf = (cqe.flags & URING_CQE_F_BUFFER) != 0;
    let bid = ((cqe.flags >> 16) & 0xFFFF) as u16;
    let op, slot, is_closing, ok = host_match_any_uring_tag(host, cqe.user_data);
    guard ok && slot >= 0 && slot < host.links.len else {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        return;
    }
    if is_closing {
        if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
        handle_closing_uring_cqe(host, op, slot, cqe);
        return;
    }
    if op == HOST_URING_OP_RECV {
        dispatch_uring_recv_cqe(
            host, driver, arg_a, arg_b, slot, host.links[slot].gen, cqe, has_buf, bid, count,
        );
        return;
    }
    if has_buf { uring_recycle_pbuf(host.uring_pbuf, bid); }
    guard host.is_open && slot >= 0 && slot < host.links.len else { return; }
    if op == HOST_URING_OP_SEND {
        dispatch_uring_send_cqe(host, driver, arg_a, arg_b, slot, cqe, count);
        return;
    }
    let gen = host.links[slot].gen;
    if op == HOST_URING_OP_ACCEPT {
        dispatch_uring_accept_cqe(host, driver, arg_a, arg_b, slot, gen, cqe, count);
        return;
    }
    if op == HOST_URING_OP_CONNECT {
        host.links[slot].connect_armed = false;
        let ev_flags: u32 = if cqe.res < 0 { core::POLL_ERROR } else { core::POLL_WRITE };
        finish_connecting_slot(host, driver, arg_a, arg_b, slot, gen, ev_flags, count);
        return;
    }
    if op == HOST_URING_OP_POLL_W {
        dispatch_uring_poll_w_cqe(host, driver, arg_a, arg_b, slot, cqe, count);
    }
}

fn poll_uring_backend<D, CtxA, CtxB>(
    host:       net::Host&,
    driver:     D&,
    arg_a:      CtxA&,
    arg_b:      CtxB&,
    timeout_ms: i64,
    count:      i32&,
) {
    guard host.uring_fd >= 0 else { return; }
    var cqes: UringCqe[256] = [UringCqe { .. }; 256];
    let min_c: u32 = if timeout_ms == 0 { 0 } else { 1 };
    let t_ns = timeout_ms_to_ns(timeout_ms);
    let n = uring_submit_and_wait_cqes(host.uring_fd, host.uring_sqes[..], cqes[..], min_c, t_ns);
    host.uring_sqes.clear();
    guard n > 0 else { return; }
    host.uring_in_poll = true;
    defer {
        host.uring_in_poll = false;
        if host.wake_queue.len > 0 || timeout_ms == 0 {
            let _ = flush_uring_sqes(host);
        }
    };
    let limit = min(n as i64, 256);
    for k in limit {
        guard host.is_open else { break; }
        dispatch_uring_cqe(host, driver, arg_a, arg_b, cqes[k], count);
    }
}
