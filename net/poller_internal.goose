// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for ReactorAccelRuntime, Poller, UringPoller, and EventLoop.
// ============================================================================
// Poller & Reactor Accelerator Internals (net/poller_internal.goose)
// ----------------------------------------------------------------------------
//   reactor_try_open_{uring,rio,kqueue} + reactor_submit_rio_tx
//   interest masks, native bind/mod/del, timer/wake/coarse timeout collectors
//
// Usage:
//   let ok = net_internal::reactor_try_open_uring(accel, listener_fd);
//   net_internal::poller_poll_native_drivers(poller, timeout_ms, out_events);
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .driver;
import .tcp;
import .accel;
import .poller;
import .internal;

namespace core = wing_core;
namespace net = wing_net;

// ---- Reactor Accelerator Helpers -------------------------------------------

inline fn reactor_cancel_uring_slot(accel: net::ReactorAccelRuntime&, slot: i64) {
    guard slot >= 0 && slot < net::REACTOR_ACCEL_SLOTS &&
        (accel.slot_accel[slot] || accel.slot_quarantined[slot]) &&
        accel.mode == net::ReactorAccelMode.IoUring && accel.uring_fd >= 0 else { return; }
    let tok = net::reactor_accel_slot_token(accel, slot);
    let rx_tag = if accel.slot_ktls_rx[slot] {
        net::REACTOR_URING_TAG_POLL | tok
    } else {
        net::REACTOR_URING_TAG_RECV | tok
    };
    var cancel_sqes: UringSqe[..2] = [];
    if accel.slot_rx_armed[slot] && !accel.slot_rx_canceling[slot] {
        var rx_cancel = UringSqe { .. };
        uring_prep_cancel(rx_cancel, rx_tag);
        let _ = cancel_sqes.try_push(rx_cancel);
    }
    if accel.slot_tx_inflight[slot] || accel.slot_tx_notif_pending[slot] {
        var tx_cancel = UringSqe { .. };
        uring_prep_cancel(tx_cancel, net::REACTOR_URING_TAG_SEND | tok);
        let _ = cancel_sqes.try_push(tx_cancel);
    }
    if cancel_sqes.len > 0 {
        let _ = uring_submit_sqes(accel.uring_fd, cancel_sqes[..]);
    }
}

fn reactor_try_open_uring(accel: net::ReactorAccelRuntime&, listener_fd: i64) -> bool {
    var rfd = native_uring_create(1024, URING_SETUP_SINGLE_ISSUER | URING_SETUP_DEFER_TASKRUN);
    if rfd < 0 {
        rfd = native_uring_create(1024, 0);
    }
    guard rfd >= 0 else { return false; }
    // Defense(uring-rss): 256 x 4 KiB (1 MiB) covers a full 256-CQE batch while saving 3 MiB/worker vs 1024 entries;
    // ENOBUFS is cleanly re-armed after recv CQEs recycle their pbuf slots immediately.
    let pbuf, ok_pb = uring_alloc_pbuf_ring(rfd, net::REACTOR_URING_PBUF_BGID, 256, 4096);
    if !ok_pb || pbuf == 0 {
        native_uring_close(rfd);
        return false;
    }
    accel.mode = net::ReactorAccelMode.IoUring;
    accel.uring_fd = rfd;
    accel.uring_pbuf = pbuf;
    net::init_uring_tx_pool(accel);
    if listener_fd > 0 {
        net::tcp_set_nonblocking(listener_fd, true);
        let _ = net::tcp_set_nodelay(listener_fd, true);
        net::reactor_arm_uring_accept(accel, listener_fd);
    }
    return true;
}

fn reactor_try_open_rio(accel: net::ReactorAccelRuntime&, listener_fd: i64) -> bool {
    guard native_rio_available() == 1 && accel.epfd >= 0 else { return false; }
    let cq = native_rio_create_cq(1024);
    guard cq != 0 else { return false; }
    net::ensure_reactor_accel_slab(accel);
    let bid = native_rio_register_slice(accel.slab[..]);
    if bid == 0 {
        native_rio_close_cq(cq);
        return false;
    }
    accel.mode = net::ReactorAccelMode.Rio;
    accel.rio_cq = cq;
    accel.rio_tx_cq = 0;
    accel.rio_buf_id = bid;
    net::init_rio_tx_pool(accel);
    if listener_fd > 0 {
        if native_rio_is_listener(listener_fd) == 1 {
            accel.rio_listener_fd = listener_fd;
        } else {
            net::tcp_set_nonblocking(listener_fd, true);
            if net::epoll_add(accel.epfd, listener_fd, net::EPOLL_READ, net::EPOLL_LISTENER_TAG) {
                accel.epfd_registered_count = goose_core::add_sat_i64(accel.epfd_registered_count, 1) as i32;
            }
        }
    }
    return true;
}

fn reactor_try_open_kqueue(accel: net::ReactorAccelRuntime&, listener_fd: i64) -> bool {
    let kq = native_kqueue_create();
    guard kq >= 0 else { return false; }
    accel.mode = net::ReactorAccelMode.Kqueue;
    accel.kq_fd = kq;
    if listener_fd > 0 {
        net::tcp_set_nonblocking(listener_fd, true);
        net::reactor_queue_kq_change(accel, listener_fd, EV_ADD | EV_ENABLE, net::EPOLL_LISTENER_TAG);
    }
    return true;
}

// ---- Poller & EventLoop Helpers --------------------------------------------

const URING_INTERNAL_CANCEL_TAG: u64 = 0xFFFFFFFFFFFFFFFF;
const URING_POLLIN_MASK:         u32 = 1;
const URING_POLLOUT_MASK:        u32 = 4;
const URING_POLLERR_MASK:        u32 = 8;
const URING_POLLHUP_MASK:        u32 = 16;
const URING_POLLNVAL_MASK:       u32 = 32;
const URING_POLLRDHUP_MASK:      u32 = 0x2000;
const URING_ERR_EINVAL:          i32 = -22;
const KQUEUE_EV_ERROR_FLAG:      u16 = 0x4000;
const NS_TO_MS_MULHI_RECIP:      u64 = 0x10C6F7A0B5EE;
const MAX_POLL_TIMEOUT_NS:       u64 = 2147483647000000;

// Defense(edge-unreported-ready): Clears only the reported triggered mask in Edge mode; clearing
// all ready bits drops unpolled write/error readiness.
inline fn apply_trigger_clear_mask(t: core::PollTrigger.Edge, sim: net::SimulatedReadyState&, triggered: u32) {
    sim.ready &= ~triggered;
    sim.bytes = 0;
}

inline fn apply_trigger_clear_mask(t: core::PollTrigger.Level, sim: net::SimulatedReadyState&, triggered: u32) {
    sim.ready &= ~core::POLL_WRITE;
}

fn poll_flags_to_interest(events: u32) -> core::PollInterest {
    let want_read = (events & core::POLL_READ) != 0;
    let want_write = (events & core::POLL_WRITE) != 0;
    if want_read && want_write { return core::PollInterest.ReadWrite; }
    if want_read { return core::PollInterest.Read; }
    if want_write { return core::PollInterest.Write; }
    return core::PollInterest.None;
}

fn interest_to_epoll_flags(interest: core::PollInterest) -> u32 {
    return match interest {
        Read => net::EPOLL_READ,
        Write => net::EPOLL_WRITE,
        ReadWrite => net::EPOLL_READ | net::EPOLL_WRITE,
        None => 0,
    };
}

fn interest_to_uring_poll_mask(interest: core::PollInterest) -> u32 {
    return match interest {
        Read => URING_POLLIN_MASK,
        Write => URING_POLLOUT_MASK,
        ReadWrite => URING_POLLIN_MASK | URING_POLLOUT_MASK,
        None => 0,
    };
}

inline fn is_live_os_socket_fd(fd: i32) -> bool {
    guard fd > 0 else { return false; }
    if detect_target_platform() == TargetPlatform.Windows {
        return native_tcp_get_readable_bytes(fd) >= 0;
    }
    return true;
}

inline fn poller_push_kqueue_change(p: net::Poller&, ev: Kevent) {
    if p.kqueue_changes.len >= p.kqueue_changes.cap {
        var empty_out: Kevent[1] = [Kevent { .. }];
        let _ = kqueue_poll_slice(p.kqueue_fd, p.kqueue_changes[..], empty_out[..0], 0);
        p.kqueue_changes.clear();
    }
    let _ = p.kqueue_changes.try_push(ev);
}

inline fn poller_queue_kqueue_interest(
    p:        net::Poller&,
    fd:       i32,
    tag:      u64,
    interest: core::PollInterest,
    trigger:  core::PollTrigger,
) {
    let edge = trigger == core::PollTrigger.Edge;
    if interest == core::PollInterest.Read || interest == core::PollInterest.ReadWrite {
        var ev_r = Kevent { .. };
        kevent_prep_read(ev_r, fd, tag, edge);
        poller_push_kqueue_change(p, ev_r);
    }
    if interest == core::PollInterest.Write || interest == core::PollInterest.ReadWrite {
        var ev_w = Kevent { .. };
        kevent_prep_write(ev_w, fd, tag, edge);
        poller_push_kqueue_change(p, ev_w);
    }
}

inline fn poller_queue_kqueue_delete(p: net::Poller&, fd: i32, interest: core::PollInterest) {
    if interest == core::PollInterest.Read || interest == core::PollInterest.ReadWrite {
        poller_push_kqueue_change(p, Kevent {
            ident: fd as u64, filter: EVFILT_READ, flags: EV_DELETE, ..
        });
    }
    if interest == core::PollInterest.Write || interest == core::PollInterest.ReadWrite {
        poller_push_kqueue_change(p, Kevent {
            ident: fd as u64, filter: EVFILT_WRITE, flags: EV_DELETE, ..
        });
    }
}

inline fn poller_submit_uring_poll_add(ring_fd: i64, fd: i32, interest: core::PollInterest, tag: u64) {
    let mask = interest_to_uring_poll_mask(interest);
    guard mask != 0 else { return; }
    var sqe = UringSqe { .. };
    uring_prep_poll_add(sqe, fd, mask, tag);
    var batch: UringSqe[1] = [sqe];
    let _ = uring_submit_sqes(ring_fd, batch[..]);
}

inline fn poller_submit_uring_poll_remove(ring_fd: i64, old_tag: u64) {
    var rm_sqe = UringSqe { .. };
    uring_prep_poll_remove(rm_sqe, old_tag, URING_INTERNAL_CANCEL_TAG);
    var rm_batch: UringSqe[1] = [rm_sqe];
    let _ = uring_submit_sqes(ring_fd, rm_batch[..]);
}

inline fn next_poller_reg_gen(gen: u32) -> u32 {
    return if gen == 0 || gen == 0xFFFFFFFF { 1 } else { gen + 1 };
}

inline fn poller_uring_user_data(reg_idx: i64, gen: u32) -> u64 {
    return ((gen as u64) << 32) | ((reg_idx as u64) & 0xFFFFFFFF);
}

inline fn poller_bind_native_registration(
    p:         net::Poller&,
    fd:        i32,
    tag:       u64,
    interest:  core::PollInterest,
    trigger:   core::PollTrigger,
    uring_tag: u64,
) {
    if p.epoll_fd >= 0 && is_live_os_socket_fd(fd) {
        if net::epoll_add(p.epoll_fd, fd, interest_to_epoll_flags(interest), tag) {
            p.epoll_fd_count = goose_core::add_sat_u64(p.epoll_fd_count, 1) as u32;
        }
    }
    if p.kqueue_fd >= 0 {
        poller_queue_kqueue_interest(p, fd, tag, interest, trigger);
    }
    if p.uring_ring_fd >= 0 {
        poller_submit_uring_poll_add(p.uring_ring_fd, fd, interest, uring_tag);
    }
}

inline fn poller_mod_native_registration(
    p:             net::Poller&,
    fd:            i32,
    old_uring_tag: u64,
    old_interest:  core::PollInterest,
    tag:           u64,
    interest:      core::PollInterest,
    trigger:       core::PollTrigger,
    new_uring_tag: u64,
) {
    if p.epoll_fd >= 0 && is_live_os_socket_fd(fd) {
        let flags = interest_to_epoll_flags(interest);
        if !net::epoll_mod(p.epoll_fd, fd, flags, tag) {
            if net::epoll_add(p.epoll_fd, fd, flags, tag) {
                p.epoll_fd_count = goose_core::add_sat_u64(p.epoll_fd_count, 1) as u32;
            }
        }
    }
    if p.kqueue_fd >= 0 {
        poller_queue_kqueue_delete(p, fd, old_interest);
        poller_queue_kqueue_interest(p, fd, tag, interest, trigger);
    }
    if p.uring_ring_fd >= 0 {
        poller_submit_uring_poll_remove(p.uring_ring_fd, old_uring_tag);
        poller_submit_uring_poll_add(p.uring_ring_fd, fd, interest, new_uring_tag);
    }
}

inline fn poller_bind_native_deregister(
    p:             net::Poller&,
    fd:            i32,
    old_uring_tag: u64,
    old_interest:  core::PollInterest,
) {
    if p.epoll_fd >= 0 {
        if net::epoll_del(p.epoll_fd, fd) && p.epoll_fd_count > 0 {
            p.epoll_fd_count = goose_core::sub_sat_u64(p.epoll_fd_count, 1) as u32;
        }
    }
    if p.kqueue_fd >= 0 {
        poller_queue_kqueue_delete(p, fd, old_interest);
    }
    if p.uring_ring_fd >= 0 {
        poller_submit_uring_poll_remove(p.uring_ring_fd, old_uring_tag);
    }
}

inline fn reschedule_or_retire_poller_timer(p: net::Poller&, idx: i64, now_ns: u64) {
    guard idx >= 0 && idx < p.timers.len else { return; }
    if p.timers[idx].interval_ns > 0 {
        p.timers[idx].deadline_ns = goose_core::add_sat_u64(now_ns, p.timers[idx].interval_ns);
        return;
    }
    p.timers[idx].active = false;
    if p.active_timer_count > 0 {
        p.active_timer_count -= 1;
    }
}

fn check_expired_timers(p: net::Poller&, now_ns: u64, out_events: core::PollReadyEvent[..64]&) -> i32 {
    let start_len = out_events.len;
    for i in p.timers.len {
        guard p.timers[i].active && now_ns >= p.timers[i].deadline_ns else { continue; }
        let ev = core::PollReadyEvent {
            tag:             p.timers[i].tag,
            fd:              -1,
            events:          core::POLL_TIMER,
            bytes_available: 0,
            is_eof:          false,
            is_timer:        true,
        };
        guard out_events.try_push(ev) else { break; }
        reschedule_or_retire_poller_timer(p, i, now_ns);
    }
    return goose_core::sub_sat_i64(out_events.len, start_len) as i32;
}

inline fn is_coarse_timeout_expired(t: u8, old_tick: u64, elapsed_ticks: u64) -> bool {
    guard t != net::COARSE_TIMEOUT_DISABLED && t != net::COARSE_TIMEOUT_PENDING else { return false; }
    guard elapsed_ticks < 240 else { return true; }
    let _, dist = goose_core::div_rem_u64(goose_core::sub_sat_u64(goose_core::add_sat_u64(t, 240), old_tick), 240);
    return dist > 0 && dist <= elapsed_ticks;
}

inline fn dispatch_pending_coarse_timeout(
    reg:        net::SocketRegistration&,
    out_events: core::PollReadyEvent[..64]&,
) -> bool {
    guard reg.in_use && reg.timeout == net::COARSE_TIMEOUT_PENDING else { return false; }
    guard out_events.try_push(core::PollReadyEvent {
        tag:             reg.tag,
        fd:              reg.fd,
        events:          core::POLL_TIMER,
        bytes_available: 0,
        is_eof:          false,
        is_timer:        true,
    }) else { return false; }
    reg.timeout = net::COARSE_TIMEOUT_DISABLED;
    return true;
}

inline fn dispatch_expired_registration(
    reg:           net::SocketRegistration&,
    old_tick:      u64,
    elapsed_ticks: u64,
    out_events:    core::PollReadyEvent[..64]&,
) -> bool {
    guard reg.in_use else { return false; }
    guard is_coarse_timeout_expired(reg.timeout, old_tick, elapsed_ticks) else { return false; }
    guard out_events.try_push(core::PollReadyEvent {
        tag:             reg.tag,
        fd:              reg.fd,
        events:          core::POLL_TIMER,
        bytes_available: 0,
        is_eof:          false,
        is_timer:        true,
    }) else {
        reg.timeout = net::COARSE_TIMEOUT_PENDING;
        return false;
    }
    reg.timeout = net::COARSE_TIMEOUT_DISABLED;
    return true;
}

fn advance_coarse_clock(p: net::Poller&, now_ns: u64) -> u64, u64, bool {
    guard p.last_coarse_tick_ns > 0 else {
        p.last_coarse_tick_ns = now_ns;
        return 0, 0, false;
    }
    let next_tick_ns = goose_core::add_sat_u64(p.last_coarse_tick_ns, net::COARSE_TIMEOUT_GRANULARITY_NS);
    guard now_ns >= next_tick_ns else {
        return 0, 0, false;
    }
    let delta_ns = goose_core::sub_sat_u64(now_ns, p.last_coarse_tick_ns);
    let el, _ = goose_core::div_rem_u64(delta_ns, net::COARSE_TIMEOUT_GRANULARITY_NS);
    p.last_coarse_tick_ns = goose_core::add_sat_u64(
        p.last_coarse_tick_ns,
        goose_core::mul_sat_u64(el, net::COARSE_TIMEOUT_GRANULARITY_NS),
    );
    let old_tick: u64 = p.global_coarse_tick;
    let _, next_tick = goose_core::div_rem_u64(goose_core::add_sat_u64(old_tick, el), 240);
    p.global_coarse_tick = (next_tick & 0xFF) as u8;
    return old_tick, el, true;
}

fn check_wake_events(p: net::Poller&, out_events: core::PollReadyEvent[..64]&) -> i32 {
    guard p.wake_tags.len > 0 else { return 0; }
    let start_len = out_events.len;
    for tag in p.wake_tags {
        let ev = core::PollReadyEvent {
            tag:             tag,
            fd:              -1,
            events:          core::POLL_WAKE,
            bytes_available: 0,
            is_eof:          false,
            is_timer:        false,
        };
        guard out_events.try_push(ev) else { break; }
    }
    let emitted = goose_core::sub_sat_i64(out_events.len, start_len);
    p.total_events_dispatched = goose_core::add_sat_u64(p.total_events_dispatched, emitted as u64);
    p.wake_tags.compact_wire_buffer(emitted);
    return (emitted & 0x7FFFFFFF) as i32;
}

fn has_pending_simulated_ready(p: const net::Poller&) -> bool {
    guard p.active_fd_count > 0 else { return false; }
    for i in p.registrations.len {
        guard p.registrations[i].in_use else { continue; }
        let mask = core::interest_to_poll_flags(p.registrations[i].interest) |
            core::POLL_ERROR | core::POLL_HANGUP;
        if (p.registrations[i].sim.ready & mask) != core::POLL_NONE {
            return true;
        }
    }
    return false;
}

fn find_earliest_timer_deadline_ns(p: const net::Poller&) -> u64, bool {
    guard p.active_timer_count > 0 else { return 0, false; }
    var found = false;
    var earliest_ns = goose_core::U64_MAX;
    for i in p.timers.len {
        guard p.timers[i].active else { continue; }
        found = true;
        earliest_ns = min(earliest_ns, p.timers[i].deadline_ns);
    }
    return earliest_ns, found;
}

fn find_earliest_coarse_deadline_ns(p: const net::Poller&, now_ns: u64) -> u64, bool {
    guard p.active_fd_count > 0 else { return 0, false; }
    var found = false;
    var min_ticks: i64 = 255;
    let cur_tick: u64 = p.global_coarse_tick;
    for i in p.registrations.len {
        guard p.registrations[i].in_use else { continue; }
        let t = p.registrations[i].timeout;
        guard t != net::COARSE_TIMEOUT_DISABLED else { continue; }
        if t == net::COARSE_TIMEOUT_PENDING {
            return now_ns, true;
        }
        let _, dist = goose_core::div_rem_u64(((t as u64) + 240) - cur_tick, 240);
        let eff_dist: i64 = if dist == 0 { 240 } else { dist as i64 };
        min_ticks = min(min_ticks, eff_dist);
        found = true;
    }
    guard found else { return 0, false; }
    let base_ns = if p.last_coarse_tick_ns > 0 { p.last_coarse_tick_ns } else { now_ns };
    let delta_ns = goose_core::mul_sat_u64(min_ticks as u64, net::COARSE_TIMEOUT_GRANULARITY_NS);
    return goose_core::add_sat_u64(base_ns, delta_ns), true;
}

fn clamp_timeout_to_timers(p: const net::Poller&, timeout_ms: i64, now_ns: u64) -> i64 {
    if timeout_ms == 0 || p.wake_tags.len > 0 || has_pending_simulated_ready(p) {
        return 0;
    }
    let earliest_hr, has_hr = find_earliest_timer_deadline_ns(p);
    let earliest_coarse, has_coarse = find_earliest_coarse_deadline_ns(p, now_ns);
    guard has_hr || has_coarse else { return timeout_ms; }
    let earliest_ns = if has_hr && has_coarse {
        min(earliest_hr, earliest_coarse)
    } else if has_hr {
        earliest_hr
    } else {
        earliest_coarse
    };
    if now_ns >= earliest_ns {
        return 0;
    }
    let diff_ns = goose_core::sub_sat_u64(earliest_ns, now_ns);
    let rem_ns = min(goose_core::add_sat_u64(diff_ns, 999999), MAX_POLL_TIMEOUT_NS);
    let rem_ms_u64 = min(goose_core::mulhi_u64(rem_ns, NS_TO_MS_MULHI_RECIP), 2147483647);
    let rem_ms = (rem_ms_u64 as i32) as i64;
    if timeout_ms < 0 {
        return rem_ms;
    }
    return min(timeout_ms, rem_ms);
}

inline fn resolve_epoll_ready_flags(raw_ev: u32, interest: core::PollInterest) -> u32 {
    if raw_ev != core::POLL_NONE {
        return raw_ev;
    }
    let fallback = core::interest_to_poll_flags(interest);
    return if fallback != core::POLL_NONE { fallback } else { core::POLL_READ };
}

fn poller_collect_epoll_events(
    p:          net::Poller&,
    timeout_ms: i64,
    out_events: core::PollReadyEvent[..64]&,
) {
    let avail = min(goose_core::sub_sat_i64(out_events.cap, out_events.len), 64);
    guard avail > 0 && avail <= 64 else { return; }
    var raw_fds:    i64[64] = [0; 64];
    var raw_udata:  u64[64] = [0; 64];
    var raw_events: u32[64] = [0; 64];
    let t_clamped = min(max(timeout_ms, -1), 2147483647);
    let n = epoll_wait_events_direct(
        p.epoll_fd, raw_fds[..avail], raw_udata[..avail], raw_events[..avail], t_clamped as i32,
    );
    guard n > 0 else { return; }

    let limit = min(n as i64, avail);
    guard limit <= 64 else { return; }
    let start_len = out_events.len;
    for k in limit {
        let tag = raw_udata[k];
        let reg_idx = net::find_by_tag(p, tag);
        guard reg_idx >= 0 && reg_idx < p.registrations.len else { continue; }
        let fd_val = p.registrations[reg_idx].fd;
        let ev_flags = resolve_epoll_ready_flags(raw_events[k], p.registrations[reg_idx].interest);
        let avail_raw = if (ev_flags & core::POLL_READ) != 0 {
            native_tcp_get_readable_bytes(fd_val)
        } else {
            0
        };
        let ev = core::PollReadyEvent {
            tag:             tag,
            fd:              fd_val,
            events:          ev_flags,
            bytes_available: max(avail_raw, 0),
            is_eof:          (ev_flags & core::POLL_HANGUP) != 0,
            is_timer:        false,
        };
        guard out_events.try_push(ev) else { break; }
    }
    p.total_events_dispatched = goose_core::add_sat_u64(
        p.total_events_dispatched,
        goose_core::sub_sat_i64(out_events.len, start_len) as u64,
    );
}

fn poller_collect_kqueue_events(
    p:          net::Poller&,
    timeout_ms: i64,
    out_events: core::PollReadyEvent[..64]&,
) {
    let avail = min(goose_core::sub_sat_i64(out_events.cap, out_events.len), 64);
    guard avail > 0 && avail <= 64 else { return; }
    var kev_out: Kevent[64] = [Kevent { .. }; 64];
    let n = kqueue_poll_slice(p.kqueue_fd, p.kqueue_changes[..], kev_out[..avail], timeout_ms_to_ns(timeout_ms));
    p.kqueue_changes.clear();
    guard n > 0 else { return; }

    let limit = min(n as i64, avail);
    guard limit <= 64 else { return; }
    let start_len = out_events.len;
    for k in limit {
        let kev = kev_out[k];
        guard (kev.flags & KQUEUE_EV_ERROR_FLAG) == 0 else { continue; }
        let reg_idx = net::find_by_tag(p, kev.udata);
        guard reg_idx >= 0 && reg_idx < p.registrations.len else { continue; }
        let flags, is_eof = map_kevent_to_poll_flags(kev);
        guard flags != core::POLL_NONE else { continue; }
        let ev = core::PollReadyEvent {
            tag:             kev.udata,
            fd:              p.registrations[reg_idx].fd,
            events:          flags,
            bytes_available: kevent_bytes_available(kev),
            is_eof:          is_eof,
            is_timer:        false,
        };
        guard out_events.try_push(ev) else { break; }
    }
    p.total_events_dispatched = goose_core::add_sat_u64(
        p.total_events_dispatched,
        goose_core::sub_sat_i64(out_events.len, start_len) as u64,
    );
}

inline fn map_uring_revents_to_poll_flags(revents: u32) -> u32 {
    var flags: u32 = core::POLL_NONE;
    if (revents & URING_POLLIN_MASK) != 0 { flags |= core::POLL_READ; }
    if (revents & URING_POLLOUT_MASK) != 0 { flags |= core::POLL_WRITE; }
    if (revents & URING_POLLERR_MASK) != 0 { flags |= core::POLL_ERROR; }
    if (revents & URING_POLLHUP_MASK) != 0 { flags |= core::POLL_HANGUP; }
    return flags;
}

inline fn poller_process_uring_cqe(
    p:          net::Poller&,
    cqe:        const UringCqe&,
    out_events: core::PollReadyEvent[..64]&,
) -> bool {
    guard cqe.user_data != URING_INTERNAL_CANCEL_TAG &&
          cqe.res >= 0 &&
          (cqe.flags & URING_CQE_F_NOTIF) == 0 else { return true; }
    let reg_idx = (cqe.user_data & 0xFFFFFFFF) as i64;
    let cqe_gen = ((cqe.user_data >> 32) & 0xFFFFFFFF) as u32;
    guard cqe_gen != 0 && reg_idx >= 0 && reg_idx < p.registrations.len &&
          p.registrations[reg_idx].in_use && p.registrations[reg_idx].gen == cqe_gen else {
        return true;
    }
    let revents = cqe.res as u32;
    let is_nval = (revents & URING_POLLNVAL_MASK) != 0;
    let flags = map_uring_revents_to_poll_flags(revents);
    let fd_val = p.registrations[reg_idx].fd;
    let user_tag = p.registrations[reg_idx].tag;
    if p.registrations[reg_idx].trigger == core::PollTrigger.Level && !is_nval && flags != core::POLL_NONE {
        poller_submit_uring_poll_add(
            p.uring_ring_fd, fd_val, p.registrations[reg_idx].interest, cqe.user_data,
        );
    }
    guard !is_nval && flags != core::POLL_NONE else { return true; }
    let ev = core::PollReadyEvent {
        tag:             user_tag,
        fd:              fd_val,
        events:          flags,
        bytes_available: 0,
        is_eof:          (flags & core::POLL_HANGUP) != 0,
        is_timer:        false,
    };
    guard out_events.try_push(ev) else { return false; }
    p.total_events_dispatched += 1;
    return true;
}

fn poller_collect_uring_events(
    p:          net::Poller&,
    timeout_ms: i64,
    out_events: core::PollReadyEvent[..64]&,
) {
    let avail = min(goose_core::sub_sat_i64(out_events.cap, out_events.len), 64);
    guard avail > 0 && avail <= 64 else { return; }
    var cqes: UringCqe[64] = [UringCqe { .. }; 64];
    let min_complete: u32 = if timeout_ms == 0 { 0 } else { 1 };
    let n = uring_wait_cqes(p.uring_ring_fd, cqes[..avail], min_complete, timeout_ms_to_ns(timeout_ms));
    guard n > 0 else { return; }

    let limit = min(n as i64, avail);
    guard limit <= 64 else { return; }
    for k in limit {
        guard poller_process_uring_cqe(p, cqes[k], out_events) else { break; }
    }
}

inline fn poller_emit_pending_rio_errors(p: net::Poller&, out_events: core::PollReadyEvent[..64]&) {
    loop {
        let idx = p.rio_cq_err_cursor;
        guard idx >= 0 && idx < p.registrations.len else { break; }
        if p.registrations[idx].in_use {
            guard out_events.try_push(core::PollReadyEvent {
                tag:             p.registrations[idx].tag,
                fd:              p.registrations[idx].fd,
                events:          core::POLL_ERROR,
                bytes_available: 0,
                is_eof:          true,
                is_timer:        false,
            }) else {
                return;
            }
        }
        p.rio_cq_err_cursor = idx + 1;
    }
    p.rio_cq_error_pending = false;
    p.rio_cq_err_cursor = 0;
}

inline fn poller_drain_rio_cq(p: net::Poller&, out_events: core::PollReadyEvent[..64]&) {
    if p.rio_cq_error_pending {
        poller_emit_pending_rio_errors(p, out_events);
        return;
    }
    guard p.rio_cq_id != 0 else { return; }
    var rio_results: RioResult[..64] = [];
    let n = rio_drain_completions(p.rio_cq_id, rio_results);
    if n > 0 {
        let _ = rio_map_completions_to_events(p, rio_results[..], out_events);
        return;
    }
    guard n < 0 else { return; }
    native_rio_close_cq(p.rio_cq_id);
    p.rio_cq_id = 0;
    p.rio_cq_error_pending = true;
    p.rio_cq_err_cursor = 0;
    poller_emit_pending_rio_errors(p, out_events);
}

inline fn poller_poll_epoll_backend(
    p:           net::Poller&,
    eff_timeout: i64,
    out_events:  core::PollReadyEvent[..64]&,
) {
    guard p.epoll_fd >= 0 else { return; }
    guard !(p.rio_cq_id != 0 && p.epoll_fd_count == 0) else { return; }
    var ep_tmo = eff_timeout;
    if p.rio_cq_id != 0 {
        ep_tmo = if eff_timeout < 0 { 5 } else { min(eff_timeout, 5) };
    }
    poller_collect_epoll_events(p, ep_tmo, out_events);
}

inline fn poller_poll_native_drivers(
    p:          net::Poller&,
    timeout_ms: i64,
    out_events: core::PollReadyEvent[..64]&,
) {
    if p.rio_cq_id != 0 || p.rio_cq_error_pending {
        poller_drain_rio_cq(p, out_events);
    }
    let eff_timeout = if out_events.len > 0 { 0 } else { timeout_ms };
    if p.uring_ring_fd >= 0 {
        poller_collect_uring_events(p, eff_timeout, out_events);
    } else if p.kqueue_fd >= 0 {
        poller_collect_kqueue_events(p, eff_timeout, out_events);
    } else {
        poller_poll_epoll_backend(p, eff_timeout, out_events);
    }
    let can_wait_rio = p.rio_cq_id != 0 && out_events.len == 0 && (p.epoll_fd < 0 || p.epoll_fd_count == 0);
    if can_wait_rio && eff_timeout != 0 {
        let wait_ms = min(max(eff_timeout, -1), 2147483647) as i32;
        if rio_wait_cq(p.rio_cq_id, wait_ms) >= 0 {
            poller_drain_rio_cq(p, out_events);
        }
    }
}

inline fn flush_socket_writes(fd: i32, buf: u8[..4096]&) -> i64 {
    guard buf.len > 0 else { return 0; }
    guard fd >= 0 else { return -1; }
    let sent = net::tcp_send2(fd, buf[..], "");
    if sent == -2 {
        return 0;
    }
    guard sent > 0 else { return -1; }
    let sent_i64 = sent as i64;
    buf.compact_wire_buffer(sent_i64);
    return sent_i64;
}

fn reactor_wait_rio_slot_tx(accel: net::ReactorAccelRuntime&, slot: i64) -> bool {
    guard slot >= 0 && slot < net::REACTOR_RIO_SLOTS && accel.rio_tx_cq != 0 else { return false; }
    var spins: i32 = 0;
    while accel.slot_tx_inflight[slot] && spins < 500 {
        var done_slots: i64[..64] = [];
        if net::reactor_drain_rio_tx_cq_slots(accel, done_slots) < 0 {
            return false;
        }
        if !accel.slot_tx_inflight[slot] {
            break;
        }
        let _ = rio_wait_cq(accel.rio_tx_cq, 2);
        spins += 1;
    }
    return !accel.slot_tx_inflight[slot] && !accel.slot_close_after_tx[slot];
}

fn reactor_submit_rio_tx(accel: net::ReactorAccelRuntime&, slot: i64, wire: const u8[:]) -> bool {
    guard slot >= 0 && slot < net::REACTOR_RIO_SLOTS && accel.slot_rio_rq[slot] != 0 &&
        !accel.slot_quarantined[slot] else {
        return false;
    }
    net::ensure_reactor_accel_slab(accel);
    let tx_off_u32 = (goose_core::shl_sat_u64(slot as u64, 13) as u32) | 4096;
    let tx_off = tx_off_u32 as i64;
    let wire_len = wire.len;
    if accel.rio_tx_cq == 0 {
        guard wire_len > 0 && wire_len <= net::REACTOR_ACCEL_BUF_SIZE &&
            accel.slot_rio_tx_inflight[slot] < net::REACTOR_RIO_MAX_TX_INFLIGHT else {
            return false;
        }
        let bid, pool_off_u32 = net::alloc_rio_tx_buf(accel);
        guard bid >= 0 else { return false; }
        let pool_off = pool_off_u32 as i64;
        let slab_end = pool_off + wire_len;
        guard pool_off >= 0 && pool_off <= slab_end && slab_end <= accel.slab.len else {
            net::release_rio_tx_buf(accel, bid);
            return false;
        }
        accel.slab[pool_off..slab_end].copy_from(wire);
        let req_ctx = net::REACTOR_REQ_TX_TAG | ((bid as u64) << net::REACTOR_REQ_TX_BID_SHIFT);
        let rc = native_rio_post_send(
            accel.slot_rio_rq[slot], accel.rio_buf_id, pool_off_u32, wire_len as u32, req_ctx,
        );
        guard rc == 0 else {
            net::release_rio_tx_buf(accel, bid);
            return false;
        }
        accel.slot_rio_tx_inflight[slot] += 1;
        accel.slot_tx_inflight[slot] = true;
        return true;
    }
    var off: i64 = 0;
    while off < wire_len {
        guard off >= 0 else { return false; }
        if accel.slot_tx_inflight[slot] {
            guard reactor_wait_rio_slot_tx(accel, slot) else { return false; }
        }
        let chunk_len = min(wire_len - off, net::REACTOR_ACCEL_BUF_SIZE);
        let slab_end = tx_off + chunk_len;
        let wire_end = off + chunk_len;
        guard tx_off >= 0 && chunk_len >= 0 &&
            tx_off <= slab_end && slab_end <= accel.slab.len &&
            off >= 0 && off <= wire_end && wire_end <= wire.len else {
            return false;
        }
        accel.slab[tx_off..slab_end].copy_from(wire[off..wire_end]);
        let rc = native_rio_post_send(
            accel.slot_rio_rq[slot], accel.rio_buf_id, tx_off_u32, chunk_len as u32, net::REACTOR_REQ_TX_TAG,
        );
        guard rc == 0 else { return false; }
        accel.slot_tx_inflight[slot] = true;
        off += chunk_len;
    }
    return true;
}

// Maps a slice of Windows RIO `RioResult` items into `PollReadyEvent` entries on `out_events`.
fn rio_map_completions_to_events(
    p:          net::Poller&,
    results:    const RioResult[:],
    out_events: core::PollReadyEvent[..64]&,
) -> u64 {
    let start_len = out_events.len;
    for &res in results {
        let reg_idx = net::find_by_tag(p, res.socket_context);
        let fd_val: i32 = if reg_idx >= 0 && reg_idx < p.registrations.len { p.registrations[reg_idx].fd } else { -1 };
        let ev_flags: u32 = if res.status != 0 {
            core::POLL_ERROR
        } else if res.bytes_transferred == 0 {
            core::POLL_READ | core::POLL_HANGUP
        } else {
            core::POLL_READ
        };
        guard out_events.try_push(core::PollReadyEvent {
            tag:             res.socket_context,
            fd:              fd_val,
            events:          ev_flags,
            bytes_available: res.bytes_transferred,
            is_eof:          res.status == 0 && res.bytes_transferred == 0,
            is_timer:        false,
        }) else { break; }
    }
    let added = goose_core::sub_sat_i64(out_events.len, start_len) as u64;
    p.total_events_dispatched = goose_core::add_sat_u64(p.total_events_dispatched, added);
    return added;
}

fn map_kevent_to_poll_flags(kev: const Kevent&) -> u32, bool {
    var flags: u32 = core::POLL_NONE;
    if kev.filter == EVFILT_READ {
        flags |= core::POLL_READ;
    } else if kev.filter == EVFILT_WRITE {
        flags |= core::POLL_WRITE;
    }
    let is_eof = (kev.flags & EV_EOF) != 0;
    if is_eof {
        flags |= core::POLL_HANGUP;
    }
    if is_eof && kev.fflags != 0 {
        flags |= core::POLL_ERROR;
    }
    return flags, is_eof;
}

fn uring_events_to_poll_mask(events: u32) -> u32 {
    var mask: u32 = 0;
    if (events & net::EPOLL_READ) != 0 { mask |= URING_POLLIN_MASK; }
    if (events & net::EPOLL_WRITE) != 0 { mask |= URING_POLLOUT_MASK; }
    return mask;
}

inline fn uring_watch_poll_mask(events: u32) -> u32 {
    let base = uring_events_to_poll_mask(events);
    if base == 0 {
        return URING_POLLERR_MASK | URING_POLLHUP_MASK | URING_POLLRDHUP_MASK;
    }
    return base | URING_POLLERR_MASK | URING_POLLHUP_MASK;
}

inline fn uring_submit_fd_poll(up: net::UringPoller&, fd: i32, events: u32, gen: u32) {
    let mask = uring_watch_poll_mask(events);
    let tag = goose_core::shl_sat_u64(gen, net::URING_POLL_GEN_SHIFT) | ((fd as u64) & net::URING_POLL_FD_MASK);
    var sqe = UringSqe { .. };
    uring_prep_poll_add(sqe, fd, mask, tag);
    if up.multishot_poll {
        sqe.len = URING_POLL_ADD_MULTI;
    }
    if up.pending_sqes.len >= up.pending_sqes.cap {
        let _ = native_uring_stage_sqes(up.ring_fd, up.pending_sqes[..]);
        up.pending_sqes.clear();
    }
    let _ = up.pending_sqes.try_push(sqe);
}

fn uring_poll_mask_to_events(revents: u32) -> u32 {
    var mask: u32 = 0;
    if (revents & URING_POLLIN_MASK) != 0 { mask |= 1; }
    if (revents & URING_POLLOUT_MASK) != 0 { mask |= 2; }
    if (revents & URING_POLLERR_MASK) != 0 { mask |= 4; }
    if (revents & URING_POLLHUP_MASK) != 0 { mask |= 8; }
    return mask;
}

inline fn uring_watch_revents_to_events(revents: u32) -> u32 {
    let base = uring_poll_mask_to_events(revents);
    return if (revents & URING_POLLRDHUP_MASK) != 0 { base | 8 } else { base };
}

inline fn uring_handle_poll_cqe_err(up: net::UringPoller&, w: const net::UringWatchSlot&, res: i32) {
    if res == URING_ERR_EINVAL && up.multishot_poll {
        up.multishot_poll = false;
        uring_submit_fd_poll(up, w.fd, w.events, w.gen);
    }
}

inline fn uring_consume_poll_cqe(
    up:         net::UringPoller&,
    cqe:        const UringCqe&,
    ready:      i64&,
    out_fds:    i64[:],
    out_udata:  u64[:],
    out_events: u32[:],
) {
    guard cqe.user_data != URING_INTERNAL_CANCEL_TAG &&
        (cqe.flags & URING_CQE_F_NOTIF) == 0 else { return; }
    let fd = (cqe.user_data & net::URING_POLL_FD_MASK) as i64;
    let gen = ((cqe.user_data >> net::URING_POLL_GEN_SHIFT) & net::URING_POLL_GEN_MASK) as u32;
    guard fd >= 0 && fd < up.watches.len && up.watches[fd].active && gen != 0 &&
        up.watches[fd].gen == gen else { return; }
    let w = up.watches[fd];
    if cqe.res < 0 {
        uring_handle_poll_cqe_err(up, w, cqe.res);
        return;
    }
    guard ready >= 0 && ready < out_udata.len && ready < out_events.len else { return; }
    let revents = cqe.res as u32;
    if (revents & URING_POLLNVAL_MASK) != 0 {
        up.watches[fd].active = false;
        return;
    }
    let mask = uring_watch_revents_to_events(revents);
    guard mask != 0 else { return; }
    if (cqe.flags & URING_CQE_F_MORE) == 0 {
        uring_submit_fd_poll(up, w.fd, w.events, w.gen);
    }
    if ready < out_fds.len { out_fds[ready] = w.fd; }
    out_udata[ready] = w.udata;
    out_events[ready] = mask;
    ready += 1;
}
