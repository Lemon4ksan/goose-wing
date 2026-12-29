// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Buffered connection event loop and deferred task queue over Poller.
// ============================================================================
// Buffered Event Loop over Poller (net/event_loop.goose)
// ----------------------------------------------------------------------------
//   EventLoop = Poller + ConnectionBuffer[..64] + DeferredTask queue
//     -> bind_connection / queue_write / run_loop_once / drain_deferred_tasks
//
// Usage:
//   var ev = net::new_event_loop(net_internal::auto_transport_driver_config());
//   defer net::close_event_loop(ev);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .driver;
import .poller;
import .tcp;
import .internal;
import .poller_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

const EVENT_LOOP_MAX_BUFFERS: i64 = 64;
const CONNECTION_BUFFER_CAP:  i64 = 4096;

// Lifecycle state of the buffered EventLoop (net/event_loop.goose).
// Unlike LoopRunState in goose_io.goose (which also distinguishes Paused),
// LoopState tracks only initial creation, active polling, and terminal stop.
// Default value on EventLoop.state is Created.
enum LoopState {
    // Initial state returned by new_event_loop before run_loop_once or
    // poll_events has been called. Registration and task deferral are allowed.
    Created,
    // Set on the first call to run_loop_once or poll_events and kept while
    // the loop remains active.
    Running,
    // Terminal state set by close_event_loop. Registration, timer, poll, and
    // deferred-task calls become no-ops returning false or 0.
    Stopped,
}

struct ConnectionBuffer {
    fd:           i32        = -1,
    tag:          u64        = 0,
    read_buf:     u8[..4096] = [],
    write_buf:    u8[..4096] = [],
    write_offset: i64        = 0,
    closed:       bool       = false,
    in_use:       bool       = false,
}

// Deferred cross-thread or asynchronous task (uWebSockets / uSockets loop->defer pattern)
struct DeferredTask {
    tag:       u64  = 0,
    user_data: u64  = 0,
    task_id:   u32  = 0,
    in_use:    bool = false,
}

struct EventLoop {
    poller:                  Poller                              = Poller { .. },
    driver_cfg:              net_internal::TransportDriverConfig = net_internal::TransportDriverConfig { .. },
    buffers:                 ConnectionBuffer[..64]              = [ConnectionBuffer { .. }; 64],
    deferred_tasks:          DeferredTask[..64]                  = [DeferredTask { .. }; 64],
    deferred_count:          i64                                 = 0,
    state:                   LoopState                           = LoopState.Created,
    iteration_count:         u64                                 = 0,
    events_dispatched_total: u64                                 = 0,
}

fn new_event_loop(driver_cfg: const net_internal::TransportDriverConfig&) -> EventLoop {
    var p = new_poller(driver_cfg);
    return EventLoop {
        poller:     p,
        driver_cfg: driver_cfg,
        state:      LoopState.Created,
        ..
    };
}

fn close_event_loop(ev_loop: EventLoop&) {
    close_poller(ev_loop.poller);
    for &buf in ev_loop.buffers {
        buf.in_use = false;
        buf.read_buf.clear();
        buf.write_buf.clear();
    }
    ev_loop.deferred_count = 0;
    for &dt in ev_loop.deferred_tasks {
        dt.in_use = false;
    }
    ev_loop.state = LoopState.Stopped;
}

fn find_connection_buffer(ev_loop: const EventLoop&, tag: u64) -> i64 {
    for i in ev_loop.buffers.len {
        if ev_loop.buffers[i].in_use && ev_loop.buffers[i].tag == tag {
            return i;
        }
    }
    return -1;
}

// Binds a socket to the event loop, allocating zero-heap connection buffers
fn bind_connection(
    ev_loop:  EventLoop&,
    fd:       i32,
    tag:      u64,
    interest: core::PollInterest,
    trigger:  core::PollTrigger = core::PollTrigger.Level,
) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    guard find_connection_buffer(ev_loop, tag) < 0 else { return false; }
    guard register_socket(ev_loop.poller, fd, tag, interest, trigger) else { return false; }
    var committed = false;
    defer if !committed { deregister_socket(ev_loop.poller, fd); };

    for &buf in ev_loop.buffers {
        if !buf.in_use {
            buf.fd = fd;
            buf.tag = tag;
            buf.read_buf.clear();
            buf.write_buf.clear();
            buf.write_offset = 0;
            buf.closed = false;
            buf.in_use = true;
            committed = true;
            return true;
        }
    }

    return false;
}

fn unbind_connection(ev_loop: EventLoop&, tag: u64) -> bool {
    let b_idx = find_connection_buffer(ev_loop, tag);
    if b_idx >= 0 && b_idx < ev_loop.buffers.len {
        let fd = ev_loop.buffers[b_idx].fd;
        deregister_socket(ev_loop.poller, fd);
        guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return false; }
        let buf .= ev_loop.buffers[b_idx];
        buf.in_use = false;
        buf.read_buf.clear();
        buf.write_buf.clear();
        return true;
    }
    return false;
}

// Sets or clears a coarse timeout for an active connection in the event loop.
fn set_connection_timeout(ev_loop: EventLoop&, tag: u64, seconds: u32) -> bool {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return false; }
    return set_socket_timeout(ev_loop.poller, ev_loop.buffers[b_idx].fd, seconds);
}

// Queues data to be sent on socket when writable
fn queue_write(ev_loop: EventLoop&, tag: u64, data: const u8[:]) -> bool {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return false; }
    guard ev_loop.buffers[b_idx].write_buf.try_append(data) else {
        return false;
    }
    simulate_write_ready(ev_loop.poller, ev_loop.buffers[b_idx].fd);
    return true;
}

// Feeds incoming data into the connection read buffer (e.g. from NIC, socket, or mock)
fn feed_read(ev_loop: EventLoop&, tag: u64, data: const u8[:]) -> bool {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return false; }
    guard ev_loop.buffers[b_idx].read_buf.try_append(data) else {
        return false;
    }
    simulate_read_ready(ev_loop.poller, ev_loop.buffers[b_idx].fd, ev_loop.buffers[b_idx].read_buf.len);
    return true;
}

// Reads available data from the connection buffer
fn consume_read<B>(ev_loop: EventLoop&, tag: u64, out: B&) -> i64 {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return 0; }
    let buf .= ev_loop.buffers[b_idx];
    let avail = buf.read_buf.len;
    let space = max(0, goose_core::sub_sat_i64(out.cap, out.len));
    let to_copy = min(avail, space);
    if to_copy > 0 && to_copy <= buf.read_buf.len {
        out.append(buf.read_buf[..to_copy]);
        buf.read_buf.compact_wire_buffer(to_copy);
    }

    let remaining = buf.read_buf.len;
    let fd = buf.fd;
    let r_idx = find_registration(ev_loop.poller, fd);
    if r_idx >= 0 && r_idx < ev_loop.poller.registrations.len {
        if remaining == 0 {
            ev_loop.poller.registrations[r_idx].sim.ready &= ~core::POLL_READ;
            ev_loop.poller.registrations[r_idx].sim.bytes = 0;
        } else {
            ev_loop.poller.registrations[r_idx].sim.bytes = remaining;
        }
    }

    return to_copy;
}

// Flushes outgoing queued write buffer
fn flush_writes(ev_loop: EventLoop&, tag: u64) -> i64 {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len else { return 0; }
    ev_loop.buffers[b_idx].write_offset = 0;
    return net_internal::flush_socket_writes(ev_loop.buffers[b_idx].fd, ev_loop.buffers[b_idx].write_buf);
}

inline fn flush_ready_write_connection(ev_loop: EventLoop&, tag: u64) {
    let b_idx = find_connection_buffer(ev_loop, tag);
    guard b_idx >= 0 && b_idx < ev_loop.buffers.len &&
          ev_loop.buffers[b_idx].write_buf.len > 0 &&
          net_internal::is_live_os_socket_fd(ev_loop.buffers[b_idx].fd) else {
        return;
    }
    let flushed = net_internal::flush_socket_writes(
        ev_loop.buffers[b_idx].fd, ev_loop.buffers[b_idx].write_buf,
    );
    if flushed < 0 && b_idx >= 0 && b_idx < ev_loop.buffers.len {
        ev_loop.buffers[b_idx].closed = true;
    }
}

// Runs a single poll iteration, flushes ready writes on live OS sockets, and
// invokes HandlerFn for each ready event (stopping early if the handler closes
// the loop). Sets state to Running. Unlike poll_events, this owns write
// flushing and callback dispatch; poll_events only fills out_events.
fn run_loop_once<HandlerFn: fn(u64, const core::PollReadyEvent&, EventLoop&)>(
    ev_loop:    EventLoop&,
    timeout_ms: i64,
    now_ns:     u64,
) -> i32 {
    guard ev_loop.state != LoopState.Stopped else { return 0; }
    ev_loop.state = LoopState.Running;
    ev_loop.iteration_count = goose_core::add_sat_u64(ev_loop.iteration_count, 1);

    var events: core::PollReadyEvent[..64] = [];
    let count = poll_events(ev_loop.poller, timeout_ms, now_ns, events);

    for i in events.len {
        guard ev_loop.state != LoopState.Stopped && i >= 0 && i < events.len else { break; }
        let ev = events[i];
        if (ev.events & core::POLL_WRITE) != 0 {
            flush_ready_write_connection(ev_loop, ev.tag);
        }
        HandlerFn(ev.tag, ev, ev_loop);
        ev_loop.events_dispatched_total += 1;
    }

    return count;
}

// Queues a wake tag for delivery as `core::POLL_WAKE` on the next poll pass.
fn wake_tag(ev_loop: EventLoop&, tag: u64) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return wake_tag(ev_loop.poller, tag);
}

// Opts the loop's underlying poller into live OS socket multiplexing (epoll / WSAPoll).
fn enable_os_multiplexing(ev_loop: EventLoop&) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return enable_os_multiplexing(ev_loop.poller);
}

fn register_socket(
    ev_loop:  EventLoop&,
    fd:       i32,
    tag:      u64,
    interest: core::PollInterest,
    trigger:  core::PollTrigger = core::PollTrigger.Level,
) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return register_socket(ev_loop.poller, fd, tag, interest, trigger);
}

fn modify_socket(
    ev_loop:  EventLoop&,
    fd:       i32,
    tag:      u64,
    interest: core::PollInterest,
    trigger:  core::PollTrigger = core::PollTrigger.Level,
) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return modify_socket(ev_loop.poller, fd, tag, interest, trigger);
}

fn deregister_socket(ev_loop: EventLoop&, fd: i32) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return deregister_socket(ev_loop.poller, fd);
}

fn add_timer(
    ev_loop:  EventLoop&,
    timer_id: u64,
    delay_ms: u64,
    tag:      u64,
    periodic: bool = false,
    now_ns:   u64  = 0,
) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return add_timer(ev_loop.poller, timer_id, delay_ms, tag, periodic, now_ns);
}

fn cancel_timer(ev_loop: EventLoop&, timer_id: u64) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    return cancel_timer(ev_loop.poller, timer_id);
}

// Fills out_events from the underlying Poller and advances state to Running.
// Does not auto-flush write_buf or invoke callbacks; use run_loop_once for
// integrated write flushing and HandlerFn dispatch.
fn poll_events(
    ev_loop:    EventLoop&,
    timeout_ms: i64,
    now_ns:     u64,
    out_events: core::PollReadyEvent[..64]&,
) -> i32 {
    guard ev_loop.state != LoopState.Stopped else {
        out_events.clear();
        return 0;
    }
    ev_loop.state = LoopState.Running;
    ev_loop.iteration_count = goose_core::add_sat_u64(ev_loop.iteration_count, 1);
    let cnt = poll_events(ev_loop.poller, timeout_ms, now_ns, out_events);
    if cnt > 0 {
        ev_loop.events_dispatched_total = goose_core::add_sat_u64(ev_loop.events_dispatched_total, cnt as u64);
    }
    return cnt;
}

// Defers execution of a task to the event loop thread (uWebSockets / uSockets loop->defer pattern)
fn defer_task(ev_loop: EventLoop&, tag: u64, user_data: u64, task_id: u32 = 0) -> bool {
    guard ev_loop.state != LoopState.Stopped else { return false; }
    let idx = ev_loop.deferred_count;
    guard idx >= 0 && idx < ev_loop.deferred_tasks.len else { return false; }
    ev_loop.deferred_tasks[idx].tag = tag;
    ev_loop.deferred_tasks[idx].user_data = user_data;
    ev_loop.deferred_tasks[idx].task_id = task_id;
    ev_loop.deferred_tasks[idx].in_use = true;
    ev_loop.deferred_count = idx + 1;
    return true;
}

fn has_deferred_tasks(ev_loop: const EventLoop&) -> bool {
    return ev_loop.deferred_count > 0;
}

// Drains all pending deferred tasks in single pass, dispatching to TaskFn callback
fn drain_deferred_tasks<TaskFn: fn(u64, u64, u32, EventLoop&)>(ev_loop: EventLoop&) -> u32 {
    guard ev_loop.state != LoopState.Stopped else { return 0; }
    let count = min(ev_loop.deferred_count, ev_loop.deferred_tasks.len);
    guard count > 0 else { return 0; }

    // Defense(deferred-task-reentrancy): Snapshot pending tasks and reset
    // deferred_count before invoking TaskFn so full-queue callbacks can defer
    // new tasks immediately and reentrant drains cannot drop queued tasks.
    var batch: DeferredTask[64] = [DeferredTask { .. }; 64];
    let snap_count = min(count, 64);
    for i in snap_count {
        guard i < ev_loop.deferred_tasks.len && i < batch.len else { break; }
        batch[i] = ev_loop.deferred_tasks[i];
        ev_loop.deferred_tasks[i].in_use = false;
    }
    ev_loop.deferred_count = 0;

    var ran: u32 = 0;
    for i in snap_count {
        guard ev_loop.state != LoopState.Stopped && i < batch.len else { break; }
        if batch[i].in_use {
            TaskFn(batch[i].tag, batch[i].user_data, batch[i].task_id, ev_loop);
            ran += 1;
        }
    }
    return ran;
}
