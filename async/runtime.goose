// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Stackless coroutine runtime scheduler built over `wing_net::Host` and `slot_pool` linear handles.
namespace wing_async;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import slot_pool;
import wing from "..";
import .protocol;
import .http1;

namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;

const OWNER_CORO_ASYNC:     u16 = core::IO_OWNER_USER_START + 32;
const MAX_CORO_TASKS:       i64 = 1048576;
const MAX_CORO_READY_STEPS: i64 = 1024;
const MAX_CORO_SEND_SPIN:   i64 = 16;

var g_h1_server_frames: slot_pool<serve_http1>           = slot_pool<serve_http1> { .. };
var g_h1_client_frames: slot_pool<client_http1_requests> = slot_pool<client_http1_requests> { .. };
var g_timer_frames:     slot_pool<wait_timer_or_cancel>  = slot_pool<wait_timer_or_cancel> { .. };

// Active suspension reason for one `CoroTask` slot.
enum TaskWaitKind {
    Idle,
    Connect,
    Recv,
    Flush,
    Timer,
    YieldNow,
}

// Queued wakeup entry stamped with task generation to ignore stale entries after slot reuse.
struct ReadyTaskEntry {
    task_idx: TaskId,
    gen:      u32 = 0,
}

// Tracked coroutine task owning linear handles to its frame and optional `AsyncConn`.
struct CoroTask {
    in_use:         bool                                                            = false,
    done:           bool                                                            = false,
    cancelled:      bool                                                            = false,
    in_ready_queue: bool                                                            = false,
    gen:            u32                                                             = 1,
    wait_kind:      TaskWaitKind                                                    = TaskWaitKind.Idle,
    link:           core::IoLink                                                    = core::IoLink { .. },
    timer_id:       u64                                                             = 0,
    result_val:     i64                                                             = 0,
    conn:           linear AsyncConn&<u32 in g_async_conns.items>?                  = null,
    srv_frame:      linear serve_http1&<u32 in g_h1_server_frames.items>?           = null,
    cli_frame:      linear client_http1_requests&<u32 in g_h1_client_frames.items>? = null,
    tmr_frame:      linear wait_timer_or_cancel&<u32 in g_timer_frames.items>?      = null,
}

// Single-threaded per-worker coroutine scheduler integrated with `wing_net::Host`.
root struct CoroRuntime {
    listener_link:   core::IoLink         = core::IoLink { .. },
    accept_server:   bool                 = false,
    now_ns:          u64                  = 0,
    next_timer_id:   u64                  = 1,
    completed_count: i64                  = 0,
    cancelled_count: i64                  = 0,
    ready_queue:     ReadyTaskEntry[>..<] = [],
    ready_batch:     ReadyTaskEntry[>..<] = [],
    free_tasks:      TaskId[>..<]         = [],
    link_to_task:    MaybeTaskId[>..]     = [],
    tasks:           CoroTask[>..]        = [],
}

// One scheduler instance per program/worker; ids into its monotonic task and link tables.
var g_coro_runtime = CoroRuntime { .. };
type TaskId = u32 in g_coro_runtime.tasks;
type MaybeTaskId = u32 in? g_coro_runtime.tasks;
type LinkSlotId = u32 in g_coro_runtime.link_to_task;

// Returns total currently leased coroutine frames across all global `wing_async` frame pools.
fn async_frame_pools_leased() -> i64 {
    let srv = g_h1_server_frames.items.len - g_h1_server_frames.free_slots.len;
    let cli = g_h1_client_frames.items.len - g_h1_client_frames.free_slots.len;
    let tmr = g_timer_frames.items.len - g_timer_frames.free_slots.len;
    return goose_core::add_sat_i64(srv, goose_core::add_sat_i64(cli, tmr));
}

fn unbind_task_link(rt: CoroRuntime&, task_idx: TaskId) {
    let t .= rt.tasks[task_idx];
    if core::io_link_is_valid(t.link) {
        let lslot = core::io_link_slot(t.link);
        guard lslot >= 0 && lslot < rt.link_to_task.len else { return; }
        let ls = lslot as LinkSlotId;
        if rt.link_to_task[ls] == task_idx {
            rt.link_to_task[ls] = null;
        }
    }
}

// Releases all linear handles owned by `task_idx`, returning linear and task slots to their pools.
fn release_task_handles(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId) {
    let t .= rt.tasks[task_idx];
    guard t.in_use else { return; }

    let sf = take(t.srv_frame);
    if sf {
        g_h1_server_frames.release(sf);
    }
    let cf = take(t.cli_frame);
    if cf {
        g_h1_client_frames.release(cf);
    }
    let tf = take(t.tmr_frame);
    if tf {
        g_timer_frames.release(tf);
    }
    let c = take(t.conn);
    if c {
        close_async_conn(c);
    }
    if t.timer_id != 0 {
        let _ = core::host_cancel_timer(host, t.timer_id);
        t.timer_id = 0;
    }
    if core::io_link_is_valid(t.link) {
        unbind_task_link(rt, task_idx);
        let _ = core::host_close(host, t.link);
        t.link = core::IoLink { .. };
    }
    t.wait_kind = TaskWaitKind.Idle;
    t.in_ready_queue = false;
    t.done = true;
    t.in_use = false;
    t.gen = if t.gen == 0xFFFFFFFF { 1 } else { t.gen + 1 };
    rt.free_tasks.push(task_idx);
}

fn enqueue_ready_task(rt: CoroRuntime&, task_idx: TaskId) {
    let t .= rt.tasks[task_idx];
    guard t.in_use && !t.done && !t.in_ready_queue else { return; }
    t.in_ready_queue = true;
    rt.ready_queue.push(ReadyTaskEntry { task_idx: task_idx, gen: t.gen });
}

fn bind_link_to_task(rt: CoroRuntime&, link: core::IoLink, task_idx: TaskId) {
    guard core::io_link_is_valid(link) else { return; }
    let lslot = core::io_link_slot(link);
    guard lslot >= 0 else { return; }
    for _ in rt.link_to_task.len..(lslot + 1) {
        rt.link_to_task.push(null);
    }
    guard lslot < rt.link_to_task.len else { return; }
    let ls = lslot as LinkSlotId;
    rt.link_to_task[ls] = task_idx;
}

fn find_task_by_link(rt: const CoroRuntime&, link: core::IoLink) -> MaybeTaskId {
    guard core::io_link_is_valid(link) else { return null; }
    let lslot = core::io_link_slot(link);
    guard lslot >= 0 && lslot < rt.link_to_task.len else { return null; }
    let ls = lslot as LinkSlotId;
    let ti = rt.link_to_task[ls];
    guard ti else { return null; }
    let t .= rt.tasks[ti];
    guard t.in_use && t.link.raw == link.raw else { return null; }
    return ti;
}

// Flushes buffered bytes in `c.tx` to `host`; queues `task_idx` for wakeup once drained.
// Returns `true` if `task_idx` encountered a hard transport failure and must terminate.
fn try_flush_task_tx(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId) -> bool {
    let t .= rt.tasks[task_idx];
    guard t.in_use && t.wait_kind == TaskWaitKind.Flush else { return false; }
    let c_opt .= t.conn;
    guard c_opt && !c_opt.closed else { return true; }

    let tx_b = take(c_opt.tx);
    guard tx_b else {
        enqueue_ready_task(rt, task_idx);
        return false;
    }

    var failed = false;
    for _ in MAX_CORO_SEND_SPIN {
        if c_opt.tx_sent >= tx_b.data.len {
            break;
        }
        let off = c_opt.tx_sent;
        guard off >= 0 && off < tx_b.data.len else {
            failed = true;
            break;
        }
        let sent, err = core::host_send(host, c_opt.link, tx_b.data[off..]);
        if sent > 0 {
            c_opt.tx_sent = goose_core::add_sat_i64(c_opt.tx_sent, sent);
        }
        if err == core::IoError.None {
            if sent == 0 {
                break;
            }
            continue;
        }
        if err == core::IoError.WouldBlock || err == core::IoError.ShortWrite {
            break;
        }
        failed = true;
        break;
    }

    let drained = !failed && c_opt.tx_sent >= tx_b.data.len;
    if drained {
        tx_b.data.clear();
        c_opt.tx_sent = 0;
    }
    let prev_tx = replace(c_opt.tx, tx_b);
    if prev_tx {
        g_async_bufs.release(prev_tx);
    }
    if failed {
        return true;
    }
    if drained {
        enqueue_ready_task(rt, task_idx);
    }
    return false;
}

fn apply_task_wait(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId, w: Wait) {
    let t .= rt.tasks[task_idx];
    match w {
        Connect => {
            t.wait_kind = TaskWaitKind.Connect;
        },
        Recv => {
            t.wait_kind = TaskWaitKind.Recv;
        },
        Flush => {
            t.wait_kind = TaskWaitKind.Flush;
            if try_flush_task_tx(rt, host, task_idx) {
                release_task_handles(rt, host, task_idx);
            }
        },
        Timer tm => {
            let tid = rt.next_timer_id;
            rt.next_timer_id = goose_core::add_sat_u64(rt.next_timer_id, 1);
            if core::host_add_timer(host, tid, tm.delay_ms, OWNER_CORO_ASYNC, task_idx as u64, false, rt.now_ns) {
                t.timer_id = tid;
                t.wait_kind = TaskWaitKind.Timer;
            } else {
                release_task_handles(rt, host, task_idx);
            }
        },
        YieldNow => {
            t.wait_kind = TaskWaitKind.YieldNow;
            enqueue_ready_task(rt, task_idx);
        },
    };
}

// Advances the coroutine task at `task_idx` by one `resume` step with event `ev`.
fn resume_coro_task(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId, ev: Event) {
    let t .= rt.tasks[task_idx];
    guard t.in_use && !t.done else { return; }

    var w = Wait.YieldNow;
    var suspended = false;
    var finished_res: i64 = 0;

    let sf .= t.srv_frame;
    if sf {
        guard ev != Event.Timeout else { return; }
        let yw, susp = resume(sf, ev);
        w = yw;
        suspended = susp;
        finished_res = if !susp { result(sf) } else { 0 };
    } else {
        let cf .= t.cli_frame;
        if cf {
            guard ev != Event.Timeout else { return; }
            let yw, susp = resume(cf, ev);
            w = yw;
            suspended = susp;
            finished_res = if !susp { result(cf) } else { 0 };
        } else {
            let tf .= t.tmr_frame;
            guard tf else {
                release_task_handles(rt, host, task_idx);
                return;
            }
            guard ev == Event.Timeout || ev == Event.Cancel else { return; }
            let yw, susp = resume(tf, ev);
            w = yw;
            suspended = susp;
            finished_res = if !susp { result(tf) } else { 0 };
        }
    }

    if !suspended {
        t.result_val = finished_res;
        rt.completed_count = goose_core::add_sat_i64(rt.completed_count, 1);
        release_task_handles(rt, host, task_idx);
        return;
    }
    apply_task_wait(rt, host, task_idx, w);
}

fn drain_ready_batch_step(rt: CoroRuntime&, host: net::Host&) {
    rt.ready_batch.clear();
    let q_len = rt.ready_queue.len;
    for qi in q_len {
        guard qi < rt.ready_queue.len else { break; }
        let item = rt.ready_queue[qi];
        if rt.tasks[item.task_idx].gen == item.gen {
            rt.tasks[item.task_idx].in_ready_queue = false;
        }
        rt.ready_batch.push(item);
    }
    rt.ready_queue.clear();
    let b_len = rt.ready_batch.len;
    for bi in b_len {
        guard bi < rt.ready_batch.len else { break; }
        let item = rt.ready_batch[bi];
        guard rt.tasks[item.task_idx].in_use && !rt.tasks[item.task_idx].done &&
              rt.tasks[item.task_idx].gen == item.gen else {
            continue;
        }
        let wk = rt.tasks[item.task_idx].wait_kind;
        if wk == TaskWaitKind.YieldNow || wk == TaskWaitKind.Flush {
            resume_coro_task(rt, host, item.task_idx, Event.Ready);
        }
    }
    rt.ready_batch.clear();
}

fn drain_ready_queue(rt: CoroRuntime&, host: net::Host&) {
    for _ in MAX_CORO_READY_STEPS {
        guard rt.ready_queue.len > 0 else { break; }
        drain_ready_batch_step(rt, host);
    }
}

// Configures `rt` to automatically accept incoming HTTP/1.1 connections from `listener`.
fn runtime_attach_listener(rt: CoroRuntime&, listener: core::IoLink) {
    rt.listener_link = listener;
    rt.accept_server = core::io_link_is_valid(listener);
}

// Reuses a completed task slot from `rt.free_tasks` or allocates one within `MAX_CORO_TASKS`.
fn alloc_task_slot(rt: CoroRuntime&, link: core::IoLink) -> MaybeTaskId {
    while rt.free_tasks.len > 0 {
        let idx = rt.free_tasks.pop();
        guard !rt.tasks[idx].in_use else { continue; }
        let t .= rt.tasks[idx];
        t.in_use = true;
        t.done = false;
        t.cancelled = false;
        t.in_ready_queue = false;
        t.wait_kind = TaskWaitKind.Idle;
        t.link = link;
        t.timer_id = 0;
        t.result_val = 0;
        return idx;
    }
    guard rt.tasks.len < MAX_CORO_TASKS && rt.tasks.len < 0x7FFFFFFF else { return null; }
    let new_idx = rt.tasks.len;
    rt.tasks.push(CoroTask {
        in_use: true,
        link:   link,
        ..
    });
    let task_idx = new_idx as TaskId;
    return task_idx;
}

// Spawns an HTTP/1.1 keep-alive server coroutine over `link` and starts its first step.
fn spawn_h1_server_task(rt: CoroRuntime&, host: net::Host&, link: core::IoLink) -> MaybeTaskId {
    let task_idx = alloc_task_slot(rt, link);
    guard task_idx else {
        let _ = core::host_close(host, link);
        return null;
    }
    let conn_h = open_async_conn(link, true);
    let frame_h = g_h1_server_frames.take(serve_http1 { c: conn_h });
    let t .= rt.tasks[task_idx];
    let prev_conn = replace(t.conn, conn_h);
    if prev_conn {
        close_async_conn(prev_conn);
    }
    let prev_srv = replace(t.srv_frame, frame_h);
    if prev_srv {
        g_h1_server_frames.release(prev_srv);
    }
    bind_link_to_task(rt, link, task_idx);
    resume_coro_task(rt, host, task_idx, Event.Ready);
    return task_idx;
}

// Spawns a keep-alive HTTP/1.1 client coroutine executing `req_count` requests on `link`.
fn spawn_h1_client_task(
    rt:        CoroRuntime&,
    host:      net::Host&,
    link:      core::IoLink,
    connected: bool,
    req_count: i64,
) -> MaybeTaskId {
    let task_idx = alloc_task_slot(rt, link);
    guard task_idx else {
        let _ = core::host_close(host, link);
        return null;
    }
    let conn_h = open_async_conn(link, connected);
    let frame_h = g_h1_client_frames.take(client_http1_requests {
        c:     conn_h,
        count: req_count,
    });
    let t .= rt.tasks[task_idx];
    let prev_conn = replace(t.conn, conn_h);
    if prev_conn {
        close_async_conn(prev_conn);
    }
    let prev_cli = replace(t.cli_frame, frame_h);
    if prev_cli {
        g_h1_client_frames.release(prev_cli);
    }
    bind_link_to_task(rt, link, task_idx);
    resume_coro_task(rt, host, task_idx, Event.Ready);
    return task_idx;
}

// Spawns a standalone timer coroutine that waits `delay_ms` unless cooperatively cancelled.
fn spawn_timer_task(rt: CoroRuntime&, host: net::Host&, delay_ms: u64) -> MaybeTaskId {
    let task_idx = alloc_task_slot(rt, core::IoLink { .. });
    guard task_idx else { return null; }
    let frame_h = g_timer_frames.take(wait_timer_or_cancel { delay_ms: delay_ms });
    let t .= rt.tasks[task_idx];
    let prev_tmr = replace(t.tmr_frame, frame_h);
    if prev_tmr {
        g_timer_frames.release(prev_tmr);
    }
    resume_coro_task(rt, host, task_idx, Event.Timeout);
    return task_idx;
}

// Cooperatively cancels an active task via `Event.Cancel` and releases any remaining linear state.
fn cancel_coro_task(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId) -> bool {
    guard rt.tasks[task_idx].in_use && !rt.tasks[task_idx].done else { return false; }
    rt.tasks[task_idx].cancelled = true;
    rt.cancelled_count = goose_core::add_sat_i64(rt.cancelled_count, 1);
    resume_coro_task(rt, host, task_idx, Event.Cancel);
    if rt.tasks[task_idx].in_use {
        release_task_handles(rt, host, task_idx);
    }
    return true;
}

// Reads a task's completion status and return value (`done, result_val`).
fn task_status(rt: const CoroRuntime&, task_idx: MaybeTaskId) -> bool, i64 {
    if task_idx {
        return rt.tasks[task_idx].done, rt.tasks[task_idx].result_val;
    }
    return false, 0;
}

inline fn dispatch_host_ctx_event<App>(
    rt:   CoroRuntime&,
    host: net::Host&,
    app:  App&,
    _b:   net_internal::UnusedHostArg&,
    ev:   const core::LinkEvent&,
) {
    wing_core::on_link_event(rt, host, ev);
    core::on_link_event(app, host, ev);
}

// Runs one reactor turn alongside an auxiliary `<App>` push driver (DB pool, test probe, etc.).
fn step_coro_runtime_with_app<App>(
    rt:         CoroRuntime&,
    host:       net::Host&,
    app:        App&,
    timeout_ms: i64,
    now_ns:     u64,
) -> i32 {
    rt.now_ns = now_ns;
    drain_ready_queue(rt, host);
    let eff_tmo = if rt.ready_queue.len > 0 { 0 } else { timeout_ms };
    var unused_b = net_internal::UnusedHostArg {};
    let dispatched = net::link_poll_dispatch_ctx(host, rt, app, unused_b, eff_tmo, now_ns);
    drain_ready_queue(rt, host);
    return dispatched;
}

// Runs one reactor turn: drains cooperative wakeups, polls `host`, and dispatches pushed events.
fn step_coro_runtime(rt: CoroRuntime&, host: net::Host&, timeout_ms: i64, now_ns: u64) -> i32 {
    var noop = core::NoOpIoDriver {};
    return step_coro_runtime_with_app(rt, host, noop, timeout_ms, now_ns);
}

// Cancels every remaining active task and releases linear handles; task and link tables stay grow-only.
fn shutdown_coro_runtime(rt: CoroRuntime&, host: net::Host&) {
    let n_tasks = rt.tasks.len;
    for i in n_tasks {
        guard i >= 0 && i < rt.tasks.len else { break; }
        let ti = i as TaskId;
        if rt.tasks[ti].in_use && !rt.tasks[ti].done {
            let _ = cancel_coro_task(rt, host, ti);
        }
    }
    for i in rt.tasks.len {
        guard i >= 0 && i < rt.tasks.len else { break; }
        let ti = i as TaskId;
        if rt.tasks[ti].in_use {
            release_task_handles(rt, host, ti);
        }
    }
    rt.ready_queue.clear();
    rt.ready_batch.clear();
    rt.completed_count = 0;
    rt.cancelled_count = 0;
    rt.next_timer_id = 1;
    rt.listener_link = core::IoLink { .. };
    rt.accept_server = false;
    rt.now_ns = 0;
}

fn handle_coro_data_event(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId, data: const u8[:]) {
    guard rt.tasks[task_idx].in_use else { return; }
    var ok_append = false;
    {
        let c_opt .= rt.tasks[task_idx].conn;
        guard c_opt else {
            release_task_handles(rt, host, task_idx);
            return;
        }
        let rx_b = take(c_opt.rx);
        if rx_b {
            ok_append = rx_b.data.try_append(data);
            let prev_rx = replace(c_opt.rx, rx_b);
            if prev_rx {
                g_async_bufs.release(prev_rx);
            }
        }
    }
    if !ok_append {
        release_task_handles(rt, host, task_idx);
        return;
    }
    if rt.tasks[task_idx].wait_kind == TaskWaitKind.Recv {
        resume_coro_task(rt, host, task_idx, Event.Ready);
    }
}

fn handle_coro_end_event(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId, is_closed: bool) {
    guard rt.tasks[task_idx].in_use else { return; }
    {
        let c_opt .= rt.tasks[task_idx].conn;
        if c_opt {
            if is_closed {
                c_opt.closed = true;
                c_opt.link = core::IoLink { .. };
            } else {
                c_opt.eof = true;
            }
        }
    }
    if is_closed {
        // Host releases `lslot` before emitting `Closed`; clear `t.link` now so a later exit
        // never unbinds or closes a slot already reassigned to a new connection.
        unbind_task_link(rt, task_idx);
        rt.tasks[task_idx].link = core::IoLink { .. };
    }
    let wk = rt.tasks[task_idx].wait_kind;
    if wk == TaskWaitKind.Connect || wk == TaskWaitKind.Recv {
        resume_coro_task(rt, host, task_idx, if is_closed { Event.Closed } else { Event.Eof });
    } else if wk == TaskWaitKind.Flush && is_closed {
        resume_coro_task(rt, host, task_idx, Event.Closed);
    }
}

fn handle_coro_connected_event(rt: CoroRuntime&, host: net::Host&, task_idx: TaskId) {
    guard rt.tasks[task_idx].in_use else { return; }
    {
        let c_opt .= rt.tasks[task_idx].conn;
        if c_opt {
            c_opt.connected = true;
        }
    }
    if rt.tasks[task_idx].wait_kind == TaskWaitKind.Connect {
        resume_coro_task(rt, host, task_idx, Event.Ready);
    }
}

fn dispatch_runtime_link_event(rt: CoroRuntime&, host: net::Host&, ev: const core::LinkEvent&) {
    match ev.kind {
        Timer => {
            if ev.tag < rt.tasks.len as u64 {
                let ti = ev.tag as TaskId;
                if rt.tasks[ti].in_use &&
                   rt.tasks[ti].wait_kind == TaskWaitKind.Timer && rt.tasks[ti].timer_id == ev.timer_id {
                    rt.tasks[ti].timer_id = 0;
                    resume_coro_task(rt, host, ti, Event.Timeout);
                }
            }
        },
        Accepted => {
            if rt.accept_server && ev.listener.raw == rt.listener_link.raw {
                let _ = spawn_h1_server_task(rt, host, ev.link);
            }
        },
        Connected => {
            let task_idx = find_task_by_link(rt, ev.link);
            if task_idx {
                handle_coro_connected_event(rt, host, task_idx);
            }
        },
        Data => {
            let task_idx = find_task_by_link(rt, ev.link);
            if task_idx {
                handle_coro_data_event(rt, host, task_idx, ev.data);
            }
        },
        Writable => {
            let task_idx = find_task_by_link(rt, ev.link);
            if task_idx {
                if try_flush_task_tx(rt, host, task_idx) {
                    release_task_handles(rt, host, task_idx);
                }
            }
        },
        Eof => {
            let task_idx = find_task_by_link(rt, ev.link);
            if task_idx {
                handle_coro_end_event(rt, host, task_idx, false);
            }
        },
        Closed => {
            let task_idx = find_task_by_link(rt, ev.link);
            if task_idx {
                handle_coro_end_event(rt, host, task_idx, true);
            }
        },
        _ => {},
    };
}

// Routes `wing_net::Host` push events into waiting coroutine frames.
fn wing_core::on_link_event(rt: wing_async::CoroRuntime&, host: net::Host&, ev: const core::LinkEvent&) {
    wing_async::dispatch_runtime_link_event(rt, host, ev);
}
