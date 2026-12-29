// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hardware Virtual Memory Page-Mirrored Ring Buffer.
// Maps contiguous physical pages twice: [0..cap) and [cap..2*cap) alias identical memory.
// Eliminates buffer wraparound splitting and memmove compaction during streaming network I/O.
namespace wing_core;

import std;
import core.io.types;

// Native C shims (shim/page_ring.c)
extern fn native_page_ring_create(
    min_capacity: u32,
    out_handle:   u64&,
    out_capacity: u32&,
) -> i32 = "wing_page_ring_create";

extern fn native_page_ring_destroy(handle: u64) = "wing_page_ring_destroy";

extern fn native_page_ring_peek(
    handle:      u64,
    head_offset: u64,
    dst:         u8[:],
) -> i64 = "wing_page_ring_peek";

extern fn native_page_ring_write(
    handle:      u64,
    tail_offset: u64,
    src:         const u8[:],
) -> i64 = "wing_page_ring_write";

extern fn native_page_ring_recv(
    handle:      u64,
    tail_offset: u64,
    max_len:     u32,
    sock_fd:     i64,
    timeout_ms:  u32,
) -> i32 = "wing_page_ring_recv";

// Outcome of an absolute-offset read (`page_ring_peek_at`) in 1-writer / N-readers DVR mode.
// Distinct from `IoError`: describes ring-buffer cursor position rather than socket failures.
enum PageRingReadStatus {
    // Requested bytes were copied into `dst` (up to remaining unread bytes available).
    Ok,
    // `abs_offset` equals `total_written`; no newer bytes have been written yet. Callers should
    // retry after the writer appends more data.
    Empty,
    // Writer lapped `abs_offset` by more than `capacity` so bytes were overwritten. Callers
    // should resynchronize to `page_ring_oldest_offset(pr)` or higher.
    Overrun,
    // Ring is closed or uninitialized, `dst.len == 0`, `abs_offset > total_written`, or the
    // native peek shim returned a negative error code.
    Invalid,
}

// Page-mirrored ring buffer state descriptor.
struct PageRingBuffer {
    handle:        u64  = 0,
    capacity:      u32  = 0,
    head:          u64  = 0,
    tail:          u64  = 0,
    count:         u64  = 0,
    total_written: u64  = 0,
    is_open:       bool = false,
}

// Allocates hardware page-mirrored buffer with at least min_cap bytes.
fn page_ring_init(pr: PageRingBuffer&, min_cap: u32 = 65536) -> bool {
    guard min_cap > 0 && min_cap <= 0x7FFF0000 else { return false; }
    var next = PageRingBuffer {};
    let rc = native_page_ring_create(min_cap, next.handle, next.capacity);
    guard rc == 0 else { return false; }
    if pr.is_open && pr.handle != 0 {
        native_page_ring_destroy(pr.handle);
    }
    next.is_open = true;
    pr = next;
    return true;
}

// Releases virtual memory mappings and closes descriptor.
fn page_ring_close(pr: PageRingBuffer&) {
    if pr.is_open && pr.handle != 0 {
        native_page_ring_destroy(pr.handle);
    }
    pr = PageRingBuffer {};
}

// Returns number of available bytes before buffer is full.
inline fn page_ring_available(pr: const PageRingBuffer&) -> i64 {
    guard pr.is_open && pr.count < pr.capacity else { return 0; }
    return (pr.capacity - pr.count) as i64;
}

// Returns the earliest valid monotonic byte offset still retained in the ring.
inline fn page_ring_oldest_offset(pr: const PageRingBuffer&) -> u64 {
    guard pr.is_open && pr.capacity > 0 else { return 0; }
    let cap = pr.capacity as u64;
    if pr.total_written <= cap { return 0; }
    return pr.total_written - cap;
}

// Resets read and write cursors without reallocating virtual memory.
fn page_ring_clear(pr: PageRingBuffer&) {
    pr.head = 0;
    pr.tail = 0;
    pr.count = 0;
    pr.total_written = 0;
}

inline fn ring_advance_cursor(current_pos: u64, delta: u64, ring_cap: u32) -> u64 {
    guard ring_cap > 0 else { return 0; }
    let cap = ring_cap as u64;
    return ((current_pos % cap) + (delta % cap)) % cap;
}

// Appends `data` to the mirrored ring, overwriting the oldest bytes when full
// (1-writer / N-readers DVR streaming mode). Returns bytes written, or -1 if closed.
fn page_ring_write(pr: PageRingBuffer&, data: const u8[:]) -> i64 {
    guard pr.is_open && pr.capacity > 0 else { return -1; }
    guard data.len > 0 else { return 0; }

    let written = native_page_ring_write(pr.handle, pr.tail, data);
    guard written > 0 else { return written; }

    let w = written as u64;
    let cap = pr.capacity as u64;
    pr.tail = ring_advance_cursor(pr.tail, w, pr.capacity);
    pr.total_written += w;
    if w >= cap {
        pr.head = pr.tail;
        pr.count = cap;
    } else if pr.count + w > cap {
        let drop_n = (pr.count + w) - cap;
        pr.head = ring_advance_cursor(pr.head, drop_n, pr.capacity);
        pr.count = cap;
    } else {
        pr.count += w;
    }
    return written;
}

// Inspects bytes starting at the single-consumer `head` without advancing it.
// Returns 0 if closed/empty; does not detect writer overruns. For independent readers tracking
// monotonic offsets in DVR mode, use `page_ring_peek_at`.
checkfree fn page_ring_peek(pr: const PageRingBuffer&, dst: u8[:]) -> i64 {
    guard pr.is_open && pr.count > 0 && dst.len > 0 else { return 0; }
    let to_read = min(dst.len as u64, pr.count) as i64;
    guard to_read > 0 && to_read <= dst.len else { return 0; }
    return native_page_ring_peek(pr.handle, pr.head, dst[..to_read]);
}

// Reads up to `dst.len` bytes starting at monotonic `abs_offset` into `dst` without
// mutating `pr`. Reports `Overrun` if the writer lapped `abs_offset` by more than `capacity`.
fn page_ring_peek_at(
    pr:         const PageRingBuffer&,
    abs_offset: u64,
    dst:        u8[:],
) -> i64, PageRingReadStatus {
    guard pr.is_open && pr.capacity > 0 && dst.len > 0 else {
        return 0, PageRingReadStatus.Invalid;
    }
    guard abs_offset <= pr.total_written else { return 0, PageRingReadStatus.Invalid; }
    guard abs_offset >= page_ring_oldest_offset(pr) else { return 0, PageRingReadStatus.Overrun; }

    let avail = pr.total_written - abs_offset;
    guard avail > 0 else { return 0, PageRingReadStatus.Empty; }

    let to_read = min(dst.len as u64, avail) as i64;
    guard to_read > 0 && to_read <= dst.len else { return 0, PageRingReadStatus.Empty; }
    let phys_off = abs_offset % pr.capacity;
    let n = native_page_ring_peek(pr.handle, phys_off, dst[..to_read]);
    guard n >= 0 else { return 0, PageRingReadStatus.Invalid; }
    return n, PageRingReadStatus.Ok;
}

// Advances read cursor, discarding n bytes.
fn page_ring_discard(pr: PageRingBuffer&, n: i64) -> i64 {
    guard pr.is_open && n > 0 && pr.count > 0 else { return 0; }
    let to_drop = min(n as u64, pr.count);
    pr.head = ring_advance_cursor(pr.head, to_drop, pr.capacity);
    pr.count -= to_drop;
    return to_drop as i64;
}

// Directly receives incoming TCP socket octets into the mirrored pages.
fn page_ring_recv(
    pr:         PageRingBuffer&,
    sock_fd:    i64,
    max_len:    u32 = 0,
    timeout_ms: u32 = 0,
) -> i32 {
    guard pr.is_open && sock_fd >= 0 else { return -1; }
    let avail = page_ring_available(pr);
    guard avail > 0 else { return -1; }

    let limit = if max_len > 0 { min(max_len, avail as u32) } else { avail as u32 };
    let recvd = native_page_ring_recv(pr.handle, pr.tail, limit, sock_fd, timeout_ms);
    if recvd > 0 {
        let r = recvd as u64;
        pr.tail = ring_advance_cursor(pr.tail, r, pr.capacity);
        pr.count += r;
        pr.total_written += r;
    }
    return recvd;
}
