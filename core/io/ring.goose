// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-heap circular FIFO ring buffer.
// Enables streaming producer-consumer pipelines without memmove / memory shifting.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.math;
import core.io.types;

namespace core = wing_core;

struct RingBuffer {
    storage: u8[4096] = [0; 4096],
    head:    i64      = 0, // Read position
    tail:    i64      = 0, // Write position
    count:   i64      = 0, // Current bytes stored
}

fn new_ring_buffer() -> RingBuffer {
    return RingBuffer {
        storage: [0; 4096],
        head:    0,
        tail:    0,
        count:   0,
    };
}

fn len(rb: const RingBuffer&) -> i64 {
    return rb.count;
}

fn cap(rb: const RingBuffer&) -> i64 {
    return 4096;
}

fn available(rb: const RingBuffer&) -> i64 {
    return goose_core::sub_sat_i64(4096, rb.count);
}

fn is_empty(rb: const RingBuffer&) -> bool {
    return rb.count == 0;
}

fn is_full(rb: const RingBuffer&) -> bool {
    return rb.count >= 4096;
}

fn clear(rb: RingBuffer&) {
    rb.head = 0;
    rb.tail = 0;
    rb.count = 0;
}

// Rotates `buf` left by `amount` bytes in-place using three reversals with zero scratch allocation.
//
// Example:
//   buf = "DEFABC", amount = 3
//   post: buf == "ABCDEF"
fn rotate_left_in_place(buf: u8[:], amount: i64) {
    guard buf.len > 1 && amount > 0 && amount < buf.len else { return; }
    reverse(buf[..amount]);
    reverse(buf[amount..]);
    reverse(buf);
}

// Realigns unread ring buffer bytes in-place so `rb.head == 0` and all `rb.count` unread bytes
// lie contiguously at `rb.storage[0..rb.count]`.
//
// Example:
//   rb.head = 4090, rb.tail = 2, rb.count = 8
//   post: rb.head = 0, rb.tail = 8, rb.count = 8
fn realign_ring(rb: RingBuffer&) {
    let count = min(rb.count, 4096);
    if count <= 0 {
        clear(rb);
        return;
    }
    let head = rb.head;
    guard head > 0 && head < 4096 else {
        rb.head = 0;
        rb.tail = count & 4095;
        rb.count = count;
        return;
    }
    let end = head + count;
    if end >= head && end <= rb.storage.len && count <= rb.storage.len {
        rb.storage[..count].move_from(rb.storage[head..end]);
        rb.head = 0;
        rb.tail = count;
        rb.count = count;
        return;
    }
    rotate_left_in_place(rb.storage[..], head);
    rb.head = 0;
    rb.tail = count & 4095;
    rb.count = count;
}

// Writes bytes into the ring buffer up to available space.
// Uses two-chunk block copies to eliminate byte-by-byte loop overhead.
// Returns (bytes_written, IoError).
fn write(rb: RingBuffer&, src: const u8[:]) -> i64, IoError {
    guard src.len > 0 else { return 0, IoError.None; }
    let avail = min(max(4096 - rb.count, 0), 4096);
    guard avail > 0 else { return 0, IoError.BufferFull; }
    let to_write = min(src.len, avail);
    let tail = rb.tail;
    guard tail >= 0 && tail < 4096 else { return 0, IoError.InvalidArgument; }
    let first_chunk = min(4096 - tail, to_write);
    let first_end = tail + first_chunk;
    if first_chunk > 0 && first_end >= tail && first_end <= 4096 {
        rb.storage[tail..first_end].copy_from(src[..first_chunk]);
    }
    let second_chunk = to_write - first_chunk;
    if second_chunk > 0 && second_chunk <= 4096 && first_chunk >= 0 && first_chunk <= to_write && to_write <= src.len {
        rb.storage[..second_chunk].copy_from(src[first_chunk..to_write]);
    }
    let _ = commit_written(rb, to_write);
    return to_write, if to_write < src.len { IoError.ShortWrite } else { IoError.None };
}

// Reads and consumes bytes from the ring buffer into dst.
// Automatically resets head and tail to 0 when buffer empties, eliminating artificial fragmentation.
// Returns (bytes_read, IoError).
fn read(rb: RingBuffer&, dst: u8[:]) -> i64, IoError {
    guard dst.len > 0 else { return 0, IoError.None; }
    if is_empty(rb) {
        return 0, IoError.Eof;
    }
    let to_read = peek(rb, dst);
    let _ = discard(rb, to_read);
    return to_read, IoError.None;
}

// Peeks at bytes without advancing head.
fn peek(rb: const RingBuffer&, dst: u8[:]) -> i64 {
    guard dst.len > 0 && !is_empty(rb) else { return 0; }
    let s1, s2 = read_slices(rb);
    let first_chunk = min(s1.len, dst.len);
    dst[..first_chunk].copy_from(s1[..first_chunk]);
    let second_chunk = min(s2.len, dst.len - first_chunk);
    let end = first_chunk + second_chunk;
    if second_chunk > 0 && end >= first_chunk && end <= dst.len {
        dst[first_chunk..end].copy_from(s2[..second_chunk]);
    }
    return end;
}

// Discards n bytes from the front of the ring buffer.
// Resets head and tail to 0 when count reaches 0 to avoid artificial fragmentation.
fn discard(rb: RingBuffer&, n: i64) -> i64 {
    guard n > 0 && rb.count > 0 else { return 0; }
    let to_drop = min(n, rb.count);
    rb.head = goose_core::add_sat_i64(rb.head, to_drop) & 4095;
    rb.count = goose_core::sub_sat_i64(rb.count, to_drop);
    if rb.count == 0 {
        rb.head = 0;
        rb.tail = 0;
    }
    return to_drop;
}

// Yields the contiguous unread byte slices from the ring buffer without copying.
// When wrapped around the buffer boundary, returns (head_to_end, start_to_tail).
// When contiguous (no wrap), returns (head_to_tail, "").
fn read_slices(rb: const RingBuffer&) -> const u8[:], const u8[:] {
    let count = min(rb.count, 4096);
    let head = rb.head;
    guard count > 0 && head >= 0 && head < 4096 else { return "", ""; }
    let end = head + count;
    if end >= head && end <= 4096 {
        return rb.storage[head..end], "";
    }
    let second_len = end - 4096;
    guard second_len >= 0 && second_len <= 4096 else { return rb.storage[head..4096], ""; }
    return rb.storage[head..4096], rb.storage[..second_len];
}

// Yields writable slice spans for zero-copy socket / transport receiving.
// Returns (first_span, second_span) representing available tail and wrapped capacity.
fn write_slices(rb: RingBuffer&) -> u8[:], u8[:] {
    let avail = min(max(4096 - rb.count, 0), 4096);
    guard avail > 0 else { return rb.storage[..0], rb.storage[..0]; }
    if rb.count <= 0 {
        rb.head = 0;
        rb.tail = 0;
        return rb.storage[..4096], rb.storage[..0];
    }
    let tail = rb.tail;
    guard tail >= 0 && tail < 4096 else { return rb.storage[..0], rb.storage[..0]; }
    let end = tail + avail;
    if end >= tail && end <= 4096 {
        return rb.storage[tail..end], rb.storage[..0];
    }
    let second_len = end - 4096;
    guard second_len >= 0 && second_len <= 4096 else { return rb.storage[tail..4096], rb.storage[..0]; }
    return rb.storage[tail..4096], rb.storage[..second_len];
}

// Commits n bytes written into the ring buffer via zero-copy write spans.
// Defense(ring-commit-bounds): Rejects negative or over-capacity commit_written values and resets
// head/tail to 0 on full drain to prevent wrap corruption.
fn commit_written(rb: RingBuffer&, n: i64) -> IoError {
    guard n >= 0 else { return IoError.InvalidArgument; }
    guard n <= available(rb) else { return IoError.BufferFull; }
    guard n > 0 else { return IoError.None; }
    rb.tail = goose_core::add_sat_i64(rb.tail, n) & 4095;
    rb.count = goose_core::add_sat_i64(rb.count, n);
    return IoError.None;
}

// Yields the largest single contiguous readable slice starting from head.
fn contiguous_readable(rb: const RingBuffer&) -> const u8[:] {
    let s1, _ = read_slices(rb);
    return s1;
}

// Realigns the ring buffer in-place when unread bytes wrap around the storage boundary
// and returns the entire unread payload as a single contiguous slice.
//
// Example:
//   rb.head = 4090, rb.tail = 2, rb.count = 8
//   returns: rb.storage[0..8], post: rb.head = 0, rb.tail = 8
fn contiguous_readable_slice(rb: RingBuffer&) -> const u8[:] {
    guard rb.count > 0 else { return ""; }
    if goose_core::add_sat_i64(rb.head, rb.count) > rb.storage.len {
        realign_ring(rb);
    }
    return contiguous_readable(rb);
}
