// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Vectorized Scatter/Gather I/O abstractions (IoVec & IoVecArray).
// Enables zero-allocation aggregation of multiple memory buffers (headers, frames, payload chunks)
// for atomic or batched network transmission (writev / WSASend semantics) without intermediate copying.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.io.types;

struct IoVec {
    base: const u8[:] = "",
}

struct IoVecArray {
    entries:     IoVec[..16] = [],
    head:        i32         = 0,
    head_offset: i64         = 0,
    total_bytes: i64         = 0,
}

// ---- Lifecycle & Inspection ----------------------------------------------

fn new_iovec_array() -> IoVecArray {
    return IoVecArray {
        entries:     [],
        head:        0,
        head_offset: 0,
        total_bytes: 0,
    };
}

fn iovec_is_empty(arr: const IoVecArray&) -> bool {
    return arr.total_bytes <= 0 || arr.head >= (arr.entries.len as i32);
}

fn iovec_count(arr: const IoVecArray&) -> i32 {
    let raw_count = (arr.entries.len as i32) - arr.head;
    return max(0, raw_count);
}

// ---- Compaction and Insertion --------------------------------------------

fn iovec_compact(arr: IoVecArray&) {
    let head = arr.head as i64;
    guard head > 0 else { return; }
    let hoff = arr.head_offset;
    let entries = arr.entries[..];
    var write_idx: i64 = 0;
    for read_idx in head..entries.len {
        guard write_idx < entries.len else { break; }
        if read_idx == head && hoff > 0 {
            let orig = entries[read_idx].base;
            if hoff < orig.len {
                entries[write_idx] = IoVec { base: orig[hoff..] };
                write_idx += 1;
            }
        } else {
            entries[write_idx] = entries[read_idx];
            write_idx += 1;
        }
    }
    while arr.entries.len > write_idx {
        arr.entries.pop();
    }
    arr.head = 0;
    arr.head_offset = 0;
}

fn iovec_push(arr: IoVecArray&, chunk: const u8[:]) -> bool {
    guard chunk.len > 0 else { return true; }
    if arr.entries.len >= 16 {
        iovec_compact(arr);
    }
    guard arr.entries.try_push(IoVec { base: chunk }) else { return false; }
    arr.total_bytes = goose_core::add_sat_i64(arr.total_bytes, chunk.len);
    return true;
}

// ---- Slice Access & Serialization ----------------------------------------

fn iovec_get(arr: const IoVecArray&, index: i32) -> const u8[:] {
    guard index >= 0 && arr.head >= 0 else { return ""; }
    let eff_idx = (arr.head as i64) + index;
    guard eff_idx >= 0 && eff_idx < arr.entries.len else { return ""; }
    let raw = arr.entries[eff_idx].base;
    let hoff = arr.head_offset;
    if index == 0 && hoff > 0 {
        guard hoff <= raw.len else { return ""; }
        return raw[hoff..];
    }
    return raw;
}

// ---- Partial Write Consumption -------------------------------------------

fn iovec_consume_head(arr: IoVecArray&, avail: i64, needed: i64) -> i64 {
    let head = arr.head as i64;
    guard avail > 0 && needed > 0 && head >= 0 && head < arr.entries.len else { return 0; }
    let head_len = arr.entries[head].base.len;
    let rem = if arr.head_offset >= 0 && arr.head_offset < head_len {
        head_len - arr.head_offset
    } else {
        0
    };
    let eff_avail = min(avail, rem);
    guard eff_avail > 0 else {
        arr.head += 1;
        arr.head_offset = 0;
        return 0;
    }
    if needed < eff_avail {
        arr.head_offset = goose_core::add_sat_i64(arr.head_offset, needed);
        arr.total_bytes = max(0, goose_core::sub_sat_i64(arr.total_bytes, needed));
        return needed;
    }
    arr.total_bytes = max(0, goose_core::sub_sat_i64(arr.total_bytes, eff_avail));
    if eff_avail < rem {
        arr.head_offset = goose_core::add_sat_i64(arr.head_offset, eff_avail);
    } else {
        arr.head += 1;
        arr.head_offset = 0;
    }
    return eff_avail;
}

fn iovec_consume(arr: IoVecArray&, bytes_to_consume: i64) -> i64 {
    guard bytes_to_consume > 0 else { return 0; }
    var rem = bytes_to_consume;
    var consumed_total: i64 = 0;
    while rem > 0 && !iovec_is_empty(arr) {
        let head_chunk = iovec_get(arr, 0);
        let avail = head_chunk.len;
        let consumed = iovec_consume_head(arr, avail, rem);
        guard consumed > 0 else { break; }
        consumed_total += consumed;
        rem -= consumed;
    }
    return consumed_total;
}
