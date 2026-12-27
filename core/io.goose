// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose Core I/O Stream Module.
// Provides zero-heap, compile-time inlined streaming abstractions:
// - types: IoError status codes and buffer sizing constants.
// - ring: RingBuffer circular FIFO queue for non-blocking network socket buffering.
// - pipe: PipeBuffer two-cursor sliding window buffer.
// - cork: CorkBuffer packet coalescing aggregator.
// - vec: Vectorized Scatter/Gather I/O abstractions.
// - page_ring: Hardware PageRingBuffer virtual memory mirrored ring.
// - page_mem: MmapFile for OS memory-mapped file access.
// - cursor: ByteCursor zero-copy slice stream reader and bounded ByteBuilder.
// - spsc_ring: Cache-line aligned lock-free SPSC ring queue.
// - pool: Generic zero-copy slot pools, intrusive freelists, and FIFO queues.
// - molt: Quarantine and generation-drain lifecycle gate for reusable slots.
// - nest: O(1) intrusive generational pool and FIFO queue built on MoltSlot.
namespace wing_core;

import std;

import core.io.types;
import core.io.ring;
import core.io.pipe;
import core.io.reactor;
import core.io.cork;
import core.io.vec;
import core.io.page_ring;
import core.io.page_mem;
import core.io.cursor;
import core.io.spsc_ring;
import core.io.pool;
import core.io.molt;
import core.io.nest;
import core.ufcs_base;
