// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Transport Driver Architecture & Zero-Copy Engine.
// Selectable L4 transport drivers:
// 1. Standard: Cross-platform zero-dependency sockets (POSIX / WinSock2 stream).
// 2. IoUring: Linux 6.1+ kernel submission/completion (SQ/CQ) ring queues.
// 3. WindowsRIO: Windows Registered I/O (RIO zero-copy, page-locked memory buffers, mswsock.dll).
// 4. Kqueue: macOS / Darwin kevent event multiplexing with exact buffer metrics.
// ============================================================================
// Layer 4 Transport Driver Umbrella (net/driver.goose)
// ----------------------------------------------------------------------------
//   types -> rio / rio_hs_internal / uring / kqueue
//         -> l2_frame / af_xdp / dpdk / smartnic -> manager
//
// Usage:
//   import net.driver;
//   let cfg = net_internal::auto_transport_driver_config();
// ============================================================================
namespace wing_net_internal;

import std;

import net.driver.types;
import net.driver.rio;
import net.driver.rio_hs_internal;
import net.driver.uring;
import net.driver.kqueue;
import net.driver.l2_frame;
import net.driver.af_xdp;
import net.driver.dpdk;
import net.driver.smartnic;
import net.driver.manager;
