// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Hardware Virtual Memory Management:
// Memory-Mapped Files: Direct virtual memory file serving and reading (MapViewOfFile / mmap).
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.io.types;

// Native C shims (shim/page_mem.c)
extern fn native_mmap_file_open(
    path:       const u8[:],
    out_handle: u64&,
    out_size:   u64&,
) -> i32 = "wing_mmap_file_open";

extern fn native_mmap_file_open_jailed(
    root_dir:   const u8[:],
    rel_path:   const u8[:],
    out_handle: u64&,
    out_size:   u64&,
) -> i32 = "wing_mmap_file_open_jailed";

extern fn native_mmap_file_read(
    handle: u64,
    offset: u64,
    dst:    u8[:],
) -> i64 = "wing_mmap_file_read";

extern fn native_mmap_file_send(
    handle:  u64,
    offset:  u64,
    len:     u32,
    sock_fd: i64,
) -> i32 = "wing_mmap_file_send";

extern fn native_mmap_file_close(handle: u64) = "wing_mmap_file_close";
extern fn native_disable_core_dumps() -> i32 = "wing_disable_core_dumps";
extern fn native_write_file_nofollow(
    path:   const u8[:],
    data:   const u8[:],
    append: i32,
) -> i32 = "wing_write_file_nofollow";

// Memory-mapped read-only file view for zero-copy file serving.
struct MmapFile {
    handle: u64 = 0,
    size:   u64 = 0,
}

// Maps a file into virtual address space for zero-copy read access.
fn mmap_file_open(path: const u8[:]) -> MmapFile, bool {
    guard path.len > 0 && path.len < 1024 && !goose_core::contains_byte(path, 0) else {
        return MmapFile {}, false;
    }

    var mf = MmapFile {};
    let rc = native_mmap_file_open(path, mf.handle, mf.size);
    guard rc == 0 && mf.handle != 0 else {
        return MmapFile {}, false;
    }
    return mf, true;
}

// Opens a regular file strictly jailed under `root_dir`, rejecting symlinks (`O_NOFOLLOW`) and canonical escapes.
// Returns `(mf, 0)` on success, `(MmapFile {}, -2)` on symlink/jail escape, or negative error code otherwise.
fn mmap_file_open_jailed(root_dir: const u8[:], rel_path: const u8[:]) -> MmapFile, i32 {
    guard root_dir.len > 0 && root_dir.len < 1024 && !goose_core::contains_byte(root_dir, 0) else {
        return MmapFile {}, -1;
    }
    guard rel_path.len > 0 && rel_path.len < 1024 && !goose_core::contains_byte(rel_path, 0) else {
        return MmapFile {}, -1;
    }
    var mf = MmapFile {};
    let rc = native_mmap_file_open_jailed(root_dir, rel_path, mf.handle, mf.size);
    guard rc == 0 && mf.handle != 0 else {
        return MmapFile {}, rc;
    }
    return mf, 0;
}

// Unmaps and closes the memory-mapped file handle.
fn mmap_file_close(mf: MmapFile&) {
    if mf.handle != 0 {
        native_mmap_file_close(mf.handle);
        mf = MmapFile {};
    }
}

// Reads bytes from the memory-mapped file at `offset` into `dst`.
fn mmap_file_read(mf: const MmapFile&, offset: u64, dst: u8[:]) -> i64, bool {
    guard mf.handle != 0 && dst.len > 0 else {
        return 0, false;
    }

    let dst_len = dst.len as u64;
    guard dst_len <= mf.size && offset <= mf.size - dst_len else {
        return 0, false;
    }

    let n = native_mmap_file_read(mf.handle, offset, dst);
    guard n >= 0 else {
        return 0, false;
    }

    return n, true;
}

// Sends bytes directly from memory-mapped file pages to a network socket.
fn mmap_file_send(mf: const MmapFile&, offset: u64, len: u32, sock_fd: i64) -> i32, bool {
    guard mf.handle != 0 && len > 0 && sock_fd >= 0 else {
        return 0, false;
    }

    let send_len = len as u64;
    guard send_len <= mf.size && offset <= mf.size - send_len else {
        return 0, false;
    }

    let sent = native_mmap_file_send(mf.handle, offset, len, sock_fd);
    guard sent >= 0 else {
        return sent, false;
    }

    return sent, true;
}

// Disables OS core dump generation for the current process.
fn disable_core_dumps() -> bool {
    return native_disable_core_dumps() == 0;
}

// Writes `data` to `path` without following symlinks (`O_NOFOLLOW` / reparse-point check).
fn write_file_nofollow(path: const u8[:], data: const u8[:], append: bool) -> bool {
    guard path.len > 0 && path.len < 4096 && !goose_core::contains_byte(path, 0) else {
        return false;
    }
    return native_write_file_nofollow(path, data, if append { 1 } else { 0 }) == 0;
}
