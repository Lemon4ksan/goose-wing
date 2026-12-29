// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Virtual Memory Operations C Shim:
// Memory-Mapped Static Files (MapViewOfFile / mmap) for zero-copy file transmission.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

#pragma pack(push, 1)
typedef struct {
    uint8_t *data;
    int64_t len;
} wing_bytes_rw;

typedef struct {
    const uint8_t *data;
    int64_t len;
} wing_bytes_ro;
#pragma pack(pop)

_Static_assert(sizeof(wing_bytes_rw) == sizeof(uint8_t *) + sizeof(int64_t), "wing_bytes_rw must be packed");
_Static_assert(offsetof(wing_bytes_rw, len) == sizeof(uint8_t *), "wing_bytes_rw.len must follow data");
_Static_assert(sizeof(wing_bytes_ro) == sizeof(const uint8_t *) + sizeof(int64_t), "wing_bytes_ro must be packed");
_Static_assert(offsetof(wing_bytes_ro, len) == sizeof(const uint8_t *), "wing_bytes_ro.len must follow data");

#if defined(__wasm__)
// WebAssembly portability environment
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int32_t wing_tcp_send(int64_t sock_fd, wing_bytes_ro data);

#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <mswsock.h>
#include <io.h>
#include <direct.h>
#include <errno.h>

#elif defined(__APPLE__)
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#else
// Linux / POSIX
#include <sys/mman.h>
#include <sys/resource.h>
#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/sendfile.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#endif

#include "handle_table.h"

// Memory-Mapped Files for Zero-Copy Serving & Inspection
// ---------------------------------------------------------------------------

typedef struct {
    uint8_t *base;
    uint64_t file_size;
#if defined(__wasm__)
    int is_malloc;
#elif defined(_WIN32)
    HANDLE file_handle;
    HANDLE mapping_handle;
#else
    int file_fd;
#endif
} wing_mmap_file_t;

#define WING_MMAP_MAX_SLOTS 4096u
static wing_hslot_t g_mmap_slots[WING_MMAP_MAX_SLOTS];
static wing_htable_t g_mmap_table = {WING_HT_LOCK_INIT, WING_MMAP_MAX_SLOTS, 1u, 0u, g_mmap_slots};

static void mmap_free_resources(wing_mmap_file_t *mf) {
    if (!mf) return;
#if defined(__wasm__)
    if (mf->base) free(mf->base);
#elif defined(_WIN32)
    if (mf->base) {
        UnmapViewOfFile(mf->base);
    }
    if (mf->mapping_handle) {
        CloseHandle(mf->mapping_handle);
    }
    if (mf->file_handle && mf->file_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(mf->file_handle);
    }
#else
    if (mf->file_fd >= 0) {
        close(mf->file_fd);
        mf->file_fd = -1;
    }
#endif
    mf->base = NULL;
    free(mf);
}

static int32_t mmap_register_entry(wing_mmap_file_t *mf, uint64_t *out_handle, uint64_t *out_size) {
    uint64_t h = wing_ht_insert(&g_mmap_table, mf);
    if (h == 0) {
        mmap_free_resources(mf);
        return -7;
    }
    *out_handle = h;
    *out_size = mf->file_size;
    return 0;
}

#if defined(_WIN32)
static int32_t mmap_finalize_win32_handle(HANDLE hFile, wing_mmap_file_t *mf, uint64_t *out_handle,
                                          uint64_t *out_size) {
    LARGE_INTEGER liSize;
    if (GetFileType(hFile) != FILE_TYPE_DISK || !GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 0) {
        CloseHandle(hFile);
        free(mf);
        return -4;
    }
    mf->file_size = (uint64_t)liSize.QuadPart;
    if (mf->file_size == 0) {
        mf->file_handle = hFile;
        mf->mapping_handle = NULL;
        mf->base = NULL;
        return mmap_register_entry(mf, out_handle, out_size);
    }
    HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMap) {
        CloseHandle(hFile);
        free(mf);
        return -5;
    }
    LPVOID base = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        free(mf);
        return -6;
    }
    mf->file_handle = hFile;
    mf->mapping_handle = hMap;
    mf->base = (uint8_t *)base;
    return mmap_register_entry(mf, out_handle, out_size);
}
#elif !defined(__wasm__)
static int32_t mmap_finalize_posix_fd(int fd, wing_mmap_file_t *mf, uint64_t *out_handle, uint64_t *out_size) {
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        close(fd);
        free(mf);
        return -4;
    }
    mf->file_size = (uint64_t)st.st_size;
    mf->file_fd = fd;
    mf->base = NULL;
    return mmap_register_entry(mf, out_handle, out_size);
}
#endif

int32_t wing_mmap_file_open(wing_bytes_ro path, uint64_t *out_handle, uint64_t *out_size) {
    if (!out_handle || !out_size || !path.data || path.len <= 0 || path.len >= 1024 ||
        memchr(path.data, 0, (size_t)path.len) != NULL) {
        return -1;
    }

    char path_buf[1024];
    memcpy(path_buf, path.data, (size_t)path.len);
    path_buf[path.len] = '\0';

    wing_mmap_file_t *mf = (wing_mmap_file_t *)calloc(1, sizeof(wing_mmap_file_t));
    if (!mf) return -2;

#if defined(__wasm__)
    FILE *f = fopen(path_buf, "rb");
    if (!f) {
        free(mf);
        return -3;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) {
        fclose(f);
        free(mf);
        return -4;
    }
    mf->file_size = (uint64_t)sz;
    mf->base = (uint8_t *)malloc(mf->file_size ? mf->file_size : 1);
    if (!mf->base) {
        fclose(f);
        free(mf);
        return -5;
    }
    if (sz > 0) {
        size_t want = (size_t)sz;
        size_t done = 0;
        while (done < want) {
            size_t n = fread(mf->base + done, 1, want - done, f);
            if (n == 0) {
                free(mf->base);
                fclose(f);
                free(mf);
                return -6;
            }
            done += n;
        }
    }
    fclose(f);
    mf->is_malloc = 1;
    return mmap_register_entry(mf, out_handle, out_size);
#elif defined(_WIN32)
    wchar_t wpath[1024];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_buf, -1, wpath, 1024) <= 0) {
        free(mf);
        return -1;
    }
    HANDLE hFile = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        free(mf);
        return -3;
    }
    return mmap_finalize_win32_handle(hFile, mf, out_handle, out_size);
#else
    // Linux / macOS: use pread() instead of MAP_SHARED mmap to avoid SIGBUS on external truncation.
    int open_flags = O_RDONLY;
#ifdef O_NONBLOCK
    open_flags |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = open(path_buf, open_flags);
    if (fd < 0) {
        free(mf);
        return -3;
    }
    return mmap_finalize_posix_fd(fd, mf, out_handle, out_size);
#endif
}

int32_t wing_mmap_file_open_jailed(wing_bytes_ro root_dir, wing_bytes_ro rel_path, uint64_t *out_handle,
                                   uint64_t *out_size) {
    if (!out_handle || !out_size || !root_dir.data || root_dir.len <= 0 || root_dir.len >= 1024 || !rel_path.data ||
        rel_path.len <= 0 || rel_path.len >= 1024 || memchr(root_dir.data, 0, (size_t)root_dir.len) != NULL ||
        memchr(rel_path.data, 0, (size_t)rel_path.len) != NULL) {
        return -1;
    }
    char root_buf[1024];
    char rel_buf[1024];
    memcpy(root_buf, root_dir.data, (size_t)root_dir.len);
    root_buf[root_dir.len] = '\0';
    memcpy(rel_buf, rel_path.data, (size_t)rel_path.len);
    rel_buf[rel_path.len] = '\0';

    // Validate segments strictly before touching filesystem (no empty, ".", "..", "\\", or ":").
    const char *p = rel_buf;
    if (*p == '/') return -2;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if (slen == 0 || (slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.') ||
            memchr(p, '\\', slen) != NULL || memchr(p, ':', slen) != NULL) {
            return -2;
        }
        p = slash ? (slash + 1) : (p + slen);
    }

    wing_mmap_file_t *mf = (wing_mmap_file_t *)calloc(1, sizeof(wing_mmap_file_t));
    if (!mf) return -1;

#if defined(__wasm__)
    char full_buf[2060];
    int n = snprintf(full_buf, sizeof(full_buf), "%s/%s", root_buf, rel_buf);
    if (n <= 0 || (size_t)n >= sizeof(full_buf)) {
        free(mf);
        return -1;
    }
    free(mf);
    wing_bytes_ro full_ro = {(const uint8_t *)full_buf, (int64_t)n};
    return wing_mmap_file_open(full_ro, out_handle, out_size);
#elif defined(_WIN32)
    char full_buf[2060];
    size_t rlen_c = strlen(root_buf);
    while (rlen_c > 0 && (root_buf[rlen_c - 1] == '/' || root_buf[rlen_c - 1] == '\\')) {
        root_buf[--rlen_c] = '\0';
    }
    if (rlen_c == 0 || rlen_c + 1 + (size_t)rel_path.len >= sizeof(full_buf)) {
        free(mf);
        return -1;
    }
    memcpy(full_buf, root_buf, rlen_c);
    full_buf[rlen_c] = '/';
    memcpy(full_buf + rlen_c + 1, rel_buf, (size_t)rel_path.len + 1);

    wchar_t root_w[1024];
    wchar_t full_w[2060];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root_buf, -1, root_w, 1024) <= 0 ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, full_buf, -1, full_w, 2060) <= 0) {
        free(mf);
        return -1;
    }
    HANDLE hRoot = CreateFileW(root_w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hRoot == INVALID_HANDLE_VALUE) {
        free(mf);
        return -3;
    }
    wchar_t final_root[1024];
    DWORD fr_len = GetFinalPathNameByHandleW(hRoot, final_root, 1024, FILE_NAME_NORMALIZED);
    CloseHandle(hRoot);
    if (fr_len == 0 || fr_len >= 1024) {
        free(mf);
        return -3;
    }
    HANDLE hFile = CreateFileW(full_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        free(mf);
        return -3;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(hFile, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(hFile);
        free(mf);
        return -2;
    }
    wchar_t final_file[2060];
    DWORD ff_len = GetFinalPathNameByHandleW(hFile, final_file, 2060, FILE_NAME_NORMALIZED);
    if (ff_len <= fr_len || ff_len >= 2060 || _wcsnicmp(final_file, final_root, fr_len) != 0 ||
        (final_file[fr_len] != L'\\' && final_root[fr_len - 1] != L'\\')) {
        CloseHandle(hFile);
        free(mf);
        return -2;
    }
    return mmap_finalize_win32_handle(hFile, mf, out_handle, out_size);
#else
    int root_flags = O_RDONLY;
#ifdef O_DIRECTORY
    root_flags |= O_DIRECTORY;
#endif
#ifdef O_NONBLOCK
    root_flags |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    root_flags |= O_CLOEXEC;
#endif
    int cur_fd = open(root_buf, root_flags);
    if (cur_fd < 0) {
        free(mf);
        return -3;
    }
    int nofollow_dir = O_RDONLY;
    int nofollow_file = O_RDONLY;
#ifdef O_DIRECTORY
    nofollow_dir |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    nofollow_dir |= O_NOFOLLOW;
    nofollow_file |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    nofollow_file |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    nofollow_dir |= O_CLOEXEC;
    nofollow_file |= O_CLOEXEC;
#endif
    char *cursor = rel_buf;
    int target_fd = -1;
    while (*cursor != '\0') {
        char *slash = strchr(cursor, '/');
        if (slash) {
            *slash = '\0';
            int next_fd = openat(cur_fd, cursor, nofollow_dir);
            int saved_err = errno;
            close(cur_fd);
            if (next_fd < 0) {
                free(mf);
                return (saved_err == ELOOP) ? -2 : -3;
            }
            cur_fd = next_fd;
            cursor = slash + 1;
        } else {
            target_fd = openat(cur_fd, cursor, nofollow_file);
            int saved_err = errno;
            close(cur_fd);
            if (target_fd < 0) {
                free(mf);
                return (saved_err == ELOOP) ? -2 : -3;
            }
            break;
        }
    }
    if (target_fd < 0) {
        close(cur_fd);
        free(mf);
        return -2;
    }
    return mmap_finalize_posix_fd(target_fd, mf, out_handle, out_size);
#endif
}

static int64_t mmap_file_read_locked(const wing_mmap_file_t *mf, uint64_t offset, wing_bytes_rw dst) {
#if defined(__wasm__) || defined(_WIN32)
    if (!mf->base && mf->file_size > 0) return -1;
#else
    if (mf->file_fd < 0) return -1;
#endif

    if (offset >= mf->file_size) return 0;

    uint64_t available = mf->file_size - offset;
    uint64_t to_read = ((uint64_t)dst.len < available) ? (uint64_t)dst.len : available;

#if defined(__wasm__) || defined(_WIN32)
    if (to_read > 0 && mf->base) {
#if defined(_WIN32) && defined(_MSC_VER)
        __try {
            memcpy(dst.data, mf->base + offset, (size_t)to_read);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return -1;
        }
#else
        memcpy(dst.data, mf->base + offset, (size_t)to_read);
#endif
    }
    return (int64_t)to_read;
#else
    if (to_read > (uint64_t)SSIZE_MAX) to_read = (uint64_t)SSIZE_MAX;
    size_t done = 0;
    while (done < (size_t)to_read) {
        ssize_t n = pread(mf->file_fd, dst.data + done, (size_t)to_read - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return done > 0 ? (int64_t)done : -1;
        }
        if (n == 0) break;
        done += (size_t)n;
    }
    return (int64_t)done;
#endif
}

int64_t wing_mmap_file_read(uint64_t handle, uint64_t offset, wing_bytes_rw dst) {
    if (handle == 0 || !dst.data || dst.len <= 0) return 0;
    wing_hslot_t *slot = NULL;
    wing_mmap_file_t *mf = (wing_mmap_file_t *)wing_ht_acquire(&g_mmap_table, handle, &slot);
    if (!mf) {
        wing_ht_release(slot);
        return -1;
    }
    int64_t rc = mmap_file_read_locked(mf, offset, dst);
    wing_ht_release(slot);
    return rc;
}

static int32_t mmap_file_send_locked(const wing_mmap_file_t *mf, uint64_t offset, uint32_t len, int64_t sock_fd) {
#if defined(__wasm__) || defined(_WIN32)
    if (!mf->base && mf->file_size > 0) return -1;
#else
    if (mf->file_fd < 0) return -1;
#endif

    if (offset >= mf->file_size) return -1;

    uint64_t available = mf->file_size - offset;
    uint64_t req = (uint64_t)len;
    uint64_t clamped = (req < available) ? req : available;
    if (clamped > 0x7FFFFFFFULL) clamped = 0x7FFFFFFFULL;
    uint32_t to_send = (uint32_t)clamped;
    if (to_send == 0) return 0;

#if defined(__wasm__)
    if (!mf->base) return 0;
    wing_bytes_ro slice = {mf->base + offset, (int64_t)to_send};
    return wing_tcp_send(sock_fd, slice);
#elif defined(_WIN32)
    if (!mf->base) return -1;
    int sent = -1;
#if defined(_MSC_VER)
    __try {
        sent = send((SOCKET)sock_fd, (const char *)(mf->base + offset), (int)to_send, 0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
#else
    sent = send((SOCKET)sock_fd, (const char *)(mf->base + offset), (int)to_send, 0);
#endif
    if (sent >= 0) return sent;
    return (WSAGetLastError() == WSAEWOULDBLOCK) ? -2 : -1;
#elif defined(__linux__)
    uint32_t total_sent = 0;
    while (total_sent < to_send) {
        off_t file_off = (off_t)(offset + total_sent);
        ssize_t n = sendfile((int)sock_fd, mf->file_fd, &file_off, (size_t)(to_send - total_sent));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return total_sent > 0 ? (int32_t)total_sent : -2;
            }
            return total_sent > 0 ? (int32_t)total_sent : -1;
        }
        if (n == 0) break;
        total_sent += (uint32_t)n;
    }
    return (int32_t)total_sent;
#elif defined(__APPLE__)
    uint32_t total_sent = 0;
    while (total_sent < to_send) {
        off_t sbytes = (off_t)(to_send - total_sent);
        int rc = sendfile(mf->file_fd, (int)sock_fd, (off_t)(offset + total_sent), &sbytes, NULL, 0);
        if (sbytes > 0) {
            total_sent += (uint32_t)sbytes;
        }
        if (rc < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return total_sent > 0 ? (int32_t)total_sent : -2;
            }
            return total_sent > 0 ? (int32_t)total_sent : -1;
        }
        if (sbytes == 0) break;
    }
    return (int32_t)total_sent;
#else
#ifdef MSG_NOSIGNAL
    int send_flags = MSG_NOSIGNAL;
#else
    int send_flags = 0;
#endif
    uint8_t chunk_buf[16384];
    uint32_t total_sent = 0;
    while (total_sent < to_send) {
        size_t want = (size_t)(to_send - total_sent);
        if (want > sizeof(chunk_buf)) want = sizeof(chunk_buf);
        ssize_t nread = 0;
        do {
            nread = pread(mf->file_fd, chunk_buf, want, (off_t)(offset + total_sent));
        } while (nread < 0 && errno == EINTR);
        if (nread < 0) {
            return total_sent > 0 ? (int32_t)total_sent : -1;
        }
        if (nread == 0) break;
        size_t off = 0;
        while (off < (size_t)nread) {
            ssize_t sent = send((int)sock_fd, chunk_buf + off, (size_t)nread - off, send_flags);
            if (sent < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return total_sent > 0 ? (int32_t)total_sent : -2;
                }
                return total_sent > 0 ? (int32_t)total_sent : -1;
            }
            if (sent == 0) return (int32_t)total_sent;
            off += (size_t)sent;
            total_sent += (uint32_t)sent;
        }
    }
    return (int32_t)total_sent;
#endif
}

int32_t wing_mmap_file_send(uint64_t handle, uint64_t offset, uint32_t len, int64_t sock_fd) {
    if (handle == 0 || len == 0 || sock_fd < 0) return 0;
#if !defined(_WIN32) && !defined(__wasm__)
    if (sock_fd > (int64_t)INT_MAX) return -1;
#endif
    wing_hslot_t *slot = NULL;
    wing_mmap_file_t *mf = (wing_mmap_file_t *)wing_ht_acquire(&g_mmap_table, handle, &slot);
    if (!mf) {
        wing_ht_release(slot);
        return -1;
    }
    int32_t rc = mmap_file_send_locked(mf, offset, len, sock_fd);
    wing_ht_release(slot);
    return rc;
}

void wing_mmap_file_close(uint64_t handle) {
    wing_hslot_t *slot = NULL;
    wing_mmap_file_t *mf = (wing_mmap_file_t *)wing_ht_take_for_close(&g_mmap_table, handle, &slot);
    if (!mf) return;
    mmap_free_resources(mf);
    wing_ht_finish_close(slot);
}

int32_t wing_disable_core_dumps(void) {
#if defined(__wasm__)
    return 0;
#elif defined(_WIN32)
    (void)SetErrorMode(SEM_NOGPFAULTERRORBOX);
    return 0;
#else
    int rc = 0;
#if defined(__linux__)
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) rc = -1;
#endif
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) rc = -1;
    return rc;
#endif
}

int32_t wing_write_file_nofollow(wing_bytes_ro path, wing_bytes_ro data, int32_t append) {
    if (!path.data || path.len <= 0 || path.len >= 4096 || memchr(path.data, 0, (size_t)path.len) != NULL) {
        return -1;
    }
    if (data.len < 0 || (data.len > 0 && !data.data)) {
        return -1;
    }
#if defined(__wasm__)
    (void)append;
    return -1;
#elif defined(_WIN32)
    char path_buf[4096];
    memcpy(path_buf, path.data, (size_t)path.len);
    path_buf[path.len] = '\0';
    wchar_t wpath[4096];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_buf, -1, wpath, 4096) <= 0) {
        return -1;
    }
    DWORD attrs = GetFileAttributesW(wpath);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return -1;
    }
    DWORD access = (append != 0) ? FILE_APPEND_DATA : GENERIC_WRITE;
    DWORD disp = (append != 0) ? OPEN_ALWAYS : CREATE_NEW;
    HANDLE h = CreateFileW(wpath, access, 0, NULL, disp, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(h);
        return -1;
    }
    int64_t off = 0;
    while (off < data.len) {
        int64_t rem = data.len - off;
        DWORD chunk = (rem > 0x7FFFFFFFLL) ? 0x7FFFFFFFUL : (DWORD)rem;
        DWORD written = 0;
        if (!WriteFile(h, data.data + off, chunk, &written, NULL) || written == 0) {
            CloseHandle(h);
            return -1;
        }
        off += (int64_t)written;
    }
    CloseHandle(h);
    return 0;
#else
    char path_buf[4096];
    memcpy(path_buf, path.data, (size_t)path.len);
    path_buf[path.len] = '\0';
    int flags = O_WRONLY | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    flags |= (append != 0) ? O_APPEND : O_EXCL;
    int fd = open(path_buf, flags, 0600);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    (void)fchmod(fd, 0600);
    int64_t off = 0;
    while (off < data.len) {
        ssize_t w = write(fd, data.data + off, (size_t)(data.len - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (int64_t)w;
    }
    close(fd);
    return 0;
#endif
}

typedef struct {
#if defined(_WIN32)
    HANDLE file_handle;
#else
    int file_fd;
#endif
} wing_file_writer_t;

#define WING_FWRITER_MAX_SLOTS 256u
static wing_hslot_t g_fwriter_slots[WING_FWRITER_MAX_SLOTS];
static wing_htable_t g_fwriter_table = {WING_HT_LOCK_INIT, WING_FWRITER_MAX_SLOTS, 1u, 0u, g_fwriter_slots};

static void fwriter_free_resources(wing_file_writer_t *fw) {
    if (!fw) return;
#if defined(_WIN32)
    if (fw->file_handle && fw->file_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(fw->file_handle);
        fw->file_handle = INVALID_HANDLE_VALUE;
    }
#elif !defined(__wasm__)
    if (fw->file_fd >= 0) {
        close(fw->file_fd);
        fw->file_fd = -1;
    }
#endif
    free(fw);
}

int32_t wing_file_writer_open(wing_bytes_ro path, int32_t mode, uint64_t *out_handle) {
    if (!out_handle || !path.data || path.len <= 0 || path.len >= 4096 ||
        memchr(path.data, 0, (size_t)path.len) != NULL) {
        return -1;
    }
    if (mode < 0 || mode > 2) {
        return -1;
    }
    *out_handle = 0;
#if defined(__wasm__)
    (void)mode;
    return -1;
#elif defined(_WIN32)
    char path_buf[4096];
    memcpy(path_buf, path.data, (size_t)path.len);
    path_buf[path.len] = '\0';
    wchar_t wpath[4096];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path_buf, -1, wpath, 4096) <= 0) {
        return -1;
    }
    DWORD attrs = GetFileAttributesW(wpath);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return -1;
    }
    DWORD access = (mode == 1) ? FILE_APPEND_DATA : GENERIC_WRITE;
    DWORD disp = (mode == 2) ? CREATE_NEW : OPEN_ALWAYS;
    HANDLE h = CreateFileW(wpath, access, 0, NULL, disp, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(h);
        return -1;
    }
    if (mode == 0) {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        if (!SetFilePointerEx(h, zero, NULL, FILE_BEGIN) || !SetEndOfFile(h)) {
            CloseHandle(h);
            return -1;
        }
    }
    wing_file_writer_t *fw = (wing_file_writer_t *)calloc(1, sizeof(wing_file_writer_t));
    if (!fw) {
        CloseHandle(h);
        return -2;
    }
    fw->file_handle = h;
    uint64_t handle = wing_ht_insert(&g_fwriter_table, fw);
    if (handle == 0) {
        fwriter_free_resources(fw);
        return -7;
    }
    *out_handle = handle;
    return 0;
#else
    char path_buf[4096];
    memcpy(path_buf, path.data, (size_t)path.len);
    path_buf[path.len] = '\0';
    int flags = O_WRONLY | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    if (mode == 1) {
        flags |= O_APPEND;
    } else if (mode == 2) {
        flags |= O_EXCL;
    }
    int fd = open(path_buf, flags, 0600);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    if (mode == 0 && ftruncate(fd, 0) != 0) {
        close(fd);
        return -1;
    }
    (void)fchmod(fd, 0600);
    wing_file_writer_t *fw = (wing_file_writer_t *)calloc(1, sizeof(wing_file_writer_t));
    if (!fw) {
        close(fd);
        return -2;
    }
    fw->file_fd = fd;
    uint64_t handle = wing_ht_insert(&g_fwriter_table, fw);
    if (handle == 0) {
        fwriter_free_resources(fw);
        return -7;
    }
    *out_handle = handle;
    return 0;
#endif
}

int32_t wing_file_writer_write(uint64_t handle, wing_bytes_ro data) {
    if (handle == 0 || data.len < 0 || (data.len > 0 && !data.data)) {
        return -1;
    }
    if (data.len == 0) {
        return 0;
    }
#if defined(__wasm__)
    return -1;
#else
    wing_hslot_t *slot = NULL;
    wing_file_writer_t *fw = (wing_file_writer_t *)wing_ht_acquire(&g_fwriter_table, handle, &slot);
    if (!fw) {
        wing_ht_release(slot);
        return -1;
    }
    int32_t rc = 0;
    int64_t off = 0;
#if defined(_WIN32)
    while (off < data.len) {
        int64_t rem = data.len - off;
        DWORD chunk = (rem > 0x7FFFFFFFLL) ? 0x7FFFFFFFUL : (DWORD)rem;
        DWORD written = 0;
        if (!WriteFile(fw->file_handle, data.data + off, chunk, &written, NULL) || written == 0) {
            rc = -1;
            break;
        }
        off += (int64_t)written;
    }
#else
    while (off < data.len) {
        ssize_t w = write(fw->file_fd, data.data + off, (size_t)(data.len - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        if (w == 0) {
            rc = -1;
            break;
        }
        off += (int64_t)w;
    }
#endif
    wing_ht_release(slot);
    return rc;
#endif
}

void wing_file_writer_close(uint64_t handle) {
    wing_hslot_t *slot = NULL;
    wing_file_writer_t *fw = (wing_file_writer_t *)wing_ht_take_for_close(&g_fwriter_table, handle, &slot);
    if (!fw) return;
    fwriter_free_resources(fw);
    wing_ht_finish_close(slot);
}

int32_t wing_mkdir_parents(wing_bytes_ro path) {
#if defined(__wasm__)
    (void)path;
    return 0;
#else
    if (!path.data || path.len <= 0 || path.len >= 4096 || memchr(path.data, 0, (size_t)path.len) != NULL) {
        return 0;
    }
    char buf[4096];
    memcpy(buf, path.data, (size_t)path.len);
    buf[path.len] = '\0';

    int64_t last_sep = -1;
    for (int64_t i = 0; i < path.len; i++) {
        char c = buf[i];
#ifdef _WIN32
        if (c == '/' || c == '\\') last_sep = i;
#else
        if (c == '/') last_sep = i;
#endif
    }
    if (last_sep <= 0) return 1;

    int64_t start = 1;
#ifdef _WIN32
    if (path.len >= 3 && buf[1] == ':' && (buf[2] == '/' || buf[2] == '\\')) {
        start = 3;
    }
#endif
    for (int64_t i = start; i <= last_sep; i++) {
        char c = buf[i];
#ifdef _WIN32
        if (c != '/' && c != '\\') continue;
#else
        if (c != '/') continue;
#endif
        if (i == start && (buf[i - 1] == '/' ||
#ifdef _WIN32
                           buf[i - 1] == '\\' ||
#endif
                           0)) {
            continue;
        }
        buf[i] = '\0';
#ifdef _WIN32
        int rc = _mkdir(buf);
#else
        int rc = mkdir(buf, 0755);
#endif
        buf[i] = c;
        if (rc != 0 && errno != EEXIST) {
            return 0;
        }
    }
    return 1;
#endif
}

int32_t wing_is_tty(int32_t fd) {
    if (fd < 0 || fd > 2) {
        return 0;
    }
#if defined(__wasm__)
    return 0;
#elif defined(_WIN32)
    return _isatty(fd) != 0 ? 1 : 0;
#else
    return isatty(fd) != 0 ? 1 : 0;
#endif
}
