// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 4 Virtual Memory Page-Mirrored Ring Buffer C Shim.
// Cross-platform support for hardware virtual page aliasing:
// - Windows: VirtualAlloc2 placeholder split + MapViewOfFile3 (with MapViewOfFileEx fallback).
// - Linux: memfd_create / shm_open + mmap(MAP_SHARED | MAP_FIXED).
// - macOS / Darwin: vm_allocate + vm_remap (Mach VM page aliasing).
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
#include <stdlib.h>
#include <string.h>

// Forward declaration from shim/tcp.c for WebAssembly virtual socket networking
int32_t wing_tcp_recv(int64_t sock_fd, wing_bytes_rw buf, uint32_t timeout_ms);

#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>

#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER 0x00040000
#endif
#ifndef MEM_PRESERVE_PLACEHOLDER
#define MEM_PRESERVE_PLACEHOLDER 0x00000002
#endif
#ifndef MEM_REPLACE_PLACEHOLDER
#define MEM_REPLACE_PLACEHOLDER 0x00004000
#endif

typedef PVOID(WINAPI *pfnVirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);
typedef BOOL(WINAPI *pfnVirtualFreeEx)(HANDLE, PVOID, SIZE_T, ULONG);
typedef PVOID(WINAPI *pfnMapViewOfFile3)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, void *, ULONG);

#elif defined(__APPLE__)
#include <stdio.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#else
// Linux / POSIX
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#endif

#include "handle_table.h"

typedef struct {
    uint8_t *base;
    uint32_t capacity;
#if defined(__wasm__)
    int dummy;
#elif defined(_WIN32)
    HANDLE mapping_handle;
    int is_placeholder;
#elif defined(__APPLE__)
    int is_mach_vm;
#else
    int shm_fd;
#endif
} wing_page_ring_t;

#define WING_PAGE_RING_MAX_SLOTS 1024u
static wing_hslot_t g_page_ring_slots[WING_PAGE_RING_MAX_SLOTS];
static wing_htable_t g_page_ring_table = {WING_HT_LOCK_INIT, WING_PAGE_RING_MAX_SLOTS, 1u, 0u, g_page_ring_slots};

static void page_ring_free_resources(wing_page_ring_t *ring) {
    if (!ring) return;
    if (ring->base) {
#if defined(__wasm__)
        free(ring->base);
#elif defined(_WIN32)
        UnmapViewOfFile(ring->base);
        UnmapViewOfFile(ring->base + ring->capacity);
        if (ring->mapping_handle) {
            CloseHandle(ring->mapping_handle);
        }
#elif defined(__APPLE__)
        if (ring->is_mach_vm) {
            vm_deallocate(mach_task_self(), (vm_address_t)ring->base, 2 * (vm_size_t)ring->capacity);
        } else {
            munmap(ring->base, 2 * (size_t)ring->capacity);
        }
#else
        munmap(ring->base, 2 * (size_t)ring->capacity);
#endif
    }
    free(ring);
}

static int32_t page_ring_publish(wing_page_ring_t *ring, uint32_t cap, uint64_t *out_handle, uint32_t *out_capacity) {
    uint64_t h = wing_ht_insert(&g_page_ring_table, ring);
    if (h == 0) {
        page_ring_free_resources(ring);
        return -1;
    }
    *out_handle = h;
    *out_capacity = cap;
    return 0;
}

static uint32_t align_ring_capacity(uint32_t req) {
#if defined(__wasm__)
    const uint32_t gran = 65536; // WebAssembly 64 KB linear memory page size
#elif defined(_WIN32)
    const uint32_t gran = 65536; // Windows 64 KB allocation granularity
#elif defined(__APPLE__)
    const uint32_t gran = 16384; // Apple Silicon 16 KB page size safe ceiling
#else
    const uint32_t gran = 65536; // 64 KB for Linux huge page / standard page harmony
#endif
    if (req < gran) return gran;
    return ((req + gran - 1) / gran) * gran;
}

int32_t wing_page_ring_create(uint32_t min_capacity, uint64_t *out_handle, uint32_t *out_capacity) {
    if (!out_handle || !out_capacity || min_capacity == 0 || min_capacity > 0x7FFF0000u) return -1;
    uint32_t cap = align_ring_capacity(min_capacity);

    wing_page_ring_t *ring = (wing_page_ring_t *)calloc(1, sizeof(wing_page_ring_t));
    if (!ring) return -1;
    ring->capacity = cap;

#if defined(__wasm__)
    // In WebAssembly, hardware MMU remapping is unavailable.
    // Allocate 2 * cap in linear memory and maintain mirrored writes.
    ring->base = (uint8_t *)calloc(2 * (size_t)cap, 1);
    if (!ring->base) {
        free(ring);
        return -1;
    }
    return page_ring_publish(ring, cap, out_handle, out_capacity);

#elif defined(_WIN32)
    HMODULE hKb = GetModuleHandleW(L"kernelbase.dll");
    pfnVirtualAlloc2 pVirtualAlloc2 = (pfnVirtualAlloc2)(void *)GetProcAddress(hKb, "VirtualAlloc2");
    pfnVirtualFreeEx pVirtualFreeEx = (pfnVirtualFreeEx)(void *)GetProcAddress(hKb, "VirtualFreeEx");
    pfnMapViewOfFile3 pMapViewOfFile3 = (pfnMapViewOfFile3)(void *)GetProcAddress(hKb, "MapViewOfFile3");

    HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, cap, NULL);
    if (!hMap) {
        free(ring);
        return -1;
    }
    ring->mapping_handle = hMap;

    if (pVirtualAlloc2 && pVirtualFreeEx && pMapViewOfFile3) {
        PVOID ph = pVirtualAlloc2(GetCurrentProcess(), NULL, 2 * (SIZE_T)cap, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
                                  PAGE_NOACCESS, NULL, 0);
        if (ph) {
            if (!pVirtualFreeEx(GetCurrentProcess(), ph, cap, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
                VirtualFree(ph, 0, MEM_RELEASE);
            } else {
                PVOID v1 = pMapViewOfFile3(hMap, GetCurrentProcess(), ph, 0, cap, MEM_REPLACE_PLACEHOLDER,
                                           PAGE_READWRITE, NULL, 0);
                PVOID v2 = v1 ? pMapViewOfFile3(hMap, GetCurrentProcess(), (char *)ph + cap, 0, cap,
                                                MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0)
                              : NULL;
                if (v1 && v2 && v2 == (char *)v1 + cap) {
                    ring->base = (uint8_t *)ph;
                    ring->is_placeholder = 1;
                    return page_ring_publish(ring, cap, out_handle, out_capacity);
                }
                if (v1) {
                    UnmapViewOfFile(v1);
                } else {
                    VirtualFree(ph, 0, MEM_RELEASE);
                }
                if (v2) {
                    UnmapViewOfFile(v2);
                } else {
                    VirtualFree((char *)ph + cap, 0, MEM_RELEASE);
                }
            }
        }
    }

    // Fallback: VirtualAlloc reserve/release + MapViewOfFileEx
    for (int i = 0; i < 16; i++) {
        PVOID p = VirtualAlloc(NULL, 2 * (SIZE_T)cap, MEM_RESERVE, PAGE_NOACCESS);
        if (!p) continue;
        VirtualFree(p, 0, MEM_RELEASE);
        PVOID v1 = MapViewOfFileEx(hMap, FILE_MAP_ALL_ACCESS, 0, 0, cap, p);
        PVOID v2 = MapViewOfFileEx(hMap, FILE_MAP_ALL_ACCESS, 0, 0, cap, (char *)p + cap);
        if (v1 == p && v2 == (char *)p + cap) {
            ring->base = (uint8_t *)p;
            ring->is_placeholder = 0;
            return page_ring_publish(ring, cap, out_handle, out_capacity);
        }
        if (v1) UnmapViewOfFile(v1);
        if (v2) UnmapViewOfFile(v2);
    }

    CloseHandle(hMap);
    free(ring);
    return -1;

#elif defined(__APPLE__)
    mach_port_t self = mach_task_self();
    vm_address_t addr = 0;
    kern_return_t kr = vm_allocate(self, &addr, 2 * (vm_size_t)cap, VM_FLAGS_ANYWHERE);
    if (kr == KERN_SUCCESS) {
        vm_address_t target = addr + cap;
        vm_prot_t cur_prot, max_prot;
        kr = vm_remap(self, &target, cap, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, self, addr, FALSE, &cur_prot,
                      &max_prot, VM_INHERIT_SHARE);
        if (kr == KERN_SUCCESS && target == addr + cap) {
            ring->base = (uint8_t *)addr;
            ring->is_mach_vm = 1;
            return page_ring_publish(ring, cap, out_handle, out_capacity);
        }
        vm_deallocate(self, addr, 2 * (vm_size_t)cap);
    }
    free(ring);
    return -1;

#else
    // Linux: memfd_create + mmap
    int fd = -1;
#if defined(__NR_memfd_create)
    fd = (int)syscall(__NR_memfd_create, "goose_vring", 0);
#endif
    if (fd < 0) {
        static uint64_t g_shm_seq = 0;
#if defined(_MSC_VER) && !defined(__clang__)
        uint64_t seq = (uint64_t)InterlockedIncrement64((volatile LONG64 *)&g_shm_seq);
#else
        uint64_t seq = __atomic_add_fetch(&g_shm_seq, 1ULL, __ATOMIC_RELAXED);
#endif
        char shm_name[64];
        snprintf(shm_name, sizeof(shm_name), "/goose_vring_%d_%llu", (int)getpid(), (unsigned long long)seq);
        fd = shm_open(shm_name, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            shm_unlink(shm_name);
        }
    }
    if (fd < 0) {
        free(ring);
        return -1;
    }

    if (ftruncate(fd, cap) != 0) {
        close(fd);
        free(ring);
        return -1;
    }

    void *addr = mmap(NULL, 2 * (size_t)cap, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (addr == MAP_FAILED) {
        close(fd);
        free(ring);
        return -1;
    }

    void *v1 = mmap(addr, cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
    void *v2 = mmap((char *)addr + cap, cap, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
    close(fd);

    if (v1 != addr || v2 != (char *)addr + cap) {
        munmap(addr, 2 * (size_t)cap);
        free(ring);
        return -1;
    }

    ring->base = (uint8_t *)addr;
    ring->shm_fd = -1;
    return page_ring_publish(ring, cap, out_handle, out_capacity);
#endif
}

void wing_page_ring_destroy(uint64_t handle) {
    wing_hslot_t *slot = NULL;
    wing_page_ring_t *ring = (wing_page_ring_t *)wing_ht_take_for_close(&g_page_ring_table, handle, &slot);
    if (!ring) return;
    page_ring_free_resources(ring);
    wing_ht_finish_close(slot);
}

int64_t wing_page_ring_peek(uint64_t handle, uint64_t head_offset, wing_bytes_rw dst) {
    if (!handle || !dst.data || dst.len <= 0) return 0;
    wing_hslot_t *slot = NULL;
    wing_page_ring_t *ring = (wing_page_ring_t *)wing_ht_acquire(&g_page_ring_table, handle, &slot);
    if (!ring || !ring->base || ring->capacity == 0) {
        wing_ht_release(slot);
        return -1;
    }

    size_t to_read = (size_t)dst.len;
    if (to_read > ring->capacity) {
        to_read = ring->capacity;
    }

    uint32_t off = (uint32_t)(head_offset % ring->capacity);
    // Mirrored mapping guarantees [base + off ... base + off + to_read] is valid contiguous virtual memory!
    memcpy(dst.data, ring->base + off, to_read);
    wing_ht_release(slot);
    return (int64_t)to_read;
}

int64_t wing_page_ring_write(uint64_t handle, uint64_t tail_offset, wing_bytes_ro src) {
    if (!handle || !src.data || src.len <= 0) return 0;
    wing_hslot_t *slot = NULL;
    wing_page_ring_t *ring = (wing_page_ring_t *)wing_ht_acquire(&g_page_ring_table, handle, &slot);
    if (!ring || !ring->base || ring->capacity == 0) {
        wing_ht_release(slot);
        return -1;
    }

    size_t cap = (size_t)ring->capacity;
    const uint8_t *src_ptr = src.data;
    size_t to_write = (size_t)src.len;
    uint64_t eff_tail = tail_offset;
    if (to_write > cap) {
        size_t skip = to_write - cap;
        src_ptr += skip;
        eff_tail += (uint64_t)skip;
        to_write = cap;
    }

    uint32_t off = (uint32_t)(eff_tail % ring->capacity);
    // Mirrored mapping guarantees [base + off ... base + off + to_write] is contiguous virtual memory.
    memcpy(ring->base + off, src_ptr, to_write);
#if defined(__wasm__)
    if ((size_t)off + to_write > cap) {
        size_t first = cap - (size_t)off;
        size_t wrapped = to_write - first;
        memcpy(ring->base + cap + off, ring->base + off, first);
        memcpy(ring->base, ring->base + cap, wrapped);
    } else {
        memcpy(ring->base + cap + off, ring->base + off, to_write);
    }
#endif
    wing_ht_release(slot);
    return src.len;
}

static int32_t page_ring_recv_locked(wing_page_ring_t *ring, uint64_t tail_offset, uint32_t max_len, int64_t sock_fd,
                                     uint32_t timeout_ms) {
    if (!ring->base || ring->capacity == 0) return -1;

    uint32_t to_recv = max_len;
    if (to_recv > ring->capacity) {
        to_recv = ring->capacity;
    }

    uint32_t off = (uint32_t)(tail_offset % ring->capacity);
    uint8_t *dst = ring->base + off;

#if defined(__wasm__)
    wing_bytes_rw buf = {dst, (int64_t)to_recv};
    int32_t res = wing_tcp_recv(sock_fd, buf, timeout_ms);
    if (res > 0) {
        if ((size_t)off + (size_t)res > ring->capacity) {
            size_t first = ring->capacity - (size_t)off;
            size_t wrapped = (size_t)res - first;
            memcpy(ring->base + ring->capacity + off, ring->base + off, first);
            memcpy(ring->base, ring->base + ring->capacity, wrapped);
        } else {
            memcpy(ring->base + ring->capacity + off, ring->base + off, (size_t)res);
        }
    }
    return res;
#elif defined(_WIN32)
    SOCKET s = (SOCKET)sock_fd;
    if (timeout_ms > 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000U);
        tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel == 0) return -2;
        if (sel < 0) return -1;
    }
    int win_len = (to_recv > (uint32_t)INT_MAX) ? INT_MAX : (int)to_recv;
    int res = recv(s, (char *)dst, win_len, 0);
    if (res < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAETIMEDOUT) return -2;
        return -1;
    }
    return (int32_t)res;
#else
    if (timeout_ms > 0) {
        struct timespec ts_start;
        int has_clock = (clock_gettime(CLOCK_MONOTONIC, &ts_start) == 0);
        int64_t deadline_ms =
            has_clock ? (int64_t)ts_start.tv_sec * 1000 + (int64_t)(ts_start.tv_nsec / 1000000L) + (int64_t)timeout_ms
                      : 0;
        int pr = 0;
        for (;;) {
            int rem_ms = timeout_ms > (uint32_t)INT_MAX ? INT_MAX : (int)timeout_ms;
            if (has_clock) {
                struct timespec ts_now;
                if (clock_gettime(CLOCK_MONOTONIC, &ts_now) == 0) {
                    int64_t now_ms = (int64_t)ts_now.tv_sec * 1000 + (int64_t)(ts_now.tv_nsec / 1000000L);
                    int64_t diff = deadline_ms - now_ms;
                    if (diff <= 0) return -2;
                    rem_ms = diff > (int64_t)INT_MAX ? INT_MAX : (int)diff;
                }
            }
            struct pollfd pfd;
            pfd.fd = (int)sock_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            pr = poll(&pfd, 1, rem_ms);
            if (pr < 0 && errno == EINTR) {
                if (!has_clock) return -2;
                continue;
            }
            break;
        }
        if (pr == 0) return -2;
        if (pr < 0) return -1;
    }
    size_t req_len = (to_recv > (uint32_t)INT32_MAX) ? (size_t)INT32_MAX : (size_t)to_recv;
    ssize_t res = 0;
    do {
        res = recv((int)sock_fd, dst, req_len, 0);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    return (int32_t)res;
#endif
}

int32_t wing_page_ring_recv(uint64_t handle, uint64_t tail_offset, uint32_t max_len, int64_t sock_fd,
                            uint32_t timeout_ms) {
    if (!handle || sock_fd < 0 || max_len == 0) return -1;
#if !defined(_WIN32) && !defined(__wasm__)
    if (sock_fd > (int64_t)INT_MAX) return -1;
#endif
    wing_hslot_t *slot = NULL;
    wing_page_ring_t *ring = (wing_page_ring_t *)wing_ht_acquire(&g_page_ring_table, handle, &slot);
    if (!ring) {
        wing_ht_release(slot);
        return -1;
    }
    int32_t res = page_ring_recv_locked(ring, tail_offset, max_len, sock_fd, timeout_ms);
    wing_ht_release(slot);
    return res;
}
