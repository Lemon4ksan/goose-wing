#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""
Static architecture DAG enforcer for goose-wing.

Verifies that lower and middle protocol layers form a strict acyclic DAG with
zero upward or cross-engine leaks, and that the sans-IO TLS core has zero
dependency on net.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Explicit allowed cross-package imports per layer (std, crypto, and self are always allowed).
ALLOWED_DEPS: dict[str, set[str]] = {
    "core": {"json", "os"},
    "rfc": {"core"},
    "h1": {"core"},
    "dns": {"core", "rfc"},
    "security": {"core", "rfc"},
    "spar": {"core", "rfc"},
    "http": {"core", "rfc", "json"},
    "net": {"core", "rfc", "dns", "os"},
    "cookie": {"core", "rfc", "http", "json"},
    "http2": {"core", "rfc", "http"},
    "http3": {"core", "rfc", "http", "quic"},
    "auth": {"core", "rfc", "json", "security", "http", "tls"},
    "quic": {"core", "rfc", "security", "tls"},
    "fingerprint": {"core", "rfc", "http", "http2"},
}

# Strict internal dependency DAG inside spar/ (1 file -> 1 system, zero cycles).
SPAR_INTERNAL_DEPS: dict[str, set[str]] = {
    "molt": set(),
    "nest": {"molt"},
    "airbrake": set(),
    "quill": set(),
    "effect": {"quill"},
    "h1": {"quill", "effect", "airbrake"},
    "hpack": {"quill", "effect"},
    "h2": {"quill", "effect", "airbrake", "hpack"},
    "proxy": {"quill", "effect", "h1", "h2"},
    "tunnel": {"quill", "effect", "h1", "h2", "proxy"},
}

# Ratchet baseline for upper packages (frozen at 3f1a8c0e; no new cross-package edge allowed).
TOP_LAYER_ALLOWED_DEPS: dict[str, set[str]] = {
    "wire": {"core", "http", "http2", "http3", "net", "rfc"},
    "proxy": {"core", "http", "http2", "net", "rfc", "security", "tls", "wire"},
    "realtime": {"core", "http", "net", "os", "rfc", "security", "wire"},
    "grpc": {"client", "core", "http", "http2", "json", "net", "rfc", "server", "tls", "wire"},
    "server": {
        "auth",
        "core",
        "http",
        "http2",
        "http3",
        "net",
        "quic",
        "realtime",
        "rfc",
        "security",
        "slice_pool",
        "tls",
        "wire",
    },
    "client": {
        "auth",
        "cookie",
        "core",
        "dns",
        "fingerprint",
        "http",
        "http2",
        "http3",
        "json",
        "net",
        "os",
        "quic",
        "realtime",
        "rfc",
        "security",
        "tls",
        "wire",
    },
}

# Only these explicit socket/FD adapter files inside tls/ may import net.
TLS_NET_ADAPTER_FILES: set[str] = {
    "tls/backend_net_transport.goose",
    "tls/backend_transport_internal.goose",
    "tls/client_handshake.goose",
    "tls/server_handshake.goose",
    "tls/session_net.goose",
    "tls/session_net_internal.goose",
    "tls/stream.goose",
}

TLS_SANS_IO_ALLOWED: set[str] = {"core", "rfc", "os"}
TLS_NET_ADAPTER_ALLOWED: set[str] = {"core", "rfc", "os", "net"}

# Only this explicit transport adapter file inside wire/ may import net.
WIRE_NET_ADAPTER_FILES: set[str] = {
    "wire/h1_exchange.goose",
}
WIRE_SANS_IO_ALLOWED: set[str] = {"core", "rfc", "http", "http2", "http3"}
WIRE_NET_ADAPTER_ALLOWED: set[str] = {"core", "rfc", "http", "http2", "http3", "net"}

# Only these explicit engine adapter files inside grpc/ may import net, tls, client, or server.
GRPC_ENGINE_ADAPTER_FILES: set[str] = {
    "grpc/client.goose",
    "grpc/server.goose",
    "grpc/server_dispatch_internal.goose",
}
GRPC_PURE_ALLOWED: set[str] = {"core", "rfc", "http", "http2", "json", "wire"}
GRPC_ENGINE_ADAPTER_ALLOWED: set[str] = {
    "core",
    "rfc",
    "http",
    "http2",
    "json",
    "wire",
    "net",
    "tls",
    "client",
    "server",
}

IMPORT_RE = re.compile(r"^\s*import\s+([a-zA-Z0-9_]+)(?:\.|\s*;)")
SPAR_INTERNAL_IMPORT_RE = re.compile(r"^\s*import\s+(?:\.|spar\.)([a-zA-Z0-9_]+)(?:\.|\s*;)")


def _check_spar_internal_dag(root: Path) -> list[str]:
    violations: list[str] = []
    spar_dir = root / "spar"
    if not spar_dir.is_dir():
        return violations

    graph: dict[str, set[str]] = {mod: set() for mod in SPAR_INTERNAL_DEPS}
    for path in sorted(spar_dir.glob("*.goose")):
        rel = path.relative_to(root).as_posix()
        mod = path.stem
        if mod not in SPAR_INTERNAL_DEPS:
            violations.append(
                f"{rel}: unregistered module '{mod}' in spar/ (add to SPAR_INTERNAL_DEPS)"
            )
            continue
        allowed = SPAR_INTERNAL_DEPS[mod]
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = SPAR_INTERNAL_IMPORT_RE.match(line)
            if not m:
                continue
            target = m.group(1)
            if target == mod:
                continue
            graph[mod].add(target)
            if target not in allowed:
                violations.append(
                    f"{rel}:{lineno}: forbidden spar internal import '{target}' in '{mod}' "
                    f"(allowed: {sorted(allowed)})"
                )

    # Reject every cycle in the spar internal DAG.
    color: dict[str, int] = {node: 0 for node in graph}
    stack: list[str] = []

    def dfs(node: str) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt not in color:
                continue
            if color[nxt] == 1:
                idx = stack.index(nxt)
                cycle = " -> ".join([*stack[idx:], nxt])
                violations.append(f"Cycle detected in spar internal DAG: {cycle}")
            elif color[nxt] == 0:
                dfs(nxt)
        stack.pop()
        color[node] = 2

    for node in sorted(graph):
        if color[node] == 0:
            dfs(node)

    return violations


def _check_pkg_adapter_boundary(
    root: Path,
    pkg: str,
    adapter_files: set[str],
    pure_allowed: set[str],
    adapter_allowed: set[str],
    pure_role: str,
    adapter_role: str,
) -> list[str]:
    violations: list[str] = []
    pkg_dir = root / pkg
    if not pkg_dir.is_dir():
        return violations
    for path in sorted(pkg_dir.rglob("*.goose")):
        rel = path.relative_to(root).as_posix()
        allowed = adapter_allowed if rel in adapter_files else pure_allowed
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = IMPORT_RE.match(line)
            if not m:
                continue
            target = m.group(1)
            if target in ("std", "crypto", pkg):
                continue
            if target not in allowed:
                role = adapter_role if rel in adapter_files else pure_role
                violations.append(
                    f"{rel}:{lineno}: forbidden import '{target}' in {role} "
                    f"(allowed: {sorted(allowed)})"
                )
    return violations


def _check_top_layer_ratchet(root: Path) -> list[str]:
    violations: list[str] = []
    for pkg, allowed in TOP_LAYER_ALLOWED_DEPS.items():
        pkg_dir = root / pkg
        if not pkg_dir.is_dir():
            continue
        for path in sorted(pkg_dir.rglob("*.goose")):
            rel = path.relative_to(root).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                m = IMPORT_RE.match(line)
                if not m:
                    continue
                target = m.group(1)
                if target in ("std", "crypto", pkg):
                    continue
                if target not in allowed:
                    violations.append(
                        f"{rel}:{lineno}: new forbidden import '{target}' in ratcheted "
                        f"layer '{pkg}' (baseline: {sorted(allowed)})"
                    )
    return violations


def check_layer_dag() -> list[str]:
    violations: list[str] = []
    graph: dict[str, set[str]] = {pkg: set() for pkg in ALLOWED_DEPS}

    for pkg, allowed in ALLOWED_DEPS.items():
        pkg_dir = ROOT / pkg
        if not pkg_dir.is_dir():
            continue
        for path in sorted(pkg_dir.rglob("*.goose")):
            rel = path.relative_to(ROOT).as_posix()
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                m = IMPORT_RE.match(line)
                if not m:
                    continue
                target = m.group(1)
                if target in ("std", "crypto", pkg):
                    continue
                if target in ALLOWED_DEPS:
                    graph[pkg].add(target)
                if target not in allowed:
                    violations.append(
                        f"{rel}:{lineno}: forbidden import '{target}' in layer '{pkg}' "
                        f"(allowed: {sorted(allowed)})"
                    )

    # Enforce strict sans-IO / adapter boundaries inside tls/, wire/, and grpc/.
    violations.extend(
        _check_pkg_adapter_boundary(
            ROOT,
            "tls",
            TLS_NET_ADAPTER_FILES,
            TLS_SANS_IO_ALLOWED,
            TLS_NET_ADAPTER_ALLOWED,
            "tls-sans-io",
            "tls-net-adapter",
        )
    )
    violations.extend(
        _check_pkg_adapter_boundary(
            ROOT,
            "wire",
            WIRE_NET_ADAPTER_FILES,
            WIRE_SANS_IO_ALLOWED,
            WIRE_NET_ADAPTER_ALLOWED,
            "wire-sans-io",
            "wire-net-adapter",
        )
    )
    violations.extend(
        _check_pkg_adapter_boundary(
            ROOT,
            "grpc",
            GRPC_ENGINE_ADAPTER_FILES,
            GRPC_PURE_ALLOWED,
            GRPC_ENGINE_ADAPTER_ALLOWED,
            "grpc-pure",
            "grpc-engine-adapter",
        )
    )

    # Detect cycles across all checked packages (DFS)
    color: dict[str, int] = {node: 0 for node in graph}
    stack: list[str] = []

    def dfs(node: str) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if color.get(nxt, 0) == 1:
                idx = stack.index(nxt)
                cycle = " -> ".join([*stack[idx:], nxt])
                violations.append(f"Cycle detected in layer DAG: {cycle}")
            elif color.get(nxt, 0) == 0:
                dfs(nxt)
        stack.pop()
        color[node] = 2

    for node in sorted(graph):
        if color[node] == 0:
            dfs(node)

    violations.extend(_check_spar_internal_dag(ROOT))
    violations.extend(_check_top_layer_ratchet(ROOT))
    return violations


def main() -> int:
    violations = check_layer_dag()
    if violations:
        print(
            f"[DAG REJECTED] Found {len(violations)} architecture layer violation(s):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print(
        f"[DAG PASSED] Strict acyclic layer DAG verified across {len(ALLOWED_DEPS)} packages, "
        f"pure sans-IO TLS/wire/grpc cores, {len(SPAR_INTERNAL_DEPS)} acyclic spar/ internal "
        f"module(s), and {len(TOP_LAYER_ALLOWED_DEPS)} top-layer ratchet package(s)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
