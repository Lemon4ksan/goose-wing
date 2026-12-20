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

IMPORT_RE = re.compile(r"^\s*import\s+([a-zA-Z0-9_]+)(?:\.|\s*;)")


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

    # Enforce strict sans-IO boundary inside tls/
    tls_dir = ROOT / "tls"
    for path in sorted(tls_dir.rglob("*.goose")):
        rel = path.relative_to(ROOT).as_posix()
        allowed = TLS_NET_ADAPTER_ALLOWED if rel in TLS_NET_ADAPTER_FILES else TLS_SANS_IO_ALLOWED
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = IMPORT_RE.match(line)
            if not m:
                continue
            target = m.group(1)
            if target in ("std", "crypto", "tls"):
                continue
            if target not in allowed:
                role = "tls-net-adapter" if rel in TLS_NET_ADAPTER_FILES else "tls-sans-io"
                violations.append(
                    f"{rel}:{lineno}: forbidden import '{target}' in {role} "
                    f"(allowed: {sorted(allowed)})"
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
        f"[DAG PASSED] Strict acyclic layer DAG verified across {len(ALLOWED_DEPS)} packages "
        "and pure sans-IO TLS core."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
