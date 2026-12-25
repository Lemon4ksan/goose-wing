#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/check_zero_bce.py.

Hard 0-BCE (bounds-check elimination) verification gate for all non-test
shipping `.goose` code in goose-wing. Runs `goose check --bce-lines` on
mapped `fn main()` entrypoints and rejects any kept bounds checks inside
shipping directories (`auth/`, `cli/`, `client/`, ..., `wire/` and root `.goose`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
from pathlib import Path

SHIPPING_PREFIXES = (
    "auth/",
    "cli/",
    "client/",
    "cookie/",
    "core/",
    "dns/",
    "fingerprint/",
    "grpc/",
    "h1/",
    "http/",
    "http2/",
    "http3/",
    "net/",
    "proxy/",
    "quic/",
    "realtime/",
    "rfc/",
    "security/",
    "server/",
    "spar/",
    "tls/",
    "wire/",
)

NON_SHIPPING_PREFIXES = (
    "tests/",
    "examples/",
    "bench/",
    "tools/",
    "vendor/",
    ".gemini/",
    "swarm/",
)

PACKAGE_TARGETS: dict[str, list[str]] = {
    "auth": ["tests/unit/auth/auth_test.goose", "tests/unit/auth/auth_deep_test.goose"],
    "cli": ["cli/main.goose"],
    "client": ["tests/unit/app/client_pipeline_test.goose", "tests/unit/app/compat_curl_test.goose"],
    "cookie": ["tests/unit/auth/cookie_test.goose"],
    "dns": ["tests/unit/net/net_transport_test.goose", "tests/unit/app/client_pipeline_test.goose"],
    "fingerprint": ["tests/unit/net/fingerprint_test.goose"],
    "grpc": ["tests/unit/net/grpc_test.goose"],
    "h1": ["tests/unit/http/http1_test.goose", "tests/unit/app/server_pipeline_test.goose"],
    "http": [
        "tests/unit/http/http1_test.goose",
        "tests/unit/http/http_cache_test.goose",
        "tests/unit/http/http_multipart_test.goose",
        "tests/unit/http/http_ohttp_test.goose",
        "tests/unit/app/client_pipeline_test.goose",
        "tests/unit/app/server_pipeline_test.goose",
    ],
    "http2": ["tests/unit/http/http2_test.goose", "tests/unit/security/wave4_security_audit_test.goose"],
    "http3": ["tests/unit/http/http3_test.goose"],
    "net": [
        "tests/unit/net/net_tcp_test.goose",
        "tests/unit/net/net_transport_test.goose",
        "tests/unit/net/net_proxy_test.goose",
        "tests/unit/app/fuzz_test.goose",
        "bench/driver_accel_benchmark.goose",
    ],
    "proxy": ["tests/unit/net/net_proxy_test.goose", "tests/unit/security/wave4_security_audit_test.goose"],
    "quic": ["tests/unit/net/quic_test.goose"],
    "realtime": [
        "tests/unit/net/websocket_test.goose",
        "tests/unit/app/compat_uwebsockets_test.goose",
        "tests/unit/app/server_pipeline_test.goose",
    ],
    "rfc": [
        "tests/unit/http/http1_test.goose",
        "tests/unit/http/http2_test.goose",
        "tests/unit/http/http_cache_test.goose",
    ],
    "security": [
        "tests/unit/security/security_perimeter_test.goose",
        "tests/unit/security/security_cve_test.goose",
        "tests/unit/security/wave4_security_audit_test.goose",
    ],
    "server": ["tests/unit/app/server_pipeline_test.goose"],
    "spar": ["wing_spar.goose"],
    "tls": [
        "tests/unit/tls/tls_test.goose",
        "tests/unit/tls/tls_advanced_test.goose",
        "tests/unit/tls/tls_crypto_pki_test.goose",
    ],
    "wire": [
        "tests/unit/http/wire_deep_test.goose",
        "tests/unit/http/http1_test.goose",
        "tests/unit/http/http2_test.goose",
    ],
}

CORE_SUBDIR_TARGETS: dict[str, list[str]] = {
    "bytes": ["tests/unit/core/core_bytes_url_test.goose", "tests/unit/core/core_primitives_test.goose"],
    "compress": [
        "tests/unit/core/core_compress_test.goose",
        "tests/unit/core/core_compress_deep_test.goose",
        "tests/unit/core/core_url_compress_edges_test.goose",
    ],
    "crypto": ["tests/unit/core/core_crypto_test.goose", "tests/unit/core/crypto_aead_test.goose"],
    "io": [
        "tests/unit/core/core_io_deep_test.goose",
        "tests/unit/core/core_time_io_test.goose",
        "tests/unit/core/core_memory_test.goose",
    ],
    "math": ["tests/unit/core/core_ufcs_sync_math_test.goose", "tests/unit/core/core_primitives_test.goose"],
    "time": ["tests/unit/core/core_time_io_test.goose"],
    "ufcs": ["tests/unit/core/core_ufcs_sync_math_test.goose"],
    "url": [
        "tests/unit/core/core_url_test.goose",
        "tests/unit/core/core_bytes_url_test.goose",
        "tests/unit/core/core_url_compress_edges_test.goose",
    ],
}

ROOT_TARGETS: dict[str, list[str]] = {
    "wing_auth.goose": PACKAGE_TARGETS["auth"],
    "wing_dns.goose": PACKAGE_TARGETS["dns"],
    "wing_h1.goose": PACKAGE_TARGETS["h1"],
    "wing_http2.goose": PACKAGE_TARGETS["http2"],
    "wing_spar.goose": ["wing_spar.goose"],
    "wing_tls.goose": PACKAGE_TARGETS["tls"],
    "core.goose": [
        "tests/unit/core/core_primitives_test.goose",
        "tests/unit/http/http1_test.goose",
        "tests/unit/auth/auth_test.goose",
        "tests/unit/app/client_pipeline_test.goose",
        "tests/unit/app/server_pipeline_test.goose",
        "tests/unit/tls/tls_test.goose",
    ],
    "rfc.goose": [
        "tests/unit/core/core_primitives_test.goose",
        "tests/unit/http/http1_test.goose",
        "tests/unit/auth/auth_test.goose",
        "tests/unit/app/client_pipeline_test.goose",
        "tests/unit/app/server_pipeline_test.goose",
        "tests/unit/tls/tls_test.goose",
    ],
    "wing.goose": [
        "tests/unit/core/core_primitives_test.goose",
        "tests/unit/http/http1_test.goose",
        "tests/unit/auth/auth_test.goose",
        "tests/unit/app/client_pipeline_test.goose",
        "tests/unit/app/server_pipeline_test.goose",
        "tests/unit/tls/tls_test.goose",
    ],
}

BCE_LINE_RE = re.compile(r"^bce-line:\s+(.+?):(\d+):\s+\d+\s+elided,\s+(\d+)\s+kept\s*$")
FN_MAIN_RE = re.compile(r"^\s*fn\s+main\s*\(", re.MULTILINE)

_FILE_LINE_CACHE: dict[str, list[str]] = {}


def normalize_rel_path(repo: Path, raw_path: str) -> str:
    norm = raw_path.strip().replace("\\", "/")
    if not norm:
        return ""
    repo_posix = repo.resolve().as_posix().rstrip("/") + "/"
    if os.name == "nt":
        if norm.lower().startswith(repo_posix.lower()):
            return norm[len(repo_posix) :]
    elif norm.startswith(repo_posix):
        return norm[len(repo_posix) :]
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_shipping_goose_file(rel: str) -> bool:
    norm = rel.strip().replace("\\", "/")
    if not norm or not norm.endswith(".goose"):
        return False
    if norm.startswith(("/", "../")) or Path(norm).is_absolute():
        return False
    if norm.startswith(NON_SHIPPING_PREFIXES):
        return False
    return "/" not in norm or norm.startswith(SHIPPING_PREFIXES)


def get_source_lines(repo: Path, rel: str) -> list[str]:
    cached = _FILE_LINE_CACHE.get(rel)
    if cached is not None:
        return cached
    target = repo / rel
    if not target.is_file():
        lines: list[str] = []
    else:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    _FILE_LINE_CACHE[rel] = lines
    return lines


def get_source_line(repo: Path, rel: str, lineno: int) -> str:
    lines = get_source_lines(repo, rel)
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def is_known_stdlib_builtin_bce(repo: Path, rel: str, lineno: int) -> bool:
    if rel != "cli/main.goose":
        return False
    return get_source_line(repo, rel, lineno) == "let argv = args();"


def staged_files(repo: Path) -> list[str]:
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        return []
    return [line.strip().replace("\\", "/") for line in res.stdout.splitlines() if line.strip()]


def collect_targets_for_shipping_files(repo: Path, files: list[str]) -> list[str]:
    targets: list[str] = []
    seen: set[str] = set()

    def add_target(candidate: str) -> None:
        if candidate not in seen and (repo / candidate).is_file():
            seen.add(candidate)
            targets.append(candidate)

    all_core_targets: list[str] = []
    for subdir_list in CORE_SUBDIR_TARGETS.values():
        for entry in subdir_list:
            if entry not in all_core_targets:
                all_core_targets.append(entry)

    for rel in files:
        if "/" not in rel:
            for candidate in ROOT_TARGETS.get(rel, ROOT_TARGETS["wing.goose"]):
                add_target(candidate)
            continue
        parts = rel.split("/")
        pkg = parts[0]
        if pkg == "core":
            if len(parts) >= 3 and parts[1] in CORE_SUBDIR_TARGETS:
                candidates = CORE_SUBDIR_TARGETS[parts[1]]
            else:
                candidates = all_core_targets
            for candidate in candidates:
                add_target(candidate)
            continue
        for candidate in PACKAGE_TARGETS.get(pkg, []):
            add_target(candidate)

    return targets


def collect_all_targets(repo: Path) -> list[str]:
    targets: list[str] = []
    for p in sorted(repo.rglob("*.goose")):
        rel = p.relative_to(repo).as_posix()
        if rel.startswith(("vendor/", ".gemini/", "swarm/")):
            continue
        if "/" not in rel or rel == "cli/main.goose":
            targets.append(rel)
            continue
        if rel.startswith(("bench/", "examples/", "tests/")) and "/helpers/" not in rel:
            if not rel.startswith(("tests/lit/", "tests/flights/")):
                targets.append(rel)
            continue
        if rel.startswith("tools/"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            if FN_MAIN_RE.search(txt):
                targets.append(rel)
    return sorted(set(targets))


def run_bce_check(
    repo: Path,
    target: str,
    offline: bool,
) -> tuple[str, int, str, dict[tuple[str, int], int]]:
    cmd = ["goose", "check"]
    if offline:
        cmd.append("--offline")
    cmd.extend(["--bce-lines", target])

    res = subprocess.run(
        cmd,
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = "\n".join(part for part in (res.stdout, res.stderr) if part)
    hits: dict[tuple[str, int], int] = {}
    for line in output.splitlines():
        m = BCE_LINE_RE.match(line.strip())
        if not m:
            continue
        kept = int(m.group(3))
        if kept <= 0:
            continue
        rel = normalize_rel_path(repo, m.group(1))
        lineno = int(m.group(2))
        if not is_shipping_goose_file(rel):
            continue
        if is_known_stdlib_builtin_bce(repo, rel, lineno):
            continue
        key = (rel, lineno)
        hits[key] = hits.get(key, 0) + kept
    return target, res.returncode, output, hits


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enforce hard 0-BCE gate across non-test shipping .goose code"
    )
    parser.add_argument("--staged", action="store_true", help="Check staged shipping files")
    parser.add_argument("--files", nargs="+", default=[], help="Explicit .goose files to check")
    parser.add_argument("--all", action="store_true", help="Scan all main entrypoints across repo")
    parser.add_argument("--jobs", "-j", type=int, default=None, help="Worker thread count")
    parser.add_argument("--online", action="store_true", help="Omit --offline when invoking goose")
    parser.add_argument("--repo", type=Path, default=None, help="Override repository root path")
    args = parser.parse_args()

    repo = (args.repo or Path(__file__).resolve().parent.parent).resolve()

    if args.all:
        targets = collect_all_targets(repo)
        jobs = args.jobs if args.jobs is not None else min(os.cpu_count() or 4, 4)
    else:
        raw_files = args.files if args.files else staged_files(repo)
        shipping = [
            rel for raw in raw_files if is_shipping_goose_file(rel := normalize_rel_path(repo, raw))
        ]
        if not shipping:
            print("[ZERO-BCE SKIPPED] No non-test shipping .goose files to check.")
            return 0
        targets = collect_targets_for_shipping_files(repo, shipping)
        if not targets:
            print("[ZERO-BCE SKIPPED] No non-test shipping .goose files to check.")
            return 0
        jobs = args.jobs if args.jobs is not None else 1

    jobs = max(1, jobs)
    offline = not args.online

    results: list[tuple[str, int, str, dict[tuple[str, int], int]]] = []
    if jobs == 1 or len(targets) == 1:
        for target in targets:
            results.append(run_bce_check(repo, target, offline))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
            results = list(ex.map(lambda t: run_bce_check(repo, t, offline), targets))

    failed = [(target, rc, out) for target, rc, out, _ in results if rc != 0]
    if failed:
        for target, rc, out in failed:
            print(f"[ZERO-BCE ERROR] goose check failed for {target} (exit {rc}):", file=sys.stderr)
            if out.strip():
                print(out.strip(), file=sys.stderr)
        return 1

    aggregated: dict[tuple[str, int], tuple[int, list[str]]] = {}
    for target, _, _, hits in results:
        for key, kept in hits.items():
            cur_kept, cur_targets = aggregated.get(key, (0, []))
            if target not in cur_targets:
                cur_targets.append(target)
            aggregated[key] = (cur_kept + kept, cur_targets)

    if aggregated:
        files_hit: set[str] = set()
        total_kept = 0
        for (rel, lineno), (kept, hit_targets) in sorted(aggregated.items()):
            files_hit.add(rel)
            total_kept += kept
            src_line = get_source_line(repo, rel, lineno)
            print(f"  {rel}:{lineno}: {kept} kept (via {', '.join(hit_targets)})")
            if src_line:
                print(f"    {src_line}")
        print(
            f"[ZERO-BCE REJECTED] Found {total_kept} kept bounds check(s) "
            f"across {len(files_hit)} non-test shipping file(s)."
        )
        return 1

    print(
        f"[ZERO-BCE PASSED] 0 kept bounds checks across {len(targets)} target(s) "
        "(non-test shipping code)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
