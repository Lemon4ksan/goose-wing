#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/ci_select_tests.py.

Selects affected unit test suites (`tests/*_test.goose`) or LIT suites
(`tests/lit/*.goose`) for pull requests based on git diff paths.
Falls back to ALL suites whenever shared foundation layers (`core/`, `rfc/`,
`shim/`, `wing*.goose`, test tooling, or CI workflows) change or on `--all`.
"""

import argparse
import subprocess
import sys
from pathlib import Path

FULL_RUN_PREFIXES = (
    "core/",
    "rfc/",
    "shim/",
    "tools/test_runner.py",
    "scripts/test_lit.py",
    "scripts/ci_select_tests.py",
    ".github/workflows/ci.yml",
)

FULL_RUN_ROOT_FILES = (
    "core.goose",
    "core_base.goose",
    "rfc.goose",
    "wing.goose",
    "wing_auth.goose",
    "wing_base.goose",
    "wing_core.goose",
    "wing_dns.goose",
    "wing_h1.goose",
    "wing_h1_crypto.goose",
    "wing_http2.goose",
    "wing_spar.goose",
    "wing_tls.goose",
)

# Maps top-level package directory to comma-glob patterns for `tests/*_test.goose`.
UNIT_MAP: dict[str, list[str]] = {
    "auth": ["auth*", "security_*", "wave*"],
    "cli": ["client_pipeline_test.goose", "server_pipeline_test.goose"],
    "client": ["client_*", "compat_*", "http1_*", "http_cache_*", "cookie_*", "security_*", "wave*"],
    "cookie": ["cookie_*", "client_pipeline_test.goose", "security_*", "wave*"],
    "dns": ["net_*", "client_pipeline_test.goose", "security_*"],
    "fingerprint": ["fingerprint_*", "tls_*", "client_pipeline_test.goose"],
    "grpc": ["grpc_*", "http2_*", "wire_*", "wave*"],
    "h1": ["http1_*", "server_pipeline_test.goose", "client_pipeline_test.goose", "wire_*", "wave*"],
    "http": ["http*", "client_*", "server_*", "wire_*", "security_*", "wave*"],
    "http2": ["http2_*", "grpc_*", "wire_*", "client_pipeline_test.goose", "server_pipeline_test.goose", "wave*"],
    "http3": ["http3_*", "quic_*", "wire_*", "wave*"],
    "net": ["net_*", "client_*", "server_*", "signal_*", "security_*", "wave*"],
    "proxy": ["net_proxy_*", "server_*", "http1_*", "security_*", "wave*"],
    "quic": ["quic_*", "http3_*", "tls_*", "wave*"],
    "realtime": ["websocket_*", "compat_uwebsockets_*", "client_pipeline_test.goose", "server_pipeline_test.goose"],
    "security": ["security_*", "cookie_*", "client_pipeline_test.goose", "server_pipeline_test.goose", "wave*"],
    "server": ["server_*", "http1_*", "http2_*", "net_proxy_*", "security_*", "wave*"],
    "spar": ["http1_*", "http2_*", "wire_*", "net_proxy_*"],
    "tls": ["tls_*", "crypto_*", "quic_*", "security_*", "client_pipeline_test.goose", "wave*"],
    "wire": ["wire_*", "http1_*", "http2_*", "http3_*", "grpc_*", "server_*", "client_*"],
}

# Maps top-level package directory to glob patterns for `tests/lit/*.goose`.
LIT_MAP: dict[str, list[str]] = {
    "auth": [
        "lit_auth*",
        "verify_acme*",
        "verify_rfc7520*",
        "verify_regression_crypto_auth*",
        "verify_security_audit*",
    ],
    "cli": ["verify_wing_cli*"],
    "client": [
        "lit_client*",
        "verify_client*",
        "verify_live_*",
        "verify_streaming*",
        "verify_code_scan_2026*",
        "verify_dns_rebinding*",
        "verify_prerelease*",
    ],
    "cookie": ["lit_cookie*", "lit_client*", "verify_code_scan_2026*", "verify_security_audit*"],
    "dns": ["lit_dns*", "verify_dns_*", "verify_hsts_and_dot*"],
    "fingerprint": ["lit_tls*", "verify_client_control*", "verify_server_control*"],
    "grpc": ["lit_grpc*", "verify_code_scan_2026*"],
    "h1": ["lit_http1*", "verify_vulkan_h1*", "verify_code_scan_2026*", "verify_regression_protocol_smuggler*"],
    "http": [
        "lit_http1*",
        "verify_http_*",
        "verify_header_*",
        "verify_hsts*",
        "verify_code_scan_2026*",
        "verify_streaming_body_digest*",
        "verify_ufcs_*",
        "verify_regression_protocol_smuggler*",
    ],
    "http2": ["lit_http2*", "verify_http2*", "verify_tls13_h2*", "verify_proxy_h2*"],
    "http3": ["lit_http3*", "verify_http3*", "verify_live_encrypted_h3*", "verify_code_scan_2026*"],
    "net": [
        "lit_dns*",
        "verify_code_scan_2026*",
        "verify_async_io*",
        "verify_dst*",
        "verify_goose_io*",
        "verify_io_*",
        "verify_ipv6*",
        "verify_udp*",
        "verify_undici*",
        "verify_virtual_transport*",
        "verify_reactor*",
        "verify_proxy_tunnels*",
    ],
    "proxy": ["lit_grpc_and_proxy*", "verify_proxy*", "verify_code_scan_2026*"],
    "quic": ["lit_quic*", "verify_quic*", "verify_tls_quic*", "verify_live_encrypted_h3*"],
    "realtime": ["lit_websocket*", "verify_live_ws_sse*"],
    "security": ["lit_server_and_security*", "verify_edge_rate_limiter*", "verify_security_audit*"],
    "server": [
        "lit_server*",
        "verify_server*",
        "verify_reactor*",
        "verify_dynamic_pso*",
        "verify_pipeline_gzip*",
        "verify_regression_app_builder*",
        "verify_checkfree_ingress*",
        "verify_engine_api*",
        "verify_solid_composition*",
    ],
    "spar": ["verify_spar_*"],
    "tls": [
        "lit_tls*",
        "lit_asn1*",
        "verify_tls*",
        "verify_bogo*",
        "verify_pem*",
        "verify_rfc8448*",
        "verify_streaming_and_tls*",
        "verify_client_server_tls*",
        "verify_crypto_constant_time*",
        "verify_pure_goose_ports*",
    ],
    "wire": ["lit_wire*", "verify_wire*", "verify_checkfree_ingress*", "verify_vulkan_h1*"],
}


def changed_files(base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def needs_full_run(files: list[str]) -> bool:
    if not files:
        return True
    for path in files:
        if path in FULL_RUN_ROOT_FILES or path.endswith(".build"):
            return True
        if any(path.startswith(pfx) for pfx in FULL_RUN_PREFIXES):
            return True
    return False


def select_patterns(mode: str, files: list[str], force_all: bool) -> str:
    all_pat = "*_test.goose" if mode == "unit" else "*"
    if force_all or needs_full_run(files):
        return all_pat

    pkg_map = UNIT_MAP if mode == "unit" else LIT_MAP
    selected: list[str] = []
    seen: set[str] = set()

    def add(pat: str) -> None:
        if pat not in seen:
            seen.add(pat)
            selected.append(pat)

    for path in files:
        if mode == "unit" and path.startswith("tests/") and path.endswith("_test.goose"):
            add(Path(path).name)
            continue
        if mode == "lit" and path.startswith("tests/lit/") and path.endswith(".goose"):
            name = Path(path).name
            if name != "wire_kit.goose":
                add(name)
            continue
        if "/" not in path and path.endswith(".goose"):
            stem = path[:-6]
            top = "spar" if path == "wing_spar.goose" else stem
        else:
            top = path.split("/", 1)[0]
        if top in pkg_map:
            for pat in pkg_map[top]:
                add(pat)

    return ",".join(selected) if selected else "NONE"


def main() -> int:
    parser = argparse.ArgumentParser(description="Select affected goose-wing CI tests")
    parser.add_argument("--mode", choices=["unit", "lit"], required=True)
    parser.add_argument("--base", default="", help="Git base ref/SHA for PR diff")
    parser.add_argument("--all", action="store_true", help="Force full suite selection")
    args = parser.parse_args()

    files = [] if args.all or not args.base else changed_files(args.base)
    print(select_patterns(args.mode, files, args.all))
    return 0


if __name__ == "__main__":
    sys.exit(main())
