#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""
h3spec (RFC 9114 HTTP/3 & RFC 9000 QUIC conformance) runner for `goose-wing`.

In `--local` mode, launches `tools/http3/server.goose` over live loopback UDP
and executes encrypted QUIC v1/v2 + TLS 1.3 + HTTP/3 protocol error-handling
probes (invalid QUIC version >= 1200B, undersized Initial < 1200B, forbidden
HTTP/2 SETTINGS, duplicate SETTINGS, DATA before HEADERS, malformed
varint/frame length, GREASE tolerance) alongside native `http3::Connection`
unidirectional/critical-stream probes (`H3_STREAM_CREATION_ERROR`,
`H3_CLOSED_CRITICAL_STREAM`, `H3_MISSING_SETTINGS`).

In `--docker` mode, orchestrates `kazu-yamamoto/h3spec` against `http3-server`
via `tools/h3spec/docker-compose.yml`.
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import os
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

if (
    isinstance(sys.stdout, io.TextIOWrapper)
    and sys.stdout.encoding
    and sys.stdout.encoding.lower() != "utf-8"
):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if (
    isinstance(sys.stderr, io.TextIOWrapper)
    and sys.stderr.encoding
    and sys.stderr.encoding.lower() != "utf-8"
):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

SUITE_DIR = Path(__file__).resolve().parent
ROOT_DIR = SUITE_DIR.parent.parent
TOOLS_DIR = ROOT_DIR / "tools"
BIN_DIR = TOOLS_DIR / "bin"
PROBE_SRC = SUITE_DIR / "udp_probe.goose"
PROBE_EXE = BIN_DIR / ("h3spec_udp_probe.exe" if sys.platform == "win32" else "h3spec_udp_probe")

QUIC_VERSION_1 = 0x00000001
QUIC_VERSION_2 = 0x6B3343CF


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ensure_probe_binary(force_rebuild: bool = False) -> Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    if (
        not force_rebuild
        and PROBE_EXE.is_file()
        and PROBE_EXE.stat().st_mtime >= PROBE_SRC.stat().st_mtime
    ):
        return PROBE_EXE

    print(f"[*] Building native h3spec UDP probe: {PROBE_SRC} -> {PROBE_EXE}...")
    env = os.environ.copy()
    opt_flag = "-O2"
    if sys.platform == "win32":
        opt_flag = "-O0"
        if "GOOSE_CC" not in env:
            stack_cc = ROOT_DIR / "tools" / "gcc_stack.bat"
            if stack_cc.is_file():
                env["GOOSE_CC"] = str(stack_cc)
    cmd = ["goose", "build", str(PROBE_SRC), "-o", str(PROBE_EXE), opt_flag]
    res = subprocess.run(
        cmd, check=False, cwd=str(ROOT_DIR), capture_output=True, text=True, env=env
    )
    if res.returncode != 0:
        print(f"[!] Failed to build h3spec UDP probe:", file=sys.stderr)
        if res.stdout:
            print(res.stdout, file=sys.stderr)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        sys.exit(1)
    print(f"[+] Successfully built {PROBE_EXE.name}")
    return PROBE_EXE


def _build_quic_initial(version: int, total_size: int) -> tuple[bytes, bytes]:
    scid = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    dcid = b"\x88\x77\x66\x55\x44\x33\x22\x11"
    pkt = bytearray([0xC0])
    pkt.extend(struct.pack(">I", version))
    pkt.append(len(dcid))
    pkt.extend(dcid)
    pkt.append(len(scid))
    pkt.extend(scid)
    pkt.append(0)
    pkt.append(10)
    pkt.append(1)
    pkt.extend(b"0123456789")
    if len(pkt) < total_size:
        pkt.extend(b"\x00" * (total_size - len(pkt)))
    return bytes(pkt[:total_size]), scid


def _udp_exchange(
    sock: socket.socket,
    addr: tuple[str, int],
    payload: bytes,
    timeout: float = 0.5,
) -> bytes | None:
    sock.settimeout(timeout)
    sock.sendto(payload, addr)
    try:
        data, _ = sock.recvfrom(4096)
        return data
    except TimeoutError:
        return None


def _is_valid_vn_with_v1_v2(vn_res: bytes | None, expected_scid: bytes) -> bool:
    if vn_res is None or len(vn_res) < 7 + len(expected_scid):
        return False
    if (vn_res[0] & 0x80) == 0 or struct.unpack(">I", vn_res[1:5])[0] != 0:
        return False
    dcid_len = vn_res[5]
    if dcid_len != len(expected_scid) or vn_res[6 : 6 + dcid_len] != expected_scid:
        return False
    scid_off = 6 + dcid_len
    if scid_off >= len(vn_res):
        return False
    scid_len = vn_res[scid_off]
    vers_off = scid_off + 1 + scid_len
    rem = vn_res[vers_off:]
    if len(rem) < 8 or (len(rem) % 4) != 0:
        return False
    versions = {
        struct.unpack(">I", rem[i : i + 4])[0] for i in range(0, len(rem), 4)
    }
    return QUIC_VERSION_1 in versions and QUIC_VERSION_2 in versions


def _run_probe_get(probe_exe: Path, host: str, port: int, path: str) -> tuple[bool, str]:
    res = subprocess.run(
        [str(probe_exe), "get", host, str(port), path],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=20.0,
        check=False,
    )
    out = (res.stdout or "").strip()
    return res.returncode == 0 and out.startswith("GET_OK\t200\t"), out


def run_live_udp_probes(host: str, port: int, probe_exe: Path) -> tuple[int, int]:
    passed = 0
    failed = 0
    addr = (host, port)

    def check(ok: bool, name: str, detail: str = "") -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  [PASS] [udp   ] {name:42s} {detail}")
        else:
            failed += 1
            print(f"  [FAIL] [udp   ] {name:42s} {detail}")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # 1. Invalid QUIC version (>= 1200B per RFC 9000 §6.1) -> Version Negotiation advertising v1 & v2
        vn_pkt, scid = _build_quic_initial(0x5A5A5A5A, 1200)
        vn_res = _udp_exchange(sock, addr, vn_pkt, timeout=1.5)
        check(
            _is_valid_vn_with_v1_v2(vn_res, scid),
            "invalid_quic_version_negotiation",
            "-> Version Negotiation 0x00000000 (v1+v2)",
        )

        # 2-3. Undersized QUIC Initial (< 1200B: 512B and 1199B) -> silently discarded
        for bad_len in (512, 1199):
            short_init, _ = _build_quic_initial(QUIC_VERSION_1, bad_len)
            short_res = _udp_exchange(sock, addr, short_init, timeout=0.25)
            check(short_res is None, f"undersized_initial_{bad_len}b_discarded", "-> discarded")

        # 4-9, 11-17, 20-21. Real encrypted QUIC v1/v2 + HTTP/3 wire probes
        enc_res = subprocess.run(
            [str(probe_exe), "h3spec", host, str(port)],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=60.0,
            check=False,
        )
        probe_lines = [
            ln.strip().split("\t")
            for ln in (enc_res.stdout or "").splitlines()
            if ln.startswith("PROBE\t")
        ]
        if enc_res.returncode != 0 or len(probe_lines) != 15:
            check(
                False,
                "encrypted_quic_h3_probe_driver",
                f"rc={enc_res.returncode} count={len(probe_lines)} err={enc_res.stderr!r}",
            )
        else:
            for cols in probe_lines:
                name = cols[1]
                verdict = cols[2] == "PASS"
                detail = cols[3] if len(cols) > 3 else ""
                check(verdict, name, detail)

        # 10. Malformed varint / overlong frame length -> dropped safely, encrypted GET / stays healthy
        r_varint = _udp_exchange(sock, addr, b"\x01\x40", timeout=0.25)
        r_overlen = _udp_exchange(sock, addr, b"\x01\x3f\x00\x00", timeout=0.25)
        ok_get, get_out = _run_probe_get(probe_exe, host, port, "/")
        check(
            r_varint is None
            and r_overlen is None
            and ok_get
            and "Hello from goose-wing HTTP/3!" in get_out,
            "malformed_varint_and_overlong_frame_len",
            "-> dropped + encrypted GET / 200 OK",
        )

        # 18. Unknown QUIC version 0xFACEB00C (1200B) -> Version Negotiation advertising v1 & v2
        vn_fb, scid_fb = _build_quic_initial(0xFACEB00C, 1200)
        vn_fb_res = _udp_exchange(sock, addr, vn_fb, timeout=1.5)
        check(
            _is_valid_vn_with_v1_v2(vn_fb_res, scid_fb),
            "invalid_quic_version_0xfaceb00c_negotiation",
            "-> Version Negotiation 0x00000000 (v1+v2)",
        )

        # 19. Tiny garbage 1-byte datagrams dropped cleanly, followed by encrypted GET /api/info
        r_g1 = _udp_exchange(sock, addr, b"\x7f", timeout=0.25)
        r_g2 = _udp_exchange(sock, addr, b"\x00", timeout=0.25)
        ok_info, info_out = _run_probe_get(probe_exe, host, port, "/api/info")
        check(
            r_g1 is None
            and r_g2 is None
            and ok_info
            and "goose-wing" in info_out,
            "tiny_garbage_dgram_resilience",
            "-> dropped + encrypted GET /api/info 200 OK",
        )

    return passed, failed


def run_native_h3_connection_probes(rebuild: bool = False) -> tuple[int, int]:
    qir_mod = _load_module("qir_runner_for_h3spec", TOOLS_DIR / "quic_interop" / "runner.py")
    exe = qir_mod.ensure_endpoint_binary(force_rebuild=rebuild)
    res = subprocess.run(
        [str(exe), "h3spec-probe"],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    if res.returncode != 0:
        print(f"[!] h3spec-probe failed ({res.returncode}): {res.stderr}", file=sys.stderr)
        return 0, 1

    passed = 0
    failed = 0
    for line in res.stdout.splitlines():
        cols = line.strip().split("\t")
        if len(cols) >= 4 and cols[0] == "H3SPEC_PROBE":
            name, verdict, err_dec = cols[1], cols[2], int(cols[3])
            if verdict == "PASS":
                passed += 1
                print(f"  [PASS] [h3conn] {name:42s} -> err=0x{err_dec:04x}")
            else:
                failed += 1
                print(f"  [FAIL] [h3conn] {name:42s} -> err=0x{err_dec:04x}")
    return passed, failed


def main() -> None:
    parser = argparse.ArgumentParser(
        description="h3spec RFC 9114 / RFC 9000 conformance suite for goose-wing"
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Run live UDP QUIC/H3 probes against tools/http3/server.goose + native H3 FSM probes",
    )
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Run kazu-yamamoto/h3spec against tools/http3/server.goose via docker compose",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Target host for live UDP probes")
    parser.add_argument("--port", type=int, default=0, help="Target UDP port (0 = launch server)")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild Goose binaries")
    args = parser.parse_args()

    if args.docker:
        compose_file = SUITE_DIR / "docker-compose.yml"
        cmd = [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "up",
            "--build",
            "--abort-on-container-exit",
            "--exit-code-from",
            "h3spec-runner",
        ]
        sys.exit(subprocess.run(cmd, check=False, cwd=str(ROOT_DIR)).returncode)

    h3_mod = _load_module("http3_runner_for_h3spec", TOOLS_DIR / "http3" / "runner.py")
    probe_exe = ensure_probe_binary(force_rebuild=args.rebuild)
    print("\nExecuting h3spec RFC 9114 & RFC 9000 Conformance Probes...")
    total_pass = 0
    total_fail = 0

    if args.port > 0:
        p, f = run_live_udp_probes(args.host, args.port, probe_exe)
        total_pass += p
        total_fail += f
    else:
        srv_exe = h3_mod.ensure_server_binary(force_rebuild=args.rebuild)
        srv = h3_mod.NativeHttp3Server(srv_exe)
        port = srv.start()
        try:
            p, f = run_live_udp_probes("127.0.0.1", port, probe_exe)
            total_pass += p
            total_fail += f
        finally:
            srv.stop()

    p2, f2 = run_native_h3_connection_probes(rebuild=args.rebuild)
    total_pass += p2
    total_fail += f2

    total = total_pass + total_fail
    print(f"\nh3spec Conformance Completed: {total_pass}/{total} passed, {total_fail} failed.")
    sys.exit(0 if total_fail == 0 and total > 0 else 1)


if __name__ == "__main__":
    main()
