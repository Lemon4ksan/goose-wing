#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Build and run the standalone global-free wing_spar white-box fuzz harness.

Compiles tests/fuzz/spar_fuzz_entry.goose via `goose build -O2`, relying on
wing_spar.build (which links only shim/core_base.c with zero goose-crypto).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_SEED = 0x5A17F02212345678
DEFAULT_ITERS = 256
DEFAULT_TUNNEL_SEEDS = 64
DEFAULT_TIMEOUT = 120.0
U64_MAX = 0xFFFFFFFFFFFFFFFF
FORBIDDEN_BUILD_TOKENS = ("goose-crypto", "tls_backend.c", "shim/simd.c")


def parse_u64_seed(raw: str) -> int:
    """Parse a decimal or 0x-prefixed hexadecimal u64 seed string."""
    text = raw.strip()
    if not text:
        raise argparse.ArgumentTypeError("seed must not be empty")
    try:
        val = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid u64 seed: {raw!r}") from exc
    if val < 0 or val > U64_MAX:
        raise argparse.ArgumentTypeError(f"seed out of u64 range: {raw!r}")
    return val


def parse_pos_int(raw: str) -> int:
    """Parse a strictly positive integer argument."""
    try:
        val = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {raw!r}") from exc
    if val < 1:
        raise argparse.ArgumentTypeError(f"value must be >= 1: {val}")
    return val


def parse_pos_float(raw: str) -> float:
    """Parse a strictly positive floating-point timeout."""
    try:
        val = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float: {raw!r}") from exc
    if val <= 0.0:
        raise argparse.ArgumentTypeError(f"timeout must be > 0: {val}")
    return val


def verify_spar_build_sidecar(repo_root: Path) -> None:
    """Fail closed if wing_spar.build is missing or pulls crypto/SIMD shims."""
    sidecar = repo_root / "wing_spar.build"
    if not sidecar.is_file():
        raise RuntimeError(f"missing build sidecar: {sidecar}")
    active_lines = [
        line.split("//", 1)[0]
        for line in sidecar.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("//")
    ]
    text = "\n".join(active_lines)
    if "shim/core_base.c" not in text:
        raise RuntimeError("wing_spar.build does not reference shim/core_base.c")
    for token in FORBIDDEN_BUILD_TOKENS:
        if token in text:
            raise RuntimeError(f"wing_spar.build must not reference {token}")


def build_spar_fuzz(repo_root: Path) -> Path:
    """Compile tests/fuzz/spar_fuzz_entry.goose with `goose build -O2`."""
    verify_spar_build_sidecar(repo_root)
    goose_bin = shutil.which("goose")
    if not goose_bin:
        raise RuntimeError("goose compiler not found on PATH")
    entry = repo_root / "tests" / "fuzz" / "spar_fuzz_entry.goose"
    if not entry.is_file():
        raise RuntimeError(f"missing fuzz entry: {entry}")
    out_dir = repo_root / ".lit" / "cache" / "fuzz"
    out_dir.mkdir(parents=True, exist_ok=True)
    exe_name = "spar_fuzz_entry.exe" if os.name == "nt" else "spar_fuzz_entry"
    exe_path = out_dir / exe_name
    cmd = [goose_bin, "build", "-O2", "-o", str(exe_path), str(entry.relative_to(repo_root))]
    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        if res.stdout:
            sys.stdout.write(res.stdout)
        if res.stderr:
            sys.stderr.write(res.stderr)
        raise RuntimeError(f"goose build failed with exit code {res.returncode}")
    return exe_path


def run_spar_fuzz(
    exe_path: Path,
    repo_root: Path,
    seed: int,
    iters: int,
    tunnel_seeds: int,
    timeout: float,
) -> int:
    """Execute the compiled wing_spar fuzz binary with a strict wall-clock timeout."""
    cmd = [
        str(exe_path),
        "--seed",
        f"0x{seed:x}",
        "--iters",
        str(iters),
        "--tunnel-seeds",
        str(tunnel_seeds),
    ]
    try:
        res = subprocess.run(cmd, cwd=repo_root, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        sys.stderr.write(f"spar fuzz timed out after {timeout}s (seed=0x{seed:x} iters={iters})\n")
        return 124
    return res.returncode


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and run the standalone wing_spar white-box fuzz harness.",
    )
    parser.add_argument(
        "--iters",
        type=parse_pos_int,
        default=DEFAULT_ITERS,
        help=f"Mutation iterations per fuzz target (default: {DEFAULT_ITERS}).",
    )
    parser.add_argument(
        "--seed",
        type=parse_u64_seed,
        default=DEFAULT_SEED,
        help=f"Initial u64 WyRand seed in decimal or 0x hex (default: 0x{DEFAULT_SEED:x}).",
    )
    parser.add_argument(
        "--tunnel-seeds",
        type=parse_pos_int,
        default=DEFAULT_TUNNEL_SEEDS,
        help=f"Randomized Tunnel ChaosConfig seed count (default: {DEFAULT_TUNNEL_SEEDS}).",
    )
    parser.add_argument(
        "--build-only",
        action="store_true",
        help="Compile tests/fuzz/spar_fuzz_entry.goose without executing it.",
    )
    parser.add_argument(
        "--timeout",
        type=parse_pos_float,
        default=DEFAULT_TIMEOUT,
        help=f"Execution timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo_root = Path(__file__).resolve().parent.parent
    try:
        exe_path = build_spar_fuzz(repo_root)
    except RuntimeError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    if args.build_only:
        print(f"built {exe_path}")
        return 0
    return run_spar_fuzz(
        exe_path=exe_path,
        repo_root=repo_root,
        seed=args.seed,
        iters=args.iters,
        tunnel_seeds=args.tunnel_seeds,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
