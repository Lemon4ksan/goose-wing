#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Thin goose-wing wrapper over `goose-dev lint-invariants --wing-rules`.

Preserves goose-wing's Rule 10 binary-protocol exemption (`core/io/*`, `tls/*`,
`quic/frames.goose` may accept `core::ByteCursor&`), which `goose-dev@v0.1.1`
does not yet configure via `[tool.goose-dev.lint]`.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from wing_common import goose_dev_cmd

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_SUMMARY_REJECT_RE = re.compile(r"^\[LINT REJECTED\] Found \d+ invariant violation\(s\)\.$")
_RULE10_BINARY_CURSOR_RE = re.compile(
    r"^\[LINT\]\s+(?:core/io(?:\.goose|/.*\.goose)|tls/.*\.goose|quic/frames\.goose):\d+"
    r"\s+->\s+Parser\s+'[^']+'\s+uses wrapper\s+'[^']*ByteCursor&'\.$"
)


def main(argv: list[str] | None = None) -> int:
    user_args = list(sys.argv[1:] if argv is None else argv)
    cmd = [*goose_dev_cmd(), "lint-invariants"]
    if "--wing-rules" not in user_args and "-h" not in user_args and "--help" not in user_args:
        cmd.append("--wing-rules")
    cmd.extend(user_args)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        sys.stderr.write(f"[LINT REJECTED] Failed to execute goose-dev ({cmd[0]}): {exc}\n")
        return 1

    if proc.returncode == 0:
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        return 0

    kept_lint: list[str] = []
    other_lines: list[str] = []
    exempt_count = 0

    for raw in proc.stdout.splitlines():
        plain = _ANSI_RE.sub("", raw).strip()
        if not plain:
            continue
        if _RULE10_BINARY_CURSOR_RE.match(plain):
            exempt_count += 1
            continue
        if plain.startswith("[LINT] "):
            kept_lint.append(plain)
            continue
        if _SUMMARY_REJECT_RE.match(plain):
            continue
        other_lines.append(plain)

    if exempt_count == 0:
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        return proc.returncode

    if not kept_lint and not other_lines and not proc.stderr.strip():
        sys.stdout.write(
            "[LINT PASSED] All code clarity, anti-aliasing, geometry, and history invariants satisfied.\n"
        )
        return 0

    for line in kept_lint:
        sys.stdout.write(f"{line}\n")
    for line in other_lines:
        sys.stdout.write(f"{line}\n")
    if kept_lint:
        sys.stdout.write(f"\n[LINT REJECTED] Found {len(kept_lint)} invariant violation(s).\n")
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
