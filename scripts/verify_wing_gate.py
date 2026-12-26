#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/verify_wing_gate.py.

Verification gate for goose-wing code.
Runs formatting, static typecheck, hardware complexity gate (goose-lit),
and optional test suites.
"""

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from wing_common import configure_goose_cc, find_or_build_goose_lit

_MAIN_FN_RE = re.compile(r"^\s*(?:pub\s+)?fn\s+main\s*\(", re.MULTILINE)


def resolve_typecheck_entry(root: Path, target_path: Path) -> Path:
    """Resolve the package entry root for Phase 1 `goose check` of a target file."""
    resolved_root = root.resolve()
    resolved_target = target_path.resolve()
    if resolved_target.parent == resolved_root:
        return target_path

    try:
        src_text = target_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        src_text = ""
    if _MAIN_FN_RE.search(src_text):
        return target_path

    try:
        rel = resolved_target.relative_to(resolved_root).as_posix()
    except ValueError:
        return target_path

    tool_cfg: dict = {}
    pyproject = resolved_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            with pyproject.open("rb") as fp:
                data = tomllib.load(fp)
            raw_tool = data.get("tool", {}).get("goose-dev", {})
            if isinstance(raw_tool, dict):
                tool_cfg = raw_tool
        except (OSError, tomllib.TOMLDecodeError):
            tool_cfg = {}

    ev_cfg = tool_cfg.get("evolve") if isinstance(tool_cfg.get("evolve"), dict) else {}
    entry_map = ev_cfg.get("entry_map") if isinstance(ev_cfg.get("entry_map"), dict) else {}
    for prefix, entry_rel in entry_map.items():
        if (
            isinstance(prefix, str)
            and isinstance(entry_rel, str)
            and (rel == prefix or rel.startswith(prefix.rstrip("/") + "/"))
        ):
            cand = resolved_root / entry_rel
            if cand.is_file():
                return cand

    bce_cfg = tool_cfg.get("bce") if isinstance(tool_cfg.get("bce"), dict) else {}
    non_shipping = bce_cfg.get("non_shipping_prefixes")
    if isinstance(non_shipping, list) and any(
        isinstance(p, str) and rel.startswith(p.rstrip("/") + "/") for p in non_shipping
    ):
        return target_path

    default_entry = ev_cfg.get("default_entry", "wing.goose")
    if isinstance(default_entry, str):
        cand = resolved_root / default_entry
        if cand.is_file():
            return cand
    wing_fallback = resolved_root / "wing.goose"
    if wing_fallback.is_file():
        return wing_fallback
    return target_path


def print_colored(text: str, color: str = "") -> None:
    colors = {
        "red": "\033[31m",
        "yellow": "\033[33m",
        "green": "\033[32m",
        "cyan": "\033[36m",
        "reset": "\033[0m",
    }
    if sys.stdout.isatty():
        sys.stdout.write(f"{colors.get(color, '')}{text}{colors['reset']}\n")
    else:
        sys.stdout.write(f"{text}\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Goose-wing Hardware Complexity & Verification Gate"
    )
    parser.add_argument("target_file", nargs="?", default="", help="Path to .goose source file")
    parser.add_argument(
        "--target-file", dest="opt_target", default="", help="Path to .goose source file"
    )
    parser.add_argument("--max-gcrap", type=int, default=25, help="Maximum allowable G-CRAP score")
    parser.add_argument("--cov-profile", type=str, default="", help="Optional real .gcrap-cov profile path")
    parser.add_argument("--require-cov", action="store_true", help="Fail if no real coverage profile is loaded")
    parser.add_argument("--lit-script", type=str, default="", help="Optional .goose LIT test suite")
    parser.add_argument(
        "--test-suite", type=str, default="", help="Optional .goose test suite to compile & run"
    )
    args = parser.parse_args()

    target = args.target_file or args.opt_target
    if not target:
        print_colored("Error: Target file must be specified.", "red")
        return 1

    root = Path(__file__).resolve().parent.parent
    target_path = Path(target)
    if not target_path.is_absolute():
        target_path = root / target_path

    if not target_path.exists():
        print_colored(f"Error: Target file does not exist: {target_path}", "red")
        return 1

    print(f"Verifying {target_path}")
    if args.cov_profile:
        print(f"Ceiling: G-CRAP {args.max_gcrap}, coverage profile {args.cov_profile}")
    else:
        print(f"Ceiling: G-CRAP {args.max_gcrap}, static mode (unless .litconfig cov_profile exists)")

    # Phase 1: Format and typecheck
    print("\nPhase 1: Format and typecheck")
    fmt_res = subprocess.run(
        ["goose", "format", "--check", str(target_path)], capture_output=True, text=True
    )
    if fmt_res.returncode != 0:
        print_colored(f"Formatting error in {target_path}.", "red")
        if fmt_res.stdout or fmt_res.stderr:
            sys.stdout.write(fmt_res.stdout + fmt_res.stderr)
        print_colored(f"Run 'goose format {target_path}' to fix whitespace and styling.", "yellow")
        return 1

    check_entry = resolve_typecheck_entry(root, target_path)
    if check_entry.resolve() != target_path.resolve():
        rel_entry = check_entry.resolve().relative_to(root.resolve()).as_posix()
        print(f"  Checking {target_path.name} via package entry {rel_entry}...")
    chk_res = subprocess.run(
        ["goose", "check", str(check_entry)], cwd=root, capture_output=True, text=True
    )
    if chk_res.returncode != 0:
        print_colored(f"Typecheck failed in {target_path} (entry: {check_entry}).", "red")
        if chk_res.stdout or chk_res.stderr:
            sys.stdout.write(chk_res.stdout + chk_res.stderr)
        return 1

    print_colored("  Format and typecheck passed.", "green")

    # Phase 2: Hardware complexity gate via goose-lit
    print(f"\nPhase 2: Complexity gate (ceiling: {args.max_gcrap})")
    try:
        lit_bin = find_or_build_goose_lit(root)
        gate_cmd = [str(lit_bin), "gate", str(target_path), str(args.max_gcrap)]
        if args.cov_profile:
            gate_cmd.extend(["--cov", args.cov_profile])
        if args.require_cov:
            gate_cmd.append("--require-cov")
        gate_res = subprocess.run(gate_cmd, text=True)
        if gate_res.returncode == 0:
            print_colored("  Complexity gate passed.", "green")
        else:
            print_colored(
                f"  Complexity gate rejected for {target_path} (exit {gate_res.returncode}).",
                "red",
            )
            return 1
    except (Exception, SystemExit) as exc:
        print_colored(f"Error: goose-lit not available ({exc}). Failing closed.", "red")
        return 1

    if not lit_bin or not lit_bin.exists():
        print_colored("Error: goose-lit binary path is missing. Failing closed.", "red")
        return 1

    # Phase 3: Optional LIT verification script
    if args.lit_script:
        lit_p = Path(args.lit_script)
        if not lit_p.is_absolute():
            lit_p = root / lit_p
        print(f"\nPhase 3: Executing LIT verification script: {lit_p}")
        if not lit_p.exists():
            print_colored(f"LIT verification script not found: {lit_p}", "red")
            return 1
        if lit_bin and lit_bin.exists():
            script_res = subprocess.run([str(lit_bin), str(lit_p)])
            if script_res.returncode != 0:
                print_colored(f"LIT verification script failed: {lit_p}", "red")
                return 1
            print_colored("  LIT verification passed.", "green")
        else:
            print_colored(f"Error: goose-lit runner not available to run {lit_p}.", "red")
            return 1

    # Phase 4: Optional test suite
    if args.test_suite:
        test_p = Path(args.test_suite)
        if not test_p.is_absolute():
            test_p = root / test_p
        print(f"\nPhase 4: Test suite ({test_p})")
        if not test_p.exists():
            print_colored(f"Test suite not found: {test_p}", "red")
            return 1

        bin_dir = root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        test_bin = bin_dir / ("gate_test_tmp.exe" if sys.platform == "win32" else "gate_test_tmp")

        env = os.environ.copy()
        configure_goose_cc(root, env)

        bld_res = subprocess.run(
            ["goose", "build", "-O2", "-o", str(test_bin), str(test_p)], env=env
        )
        if bld_res.returncode != 0:
            print_colored("Test compilation failed.", "red")
            return 1

        try:
            run_res = subprocess.run([str(test_bin)])
            if run_res.returncode != 0:
                print_colored(f"Test suite failed with exit code {run_res.returncode}.", "red")
                return 1
            print_colored("  Test suite passed.", "green")
        finally:
            if test_bin.exists():
                try:
                    test_bin.unlink()
                except OSError:
                    pass
    else:
        print("\nPhase 4: No test suite specified.")

    print_colored(f"\nAll verification checks passed for {target_path}.", "green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
