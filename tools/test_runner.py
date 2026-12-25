#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""
goose-wing Cross-Platform High-Performance Test Runner.

Provides parallel typechecking, compilation, and execution for all test suites
and examples across Windows, Linux, and macOS.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# Terminal color helpers
_IS_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _IS_TTY else text


def cyan(text: str) -> str:
    return _c(text, "36")


def green(text: str) -> str:
    return _c(text, "32")


def yellow(text: str) -> str:
    return _c(text, "33")


def red(text: str) -> str:
    return _c(text, "31")


def bold(text: str) -> str:
    return _c(text, "1")


def find_goose_binary() -> str:
    binary = shutil.which("goose")
    if binary:
        return binary
    # Common fallback paths
    home = Path.home()
    if platform.system() == "Windows":
        candidates = list(home.glob(".goose/*/goose.exe"))
        if candidates:
            return str(candidates[0])
    else:
        candidates = list(home.glob(".goose/*/goose"))
        if candidates:
            return str(candidates[0])
    return "goose"


def run_command(cmd: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return -1, "", f"Command not found: {cmd[0]}"


def _using_clutch(env: dict[str, str] | os._Environ[str] | None = None) -> bool:
    active = os.environ if env is None else env
    if active.get("GOOSE_NO_CLUTCH") == "1":
        return False
    explicit = active.get("GOOSE_CC", "").strip().lower()
    if explicit and explicit not in {"gcc", "gcc.exe"}:
        return "clutch" in explicit
    return shutil.which("clutch") is not None


def configure_goose_cc(root_dir: Path, env: dict[str, str] | os._Environ[str]) -> str:
    """Prefer clutch C-backend driver when present, else Windows gcc_noavx fallback."""
    cur = env.get("GOOSE_CC", "").strip()
    if cur and cur.lower() not in {"gcc", "gcc.exe"}:
        return cur
    if env.get("GOOSE_NO_CLUTCH") != "1":
        clutch_bin = shutil.which("clutch")
        if clutch_bin:
            env["GOOSE_CC"] = clutch_bin
            return clutch_bin
    if cur:
        return cur
    if platform.system() == "Windows":
        cc_win = root_dir / "tools" / "cc_windows.cmd"
        fallback = cc_win if cc_win.exists() else (root_dir / "tools" / "gcc_noavx.cmd")
        if fallback.exists():
            env["GOOSE_CC"] = str(fallback)
            return env["GOOSE_CC"]
    return ""


def default_worker_count() -> int:
    use_clutch = _using_clutch()
    cpu_cap = min(os.cpu_count() or 4, 4 if use_clutch else 8)
    avail_mb = 0
    if platform.system() == "Windows":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                avail_mb = int(min(stat.ullAvailPageFile, stat.ullAvailPhys + stat.ullAvailPageFile) // (1024 * 1024))
        except Exception:
            avail_mb = 0
    elif Path("/proc/meminfo").exists():
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemAvailable:"):
                    avail_mb = int(line.split()[1]) // 1024
                    break
        except Exception:
            avail_mb = 0

    if avail_mb > 0:
        # Clutch sharded compilation stays under ~450 MB per shard; monolithic GCC -O3 peaks near 2.2 GB.
        worker_mb = 1024 if use_clutch else 2200
        mem_cap = max(1, (avail_mb - 2048) // worker_mb)
        return max(1, min(cpu_cap, mem_cap))
    return cpu_cap


def main() -> int:
    parser = argparse.ArgumentParser(description="goose-wing Cross-Platform Test Runner")
    parser.add_argument(
        "-p",
        "--pattern",
        default="*_test.goose",
        help="Glob pattern(s) for test files in tests/unit/ (comma- or pipe-separated)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Only run goose check on core, wing, examples and tests",
    )
    parser.add_argument(
        "-f",
        "--fast",
        action="store_true",
        help="Fast local iteration: build with -O0 and skip examples/ check when -p filters tests",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Pass --debug to goose build (checked casts/overflows, unoptimized C)",
    )
    parser.add_argument(
        "--opt",
        choices=["-O0", "-O1", "-O2"],
        default=None,
        help="Goose inlining level (default: -O0 with --fast, otherwise -O2)",
    )
    parser.add_argument(
        "-r", "--release", action="store_true", help="Compile test suites with -O2 optimization"
    )
    parser.add_argument(
        "-k", "--keep-binaries", action="store_true", help="Keep generated test executables on disk"
    )
    parser.add_argument(
        "--lit", action="store_true", help="Execute Goose LIT native verification suites"
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=default_worker_count(),
        help="Maximum parallel compilation/check worker threads (memory- and CPU-aware default)",
    )
    parser.add_argument(
        "--shard",
        default="",
        help="Deterministic test shard K/N (1-based, e.g. 1/4)",
    )
    args = parser.parse_args()

    shard_idx = 0
    shard_total = 0
    if args.shard:
        parts = args.shard.split("/")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            print(red(f"Invalid --shard '{args.shard}' (expected K/N, e.g. 1/4)."))
            return 2
        shard_idx, shard_total = int(parts[0]), int(parts[1])
        if shard_total < 1 or shard_idx < 1 or shard_idx > shard_total:
            print(red(f"Invalid --shard '{args.shard}' (require 1 <= K <= N)."))
            return 2

    root_dir = Path(__file__).resolve().parent.parent
    tests_dir = root_dir / "tests"
    examples_dir = root_dir / "examples"

    core_file = root_dir / "core.goose"
    rfc_file = root_dir / "rfc.goose"
    wing_file = root_dir / "wing.goose"

    goose = find_goose_binary()

    # Prefer clutch when installed for sharded caching, else Windows gcc_noavx fallback.
    active_cc = configure_goose_cc(root_dir, os.environ)

    print(cyan(bold(" goose-wing test runner")))
    if active_cc:
        print(cyan(f" Compiler: {active_cc}"))

    total_steps = 2 if args.check_only else 3

    # 1. Typecheck core, rfc, wing and examples
    skip_examples = (args.fast and args.pattern != "*_test.goose") or shard_total > 0
    example_files = (
        []
        if skip_examples
        else sorted(examples_dir.glob("*.goose")) + sorted((root_dir / "tools").glob("*/*.goose"))
    )
    check_targets = [core_file, rfc_file, wing_file, *example_files]
    scope_desc = "core, rfc, wing" if skip_examples else f"core, rfc, wing, and {len(example_files)} examples"
    print(f"\n{yellow(f'[1/{total_steps}] Typechecking {scope_desc} ({args.jobs} workers)...')}")
    t0_core = time.perf_counter()

    def check_target(target: Path) -> tuple[str, int, str, str]:
        rel = target.relative_to(root_dir).as_posix()
        code, out, err = run_command([goose, "check", str(target)], cwd=root_dir)
        return rel, code, out, err

    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = [executor.submit(check_target, t) for t in check_targets]
        for fut in as_completed(futures):
            rel, code, out, err = fut.result()
            if code != 0:
                print(red(f"FATAL: goose check {rel} failed!"))
                if out:
                    print(yellow(out))
                if err:
                    print(red(err))
                return 1

    dt_core_ms = int((time.perf_counter() - t0_core) * 1000)
    print(green(f"  OK: {scope_desc} typechecked cleanly in {dt_core_ms}ms."))

    # 2. Discover test suites
    if not tests_dir.exists():
        print(red(f"Tests directory not found: {tests_dir}"))
        return 1

    raw_patterns = [p.strip() for p in re.split(r"[,|]", args.pattern) if p.strip()]
    if not raw_patterns:
        raw_patterns = ["*_test.goose"]
    pats = [p if ("*" in p or "?" in p) else f"*{p}*" for p in raw_patterns]

    excluded_dirs = {"lit", "flights", "fuzz"}
    all_test_files = [
        f
        for f in sorted(tests_dir.rglob("*.goose"))
        if not any(part in excluded_dirs for part in f.relative_to(tests_dir).parts)
        and f.name != "wasm_runner.goose"
        and any(fnmatch.fnmatch(f.name, p) for p in pats)
    ]

    if shard_total > 0:
        all_test_files = [f for i, f in enumerate(all_test_files) if i % shard_total == shard_idx - 1]
        print(cyan(f"Shard {shard_idx}/{shard_total}: selected {len(all_test_files)} test suite(s)."))

    if not all_test_files:
        print(
            yellow(
                f"No test files matching '{args.pattern}' (resolved: {pats}) found in {tests_dir}."
            )
        )
        return 0

    # 3. Check-only mode
    if args.check_only:
        print(
            f"\n{yellow(f'[2/2] Parallel typechecking {len(all_test_files)} suites ({args.jobs} workers)...')}"
        )
        t0_check = time.perf_counter()
        failed = 0

        def check_file(f: Path) -> tuple[Path, int, str, str]:
            c, o, e = run_command([goose, "check", str(f)], cwd=root_dir)
            return f, c, o, e

        with ThreadPoolExecutor(max_workers=args.jobs) as executor:
            futures = [executor.submit(check_file, f) for f in all_test_files]
            for fut in as_completed(futures):
                f, code, out, err = fut.result()
                if code != 0:
                    print(red(f"FATAL: goose check {f.name} failed!"))
                    if out:
                        print(yellow(out))
                    if err:
                        print(red(err))
                    failed += 1

        dt_check = time.perf_counter() - t0_check
        if failed > 0:
            print(red(f"\nTypecheck FAILED: {failed}/{len(all_test_files)} suites had errors."))
            return 1

        print(
            green(f"  OK: All {len(all_test_files)} suites typechecked cleanly in {dt_check:.2f}s.")
        )
        print(green(bold(f"\nTypecheck Complete: 100% Valid ({dt_check:.2f}s)")))
        return 0

    # 4. Parallel compilation
    opt_flag = args.opt if args.opt else ("-O0" if args.fast else "-O2")
    if args.release:
        opt_flag = "-O2"
    if opt_flag == "-O0" and _using_clutch():
        os.environ.setdefault("CLUTCH_OPT", "O0")
    debug_args = ["--debug"] if (args.debug and not args.release) else []
    mode_desc = f"{opt_flag} --debug" if debug_args else opt_flag
    exe_suffix = ".exe" if platform.system() == "Windows" else ""
    print(
        f"\n{yellow(f'[2/3] Compiling {len(all_test_files)} suites ({args.jobs} parallel workers, {mode_desc})...')}"
    )
    t0_build = time.perf_counter()

    build_results: list[tuple[Path, Path, int, str, str, float]] = []

    def _find_prof_hook() -> str | None:
        candidates = [
            root_dir.parent / "goose-lit" / "shim" / "prof_hook.h",
            Path.home() / ".goose" / "pkg" / "github.com" / "Lemon4ksan" / "goose-lit" / "shim" / "prof_hook.h",
        ]
        lit_exe = shutil.which("goose-lit")
        if lit_exe:
            candidates.append(Path(lit_exe).resolve().parent.parent / "shim" / "prof_hook.h")
        for cand in candidates:
            if cand.exists():
                return str(cand)
        return None

    prof_hook_path = _find_prof_hook()

    def build_test(f: Path) -> tuple[Path, Path, int, str, str, float]:
        exe_path = f.with_suffix(exe_suffix)
        t_start = time.perf_counter()
        extra_args: list[str] = []
        if f.name == "telemetry_test.goose" and prof_hook_path:
            extra_args = ["--include", prof_hook_path]
        cmd = [goose, "build", opt_flag, *debug_args, *extra_args, "-o", str(exe_path), str(f)]
        code, out, err = run_command(cmd, cwd=root_dir)
        elapsed = time.perf_counter() - t_start
        return f, exe_path, code, out, err, elapsed

    build_failed = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = {executor.submit(build_test, f): f for f in all_test_files}
        for completed, fut in enumerate(as_completed(futures), 1):
            f, exe_path, code, out, err, el = fut.result()
            build_results.append((f, exe_path, code, out, err, el))
            if code == 0:
                print(green(f"  [{completed}/{len(all_test_files)}] Built {f.name} ({el:.1f}s)"))
            else:
                print(red(f"  [{completed}/{len(all_test_files)}] FAIL: {f.name} (code {code})"))
                if out:
                    print(yellow(out))
                if err:
                    print(red(err))
                build_failed += 1

    dt_build = time.perf_counter() - t0_build

    if build_failed > 0:
        print(red(f"\nFATAL: {build_failed} suite(s) failed to compile!"))
        return 1

    print(green(f"  OK: All {len(all_test_files)} suites compiled cleanly in {dt_build:.2f}s."))

    # 5. Sequential test execution
    print(f"\n{yellow('[3/3] Executing verification suites...')}")
    t0_run = time.perf_counter()
    passed_count = 0
    failed_count = 0

    # Sort results back into deterministic order by filename
    build_results.sort(key=lambda x: x[0].name)

    for f, exe_path, _, _, _, _ in build_results:
        try:
            if not exe_path.exists():
                print(red(f"  FAIL: {exe_path.name} not found"))
                failed_count += 1
                continue

            rel_f = f.relative_to(root_dir).as_posix()
            print(f"\n{cyan(f'Running {rel_f}...')}")
            code, out, err = run_command([str(exe_path)], cwd=root_dir)

            if out:
                sys.stdout.write(out)
                sys.stdout.flush()
            if err:
                sys.stderr.write(red(err))
                sys.stderr.flush()

            if code == 0:
                passed_count += 1
            else:
                print(red(f"  FAIL: {rel_f} exited with code {code}"))
                failed_count += 1
        finally:
            if not args.keep_binaries and exe_path.exists():
                try:
                    exe_path.unlink()
                except OSError:
                    pass

    dt_run = time.perf_counter() - t0_run
    total_time = time.perf_counter() - t0_core

    print()
    status_color = green if failed_count == 0 else red
    print(
        status_color(
            bold(
                f"Summary: {passed_count}/{len(all_test_files)} suites passed ({failed_count} failed)"
            )
        )
    )
    print(cyan(f"Timing:  Build: {dt_build:.2f}s | Run: {dt_run:.2f}s | Total: {total_time:.2f}s"))

    if failed_count > 0:
        return 1

    if args.lit:
        print(f"\n{yellow('[4/4] Executing Goose LIT native verification suites...')}")
        lit_script = root_dir / "scripts" / "test_lit.py"
        res = subprocess.run([sys.executable, str(lit_script), "--jobs", str(args.jobs)])
        if res.returncode != 0:
            print(red("Error: Goose LIT verification suites failed."))
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
