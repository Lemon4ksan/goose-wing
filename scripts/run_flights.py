#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/run_flights.py.

Single-build, subprocess-isolated flight runner for tests/flights/.
Compiles tests/flights/main.goose once (preferring clutch sharded builds)
and executes each flight in its own OS process via ThreadPoolExecutor.
Flights with a companion tests/flights/checks/<name>.check file are piped
through `goose-lit filecheck <check_file>`.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from wing_common import configure_goose_cc, find_or_build_goose_lit, using_clutch

DISPATCH_RE = re.compile(r'if\s+name\s*==\s*"([a-z0-9_]+)"')


@dataclass(frozen=True)
class FlightSpec:
    name: str
    check_file: Path | None


@dataclass(frozen=True)
class FlightResult:
    name: str
    passed: bool
    returncode: int
    elapsed_ms: int
    stage: str
    output: str


def find_goose_binary() -> str:
    binary = shutil.which("goose")
    if binary:
        return binary
    home = Path.home()
    pattern = ".goose/*/goose.exe" if platform.system() == "Windows" else ".goose/*/goose"
    candidates = sorted(home.glob(pattern))
    if candidates:
        return str(candidates[0])
    return "goose"


def default_exec_jobs() -> int:
    cpu_cap = min(os.cpu_count() or 4, 8)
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
                avail_mb = int(stat.ullAvailPageFile // (1024 * 1024))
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
        mem_cap = max(1, (avail_mb - 1024) // 256)
        return max(1, min(cpu_cap, mem_cap))
    return cpu_cap


def discover_flights(root: Path) -> list[FlightSpec]:
    main_goose = root / "tests" / "flights" / "main.goose"
    if not main_goose.is_file():
        raise FileNotFoundError(f"Flight entrypoint not found: {main_goose}")
    checks_dir = root / "tests" / "flights" / "checks"
    names = DISPATCH_RE.findall(main_goose.read_text(encoding="utf-8"))
    if not names:
        raise RuntimeError(f"No flights found in {main_goose}")
    seen: set[str] = set()
    specs: list[FlightSpec] = []
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        chk = checks_dir / f"{name}.check"
        specs.append(FlightSpec(name=name, check_file=chk if chk.is_file() else None))
    return specs


def select_flights(specs: list[FlightSpec], raw_filters: list[str]) -> list[FlightSpec]:
    if not raw_filters:
        return specs
    by_name = {s.name: s for s in specs}
    selected: list[FlightSpec] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for item in raw_filters:
        for part in item.split(","):
            name = part.strip()
            if not name:
                continue
            if name not in by_name:
                unknown.append(name)
                continue
            if name not in seen:
                seen.add(name)
                selected.append(by_name[name])
    if unknown:
        valid = ", ".join(s.name for s in specs)
        raise ValueError(f"Unknown flight(s): {', '.join(unknown)}\nValid flights: {valid}")
    return selected


def default_output_binary(root: Path, debug: bool) -> Path:
    suffix = ".exe" if platform.system() == "Windows" else ""
    stem = "wing_flights_debug" if debug else "wing_flights"
    return root / "build" / f"{stem}{suffix}"


def build_flights_binary(
    root: Path,
    exe_path: Path,
    opt_flag: str,
    debug: bool,
) -> tuple[int, float]:
    goose = find_goose_binary()
    main_goose = root / "tests" / "flights" / "main.goose"
    env = os.environ.copy()
    active_cc = configure_goose_cc(root, env)
    if opt_flag == "-O0" and using_clutch(env):
        env.setdefault("CLUTCH_OPT", "O0")
    debug_args = ["--debug"] if debug else []
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [goose, "build", opt_flag, *debug_args, "-o", str(exe_path), str(main_goose)]
    mode = f"{opt_flag} --debug" if debug else opt_flag
    clutch_note = f" (CLUTCH_OPT={env['CLUTCH_OPT']})" if "CLUTCH_OPT" in env else ""
    cc_note = active_cc if active_cc else "default"
    print(f"Building {main_goose.relative_to(root).as_posix()} -> {exe_path} [{mode}, cc={cc_note}]{clutch_note}")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        print(f"Error: goose binary not found: {goose}", file=sys.stderr)
        return 1, time.perf_counter() - t0
    elapsed = time.perf_counter() - t0
    if proc.returncode != 0:
        print(f"Build FAILED in {elapsed:.2f}s (exit {proc.returncode})", file=sys.stderr)
        if proc.stdout.strip():
            print(proc.stdout.strip(), file=sys.stderr)
        if proc.stderr.strip():
            print(proc.stderr.strip(), file=sys.stderr)
        return proc.returncode, elapsed
    print(f"Build OK in {elapsed:.2f}s")
    return 0, elapsed


def run_single_flight(
    root: Path,
    exe_path: Path,
    spec: FlightSpec,
    lit_bin: Path | None,
    timeout_sec: int,
) -> FlightResult:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [str(exe_path), "--flight", spec.name],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        partial = (exc.stdout or "") + (exc.stderr or "")
        return FlightResult(
            name=spec.name,
            passed=False,
            returncode=124,
            elapsed_ms=elapsed_ms,
            stage="timeout",
            output=f"Timed out after {timeout_sec}s\n{partial}".strip(),
        )
    except OSError as exc:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return FlightResult(
            name=spec.name,
            passed=False,
            returncode=1,
            elapsed_ms=elapsed_ms,
            stage="exec",
            output=str(exc),
        )

    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    if proc.returncode != 0:
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return FlightResult(
            name=spec.name,
            passed=False,
            returncode=proc.returncode,
            elapsed_ms=elapsed_ms,
            stage="run",
            output=combined,
        )

    if spec.check_file is not None:
        if lit_bin is None:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            return FlightResult(
                name=spec.name,
                passed=False,
                returncode=1,
                elapsed_ms=elapsed_ms,
                stage="filecheck",
                output=f"goose-lit unavailable to verify {spec.check_file}",
            )
        fc = subprocess.run(
            [str(lit_bin), "filecheck", str(spec.check_file)],
            cwd=str(root),
            input=proc.stdout,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        if fc.returncode != 0:
            diag = "\n".join(
                part.strip()
                for part in (fc.stdout, fc.stderr, "--- flight stdout ---", proc.stdout)
                if part.strip()
            )
            return FlightResult(
                name=spec.name,
                passed=False,
                returncode=fc.returncode,
                elapsed_ms=elapsed_ms,
                stage="filecheck",
                output=diag,
            )
        return FlightResult(
            name=spec.name,
            passed=True,
            returncode=0,
            elapsed_ms=elapsed_ms,
            stage="filecheck",
            output=proc.stdout,
        )

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return FlightResult(
        name=spec.name,
        passed=True,
        returncode=0,
        elapsed_ms=elapsed_ms,
        stage="run",
        output=combined,
    )


def print_timings(build_s: float, run_s: float, results: list[FlightResult]) -> None:
    cpu_sum_ms = sum(r.elapsed_ms for r in results)
    print("\nTimings:")
    print(f"  Build:       {build_s:.2f}s")
    print(f"  Run (wall):  {run_s:.2f}s")
    print(f"  Run (sum):   {cpu_sum_ms / 1000.0:.2f}s")
    print(f"  Total:       {build_s + run_s:.2f}s")
    print("  Per-flight (slowest first):")
    for r in sorted(results, key=lambda item: (-item.elapsed_ms, item.name)):
        status = "PASS" if r.passed else "FAIL"
        print(f"    {r.elapsed_ms:6d} ms  [{status}] {r.name}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Single-build, subprocess-isolated flight runner for tests/flights/"
    )
    parser.add_argument("--list", action="store_true", help="List available flights and exit")
    parser.add_argument(
        "--flight",
        action="append",
        default=[],
        help="Comma-separated flight name(s) to run (repeatable)",
    )
    parser.add_argument("--build-only", action="store_true", help="Build binary and exit")
    parser.add_argument("--no-build", action="store_true", help="Reuse existing flight binary")
    parser.add_argument(
        "-f",
        "--fast",
        action="store_true",
        help="Pass -O0 to goose build and set CLUTCH_OPT=O0 when clutch is active",
    )
    parser.add_argument("--debug", action="store_true", help="Pass --debug to goose build")
    parser.add_argument(
        "--opt",
        choices=["-O0", "-O1", "-O2"],
        default=None,
        help="Explicit Goose optimization level (default: -O0 with --fast, else -O2)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Override output binary path (default: build/wing_flights[.exe])",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=default_exec_jobs(),
        help="Parallel flight subprocess worker count",
    )
    parser.add_argument("--timeout", type=int, default=120, help="Per-flight timeout in seconds")
    parser.add_argument(
        "--timings",
        action="store_true",
        help="Print build time and sorted per-flight runtime breakdown",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Print output of passing flights")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(__file__).resolve().parent.parent

    try:
        all_specs = discover_flights(root)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.list:
        for spec in all_specs:
            print(spec.name)
        return 0

    try:
        selected = select_flights(all_specs, args.flight)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not selected:
        print("No flights selected.")
        return 0

    exe_path = (args.output or default_output_binary(root, args.debug)).resolve()
    opt_flag = args.opt if args.opt else ("-O0" if args.fast else "-O2")

    build_s = 0.0
    if not args.no_build:
        rc, build_s = build_flights_binary(root, exe_path, opt_flag, args.debug)
        if rc != 0:
            return rc
    if args.build_only:
        if args.timings:
            print(f"\nTimings:\n  Build:       {build_s:.2f}s")
        return 0

    if not exe_path.is_file():
        print(f"Error: flight binary not found at {exe_path}", file=sys.stderr)
        return 1

    needs_lit = any(s.check_file is not None for s in selected)
    lit_bin = find_or_build_goose_lit(root) if needs_lit else None

    jobs = max(1, min(args.jobs, len(selected)))
    print(f"Running {len(selected)} flight(s) (workers={jobs})...")
    t_run = time.perf_counter()
    results: list[FlightResult] = []
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = {
            executor.submit(run_single_flight, root, exe_path, spec, lit_bin, args.timeout): spec
            for spec in selected
        }
        for fut in as_completed(futures):
            res = fut.result()
            results.append(res)
            if res.passed:
                print(f"  [PASS] {res.name} ({res.elapsed_ms} ms)")
                if args.verbose and res.output.strip():
                    print(res.output.strip())
            else:
                print(f"  [FAIL] {res.name} ({res.stage}, exit {res.returncode}, {res.elapsed_ms} ms)")
                if res.output.strip():
                    print(res.output.strip(), file=sys.stderr)

    run_s = time.perf_counter() - t_run
    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed
    print(f"Summary: {passed}/{len(results)} flight(s) passed ({failed} failed) in {run_s:.2f}s")
    if args.timings:
        print_timings(build_s, run_s, results)
    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
