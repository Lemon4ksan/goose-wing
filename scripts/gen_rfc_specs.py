#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/gen_rfc_specs.py.

Automated ASD-STE100 state-machine specification (.sm.md) generator for goose-wing.
Invokes `goose2rfc compile` across specified packages or .goose files, writes outputs
into `.agents/rfc_specs/<rel_path>.sm.md`, optionally generates `.agents/rfc_specs/INDEX.md`
from JSON Spec-IR joined with logbook tag counts, and formats/validates them with
`goosemarklint`.

Usage:
    python scripts/gen_rfc_specs.py --all --index
    python scripts/gen_rfc_specs.py --all --check --index
    python scripts/gen_rfc_specs.py auth http2
    python scripts/gen_rfc_specs.py auth/jwt.goose http2/connection.goose
"""

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from ratchet import configure_goose_cc

RFC_REF_RE = re.compile(r"\bRFC\s+(\d+)\b")

DEFAULT_PACKAGES = [
    "auth",
    "client",
    "cookie",
    "core",
    "dns",
    "fingerprint",
    "grpc",
    "h1",
    "http",
    "http2",
    "http3",
    "net",
    "proxy",
    "quic",
    "realtime",
    "rfc",
    "security",
    "server",
    "spar",
    "tls",
    "wire",
]


def build_goose2rfc(root: Path) -> Path | None:
    src_dir = root / "tools" / "goose2rfc"
    main_src = src_dir / "src" / "main.goose"
    if not main_src.exists():
        return None
    goose_bin = shutil.which("goose")
    if not goose_bin:
        return None
    exe_name = "goose2rfc.exe" if os.name == "nt" else "goose2rfc"
    out_dir = root / "tools" / "bin"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_bin = out_dir / exe_name
    env = os.environ.copy()
    configure_goose_cc(root, env)
    print(f"[goose2rfc] Building {out_bin.relative_to(root).as_posix()}...")
    res = subprocess.run(
        [goose_bin, "build", "-O2", "-o", str(out_bin), "src/main.goose"],
        cwd=str(src_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        sys.stderr.write(f"[ERROR] Failed to build goose2rfc:\n{res.stdout}{res.stderr}\n")
        return None
    return out_bin if out_bin.exists() else None


def find_goose2rfc(root: Path, explicit_bin: str, rebuild: bool = False) -> Path | None:
    if explicit_bin:
        p = Path(explicit_bin)
        return p if p.exists() else None

    if rebuild:
        return build_goose2rfc(root)

    env_bin = os.environ.get("GOOSE2RFC_BIN", "")
    if env_bin:
        p = Path(env_bin)
        if p.exists():
            return p

    exe_name = "goose2rfc.exe" if os.name == "nt" else "goose2rfc"
    candidates = [
        root / "tools" / "bin" / exe_name,
        root / "tools" / "goose2rfc" / exe_name,
    ]
    for cand in candidates:
        if cand.exists():
            return cand

    which_hit = shutil.which("goose2rfc")
    if which_hit:
        return Path(which_hit)

    return build_goose2rfc(root)


def find_goosemarklint(root: Path) -> Path | None:
    exe_name = "goosemarklint.exe" if os.name == "nt" else "goosemarklint"
    local_bin = root / "tools" / "bin" / exe_name
    if local_bin.exists():
        return local_bin
    which_hit = shutil.which("goosemarklint")
    return Path(which_hit) if which_hit else None


def collect_goose_files(root: Path, targets: list[str], run_all: bool) -> list[Path]:
    selected_targets = DEFAULT_PACKAGES if (run_all or not targets) else targets
    files: list[Path] = []
    seen: set[Path] = set()

    for raw in selected_targets:
        p = Path(raw)
        if not p.is_absolute():
            p = (root / p).resolve()
        else:
            p = p.resolve()

        if p.is_file() and p.suffix == ".goose":
            if p not in seen:
                seen.add(p)
                files.append(p)
        elif p.is_dir():
            for gf in sorted(p.rglob("*.goose")):
                gf_res = gf.resolve()
                if gf_res not in seen:
                    seen.add(gf_res)
                    files.append(gf_res)
        else:
            sys.stderr.write(f"[ERROR] Target not found: {raw}\n")
            sys.exit(1)

    return files


def display_rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)


def rel_link(target: Path, base_dir: Path) -> str:
    return os.path.relpath(target, base_dir).replace("\\", "/")


def wrap_md(text: str, indent: str = "") -> list[str]:
    return textwrap.wrap(
        text,
        width=80,
        initial_indent=indent,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    )


def compile_spec_stdout(
    goose2rfc_bin: Path,
    root: Path,
    rel_posix: str,
    fmt: str,
) -> tuple[bool, str, str]:
    res = subprocess.run(
        [str(goose2rfc_bin), "compile", rel_posix, "--format", fmt],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return res.returncode == 0, res.stdout.replace("\r\n", "\n"), res.stderr.strip()


def compile_one_spec(
    goose2rfc_bin: Path,
    root: Path,
    out_root: Path,
    src_file: Path,
    check_mode: bool = False,
    want_index: bool = False,
) -> tuple[Path, Path, bool, str, str, dict[str, Any] | None]:
    rel = src_file.relative_to(root)
    out_file = (out_root / rel).with_suffix(".sm.md")
    rel_posix = rel.as_posix()
    md_text = ""

    if check_mode:
        ok, md_text, err = compile_spec_stdout(goose2rfc_bin, root, rel_posix, "sm.md")
        if not ok:
            return rel, out_file, False, (err or md_text).strip(), "", None
    else:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [str(goose2rfc_bin), "compile", rel_posix, "-o", str(out_file)],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 0:
            msg = (res.stdout + res.stderr).strip()
            return rel, out_file, False, msg, "", None

    spec_ir: dict[str, Any] | None = None
    if want_index:
        ok_j, json_text, err_j = compile_spec_stdout(goose2rfc_bin, root, rel_posix, "json")
        if not ok_j:
            return rel, out_file, False, f"json emit failed: {(err_j or json_text).strip()}", "", None
        try:
            parsed = json.loads(json_text)
        except json.JSONDecodeError as exc:
            return rel, out_file, False, f"invalid Spec-IR JSON: {exc}", "", None
        if not isinstance(parsed, dict):
            return rel, out_file, False, "invalid Spec-IR JSON: root is not an object", "", None
        spec_ir = parsed

    return rel, out_file, True, "", md_text, spec_ir


def summarize_spec_ir(spec_ir: dict[str, Any]) -> dict[str, int]:
    funcs = spec_ir.get("functions", [])
    fsm = 0
    unc = 0
    disc = 0
    dirty = 0
    hazards = 0
    for fn in funcs:
        if fn.get("fsm_rows"):
            fsm += 1
        for item in fn.get("unchecked_surface", []):
            cat = item.get("category", "")
            if cat == "UNCONSTRAINED_INPUT":
                unc += 1
            elif cat == "DISCARDED_WIRE_FIELD":
                disc += 1
            elif cat == "[UNRESOLVED_AST_HAZARD]":
                hazards += 1
        for eff in fn.get("error_side_effects", []):
            if eff.get("classification") == "DIRTY_EXPOSED":
                dirty += 1
    return {
        "fns": len(funcs),
        "fsm": fsm,
        "unc": unc,
        "disc": disc,
        "dirty": dirty,
        "hazards": hazards,
    }


def load_logbook_and_rfcs(src_file: Path, root: Path) -> tuple[int, int, int, int, list[int]]:
    # Lazy import breaks the top-level cycle with gen_encyclopedia_docs.py.
    from gen_encyclopedia_docs import parse_file

    tags, diagrams = parse_file(src_file, root)
    defenses = sum(1 for t in tags if t.kind == "Defense")
    invariants = sum(1 for t in tags if t.kind == "Invariant")
    quirks = sum(1 for t in tags if t.kind == "Quirk")
    text = src_file.read_text(encoding="utf-8", errors="replace")
    rfcs = sorted({int(m) for m in RFC_REF_RE.findall(text) if 1 <= int(m) < 15000})
    return defenses, invariants, quirks, len(diagrams), rfcs


def format_rfc_links(rfcs: list[int], root: Path, out_root: Path) -> str:
    if not rfcs:
        return "-"
    parts: list[str] = []
    for num in rfcs:
        rfc_path = root / ".agents" / "rfc" / f"rfc{num}.txt"
        if rfc_path.is_file():
            parts.append(f"[RFC {num}]({rel_link(rfc_path, out_root)})")
        else:
            parts.append(f"RFC {num}")
    return ", ".join(parts)


def build_index_markdown(
    root: Path,
    out_root: Path,
    spec_irs: dict[Path, dict[str, Any]],
) -> str:
    records: list[dict[str, Any]] = []
    pkg_totals: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    grand: dict[str, int] = defaultdict(int)
    maps_doc = root / "docs" / "logbook" / "module_maps.md"
    maps_link = rel_link(maps_doc, out_root) if maps_doc.is_file() else ""

    for src_file in sorted(spec_irs, key=lambda p: p.relative_to(root).as_posix()):
        rel = src_file.relative_to(root)
        spec_rel = rel.with_suffix(".sm.md").as_posix()
        pkg = rel.parts[0] if len(rel.parts) > 1 else "(root)"
        stats = summarize_spec_ir(spec_irs[src_file])
        defenses, invariants, quirks, diagrams, rfcs = load_logbook_and_rfcs(src_file, root)
        row = {
            "rel": rel,
            "src_rel": rel.as_posix(),
            "spec_rel": spec_rel,
            "src_link": rel_link(src_file, out_root),
            "pkg": pkg,
            "stats": stats,
            "defenses": defenses,
            "invariants": invariants,
            "quirks": quirks,
            "diagrams": diagrams,
            "rfcs": rfcs,
        }
        records.append(row)
        for key in ("fns", "fsm", "unc", "disc", "dirty", "hazards"):
            pkg_totals[pkg][key] += stats[key]
            grand[key] += stats[key]
        pkg_totals[pkg]["specs"] += 1
        grand["specs"] += 1
        pkg_totals[pkg]["defenses"] += defenses
        pkg_totals[pkg]["invariants"] += invariants
        pkg_totals[pkg]["quirks"] += quirks
        pkg_totals[pkg]["maps"] += 1 if diagrams > 0 else 0
        grand["defenses"] += defenses
        grand["invariants"] += invariants
        grand["quirks"] += quirks
        grand["maps"] += 1 if diagrams > 0 else 0

    intro = (
        f"Generated from `goose2rfc` JSON Spec-IR and `logbook` source tags for "
        f"`{grand['specs']}` module specification(s) by "
        f"`scripts/gen_rfc_specs.py --index`. Do not edit manually."
    )
    out = ["# Goose2rfc specification index", "", *wrap_md(intro), ""]
    out.extend(
        [
            "## Corpus telemetry summary",
            "",
            "| Package | Specs | Functions | Machines | Unconstrained | Discarded "
            "| Dirty | Hazards | D/I/Q | Maps |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for pkg in sorted(pkg_totals):
        pt = pkg_totals[pkg]
        diq = f"{pt['defenses']}/{pt['invariants']}/{pt['quirks']}"
        out.append(
            f"| `{pkg}` | `{pt['specs']}` | `{pt['fns']}` | `{pt['fsm']}` "
            f"| `{pt['unc']}` | `{pt['disc']}` | `{pt['dirty']}` | `{pt['hazards']}` "
            f"| `{diq}` | `{pt['maps']}` |"
        )
    grand_diq = f"{grand['defenses']}/{grand['invariants']}/{grand['quirks']}"
    out.extend(
        [
            f"| **Total** | **`{grand['specs']}`** | **`{grand['fns']}`** "
            f"| **`{grand['fsm']}`** | **`{grand['unc']}`** | **`{grand['disc']}`** "
            f"| **`{grand['dirty']}`** | **`{grand['hazards']}`** "
            f"| **`{grand_diq}`** | **`{grand['maps']}`** |",
            "",
            "## Audit workflow",
            "",
            *wrap_md(
                "Pair each module specification with its source file and RFC text "
                "when running conformance reviews:"
            ),
            "",
            *wrap_md("1. The generated `.agents/rfc_specs/<pkg>/<module>.sm.md` file."),
            *wrap_md("2. The linked `.agents/rfc/rfc<NUM>.txt` sections."),
            *wrap_md("3. The source `<pkg>/<module>.goose` file and `docs/logbook/` tags."),
            "",
            "## Module specification catalog",
            "",
            "| Spec (`.sm.md`) | Source (`.goose`) | Target RFCs | Fns | FSM | Unc "
            "| Disc | Dirty | Hazards | D/I/Q | Map |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for row in records:
        st = row["stats"]
        rfcs = format_rfc_links(row["rfcs"], root, out_root)
        diq = f"{row['defenses']}/{row['invariants']}/{row['quirks']}"
        if row["diagrams"] > 0 and maps_link:
            map_cell = f"[map]({maps_link})"
        elif row["diagrams"] > 0:
            map_cell = "yes"
        else:
            map_cell = "-"
        out.append(
            f"| [{row['spec_rel']}]({row['spec_rel']}) "
            f"| [{row['src_rel']}]({row['src_link']}) "
            f"| {rfcs} | `{st['fns']}` | `{st['fsm']}` | `{st['unc']}` "
            f"| `{st['disc']}` | `{st['dirty']}` | `{st['hazards']}` "
            f"| `{diq}` | {map_cell} |"
        )
    out.append("")
    return "\n".join(out)


def format_texts_in_temp(
    marklint_bin: Path,
    root: Path,
    out_root: Path,
    texts: dict[Path, str],
) -> dict[Path, str]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        tmp_map: dict[Path, Path] = {}
        tmp_paths: list[str] = []
        for target, content in sorted(texts.items()):
            rel = target.relative_to(out_root)
            tmp_file = tmp_root / rel
            tmp_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file.write_text(content, encoding="utf-8", newline="\n")
            tmp_map[target] = tmp_file
            tmp_paths.append(str(tmp_file))
        subprocess.run([str(marklint_bin), "fmt", *tmp_paths], cwd=str(root), check=False)
        return {
            target: tmp_file.read_text(encoding="utf-8").replace("\r\n", "\n")
            for target, tmp_file in tmp_map.items()
        }


def run_marklint(marklint_bin: Path, root: Path, paths: list[Path]) -> int:
    str_paths = [str(p) for p in paths]
    subprocess.run([str(marklint_bin), "fmt", *str_paths], cwd=str(root), check=False)
    chk = subprocess.run(
        [str(marklint_bin), "check", *str_paths],
        cwd=str(root),
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        sys.stderr.write(
            f"[FAIL] goosemarklint check reported issues:\n{chk.stdout}{chk.stderr}\n"
        )
        return chk.returncode
    return 0


def check_spec_drift(
    root: Path,
    out_root: Path,
    expected_texts: dict[Path, str],
    check_orphans: bool,
) -> int:
    failed = False
    for target in sorted(expected_texts):
        label = display_rel(target, root)
        if not target.is_file():
            sys.stderr.write(f"[MISSING] {label}\n")
            failed = True
            continue
        actual = target.read_text(encoding="utf-8").replace("\r\n", "\n")
        expected = expected_texts[target]
        if actual != expected:
            diff = difflib.unified_diff(
                actual.splitlines(keepends=True),
                expected.splitlines(keepends=True),
                fromfile=f"a/{label}",
                tofile=f"b/{label}",
            )
            sys.stderr.write(f"[STALE] {label}\n{''.join(diff)}")
            failed = True
    if check_orphans and out_root.is_dir():
        expected_set = {p.resolve() for p in expected_texts}
        for existing in sorted(out_root.rglob("*.sm.md")):
            if existing.resolve() not in expected_set:
                sys.stderr.write(f"[ORPHAN] {display_rel(existing, root)}\n")
                failed = True
    return 1 if failed else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate and format .agents/rfc_specs/*.sm.md via goose2rfc"
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Packages or .goose files to compile (default: all production packages)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Compile all production packages into .agents/rfc_specs",
    )
    parser.add_argument(
        "--out-dir",
        default=".agents/rfc_specs",
        help="Output directory root relative to repo root (default: .agents/rfc_specs)",
    )
    parser.add_argument(
        "--bin",
        default="",
        help="Explicit path to goose2rfc binary",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Rebuild tools/bin/goose2rfc from tools/goose2rfc/src/main.goose before compiling",
    )
    parser.add_argument(
        "--jobs",
        "-j",
        type=int,
        default=min(8, os.cpu_count() or 4),
        help="Number of parallel compilation workers",
    )
    parser.add_argument(
        "--no-lint",
        action="store_true",
        help="Skip goosemarklint fmt/check on generated .sm.md files",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check drift in memory without writing files; exit 1 on stale or missing output",
    )
    parser.add_argument(
        "--index",
        action="store_true",
        help="Generate INDEX.md from JSON Spec-IR joined with logbook tag counts",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = Path(__file__).resolve().parent.parent
    goose2rfc_bin = find_goose2rfc(root, args.bin, rebuild=args.rebuild)
    if not goose2rfc_bin:
        sys.stderr.write(
            "[ERROR] Could not locate or build goose2rfc binary. "
            "Pass --bin <path> or set GOOSE2RFC_BIN.\n"
        )
        return 1

    out_root = Path(args.out_dir)
    if not out_root.is_absolute():
        out_root = Path(os.path.abspath(root / out_root))

    src_files = collect_goose_files(root, args.targets, args.all)
    if not src_files:
        sys.stderr.write("[ERROR] No .goose files matched the given targets.\n")
        return 1

    t0 = time.monotonic()
    verb = "Checking" if args.check else "Compiling"
    print(f"[goose2rfc] {verb} {len(src_files)} module(s) with {goose2rfc_bin.name}...")

    generated: list[Path] = []
    expected_texts: dict[Path, str] = {}
    spec_irs: dict[Path, dict[str, Any]] = {}
    failures: list[tuple[Path, str]] = []

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = {
            pool.submit(
                compile_one_spec,
                goose2rfc_bin,
                root,
                out_root,
                src,
                args.check,
                args.index,
            ): src
            for src in src_files
        }
        for fut in as_completed(futs):
            src = futs[fut]
            rel, out_file, ok, msg, md_text, spec_ir = fut.result()
            if ok:
                generated.append(out_file)
                if args.check:
                    expected_texts[out_file] = md_text
                if args.index and spec_ir is not None:
                    spec_irs[src] = spec_ir
            else:
                failures.append((rel, msg))

    if failures:
        sys.stderr.write(f"\n[FAIL] {len(failures)} module(s) failed to compile:\n")
        for rel, msg in failures:
            sys.stderr.write(f"  - {rel.as_posix()}: {msg}\n")
        return 1

    generated.sort()
    index_path = out_root / "INDEX.md"
    full_run = bool(args.all or not args.targets)

    if args.check:
        if args.index:
            expected_texts[index_path] = build_index_markdown(root, out_root, spec_irs)
        marklint_bin = None if args.no_lint else find_goosemarklint(root)
        if marklint_bin and expected_texts:
            expected_texts = format_texts_in_temp(marklint_bin, root, out_root, expected_texts)
        rc = check_spec_drift(root, out_root, expected_texts, check_orphans=full_run)
        if rc == 0:
            print(
                f"[OK] {len(expected_texts)} specification file(s) up to date in "
                f"{display_rel(out_root, root)}."
            )
        return rc

    if full_run and out_root.is_dir():
        expected = {p.resolve() for p in generated}
        for existing in sorted(out_root.rglob("*.sm.md")):
            if existing.resolve() not in expected:
                existing.unlink()
                print(f"[PRUNE] Removed orphaned spec {display_rel(existing, root)}")

    if args.index:
        index_md = build_index_markdown(root, out_root, spec_irs)
        out_root.mkdir(parents=True, exist_ok=True)
        index_path.write_text(index_md, encoding="utf-8", newline="\n")
        generated.append(index_path)

    if not args.no_lint and generated:
        marklint_bin = find_goosemarklint(root)
        if marklint_bin:
            lint_rc = run_marklint(marklint_bin, root, generated)
            if lint_rc != 0:
                return lint_rc

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    print(
        f"[OK] Generated and formatted {len(generated)} specification file(s) "
        f"in {display_rel(out_root, root)} ({elapsed_ms} ms)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
