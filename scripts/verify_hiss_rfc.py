#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Orchestrate goose2rfc obligations, hiss Lean generation, and axiom checks.

Subcommands:
    inventory     Run `hiss check` across shipping packages via a wing-free staging root.
    generate      Run `hiss lean` for targets in `targets.json` into `WingModels/`.
    emit          Join Spec-IR JSON, RFC citations, logbook tags, and theorem bindings.
    check-axioms  Run lexical sorry/axiom scan and optional Lean `#print axioms` audit.
    verify        Run generate -> lake build -> check-axioms --with-lean -> emit --check.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from gen_encyclopedia_docs import IGNORED_DIRS, TagEntry, parse_file

ROOT = SCRIPTS_DIR.parent
DEFAULT_TARGETS = Path("tools/hiss_verify/targets.json")
DEFAULT_LEAN_DIR = Path("tools/hiss_verify/lean")
DEFAULT_INVENTORY = Path("tools/hiss_verify/inventory.json")
DEFAULT_OBLIGATIONS_JSON = Path("tools/hiss_verify/obligations.json")
DEFAULT_OBLIGATIONS_TSV = Path("tools/hiss_verify/obligations.tsv")
DEFAULT_VERIFIED_THEOREMS = Path("tools/hiss_verify/verified_theorems.json")
DEFAULT_MATRIX_MD = Path("docs/verification_matrix.md")

ALLOWED_AXIOMS: frozenset[str] = frozenset({"propext", "Classical.choice", "Quot.sound"})
FORBIDDEN_LEAN_TOKEN_RE = re.compile(
    r"\b(sorry|admit|axiom|unsafe|implemented_by|extern|opaque|partial|native_decide)\b"
)
SKIP_KERNEL_TC_RE = re.compile(r"\bskipKernelTC\b")
LEAN_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][A-Za-z0-9_'.]*)\b")
LEAN_SECTION_RE = re.compile(r"^\s*section(?:\s+([A-Za-z_][A-Za-z0-9_'.]*))?\b")
LEAN_END_RE = re.compile(r"^\s*end(?:\s+([A-Za-z_][A-Za-z0-9_'.]*))?\b")
LEAN_THEOREM_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s+)*(?:(?:protected|noncomputable|unsafe)\s+)*(private\s+)?theorem\s+"
    r"([A-Za-z_][A-Za-z0-9_'.]*)\b"
)
PRINT_AXIOMS_DEPENDS_RE = re.compile(r"^'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]\s*$")
PRINT_AXIOMS_NONE_RE = re.compile(r"^'([^']+)'\s+does not depend on any axioms\s*$")
PRINT_AXIOMS_ERR_RE = re.compile(r"(?:unknown identifier|unknown constant)\s+'([^']+)'")

GOOSE_FN_DECL_RE = re.compile(
    r"^\s*(?:(?:pub|export|checkfree|inline|const|extern|generic)\s+)*"
    r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)
GOOSE_IMPORT_FROM_RE = re.compile(
    r"^\s*import\s+[A-Za-z_][A-Za-z0-9_]*\s+from\s+\"([^\"]+)\"\s*;",
    re.MULTILINE,
)
GOOSE_IMPORT_MOD_RE = re.compile(
    r"^\s*import\s+(\.{0,2}[A-Za-z_][A-Za-z0-9_.]*)\s*;",
    re.MULTILINE,
)
HISS_OK_RE = re.compile(r"^ok\s+\((pure|abort)\)\s+([A-Za-z0-9_.:<>]+)\s*$")
HISS_SKIP_RE = re.compile(r"^skip\s+([A-Za-z0-9_.:<>]+):\s*(.+?)\s*$")

RFC_SECTION_RE = re.compile(
    r"\bRFC\s+(\d+)(?:[,\s]+(?:§|Section|sec\.?|part)\s*(\d+(?:\.\d+)*))?\b",
    re.IGNORECASE,
)
SOURCE_ANCHOR_RE = re.compile(r"^([^:]+):(\d+)(?:-(\d+))?")
ERROR_CODE_RE = re.compile(
    r"\b(?:ProtoError\.[A-Za-z0-9_]+"
    r"|(?:rfc::)?(?:H2_ERR_|H3_ERR_|QUIC_ERR_)[A-Za-z0-9_]+"
    r"|TlsAlert\.[A-Za-z0-9_]+)\b"
    r"|(?<![A-Za-z0-9_)\]])-\d+(?![A-Za-z0-9_])"
)

SHIPPING_PACKAGES: tuple[str, ...] = (
    "spar",
    "core",
    "rfc",
    "h1",
    "http",
    "http2",
    "http3",
    "quic",
    "tls",
    "auth",
    "security",
    "dns",
    "cookie",
    "fingerprint",
    "wire",
    "net",
    "server",
    "client",
    "proxy",
    "realtime",
    "grpc",
    "cli",
)
OBLIGATION_TSV_COLUMNS: tuple[str, ...] = (
    "id",
    "file",
    "fn",
    "kind",
    "rfc_ref",
    "logbook_tag",
    "hiss_status",
    "lean_theorem",
)
SUPPORTED_SPEC_VERSIONS: frozenset[str] = frozenset({"1.0", "1.1"})
GOOSE_STD_MODULES: frozenset[str] = frozenset(
    {"std", "os", "io", "fs", "math", "json", "time", "net", "crypto", "test", "sync", "mem"}
)


@dataclass(frozen=True)
class LexicalFinding:
    file: str
    line: int
    token: str
    snippet: str


@dataclass(frozen=True)
class TheoremBinding:
    file: str
    fn: str
    kind: str
    key: str
    lean_module: str
    lean_theorem: str
    status: str


def _resolve_repo_path(root: Path, raw: str | Path) -> Path:
    path = Path(raw)
    return path if path.is_absolute() else (root / path)


def _display_rel(path: Path, root: Path) -> str:
    resolved = path.resolve()
    root_res = root.resolve()
    if resolved.is_relative_to(root_res):
        return resolved.relative_to(root_res).as_posix()
    return path.as_posix()


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sanitize_tsv(value: str) -> str:
    return " ".join(value.replace("\t", " ").replace("\r", " ").replace("\n", " ").split())


def _wrap_md(text: str, indent: str = "") -> list[str]:
    return textwrap.wrap(
        text,
        width=80,
        initial_indent=indent,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    )


def _pascal_from_rel(rel_posix: str) -> str:
    stem = rel_posix[:-6] if rel_posix.endswith(".goose") else rel_posix
    parts = re.split(r"[^A-Za-z0-9]+", stem)
    return "".join(part[:1].upper() + part[1:] for part in parts if part)


def _find_tool(
    name: str,
    explicit: str = "",
    env_var: str = "",
    extra_candidates: tuple[Path, ...] = (),
) -> Path | None:
    if explicit:
        cand = Path(explicit)
        return cand if cand.is_file() else None
    if env_var:
        env_val = os.environ.get(env_var, "")
        if env_val:
            cand = Path(env_val)
            if cand.is_file():
                return cand
    for cand in extra_candidates:
        if cand.is_file():
            return cand
    hit = shutil.which(name)
    return Path(hit) if hit else None


def find_hiss(explicit: str = "") -> Path | None:
    return _find_tool("hiss", explicit=explicit, env_var="HISS_BIN")


def find_lake(explicit: str = "") -> Path | None:
    return _find_tool("lake", explicit=explicit, env_var="LAKE_BIN")


def find_goose2rfc(root: Path, explicit: str = "") -> Path | None:
    exe = "goose2rfc.exe" if os.name == "nt" else "goose2rfc"
    return _find_tool(
        "goose2rfc",
        explicit=explicit,
        env_var="GOOSE2RFC_BIN",
        extra_candidates=(
            root / "tools" / "bin" / exe,
            root / "tools" / "goose2rfc" / exe,
        ),
    )


def _run_tool_version(binary: Path, fallback: str) -> str:
    try:
        res = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return fallback
    line = (res.stdout or res.stderr).strip().splitlines()
    return line[0].strip() if line else fallback


def strip_goose_comments_and_strings(src: str) -> str:
    """Replace Goose comments and string/char literals with spaces, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
        elif ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                cur = src[i]
                if cur == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if cur == quote:
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if cur == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean 4 `--` comments, nested `/- ... -/` blocks, strings, and char literals.

    Newlines are preserved so line numbers match the original source file.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "-":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "-" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                cur = src[i]
                if cur == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if cur == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if cur == "\n" else " ")
                i += 1
        elif ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in ("_", "'"))):
            # Lean uses trailing primes in identifiers (e.g. `foo'`), so only strip
            # standalone char literals like `'a'` or `'\n'`.
            if i + 2 < n and src[i + 1] != "\\" and src[i + 1] != "'" and src[i + 2] == "'":
                out.append("\n" if src[i + 1] == "\n" else "   ")
                i += 3
            elif i + 3 < n and src[i + 1] == "\\" and src[i + 3] == "'":
                out.append("    ")
                i += 4
            else:
                out.append(ch)
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _resolve_goose_import(root: Path, current_file: Path, spec: str, is_from: bool) -> list[Path]:
    root_res = root.resolve()
    wing_root = (root_res / "wing.goose").resolve()
    candidates: list[Path] = []

    if is_from:
        if "@" in spec or spec in GOOSE_STD_MODULES:
            return []
        base = (current_file.parent / spec).resolve()
        if base.is_file() and base.suffix == ".goose":
            candidates.append(base)
        else:
            goose_file = base.with_suffix(".goose")
            if goose_file.is_file():
                candidates.append(goose_file)
            mod_file = base / "mod.goose"
            if mod_file.is_file():
                candidates.append(mod_file)
    elif spec.startswith("."):
        dot_count = len(spec) - len(spec.lstrip("."))
        tail = spec[dot_count:]
        base_dir = current_file.parent
        for _ in range(dot_count - 1):
            base_dir = base_dir.parent
        if not tail:
            return []
        rel_parts = tail.split(".")
        target = base_dir.joinpath(*rel_parts).resolve()
        goose_file = target.with_suffix(".goose")
        if goose_file.is_file():
            candidates.append(goose_file)
        elif target.is_dir():
            mod_file = target / "mod.goose"
            if mod_file.is_file():
                candidates.append(mod_file)
            candidates.extend(sorted(target.glob("*.goose")))
    else:
        if spec in GOOSE_STD_MODULES:
            return []
        rel_parts = spec.split(".")
        if rel_parts[0] == "wing":
            return []
        target = root_res.joinpath(*rel_parts).resolve()
        goose_file = target.with_suffix(".goose")
        if goose_file.is_file():
            candidates.append(goose_file)
        if target.is_dir():
            mod_file = target / "mod.goose"
            if mod_file.is_file():
                candidates.append(mod_file)
            candidates.extend(sorted(target.glob("*.goose")))

    safe: list[Path] = []
    for cand in candidates:
        res = cand.resolve()
        if not res.is_relative_to(root_res) or res == wing_root:
            continue
        safe.append(res)
    return safe


def stage_sources_without_wing(
    root: Path,
    entry_files: list[Path],
    staging_root: Path,
) -> list[Path]:
    """Copy entry files and transitive local imports into staging_root without wing.goose.

    Preserves repo-relative paths so dotted imports such as `core.math.arithmetic`
    resolve cleanly under `--root <staging_root>` without triggering repo-root
    `wing.goose` preloading.
    """
    root_res = root.resolve()
    wing_root = (root_res / "wing.goose").resolve()
    queue: list[Path] = [p.resolve() for p in entry_files]
    staged: set[Path] = set()
    staged_entries: list[Path] = []

    for entry in entry_files:
        res = entry.resolve()
        if res.is_relative_to(root_res) and res != wing_root:
            staged_entries.append(staging_root / res.relative_to(root_res))

    while queue:
        src = queue.pop()
        if src in staged or not src.is_file() or not src.is_relative_to(root_res):
            continue
        if src == wing_root:
            continue
        staged.add(src)
        rel = src.relative_to(root_res)
        dst = staging_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

        raw = src.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_goose_comments_and_strings(raw)
        for match in GOOSE_IMPORT_FROM_RE.finditer(cleaned):
            for dep in _resolve_goose_import(root_res, src, match.group(1), is_from=True):
                if dep not in staged:
                    queue.append(dep)
        for match in GOOSE_IMPORT_MOD_RE.finditer(cleaned):
            for dep in _resolve_goose_import(root_res, src, match.group(1), is_from=False):
                if dep not in staged:
                    queue.append(dep)

    return staged_entries


def _declared_goose_fns(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_goose_comments_and_strings(text)
    return set(GOOSE_FN_DECL_RE.findall(cleaned))


def parse_hiss_check_output(text: str, declared_fns: set[str] | None = None) -> dict[str, Any]:
    """Parse `hiss check` stdout/stderr into pure, abort, and skip counts."""
    ok_pure: list[str] = []
    ok_abort: list[str] = []
    skips: list[tuple[str, str]] = []
    seen: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_ok = HISS_OK_RE.match(line)
        if m_ok:
            kind, raw_fn = m_ok.group(1), m_ok.group(2)
            bare = raw_fn.rsplit("::", 1)[-1]
            if declared_fns is not None and bare not in declared_fns:
                continue
            if bare in seen:
                continue
            seen.add(bare)
            if kind == "pure":
                ok_pure.append(bare)
            else:
                ok_abort.append(bare)
            continue
        m_skip = HISS_SKIP_RE.match(line)
        if m_skip:
            raw_fn, reason = m_skip.group(1), m_skip.group(2)
            bare = raw_fn.rsplit("::", 1)[-1]
            if declared_fns is not None and bare not in declared_fns:
                continue
            if bare in seen:
                continue
            seen.add(bare)
            skips.append((bare, reason))

    return {
        "ok_pure": ok_pure,
        "ok_abort": ok_abort,
        "skips": skips,
    }


def _collect_pkg_files(root: Path, pkg: str) -> list[Path]:
    pkg_dir = root / pkg
    if not pkg_dir.is_dir():
        return []
    files: list[Path] = []
    for path in sorted(pkg_dir.rglob("*.goose")):
        rel = path.relative_to(root)
        if IGNORED_DIRS & set(rel.parts[:-1]):
            continue
        files.append(path)
    return files


def cmd_inventory(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out_path = _resolve_repo_path(root, args.out)
    packages = (
        [p.strip() for p in args.packages.split(",") if p.strip()]
        if args.packages
        else [p for p in SHIPPING_PACKAGES if (root / p).is_dir()]
    )

    hiss_bin = find_hiss(args.hiss_bin)
    if hiss_bin is None:
        if not args.allow_skip:
            sys.stderr.write("[ERROR] hiss binary not found (pass --hiss-bin or --allow-skip)\n")
            return 2
        payload = {
            "schema_version": "1.0",
            "generator": "scripts/verify_hiss_rfc.py",
            "hiss_version": "unavailable",
            "mode": args.mode,
            "status": "skipped",
            "reason": "hiss binary not found",
            "totals": {
                "files": 0,
                "fns": 0,
                "ok_pure": 0,
                "ok_abort": 0,
                "skipped": 0,
                "timeouts": 0,
                "errors": 0,
            },
            "packages": {},
        }
        _atomic_write_text(out_path, json.dumps(payload, indent=2) + "\n")
        print(f"SKIP: hiss binary not found; wrote {out_path}")
        return 0

    hiss_version = _run_tool_version(hiss_bin, "hiss unknown")
    pkg_reports: dict[str, Any] = {}
    totals: Counter[str] = Counter()

    for pkg in packages:
        files = _collect_pkg_files(root, pkg)
        if not files:
            continue
        skip_reasons: Counter[str] = Counter()
        pkg_files = 0
        pkg_fns = 0
        pkg_pure = 0
        pkg_abort = 0
        pkg_skipped = 0
        pkg_timeouts = 0
        pkg_errors = 0

        with tempfile.TemporaryDirectory(prefix="hs_") as td:
            staging_root = Path(td)
            staged_entries = stage_sources_without_wing(root, files, staging_root)
            for src_file, staged_file in zip(files, staged_entries, strict=True):
                pkg_files += 1
                declared = _declared_goose_fns(src_file)
                cmd = [
                    str(hiss_bin),
                    "check",
                    str(staged_file),
                    "--follow-imports",
                    "--root",
                    str(staging_root),
                    "--mode",
                    args.mode,
                ]
                try:
                    res = subprocess.run(
                        cmd,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=args.timeout,
                    )
                except subprocess.TimeoutExpired:
                    pkg_timeouts += 1
                    skip_reasons["timeout"] += 1
                    continue
                if res.returncode != 0:
                    pkg_errors += 1
                    err_line = (res.stderr or res.stdout).strip().splitlines()
                    skip_reasons[err_line[0] if err_line else f"exit {res.returncode}"] += 1
                    continue
                parsed = parse_hiss_check_output(res.stdout + "\n" + res.stderr, declared)
                n_pure = len(parsed["ok_pure"])
                n_abort = len(parsed["ok_abort"])
                n_skip = len(parsed["skips"])
                pkg_pure += n_pure
                pkg_abort += n_abort
                pkg_skipped += n_skip
                pkg_fns += n_pure + n_abort + n_skip
                for _, reason in parsed["skips"]:
                    skip_reasons[reason] += 1

        pkg_reports[pkg] = {
            "files": pkg_files,
            "fns": pkg_fns,
            "ok_pure": pkg_pure,
            "ok_abort": pkg_abort,
            "skipped": pkg_skipped,
            "timeouts": pkg_timeouts,
            "errors": pkg_errors,
            "skip_reasons": dict(
                sorted(skip_reasons.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
        }
        totals["files"] += pkg_files
        totals["fns"] += pkg_fns
        totals["ok_pure"] += pkg_pure
        totals["ok_abort"] += pkg_abort
        totals["skipped"] += pkg_skipped
        totals["timeouts"] += pkg_timeouts
        totals["errors"] += pkg_errors

    payload = {
        "schema_version": "1.0",
        "generator": "scripts/verify_hiss_rfc.py",
        "hiss_version": hiss_version,
        "mode": args.mode,
        "status": "ok" if totals["errors"] == 0 and totals["timeouts"] == 0 else "partial",
        "totals": {
            "files": totals["files"],
            "fns": totals["fns"],
            "ok_pure": totals["ok_pure"],
            "ok_abort": totals["ok_abort"],
            "skipped": totals["skipped"],
            "timeouts": totals["timeouts"],
            "errors": totals["errors"],
        },
        "packages": pkg_reports,
    }
    _atomic_write_text(out_path, json.dumps(payload, indent=2) + "\n")
    print(
        f"inventory: wrote {out_path} "
        f"(files={totals['files']} fns={totals['fns']} "
        f"pure={totals['ok_pure']} abort={totals['ok_abort']} "
        f"skipped={totals['skipped']} timeouts={totals['timeouts']} errors={totals['errors']})"
    )
    return 0


def load_targets_registry(targets_path: Path) -> dict[str, Any]:
    if not targets_path.is_file():
        raise FileNotFoundError(f"Targets registry not found: {targets_path}")
    data = json.loads(targets_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
        raise ValueError(f"Invalid targets registry schema in {targets_path}")
    return data


def _target_source_file(target: dict[str, Any]) -> str:
    return str(target.get("file") or target.get("source_file") or "").replace("\\", "/").strip()


def _target_model_file(target: dict[str, Any]) -> str:
    explicit = str(target.get("model_file", "")).strip()
    if explicit:
        return explicit if explicit.endswith(".lean") else f"{explicit}.lean"
    mod = str(target.get("model_module") or target.get("lean_module") or "").strip()
    if mod:
        return f"{mod.rsplit('.', 1)[-1]}.lean"
    return f"{_pascal_from_rel(_target_source_file(target))}.lean"


def _target_namespace(target: dict[str, Any], model_file: str) -> str:
    explicit = str(
        target.get("namespace") or target.get("model_namespace") or ""
    ).strip()
    if explicit:
        return explicit
    return f"WingModels.{model_file[:-5]}"


def _target_fn_globs(target: dict[str, Any]) -> list[str]:
    raw = target.get("fn")
    if raw is None:
        raw = target.get("fns")
    if raw is None:
        raw = target.get("entry_fn")
    if raw is None:
        raw = target.get("entry_fns")
    if raw is None:
        return []
    if isinstance(raw, str):
        return [item.strip() for item in raw.split(",") if item.strip()]
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _format_lean_header(
    hiss_version: str,
    rel_file: str,
    sha256_hex: str,
    mode: str,
    strict: bool,
    fn_globs: list[str],
    skipped_fns: list[str],
) -> str:
    fn_label = ",".join(fn_globs) if fn_globs else "all"
    skip_label = ", ".join(skipped_fns) if skipped_fns else "none"
    return (
        "-- Generated by scripts/verify_hiss_rfc.py (do not edit manually).\n"
        f"-- Tool: {hiss_version}\n"
        f"-- Source: {rel_file}\n"
        f"-- Source-SHA256: {sha256_hex}\n"
        f"-- Mode: {mode}\n"
        f"-- Strict: {'true' if strict else 'false'}\n"
        f"-- Functions: {fn_label}\n"
        f"-- Skipped: {skip_label}\n\n"
    )


def cmd_generate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    targets_path = _resolve_repo_path(root, args.targets)
    lean_dir = _resolve_repo_path(root, args.lean_dir)
    models_dir = lean_dir / "WingModels"

    hiss_bin = find_hiss(args.hiss_bin)
    if hiss_bin is None:
        if args.allow_skip:
            print("SKIP: hiss binary not found; skipping Lean model generation")
            return 0
        sys.stderr.write("[ERROR] hiss binary not found (pass --hiss-bin or --allow-skip)\n")
        return 2

    try:
        registry = load_targets_registry(targets_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2

    hiss_version = _run_tool_version(hiss_bin, "hiss unknown")
    targets: list[dict[str, Any]] = registry["targets"]
    generated = 0

    for target in targets:
        rel_file = _target_source_file(target)
        if not rel_file:
            sys.stderr.write("[ERROR] Target entry missing 'file'\n")
            return 2
        src_path = (root / rel_file).resolve()
        if not src_path.is_file():
            sys.stderr.write(f"[ERROR] Target source file not found: {rel_file}\n")
            return 2

        model_file = _target_model_file(target)
        namespace = _target_namespace(target, model_file)
        fn_globs = _target_fn_globs(target)
        mode = str(target.get("mode", args.mode))
        strict = bool(target.get("strict", True))
        bounded_loops = bool(target.get("bounded_loops", False))
        follow_imports = bool(target.get("follow_imports", True))
        sha256_hex = hashlib.sha256(src_path.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory(prefix="hs_") as td:
            staging_root = Path(td)
            staged_list = stage_sources_without_wing(root, [src_path], staging_root)
            if not staged_list:
                sys.stderr.write(f"[ERROR] Failed to stage target file: {rel_file}\n")
                return 2
            staged_entry = staged_list[0]
            tmp_out = staging_root / "_out.lean"

            cmd = [
                str(hiss_bin),
                "lean",
                str(staged_entry),
                "--namespace",
                namespace,
                "--mode",
                mode,
                "-o",
                str(tmp_out),
            ]
            if follow_imports:
                cmd.extend(["--root", str(staging_root), "--follow-imports"])
            if fn_globs:
                cmd.extend(["--fn", ",".join(fn_globs)])
            if bounded_loops:
                cmd.append("--bounded-loops")
            if strict:
                cmd.append("--strict")

            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=args.timeout,
                )
            except subprocess.TimeoutExpired:
                sys.stderr.write(f"[ERROR] hiss lean timed out for {rel_file}\n")
                return 1

            combined = (res.stdout + "\n" + res.stderr).strip()
            if res.returncode != 0 or not tmp_out.is_file():
                sys.stderr.write(
                    f"[ERROR] hiss lean failed for {rel_file} (rc={res.returncode}):\n{combined}\n"
                )
                return 1

            parsed_skips = parse_hiss_check_output(combined)["skips"]
            skipped_fns = [f"{fn} ({reason})" for fn, reason in parsed_skips]
            body = tmp_out.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")

        header = _format_lean_header(
            hiss_version=hiss_version,
            rel_file=rel_file,
            sha256_hex=sha256_hex,
            mode=mode,
            strict=strict,
            fn_globs=fn_globs,
            skipped_fns=skipped_fns,
        )
        out_file = models_dir / model_file
        _atomic_write_text(out_file, header + body.lstrip("\n"))
        generated += 1
        print(f"generate: {rel_file} -> {_display_rel(out_file, root)}")

    print(f"generate: wrote {generated} Lean model file(s)")
    return 0


def parse_source_anchor(anchor: str, default_file: str = "") -> tuple[str, int, int]:
    """Parse Spec-IR source anchors such as `spar/h2.goose:700-740`."""
    cleaned = anchor.split(" (inlined from ", 1)[0].strip()
    match = SOURCE_ANCHOR_RE.match(cleaned)
    if not match:
        return default_file.replace("\\", "/"), 1, 1
    file_rel = match.group(1).replace("\\", "/")
    start_line = max(int(match.group(2)), 1)
    end_line = max(int(match.group(3)) if match.group(3) else start_line, start_line)
    return file_rel, start_line, end_line


def extract_rfc_refs_by_line(src_path: Path) -> list[tuple[int, str]]:
    """Return `(1_based_line, normalized_ref)` pairs from comments in `src_path`."""
    if not src_path.is_file():
        return []
    refs: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(
        src_path.read_text(encoding="utf-8", errors="replace").splitlines(),
        start=1,
    ):
        for match in RFC_SECTION_RE.finditer(raw_line):
            num = int(match.group(1))
            if not (1 <= num < 15000):
                continue
            section = (match.group(2) or "").rstrip(".")
            label = f"RFC {num} Section {section}" if section else f"RFC {num}"
            refs.append((line_no, label))
    return refs


def _join_rfc_refs(
    refs_by_line: list[tuple[int, str]],
    item_line: int,
    fn_start: int,
    fn_end: int,
) -> str:
    def _dedupe(items: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    exact = _dedupe([ref for ln, ref in refs_by_line if ln == item_line])
    if exact:
        return "; ".join(exact)
    enclosed = _dedupe([ref for ln, ref in refs_by_line if fn_start <= ln <= fn_end])
    if not enclosed:
        return ""
    # Prefer citations carrying an explicit section number over bare RFC mentions.
    with_section = [ref for ref in enclosed if " Section " in ref]
    chosen = with_section if with_section else enclosed
    return "; ".join(chosen)


def _join_logbook_tag(
    tags: list[TagEntry],
    item_line: int,
    fn_start: int,
    fn_end: int,
    fn_name: str,
) -> str:
    exact = [tag for tag in tags if tag.line == item_line]
    if exact:
        return f"{exact[0].kind}({exact[0].group})"
    enclosed = [tag for tag in tags if fn_start <= tag.line <= fn_end]
    if enclosed:
        nearest = min(enclosed, key=lambda tag: abs(tag.line - item_line))
        return f"{nearest.kind}({nearest.group})"
    anchored = [tag for tag in tags if tag.symbol == fn_name]
    if anchored:
        return f"{anchored[0].kind}({anchored[0].group})"
    return ""


def _load_bindings(registry: dict[str, Any]) -> dict[tuple[str, str, str, str], TheoremBinding]:
    bindings: dict[tuple[str, str, str, str], TheoremBinding] = {}
    for target in registry.get("targets", []):
        default_file = _target_source_file(target)
        default_module = str(target.get("lean_module", "")).strip()
        for raw_thm in target.get("theorems", []):
            if not isinstance(raw_thm, dict):
                continue
            file_rel = str(raw_thm.get("file", default_file)).replace("\\", "/")
            fn_name = str(raw_thm.get("fn", "")).strip()
            lean_mod = str(raw_thm.get("lean_module", default_module)).strip()
            lean_thm = str(
                raw_thm.get("lean_theorem")
                or raw_thm.get("theorem")
                or raw_thm.get("name")
                or ""
            ).strip()
            status = str(raw_thm.get("status", "unverified")).strip()
            if not (file_rel and fn_name):
                continue
            extra_obs = raw_thm.get("obligations")
            if isinstance(extra_obs, list) and extra_obs:
                pairs = [
                    (
                        str(item.get("file", file_rel)).replace("\\", "/"),
                        str(item.get("fn", fn_name)).strip(),
                        str(item.get("kind", raw_thm.get("kind", ""))).strip(),
                        str(item.get("key", "")).strip(),
                    )
                    for item in extra_obs
                    if isinstance(item, dict)
                ]
            else:
                kind = str(raw_thm.get("kind", "")).strip()
                key = str(raw_thm.get("obligation_key") or raw_thm.get("key") or "").strip()
                pairs = [(file_rel, fn_name, kind, key)] if (kind and key) else []
            for p_file, p_fn, p_kind, p_key in pairs:
                if not (p_file and p_fn and p_kind and p_key):
                    continue
                bindings[(p_file, p_fn, p_kind, p_key)] = TheoremBinding(
                    file=p_file,
                    fn=p_fn,
                    kind=p_kind,
                    key=p_key,
                    lean_module=lean_mod,
                    lean_theorem=lean_thm,
                    status=status,
                )
    return bindings


def _is_synthesized_fsm_guard(req: dict[str, Any]) -> bool:
    return (
        str(req.get("template_id", "")).strip() == "REQ_EQ"
        and " on " in str(req.get("lhs", ""))
    )


def _resolve_obligation_status(
    binding: TheoremBinding | None,
    verified_theorems: set[str] | None,
    tools_available: bool,
) -> str:
    if binding is not None:
        if (
            verified_theorems is not None
            and binding.lean_theorem
            and binding.lean_theorem in verified_theorems
        ):
            return "verified"
        if binding.status == "failed":
            return "failed"
        if not tools_available:
            return "skipped"
        return "unverified"
    return "unverified" if tools_available else "skipped"


def _positive_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _item_line(item: dict[str, Any], anchor_line: int, fn_start: int) -> int:
    explicit = _positive_int(item.get("line"))
    if explicit is not None:
        return explicit
    if anchor_line == 1 and not str(item.get("source", "")).strip():
        return fn_start
    return anchor_line


def extract_obligations_from_spec_ir(
    spec_ir: dict[str, Any],
    default_file: str,
    root: Path,
    bindings: dict[tuple[str, str, str, str], TheoremBinding],
    verified_theorems: set[str] | None = None,
    tools_available: bool = True,
) -> list[dict[str, Any]]:
    """Extract structured obligations from Spec-IR v1.0 or v1.1 JSON."""
    version = str(spec_ir.get("schema_version", "1.0"))
    if version not in SUPPORTED_SPEC_VERSIONS:
        sys.stderr.write(f"[WARN] Unexpected Spec-IR schema_version '{version}' in {default_file}\n")

    tag_cache: dict[str, list[TagEntry]] = {}
    rfc_cache: dict[str, list[tuple[int, str]]] = {}

    def _file_meta(file_rel: str) -> tuple[list[TagEntry], list[tuple[int, str]]]:
        if file_rel not in tag_cache:
            src_path = (root / file_rel).resolve()
            if src_path.is_file() and src_path.is_relative_to(root.resolve()):
                tags, _ = parse_file(src_path, root.resolve())
                tag_cache[file_rel] = tags
                rfc_cache[file_rel] = extract_rfc_refs_by_line(src_path)
            else:
                tag_cache[file_rel] = []
                rfc_cache[file_rel] = []
        return tag_cache[file_rel], rfc_cache[file_rel]

    obligations: list[dict[str, Any]] = []
    seq_counts: Counter[tuple[str, str, str]] = Counter()

    def _append_item(
        file_rel: str,
        fn_name: str,
        item_line: int,
        fn_start: int,
        fn_end: int,
        kind: str,
        key: str,
        source_expr: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        tags, refs = _file_meta(file_rel)
        seq_counts[(file_rel, fn_name, kind)] += 1
        seq_idx = seq_counts[(file_rel, fn_name, kind)]
        binding = bindings.get((file_rel, fn_name, kind, key))
        entry: dict[str, Any] = {
            "id": f"{file_rel}:{fn_name}:{kind}:{seq_idx}",
            "file": file_rel,
            "fn": fn_name,
            "line": item_line,
            "kind": kind,
            "key": key,
            "source_expr": source_expr,
            "rfc_ref": _join_rfc_refs(refs, item_line, fn_start, fn_end),
            "logbook_tag": _join_logbook_tag(tags, item_line, fn_start, fn_end, fn_name),
            "hiss_status": _resolve_obligation_status(binding, verified_theorems, tools_available),
            "lean_module": binding.lean_module if binding else "",
            "lean_theorem": binding.lean_theorem if binding else "",
        }
        if extra:
            entry.update(extra)
        obligations.append(entry)

    for fn_obj in spec_ir.get("functions", []):
        if not isinstance(fn_obj, dict):
            continue
        fn_name = str(fn_obj.get("name", "")).strip()
        fn_file, fn_start, fn_end = parse_source_anchor(
            str(fn_obj.get("source", "")),
            default_file=default_file,
        )
        start_v11 = _positive_int(fn_obj.get("start_line"))
        end_v11 = _positive_int(fn_obj.get("end_line"))
        if start_v11 is not None:
            fn_start = start_v11
            fn_end = max(end_v11 if end_v11 is not None else start_v11, start_v11)
        elif end_v11 is not None:
            fn_end = max(end_v11, fn_start)

        for row in fn_obj.get("fsm_rows", []):
            if not isinstance(row, dict):
                continue
            row_file, anchor_line, _ = parse_source_anchor(str(row.get("source", "")), fn_file)
            row_line = _item_line(row, anchor_line, fn_start)
            state = str(row.get("state", "")).strip()
            event = str(row.get("event", "")).strip()
            guard = str(row.get("guard", "")).strip()
            nxt = str(row.get("next", "")).strip()
            key = f"{state}|{event}|{guard}|{nxt}"
            expr = f"{state} on {event}" + (f" [{guard}]" if guard else "") + f" -> {nxt}"
            _append_item(
                row_file, fn_name, row_line, fn_start, fn_end, "state_transition", key, expr
            )

        for req in fn_obj.get("requirements", []):
            if not isinstance(req, dict):
                continue
            req_file, anchor_line, _ = parse_source_anchor(str(req.get("source", "")), fn_file)
            req_line = _item_line(req, anchor_line, fn_start)
            tmpl = str(req.get("template_id", "REQ_PRED")).strip()
            lhs = str(req.get("lhs", "")).strip()
            rhs = str(req.get("rhs", "")).strip()
            else_ret = str(req.get("else_ret", "")).strip()
            inlined_from = str(req.get("inlined_from", "")).strip()

            if not _is_synthesized_fsm_guard(req):
                g_key = f"{tmpl}|{lhs}|{rhs}"
                g_expr = f"{tmpl}: {lhs}" + (f" vs {rhs}" if rhs else "")
                extra: dict[str, Any] = {}
                if else_ret:
                    extra["else_ret"] = else_ret
                if inlined_from:
                    extra["inlined_from"] = inlined_from
                _append_item(
                    req_file,
                    fn_name,
                    req_line,
                    fn_start,
                    fn_end,
                    "guard",
                    g_key,
                    g_expr,
                    extra or None,
                )

            if else_ret and ERROR_CODE_RE.search(else_ret):
                e_key = f"{tmpl}|{lhs}|{else_ret}"
                e_expr = f"{lhs} else {else_ret}" if lhs else else_ret
                e_extra = {"inlined_from": inlined_from} if inlined_from else None
                _append_item(
                    req_file,
                    fn_name,
                    req_line,
                    fn_start,
                    fn_end,
                    "error_code",
                    e_key,
                    e_expr,
                    e_extra,
                )

        for item in fn_obj.get("unchecked_surface", []):
            if not isinstance(item, dict):
                continue
            u_file, anchor_line, _ = parse_source_anchor(str(item.get("source", "")), fn_file)
            u_line = _item_line(item, anchor_line, fn_start)
            cat = str(item.get("category", "")).strip()
            it = str(item.get("item", "")).strip()
            dom = str(item.get("domain", "")).strip()
            b_key = f"{cat}|{it}|{dom}"
            b_expr = f"{cat}: {it}" + (f" ({dom})" if dom else "")
            _append_item(u_file, fn_name, u_line, fn_start, fn_end, "bounds", b_key, b_expr)

        for op in fn_obj.get("wire_ops", []):
            if not isinstance(op, dict) or str(op.get("kind", "")).strip() != "SAT_OP":
                continue
            o_file, anchor_line, _ = parse_source_anchor(str(op.get("source", "")), fn_file)
            o_line = _item_line(op, anchor_line, fn_start)
            val = str(op.get("value_expression", "")).strip()
            targ = str(op.get("target", "")).strip()
            inlined_from = str(op.get("inlined_from", "")).strip()
            o_key = f"SAT_OP|{val}|{targ}"
            o_expr = f"SAT_OP: {val}" + (f" -> {targ}" if targ else "")
            o_extra = {"inlined_from": inlined_from} if inlined_from else None
            _append_item(
                o_file, fn_name, o_line, fn_start, fn_end, "overflow", o_key, o_expr, o_extra
            )

    return obligations


def _hash_proof_files(lean_dir: Path) -> dict[str, str]:
    verify_dir = lean_dir / "WingVerify"
    if not verify_dir.is_dir():
        return {}
    hashes: dict[str, str] = {}
    for path in sorted(verify_dir.rglob("*.lean")):
        rel = path.relative_to(lean_dir).as_posix()
        hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def write_verified_theorems(
    out_path: Path,
    lean_dir: Path,
    lean_version: str,
    axiom_map: dict[str, list[str]],
    clean_theorems: set[str],
) -> None:
    axiom_union = sorted({ax for thm in clean_theorems for ax in axiom_map.get(thm, [])})
    payload = {
        "schema_version": "1.0",
        "generator": "scripts/verify_hiss_rfc.py",
        "lean_version": lean_version,
        "axiom_union": axiom_union,
        "bad_axioms": [],
        "proof_files": _hash_proof_files(lean_dir),
        "verified_theorems": sorted(clean_theorems),
    }
    _atomic_write_text(out_path, json.dumps(payload, indent=2) + "\n")


def load_verified_theorems(
    path: Path | None,
    lean_dir: Path,
) -> tuple[set[str] | None, dict[str, Any] | None]:
    if path is None or not path.is_file():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"[WARN] Ignoring unreadable verified theorems file {path}: {exc}\n")
        return None, None
    if not isinstance(data, dict):
        return None, None
    bad_axioms = data.get("bad_axioms")
    axiom_union = data.get("axiom_union")
    thms = data.get("verified_theorems")
    recorded_hashes = data.get("proof_files")
    if (
        not isinstance(bad_axioms, list)
        or bad_axioms
        or not isinstance(axiom_union, list)
        or any(str(ax) not in ALLOWED_AXIOMS for ax in axiom_union)
        or not isinstance(thms, list)
    ):
        sys.stderr.write(f"[WARN] Rejecting invalid/tainted verified theorems file {path}\n")
        return None, None
    if isinstance(recorded_hashes, dict) and recorded_hashes:
        current_hashes = _hash_proof_files(lean_dir)
        if current_hashes != recorded_hashes:
            sys.stderr.write(
                f"[WARN] Proof file SHA-256 mismatch against {path}; re-run check-axioms --with-lean\n"
            )
            return None, None
    return {str(t).strip() for t in thms if str(t).strip()}, data


def format_obligations_json(payload: dict[str, Any]) -> str:
    """Format obligations JSON with one compact line per source and obligation."""
    parts = [
        "{",
        f'  "schema_version": {json.dumps(payload["schema_version"])},',
        f'  "generator": {json.dumps(payload["generator"])},',
        f'  "goose2rfc_status": {json.dumps(payload["goose2rfc_status"])},',
        f'  "diagnostics": {json.dumps(payload["diagnostics"], ensure_ascii=False)},',
    ]
    sources = payload.get("sources", [])
    if sources:
        parts.append('  "sources": [')
        for idx, item in enumerate(sources):
            comma = "," if idx + 1 < len(sources) else ""
            parts.append(f"    {json.dumps(item, ensure_ascii=False)}{comma}")
        parts.append("  ],")
    else:
        parts.append('  "sources": [],')
    obligations = payload.get("obligations", [])
    if obligations:
        parts.append('  "obligations": [')
        for idx, item in enumerate(obligations):
            comma = "," if idx + 1 < len(obligations) else ""
            parts.append(f"    {json.dumps(item, ensure_ascii=False)}{comma}")
        parts.append("  ]")
    else:
        parts.append('  "obligations": []')
    parts.append("}")
    return "\n".join(parts) + "\n"


def format_obligations_tsv(obligations: list[dict[str, Any]]) -> str:
    lines = ["\t".join(OBLIGATION_TSV_COLUMNS)]
    for ob in obligations:
        row = [_sanitize_tsv(str(ob.get(col, ""))) for col in OBLIGATION_TSV_COLUMNS]
        lines.append("\t".join(row))
    return "\n".join(lines) + "\n"


def _rel_link(target: Path, base_dir: Path) -> str:
    return os.path.relpath(target, base_dir).replace("\\", "/")


def render_verification_matrix(
    root: Path,
    matrix_path: Path,
    obligations_json_path: Path,
    obligations_tsv_path: Path,
    obligations: list[dict[str, Any]],
    source_statuses: list[dict[str, Any]],
    inventory: dict[str, Any] | None,
    axiom_summary: dict[str, Any],
) -> str:
    base_dir = matrix_path.parent
    ob_json_link = _rel_link(obligations_json_path, base_dir)
    ob_tsv_link = _rel_link(obligations_tsv_path, base_dir)

    status_counts = Counter(str(ob.get("hiss_status", "skipped")) for ob in obligations)
    pkg_ob_counts: dict[str, Counter[str]] = defaultdict(Counter)
    pkg_theorems: dict[str, set[str]] = defaultdict(set)
    for ob in obligations:
        rel_file = str(ob.get("file", ""))
        pkg = rel_file.split("/", 1)[0] if "/" in rel_file else "(root)"
        pkg_ob_counts[pkg][str(ob.get("hiss_status", "skipped"))] += 1
        pkg_ob_counts[pkg]["total"] += 1
        thm = str(ob.get("lean_theorem", "")).strip()
        if thm:
            pkg_theorems[pkg].add(thm)

    bound_count = sum(1 for ob in obligations if str(ob.get("lean_theorem", "")).strip())
    kernel_checked = int(axiom_summary.get("kernel_checked", 0))
    lines: list[str] = [
        "# Verification matrix",
        "",
        *_wrap_md(
            "Generated by `scripts/verify_hiss_rfc.py emit`. Do not edit manually."
        ),
        "",
        *_wrap_md(
            f"Machine-readable artifacts: [obligations.json]({ob_json_link}) and "
            f"[obligations.tsv]({ob_tsv_link})."
        ),
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| Target files | {len(source_statuses)} |",
        f"| Proof obligations | {len(obligations)} |",
        f"| Bound to Lean theorems | {bound_count} |",
        f"| Verified | {status_counts['verified']} |",
        f"| Unverified | {status_counts['unverified']} |",
        f"| Skipped | {status_counts['skipped']} |",
        f"| Failed | {status_counts['failed']} |",
        f"| Kernel-checked Lean theorems | {kernel_checked} |",
        f"| Axiom audit status | {axiom_summary['status']} |",
        "",
        "## Package coverage",
        "",
        "| Package | Obligations | Verified | Unverified | Skipped | Failed | hiss pure/abort/fns | Bound theorems |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- | ---: |",
    ]

    inv_pkgs = inventory.get("packages", {}) if isinstance(inventory, dict) else {}
    all_pkgs = sorted(set(pkg_ob_counts) | set(inv_pkgs))
    if not all_pkgs:
        lines.append("| (none) | 0 | 0 | 0 | 0 | 0 | n/a | 0 |")
    else:
        for pkg in all_pkgs:
            counts = pkg_ob_counts[pkg]
            inv = inv_pkgs.get(pkg)
            if isinstance(inv, dict):
                hiss_col = f"{inv.get('ok_pure', 0)}/{inv.get('ok_abort', 0)}/{inv.get('fns', 0)}"
            else:
                hiss_col = "n/a"
            lines.append(
                f"| `{pkg}` | {counts['total']} | {counts['verified']} | "
                f"{counts['unverified']} | {counts['skipped']} | {counts['failed']} | "
                f"{hiss_col} | {len(pkg_theorems[pkg])} |"
            )

    lines.extend(["", "## Verified Lean 4 bindings", ""])
    verified_obs = [ob for ob in obligations if ob.get("hiss_status") == "verified"]
    if not verified_obs:
        lines.extend(
            _wrap_md("No obligations are currently bound to kernel-checked Lean 4 theorems.")
        )
    else:
        lines.append("| ID | Kind | RFC ref | Logbook tag | Lean theorem |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for ob in verified_obs:
            rfc = str(ob.get("rfc_ref", "")) or "-"
            tag = str(ob.get("logbook_tag", "")) or "-"
            thm = f"`{ob['lean_theorem']}`" if ob.get("lean_theorem") else "-"
            lines.append(f"| `{ob['id']}` | `{ob['kind']}` | {rfc} | {tag} | {thm} |")

    lines.extend(["", "## Target source status", ""])
    lines.append("| File | goose2rfc status | Diagnostic |")
    lines.append("| :--- | :--- | :--- |")
    for item in source_statuses:
        rel_file = str(item["file"])
        target_path = root / rel_file
        file_cell = (
            f"[{rel_file}]({_rel_link(target_path, base_dir)})"
            if target_path.is_file()
            else f"`{rel_file}`"
        )
        diag = _sanitize_tsv(str(item.get("diagnostic", ""))) or "-"
        lines.append(f"| {file_cell} | {item['status']} | {diag} |")

    lines.extend(["", "## Obligations", ""])
    if not obligations:
        lines.extend(
            _wrap_md("No proof obligations were extracted from the current target set.")
        )
    else:
        lines.extend(
            _wrap_md(
                f"All {len(obligations)} extracted obligations ({status_counts['verified']} "
                f"verified, {status_counts['unverified']} unverified, "
                f"{status_counts['skipped']} skipped, {status_counts['failed']} failed) "
                f"live in [obligations.tsv]({ob_tsv_link}) and "
                f"[obligations.json]({ob_json_link})."
            )
        )

    lines.extend(
        [
            "",
            "## Axiom audit",
            "",
            *_wrap_md(
                f"Lexical sorry/axiom scan status: `{axiom_summary['status']}` "
                f"({axiom_summary['files_scanned']} `.lean` file(s) scanned, "
                f"{axiom_summary['findings']} finding(s))."
            ),
            "",
        ]
    )
    if axiom_summary.get("note"):
        lines.extend(_wrap_md(str(axiom_summary["note"])))
        lines.append("")
    return "\n".join(lines)


def _check_file_drift(path: Path, expected: str) -> str | None:
    if not path.is_file():
        return f"Missing generated file: {path}"
    actual = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    if actual == expected:
        return None
    diff = list(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"{path} (disk)",
            tofile=f"{path} (expected)",
            n=2,
        )
    )
    preview = "".join(diff[:40])
    return f"Drift detected in {path}:\n{preview}"


def _scan_lexical_summary(lean_dir: Path) -> dict[str, Any]:
    if not lean_dir.is_dir():
        return {
            "status": "skipped",
            "files_scanned": 0,
            "findings": 0,
            "note": f"Lean directory `{lean_dir.as_posix()}` is not present.",
        }
    files, findings = scan_lean_axioms(lean_dir, exclude_prelude=False)
    if not files:
        return {
            "status": "skipped",
            "files_scanned": 0,
            "findings": 0,
            "note": f"No `.lean` files were found under `{lean_dir.as_posix()}`.",
        }
    return {
        "status": "clean" if not findings else "failed",
        "files_scanned": len(files),
        "findings": len(findings),
        "note": "",
    }


def run_emit(
    root: Path,
    targets_path: Path,
    obligations_json_path: Path,
    obligations_tsv_path: Path,
    matrix_path: Path,
    goose2rfc_bin: Path | None,
    inventory_path: Path | None,
    check_mode: bool,
    verified_theorems: set[str] | None = None,
    verified_theorems_path: Path | None = None,
) -> int:
    try:
        registry = load_targets_registry(targets_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2

    lean_dir = targets_path.parent / "lean"
    verified_meta: dict[str, Any] | None = None
    if verified_theorems is None and verified_theorems_path is not None:
        verified_theorems, verified_meta = load_verified_theorems(verified_theorems_path, lean_dir)

    bindings = _load_bindings(registry)
    hiss_present = find_hiss() is not None
    lake_present = find_lake() is not None
    tools_available = bool(verified_theorems is not None or (hiss_present and lake_present))

    obligations: list[dict[str, Any]] = []
    source_statuses: list[dict[str, Any]] = []
    diagnostics: list[str] = []

    if goose2rfc_bin is None:
        msg = "goose2rfc binary not found; emitting honest skipped status"
        sys.stderr.write(f"[SKIP] {msg}\n")
        diagnostics.append(msg)

    for target in registry.get("targets", []):
        rel_file = _target_source_file(target)
        if not rel_file:
            continue
        if goose2rfc_bin is None:
            source_statuses.append(
                {"file": rel_file, "status": "skipped", "diagnostic": "goose2rfc binary not found"}
            )
            continue
        fn_globs = _target_fn_globs(target)
        cmd = [str(goose2rfc_bin), "compile", rel_file, "--format", "json"]
        if fn_globs:
            cmd.extend(["--fn", ",".join(fn_globs)])
        try:
            res = subprocess.run(
                cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            diag = "goose2rfc compile timed out"
            source_statuses.append({"file": rel_file, "status": "failed", "diagnostic": diag})
            diagnostics.append(f"{rel_file}: {diag}")
            continue
        stdout_text = res.stdout.strip()
        if not stdout_text:
            diag = (res.stderr or f"exit {res.returncode} with empty stdout").strip()
            source_statuses.append({"file": rel_file, "status": "failed", "diagnostic": diag})
            diagnostics.append(f"{rel_file}: {diag}")
            continue
        try:
            spec_ir = json.loads(stdout_text)
        except json.JSONDecodeError as exc:
            diag = f"invalid Spec-IR JSON: {exc}"
            source_statuses.append({"file": rel_file, "status": "failed", "diagnostic": diag})
            diagnostics.append(f"{rel_file}: {diag}")
            continue
        if not isinstance(spec_ir, dict):
            diag = "invalid Spec-IR JSON: root is not an object"
            source_statuses.append({"file": rel_file, "status": "failed", "diagnostic": diag})
            diagnostics.append(f"{rel_file}: {diag}")
            continue
        status = "ok" if res.returncode == 0 else "partial"
        diag = res.stderr.strip() if res.returncode != 0 else ""
        src_entry: dict[str, Any] = {
            "file": rel_file,
            "status": status,
            "diagnostic": diag,
            "schema_version": str(spec_ir.get("schema_version", "1.0")),
        }
        enum_decls = spec_ir.get("enum_decls")
        if isinstance(enum_decls, list):
            src_entry["enum_decls"] = len(enum_decls)
        source_statuses.append(src_entry)
        if diag:
            diagnostics.append(f"{rel_file}: {diag}")
        obligations.extend(
            extract_obligations_from_spec_ir(
                spec_ir=spec_ir,
                default_file=rel_file,
                root=root,
                bindings=bindings,
                verified_theorems=verified_theorems,
                tools_available=tools_available,
            )
        )

    inventory_data: dict[str, Any] | None = None
    if inventory_path is not None and inventory_path.is_file():
        try:
            loaded_inv = json.loads(inventory_path.read_text(encoding="utf-8"))
            if isinstance(loaded_inv, dict):
                inventory_data = loaded_inv
        except (OSError, json.JSONDecodeError):
            inventory_data = None

    axiom_summary = _scan_lexical_summary(lean_dir)
    if verified_theorems is not None:
        axiom_summary["kernel_checked"] = len(verified_theorems)
        if verified_meta is not None:
            ax_list = verified_meta.get("axiom_union", [])
            lean_ver = str(verified_meta.get("lean_version", "")).strip()
            axiom_summary["note"] = (
                f"Kernel `#print axioms` checked {len(verified_theorems)} theorem(s) "
                f"on `{lean_ver}` with axiom union `{ax_list}`."
            )
        else:
            axiom_summary["note"] = (
                f"Kernel `#print axioms` checked {len(verified_theorems)} theorem(s)."
            )

    json_payload = {
        "schema_version": "1.0",
        "generator": "scripts/verify_hiss_rfc.py",
        "goose2rfc_status": "skipped"
        if goose2rfc_bin is None
        else ("ok" if all(s["status"] == "ok" for s in source_statuses) else "partial"),
        "diagnostics": diagnostics,
        "sources": source_statuses,
        "obligations": obligations,
    }
    expected_json = format_obligations_json(json_payload)
    expected_tsv = format_obligations_tsv(obligations)
    expected_md = render_verification_matrix(
        root=root,
        matrix_path=matrix_path,
        obligations_json_path=obligations_json_path,
        obligations_tsv_path=obligations_tsv_path,
        obligations=obligations,
        source_statuses=source_statuses,
        inventory=inventory_data,
        axiom_summary=axiom_summary,
    )

    outputs = (
        (obligations_json_path, expected_json),
        (obligations_tsv_path, expected_tsv),
        (matrix_path, expected_md),
    )
    if check_mode:
        drifts = []
        for out_path, expected in outputs:
            diff_msg = _check_file_drift(out_path, expected)
            if diff_msg:
                drifts.append(diff_msg)
        if drifts:
            for msg in drifts:
                sys.stderr.write(f"[DRIFT] {msg}\n")
            return 1
        print("emit --check: obligations and verification matrix are up to date")
        return 0

    for out_path, expected in outputs:
        _atomic_write_text(out_path, expected)
    print(
        f"emit: wrote {len(obligations)} obligation(s) to "
        f"{obligations_json_path}, {obligations_tsv_path}, {matrix_path}"
    )
    return 0


def cmd_emit(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    targets_path = _resolve_repo_path(root, args.targets)
    ob_json = _resolve_repo_path(root, args.obligations_json)
    ob_tsv = _resolve_repo_path(root, args.obligations_tsv)
    matrix_md = _resolve_repo_path(root, args.matrix_md)
    inv_path = _resolve_repo_path(root, args.inventory) if args.inventory else None
    vt_path = (
        _resolve_repo_path(root, args.verified_theorems)
        if args.verified_theorems
        else None
    )
    goose2rfc_bin = find_goose2rfc(root, args.goose2rfc_bin)
    return run_emit(
        root=root,
        targets_path=targets_path,
        obligations_json_path=ob_json,
        obligations_tsv_path=ob_tsv,
        matrix_path=matrix_md,
        goose2rfc_bin=goose2rfc_bin,
        inventory_path=inv_path,
        check_mode=bool(args.check),
        verified_theorems_path=vt_path,
    )


def scan_lean_text_for_axioms(file_label: str, src: str) -> list[LexicalFinding]:
    """Scan a single Lean 4 source string after stripping comments and string literals."""
    cleaned = strip_lean_comments_and_strings(src)
    findings: list[LexicalFinding] = []
    orig_lines = src.splitlines()
    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        snippet = orig_lines[line_no - 1].strip() if line_no - 1 < len(orig_lines) else ""
        for match in FORBIDDEN_LEAN_TOKEN_RE.finditer(line):
            findings.append(LexicalFinding(file_label, line_no, match.group(1), snippet))
        for match in SKIP_KERNEL_TC_RE.finditer(line):
            findings.append(LexicalFinding(file_label, line_no, match.group(0), snippet))
    return findings


def scan_lean_axioms(
    lean_dir: Path,
    exclude_prelude: bool = False,
) -> tuple[list[Path], list[LexicalFinding]]:
    """Scan all `.lean` files under `lean_dir` (ignoring `.lake/`)."""
    files: list[Path] = []
    findings: list[LexicalFinding] = []
    for path in sorted(lean_dir.rglob("*.lean")):
        rel = path.relative_to(lean_dir)
        if ".lake" in rel.parts:
            continue
        if exclude_prelude and rel.as_posix() == "Hiss/Prelude.lean":
            continue
        files.append(path)
        src = path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_lean_text_for_axioms(rel.as_posix(), src))
    return files, findings


def discover_lean_theorems(lean_file: Path, lean_dir: Path) -> tuple[str, list[str]]:
    """Return `(module_name, qualified_public_theorems)` for a `.lean` file."""
    rel = lean_file.relative_to(lean_dir).with_suffix("")
    module_name = ".".join(rel.parts)
    cleaned = strip_lean_comments_and_strings(
        lean_file.read_text(encoding="utf-8", errors="replace")
    )
    scope_stack: list[tuple[str, str]] = []
    theorems: list[str] = []

    for line in cleaned.splitlines():
        m_ns = LEAN_NAMESPACE_RE.match(line)
        if m_ns:
            scope_stack.append(("ns", m_ns.group(1)))
            continue
        m_sec = LEAN_SECTION_RE.match(line)
        if m_sec:
            scope_stack.append(("sec", m_sec.group(1) or ""))
            continue
        m_end = LEAN_END_RE.match(line)
        if m_end and scope_stack:
            scope_stack.pop()
            continue
        m_thm = LEAN_THEOREM_RE.match(line)
        if m_thm and m_thm.group(1) is None:
            raw_name = m_thm.group(2)
            ns_parts = [name for kind, name in scope_stack if kind == "ns"]
            qual = ".".join([*ns_parts, raw_name]) if ns_parts else raw_name
            theorems.append(qual)

    return module_name, theorems


def parse_print_axioms_output(text: str) -> tuple[dict[str, list[str]], list[str]]:
    """Parse Lean `#print axioms` output into `{theorem: [axioms]}` and error lines."""
    result: dict[str, list[str]] = {}
    errors: list[str] = []
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        idx += 1
        if not line:
            continue
        if " depends on axioms: [" in line and "]" not in line.split(" depends on axioms: [", 1)[1]:
            buf = line
            while idx < len(lines) and "]" not in buf.split(" depends on axioms: [", 1)[1]:
                buf += " " + lines[idx].strip()
                idx += 1
            line = buf
        m_dep = PRINT_AXIOMS_DEPENDS_RE.match(line)
        if m_dep:
            thm = m_dep.group(1)
            raw_axioms = m_dep.group(2).strip()
            axioms = [ax.strip() for ax in raw_axioms.split(",") if ax.strip()]
            result[thm] = axioms
            continue
        m_none = PRINT_AXIOMS_NONE_RE.match(line)
        if m_none:
            result[m_none.group(1)] = []
            continue
        if PRINT_AXIOMS_ERR_RE.search(line) or ": error:" in line:
            errors.append(line)
    return result, errors


def evaluate_axiom_map(
    axiom_map: dict[str, list[str]],
    expected_theorems: set[str],
    verified_obligations: list[dict[str, Any]] | None = None,
) -> tuple[list[str], set[str]]:
    """Validate `#print axioms` output against ALLOWED_AXIOMS and obligations."""
    violations: list[str] = []
    clean_theorems: set[str] = set()

    for thm in sorted(expected_theorems):
        if thm not in axiom_map:
            violations.append(f"Missing '#print axioms' result for theorem '{thm}'")

    for thm, axioms in sorted(axiom_map.items()):
        bad = [ax for ax in axioms if ax not in ALLOWED_AXIOMS]
        if bad:
            violations.append(
                f"Theorem '{thm}' depends on disallowed axiom(s): {', '.join(bad)}"
            )
        else:
            clean_theorems.add(thm)

    if verified_obligations:
        for ob in verified_obligations:
            if ob.get("hiss_status") != "verified":
                continue
            thm = str(ob.get("lean_theorem", "")).strip()
            if not thm or thm not in clean_theorems:
                violations.append(
                    f"Obligation '{ob.get('id', '?')}' is marked verified without "
                    f"a clean checked theorem ('{thm or 'missing'}')"
                )

    return violations, clean_theorems


def run_check_axioms(
    root: Path,
    lean_dir: Path,
    targets_path: Path | None,
    obligations_json_path: Path | None,
    with_lean: bool,
    lake_bin: Path | None,
    exclude_prelude: bool,
    require_files: bool,
    allow_skip: bool,
    write_verified_path: Path | None = None,
) -> tuple[int, set[str] | None]:
    if not lean_dir.is_dir():
        msg = f"Lean directory not found: {lean_dir}"
        if require_files:
            sys.stderr.write(f"[ERROR] {msg}\n")
            return 1, None
        print(f"SKIP: {msg} (0 .lean files scanned)")
        return 0, None

    files, findings = scan_lean_axioms(lean_dir, exclude_prelude=exclude_prelude)
    if exclude_prelude:
        print("NOTE: Hiss/Prelude.lean excluded via --exclude-prelude")
    if not files:
        msg = f"No .lean files found under {lean_dir}"
        if require_files:
            sys.stderr.write(f"[ERROR] {msg}\n")
            return 1, None
        print(f"SKIP: {msg}")
        return 0, None

    if findings:
        for item in findings:
            sys.stderr.write(
                f"[AXIOM-FAIL] {item.file}:{item.line}: forbidden '{item.token}' "
                f"in `{item.snippet}`\n"
            )
        sys.stderr.write(
            f"[AXIOM-FAIL] Layer 1 lexical scan failed with {len(findings)} finding(s)\n"
        )
        return 1, None

    print(f"check-axioms (Layer 1): clean ({len(files)} .lean file(s) scanned)")
    if not with_lean:
        return 0, None

    if lake_bin is None:
        if allow_skip:
            print("SKIP: lake binary not found; skipping Layer 2 '#print axioms' audit")
            return 0, None
        sys.stderr.write("[ERROR] lake binary not found (pass --lake-bin or --allow-skip)\n")
        return 2, None

    verify_dir = lean_dir / "WingVerify"
    modules: list[str] = []
    expected_theorems: set[str] = set()
    if verify_dir.is_dir():
        for lean_file in sorted(verify_dir.rglob("*.lean")):
            mod_name, thms = discover_lean_theorems(lean_file, lean_dir)
            modules.append(mod_name)
            expected_theorems.update(thms)

    if targets_path is not None and targets_path.is_file():
        registry = load_targets_registry(targets_path)
        for target in registry.get("targets", []):
            mod = str(target.get("lean_module", "")).strip()
            if mod and mod not in modules:
                modules.append(mod)
            for raw_thm in target.get("theorems", []):
                if isinstance(raw_thm, dict):
                    t_mod = str(raw_thm.get("lean_module", "")).strip()
                    if t_mod and t_mod not in modules:
                        modules.append(t_mod)
                    t_name = str(
                        raw_thm.get("lean_theorem")
                        or raw_thm.get("theorem")
                        or raw_thm.get("name")
                        or ""
                    ).strip()
                    if t_name:
                        expected_theorems.add(t_name)

    if not expected_theorems:
        msg = "No WingVerify theorems found for '#print axioms' audit"
        if require_files:
            sys.stderr.write(f"[ERROR] {msg}\n")
            return 1, None
        print(f"SKIP: {msg}")
        return 0, set()

    script_lines = [f"import {mod}" for mod in sorted(set(modules))]
    script_lines.extend(f"#print axioms {thm}" for thm in sorted(expected_theorems))
    audit_src = "\n".join(script_lines) + "\n"

    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".lean",
        prefix="_audit_axioms_",
        encoding="utf-8",
        delete=False,
    ) as tmp:
        tmp.write(audit_src)
        tmp_path = Path(tmp.name)

    try:
        try:
            res = subprocess.run(
                [str(lake_bin), "env", "lean", str(tmp_path)],
                cwd=str(lean_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            sys.stderr.write("[ERROR] 'lake env lean' axiom audit timed out\n")
            return 1, None
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass

    combined = (res.stdout + "\n" + res.stderr).strip()
    axiom_map, parse_errors = parse_print_axioms_output(combined)
    verified_obs: list[dict[str, Any]] | None = None
    if obligations_json_path is not None and obligations_json_path.is_file():
        data = json.loads(obligations_json_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("obligations"), list):
            verified_obs = data["obligations"]

    violations, clean_theorems = evaluate_axiom_map(
        axiom_map=axiom_map,
        expected_theorems=expected_theorems,
        verified_obligations=verified_obs,
    )
    if res.returncode != 0:
        violations.insert(0, f"'lake env lean' exited with status {res.returncode}")
    for err in parse_errors:
        violations.append(f"Lean diagnostic: {err}")

    if violations:
        for msg in violations:
            sys.stderr.write(f"[AXIOM-FAIL] {msg}\n")
        return 1, None

    print(
        f"check-axioms (Layer 2): clean ({len(clean_theorems)} theorem(s) "
        f"checked against {sorted(ALLOWED_AXIOMS)})"
    )
    if write_verified_path is not None:
        lean_ver = "unknown"
        try:
            ver_res = subprocess.run(
                [str(lake_bin), "env", "lean", "--version"],
                cwd=str(lean_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            ver_lines = (ver_res.stdout or ver_res.stderr).strip().splitlines()
            if ver_lines:
                lean_ver = ver_lines[0].strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
        write_verified_theorems(
            out_path=write_verified_path,
            lean_dir=lean_dir,
            lean_version=lean_ver,
            axiom_map=axiom_map,
            clean_theorems=clean_theorems,
        )
        print(f"check-axioms: wrote {write_verified_path}")
    return 0, clean_theorems


def cmd_check_axioms(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    lean_dir = _resolve_repo_path(root, args.lean_dir)
    targets_path = _resolve_repo_path(root, args.targets) if args.targets else None
    ob_json = _resolve_repo_path(root, args.obligations_json) if args.obligations_json else None
    write_verified = (
        _resolve_repo_path(root, args.write_verified) if args.write_verified else None
    )
    lake_bin = find_lake(args.lake_bin) if args.with_lean else None
    rc, _ = run_check_axioms(
        root=root,
        lean_dir=lean_dir,
        targets_path=targets_path,
        obligations_json_path=ob_json,
        with_lean=bool(args.with_lean),
        lake_bin=lake_bin,
        exclude_prelude=bool(args.exclude_prelude),
        require_files=bool(args.require_files),
        allow_skip=bool(args.allow_skip),
        write_verified_path=write_verified,
    )
    return rc


def cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    lean_dir = _resolve_repo_path(root, args.lean_dir)
    targets_path = _resolve_repo_path(root, args.targets)
    ob_json = _resolve_repo_path(root, args.obligations_json)
    ob_tsv = _resolve_repo_path(root, args.obligations_tsv)
    matrix_md = _resolve_repo_path(root, args.matrix_md)
    inv_path = _resolve_repo_path(root, args.inventory) if args.inventory else None

    gen_ns = argparse.Namespace(
        root=str(root),
        targets=str(targets_path),
        lean_dir=str(lean_dir),
        hiss_bin=args.hiss_bin,
        mode=args.mode,
        timeout=args.timeout,
        allow_skip=False,
    )
    rc = cmd_generate(gen_ns)
    if rc != 0:
        return rc

    lake_bin = find_lake(args.lake_bin)
    if lake_bin is None:
        sys.stderr.write("[ERROR] lake binary not found for verify\n")
        return 2

    try:
        build = subprocess.run(
            [str(lake_bin), "build"],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        sys.stderr.write("[ERROR] lake build timed out\n")
        return 1
    if build.returncode != 0:
        sys.stderr.write(f"[ERROR] lake build failed:\n{build.stdout}{build.stderr}\n")
        return 1
    print("verify: lake build succeeded")

    rc, verified_theorems = run_check_axioms(
        root=root,
        lean_dir=lean_dir,
        targets_path=targets_path,
        obligations_json_path=ob_json,
        with_lean=True,
        lake_bin=lake_bin,
        exclude_prelude=bool(args.exclude_prelude),
        require_files=True,
        allow_skip=False,
    )
    if rc != 0:
        return rc

    goose2rfc_bin = find_goose2rfc(root, args.goose2rfc_bin)
    return run_emit(
        root=root,
        targets_path=targets_path,
        obligations_json_path=ob_json,
        obligations_tsv_path=ob_tsv,
        matrix_path=matrix_md,
        goose2rfc_bin=goose2rfc_bin,
        inventory_path=inv_path,
        check_mode=True,
        verified_theorems=verified_theorems,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Orchestrate goose2rfc obligations, hiss Lean generation, and axiom checks."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("inventory", help="Run hiss check across shipping packages.")
    p_inv.add_argument("--root", default=str(ROOT))
    p_inv.add_argument("--packages", default="", help="Comma-separated package list.")
    p_inv.add_argument("--out", default=str(DEFAULT_INVENTORY))
    p_inv.add_argument("--hiss-bin", default="")
    p_inv.add_argument("--mode", choices=("release", "debug"), default="release")
    p_inv.add_argument("--timeout", type=int, default=30)
    p_inv.add_argument("--allow-skip", action="store_true")
    p_inv.set_defaults(func=cmd_inventory)

    p_gen = sub.add_parser("generate", help="Generate Lean models from targets.json via hiss.")
    p_gen.add_argument("--root", default=str(ROOT))
    p_gen.add_argument("--targets", default=str(DEFAULT_TARGETS))
    p_gen.add_argument("--lean-dir", default=str(DEFAULT_LEAN_DIR))
    p_gen.add_argument("--hiss-bin", default="")
    p_gen.add_argument("--mode", choices=("release", "debug"), default="release")
    p_gen.add_argument("--timeout", type=int, default=60)
    p_gen.add_argument("--allow-skip", action="store_true")
    p_gen.set_defaults(func=cmd_generate)

    p_emit = sub.add_parser(
        "emit",
        help="Emit obligations JSON/TSV and docs/verification_matrix.md.",
    )
    p_emit.add_argument("--root", default=str(ROOT))
    p_emit.add_argument("--targets", default=str(DEFAULT_TARGETS))
    p_emit.add_argument("--obligations-json", default=str(DEFAULT_OBLIGATIONS_JSON))
    p_emit.add_argument("--obligations-tsv", default=str(DEFAULT_OBLIGATIONS_TSV))
    p_emit.add_argument("--matrix-md", default=str(DEFAULT_MATRIX_MD))
    p_emit.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p_emit.add_argument("--verified-theorems", default=str(DEFAULT_VERIFIED_THEOREMS))
    p_emit.add_argument("--goose2rfc-bin", default="")
    p_emit.add_argument("--check", action="store_true")
    p_emit.set_defaults(func=cmd_emit)

    p_ax = sub.add_parser(
        "check-axioms",
        help="Run lexical sorry/axiom check and optional Lean #print axioms audit.",
    )
    p_ax.add_argument("--root", default=str(ROOT))
    p_ax.add_argument("--lean-dir", default=str(DEFAULT_LEAN_DIR))
    p_ax.add_argument("--targets", default=str(DEFAULT_TARGETS))
    p_ax.add_argument("--obligations-json", default=str(DEFAULT_OBLIGATIONS_JSON))
    p_ax.add_argument("--write-verified", default=str(DEFAULT_VERIFIED_THEOREMS))
    p_ax.add_argument("--lake-bin", default="")
    p_ax.add_argument("--with-lean", action="store_true")
    p_ax.add_argument("--exclude-prelude", action="store_true")
    p_ax.add_argument("--require-files", action="store_true")
    p_ax.add_argument("--allow-skip", action="store_true")
    p_ax.set_defaults(func=cmd_check_axioms)

    p_ver = sub.add_parser(
        "verify",
        help="Run generate -> lake build -> check-axioms --with-lean -> emit --check.",
    )
    p_ver.add_argument("--root", default=str(ROOT))
    p_ver.add_argument("--targets", default=str(DEFAULT_TARGETS))
    p_ver.add_argument("--lean-dir", default=str(DEFAULT_LEAN_DIR))
    p_ver.add_argument("--obligations-json", default=str(DEFAULT_OBLIGATIONS_JSON))
    p_ver.add_argument("--obligations-tsv", default=str(DEFAULT_OBLIGATIONS_TSV))
    p_ver.add_argument("--matrix-md", default=str(DEFAULT_MATRIX_MD))
    p_ver.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    p_ver.add_argument("--hiss-bin", default="")
    p_ver.add_argument("--lake-bin", default="")
    p_ver.add_argument("--goose2rfc-bin", default="")
    p_ver.add_argument("--mode", choices=("release", "debug"), default="release")
    p_ver.add_argument("--timeout", type=int, default=60)
    p_ver.add_argument("--exclude-prelude", action="store_true")
    p_ver.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
