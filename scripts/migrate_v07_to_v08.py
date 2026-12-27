#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Codemod migrating Goose consumer code from goose-wing v0.7.0 to v0.8.0.

Stdlib-only, idempotent migration tool supporting `--dry-run`, `--check`, and
`--write`. Handles:
  1. Version tag updates (`goose-wing@v0.7.0` -> `goose-wing@v0.8.0`).
  2. Collision-free core root (`import core from "...goose-wing..."` ->
     `import wing_core from "...goose-wing..."`).
  3. Multi-root same-repo consolidation (`wing_tls` + `wing_http2` + `wing_dns`
     -> single `wing_base` anchor + dotted `wing_base.<subsys>` imports).
  4. Relocated symbols in code tokens only (comments and string literals are
     left untouched): `parse_http1_request_line` / `RequestTargetMode`
     (`wing_server` -> `wing_wire`) and single-cell GCRA (`wing_security` ->
     `wing_core`) when every reference in the file can be migrated consistently
     without changing semantics (such as legacy `wait_ns` field reads).
  5. Advisory diagnostics for `TlsBackendStatus.UnexpectedEof` match arms and
     transitional APIs that need manual alias or field updates.
"""

from __future__ import annotations

import argparse
import difflib
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lit",
        ".venv",
        "__pycache__",
        "build",
        "node_modules",
        "scratch",
        "target",
        "vendor",
    }
)

# Maps legacy standalone root names to their dotted subsystem suffix under `wing_base`.
ROOT_TO_DOTTED: dict[str, str] = {
    "core": "wing_core",
    "wing_core": "wing_core",
    "core_base": "",
    "wing_base": "",
    "rfc": "rfc",
    "wing_dns": "dns",
    "wing_tls": "tls",
    "wing_http2": "http2",
    "wing_auth": "auth",
    "wing_h1": "h1",
    "wing_h1_crypto": "wing_h1_crypto",
    "wing_spar": "spar",
    "wing": "wing",
}

WING_IMPORT_RE = re.compile(
    r'^(?P<indent>[ \t]*)import[ \t]+(?P<pkg>[A-Za-z_][A-Za-z0-9_]*)[ \t]+from[ \t]+"(?P<src>[^"]*goose-wing(?:@[^"]*)?)";(?P<trail>[ \t]*(?://.*)?)$'
)
WING_VERSION_RE = re.compile(r"(goose-wing@)v0\.7(?:\.\d+)?\b")
NS_ALIAS_RE = re.compile(
    r"\bnamespace\s+(?P<alias>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<target>[A-Za-z_][A-Za-z0-9_]*)\s*;"
)

REQLINE_SYMS = r"(?:parse_http1_request_line|RequestTargetMode)"
GCRA_SYMS = (
    r"(?:GcraConfig|GcraCell|GcraDecision|new_gcra_config|"
    r"gcra_check|gcra_peek|gcra_penalize|gcra_reset)"
)

SERVER_REQLINE_QUAL_RE = re.compile(rf"\bwing_server::({REQLINE_SYMS})\b")
SECURITY_GCRA_QUAL_RE = re.compile(rf"\bwing_security::({GCRA_SYMS})\b")
WAIT_NS_FIELD_RE = re.compile(r"\.\s*wait_ns\b")
TLS_STATUS_CLOSED_RE = re.compile(r"\bTlsBackendStatus\.Closed\b")
TLS_STATUS_UNEXPECTED_RE = re.compile(r"\bUnexpectedEof\b")


@dataclass
class FileMigrationResult:
    path: Path
    original: str
    updated: str
    changes: list[str] = field(default_factory=list)
    advisories: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.updated != self.original


def _split_code_segments(text: str) -> list[tuple[bool, str]]:
    """Split Goose source into `(is_code, segment)` spans, skipping comments and literals."""
    segments: list[tuple[bool, str]] = []
    n = len(text)
    i = 0
    code_start = 0

    def flush_code(end: int) -> None:
        if end > code_start:
            segments.append((True, text[code_start:end]))

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            flush_code(i)
            end = text.find("\n", i + 2)
            if end == -1:
                end = n
            segments.append((False, text[i:end]))
            i = end
            code_start = i
            continue

        if ch == "/" and nxt == "*":
            flush_code(i)
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            segments.append((False, text[i:end]))
            i = end
            code_start = i
            continue

        if ch in ('"', "'"):
            flush_code(i)
            quote = ch
            j = i + 1
            while j < n:
                cj = text[j]
                if cj == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cj == quote:
                    j += 1
                    break
                if cj == "\n" and quote == "'":
                    break
                j += 1
            segments.append((False, text[i:j]))
            i = j
            code_start = i
            continue

        i += 1

    flush_code(n)
    return segments


def _extract_code_only(segments: list[tuple[bool, str]]) -> str:
    return "\n".join(seg for is_code, seg in segments if is_code)


def _transform_code_segments(
    segments: list[tuple[bool, str]], fn: Callable[[str], str]
) -> list[tuple[bool, str]]:
    return [(is_code, fn(seg) if is_code else seg) for is_code, seg in segments]


def _collect_namespace_aliases(code_text: str) -> dict[str, str]:
    """Return `{alias: target}` for every `namespace <alias> = <target>;` in code tokens."""
    return {m.group("alias"): m.group("target") for m in NS_ALIAS_RE.finditer(code_text)}


def _bump_wing_version(src: str) -> tuple[str, bool]:
    new_src, count = WING_VERSION_RE.subn(r"\g<1>v0.8.0", src)
    return new_src, count > 0


def _rewrite_imports(lines: list[str], changes: list[str]) -> list[str]:
    """Rewrite version tags, `import core from ...`, and multi-root same-repo imports."""
    wing_matches: list[tuple[int, re.Match[str]]] = []
    for idx, line in enumerate(lines):
        m = WING_IMPORT_RE.match(line)
        if m:
            wing_matches.append((idx, m))

    if not wing_matches:
        return lines

    # Group by normalized source path (after v0.7 -> v0.8 bump) so multiple roots
    # from the same goose-wing repo are consolidated onto a single `wing_base` anchor.
    by_src: dict[str, list[tuple[int, re.Match[str]]]] = {}
    for idx, m in wing_matches:
        norm_src, _ = _bump_wing_version(m.group("src"))
        by_src.setdefault(norm_src, []).append((idx, m))

    out = list(lines)
    to_remove: set[int] = set()
    insertions: dict[int, list[str]] = {}

    for norm_src, entries in by_src.items():
        if len(entries) == 1:
            idx, m = entries[0]
            pkg = m.group("pkg")
            raw_src = m.group("src")
            indent = m.group("indent")
            trail = m.group("trail")
            new_pkg = "wing_core" if pkg == "core" else pkg
            if new_pkg != pkg:
                changes.append(f"line {idx + 1}: import core -> import wing_core")
            if norm_src != raw_src:
                changes.append(f"line {idx + 1}: {raw_src} -> {norm_src}")
            if new_pkg != pkg or norm_src != raw_src:
                out[idx] = f'{indent}import {new_pkg} from "{norm_src}";{trail}'
            continue

        # Two or more sourced roots from the same goose-wing repo fail in Goose with `same root`.
        # Consolidate onto one `wing_base` anchor + dotted subsystem imports.
        first_idx, first_m = entries[0]
        indent = first_m.group("indent")
        anchor_pkg = "wing_base"
        dotted_subs: list[str] = []
        seen_subs: set[str] = set()

        for idx, m in entries:
            pkg = m.group("pkg")
            sub = ROOT_TO_DOTTED.get(pkg, pkg)
            if sub and sub not in seen_subs:
                seen_subs.add(sub)
                dotted_subs.append(sub)
            if idx != first_idx:
                to_remove.add(idx)

        replacement = [f'{indent}import {anchor_pkg} from "{norm_src}";']
        for sub in dotted_subs:
            replacement.append(f"{indent}import {anchor_pkg}.{sub};")
        insertions[first_idx] = replacement
        pkgs_desc = ", ".join(m.group("pkg") for _, m in entries)
        changes.append(
            f"line {first_idx + 1}: consolidated multi-root ({pkgs_desc}) -> {anchor_pkg} + dotted imports"
        )

    rebuilt: list[str] = []
    for idx, line in enumerate(out):
        if idx in to_remove:
            continue
        if idx in insertions:
            rebuilt.extend(insertions[idx])
        else:
            rebuilt.append(line)
    return rebuilt


def _build_alias_symbol_re(aliases: list[str], sym_pattern: str) -> re.Pattern[str] | None:
    if not aliases:
        return None
    alt = "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))
    return re.compile(rf"\b(?:{alt})::({sym_pattern})\b")


def _pick_target_alias(aliases: list[str], preferred: str) -> str:
    return preferred if preferred in aliases else aliases[0]


def migrate_source(text: str, path: Path) -> FileMigrationResult:
    """Apply idempotent v0.7.0 -> v0.8.0 rewrites to one Goose source string."""
    changes: list[str] = []
    advisories: list[str] = []

    eol = "\r\n" if "\r\n" in text else "\n"
    trailing_nl = text.endswith("\n")
    raw_lines = text.splitlines()

    lines = _rewrite_imports(raw_lines, changes)
    updated = eol.join(lines) + (eol if trailing_nl else "")

    segments = _split_code_segments(updated)
    code_text = _extract_code_only(segments)
    ns_aliases = _collect_namespace_aliases(code_text)

    server_aliases = [a for a, t in ns_aliases.items() if t == "wing_server"]
    wire_aliases = [a for a, t in ns_aliases.items() if t == "wing_wire"]
    security_aliases = [a for a, t in ns_aliases.items() if t == "wing_security"]
    core_aliases = [a for a, t in ns_aliases.items() if t == "wing_core"]

    # 1. Request-line parser & RequestTargetMode (`wing_server` -> `wing_wire`).
    # Migrate qualified and aliased occurrences atomically so parser and enum types never split.
    server_alias_re = _build_alias_symbol_re(server_aliases, REQLINE_SYMS)
    has_q_req = bool(SERVER_REQLINE_QUAL_RE.search(code_text))
    has_a_req = bool(server_alias_re and server_alias_re.search(code_text))
    if has_q_req or has_a_req:
        if has_a_req and not wire_aliases:
            advisories.append(
                "uses aliased wing_server::parse_http1_request_line/RequestTargetMode without a "
                "`namespace wire = wing_wire;` alias (still supported transitionally via server/h1_codec.goose); "
                "add `namespace wire = wing_wire;` and re-run to migrate parser and RequestTargetMode together"
            )
        else:
            n_req_q = 0
            n_req_a = 0
            wire_target = _pick_target_alias(wire_aliases, "wire") if wire_aliases else ""

            def _sub_req(seg: str) -> str:
                nonlocal n_req_q, n_req_a
                seg, nq = SERVER_REQLINE_QUAL_RE.subn(r"wing_wire::\1", seg)
                n_req_q += nq
                if server_alias_re and wire_target:
                    seg, na = server_alias_re.subn(rf"{wire_target}::\1", seg)
                    n_req_a += na
                return seg

            segments = _transform_code_segments(segments, _sub_req)
            if n_req_q or n_req_a:
                changes.append(
                    f"rewrote {n_req_q + n_req_a} parse_http1_request_line/RequestTargetMode reference(s) -> wing_wire"
                )

    # 2. Single-cell GCRA (`wing_security` -> `wing_core`).
    # Migrate all single-cell GCRA types/functions together, and skip when `.wait_ns` is read
    # (legacy wing_security::GcraDecision field replaced by retry_after_ns in wing_core::GcraDecision).
    security_alias_re = _build_alias_symbol_re(security_aliases, GCRA_SYMS)
    has_q_gcra = bool(SECURITY_GCRA_QUAL_RE.search(code_text))
    has_a_gcra = bool(security_alias_re and security_alias_re.search(code_text))
    if has_q_gcra or has_a_gcra:
        uses_wait_ns = bool(WAIT_NS_FIELD_RE.search(code_text))
        if uses_wait_ns:
            advisories.append(
                "uses single-cell wing_security GCRA with legacy `.wait_ns` field (retained on transitional "
                "security/gcra.goose); switch `.wait_ns` reads to `retry_after_ns` before migrating to wing_core"
            )
        elif has_a_gcra and not core_aliases:
            advisories.append(
                "uses aliased wing_security single-cell GCRA without a `namespace core = wing_core;` alias "
                "(still supported transitionally); add `namespace core = wing_core;` and re-run to migrate all GCRA symbols together"
            )
        else:
            n_gcra_q = 0
            n_gcra_a = 0
            core_target = _pick_target_alias(core_aliases, "core") if core_aliases else ""

            def _sub_gcra(seg: str) -> str:
                nonlocal n_gcra_q, n_gcra_a
                seg, nq = SECURITY_GCRA_QUAL_RE.subn(r"wing_core::\1", seg)
                n_gcra_q += nq
                if security_alias_re and core_target:
                    seg, na = security_alias_re.subn(rf"{core_target}::\1", seg)
                    n_gcra_a += na
                return seg

            segments = _transform_code_segments(segments, _sub_gcra)
            if n_gcra_q or n_gcra_a:
                changes.append(
                    f"rewrote {n_gcra_q + n_gcra_a} single-cell GCRA reference(s) -> wing_core"
                )

    # 3. Advisory for RFC 8446 §6.1 UnexpectedEof variant added to TlsBackendStatus in v0.8.0.
    if TLS_STATUS_CLOSED_RE.search(code_text) and not TLS_STATUS_UNEXPECTED_RE.search(code_text):
        advisories.append(
            "handles TlsBackendStatus.Closed without UnexpectedEof; in v0.8.0 raw TCP FIN without close_notify returns TlsBackendStatus.UnexpectedEof"
        )

    updated = "".join(seg for _, seg in segments)
    return FileMigrationResult(
        path=path,
        original=text,
        updated=updated,
        changes=changes,
        advisories=advisories,
    )


def collect_goose_files(paths: list[Path]) -> list[Path]:
    """Collect `.goose` files from explicit paths and directories, keeping directory walks in-tree."""
    files: list[Path] = []
    seen: set[Path] = set()
    for p in paths:
        if p.is_file():
            if p.suffix == ".goose":
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(p)
        elif p.is_dir():
            root_resolved = p.resolve()
            for item in sorted(p.rglob("*.goose")):
                if any(part in SKIP_DIRS for part in item.relative_to(p).parts):
                    continue
                rp = item.resolve()
                if not rp.is_relative_to(root_resolved):
                    print(
                        f"[warning] skipping out-of-tree symlink: {item.as_posix()} -> {rp.as_posix()}",
                        file=sys.stderr,
                    )
                    continue
                if rp not in seen:
                    seen.add(rp)
                    files.append(item)
    return files


def _atomic_write_text(path: Path, content: str, backup_ext: str = "") -> None:
    """Write `content` atomically via a same-directory temp file and optional backup snapshot."""
    if backup_ext:
        backup_path = path.with_name(path.name + backup_ext)
        shutil.copy2(path, backup_path)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        shutil.copymode(path, tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def format_diff(result: FileMigrationResult) -> str:
    return "".join(
        difflib.unified_diff(
            result.original.splitlines(keepends=True),
            result.updated.splitlines(keepends=True),
            fromfile=f"a/{result.path.as_posix()}",
            tofile=f"b/{result.path.as_posix()}",
        )
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Migrate Goose consumer sources from goose-wing v0.7.0 to v0.8.0."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview unified diffs and advisories without modifying files (default).",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 if any file requires migration, 0 if all files are already migrated.",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Atomically rewrite migrated files in place.",
    )
    parser.add_argument(
        "--backup-ext",
        default="",
        help="Optional backup suffix when using --write (for example `.bak`).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan for *.goose sources (default: current directory).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    targets = [Path(p) for p in args.paths]
    missing = [p for p in targets if not p.exists()]
    if missing:
        for p in missing:
            print(f"error: path not found: {p}", file=sys.stderr)
        return 2

    files = collect_goose_files(targets)
    changed_count = 0
    advisory_count = 0

    for path in files:
        text = path.read_text(encoding="utf-8")
        res = migrate_source(text, path)
        if res.advisories:
            advisory_count += len(res.advisories)
            for adv in res.advisories:
                print(f"[advisory] {path.as_posix()}: {adv}")
        if not res.changed:
            continue
        changed_count += 1
        if args.write:
            _atomic_write_text(path, res.updated, backup_ext=args.backup_ext)
            print(f"[updated] {path.as_posix()}: {'; '.join(res.changes)}")
        elif args.check:
            print(f"[needs-migration] {path.as_posix()}: {'; '.join(res.changes)}")
        else:
            print(f"[dry-run] {path.as_posix()}: {'; '.join(res.changes)}")
            diff_text = format_diff(res)
            if diff_text:
                sys.stdout.write(diff_text)

    if args.check:
        if changed_count > 0:
            print(f"Migration required in {changed_count} file(s) ({advisory_count} advisory).")
            return 1
        print(f"All {len(files)} file(s) are up to date for goose-wing v0.8.0.")
        return 0

    verb = "Updated" if args.write else "Would update"
    print(f"{verb} {changed_count}/{len(files)} file(s) ({advisory_count} advisory).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
