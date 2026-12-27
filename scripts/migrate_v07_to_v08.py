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
  4. Relocated symbols: `parse_http1_request_line` (`wing_server` -> `wing_wire`)
     and single-cell GCRA (`wing_security` -> `wing_core`) when safe in scope.
  5. Advisory diagnostics for `TlsBackendStatus.UnexpectedEof` match arms and
     cross-namespace callsites lacking local `wire`/`core` namespace aliases.
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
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
WING_VERSION_RE = re.compile(r'(goose-wing@)v0\.7(?:\.\d+)?\b')
NS_WIRE_RE = re.compile(r"^\s*namespace\s+wire\s*=\s*wing_wire\s*;", re.MULTILINE)
NS_CORE_RE = re.compile(r"^\s*namespace\s+core\s*=\s*wing_core\s*;", re.MULTILINE)
SERVER_REQLINE_ALIAS_RE = re.compile(r"\bserver::(parse_http1_request_line|RequestTargetMode)\b")
SERVER_REQLINE_QUAL_RE = re.compile(r"\bwing_server::(parse_http1_request_line|RequestTargetMode)\b")
SECURITY_GCRA_ALIAS_RE = re.compile(
    r"\bsecurity::(GcraConfig|GcraCell|new_gcra_config|gcra_check|gcra_reset)\b"
)
SECURITY_GCRA_QUAL_RE = re.compile(
    r"\bwing_security::(GcraConfig|GcraCell|new_gcra_config|gcra_check|gcra_reset)\b"
)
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


def migrate_source(text: str, path: Path) -> FileMigrationResult:
    """Apply idempotent v0.7.0 -> v0.8.0 rewrites to one Goose source string."""
    changes: list[str] = []
    advisories: list[str] = []

    eol = "\r\n" if "\r\n" in text else "\n"
    trailing_nl = text.endswith("\n")
    raw_lines = text.splitlines()

    lines = _rewrite_imports(raw_lines, changes)
    updated = eol.join(lines) + (eol if trailing_nl else "")

    # Also bump any remaining goose-wing@v0.7* references in comments/imports if uncaptured above.
    updated_ver, ver_changed = _bump_wing_version(updated)
    if ver_changed:
        if not any("-> " in c and "v0.8.0" in c for c in changes):
            changes.append("bumped goose-wing@v0.7.x -> goose-wing@v0.8.0")
        updated = updated_ver

    # Rewrite fully-qualified wing_server::parse_http1_request_line -> wing_wire::...
    updated, n_q_req = SERVER_REQLINE_QUAL_RE.subn(r"wing_wire::\1", updated)
    if n_q_req:
        changes.append(
            f"rewrote {n_q_req} wing_server::parse_http1_request_line/RequestTargetMode -> wing_wire::"
        )

    # Rewrite aliased server::parse_http1_request_line when `namespace wire = wing_wire;` is in scope.
    if SERVER_REQLINE_ALIAS_RE.search(updated):
        if NS_WIRE_RE.search(updated):
            updated, n_a_req = SERVER_REQLINE_ALIAS_RE.subn(r"wire::\1", updated)
            if n_a_req:
                changes.append(
                    f"rewrote {n_a_req} server::parse_http1_request_line/RequestTargetMode -> wire::"
                )
        else:
            advisories.append(
                "uses server::parse_http1_request_line (still supported via server/h1_codec.goose); "
                "add `namespace wire = wing_wire;` and switch to `wire::parse_http1_request_line` to avoid pulling server.*"
            )

    # Rewrite fully-qualified single-cell GCRA wing_security::* -> wing_core::*.
    updated, n_q_gcra = SECURITY_GCRA_QUAL_RE.subn(r"wing_core::\1", updated)
    if n_q_gcra:
        changes.append(f"rewrote {n_q_gcra} wing_security::* single-cell GCRA -> wing_core::")

    # Rewrite aliased security::* single-cell GCRA when `namespace core = wing_core;` is in scope.
    if SECURITY_GCRA_ALIAS_RE.search(updated):
        if NS_CORE_RE.search(updated):
            updated, n_a_gcra = SECURITY_GCRA_ALIAS_RE.subn(r"core::\1", updated)
            if n_a_gcra:
                changes.append(f"rewrote {n_a_gcra} security::* single-cell GCRA -> core::")
        else:
            advisories.append(
                "uses security::GcraConfig/gcra_check (still supported transitionally); "
                "add `namespace core = wing_core;` and switch to `core::*` (`core/gcra.goose`) to avoid pulling security.*"
            )

    # Advisory for RFC 8446 §6.1 UnexpectedEof variant added to TlsBackendStatus in v0.8.0.
    if TLS_STATUS_CLOSED_RE.search(updated) and not TLS_STATUS_UNEXPECTED_RE.search(updated):
        advisories.append(
            "handles TlsBackendStatus.Closed without UnexpectedEof; in v0.8.0 raw TCP FIN without close_notify returns TlsBackendStatus.UnexpectedEof"
        )

    return FileMigrationResult(
        path=path,
        original=text,
        updated=updated,
        changes=changes,
        advisories=advisories,
    )


def collect_goose_files(paths: list[Path]) -> list[Path]:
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
            for item in sorted(p.rglob("*.goose")):
                if any(part in SKIP_DIRS for part in item.relative_to(p).parts):
                    continue
                rp = item.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(item)
    return files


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
        help="Rewrite migrated files in place.",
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
            path.write_text(res.updated, encoding="utf-8")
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
