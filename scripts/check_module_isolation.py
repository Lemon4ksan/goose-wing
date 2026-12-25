#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""
Module isolation and README-as-visibility gate for goose-wing.

Enforces the `1 file -> 1 system` contract on configured isolated packages
(default: `spar/`) and optional standalone files (`--files`):

1. Top-of-file documentation (first 80 lines):
   - Requires a diagram/map marker (`// ===` or `// Module map:`).
   - Checks for a `// Usage:` comment snippet (warn by default; exit 1 with
     `--require-usage` / `--strict-usage`).
2. README-as-visibility (for `--pkg` packages and `--files` whose enclosing
   `<pkg>/README.md` exists):
   - Extracts declared public `fn` symbols from the package README's
     `## Public API` section using either:
     a. A Markdown table whose first column is `Function`, `Symbol`,
        `Public API`, `API`, `fn`, or `Name` (optional `File` column verified
        against the defining `.goose` file),
     b. A Markdown table column named `Public functions`, `Exports`, or
        `Public symbols` containing backticked function names, or
     c. `fn <name>(...)` declarations inside fenced code blocks under
        `## Public API`.
   - Strips line comments, block comments, string literals, and char literals
     before scanning identifiers so comments/strings never cause false matches.
   - Fails with exit code 1 if any undeclared `fn` is called from another
     shipping `.goose` file inside the package (`caller:line -> def_file:fn`),
     or if a declared `fn` is missing from the package (stale declaration).
   - For `--files`, groups files by top-level package (`<pkg>`), enforces
     `README`-as-visibility against calls from `<pkg>/**/*.goose` targeting
     functions defined in the `--files` set, and checks stale declarations
     scoped to declarations naming one of those files.
   - With `--check-tests`, separately reports declared and undeclared calls from
     `tests/**/*.goose` files that import the package without failing on
     white-box test-only calls.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULT_PACKAGES: tuple[str, ...] = ("spar",)
DOC_SCAN_LINES = 80

FN_DECL_RE = re.compile(
    r"^\s*(?:(?:pub|export|checkfree|inline|const|extern|generic|recursive)\s+)*"
    r"fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b",
    re.MULTILINE,
)
CALL_RE = re.compile(r"([.]?)([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^;{}()=\n]*>)?\s*\(")
PUBLIC_API_HEADING_RE = re.compile(r"^##\s+Public API\b", re.IGNORECASE)
NEXT_H2_RE = re.compile(r"^##\s+")
FENCE_RE = re.compile(r"^\s*```")
FENCE_FILE_COMMENT_RE = re.compile(
    r"^\s*//\s*(?:[Ff]ile:\s*)?([a-zA-Z0-9_./-]+\.goose)\s*:?\s*$"
)
FENCE_FN_RE = re.compile(r"\bfn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(")
BACKTICK_RE = re.compile(r"`([^`]+)`")
SYMBOL_TOKEN_RE = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)(?:<[^>]*>)?(?:\([^)]*\))?$")
GOOSE_FILE_RE = re.compile(r"([a-zA-Z0-9_./-]+\.goose)\b")
TABLE_SEP_RE = re.compile(r"^\|?[\s:|-]+\|?$")

KEYWORDS_BEFORE_PAREN: frozenset[str] = frozenset(
    {
        "if",
        "while",
        "for",
        "match",
        "guard",
        "return",
        "defer",
        "assert",
        "switch",
        "sizeof",
        "default",
    }
)
SYMBOL_HEADERS: frozenset[str] = frozenset(
    {"function", "symbol", "public api", "api", "fn", "name"}
)
EXPORTS_HEADERS: frozenset[str] = frozenset(
    {"public functions", "public symbols", "exports"}
)


@dataclass(frozen=True)
class CallSite:
    caller: str
    line: int
    def_file: str
    fn: str


@dataclass
class FileDocReport:
    path: str
    has_diagram: bool
    has_usage: bool


@dataclass
class PackageReport:
    package: str
    readme: str
    readme_exists: bool
    readme_has_public_api: bool
    declared_public_fns: list[str] = field(default_factory=list)
    stale_declared_fns: list[str] = field(default_factory=list)
    files_checked: int = 0
    missing_diagram: list[str] = field(default_factory=list)
    missing_usage: list[str] = field(default_factory=list)
    shipping_cross_calls_total: int = 0
    shipping_violations: list[CallSite] = field(default_factory=list)
    test_calls_checked: bool = False
    test_declared_count: int = 0
    test_undeclared: list[CallSite] = field(default_factory=list)


def strip_comments_and_literals(src: str) -> str:
    """Replace Goose comments and string/char literals with spaces, keeping newlines."""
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
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
        elif ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\" and i + 1 < n:
                    out.append(" \n" if src[i + 1] == "\n" else "  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_to_line(starts: list[int], offset: int) -> int:
    return bisect.bisect_right(starts, offset)


def check_file_docs(path: Path, rel: str, max_lines: int = DOC_SCAN_LINES) -> FileDocReport:
    """Check top-of-file diagram (`// ===` or `// Module map:`) and `// Usage:` snippet."""
    lines = path.read_text(encoding="utf-8").splitlines()[:max_lines]
    has_diagram = False
    has_usage = False
    for raw_line in lines:
        stripped = raw_line.lstrip()
        if stripped.startswith(("// ===", "// Module map:")):
            has_diagram = True
        if stripped.startswith("//") and "Usage:" in stripped:
            has_usage = True
    return FileDocReport(path=rel, has_diagram=has_diagram, has_usage=has_usage)


def _split_table_row(line: str) -> list[str]:
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    return [cell.strip() for cell in text.split("|")]


def _extract_symbol_name(token: str) -> str | None:
    m = SYMBOL_TOKEN_RE.match(token.strip())
    if not m:
        return None
    name = m.group(1)
    if name in KEYWORDS_BEFORE_PAREN:
        return None
    return name


def _parse_table_block(
    rows: list[str],
    declared: dict[str, str | None],
) -> None:
    if len(rows) < 2 or not TABLE_SEP_RE.match(rows[1].strip()):
        return
    headers = [h.lower().strip() for h in _split_table_row(rows[0])]
    symbol_col: int | None = None
    exports_col: int | None = None
    file_col: int | None = None
    for idx, hdr in enumerate(headers):
        if symbol_col is None and (
            hdr in SYMBOL_HEADERS or hdr.startswith(("function", "symbol"))
        ):
            symbol_col = idx
        if exports_col is None and hdr in EXPORTS_HEADERS:
            exports_col = idx
        if file_col is None and hdr in {"file", "module"}:
            file_col = idx
    if symbol_col is None and exports_col is None:
        return

    for row in rows[2:]:
        cells = _split_table_row(row)
        declared_file: str | None = None
        if file_col is not None and file_col < len(cells):
            fm = GOOSE_FILE_RE.search(cells[file_col])
            if fm:
                declared_file = fm.group(1)
        if symbol_col is not None and symbol_col < len(cells):
            for raw_tok in BACKTICK_RE.findall(cells[symbol_col]):
                sym = _extract_symbol_name(raw_tok)
                if sym is not None:
                    declared.setdefault(sym, declared_file)
                    if declared_file is not None and declared[sym] is None:
                        declared[sym] = declared_file
                    break
        if exports_col is not None and exports_col < len(cells):
            for raw_tok in BACKTICK_RE.findall(cells[exports_col]):
                sym = _extract_symbol_name(raw_tok)
                if sym is not None:
                    declared.setdefault(sym, declared_file)
                    if declared_file is not None and declared[sym] is None:
                        declared[sym] = declared_file


def parse_readme_public_fns(readme_path: Path) -> tuple[bool, dict[str, str | None]]:
    """Extract declared public `fn` symbols from the `## Public API` section of a README."""
    if not readme_path.is_file():
        return False, {}
    lines = readme_path.read_text(encoding="utf-8").splitlines()
    in_section = False
    in_fence = False
    found_section = False
    current_fence_file: str | None = None
    declared: dict[str, str | None] = {}
    table_buf: list[str] = []

    def flush_table() -> None:
        if table_buf:
            _parse_table_block(table_buf, declared)
            table_buf.clear()

    for line in lines:
        if FENCE_RE.match(line):
            if in_section and not in_fence:
                flush_table()
            current_fence_file = None
            in_fence = not in_fence
            continue
        if in_fence:
            if in_section:
                fm = FENCE_FILE_COMMENT_RE.match(line)
                if fm:
                    current_fence_file = fm.group(1)
                    continue
                for m in FENCE_FN_RE.finditer(line):
                    sym = m.group(1)
                    declared.setdefault(sym, current_fence_file)
                    if current_fence_file is not None and declared[sym] is None:
                        declared[sym] = current_fence_file
            continue
        if PUBLIC_API_HEADING_RE.match(line):
            in_section = True
            found_section = True
            continue
        if in_section and NEXT_H2_RE.match(line):
            flush_table()
            break
        if not in_section:
            continue
        stripped = line.strip()
        if stripped.startswith("|") and "|" in stripped[1:]:
            table_buf.append(stripped)
        else:
            flush_table()

    flush_table()
    return found_section, declared


def extract_fn_defs(code: str) -> tuple[list[str], list[tuple[int, int]]]:
    """Return function names declared in stripped Goose code and their declaration spans."""
    names: list[str] = []
    spans: list[tuple[int, int]] = []
    for m in FN_DECL_RE.finditer(code):
        names.append(m.group(1))
        spans.append((m.start(), m.end()))
    return names, spans


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= pos < end for start, end in spans)


def _scan_calls_in_file(
    caller_rel: str,
    code: str,
    decl_spans: list[tuple[int, int]],
    defs: dict[str, list[str]],
    declared_public: set[str],
    allow_same_file: bool,
) -> tuple[int, list[CallSite]]:
    starts = _line_starts(code)
    total = 0
    undeclared: list[CallSite] = []
    for m in CALL_RE.finditer(code):
        if _in_spans(m.start(), decl_spans):
            continue
        name = m.group(2)
        if name in KEYWORDS_BEFORE_PAREN or name not in defs:
            continue
        def_files = defs[name]
        if allow_same_file and caller_rel in def_files:
            continue
        total += 1
        if name not in declared_public:
            line = _offset_to_line(starts, m.start(2))
            undeclared.append(CallSite(caller=caller_rel, line=line, def_file=def_files[0], fn=name))
    return total, undeclared


def _test_imports_pkg(code: str, pkg: str) -> bool:
    pat = re.compile(
        rf"^\s*import\s+(?:wing_{re.escape(pkg)}|{re.escape(pkg)})\s*(?:from\b|\.|;)",
        re.MULTILINE,
    )
    return bool(pat.search(code))


def _norm_declared_file(pkg: str, declared_file: str) -> str:
    norm = declared_file.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if norm.startswith(f"{pkg}/"):
        return norm
    return f"{pkg}/{norm}"


def _file_matches_declared(pkg: str, declared_file: str, rel: str) -> bool:
    norm = declared_file.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if rel == norm or rel == f"{pkg}/{norm}":
        return True
    return "/" not in norm and Path(rel).name == norm


def _check_stale_declarations(
    pkg: str,
    declared_map: dict[str, str | None],
    defs: dict[str, list[str]],
    target_rels: set[str] | None = None,
) -> list[str]:
    stale: list[str] = []
    for fn_name, expected_file in sorted(declared_map.items()):
        if target_rels is not None:
            if expected_file is None:
                continue
            if not any(_file_matches_declared(pkg, expected_file, tr) for tr in target_rels):
                continue
        actual_files = defs.get(fn_name)
        if not actual_files:
            stale.append(f"{fn_name} (not defined in {pkg}/)")
        elif expected_file is not None and not any(
            _file_matches_declared(pkg, expected_file, af) for af in actual_files
        ):
            expected_norm = _norm_declared_file(pkg, expected_file)
            stale.append(
                f"{fn_name} (README says {expected_norm}, defined in {', '.join(actual_files)})"
            )
    return stale


def _collect_pkg_code(
    root: Path,
    pkg_dir: Path,
    check_docs: bool,
) -> tuple[
    dict[str, list[str]],
    dict[str, tuple[str, list[tuple[int, int]]]],
    int,
    list[str],
    list[str],
]:
    root_resolved = root.resolve()
    defs: dict[str, list[str]] = {}
    file_data: dict[str, tuple[str, list[tuple[int, int]]]] = {}
    files_checked = 0
    missing_diagram: list[str] = []
    missing_usage: list[str] = []
    for path in sorted(pkg_dir.rglob("*.goose")):
        rel = path.resolve().relative_to(root_resolved).as_posix()
        files_checked += 1
        if check_docs:
            doc = check_file_docs(path, rel)
            if not doc.has_diagram:
                missing_diagram.append(rel)
            if not doc.has_usage:
                missing_usage.append(rel)
        code = strip_comments_and_literals(path.read_text(encoding="utf-8"))
        names, spans = extract_fn_defs(code)
        file_data[rel] = (code, spans)
        for name in names:
            defs.setdefault(name, []).append(rel)
    return defs, file_data, files_checked, missing_diagram, missing_usage


def _scan_pkg_calls(
    file_data: dict[str, tuple[str, list[tuple[int, int]]]],
    defs: dict[str, list[str]],
    declared_set: set[str],
) -> tuple[int, list[CallSite]]:
    total_calls = 0
    all_violations: list[CallSite] = []
    for caller_rel, (code, spans) in sorted(file_data.items()):
        total, violations = _scan_calls_in_file(
            caller_rel=caller_rel,
            code=code,
            decl_spans=spans,
            defs=defs,
            declared_public=declared_set,
            allow_same_file=True,
        )
        total_calls += total
        all_violations.extend(violations)
    return total_calls, all_violations


def _audit_file_group_visibility(
    root: Path,
    pkg: str,
    target_rels: set[str],
) -> PackageReport | None:
    """Enforce enclosing `<pkg>/README.md` visibility scoped to `target_rels`."""
    pkg_dir = root / pkg
    readme_path = pkg_dir / "README.md"
    if not pkg_dir.is_dir() or not readme_path.is_file():
        return None
    readme_rel = readme_path.resolve().relative_to(root.resolve()).as_posix()
    has_section, declared_map = parse_readme_public_fns(readme_path)
    report = PackageReport(
        package=pkg,
        readme=readme_rel,
        readme_exists=True,
        readme_has_public_api=has_section,
        declared_public_fns=sorted(declared_map),
        files_checked=len(target_rels),
    )
    if not has_section:
        return report

    defs, file_data, _, _, _ = _collect_pkg_code(root, pkg_dir, check_docs=False)
    report.stale_declared_fns = _check_stale_declarations(
        pkg, declared_map, defs, target_rels=target_rels
    )
    target_defs: dict[str, list[str]] = {}
    for name, def_files in defs.items():
        matched = [f for f in def_files if f in target_rels]
        if matched:
            others = [f for f in def_files if f not in target_rels]
            target_defs[name] = matched + others

    total, violations = _scan_pkg_calls(file_data, target_defs, set(declared_map))
    report.shipping_cross_calls_total = total
    report.shipping_violations = violations
    return report


def audit_package(
    root: Path,
    pkg: str,
    check_tests: bool = False,
) -> PackageReport:
    """Audit a single isolated package for top-of-file docs and README-as-visibility."""
    pkg_dir = root / pkg
    readme_path = pkg_dir / "README.md"
    readme_rel = readme_path.relative_to(root).as_posix()
    has_section, declared_map = parse_readme_public_fns(readme_path)
    report = PackageReport(
        package=pkg,
        readme=readme_rel,
        readme_exists=readme_path.is_file(),
        readme_has_public_api=has_section,
        declared_public_fns=sorted(declared_map),
        test_calls_checked=check_tests,
    )
    if not pkg_dir.is_dir():
        return report

    defs, file_data, files_checked, missing_diagram, missing_usage = _collect_pkg_code(
        root, pkg_dir, check_docs=True
    )
    report.files_checked = files_checked
    report.missing_diagram = missing_diagram
    report.missing_usage = missing_usage
    report.stale_declared_fns = _check_stale_declarations(pkg, declared_map, defs)

    declared_set = set(declared_map)
    total, violations = _scan_pkg_calls(file_data, defs, declared_set)
    report.shipping_cross_calls_total = total
    report.shipping_violations = violations

    if check_tests:
        tests_dir = root / "tests"
        if tests_dir.is_dir():
            for tp in sorted(tests_dir.rglob("*.goose")):
                code = strip_comments_and_literals(tp.read_text(encoding="utf-8", errors="ignore"))
                if not _test_imports_pkg(code, pkg):
                    continue
                t_rel = tp.relative_to(root).as_posix()
                _, t_spans = extract_fn_defs(code)
                t_total, undeclared = _scan_calls_in_file(
                    caller_rel=t_rel,
                    code=code,
                    decl_spans=t_spans,
                    defs=defs,
                    declared_public=declared_set,
                    allow_same_file=False,
                )
                report.test_declared_count += t_total - len(undeclared)
                report.test_undeclared.extend(undeclared)

    return report


def audit_files(
    root: Path,
    file_args: list[str],
    skip_pkgs: set[str] | None = None,
) -> tuple[list[FileDocReport], list[str], list[PackageReport]]:
    """Audit top-of-file docs and enclosing README visibility for explicit `.goose` files."""
    root_resolved = root.resolve()
    docs: list[FileDocReport] = []
    missing: list[str] = []
    pkg_targets: dict[str, set[str]] = {}
    ignored = skip_pkgs or set()

    for raw in file_args:
        p = Path(raw)
        full = p if p.is_absolute() else (root / p)
        if not full.is_file():
            rel_missing = p.as_posix() if not p.is_absolute() else full.as_posix()
            missing.append(rel_missing)
            continue
        full_resolved = full.resolve()
        try:
            rel = full_resolved.relative_to(root_resolved).as_posix()
            in_root = True
        except ValueError:
            rel = p.as_posix() if not p.is_absolute() else full_resolved.as_posix()
            in_root = False
        docs.append(check_file_docs(full, rel))
        if in_root and "/" in rel:
            pkg = rel.split("/")[0]
            if pkg not in ignored:
                pkg_targets.setdefault(pkg, set()).add(rel)

    pkg_reports: list[PackageReport] = []
    for pkg in sorted(pkg_targets):
        vis = _audit_file_group_visibility(root_resolved, pkg, pkg_targets[pkg])
        if vis is not None:
            pkg_reports.append(vis)
    return docs, missing, pkg_reports


def _evaluate_ok(
    pkg_reports: list[PackageReport],
    file_docs: list[FileDocReport],
    missing_files: list[str],
    require_usage: bool,
    file_pkg_reports: list[PackageReport] | None = None,
) -> bool:
    if missing_files:
        return False
    for r in pkg_reports:
        if r.files_checked == 0:
            return False
        if not r.readme_exists or not r.readme_has_public_api:
            return False
        if r.missing_diagram or r.stale_declared_fns or r.shipping_violations:
            return False
        if require_usage and r.missing_usage:
            return False
    for r in file_pkg_reports or ():
        if not r.readme_has_public_api or r.stale_declared_fns or r.shipping_violations:
            return False
    for fd in file_docs:
        if not fd.has_diagram:
            return False
        if require_usage and not fd.has_usage:
            return False
    return True


def _build_json(
    pkg_reports: list[PackageReport],
    file_docs: list[FileDocReport],
    missing_files: list[str],
    require_usage: bool,
    ok: bool,
    file_pkg_reports: list[PackageReport] | None = None,
) -> dict[str, object]:
    pkgs_json: list[dict[str, object]] = []
    for r in pkg_reports:
        entry: dict[str, object] = {
            "package": r.package,
            "readme": r.readme,
            "readme_exists": r.readme_exists,
            "readme_has_public_api": r.readme_has_public_api,
            "declared_public_fns": r.declared_public_fns,
            "stale_declared_fns": r.stale_declared_fns,
            "docs": {
                "files_checked": r.files_checked,
                "missing_diagram": r.missing_diagram,
                "missing_usage": r.missing_usage,
            },
            "shipping_cross_calls_total": r.shipping_cross_calls_total,
            "shipping_violations": [
                {"caller": c.caller, "line": c.line, "def_file": c.def_file, "fn": c.fn}
                for c in r.shipping_violations
            ],
        }
        if r.test_calls_checked:
            entry["test_calls"] = {
                "declared_count": r.test_declared_count,
                "undeclared": [
                    {"caller": c.caller, "line": c.line, "def_file": c.def_file, "fn": c.fn}
                    for c in r.test_undeclared
                ],
            }
        pkgs_json.append(entry)

    file_vis_json: list[dict[str, object]] = [
        {
            "package": r.package,
            "readme": r.readme,
            "readme_exists": r.readme_exists,
            "readme_has_public_api": r.readme_has_public_api,
            "scoped_files": r.files_checked,
            "declared_public_fns": r.declared_public_fns,
            "stale_declared_fns": r.stale_declared_fns,
            "shipping_cross_calls_total": r.shipping_cross_calls_total,
            "shipping_violations": [
                {"caller": c.caller, "line": c.line, "def_file": c.def_file, "fn": c.fn}
                for c in r.shipping_violations
            ],
        }
        for r in file_pkg_reports or ()
    ]

    return {
        "schema_version": 1,
        "require_usage": require_usage,
        "ok": ok,
        "packages": pkgs_json,
        "files": {
            "missing_files": missing_files,
            "checked": [
                {"path": fd.path, "has_diagram": fd.has_diagram, "has_usage": fd.has_usage}
                for fd in file_docs
            ],
            "visibility": file_vis_json,
        },
    }


def _print_text_report(
    pkg_reports: list[PackageReport],
    file_docs: list[FileDocReport],
    missing_files: list[str],
    require_usage: bool,
    ok: bool,
    file_pkg_reports: list[PackageReport] | None = None,
) -> None:
    usage_tag = "ERROR" if require_usage else "WARN"
    for r in pkg_reports:
        print(
            f"[PKG {r.package}] files={r.files_checked} "
            f"declared_public={len(r.declared_public_fns)} "
            f"shipping_cross_calls={r.shipping_cross_calls_total} "
            f"shipping_violations={len(r.shipping_violations)}"
        )
        if r.files_checked == 0:
            print(f"  [ERROR] Package directory '{r.package}/' has no .goose files")
        if not r.readme_exists:
            print(f"  [ERROR] Missing {r.readme}")
        elif not r.readme_has_public_api:
            print(f"  [ERROR] Missing '## Public API' section in {r.readme}")
        for f in r.missing_diagram:
            print(f"  [ERROR] Missing top-of-file diagram ('// ===' or '// Module map:'): {f}")
        for f in r.missing_usage:
            print(f"  [{usage_tag}] Missing '// Usage:' in first {DOC_SCAN_LINES} lines: {f}")
        for stale in r.stale_declared_fns:
            print(f"  [ERROR] Stale README declaration: {stale}")
        for c in r.shipping_violations:
            print(f"  [ERROR] Undeclared cross-file call: {c.caller}:{c.line} -> {c.def_file}:{c.fn}")
        if r.test_calls_checked:
            print(
                f"  [TESTS] declared_calls={r.test_declared_count} "
                f"undeclared_calls={len(r.test_undeclared)} (informational)"
            )
            for c in r.test_undeclared:
                print(
                    f"    [TEST-INTERNAL] {c.caller}:{c.line} -> {c.def_file}:{c.fn}"
                )

    for r in file_pkg_reports or ():
        print(
            f"[FILE PKG {r.package}] scoped_files={r.files_checked} "
            f"declared_public={len(r.declared_public_fns)} "
            f"shipping_cross_calls={r.shipping_cross_calls_total} "
            f"shipping_violations={len(r.shipping_violations)}"
        )
        if not r.readme_has_public_api:
            print(f"  [ERROR] Missing '## Public API' section in {r.readme}")
        for stale in r.stale_declared_fns:
            print(f"  [ERROR] Stale README declaration: {stale}")
        for c in r.shipping_violations:
            print(f"  [ERROR] Undeclared cross-file call: {c.caller}:{c.line} -> {c.def_file}:{c.fn}")

    for mf in missing_files:
        print(f"[FILE ERROR] Missing file: {mf}")
    for fd in file_docs:
        if not fd.has_diagram:
            print(f"[FILE ERROR] Missing top-of-file diagram ('// ===' or '// Module map:'): {fd.path}")
        if not fd.has_usage:
            print(f"[FILE {usage_tag}] Missing '// Usage:' in first {DOC_SCAN_LINES} lines: {fd.path}")

    if ok:
        print("[ISOLATION PASSED] Module isolation checks succeeded.")
    else:
        print("[ISOLATION FAILED] Module isolation violations found.", file=sys.stderr)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enforce 1 file -> 1 system docs and README-as-visibility on Goose packages."
    )
    parser.add_argument(
        "--pkg",
        action="append",
        dest="pkgs",
        help="Package directory relative to repo root (repeatable; defaults to 'spar' if no --files).",
    )
    parser.add_argument(
        "--files",
        nargs="+",
        default=[],
        help=(
            "Explicit .goose files to check for top-of-file docs and enclosing "
            "<pkg>/README.md visibility (when the README exists)."
        ),
    )
    parser.add_argument(
        "--require-usage",
        "--strict-usage",
        action="store_true",
        dest="require_usage",
        help="Fail with exit code 1 if any checked file lacks '// Usage:' in its first 80 lines.",
    )
    parser.add_argument(
        "--check-tests",
        action="store_true",
        help="Also report calls from tests/**/*.goose, distinguishing declared vs internal calls.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit machine-readable JSON report to stdout.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (default: parent of scripts/).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    pkgs: list[str] = args.pkgs if args.pkgs is not None else ([] if args.files else list(DEFAULT_PACKAGES))

    pkg_reports = [audit_package(root, pkg, check_tests=args.check_tests) for pkg in pkgs]
    file_docs, missing_files, file_pkg_reports = audit_files(
        root, args.files, skip_pkgs=set(pkgs)
    )
    ok = _evaluate_ok(
        pkg_reports, file_docs, missing_files, args.require_usage, file_pkg_reports
    )

    if args.emit_json:
        print(
            json.dumps(
                _build_json(
                    pkg_reports,
                    file_docs,
                    missing_files,
                    args.require_usage,
                    ok,
                    file_pkg_reports,
                ),
                indent=2,
            )
        )
    else:
        _print_text_report(
            pkg_reports,
            file_docs,
            missing_files,
            args.require_usage,
            ok,
            file_pkg_reports,
        )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
