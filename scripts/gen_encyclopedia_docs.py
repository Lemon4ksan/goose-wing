#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Extract Defense/Invariant/Quirk tags and module diagrams into Markdown."""

import argparse
import difflib
import re
import subprocess
import sys
import textwrap
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from gen_rfc_specs import DEFAULT_PACKAGES, find_goosemarklint

IGNORED_DIRS = frozenset(
    {"vendor", "worktrees", "scratch", "tools", "tests", "build", "bin", ".git", ".gemini"}
)
DEFAULT_ENC_PACKAGES = [*DEFAULT_PACKAGES, "h1", "spine"]
TAG_RE = re.compile(r"^//\s*(Defense|Invariant|Quirk)\(([^)]+)\):\s*(.+)$")
SECTION_RE = re.compile(r"^//\s*={3,}")
CONT_RE = re.compile(r"^//\s?(.*)$")
DECL_RE = re.compile(
    r"^(?:(?:inline|checkfree|root)\s+)*(?:fn|struct|enum|const)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
TAG_DOCS = (
    ("Defense", "defenses.md", "Security and safety defenses"),
    ("Invariant", "invariants.md", "Protocol and runtime invariants"),
    ("Quirk", "quirks.md", "Peer and kernel quirks"),
)


@dataclass(frozen=True)
class TagEntry:
    kind: str
    group: str
    text: str
    rel_path: str
    line: int
    symbol: str


@dataclass(frozen=True)
class DiagramEntry:
    rel_path: str
    line: int
    body: str


def collect_sources(root: Path, packages: list[str] | None) -> list[tuple[Path, Path]]:
    explicit = packages is not None
    found: list[tuple[Path, Path]] = []
    seen: set[Path] = set()
    for raw in packages if explicit else DEFAULT_ENC_PACKAGES:
        target = (Path(raw) if Path(raw).is_absolute() else root / raw).resolve()
        if not target.exists():
            if explicit:
                raise FileNotFoundError(f"Package or file not found: {raw}")
            continue
        is_file = target.is_file()
        base = root if target.is_relative_to(root) else (target.parent if is_file else target)
        candidates = [target] if is_file else sorted(target.rglob("*.goose"))
        for path in candidates:
            resolved = path.resolve()
            if resolved.suffix != ".goose" or resolved in seen:
                continue
            rel = resolved.relative_to(base)
            if IGNORED_DIRS & set(rel.parts[:-1]):
                continue
            seen.add(resolved)
            found.append((resolved, base))
    return found


def find_anchor(lines: list[str], start: int) -> str:
    for idx in range(start, min(len(lines), start + 20)):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//"):
            continue
        match = DECL_RE.match(stripped)
        return match.group(1) if match else ""
    return ""


def parse_file(path: Path, base: Path) -> tuple[list[TagEntry], list[DiagramEntry]]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    rel = path.relative_to(base).as_posix()
    tags: list[TagEntry] = []
    diagrams: list[DiagramEntry] = []

    idx = 0
    while idx < min(len(lines), 80):
        if not SECTION_RE.match(lines[idx]):
            idx += 1
            continue
        end = idx + 1
        while end < len(lines) and lines[end].startswith("//") and not SECTION_RE.match(lines[end]):
            end += 1
        if end < len(lines) and SECTION_RE.match(lines[end]) and end > idx + 1:
            raw_block = lines[idx : end + 1]
            non_empty = [ln for ln in raw_block if ln.strip() != "//"]
            cut = 3 if all(ln.startswith("// ") for ln in non_empty) else 2
            body = "\n".join("" if ln.strip() == "//" else ln[cut:].rstrip() for ln in raw_block)
            diagrams.append(DiagramEntry(rel_path=rel, line=idx + 1, body=body))
            idx = end + 1
        else:
            idx = end if end > idx + 1 else idx + 1

    idx = 0
    while idx < len(lines):
        match = TAG_RE.match(lines[idx].lstrip())
        if not match:
            idx += 1
            continue
        parts = [match.group(3).strip()]
        end = idx + 1
        while end < len(lines):
            stripped = lines[end].lstrip()
            if TAG_RE.match(stripped) or SECTION_RE.match(stripped):
                break
            cont = CONT_RE.match(stripped)
            if not cont or not cont.group(1).strip():
                break
            parts.append(cont.group(1).strip())
            end += 1
        text = " ".join(" ".join(parts).split())
        anchor = find_anchor(lines, end)
        tags.append(TagEntry(match.group(1), match.group(2).strip(), text, rel, idx + 1, anchor))
        idx = end
    return tags, diagrams


def wrap(text: str, indent: str = "") -> list[str]:
    return textwrap.wrap(
        text,
        width=80,
        initial_indent=indent,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    )


def build_outputs(sources: list[tuple[Path, Path]]) -> dict[str, str]:
    tags_by_kind: dict[str, list[TagEntry]] = defaultdict(list)
    diagrams: list[DiagramEntry] = []
    for path, base in sources:
        file_tags, file_diagrams = parse_file(path, base)
        for tag in file_tags:
            tags_by_kind[tag.kind].append(tag)
        diagrams.extend(file_diagrams)

    outputs: dict[str, str] = {}
    for kind, filename, title in TAG_DOCS:
        intro = f"Generated from `// {kind}(...):` tags by `scripts/gen_encyclopedia_docs.py`."
        out = [f"# {title}", "", *wrap(f"{intro} Do not edit manually."), ""]
        entries = sorted(tags_by_kind[kind], key=lambda e: (e.group, e.rel_path, e.line))
        if not entries:
            out.extend(["No tagged entries yet.", ""])
        else:
            grouped: dict[str, list[TagEntry]] = defaultdict(list)
            for entry in entries:
                grouped[entry.group].append(entry)
            for group in sorted(grouped):
                out.extend([f"## {group}", ""])
                for entry in grouped[group]:
                    link = f"[{entry.rel_path}:{entry.line}](../{entry.rel_path}#L{entry.line})"
                    sym = f" (`{entry.symbol}`)" if entry.symbol else ""
                    out.extend([f"- {link}{sym}:", *wrap(entry.text, indent="  ")])
                out.append("")
        outputs[filename] = "\n".join(out)

    intro = "Generated from module-top `// ===` diagrams by `scripts/gen_encyclopedia_docs.py`."
    out = ["# Module maps", "", *wrap(f"{intro} Do not edit manually."), ""]
    if not diagrams:
        out.extend(["No module diagrams yet.", ""])
    else:
        by_file: dict[str, list[DiagramEntry]] = defaultdict(list)
        for item in sorted(diagrams, key=lambda d: (d.rel_path, d.line)):
            by_file[item.rel_path].append(item)
        for rel_path in sorted(by_file):
            out.extend([f"## {rel_path}", ""])
            for item in by_file[rel_path]:
                ticks = [3, *(len(m) + 1 for m in re.findall(r"`+", item.body))]
                fence = "`" * max(ticks)
                link = f"[{item.rel_path}:{item.line}](../{item.rel_path}#L{item.line})"
                out.extend([f"Source: {link}", "", f"{fence}text", item.body, fence, ""])
    outputs["module_maps.md"] = "\n".join(out)
    return outputs


def check_outputs(out_dir: Path, expected: dict[str, str]) -> int:
    failed = False
    for name in sorted(expected):
        target = out_dir / name
        if not target.is_file():
            sys.stderr.write(f"[MISSING] {target}\n")
            failed = True
            continue
        actual = target.read_text(encoding="utf-8")
        if actual != expected[name]:
            diff = difflib.unified_diff(
                actual.splitlines(keepends=True),
                expected[name].splitlines(keepends=True),
                fromfile=f"a/{name}",
                tofile=f"b/{name}",
            )
            sys.stderr.write(f"[STALE] {target}\n{''.join(diff)}")
            failed = True
    if out_dir.is_dir():
        for existing in sorted(out_dir.rglob("*.md")):
            rel = existing.relative_to(out_dir)
            if len(rel.parts) > 1 or rel.name not in expected:
                sys.stderr.write(f"[ORPHAN] {existing}\n")
                failed = True
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract Goose tags and diagrams into Markdown.")
    parser.add_argument("--out-dir", default="docs/generated", help="Output directory.")
    parser.add_argument("--check", action="store_true", help="Exit 1 on drift without writing.")
    parser.add_argument("--lint", action="store_true", help="Run goosemarklint if installed.")
    parser.add_argument("--packages", nargs="+", default=None, help="Packages or files to scan.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = (root / out_dir).resolve()
    try:
        expected = build_outputs(collect_sources(root, args.packages))
    except FileNotFoundError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1
    if args.check:
        rc = check_outputs(out_dir, expected)
        if rc == 0:
            print(f"[OK] Encyclopedia docs up to date in {out_dir}.")
        return rc

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for name in sorted(expected):
        target = out_dir / name
        target.write_text(expected[name], encoding="utf-8", newline="\n")
        written.append(str(target))
    if args.lint:
        marklint = find_goosemarklint(root)
        if not marklint:
            print("[INFO] goosemarklint not found; skipping --lint.")
        else:
            res = subprocess.run([str(marklint), "check", *written], cwd=str(root))
            if res.returncode != 0:
                return res.returncode
    print(f"[OK] Generated {len(written)} encyclopedia file(s) in {out_dir}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
