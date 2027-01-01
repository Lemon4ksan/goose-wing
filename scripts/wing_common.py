#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Shared toolchain and logbook-tag helpers for wing-specific scripts."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import MutableMapping
from dataclasses import dataclass
from pathlib import Path

GOOSE_DEV_SPEC = "git+https://github.com/Lemon4ksan/goose-dev.git@v0.1.1"

IGNORED_DIRS = frozenset(
    {"vendor", "worktrees", "scratch", "tools", "tests", "build", "bin", ".git", ".gemini"}
)
_TAG_RE = re.compile(r"^//\s*(Defense|Invariant|Quirk)\(([^)]+)\):\s*(.+)$")
_SECTION_RE = re.compile(r"^//\s*={3,}")
_CONT_RE = re.compile(r"^//\s?(.*)$")
_DECL_RE = re.compile(
    r"^(?:(?:inline|checkfree|root)\s+)*(?:fn|struct|enum|const)\s+([A-Za-z_][A-Za-z0-9_]*)"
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


def goose_dev_cmd() -> list[str]:
    """Resolve the `goose-dev` invocation command for local or CI environments."""
    override = os.environ.get("GOOSE_DEV_CMD", "").strip()
    if override:
        return shlex.split(override, posix=(os.name != "nt"))
    direct = shutil.which("goose-dev")
    if direct:
        return [direct]
    uvx = shutil.which("uvx")
    if uvx:
        return [uvx, "--from", GOOSE_DEV_SPEC, "goose-dev"]
    return [sys.executable, "-m", "goose_dev"]


def using_clutch(env: MutableMapping[str, str] | None = None) -> bool:
    """Return True when clutch C-backend compilation should be used."""
    active = os.environ if env is None else env
    if active.get("GOOSE_NO_CLUTCH") == "1":
        return False
    explicit = active.get("GOOSE_CC", "").strip().lower()
    if explicit and explicit not in {"gcc", "gcc.exe"}:
        return "clutch" in explicit
    return shutil.which("clutch") is not None


def configure_goose_cc(root: Path, env: MutableMapping[str, str]) -> str:
    """Configure default GOOSE_CC to clutch when available, else Windows fallback."""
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
    if sys.platform == "win32":
        cc_win = root / "tools" / "cc_windows.cmd"
        fallback = cc_win if cc_win.exists() else (root / "tools" / "gcc_noavx.cmd")
        if fallback.exists():
            env["GOOSE_CC"] = str(fallback)
            return env["GOOSE_CC"]
    return ""


def find_or_build_goose_lit(root: Path) -> Path:
    """Locate `goose-lit` from PATH, Windows registry PATH, local bin/, or sibling repo."""
    cmd = shutil.which("goose-lit")
    if cmd:
        return Path(cmd)

    if sys.platform == "win32":
        try:
            import winreg

            for hive, subkey in [
                (winreg.HKEY_CURRENT_USER, r"Environment"),
                (
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                ),
            ]:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        val, _ = winreg.QueryValueEx(key, "PATH")
                        for p in val.split(";"):
                            candidate = Path(p.strip()) / "goose-lit.exe"
                            if candidate.is_file():
                                return candidate
                except OSError:
                    pass
        except ImportError:
            pass

    exe_name = "goose-lit.exe" if sys.platform == "win32" else "goose-lit"
    for cand in (root / "bin" / exe_name, root.parent / "goose-lit" / "bin" / exe_name):
        if cand.exists():
            return cand

    lit_src = root.parent / "goose-lit" / "bin.goose"
    if lit_src.exists():
        out_bin = root.parent / "goose-lit" / "bin" / exe_name
        out_bin.parent.mkdir(parents=True, exist_ok=True)
        print(f"Building native goose-lit runner at {out_bin}...")
        res = subprocess.run(
            ["goose", "build", "--cc", "gcc", "-O2", "-o", str(out_bin), str(lit_src)],
            check=False,
        )
        if res.returncode == 0 and out_bin.exists():
            return out_bin
        sys.exit(res.returncode)

    print(
        "Error: goose-lit binary not found in PATH or beside goose-wing.",
        file=sys.stderr,
    )
    sys.exit(1)


def _find_anchor(lines: list[str], start: int) -> str:
    for idx in range(start, min(len(lines), start + 20)):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//"):
            continue
        match = _DECL_RE.match(stripped)
        return match.group(1) if match else ""
    return ""


def parse_file(path: Path, base: Path) -> tuple[list[TagEntry], list[DiagramEntry]]:
    """Extract Defense/Invariant/Quirk logbook tags and top-of-file ASCII diagrams."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    rel = path.relative_to(base).as_posix()
    tags: list[TagEntry] = []
    diagrams: list[DiagramEntry] = []

    idx = 0
    while idx < min(len(lines), 80):
        if not _SECTION_RE.match(lines[idx]):
            idx += 1
            continue
        end = idx + 1
        while (
            end < len(lines) and lines[end].startswith("//") and not _SECTION_RE.match(lines[end])
        ):
            end += 1
        if end < len(lines) and _SECTION_RE.match(lines[end]) and end > idx + 1:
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
        match = _TAG_RE.match(lines[idx].lstrip())
        if not match:
            idx += 1
            continue
        parts = [match.group(3).strip()]
        end = idx + 1
        while end < len(lines):
            stripped = lines[end].lstrip()
            if _TAG_RE.match(stripped) or _SECTION_RE.match(stripped):
                break
            cont = _CONT_RE.match(stripped)
            if not cont or not cont.group(1).strip():
                break
            parts.append(cont.group(1).strip())
            end += 1
        text = " ".join(" ".join(parts).split())
        anchor = _find_anchor(lines, end)
        tags.append(TagEntry(match.group(1), match.group(2).strip(), text, rel, idx + 1, anchor))
        idx = end
    return tags, diagrams
