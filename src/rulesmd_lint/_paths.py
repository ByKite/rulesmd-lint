"""Network-safe path walking and link resolution helpers for rulesmd-lint.

Implements Policy P1:
- Lexically network paths (UNC, ``\\\\?\\UNC\\``, ``//host/share``, ``\\\\wsl$``,
  ``\\\\wsl.localhost``) and mapped Windows remote drives (``GetDriveTypeW == 4``) are
  never touched by implicit discovery or link traversal.
- Only symlinks (``S_ISLNK``) and Windows junctions (``IO_REPARSE_TAG_MOUNT_POINT``)
  are treated as links; OneDrive placeholders, AppExecLinks, and dedup reparse points
  are treated as ordinary filesystem entries.
"""

from __future__ import annotations

import ctypes
import ntpath
import os
import posixpath
import re
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

_NETWORK_RE = re.compile(
    r"(?i)^(?:\\\\\?\\UNC\\|\\\\(?!\?\\)|//(?!/)|\\\\\?\\(?:GLOBALROOT\\)?Device\\Mup\\)"
)
_WSL_RE = re.compile(r"(?i)^(?:\\\\|//)(?:\?\\UNC\\)?wsl(?:\$|\.localhost)[\\/]")
_DRIVE_LETTER_RE = re.compile(r"^([A-Za-z]):(?:[\\/]|$)")
_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_DRIVE_REMOTE = 4
MAX_LINKS = 16

DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "__pycache__",
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".hg",
        ".svn",
        "site-packages",
    }
)


def _get_drive_type(drive_root: str) -> int:
    """Query local Windows drive table without touching network shares (0 on non-Windows)."""
    # if/else (not an early return) so mypy --strict treats the platform branch as
    # statically unreachable on every OS: an early return made the Windows-only code
    # "unreachable" under warn_unreachable on Linux/macOS and failed CI and release.yml.
    if sys.platform == "win32":
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return 0
        try:
            return int(windll.kernel32.GetDriveTypeW(drive_root))
        except OSError:
            return 0
    else:
        return 0


def is_network_path(value: str) -> bool:
    """UNC, ``\\\\?\\UNC\\``, ``//host/share``, ``\\\\wsl$``, ``\\\\wsl.localhost``."""
    return bool(_NETWORK_RE.match(value) or _WSL_RE.match(value))


def normalize_link_target(raw: str) -> str:
    """Strip Win32 namespace prefixes so the target can be classified lexically."""
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\") and len(raw) > 6 and raw[5] == ":":
        return raw[4:]
    return raw


def is_remote_drive(value: str, *, windows: bool | None = None) -> bool:
    """Return True on Windows when ``value`` refers to a mapped network drive (DRIVE_REMOTE)."""
    win = (os.name == "nt") if windows is None else windows
    if not win:
        return False
    cleaned = normalize_link_target(value)
    match = _DRIVE_LETTER_RE.match(cleaned)
    if not match:
        return False
    return _get_drive_type(f"{match.group(1).upper()}:\\") == _DRIVE_REMOTE


@dataclass
class LinkHop:
    """Single symlink or junction hop encountered during safe resolution."""

    link: str
    target: str
    kind: str  # "symlink" | "junction"


@dataclass
class SafeResolution:
    """Outcome of component-by-component network-safe resolution."""

    path: str | None  # final local path, or None when resolution stopped
    hops: list[LinkHop] = field(default_factory=list)
    stopped: str = ""  # "", "network-target", "too-many-links", "missing", "error"


def _link_kind(st: os.stat_result) -> str | None:
    if stat.S_ISLNK(st.st_mode):
        return "symlink"
    if getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT:
        return "junction"
    return None


def safe_resolve(path: str, *, windows: bool | None = None) -> SafeResolution:
    """Resolve links component by component without ever touching a network path."""
    win = (os.name == "nt") if windows is None else windows
    mod = ntpath if win else posixpath
    res = SafeResolution(path=None)
    if is_network_path(path) or is_remote_drive(path, windows=win):
        res.stopped = "network-target"
        return res
    pending = mod.abspath(path) if not mod.isabs(path) else mod.normpath(path)
    if is_network_path(pending) or is_remote_drive(pending, windows=win):
        res.stopped = "network-target"
        return res
    links_followed = 0
    while True:
        drive, rest = mod.splitdrive(pending)
        sep = "\\" if win else "/"
        parts = [p for p in re.split(r"[\\/]+", rest) if p]
        current = drive + sep if win else "/"
        restarted = False
        for idx, part in enumerate(parts):
            candidate = mod.join(current, part)
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                res.stopped = "missing"
                return res
            except OSError:
                res.stopped = "error"
                return res
            kind = _link_kind(st)
            if kind is None:
                current = candidate
                continue
            links_followed += 1
            if links_followed > MAX_LINKS:
                res.stopped = "too-many-links"
                return res
            try:
                raw_target = os.readlink(candidate)
            except OSError:
                res.stopped = "error"
                return res
            target = normalize_link_target(raw_target)
            res.hops.append(LinkHop(link=candidate, target=target, kind=kind))
            if is_network_path(target) or is_remote_drive(target, windows=win):
                res.stopped = "network-target"
                return res
            base = target if mod.isabs(target) else mod.join(current, target)
            remainder = parts[idx + 1 :]
            pending = mod.normpath(mod.join(base, *remainder)) if remainder else mod.normpath(base)
            if is_network_path(pending) or is_remote_drive(pending, windows=win):
                res.stopped = "network-target"
                return res
            restarted = True
            break
        if not restarted:
            res.path = current
            return res


def escapes(resolved: str, expected_dir: str, *, windows: bool | None = None) -> bool:
    """True when ``resolved`` is not inside ``expected_dir`` (lexical)."""
    win = (os.name == "nt") if windows is None else windows
    mod = ntpath if win else posixpath
    a = str(mod.normcase(mod.normpath(resolved)))
    b = str(mod.normcase(mod.normpath(expected_dir)))
    try:
        return str(mod.commonpath([a, b])) != b
    except ValueError:  # different drives on Windows
        return True


def is_dir_entry_link(entry: os.DirEntry[str]) -> bool:
    """True only for symlinks and Windows junctions (never OneDrive placeholders)."""
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


@dataclass
class WalkResult:
    """Deterministic result of an lstat-first bounded directory walk."""

    files: list[tuple[str, str, Path]] = field(default_factory=list)
    skipped_links: int = 0
    truncated: bool = False
    entries_seen: int = 0


def safe_walk(
    root: Path,
    *,
    wanted: Callable[[str, str], str | None],
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIRS,
    max_depth: int = 8,
    max_entries: int = 20_000,
    max_files: int = 500,
    truncate_on_depth: bool = False,
) -> WalkResult:
    """Walk ``root`` using ``os.scandir`` only, never following symlinks or junctions.

    Entries are sorted per directory by ``name.casefold()`` for deterministic output on
    both NTFS and ext4. ``wanted(rel_posix, entry_name)`` returns a file kind string to
    collect the file or ``None`` to ignore it.
    """
    result = WalkResult()
    if max_entries <= 0 or max_files <= 0:
        result.truncated = True
        return result

    skip_lower = frozenset(name.casefold() for name in skip_dirs)

    def _visit(current_dir: Path, rel_prefix: str, depth: int) -> bool:
        """Return False if a hard cap (entries or files) stopped the walk."""
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda e: (e.name.casefold(), e.name))
        except OSError:
            return True

        for entry in entries:
            if result.entries_seen >= max_entries:
                result.truncated = True
                return False
            result.entries_seen += 1

            if is_dir_entry_link(entry):
                result.skipped_links += 1
                continue

            name = entry.name
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue

            if is_dir:
                if name.casefold() in skip_lower:
                    continue
                if depth < max_depth:
                    if not _visit(Path(entry.path), rel_posix, depth + 1):
                        return False
                elif truncate_on_depth:
                    result.truncated = True
                continue

            try:
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if not is_file:
                continue

            kind = wanted(rel_posix, name)
            if kind is not None:
                if len(result.files) >= max_files:
                    result.truncated = True
                    return False
                result.files.append((rel_posix, kind, Path(entry.path)))

        return True

    _visit(root, "", 0)
    return result
