"""Strictly scoped read-only discovery and BOM-safe loading for coding-agent rule files."""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint._paths import (
    DEFAULT_SKIP_DIRS,
    escapes,
    is_dir_entry_link,
    is_network_path,
    safe_resolve,
    safe_walk,
)
from rulesmd_lint.models import DiscoveryStats, LoadedRuleFile, OperationalError
from rulesmd_lint.redactor import redact_home_prefix, redact_path, redact_text, sanitize_output
from rulesmd_lint.tokenizer import estimate_tokens

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap per rule file
MAX_NEW_KIND_FILES = 500
MAX_DISCOVERY_ENTRIES = 20_000
MAX_SKILL_DEPTH = 6
MAX_PLUGIN_ROOT_DEPTH = 3

STANDARD_RULE_PATHS: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "CODEX.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)

STANDARD_GLOBAL_RULE_PATHS: tuple[str, ...] = (
    ".claude/CLAUDE.md",
    ".codex/AGENTS.md",
    ".gemini/GEMINI.md",
    ".cursorrules",
)

_SKILL_ROOT_DIRS: tuple[str, ...] = (
    "skills",
    ".claude/skills",
    ".agents/skills",
)


def _is_regular_file_lstat(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_dir_lstat(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _kind_for_explicit_file(path: Path) -> str:
    name_low = path.name.lower()
    if name_low == "skill.md":
        return "skill"
    if name_low in {"llms.txt", "llms-full.txt"}:
        return "llms"
    return "rule"


def _load_rule_file(
    display_path: str,
    resolved_path: Path,
    *,
    is_global: bool = False,
    kind: str = "rule",
) -> LoadedRuleFile:
    """Load a single rule or skill file safely (read-only, bounded 5 MiB, UTF-8 BOM safe)."""
    try:
        with resolved_path.open("rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise OperationalError(
            f"Cannot read rule file '{redact_path(display_path)}': {redact_path(str(exc))}"
        ) from exc

    if len(raw) > MAX_FILE_BYTES:
        raise OperationalError(
            f"Rule file '{redact_path(display_path)}' exceeds 5 MiB size limit "
            f"(>{MAX_FILE_BYTES:,} bytes)."
        )

    has_bom = raw.startswith(b"\xef\xbb\xbf")
    encoding_issue = ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
        encoding_issue = "utf-16"
    else:
        text = raw.decode("utf-8-sig", errors="replace")
        if "\x00" in text:
            encoding_issue = "nul-bytes"
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = tuple(normalized.splitlines())
    is_empty = normalized.strip() == ""

    return LoadedRuleFile(
        display_path=sanitize_output(redact_path(display_path)),
        resolved_path=resolved_path,
        content=normalized,
        lines=lines,
        line_count=len(lines),
        char_count=len(normalized),
        byte_count=len(raw),
        estimated_tokens=estimate_tokens(normalized),
        has_bom=has_bom,
        is_empty=is_empty,
        encoding_issue=encoding_issue,
        is_global=is_global,
        kind=kind,
    )


def format_root_label(root: Path) -> str:
    """Create a privacy-safe display label for the checked repository root."""
    raw = str(root).replace("\\", "/")
    return sanitize_output(redact_path(raw)) if raw else "."


def _resolve_home_dir(home_dir: Path | None) -> Path:
    """Resolve explicit injected `home_dir` or the active user's home directory."""
    raw = home_dir if home_dir is not None else Path.home()
    if is_network_path(str(raw)):
        return raw
    return raw.resolve()


def _expand_user_path(raw_fp: Path, home_dir: Path | None) -> Path:
    raw_str = str(raw_fp)
    if raw_str == "~":
        return _resolve_home_dir(home_dir)
    if raw_str.startswith(("~/", "~\\")):
        return _resolve_home_dir(home_dir) / raw_str[2:]
    return raw_fp


def format_global_display_path(
    raw_fp: Path,
    resolved_path: Path,
    *,
    home_dir: Path | None = None,
) -> str:
    """Format a home-path-redacted display label (`global:~/...`) for a global rule file."""
    if home_dir is not None:
        home_resolved = home_dir.resolve()
        if resolved_path.is_relative_to(home_resolved):
            rel = resolved_path.relative_to(home_resolved).as_posix()
            return sanitize_output(f"global:~/{redact_text(rel)}")

    raw_str = str(raw_fp)
    tilde_path = redact_home_prefix(raw_str)
    if raw_str.startswith(("~/", "~\\")) or raw_str == "~":
        return sanitize_output(f"global:{redact_text(tilde_path)}")

    if raw_fp.is_absolute():
        if tilde_path != raw_str.replace("\\", "/"):
            return sanitize_output(f"global:{redact_text(tilde_path)}")
        try:
            real_home = _resolve_home_dir(None)
            if resolved_path.is_relative_to(real_home):
                rel = resolved_path.relative_to(real_home).as_posix()
                return sanitize_output(f"global:~/{redact_text(rel)}")
        except (OSError, RuntimeError):
            pass
        return sanitize_output(f"global:{redact_text(tilde_path)}")

    return sanitize_output(f"global:{redact_text(tilde_path)}")


def _resolve_local_file_in_scope(
    candidate: Path,
    scope_root: Path,
) -> tuple[Path | None, int, int]:
    """Safely resolve a fixed candidate path inside ``scope_root``.

    Returns ``(resolved_file_or_None, skipped_links_delta, skipped_network_links_delta)``.
    Never touches any network link target.
    """
    res = safe_resolve(str(candidate))
    if res.stopped == "network-target":
        return None, 0, 1
    if res.stopped == "missing":
        return None, 0, 0
    if res.stopped or res.path is None:
        return None, (1 if res.hops else 0), 0
    if escapes(res.path, str(scope_root)):
        return None, 1, 0
    resolved = Path(res.path)
    if not _is_regular_file_lstat(resolved):
        return None, 0, 0
    return resolved, 0, 0


def _check_nonlink_dir(
    candidate: Path,
    scope_root: Path,
) -> tuple[Path | None, int, int]:
    """Verify ``candidate`` is a real local directory (not a symlink/junction) inside scope.

    Returns ``(dir_path_or_None, skipped_links_delta, skipped_network_links_delta)``.
    """
    res = safe_resolve(str(candidate))
    if res.stopped == "network-target":
        return None, 0, 1
    if res.stopped == "missing":
        return None, 0, 0
    if res.hops:
        return None, 1, 0
    if res.stopped or res.path is None:
        return None, 0, 0
    if escapes(res.path, str(scope_root)):
        return None, 1, 0
    resolved = Path(res.path)
    if not _is_dir_lstat(resolved):
        return None, 0, 0
    return resolved, 0, 0


def _find_plugin_roots(
    root_resolved: Path,
    *,
    entry_budget: int,
) -> tuple[list[Path], int, int, bool, int]:
    """Find ``root_resolved`` and subdirs <= 3 levels deep holding ``.claude-plugin/plugin.json``.

    Returns ``(plugin_roots, skipped_links, skipped_network_links, truncated, entries_used)``.
    """
    plugin_roots: list[Path] = []
    skipped_links = 0
    skipped_network_links = 0
    truncated = False
    entries_used = 0
    skip_lower = frozenset(name.casefold() for name in DEFAULT_SKIP_DIRS)

    def _has_plugin_manifest(folder: Path) -> bool:
        nonlocal skipped_links, skipped_network_links
        manifest = folder / ".claude-plugin" / "plugin.json"
        res = safe_resolve(str(manifest))
        if res.stopped == "network-target":
            skipped_network_links += 1
            return False
        if res.hops:
            skipped_links += 1
            return False
        if res.stopped or res.path is None:
            return False
        if escapes(res.path, str(root_resolved)):
            skipped_links += 1
            return False
        return _is_regular_file_lstat(Path(res.path))

    def _scan_dir(current: Path, depth: int) -> bool:
        nonlocal skipped_links, truncated, entries_used
        if _has_plugin_manifest(current):
            plugin_roots.append(current)
        if depth >= MAX_PLUGIN_ROOT_DEPTH:
            return True
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda e: (e.name.casefold(), e.name))
        except OSError:
            return True

        for entry in entries:
            if entries_used >= entry_budget:
                truncated = True
                return False
            entries_used += 1
            if is_dir_entry_link(entry):
                skipped_links += 1
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if not is_dir:
                continue
            low = entry.name.casefold()
            if low in skip_lower or low == ".claude-plugin":
                continue
            if not _scan_dir(Path(entry.path), depth + 1):
                return False
        return True

    _scan_dir(root_resolved, 0)
    return plugin_roots, skipped_links, skipped_network_links, truncated, entries_used


def discover_global_rule_files(
    *,
    root: Path | None = None,
    global_files: Sequence[Path] = (),
    discover_global: bool = False,
    home_dir: Path | None = None,
    exclude_resolved: set[Path] | None = None,
) -> list[LoadedRuleFile]:
    """Load strictly opt-in global rule and skill files read-only with home-path redaction.

    Never reads any host user home directory unless ``discover_global=True`` or
    explicit ``global_files`` are supplied by the caller.
    """
    if not global_files and not discover_global:
        return []

    seen_resolved: set[Path] = set(exclude_resolved) if exclude_resolved else set()
    targets: list[tuple[str, str, Path]] = []

    for raw_fp in global_files:
        expanded = _expand_user_path(raw_fp, home_dir)
        if expanded.is_absolute() or is_network_path(str(expanded)):
            candidate = expanded
        elif root is not None:
            rel_candidate = root / expanded
            res_rel = safe_resolve(str(rel_candidate))
            candidate = rel_candidate if res_rel.stopped != "missing" else expanded
        else:
            candidate = expanded

        if is_network_path(str(candidate)):
            if not candidate.exists():
                raise OperationalError(
                    f"Global rule file not found: {redact_text(redact_home_prefix(str(raw_fp)))}"
                )
            if not candidate.is_file():
                raise OperationalError(
                    f"Global target path is not a file: "
                    f"{redact_text(redact_home_prefix(str(raw_fp)))}"
                )
            resolved = candidate.resolve()
        else:
            res = safe_resolve(str(candidate))
            if res.stopped == "network-target":
                raise OperationalError(
                    f"Refusing to follow global rule link to network target: "
                    f"{redact_text(redact_home_prefix(str(raw_fp)))}"
                )
            if res.stopped == "missing":
                raise OperationalError(
                    f"Global rule file not found: {redact_text(redact_home_prefix(str(raw_fp)))}"
                )
            if res.stopped or res.path is None:
                raise OperationalError(
                    f"Cannot resolve global rule file "
                    f"'{redact_text(redact_home_prefix(str(raw_fp)))}': {res.stopped}"
                )
            resolved = Path(res.path)
            if not _is_regular_file_lstat(resolved):
                raise OperationalError(
                    f"Global target path is not a file: "
                    f"{redact_text(redact_home_prefix(str(raw_fp)))}"
                )

        if resolved in seen_resolved:
            continue
        seen_resolved.add(resolved)
        display = format_global_display_path(raw_fp, resolved, home_dir=home_dir)
        targets.append((display, _kind_for_explicit_file(resolved), resolved))

    if discover_global:
        home_candidate = _resolve_home_dir(home_dir)
        if not is_network_path(str(home_candidate)):
            home_res = safe_resolve(str(home_candidate))
            if not home_res.stopped and home_res.path is not None:
                home_resolved = Path(home_res.path)
                if _is_dir_lstat(home_resolved):
                    for rel in STANDARD_GLOBAL_RULE_PATHS:
                        resolved_opt, _, _ = _resolve_local_file_in_scope(
                            home_resolved / rel,
                            home_resolved,
                        )
                        if resolved_opt is None or resolved_opt in seen_resolved:
                            continue
                        seen_resolved.add(resolved_opt)
                        rel_posix = resolved_opt.relative_to(home_resolved).as_posix()
                        targets.append((f"global:~/{redact_text(rel_posix)}", "rule", resolved_opt))

                    cursor_rules = home_resolved / ".cursor" / "rules"
                    cursor_res = safe_resolve(str(cursor_rules))
                    if (
                        not cursor_res.stopped
                        and cursor_res.path is not None
                        and not escapes(cursor_res.path, str(home_resolved))
                    ):
                        cursor_path = Path(cursor_res.path)
                        if _is_regular_file_lstat(cursor_path):
                            if cursor_path not in seen_resolved:
                                seen_resolved.add(cursor_path)
                                rel_posix = cursor_path.relative_to(home_resolved).as_posix()
                                targets.append(
                                    (f"global:~/{redact_text(rel_posix)}", "rule", cursor_path)
                                )
                        elif _is_dir_lstat(cursor_path):
                            walk_cur = safe_walk(
                                cursor_path,
                                wanted=lambda _r, name: (
                                    "rule" if name.casefold().endswith((".mdc", ".md")) else None
                                ),
                                max_depth=8,
                                max_entries=MAX_DISCOVERY_ENTRIES,
                                max_files=MAX_NEW_KIND_FILES,
                            )
                            for _rel, kind, fp in walk_cur.files:
                                if fp in seen_resolved:
                                    continue
                                seen_resolved.add(fp)
                                rel_posix = fp.relative_to(home_resolved).as_posix()
                                targets.append((f"global:~/{redact_text(rel_posix)}", kind, fp))

                    # Opt-in global Agent Skills (~/.claude/skills/**/SKILL.md)
                    global_skills_dir = home_resolved / ".claude" / "skills"
                    skills_dir_opt, _, _ = _check_nonlink_dir(global_skills_dir, home_resolved)
                    if skills_dir_opt is not None:
                        walk_skills = safe_walk(
                            skills_dir_opt,
                            wanted=lambda _r, name: (
                                "skill" if name.casefold() == "skill.md" else None
                            ),
                            max_depth=MAX_SKILL_DEPTH,
                            max_entries=MAX_DISCOVERY_ENTRIES,
                            max_files=MAX_NEW_KIND_FILES,
                        )
                        for _rel, kind, fp in walk_skills.files:
                            if fp in seen_resolved:
                                continue
                            seen_resolved.add(fp)
                            rel_posix = fp.relative_to(home_resolved).as_posix()
                            targets.append((f"global:~/{redact_text(rel_posix)}", kind, fp))

    targets.sort(key=lambda item: item[0].lower())
    return [
        _load_rule_file(display, resolved, is_global=True, kind=kind)
        for display, kind, resolved in targets
    ]


def discover_rule_files_with_stats(
    root: Path,
    explicit_files: Sequence[Path] | None = None,
    *,
    skill_discovery: bool = True,
) -> tuple[Path, list[LoadedRuleFile], DiscoveryStats]:
    """Discover and load coding-agent rule and skill files strictly scoped to ``root``.

    Never walks outside ``root`` or into user home directories; symlinks/junctions to
    network targets are never stat'ed or opened.
    """
    if is_network_path(str(root)):
        if not root.exists():
            raise OperationalError(f"Repository root directory not found: {redact_path(str(root))}")
        if not root.is_dir():
            raise OperationalError(f"Repository root is not a directory: {redact_path(str(root))}")
        root_resolved = root.resolve()
    else:
        root_res = safe_resolve(str(root))
        if root_res.stopped == "network-target":
            raise OperationalError(
                f"Refusing to follow repository root link to network target: "
                f"{redact_path(str(root))}"
            )
        if root_res.stopped == "missing":
            raise OperationalError(f"Repository root directory not found: {redact_path(str(root))}")
        if root_res.stopped or root_res.path is None:
            raise OperationalError(
                f"Cannot resolve repository root '{redact_path(str(root))}': {root_res.stopped}"
            )
        root_resolved = Path(root_res.path)
        if not _is_dir_lstat(root_resolved):
            raise OperationalError(f"Repository root is not a directory: {redact_path(str(root))}")

    targets: list[tuple[str, str, Path]] = []
    seen_resolved: set[Path] = set()
    skipped_links = 0
    skipped_network_links = 0
    truncated = False
    plugin_roots_count = 0

    if explicit_files:
        for raw_fp in explicit_files:
            if raw_fp.is_absolute() or is_network_path(str(raw_fp)):
                candidate = raw_fp
            else:
                rel_candidate = root_resolved / raw_fp
                if is_network_path(str(rel_candidate)):
                    candidate = rel_candidate
                else:
                    rel_res = safe_resolve(str(rel_candidate))
                    candidate = rel_candidate if rel_res.stopped != "missing" else raw_fp

            if is_network_path(str(candidate)):
                if not candidate.exists():
                    raise OperationalError(f"Rule file not found: {redact_path(str(raw_fp))}")
                if not candidate.is_file():
                    raise OperationalError(f"Target path is not a file: {redact_path(str(raw_fp))}")
                resolved = candidate.resolve()
            else:
                res = safe_resolve(str(candidate))
                if res.stopped == "network-target":
                    raise OperationalError(
                        f"Refusing to follow link to network target: {redact_path(str(raw_fp))}"
                    )
                if res.stopped == "missing":
                    raise OperationalError(f"Rule file not found: {redact_path(str(raw_fp))}")
                if res.stopped or res.path is None:
                    raise OperationalError(
                        f"Cannot resolve rule file '{redact_path(str(raw_fp))}': {res.stopped}"
                    )
                resolved = Path(res.path)
                if not _is_regular_file_lstat(resolved):
                    raise OperationalError(f"Target path is not a file: {redact_path(str(raw_fp))}")

            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)

            if not escapes(str(resolved), str(root_resolved)):
                display = resolved.relative_to(root_resolved).as_posix()
            else:
                display = redact_path(str(raw_fp).replace("\\", "/"))
            targets.append((display, _kind_for_explicit_file(resolved), resolved))

        loaded = [
            _load_rule_file(display, resolved, kind=kind) for display, kind, resolved in targets
        ]
        skill_files_count = sum(1 for item in loaded if item.kind != "rule")
        return (
            root_resolved,
            loaded,
            DiscoveryStats(
                skill_files=skill_files_count,
                plugin_roots=0,
                skipped_links=0,
                skipped_network_links=0,
                truncated=False,
            ),
        )

    # 1. Existing STANDARD_RULE_PATHS (lstat-first via safe_resolve)
    for rel in STANDARD_RULE_PATHS:
        resolved_opt, sl, snl = _resolve_local_file_in_scope(root_resolved / rel, root_resolved)
        skipped_links += sl
        skipped_network_links += snl
        if resolved_opt is None or resolved_opt in seen_resolved:
            continue
        seen_resolved.add(resolved_opt)
        targets.append((resolved_opt.relative_to(root_resolved).as_posix(), "rule", resolved_opt))

    # 2. Existing .cursor/rules/**/*.mdc (lstat-first)
    cursor_res = safe_resolve(str(root_resolved / ".cursor" / "rules"))
    if cursor_res.stopped == "network-target":
        skipped_network_links += 1
    elif (cursor_res.stopped and cursor_res.hops) or (
        not cursor_res.stopped
        and cursor_res.path is not None
        and escapes(cursor_res.path, str(root_resolved))
    ):
        skipped_links += 1
    elif not cursor_res.stopped and cursor_res.path is not None:
        cursor_dir = Path(cursor_res.path)
        if _is_dir_lstat(cursor_dir):
            walk_cur = safe_walk(
                cursor_dir,
                wanted=lambda _r, name: "rule" if name.casefold().endswith(".mdc") else None,
                max_depth=8,
                max_entries=MAX_DISCOVERY_ENTRIES,
                max_files=MAX_NEW_KIND_FILES,
            )
            skipped_links += walk_cur.skipped_links
            if walk_cur.truncated:
                truncated = True
            for _rel, kind, fp in walk_cur.files:
                if fp in seen_resolved:
                    continue
                seen_resolved.add(fp)
                targets.append((fp.relative_to(root_resolved).as_posix(), kind, fp))

    # 3. v0.4.0 Skill, Plugin, and llms.txt discovery (disabled by --no-skill-discovery)
    if skill_discovery:
        entry_budget = MAX_DISCOVERY_ENTRIES
        file_budget = MAX_NEW_KIND_FILES

        def _add_new_kind(fp: Path, kind: str) -> bool:
            nonlocal file_budget, truncated
            if fp in seen_resolved:
                return True
            if file_budget <= 0:
                truncated = True
                return False
            seen_resolved.add(fp)
            file_budget -= 1
            targets.append((fp.relative_to(root_resolved).as_posix(), kind, fp))
            return True

        def _walk_new_kind(
            base_dir: Path,
            *,
            wanted_fn: str,
            max_depth: int,
        ) -> None:
            nonlocal entry_budget, file_budget, skipped_links, skipped_network_links, truncated
            dir_opt, sl, snl = _check_nonlink_dir(base_dir, root_resolved)
            skipped_links += sl
            skipped_network_links += snl
            if dir_opt is None:
                return
            if entry_budget <= 0 or file_budget <= 0:
                truncated = True
                return

            def _match_new_kind(_rel: str, name: str) -> str | None:
                low = name.casefold()
                if wanted_fn == "skill":
                    return "skill" if low == "skill.md" else None
                if low.endswith(".md"):
                    return wanted_fn
                return None

            res_w = safe_walk(
                dir_opt,
                wanted=_match_new_kind,
                max_depth=max_depth,
                max_entries=entry_budget,
                max_files=file_budget,
            )
            entry_budget = max(0, entry_budget - res_w.entries_seen)
            skipped_links += res_w.skipped_links
            if res_w.truncated:
                truncated = True
            for _rel, kind, fp in res_w.files:
                if not _add_new_kind(fp, kind):
                    break

        # 3a. Root SKILL.md and root llms.txt (llms-full.txt intentionally excluded)
        for fixed_name, fixed_kind in (("SKILL.md", "skill"), ("llms.txt", "llms")):
            resolved_opt, sl, snl = _resolve_local_file_in_scope(
                root_resolved / fixed_name,
                root_resolved,
            )
            skipped_links += sl
            skipped_network_links += snl
            if resolved_opt is not None:
                _add_new_kind(resolved_opt, fixed_kind)

        # 3b. Standard skill directories
        for skill_dir_rel in _SKILL_ROOT_DIRS:
            _walk_new_kind(
                root_resolved / skill_dir_rel,
                wanted_fn="skill",
                max_depth=MAX_SKILL_DEPTH,
            )

        # 3c. Plugin roots (.claude-plugin/plugin.json at depth <= 3)
        p_roots, p_sl, p_snl, p_trunc, p_entries = _find_plugin_roots(
            root_resolved,
            entry_budget=entry_budget,
        )
        entry_budget = max(0, entry_budget - p_entries)
        skipped_links += p_sl
        skipped_network_links += p_snl
        if p_trunc:
            truncated = True
        plugin_roots_count = len(p_roots)

        for p_root in p_roots:
            # <plugin>/SKILL.md (non-link)
            p_skill = p_root / "SKILL.md"
            p_res = safe_resolve(str(p_skill))
            if p_res.stopped == "network-target":
                skipped_network_links += 1
            elif p_res.hops:
                skipped_links += 1
            elif (
                not p_res.stopped
                and p_res.path is not None
                and not escapes(p_res.path, str(root_resolved))
            ):
                p_skill_path = Path(p_res.path)
                if _is_regular_file_lstat(p_skill_path):
                    _add_new_kind(p_skill_path, "skill")

            _walk_new_kind(p_root / "skills", wanted_fn="skill", max_depth=MAX_SKILL_DEPTH)
            _walk_new_kind(p_root / "commands", wanted_fn="plugin-command", max_depth=8)
            _walk_new_kind(p_root / "agents", wanted_fn="plugin-agent", max_depth=8)

        # 3d. Literal .claude-plugin/**/*.md at root
        _walk_new_kind(root_resolved / ".claude-plugin", wanted_fn="plugin-doc", max_depth=8)

    targets.sort(key=lambda item: (item[0].lower(), item[1]))

    if not targets:
        raise OperationalError(
            f"No coding-agent rule files found under '{format_root_label(root)}'. "
            "Expected AGENTS.md, CLAUDE.md, CODEX.md, GEMINI.md, .cursorrules, "
            ".cursor/rules/*.mdc, .github/copilot-instructions.md, .windsurfrules, "
            "SKILL.md, skills/**/SKILL.md, .claude/skills/**/SKILL.md, "
            ".agents/skills/**/SKILL.md, .claude-plugin/**/*.md, or llms.txt."
        )

    loaded = [_load_rule_file(display, resolved, kind=kind) for display, kind, resolved in targets]
    skill_files_count = sum(1 for item in loaded if item.kind != "rule")
    stats = DiscoveryStats(
        skill_files=skill_files_count,
        plugin_roots=plugin_roots_count,
        skipped_links=skipped_links,
        skipped_network_links=skipped_network_links,
        truncated=truncated,
    )
    return root_resolved, loaded, stats


def discover_rule_files(
    root: Path,
    explicit_files: Sequence[Path] | None = None,
    *,
    skill_discovery: bool = True,
) -> tuple[Path, list[LoadedRuleFile]]:
    """Backward-compatible wrapper returning ``(root_resolved, loaded_files)``."""
    root_resolved, loaded, _ = discover_rule_files_with_stats(
        root,
        explicit_files=explicit_files,
        skill_discovery=skill_discovery,
    )
    return root_resolved, loaded
