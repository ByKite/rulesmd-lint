"""Strictly scoped read-only discovery and BOM-safe loading for coding-agent rule files."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint.models import LoadedRuleFile, OperationalError
from rulesmd_lint.redactor import redact_home_prefix, redact_path, redact_text, sanitize_output
from rulesmd_lint.tokenizer import estimate_tokens

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap per rule file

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


def _load_rule_file(
    display_path: str,
    resolved_path: Path,
    *,
    is_global: bool = False,
) -> LoadedRuleFile:
    """Load a single rule file safely (read-only, bounded size, UTF-8 BOM safe)."""
    try:
        size = resolved_path.stat().st_size
    except OSError as exc:
        raise OperationalError(
            f"Cannot read rule file '{redact_path(display_path)}': {redact_path(str(exc))}"
        ) from exc

    if size > MAX_FILE_BYTES:
        raise OperationalError(
            f"Rule file '{redact_path(display_path)}' exceeds 5 MiB size limit ({size:,} bytes)."
        )

    try:
        raw = resolved_path.read_bytes()
    except OSError as exc:
        raise OperationalError(
            f"Cannot read rule file '{redact_path(display_path)}': {redact_path(str(exc))}"
        ) from exc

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
    )


def format_root_label(root: Path) -> str:
    """Create a privacy-safe display label for the checked repository root."""
    raw = str(root).replace("\\", "/")
    return sanitize_output(redact_path(raw)) if raw else "."


def _resolve_home_dir(home_dir: Path | None) -> Path:
    """Resolve explicit injected `home_dir` or the active user's home directory."""
    return home_dir.resolve() if home_dir is not None else Path.home().resolve()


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


def discover_global_rule_files(
    *,
    root: Path | None = None,
    global_files: Sequence[Path] = (),
    discover_global: bool = False,
    home_dir: Path | None = None,
    exclude_resolved: set[Path] | None = None,
) -> list[LoadedRuleFile]:
    """Load strictly opt-in global rule files read-only with home-path redaction.

    Never reads any host user home directory unless `discover_global=True` or
    explicit `global_files` are supplied by the caller.
    """
    if not global_files and not discover_global:
        return []

    seen_resolved: set[Path] = set(exclude_resolved) if exclude_resolved else set()
    targets: list[tuple[str, Path]] = []

    for raw_fp in global_files:
        expanded = _expand_user_path(raw_fp, home_dir)
        if expanded.is_absolute() or expanded.exists():
            candidate = expanded
        elif root is not None and (root / expanded).exists():
            candidate = root / expanded
        else:
            candidate = expanded

        if not candidate.exists():
            raise OperationalError(
                f"Global rule file not found: {redact_text(redact_home_prefix(str(raw_fp)))}"
            )
        if not candidate.is_file():
            raise OperationalError(
                f"Global target path is not a file: {redact_text(redact_home_prefix(str(raw_fp)))}"
            )

        resolved = candidate.resolve()
        if resolved in seen_resolved:
            continue
        seen_resolved.add(resolved)
        display = format_global_display_path(raw_fp, resolved, home_dir=home_dir)
        targets.append((display, resolved))

    if discover_global:
        home_resolved = _resolve_home_dir(home_dir)
        if home_resolved.exists() and home_resolved.is_dir():
            for rel in STANDARD_GLOBAL_RULE_PATHS:
                candidate = home_resolved / rel
                if not candidate.is_file():
                    continue
                resolved = candidate.resolve()
                if not resolved.is_relative_to(home_resolved):
                    continue
                if resolved in seen_resolved:
                    continue
                seen_resolved.add(resolved)
                rel_posix = resolved.relative_to(home_resolved).as_posix()
                targets.append((f"global:~/{redact_text(rel_posix)}", resolved))

            cursor_rules = home_resolved / ".cursor" / "rules"
            if cursor_rules.is_file():
                resolved = cursor_rules.resolve()
                if resolved.is_relative_to(home_resolved) and resolved not in seen_resolved:
                    seen_resolved.add(resolved)
                    rel_posix = resolved.relative_to(home_resolved).as_posix()
                    targets.append((f"global:~/{redact_text(rel_posix)}", resolved))
            elif cursor_rules.is_dir():
                cursor_resolved = cursor_rules.resolve()
                if cursor_resolved.is_relative_to(home_resolved):
                    matched_files = sorted(
                        {
                            *cursor_resolved.rglob("*.mdc"),
                            *cursor_resolved.rglob("*.md"),
                        }
                    )
                    for rule_file in matched_files:
                        if not rule_file.is_file():
                            continue
                        resolved = rule_file.resolve()
                        if not resolved.is_relative_to(home_resolved):
                            continue
                        if resolved in seen_resolved:
                            continue
                        seen_resolved.add(resolved)
                        rel_posix = resolved.relative_to(home_resolved).as_posix()
                        targets.append((f"global:~/{redact_text(rel_posix)}", resolved))

    targets.sort(key=lambda item: item[0].lower())
    return [_load_rule_file(display, resolved, is_global=True) for display, resolved in targets]


def discover_rule_files(
    root: Path,
    explicit_files: Sequence[Path] | None = None,
) -> tuple[Path, list[LoadedRuleFile]]:
    """Discover and load coding-agent rule files strictly scoped to `root`.

    Never walks outside `root` or into user home directories; symlinks resolving
    outside `root` are ignored during auto-discovery.
    """
    if not root.exists():
        raise OperationalError(f"Repository root directory not found: {redact_path(str(root))}")
    if not root.is_dir():
        raise OperationalError(f"Repository root is not a directory: {redact_path(str(root))}")

    root_resolved = root.resolve()
    targets: list[tuple[str, Path]] = []
    seen_resolved: set[Path] = set()

    if explicit_files:
        for raw_fp in explicit_files:
            if raw_fp.is_absolute():
                candidate = raw_fp
            elif (root / raw_fp).exists():
                candidate = root / raw_fp
            else:
                candidate = raw_fp

            if not candidate.exists():
                raise OperationalError(f"Rule file not found: {redact_path(str(raw_fp))}")
            if not candidate.is_file():
                raise OperationalError(f"Target path is not a file: {redact_path(str(raw_fp))}")

            resolved = candidate.resolve()
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)

            if resolved.is_relative_to(root_resolved):
                display = resolved.relative_to(root_resolved).as_posix()
            else:
                display = redact_path(str(raw_fp).replace("\\", "/"))
            targets.append((display, resolved))
    else:
        for rel in STANDARD_RULE_PATHS:
            candidate = root_resolved / rel
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(root_resolved):
                continue
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            targets.append((resolved.relative_to(root_resolved).as_posix(), resolved))

        cursor_rules_dir = root_resolved / ".cursor" / "rules"
        if cursor_rules_dir.is_dir():
            cursor_resolved = cursor_rules_dir.resolve()
            if cursor_resolved.is_relative_to(root_resolved):
                for mdc in sorted(cursor_resolved.rglob("*.mdc")):
                    if not mdc.is_file():
                        continue
                    resolved = mdc.resolve()
                    if not resolved.is_relative_to(root_resolved):
                        continue
                    if resolved in seen_resolved:
                        continue
                    seen_resolved.add(resolved)
                    targets.append((resolved.relative_to(root_resolved).as_posix(), resolved))

        targets.sort(key=lambda item: item[0].lower())

        if not targets:
            raise OperationalError(
                f"No coding-agent rule files found under '{format_root_label(root)}'. "
                "Expected AGENTS.md, CLAUDE.md, CODEX.md, GEMINI.md, .cursorrules, "
                ".cursor/rules/*.mdc, .github/copilot-instructions.md, or .windsurfrules."
            )

    loaded = [_load_rule_file(display, resolved) for display, resolved in targets]
    return root_resolved, loaded
