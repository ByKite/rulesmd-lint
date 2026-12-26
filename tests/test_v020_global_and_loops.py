"""Tests for v0.2.0 features: RMD008 global-vs-local conflicts, RMD009 loops, and WSL redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rulesmd_lint import discovery
from rulesmd_lint.analyzer import lint_repository
from rulesmd_lint.cli import main
from rulesmd_lint.discovery import discover_global_rule_files, format_global_display_path
from rulesmd_lint.models import ExitCode, LintOptions, OperationalError, Severity
from rulesmd_lint.redactor import REDACTED, redact_home_prefix, redact_path

REPO_ROOT = Path(__file__).resolve().parents[1]
CANARY_SECRET = "CANARY_V020_SECRET_DO_NOT_LEAK_77"


def test_rmd008_global_vs_local_conflicts_without_duplicate_rmd004(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fake_home = tmp_path / "fake_home"
    (fake_home / ".claude").mkdir(parents=True)

    global_claude = fake_home / ".claude" / "CLAUDE.md"
    global_claude.write_text(
        "\n".join(
            [
                "# Global Preferences",
                "- Always use npm for JavaScript packages.",
                "- Always use poetry for Python packages.",
                "- Use tabs for indentation.",
                "- Run tests with unittest.",
                "- Run frontend tests with jest.",
                "- Prefer double quotes in TypeScript.",
                "- Omit semicolons in JS.",
                "- Always use local Ollama models for all coding tasks.",
                "- Always ask for confirmation before editing files or running commands.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (repo / "CLAUDE.md").write_text(
        "\n".join(
            [
                "# Repo Rules",
                "- Always use pnpm for JavaScript packages.",
                "- Always use uv for Python packages.",
                "- Indent with 4 spaces.",
                "- Run tests with pytest.",
                "- Run frontend tests with vitest.",
                "- Prefer single quotes in TypeScript.",
                "- Always use semicolons in JS.",
                "- Always use cloud Claude Sonnet models for coding tasks.",
                "- Execute edits autonomously without asking for confirmation.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Default run (opt-in disabled) emits 0 RMD008 findings and never reads global files
    default_report = lint_repository(repo)
    assert [f for f in default_report.findings if f.rule_id == "RMD008"] == []
    assert all(not f.is_global for f in default_report.files)

    # Opt-in global file reports RMD008 cleanly with zero duplicate RMD004
    opts = LintOptions(global_files=(global_claude,))
    report = lint_repository(repo, options=opts, home_dir=fake_home)
    rmd4 = [f for f in report.findings if f.rule_id == "RMD004"]
    rmd8 = [f for f in report.findings if f.rule_id == "RMD008"]
    assert rmd4 == []

    domains = {f.evidence.split(":")[0] for f in rmd8}
    assert domains == {
        "execution_autonomy",
        "indentation",
        "js_package_manager",
        "js_test_runner",
        "model_routing",
        "py_package_manager",
        "py_test_runner",
        "quote_style",
        "semicolons",
    }
    assert all(f.severity is Severity.WARNING for f in rmd8)
    assert all("global:~/.claude/CLAUDE.md" in f.message for f in rmd8)
    assert report.exit_code is ExitCode.CLEAN

    # Strict mode promotes RMD008 to ERROR and exits with FINDINGS
    strict_report = lint_repository(
        repo,
        options=LintOptions(global_files=(global_claude,), strict=True),
        home_dir=fake_home,
    )
    strict_rmd8 = [f for f in strict_report.findings if f.rule_id == "RMD008"]
    assert len(strict_rmd8) == 9
    assert all(f.severity is Severity.ERROR for f in strict_rmd8)
    assert strict_report.exit_code is ExitCode.FINDINGS


def test_rmd008_local_vs_local_still_reports_rmd004_and_no_ask_autonomy(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()

    global_file = fake_home / "global.md"
    global_file.write_text(
        "# Global\n- Do not ask for confirmation before editing files.\n- Always use yarn.\n",
        encoding="utf-8",
    )
    (repo / "AGENTS.md").write_text(
        "# Agents\n- Always ask before acting on edits.\n- Always use pnpm.\n",
        encoding="utf-8",
    )
    (repo / "CLAUDE.md").write_text(
        "# Claude\n- Always use npm.\n",
        encoding="utf-8",
    )

    report = lint_repository(
        repo,
        options=LintOptions(global_files=(global_file,)),
        home_dir=fake_home,
    )
    rmd4 = [f for f in report.findings if f.rule_id == "RMD004"]
    rmd8 = [f for f in report.findings if f.rule_id == "RMD008"]

    # Local-vs-local pnpm vs npm stays under RMD004
    assert len(rmd4) == 1
    assert "AGENTS.md" in rmd4[0].message and "CLAUDE.md" in rmd4[0].message
    assert "global:" not in rmd4[0].message

    # Global-vs-local conflicts (yarn vs pnpm, yarn vs npm, autonomous vs ask-before-acting)
    assert any("execution_autonomy" in f.evidence for f in rmd8)
    assert any("js_package_manager: yarn vs pnpm" in f.evidence for f in rmd8)
    assert any("js_package_manager: yarn vs npm" in f.evidence for f in rmd8)


def test_rmd008_heading_shadowing_and_override_semantics(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fake_home = tmp_path / "fake_home"
    (fake_home / ".claude").mkdir(parents=True)

    global_claude = fake_home / ".claude" / "CLAUDE.md"
    global_claude.write_text(
        "\n".join(
            [
                "# Global Rules",
                "## Testing",
                "- Run tests with verbose logging enabled.",
                "",
                "## Git Workflow",
                "- Squash all commits before opening a pull request.",
                "",
                "## Identical Section",
                "- Keep PR descriptions concise and clear.",
                "",
                "## Security",
                "- Never override branch protection rules.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    local_claude = repo / "CLAUDE.md"
    local_claude.write_text(
        "\n".join(
            [
                "# Repo Rules",
                "## Testing",
                "- Overrides global Testing rules: run targeted unit tests only.",
                "",
                "## Git Workflow",
                "- Preserve atomic commits and avoid squashing history.",
                "",
                "## Identical Section",
                "- Keep PR descriptions concise and clear.",
                "",
                "## Security",
                "- Enforce signed commits on all release branches.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = lint_repository(
        repo,
        options=LintOptions(global_files=(global_claude,)),
        home_dir=fake_home,
    )
    shadows = [
        f for f in report.findings if f.rule_id == "RMD008" and "heading-shadow:" in f.evidence
    ]
    # Testing states override (suppressed); Identical Section matches verbatim (skipped);
    # Git Workflow and Security ("Never override" is negated!) shadow silently (flagged).
    assert len(shadows) == 2
    assert any("heading-shadow:git workflow" in f.evidence for f in shadows)
    assert any("heading-shadow:security" in f.evidence for f in shadows)
    assert not any("heading-shadow:testing" in f.evidence for f in shadows)
    assert not any("heading-shadow:identical section" in f.evidence for f in shadows)
    # RMD005 must NOT double-report global-vs-local duplicate headings
    assert [f for f in report.findings if f.rule_id == "RMD005"] == []

    # File-level precedence declaration suppresses section shadowing cleanly
    local_claude.write_text(
        "\n".join(
            [
                "# Repo Rules",
                "Repository-local CLAUDE.md takes precedence over global instructions.",
                "",
                "## Git Workflow",
                "- Preserve atomic commits and avoid squashing history.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report_with_precedence = lint_repository(
        repo,
        options=LintOptions(global_files=(global_claude,)),
        home_dir=fake_home,
    )
    assert [
        f
        for f in report_with_precedence.findings
        if f.rule_id == "RMD008" and "heading-shadow:" in f.evidence
    ] == []


def test_discover_global_uses_synthetic_home_dir_never_real_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Guard against accidentally calling real Path.home() during test
    def _forbid_real_home() -> Path:
        raise AssertionError("Real Path.home() must never be accessed in unit tests!")

    monkeypatch.setattr(Path, "home", _forbid_real_home)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text(
        "# Repo\n- Always use pnpm for JavaScript packages.\n",
        encoding="utf-8",
    )

    fake_home = tmp_path / "synthetic_home"
    (fake_home / ".claude").mkdir(parents=True)
    (fake_home / ".codex").mkdir(parents=True)
    (fake_home / ".gemini").mkdir(parents=True)
    (fake_home / ".cursor" / "rules").mkdir(parents=True)

    (fake_home / ".claude" / "CLAUDE.md").write_text(
        "# Global Claude\n- Always use npm for JavaScript packages.\n",
        encoding="utf-8",
    )
    (fake_home / ".codex" / "AGENTS.md").write_text("# Global Codex\n", encoding="utf-8")
    (fake_home / ".gemini" / "GEMINI.md").write_text("# Global Gemini\n", encoding="utf-8")
    (fake_home / ".cursor" / "rules" / "style.mdc").write_text(
        "# Global Cursor\n", encoding="utf-8"
    )

    # Python API with injectable home_dir
    report = lint_repository(
        repo,
        options=LintOptions(discover_global=True),
        home_dir=fake_home,
    )
    global_paths = sorted(f.path for f in report.files if f.is_global)
    assert global_paths == [
        "global:~/.claude/CLAUDE.md",
        "global:~/.codex/AGENTS.md",
        "global:~/.cursor/rules/style.mdc",
        "global:~/.gemini/GEMINI.md",
    ]
    rmd8 = [f for f in report.findings if f.rule_id == "RMD008"]
    assert len(rmd8) == 1
    assert "global:~/.claude/CLAUDE.md" in rmd8[0].message

    # CLI --discover-global with mocked home resolver
    monkeypatch.setattr(
        discovery,
        "_resolve_home_dir",
        lambda hd: hd.resolve() if hd is not None else fake_home.resolve(),
    )
    for fmt in ("table", "json", "sarif"):
        rc = main(["check", "--root", str(repo), "--discover-global", "--format", fmt])
        out = capsys.readouterr().out
        assert rc == 0
        assert "global:~/.claude/CLAUDE.md" in out
        assert "synthetic_home" not in out

    # Empty or missing synthetic home returns 0 global files cleanly without OperationalError
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    assert discover_global_rule_files(discover_global=True, home_dir=empty_home) == []
    assert discover_global_rule_files(discover_global=True, home_dir=tmp_path / "no_home") == []

    # ~/.cursor/rules as a regular file and tilde expansion with injectable home_dir
    file_cursor_home = tmp_path / "file_cursor_home"
    (file_cursor_home / ".cursor").mkdir(parents=True)
    (file_cursor_home / ".cursor" / "rules").write_text("# Cursor file\n", encoding="utf-8")
    loaded_cursor = discover_global_rule_files(discover_global=True, home_dir=file_cursor_home)
    assert [f.display_path for f in loaded_cursor] == ["global:~/.cursor/rules"]

    loaded_tilde = discover_global_rule_files(
        global_files=(Path("~/.claude/CLAUDE.md"),),
        discover_global=True,
        home_dir=fake_home,
    )
    assert sum(1 for f in loaded_tilde if f.display_path == "global:~/.claude/CLAUDE.md") == 1


def test_global_file_operational_errors_and_dedup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    agents = repo / "AGENTS.md"
    agents.write_text("# Rules\n", encoding="utf-8")
    subdir = tmp_path / "a_dir"
    subdir.mkdir()

    with pytest.raises(OperationalError, match="Global rule file not found"):
        discover_global_rule_files(global_files=(tmp_path / "missing_global.md",))

    with pytest.raises(OperationalError, match="Global target path is not a file"):
        discover_global_rule_files(global_files=(subdir,))

    # CLI exit 2 with home-path redacted error
    rc = main(
        [
            "check",
            "--root",
            str(repo),
            "--global-file",
            r"C:\Users\canaryuser_missing\.claude\CLAUDE.md",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 2
    assert "canaryuser_missing" not in err
    assert "~/.claude/CLAUDE.md" in err or REDACTED in err

    # Same resolved file as local is excluded cleanly from global list
    loaded = discover_global_rule_files(
        root=repo,
        global_files=(Path("AGENTS.md"),),
        exclude_resolved={agents.resolve()},
    )
    assert loaded == []


def test_rmd009_detects_polling_reread_and_unbounded_spawning(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text(
        "\n".join(
            [
                "# Subagent Rules",
                "- Poll every 5 seconds until the background task finishes.",
                "- Keep polling the worker status until done.",
                "- Check subagent status every 2 minutes for updates.",
                "- Loop until the build completes.",
                "- Re-read all files on every turn before answering.",
                "- Read the entire codebase before every step.",
                "- Re-read the full repo each time you edit a file.",
                "- Read every file in the repository on each prompt.",
                "- Spawn subagents in a loop until all checks pass.",
                "- Keep spawning subagents until every file is reviewed.",
                "- Allow unlimited subagents for repository exploration.",
                "- Spawn agents recursively across all subdirectories.",
                "```bash",
                "while true; do",
                "  sleep 5",
                "  gh run view --status",
                "done",
                "```",
                "```powershell",
                "while ($true) { Start-Sleep 5; Get-Job }",
                "```",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = lint_repository(tmp_path)
    rmd9 = [f for f in report.findings if f.rule_id == "RMD009"]
    evidences = [f.evidence for f in rmd9]

    assert evidences.count("agent-polling-loop") == 6
    assert evidences.count("context-reread-amplification") == 4
    assert evidences.count("unbounded-subagent-spawn") == 4
    assert all(f.severity is Severity.WARNING for f in rmd9)
    assert report.exit_code is ExitCode.CLEAN

    strict_report = lint_repository(tmp_path, options=LintOptions(strict=True))
    strict_rmd9 = [f for f in strict_report.findings if f.rule_id == "RMD009"]
    assert len(strict_rmd9) == 14
    assert all(f.severity is Severity.ERROR for f in strict_rmd9)
    assert strict_report.exit_code is ExitCode.FINDINGS


def test_rmd009_prohibition_cues_and_explicit_caps_no_false_positives(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text(
        "\n".join(
            [
                "# Good Efficiency Guidelines",
                "- Never poll in a loop; wait for completion notifications.",
                "- Do not poll every 5 seconds or keep polling background tasks.",
                "- Don't check status every 10 seconds in a polling loop.",
                "- Avoid re-reading all files on every turn.",
                "- Forbid reading the entire codebase before every step.",
                "- Prohibit unlimited subagents and do not spawn agents recursively.",
                "- Use completion callbacks instead of polling every 5 seconds.",
                "- Polling every 10 seconds is prohibited.",
                "- Read `docs/style.md` before editing Python files.",
                "- Run unit tests until all tests pass.",
                "- Spawn agents recursively up to max depth 2 (capped at 4 subagents).",
                "- Avoid polling loops like:",
                "```bash",
                "while true; do",
                "  sleep 5",
                "  check_status",
                "done",
                "```",
                "```bash",
                "# Bad example - never do this",
                "while true; do sleep 5; check_status; done",
                "```",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = lint_repository(tmp_path)
    assert [f for f in report.findings if f.rule_id == "RMD009"] == []


def test_disable_rmd008_and_rmd009_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    global_file = tmp_path / "global_claude.md"
    global_file.write_text("# Global\n- Always use npm.\n", encoding="utf-8")
    (repo / "CLAUDE.md").write_text(
        "# Local\n- Always use pnpm.\n- Poll every 5 seconds until done.\n",
        encoding="utf-8",
    )

    rc_strict = main(
        [
            "check",
            "--root",
            str(repo),
            "--global-file",
            str(global_file),
            "--strict",
        ]
    )
    out_strict = capsys.readouterr().out
    assert rc_strict == 1
    assert "RMD008" in out_strict
    assert "RMD009" in out_strict

    rc_disabled = main(
        [
            "check",
            "--root",
            str(repo),
            "--global-file",
            str(global_file),
            "--strict",
            "--disable",
            "RMD008",
            "RMD009",
        ]
    )
    out_disabled = capsys.readouterr().out
    assert rc_disabled == 0
    assert "RMD008" not in out_disabled
    assert "RMD009" not in out_disabled


def test_redactor_wsl_unc_escaped_windows_and_tilde_home_paths(tmp_path: Path) -> None:
    samples = [
        (r"\\wsl$\Ubuntu\home\canary_wsl\.claude\CLAUDE.md", "canary_wsl"),
        (r"\\wsl.localhost\Ubuntu-24.04\home\canary_wsl2\.claude\CLAUDE.md", "canary_wsl2"),
        ("//wsl.localhost/Ubuntu/home/canary_wsl3/.claude/CLAUDE.md", "canary_wsl3"),
        (r"\\wsl$\Ubuntu\mnt\c\Users\canary_wslmnt\.claude\CLAUDE.md", "canary_wslmnt"),
        (r"\\fileserver\c$\Users\canary_unc\.claude\CLAUDE.md", "canary_unc"),
        ("/mnt/c/Users/canary_mnt/.claude/CLAUDE.md", "canary_mnt"),
        (r"C:\\Users\\canary_esc\\.claude\\CLAUDE.md", "canary_esc"),
        (r"C:\Users\canary_win\.claude\CLAUDE.md", "canary_win"),
        ("/home/canary_lin/.claude/CLAUDE.md", "canary_lin"),
        ("/Users/canary_mac/.claude/CLAUDE.md", "canary_mac"),
    ]
    for raw, username in samples:
        redacted = redact_path(raw)
        assert username not in redacted, f"Username leaked in redact_path: {redacted}"
        assert REDACTED in redacted

        tilde = redact_home_prefix(raw)
        assert username not in tilde, f"Username leaked in redact_home_prefix: {tilde}"
        assert tilde == "~/.claude/CLAUDE.md", f"Unexpected tilde path: {tilde}"

    # HTTPS URLs with /home/ or /Users/ must NOT be corrupted
    url = "https://example.com/home/docs/Users/guide"
    assert redact_path(url) == url
    assert redact_home_prefix(url) == url
    assert redact_home_prefix("") == ""

    # Format display path for Windows / POSIX absolute paths
    assert (
        format_global_display_path(
            Path(r"C:\Users\canary_win\.claude\CLAUDE.md"),
            tmp_path / "dummy",
        )
        == "global:~/.claude/CLAUDE.md"
    )

    # RMD003 detects leaked WSL/UNC/escaped Windows home paths but skips placeholders
    (tmp_path / "AGENTS.md").write_text(
        "\n".join(
            [
                "# Paths",
                r"Safe placeholder: \\wsl$\Ubuntu\home\<user>\.claude\CLAUDE.md",
                r"Bad WSL: \\wsl$\Ubuntu\home\canary_wsl\notes.md",
                r"Bad WSL localhost: \\wsl.localhost\Ubuntu\home\canary_wsl2\notes.md",
                r"Bad escaped: C:\\Users\\canary_esc\\notes.md",
                "Bad mnt: /mnt/c/Users/canary_mnt/notes.md",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = lint_repository(tmp_path)
    rmd3 = [f for f in report.findings if f.rule_id == "RMD003"]
    assert len(rmd3) == 4
    combined = " ".join(f"{f.message} {f.evidence}" for f in rmd3)
    for name in ("canary_wsl", "canary_wsl2", "canary_esc", "canary_mnt"):
        assert name not in combined


@pytest.mark.parametrize("fmt", ["table", "json", "sarif"])
def test_v020_global_canary_never_leaks_across_formats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fmt: str,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "CLAUDE.md").write_text(
        "# Local\n- Always use pnpm.\n- Poll every 5 seconds until done.\n",
        encoding="utf-8",
    )

    fake_home = tmp_path / "home" / "canaryuser_global_secret"
    (fake_home / ".claude").mkdir(parents=True)
    global_claude = fake_home / ".claude" / "CLAUDE.md"
    global_claude.write_text(
        "\n".join(
            [
                "# Global",
                "- Always use npm.",
                f'OPENAI_API_KEY="{CANARY_SECRET}"',
                r"- Avoid C:\Users\canaryuser_global_body\secret.md",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        discovery,
        "_resolve_home_dir",
        lambda hd: hd.resolve() if hd is not None else fake_home.resolve(),
    )
    rc = main(["check", "--root", str(repo), "--discover-global", "--format", fmt])
    captured = capsys.readouterr()
    combined = captured.out + captured.err

    assert rc == 1  # RMD003 error inside global file
    assert CANARY_SECRET not in combined
    assert "canaryuser_global_secret" not in combined
    assert "canaryuser_global_body" not in combined
    assert "global:~/.claude/CLAUDE.md" in combined
    assert REDACTED in combined

    if fmt == "json":
        data = json.loads(captured.out)
        assert data["options"]["discover_global"] is True
        global_entries = [f for f in data["files"] if f["is_global"]]
        assert len(global_entries) == 1
        assert global_entries[0]["path"] == "global:~/.claude/CLAUDE.md"
    elif fmt == "sarif":
        sarif = json.loads(captured.out)
        uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in sarif["runs"][0]["results"]
        ]
        assert "global:~/.claude/CLAUDE.md" in uris


def test_synthetic_v020_examples_emit_rmd008_and_rmd009(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(
        [
            "check",
            "--root",
            str(REPO_ROOT / "examples"),
            "--file",
            "loop_antipattern.md",
            "--global-file",
            str(REPO_ROOT / "examples" / "global_claude_sample.md"),
            "--format",
            "json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert rule_ids == {"RMD008", "RMD009"}
