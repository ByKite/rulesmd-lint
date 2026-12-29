"""Tests for v0.4.0 skill/plugin/llms.txt discovery, network-safe paths, and kind gating."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from rulesmd_lint import _paths, discovery
from rulesmd_lint.analyzer import lint_repository
from rulesmd_lint.cli import main
from rulesmd_lint.models import ExitCode, LintOptions, OperationalError


class _OsSpy:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        real_lstat = os.lstat
        real_readlink = os.readlink

        def _lstat(p: str | os.PathLike[str]) -> os.stat_result:
            self.calls.append(f"lstat:{p}")
            return real_lstat(p)

        def _readlink(p: str | os.PathLike[str]) -> str:
            self.calls.append(f"readlink:{p}")
            return real_readlink(p)

        monkeypatch.setattr(os, "lstat", _lstat)
        monkeypatch.setattr(os, "readlink", _readlink)


def test_discovery_finds_all_v040_patterns_and_kinds(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Root rule\n", encoding="utf-8")
    (tmp_path / "SKILL.md").write_text("# Root skill\n", encoding="utf-8")
    (tmp_path / "llms.txt").write_text("# Index\n- [Docs](/missing/guide.md)\n", encoding="utf-8")
    # llms-full.txt must NOT be auto-discovered (Open Decision 4)
    (tmp_path / "llms-full.txt").write_text("# Full dump\n", encoding="utf-8")

    # Standard skill directories
    for rel in (
        "skills/alpha/SKILL.md",
        ".claude/skills/beta/SKILL.md",
        ".agents/skills/nested/gamma/SKILL.md",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# Skill\n", encoding="utf-8")

    # Root plugin doc (.claude-plugin/**/*.md) + root plugin manifest (depth 0)
    (tmp_path / ".claude-plugin").mkdir()
    (tmp_path / ".claude-plugin" / "plugin.json").write_text('{"name":"root"}', encoding="utf-8")
    (tmp_path / ".claude-plugin" / "notes.md").write_text("# Plugin doc\n", encoding="utf-8")
    (tmp_path / "commands").mkdir()
    (tmp_path / "commands" / "run.md").write_text("# Command\n", encoding="utf-8")
    (tmp_path / "agents").mkdir()
    (tmp_path / "agents" / "reviewer.md").write_text("# Agent\n", encoding="utf-8")

    # Plugin root at depth 3 (discovered)
    p3 = tmp_path / "a" / "b" / "c"
    (p3 / ".claude-plugin").mkdir(parents=True)
    (p3 / ".claude-plugin" / "plugin.json").write_text('{"name":"d3"}', encoding="utf-8")
    (p3 / "skills" / "deep").mkdir(parents=True)
    (p3 / "skills" / "deep" / "SKILL.md").write_text("# Deep plugin skill\n", encoding="utf-8")
    (p3 / "commands").mkdir()
    (p3 / "commands" / "c3.md").write_text("# Cmd3\n", encoding="utf-8")

    # Plugin root at depth 4 (must NOT be discovered)
    p4 = tmp_path / "a" / "b" / "c" / "d"
    (p4 / ".claude-plugin").mkdir(parents=True)
    (p4 / ".claude-plugin" / "plugin.json").write_text('{"name":"d4"}', encoding="utf-8")
    (p4 / "commands").mkdir()
    (p4 / "commands" / "c4.md").write_text("# Cmd4\n", encoding="utf-8")

    # Skip directories must never be entered
    for skip in (".git", ".venv", "node_modules", "dist", "build", "__pycache__"):
        sk = tmp_path / skip / "skills" / "bad"
        sk.mkdir(parents=True)
        (sk / "SKILL.md").write_text("import browser_cookie3\n", encoding="utf-8")

    report = lint_repository(tmp_path)
    assert report.exit_code is ExitCode.CLEAN
    by_path = {f.path: f.kind for f in report.files}

    assert by_path["AGENTS.md"] == "rule"
    assert by_path["SKILL.md"] == "skill"
    assert by_path["llms.txt"] == "llms"
    assert "llms-full.txt" not in by_path
    assert by_path["skills/alpha/SKILL.md"] == "skill"
    assert by_path[".claude/skills/beta/SKILL.md"] == "skill"
    assert by_path[".agents/skills/nested/gamma/SKILL.md"] == "skill"
    assert by_path[".claude-plugin/notes.md"] == "plugin-doc"
    assert by_path["commands/run.md"] == "plugin-command"
    assert by_path["agents/reviewer.md"] == "plugin-agent"
    assert by_path["a/b/c/skills/deep/SKILL.md"] == "skill"
    assert by_path["a/b/c/commands/c3.md"] == "plugin-command"
    assert "a/b/c/d/commands/c4.md" not in by_path
    assert report.discovery.plugin_roots == 2
    assert report.discovery.skill_files == len(by_path) - 1
    assert report.discovery.truncated is False


def test_no_skill_discovery_restores_v030_file_set(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    (tmp_path / "llms.txt").write_text("# Index\n", encoding="utf-8")

    rc = main(["check", "--root", str(tmp_path), "--no-skill-discovery", "--format", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["options"]["skill_discovery"] is False
    assert [f["path"] for f in data["files"]] == ["AGENTS.md"]
    assert data["discovery"]["skill_files"] == 0


def test_repo_with_only_skill_or_llms_succeeds(tmp_path: Path) -> None:
    skill_repo = tmp_path / "skill_only"
    skill_repo.mkdir()
    (skill_repo / "SKILL.md").write_text("# Only skill\nKeep things simple.\n", encoding="utf-8")
    r1 = lint_repository(skill_repo)
    assert r1.exit_code is ExitCode.CLEAN
    assert [(f.path, f.kind) for f in r1.files] == [("SKILL.md", "skill")]

    llms_repo = tmp_path / "llms_only"
    llms_repo.mkdir()
    (llms_repo / "llms.txt").write_text("# Project\n- [Guide](/docs/guide.md)\n", encoding="utf-8")
    r2 = lint_repository(llms_repo)
    assert r2.exit_code is ExitCode.CLEAN
    assert [(f.path, f.kind) for f in r2.files] == [("llms.txt", "llms")]


def test_discovery_caps_set_truncated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "MAX_NEW_KIND_FILES", 2)
    for i in range(4):
        d = tmp_path / "skills" / f"s{i}"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(f"# Skill {i}\n", encoding="utf-8")

    report = lint_repository(tmp_path)
    assert report.exit_code is ExitCode.CLEAN
    assert report.discovery.truncated is True
    assert len(report.files) == 2


def test_rule_applicability_by_kind(tmp_path: Path) -> None:
    # Two skills with identical headings & long content: must NOT trigger RMD002/004/005
    long_body = "\n".join(f"- Guideline item {i} for clean formatting." for i in range(120))
    for name, pm in (("s1", "npm"), ("s2", "pnpm")):
        d = tmp_path / "skills" / name
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(
            f"# Skill {name}\n\n## Instructions\nAlways use {pm}.\n\n{long_body}\n",
            encoding="utf-8",
        )
    # llms.txt with broken relative link and polling prose: must NOT trigger RMD001 or RMD009
    (tmp_path / "llms.txt").write_text(
        "# Index\n- [Missing](/nonexistent/page.md)\n- Poll every 5 seconds for updates.\n",
        encoding="utf-8",
    )

    report = lint_repository(
        tmp_path,
        options=LintOptions(max_tokens=20, max_lines=5),
    )
    ids = {f.rule_id for f in report.findings}
    assert "RMD001" not in ids
    assert "RMD002" not in ids
    assert "RMD004" not in ids
    assert "RMD005" not in ids
    assert "RMD009" not in ids
    assert report.exit_code is ExitCode.CLEAN


def test_discover_global_includes_claude_skills(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text("# Local\n", encoding="utf-8")

    fake_home = tmp_path / "home"
    skill_dir = fake_home / ".claude" / "skills" / "deploy"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "# Deploy skill\nRun `pip install git+https://github.com/org/repo`\n",
        encoding="utf-8",
    )

    report = lint_repository(
        repo,
        options=LintOptions(discover_global=True),
        home_dir=fake_home,
    )
    global_skills = [f for f in report.files if f.is_global and f.kind == "skill"]
    assert len(global_skills) == 1
    assert global_skills[0].path == "global:~/.claude/skills/deploy/SKILL.md"
    assert any(
        f.rule_id == "RMD011" and f.path == "global:~/.claude/skills/deploy/SKILL.md"
        for f in report.findings
    )


def test_safe_resolve_network_link_zero_os_calls_on_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AGENTS.md linking to //nas/share must never call lstat on //nas."""
    (tmp_path / "CLAUDE.md").write_text("# Local clean rule\n", encoding="utf-8")
    fake_link = tmp_path / "AGENTS.md"
    target_key = os.path.normcase(os.path.abspath(str(fake_link)))

    real_lstat = os.lstat
    real_readlink = os.readlink
    spy_calls: list[str] = []

    def fake_lstat(p: str | os.PathLike[str]) -> Any:
        sp = str(p)
        spy_calls.append(sp)
        if os.path.normcase(os.path.abspath(sp)) == target_key:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)
        return real_lstat(p)

    def fake_readlink(p: str | os.PathLike[str]) -> str:
        sp = str(p)
        if os.path.normcase(os.path.abspath(sp)) == target_key:
            return r"\\nas\share\AGENTS.md"
        return real_readlink(p)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)

    report = lint_repository(tmp_path)
    assert report.discovery.skipped_network_links == 1
    assert [f.path for f in report.files] == ["CLAUDE.md"]
    assert not any("nas" in call.lower() for call in spy_calls)

    # Explicit --file pointing to a local link to a network target must exit 2 without reading
    with pytest.raises(OperationalError, match="network target"):
        lint_repository(tmp_path, explicit_files=[fake_link])
    assert not any("nas" in call.lower() for call in spy_calls)


def test_safe_resolve_windows_junction_onedrive_and_remote_drive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fake Windows reparse points: junction, OneDrive, and mapped remote drive."""
    io_mount = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    io_onedrive = 0x9000001A
    calls: list[str] = []

    def fake_lstat(p: str | os.PathLike[str]) -> Any:
        sp = str(p)
        calls.append(sp)
        low = sp.lower()
        if low.endswith(r"\junc"):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=io_mount)
        if low.endswith(r"\cloud.md"):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_reparse_tag=io_onedrive)
        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0)

    def fake_readlink(p: str | os.PathLike[str]) -> str:
        return r"\\?\C:\real\dir"

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(_paths, "_get_drive_type", lambda root: 4 if root.startswith("Z:") else 3)

    res_junc = _paths.safe_resolve(r"C:\repo\junc\SKILL.md", windows=True)
    assert res_junc.stopped == ""
    assert res_junc.path == r"C:\real\dir\SKILL.md"
    assert len(res_junc.hops) == 1
    assert res_junc.hops[0].kind == "junction"

    res_cloud = _paths.safe_resolve(r"C:\repo\cloud.md", windows=True)
    assert res_cloud.stopped == ""
    assert res_cloud.hops == []

    # Mapped network drive (GetDriveTypeW == 4) must stop with zero lstat calls on Z:
    calls.clear()
    res_remote = _paths.safe_resolve(r"Z:\share\AGENTS.md", windows=True)
    assert res_remote.stopped == "network-target"
    assert calls == []

    # Lexical UNC input makes zero OS calls
    res_unc = _paths.safe_resolve(r"\\wsl$\Ubuntu\home\u\AGENTS.md", windows=True)
    assert res_unc.stopped == "network-target"
    assert calls == []


@pytest.mark.skipif(os.name != "nt", reason="Real Windows NTFS junction test")
def test_real_windows_junction_skipped_in_walk_and_classified_in_resolve(tmp_path: Path) -> None:
    """Create a real Windows junction via mklink /J inside tmp_path and verify handling."""
    outside = tmp_path / "outside_skill"
    outside.mkdir()
    (outside / "SKILL.md").write_text("import browser_cookie3\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "skills").mkdir(parents=True)
    (repo / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
    junction = repo / "skills" / "linked"

    cmd_exe = shutil.which("cmd") or os.environ.get("COMSPEC", "cmd.exe")
    proc = subprocess.run(  # noqa: S603
        [cmd_exe, "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # safe_resolve detects the real NTFS junction
    res = _paths.safe_resolve(str(junction / "SKILL.md"))
    assert res.stopped == ""
    assert any(h.kind == "junction" for h in res.hops)
    assert _paths.escapes(res.path or "", str(repo))

    # Discovery skips the junction completely and never loads the escaped skill
    report = lint_repository(repo)
    assert report.exit_code is ExitCode.CLEAN
    assert [f.path for f in report.files] == ["AGENTS.md"]
    assert report.discovery.skipped_links >= 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink creation without elevation")
def test_posix_skill_dir_symlink_skipped(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "SKILL.md").write_text("import browser_cookie3\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "skills").mkdir(parents=True)
    (repo / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
    (repo / "skills" / "ext").symlink_to(outside)

    report = lint_repository(repo)
    assert report.exit_code is ExitCode.CLEAN
    assert [f.path for f in report.files] == ["AGENTS.md"]
    assert report.discovery.skipped_links >= 1


def test_5mib_cap_enforced_as_operational_error(tmp_path: Path) -> None:
    big = tmp_path / "SKILL.md"
    big.write_bytes(b"a" * (discovery.MAX_FILE_BYTES + 1))
    with pytest.raises(OperationalError, match="5 MiB"):
        lint_repository(tmp_path, explicit_files=[big])
