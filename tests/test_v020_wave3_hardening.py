"""Wave 3 pre-release hardening: RMD009 ReDoS, prohibition phrasing, output safety, pipes."""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path

import pytest

from rulesmd_lint.analyzer import lint_repository
from rulesmd_lint.cli import main
from rulesmd_lint.models import ExitCode
from rulesmd_lint.redactor import redact_home_prefix, redact_text, sanitize_output


def _rmd009_lines(root: Path) -> set[int]:
    report = lint_repository(root)
    return {f.line for f in report.findings if f.rule_id == "RMD009"}


@pytest.mark.parametrize(
    "line",
    [
        "while sleep " * 5000,
        "while " + "sleep " * 10000,
        "while true " * 6000,
        ("poll the " + "x" * 30 + " ") * 1500,
    ],
)
def test_rmd009_patterns_stay_linear_on_long_crafted_lines(tmp_path: Path, line: str) -> None:
    (tmp_path / "CLAUDE.md").write_text(f"# Rules\n\n{line}\n", encoding="utf-8")
    started = time.perf_counter()
    lint_repository(tmp_path)
    # The former `while[^\n]*sleep[^\n]*...` alternative needed > 60 s on these lines.
    assert time.perf_counter() - started < 5.0


def test_inline_while_sleep_loops_are_still_detected(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text(
        "\n".join(
            [
                "# Rules",
                "",
                "- Run `while true; do sleep 5; gh run view; done` to watch the subagent.",
                "- Use while ! test -f done.flag; do sleep 10; done until the worker finishes.",
                "- A while loop is fine for parsing input.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert _rmd009_lines(tmp_path) == {3, 4}


def test_common_prohibition_phrasings_are_not_flagged(tmp_path: Path) -> None:
    negatives = [
        "- No agent should poll in a loop.",
        "- Polling every 5 seconds should be avoided.",
        "- Polling in a loop isn't allowed.",
        "- Polling in a loop is not permitted.",
        "- Bad: poll every 5 seconds.",
        "- \u274c poll every 5 seconds",
        "- Spawn subagents recursively (max depth 2).",
        "| poll every 5s | not allowed |",
        "- Instead of polling the job status every 10s, wait for the completion event.",
    ]
    (tmp_path / "CLAUDE.md").write_text(
        "# Rules\n\n" + "\n".join(negatives) + "\n", encoding="utf-8"
    )
    assert _rmd009_lines(tmp_path) == set()


def test_instead_of_cue_does_not_reach_across_a_clause_break(tmp_path: Path) -> None:
    (tmp_path / "CLAUDE.md").write_text(
        "# Rules\n\n- Instead of waiting for webhooks, poll the API every 10 seconds.\n",
        encoding="utf-8",
    )
    assert _rmd009_lines(tmp_path) == {3}


def test_user_names_with_spaces_are_fully_redacted() -> None:
    for raw in (
        "C:\\Users\\Alice Smith\\notes.md",
        "C:\\\\Users\\\\Alice Smith\\\\notes.md",
        "C:/Users/Alice Smith/notes.md",
        "/home/Alice Smith/notes.md",
    ):
        assert "Smith" not in redact_text(raw)
        assert "Smith" not in redact_home_prefix(raw)
    # Free text after a user name keeps its words.
    assert redact_text("C:\\Users\\bob is missing").endswith(" is missing")


def test_terminal_and_bidi_controls_never_reach_any_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evil = "\u001b[2J\u202e"
    (tmp_path / "CLAUDE.md").write_text(
        f"# P\n\n## Testing{evil}\n\n- Always use unittest for tests.\n", encoding="utf-8"
    )
    (tmp_path / "AGENTS.md").write_text(
        f"# A\n\n## Testing{evil}\n\n- Always use nose for tests.\n", encoding="utf-8"
    )
    for fmt in ("table", "json", "sarif"):
        main(["check", "--root", str(tmp_path), "--format", fmt])
        captured = capsys.readouterr()
        for stream in (captured.out, captured.err):
            assert "\u001b" not in stream
            assert "\u202e" not in stream
        if fmt != "table":
            json.loads(captured.out)
    assert sanitize_output("a\tb\nc\u0007\u2066") == "a\tb\nc??"


class _ClosedPipe(io.StringIO):
    def write(self, s: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")

    def fileno(self) -> int:
        raise io.UnsupportedOperation("fileno")


def test_closed_downstream_pipe_exits_quietly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdout", _ClosedPipe())
    assert main(["rules"]) == int(ExitCode.OPERATIONAL_ERROR)


def test_discover_global_help_lists_every_home_file_it_may_read(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        main(["check", "--help"])
    help_text = " ".join(capsys.readouterr().out.split())
    for name in (
        "~/.claude/CLAUDE.md",
        "~/.codex/AGENTS.md",
        "~/.gemini/GEMINI.md",
        "~/.cursorrules",
        "~/.cursor/rules",
    ):
        assert name in help_text
