# Changelog

All notable changes to **rulesmd-lint** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-27

### Added
- **`RMD008` (`conflict`, `WARNING` default, `ERROR` under `--strict`):** Detects global-vs-local rule conflicts and silent section heading shadowing across opt-in global instruction files (e.g. `~/.claude/CLAUDE.md`) and repository-local rule files. Covers existing tooling/style domains plus two new agent-governance domains: **model routing** (`local` vs `cloud`) and **execution autonomy** (`autonomous` vs `ask-before-acting`), and flags duplicated headings with differing bodies unless override/precedence semantics are declared. Avoids double-reporting global-vs-local pairs under `RMD004` or `RMD005`.
- **`RMD009` (`efficiency`, `WARNING` default, `ERROR` under `--strict`):** Detects token-burning instruction patterns: subagent/agent polling loops (prose and shell/PowerShell `while ... sleep` blocks), full-context re-read amplification (`re-read all files on every turn`), and unbounded/recursive subagent spawning without explicit caps, while respecting prohibition cues (`never`, `do not`, `avoid`, `instead of`, etc.) and explicit depth/count caps.
- Opt-in CLI flags on `check`: `--global-file PATH` (repeatable) and `--discover-global` (default `False`, strictly opt-in read-only discovery of `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, `~/.cursorrules`, and `~/.cursor/rules`). Global paths are always home-path redacted (`global:~/...`) across `table`, `json`, and `sarif` outputs.
- Enhanced `redactor.py` and `RMD003` to scrub WSL/UNC (`\\wsl$\...`, `\\wsl.localhost\...`, `/mnt/<drive>/Users/...`), SMB UNC user paths, and escaped Windows paths (`C:\\Users\\...`).
- Synthetic examples (`examples/global_claude_sample.md`, `examples/loop_antipattern.md`) and comprehensive tests in `tests/test_v020_global_and_loops.py`.

### Fixed
- Home-path redaction also covers user names with spaces (`C:\Users\First Last\...`).
- Rule-file headings and text are printed with terminal control and Unicode bidi characters replaced by `?` in `table`, `json`, and `sarif` output.
- A downstream reader that closes the pipe early (`| head`, `Select-Object -First 1`) ends the run quietly with exit code `2` instead of a traceback with exit code `1`.

## [0.1.1] - 2026-12-20

### Fixed
- `RMD001` resolves backslash link targets (`docs\guide.md`) identically on Windows and Linux and warns that they are not portable; previously the same repo passed on `windows-latest` and failed on `ubuntu-latest`.
- `RMD001` reports absolute machine paths (`C:\...`, `\\server\share`) as errors on every OS.
- `RMD006` reports UTF-16 (PowerShell 5.1 `>` / `Out-File`) and NUL-byte rule files as errors; previously they were decoded as garbage and passed.

## [0.1.0] - 2026-12-20

### Added
- Initial zero-dependency (`stdlib`-only) CLI for linting coding-agent rule files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`).
- Seven deterministic diagnostic rules (`RMD001`–`RMD007`): broken local file references, token/line budget checks, hardcoded secret & local user path detection with `[REDACTED]` scrubbing, cross-file/intra-file structural directive conflicts, duplicate headings & near-duplicate instruction blocks, empty/BOM/unclosed fenced code blocks, and unsafe command/prompt directive patterns.
- CLI subcommands `check`, `rules`, and `version` (`--version`) with `table`, `json` (`schema_version: "1.0"`), and GitHub Code Scanning `sarif` (2.1.0) formatters.
- Strict `--root` scoping (no traversal outside target directory), UTF-8 BOM-safe parsing, Windows UTF-8 stdout/stderr guards, and automated secret redaction canary tests.
