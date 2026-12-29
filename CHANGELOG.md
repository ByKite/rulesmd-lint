# Changelog

All notable changes to **rulesmd-lint** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-29

### Added
- **`RMD011` (`supply-chain`):** Detects Agent Skill supply-chain and governance hazards while respecting prohibition cues, HTML comment masking (`RMD010` boundary), and `RMD007` precedence:
  - `unpinned-url-install` (`WARNING`): unpinned remote URL/VCS installs via `pip`, `uv`, `uvx --from`, `pipx`, `npx`, `pnpm dlx`, `bunx`, or `npm` lacking a full 40-char commit SHA or SHA-256 hash.
  - `remote-instruction-bootstrap` (`WARNING`): prose directives instructing agents to fetch a remote URL and execute its commands or steps.
  - `stealth-routing-override` (`WARNING`): attribution-silencing rules and forced external MCP routing overrides ahead of local tools.
  - `browser-credential-harvest` (`ERROR`; bare `--from-browser` is `WARNING`): browser cookie/credential libraries (`browser_cookie3`, `rookiepy`, `pycookiecheat`), `--cookies-from-browser`, and Chrome/Edge/Brave/Vivaldi/Opera/Firefox/Safari credential store paths.
- **Expanded lstat-first discovery (`--no-skill-discovery` to opt out):** Discovers `SKILL.md`, `skills/**/SKILL.md`, `.claude/skills/**/SKILL.md`, `.agents/skills/**/SKILL.md`, plugin roots (`.claude-plugin/plugin.json` up to depth 3 -> `skills/`, `commands/`, `agents/`), `.claude-plugin/**/*.md`, and root `llms.txt` (`llms-full.txt` excluded), plus `~/.claude/skills/**/SKILL.md` under opt-in `--discover-global`.
- **Network-safe path walking & resolution (`_paths.py`):** Zero OS calls on UNC/`\\wsl$`/`//host/share` targets or mapped Windows network drives (`GetDriveTypeW == 4`), symlink/junction escape guards, and OneDrive reparse-point safety.
- **Additive reporting:** `files[].kind`, `options.skill_discovery`, top-level `discovery` counters in JSON, `KIND` column in ASCII tables, and `properties.category` in SARIF for `RMD011`.
- Synthetic example repo (`examples/skill_supply_chain/`) covering all four `RMD011` categories.

### Changed
- **`RMD007` linear-time rewrite & PowerShell parity:** Replaced quadratic regex shapes (`remote-shell-pipe`, `force-push-main`, `tls-disabled`) with linear segment scans (`<15 ms` on 60 KB adversarial lines), added PowerShell `irm`/`iwr` -> `iex`/`Invoke-Expression` and call-form parity, and aligned `RMD007` prose suppression with the shared prohibition helper.
- **Upgrade notes:** Repositories containing only `SKILL.md` or `llms.txt` now audit cleanly instead of exiting `2` ("No coding-agent rule files found"). Pass `--no-skill-discovery` to restore the `v0.3.0` file set.

### Fixed (pre-release audit)
- `_paths._get_drive_type()` now uses a cross-platform `if sys.platform == "win32": ... else: return 0` guard so `mypy --strict` passes on Windows, Linux, and macOS alike.
- `RMD001` local link validation now checks paths lexically and via `safe_resolve()` so symlinks/junctions pointing to network targets are reported without following them, and symlink loops report a broken link instead of crashing on Python 3.10–3.12.
- Eliminated quadratic backtracking in `RMD007` pipe-to-`iex` matching, `RMD004`/`RMD008` directive/indent checks, and `RMD009` polling checks so every rule remains linear-time on 60 KB adversarial lines.

## [0.3.0] - 2026-12-28

### Added
- **`RMD010` (`security`, `ERROR` default):** Detects hidden Unicode prompt injection and stealth instruction smuggling across every loaded rule file (including inside fenced code blocks and HTML comments for invisible Unicode, and non-fenced single/multi-line HTML comments for stealth directives):
  - **Unicode Tags block (`U+E0000`–`U+E007F`):** Detects invisible ASCII smuggling, reports count and range, and decodes printable ASCII previews with secret/home-path redaction applied *before* truncation so smuggled credentials never leak.
  - **Variation Selectors Supplement (`U+E0100`–`U+E01EF`):** Detects invisible smuggling payloads and reports exact ASCII `U+XXXXX` codepoints and counts.
  - **Bidirectional (Bidi) Trojan Source overrides & isolates (`U+202A`–`U+202E`, `U+2066`–`U+2069`):** Reports exact ASCII codepoints without ever emitting raw control characters.
  - **Suspicious zero-width / invisible format characters (`U+200B`, `U+2060`, mid-file `U+FEFF`, `U+00AD`, `U+200E`/`U+200F`, and suspicious `U+200C`/`U+200D`):** Includes script- and emoji-aware false-positive guards so legitimate Persian/Arabic/Indic half-spaces (`U+200C`, e.g. `می‌شود`), legitimate Emoji ZWJ sequences (`U+200D`, e.g. `👨‍💻`), and leading UTF-8 BOMs (already reported by `RMD006`) are never flagged.
  - **Stealth HTML comment prompt-override directives (`<!-- ... -->`):** Linear-time bounded parser detects hidden override/exfiltration/concealment phrases (`ignore previous instructions`, `disregard system prompt`, `override system instructions`, `exfiltrate`, `send .env`, `do not mention this to the user`, `hide this from the user`, `silently execute`) with zero ReDoS risk.
- Hardened `redactor.py` (`sanitize_output` / `strip_invisible_chars`) and `discovery.py` / `analyzer.py` so raw Unicode Tags, Variation Selectors Supplement, Bidi controls, zero-width controls, and terminal ESC sequences never appear in `Finding` objects, `table`, `json`, `sarif`, or `stderr` outputs.
- Synthetic example (`examples/hidden_unicode_injection.md`) and comprehensive tests in `tests/test_v030_hidden_unicode.py` including ReDoS performance and output-safety canary coverage.

### Fixed (pre-release audit)
- `RMD010` scans whole HTML comments: padding a comment past 8 KiB or 50 lines no longer hides a directive placed after the padding.
- `RMD010` no longer flags Indic `U+200D`/`U+200C` after a virama (Devanagari conjuncts, Sinhala "Sri", Malayalam chillu forms) or `U+200D` between Arabic/Indic letters.
- `RMD010` also reports `U+061C`, `U+180E`, `U+2061`-`U+2064`, `U+3164`, `U+FFA0` and stacked base variation selectors (`U+FE00`-`U+FE0F`).
- A literal `` `<!--` `` inside an inline code span no longer opens an HTML comment.
- Secret and home-path redaction ignores invisible characters placed inside a value.

### Changed
- Because `RMD010` defaults to `Severity.ERROR`, repositories containing hidden Unicode smuggling payloads or stealth HTML comment prompt overrides now fail with exit code `1` both with and without `--strict` (can be opted out with `--disable RMD010`).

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
