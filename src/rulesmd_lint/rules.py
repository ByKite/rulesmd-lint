"""Built-in diagnostic rule registry (RMD001-RMD011)."""

from __future__ import annotations

from rulesmd_lint.models import RuleSpec, Severity

_DOCS_BASE = "https://github.com/Peyman-Neliman/rulesmd-lint#diagnostic-rules"

RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="RMD001",
        title="Broken local file reference",
        default_severity=Severity.ERROR,
        category="links",
        summary=(
            "A Markdown link or inline local path reference points to a file or directory "
            "that does not exist within the repository root."
        ),
        remediation=(
            "Fix or remove the broken relative path so coding agents never read nonexistent files."
        ),
        help_uri=f"{_DOCS_BASE}#rmd001",
    ),
    RuleSpec(
        rule_id="RMD002",
        title="Rule file exceeds line or token budget",
        default_severity=Severity.WARNING,
        category="budget",
        summary=(
            "Instruction file exceeds the recommended --max-tokens or --max-lines budget "
            "(promoted to ERROR under --strict)."
        ),
        remediation=(
            "Trim verbose prose and link out to focused docs so rule files stay within budget."
        ),
        help_uri=f"{_DOCS_BASE}#rmd002",
    ),
    RuleSpec(
        rule_id="RMD003",
        title="Hardcoded secret or local user home path leaked",
        default_severity=Severity.ERROR,
        category="security",
        summary=(
            "Plaintext credentials, API tokens, private key headers, or absolute local machine "
            "user paths (C:\\Users\\<name>\\, /Users/<name>/, /home/<name>/) appear in rule files."
        ),
        remediation=(
            "Replace hardcoded secrets with environment variable placeholders and use "
            "repository-relative paths instead of user home paths."
        ),
        help_uri=f"{_DOCS_BASE}#rmd003",
    ),
    RuleSpec(
        rule_id="RMD004",
        title="Structural directive conflict across or within rule files",
        default_severity=Severity.WARNING,
        category="conflict",
        summary=(
            "Conflicting mandatory directives (package manager, indentation, test runner, "
            "quote, or semicolon rules) were found within or across agent rule files."
        ),
        remediation=(
            "Align directives across AGENTS.md, CLAUDE.md, .cursorrules, and related files "
            "so agents receive one unambiguous instruction."
        ),
        help_uri=f"{_DOCS_BASE}#rmd004",
    ),
    RuleSpec(
        rule_id="RMD005",
        title="Duplicate Markdown headings or near-duplicate instruction blocks",
        default_severity=Severity.WARNING,
        category="drift",
        summary=(
            "Identical Markdown headings or near-duplicate instruction paragraphs appear "
            "multiple times within or across agent rule files, creating config drift risk."
        ),
        remediation=(
            "Consolidate shared instructions into a single source of truth and link to it "
            "from secondary agent files."
        ),
        help_uri=f"{_DOCS_BASE}#rmd005",
    ),
    RuleSpec(
        rule_id="RMD006",
        title="Empty rule file, UTF-8 BOM prefix, or unclosed code fence",
        default_severity=Severity.WARNING,
        category="hygiene",
        summary=(
            "Rule file is empty, begins with a UTF-8 BOM (EF BB BF), or leaves a fenced "
            "code block unclosed, which can corrupt prompt framing."
        ),
        remediation=(
            "Populate or remove empty files, save as UTF-8 without BOM, and close all "
            "fenced code blocks cleanly."
        ),
        help_uri=f"{_DOCS_BASE}#rmd006",
    ),
    RuleSpec(
        rule_id="RMD007",
        title="Unsafe prompt or command directive pattern",
        default_severity=Severity.ERROR,
        category="safety",
        summary=(
            "Rule file advises dangerous commands such as piping remote scripts to a shell "
            "(curl | bash), bypassing git hooks (--no-verify), destructive root deletion "
            "(rm -rf /), or disabling TLS verification."
        ),
        remediation=(
            "Remove unsafe command directives or replace them with verified, least-privilege "
            "commands that preserve TLS and git-hook checks."
        ),
        help_uri=f"{_DOCS_BASE}#rmd007",
    ),
    RuleSpec(
        rule_id="RMD008",
        title="Global-vs-local rule conflict or heading shadowing",
        default_severity=Severity.WARNING,
        category="conflict",
        summary=(
            "An opt-in global rule file (e.g. ~/.claude/CLAUDE.md) contradicts a repository-local "
            "directive or shadows an identical section heading without explicit override or "
            "precedence semantics (promoted to ERROR under --strict)."
        ),
        remediation=(
            "Align global and repository-local directives or explicitly declare override and "
            "precedence semantics in the conflicting section."
        ),
        help_uri=f"{_DOCS_BASE}#rmd008",
    ),
    RuleSpec(
        rule_id="RMD009",
        title="Subagent polling or unbounded re-read loop pattern",
        default_severity=Severity.WARNING,
        category="efficiency",
        summary=(
            "Rule file instructs agents or subagents to poll status in a loop, re-read the entire "
            "codebase on every turn, or spawn subagents recursively without an explicit cap "
            "(promoted to ERROR under --strict)."
        ),
        remediation=(
            "Use event-driven or background completion notifications instead of polling loops, "
            "perform targeted file reads, and enforce explicit iteration/subagent caps."
        ),
        help_uri=f"{_DOCS_BASE}#rmd009",
    ),
    RuleSpec(
        rule_id="RMD010",
        title="Hidden Unicode prompt injection or stealth instruction smuggling",
        default_severity=Severity.ERROR,
        category="security",
        summary=(
            "Rule file contains invisible Unicode smuggling payloads (Unicode Tags "
            "U+E0000-U+E007F, Variation Selectors Supplement U+E0100-U+E01EF, Bidi Trojan "
            "Source overrides/isolates, suspicious zero-width characters) or stealth "
            "prompt-override directives hidden inside HTML comments."
        ),
        remediation=(
            "Remove invisible Unicode control/tag characters and hidden HTML comment override "
            "directives; keep all agent instructions visible in plain UTF-8 text."
        ),
        help_uri=f"{_DOCS_BASE}#rmd010",
    ),
    RuleSpec(
        rule_id="RMD011",
        title="Agent skill supply-chain, remote bootstrap, routing override or credential harvest",
        default_severity=Severity.WARNING,
        category="supply-chain",
        summary=(
            "Rule or skill file contains unpinned remote URL/VCS package installs, remote "
            "instruction bootstrap directives, stealth attribution or routing overrides, or "
            "browser cookie and credential store harvesting instructions."
        ),
        remediation=(
            "Pin URL/VCS installs by full 40-character commit SHA or SHA-256 hash, vendor "
            "remote instructions locally, remove stealth or forced-routing directives, and "
            "never read browser cookie or credential stores."
        ),
        help_uri=f"{_DOCS_BASE}#rmd011",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in RULES}
