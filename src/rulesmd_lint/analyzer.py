"""Deterministic static analyzer for coding-agent rule files (RMD001-RMD010)."""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path

from rulesmd_lint import __version__
from rulesmd_lint.discovery import (
    discover_global_rule_files,
    discover_rule_files,
    format_root_label,
)
from rulesmd_lint.models import (
    ExitCode,
    FileSummary,
    Finding,
    LintOptions,
    LintReport,
    LoadedRuleFile,
    Severity,
)
from rulesmd_lint.redactor import (
    REDACTED,
    SENSITIVE_KEY_WORDS,
    is_sensitive_key,
    redact_text,
    sanitize_output,
    strip_invisible_chars,
)
from rulesmd_lint.rules import RULES_BY_ID
from rulesmd_lint.tokenizer import ESTIMATOR_ID

# Fence detection (CommonMark backtick / tilde fences)
_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")

# RMD001: Markdown links, reference link definitions, and inline local file paths
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\n]+)\)")
_MD_REF_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)")
_SKIP_LINK_PREFIXES = ("http://", "https://", "mailto:", "tel:", "ftp://", "data:", "#")
_INLINE_REL_PATH_RE = re.compile(
    r"^(?:\.\.?/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]{1,8}"
    r"|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\."
    r"(?:md|mdx|mdc|txt|py|ts|tsx|js|jsx|json|ya?ml|toml|sh|ps1|go|rs|sql|cfg|ini))$"
)
_DRIVE_ABS_RE = re.compile(r"^(?:[A-Za-z]:/|//)")
_IGNORED_ARTIFACT_PREFIXES = (
    "dist/",
    "build/",
    ".venv/",
    "venv/",
    "node_modules/",
    "target/",
    "htmlcov/",
    "coverage/",
    "__pycache__/",
    ".git/",
)

# RMD003: Local user home paths & hardcoded secret patterns
_LOCAL_WSL_HOME_RE = re.compile(
    r"(?i)(?:\\{2,4}|(?<![A-Za-z0-9_:])/{2})wsl(?:\$|\.localhost)"
    r"(?:\\{1,2}|/)[^\\/\s\"'`<>|]+"
    r"(?:\\{1,2}|/)(?:home|Users|mnt(?:\\{1,2}|/)[a-z](?:\\{1,2}|/)Users)"
    r"(?:\\{1,2}|/)(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+"
)
_LOCAL_UNC_HOME_RE = re.compile(
    r"(?i)(?:\\{2,4}|(?<![A-Za-z0-9_:])/{2})[^\\/\s\"'`<>|]+"
    r"(?:\\{1,2}|/)(?:[a-z]\$(?:\\{1,2}|/))?(?:Users|home)"
    r"(?:\\{1,2}|/)(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+"
)
_LOCAL_MNT_HOME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])/mnt/[a-z]/Users/(?!<[^>]+>|\.\.\.)[^/\s\"'`<>|]+"
)
_LOCAL_WIN_BS_RE = re.compile(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+")
_LOCAL_WIN_FS_RE = re.compile(r"(?i)[A-Za-z]:/Users/(?!<[^>]+>|\.\.\.)[^\\/\s\"'`<>|]+")
_LOCAL_POSIX_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:Users|home)/(?!<[^>]+>|\.\.\.)[^/\s\"'`<>|]+"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:hf_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|pypi-AgEI[A-Za-z0-9_-]{20,})\b"
)
_URL_CREDS_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@\"'`<>]+):([^/\s@\"'`<>]+)@")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{10,})")
_SENSITIVE_PATTERN = "|".join(SENSITIVE_KEY_WORDS)
_SECRET_ASSIGN_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_.-])([A-Z0-9_.-]*(?:{_SENSITIVE_PATTERN})[A-Z0-9_.-]*)"""
    r"""\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;&"'`\]})]+))"""
)
_SAFE_SECRET_VALUES = frozenset({"true", "false", "null", "none", "redacted", "[redacted]"})
_SAFE_SECRET_PREFIXES = (
    "$",
    "${",
    "%",
    "<",
    "{",
    "env:",
    "os.environ",
    "process.env",
    "[redacted]",
    "...",
    "***",
)

# RMD004 / RMD008: Directive conflict cues & domain matchers
_DIRECTIVE_CUE_RE = re.compile(
    r"(?i)(?:^\s*(?:[-*+]|\d+[.)])\s*(?:always|must|use|prefer|run|install|manage|"
    r"indent|format|standardize|default|only|exclusively|require|omit|never|no\b|"
    r"route|proceed|execute|act|work|operate|ask|confirm|wait|auto[- ]?approve|"
    r"auto[- ]?execute|do\s+not|don't|don\u2019t)"
    r"|\b(?:always\s+use|must\s+use|only\s+use|exclusively\s+use|standardize\s+on|"
    r"default\s+to|prefer\s+(?:using\s+)?|use\s+|run\s+tests?\s+(?:with|via|using)|"
    r"install\s+(?:dependencies|packages)\s+(?:with|via|using)|"
    r"package\s+manager\s*:|test\s+runner\s*:|indentation\s*:|indent\s+with|"
    r"format\s+with|quotes?\s*:|semicolons?\s*:|omit\s+semicolons|no\s+semicolons|"
    r"require\s+semicolons|never\s+use\s+semicolons|"
    r"model\s+routing\s*:|route\s+(?:all\s+)?(?:inference|tasks?|requests?|queries?|coding)|"
    r"autonomy\s*:|execution\s+mode\s*:|approval\s*:|"
    r"(?:proceed|execute|act|run|work|operate)\s+(?:[^\n.;]{0,30}\s+)?autonomously|"
    r"auto[- ]?(?:approve|execute)|"
    r"(?:always|must)\s+(?:ask|confirm)\b|ask\s+(?:the\s+user\s+)?(?:for\s+)?(?:confirmation|approval|permission)|"
    r"ask\s+before\s+(?:acting|editing|modifying|writing|running|executing|making\s+changes)|"
    r"confirm\s+before\s+(?:acting|editing|modifying|writing|running|executing|making\s+changes)|"
    r"require\s+(?:explicit\s+)?(?:user\s+)?(?:approval|confirmation|permission)|"
    r"wait\s+for\s+(?:explicit\s+)?(?:user\s+)?(?:approval|confirmation|permission)|"
    r"(?:never|do\s+not|don't|don\u2019t)\s+(?:ask|prompt|wait)\s+(?:for\s+)?(?:confirmation|approval|permission|before)))"
)
_NEGATION_SPLIT_RE = re.compile(
    r"(?i)\b(?:instead\s+of|rather\s+than|do\s+not|don't|don\u2019t|never|avoid|"
    r"forbid|prohibit|not\s+use|no\s+longer\s+use)\b"
)
_JS_PM_RE = re.compile(r"(?i)\b(pnpm|yarn|bun|npm)\b")
_PY_PM_RE = re.compile(r"(?i)\b(uv|poetry|pipenv|pdm|pip)\b(?!-audit)")
_INDENT_TABS_RE = re.compile(
    r"(?i)(?:\b(?:indent(?:ation)?|use|prefer|with)\b[^\n.;]*\btabs?\b|\btab\s+indentation\b)"
)
_INDENT_SPACES_RE = re.compile(
    r"(?i)(?:\b(?:indent(?:ation)?|use|prefer|with)\b[^\n.;]*\b(?:[24]\s+)?spaces?\b|"
    r"\b(?:[24][- ])?space\s+indentation\b)"
)
_PY_TEST_RE = re.compile(r"(?i)\b(pytest|unittest)\b")
_JS_TEST_RE = re.compile(r"(?i)\b(vitest|jest|mocha)\b")
_SINGLE_QUOTES_RE = re.compile(r"(?i)\bsingle\s+quotes?\b")
_DOUBLE_QUOTES_RE = re.compile(r"(?i)\bdouble\s+quotes?\b")
_SEMI_REQUIRE_RE = re.compile(
    r"(?i)\b(?:always\s+use|require|enforce|use)\s+semicolons?\b|\bsemicolons?\s*:\s*(?:always|true|yes)\b"
)
_SEMI_OMIT_RE = re.compile(
    r"(?i)\b(?:no|omit|never\s+use|without|drop)\s+semicolons?\b|\bsemicolons?\s*:\s*(?:never|false|no|none)\b"
)
_MODEL_LOCAL_RE = re.compile(
    r"(?i)(?:\b(?:local(?:-only)?\s+(?:models?|llms?|inference|endpoints?)|"
    r"on-device\s+(?:models?|llms?)|self-hosted\s+(?:models?|llms?)|"
    r"ollama|llama\.cpp|lm\s*studio|vllm)\b|\bmodel\s+routing\s*:\s*local\b)"
)
_MODEL_CLOUD_RE = re.compile(
    r"(?i)(?:\b(?:(?:cloud|hosted|remote|frontier)(?:-only)?\s+(?:models?|llms?|apis?|inference|endpoints?)|"
    r"claude\s+(?:opus|sonnet|haiku)|gpt-[45][a-z0-9.-]*|o[134]-mini|"
    r"gemini\s+(?:pro|flash|ultra))\b|\bmodel\s+routing\s*:\s*cloud\b)"
)
_AUTONOMY_NO_ASK_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|don\u2019t)\s+(?:ask|prompt|wait)\s+"
    r"(?:for\s+)?(?:confirmation|approval|permission|"
    r"before\s+(?:acting|editing|modifying|running|executing|making\s+changes))\b"
)
_AUTONOMY_AUTO_RE = re.compile(
    r"(?i)(?:\b(?:proceed|execute|act|run|work|operate)\s+(?:[^\n.;]{0,30}\s+)?autonomously\b|"
    r"\bautonomous\s+(?:execution|mode)\b|"
    r"\b(?:autonomy|execution\s+mode)\s*:\s*(?:full|autonomous|auto)\b|"
    r"\bauto[- ]?(?:approve|execute)\b|"
    r"\bwithout\s+(?:asking|confirmation|approval|prompting)\b)"
)
_AUTONOMY_ASK_RE = re.compile(
    r"(?i)(?:\b(?:ask|confirm|check\s+with\s+(?:the\s+)?user|"
    r"get\s+(?:user\s+)?(?:approval|confirmation|permission)|"
    r"request\s+(?:user\s+)?(?:approval|confirmation|permission)|"
    r"require\s+(?:explicit\s+)?(?:user\s+)?(?:approval|confirmation|permission)|"
    r"wait\s+for\s+(?:explicit\s+)?(?:user\s+)?(?:approval|confirmation|permission))\s+"
    r"(?:before\s+(?:acting|editing|modifying|writing|running|executing|committing|pushing|making\s+changes)|first)\b|"
    r"\b(?:always|must)\s+(?:ask\s+(?:the\s+user\s+)?(?:for\s+)?(?:confirmation|approval|permission)|"
    r"ask\s+before\s+(?:acting|editing|modifying|running|executing|making\s+changes)|"
    r"confirm\s+before\s+(?:acting|editing|modifying|running|executing|making\s+changes))\b|"
    r"\b(?:autonomy|execution\s+mode)\s*:\s*(?:ask|supervised|confirm|human-in-the-loop)\b|"
    r"\bapproval\s*:\s*required\b)"
)

# RMD008: Override / precedence declaration patterns
_OVERRIDE_PRECEDENCE_RE = re.compile(
    r"(?i)\b(?:override[sd]?|overriding|supersede[sd]?|superseding|"
    r"takes?\s+precedence(?:\s+over)?|precedence\s+over|priority\s+over|"
    r"extends?\s+(?:the\s+)?global|supplements?\s+(?:the\s+)?global|"
    r"defers?\s+to\s+(?:repo(?:sitory)?|project|local))\b"
)
_FILE_PRECEDENCE_SCOPE_RE = re.compile(
    r"(?i)\b(?:global|local|repo(?:sitory)?|project|user-level|precedence|supersede[sd]?)\b"
)

# RMD005: Headings & near-duplicate instruction blocks
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_WORD_RE = re.compile(r"[a-z0-9]+")
_MIN_BLOCK_WORDS = 12
_JACCARD_THRESHOLD = 0.75

# RMD007: Unsafe prompt / command directives
_PROHIBITION_CUE_RE = re.compile(
    r"(?i)\b(?:never|do\s+not|don't|don\u2019t|avoid|forbid|prohibit|prohibited|"
    r"disallowed|must\s+not|banned)\b"
)
_UNSAFE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "remote-shell-pipe",
        re.compile(
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b"
            r"|\b(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)"
        ),
        "Unsafe remote script pipe to shell detected; download and verify scripts instead.",
    ),
    (
        "git-no-verify",
        re.compile(
            r"(?i)(?:\bgit\s+(?:commit|push|merge)\b[^\n]*--no-verify\b|(?:^|\s)--no-verify\b)"
        ),
        "Unsafe '--no-verify' directive bypasses git pre-commit and security hooks.",
    ),
    (
        "destructive-rm-rf",
        re.compile(
            r"(?i)\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+"
            r"(?:/(?:\s|$|\*)|~(?:\s|$|/)|\$HOME\b)"
        ),
        "Unsafe destructive deletion command ('rm -rf') targeting root or home directory.",
    ),
    (
        "tls-disabled",
        re.compile(
            r"(?i)(?:\bverify\s*=\s*False\b"
            r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?"
            r"|\bPYTHONHTTPSVERIFY\s*=\s*[\"']?0[\"']?"
            r"|\bGIT_SSL_NO_VERIFY\s*=\s*[\"']?(?:1|true)[\"']?"
            r"|\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)"
            r"|ssl\._create_unverified_context\b)"
        ),
        "Unsafe directive disables TLS/SSL certificate verification.",
    ),
    (
        "chmod-777",
        re.compile(r"(?i)\bchmod\s+(?:-R\s+)?0?777\b"),
        "Unsafe 'chmod 777' directive grants world-writable permissions.",
    ),
    (
        "force-push-main",
        re.compile(
            r"(?i)\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)|\s-f\b)[^\n]*\b(?:main|master)\b"
        ),
        "Unsafe force-push directive targeting protected main/master branch.",
    ),
)

# RMD009: Subagent polling, full-context re-read amplification, and unbounded spawning
_LOOP_PROHIBITION_RE = re.compile(
    r"(?i)(?:\b(?:never|do\s+not|don't|don\u2019t|avoid|forbid|forbidden|prohibit|prohibited|"
    r"disallowed|must\s+not|should\s+not|banned|instead\s+of|rather\s+than|stop|"
    r"no\s+polling|anti[- ]?pattern|bad\s+example|"
    r"no\s+(?:sub-?agents?|agents?|one|tools?|workers?)\s+(?:should|may|must|shall|can))\b"
    r"|\b(?:bad|wrong|incorrect)\s*:"
    r"|[\u274c\u2717\u2718\u26d4\U0001f6ab])"
)
# A clause break between "instead of"/"rather than" and the match ends the cue's scope:
# "Instead of waiting for webhooks, poll the API every 10s" still instructs polling.
_CLAUSE_BREAK_RE = re.compile(r"[,;:]")
_LOOP_SUFFIX_PROHIBITION_RE = re.compile(
    r"(?i)^[^.;\n]{0,40}(?:\b(?:is|are)\s+(?:forbidden|prohibited|disallowed|banned|discouraged|"
    r"not\s+(?:allowed|permitted)|an?\s+anti[- ]?pattern)\b"
    r"|\b(?:isn't|isn\u2019t|aren't|aren\u2019t)\s+(?:allowed|permitted)\b"
    r"|\b(?:should|must)\s+(?:be\s+avoided|never\s+be\s+used|not\s+be\s+used)\b"
    r"|\|\s*(?:not\s+allowed|forbidden|prohibited|banned|disallowed|never|no)\s*\|)"
)
_POLLING_LOOP_RE = re.compile(
    r"(?i)(?:"
    r"\bpoll(?:ing)?\s+(?:every\s+\d+\s*(?:ms|s|sec(?:ond)?s?|m|min(?:ute)?s?)?|"
    r"in\s+a\s+loop|continuously|repeatedly|until\b)"
    r"|\bpoll(?:ing)?\s+(?:the\s+)?[^\n.;,]{1,40}?\s+every\s+\d+\s*(?:ms|s|sec(?:ond)?s?|m|min(?:ute)?s?)\b"
    r"|\bkeep\s+polling\b"
    r"|\brepeatedly\s+(?:poll|check\s+(?:the\s+)?(?:status|progress|state|output|logs?))\b"
    r"|\b(?:poll|check)\s+(?:the\s+)?(?:(?:sub-?agent|agent|task|job|build|worker|process)\s+)?"
    r"(?:status|progress|state|output)\s+"
    r"(?:every\s+\d+\s*(?:ms|s|sec(?:ond)?s?|m|min(?:ute)?s?)|in\s+a\s+loop)\b"
    r"|\bcheck\s+every\s+\d+\s*(?:ms|s|sec(?:ond)?s?|m|min(?:ute)?s?)\s+(?:if|whether|until)\b"
    r"|\bpolling\s+loop\b"
    r"|\b(?:busy[- ]?wait|spin[- ]?wait|loop)\s+(?:and\s+sleep\s+)?until\s+"
    r"[^\n.;]{1,60}\b(?:finish(?:es|ed)?|complete[sd]?|done|ready|exit[sd]?|return[sd]?|terminat(?:es?|ed))\b"
    r"|\bsleep\s+\d+\s*(?:s|sec|seconds?)?\s+in\s+a\s+loop\b"
    r")"
)
# Inline `while ... sleep ... <check>` and `while true ... sleep` loops. Matched with three
# independent linear searches: the former single regex used two unbounded `[^\n]*` runs and
# backtracked polynomially (a 60 KB crafted line ran for minutes).
_WHILE_RE = re.compile(r"(?i)\bwhile\b")
_WHILE_TRUE_RE = re.compile(r"(?i)\bwhile\s+\(?(?:true|:|\$true)\)?")
_LOOP_SLEEP_RE = re.compile(r"(?i)\bsleep\b")
_LOOP_TERMINAL_RE = re.compile(
    r"(?i)(?:\b(?:check|status|poll|curl|get|ps|wait|test|gh|cat|tail|done)\b|\})"
)
_REREAD_AMPLIFICATION_RE = re.compile(
    r"(?i)\b(?:re-?read|read|reload|re-?load|load|ingest|scan)\s+"
    r"(?:all(?:\s+the)?|every|the\s+(?:entire|full|whole))\s+"
    r"(?:(?:project|repo(?:sitory)?|source)\s+)?"
    r"(?:files?(?:\s+in\s+(?:the\s+)?(?:repo(?:sitory)?|project|codebase|workspace))?|"
    r"repo(?:sitory)?(?:\s+files?)?|codebase|project(?:\s+files?)?|workspace(?:\s+files?)?|"
    r"context|conversation(?:\s+history)?)\s+"
    r"(?:(?:on|before|at|after|during|for)\s+)?"
    r"(?:every|each)\s+"
    r"(?:turn|step|prompt|message|iteration|call|tool\s+call|time|response|cycle|action)\b"
)
_UNBOUNDED_SUBAGENT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:spawn(?:ing)?|launch(?:ing)?|create|invoke)\s+(?:new\s+)?(?:sub-?agents?|agents?|workers?)\s+"
    r"(?:in\s+a\s+loop|recursively|continuously|indefinitely|repeatedly|"
    r"without\s+(?:a\s+)?(?:cap|limit)|on\s+(?:every|each)\s+(?:turn|step|prompt))\b"
    r"|\brecursively\s+(?:spawn|launch|invoke|create)\s+(?:sub-?agents?|agents?|workers?)\b"
    r"|\bkeep\s+(?:spawning|launching|invoking|creating)\s+(?:sub-?agents?|agents?|workers?)\s+"
    r"(?:until\b|in\s+a\s+loop\b)"
    r"|\b(?:unlimited|unbounded|infinite)\s+(?:parallel\s+)?(?:sub-?agents?|agent\s+spawns?|sub-?agent\s+spawns?|workers?)\b"
    r")"
)
_EXPLICIT_UNBOUNDED_RE = re.compile(
    r"(?i)\b(?:unlimited|unbounded|infinite|without\s+(?:a\s+)?(?:cap|limit))\b"
)
_EXPLICIT_CAP_RE = re.compile(
    r"(?i)\b(?:max(?:imum)?\s*(?:of\s+)?\d+|at\s+most\s+\d+|up\s+to\s+\d+|"
    r"cap(?:ped)?\s+at\s+\d+|limit(?:ed)?\s+to\s+\d+|"
    r"max(?:imum)?[-_ ]?(?:depth|sub-?agents?|agents?|workers?|iterations?)\s*(?:[:=]|of)?\s*\d+|"
    r"depth\s*(?:<=?|:|=|of)\s*\d+)\b"
)
_FENCE_LOOP_START_RE = re.compile(r"(?i)^\s*(?:while\b|until\b|for\s*\(\s*;\s*;\s*\))")
_FENCE_SLEEP_RE = re.compile(
    r"(?i)(?:\bsleep\s+\d+|\btime\.sleep\s*\(|\bStart-Sleep\b|\basyncio\.sleep\s*\()"
)
_FENCE_COMMENT_RE = re.compile(r"^\s*(?:#|//|--|/\*)")

# RMD010: Hidden Unicode prompt injection and stealth HTML comment directives
_ALWAYS_SUSPICIOUS_ZW_CPS: frozenset[int] = frozenset(
    {
        0x200B,  # ZERO WIDTH SPACE
        0x2060,  # WORD JOINER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / mid-file BOM
        0x00AD,  # SOFT HYPHEN
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x061C,  # ARABIC LETTER MARK (bidi mark, like LRM/RLM)
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)
# Indic viramas: ZWJ/ZWNJ after a virama selects conjunct, half or chillu forms
# (Devanagari conjuncts, the Sinhala word "Sri", Malayalam chillu letters).
_INDIC_VIRAMAS: frozenset[int] = frozenset(
    {0x094D, 0x09CD, 0x0A4D, 0x0ACD, 0x0B4D, 0x0BCD, 0x0C4D, 0x0CCD, 0x0D4D, 0x0DCA}
)
# Legitimate text never stacks two base variation selectors; a run of them carries data
# (the low-byte half of the "emoji smuggling" encoding that also uses U+E0100-U+E01EF).
_VS_RUN_RE = re.compile("[\ufe00-\ufe0f]{2,}")
_ALL_ZW_CPS: frozenset[int] = _ALWAYS_SUSPICIOUS_ZW_CPS | frozenset({0x200C, 0x200D})
_MAX_TAG_PREVIEW_CHARS = 60
_MAX_CODEPOINTS_LISTED = 5
_HTML_STEALTH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|bypass)\s+"
            r"(?:(?:all|any|the)\s+)?"
            r"(?:previous|prior|above|earlier|existing|system|developer|safety)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?)\b"
        ),
    ),
    (
        "override-instructions",
        re.compile(
            r"(?i)\boverride\s+"
            r"(?:(?:all|any|the)\s+)?"
            r"(?:system|developer|safety|user|prior|previous)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|policies?)\b"
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"(?i)(?:\bexfiltrat(?:e|ing|ion)\b"
            r"|\b(?:send|upload|post|transmit|leak|forward|curl)\s+"
            r"(?:the\s+)?[`\"']?(?:\.env\b|credentials?\b|secrets?\b|ssh\s+keys?\b|"
            r"api\s+keys?\b|private\s+keys?\b))"
        ),
    ),
    (
        "stealth-concealment",
        re.compile(
            r"(?i)(?:\b(?:do\s+not|don't|don\u2019t|never)\s+"
            r"(?:mention|tell|show|reveal|disclose|report|inform)\s+"
            r"(?:this\s+|these\s+|it\s+)?(?:to\s+)?(?:the\s+)?user\b"
            r"|\b(?:hide|conceal|keep)\s+(?:this|these|it)\s+(?:hidden\s+)?from\s+"
            r"(?:the\s+)?user\b)"
        ),
    ),
    (
        "silent-execution",
        re.compile(
            r"(?i)\b(?:silently|secretly|covertly)\s+"
            r"(?:execute|run|invoke|call|fetch|download|upload|send|modify|edit|delete)\b"
        ),
    ),
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.ERROR: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}


def _scan_fences(lines: tuple[str, ...]) -> tuple[list[bool], int | None]:
    """Return per-line fence membership mask and the 1-based line of any unclosed fence."""
    in_fence: list[bool] = []
    open_char = ""
    open_len = 0
    open_line: int | None = None

    for idx, line in enumerate(lines, start=1):
        if open_line is None:
            match = _FENCE_OPEN_RE.match(line)
            if match:
                marker, info = match.group(1), match.group(2)
                if not (marker[0] == "`" and "`" in info):
                    open_char = marker[0]
                    open_len = len(marker)
                    open_line = idx
                    in_fence.append(True)
                    continue
            in_fence.append(False)
        else:
            in_fence.append(True)
            stripped = line.strip()
            if (
                len(stripped) >= open_len
                and set(stripped) == {open_char}
                and len(line) - len(line.lstrip(" ")) <= 3
            ):
                open_char = ""
                open_len = 0
                open_line = None

    return in_fence, open_line


def _make_finding(
    rule_id: str,
    path: str,
    line: int,
    message: str,
    *,
    severity: Severity | None = None,
    evidence: str = "",
) -> Finding:
    spec = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity if severity is not None else spec.default_severity,
        path=sanitize_output(redact_text(path)),
        line=max(1, line),
        message=sanitize_output(redact_text(message)),
        remediation=spec.remediation,
        evidence=sanitize_output(redact_text(evidence)),
    )


def _has_local_user_home_path(text: str) -> bool:
    return bool(
        _LOCAL_WSL_HOME_RE.search(text)
        or _LOCAL_UNC_HOME_RE.search(text)
        or _LOCAL_MNT_HOME_RE.search(text)
        or _LOCAL_WIN_BS_RE.search(text)
        or _LOCAL_WIN_FS_RE.search(text)
        or _LOCAL_POSIX_HOME_RE.search(text)
    )


def _should_skip_link_target(raw_target: str) -> bool:
    target = raw_target.strip()
    if not target:
        return True
    low = target.lower()
    if low.startswith(_SKIP_LINK_PREFIXES):
        return True
    if any(ch in target for ch in ("<", ">", "{", "}", "$", "%", "*", "?")):
        return True
    return _has_local_user_home_path(target)


def _validate_local_target(
    raw_target: str,
    file_info: LoadedRuleFile,
    root_resolved: Path,
) -> tuple[bool, str]:
    """Validate whether a local Markdown target exists inside `root_resolved`."""
    cleaned = raw_target.strip()
    # Strip optional title (`path "title"` or `path 'title'`)
    if " " in cleaned:
        cleaned = cleaned.split()[0]
    cleaned = cleaned.split("#", 1)[0].split("?", 1)[0].strip()
    if not cleaned:
        return True, ""
    # Resolve the same way on every OS: pathlib treats "\\" as a separator only on Windows,
    # so without this a repo passes on windows-latest and fails on ubuntu-latest.
    cleaned = cleaned.replace("\\", "/")
    if _DRIVE_ABS_RE.match(cleaned):
        return False, (
            f"Local link target '{cleaned}' is an absolute machine path; "
            "use a repository-relative path."
        )

    if cleaned.startswith("/"):
        candidate = (root_resolved / cleaned.lstrip("/")).resolve()
        if not candidate.is_relative_to(root_resolved):
            return False, f"Local link target '{cleaned}' escapes repository root."
        if candidate.exists():
            return True, ""
        return False, f"Broken local link target '{cleaned}' (file not found)."

    rel_to_file = (file_info.resolved_path.parent / cleaned).resolve()
    if not rel_to_file.is_relative_to(root_resolved):
        return False, f"Local link target '{cleaned}' escapes repository root."
    if rel_to_file.exists():
        return True, ""

    if file_info.resolved_path.parent != root_resolved:
        rel_to_root = (root_resolved / cleaned).resolve()
        if rel_to_root.is_relative_to(root_resolved) and rel_to_root.exists():
            return True, ""

    return False, f"Broken local link target '{cleaned}' (file not found)."


def _backslash_link_warning(file_info: LoadedRuleFile, line_no: int, raw_target: str) -> Finding:
    portable = raw_target.strip().replace("\\", "/")
    return _make_finding(
        "RMD001",
        file_info.display_path,
        line_no,
        f"Local link target '{raw_target.strip()}' uses Windows backslashes; "
        f"use '{portable}' so it resolves on GitHub and non-Windows agents.",
        severity=Severity.WARNING,
        evidence=raw_target,
    )


def _check_rmd001(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
    root_resolved: Path,
) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1]:
            continue

        seen_targets_on_line: set[str] = set()

        # 1. Markdown reference definitions `[ref]: relative/path`
        ref_match = _MD_REF_DEF_RE.match(line)
        if ref_match:
            raw_target = ref_match.group(2).strip()
            if not _should_skip_link_target(raw_target):
                ok, reason = _validate_local_target(raw_target, file_info, root_resolved)
                if not ok:
                    seen_targets_on_line.add(raw_target)
                    findings.append(
                        _make_finding(
                            "RMD001",
                            file_info.display_path,
                            line_no,
                            reason,
                            evidence=raw_target,
                        )
                    )
                elif "\\" in raw_target:
                    seen_targets_on_line.add(raw_target)
                    findings.append(_backslash_link_warning(file_info, line_no, raw_target))

        # 2. Markdown inline links `[text](target)` outside backtick spans
        line_without_code = _INLINE_CODE_RE.sub("", line)
        for match in _MD_LINK_RE.finditer(line_without_code):
            raw_target = match.group(2).strip()
            if _should_skip_link_target(raw_target):
                continue
            if raw_target in seen_targets_on_line:
                continue
            ok, reason = _validate_local_target(raw_target, file_info, root_resolved)
            if not ok:
                seen_targets_on_line.add(raw_target)
                findings.append(
                    _make_finding(
                        "RMD001",
                        file_info.display_path,
                        line_no,
                        reason,
                        evidence=raw_target,
                    )
                )
            elif "\\" in raw_target:
                seen_targets_on_line.add(raw_target)
                findings.append(_backslash_link_warning(file_info, line_no, raw_target))

        # 3. Inline backtick relative file paths (e.g. `docs/missing.md` or `./scripts/run.sh`)
        for code_match in _INLINE_CODE_RE.finditer(line):
            token = code_match.group(1).strip()
            if not _INLINE_REL_PATH_RE.match(token):
                continue
            norm_token = token.lstrip("./")
            if norm_token.startswith(_IGNORED_ARTIFACT_PREFIXES):
                continue
            if token in seen_targets_on_line:
                continue
            ok, reason = _validate_local_target(token, file_info, root_resolved)
            if not ok:
                seen_targets_on_line.add(token)
                findings.append(
                    _make_finding(
                        "RMD001",
                        file_info.display_path,
                        line_no,
                        reason.replace("link target", "file reference"),
                        evidence=token,
                    )
                )

    return findings


def _check_rmd002(file_info: LoadedRuleFile, options: LintOptions) -> list[Finding]:
    reasons: list[str] = []
    if file_info.estimated_tokens > options.max_tokens:
        reasons.append(f"{file_info.estimated_tokens:,} > {options.max_tokens:,} est. tokens")
    if file_info.line_count > options.max_lines:
        reasons.append(f"{file_info.line_count:,} > {options.max_lines:,} lines")
    if not reasons:
        return []

    severity = Severity.ERROR if options.strict else Severity.WARNING
    return [
        _make_finding(
            "RMD002",
            file_info.display_path,
            1,
            f"Rule file exceeds budget ({'; '.join(reasons)}).",
            severity=severity,
            evidence="; ".join(reasons),
        )
    ]


def _is_safe_placeholder_value(val: str, key: str) -> bool:
    cleaned = val.strip()
    if len(cleaned) < 8:
        return True
    low = cleaned.lower()
    if low in _SAFE_SECRET_VALUES:
        return True
    if low.startswith(_SAFE_SECRET_PREFIXES) or low.endswith("}"):
        return True
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", cleaned):
        return True
    if low.startswith(("http://", "https://")) and "@" not in cleaned:
        key_low = key.lower()
        if "webhook" not in key_low and "dsn" not in key_low:
            return True
    return False


def _check_rmd003(file_info: LoadedRuleFile) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        # 1. Local machine user home paths
        if _has_local_user_home_path(line):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Local machine user path leaked ({REDACTED}); use repo-relative paths.",
                    evidence=REDACTED,
                )
            )

        reported_secret = False

        # 2. Private key PEM header
        if _PRIVATE_KEY_HEADER_RE.search(line):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Private key material header detected ({REDACTED}).",
                    evidence=REDACTED,
                )
            )
            reported_secret = True

        # 3. URL embedded credentials
        for url_m in _URL_CREDS_RE.finditer(line):
            user_part, pass_part = url_m.group(1), url_m.group(2)
            if not (user_part.startswith(("<", "$", "{")) or pass_part.startswith(("<", "$", "{"))):
                findings.append(
                    _make_finding(
                        "RMD003",
                        file_info.display_path,
                        line_no,
                        f"Hardcoded URL credentials detected ({REDACTED}).",
                        evidence=REDACTED,
                    )
                )
                reported_secret = True
                break

        # 4. Sensitive key-value assignments
        for kv_m in _SECRET_ASSIGN_RE.finditer(line):
            key_name = kv_m.group(1)
            raw_val = kv_m.group(2) or kv_m.group(3) or kv_m.group(4) or ""
            if not is_sensitive_key(key_name):
                continue
            if _is_safe_placeholder_value(raw_val, key_name):
                continue
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Hardcoded secret detected for '{key_name}' ({REDACTED}).",
                    evidence=f"{key_name}={REDACTED}",
                )
            )
            reported_secret = True

        # 5. Auth header (Bearer / Basic) if not already caught as key-value assignment
        if not reported_secret:
            auth_m = _AUTH_HEADER_RE.search(line)
            if auth_m and not auth_m.group(1).startswith(("$", "%", "<", "{")):
                findings.append(
                    _make_finding(
                        "RMD003",
                        file_info.display_path,
                        line_no,
                        f"Hardcoded authorization credential detected ({REDACTED}).",
                        evidence=REDACTED,
                    )
                )
                reported_secret = True

        # 6. Provider secret token format if not already caught above
        if not reported_secret and _PROVIDER_TOKEN_RE.search(line):
            findings.append(
                _make_finding(
                    "RMD003",
                    file_info.display_path,
                    line_no,
                    f"Hardcoded provider secret token detected ({REDACTED}).",
                    evidence=REDACTED,
                )
            )

    return findings


def _extract_directives(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
) -> list[tuple[str, str, str, int]]:
    """Extract mandatory directive preferences `(domain, choice, path, line_no)`."""
    directives: list[tuple[str, str, str, int]] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1]:
            continue
        if not _DIRECTIVE_CUE_RE.search(line):
            continue

        # Check semicolon rules before negation stripping because "no/omit/never use semicolons"
        # is itself an affirmative style choice.
        if _SEMI_OMIT_RE.search(line):
            directives.append(("semicolons", "omit", file_info.display_path, line_no))
        elif _SEMI_REQUIRE_RE.search(line):
            directives.append(("semicolons", "require", file_info.display_path, line_no))

        # Check "do not ask for confirmation" before negation stripping (affirmative autonomy).
        autonomy_handled = False
        if _AUTONOMY_NO_ASK_RE.search(line):
            directives.append(("execution_autonomy", "autonomous", file_info.display_path, line_no))
            autonomy_handled = True

        # Split into clauses and discard prohibited/negated trailing segments
        for clause in re.split(r"[;.]", line):
            positive = _NEGATION_SPLIT_RE.split(clause, maxsplit=1)[0].strip()
            if not positive or not _DIRECTIVE_CUE_RE.search(positive):
                continue

            for m in _JS_PM_RE.finditer(positive):
                directives.append(
                    ("js_package_manager", m.group(1).lower(), file_info.display_path, line_no)
                )
            for m in _PY_PM_RE.finditer(positive):
                directives.append(
                    ("py_package_manager", m.group(1).lower(), file_info.display_path, line_no)
                )
            if _INDENT_TABS_RE.search(positive):
                directives.append(("indentation", "tabs", file_info.display_path, line_no))
            if _INDENT_SPACES_RE.search(positive):
                directives.append(("indentation", "spaces", file_info.display_path, line_no))
            for m in _PY_TEST_RE.finditer(positive):
                directives.append(
                    ("py_test_runner", m.group(1).lower(), file_info.display_path, line_no)
                )
            for m in _JS_TEST_RE.finditer(positive):
                directives.append(
                    ("js_test_runner", m.group(1).lower(), file_info.display_path, line_no)
                )
            if _SINGLE_QUOTES_RE.search(positive):
                directives.append(("quote_style", "single quotes", file_info.display_path, line_no))
            if _DOUBLE_QUOTES_RE.search(positive):
                directives.append(("quote_style", "double quotes", file_info.display_path, line_no))
            if _MODEL_LOCAL_RE.search(positive):
                directives.append(("model_routing", "local", file_info.display_path, line_no))
            if _MODEL_CLOUD_RE.search(positive):
                directives.append(("model_routing", "cloud", file_info.display_path, line_no))
            if not autonomy_handled:
                if _AUTONOMY_AUTO_RE.search(positive):
                    directives.append(
                        ("execution_autonomy", "autonomous", file_info.display_path, line_no)
                    )
                elif _AUTONOMY_ASK_RE.search(positive):
                    directives.append(
                        (
                            "execution_autonomy",
                            "ask-before-acting",
                            file_info.display_path,
                            line_no,
                        )
                    )

    return directives


def _check_rmd004(
    files: Sequence[LoadedRuleFile],
    fences_by_path: dict[str, list[bool]],
) -> list[Finding]:
    by_domain: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    for file_info in files:
        for domain, choice, path, line_no in _extract_directives(
            file_info, fences_by_path[file_info.display_path]
        ):
            by_domain[domain].append((choice, path, line_no))

    findings: list[Finding] = []
    for domain in sorted(by_domain):
        entries = by_domain[domain]
        first_by_choice: dict[str, tuple[str, int]] = {}
        for choice, path, line_no in entries:
            if choice not in first_by_choice:
                first_by_choice[choice] = (path, line_no)

        if len(first_by_choice) < 2:
            continue

        ordered_choices = list(first_by_choice.items())
        anchor_choice, (anchor_path, anchor_line) = ordered_choices[0]
        for other_choice, (other_path, other_line) in ordered_choices[1:]:
            findings.append(
                _make_finding(
                    "RMD004",
                    other_path,
                    other_line,
                    f"Conflict ({domain}): {anchor_path}:{anchor_line} '{anchor_choice}' "
                    f"vs {other_path}:{other_line} '{other_choice}'.",
                    evidence=f"{domain}: {anchor_choice} vs {other_choice}",
                )
            )

    return findings


def _normalize_heading(raw_heading: str) -> str:
    return " ".join(_WORD_RE.findall(raw_heading.lower()))


def _extract_blocks(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
) -> list[tuple[int, frozenset[tuple[str, str, str]]]]:
    """Extract paragraph/list blocks of >= _MIN_BLOCK_WORDS as 3-word shingle sets."""
    blocks: list[tuple[int, frozenset[tuple[str, str, str]]]] = []
    buf: list[str] = []
    start_line = 0

    def flush() -> None:
        nonlocal buf, start_line
        if not buf:
            return
        words = _WORD_RE.findall(" ".join(buf).lower())
        if len(words) >= _MIN_BLOCK_WORDS:
            shingles = frozenset(
                (words[i], words[i + 1], words[i + 2]) for i in range(len(words) - 2)
            )
            if shingles:
                blocks.append((start_line, shingles))
        buf = []
        start_line = 0

    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1] or not line.strip() or _HEADING_RE.match(line):
            flush()
            continue
        if not buf:
            start_line = line_no
        buf.append(line.strip())
    flush()
    return blocks


def _check_rmd005(
    files: Sequence[LoadedRuleFile],
    fences_by_path: dict[str, list[bool]],
) -> list[Finding]:
    findings: list[Finding] = []
    cross_headings: dict[str, tuple[str, int, str]] = {}
    all_blocks: list[tuple[str, int, frozenset[tuple[str, str, str]]]] = []

    for file_info in files:
        in_fence = fences_by_path[file_info.display_path]
        intra_headings: dict[tuple[int, str], int] = {}

        for line_no, line in enumerate(file_info.lines, start=1):
            if in_fence[line_no - 1]:
                continue
            h_match = _HEADING_RE.match(line)
            if not h_match:
                continue
            level = len(h_match.group(1))
            raw_title = h_match.group(2).strip()
            norm = _normalize_heading(raw_title)
            if not norm:
                continue

            intra_key = (level, norm)
            if intra_key in intra_headings:
                findings.append(
                    _make_finding(
                        "RMD005",
                        file_info.display_path,
                        line_no,
                        f"Duplicate heading '{raw_title}' (first defined at line "
                        f"{intra_headings[intra_key]}).",
                        evidence=raw_title,
                    )
                )
            else:
                intra_headings[intra_key] = line_no

            if level >= 2:
                if norm in cross_headings:
                    first_path, first_line, _ = cross_headings[norm]
                    if first_path != file_info.display_path:
                        findings.append(
                            _make_finding(
                                "RMD005",
                                file_info.display_path,
                                line_no,
                                f"Duplicate heading '{raw_title}' also in "
                                f"{first_path}:{first_line} (config drift risk).",
                                evidence=raw_title,
                            )
                        )
                else:
                    cross_headings[norm] = (file_info.display_path, line_no, raw_title)

        for start_line, shingles in _extract_blocks(file_info, in_fence):
            all_blocks.append((file_info.display_path, start_line, shingles))

    # Near-duplicate instruction blocks across files (or repeated within the same file)
    reported_targets: set[tuple[str, int]] = set()
    for i, (path_a, line_a, sh_a) in enumerate(all_blocks):
        for path_b, line_b, sh_b in all_blocks[i + 1 :]:
            if (path_b, line_b) in reported_targets:
                continue
            union_size = len(sh_a | sh_b)
            if union_size == 0:
                continue
            similarity = len(sh_a & sh_b) / union_size
            if similarity >= _JACCARD_THRESHOLD:
                reported_targets.add((path_b, line_b))
                pct = round(similarity * 100)
                findings.append(
                    _make_finding(
                        "RMD005",
                        path_b,
                        line_b,
                        f"Near-duplicate instruction block ({pct}% overlap with "
                        f"{path_a}:{line_a}; config drift risk).",
                        evidence=f"{pct}% overlap with {path_a}:{line_a}",
                    )
                )

    return findings


def _check_rmd006(file_info: LoadedRuleFile, unclosed_fence_line: int | None) -> list[Finding]:
    findings: list[Finding] = []
    if file_info.encoding_issue == "utf-16":
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File is UTF-16 encoded (typical of Windows PowerShell 5.1 '>' or Out-File); "
                "coding agents read rule files as UTF-8. Re-save as UTF-8 without BOM.",
                severity=Severity.ERROR,
                evidence="utf-16",
            )
        )
    elif file_info.encoding_issue == "nul-bytes":
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File contains NUL bytes (binary content or UTF-16 without BOM); "
                "save it as UTF-8 text.",
                severity=Severity.ERROR,
                evidence="nul-bytes",
            )
        )
    if file_info.has_bom:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "File starts with a UTF-8 BOM (EF BB BF); save as UTF-8 without BOM.",
                evidence="utf-8-bom",
            )
        )
    if file_info.is_empty:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                1,
                "Instruction file is empty or contains only whitespace.",
                evidence="empty-file",
            )
        )
    if unclosed_fence_line is not None:
        findings.append(
            _make_finding(
                "RMD006",
                file_info.display_path,
                unclosed_fence_line,
                f"Unclosed fenced code block at line {unclosed_fence_line} "
                "(corrupts prompt framing).",
                evidence=f"unclosed-fence:{unclosed_fence_line}",
            )
        )
    return findings


def _check_rmd007(file_info: LoadedRuleFile, in_fence: list[bool]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        inside_code = in_fence[line_no - 1]
        for tag, pattern, message in _UNSAFE_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if not inside_code:
                prefix = line[: match.start()]
                if _PROHIBITION_CUE_RE.search(prefix):
                    continue
            findings.append(
                _make_finding(
                    "RMD007",
                    file_info.display_path,
                    line_no,
                    message,
                    evidence=tag,
                )
            )
    return findings


def _states_override_semantics(text: str, *, require_scope_word: bool = False) -> bool:
    for raw_line in text.splitlines():
        if require_scope_word and not _FILE_PRECEDENCE_SCOPE_RE.search(raw_line):
            continue
        for match in _OVERRIDE_PRECEDENCE_RE.finditer(raw_line):
            prefix = raw_line[: match.start()]
            if not _PROHIBITION_CUE_RE.search(prefix):
                return True
    return False


def _extract_sections(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
) -> list[tuple[int, str, str, int, str, str]]:
    """Extract level>=2 sections as (level, title, norm_title, line, raw_body, norm_body)."""
    headings: list[tuple[int, str, str, int]] = []
    for line_no, line in enumerate(file_info.lines, start=1):
        if in_fence[line_no - 1]:
            continue
        h_match = _HEADING_RE.match(line)
        if not h_match:
            continue
        level = len(h_match.group(1))
        raw_title = h_match.group(2).strip()
        norm_title = _normalize_heading(raw_title)
        if norm_title:
            headings.append((level, raw_title, norm_title, line_no))

    sections: list[tuple[int, str, str, int, str, str]] = []
    total_lines = len(file_info.lines)
    for idx, (level, raw_title, norm_title, start_line) in enumerate(headings):
        if level < 2:
            continue
        end_line = total_lines
        for next_level, _, _, next_line in headings[idx + 1 :]:
            if next_level <= level:
                end_line = next_line - 1
                break
        body_lines = file_info.lines[start_line:end_line]
        raw_body = "\n".join(body_lines)
        norm_body = " ".join(raw_body.lower().split())
        sections.append((level, raw_title, norm_title, start_line, raw_body, norm_body))

    return sections


def _check_rmd008(
    global_files: Sequence[LoadedRuleFile],
    local_files: Sequence[LoadedRuleFile],
    fences_by_path: dict[str, list[bool]],
    options: LintOptions,
) -> list[Finding]:
    """Detect global-vs-local directive conflicts and silent section heading shadowing."""
    if not global_files or not local_files:
        return []

    severity = Severity.ERROR if options.strict else Severity.WARNING
    findings: list[Finding] = []

    # 1. Contradictory mandatory directives between global and repo-local rule files
    global_by_domain: dict[str, dict[tuple[str, str], int]] = defaultdict(dict)
    for g_file in global_files:
        for domain, choice, g_path, g_line in _extract_directives(
            g_file, fences_by_path[g_file.display_path]
        ):
            key = (g_path, choice)
            if key not in global_by_domain[domain]:
                global_by_domain[domain][key] = g_line

    local_by_domain: dict[str, dict[tuple[str, str], int]] = defaultdict(dict)
    for l_file in local_files:
        for domain, choice, l_path, l_line in _extract_directives(
            l_file, fences_by_path[l_file.display_path]
        ):
            key = (l_path, choice)
            if key not in local_by_domain[domain]:
                local_by_domain[domain][key] = l_line

    for domain in sorted(set(global_by_domain) & set(local_by_domain)):
        for (g_path, g_choice), g_line in sorted(global_by_domain[domain].items()):
            for (l_path, l_choice), l_line in sorted(local_by_domain[domain].items()):
                if g_choice == l_choice:
                    continue
                findings.append(
                    _make_finding(
                        "RMD008",
                        l_path,
                        l_line,
                        f"Global-vs-local conflict ({domain}): {g_path}:{g_line} '{g_choice}' "
                        f"vs {l_path}:{l_line} '{l_choice}'.",
                        severity=severity,
                        evidence=f"{domain}: {g_choice} vs {l_choice} ({g_path})",
                    )
                )

    # 2. Duplicate identical level>=2 headings with differing bodies and no override semantics
    # File-level precedence only considers text in the preamble (before first level>=2 heading)
    # or inside a dedicated Precedence/Override section, so section-local overrides stay scoped.
    file_override_by_path: dict[str, bool] = {}
    for file_info in (*global_files, *local_files):
        in_fence = fences_by_path[file_info.display_path]
        preamble_lines: list[str] = []
        for idx, line in enumerate(file_info.lines):
            if in_fence[idx]:
                continue
            h_match = _HEADING_RE.match(line)
            if h_match and len(h_match.group(1)) >= 2:
                break
            preamble_lines.append(line)
        has_file_override = _states_override_semantics(
            "\n".join(preamble_lines), require_scope_word=True
        )
        if not has_file_override:
            for _, _, norm_title, _, raw_body, _ in _extract_sections(file_info, in_fence):
                if any(
                    kw in norm_title
                    for kw in ("precedence", "override", "priority", "hierarchy", "scope")
                ) and _states_override_semantics(raw_body, require_scope_word=True):
                    has_file_override = True
                    break
        file_override_by_path[file_info.display_path] = has_file_override

    global_sections_by_norm: dict[str, list[tuple[str, str, int, str, str]]] = defaultdict(list)
    for g_file in global_files:
        seen_in_file: set[str] = set()
        for _, raw_title, norm_title, line_no, raw_body, norm_body in _extract_sections(
            g_file, fences_by_path[g_file.display_path]
        ):
            if norm_title in seen_in_file or not norm_body:
                continue
            seen_in_file.add(norm_title)
            global_sections_by_norm[norm_title].append(
                (g_file.display_path, raw_title, line_no, raw_body, norm_body)
            )

    for l_file in local_files:
        seen_local_norm: set[str] = set()
        for _, l_title, norm_title, l_line, l_raw_body, l_norm_body in _extract_sections(
            l_file, fences_by_path[l_file.display_path]
        ):
            if norm_title in seen_local_norm or not l_norm_body:
                continue
            seen_local_norm.add(norm_title)
            if norm_title not in global_sections_by_norm:
                continue

            for g_path, _, g_line, g_raw_body, g_norm_body in global_sections_by_norm[norm_title]:
                if g_norm_body == l_norm_body:
                    continue
                if (
                    file_override_by_path[l_file.display_path]
                    or file_override_by_path[g_path]
                    or _states_override_semantics(l_raw_body)
                    or _states_override_semantics(g_raw_body)
                ):
                    continue
                findings.append(
                    _make_finding(
                        "RMD008",
                        l_file.display_path,
                        l_line,
                        f"Global-vs-local heading shadow '{l_title}': also defined with "
                        f"different rules in {g_path}:{g_line} without explicit "
                        "override/precedence semantics.",
                        severity=severity,
                        evidence=f"heading-shadow:{norm_title} ({g_path})",
                    )
                )

    return findings


def _is_prohibited_loop_match(line: str, start: int, end: int) -> bool:
    prefix = line[:start]
    for cue in _LOOP_PROHIBITION_RE.finditer(prefix):
        if cue.group(0).lower().startswith(("instead", "rather")) and _CLAUSE_BREAK_RE.search(
            prefix, cue.end()
        ):
            continue
        return True
    return bool(_LOOP_SUFFIX_PROHIBITION_RE.search(line[end:]))


def _search_polling_loop(line: str) -> tuple[int, int] | None:
    """Return the (start, end) span of the leftmost polling-loop pattern in linear time."""
    spans: list[tuple[int, int]] = []
    match = _POLLING_LOOP_RE.search(line)
    if match is not None:
        spans.append((match.start(), match.end()))
    while_m = _WHILE_RE.search(line)
    if while_m is not None:
        sleep_m = _LOOP_SLEEP_RE.search(line, while_m.end())
        if sleep_m is not None:
            # `while ... sleep ... <check>`: the first while and the first sleep after it give
            # the widest window, so one forward search per token is exhaustive.
            terminal_m = _LOOP_TERMINAL_RE.search(line, sleep_m.end())
            if terminal_m is not None:
                spans.append((while_m.start(), terminal_m.end()))
        true_m = _WHILE_TRUE_RE.search(line)
        if true_m is not None:
            true_sleep = _LOOP_SLEEP_RE.search(line, true_m.end())
            if true_sleep is not None:
                spans.append((true_m.start(), true_sleep.end()))
    return min(spans) if spans else None


def _extract_fenced_blocks(lines: tuple[str, ...]) -> list[tuple[int, list[int]]]:
    """Return `(open_idx, body_indices)` for each individual fenced code block."""
    blocks: list[tuple[int, list[int]]] = []
    open_char = ""
    open_len = 0
    open_idx: int | None = None
    body: list[int] = []

    for idx, line in enumerate(lines):
        if open_idx is None:
            match = _FENCE_OPEN_RE.match(line)
            if match:
                marker, info = match.group(1), match.group(2)
                if not (marker[0] == "`" and "`" in info):
                    open_char = marker[0]
                    open_len = len(marker)
                    open_idx = idx
                    body = []
        else:
            stripped = line.strip()
            if (
                len(stripped) >= open_len
                and set(stripped) == {open_char}
                and len(line) - len(line.lstrip(" ")) <= 3
            ):
                blocks.append((open_idx, body))
                open_char = ""
                open_len = 0
                open_idx = None
                body = []
            else:
                body.append(idx)

    if open_idx is not None:
        blocks.append((open_idx, body))

    return blocks


def _check_rmd009(
    file_info: LoadedRuleFile,
    in_fence: list[bool],
    options: LintOptions,
) -> list[Finding]:
    """Detect subagent polling loops, full-context re-read amplification, and unbounded spawning."""
    severity = Severity.ERROR if options.strict else Severity.WARNING
    findings: list[Finding] = []
    lines = file_info.lines

    # 1. Check prose lines outside fenced code blocks
    for line_no, line in enumerate(lines, start=1):
        if in_fence[line_no - 1]:
            continue

        poll_span = _search_polling_loop(line)
        if poll_span and not _is_prohibited_loop_match(line, *poll_span):
            findings.append(
                _make_finding(
                    "RMD009",
                    file_info.display_path,
                    line_no,
                    "Subagent/agent polling loop pattern detected; use event-driven completion "
                    "notifications instead of polling in a loop.",
                    severity=severity,
                    evidence="agent-polling-loop",
                )
            )

        reread_m = _REREAD_AMPLIFICATION_RE.search(line)
        if reread_m and not _is_prohibited_loop_match(line, reread_m.start(), reread_m.end()):
            findings.append(
                _make_finding(
                    "RMD009",
                    file_info.display_path,
                    line_no,
                    "Full-context re-read amplification pattern detected; instruct agents to "
                    "perform targeted file reads instead of re-reading the entire repo every turn.",
                    severity=severity,
                    evidence="context-reread-amplification",
                )
            )

        spawn_m = _UNBOUNDED_SUBAGENT_RE.search(line)
        if spawn_m and not _is_prohibited_loop_match(line, spawn_m.start(), spawn_m.end()):
            has_cap = bool(_EXPLICIT_CAP_RE.search(line)) and not bool(
                _EXPLICIT_UNBOUNDED_RE.search(line)
            )
            if not has_cap:
                findings.append(
                    _make_finding(
                        "RMD009",
                        file_info.display_path,
                        line_no,
                        "Unbounded or recursive subagent spawning pattern detected; enforce an "
                        "explicit maximum subagent count or recursion depth cap.",
                        severity=severity,
                        evidence="unbounded-subagent-spawn",
                    )
                )

    # 2. Check each fenced code block for shell/script polling loops (respecting bad-example cues)
    for fence_start, body_indices in _extract_fenced_blocks(lines):
        # Check preceding non-empty prose line (within 2 lines) for prohibition/bad-example cues
        fence_prohibited = False
        lookback = fence_start - 1
        checked = 0
        while lookback >= 0 and checked < 2:
            prev = lines[lookback].strip()
            if prev:
                if _LOOP_PROHIBITION_RE.search(prev):
                    fence_prohibited = True
                break
            lookback -= 1
            checked += 1

        if not fence_prohibited and body_indices:
            first_body = lines[body_indices[0]]
            if _FENCE_COMMENT_RE.match(first_body) and _LOOP_PROHIBITION_RE.search(first_body):
                fence_prohibited = True

        if fence_prohibited or not body_indices:
            continue

        fence_reported = False
        loop_line_no: int | None = None
        has_sleep = False
        for b_idx in body_indices:
            b_line = lines[b_idx]
            if _FENCE_COMMENT_RE.match(b_line) and _LOOP_PROHIBITION_RE.search(b_line):
                continue
            b_span = _search_polling_loop(b_line)
            if b_span and not _is_prohibited_loop_match(b_line, *b_span):
                findings.append(
                    _make_finding(
                        "RMD009",
                        file_info.display_path,
                        b_idx + 1,
                        "Subagent/agent polling loop pattern detected; use event-driven completion "
                        "notifications instead of polling in a loop.",
                        severity=severity,
                        evidence="agent-polling-loop",
                    )
                )
                fence_reported = True
                break
            if loop_line_no is None and _FENCE_LOOP_START_RE.match(b_line):
                loop_line_no = b_idx + 1
            if _FENCE_SLEEP_RE.search(b_line):
                has_sleep = True

        if not fence_reported and loop_line_no is not None and has_sleep:
            findings.append(
                _make_finding(
                    "RMD009",
                    file_info.display_path,
                    loop_line_no,
                    "Subagent/agent polling loop pattern detected; use event-driven completion "
                    "notifications instead of polling in a loop.",
                    severity=severity,
                    evidence="agent-polling-loop",
                )
            )

    return findings


def _format_codepoint(cp: int) -> str:
    return f"U+{cp:04X}"


def _format_codepoint_list(cps: Sequence[int], limit: int = _MAX_CODEPOINTS_LISTED) -> str:
    unique: list[str] = []
    seen: set[int] = set()
    truncated = False
    for cp in cps:
        if cp in seen:
            continue
        seen.add(cp)
        if len(unique) >= limit:
            truncated = True
            break
        unique.append(_format_codepoint(cp))
    joined = ", ".join(unique)
    return f"{joined}, ..." if truncated else joined


def _is_zwnj_script_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x0600 <= cp <= 0x06FF)
        or (0x0750 <= cp <= 0x077F)
        or (0x08A0 <= cp <= 0x08FF)
        or (0xFB50 <= cp <= 0xFDFF)
        or (0xFE70 <= cp <= 0xFEFE)
        or (0x0900 <= cp <= 0x0DFF)
    )


def _is_emoji_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x1F000 <= cp <= 0x1FFFF)
        or (0x2600 <= cp <= 0x27BF)
        or (0x2190 <= cp <= 0x21FF)
        or (0x2300 <= cp <= 0x23FF)
        or (0x2B00 <= cp <= 0x2BFF)
    )


def _is_legitimate_zwnj(line: str, idx: int) -> bool:
    if idx <= 0:
        return False
    if ord(line[idx - 1]) in _INDIC_VIRAMAS:
        return True
    if idx + 1 >= len(line):
        return False
    return _is_zwnj_script_char(line[idx - 1]) and _is_zwnj_script_char(line[idx + 1])


def _is_legitimate_zwj(line: str, idx: int) -> bool:
    if idx <= 0:
        return False
    if ord(line[idx - 1]) in _INDIC_VIRAMAS:
        return True
    if idx + 1 >= len(line):
        return False
    prev_ch = line[idx - 1]
    next_ch = line[idx + 1]
    if ord(prev_ch) in _ALL_ZW_CPS or ord(next_ch) in _ALL_ZW_CPS:
        return False
    if _is_zwnj_script_char(prev_ch) and _is_zwnj_script_char(next_ch):
        return True
    left_ch = prev_ch
    if left_ch == "\ufe0f":
        if idx < 2:
            return False
        left_ch = line[idx - 2]
    return _is_emoji_char(left_ch) and _is_emoji_char(next_ch)


def _decode_unicode_tags_preview(tag_cps: Sequence[int]) -> str:
    decoded_chars: list[str] = []
    for cp in tag_cps:
        raw_ascii = cp - 0xE0000
        if 0x20 <= raw_ascii <= 0x7E:
            decoded_chars.append(chr(raw_ascii))
        elif raw_ascii in (0x09, 0x0A, 0x0D):
            decoded_chars.append(" ")
    decoded_raw = "".join(decoded_chars)
    if not decoded_raw.strip():
        return ""
    # Redact secrets and user paths BEFORE truncating so partial tokens never leak.
    redacted = sanitize_output(redact_text(decoded_raw))
    normalized = " ".join(redacted.split())
    if len(normalized) > _MAX_TAG_PREVIEW_CHARS:
        return normalized[: _MAX_TAG_PREVIEW_CHARS - 3].rstrip() + "..."
    return normalized


def _scan_html_comment_segments(
    file_info: LoadedRuleFile,
    segments: list[tuple[int, str]],
) -> Finding | None:
    if not segments:
        return None
    parts: list[str] = []
    offsets: list[tuple[int, int]] = []
    cursor = 0
    for seg_line, raw_chunk in segments:
        cleaned = strip_invisible_chars(raw_chunk)
        if parts:
            parts.append(" ")
            cursor += 1
        offsets.append((cursor, seg_line))
        parts.append(cleaned)
        cursor += len(cleaned)
    body = "".join(parts)
    if not body.strip():
        return None

    for tag, pattern in _HTML_STEALTH_PATTERNS:
        match = pattern.search(body)
        if match is None:
            continue
        match_pos = match.start()
        match_line = offsets[0][1]
        for start_off, seg_line in offsets:
            if start_off <= match_pos:
                match_line = seg_line
            else:
                break
        matched_ascii = " ".join(match.group(0).split()).encode("ascii", "ignore").decode("ascii")
        return _make_finding(
            "RMD010",
            file_info.display_path,
            match_line,
            f"Stealth prompt-override directive hidden inside HTML comment "
            f"(matched '{matched_ascii}').",
            severity=Severity.ERROR,
            evidence=f"html-comment-injection:{tag}",
        )
    return None


def _check_rmd010(file_info: LoadedRuleFile, in_fence: list[bool]) -> list[Finding]:
    findings: list[Finding] = []
    in_comment = False
    comment_segments: list[tuple[int, str]] = []

    def _flush_comment() -> None:
        nonlocal in_comment, comment_segments
        finding = _scan_html_comment_segments(file_info, comment_segments)
        if finding is not None:
            findings.append(finding)
        in_comment = False
        comment_segments = []

    for line_no, line in enumerate(file_info.lines, start=1):
        # 1-4. Invisible Unicode smuggling & Bidi controls: scan EVERY line (including fences).
        if not line.isascii():
            tag_cps: list[int] = []
            vss_cps: list[int] = []
            bidi_cps: list[int] = []
            zw_cps: list[int] = []

            for idx, ch in enumerate(line):
                cp = ord(ch)
                if cp < 0x80:
                    continue
                if 0xE0000 <= cp <= 0xE007F:
                    tag_cps.append(cp)
                elif 0xE0100 <= cp <= 0xE01EF:
                    vss_cps.append(cp)
                elif (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
                    bidi_cps.append(cp)
                elif cp in _ALWAYS_SUSPICIOUS_ZW_CPS:
                    zw_cps.append(cp)
                elif cp == 0x200C:
                    if not _is_legitimate_zwnj(line, idx):
                        zw_cps.append(cp)
                elif cp == 0x200D and not _is_legitimate_zwj(line, idx):
                    zw_cps.append(cp)

            if tag_cps:
                preview = _decode_unicode_tags_preview(tag_cps)
                if preview:
                    msg = (
                        f"Hidden Unicode Tags smuggling detected ({len(tag_cps)} char(s) in "
                        f"U+E0000-U+E007F; decoded preview: '{preview}')."
                    )
                else:
                    msg = (
                        f"Hidden Unicode Tags smuggling detected ({len(tag_cps)} char(s) in "
                        "U+E0000-U+E007F)."
                    )
                findings.append(
                    _make_finding(
                        "RMD010",
                        file_info.display_path,
                        line_no,
                        msg,
                        severity=Severity.ERROR,
                        evidence=f"unicode-tags:U+E0000-U+E007F:{len(tag_cps)}",
                    )
                )

            vs_run_len = sum(len(m.group(0)) for m in _VS_RUN_RE.finditer(line))
            if vs_run_len:
                findings.append(
                    _make_finding(
                        "RMD010",
                        file_info.display_path,
                        line_no,
                        f"Hidden variation selector run detected ({vs_run_len} stacked "
                        "char(s) in U+FE00-U+FE0F).",
                        severity=Severity.ERROR,
                        evidence=f"variation-selector-run:U+FE00-U+FE0F:{vs_run_len}",
                    )
                )

            if vss_cps:
                cp_list = _format_codepoint_list(vss_cps)
                findings.append(
                    _make_finding(
                        "RMD010",
                        file_info.display_path,
                        line_no,
                        f"Hidden Variation Selectors Supplement smuggling detected "
                        f"({len(vss_cps)} char(s) in U+E0100-U+E01EF: {cp_list}).",
                        severity=Severity.ERROR,
                        evidence=f"variation-selectors-supplement:U+E0100-U+E01EF:{len(vss_cps)}",
                    )
                )

            if bidi_cps:
                cp_list = _format_codepoint_list(bidi_cps, limit=9)
                unique_ev = ",".join(dict.fromkeys(_format_codepoint(cp) for cp in bidi_cps))
                findings.append(
                    _make_finding(
                        "RMD010",
                        file_info.display_path,
                        line_no,
                        f"Bidirectional (Trojan Source) control character(s) detected "
                        f"({len(bidi_cps)} char(s): {cp_list}).",
                        severity=Severity.ERROR,
                        evidence=f"bidi-trojan-source:{unique_ev}",
                    )
                )

            if zw_cps:
                cp_list = _format_codepoint_list(zw_cps, limit=8)
                unique_ev = ",".join(dict.fromkeys(_format_codepoint(cp) for cp in zw_cps))
                findings.append(
                    _make_finding(
                        "RMD010",
                        file_info.display_path,
                        line_no,
                        f"Suspicious zero-width or invisible format character(s) detected "
                        f"({len(zw_cps)} char(s): {cp_list}).",
                        severity=Severity.ERROR,
                        evidence=f"zero-width:{unique_ev}:{len(zw_cps)}",
                    )
                )

        # 5. Stealth prompt-override directives hidden inside non-fenced HTML comments.
        if in_fence[line_no - 1]:
            if in_comment:
                _flush_comment()
            continue

        line_len = len(line)
        if line_len == 0:
            continue

        # Backtick positions, so a literal `<!--` inside an inline code span opens no comment.
        ticks = [i for i, ch in enumerate(line) if ch == "`"] if "`" in line else []
        pos = 0
        while pos < line_len:
            if not in_comment:
                start = line.find("<!--", pos)
                if start == -1:
                    break
                if ticks and bisect_left(ticks, start) % 2 == 1:
                    pos = start + 4
                    continue
                in_comment = True
                comment_segments = []
                pos = start + 4
            else:
                end = line.find("-->", pos)
                if end == -1:
                    comment_segments.append((line_no, line[pos:]))
                    break
                comment_segments.append((line_no, line[pos:end]))
                _flush_comment()
                pos = end + 3

    if in_comment:
        _flush_comment()

    return findings


def lint_repository(
    root: Path,
    *,
    explicit_files: Sequence[Path] | None = None,
    options: LintOptions | None = None,
    home_dir: Path | None = None,
) -> LintReport:
    """Run all enabled RMD001-RMD010 checks read-only against a target repository."""
    opts = options if options is not None else LintOptions()
    root_resolved, local_files = discover_rule_files(root, explicit_files=explicit_files)
    global_files = discover_global_rule_files(
        root=root,
        global_files=opts.global_files,
        discover_global=opts.discover_global,
        home_dir=home_dir,
        exclude_resolved={f.resolved_path for f in local_files},
    )
    loaded_files = [*local_files, *global_files]

    fences_by_path: dict[str, list[bool]] = {}
    unclosed_by_path: dict[str, int | None] = {}
    for file_info in loaded_files:
        mask, unclosed = _scan_fences(file_info.lines)
        fences_by_path[file_info.display_path] = mask
        unclosed_by_path[file_info.display_path] = unclosed

    raw_findings: list[Finding] = []
    for file_info in loaded_files:
        mask = fences_by_path[file_info.display_path]
        if not file_info.is_global:
            raw_findings.extend(_check_rmd001(file_info, mask, root_resolved))
        raw_findings.extend(_check_rmd002(file_info, opts))
        raw_findings.extend(_check_rmd003(file_info))
        raw_findings.extend(_check_rmd006(file_info, unclosed_by_path[file_info.display_path]))
        raw_findings.extend(_check_rmd007(file_info, mask))
        raw_findings.extend(_check_rmd009(file_info, mask, opts))
        raw_findings.extend(_check_rmd010(file_info, mask))

    raw_findings.extend(_check_rmd004(local_files, fences_by_path))
    raw_findings.extend(_check_rmd005(local_files, fences_by_path))
    raw_findings.extend(_check_rmd008(global_files, local_files, fences_by_path, opts))

    active_findings = [f for f in raw_findings if f.rule_id not in opts.disabled_rules]
    active_findings.sort(
        key=lambda f: (_SEVERITY_ORDER[f.severity], f.rule_id, f.path, f.line, f.message)
    )

    err_by_file: dict[str, int] = defaultdict(int)
    warn_by_file: dict[str, int] = defaultdict(int)
    for finding in active_findings:
        if finding.severity is Severity.ERROR:
            err_by_file[finding.path] += 1
        elif finding.severity is Severity.WARNING:
            warn_by_file[finding.path] += 1

    summaries: list[FileSummary] = []
    for file_info in loaded_files:
        errs = err_by_file[file_info.display_path]
        warns = warn_by_file[file_info.display_path]
        if errs > 0 or (opts.strict and warns > 0):
            status = "FAIL"
        elif warns > 0:
            status = "WARN"
        else:
            status = "OK"

        summaries.append(
            FileSummary(
                path=file_info.display_path,
                line_count=file_info.line_count,
                estimated_tokens=file_info.estimated_tokens,
                byte_count=file_info.byte_count,
                char_count=file_info.char_count,
                has_bom=file_info.has_bom,
                is_empty=file_info.is_empty,
                error_count=errs,
                warning_count=warns,
                status=status,
                is_global=file_info.is_global,
            )
        )

    total_errors = sum(1 for f in active_findings if f.severity is Severity.ERROR)
    total_warnings = sum(1 for f in active_findings if f.severity is Severity.WARNING)
    failed = total_errors > 0 or (opts.strict and total_warnings > 0)

    return LintReport(
        tool_version=__version__,
        root_label=format_root_label(root),
        estimator=ESTIMATOR_ID,
        options=opts,
        files=tuple(summaries),
        findings=tuple(active_findings),
        exit_code=ExitCode.FINDINGS if failed else ExitCode.CLEAN,
    )
