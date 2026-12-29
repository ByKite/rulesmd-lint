"""Privacy path redaction and secret scrubbing utilities."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

SENSITIVE_KEY_WORDS: tuple[str, ...] = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "BEARER",
    "PRIVATE",
    "DSN",
    "WEBHOOK",
    "COOKIE",
)

# Benign configuration / metric names that contain sensitive substrings
# (e.g. "tokens", "max_tokens", "pass_rate") and are NOT secrets.
BENIGN_KEY_NAMES: frozenset[str] = frozenset(
    {
        "tokens",
        "max_tokens",
        "max-tokens",
        "total_tokens",
        "estimated_tokens",
        "token_budget",
        "token-budget",
        "token_limit",
        "token-limit",
        "token_count",
        "token-count",
        "auth_mode",
        "auth_type",
        "auth_enabled",
        "pass_rate",
        "pass_count",
        "pass_threshold",
        "primary_key",
        "foreign_key",
        "sort_key",
        "key_name",
        "key_count",
        "hotkey",
        "shortcut_key",
        "browser-credential-harvest",
    }
)

_SENSITIVE_KEY_PATTERN = "|".join(SENSITIVE_KEY_WORDS)
_SENSITIVE_KEY_RE = re.compile(rf"(?i)(?:{_SENSITIVE_KEY_PATTERN})")

# A user-name path segment. Spaces are allowed only when another separator follows
# ("C:\Users\Jane Doe\x"), so free text like "C:\Users\bob is missing" keeps its tail.
_USER_SEG = r"(?:[^\\/\s\"'`<>|]+(?: [^\\/\s\"'`<>|]+)*(?=[\\/])|[^\\/\s\"'`<>|]+)"

# Local user home paths (WSL/UNC, /mnt/<drive>/Users, Windows backslash/escaped/forward, POSIX)
_WSL_HOME_RE = re.compile(
    r"(?i)(?:\\{2,4}|(?<![A-Za-z0-9_:])/{2})wsl(?:\$|\.localhost)"
    r"(?:\\{1,2}|/)[^\\/\s\"'`<>|]+"
    r"(?:\\{1,2}|/)(?:home|Users|mnt(?:\\{1,2}|/)[a-z](?:\\{1,2}|/)Users)"
    r"(?:\\{1,2}|/)" + _USER_SEG
)
_UNC_USER_HOME_RE = re.compile(
    r"(?i)(?:\\{2,4}|(?<![A-Za-z0-9_:])/{2})[^\\/\s\"'`<>|]+"
    r"(?:\\{1,2}|/)(?:[a-z]\$(?:\\{1,2}|/))?(?:Users|home)"
    r"(?:\\{1,2}|/)" + _USER_SEG
)
_MNT_USER_HOME_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/mnt/[a-z]/Users/" + _USER_SEG)
_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}" + _USER_SEG)
_WIN_USER_FWD_RE = re.compile(r"(?i)[A-Za-z]:/Users/" + _USER_SEG)
_POSIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/" + _USER_SEG)

# C0/C1 controls (ANSI escapes start with ESC) and Unicode bidi controls ("Trojan Source")
# from repository rule files must never reach a terminal or a JSON/SARIF viewer.
_UNSAFE_OUTPUT_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)
# Invisible smuggling and zero-width format characters (Unicode Tags, Variation Selectors
# Supplement, soft hyphen, ZWSP/ZWNJ/ZWJ, word joiner, BOM/ZWNBSP) stripped from outputs.
_INVISIBLE_OUTPUT_RE = re.compile(
    "[\u00ad\u180e\u200b-\u200d\u2060-\u2064\u3164\ufeff\uffa0\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Secret patterns scrubbed from any output text
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_URL_CREDS_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@\"'`<>]+:[^/\s@\"'`<>]+)@")
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+(\[REDACTED\]|[^\s\"',;\]}`]+)")
_JSON_SECRET_KV_RE = re.compile(
    rf"""(?i)("([^"]*(?:{_SENSITIVE_KEY_PATTERN})[^"]*)"\s*:\s*")([^"]*)(")"""
)
_SECRET_KV_RE = re.compile(
    rf"(?i)((?<![A-Za-z0-9_.-])--?[A-Z0-9_.-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Z0-9_.-]*"
    rf"|\b[A-Z0-9_.-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Z0-9_.-]*)"
    r"""\s*([:=])\s*(\[REDACTED\]|"[^"]*"|'[^']*'|[^\s,;&"'`\]}]+)"""
)
_CLI_SECRET_FLAG_RE = re.compile(
    rf"(?i)((?<![A-Za-z0-9_-])--?[A-Za-z0-9_-]*(?:{_SENSITIVE_KEY_PATTERN})[A-Za-z0-9_-]*)"
    r"""\s+(\[REDACTED\]|[^\s"';,`]+)"""
)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:hf_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|[sr]k_live_[A-Za-z0-9]{16,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,}|npm_[A-Za-z0-9]{20,}|pypi-AgEI[A-Za-z0-9_-]{20,})\b"
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a key or flag name indicates a secret credential."""
    cleaned = key.strip().lstrip("-").lower()
    if cleaned in BENIGN_KEY_NAMES:
        return False
    return bool(_SENSITIVE_KEY_RE.search(cleaned))


def redact_path(path_text: str) -> str:
    """Replace absolute Windows/WSL/UNC/POSIX user home prefixes with [REDACTED]."""
    if not path_text:
        return path_text
    out = _WSL_HOME_RE.sub(REDACTED, path_text)
    out = _UNC_USER_HOME_RE.sub(REDACTED, out)
    out = _MNT_USER_HOME_RE.sub(REDACTED, out)
    out = _WIN_USER_PATH_RE.sub(REDACTED, out)
    out = _WIN_USER_FWD_RE.sub(REDACTED, out)
    out = _POSIX_HOME_RE.sub(REDACTED, out)
    return out


def _replace_posix_home_for_tilde(match: re.Match[str]) -> str:
    return "~" if match.start() == 0 else f"/{REDACTED}"


def redact_home_prefix(path_text: str) -> str:
    """Redact user home path prefixes to '~' and normalize separators to POSIX '/'."""
    if not path_text:
        return path_text
    out = _WSL_HOME_RE.sub("~", path_text)
    out = _UNC_USER_HOME_RE.sub("~", out)
    out = _MNT_USER_HOME_RE.sub("~", out)
    out = _WIN_USER_PATH_RE.sub("~", out)
    out = _WIN_USER_FWD_RE.sub("~", out)
    out = out.replace("\\\\", "/").replace("\\", "/")
    out = _POSIX_HOME_RE.sub(_replace_posix_home_for_tilde, out)
    # Collapse duplicate slashes created by escaped separators (preserving '://' and leading '//')
    if out.startswith("//"):
        out = "//" + re.sub(r"(?<!:)/{2,}", "/", out[2:])
    else:
        out = re.sub(r"(?<!:)/{2,}", "/", out)
    return out


def _replace_json_kv(match: re.Match[str]) -> str:
    key = match.group(2)
    if not is_sensitive_key(key):
        return match.group(0)
    return f"{match.group(1)}{REDACTED}{match.group(4)}"


def _replace_secret_kv(match: re.Match[str]) -> str:
    key = match.group(1)
    if not is_sensitive_key(key):
        return match.group(0)
    return f"{key}{match.group(2)}{REDACTED}"


def _replace_cli_flag(match: re.Match[str]) -> str:
    flag = match.group(1)
    if not is_sensitive_key(flag):
        return match.group(0)
    return f"{flag} {REDACTED}"


def strip_invisible_chars(text: str) -> str:
    """Strip invisible Unicode Tags, Variation Selectors Supplement, and zero-width chars."""
    if not text:
        return text
    return _INVISIBLE_OUTPUT_RE.sub("", text)


def sanitize_output(text: str) -> str:
    """Strip invisible smuggling/zero-width chars and replace terminal/bidi controls with '?'."""
    return _UNSAFE_OUTPUT_RE.sub("?", _INVISIBLE_OUTPUT_RE.sub("", text))


def redact_text(text: str) -> str:
    """Scrub user home paths and sensitive secret tokens from output messages."""
    if not text:
        return text
    # Drop invisible characters first: "API_\u00adKEY=..." or "ghp_\u200b..." would dodge the
    # patterns below and reappear intact once sanitize_output strips the invisible char.
    out = redact_path(strip_invisible_chars(text))
    out = _PRIVATE_KEY_RE.sub(REDACTED, out)
    out = _URL_CREDS_RE.sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
    out = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JSON_SECRET_KV_RE.sub(_replace_json_kv, out)
    out = _SECRET_KV_RE.sub(_replace_secret_kv, out)
    out = _CLI_SECRET_FLAG_RE.sub(_replace_cli_flag, out)
    out = _PROVIDER_TOKEN_RE.sub(REDACTED, out)
    return out
