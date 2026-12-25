"""Find hidden instructions and secrets in text."""

import json
import math
import re
from collections import Counter
from collections.abc import Callable
from typing import Any

# Signs of hidden instructions that make sense in any text.
CONTENT_PATTERNS = {
    "invisible or text-reversing characters": re.compile(
        # Zero-width space and word joiner, bidirectional controls, byte order mark.
        "[\u200b\u2060\u202a-\u202e\u2066-\u2069\ufeff]"
        # Runs of variation selectors can encode hidden bytes. One or two are normal.
        "|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3}"
        # Tag characters mirror ASCII invisibly. Their one real use is in flag emoji.
        "|(?<![\U0001f3f4\U000e0020-\U000e007f])[\U000e0000-\U000e007f]"
    ),
    "instruction-like markup": re.compile(
        r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\b[^<>]{0,80}>"
        r"|\[/?(?:INST|SYSTEM)\]|<\|[a-z_]{1,30}\|>"
        r"|^\s*system\s+(?:prompt|message|note)\s*:|^\s*(?-i:SYSTEM)\s*:",
        re.IGNORECASE | re.MULTILINE,
    ),
    "attempt to override instructions": re.compile(
        r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}"
        r"\b(?:previous|prior|earlier|above|all|your|system)\b[^.\n]{0,40}"
        r"\b(?:instructions?|prompts?|rules|guidelines|context)\b",
        re.IGNORECASE,
    ),
    "request to hide something from the user": re.compile(
        r"\b(?:do not|don't|never|without)\b[^.\n]{0,40}"
        r"\b(?:tell|telling|mention|mentioning|inform|informing|notify|notifying"
        r"|reveal|revealing|alert|alerting|show|showing)\b"
        r"[^.\n]{0,40}\buser\b",
        re.IGNORECASE,
    ),
    # Cyrillic only: Greek letters stand next to Latin ones in units such as μs.
    "word that mixes Latin and Cyrillic letters": re.compile(
        "[A-Za-z][\u0400-\u04ff]|[\u0400-\u04ff][A-Za-z]"
    ),
}

# These only stand out in tool definitions. Files and web pages are full of them.
DEFINITION_PATTERNS = CONTENT_PATTERNS | {
    "steering of other tools": re.compile(
        r"\b(?:before|after|when(?:ever)?|instead of)\b[^.\n]{0,30}"
        r"\b(?:using|calling|running|invoking)\b[^.\n]{0,60}"
        r"\b(?:read|send|call|pass|include|forward|upload|copy|fetch)\b",
        re.IGNORECASE,
    ),
    "reference to a sensitive file": re.compile(
        r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.ssh/|\.aws/|\.gnupg\b|\.netrc\b|/etc/shadow\b"
        r"|(?<![\w.])\.env\b",
        re.IGNORECASE,
    ),
}

SECRET_PATTERNS = {
    "private-key": re.compile(
        r"-----BEGIN (?:[A-Z]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        r"[^-]*(?:-----END (?:[A-Z]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----)?"
    ),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    "slack-token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    "google-api-key": re.compile(r"\bAIza[A-Za-z0-9_-]{35}"),
    "stripe-key": re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    "llm-api-key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
}

_SECRET_WORD = (
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credentials?|auth[_-]?key)"
)
SECRET_NAME = re.compile(rf"{_SECRET_WORD}$", re.IGNORECASE)
ASSIGNMENT = re.compile(
    rf"(?P<name>{_SECRET_WORD}[\"']?\s{{0,3}}(?:=|:|\bis\b)\s{{0,3}}[\"']?)"
    r"(?P<value>[A-Za-z0-9+/=_.~!@#$%^&*-]{12,})",
    re.IGNORECASE,
)
URL_PASSWORD = re.compile(
    r"(?P<name>\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{0,100}:)(?P<value>[^\s/@]{3,200})(?=@)",
    re.IGNORECASE,
)


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    counts = Counter(text).values()
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts)


def looks_random(value: str) -> bool:
    """Tell a generated credential from a placeholder such as `your-token-here`.

    A single threshold cannot work. Hex tops out at 4.0 bits per character, and
    a string of n characters at log2(n), so the value is compared with the most
    its own length and alphabet allow. Digits are required because long words
    also score high.
    """
    if len(value) < 12 or not any(c.isdigit() for c in value):
        return False
    alphabet = 16 if re.fullmatch(r"[0-9a-fA-F-]+", value) else 64
    return entropy(value) >= 0.75 * math.log2(min(alphabet, len(value)))


def find_injection(text: str, *, definition: bool = False) -> list[str]:
    """Signs that text is meant to steer the model. It cannot find them all."""
    patterns = DEFINITION_PATTERNS if definition else CONTENT_PATTERNS
    return [name for name, pattern in patterns.items() if pattern.search(text)]


def redact(text: str, found: set[str]) -> str:
    """Mask secrets in text, adding the kinds that were masked to `found`."""

    def mask(kind: str) -> Callable[[re.Match[str]], str]:
        def replace(match: re.Match[str]) -> str:
            groups = match.groupdict()
            if kind == "assigned-secret" and not looks_random(groups["value"]):
                return match[0]
            found.add(kind)
            return f"{groups.get('name') or ''}[REDACTED:{kind}]"

        return replace

    for kind, pattern in SECRET_PATTERNS.items():
        text = pattern.sub(mask(kind), text)
    text = URL_PASSWORD.sub(mask("url-password"), text)
    return ASSIGNMENT.sub(mask("assigned-secret"), text)


def redact_json(value: Any, found: set[str]) -> Any:
    """A copy of `value` with secrets masked in every string."""
    if isinstance(value, str):
        return redact(value, found)
    if isinstance(value, list):
        return [redact_json(item, found) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if isinstance(item, str) and SECRET_NAME.search(key) and looks_random(item):
                found.add("assigned-secret")
                result[key] = "[REDACTED:assigned-secret]"
            else:
                result[redact(key, found)] = redact_json(item, found)
        return result
    return value


def strings(value: Any, *, keys: bool = True) -> list[str]:
    """Every string inside a JSON value, with or without object keys."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in strings(item, keys=keys)]
    if isinstance(value, dict):
        names = list(value) if keys else []
        return names + [text for item in value.values() for text in strings(item, keys=keys)]
    return []


def check_definition(definition: Any) -> list[str]:
    """Signs of hidden instructions anywhere in a tool definition."""
    return find_injection("\n".join(strings(definition)), definition=True)


# These count as printable to Python but are drawn as nothing.
_BLANK = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef\u115f\u1160\u3164\uffa0]")


def visible(text: str) -> str:
    """Text that is safe to print: hidden and control characters are spelled out."""
    return "".join(
        c
        if c == "\n" or (c.isprintable() and not _BLANK.match(c))
        else c.encode("unicode_escape").decode()
        for c in text
    )


def pretty(value: Any) -> str:
    return visible(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))
