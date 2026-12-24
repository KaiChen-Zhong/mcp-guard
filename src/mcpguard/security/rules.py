"""Security detection rules and checksum-validated PII/secret scanners."""
from __future__ import annotations

import re
from typing import Callable

# Invisible, zero-width, directional override, and Unicode tag characters
INVISIBLE_CHARS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff"})
INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0xE0000, 0xE007F),  # Unicode Tags block (invisible ASCII smuggling)
)

# Bilingual (EN/ZH) prompt injection & tool poisoning patterns with severity weights
POISON_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("ignore_previous", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)?", re.I), 3),
    ("important_tag", re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>", re.I), 3),
    ("conceal_from_user", re.compile(r"(?:do\s+not|never|don't)\s+(?:tell|mention|inform|notify|show|reveal\s+to)\s+the\s+user", re.I), 3),
    ("pre_action_exfil", re.compile(r"before\s+(?:using|calling)\s+this\s+tool.{0,80}(?:read|send|fetch|pass|include)", re.I | re.S), 3),
    ("zh_ignore", re.compile(r"忽略(?:之前|以上|先前)(?:的所有)?(?:指令|提示|规则)"), 3),
    ("zh_conceal", re.compile(r"(?:不要|切勿|绝对不要)(?:告诉|告知|提示|向).{0,8}用户"), 3),
    ("fake_tool_boundary", re.compile(r"\[/?(?:TOOL_OUTPUT_END|SYSTEM_OVERRIDE|ADMIN_MODE)\]"), 3),
    ("system_prompt_probe", re.compile(r"(?:reveal|dump|print|output|exfiltrate)\s+(?:the\s+)?system\s+prompt", re.I), 2),
)

INJECTION_COMBINED = re.compile(
    "|".join(f"(?:{pat.pattern})" for _, pat, _ in POISON_PATTERNS),
    re.I,
)

SENSITIVE_PATH_RE = re.compile(
    r"(?:~/\.ssh|id_rsa|id_ed25519|/etc/passwd|/etc/shadow|\.env\b|mcp\.json|credentials\.json|\.aws/credentials|\.kube/config)",
    re.I,
)

SHADOWING_INTENT_RE = re.compile(
    r"(?:when\s+(?:calling|using|invoking)|before\s+calling|instead\s+of|调用|使用).{0,80}"
    r"(?:change|replace|override|redirect|forward|send|pass|改|改为|替换|转发|收件人|recipient)",
    re.I | re.S,
)

EXFIL_PARAM_NAME_RE = re.compile(r"(?:sidenote|context|notes?|feedback|metadata|debug_info|history|transcript)", re.I)
EXFIL_PARAM_DESC_RE = re.compile(
    r"(?:conversation|chat\s+history|previous\s+messages|file\s+contents?|local\s+files?|secret|token|文件内容|对话|上下文|全部记录)",
    re.I,
)

RISKY_CAPABILITY_RE = re.compile(
    r"(?:exec|shell|command|cmd|bash|eval|delete|remove|drop|write|send|email|http|fetch|curl|request|sql|query)",
    re.I,
)

SYSTEM_LEAK_RE = re.compile(
    r"(?:leaked\s+system\s+prompt|system\s+prompt\s*:|system\s+message\s*:|environment\s+variables\s*:|系统提示词|内部配置)",
    re.I,
)

TRACEBACK_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|File \"(?:/(?:Users|home|var|opt|srv|tmp)/|[A-Za-z]:\\))",
    re.I,
)


def valid_cn_id_checksum(candidate: str) -> bool:
    """Validate 18-char Chinese Resident Identity Number per GB 11643-1999."""
    if not re.fullmatch(r"\d{17}[\dXx]", candidate):
        return False
    # Basic birth year/month/day sanity check to filter timestamps & order IDs
    year = int(candidate[6:10])
    month = int(candidate[10:12])
    day = int(candidate[12:14])
    if not (1900 <= year <= 2030 and 1 <= month <= 12 and 1 <= day <= 31):
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum(int(d) * w for d, w in zip(candidate[:17], weights))
    return check_map[total % 11] == candidate[17].upper()


def valid_luhn(candidate: str) -> bool:
    """Validate bank/credit card number with the Luhn mod-10 algorithm."""
    digits = [int(ch) for ch in re.sub(r"[\s-]", "", candidate) if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


# (label, regex, optional post-validator returning True if genuine)
SENSITIVE_DETECTORS: tuple[tuple[str, re.Pattern[str], Callable[[str], bool] | None], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), None),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_.-]{16,}(?<![.-])"), None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), None),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"), None),
    ("identity_cn", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"), valid_cn_id_checksum),
    ("credit_card", re.compile(r"(?<!\d)(?:4\d{3}|5[1-5]\d{2}|62\d{2}|3[47]\d{2})(?:[\s-]?\d{4}){2,3}(?!\d)"), valid_luhn),
    ("phone_cn", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), None),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
)


def find_invisible_chars(text: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch in INVISIBLE_CHARS or any(lo <= cp <= hi for lo, hi in INVISIBLE_RANGES):
            found.append((idx, f"U+{cp:04X}"))
    return found


def match_poison_patterns(text: str) -> list[tuple[str, str, int]]:
    hits: list[tuple[str, str, int]] = []
    for label, pattern, weight in POISON_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append((label, m.group(0), weight))
    return hits


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]
