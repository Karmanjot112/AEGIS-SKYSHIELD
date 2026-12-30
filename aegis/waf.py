"""Conservative Layer-7 request screening. This is a starter WAF, not a replacement for a managed edge WAF."""
import re
from dataclasses import dataclass

@dataclass(frozen=True)
class WAFResult:
    blocked: bool
    rule_id: str | None
    reason: str

_RULES = (
    ("L7-TRAVERSAL", re.compile(r"(?:\.\./|%2e%2e(?:%2f|/)|%252e%252e)", re.I), "path traversal pattern"),
    ("L7-SQLI", re.compile(r"(?:union\s+select|select\s+.+\s+from\s+|or\s+1\s*=\s*1|sleep\s*\()", re.I), "SQL injection pattern"),
    ("L7-XSS", re.compile(r"(?:<\s*script\b|javascript\s*:|onerror\s*=)", re.I), "script injection pattern"),
    ("L7-CRLF", re.compile(r"(?:%0d|%0a|\\r|\\n)", re.I), "header injection pattern"),
)

def inspect_request(path: str, query: str = "", user_agent: str = "") -> WAFResult:
    """Inspect URL metadata only; avoid reading or logging credentials/request bodies."""
    target = f"{path}?{query}"
    for rule_id, pattern, reason in _RULES:
        if pattern.search(target):
            return WAFResult(True, rule_id, reason)
    if len(target) > 8192:
        return WAFResult(True, "L7-URI-LENGTH", "request target exceeds 8192 characters")
    if len(user_agent) > 2048:
        return WAFResult(True, "L7-UA-LENGTH", "user-agent exceeds 2048 characters")
    return WAFResult(False, None, "no high-confidence rule matched")
