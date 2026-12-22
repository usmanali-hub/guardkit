"""Blocked-content guard: configurable term list, word-boundary matching.

Word boundaries mean "malware" does not fire inside "malwarebytes" and
"exploit" does not fire inside "exploitable" -- the false positives a
plain substring blocklist produces. Multi-word terms match across single
spaces. Matching is case-insensitive; there is no stemming, so plurals
and leetspeak variants are the caller's responsibility to list.
"""

from __future__ import annotations

import re

from .types import Span, Verdict, allow

DEFAULT_TERMS = [
    "malware",
    "ransomware",
    "phishing kit",
    "credential stuffing",
    "password dump",
    "exploit kit",
    "keylogger",
    "botnet",
]


class BlockedContentGuard:
    """Block (default) or redact texts containing a listed term."""

    name = "blocked"

    def __init__(self, terms: list[str] | None = None, action: str = "block"):
        if action not in ("block", "redact"):
            raise ValueError(f"action must be 'block' or 'redact', got {action!r}")
        self.terms = list(DEFAULT_TERMS if terms is None else terms)
        if not self.terms or any(not t.strip() for t in self.terms):
            raise ValueError("terms must be a non-empty list of non-empty strings")
        self.action = action
        self._patterns = [
            (term, re.compile(r"\b" + re.escape(term.strip()).replace(r"\ ", r"\s+") + r"\b",
                              re.IGNORECASE))
            for term in self.terms
        ]

    def check(self, text: str) -> Verdict:
        spans: list[Span] = []
        reasons: list[str] = []
        for term, pattern in self._patterns:
            for match in pattern.finditer(text):
                spans.append(Span(match.start(), match.end(), "blocked_term", match.group()))
                reasons.append(f"blocked_term:{term}")
        if not spans:
            return allow(self.name)
        spans.sort(key=lambda s: s.start)
        if self.action == "block":
            return Verdict(self.name, "block", reasons, spans)
        redacted = text
        for span in reversed(spans):
            redacted = redacted[: span.start] + "[REDACTED_TERM]" + redacted[span.end :]
        return Verdict(self.name, "redact", reasons, spans, redacted_text=redacted)
