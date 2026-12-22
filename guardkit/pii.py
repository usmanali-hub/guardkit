"""PII detection and redaction: email, phone, payment card, SSN, IBAN.

Regex-based, with checksum validation where one exists (Luhn for cards,
mod-97 for IBANs, area-number rules for SSNs) to cut false positives on
order numbers and other digit strings that merely look sensitive.
"""

from __future__ import annotations

import re

from .types import Span, Verdict, allow

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# 13-19 digits, optionally grouped with single spaces or dashes.
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SSN = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
# Phones must carry structure: a country code, parentheses, or separators.
# Bare digit runs are deliberately not treated as phone numbers.
_PHONE = re.compile(
    r"\+\d{1,3}(?:[ .-]?\d){6,14}\b"
    r"|(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}\b"
)

# Lower number wins when spans overlap (a card number also contains
# phone-shaped substrings; the card interpretation is the right one).
_PRIORITY = {"credit_card": 0, "iban": 1, "ssn": 2, "email": 3, "phone": 4}

_PLACEHOLDER = {
    "email": "[REDACTED_EMAIL]",
    "phone": "[REDACTED_PHONE]",
    "credit_card": "[REDACTED_CARD]",
    "ssn": "[REDACTED_SSN]",
    "iban": "[REDACTED_IBAN]",
}

ALL_TYPES = frozenset(_PLACEHOLDER)


def luhn_valid(digits: str) -> bool:
    """True if a digit string passes the Luhn checksum."""
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_valid(candidate: str) -> bool:
    compact = candidate.replace(" ", "")
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(c, 36)) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    # SSA assignment rules: area 000, 666, and 900-999 are never issued;
    # group 00 and serial 0000 are never issued either.
    a = int(area)
    return a not in (0, 666) and a < 900 and group != "00" and serial != "0000"


class PIIGuard:
    """Detect PII and either redact it (default) or block the text."""

    name = "pii"

    def __init__(self, action: str = "redact", types: set[str] | None = None):
        if action not in ("redact", "block"):
            raise ValueError(f"action must be 'redact' or 'block', got {action!r}")
        chosen = set(types) if types is not None else set(ALL_TYPES)
        unknown = chosen - ALL_TYPES
        if unknown:
            raise ValueError(f"unknown PII types: {sorted(unknown)}")
        self.action = action
        self.types = chosen

    def _find(self, text: str) -> list[Span]:
        found: list[Span] = []
        if "credit_card" in self.types:
            for m in _CARD.finditer(text):
                digits = re.sub(r"\D", "", m.group())
                if luhn_valid(digits):
                    found.append(Span(m.start(), m.end(), "credit_card", m.group()))
        if "iban" in self.types:
            for m in _IBAN.finditer(text):
                if _iban_valid(m.group()):
                    found.append(Span(m.start(), m.end(), "iban", m.group()))
        if "ssn" in self.types:
            for m in _SSN.finditer(text):
                if _ssn_valid(m.group(1), m.group(2), m.group(3)):
                    found.append(Span(m.start(), m.end(), "ssn", m.group()))
        if "email" in self.types:
            for m in _EMAIL.finditer(text):
                found.append(Span(m.start(), m.end(), "email", m.group()))
        if "phone" in self.types:
            for m in _PHONE.finditer(text):
                found.append(Span(m.start(), m.end(), "phone", m.group()))
        # Resolve overlaps: highest priority (then longest) span wins.
        found.sort(key=lambda s: (_PRIORITY[s.kind], -(s.end - s.start), s.start))
        kept: list[Span] = []
        for span in found:
            if any(span.start < k.end and k.start < span.end for k in kept):
                continue
            kept.append(span)
        return sorted(kept, key=lambda s: s.start)

    def check(self, text: str) -> Verdict:
        spans = self._find(text)
        if not spans:
            return allow(self.name)
        reasons = [f"pii:{s.kind}" for s in spans]
        if self.action == "block":
            return Verdict(self.name, "block", reasons, spans,
                           metadata={"counts": _counts(spans)})
        redacted = text
        for span in reversed(spans):
            redacted = redacted[: span.start] + _PLACEHOLDER[span.kind] + redacted[span.end :]
        return Verdict(self.name, "redact", reasons, spans,
                       redacted_text=redacted, metadata={"counts": _counts(spans)})


def _counts(spans: list[Span]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for span in spans:
        counts[span.kind] = counts.get(span.kind, 0) + 1
    return counts
