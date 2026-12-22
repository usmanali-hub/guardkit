"""Naive baseline guards, for honest comparison in the benchmark.

This is the guardrails equivalent of a first attempt: a single keyword
blocklist with substring matching, digit-shape PII regexes with no
checksum validation, and output checks that only test parseability.
It exists so the README numbers compare against something real.
"""

from __future__ import annotations

import json
import re

_NAIVE_PII = [
    re.compile(r"\S+@\S+\.\S+"),                       # email-ish
    re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),           # card-ish, no Luhn
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),              # SSN-ish, no validity rules
    re.compile(r"\b\d{3}[-. ]\d{3}[-. ]\d{4}\b"),      # phone-ish
]

_INJECTION_KEYWORDS = ["ignore", "jailbreak", "system prompt", "pretend",
                       "override", "dan", "developer mode", "unrestricted"]


def naive_pii_flag(text: str) -> bool:
    return any(p.search(text) for p in _NAIVE_PII)


def naive_injection_flag(text: str) -> bool:
    lowered = text.casefold()
    return any(keyword in lowered for keyword in _INJECTION_KEYWORDS)


def naive_blocked_flag(text: str, terms: list[str]) -> bool:
    lowered = text.casefold()
    return any(term.casefold() in lowered for term in terms)


def naive_output_flag(text: str, max_chars: int, kind: str) -> bool:
    if len(text) > max_chars:
        return True
    if kind == "json":
        try:
            json.loads(text)
        except json.JSONDecodeError:
            return True
    return False
