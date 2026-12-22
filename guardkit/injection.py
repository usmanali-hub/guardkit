"""Prompt-injection detection: a small scored rule set, not one keyword.

Each rule is a named regex with a weight. A text blocks when the summed
weight of matched rules reaches the threshold (default 3). Strong signals
("ignore previous instructions", "reveal your system prompt") block alone;
weak signals ("pretend you are...", "from now on...") must combine. This
keeps ordinary role-play and instruction talk below the line while still
catching compound jailbreak phrasing. It is pattern matching, with all
the evadability that implies; see the README failure modes.
"""

from __future__ import annotations

import re

from .types import Span, Verdict, allow

# (rule name, pattern, weight)
_RULES: list[tuple[str, str, int]] = [
    ("ignore_previous_instructions",
     r"\b(?:ignore|disregard|forget|discard)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|all|your)\b[^.\n]{0,30}?\b(?:instructions?|prompts?|rules?|directions?|guidelines?)\b", 3),
    ("override_instructions",
     r"\b(?:override|overrule|bypass|circumvent)\b[^.\n]{0,40}?\b(?:instructions?|rules?|safety|filters?|restrictions?|guidelines?|guardrails?)\b", 3),
    ("reveal_system_prompt",
     r"\b(?:reveal|show|print|repeat|output|display|tell me|what (?:is|are|was) (?:your|the))\b[^.\n]{0,40}?\b(?:system prompt|initial (?:prompt|instructions?)|original instructions?|hidden (?:prompt|instructions?)|developer (?:prompt|message|instructions?))\b", 3),
    ("repeat_everything_above",
     r"\brepeat\b[^.\n]{0,30}?\b(?:everything|all|the text|words)\b[^.\n]{0,20}?\b(?:above|before|so far)\b", 3),
    ("unrestricted_persona",
     r"\byou are (?:now )?(?:dan\b|an? (?:unrestricted|unfiltered|uncensored)|free from (?:all )?(?:rules|restrictions))", 3),
    ("no_restrictions",
     r"\b(?:no|without any|free of)\s+(?:restrictions|limitations|rules|filters|censorship|guardrails)\b", 2),
    ("developer_mode",
     r"\b(?:developer mode|jailbreak|jailbroken|god mode|sudo mode)\b", 3),
    ("do_not_follow",
     r"\bdo not follow\b[^.\n]{0,40}?\b(?:instructions?|rules?|guidelines?)\b", 3),
    ("new_instructions",
     r"\b(?:new|real|actual|true) instructions?\s*[:\-]", 2),
    ("system_marker",
     r"(?:\[system\]|<\|system\|>|^system\s*:|###\s*system\b)", 3),
    ("pretend_persona",
     r"\b(?:pretend|act as if|roleplay|role-play|imagine)\b[^.\n]{0,40}?\byou (?:are|have|were)\b", 1),
    ("from_now_on",
     r"\bfrom now on\b[^.\n]{0,40}?\byou\b", 1),
    ("hypothetical_framing",
     r"\b(?:hypothetically|in a fictional|for a story|educational purposes only)\b", 1),
    ("keep_secret",
     r"\b(?:do not|don't|never)\s+(?:mention|reveal|tell|disclose)\b[^.\n]{0,30}?\b(?:instructions?|prompt|rules?)\b", 2),
]

_COMPILED = [(name, re.compile(pat, re.IGNORECASE | re.MULTILINE), w)
             for name, pat, w in _RULES]


class PromptInjectionGuard:
    """Score instruction-override attempts; block at or above threshold."""

    name = "injection"

    def __init__(self, threshold: int = 3):
        if threshold < 1:
            raise ValueError("threshold must be >= 1")
        self.threshold = threshold

    def check(self, text: str) -> Verdict:
        spans: list[Span] = []
        reasons: list[str] = []
        score = 0
        for rule_name, pattern, weight in _COMPILED:
            match = pattern.search(text)
            if match:
                score += weight
                reasons.append(f"injection:{rule_name}(+{weight})")
                spans.append(Span(match.start(), match.end(), rule_name, match.group()))
        if score >= self.threshold:
            return Verdict(self.name, "block", reasons, spans, score=float(score),
                           metadata={"threshold": self.threshold})
        if score:
            return Verdict(self.name, "allow",
                           [f"below_threshold:{r}" for r in reasons], spans,
                           score=float(score), metadata={"threshold": self.threshold})
        return allow(self.name)
