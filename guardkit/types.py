"""Structured verdict types shared by every guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Action = Literal["allow", "block", "redact"]


@dataclass(frozen=True)
class Span:
    """A character span in the checked text that triggered a guard."""

    start: int
    end: int
    kind: str
    text: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"start": self.start, "end": self.end, "kind": self.kind, "text": self.text}


@dataclass
class Verdict:
    """Result of one guard check.

    ``action`` is ``allow`` (pass unchanged), ``block`` (reject), or
    ``redact`` (pass only as ``redacted_text``). ``reasons`` are short
    machine-readable strings, ``spans`` locate the triggering text where
    that makes sense, and ``score`` carries guard-specific severity
    (for example the injection rule score; 0.0 when not applicable).
    """

    guard: str
    action: Action
    reasons: list[str] = field(default_factory=list)
    spans: list[Span] = field(default_factory=list)
    redacted_text: str | None = None
    score: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.action != "block"

    @property
    def flagged(self) -> bool:
        return self.action != "allow"

    def as_dict(self) -> dict[str, Any]:
        return {
            "guard": self.guard,
            "action": self.action,
            "reasons": list(self.reasons),
            "spans": [s.as_dict() for s in self.spans],
            "redacted_text": self.redacted_text,
            "score": self.score,
            "metadata": dict(self.metadata),
        }


def allow(guard: str, **kwargs: Any) -> Verdict:
    return Verdict(guard=guard, action="allow", **kwargs)
