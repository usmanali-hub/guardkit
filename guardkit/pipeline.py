"""Guard pipeline: run guards in order, short-circuit or collect.

Redactions feed forward: each guard sees the text as rewritten by the
guards before it, so a PII redaction upstream cannot be re-flagged (or
leaked) downstream. In ``short_circuit`` mode the first ``block`` stops
the run; in ``collect`` mode every guard runs and all verdicts return.
The aggregate action is ``block`` if any guard blocked, else ``redact``
if any guard redacted, else ``allow``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from .types import Verdict


class Guard(Protocol):
    name: str

    def check(self, text: str) -> Verdict: ...


@dataclass
class PipelineResult:
    action: str
    final_text: str
    verdicts: list[Verdict] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action != "block"

    @property
    def reasons(self) -> list[str]:
        return [f"{v.guard}:{r}" for v in self.verdicts for r in v.reasons]

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "final_text": self.final_text,
            "verdicts": [v.as_dict() for v in self.verdicts],
        }


class GuardPipeline:
    def __init__(self, guards: list[Guard], mode: str = "short_circuit"):
        if mode not in ("short_circuit", "collect"):
            raise ValueError(f"mode must be 'short_circuit' or 'collect', got {mode!r}")
        if not guards:
            raise ValueError("pipeline needs at least one guard")
        self.guards = list(guards)
        self.mode = mode

    def run(self, text: str) -> PipelineResult:
        current = text
        verdicts: list[Verdict] = []
        blocked = False
        redacted = False
        for guard in self.guards:
            verdict = guard.check(current)
            verdicts.append(verdict)
            if verdict.action == "redact" and verdict.redacted_text is not None:
                current = verdict.redacted_text
                redacted = True
            elif verdict.action == "block":
                blocked = True
                if self.mode == "short_circuit":
                    break
        action = "block" if blocked else ("redact" if redacted else "allow")
        return PipelineResult(action=action, final_text=current, verdicts=verdicts)
