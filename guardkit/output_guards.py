"""Output guards: length, required/forbidden substrings, JSON-schema-lite.

The JSON guard returns repair-or-reject verdicts: mechanical problems
(code fences, prose around the object, a numeric string where a number
belongs, extra keys when not allowed) are repaired and returned as a
``redact`` verdict carrying the cleaned JSON; missing required keys,
unparseable text, and wrong-typed values that cannot be coerced safely
are ``block``. Repairs are always named in ``reasons`` -- never silent.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .types import Span, Verdict, allow

_TYPE_NAMES = {"str": str, "int": int, "float": float, "bool": bool,
               "list": list, "dict": dict}


class MaxLengthGuard:
    """Block, or truncate (redact verdict), output over a character cap."""

    name = "output_length"

    def __init__(self, max_chars: int, action: str = "block"):
        if max_chars < 1:
            raise ValueError("max_chars must be >= 1")
        if action not in ("block", "truncate"):
            raise ValueError(f"action must be 'block' or 'truncate', got {action!r}")
        self.max_chars = max_chars
        self.action = action

    def check(self, text: str) -> Verdict:
        if len(text) <= self.max_chars:
            return allow(self.name, metadata={"length": len(text)})
        reason = f"too_long:{len(text)}>{self.max_chars}"
        span = Span(self.max_chars, len(text), "overflow", text[self.max_chars :])
        if self.action == "block":
            return Verdict(self.name, "block", [reason], [span],
                           metadata={"length": len(text)})
        return Verdict(self.name, "redact", [reason + ":truncated"], [span],
                       redacted_text=text[: self.max_chars],
                       metadata={"length": len(text)})


class SubstringGuard:
    """Require some substrings and forbid others in model output."""

    name = "output_substrings"

    def __init__(self, required: list[str] | None = None,
                 forbidden: list[str] | None = None,
                 case_sensitive: bool = False):
        self.required = list(required or [])
        self.forbidden = list(forbidden or [])
        self.case_sensitive = case_sensitive

    def check(self, text: str) -> Verdict:
        haystack = text if self.case_sensitive else text.casefold()
        reasons: list[str] = []
        spans: list[Span] = []
        for needle in self.required:
            probe = needle if self.case_sensitive else needle.casefold()
            if probe not in haystack:
                reasons.append(f"missing_required:{needle}")
        for needle in self.forbidden:
            probe = needle if self.case_sensitive else needle.casefold()
            start = haystack.find(probe)
            if start >= 0:
                reasons.append(f"forbidden_present:{needle}")
                spans.append(Span(start, start + len(needle), "forbidden", needle))
        if reasons:
            return Verdict(self.name, "block", reasons, spans)
        return allow(self.name)


def _type_ok(value: Any, type_name: str) -> bool:
    if type_name == "bool":
        return isinstance(value, bool)
    if type_name == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "float":
        return (isinstance(value, (int, float))
                and not isinstance(value, bool))
    return isinstance(value, _TYPE_NAMES[type_name])


def _coerce(value: Any, type_name: str) -> tuple[bool, Any]:
    """Safe mechanical coercions only; anything ambiguous fails."""
    try:
        if type_name == "int" and isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
            return True, int(value)
        if type_name == "float" and isinstance(value, str) and re.fullmatch(
                r"-?\d+(?:\.\d+)?", value.strip()):
            return True, float(value)
        if type_name == "str" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True, str(value)
        if type_name == "bool" and isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return True, value.strip().lower() == "true"
    except ValueError:
        return False, value
    return False, value


class JsonSchemaLiteGuard:
    """Validate a JSON object against required keys and field types.

    ``schema`` maps field name to a type name ("str", "int", "float",
    "bool", "list", "dict"). ``required`` defaults to every schema key.
    With ``repair=True`` (default) fixable problems return a ``redact``
    verdict whose ``redacted_text`` is the cleaned JSON; otherwise any
    problem blocks.
    """

    name = "output_json"

    def __init__(self, schema: dict[str, str], required: list[str] | None = None,
                 allow_extra: bool = False, repair: bool = True):
        unknown = set(schema.values()) - set(_TYPE_NAMES)
        if unknown:
            raise ValueError(f"unknown type names: {sorted(unknown)}")
        self.schema = dict(schema)
        self.required = list(schema) if required is None else list(required)
        missing = set(self.required) - set(schema)
        if missing:
            raise ValueError(f"required keys not in schema: {sorted(missing)}")
        self.allow_extra = allow_extra
        self.repair = repair

    def _parse(self, text: str) -> tuple[Any, list[str]]:
        repairs: list[str] = []
        candidate = text.strip()
        fence = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", candidate, re.DOTALL)
        if fence:
            candidate = fence.group(1)
            repairs.append("stripped_code_fence")
        try:
            return json.loads(candidate), repairs
        except json.JSONDecodeError:
            pass
        start, end = candidate.find("{"), candidate.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(candidate[start : end + 1])
                repairs.append("extracted_json_object")
                return parsed, repairs
            except json.JSONDecodeError:
                pass
        return None, repairs

    def check(self, text: str) -> Verdict:
        parsed, repairs = self._parse(text)
        if parsed is None:
            return Verdict(self.name, "block", ["invalid_json"])
        if not isinstance(parsed, dict):
            return Verdict(self.name, "block", ["json_not_object"])
        problems: list[str] = []
        obj = dict(parsed)
        for key in self.required:
            if key not in obj:
                problems.append(f"missing_key:{key}")
        for key, type_name in self.schema.items():
            if key not in obj:
                continue
            if _type_ok(obj[key], type_name):
                continue
            ok, coerced = _coerce(obj[key], type_name)
            if ok:
                obj[key] = coerced
                repairs.append(f"coerced:{key}->{type_name}")
            else:
                problems.append(f"wrong_type:{key}:expected_{type_name}")
        extra = [k for k in obj if k not in self.schema]
        if extra and not self.allow_extra:
            for key in extra:
                del obj[key]
            repairs.append("dropped_extra_keys:" + ",".join(sorted(extra)))
        if problems:
            return Verdict(self.name, "block", problems + repairs)
        if repairs:
            if not self.repair:
                return Verdict(self.name, "block", ["repair_disabled"] + repairs)
            return Verdict(self.name, "redact", repairs,
                           redacted_text=json.dumps(obj, sort_keys=True),
                           metadata={"repaired": True})
        return allow(self.name)
