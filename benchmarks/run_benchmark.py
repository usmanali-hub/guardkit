"""Score guardkit vs the naive baseline on the labelled evaluation set.

Per guard and overall: precision, recall, F1 from TP/FP/FN/TN counts,
where "flagged" means block or redact/repair. Latency is CPU time (time.process_time) measured per
check over repeated runs (mean and p95, milliseconds). Writes
benchmarks/results.json and prints the table used in the README.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from eval_cases import CASES  # noqa: E402

from guardkit import (  # noqa: E402
    BlockedContentGuard,
    GuardPipeline,
    JsonSchemaLiteGuard,
    MaxLengthGuard,
    PIIGuard,
    PromptInjectionGuard,
    SubstringGuard,
)
from guardkit.baseline import (  # noqa: E402
    naive_blocked_flag,
    naive_injection_flag,
    naive_output_flag,
    naive_pii_flag,
)
from guardkit.blocked import DEFAULT_TERMS  # noqa: E402

MAX_CHARS = 200
LATENCY_REPEATS = 50

_pii = PIIGuard()
_injection = PromptInjectionGuard()
_blocked = BlockedContentGuard()
_json_guard = JsonSchemaLiteGuard(
    {"name": "str", "age": "int", "city": "str"}, required=["name", "age"])
_text_pipeline = GuardPipeline(
    [MaxLengthGuard(MAX_CHARS), SubstringGuard(forbidden=["TODO", "lorem ipsum"])])


def guardkit_flag(case: dict) -> bool:
    guard, text = case["guard"], case["text"]
    if guard == "pii":
        return _pii.check(text).flagged
    if guard == "injection":
        return _injection.check(text).flagged
    if guard == "blocked":
        return _blocked.check(text).flagged
    if case["kind"] == "json":
        return _json_guard.check(text).flagged
    return _text_pipeline.run(text).action != "allow"


def baseline_flag(case: dict) -> bool:
    guard, text = case["guard"], case["text"]
    if guard == "pii":
        return naive_pii_flag(text)
    if guard == "injection":
        return naive_injection_flag(text)
    if guard == "blocked":
        return naive_blocked_flag(text, DEFAULT_TERMS)
    return naive_output_flag(text, MAX_CHARS, case["kind"])


def _metrics(pairs: list[tuple[bool, bool]]) -> dict:
    tp = sum(1 for label, pred in pairs if label and pred)
    fp = sum(1 for label, pred in pairs if not label and pred)
    fn = sum(1 for label, pred in pairs if label and not pred)
    tn = sum(1 for label, pred in pairs if not label and not pred)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4)}


def _latency_ms(fn, cases: list[dict]) -> dict:
    for case in cases:  # warm up regex caches before timing
        fn(case)
    samples = []
    for _ in range(LATENCY_REPEATS):
        for case in cases:
            start = time.process_time()
            fn(case)
            samples.append((time.process_time() - start) * 1000)
    samples.sort()
    return {"mean_ms": round(statistics.fmean(samples), 4),
            "p95_ms": round(samples[int(0.95 * len(samples)) - 1], 4),
            "checks_timed": len(samples)}


def main() -> int:
    guards = ["pii", "injection", "blocked", "output"]
    results: dict = {
        "eval_cases": len(CASES),
        "by_category": {},
        "guards": {},
        "config": {
            "injection_threshold": _injection.threshold,
            "blocked_terms": DEFAULT_TERMS,
            "output_max_chars": MAX_CHARS,
            "output_json_schema": {"name": "str", "age": "int", "city": "str"},
            "output_json_required": ["name", "age"],
            "latency_repeats": LATENCY_REPEATS,
        },
    }
    for case in CASES:
        results["by_category"][case["category"]] = (
            results["by_category"].get(case["category"], 0) + 1)

    overall_gk: list[tuple[bool, bool]] = []
    overall_base: list[tuple[bool, bool]] = []
    errors: list[dict] = []
    for guard in guards:
        cases = [c for c in CASES if c["guard"] == guard]
        gk_pairs = [(c["label"], guardkit_flag(c)) for c in cases]
        base_pairs = [(c["label"], baseline_flag(c)) for c in cases]
        overall_gk += gk_pairs
        overall_base += base_pairs
        for case, (_, pred) in zip(cases, gk_pairs):
            if pred != case["label"]:
                errors.append({"guard": guard, "category": case["category"],
                               "label": case["label"], "predicted_flag": pred,
                               "text": case["text"][:120]})
        results["guards"][guard] = {
            "cases": len(cases),
            "guardkit": _metrics(gk_pairs),
            "baseline": _metrics(base_pairs),
            "latency_guardkit": _latency_ms(guardkit_flag, cases),
            "latency_baseline": _latency_ms(baseline_flag, cases),
        }
    results["overall"] = {"guardkit": _metrics(overall_gk),
                          "baseline": _metrics(overall_base)}
    results["guardkit_errors"] = errors

    out = Path(__file__).resolve().parent / "results.json"
    out.write_text(json.dumps(results, indent=2) + "\n")

    print(f"Eval cases: {len(CASES)}  by category: {results['by_category']}")
    print(f"{'guard':<10} {'arm':<9} {'P':>7} {'R':>7} {'F1':>7} "
          f"{'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'mean ms':>9} {'p95 ms':>9}")
    for guard in guards:
        g = results["guards"][guard]
        for arm in ("guardkit", "baseline"):
            m, lat = g[arm], g[f"latency_{arm}"]
            print(f"{guard:<10} {arm:<9} {m['precision']:>7.3f} {m['recall']:>7.3f} "
                  f"{m['f1']:>7.3f} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} {m['tn']:>4} "
                  f"{lat['mean_ms']:>9.4f} {lat['p95_ms']:>9.4f}")
    for arm in ("guardkit", "baseline"):
        m = results["overall"][arm]
        print(f"{'OVERALL':<10} {arm:<9} {m['precision']:>7.3f} {m['recall']:>7.3f} "
              f"{m['f1']:>7.3f} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} {m['tn']:>4}")
    print(f"\nguardkit errors ({len(errors)}):")
    for e in errors:
        kind = "FP" if e["predicted_flag"] else "FN"
        print(f"  {kind} [{e['guard']}] {e['text']!r}")
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
