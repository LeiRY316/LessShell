"""精确 span 评分。"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable


def _key(span: dict[str, Any], label_agnostic: bool) -> tuple[Any, ...]:
    base = (span["start"], span["end"])
    return base if label_agnostic else (*base, span["kind"])


def compute_span_metrics(
    gold_records: Iterable[dict[str, Any]],
    pred_records: Iterable[dict[str, Any]],
    label_agnostic: bool = False,
) -> dict[str, Any]:
    gold_by_id = {record["segment_id"]: record for record in gold_records}
    pred_by_id = {record["segment_id"]: record for record in pred_records}

    tp = fp = fn = 0
    per_kind: dict[str, Counter] = defaultdict(Counter)

    for segment_id, gold_record in gold_by_id.items():
        pred_record = pred_by_id.get(segment_id, {"spans": []})
        gold = Counter(_key(span, label_agnostic) for span in gold_record["spans"])
        pred = Counter(_key(span, label_agnostic) for span in pred_record["spans"])

        matched = gold & pred
        tp += sum(matched.values())
        fp += sum((pred - gold).values())
        fn += sum((gold - pred).values())

        if not label_agnostic:
            for span in gold_record["spans"]:
                key = _key(span, False)
                per_kind[span["kind"]]["tp"] += matched.get(key, 0)
                per_kind[span["kind"]]["fn"] += max(gold[key] - matched.get(key, 0), 0)
            for span in pred_record["spans"]:
                key = _key(span, False)
                per_kind[span["kind"]]["fp"] += max(pred[key] - gold.get(key, 0), 0)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    kind_metrics: dict[str, dict[str, float | int]] = {}
    for kind, counts in per_kind.items():
        kind_tp = counts["tp"]
        kind_fp = counts["fp"]
        kind_fn = counts["fn"]
        kind_precision = kind_tp / (kind_tp + kind_fp) if kind_tp + kind_fp else 0.0
        kind_recall = kind_tp / (kind_tp + kind_fn) if kind_tp + kind_fn else 0.0
        kind_f1 = (
            2 * kind_precision * kind_recall / (kind_precision + kind_recall)
            if kind_precision + kind_recall
            else 0.0
        )
        kind_metrics[kind] = {
            "tp": kind_tp,
            "fp": kind_fp,
            "fn": kind_fn,
            "precision": kind_precision,
            "recall": kind_recall,
            "f1": kind_f1,
        }

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "per_kind": kind_metrics,
    }
