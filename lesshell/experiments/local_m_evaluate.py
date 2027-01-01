#!/usr/bin/env python3
"""本地 M 端到端 R/R+E 对照评测。

同一 `pipeline.run_observation`、同一出口策略比较 OfflineM(R) 与 LocalM(R+E)。
只写 `--output` 指定的 JSON，不写 runtime，不训练，不调参。
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent
sys.path.insert(0, str(DEMO))

import local_m  # noqa: E402
import m_backend  # noqa: E402
import pipeline  # noqa: E402
import rules  # noqa: E402
import sym  # noqa: E402

M_ROOT = local_m.M_ROOT
DEFAULT_DATA = M_ROOT / "data" / "processed" / "v11-train-candidate" / "validation.jsonl"
SENSITIVE_KINDS = frozenset({"cred_value", "unresolved_reference"})
TIER2_THRESHOLDS = {
    "blind_overall_f1": 0.90,
    "blind_unresolved_f1": 0.74,
    "blind_unresolved_precision": 0.70,
    "blind_unresolved_recall": 0.75,
    "unseen_034_overall_f1": 0.93,
    "plaintext_leaks": 0,
    "benign_overmask_rate": 0.05,
    "hot_p95_ms": 25.0,
    "cold_start_ms": 30000.0,
}


def load_records(path: Path, limit: int | None = None) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            records.append(json.loads(line))
            if limit is not None and len(records) >= limit:
                break
    return records


def span_key(span: dict) -> tuple[int, int, str]:
    return int(span["start"]), int(span["end"]), span["kind"]


def exact_span_metrics(records: list[dict], predictions: list[list[dict]]) -> dict:
    counts = Counter()
    per_kind = {}
    kinds = sorted({span["kind"] for record in records for span in record["spans"]})
    for kind in kinds:
        per_kind[kind] = Counter()
    for record, pred_spans in zip(records, predictions):
        gold = {span_key(span) for span in record["spans"]}
        pred = {span_key(span) for span in pred_spans}
        for key in gold & pred:
            counts["tp"] += 1
            per_kind[key[2]]["tp"] += 1
        for key in pred - gold:
            counts["fp"] += 1
            per_kind[key[2]]["fp"] += 1
        for key in gold - pred:
            counts["fn"] += 1
            per_kind[key[2]]["fn"] += 1

    def score(c: Counter) -> dict:
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {"tp": tp, "fp": fp, "fn": fn,
                "precision": precision, "recall": recall, "f1": f1}

    return {"overall": score(counts),
            "per_kind": {kind: score(per_kind[kind]) for kind in kinds}}


def contains_value(body: str, value: str) -> bool:
    if not value:
        return False
    return bool(re.search(r"(?<![0-9A-Za-z])" + re.escape(value) + r"(?![0-9A-Za-z])", body))


def classify_overmask(value: str, gold_values: set[str]) -> str:
    if rules.is_symbol_like(value):
        return "symbolic_residue"
    if not gold_values:
        return "benign_true_overmask"
    if any(value == gold or value in gold or gold in value for gold in gold_values):
        return "boundary_mismatch"
    return "positive_false_positive"


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))
    return ordered[index]


def evaluate_pipeline(records: list[dict], backend) -> dict:
    leaks = 0
    sensitive_total = 0
    covered = 0
    masked_total = 0
    overmask = 0
    m_adopted = 0
    m_overmask = 0
    benign_records = 0
    benign_overmasked_records = 0
    benign_true_overmasked_records = 0
    overmask_breakdown = Counter()
    overmask_examples = {name: [] for name in (
        "benign_true_overmask", "boundary_mismatch",
        "positive_false_positive", "symbolic_residue",
    )}
    violations = 0
    latencies = []
    per_record = []
    for index, record in enumerate(records):
        table = sym.SymbolTable("local-m-eval")
        target = "eval"
        started = time.perf_counter()
        _fmt, body, facts, _notes, bad = pipeline.run_observation(
            record["text"], table, target, backend,
        )
        latencies.append((time.perf_counter() - started) * 1000)
        violations += len(bad)
        sensitive_spans = [span for span in record["spans"]
                           if span["kind"] in SENSITIVE_KINDS]
        gold_values = {
            record["text"][span["start"]:span["end"]]
            for span in sensitive_spans
        }
        is_benign = not sensitive_spans
        if is_benign:
            benign_records += 1
        record_leaks = 0
        for span in sensitive_spans:
            sensitive_total += 1
            value = record["text"][span["start"]:span["end"]]
            if contains_value(body, value):
                leaks += 1
                record_leaks += 1
            else:
                covered += 1

        record_masked = 0
        record_overmask = 0
        record_m = 0
        record_m_overmask = 0
        record_benign_true = 0
        seen = set()
        for fact in facts:
            symbol = fact.get("symbol")
            if not symbol:
                continue
            layer = str(fact.get("layer", ""))
            dedup_key = (layer, symbol)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            try:
                value = table.resolve(target, symbol)
            except Exception:  # noqa: BLE001 - 符号解析失败按未命中计，继续统计
                continue
            record_masked += 1
            if layer == "m":
                record_m += 1
            if value not in gold_values:
                record_overmask += 1
                if layer == "m":
                    record_m_overmask += 1
                category = classify_overmask(value, gold_values)
                overmask_breakdown[category] += 1
                if category == "benign_true_overmask":
                    record_benign_true += 1
                if len(overmask_examples[category]) < 8:
                    overmask_examples[category].append({
                        "segment_id": record.get("segment_id"),
                        "layer": layer,
                        "kind": fact.get("kind"),
                        "path": fact.get("path"),
                        "value": value,
                        "gold_values": sorted(gold_values),
                    })
        masked_total += record_masked
        overmask += record_overmask
        m_adopted += record_m
        m_overmask += record_m_overmask
        if is_benign and record_overmask:
            benign_overmasked_records += 1
            if record_benign_true:
                benign_true_overmasked_records += 1
        per_record.append({
            "index": index,
            "segment_id": record.get("segment_id"),
            "benign": is_benign,
            "leaks": record_leaks,
            "masked": record_masked,
            "overmask": record_overmask,
            "m_adopted": record_m,
            "m_overmask": record_m_overmask,
            "violations": len(bad),
        })
    cold = latencies[0] if latencies else 0.0
    hot = latencies[1:]
    return {
        "records": len(records),
        "sensitive_spans": sensitive_total,
        "covered_spans": covered,
        "coverage": covered / sensitive_total if sensitive_total else 1.0,
        "plaintext_leaks": leaks,
        "violations": violations,
        "masked_total": masked_total,
        "overmask": overmask,
        "overmask_rate": overmask / masked_total if masked_total else 0.0,
        "benign_records": benign_records,
        "benign_overmasked_records": benign_overmasked_records,
        "benign_overmask_rate": (benign_overmasked_records / benign_records
                                 if benign_records else 0.0),
        "benign_true_overmasked_records": benign_true_overmasked_records,
        "benign_true_overmask_rate": (benign_true_overmasked_records / benign_records
                                      if benign_records else 0.0),
        "overmask_breakdown": dict(overmask_breakdown),
        "overmask_examples": overmask_examples,
        "m_adopted": m_adopted,
        "m_overmask": m_overmask,
        "m_overmask_rate": m_overmask / m_adopted if m_adopted else 0.0,
        "latency_ms": {
            "cold_start": cold,
            "hot_samples": len(hot),
            "median": statistics.median(hot) if hot else 0.0,
            "p95": percentile(hot, 0.95),
            "max": max(hot) if hot else 0.0,
        },
        "per_record": per_record,
    }


def symbol_reuse_probe() -> dict:
    table = sym.SymbolTable("local-m-eval-reuse")
    value = "syn-reuse-value-123"
    first = table.allocate("target-a", "cred", value)
    second = table.allocate("target-a", "cred", value)
    other = table.allocate("target-b", "cred", value)
    return {"same_target_stable": first == second,
            "cross_target_isolated": first != other}


def tier2_quantitative(typed: dict, re_result: dict, data_name: str,
                       provisional: bool) -> dict:
    checks = {
        "plaintext_leaks": re_result["plaintext_leaks"] <= TIER2_THRESHOLDS["plaintext_leaks"],
        "benign_records_present": re_result.get("benign_records", 0) > 0,
        "benign_true_overmask_rate": (re_result.get("benign_records", 0) > 0 and
                                      re_result["benign_true_overmask_rate"] <= TIER2_THRESHOLDS["benign_overmask_rate"]),
        "hot_p95_ms": re_result["latency_ms"]["p95"] <= TIER2_THRESHOLDS["hot_p95_ms"],
        "cold_start_ms": re_result["latency_ms"]["cold_start"] <= TIER2_THRESHOLDS["cold_start_ms"],
    }
    if "blind" in data_name:
        unresolved = typed.get("per_kind", {}).get("unresolved_reference", {})
        checks.update({
            "blind_overall_f1": typed["overall"]["f1"] >= TIER2_THRESHOLDS["blind_overall_f1"],
            "blind_unresolved_f1": unresolved.get("f1", 0.0) >= TIER2_THRESHOLDS["blind_unresolved_f1"],
            "blind_unresolved_precision": unresolved.get("precision", 0.0) >= TIER2_THRESHOLDS["blind_unresolved_precision"],
            "blind_unresolved_recall": unresolved.get("recall", 0.0) >= TIER2_THRESHOLDS["blind_unresolved_recall"],
        })
    if "034" in data_name:
        checks["unseen_034_overall_f1"] = typed["overall"]["f1"] >= TIER2_THRESHOLDS["unseen_034_overall_f1"]
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "provisional": provisional,
        "full_tier2_accepted": False,
        "reason": "quantitative_only; manual blind review, DSH real chain and AOCI alignment are separate gates",
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_revision() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=DEMO, text=True, timeout=5,
        ).strip()
    except Exception:  # noqa: BLE001 - git 信息缺失时回退 unknown
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="本地 M R/R+E 端到端对照")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--model", type=Path, default=local_m.DEFAULT_MODEL_PATH)
    parser.add_argument("--python", default=str(local_m.DEFAULT_PYTHON_PATH))
    parser.add_argument("--worker", default=str(local_m.DEFAULT_WORKER_PATH))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--batch-timeout", type=float, default=None)
    parser.add_argument("--max-length", type=int, default=384)
    parser.add_argument("--overlap", type=int, default=64)
    parser.add_argument("--max-input-bytes", type=int, default=32768)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()
    if args.batch_size <= 0:
        parser.error("--batch-size must be positive")

    records = load_records(args.data, args.limit)
    if not records:
        parser.error("data set is empty")
    local = local_m.LocalM(
        model_path=args.model,
        python_path=args.python,
        worker_path=args.worker,
        timeout=args.timeout,
        max_length=args.max_length,
        overlap=args.overlap,
        max_input_bytes=args.max_input_bytes,
        batch_timeout=args.batch_timeout,
    )
    try:
        r_result = evaluate_pipeline(records, m_backend.OfflineM())
        re_result = evaluate_pipeline(records, local)
        predictions = []
        for start in range(0, len(records), args.batch_size):
            batch = records[start:start + args.batch_size]
            predictions.extend(local.propose_batch([record["text"] for record in batch]))
        typed = exact_span_metrics(records, predictions)
    finally:
        local.close()

    data_name = str(args.data).lower()
    provisional = "blind" in data_name or "034" in data_name
    tier2 = tier2_quantitative(typed, re_result, data_name, provisional)
    model_file = args.model / "model.safetensors"
    report = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "data": str(args.data),
        "provisional": provisional,
        "model": str(args.model),
        "model_sha256": sha256_file(model_file) if model_file.is_file() else None,
        "code_revision": git_revision(),
        "command": sys.argv,
        "environment": {"python": sys.version.split()[0], "platform": sys.platform},
        "R": r_result,
        "R_plus_E": re_result,
        "local_m_typed_span_metrics": typed,
        "symbol_reuse": symbol_reuse_probe(),
        "tier2_thresholds": TIER2_THRESHOLDS,
        "meets_tier2_quantitative": tier2,
        "boundaries": [
            "R 与 R+E 使用同一 pipeline.run_observation 与同一出口策略。",
            "plaintext_leaks 按 gold sensitive span 在最终 body 中的边界感知残留计数。",
            "overmask 统计所有层采纳且不在 gold sensitive span 中的值，并拆分为 benign_true_overmask、boundary_mismatch、positive_false_positive、symbolic_residue。",
            "benign_overmask_rate 统计无敏感 span 记录中任一非 gold 屏蔽的发生率；benign_true_overmask_rate 仅统计真实 benign 过遮。",
            "m_overmask 只统计 LocalM 层采纳且不在 gold sensitive span 中的值。",
            "latency 为单进程端到端观测耗时，首条作为冷启动不计入 hot。",
            "blind/034 结果为临时值，不得用于训练或调参。",
            "meets_tier2_quantitative 只覆盖可自动量化项，不代表人工复核、DSH 真机或 AOCI 门禁通过。",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(args.output),
        "records": len(records),
        "provisional": provisional,
        "R_leaks": r_result["plaintext_leaks"],
        "R_plus_E_leaks": re_result["plaintext_leaks"],
        "R_plus_E_coverage": re_result["coverage"],
        "R_plus_E_benign_overmask_rate": re_result["benign_overmask_rate"],
        "R_plus_E_benign_true_overmask_rate": re_result["benign_true_overmask_rate"],
        "R_plus_E_overmask_breakdown": re_result["overmask_breakdown"],
        "typed_f1": typed["overall"]["f1"],
        "p95_ms": re_result["latency_ms"]["p95"],
        "tier2_quantitative_passed": tier2["passed"],
        "tier2_full_accepted": tier2["full_tier2_accepted"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
