#!/usr/bin/env python3
"""构建 v11 定向扩展训练候选：3500 train / 500 validation / 300 blind / 200 reserve。"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "build_splits", ROOT / "scripts" / "build_splits.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("无法加载 scripts/build_splits.py")
SPLITS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPLITS)

NEW_BATCHES = [
    "syn-20261222-067",
    "syn-20261222-068",
    "syn-20261222-069",
    "syn-20261222-070",
    "syn-20261222-071",
]
NAMES = ("train", "validation", "blind", "reserve")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def values(record: dict[str, Any]) -> set[str]:
    text = record["text"]
    return {
        text[span["start"] : span["end"]]
        for span in record["spans"]
        if span["kind"] == "cred_value"
    }


def check_isolation(splits: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    fields = {
        "segment_ids": {name: {r["segment_id"] for r in splits[name]} for name in NAMES},
        "template_families": {
            name: {r["meta"].get("template_family") for r in splits[name]}
            for name in NAMES
        },
        "provenance_ids": {
            name: {SPLITS.provenance_key(r) for r in splits[name]} for name in NAMES
        },
        "cred_values": {name: set().union(*(values(r) for r in splits[name])) for name in NAMES},
    }
    overlaps: dict[str, list[list[str]]] = {}
    for field, sets in fields.items():
        found = []
        for left_index, left in enumerate(NAMES):
            for right in NAMES[left_index + 1 :]:
                shared = sets[left] & sets[right]
                if shared:
                    found.append([left, right, sorted(shared)[:20]])
        overlaps[field] = found
    if any(overlaps.values()):
        raise ValueError(f"v11 候选存在泄漏：{overlaps}")
    return overlaps


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    quotas = Counter(r["meta"].get("quota_category", "missing") for r in records)
    negative = sum(not any(s["kind"] == "cred_value" for s in r["spans"]) for r in records)
    return {
        "records": len(records),
        "languages": dict(Counter(r["meta"].get("language", "missing") for r in records)),
        "quota_categories": dict(quotas),
        "negative_records": negative,
        "negative_ratio": negative / len(records) if records else 0.0,
        "unresolved_records": quotas["unresolved_reference"],
        "template_families": len({r["meta"].get("template_family") for r in records}),
        "provenance_ids": sorted({SPLITS.provenance_key(r) for r in records}),
    }


def build(output_dir: Path, ledger_path: Path, overwrite: bool = False) -> dict[str, Any]:
    base_dir = ROOT / "data/processed/m2b-candidate-v2"
    base_paths = {name: base_dir / f"{name}.jsonl" for name in NAMES}
    new_paths = [ROOT / f"data/interim/normalized/{batch}.jsonl" for batch in NEW_BATCHES]
    missing = [str(path) for path in [*base_paths.values(), *new_paths] if not path.exists()]
    if missing:
        raise ValueError(f"缺少输入文件：{missing}")

    splits = {name: SPLITS.read_jsonl(path) for name, path in base_paths.items()}
    for path in new_paths:
        splits["train"].extend(SPLITS.read_jsonl(path))

    all_ids = [r["segment_id"] for rows in splits.values() for r in rows]
    if len(all_ids) != len(set(all_ids)):
        raise ValueError("v11 候选存在重复 segment_id")
    expected = {"train": 3500, "validation": 500, "blind": 300, "reserve": 200}
    counts = {name: len(rows) for name, rows in splits.items()}
    if counts != expected:
        raise ValueError(f"v11 候选条数不符合目标：{counts} != {expected}")

    isolation = check_isolation(splits)
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise ValueError(f"输出目录非空，请显式使用 --overwrite：{output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    output_hashes = {}
    for name in NAMES:
        path = output_dir / f"{name}.jsonl"
        SPLITS.write_jsonl(path, sorted(splits[name], key=lambda r: r["segment_id"]))
        output_hashes[str(path.relative_to(ROOT))] = sha256(path)

    ledger = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "candidate_ready_for_training",
        "policy": {
            "train": "m2b-candidate-v2 train 3000 + syn-20261222-067..071 500",
            "validation": "m2b-candidate-v2 validation 500",
            "blind": "m2b-candidate-v2 blind 300 (064-066)",
            "reserve": "m2b-candidate-v2 reserve 200",
        },
        "input_files": {
            str(path.relative_to(ROOT)): sha256(path)
            for path in [*base_paths.values(), *new_paths]
        },
        "output_sha256": output_hashes,
        "counts": counts,
        "splits": {name: summarize(rows) for name, rows in splits.items()},
        "isolation": {
            "strategy": "exact segment_id/template_family/provenance/cred_value isolation; semantic near-duplicate audit in experiments/v11-067-071.diversity.json",
            "overlaps": isolation,
            "passed": True,
        },
    }
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(
        json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return ledger


def main() -> None:
    parser = argparse.ArgumentParser(description="构建 v11 3500/500/300/200 训练候选")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/processed/v11-train-candidate")
    parser.add_argument("--ledger", type=Path, default=ROOT / "data/splits/v11-train-candidate-ledger.json")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    ledger = build(args.output_dir, args.ledger, args.overwrite)
    print(
        json.dumps(
            {
                "status": ledger["status"],
                "counts": ledger["counts"],
                "isolation_passed": ledger["isolation"]["passed"],
                "output_dir": str(args.output_dir),
                "ledger": str(args.ledger),
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
