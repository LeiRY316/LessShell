#!/usr/bin/env python3
"""构建 M2b 最终划分候选，保留开发划分与 034 独立评测集不变。

候选策略：
- train：seed 及 002-053，共 3000 条；
- reserve：054-055，共 200 条；
- validation：056-060，共 500 条；
- blind：默认 061-063，共 300 条；可用 --blind-batch 指定重新生成的批次；

脚本只读取 data/interim/normalized/，写入独立候选目录，不覆盖现有
data/processed/train.jsonl、validation.jsonl、test.jsonl。
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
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

SPLIT_NAMES = ("train", "validation", "blind", "reserve")
TARGET_COUNTS = {"train": 3000, "validation": 500, "blind": 300, "reserve": 200}
DEFAULT_BLIND_BATCHES = {
    "syn-20261222-061",
    "syn-20261222-062",
    "syn-20261222-063",
}
V2_BLIND_BATCHES = {
    "syn-20261222-064",
    "syn-20261222-065",
    "syn-20261222-066",
}
BATCH_PATTERN = re.compile(r"syn-\d{8}-(\d+)$")


def split_for_batch(batch_id: str, blind_batches: set[str] | None = None) -> str:
    """按批次编号返回候选划分；评测集和未知批次一律拒绝。"""

    if blind_batches and batch_id in blind_batches:
        return "blind"
    if batch_id == "syn-20261219-seed":
        return "train"
    if batch_id == "syn-20261221-034":
        raise ValueError(f"批次 {batch_id} 是独立评测集，不得进入 M2b 候选划分")
    match = BATCH_PATTERN.fullmatch(batch_id)
    if match is None:
        raise ValueError(f"无法识别批次 ID：{batch_id}")
    number = int(match.group(1))
    if 2 <= number <= 53:
        return "train"
    if 54 <= number <= 55:
        return "reserve"
    if 56 <= number <= 60:
        return "validation"
    if 61 <= number <= 63:
        return "blind"
    raise ValueError(f"批次 {batch_id} 不在 M2b 候选策略内")


def assign_components(
    components: list[dict[str, Any]], blind_batches: set[str] | None = None
) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]]:
    """将隔离组件整体分配到候选划分，禁止组件跨划分。"""

    assignment: dict[str, str] = {}
    splits: dict[str, list[dict[str, Any]]] = {name: [] for name in SPLIT_NAMES}
    for component in components:
        destinations = {
            split_for_batch(batch_id, blind_batches) for batch_id in component["provenance_ids"]
        }
        if len(destinations) != 1:
            raise ValueError(
                "隔离组件跨越候选划分，必须重新规划："
                f"{component['provenance_ids']} -> {sorted(destinations)}"
            )
        destination = destinations.pop()
        assignment[component["id"]] = destination
        splits[destination].extend(component["records"])
    return assignment, splits


def check_isolation(splits: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """检查四个候选划分之间的 ID、模板、来源和具体值隔离。"""

    fields = {
        "segment_ids": {
            name: {record["segment_id"] for record in splits[name]}
            for name in SPLIT_NAMES
        },
        "template_families": {
            name: {record["meta"].get("template_family") for record in splits[name]}
            for name in SPLIT_NAMES
        },
        "provenance_ids": {
            name: {SPLITS.provenance_key(record) for record in splits[name]}
            for name in SPLIT_NAMES
        },
        "cred_values": {
            name: set().union(*(SPLITS.record_values(record) for record in splits[name]))
            for name in SPLIT_NAMES
        },
    }
    overlaps: dict[str, list[list[str]]] = {}
    for field, sets in fields.items():
        found = []
        for left_index, left in enumerate(SPLIT_NAMES):
            for right in SPLIT_NAMES[left_index + 1 :]:
                shared = sets[left] & sets[right]
                if shared:
                    found.append([left, right, sorted(shared)[:20]])
        overlaps[field] = found
    if any(overlaps.values()):
        raise ValueError(f"M2b 候选划分存在泄漏：{overlaps}")
    return overlaps


def quota_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """补充训练准入所需的负样本与困难正例统计。"""

    quotas = Counter(record["meta"].get("quota_category", "missing") for record in records)
    total = len(records)
    # 项目负样本口径：没有具体 cred_value 的记录，包括 safe_negative、
    # unresolved_reference 与默认无值的 adversarial_mixed。
    negative_records = sum(
        not any(span["kind"] == "cred_value" for span in record["spans"])
        for record in records
    )
    concrete_negative_records = sum(
        not any(
            span["kind"] in {"cred_value", "unresolved_reference"}
            for span in record["spans"]
        )
        for record in records
    )
    return {
        "quota_categories": dict(quotas),
        "negative_records": negative_records,
        "negative_ratio": negative_records / total if total else 0.0,
        "concrete_negative_records": concrete_negative_records,
        "concrete_negative_ratio": concrete_negative_records / total if total else 0.0,
        "unresolved_records": quotas["unresolved_reference"],
        "hard_positive_records": quotas["hard_positive"],
    }


def build_candidate(
    output_dir: Path,
    ledger_path: Path,
    overwrite: bool = False,
    blind_batches: set[str] | None = None,
) -> dict[str, Any]:
    input_paths = sorted((ROOT / "data/interim/normalized").glob("*.jsonl"))
    if not input_paths:
        raise ValueError("没有找到已验收规范化数据")

    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    input_hashes: dict[str, str] = {}
    for path in input_paths:
        input_hashes[str(path.relative_to(ROOT))] = SPLITS.file_sha256(path)
        for record in SPLITS.read_jsonl(path):
            segment_id = record["segment_id"]
            if segment_id in seen_ids:
                raise ValueError(f"segment_id 重复：{segment_id}")
            seen_ids.add(segment_id)
            records.append(record)

    # 自定义 blind（v2）替代默认 061-063；默认复现 v1 时则排除 064-066。
    # 两组历史 blind 不能同时进入同一候选，否则 blind 会变成 600 条。
    excluded_batches = DEFAULT_BLIND_BATCHES if blind_batches else V2_BLIND_BATCHES
    records = [
        record
        for record in records
        if SPLITS.provenance_key(record) not in excluded_batches
    ]

    components = SPLITS.build_components(records)
    assignment, splits = assign_components(components, blind_batches)
    counts = {name: len(rows) for name, rows in splits.items()}
    if counts != TARGET_COUNTS:
        raise ValueError(f"候选划分条数不符合目标：{counts} != {TARGET_COUNTS}")

    isolation = check_isolation(splits)
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise ValueError(f"输出目录非空，请显式使用 --overwrite：{output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in SPLIT_NAMES:
        SPLITS.write_jsonl(output_dir / f"{name}.jsonl", sorted(splits[name], key=lambda row: row["segment_id"]))

    ledger = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "candidate_pending_manual_blind_review",
        "policy": {
            "train": "syn-20261219-seed plus syn-20261219-002 through syn-20261221-053",
            "reserve": "syn-20261222-054 through syn-20261222-055",
            "validation": "syn-20261222-056 through syn-20261222-060",
            "blind": ", ".join(sorted(blind_batches))
            if blind_batches
            else "syn-20261222-061 through syn-20261222-063",
            "excluded_batches": sorted(excluded_batches),
            "excluded_evaluation": ["data/evaluation/syn-20261221-034.jsonl"],
        },
        "input_files": input_hashes,
        "records": len(records),
        "target_counts": TARGET_COUNTS,
        "counts": counts,
        "components": [
            {
                "component_id": component["id"],
                "assigned_split": assignment[component["id"]],
                "record_count": component["record_count"],
                "provenance_ids": component["provenance_ids"],
                "template_families": component["template_families"],
            }
            for component in components
        ],
        "splits": {
            name: {**SPLITS.summarize(rows), **quota_summary(rows)}
            for name, rows in splits.items()
        },
        "isolation": {
            "strategy": "provenance components merged by shared template_family and exact cred_value",
            "overlaps": isolation,
            "passed": True,
        },
        "blind_review": {
            "required": True,
            "status": "pending_manual_review",
            "records": counts["blind"],
        },
    }
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(
        json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return ledger


def main() -> None:
    parser = argparse.ArgumentParser(description="构建 M2b 3000/500/300/200 最终划分候选")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/processed/m2b-candidate")
    parser.add_argument(
        "--ledger", type=Path, default=ROOT / "data/splits/m2b-candidate-ledger.json"
    )
    parser.add_argument("--overwrite", action="store_true", help="允许覆盖非空候选输出目录")
    parser.add_argument(
        "--blind-batch",
        nargs="+",
        help="自定义 blind 来源批次；用于 v2 等重新生成的盲测候选",
    )
    args = parser.parse_args()

    blind_batches = set(args.blind_batch) if args.blind_batch else None
    ledger = build_candidate(
        args.output_dir, args.ledger, overwrite=args.overwrite, blind_batches=blind_batches
    )
    print(
        json.dumps(
            {
                "status": ledger["status"],
                "records": ledger["records"],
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
