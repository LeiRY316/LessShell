#!/usr/bin/env python3
"""按 provenance、模板家族和具体凭据值隔离 M 数据划分。"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class UnionFind:
    def __init__(self, items: Iterable[str]) -> None:
        self.parent = {item: item for item in items}

    def find(self, item: str) -> str:
        parent = self.parent[item]
        if parent != item:
            self.parent[item] = self.find(parent)
        return self.parent[item]

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


def provenance_key(record: dict[str, Any]) -> str:
    meta = record["meta"]
    key = meta.get("provenance_id") or meta.get("batch_id")
    if not key:
        raise ValueError(f"{record['segment_id']} 缺少 provenance_id/batch_id，无法隔离来源")
    return str(key)


def record_values(record: dict[str, Any]) -> set[str]:
    text = record["text"]
    return {
        text[span["start"] : span["end"]]
        for span in record["spans"]
        if span["kind"] == "cred_value"
    }


def build_components(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    provenance_ids = sorted({provenance_key(record) for record in records})
    union_find = UnionFind(provenance_ids)
    value_owners: dict[str, str] = {}
    family_owners: dict[str, str] = {}

    for record in records:
        owner = provenance_key(record)
        for value in record_values(record):
            if value in value_owners:
                union_find.union(owner, value_owners[value])
            else:
                value_owners[value] = owner
        family = record["meta"].get("template_family")
        if family:
            if family in family_owners:
                union_find.union(owner, family_owners[family])
            else:
                family_owners[family] = owner

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        grouped[union_find.find(provenance_key(record))].append(record)

    components = []
    for root, rows in grouped.items():
        components.append(
            {
                "id": root,
                "provenance_ids": sorted({provenance_key(row) for row in rows}),
                "template_families": sorted({row["meta"].get("template_family", "") for row in rows}),
                "record_count": len(rows),
                "records": rows,
            }
        )
    components.sort(
        key=lambda item: (
            -item["record_count"],
            hashlib.sha256(item["id"].encode("utf-8")).hexdigest(),
        )
    )
    return components


def assign_components(
    components: list[dict[str, Any]], ratios: tuple[float, float, float]
) -> dict[str, str]:
    if len(components) < 3:
        raise ValueError("至少需要 3 个隔离组才能生成 train/validation/test")
    if any(ratio <= 0 for ratio in ratios) or abs(sum(ratios) - 1.0) > 1e-9:
        raise ValueError("划分比例必须为正数且合计为 1")

    names = ("train", "validation", "test")
    total = sum(component["record_count"] for component in components)
    targets = {name: total * ratio for name, ratio in zip(names, ratios)}
    counts = Counter({name: 0 for name in names})
    assignment: dict[str, str] = {}

    for component in components:
        component_id = component["id"]
        size = component["record_count"]
        candidates = []
        for index, name in enumerate(names):
            deficit = targets[name] - counts[name]
            stable_tiebreak = hashlib.sha256(f"{component_id}:{name}".encode("utf-8")).hexdigest()
            candidates.append((deficit, -index, stable_tiebreak, name))
        name = max(candidates)[3]
        assignment[component_id] = name
        counts[name] += size

    if any(counts[name] == 0 for name in names):
        raise ValueError(f"某些划分为空：{dict(counts)}")
    return assignment


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    def counts(field: str) -> dict[str, int]:
        return dict(Counter(record["meta"].get(field, "missing") for record in records))

    return {
        "records": len(records),
        "languages": counts("language"),
        "quota_categories": counts("quota_category"),
        "value_classes": counts("value_class"),
        "scenarios": counts("scenario"),
        "styles": counts("style"),
        "template_families": len({record["meta"].get("template_family") for record in records}),
        "provenance_ids": sorted({provenance_key(record) for record in records}),
    }


def check_isolation(splits: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    names = ("train", "validation", "test")
    segment_ids = {name: {record["segment_id"] for record in splits[name]} for name in names}
    families = {
        name: {record["meta"].get("template_family") for record in splits[name]}
        for name in names
    }
    provenances = {
        name: {provenance_key(record) for record in splits[name]} for name in names
    }
    values = {
        name: set().union(*(record_values(record) for record in splits[name]))
        for name in names
    }

    overlaps: dict[str, list[list[str]]] = {}
    for field, sets in (
        ("segment_ids", segment_ids),
        ("template_families", families),
        ("provenance_ids", provenances),
        ("cred_values", values),
    ):
        found = []
        for left_index, left in enumerate(names):
            for right in names[left_index + 1 :]:
                shared = sets[left] & sets[right]
                if shared:
                    found.append([left, right, sorted(shared)[:20]])
        overlaps[field] = found
    if any(overlaps.values()):
        raise ValueError(f"划分存在泄漏：{overlaps}")
    return overlaps


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")


def build_splits(
    input_paths: list[Path],
    output_dir: Path,
    ledger_path: Path,
    ratios: tuple[float, float, float],
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    input_hashes = {}
    for path in input_paths:
        input_hashes[str(path)] = file_sha256(path)
        for record in read_jsonl(path):
            segment_id = record["segment_id"]
            if segment_id in seen_ids:
                raise ValueError(f"segment_id 重复：{segment_id}")
            seen_ids.add(segment_id)
            records.append(record)

    components = build_components(records)
    assignment = assign_components(components, ratios)
    splits: dict[str, list[dict[str, Any]]] = {
        "train": [],
        "validation": [],
        "test": [],
    }
    component_ledger = []
    for component in components:
        name = assignment[component["id"]]
        splits[name].extend(component["records"])
        component_ledger.append(
            {
                "component_id": component["id"],
                "assigned_split": name,
                "record_count": component["record_count"],
                "provenance_ids": component["provenance_ids"],
                "template_families": component["template_families"],
            }
        )

    isolation = check_isolation(splits)
    for name, rows in splits.items():
        write_jsonl(output_dir / f"{name}.jsonl", rows)

    ledger = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "input_files": input_hashes,
        "ratios": dict(zip(("train", "validation", "test"), ratios)),
        "records": len(records),
        "components": component_ledger,
        "splits": {name: summarize(rows) for name, rows in splits.items()},
        "isolation": {
            "strategy": "provenance components merged by shared template_family and exact cred_value",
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
    parser = argparse.ArgumentParser(description="构建无泄漏的 M train/validation/test 划分")
    parser.add_argument("--input", type=Path, nargs="+", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--ledger", type=Path, default=Path("data/splits/split-ledger.json"))
    parser.add_argument("--ratios", type=float, nargs=3, default=(0.79, 0.13, 0.08))
    args = parser.parse_args()

    ledger = build_splits(args.input, args.output_dir, args.ledger, tuple(args.ratios))
    print(
        json.dumps(
            {
                "records": ledger["records"],
                "splits": {name: stats["records"] for name, stats in ledger["splits"].items()},
                "ledger": str(args.ledger),
                "isolation_passed": ledger["isolation"]["passed"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
