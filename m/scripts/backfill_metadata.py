#!/usr/bin/env python3
"""回填最早已验收批次缺失的配额、风格和 provenance 元数据。"""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

QUOTA_RANGES = {
    "syn-20261219-seed": [
        (1, 5, "explicit_positive"),
        (6, 7, "hard_positive"),
        (8, 10, "safe_negative"),
        (11, 11, "unresolved_reference"),
        (12, 12, "adversarial_mixed"),
    ],
    "syn-20261219-002": [
        (1, 20, "explicit_positive"),
        (21, 30, "hard_positive"),
        (31, 40, "safe_negative"),
        (41, 45, "unresolved_reference"),
        (46, 50, "adversarial_mixed"),
    ],
    "syn-20261219-003": [
        (1, 20, "explicit_positive"),
        (21, 30, "hard_positive"),
        (31, 40, "safe_negative"),
        (41, 45, "unresolved_reference"),
        (46, 50, "adversarial_mixed"),
    ],
}

SEED_STYLES = {
    1: "colloquial",
    2: "code_like",
    3: "log_like",
    4: "formal",
    5: "code_like",
    6: "code_like",
    7: "code_like",
    8: "formal",
    9: "code_like",
    10: "log_like",
    11: "colloquial",
    12: "log_like",
}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def planned_quota(batch_id: str, line_no: int) -> str | None:
    for start, end, category in QUOTA_RANGES.get(batch_id, []):
        if start <= line_no <= end:
            return category
    return None


def backfill(batch_id: str, apply: bool, backup_root: Path) -> dict[str, Any]:
    path = ROOT / "data/interim/normalized" / f"{batch_id}.jsonl"
    manifest_path = ROOT / "data/raw/batches" / batch_id / "batch.json"
    records = read_jsonl(path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    changes = []

    for line_no, record in enumerate(records, 1):
        meta = record["meta"]
        expected_quota = planned_quota(batch_id, line_no)
        if expected_quota is not None:
            existing = meta.get("quota_category")
            if existing is not None and existing != expected_quota:
                raise ValueError(f"{batch_id}:{line_no} quota_category={existing} != {expected_quota}")
            if existing is None:
                meta["quota_category"] = expected_quota
                changes.append({"line": line_no, "field": "quota_category", "value": expected_quota})
        if batch_id == "syn-20261219-seed":
            expected_style = SEED_STYLES[line_no]
            existing = meta.get("style")
            if existing is not None and existing != expected_style:
                raise ValueError(f"{batch_id}:{line_no} style={existing} != {expected_style}")
            if existing is None:
                meta["style"] = expected_style
                changes.append({"line": line_no, "field": "style", "value": expected_style})
        defaults = {
            "provenance_id": batch_id,
            "prompt_version": manifest.get("prompt_version"),
            "generation_model": manifest.get("generation_model"),
        }
        for field, value in defaults.items():
            if value is not None and not meta.get(field):
                meta[field] = value
                changes.append({"line": line_no, "field": field, "value": value})

    backup = None
    if apply and changes:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = backup_root / timestamp / batch_id
        backup.mkdir(parents=True, exist_ok=False)
        shutil.copy2(path, backup / path.name)
        temp_path = path.with_suffix(".jsonl.tmp")
        with temp_path.open("w", encoding="utf-8", newline="\n") as handle:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
        temp_path.replace(path)

    return {
        "batch_id": batch_id,
        "file": str(path.relative_to(ROOT)),
        "records": len(records),
        "changes": len(changes),
        "details": changes,
        "backup": str(backup.relative_to(ROOT)) if backup else None,
        "applied": bool(apply and changes),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="回填早期批次元数据")
    parser.add_argument("--apply", action="store_true", help="写入规范化数据；默认仅预览")
    parser.add_argument("--backup-root", type=Path, default=ROOT / "data/backups/metadata")
    args = parser.parse_args()
    reports = [backfill(batch_id, args.apply, args.backup_root) for batch_id in QUOTA_RANGES]
    print(json.dumps(reports, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
