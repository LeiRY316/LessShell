#!/usr/bin/env python3
"""检查 blind 候选的严格骨架唯一性和跨 split 近重复泄漏。

与旧 check_prior_similarity.py 不同，本脚本不跳过短文本，且 blind 内部
任何 normalized/near-duplicate 配对都视为错误，不再把同模板槽位变体降级为警告。
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
from collections import Counter
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "check_prior_similarity", ROOT / "scripts" / "check_prior_similarity.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("无法加载 scripts/check_prior_similarity.py")
SIMILARITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SIMILARITY)


def quick_ratio(left: str, right: str) -> float:
    """返回 SequenceMatcher.quick_ratio 的等价上界，避免全量真实比较。"""

    if not left or not right:
        return 0.0
    left_counts = Counter(left)
    right_counts = Counter(right)
    common = sum(min(count, right_counts.get(char, 0)) for char, count in left_counts.items())
    return 2.0 * common / (len(left) + len(right))


def pair_score(left: str, right: str, threshold: float) -> dict[str, float] | None:
    """计算一对 normalized skeleton 的相似度；不可能达阈值时跳过昂贵比较。"""

    left_ngrams = SIMILARITY.char_ngrams(left)
    right_ngrams = SIMILARITY.char_ngrams(right)
    ngram = SIMILARITY.jaccard(left_ngrams, right_ngrams)
    upper_bound = max(ngram, float(quick_ratio(left, right)))
    if upper_bound < threshold:
        return None
    sequence = SequenceMatcher(None, left, right).ratio()
    score = max(sequence, ngram)
    if score < threshold:
        return None
    return {
        "score": score,
        "sequence_ratio": sequence,
        "ngram_jaccard": ngram,
    }


def load_records(paths: list[Path]) -> list[dict[str, Any]]:
    loaded = []
    for path in paths:
        for line_no, record in enumerate(SIMILARITY.read_jsonl(path), 1):
            loaded.append(
                {
                    "path": str(path),
                    "line": line_no,
                    "record": record,
                    "normalized": SIMILARITY.normalize_record(record),
                }
            )
    return loaded


def repeated_line_coverage(records: list[dict[str, Any]], last: bool = False) -> dict[str, Any]:
    lines = []
    for item in records:
        text_lines = item["record"]["text"].splitlines()
        if not text_lines:
            continue
        line = text_lines[-1] if last else text_lines[0]
        normalized = SIMILARITY.normalize_record({"text": line, "spans": []})
        lines.append(normalized)
    counts = Counter(lines)
    covered = sum(count for count in counts.values() if count > 1)
    return {
        "records_with_line": len(lines),
        "unique_lines": len(counts),
        "duplicate_groups": sum(1 for count in counts.values() if count > 1),
        "duplicate_record_coverage": covered,
        "duplicate_record_ratio": covered / len(lines) if lines else 0.0,
        "largest_group": max(counts.values(), default=0),
    }


def sequential_value_runs(records: list[dict[str, Any]], minimum: int = 5) -> list[dict[str, Any]]:
    """检测合成值首字符按 A/B/C 或 a/b/c 连续推进的槽位模式。"""

    prefix_pattern = re.compile(
        r"^(?:Pw_syn_|tok_syn_|key_syn_|sec_syn_|PK_SYN_|SK_SYN_)",
        flags=re.IGNORECASE,
    )
    values = []
    for item in records:
        text = item["record"]["text"]
        for span in item["record"].get("spans", []):
            if span["kind"] != "cred_value":
                continue
            value = text[span["start"] : span["end"]]
            suffix = prefix_pattern.sub("", value)
            values.append((item["record"]["segment_id"], suffix))

    runs = []
    current: list[tuple[str, str]] = []
    previous_ord: int | None = None
    for segment_id, suffix in values:
        initial = suffix[0] if suffix else ""
        ordinal = ord(initial) if len(initial) == 1 and initial.isascii() and initial.isalpha() else None
        if ordinal is not None and previous_ord is not None and ordinal == previous_ord + 1:
            current.append((segment_id, suffix))
        else:
            if len(current) >= minimum:
                runs.append(current)
            current = [(segment_id, suffix)] if ordinal is not None else []
        previous_ord = ordinal
    if len(current) >= minimum:
        runs.append(current)
    return [
        {
            "length": len(run),
            "segment_ids": [segment_id for segment_id, _ in run],
            "values": [suffix for _, suffix in run],
        }
        for run in runs
    ]


def audit_blind(
    input_paths: list[Path], reference_paths: list[Path], threshold: float = 0.90
) -> dict[str, Any]:
    blind = load_records(input_paths)
    references = load_records(reference_paths)
    errors: list[dict[str, Any]] = []

    normalized_groups: dict[str, list[dict[str, Any]]] = {}
    for item in blind:
        normalized_groups.setdefault(item["normalized"], []).append(item)
    for normalized, group in normalized_groups.items():
        if len(group) > 1:
            errors.append(
                {
                    "code": "BLIND_NORMALIZED_DUPLICATE",
                    "message": f"{len(group)} 条 blind 记录共享同一规范化骨架",
                    "segment_ids": [item["record"]["segment_id"] for item in group],
                    "normalized": normalized,
                }
            )

    sequential_runs = sequential_value_runs(blind)
    for run in sequential_runs:
        errors.append(
            {
                "code": "BLIND_SEQUENTIAL_VALUE_PATTERN",
                "message": f"{run['length']} 个合成值首字符连续推进，属于编号槽位模式",
                **run,
            }
        )

    blind_pairs = []
    for left_index, left in enumerate(blind):
        for right in blind[left_index + 1 :]:
            metrics = pair_score(left["normalized"], right["normalized"], threshold)
            if metrics is None:
                continue
            match = {
                "left_segment_id": left["record"]["segment_id"],
                "right_segment_id": right["record"]["segment_id"],
                "left_line": left["line"],
                "right_line": right["line"],
                "left_family": left["record"]["meta"].get("template_family"),
                "right_family": right["record"]["meta"].get("template_family"),
                "left_text": left["record"]["text"],
                "right_text": right["record"]["text"],
                **metrics,
            }
            blind_pairs.append(match)
            errors.append(
                {
                    "code": "BLIND_NEAR_DUPLICATE",
                    "message": f"blind 内部近重复 score={metrics['score']:.6f}",
                    **match,
                }
            )

    cross_split_matches = []
    for item in blind:
        for reference in references:
            metrics = pair_score(item["normalized"], reference["normalized"], threshold)
            if metrics is None:
                continue
            match = {
                "blind_segment_id": item["record"]["segment_id"],
                "blind_line": item["line"],
                "reference_segment_id": reference["record"]["segment_id"],
                "reference_path": reference["path"],
                "reference_line": reference["line"],
                "blind_family": item["record"]["meta"].get("template_family"),
                "reference_family": reference["record"]["meta"].get("template_family"),
                "blind_text": item["record"]["text"],
                "reference_text": reference["record"]["text"],
                **metrics,
            }
            cross_split_matches.append(match)
            errors.append(
                {
                    "code": "CROSS_SPLIT_NEAR_DUPLICATE",
                    "message": f"blind 与 reference 近重复 score={metrics['score']:.6f}",
                    **match,
                }
            )

    segment_ids = [item["record"]["segment_id"] for item in blind]
    stats = {
        "records": len(blind),
        "unique_segment_ids": len(set(segment_ids)),
        "unique_normalized_skeletons": len(normalized_groups),
        "normalized_duplicate_groups": sum(
            1 for group in normalized_groups.values() if len(group) > 1
        ),
        "blind_near_duplicate_pairs": len(blind_pairs),
        "cross_split_near_duplicate_pairs": len(cross_split_matches),
        "sequential_value_runs": len(sequential_runs),
        "first_line": repeated_line_coverage(blind, last=False),
        "last_line": repeated_line_coverage(blind, last=True),
        "languages": dict(
            Counter(item["record"]["meta"].get("language", "missing") for item in blind)
        ),
        "template_families": len(
            {item["record"]["meta"].get("template_family") for item in blind}
        ),
        "reference_records": len(references),
        "threshold": threshold,
    }
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "blind strict skeleton uniqueness and cross-split near-duplicate audit",
        "valid": not errors,
        "errors": errors,
        "stats": stats,
        "blind_near_duplicate_pairs": blind_pairs,
        "cross_split_matches": cross_split_matches,
        "input_files": [str(path) for path in input_paths],
        "reference_files": [str(path) for path in reference_paths],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="审计 blind 骨架唯一性与跨 split 近重复")
    parser.add_argument("--input", type=Path, nargs="+", required=True)
    parser.add_argument("--reference", type=Path, nargs="+", required=True)
    parser.add_argument("--threshold", type=float, default=0.90)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    report = audit_blind(args.input, args.reference, args.threshold)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "valid": report["valid"],
                "errors": len(report["errors"]),
                "stats": report["stats"],
                "output": str(args.output),
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
