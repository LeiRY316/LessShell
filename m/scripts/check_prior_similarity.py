#!/usr/bin/env python3
"""确定性检查批次与历史批次的实质句子骨架相似度。"""

from __future__ import annotations

import argparse
import json
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

MARKERS = {
    "cred_value": "<value>",
    "cred_trigger": "<trigger>",
    "unresolved_reference": "<ref>",
}


def normalize_record(record: dict[str, Any]) -> str:
    text = record["text"]
    for span in sorted(record.get("spans", []), key=lambda s: (s["start"], s["end"]), reverse=True):
        marker = MARKERS.get(span["kind"], "<span>")
        text = text[: span["start"]] + marker + text[span["end"] :]
    text = text.lower()
    text = re.sub(r"\d+", "0", text)
    text = re.sub(r"[^\w<>]+", " ", text, flags=re.UNICODE)
    return re.sub(r"\s+", " ", text).strip()


def char_ngrams(text: str, n: int = 3) -> set[str]:
    if len(text) < n:
        return {text} if text else set()
    return {text[index : index + n] for index in range(len(text) - n + 1)}


def jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def compare(input_path: Path, prior_paths: list[Path], threshold: float) -> dict[str, Any]:
    current = read_jsonl(input_path)
    priors: list[tuple[str, dict[str, Any], str]] = []
    for path in prior_paths:
        for record in read_jsonl(path):
            priors.append((path.name, record, normalize_record(record)))

    matches = []
    for record in current:
        normalized = normalize_record(record)
        if len(normalized) < 40:
            continue
        current_ngrams = char_ngrams(normalized)
        best = None
        for prior_file, prior, prior_normalized in priors:
            if len(prior_normalized) < 40:
                continue
            sequence = SequenceMatcher(None, normalized, prior_normalized).ratio()
            ngram = jaccard(current_ngrams, char_ngrams(prior_normalized))
            score = max(sequence, ngram)
            if best is None or score > best["score"]:
                best = {
                    "prior_file": prior_file,
                    "prior_segment_id": prior["segment_id"],
                    "sequence_ratio": sequence,
                    "ngram_jaccard": ngram,
                    "score": score,
                }
        if best is not None and best["score"] >= threshold:
            matches.append(
                {
                    "segment_id": record["segment_id"],
                    "normalized_text": normalized,
                    **best,
                }
            )

    matches.sort(key=lambda item: item["score"], reverse=True)
    return {
        "input": str(input_path),
        "prior_files": [str(path) for path in prior_paths],
        "threshold": threshold,
        "records": len(current),
        "match_count": len(matches),
        "matches": matches,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="检查 M 批次与历史批次的骨架相似度")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--prior", required=True, type=Path, nargs="+")
    parser.add_argument("--threshold", type=float, default=0.82)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = compare(args.input, args.prior, args.threshold)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"records={report['records']} matches={report['match_count']} threshold={report['threshold']}")


if __name__ == "__main__":
    main()
