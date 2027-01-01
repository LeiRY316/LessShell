#!/usr/bin/env python3
"""M 批次确定性校验器。"""

from __future__ import annotations

import argparse
import importlib.util
import json
from collections import Counter
from datetime import datetime, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

from m_data.spans import validate_record


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def within_batch_near_duplicates(
    records: list[dict[str, Any]], similarity: Any, threshold: float = 0.9
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """返回跨模板近重复和同模板槽位变体。"""

    cross_family: list[dict[str, Any]] = []
    same_family: list[dict[str, Any]] = []
    normalized = [similarity.normalize_record(record) for record in records]
    for left in range(len(records)):
        left_ngrams = similarity.char_ngrams(normalized[left])
        for right in range(left + 1, len(records)):
            sequence = SequenceMatcher(None, normalized[left], normalized[right]).ratio()
            ngram = similarity.jaccard(
                left_ngrams, similarity.char_ngrams(normalized[right])
            )
            score = max(sequence, ngram)
            if score < threshold:
                continue
            match = {
                "left": left + 1,
                "right": right + 1,
                "left_id": records[left]["segment_id"],
                "right_id": records[right]["segment_id"],
                "score": score,
                "same_family": records[left]["meta"].get("template_family")
                == records[right]["meta"].get("template_family"),
            }
            (same_family if match["same_family"] else cross_family).append(match)
    return cross_family, same_family


def validate_batch(
    manifest_path: Path,
    input_path: Path,
    annotations_path: Path | None,
    prior_paths: list[Path],
    sources_path: Path,
    compiler_path: Path,
    similarity_path: Path,
    threshold: float,
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    records = read_jsonl(input_path)
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    def error(code: str, message: str, line: int | None = None) -> None:
        errors.append({"line": line, "code": code, "message": message})

    if len(records) != manifest["count"]:
        error("RECORD_COUNT", f"记录数 {len(records)} != manifest {manifest['count']}")

    seen_ids: set[str] = set()
    quota_counts: Counter = Counter()
    language_counts: Counter = Counter()
    value_counts: Counter = Counter()
    scenario_counts: Counter = Counter()
    style_counts: Counter = Counter()
    family_counts: Counter = Counter()
    duplicate_texts = 0
    duplicate_values = 0
    suspicious_values = 0
    near_duplicate_pairs = 0
    intentional_template_variant_pairs = 0
    provenance_complete = True
    text_seen: set[str] = set()
    value_seen: Counter = Counter()

    for line_no, record in enumerate(records, 1):
        try:
            validate_record(record)
        except ValueError as exc:
            error("RECORD_INVALID", str(exc), line_no)
            continue

        segment_id = record["segment_id"]
        if segment_id in seen_ids:
            error("DUPLICATE_SEGMENT_ID", segment_id, line_no)
        seen_ids.add(segment_id)

        meta = record["meta"]
        if meta.get("batch_id") != manifest["batch_id"]:
            error("BATCH_ID_MISMATCH", f"{segment_id} batch_id 不一致", line_no)
        for field in ("provenance_id", "prompt_version", "generation_model"):
            if not meta.get(field):
                provenance_complete = False
                error("PROVENANCE_MISSING", f"{segment_id} 缺少 {field}", line_no)
        if meta.get("prompt_version") != manifest.get("prompt_version"):
            error("PROMPT_VERSION_MISMATCH", f"{segment_id} prompt_version 不一致", line_no)
        if meta.get("generation_model") != manifest.get("generation_model"):
            error("GENERATION_MODEL_MISMATCH", f"{segment_id} generation_model 不一致", line_no)

        quota_counts[meta.get("quota_category", "missing")] += 1
        language_counts[meta.get("language", "missing")] += 1
        value_counts[meta.get("value_class", "missing")] += 1
        scenario_counts[meta.get("scenario", "missing")] += 1
        style_counts[meta.get("style", "missing")] += 1
        family_counts[meta.get("template_family", "missing")] += 1

        text = record["text"]
        if text in text_seen:
            duplicate_texts += 1
            error("DUPLICATE_TEXT", f"{segment_id} 文本重复", line_no)
        text_seen.add(text)

        for span in record["spans"]:
            if span["kind"] == "cred_value":
                value = text[span["start"]:span["end"]]
                value_seen[value] += 1

        if "json_escape" in meta.get("adversarial", []) and "\\" not in text:
            warnings.append({"line": line_no, "code": "JSON_ESCAPE_LABEL_REVIEW", "message": f"{segment_id} 标记 json_escape 但正文无反斜杠"})

    for value, count in value_seen.items():
        if count > 1:
            duplicate_values += count - 1
            warnings.append({"line": None, "code": "DUPLICATE_VALUE", "message": f"合成值跨记录重复 {count} 次：{value[:20]!r}"})

    similarity = load_module("check_prior_similarity", similarity_path)
    cross_family_pairs, same_family_pairs = within_batch_near_duplicates(
        records, similarity, threshold=0.9
    )
    near_duplicate_pairs = len(cross_family_pairs)
    intentional_template_variant_pairs = len(same_family_pairs)
    for match in cross_family_pairs:
        error(
            "NEAR_DUPLICATE_TEXT",
            f"{match['left_id']} 与 {match['right_id']} 跨模板相似度 {match['score']:.3f}",
            match["right"],
        )
    if same_family_pairs:
        warnings.append(
            {
                "line": None,
                "code": "INTENTIONAL_TEMPLATE_VARIANTS",
                "message": f"同模板槽位变体近重复 {intentional_template_variant_pairs} 对；仅 slot/合成值不同，按设计允许",
            }
        )

    for category, expected in manifest["quotas"].items():
        if quota_counts[category] != expected:
            error("QUOTA_MISMATCH", f"{category}: {quota_counts[category]} != {expected}")

    diversity = manifest.get("diversity", {})
    for language, ratio in diversity.get("language_targets", {}).items():
        expected = round(manifest["count"] * ratio)
        if language_counts[language] != expected:
            error("LANGUAGE_TARGET_MISMATCH", f"{language}: {language_counts[language]} != {expected}")
    if "mixed" in language_counts and language_counts["mixed"]:
        error("LANGUAGE_MIXED_FORBIDDEN", "不允许 mixed")
    if len(language_counts) < diversity.get("min_languages", 0):
        error("LANGUAGE_COUNT", f"语言种类 {len(language_counts)} 少于要求")
    if len(scenario_counts) < diversity.get("min_scenarios", 0):
        error("SCENARIO_COUNT", f"场景种类 {len(scenario_counts)} 少于要求")
    if len(style_counts) < diversity.get("min_styles", 0):
        error("STYLE_COUNT", f"风格种类 {len(style_counts)} 少于要求")
    if len(value_counts) < diversity.get("min_value_classes", 0):
        error("VALUE_CLASS_COUNT", f"值类别种类 {len(value_counts)} 少于要求")

    for value_class, minimum in manifest.get("coverage_targets", {}).items():
        if value_counts[value_class] < minimum:
            error("COVERAGE_TARGET_MISMATCH", f"{value_class}: {value_counts[value_class]} < {minimum}")

    family_total = len(family_counts)
    max_family_ratio = max(family_counts.values(), default=0) / max(len(records), 1)
    if family_total < diversity.get("min_template_families", 0):
        error("TEMPLATE_FAMILY_COUNT", f"模板家族 {family_total} 少于要求")
    if max_family_ratio > diversity.get("max_template_family_ratio", 1.0):
        error("TEMPLATE_FAMILY_RATIO", f"最大模板家族占比 {max_family_ratio:.3f} 超限")

    length_mix = {
        "short_max_chars": 40,
        "medium_max_chars": 120,
        "short_ratio_min": 0.15,
        "long_ratio_min": 0.15,
        **diversity.get("length_mix", {}),
    }
    short_count = sum(len(record["text"]) <= length_mix["short_max_chars"] for record in records)
    long_count = sum(len(record["text"]) > length_mix["medium_max_chars"] for record in records)
    short_ratio = short_count / max(len(records), 1)
    long_ratio = long_count / max(len(records), 1)
    if short_ratio < length_mix["short_ratio_min"]:
        error("LENGTH_MIX_SHORT", f"短句 {short_count}/{len(records)}={short_ratio:.3f} < {length_mix['short_ratio_min']}")
    if long_ratio < length_mix["long_ratio_min"]:
        error("LENGTH_MIX_LONG", f"长句 {long_count}/{len(records)}={long_ratio:.3f} < {length_mix['long_ratio_min']}")

    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    source = next((item for item in sources["sources"] if item["id"] == manifest.get("source_id")), None)
    if source is None:
        error("SOURCE_UNKNOWN", "source_id 不在来源账本")
    elif source["training_use"] not in {"training-allowed", "training-allowed-after-validation", "conditional-training"}:
        error("SOURCE_NOT_TRAINABLE", f"来源用途为 {source['training_use']}")

    if annotations_path is not None and manifest.get("generation_mode") == "annotations":
        compiler = load_module("compile_annotations", compiler_path)
        raw_records = read_jsonl(annotations_path)
        if len(raw_records) != len(records):
            error("ANNOTATION_COUNT", "annotations 与 generated 条数不一致")
        else:
            for line_no, (raw, final) in enumerate(zip(raw_records, records), 1):
                try:
                    compiled = compiler.compile_record(raw)
                except Exception as exc:  # noqa: BLE001 - 单条编译失败记错误并继续
                    error("ANNOTATION_COMPILE", str(exc), line_no)
                    continue
                if compiled != final:
                    error("ANNOTATION_REPRODUCTION", "编译结果与 generated 不一致", line_no)

    prior_overlap = 0.0
    if prior_paths:
        similarity_report = similarity.compare(input_path, prior_paths, threshold)
        for match in similarity_report["matches"]:
            error("PRIOR_SKELETON_REUSE", f"{match['segment_id']} 与 {match['prior_segment_id']} 相似度 {match['score']:.3f}")
        prior_families = set()
        for path in prior_paths:
            for record in read_jsonl(path):
                prior_families.add(record["meta"].get("template_family"))
        current_families = set(family_counts)
        prior_overlap = len(current_families & prior_families) / max(len(current_families), 1)
        if prior_overlap > diversity.get("max_prior_template_overlap_ratio", 1.0):
            error("PRIOR_TEMPLATE_OVERLAP", f"模板名称重叠率 {prior_overlap:.3f} 超限")

    positive_records = sum(any(span["kind"] == "cred_value" for span in record["spans"]) for record in records)
    unresolved_records = sum(any(span["kind"] == "unresolved_reference" for span in record["spans"]) for record in records)
    negative_records = sum(
        not any(span["kind"] in {"cred_value", "unresolved_reference"} for span in record["spans"])
        for record in records
    )

    stats = {
        "records": len(records),
        "spans": sum(len(record["spans"]) for record in records),
        "positive_records": positive_records,
        "negative_records": negative_records,
        "unresolved_records": unresolved_records,
        "duplicate_texts": duplicate_texts,
        "suspicious_values": suspicious_values,
        "template_families": family_total,
        "max_template_family_ratio": max_family_ratio,
        "prior_template_overlap_ratio": prior_overlap,
        "languages": len(language_counts),
        "language_counts": dict(language_counts),
        "scenarios": len(scenario_counts),
        "styles": len(style_counts),
        "value_classes": len(value_counts),
        "duplicate_values": duplicate_values,
        "near_duplicate_pairs": near_duplicate_pairs,
        "provenance_complete": provenance_complete,
    }

    return {
        "batch_id": manifest["batch_id"],
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "stats": stats,
        "recommendation": "accept" if not errors else ("reject" if len(errors) > 10 else "revise"),
        "validated_at": datetime.now(timezone.utc).isoformat(),
        "validator": "deterministic-script",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="M 批次确定性校验")
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--annotations", type=Path)
    parser.add_argument("--prior", type=Path, nargs="*")
    parser.add_argument("--sources", type=Path, default=Path("data/provenance/sources.json"))
    parser.add_argument("--compiler", type=Path, default=Path("scripts/compile_annotations.py"))
    parser.add_argument("--similarity", type=Path, default=Path("scripts/check_prior_similarity.py"))
    parser.add_argument("--threshold", type=float, default=0.82)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    report = validate_batch(
        args.manifest,
        args.input,
        args.annotations,
        args.prior,
        args.sources,
        args.compiler,
        args.similarity,
        args.threshold,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"valid={report['valid']} errors={len(report['errors'])} warnings={len(report['warnings'])} recommendation={report['recommendation']}")


if __name__ == "__main__":
    main()
