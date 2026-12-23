#!/usr/bin/env python3
"""把文本注释编译为带 Unicode 坐标的 M segment JSONL。

输入记录使用 annotation.schema.json：
- annotations[].text 是目标片段；
- occurrence 是从 1 开始的出现序号；
- cred_value.trigger_index 指向 annotations 数组中较早的 cred_trigger。

脚本只做确定性变换和基础校验，不替代独立 data-validator 的语义复核。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

COMPILER_VERSION = "0.1"
SEGMENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,127}$")
ALLOWED_KINDS = {"cred_trigger", "cred_value", "unresolved_reference"}


class CompileError(ValueError):
    """单条记录编译失败。"""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _contains_cjk(text: str) -> bool:
    return any("㐀" <= char <= "䶿" or "一" <= char <= "鿿" for char in text)


def _find_occurrence(text: str, needle: str, occurrence: int) -> int:
    start = 0
    index = -1
    for _ in range(occurrence):
        index = text.find(needle, start)
        if index < 0:
            raise CompileError(
                f"找不到第 {occurrence} 次出现的目标片段：{needle!r}"
            )
        start = index + 1
    return index


def compile_record(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise CompileError("记录必须是 JSON 对象")

    required = {"segment_id", "text", "annotations", "meta"}
    missing = required - set(record)
    if missing:
        raise CompileError(f"缺少必需字段：{sorted(missing)}")

    segment_id = record["segment_id"]
    if not isinstance(segment_id, str) or not SEGMENT_ID_RE.fullmatch(segment_id):
        raise CompileError("segment_id 格式不合法")

    text = record["text"]
    if not isinstance(text, str) or not text:
        raise CompileError("text 必须是非空字符串")

    annotations = record["annotations"]
    if not isinstance(annotations, list):
        raise CompileError("annotations 必须是数组")

    meta = record["meta"]
    if not isinstance(meta, dict):
        raise CompileError("meta 必须是对象")

    if meta.get("language") == "zh" and not _contains_cjk(text):
        raise CompileError("meta.language=zh，但正文不包含中文字符")

    spans: list[dict[str, Any]] = []
    trigger_span_ids: dict[int, int] = {}

    for index, annotation in enumerate(annotations):
        if not isinstance(annotation, dict):
            raise CompileError(f"annotations[{index}] 必须是对象")

        kind = annotation.get("kind")
        if kind not in ALLOWED_KINDS:
            raise CompileError(f"annotations[{index}].kind 不合法：{kind!r}")

        needle = annotation.get("text")
        if not isinstance(needle, str) or not needle:
            raise CompileError(f"annotations[{index}].text 必须是非空字符串")

        occurrence = annotation.get("occurrence")
        if not _is_int(occurrence) or occurrence < 1:
            raise CompileError(f"annotations[{index}].occurrence 必须是正整数")

        start = _find_occurrence(text, needle, occurrence)
        end = start + len(needle)
        span_id = index + 1
        span: dict[str, Any] = {
            "id": span_id,
            "start": start,
            "end": end,
            "kind": kind,
        }

        if kind == "cred_value":
            trigger_index = annotation.get("trigger_index")
            if not _is_int(trigger_index) or trigger_index < 0:
                raise CompileError(
                    f"annotations[{index}].trigger_index 必须是非负整数"
                )
            if trigger_index >= index:
                raise CompileError(
                    f"annotations[{index}].trigger_index 必须指向较早的 trigger"
                )
            if trigger_index not in trigger_span_ids:
                raise CompileError(
                    f"annotations[{index}].trigger_index 未指向 cred_trigger"
                )
            span["trigger_id"] = trigger_span_ids[trigger_index]
        elif "trigger_index" in annotation:
            raise CompileError(
                f"annotations[{index}] 只有 cred_value 才能包含 trigger_index"
            )

        if kind == "cred_trigger":
            trigger_span_ids[index] = span_id

        spans.append(span)

    ordered = sorted(spans, key=lambda span: (span["start"], span["end"]))
    for previous, current in zip(ordered, ordered[1:]):
        if current["start"] < previous["end"]:
            raise CompileError(
                f"span 重叠：{previous['id']} 与 {current['id']}"
            )

    has_value = any(span["kind"] == "cred_value" for span in spans)
    if "has_secret" in meta and meta["has_secret"] is not has_value:
        raise CompileError("meta.has_secret 与是否存在 cred_value 不一致")

    compiled_meta = dict(meta)
    compiled_meta["compiler_version"] = COMPILER_VERSION

    return {
        "segment_id": segment_id,
        "text": text,
        "spans": spans,
        "meta": compiled_meta,
    }


def compile_file(input_path: Path, output_path: Path) -> int:
    compiled: list[dict[str, Any]] = []
    errors: list[str] = []
    seen_ids: set[str] = set()

    with input_path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                errors.append(f"第 {line_no} 行：不允许空行")
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"第 {line_no} 行：JSON 解析失败：{exc.msg}")
                continue

            try:
                result = compile_record(record)
            except CompileError as exc:
                errors.append(f"第 {line_no} 行：{exc}")
                continue

            if result["segment_id"] in seen_ids:
                errors.append(f"第 {line_no} 行：segment_id 重复：{result['segment_id']}")
                continue
            seen_ids.add(result["segment_id"])
            compiled.append(result)

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        print(f"编译失败，共 {len(errors)} 个错误；未写入输出文件。", file=sys.stderr)
        return 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    with temporary_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in compiled:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")
    temporary_path.replace(output_path)
    print(f"编译完成：{len(compiled)} 条 -> {output_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="编译 M 文本注释为 Unicode span JSONL")
    parser.add_argument("--input", required=True, type=Path, help="输入 annotations.jsonl")
    parser.add_argument("--output", required=True, type=Path, help="输出 segment JSONL")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    return compile_file(args.input, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
