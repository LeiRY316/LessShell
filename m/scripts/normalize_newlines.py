#!/usr/bin/env python3
"""把 annotations JSONL 中误写为双重转义的字面 \\n 统一为真实换行。

仅在确认这些字面 \\n 不是测试目标时使用。脚本会同时更新 text 和
annotations[].text，然后交给 compile_annotations.py 重新计算坐标。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def normalize_record(record: dict) -> tuple[dict, int]:
    replacements = record["text"].count("\\n")
    record["text"] = record["text"].replace("\\n", "\n")
    for annotation in record.get("annotations", []):
        replacements += annotation["text"].count("\\n")
        annotation["text"] = annotation["text"].replace("\\n", "\n")
    return record, replacements


def normalize_file(input_path: Path, output_path: Path) -> int:
    records = []
    total = 0
    with input_path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                raise ValueError(f"第 {line_no} 行不允许为空")
            record = json.loads(line)
            record, count = normalize_record(record)
            total += count
            records.append(record)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    with temporary_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")
    temporary_path.replace(output_path)
    print(f"换行规范化完成：{len(records)} 条，替换 {total} 个字面 \\n -> {output_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="规范化 annotations 中误写的字面换行")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    return normalize_file(args.input, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
