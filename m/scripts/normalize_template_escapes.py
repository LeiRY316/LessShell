#!/usr/bin/env python3
"""规范化模板 JSONL 中非故意的字面换行与引号转义。"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


def normalize_template_record(record: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """规范化文本骨架；值转义仍由生成器在 ``{value}`` 上处理。"""

    text = record.get("text_template")
    if not isinstance(text, str):
        return record, False
    normalized = text.replace("\\n", "\n")
    normalized = re.sub(r'\\+"', '"', normalized)
    normalized = re.sub(r"\\+\n", "\n", normalized)
    if normalized == text:
        return record, False
    updated = dict(record)
    updated["text_template"] = normalized
    return updated, True


def normalize_file(input_path: Path, output_path: Path) -> dict[str, Any]:
    records = []
    changed = 0
    for line_no, line in enumerate(input_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            raise ValueError(f"第 {line_no} 行不允许空行")
        record = json.loads(line)
        updated, did_change = normalize_template_record(record)
        records.append(updated)
        changed += int(did_change)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    with temporary_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    temporary_path.replace(output_path)
    return {"records": len(records), "changed": changed, "output": str(output_path)}


def main() -> None:
    parser = argparse.ArgumentParser(description="规范化 M 模板 JSONL 转义")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(normalize_file(args.input, args.output), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
