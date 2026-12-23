#!/usr/bin/env python3
"""从模板确定性实例化 M annotations 数据。"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import random
import re
import string
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def synthetic_value(value_class: str, rng: random.Random) -> str:
    alphabet = string.ascii_letters + string.digits
    if value_class == "password":
        return "Pw_syn_" + "".join(rng.choice(alphabet) for _ in range(6)) + "!"
    if value_class == "token":
        return "tok_syn_" + "".join(rng.choice(alphabet) for _ in range(8))
    if value_class == "api_key":
        return "key_syn_" + "".join(rng.choice(alphabet) for _ in range(8))
    if value_class == "secret":
        return "sec_syn_" + "".join(rng.choice(alphabet) for _ in range(8))
    if value_class == "private_key":
        return "PK_SYN_" + "".join(rng.choice(alphabet) for _ in range(8))
    raise ValueError(f"不为 value_class={value_class} 生成具体值")


def transform_synthetic_value(value: str, adversarial: list[str]) -> str:
    """按模板 adversarial 标签确定性转换合成值。"""

    if "fullwidth" in adversarial:
        value = "".join(
            chr(ord(char) + 0xFEE0) if 0x21 <= ord(char) <= 0x7E else char
            for char in value
        )
    if "unicode_escape" in adversarial:
        value = "".join(f"\\u{ord(char):04x}" for char in value)
    elif "json_escape" in adversarial:
        value = value.replace("_", "\\u005f")
    if "percent_encoding" in adversarial:
        value = value.replace("_", "%5F").replace("!", "%21")
    elif "url_encoding" in adversarial:
        value = quote(value, safe="")
    if "base64" in adversarial:
        value = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return value


def instantiate(templates_path: Path, manifest_path: Path, output_path: Path) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    templates = read_jsonl(templates_path)
    rng = random.Random(int(hashlib.sha256(manifest["batch_id"].encode()).hexdigest()[:8], 16))

    if sum(template["slots"] for template in templates) != manifest["count"]:
        raise ValueError("模板 slots 合计与 manifest.count 不一致")

    quota_counts: Counter = Counter()
    language_counts: Counter = Counter()
    value_counts: Counter = Counter()
    for template in templates:
        quota_counts[template["quota_category"]] += template["slots"]
        language_counts[template["language"]] += template["slots"]
        value_counts[template["value_class"]] += template["slots"]
    for category, expected in manifest["quotas"].items():
        if quota_counts[category] != expected:
            raise ValueError(f"模板配额 {category}={quota_counts[category]} != {expected}")
    for language, ratio in manifest["diversity"].get("language_targets", {}).items():
        expected = round(manifest["count"] * ratio)
        if language_counts[language] != expected:
            raise ValueError(f"模板语言 {language}={language_counts[language]} != {expected}")
    for value_class, minimum in manifest.get("coverage_targets", {}).items():
        if value_counts[value_class] < minimum:
            raise ValueError(f"模板值类别 {value_class}={value_counts[value_class]} < {minimum}")

    missing_slots = [
        template["template_id"]
        for template in templates
        if template["slots"] > 1 and "{slot}" not in template["text_template"]
    ]
    if missing_slots:
        raise ValueError(f"多槽位模板缺少 {{slot}}：{', '.join(missing_slots)}")

    template_errors: list[str] = []
    allowed_placeholders = {"{value}", "{ref}", "{slot}"}
    for template in templates:
        text_template = template["text_template"]
        unknown = sorted(set(re.findall(r"\{[a-z][a-z0-9_]*\}", text_template)) - allowed_placeholders)
        if unknown:
            template_errors.append(f"{template['template_id']} 含非标准占位符：{unknown}")
        allows_escape = bool(
            {"json_escape", "unicode_escape"} & set(template["adversarial"])
        )
        if not allows_escape and "\\n" in text_template:
            template_errors.append(f"{template['template_id']} 含无意字面 \\n；请使用真实换行")
        if not allows_escape and '\\"' in text_template:
            template_errors.append(f"{template['template_id']} 含无意字面 \\\"；请使用普通引号")
    if template_errors:
        raise ValueError("；".join(template_errors))

    records: list[dict[str, Any]] = []
    length_errors: list[str] = []
    sequence = 0
    for template in templates:
        for slot_index in range(template["slots"]):
            sequence += 1
            segment_id = f"{manifest['batch_id']}-{sequence:04d}"
            value_class = template["value_class"]
            text = template["text_template"]
            annotations: list[dict[str, Any]] = []

            if value_class != "none":
                if "{value}" not in text:
                    raise ValueError(f"{template['template_id']} 正例缺少 {{value}}")
                value = synthetic_value(value_class, rng)
                value = transform_synthetic_value(value, template["adversarial"])
                text = text.replace("{value}", value)
                trigger = template.get("trigger")
                if not trigger or trigger not in text:
                    raise ValueError(f"{template['template_id']} trigger 不在正文中")
                if text.find(trigger) >= text.find(value):
                    raise ValueError(f"{template['template_id']} trigger 必须出现在 cred_value 之前")
                annotations.append({"kind": "cred_trigger", "text": trigger, "occurrence": 1})
                annotations.append(
                    {
                        "kind": "cred_value",
                        "text": value,
                        "occurrence": 1,
                        "trigger_index": 0,
                    }
                )
            elif template["quota_category"] == "unresolved_reference":
                reference = template.get("reference")
                if not reference:
                    raise ValueError(f"{template['template_id']} unresolved 缺少 reference")
                text = text.replace("{ref}", reference)
                trigger = template.get("trigger")
                if trigger and trigger not in text:
                    raise ValueError(f"{template['template_id']} trigger 不在正文中")
                if trigger and text.find(trigger) >= text.find(reference):
                    raise ValueError(f"{template['template_id']} trigger 必须出现在 unresolved reference 之前")
                if trigger:
                    annotations.append({"kind": "cred_trigger", "text": trigger, "occurrence": 1})
                annotations.append(
                    {"kind": "unresolved_reference", "text": reference, "occurrence": 1}
                )
            else:
                text = text.replace("{value}", "")
                text = text.replace("{ref}", "")
                trigger = template.get("trigger")
                if trigger:
                    if trigger not in text:
                        raise ValueError(f"{template['template_id']} trigger 不在正文中")
                    annotations.append({"kind": "cred_trigger", "text": trigger, "occurrence": 1})

            text = text.replace("{slot}", f"{slot_index + 1:02d}")

            if template["slots"] > 1 and "{slot}" not in template["text_template"]:
                raise ValueError(
                    f"{template['template_id']} 有多个槽位但缺少 {{slot}}，无法避免重复文本"
                )
            actual_short = len(text) <= 40
            if actual_short != template["short"]:
                length_errors.append(
                    f"{template['template_id']} slot={slot_index + 1} short={template['short']} 与实际文本长度 {len(text)} 不一致"
                )

            difficulty = "hard" if template["quota_category"] in {"hard_positive", "adversarial_mixed"} else "medium"
            record = {
                "segment_id": segment_id,
                "text": text,
                "annotations": annotations,
                "meta": {
                    "language": template["language"],
                    "source": "synthetic",
                    "template_family": template["template_id"],
                    "scenario": template["scenario"],
                    "difficulty": difficulty,
                    "style": template["style"],
                    "adversarial": template["adversarial"],
                    "has_secret": value_class != "none",
                    "value_class": value_class,
                    "quota_category": template["quota_category"],
                    "batch_id": manifest["batch_id"],
                    "provenance_id": manifest["batch_id"],
                    "prompt_version": manifest["prompt_version"],
                    "generation_model": manifest["generation_model"],
                    "generator": "template-instantiation",
                },
            }
            records.append(record)

    if length_errors:
        raise ValueError("；".join(length_errors))

    short_records = sum(len(record["text"]) <= 40 for record in records)
    long_records = sum(len(record["text"]) > 120 for record in records)
    required_short = math.ceil(manifest["count"] * 0.15)
    required_long = math.ceil(manifest["count"] * 0.15)
    if short_records < required_short:
        raise ValueError(f"短句 {short_records}/{manifest['count']} 少于 15%（至少 {required_short}）")
    if long_records < required_long:
        raise ValueError(f"长句 {long_records}/{manifest['count']} 少于 15%（至少 {required_long}）")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = output_path.with_name(output_path.name + ".tmp")
    with temporary_path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    temporary_path.replace(output_path)

    return {
        "records": len(records),
        "languages": dict(language_counts),
        "quotas": dict(quota_counts),
        "value_classes": dict(value_counts),
        "short_records": short_records,
        "long_records": long_records,
        "output": str(output_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="从模板实例化 M annotations")
    parser.add_argument("--templates", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = instantiate(args.templates, args.manifest, args.output)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
