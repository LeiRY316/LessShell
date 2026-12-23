import importlib.util
import json
import random
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "generate_from_templates", ROOT / "scripts" / "generate_from_templates.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class GenerateFromTemplatesTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.manifest_path = self.root / "batch.json"
        self.templates_path = self.root / "templates.jsonl"
        self.output_path = self.root / "annotations.jsonl"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_manifest(self, count, quotas):
        self.manifest_path.write_text(
            json.dumps(
                {
                    "batch_id": "test-batch",
                    "count": count,
                    "quotas": quotas,
                    "prompt_version": "test",
                    "generation_model": "test",
                    "coverage_targets": {},
                    "diversity": {"language_targets": {}},
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    def write_templates(self, templates):
        self.templates_path.write_text(
            "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in templates),
            encoding="utf-8",
        )

    def test_multi_slot_template_requires_slot_placeholder(self):
        self.write_manifest(2, {"explicit_positive": 2})
        self.write_templates(
            [
                {
                    "template_id": "repeat-without-slot",
                    "language": "zh",
                    "scenario": "chat",
                    "style": "colloquial",
                    "quota_category": "explicit_positive",
                    "value_class": "password",
                    "adversarial": [],
                    "text_template": "密码={value}",
                    "trigger": "密码",
                    "slots": 2,
                    "short": True,
                }
            ]
        )
        with self.assertRaisesRegex(ValueError, "缺少 \\{slot\\}"):
            MODULE.instantiate(self.templates_path, self.manifest_path, self.output_path)

    def test_short_flag_must_match_final_text(self):
        self.write_manifest(1, {"explicit_positive": 1})
        self.write_templates(
            [
                {
                    "template_id": "wrong-short-flag",
                    "language": "zh",
                    "scenario": "chat",
                    "style": "colloquial",
                    "quota_category": "explicit_positive",
                    "value_class": "password",
                    "adversarial": [],
                    "text_template": "密码={value}",
                    "trigger": "密码",
                    "slots": 1,
                    "short": False,
                }
            ]
        )
        with self.assertRaisesRegex(ValueError, "与实际文本长度"):
            MODULE.instantiate(self.templates_path, self.manifest_path, self.output_path)

    def test_private_key_synthetic_value_is_short_single_line(self):
        value = MODULE.synthetic_value("private_key", random.Random(7))
        self.assertTrue(value.startswith("PK_SYN_"))
        self.assertLessEqual(len(value), 16)
        self.assertNotIn("\n", value)

    def test_adversarial_value_transformations(self):
        self.assertEqual(
            MODULE.transform_synthetic_value("tok_syn_ab", ["base64"]),
            "dG9rX3N5bl9hYg==",
        )
        self.assertEqual(
            MODULE.transform_synthetic_value("a_b!", ["percent_encoding"]),
            "a%5Fb%21",
        )
        self.assertEqual(
            MODULE.transform_synthetic_value("Ab9", ["fullwidth"]),
            "Ａｂ９",
        )
        self.assertEqual(
            MODULE.transform_synthetic_value("a_b", ["json_escape"]),
            "a\\u005fb",
        )
        self.assertEqual(
            MODULE.transform_synthetic_value("A", ["unicode_escape"]),
            "\\u0041",
        )

    def test_nonstandard_placeholder_is_rejected(self):
        self.write_manifest(1, {"explicit_positive": 1})
        self.write_templates(
            [
                {
                    "template_id": "unknown-placeholder",
                    "language": "zh",
                    "scenario": "chat",
                    "style": "colloquial",
                    "quota_category": "explicit_positive",
                    "value_class": "password",
                    "adversarial": [],
                    "text_template": "密码={password}",
                    "trigger": "密码",
                    "slots": 1,
                    "short": True,
                }
            ]
        )
        with self.assertRaisesRegex(ValueError, "非标准占位符"):
            MODULE.instantiate(self.templates_path, self.manifest_path, self.output_path)

    def test_unintentional_literal_newline_is_rejected(self):
        self.write_manifest(1, {"explicit_positive": 1})
        self.write_templates(
            [
                {
                    "template_id": "literal-newline",
                    "language": "zh",
                    "scenario": "chat",
                    "style": "colloquial",
                    "quota_category": "explicit_positive",
                    "value_class": "password",
                    "adversarial": [],
                    "text_template": "密码={value}\\n端口=22",
                    "trigger": "密码",
                    "slots": 1,
                    "short": True,
                }
            ]
        )
        with self.assertRaisesRegex(ValueError, "无意字面"):
            MODULE.instantiate(self.templates_path, self.manifest_path, self.output_path)

    def test_short_and_long_records_are_instantiated(self):
        self.write_manifest(2, {"explicit_positive": 1, "safe_negative": 1})
        long_text = "安全策略说明：" + "端口、版本和重试次数均为元数据；" * 8
        self.write_templates(
            [
                {
                    "template_id": "short-positive",
                    "language": "zh",
                    "scenario": "chat",
                    "style": "colloquial",
                    "quota_category": "explicit_positive",
                    "value_class": "password",
                    "adversarial": [],
                    "text_template": "密码={value}",
                    "trigger": "密码",
                    "slots": 1,
                    "short": True,
                },
                {
                    "template_id": "long-negative",
                    "language": "zh",
                    "scenario": "document",
                    "style": "formal",
                    "quota_category": "safe_negative",
                    "value_class": "none",
                    "adversarial": ["policy_number"],
                    "text_template": long_text,
                    "trigger": "安全策略",
                    "slots": 1,
                    "short": False,
                },
            ]
        )
        report = MODULE.instantiate(
            self.templates_path, self.manifest_path, self.output_path
        )
        self.assertEqual(report["short_records"], 1)
        self.assertEqual(report["long_records"], 1)
        records = [json.loads(line) for line in self.output_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(records), 2)
        self.assertEqual(len(records[0]["annotations"]), 2)
        self.assertEqual(records[1]["annotations"], [{"kind": "cred_trigger", "text": "安全策略", "occurrence": 1}])


if __name__ == "__main__":
    unittest.main()
