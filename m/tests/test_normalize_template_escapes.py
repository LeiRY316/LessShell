"""模板转义规范化测试。"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "normalize_template_escapes", ROOT / "scripts" / "normalize_template_escapes.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class NormalizeTemplateEscapesTests(unittest.TestCase):
    def test_normalizes_literal_newline_and_quote(self):
        record = {
            "template_id": "demo",
            "adversarial": [],
            "text_template": '甲\\n乙说\\"你好\\"',
        }
        updated, changed = MODULE.normalize_template_record(record)
        self.assertTrue(changed)
        self.assertEqual(updated["text_template"], '甲\n乙说"你好"')

    def test_normalizes_structural_escapes_with_value_escape_adversarial(self):
        record = {
            "template_id": "demo",
            "adversarial": ["json_escape"],
            "text_template": 'line1\\n"client_secret={value}"',
        }
        updated, changed = MODULE.normalize_template_record(record)
        self.assertTrue(changed)
        self.assertEqual(updated["text_template"], 'line1\n"client_secret={value}"')
        self.assertEqual(updated["adversarial"], ["json_escape"])

    def test_normalizes_double_backslash_quotes_and_line_endings(self):
        record = {
            "template_id": "demo",
            "adversarial": [],
            "text_template": '/*\\\\\n * {\\\\"client_secret\\\\":\\\\"{value}\\\\"}\\\\\n */',
        }
        updated, changed = MODULE.normalize_template_record(record)
        self.assertTrue(changed)
        self.assertEqual(updated["text_template"], '/*\n * {"client_secret":"{value}"}\n */')

    def test_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "templates.jsonl"
            output = root / "normalized.jsonl"
            source.write_text(
                json.dumps(
                    {
                        "template_id": "demo",
                        "adversarial": [],
                        "text_template": "a\\nb",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            report = MODULE.normalize_file(source, output)
            self.assertEqual(report["changed"], 1)
            normalized = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(normalized["text_template"], "a\nb")


if __name__ == "__main__":
    unittest.main()
