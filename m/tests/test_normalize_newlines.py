import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "normalize_newlines", ROOT / "scripts" / "normalize_newlines.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class NormalizeNewlinesTests(unittest.TestCase):
    def test_literal_backslash_n_becomes_real_newline(self):
        record = {
            "text": "first\\nsecond",
            "annotations": [
                {"kind": "cred_trigger", "text": "first", "occurrence": 1},
                {
                    "kind": "cred_value",
                    "text": "second\\nthird",
                    "occurrence": 1,
                    "trigger_index": 0,
                },
            ],
        }
        normalized, count = MODULE.normalize_record(record)
        self.assertEqual(count, 2)
        self.assertIn("\n", normalized["text"])
        self.assertNotIn("\\n", normalized["text"])
        self.assertIn("\n", normalized["annotations"][1]["text"])
        self.assertNotIn("\\n", normalized["annotations"][1]["text"])


if __name__ == "__main__":
    unittest.main()
