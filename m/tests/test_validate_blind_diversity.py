import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "validate_blind_diversity", ROOT / "scripts" / "validate_blind_diversity.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def make_record(segment_id, text, family, value=None):
    if value is None:
        spans = []
    else:
        start = text.index(value)
        spans = [
            {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
            {"id": 2, "start": start, "end": start + len(value), "kind": "cred_value", "trigger_id": 1},
        ]
    return {
        "segment_id": segment_id,
        "text": text,
        "spans": spans,
        "meta": {"template_family": family, "language": "zh"},
    }


class ValidateBlindDiversityTests(unittest.TestCase):
    def write_jsonl(self, path, records):
        path.write_text(
            "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
            encoding="utf-8",
        )
        return path

    def audit(self, blind, references):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            blind_path = self.write_jsonl(root / "blind.jsonl", blind)
            reference_path = self.write_jsonl(root / "reference.jsonl", references)
            return MODULE.audit_blind([blind_path], [reference_path], threshold=0.90)

    def test_short_normalized_duplicates_are_rejected(self):
        records = [
            make_record("a", "password=aaa", "family-a", "aaa"),
            make_record("b", "password=bbb", "family-b", "bbb"),
        ]
        report = self.audit(records, [])
        self.assertFalse(report["valid"])
        self.assertTrue(
            any(error["code"] == "BLIND_NORMALIZED_DUPLICATE" for error in report["errors"])
        )

    def test_cross_split_short_near_duplicate_is_rejected(self):
        blind = [make_record("a", "password=aaa", "family-a", "aaa")]
        references = [make_record("b", "password=bbb", "family-b", "bbb")]
        report = self.audit(blind, references)
        self.assertFalse(report["valid"])
        self.assertTrue(
            any(error["code"] == "CROSS_SPLIT_NEAR_DUPLICATE" for error in report["errors"])
        )

    def test_sequential_value_slots_are_rejected(self):
        records = [
            make_record(f"v{index}", f"password=Pw_syn_{letter}aaaa", f"family-{index}", f"Pw_syn_{letter}aaaa")
            for index, letter in enumerate("ABCDE")
        ]
        report = self.audit(records, [])
        self.assertFalse(report["valid"])
        self.assertTrue(
            any(
                error["code"] == "BLIND_SEQUENTIAL_VALUE_PATTERN"
                for error in report["errors"]
            )
        )

    def test_distinct_short_records_pass(self):
        blind = [make_record("a", "password=aaa", "family-a", "aaa")]
        references = [make_record("b", "port=8443", "family-b")]
        report = self.audit(blind, references)
        self.assertTrue(report["valid"])
        self.assertEqual(report["stats"]["blind_near_duplicate_pairs"], 0)


if __name__ == "__main__":
    unittest.main()
