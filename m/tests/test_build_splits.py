import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "build_splits", ROOT / "scripts" / "build_splits.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def make_record(segment_id, batch_id, family, value=None):
    if value is None:
        text = f"{family} safe metadata"
        spans = []
    else:
        text = f"password={value}"
        spans = [
            {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
            {"id": 2, "start": 9, "end": 9 + len(value), "kind": "cred_value", "trigger_id": 1},
        ]
    return {
        "segment_id": segment_id,
        "text": text,
        "spans": spans,
        "meta": {
            "language": "zh",
            "source": "synthetic",
            "template_family": family,
            "scenario": "chat",
            "style": "colloquial",
            "adversarial": [],
            "has_secret": value is not None,
            "value_class": "password" if value is not None else "none",
            "quota_category": "explicit_positive" if value is not None else "safe_negative",
            "batch_id": batch_id,
            "provenance_id": batch_id,
            "prompt_version": "test",
            "generation_model": "test",
        },
    }


class BuildSplitsTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_batch(self, name, records):
        path = self.root / f"{name}.jsonl"
        path.write_text(
            "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
            encoding="utf-8",
        )
        return path

    def test_shared_value_merges_provenance_components(self):
        inputs = [
            self.write_batch(
                "a",
                [
                    make_record("a-1", "batch-a", "family-a", "shared_syn_value"),
                    make_record("a-2", "batch-a", "family-a2"),
                ],
            ),
            self.write_batch(
                "b", [make_record("b-1", "batch-b", "family-b", "shared_syn_value")]
            ),
            self.write_batch("c", [make_record("c-1", "batch-c", "family-c")]),
            self.write_batch("d", [make_record("d-1", "batch-d", "family-d")]),
        ]
        ledger = MODULE.build_splits(
            inputs,
            self.root / "processed",
            self.root / "ledger.json",
            (0.6, 0.2, 0.2),
        )
        self.assertTrue(ledger["isolation"]["passed"])
        merged = [
            component
            for component in ledger["components"]
            if set(component["provenance_ids"]) == {"batch-a", "batch-b"}
        ]
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["record_count"], 3)
        self.assertEqual(
            {name: stats["records"] for name, stats in ledger["splits"].items()},
            {"train": 3, "validation": 1, "test": 1},
        )

    def test_duplicate_segment_id_is_rejected(self):
        record = make_record("duplicate", "batch-a", "family-a")
        path = self.write_batch("duplicate", [record, record])
        with self.assertRaisesRegex(ValueError, "segment_id 重复"):
            MODULE.build_splits(
                [path], self.root / "processed", self.root / "ledger.json", (0.6, 0.2, 0.2)
            )


if __name__ == "__main__":
    unittest.main()
