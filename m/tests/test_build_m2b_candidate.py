import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "build_m2b_candidate", ROOT / "scripts" / "build_m2b_candidate.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def make_record(segment_id, batch_id, has_value=False, unresolved=False):
    text = "password=value" if has_value else "password=previous"
    spans = []
    if has_value:
        spans = [
            {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
            {"id": 2, "start": 9, "end": 14, "kind": "cred_value", "trigger_id": 1},
        ]
    elif unresolved:
        spans = [
            {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
            {"id": 2, "start": 9, "end": 17, "kind": "unresolved_reference"},
        ]
    return {
        "segment_id": segment_id,
        "text": text,
        "spans": spans,
        "meta": {"batch_id": batch_id, "provenance_id": batch_id},
    }


class BuildM2bCandidateTests(unittest.TestCase):
    def test_batch_policy_boundaries(self):
        self.assertEqual(MODULE.split_for_batch("syn-20261219-seed"), "train")
        self.assertEqual(MODULE.split_for_batch("syn-20261221-053"), "train")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-054"), "reserve")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-055"), "reserve")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-056"), "validation")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-060"), "validation")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-061"), "blind")
        self.assertEqual(MODULE.split_for_batch("syn-20261222-063"), "blind")
        self.assertEqual(
            MODULE.split_for_batch(
                "syn-20261222-064", {"syn-20261222-064", "syn-20261222-065", "syn-20261222-066"}
            ),
            "blind",
        )

    def test_evaluation_and_unknown_batches_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "独立评测集"):
            MODULE.split_for_batch("syn-20261221-034")
        with self.assertRaisesRegex(ValueError, "无法识别批次 ID"):
            MODULE.split_for_batch("not-a-batch")

    def test_negative_ratio_includes_unresolved_without_value(self):
        records = [
            make_record("a", "batch-a", has_value=True),
            make_record("b", "batch-b"),
            make_record("c", "batch-c", unresolved=True),
            make_record("d", "batch-d"),
        ]
        summary = MODULE.quota_summary(records)
        self.assertEqual(summary["negative_records"], 3)
        self.assertEqual(summary["negative_ratio"], 0.75)
        self.assertEqual(summary["concrete_negative_records"], 2)
        self.assertEqual(summary["concrete_negative_ratio"], 0.5)

    def test_component_cannot_cross_candidate_splits(self):
        component = {
            "id": "merged",
            "provenance_ids": ["syn-20261222-060", "syn-20261222-061"],
            "record_count": 2,
            "records": [
                make_record("a", "syn-20261222-060"),
                make_record("b", "syn-20261222-061"),
            ],
        }
        with self.assertRaisesRegex(ValueError, "隔离组件跨越候选划分"):
            MODULE.assign_components([component])


if __name__ == "__main__":
    unittest.main()
