import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "build_v11_train", ROOT / "scripts" / "build_v11_train.py"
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
            "template_family": family,
            "provenance_id": batch_id,
            "language": "zh",
            "quota_category": "explicit_positive" if value else "safe_negative",
        },
    }


class BuildV11TrainTests(unittest.TestCase):
    def test_exact_isolation_rejects_shared_value(self):
        splits = {name: [] for name in MODULE.NAMES}
        splits["train"] = [make_record("a", "batch-a", "family-a", "shared_syn_value")]
        splits["validation"] = [make_record("b", "batch-b", "family-b", "shared_syn_value")]
        with self.assertRaisesRegex(ValueError, "存在泄漏"):
            MODULE.check_isolation(splits)

    def test_summarize_negative_ratio_includes_unresolved_without_value(self):
        records = [
            make_record("a", "batch-a", "family-a", "secret_syn_value"),
            make_record("b", "batch-b", "family-b"),
            make_record("c", "batch-c", "family-c"),
        ]
        summary = MODULE.summarize(records)
        self.assertEqual(summary["negative_records"], 2)
        self.assertAlmostEqual(summary["negative_ratio"], 2 / 3)


if __name__ == "__main__":
    unittest.main()
