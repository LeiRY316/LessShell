import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


VALIDATOR = load_module("validate_batch", ROOT / "scripts" / "validate_batch.py")
SIMILARITY = load_module("check_prior_similarity", ROOT / "scripts" / "check_prior_similarity.py")


def record(segment_id, family, text):
    return {"segment_id": segment_id, "text": text, "spans": [], "meta": {"template_family": family}}


class ValidateBatchTests(unittest.TestCase):
    def test_near_duplicates_are_split_by_template_family(self):
        records = [
            record("a-1", "family-a", "alpha bravo charlie 111"),
            record("a-2", "family-a", "alpha bravo charlie 222"),
            record("b-1", "family-b", "delta echo foxtrot 333"),
            record("b-2", "family-c", "delta echo foxtrot 444"),
        ]
        cross_family, same_family = VALIDATOR.within_batch_near_duplicates(
            records, SIMILARITY, threshold=0.9
        )
        self.assertEqual(len(cross_family), 1)
        self.assertEqual(len(same_family), 1)
        self.assertEqual(cross_family[0]["left_id"], "b-1")
        self.assertEqual(cross_family[0]["right_id"], "b-2")
        self.assertEqual(same_family[0]["left_id"], "a-1")
        self.assertEqual(same_family[0]["right_id"], "a-2")


if __name__ == "__main__":
    unittest.main()
