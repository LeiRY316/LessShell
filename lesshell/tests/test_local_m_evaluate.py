"""LocalM 端到端评测统计与档 2 量化门槛回归。"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

DEMO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "local_m_evaluate", DEMO / "experiments" / "local_m_evaluate.py"
)
evaluate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evaluate)


def pipeline_result(**overrides):
    base = {
        "plaintext_leaks": 0,
        "benign_records": 1,
        "benign_overmask_rate": 0.0,
        "benign_true_overmask_rate": 0.0,
        "latency_ms": {"cold_start": 1000.0, "p95": 10.0},
    }
    base.update(overrides)
    return base


class LocalMEvaluateTests(unittest.TestCase):
    def test_all_layer_overmask_counts_pre_m_shield(self):
        record = {"segment_id": "benign-1", "text": "password=benignvalue",
                  "spans": [], "meta": {}}
        result = evaluate.evaluate_pipeline([record], evaluate.m_backend.OfflineM())
        self.assertGreaterEqual(result["masked_total"], 1)
        self.assertGreaterEqual(result["overmask"], 1)
        self.assertEqual(result["m_adopted"], 0)
        self.assertEqual(result["benign_overmask_rate"], 1.0)

    def test_tier2_blind_requires_unresolved_metrics(self):
        typed = {
            "overall": {"f1": 0.91},
            "per_kind": {"unresolved_reference": {
                "f1": 0.70, "precision": 0.80, "recall": 0.80,
            }},
        }
        result = evaluate.tier2_quantitative(
            typed, pipeline_result(), "blind.jsonl", provisional=True)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["blind_unresolved_f1"])
        self.assertFalse(result["full_tier2_accepted"])

    def test_tier2_034_uses_independent_threshold(self):
        typed = {"overall": {"f1": 0.92}, "per_kind": {}}
        failed = evaluate.tier2_quantitative(
            typed, pipeline_result(), "syn-034.jsonl", provisional=True)
        self.assertFalse(failed["checks"]["unseen_034_overall_f1"])
        typed["overall"]["f1"] = 0.94
        passed = evaluate.tier2_quantitative(
            typed, pipeline_result(), "syn-034.jsonl", provisional=True)
        self.assertTrue(passed["passed"])
        self.assertFalse(passed["full_tier2_accepted"])

    def test_tier2_requires_benign_records(self):
        typed = {"overall": {"f1": 1.0}, "per_kind": {}}
        result = evaluate.tier2_quantitative(
            typed, pipeline_result(benign_records=0),
            "validation.jsonl", provisional=False)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["benign_records_present"])

    def test_tier2_benign_true_overmask_gate(self):
        typed = {"overall": {"f1": 1.0}, "per_kind": {}}
        result = evaluate.tier2_quantitative(
            typed, pipeline_result(benign_overmask_rate=0.06,
                                   benign_true_overmask_rate=0.06),
            "validation.jsonl", provisional=False)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["benign_true_overmask_rate"])

    def test_overmask_classification_separates_boundary_and_false_positive(self):
        self.assertEqual(
            evaluate.classify_overmask("<pending>", set()),
            "benign_true_overmask",
        )
        self.assertEqual(
            evaluate.classify_overmask("hunter2", {"hunter2!"}),
            "boundary_mismatch",
        )
        self.assertEqual(
            evaluate.classify_overmask("attachment", {"handoff section C"}),
            "positive_false_positive",
        )
        self.assertEqual(
            evaluate.classify_overmask("cred_abc23==", {"real-secret"}),
            "symbolic_residue",
        )
        self.assertEqual(
            evaluate.classify_overmask("cred_abc23；", {"real-secret"}),
            "symbolic_residue",
        )


if __name__ == "__main__":
    unittest.main()
