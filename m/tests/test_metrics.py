import unittest

from m_data.metrics import compute_span_metrics


class MetricTests(unittest.TestCase):
    def test_exact_span_metrics(self):
        gold = [
            {
                "segment_id": "s1",
                "spans": [
                    {"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"},
                    {
                        "id": 2,
                        "start": 3,
                        "end": 6,
                        "kind": "cred_value",
                        "trigger_id": 1,
                    },
                ],
            }
        ]
        pred = [
            {
                "segment_id": "s1",
                "spans": [
                    {"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"},
                    {
                        "id": 2,
                        "start": 3,
                        "end": 6,
                        "kind": "cred_value",
                        "trigger_id": 1,
                    },
                    {"id": 3, "start": 8, "end": 9, "kind": "cred_value"},
                ],
            }
        ]
        metrics = compute_span_metrics(gold, pred)
        self.assertEqual(metrics["tp"], 2)
        self.assertEqual(metrics["fp"], 1)
        self.assertEqual(metrics["fn"], 0)
        self.assertAlmostEqual(metrics["precision"], 2 / 3)
        self.assertAlmostEqual(metrics["recall"], 1.0)
        self.assertAlmostEqual(metrics["f1"], 0.8)

    def test_label_agnostic_matching(self):
        gold = [
            {
                "segment_id": "s1",
                "spans": [{"id": 1, "start": 0, "end": 2, "kind": "cred_trigger"}],
            }
        ]
        pred = [
            {
                "segment_id": "s1",
                "spans": [{"id": 1, "start": 0, "end": 2, "kind": "cred_value"}],
            }
        ]
        typed = compute_span_metrics(gold, pred, label_agnostic=False)
        untyped = compute_span_metrics(gold, pred, label_agnostic=True)
        self.assertEqual(typed["tp"], 0)
        self.assertEqual(untyped["tp"], 1)


if __name__ == "__main__":
    unittest.main()
