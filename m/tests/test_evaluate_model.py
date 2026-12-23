"""训练内验证共用评分函数的轻量测试。"""

from __future__ import annotations

import unittest
from types import SimpleNamespace

import torch
from torch import nn

from m_data.evaluate import evaluate_model


class FakeTokenizer:
    def __call__(self, texts, **kwargs):
        return {
            "input_ids": [[0, 10, 11, 0] for _ in texts],
            "attention_mask": [[1, 1, 1, 1] for _ in texts],
            "offset_mapping": [[(0, 0), (0, 1), (1, 2), (0, 0)] for _ in texts],
        }


class FakeModel(nn.Module):
    def __init__(self):
        super().__init__()
        self.anchor = nn.Parameter(torch.zeros(1))

    def forward(self, input_ids, attention_mask):
        logits = torch.full((*input_ids.shape, 7), -10.0)
        logits[:, 1, 1] = 10.0  # B-cred_trigger
        logits[:, 2, 3] = 10.0  # B-cred_value
        return SimpleNamespace(logits=logits)


class TestEvaluateModel(unittest.TestCase):
    def setUp(self):
        self.records = [
            {
                "segment_id": "demo-0001",
                "text": "ab",
                "spans": [
                    {"id": 1, "start": 0, "end": 1, "kind": "cred_trigger"},
                    {
                        "id": 2,
                        "start": 1,
                        "end": 2,
                        "kind": "cred_value",
                        "trigger_id": 1,
                    },
                ],
                "meta": {"has_secret": True},
            }
        ]

    def test_scores_and_restores_training_mode(self):
        model = FakeModel()
        model.train()

        report = evaluate_model(
            self.records,
            model,
            FakeTokenizer(),
            device=torch.device("cpu"),
            return_predictions=True,
        )

        self.assertTrue(model.training)
        self.assertEqual(report["typed"]["f1"], 1.0)
        self.assertEqual(len(report["predictions"]), 1)
        self.assertEqual(len(report["predictions"][0]["spans"]), 2)

    def test_preserves_eval_mode(self):
        model = FakeModel()
        model.eval()

        evaluate_model(
            self.records,
            model,
            FakeTokenizer(),
            device=torch.device("cpu"),
        )

        self.assertFalse(model.training)

    def test_empty_validation_set_raises(self):
        with self.assertRaises(ValueError):
            evaluate_model(
                [],
                FakeModel(),
                FakeTokenizer(),
                device=torch.device("cpu"),
            )


if __name__ == "__main__":
    unittest.main()
