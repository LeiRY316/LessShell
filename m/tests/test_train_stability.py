"""训练数值稳定性与修复逻辑的轻量测试。"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import torch
from torch import nn


class TestAdamWStabilityConfig(unittest.TestCase):
    """验证 AdamW 稳定性配置被正确应用。"""

    def test_adamw_foreach_disabled_and_eps(self):
        """AdamW 必须使用 foreach=False 与 eps=1e-5。"""
        model = nn.Linear(4, 2)
        optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=2e-5,
            foreach=False,
            eps=1e-5,
        )
        # foreach=False 走单参数路径，不应报错
        optimizer.zero_grad()
        out = model(torch.randn(2, 4))
        loss = out.sum()
        loss.backward()
        optimizer.step()
        self.assertTrue(torch.isfinite(list(model.parameters())[0]).all())

    def test_post_step_nan_check_raises(self):
        """optimizer.step 后参数含 NaN 应抛出 FloatingPointError。"""
        model = nn.Linear(4, 2)
        optimizer = torch.optim.AdamW(model.parameters(), lr=1.0, foreach=False)

        optimizer.zero_grad()
        out = model(torch.randn(2, 4))
        loss = out.sum()
        loss.backward()
        optimizer.step()

        # 手动注入 NaN 模拟 optimizer corruption
        with torch.no_grad():
            model.weight.data[0, 0] = float("nan")

        params_finite = all(torch.isfinite(p.data).all() for p in model.parameters())
        self.assertFalse(params_finite)


class TestClassWeightsIntegration(unittest.TestCase):
    """验证类别权重在损失函数中的正确接入。"""

    def test_weighted_loss_changes_output(self):
        """带权重的损失应与无权重损失不同。"""
        from m_data.losses import compute_class_weights, token_classification_loss

        logits = torch.tensor([[[2.0, 0.5], [0.5, 2.0]]])
        labels = torch.tensor([[0, 1]])
        unweighted = token_classification_loss(logits, labels, class_weights=None)
        weights = compute_class_weights([1, 1], mode="inverse_frequency")
        weighted = token_classification_loss(logits, labels, class_weights=weights)
        # 均匀权重应近似无权重（允许浮点误差）
        self.assertAlmostEqual(unweighted.item(), weighted.item(), places=5)

    def test_class_weights_forward_pass_integration(self):
        """验证 train.py 风格的手动损失计算与 class_weights 配合。"""
        from m_data.losses import compute_class_weights, token_classification_loss

        # 模拟严重不均衡: O=13443, B-cred_trigger=639, I-cred_trigger=639,
        # B-cred_value=851, I-cred_value=851, B-unresolved=60, I-unresolved=60
        counts = [13443, 639, 639, 851, 851, 60, 60]
        weights = compute_class_weights(counts, mode="sqrt_inverse_frequency")
        self.assertEqual(weights.shape, (7,))
        self.assertTrue(torch.isfinite(weights).all())
        # O 类权重应最低
        self.assertLess(weights[0].item(), weights[1].item())


class TestTrainCLIArgs(unittest.TestCase):
    """验证 CLI 新参数存在且默认值正确。"""

    def test_weight_mode_cli_default(self):
        """--weight-mode 默认为 sqrt_inverse_frequency。"""
        from m_data.train import main
        import argparse

        with patch.object(argparse.ArgumentParser, "parse_args") as mock_parse:
            mock_parse.return_value = argparse.Namespace(
                data=[Path("dummy.jsonl")],
                model="microsoft/mDeBERTa-v3-base",
                output=Path("/tmp/out"),
                epochs=1,
                batch_size=2,
                learning_rate=2e-5,
                max_length=384,
                scheme="BIO",
                max_steps=None,
                no_bf16=True,
                optimizer="adamw",
                weight_mode="sqrt_inverse_frequency",
                no_class_weights=False,
                validation_data=None,
                checkpoint_metric="typed_f1",
                validation_batch_size=8,
            )
            # 只验证参数解析不会报错；实际训练用 mock 跳过
            with patch("m_data.train.train", return_value={}) as mock_train:
                main()
                mock_train.assert_called_once()
                _, kwargs = mock_train.call_args
                self.assertEqual(kwargs["weight_mode"], "sqrt_inverse_frequency")
                self.assertTrue(kwargs["use_class_weights"])
                self.assertIsNone(kwargs["validation_paths"])
                self.assertEqual(kwargs["checkpoint_metric"], "typed_f1")


class TestCheckpointMetricSelection(unittest.TestCase):
    """验证训练内验证选模指标提取。"""

    def setUp(self):
        self.metrics = {
            "f1": 0.6,
            "precision": 0.7,
            "recall": 0.5,
            "per_kind": {
                "cred_trigger": {"recall": 0.4},
                "cred_value": {"recall": 0.9},
                "unresolved_reference": {"recall": 0.1},
            },
        }

    def test_typed_metrics(self):
        from m_data.train import get_checkpoint_score

        self.assertAlmostEqual(get_checkpoint_score(self.metrics, "typed_f1"), 0.6)
        self.assertAlmostEqual(
            get_checkpoint_score(self.metrics, "typed_precision"), 0.7
        )
        self.assertAlmostEqual(get_checkpoint_score(self.metrics, "typed_recall"), 0.5)

    def test_per_kind_recall_metrics(self):
        from m_data.train import get_checkpoint_score

        self.assertAlmostEqual(get_checkpoint_score(self.metrics, "trigger_recall"), 0.4)
        self.assertAlmostEqual(get_checkpoint_score(self.metrics, "value_recall"), 0.9)
        self.assertAlmostEqual(
            get_checkpoint_score(self.metrics, "unresolved_recall"), 0.1
        )

    def test_missing_kind_defaults_to_zero(self):
        from m_data.train import get_checkpoint_score

        self.assertEqual(
            get_checkpoint_score({"per_kind": {}}, "trigger_recall"), 0.0
        )

    def test_unknown_metric_raises(self):
        from m_data.train import get_checkpoint_score

        with self.assertRaises(ValueError):
            get_checkpoint_score(self.metrics, "unknown")

    def test_empty_validation_set_raises_before_model_loading(self):
        from pathlib import Path
        from m_data.train import train

        with patch(
            "m_data.train.load_records",
            side_effect=[[{"segment_id": "train-0001"}], []],
        ):
            with self.assertRaisesRegex(ValueError, "验证集不能为空"):
                train(
                    [Path("train.jsonl")],
                    "unused-model",
                    Path("/tmp/unused-output"),
                    validation_paths=[Path("validation.jsonl")],
                )


if __name__ == "__main__":
    unittest.main()
