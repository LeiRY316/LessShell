import unittest

import torch

from m_data.losses import compute_class_weights, token_classification_loss


class LossTests(unittest.TestCase):
    def test_inverse_frequency_weights_are_normalized(self):
        weights = compute_class_weights([100, 10, 1], cap=None)
        self.assertAlmostEqual(weights.mean().item(), 1.0, places=5)
        self.assertGreater(weights[2].item(), weights[1].item())
        self.assertGreater(weights[1].item(), weights[0].item())

    def test_absent_class_gets_neutral_weight(self):
        weights = compute_class_weights([100, 0, 10], cap=None)
        self.assertTrue(torch.isfinite(weights).all())
        self.assertGreater(weights[2].item(), weights[0].item())

    def test_weighted_loss_ignores_minus_100(self):
        logits = torch.tensor([[[2.0, 0.0], [0.0, 2.0], [0.0, 2.0]]])
        labels = torch.tensor([[0, -100, 1]])
        loss = token_classification_loss(logits, labels)
        self.assertTrue(torch.isfinite(loss))
        self.assertLess(loss.item(), 0.2)

    def test_invalid_weight_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            compute_class_weights([1, 2], mode="unknown")


if __name__ == "__main__":
    unittest.main()
