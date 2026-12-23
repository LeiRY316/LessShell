"""Token 分类损失与类别权重工具。"""

from __future__ import annotations

from collections.abc import Sequence

import torch
import torch.nn.functional as F


def compute_class_weights(
    label_counts: Sequence[int],
    mode: str = "inverse_frequency",
    cap: float | None = 100.0,
) -> torch.Tensor:
    """根据 token 标签频次计算归一化权重。"""

    if mode not in {"inverse_frequency", "sqrt_inverse_frequency"}:
        raise ValueError(f"不支持的类别权重模式：{mode}")
    counts = torch.tensor(label_counts, dtype=torch.float32)
    if counts.ndim != 1 or counts.numel() == 0 or torch.any(counts < 0):
        raise ValueError("label_counts 必须是非空一维非负计数")
    present = counts > 0
    if not torch.any(present):
        raise ValueError("label_counts 至少需要一个非零类别")

    inverse = torch.zeros_like(counts)
    inverse[present] = counts.sum() / (present.sum() * counts[present])
    if mode == "sqrt_inverse_frequency":
        inverse = torch.sqrt(inverse)
    inverse[~present] = 1.0
    inverse = inverse / inverse.mean()
    if cap is not None:
        if cap <= 0:
            raise ValueError("cap 必须为正数")
        inverse = torch.clamp(inverse, max=cap)
        inverse = inverse / inverse.mean()
    return inverse


def token_classification_loss(
    logits: torch.Tensor,
    labels: torch.Tensor,
    class_weights: torch.Tensor | None = None,
) -> torch.Tensor:
    """计算忽略 -100 的可选加权交叉熵。"""

    if logits.shape[:2] != labels.shape:
        raise ValueError("logits 与 labels 的 batch/sequence 形状不一致")
    return F.cross_entropy(
        logits.reshape(-1, logits.shape[-1]),
        labels.reshape(-1),
        ignore_index=-100,
        weight=class_weights,
    )
