"""mDeBERTa BIO/BIES 微调训练入口。"""

from __future__ import annotations

import argparse
import json
import tempfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any

import torch
from torch.utils.data import DataLoader
from transformers import (
    AutoModelForTokenClassification,
    AutoTokenizer,
    get_linear_schedule_with_warmup,
)

from .data import SpanDataset, collate_records, load_records
from .evaluate import evaluate_model
from .losses import compute_class_weights, token_classification_loss
from .spans import labels_for_scheme


CHECKPOINT_METRICS = (
    "typed_f1",
    "typed_precision",
    "typed_recall",
    "trigger_recall",
    "value_recall",
    "unresolved_recall",
)


def get_checkpoint_score(typed_metrics: dict[str, Any], metric: str) -> float:
    """从 typed span 指标中提取训练内验证选模分数。"""

    if metric == "typed_f1":
        return float(typed_metrics["f1"])
    if metric == "typed_precision":
        return float(typed_metrics["precision"])
    if metric == "typed_recall":
        return float(typed_metrics["recall"])
    kind_by_metric = {
        "trigger_recall": "cred_trigger",
        "value_recall": "cred_value",
        "unresolved_recall": "unresolved_reference",
    }
    if metric not in kind_by_metric:
        raise ValueError(f"不支持的 checkpoint 指标：{metric}")
    return float(
        typed_metrics.get("per_kind", {})
        .get(kind_by_metric[metric], {})
        .get("recall", 0.0)
    )


def train(
    data_paths: list[Path],
    model_name: str,
    output_dir: Path,
    epochs: int = 3,
    batch_size: int = 4,
    learning_rate: float = 2e-5,
    max_length: int = 384,
    scheme: str = "BIO",
    max_steps: int | None = None,
    bf16: bool = True,
    optimizer_name: str = "adamw",
    weight_mode: str = "sqrt_inverse_frequency",
    use_class_weights: bool = True,
    validation_paths: list[Path] | None = None,
    checkpoint_metric: str = "typed_f1",
    validation_batch_size: int = 8,
) -> dict:
    if checkpoint_metric not in CHECKPOINT_METRICS:
        raise ValueError(f"不支持的 checkpoint 指标：{checkpoint_metric}")

    records = load_records(data_paths)
    validation_records = (
        load_records(validation_paths) if validation_paths else None
    )
    if validation_paths and not validation_records:
        raise ValueError("验证集不能为空")
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    labels = labels_for_scheme(scheme)
    label2id = {label: index for index, label in enumerate(labels)}
    id2label = {index: label for label, index in label2id.items()}

    model = AutoModelForTokenClassification.from_pretrained(
        model_name,
        num_labels=len(labels),
        id2label=id2label,
        label2id=label2id,
        ignore_mismatched_sizes=True,
    )
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    if hasattr(model, "set_use_kernels"):
        model.set_use_kernels(False)
    model.train()

    dataset = SpanDataset(records, tokenizer, max_length=max_length, scheme=scheme)
    loader = DataLoader(
        dataset,
        batch_size=batch_size,
        shuffle=True,
        collate_fn=collate_records,
    )

    # Compute optional class weights from training data label distribution.
    class_weights = None
    if use_class_weights:
        label_counts = [0] * len(labels)
        for item in dataset:
            for label_id in item["labels"].tolist():
                if label_id != -100:
                    label_counts[label_id] += 1
        if sum(label_counts) > 0:
            class_weights = compute_class_weights(label_counts, mode=weight_mode)
            class_weights = class_weights.to(device)

    if optimizer_name == "adamw":
        optimizer = torch.optim.AdamW(
            model.parameters(),
            lr=learning_rate,
            foreach=False,
            eps=1e-5,
        )
    elif optimizer_name == "sgd":
        optimizer = torch.optim.SGD(model.parameters(), lr=learning_rate, momentum=0.9)
    else:
        raise ValueError(f"不支持的优化器：{optimizer_name}")
    total_steps = len(loader) * epochs
    scheduler = get_linear_schedule_with_warmup(
        optimizer,
        num_warmup_steps=max(1, int(total_steps * 0.1)),
        num_training_steps=total_steps,
    )

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    validation_history: list[dict[str, Any]] = []
    best_score = float("-inf")
    best_epoch: int | None = None
    best_validation: dict[str, Any] | None = None

    # 最佳 checkpoint 只保留在临时目录；训练结束后加载并写入最终输出目录。
    with ExitStack() as stack:
        best_checkpoint_dir: Path | None = None
        if validation_records is not None:
            checkpoint_root = Path(
                stack.enter_context(
                    tempfile.TemporaryDirectory(
                        prefix=f".{output_dir.name}-best-",
                        dir=output_dir.parent,
                    )
                )
            )
            best_checkpoint_dir = checkpoint_root / "checkpoint"

        step = 0
        loss_history: list[dict[str, Any]] = []
        for epoch in range(epochs):
            epoch_loss = 0.0
            epoch_batches = 0
            for batch in loader:
                input_ids = batch["input_ids"].to(device)
                attention_mask = batch["attention_mask"].to(device)
                labels_tensor = batch["labels"].to(device)

                optimizer.zero_grad(set_to_none=True)
                with torch.autocast(
                    device_type="cuda",
                    dtype=torch.bfloat16,
                    enabled=device.type == "cuda" and bf16,
                ):
                    outputs = model(
                        input_ids=input_ids,
                        attention_mask=attention_mask,
                        labels=None,
                    )
                    loss = token_classification_loss(
                        outputs.logits, labels_tensor, class_weights=class_weights
                    )
                if not torch.isfinite(loss):
                    raise FloatingPointError(
                        f"第 {step + 1} 步 loss 非有限值：{loss}"
                    )
                loss.backward()
                grad_norm = torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                if not torch.isfinite(grad_norm):
                    raise FloatingPointError(
                        f"第 {step + 1} 步梯度非有限值：loss={loss}, grad_norm={grad_norm}"
                    )
                optimizer.step()
                scheduler.step()

                # Post-step parameter finiteness check to catch optimizer corruption.
                if not all(
                    torch.isfinite(p.data).all() for p in model.parameters()
                ):
                    raise FloatingPointError(
                        f"第 {step + 1} 步 optimizer.step 后参数含 NaN/Inf"
                    )

                step += 1
                epoch_loss += float(loss.detach().cpu())
                epoch_batches += 1
                if max_steps is not None and step >= max_steps:
                    break

            mean_loss = epoch_loss / max(epoch_batches, 1)
            loss_history.append(
                {"epoch": epoch + 1, "loss": mean_loss, "steps": epoch_batches}
            )
            print(f"epoch={epoch + 1} loss={mean_loss:.6f} steps={epoch_batches}")

            if validation_records is not None and best_checkpoint_dir is not None:
                validation_report = evaluate_model(
                    validation_records,
                    model,
                    tokenizer,
                    max_length=max_length,
                    scheme=scheme,
                    batch_size=validation_batch_size,
                    device=device,
                    bf16=bf16,
                )
                score = get_checkpoint_score(
                    validation_report["typed"], checkpoint_metric
                )
                validation_history.append(
                    {
                        "epoch": epoch + 1,
                        "score": score,
                        "metrics": validation_report,
                    }
                )
                print(
                    f"validation epoch={epoch + 1} "
                    f"{checkpoint_metric}={score:.6f} "
                    f"typed_f1={validation_report['typed']['f1']:.6f}"
                )
                if score > best_score:
                    best_score = score
                    best_epoch = epoch + 1
                    best_validation = validation_report
                    model.save_pretrained(best_checkpoint_dir)
                    tokenizer.save_pretrained(best_checkpoint_dir)
                model.train()

            if max_steps is not None and step >= max_steps:
                break

        # 训练结束后不再需要优化器状态，及时释放其对旧模型参数的引用。
        del optimizer, scheduler

        if best_checkpoint_dir is not None and best_epoch is not None:
            model = AutoModelForTokenClassification.from_pretrained(
                best_checkpoint_dir
            )
            model.to(device)
            if hasattr(model, "set_use_kernels"):
                model.set_use_kernels(False)

        output_dir.mkdir(parents=True, exist_ok=True)
        model.save_pretrained(output_dir)
        tokenizer.save_pretrained(output_dir)

    report = {
        "model": model_name,
        "scheme": scheme,
        "records": len(records),
        "epochs": epochs,
        "batch_size": batch_size,
        "learning_rate": learning_rate,
        "max_length": max_length,
        "steps": step,
        "loss_history": loss_history,
        "device": str(device),
        "bf16": device.type == "cuda" and bf16,
        "optimizer": optimizer_name,
        "weight_mode": weight_mode if use_class_weights else "none",
        "use_class_weights": use_class_weights,
        "validation_records": len(validation_records) if validation_records else 0,
        "checkpoint_metric": checkpoint_metric if validation_records else None,
        "best_epoch": best_epoch,
        "best_validation": best_validation,
        "validation_history": validation_history,
    }
    (output_dir / "training_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="训练本地 M token classifier")
    parser.add_argument("--data", type=Path, nargs="+", required=True)
    parser.add_argument("--model", default="microsoft/mDeBERTa-v3-base")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--max-length", type=int, default=384)
    parser.add_argument("--scheme", choices=["BIO", "BIES"], default="BIO")
    parser.add_argument("--max-steps", type=int)
    parser.add_argument("--no-bf16", action="store_true")
    parser.add_argument("--optimizer", choices=["adamw", "sgd"], default="adamw")
    parser.add_argument(
        "--weight-mode",
        choices=["inverse_frequency", "sqrt_inverse_frequency"],
        default="sqrt_inverse_frequency",
        help="训练集 token 类别权重模式（默认 sqrt_inverse_frequency）",
    )
    parser.add_argument(
        "--no-class-weights",
        action="store_true",
        help="禁用类别加权损失",
    )
    parser.add_argument(
        "--validation-data",
        type=Path,
        nargs="+",
        help="独立验证集；提供后每个 epoch 评分并保留最佳 checkpoint",
    )
    parser.add_argument(
        "--checkpoint-metric",
        choices=CHECKPOINT_METRICS,
        default="typed_f1",
        help="验证集选模指标（默认 typed_f1）",
    )
    parser.add_argument(
        "--validation-batch-size",
        type=int,
        default=8,
        help="训练内验证 batch size",
    )
    args = parser.parse_args()

    report = train(
        data_paths=args.data,
        model_name=args.model,
        output_dir=args.output,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        max_length=args.max_length,
        scheme=args.scheme,
        max_steps=args.max_steps,
        bf16=not args.no_bf16,
        optimizer_name=args.optimizer,
        weight_mode=args.weight_mode,
        use_class_weights=not args.no_class_weights,
        validation_paths=args.validation_data,
        checkpoint_metric=args.checkpoint_metric,
        validation_batch_size=args.validation_batch_size,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
