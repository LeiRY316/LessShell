"""模型推理与精确 span 评分入口。"""

from __future__ import annotations

import argparse
import json
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import torch
from transformers import AutoModelForTokenClassification, AutoTokenizer

from .data import load_records
from .metrics import compute_span_metrics
from .spans import decode_labels_to_spans, labels_for_scheme


def evaluate_model(
    records: list[dict[str, Any]],
    model: Any,
    tokenizer: Any,
    max_length: int = 384,
    scheme: str = "BIO",
    batch_size: int = 8,
    device: torch.device | None = None,
    bf16: bool = False,
    return_predictions: bool = False,
) -> dict:
    """在已加载模型上评分，供独立评估和训练内验证共用。"""

    if not records:
        raise ValueError("验证集不能为空")
    if device is None:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    was_training = model.training
    model.to(device)
    model.eval()
    labels = labels_for_scheme(scheme)
    predictions = []
    autocast_enabled = device.type == "cuda" and bf16
    autocast_context = (
        torch.autocast(device_type="cuda", dtype=torch.bfloat16)
        if autocast_enabled
        else nullcontext()
    )

    try:
        with torch.no_grad(), autocast_context:
            for start in range(0, len(records), batch_size):
                batch_records = records[start : start + batch_size]
                encoded_batch = tokenizer(
                    [record["text"] for record in batch_records],
                    return_offsets_mapping=True,
                    truncation=True,
                    max_length=max_length,
                    padding=True,
                )
                offsets_batch = encoded_batch.pop("offset_mapping")
                input_ids = torch.tensor(encoded_batch["input_ids"], device=device)
                attention_mask = torch.tensor(
                    encoded_batch["attention_mask"], device=device
                )
                logits = model(
                    input_ids=input_ids, attention_mask=attention_mask
                ).logits
                pred_ids = logits.argmax(dim=-1).cpu().tolist()

                for record, offsets, ids in zip(
                    batch_records, offsets_batch, pred_ids
                ):
                    offset_mapping = [tuple(pair) for pair in offsets]
                    string_labels = [labels[label_id] for label_id in ids]
                    spans = decode_labels_to_spans(
                        record["text"],
                        offset_mapping,
                        string_labels,
                        scheme=scheme,
                        strict_pairing=False,
                    )
                    predictions.append(
                        {"segment_id": record["segment_id"], "spans": spans}
                    )
    finally:
        model.train(was_training)

    typed = compute_span_metrics(records, predictions, label_agnostic=False)
    untyped = compute_span_metrics(records, predictions, label_agnostic=True)
    report = {
        "records": len(records),
        "typed": typed,
        "label_agnostic": untyped,
    }
    if return_predictions:
        report["predictions"] = predictions
    return report


def evaluate(
    data_path: Path,
    model_path: Path,
    max_length: int = 384,
    scheme: str = "BIO",
    batch_size: int = 8,
    bf16: bool = False,
) -> dict:
    records = load_records(data_path)
    tokenizer = AutoTokenizer.from_pretrained(model_path)
    model = AutoModelForTokenClassification.from_pretrained(model_path)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    if hasattr(model, "set_use_kernels"):
        model.set_use_kernels(False)

    report = evaluate_model(
        records,
        model,
        tokenizer,
        max_length=max_length,
        scheme=scheme,
        batch_size=batch_size,
        device=device,
        bf16=bf16 and device.type == "cuda",
        return_predictions=True,
    )
    return {
        "model": str(model_path),
        "scheme": scheme,
        **report,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="评估本地 M token classifier")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--max-length", type=int, default=384)
    parser.add_argument("--scheme", choices=["BIO", "BIES"], default="BIO")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument(
        "--bf16",
        action="store_true",
        help="在 CUDA 上使用 bfloat16 推理；默认保持 fp32 以兼容历史评测",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    report = evaluate(
        args.data,
        args.model,
        max_length=args.max_length,
        scheme=args.scheme,
        batch_size=args.batch_size,
        bf16=args.bf16,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in report.items() if k != "predictions"},
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
