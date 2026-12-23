"""tokenizer、offset mapping 与模型加载冒烟。"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch
from transformers import AutoModelForTokenClassification, AutoTokenizer

from .data import SpanDataset, load_records
from .spans import char_spans_to_labels, decode_labels_to_spans, labels_for_scheme


def run_smoke(model_name: str, data_path: Path, max_length: int = 384) -> dict:
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    labels = labels_for_scheme("BIO")
    label2id = {label: index for index, label in enumerate(labels)}
    id2label = {index: label for label, index in label2id.items()}
    model = AutoModelForTokenClassification.from_pretrained(
        model_name,
        num_labels=len(labels),
        id2label=id2label,
        label2id=label2id,
        ignore_mismatched_sizes=True,
    )
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    model.eval()

    records = load_records(data_path)
    dataset = SpanDataset(records[:5], tokenizer, max_length=max_length, scheme="BIO")

    checks = []
    with torch.no_grad():
        for index in range(len(dataset)):
            item = dataset[index]
            encoded = tokenizer(
                item["text"],
                return_offsets_mapping=True,
                truncation=True,
                max_length=max_length,
                padding="max_length",
            )
            offsets = [tuple(pair) for pair in encoded.pop("offset_mapping")]
            string_labels = char_spans_to_labels(item["gold_spans"], offsets, scheme="BIO")
            decoded = decode_labels_to_spans(item["text"], offsets, string_labels, scheme="BIO")
            exact = decoded == item["gold_spans"]

            input_ids = torch.tensor([encoded["input_ids"]], device=device)
            attention_mask = torch.tensor([encoded["attention_mask"]], device=device)
            output = model(input_ids=input_ids, attention_mask=attention_mask)
            checks.append(
                {
                    "segment_id": item["segment_id"],
                    "round_trip_exact": exact,
                    "gold_spans": len(item["gold_spans"]),
                    "decoded_spans": len(decoded),
                    "logits_shape": list(output.logits.shape),
                }
            )

    return {
        "model": model_name,
        "device": device,
        "cuda_available": torch.cuda.is_available(),
        "records_checked": len(checks),
        "checks": checks,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="M tokenizer/offset mapping 冒烟")
    parser.add_argument("--model", default="microsoft/mDeBERTa-v3-base")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--max-length", type=int, default=384)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    report = run_smoke(args.model, args.data, args.max_length)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
