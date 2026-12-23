"""JSONL 数据加载与 tokenizer 数据集。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

import torch
from torch.utils.data import Dataset

from .spans import char_spans_to_labels, labels_for_scheme, validate_record


def load_records(paths: str | Path | Iterable[str | Path]) -> list[dict[str, Any]]:
    if isinstance(paths, (str, Path)):
        paths = [paths]

    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for path in paths:
        path = Path(path)
        with path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                if not line.strip():
                    raise ValueError(f"{path}:{line_no} 不允许空行")
                record = json.loads(line)
                try:
                    validate_record(record)
                except ValueError as exc:
                    raise ValueError(f"{path}:{line_no} {exc}") from exc
                segment_id = record["segment_id"]
                if segment_id in seen_ids:
                    raise ValueError(f"segment_id 重复：{segment_id}")
                seen_ids.add(segment_id)
                records.append(record)
    return records


class SpanDataset(Dataset):
    def __init__(
        self,
        records: list[dict[str, Any]],
        tokenizer: Any,
        max_length: int = 384,
        scheme: str = "BIO",
    ) -> None:
        self.records = records
        self.tokenizer = tokenizer
        self.max_length = max_length
        self.scheme = scheme
        self.labels = labels_for_scheme(scheme)
        self.label2id = {label: index for index, label in enumerate(self.labels)}
        self.id2label = {index: label for label, index in self.label2id.items()}

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, index: int) -> dict[str, Any]:
        record = self.records[index]
        encoded = self.tokenizer(
            record["text"],
            return_offsets_mapping=True,
            truncation=True,
            max_length=self.max_length,
            padding="max_length",
        )
        offset_mapping = [tuple(pair) for pair in encoded.pop("offset_mapping")]
        string_labels = char_spans_to_labels(
            record["spans"], offset_mapping, scheme=self.scheme
        )
        labels = [
            -100 if start == end else self.label2id[label]
            for (start, end), label in zip(offset_mapping, string_labels)
        ]
        return {
            "input_ids": torch.tensor(encoded["input_ids"], dtype=torch.long),
            "attention_mask": torch.tensor(
                encoded["attention_mask"], dtype=torch.long
            ),
            "labels": torch.tensor(labels, dtype=torch.long),
            "segment_id": record["segment_id"],
            "offset_mapping": offset_mapping,
            "text": record["text"],
            "gold_spans": record["spans"],
        }


def collate_records(batch: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "input_ids": torch.stack([item["input_ids"] for item in batch]),
        "attention_mask": torch.stack([item["attention_mask"] for item in batch]),
        "labels": torch.stack([item["labels"] for item in batch]),
        "segment_ids": [item["segment_id"] for item in batch],
        "offset_mappings": [item["offset_mapping"] for item in batch],
        "texts": [item["text"] for item in batch],
        "gold_spans": [item["gold_spans"] for item in batch],
    }
