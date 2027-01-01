#!/usr/bin/env python3
"""本地 M 隔离 worker：只读取 stdin JSON 行，只写 stdout JSON 行。

模型输出契约：spans 仅含 id/start/end/kind/trigger_id，不含原文。
支持单条、批量与确定滑窗；所有 span 最终映射回全文 Unicode 坐标。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

M_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(M_ROOT / "src"))

import torch  # noqa: E402
from transformers import AutoModelForTokenClassification, AutoTokenizer  # noqa: E402

from m_data.reference_rules import combine_reference_spans  # noqa: E402
from m_data.spans import (  # noqa: E402
    _refine_boundaries,
    decode_labels_to_spans,
    labels_for_scheme,
    validate_record,
)


def emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def load_model(model_path: Path, max_length: int, scheme: str):
    if not (model_path / "config.json").is_file():
        raise FileNotFoundError("model config missing")
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    model = AutoModelForTokenClassification.from_pretrained(
        model_path, local_files_only=True
    )
    labels = labels_for_scheme(scheme)
    id2label = getattr(model.config, "id2label", None)
    if not isinstance(id2label, dict) or len(id2label) != len(labels):
        raise ValueError("model label contract mismatch")
    normalized = {int(key): str(value) for key, value in id2label.items()}
    if normalized != {index: label for index, label in enumerate(labels)}:
        raise ValueError("model label order mismatch")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device=device, dtype=torch.float32)
    if hasattr(model, "set_use_kernels"):
        model.set_use_kernels(False)
    model.eval()
    return tokenizer, model, device, labels, max_length, scheme


def _validate_final(text: str, spans: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        validate_record({
            "segment_id": "local-m-runtime",
            "text": text,
            "spans": spans,
            "meta": {},
        })
    except ValueError:
        return {"status": "invalid_spans"}
    return {"status": "ok", "spans": spans}


def _decode_labels(text: str, offset_mapping: list[tuple[int, int]],
                   labels: list[str], scheme: str,
                   end_limit: int | None = None) -> list[dict[str, Any]]:
    """解码窗口标签但暂不配对，避免跨窗口 value 因窗口内无 trigger 被丢弃。"""

    limit = len(text) if end_limit is None else min(max(end_limit, 0), len(text))
    decode_text = text[:limit]
    active: dict[str, dict[str, Any]] = {}
    decoded: list[dict[str, Any]] = []

    def close(kind: str, end: int) -> None:
        span = active.pop(kind, None)
        if span is None:
            return
        start, stop = _refine_boundaries(
            decode_text, span["start"], min(end, limit), kind)
        if start < stop:
            decoded.append({"start": start, "end": stop, "kind": kind})

    def close_all(end: int) -> None:
        for kind in list(active):
            close(kind, end)

    for (token_start, token_end), label in zip(offset_mapping, labels):
        if token_start == token_end:
            continue
        if label == "O":
            close_all(token_start)
            continue
        prefix, kind = label.split("-", 1)
        if prefix in ("B", "S"):
            close_all(token_start)
            active[kind] = {"start": token_start, "end": token_end, "kind": kind}
            if prefix == "S":
                close(kind, token_end)
        elif prefix == "I":
            if kind not in active:
                close_all(token_start)
                active[kind] = {"start": token_start, "end": token_end, "kind": kind}
            else:
                for other in list(active):
                    if other != kind:
                        close(other, token_start)
                active[kind]["end"] = token_end
        elif prefix == "E":
            if kind not in active:
                close_all(token_start)
                active[kind] = {"start": token_start, "end": token_end, "kind": kind}
            else:
                for other in list(active):
                    if other != kind:
                        close(other, token_start)
                active[kind]["end"] = token_end
            close(kind, token_end)
        else:
            raise ValueError("invalid label prefix")
    close_all(limit)
    return sorted(decoded, key=lambda s: (s["start"], s["end"], s["kind"]))


def _merge_window_spans(text: str, spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """合并滑窗产生的同类别重叠 span，并重新分配 id/trigger_id。"""

    bare = sorted(
        ({"start": int(s["start"]), "end": int(s["end"]), "kind": s["kind"]}
         for s in spans),
        key=lambda s: (s["start"], s["end"], s["kind"]),
    )
    merged: list[dict[str, Any]] = []
    for span in bare:
        if merged and merged[-1]["kind"] == span["kind"] and span["start"] < merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], span["end"])
        else:
            merged.append(dict(span))

    # 不同类别重叠通常来自窗口边界；保守丢弃冲突对，避免产生非法 runtime span。
    dropped: set[int] = set()
    for i, left in enumerate(merged):
        for j in range(i + 1, len(merged)):
            right = merged[j]
            if right["start"] >= left["end"]:
                break
            if left["kind"] != right["kind"]:
                dropped.update((i, j))
    kept = [span for i, span in enumerate(merged) if i not in dropped]
    kept.sort(key=lambda s: (s["start"], s["end"], s["kind"]))
    for index, span in enumerate(kept, 1):
        span["id"] = index

    triggers = [span for span in kept if span["kind"] == "cred_trigger"]
    paired: list[dict[str, Any]] = []
    for span in kept:
        if span["kind"] == "cred_value":
            preceding = [t for t in triggers if t["start"] < span["start"]]
            if not preceding:
                continue
            span = {**span, "trigger_id": preceding[-1]["id"]}
        paired.append(span)

    paired.sort(key=lambda s: (s["start"], s["end"], s["kind"]))
    trigger_ids = {span["id"] for span in paired if span["kind"] == "cred_trigger"}
    for span in paired:
        if span["kind"] == "cred_value" and span["trigger_id"] not in trigger_ids:
            raise ValueError("dangling trigger_id after window merge")
    return paired


def _run_model(tokenizer, model, device, labels, texts: list[str], max_length: int,
               scheme: str, overlap: int):
    encoded = tokenizer(
        texts,
        return_offsets_mapping=True,
        truncation=False,
        padding=True,
    )
    input_ids = encoded["input_ids"]
    if any(len(ids) > max_length for ids in input_ids):
        raise ValueError("short batch exceeded max_length")
    with torch.inference_mode():
        output = model(
            input_ids=torch.tensor(input_ids, device=device),
            attention_mask=torch.tensor(encoded["attention_mask"], device=device),
        )
    predictions = output.logits.argmax(dim=-1).cpu().tolist()
    results = []
    for text, offsets, pred_ids in zip(texts, encoded["offset_mapping"], predictions):
        offset_mapping = [tuple(pair) for pair in offsets]
        string_labels = [labels[label_id] for label_id in pred_ids]
        # 短文本必须复用训练/评测同一解码器，保证 id、边界与 trigger_id 完全一致。
        results.append(decode_labels_to_spans(
            text,
            offset_mapping,
            string_labels,
            scheme=scheme,
            strict_pairing=False,
        ))
    return results


def _infer_long_text(text: str, tokenizer, model, device, labels, max_length: int,
                     scheme: str, overlap: int) -> list[dict[str, Any]]:
    """用 tokenizer 原生 overflow 窗口推理，每个窗口都保留特殊 token。

    fast tokenizer 的 overflow offset mapping 相对原文，因此可直接解码为全局
    Unicode 坐标；不要再手工切 input_ids，否则后续窗口会丢失 CLS/SEP。
    """

    encoded = tokenizer(
        text,
        return_offsets_mapping=True,
        return_overflowing_tokens=True,
        truncation=True,
        max_length=max_length,
        stride=overlap,
        padding=False,
    )
    windows = encoded["input_ids"]
    offsets_batch = encoded["offset_mapping"]
    if windows and isinstance(windows[0], int):
        windows = [windows]
        offsets_batch = [offsets_batch]
    if not windows:
        return []

    pad_id = getattr(tokenizer, "pad_token_id", 0) or 0
    width = max(len(window) for window in windows)
    input_ids, attention_mask, padded_offsets = [], [], []
    for window, offsets in zip(windows, offsets_batch):
        pad = width - len(window)
        input_ids.append(list(window) + [pad_id] * pad)
        attention_mask.append([1] * len(window) + [0] * pad)
        padded_offsets.append(list(offsets) + [(0, 0)] * pad)

    with torch.inference_mode():
        output = model(
            input_ids=torch.tensor(input_ids, device=device),
            attention_mask=torch.tensor(attention_mask, device=device),
        )
    predictions = output.logits.argmax(dim=-1).cpu().tolist()
    window_spans: list[dict[str, Any]] = []
    for offsets, pred_ids in zip(padded_offsets, predictions):
        string_labels = [labels[label_id] for label_id in pred_ids]
        window_end = max((end for _start, end in offsets if end > 0), default=0)
        window_spans.extend(_decode_labels(
            text, offsets, string_labels, scheme, end_limit=window_end))
    return _merge_window_spans(text, window_spans)


def infer_texts(texts: list[str], tokenizer, model, device, labels, max_length: int,
                scheme: str, overlap: int = 64, max_input_bytes: int = 32768):
    results: list[dict[str, Any] | None] = [None] * len(texts)
    short_indices: list[int] = []
    short_texts: list[str] = []
    long_items: list[tuple[int, str]] = []

    for index, text in enumerate(texts):
        if not isinstance(text, str):
            results[index] = {"index": index, "status": "invalid_input"}
            continue
        if len(text.encode("utf-8")) > max_input_bytes:
            results[index] = {"index": index, "status": "input_too_long",
                              "bytes": len(text.encode("utf-8")),
                              "max_input_bytes": max_input_bytes}
            continue
        if text == "":
            results[index] = {"index": index, "status": "ok", "spans": []}
            continue
        encoded = tokenizer(text, return_offsets_mapping=True, truncation=False, padding=False)
        if len(encoded["input_ids"]) <= max_length:
            short_indices.append(index)
            short_texts.append(text)
        else:
            long_items.append((index, text))

    if short_texts:
        try:
            short_spans = _run_model(
                tokenizer, model, device, labels, short_texts, max_length, scheme, overlap
            )
        except Exception as exc:  # noqa: BLE001 - worker 批处理兜底：异常只回报类型名
            for index in short_indices:
                results[index] = {"index": index, "status": "worker_error",
                                  "error_type": type(exc).__name__}
        else:
            for index, text, model_spans in zip(short_indices, short_texts, short_spans):
                spans = combine_reference_spans({"text": text}, model_spans)
                results[index] = {"index": index, **_validate_final(text, spans)}

    for index, text in long_items:
        try:
            model_spans = _infer_long_text(
                text, tokenizer, model, device, labels, max_length, scheme, overlap
            )
            spans = combine_reference_spans({"text": text}, model_spans)
            results[index] = {"index": index, **_validate_final(text, spans)}
        except Exception as exc:  # noqa: BLE001 - 单条处理兜底：异常只回报类型名
            results[index] = {"index": index, "status": "worker_error",
                              "error_type": type(exc).__name__}
    return [result for result in results if result is not None]


def infer(text: str, tokenizer, model, device, labels, max_length: int, scheme: str,
          overlap: int = 64, max_input_bytes: int = 32768):
    return infer_texts([text], tokenizer, model, device, labels, max_length, scheme,
                       overlap, max_input_bytes)[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Less Shell local M worker")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--max-length", type=int, default=384)
    parser.add_argument("--overlap", type=int, default=64)
    parser.add_argument("--max-input-bytes", type=int, default=32768)
    parser.add_argument("--scheme", choices=("BIO", "BIES"), default="BIO")
    args = parser.parse_args()
    if args.max_length <= 1 or not (0 <= args.overlap < args.max_length):
        emit({"status": "worker_protocol", "error_type": "ValueError"})
        return 2
    if args.max_input_bytes <= 0:
        emit({"status": "worker_protocol", "error_type": "ValueError"})
        return 2

    try:
        loaded = load_model(args.model.resolve(), args.max_length, args.scheme)
    except FileNotFoundError:
        emit({"status": "model_missing", "error_type": "FileNotFoundError"})
        return 2
    except Exception as exc:  # noqa: BLE001 - 模型加载失败兜底：异常只回报类型名
        emit({"status": "model_load_failed", "error_type": type(exc).__name__})
        return 2

    tokenizer, model, device, labels, max_length, scheme = loaded
    emit({
        "status": "ready",
        "device": device.type,
        "max_length": max_length,
        "overlap": args.overlap,
        "max_input_bytes": args.max_input_bytes,
        "scheme": scheme,
        "labels": len(labels),
    })

    for line in sys.stdin:
        request_id = None
        try:
            request = json.loads(line)
            if not isinstance(request, dict):
                raise ValueError("request must be an object")
            request_id = request.get("id")
            if isinstance(request.get("texts"), list):
                results = infer_texts(
                    request["texts"], tokenizer, model, device, labels, max_length,
                    scheme, args.overlap, args.max_input_bytes,
                )
                emit({"id": request_id, "status": "ok", "results": results})
            else:
                text = request.get("text")
                if not isinstance(text, str):
                    raise ValueError("text must be a string")
                result = infer(
                    text, tokenizer, model, device, labels, max_length, scheme,
                    args.overlap, args.max_input_bytes,
                )
                emit({"id": request_id, **result})
        except Exception as exc:  # noqa: BLE001 - 请求处理兜底：异常只回报类型名
            emit({"id": request_id, "status": "worker_error",
                  "error_type": type(exc).__name__})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
