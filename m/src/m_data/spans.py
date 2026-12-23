"""span 契约校验与 BIO/BIES 标签编码解码。"""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

ALLOWED_KINDS = ("cred_trigger", "cred_value", "unresolved_reference")
BIO_LABELS = ["O"] + [
    f"{prefix}-{kind}"
    for kind in ALLOWED_KINDS
    for prefix in ("B", "I")
]
BIES_LABELS = ["O"] + [
    f"{prefix}-{kind}"
    for kind in ALLOWED_KINDS
    for prefix in ("B", "I", "E", "S")
]


def labels_for_scheme(scheme: str) -> list[str]:
    if scheme == "BIO":
        return list(BIO_LABELS)
    if scheme == "BIES":
        return list(BIES_LABELS)
    raise ValueError(f"不支持的标注方案：{scheme}")


def _contains_cjk(text: str) -> bool:
    return any("一" <= char <= "鿿" for char in text)


def validate_record(record: dict[str, Any]) -> None:
    """校验单条 segment 的坐标、引用和基本语义。"""

    if not isinstance(record, dict):
        raise ValueError("record 必须是对象")
    for field in ("segment_id", "text", "spans", "meta"):
        if field not in record:
            raise ValueError(f"缺少字段：{field}")

    text = record["text"]
    if not isinstance(text, str) or not text:
        raise ValueError("text 必须是非空字符串")

    meta = record["meta"]
    if not isinstance(meta, dict):
        raise ValueError("meta 必须是对象")
    if meta.get("language") == "zh" and not _contains_cjk(text):
        raise ValueError("meta.language=zh，但正文不包含中文字符")

    spans = record["spans"]
    if not isinstance(spans, list):
        raise ValueError("spans 必须是数组")

    ids: set[int] = set()
    trigger_ids: set[int] = set()
    normalized: list[dict[str, Any]] = []

    for span in spans:
        if not isinstance(span, dict):
            raise ValueError("span 必须是对象")
        span_id = span.get("id")
        start = span.get("start")
        end = span.get("end")
        kind = span.get("kind")

        if not isinstance(span_id, int) or isinstance(span_id, bool) or span_id < 1:
            raise ValueError("span.id 必须是正整数")
        if span_id in ids:
            raise ValueError(f"span.id 重复：{span_id}")
        ids.add(span_id)

        if not isinstance(start, int) or isinstance(start, bool):
            raise ValueError("span.start 必须是整数")
        if not isinstance(end, int) or isinstance(end, bool):
            raise ValueError("span.end 必须是整数")
        if not (0 <= start < end <= len(text)):
            raise ValueError(f"span 坐标越界：id={span_id}, [{start},{end})")

        if kind not in ALLOWED_KINDS:
            raise ValueError(f"span.kind 不合法：{kind!r}")

        if kind == "cred_value":
            trigger_id = span.get("trigger_id")
            if not isinstance(trigger_id, int) or isinstance(trigger_id, bool):
                raise ValueError("cred_value 必须包含整数 trigger_id")
        else:
            if "trigger_id" in span:
                raise ValueError(f"{kind} 不得包含 trigger_id")
            trigger_id = None

        if kind == "cred_trigger":
            trigger_ids.add(span_id)

        normalized.append(
            {
                "id": span_id,
                "start": start,
                "end": end,
                "kind": kind,
                **({"trigger_id": trigger_id} if trigger_id is not None else {}),
            }
        )

    for span in normalized:
        if span["kind"] == "cred_value" and span["trigger_id"] not in trigger_ids:
            raise ValueError(
                f"cred_value id={span['id']} 的 trigger_id 不存在：{span['trigger_id']}"
            )

    ordered = sorted(normalized, key=lambda span: (span["start"], span["end"]))
    for previous, current in zip(ordered, ordered[1:]):
        if current["start"] < previous["end"]:
            raise ValueError(f"span 重叠：id={previous['id']} 与 id={current['id']}")

    has_value = any(span["kind"] == "cred_value" for span in normalized)
    if "has_secret" in meta and meta["has_secret"] is not has_value:
        raise ValueError("meta.has_secret 与是否存在 cred_value 不一致")


def _token_span_map(
    spans: Iterable[dict[str, Any]], offset_mapping: list[tuple[int, int]]
) -> dict[int, list[int]]:
    span_list = sorted(spans, key=lambda span: (span["start"], span["end"]))
    token_to_span: dict[int, int] = {}
    span_to_tokens: dict[int, list[int]] = {span["id"]: [] for span in span_list}

    for token_index, (token_start, token_end) in enumerate(offset_mapping):
        if token_start == token_end:
            continue
        overlaps = [
            span
            for span in span_list
            if token_start < span["end"] and token_end > span["start"]
        ]
        if not overlaps:
            continue
        if len(overlaps) > 1:
            raise ValueError(
                f"token {token_index} 与多个 span 重叠：{[s['id'] for s in overlaps]}"
            )
        span = overlaps[0]
        token_to_span[token_index] = span["id"]
        span_to_tokens[span["id"]].append(token_index)

    return span_to_tokens


def char_spans_to_labels(
    spans: list[dict[str, Any]],
    offset_mapping: list[tuple[int, int]],
    scheme: str = "BIO",
) -> list[str]:
    """把字符 span 转为与 tokenizer offset mapping 对齐的标签。"""

    labels_for_scheme(scheme)
    span_list = sorted(spans, key=lambda span: (span["start"], span["end"]))
    span_to_tokens = _token_span_map(span_list, offset_mapping)
    token_labels = ["O"] * len(offset_mapping)

    for span in span_list:
        token_indices = span_to_tokens[span["id"]]
        if not token_indices:
            continue
        kind = span["kind"]
        if scheme == "BIO":
            for position, token_index in enumerate(token_indices):
                prefix = "B" if position == 0 else "I"
                token_labels[token_index] = f"{prefix}-{kind}"
        else:
            if len(token_indices) == 1:
                token_labels[token_indices[0]] = f"S-{kind}"
            else:
                for position, token_index in enumerate(token_indices):
                    if position == 0:
                        prefix = "B"
                    elif position == len(token_indices) - 1:
                        prefix = "E"
                    else:
                        prefix = "I"
                    token_labels[token_index] = f"{prefix}-{kind}"

    return token_labels


def _parse_label(label: str) -> tuple[str | None, str | None]:
    if label == "O":
        return None, None
    if "-" not in label:
        raise ValueError(f"非法标签：{label!r}")
    prefix, kind = label.split("-", 1)
    if prefix not in {"B", "I", "E", "S"} or kind not in ALLOWED_KINDS:
        raise ValueError(f"非法标签：{label!r}")
    return prefix, kind


def _refine_boundaries(
    text: str, start: int, end: int, kind: str | None = None
) -> tuple[int, int]:
    """修正 meta-space 与句末标点；cred_value 保守保留可能属于密码的标点。"""

    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    if start < end and kind == "cred_value" and text[end - 1] in "!@#$%^&*_+-=！":
        return start, end
    if start < end and text[end - 1] in "。，；：,.!?;:":
        if end == len(text) or text[end].isspace():
            end -= 1
    return start, end


def decode_labels_to_spans(
    text: str,
    offset_mapping: list[tuple[int, int]],
    labels: list[str],
    scheme: str = "BIO",
    strict_pairing: bool = True,
) -> list[dict[str, Any]]:
    """把 BIO/BIES 标签解码为字符 span，并做简单 trigger/value 配对。"""

    labels_for_scheme(scheme)
    if len(labels) != len(offset_mapping):
        raise ValueError("labels 与 offset_mapping 长度不一致")

    active: dict[str, dict[str, Any]] = {}
    decoded: list[dict[str, Any]] = []

    def close(kind: str, end: int) -> None:
        span = active.pop(kind, None)
        if span is not None:
            start, refined_end = _refine_boundaries(text, span["start"], end, kind)
            span["start"] = start
            span["end"] = refined_end
            if span["start"] < refined_end:
                decoded.append(span)

    def close_all(end: int) -> None:
        for active_kind in list(active):
            close(active_kind, end)

    def close_others(kind: str, end: int) -> None:
        for active_kind in list(active):
            if active_kind != kind:
                close(active_kind, end)

    for (token_start, token_end), label in zip(offset_mapping, labels):
        if token_start == token_end:
            continue
        prefix, kind = _parse_label(label)
        if prefix is None or kind is None:
            close_all(token_start)
            continue

        if scheme == "BIO":
            if prefix == "B":
                close_all(token_start)
                active[kind] = {"start": token_start, "end": token_end, "kind": kind}
            elif prefix == "I":
                if kind not in active:
                    close_all(token_start)
                    active[kind] = {"start": token_start, "end": token_end, "kind": kind}
                else:
                    close_others(kind, token_start)
                    active[kind]["end"] = token_end
            else:
                raise ValueError("BIO 方案不支持 E/S 标签")
        else:
            if prefix == "S":
                close_all(token_start)
                start, end = _refine_boundaries(text, token_start, token_end, kind)
                decoded.append({"start": start, "end": end, "kind": kind})
            elif prefix == "B":
                close_all(token_start)
                active[kind] = {"start": token_start, "end": token_end, "kind": kind}
            elif prefix == "I":
                if kind not in active:
                    close_all(token_start)
                    active[kind] = {"start": token_start, "end": token_end, "kind": kind}
                else:
                    close_others(kind, token_start)
                    active[kind]["end"] = token_end
            elif prefix == "E":
                if kind not in active:
                    close_all(token_start)
                    active[kind] = {"start": token_start, "end": token_end, "kind": kind}
                else:
                    close_others(kind, token_start)
                    active[kind]["end"] = token_end
                close(kind, token_end)

    close_all(len(text))

    decoded.sort(key=lambda span: (span["start"], span["end"], span["kind"]))
    for index, span in enumerate(decoded, 1):
        span["id"] = index
    triggers = [span for span in decoded if span["kind"] == "cred_trigger"]
    for span in decoded:
        if span["kind"] == "cred_value":
            preceding = [trigger for trigger in triggers if trigger["start"] < span["start"]]
            if not preceding:
                if strict_pairing:
                    raise ValueError("cred_value 之前没有可配对的 cred_trigger")
                continue
            span["trigger_id"] = preceding[-1]["id"]
    return decoded


def span_counts(records: Iterable[dict[str, Any]]) -> Counter:
    counts: Counter = Counter()
    for record in records:
        for span in record["spans"]:
            counts[span["kind"]] += 1
    return counts
