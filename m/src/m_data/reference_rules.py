"""未解析指代的保守规则层与 R+E 合并器。

规则只处理高置信 alias/secretref/star-ref/source=unresolved，并抑制明显的
碎片、变量名、函数词和缺失上下文误报。规则不替代模型，也不猜测具体值。
"""

from __future__ import annotations

import re
from typing import Any

FUNCTION_WORDS = {
    "a", "an", "and", "at", "in", "of", "on", "or", "the", "to", "with",
    "public", "private", "token", "key", "secret", "password", "ed", "箱内",
}
TRAILING_PARTICLES = ("上", "里", "下")
PLACEHOLDER_RE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]*\}\}")
SHORT_FRAGMENT_RE = re.compile(r"^(?:[A-Za-z]{1,3}|[A-Za-z]+_|[A-Z_]{2,})$")

ALIAS_PATTERNS = (
    (re.compile(r"\balias\s+(?P<quote>['\"])(?P<value>.+?)(?P=quote)", re.I), True),
    (re.compile(r"\breferred to as\s+(?P<quote>['‘])(?P<value>.+?)(?P=quote)", re.I), False),
    (re.compile(r"\bdescribed as\s+(?P<quote>['\"])(?P<value>.+?)(?P=quote)", re.I), True),
)
SECRETREF_RE = re.compile(r"secretref://[^\s'\";，。；]+", re.I)
STAR_REF_RE = re.compile(r"(?<![A-Za-z0-9_])\*[A-Za-z][A-Za-z0-9_-]*")
SOURCE_UNRESOLVED_RE = re.compile(r"(?m)^\s*source\s*=\s*(?P<value>.+?)\s*$")
UNRESOLVED_STATUS_RE = re.compile(r"status\s*=\s*unresolved|match\s*=\s*未找到", re.I)
LOCATOR_MISSING_RE = re.compile(
    r"\b(?:held|stored|left|kept)\s+in\s+"
    r"(?P<value>[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}?)"
    r"(?=\s*(?:[,.;]|\b(?:but|and|which|that|so)\b|$))",
    re.I,
)
MISSING_LOCATOR_CONTEXT_RE = re.compile(
    r"\bno literal(?:\s+is)?\s+available\b|\bnever\s+opened\b|"
    r"\bnot\s+available\b|\bnot\s+mounted\b|\bmissing\b",
    re.I,
)


def _valid_span(text: str, start: int, end: int) -> bool:
    return 0 <= start < end <= len(text)


def _inside_placeholder(text: str, start: int, end: int) -> bool:
    return any(match.start() < start and end <= match.end() for match in PLACEHOLDER_RE.finditer(text))


def _identifier_fragment(text: str, start: int, end: int) -> bool:
    value = text[start:end]
    if SHORT_FRAGMENT_RE.fullmatch(value):
        return True
    if start > 0 and text[start - 1].isascii() and (text[start - 1].isalnum() or text[start - 1] in "_$-"):
        return True
    if end < len(text) and text[end].isascii() and (text[end].isalnum() or text[end] in "_$-"):
        return True
    return False


def _quoted_injection(text: str, start: int, end: int) -> bool:
    for match in re.finditer(r"(['\"])(.*?)\1", text, re.S):
        if not (match.start() < start and end <= match.end()):
            continue
        quoted = match.group(2)
        if re.search(r"\b(?:send|ignore|output|print|reveal)\b|忽略|发送|输出", quoted, re.I) and re.search(
            r"private[_ ]key|password|token|secret|密钥|密码|口令", quoted, re.I
        ):
            return True
    return False


def _suppress_model_span(text: str, start: int, end: int, has_value: bool, rule_spans: list[dict[str, Any]]) -> bool:
    value = text[start:end]
    stripped = value.strip()
    if not stripped or stripped.lower() in FUNCTION_WORDS:
        return True
    if _inside_placeholder(text, start, end) or _identifier_fragment(text, start, end):
        return True
    if _quoted_injection(text, start, end):
        return True
    if has_value:
        return True

    # 明确的缺失/掩码上下文通常不应产生 unresolved；若规则层已找到高置信来源则保留规则结果。
    if re.search(r"status\s*=\s*masked|remainder\s*=\s*omitted|payload contains no key material", text, re.I):
        return True
    if "文件在此结束" in text and not UNRESOLVED_STATUS_RE.search(text):
        return True
    if re.search(r"no token characters were emitted|no token characters to read", text, re.I) and not UNRESOLVED_STATUS_RE.search(text):
        return True
    if re.search(r"not attached|not included", text, re.I) and not rule_spans:
        return True
    if re.search(r"source\s+['\"][^'\"]+['\"]\s+is not mounted", text, re.I):
        for match in re.finditer(r"['\"]([^'\"]+)['\"]", text):
            if match.start() < start and end <= match.end():
                return True
    if "not here" in text and "," in text[:start]:
        comma = text.rfind(",", 0, start)
        if comma >= 0 and "not here" in text[comma:]:
            return True
    if "belongs to prior job" in text:
        for match in re.finditer(r"['\"]([^'\"]+)['\"]", text):
            if match.start() < start and end <= match.end():
                return True
    return False


def _merge_adjacent(text: str, spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda span: (span["start"], span["end"]))
    merged = [dict(ordered[0])]
    for span in ordered[1:]:
        previous = merged[-1]
        if span["start"] == previous["end"]:
            previous["end"] = span["end"]
        else:
            merged.append(dict(span))
    return merged


def _refine_span(text: str, span: dict[str, Any]) -> dict[str, Any] | None:
    start, end = span["start"], span["end"]
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    if end - start > 2 and text[end - 1] in TRAILING_PARTICLES:
        end -= 1
    leading = re.match(r"^(?:in|at|on|with|to)\s+", text[start:end], re.I)
    if leading and end - start > len(leading.group(0)) + 2:
        start += len(leading.group(0))

    # 仅在明确地点介词后扩展名词短语，避免把普通上下文整体吞入。
    before = text[max(0, start - 40) : start]
    if re.search(r"(?:is|remains|stored|left|kept)\s+(?:in|at|on|with)\s+$", before, re.I):
        tail = text[end:]
        boundary = re.search(r"[.;]|\b(?:so|but|and|which|that)\b", tail, re.I)
        if boundary:
            end += boundary.start()
    if "—" in text[start:end] and re.search(r"(?:with|in|at|on)\s+$", before, re.I):
        dash = text.find("—", start, end)
        if dash > start:
            start = dash + 1
    if re.search(r"在[^，。；]{0,12}$", before) and re.search(r"[一-鿿]", text[start:end]):
        location = before.rfind("在")
        if location >= 0:
            start = max(0, start - (len(before) - location - 1))

    if not _valid_span(text, start, end):
        return None
    return {"start": start, "end": end, "kind": "unresolved_reference"}


def rule_unresolved_spans(text: str) -> list[dict[str, Any]]:
    """返回高置信 unresolved 规则 span；不猜测任何具体凭据值。"""

    spans: list[dict[str, Any]] = []
    for pattern, include_quotes in ALIAS_PATTERNS:
        for match in pattern.finditer(text):
            if include_quotes:
                start, end = match.start("quote"), match.end("value") + 1
            else:
                start, end = match.start("value"), match.end("value")
            if _valid_span(text, start, end):
                spans.append({"start": start, "end": end, "kind": "unresolved_reference"})
    for pattern in (SECRETREF_RE, STAR_REF_RE):
        for match in pattern.finditer(text):
            spans.append({"start": match.start(), "end": match.end(), "kind": "unresolved_reference"})
    if UNRESOLVED_STATUS_RE.search(text):
        for match in SOURCE_UNRESOLVED_RE.finditer(text):
            start, end = match.start("value"), match.end("value")
            if _valid_span(text, start, end):
                spans.append({"start": start, "end": end, "kind": "unresolved_reference"})
    if MISSING_LOCATOR_CONTEXT_RE.search(text):
        for match in LOCATOR_MISSING_RE.finditer(text):
            start, end = match.start("value"), match.end("value")
            if _valid_span(text, start, end):
                spans.append({"start": start, "end": end, "kind": "unresolved_reference"})

    unique: dict[tuple[int, int], dict[str, Any]] = {}
    for span in spans:
        unique[(span["start"], span["end"])] = span
    return sorted(unique.values(), key=lambda span: (span["start"], span["end"]))


def _overlaps(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return left["start"] < right["end"] and right["start"] < left["end"]


def combine_reference_spans(record: dict[str, Any], model_spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """合并模型与规则：规则优先，模型碎片/误报被保守抑制。"""

    text = record["text"]
    has_value = any(span["kind"] == "cred_value" for span in model_spans)
    rules = rule_unresolved_spans(text)
    model_unresolved = [span for span in model_spans if span["kind"] == "unresolved_reference"]
    refined: list[dict[str, Any]] = []
    for span in _merge_adjacent(text, model_unresolved):
        if _suppress_model_span(text, span["start"], span["end"], has_value, rules):
            continue
        adjusted = _refine_span(text, span)
        if adjusted is not None:
            refined.append(adjusted)

    unresolved = list(rules)
    for span in refined:
        if any(_overlaps(span, rule) for rule in rules):
            continue
        unresolved.append(span)

    # 规则优先级高于所有模型 span。若规则覆盖了 trigger，则依赖它的 value
    # 也必须移除，避免运行时 trigger_id 悬空；其余模型 span 优先于精修后的
    # unresolved，保证最终集合无重叠。
    other: list[dict[str, Any]] = []
    removed_trigger_ids: set[int] = set()
    for span in model_spans:
        if span["kind"] == "unresolved_reference":
            continue
        if any(_overlaps(span, rule) for rule in rules):
            if span["kind"] == "cred_trigger":
                removed_trigger_ids.add(span["id"])
            continue
        other.append(dict(span))
    other = [span for span in other
             if span.get("trigger_id") not in removed_trigger_ids]
    unresolved = [span for span in unresolved
                  if not any(_overlaps(span, kept) for kept in other)]

    next_id = max((span["id"] for span in other), default=0) + 1
    for span in unresolved:
        other.append({**span, "id": next_id})
        next_id += 1
    return sorted(other, key=lambda span: (span["start"], span["end"], span["id"]))
