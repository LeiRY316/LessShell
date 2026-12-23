"""E1 · 错误分类账（A 侧唯一错误出口）。

纪律（与方案二设计书 §7 复核闸同一条）：
- **fail-closed**：任何一层出错都不把原始观测/命令行/部分输出交给 B；
  要么交结构化错误（只有码与安全字段），要么拒绝整条观测。
- **无真值**：错误体只允许「码 + 白名单字段」；异常文本、argv、stdout/stderr
  一律不进投影。工具名只保留 B 本来就能看到的裸名（经字符白名单净化）。
- **可审计**：每个错误都写 audit.jsonl（码、target、段号），审计失败则观测
  也不出域（kernel._finish 负责）。

这张表是「每层失败模式 × 处置语义 × 是否含真值」的机器可读版本；
错误码与处置语义以本文件为准。
"""
from __future__ import annotations

import json
import os
import re

# code -> (中文名, 处置, 是否含真值)
# 处置语义：
#   refuse      在解析/准入阶段拒绝，命令没有执行
#   structured  命令执行过（或尝试过），失败被压成结构化观测
#   closed      内部失败，整条观测不交给 B
ERROR_CODES = {
    "empty_command": ("空命令", "refuse", False),
    "command_parse_error": ("命令行不可解析（引号不闭合等）", "refuse", False),
    "symbol_unknown": ("符号不存在（模型编造）", "refuse", False),
    "symbol_cross_target": ("符号属于另一个 target", "refuse", False),
    "target_mismatch": ("target 与进程绑定不一致", "refuse", False),
    "identity_self_report": ("工具参数试图自报传输层 session/target 身份", "refuse", False),
    "session_unresolved": ("传输层 session 尚未映射到工作区", "refuse", False),
    "policy_denied": ("执行策略拒绝", "refuse", False),
    "tool_not_found": ("可执行文件不存在", "structured", False),
    "permission_denied": ("可执行文件无执行权限", "structured", False),
    "timeout": ("子进程超时或命令总预算耗尽，进程组已强杀", "structured", False),
    "output_limit": ("子进程输出超过上限，进程组已强杀", "structured", False),
    "exec_os_error": ("spawn 其它 OS 错误", "structured", False),
    "verify_gate": ("复核闸：红名单仍裸，拒绝整条观测", "closed", False),
    "internal_error": ("管线内部异常，拒绝整条观测", "closed", False),
    "audit_failed": ("审计写入失败，观测拒绝（不留未审计的出域）", "closed", False),
}

# 错误体允许携带的字段白名单（按码）。值必须是短标量或短列表。
_ALLOWED_FIELDS = {
    "empty_command": (),
    "command_parse_error": ("segment",),
    "symbol_unknown": ("symbol",),
    "symbol_cross_target": ("symbol", "targets"),
    "target_mismatch": (),
    "identity_self_report": (),
    "session_unresolved": (),
    "policy_denied": ("tool", "policy_reason"),
    "tool_not_found": ("tool", "segment"),
    "permission_denied": ("tool", "segment"),
    "timeout": ("tool", "segment", "timeout"),
    "output_limit": ("tool", "segment", "limit"),
    "exec_os_error": ("tool", "segment", "errno", "reason"),
    "verify_gate": ("violations",),
    "internal_error": ("stage",),
    "audit_failed": (),
}

_TOOL_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}\Z")
_SYMBOL_RE = re.compile(r"[a-z]+_[a-z2-7]{5}\Z")
_POLICY_REASONS = frozenset({
    "tool_not_allowed", "dangerous_argument", "path_outside_root",
    "sensitive_path", "scheme_not_allowed", "side_effect_not_allowed",
    "unknown_profile", "empty_command",
})


class ExecTimeout(Exception):
    """子进程超时。故意不携带 argv——异常文本会顺着 str(exc) 出域。"""

    def __init__(self, seconds):
        self.seconds = seconds
        super().__init__("exec timeout after %ss" % seconds)


class ExecOutputLimit(Exception):
    """子进程输出超过上限。故意不携带 stdout/stderr 或 argv。"""

    def __init__(self, limit):
        self.limit = int(limit)
        super().__init__("exec output exceeded %d bytes" % self.limit)


def safe_tool(name: str) -> str:
    """工具名净化：只留裸名；符号/路径/超长/怪字符一律 '?'。"""
    base = os.path.basename(name or "")
    return base if _TOOL_RE.fullmatch(base) else "?"


def _safe_value(key, value):
    if key == "tool":
        return safe_tool(str(value))
    if key == "symbol":
        value = str(value)
        return value if _SYMBOL_RE.fullmatch(value) else "?"
    if key == "targets":
        return [str(v)[:64] for v in list(value)[:8]]
    if key == "timeout":
        return round(float(value), 3)
    if key == "limit":
        return int(value)
    if key in ("segment", "errno", "violations"):
        return int(value)
    if key == "reason":
        return str(value)[:64]
    if key == "policy_reason":
        value = str(value)
        return value if value in _POLICY_REASONS else "side_effect_not_allowed"
    if key == "stage":
        return str(value) if str(value) in ("sanitize", "translate", "audit") else "sanitize"
    return "?"


def body(code: str, **fields) -> str:
    """结构化错误体。未注册的码/字段直接抛错——错误面不允许即席扩张。"""
    if code not in ERROR_CODES:
        raise KeyError("unregistered error code: " + code)
    allowed = _ALLOWED_FIELDS[code]
    payload = {"error": code}
    for key, value in fields.items():
        if key not in allowed:
            raise KeyError("field %r not allowed for error %r" % (key, code))
        payload[key] = _safe_value(key, value)
    return json.dumps(payload, ensure_ascii=False)


def disposition(code: str) -> str:
    return ERROR_CODES[code][1]


def truth_safe(code: str) -> bool:
    return ERROR_CODES[code][2]
