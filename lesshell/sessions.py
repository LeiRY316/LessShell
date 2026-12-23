"""E14 会话管理：从对话体认出「任务」，给每个任务一个工作区码。

DSH 里一个会话 = 一个任务；legacy 网关看不到宿主会话 id，只用对话指纹近似。
transport 模式由宿主签名请求头提供 DSH session id，再映射到同一工作区码。

会话账本落 `runtime/sessions.json`：code/title/created/last_seen/calls。
标题只存脱敏后的片段（A 侧也不额外囤真值）。

E31（网关抽象化 E-d 第一刀）：「宿主注入前缀」从硬编码改数据面
（hosts.yaml，格式同 formats.yaml 的受限 YAML 子集）——换宿主改配置不改
代码；加载失败启动即拒，文件不存在回落内置默认（现状值，旧形态不破）。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time

import pipeline      # 受限 YAML 行内值解析复用（formats.yaml 同一套）

_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"


def target_for_dsh_session(runtime_dir, session_id):
    """把 DSH 传输层 session id 映射到网关工作区码。

    MCP 进程可能在网关建立会话账本前启动，因此调用方应在工具调用时惰性解析。
    缺失、损坏、空值或多义映射一律返回 None，由严格模式 fail-closed。
    """
    if not isinstance(session_id, str) or not session_id or len(session_id) > 256:
        return None
    path = os.path.join(runtime_dir, "sessions.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    rows = data.get("sessions") if isinstance(data, dict) else None
    if not isinstance(rows, dict):
        return None
    matches = set()
    for row in rows.values():
        if not isinstance(row, dict) or row.get("dsh_session_id") != session_id:
            continue
        code = row.get("code")
        if (isinstance(code, str) and len(code) == 6
                and all(ch in _ALPHABET for ch in code)):
            matches.add(code)
    return next(iter(matches)) if len(matches) == 1 else None

# ---- E31 宿主注入识别：数据面 hosts.yaml + 内置默认（legacy 回退） ----

_HOST_DIALECT_PATH = os.environ.get("LESSHELL_HOST_DIALECTS") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "hosts.yaml")


class HostDialectError(ValueError):
    """hosts.yaml 配置错误：未知键/非列表值/结构非法——加载即失败（fail-closed）。"""


def _builtin_dialects():
    """内置默认 = E30 前的硬编码现状：配置面缺失时的回落状态。"""
    return {"skip_prefixes": ("Current runtime context",
                              "Time sampled while preparing"),
            "internal_prefixes": ("Generate the session title",
                                  "This is an automatically generated check",)}


def _parse_hosts_yaml(path):
    """受限 YAML（formats.yaml 同款纪律）：顶层只认 host_dialects:，
    二级只认 skip_prefixes / internal_prefixes，行内列表值。
    文件不存在 → None（回落内置默认）；schema 外结构当场抛。"""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.split("#", 1)[0].rstrip() for ln in fh]
    except FileNotFoundError:
        return None
    dialects, in_section = {}, False
    for ln in lines:
        if not ln.strip():
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        body = ln.strip()
        if indent == 0:
            if body != "host_dialects:":
                raise HostDialectError(
                    "hosts.yaml 顶层只认 host_dialects:，得到 %r" % body)
            in_section = True
            continue
        if not in_section or indent != 2:
            raise HostDialectError("hosts.yaml 缩进层级非法 %r" % ln)
        key, _, rest = body.partition(":")
        key = key.strip()
        if key not in ("skip_prefixes", "internal_prefixes"):
            raise HostDialectError("host_dialects.%s 不是合法键" % key)
        value = pipeline._inline_value(rest)
        if not isinstance(value, list) or not all(
                isinstance(x, str) for x in value):
            raise HostDialectError(
                "host_dialects.%s 必须是字符串列表（行内 [\"…\", …]）" % key)
        dialects[key] = tuple(value)
    return dialects


_HOST_CACHE = {"path": None, "dialects": _builtin_dialects()}


def load_host_dialects(path=None):
    """取当前宿主注入档案（带路径缓存——指纹判定每请求高频调用，不能每次读盘）。
    传新 path 或配置变更后重启进程即重读；测试用不同 path 互不污染。"""
    path = path or _HOST_DIALECT_PATH
    if _HOST_CACHE["path"] != path:
        dialects = _parse_hosts_yaml(path)
        if dialects is None:
            dialects = _builtin_dialects()      # 文件不存在：回落现状值
        for key in ("skip_prefixes", "internal_prefixes"):
            if key not in dialects:
                raise HostDialectError(
                    "hosts.yaml 缺 %s（两键都必填——半套档案比没有更危险）" % key)
        _HOST_CACHE["path"] = path
        _HOST_CACHE["dialects"] = dialects
    return _HOST_CACHE["dialects"]


def _is_internal_text(text: str) -> bool:
    return any(text.startswith(p)
               for p in load_host_dialects()["internal_prefixes"])


def _is_skipped_text(text: str) -> bool:
    return any(text.startswith(p)
               for p in load_host_dialects()["skip_prefixes"])


def items_of(payload):
    """取对话项：Chat Completions / Anthropic Messages 用 messages，Responses 用 input。"""
    if not isinstance(payload, dict):
        return []
    messages = payload.get("messages")
    if isinstance(messages, list):
        return messages
    items = payload.get("input")
    return items if isinstance(items, list) else []


def _user_texts(messages):
    for m in messages:
        if isinstance(m, dict) and m.get("role") == "user":
            t = _text_of(m.get("content"))
            if t:
                yield t


def is_internal(payload) -> bool:
    """非任务请求（无消息 / 无 user / 内部提示）→ 不建会话，但照常脱敏。"""
    for text in _user_texts(items_of(payload)):
        if _is_skipped_text(text):
            continue
        return _is_internal_text(text)
    return True


def title_of(messages) -> str:
    """标题：第一条非注入的 user 文本（脱敏后截 40 字）。"""
    for text in _user_texts(messages):
        if _is_skipped_text(text) or _is_internal_text(text):
            continue
        return text[:40]
    return ""


def fingerprint(payload) -> str:
    """对话指纹：首条任务 user 文本（截 4000 字）。无任务消息 → adhoc。

    E14 残项根治（2026-11-25）：不再掺 system 首条——实测它随设置写入/工具面
    变化改写（keaPWu→V9j3Vm→qYpdyS 三代换代），旧工作区符号成孤儿。代价：
    同开场任务文本的两个对话并成一个工作区（同任务=同区；要新工作区就换措辞）。"""
    for t in _user_texts(items_of(payload)):
        if t and not _is_skipped_text(t):
            return hashlib.sha256(t.encode("utf-8", "replace")).hexdigest()[:16]
    return "adhoc"


def _text_of(content) -> str:
    if isinstance(content, str):
        return content[:4000]
    if isinstance(content, dict):
        return str(content.get("text", ""))[:4000]
    if isinstance(content, list):
        return " ".join(str(p.get("text", "")) for p in content
                        if isinstance(p, dict))[:4000]
    return ""


class SessionStore:
    def __init__(self, path: str):
        self._path = path
        self._lock = threading.RLock()   # E30：网关是 ThreadingHTTPServer，每请求
        self._sessions = {}          # 一线程——无锁并发 _save 会 RuntimeError 打死
        self._by_code = {}           # handler 线程并发访问
        self._load()

    # ---------- 持久化 ----------
    def _load(self):
        try:
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            return
        for key, s in (data.get("sessions") or {}).items():
            if not isinstance(s, dict) or not s.get("code"):
                continue
            if _is_skipped_text(s.get("title") or ""):
                s["title"] = ""          # 旧账里的注入文本标题：清掉，等真任务消息自愈
            s.setdefault("title", "")
            s.setdefault("created", 0)
            s.setdefault("last_seen", 0)
            s.setdefault("calls", 0)
            s.setdefault("project_id", None)
            s.setdefault("project_title", None)
            s.setdefault("project_path", None)
            s.setdefault("dsh_session_id", None)
            s.setdefault("dsh_archived", False)
            s["key"] = key
            self._sessions[key] = s
            self._by_code[s["code"]] = key

    def _save(self):
        """E30：锁内快照 + tmp 带 pid——固定 `.tmp` 名在并发下先完成者把文件
        replace 走、后完成者 FileNotFoundError（实测 421 次/1200）。"""
        with self._lock:
            snapshot = {k: dict(s) for k, s in self._sessions.items()}
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            tmp = "%s.tmp.%d" % (self._path, os.getpid())
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"sessions": snapshot}, fh, ensure_ascii=False, indent=1)
            os.replace(tmp, self._path)   # 原子替换：半截账本不可见

    # ---------- 查询 ----------
    def ensure(self, payload, project=None, dsh_session_id=None) -> dict:
        """取或建会话；返回副本（含 key）。project 是 DSH Workspace 只读上下文。"""
        key = fingerprint(payload)
        now = time.time()
        project = project or {}
        with self._lock:
            s = self._sessions.get(key)
            if s is None:
                s = {"key": key, "code": self._new_code(), "title": "",
                     "created": now, "last_seen": now, "calls": 0,
                     "project_id": project.get("project_id"),
                     "project_title": project.get("project_title"),
                     "project_path": project.get("project_path"),
                     "dsh_session_id": dsh_session_id or project.get("dsh_session_id"),
                     "dsh_archived": bool(project.get("dsh_archived"))}
                self._sessions[key] = s
                self._by_code[s["code"]] = key
            elif project.get("project_id") or dsh_session_id:
                s["project_id"] = project.get("project_id") or s.get("project_id")
                s["project_title"] = project.get("project_title") or s.get("project_title")
                s["project_path"] = project.get("project_path") or s.get("project_path")
                s["dsh_session_id"] = dsh_session_id or project.get("dsh_session_id") or s.get("dsh_session_id")
                s["dsh_archived"] = bool(project.get("dsh_archived"))
            s["last_seen"] = now
            s["calls"] = int(s.get("calls", 0)) + 1
            self._save()
            return dict(s)

    def list(self):
        with self._lock:
            rows = [dict(s) for s in self._sessions.values()
                    if not _is_internal_text(s.get("title") or "")]
        return sorted(rows, key=lambda s: s.get("last_seen", 0), reverse=True)

    def by_code(self, code: str):
        with self._lock:
            key = self._by_code.get(code)
            return dict(self._sessions[key]) if key else None

    def set_title(self, code: str, text: str):
        """空标题、或旧标题其实是注入文本时，用真任务文本覆盖（自愈）。"""
        with self._lock:
            s = self._sessions.get(self._by_code.get(code, ""))
            if s is None or not text:
                return
            old = s.get("title") or ""
            if old and not _is_skipped_text(old):
                return
            s["title"] = str(text)[:40]
            self._save()

    def delete(self, code: str) -> bool:
        """操作员删会话：账本行 + 索引一并除名（当前活跃会话由调用方把关）。"""
        with self._lock:
            key = self._by_code.get(code)
            if key is None:
                return False
            self._sessions.pop(key, None)
            self._by_code.pop(code, None)
            self._save()
            return True

    def _new_code(self) -> str:
        while True:
            code = "".join(secrets.choice(_ALPHABET) for _ in range(6))
            if code not in self._by_code:
                return code
