"""DSH Workspace 项目分组镜像。

DSH 把项目分组保存在 ~/.dsh/storages/workspace.json：Workspace 记录包含
title/path/sessionIds。Responses 请求的 prompt_cache_key 通常是 DSH session id，
因此网关可以把 Less Shell 会话精确挂到 DSH 项目；旧协议或缺失 id 时回退到
runtime context 里的 cwd。项目生命周期仍由 DSH 管理，这里只读镜像。
"""
from __future__ import annotations

import json
import os
import re

DEFAULT_PATH = os.environ.get("LESSHELL_DSH_WORKSPACE") or os.path.expanduser(
    "~/.dsh/storages/workspace.json")
_CACHE = {"path": None, "sig": None, "value": None}
_CWD_RE = re.compile(r'Current working directory:\s*"([^"]+)"')


def _sig(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size


def registry(path=None):
    """返回 {available, reason, path, projects, archived_session_ids}；损坏不阻断网关。"""
    path = path or DEFAULT_PATH
    sig = _sig(path)
    if _CACHE["path"] == path and _CACHE["sig"] == sig and _CACHE["value"] is not None:
        return _CACHE["value"]
    if sig is None:
        value = {"available": False, "reason": "missing", "path": path,
                 "projects": [], "archived_session_ids": []}
        _CACHE.update(path=path, sig=sig, value=value)
        return value
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        unit = raw.get("unit") or {}
        tables = raw.get("tables") or {}
        rows = tables.get("workspaces") or {}
        global_state = raw.get("global") or {}
        if unit.get("name") != "workspace" or not isinstance(rows, dict):
            raise ValueError("not a workspace registry")
        order = global_state.get("workspaceIds") or list(rows)
        if not isinstance(order, list):
            raise ValueError("workspaceIds is not a list")
        projects = []
        for project_id in order:
            row = rows.get(project_id)
            if not isinstance(row, dict):
                continue
            session_ids = row.get("sessionIds") or []
            if not isinstance(session_ids, list):
                continue
            projects.append({
                "id": str(project_id),
                "title": str(row.get("title") or os.path.basename(str(row.get("path") or "")) or project_id),
                "path": str(row.get("path") or ""),
                "session_ids": [str(x) for x in session_ids],
                "updated_at": row.get("updatedAt"),
            })
        archived = global_state.get("archivedSessionIds") or []
        value = {"available": True, "reason": "ok", "path": path,
                 "projects": projects,
                 "archived_session_ids": [str(x) for x in archived]
                 if isinstance(archived, list) else []}
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        value = {"available": False, "reason": "invalid", "path": path,
                 "projects": [], "archived_session_ids": []}
    _CACHE.update(path=path, sig=sig, value=value)
    return value


def session_id_of(payload):
    """从 DSH 请求提取 session id；Responses 的 prompt_cache_key 最直接。"""
    if not isinstance(payload, dict):
        return None
    for key in ("prompt_cache_key", "session_id", "dsh_session_id"):
        value = payload.get(key)
        if isinstance(value, str) and value.startswith("session-"):
            return value
    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        for key in ("session_id", "dsh_session_id"):
            value = metadata.get(key)
            if isinstance(value, str) and value.startswith("session-"):
                return value
    return None


def _user_texts(payload):
    items = payload.get("messages") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        items = payload.get("input") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict) or item.get("role") != "user":
            continue
        content = item.get("content")
        if isinstance(content, str):
            yield content
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    yield part["text"]


def cwd_of(payload):
    for text in _user_texts(payload):
        match = _CWD_RE.search(text)
        if match:
            return match.group(1)
    return None


def _project_by_session(projects, session_id):
    if not session_id:
        return None
    for project in projects:
        if session_id in project["session_ids"]:
            return project
    return None


def _project_by_cwd(projects, cwd):
    if not cwd:
        return None
    candidate = os.path.realpath(os.path.abspath(cwd))
    matches = []
    for project in projects:
        path = project.get("path")
        if not path:
            continue
        base = os.path.realpath(os.path.abspath(path))
        if candidate == base or candidate.startswith(base + os.sep):
            matches.append((len(base), project))
    if not matches:
        return None
    matches.sort(key=lambda item: item[0], reverse=True)
    return matches[0][1]


def project_for_payload(payload, path=None):
    """返回项目上下文；未命中时仍保留 dsh_session_id，便于以后补归组。"""
    reg = registry(path)
    session_id = session_id_of(payload)
    project = _project_by_session(reg["projects"], session_id)
    if project is None:
        project = _project_by_cwd(reg["projects"], cwd_of(payload))
    archived = bool(session_id and session_id in reg["archived_session_ids"])
    return {
        "project_id": project["id"] if project else None,
        "project_title": project["title"] if project else None,
        "project_path": project["path"] if project else None,
        "dsh_session_id": session_id,
        "dsh_archived": archived,
    }


def decorate_sessions(rows, path=None):
    """用当前 DSH 注册表刷新项目标题/路径，重命名无需重建 Less Shell 会话。"""
    reg = registry(path)
    by_id = {p["id"]: p for p in reg["projects"]}
    archived = set(reg["archived_session_ids"])
    out = []
    for row in rows:
        item = dict(row)
        project_id = item.get("project_id")
        project = by_id.get(project_id)
        if project is None and item.get("dsh_session_id"):
            project = _project_by_session(reg["projects"], item.get("dsh_session_id"))
            if project is not None:
                item["project_id"] = project["id"]
        item["project_title"] = project["title"] if project else item.get("project_title")
        item["project_path"] = project["path"] if project else item.get("project_path")
        item["project_exists"] = project is not None
        item["dsh_archived"] = bool(item.get("dsh_session_id") in archived)
        out.append(item)
    return out


def summary(rows, path=None):
    """GUI 项目栏：DSH 项目顺序 + Less Shell 会话数 + 未分组数。"""
    reg = registry(path)
    decorated = decorate_sessions(rows, path)
    counts = {}
    for row in decorated:
        project_id = row.get("project_id")
        if project_id:
            counts[project_id] = counts.get(project_id, 0) + 1
    archived = set(reg["archived_session_ids"])
    projects = []
    for project in reg["projects"]:
        item = dict(project)
        item["session_count"] = counts.get(project["id"], 0)
        item["dsh_session_count"] = len(project["session_ids"])
        item["archived_count"] = sum(
            1 for sid in project["session_ids"] if sid in archived)
        projects.append(item)
    return {
        "available": reg["available"],
        "reason": reg["reason"],
        "path": reg["path"],
        "projects": projects,
        "ungrouped_count": sum(1 for row in decorated if not row.get("project_id")),
        "session_count": len(decorated),
    }
