"""E28 · 有界审计轮转。

活跃 JSONL 文件超过 max_bytes 前轮转；单条记录本身超过上限时拒绝写入，
避免“为了轮转而破坏单文件上限”。读取按活跃文件 + 归档的全局时间序返回，
因此操作员面不会因为轮转丢掉最近记录。

线程安全只覆盖同一进程：ThreadingHTTPServer 的并发写由路径锁串行。
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
from collections import deque

DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_BACKUPS = 4

_LOCKS_GUARD = threading.Lock()
_LOCKS: dict[str, threading.RLock] = {}


class AuditRecordTooLarge(RuntimeError):
    """单条审计记录超过文件上限；故意不携带记录正文。"""

    def __init__(self, record_bytes: int, max_bytes: int):
        self.record_bytes = int(record_bytes)
        self.max_bytes = int(max_bytes)
        super().__init__("audit record %d bytes exceeds limit %d" %
                         (self.record_bytes, self.max_bytes))


def _lock_for(path: str) -> threading.RLock:
    key = os.path.abspath(path)
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.RLock())


def _rotated_path(path: str, index: int) -> str:
    stem, ext = os.path.splitext(path)
    return "%s.%d%s" % (stem, index, ext)


def _validate(max_bytes: int, backup_count: int) -> None:
    if int(max_bytes) <= 0:
        raise ValueError("max_bytes must be positive")
    if int(backup_count) < 1:
        raise ValueError("backup_count must be at least 1")


def append_private_jsonl(path: str, record: dict) -> None:
    """追加一条 JSONL，并确保文件权限为 0600（含已存在的旧文件）。"""
    line = json.dumps(record, ensure_ascii=False) + "\n"
    directory = os.path.dirname(os.path.abspath(path))
    with _lock_for(path):
        os.makedirs(directory, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as fh:
                fd = None
                fh.write(line)
        finally:
            if fd is not None:
                os.close(fd)


def write_private_json(path: str, payload: dict) -> None:
    """原子写入 JSON，目标与临时文件均保持 0600。"""
    directory = os.path.dirname(os.path.abspath(path))
    with _lock_for(path):
        os.makedirs(directory, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".lesshell-", suffix=".tmp", dir=directory)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                json.dump(payload, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def write_private_text(path: str, text: str) -> None:
    """原子写入文本，目标权限为 0600。"""
    directory = os.path.dirname(os.path.abspath(path))
    with _lock_for(path):
        os.makedirs(directory, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".lesshell-", suffix=".tmp", dir=directory)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = None
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def _rotate(path: str, backup_count: int) -> None:
    oldest = _rotated_path(path, backup_count)
    try:
        os.remove(oldest)
    except FileNotFoundError:
        pass
    for index in range(backup_count - 1, 0, -1):
        src = _rotated_path(path, index)
        if os.path.exists(src):
            os.replace(src, _rotated_path(path, index + 1))
    os.replace(path, _rotated_path(path, 1))


def append(path: str, record: dict, max_bytes: int = DEFAULT_MAX_BYTES,
           backup_count: int = DEFAULT_BACKUPS) -> None:
    """追加一条 JSONL；必要时先轮转。失败不写半条，也不吞异常。"""
    _validate(max_bytes, backup_count)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    size = len(line.encode("utf-8"))
    if size > int(max_bytes):
        raise AuditRecordTooLarge(size, int(max_bytes))
    with _lock_for(path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if os.path.exists(path) and os.path.getsize(path) + size > int(max_bytes):
            _rotate(path, int(backup_count))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as fh:
                fd = None
                fh.write(line)
        finally:
            if fd is not None:
                os.close(fd)


def files(path: str, backup_count: int = DEFAULT_BACKUPS) -> list[str]:
    """返回活跃文件与归档，顺序为最新到最旧。"""
    _validate(1, backup_count)
    found = [path] if os.path.exists(path) else []
    found.extend(_rotated_path(path, i) for i in range(1, backup_count + 1)
                 if os.path.exists(_rotated_path(path, i)))
    return found


def read_records(path: str, limit: int = 50, session: str | None = None,
                 backup_count: int = DEFAULT_BACKUPS) -> list[dict]:
    """跨活跃文件与归档读取最近记录；返回时间倒序，内存只保留 limit 条。"""
    limit = max(0, int(limit))
    if limit == 0:
        return []
    matches = deque(maxlen=limit)
    # 最旧 → 最新遍历，deque 自然保留全局最新的 limit 条。
    for file_path in reversed(files(path, backup_count)):
        try:
            fh = open(file_path, encoding="utf-8")
        except OSError:
            continue  # 轮转与读取并发时，旧路径可能已被 replace
        with fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if session is not None and rec.get("session") != session:
                    continue
                matches.append(rec)
    return list(reversed(matches))


def stats(path: str, backup_count: int = DEFAULT_BACKUPS) -> dict:
    """操作员面用的体积与归档清单；只返回文件名和字节数。"""
    rows = []
    for file_path in files(path, backup_count):
        try:
            size = os.path.getsize(file_path)
        except OSError:
            continue
        rows.append({"name": os.path.basename(file_path), "bytes": size})
    try:
        active_bytes = os.path.getsize(path)
    except OSError:
        active_bytes = 0
    return {"active_bytes": active_bytes,
            "total_bytes": sum(row["bytes"] for row in rows),
            "file_count": len(rows), "files": rows}
