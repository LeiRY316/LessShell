"""符号表：值决定符号；target 是键里的一维。

不变量
- 同一 (target, kind, value) 永远得到同一个符号，跨轮稳定。
- B 侧没有任何「符号 -> 值」的接口：解析只发生在 A 内部。
- 同一符号在别的 target 上出现 -> 拒绝，不猜。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import threading

SYMBOL_RE = (r"(?<![0-9A-Za-z_])(?:ip|host|dom|email|user|cred|mac|url|path)"
             r"_[a-z2-7]{5}(?![0-9A-Za-z_])")
# E30：\b 是 Unicode 词边界，汉字属 \w——中文粘写（本仓库主场景）符号两侧都是
# 「词字符」→ 永无边界 → declassify/回显掩码静默失配。改 ASCII 断言与 known 层
# LEAD/TRAIL 同一套「出现」定义。
# E30 复核二：断言含 `_`（恢复旧 \b 的 ASCII 边界语义）——`ip_abcde_foo` 这类
# 「符号嵌在更大标识符里」的形态不再被解引用成真值+后缀的 argv 语义垃圾；
# 符号原样失败比真值拼垃圾更可诊断（fail-closed 方向，不泄漏不受影响）。
# 符号形状（整串）：E27 护栏底座——与 rules.SYMBOLISH 同款本地副本，
# sym 是最底层模块，不反向依赖 rules
SYMBOL_SHAPE = re.compile(r"(?:ip|host|dom|email|user|cred|mac|url|path)_[a-z2-7]{5}")
PREFIXES = {}


def resolve_secret(runtime_dir: str | os.PathLike[str]) -> str:
    """返回本 runtime 的共享密钥。

    显式 ``LESSHELL_SECRET`` 优先；否则在 runtime 下创建/读取 0600 的
    ``secret.key``。这样桌面网关与 MCP 不依赖公开常量也能跨进程共用符号表，
    同时把默认密钥的权限收敛到当前用户。
    """
    explicit = os.environ.get("LESSHELL_SECRET")
    if explicit:
        return explicit
    runtime = os.path.abspath(os.path.expanduser(os.fspath(runtime_dir)))
    os.makedirs(runtime, mode=0o700, exist_ok=True)
    path = os.path.join(runtime, "secret.key")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
    except FileExistsError:
        fd = os.open(path, os.O_RDONLY | nofollow)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            secret = fh.read().strip()
        if not secret:
            raise RuntimeError("runtime secret file is empty")
        os.chmod(path, 0o600)
        return secret
    secret = secrets.token_urlsafe(32)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(secret + "\n")
    os.chmod(path, 0o600)
    return secret


class SymbolRefused(Exception):
    """解析被拒。B 收到的是结构化错误，不是一次猜测。"""


class UnknownSymbol(SymbolRefused):
    def __init__(self, symbol: str):
        super().__init__("unknown symbol: " + symbol)
        self.symbol = symbol
        self.code = "symbol_unknown"


class CrossTargetSymbol(SymbolRefused):
    def __init__(self, symbol: str, targets):
        super().__init__("symbol belongs to another target: " + symbol + " -> " + ",".join(targets))
        self.symbol = symbol
        self.targets = list(targets)
        self.code = "symbol_cross_target"


class SymbolTable:
    def __init__(self, secret: bytes | str, path: str | None = None):
        if isinstance(secret, str):
            secret = secret.encode()
        self._secret = secret
        self._lock = threading.Lock()
        self._by_key = {}      # (target, symbol) -> (kind, value)
        self._by_value = {}    # (target, value) -> symbol  ← 身份是值，不是 kind
        self._by_symbol = {}   # symbol -> set(target)
        self._path = path
        self._version = 0     # 表变更计数：known_values 与索引缓存的失效键
        self._kv = None       # (target, version) -> 排序值表缓存
        self._sig = None      # vault 文件签名 (mtime_ns, size)：reload 判变更

    # ---------- 分配 / 解析 ----------
    def session_header_token(self, session_id: str) -> str:
        """宿主 session 传输头专用令牌：绑定具体 session，防跨会话重放。"""
        if not isinstance(session_id, str) or not session_id or len(session_id) > 256:
            raise ValueError("invalid host session id")
        return hmac.new(self._secret,
                        b"lesshell-session-header-v1\0" + session_id.encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def verify_session_header(self, session_id: str, token) -> bool:
        try:
            expected = self.session_header_token(session_id)
        except ValueError:
            return False
        return hmac.compare_digest(expected, str(token or ""))

    def allocate(self, target: str, kind: str, value: str) -> str:
        with self._lock:
            if SYMBOL_SHAPE.fullmatch(value):
                # E27 形状护栏：符号串不是真值——不登记、原样返回（级联断根；
                # 修前实测 runtime vault 293 条里 45 条值本身是符号串，逐轮自繁殖）
                return value
            existing = self._by_value.get((target, value))
            if existing:
                return existing
            sym = self._derive(target, kind, value)
            self._by_key[(target, sym)] = (kind, value)
            self._by_value[(target, value)] = sym
            self._by_symbol.setdefault(sym, set()).add(target)
            self._version += 1
            return sym

    def _derive(self, target: str, kind: str, value: str) -> str:
        msg = (target + "\0" + kind + "\0" + value).encode()
        digest = hmac.new(self._secret, msg, hashlib.sha256).digest()
        for size in (5, 6, 7):
            suffix = base64.b32encode(digest).decode().lower().rstrip("=")[:size]
            sym = kind + "_" + suffix
            if sym not in self._by_symbol:
                return sym
        raise RuntimeError("symbol collision: " + value)

    def alias(self, target: str, value: str, symbol: str) -> None:
        """同义值：name 与已登记的值是同一实体 -> 共享符号。

        解析（resolve）仍只返回符号背后的原值；别名只用于「值 -> 符号」方向的替换。
        """
        with self._lock:
            if (target, value) not in self._by_value:
                self._by_value[(target, value)] = symbol
                self._version += 1

    def lookup(self, target: str, value: str):
        """值 -> (符号, kind)。没登记过返回 None。别名取实体侧的 kind。"""
        with self._lock:
            symbol = self._by_value.get((target, value))
            if symbol is None:
                return None
            hit = self._by_key.get((target, symbol))
        return (symbol, hit[0]) if hit else (symbol, "host")

    def aliases(self, target: str):
        """别名行（操作员视图用）：值 -> 符号，实体侧不单独占 records。
        E30 修恒空判据：别名指向的 symbol 必然在 _by_key（它就是实体本身）——
        真正要排除的是「实体自己的原值」（其 (t,symbol) 的 value == 值）。"""
        with self._lock:
            rows = []
            for (t, value), symbol in self._by_value.items():
                if t != target:
                    continue
                hit = self._by_key.get((t, symbol))
                if hit is None or hit[1] == value:
                    continue
                rows.append((value, symbol))
            return rows

    def remove(self, target: str, symbol: str) -> bool:
        """操作员删条目：实体值与指向它的别名一起清。"""
        with self._lock:
            if (target, symbol) not in self._by_key:
                return False
            self._by_key.pop((target, symbol))
            for key in [k for k, v in self._by_value.items()
                        if v == symbol and k[0] == target]:
                del self._by_value[key]
            holders = self._by_symbol.get(symbol)
            if holders is not None:
                holders.discard(target)
                if not holders:
                    del self._by_symbol[symbol]
            self._version += 1
            return True

    def remove_target(self, target: str) -> int:
        """整域清除（操作员删会话的配套）：该 target 的全部记录与别名一并清零。
        返回清除的实体记录数。跨进程注意：另一进程若持旧表未重载，其 save 会复活
        （并集边界）——删除方落盘后，对端下次 _sync 即对齐。"""
        with self._lock:
            keys = [k for k in self._by_key if k[0] == target]
            symbols = {k[1] for k in keys}
            for key in keys:
                _kind, value = self._by_key.pop(key)
                self._by_value.pop((target, value), None)
            for vk in [k for k, v in self._by_value.items()
                       if k[0] == target and v in symbols]:
                del self._by_value[vk]            # 别名（不在 by_key）
            for sym in symbols:
                holders = self._by_symbol.get(sym)
                if holders is not None:
                    holders.discard(target)
                    if not holders:
                        del self._by_symbol[sym]
            if keys:
                self._version += 1
                self._kv = None
            return len(keys)

    def resolve(self, target: str, symbol: str) -> str:
        with self._lock:
            hit = self._by_key.get((target, symbol))
            if hit is not None:
                return hit[1]
            targets = self._by_symbol.get(symbol)
        if not targets:
            raise UnknownSymbol(symbol)
        raise CrossTargetSymbol(symbol, sorted(targets))

    def has(self, symbol: str) -> bool:
        with self._lock:
            return symbol in self._by_symbol

    def records(self, target: str | None = None):
        with self._lock:
            rows = [(t, sym, k, v) for (t, sym), (k, v) in self._by_key.items()]
        if target is None:
            return rows
        return [r for r in rows if r[0] == target]

    def known_values(self, target: str):
        """用于「输出里又出现了已知真值」的兜底替换：长值优先。含别名。

        版本化缓存（2026-11-23）：jsonl 大观测下此函数被逐值调用数万次，
        每次重建排序表是隐藏的二次方——按 _version 缓存后每版本只建一次。
        E30 竞态闭合：缓存键取**快照时**的版本（锁内、快照之前读）——旧实现
        在锁外用打键时刻的版本，快照与键之间并发 allocate 会造出「新版本号
        的旧快照」，新登记真值短暂漏掩（历史回归 #6 实测复现）。"""
        cached = self._kv
        if cached is not None and cached[0] == (target, self._version):
            return cached[1]
        with self._lock:
            version = self._version
            values = sorted({v for (t, v) in self._by_value if t == target},
                            key=len, reverse=True)
        # 并发 allocate 在此推高版本 → 键 (target, version) 与现版本不匹配
        # → 下一次调用必重建（含新值）。缓存永不宣称比快照更新的版本。
        self._kv = ((target, version), values)
        return values

    # ---------- 持久化 ----------
    # 静态加密（不变量 4 落地，2026-11-23）：设 VAULT_PASS 则经 openssl AES-256
    # 落盘（零依赖原则——系统工具即依赖）；未设则维持明文（债务仍挂账，
    # 操作员按 项目安全边界决定何时启用）。
    _OPENSSL_MAGIC = b"Salted__"

    @staticmethod
    def _enc_args(decrypt: bool):
        args = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2",
                "-pass", "env:VAULT_PASS"]
        return (["openssl", "enc", "-d"] + args[2:]) if decrypt else args

    @staticmethod
    def _stat_sig(path: str):
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def _merge_disk_locked(self, path) -> int:
        """（持锁调用）并集吸收磁盘上别的进程新写的记录。
        冲突以内存为准；对端删过的条目会被本端 save 复活——边界明写在案。"""
        sig = self._stat_sig(path)
        if sig is None or sig == self._sig:
            return 0
        with open(path, "rb") as fh:
            blob = fh.read()
        if blob.startswith(self._OPENSSL_MAGIC):
            proc = subprocess.run(self._enc_args(True), input=blob,
                                  capture_output=True, check=True)
            blob = proc.stdout
        data = json.loads(blob.decode("utf-8"))
        added = 0
        for row in data.get("records", []):
            key = (row["target"], row["symbol"])
            if key in self._by_key:
                continue
            self._by_key[key] = (row["kind"], row["value"])
            self._by_value[(row["target"], row["value"])] = row["symbol"]
            self._by_symbol.setdefault(row["symbol"], set()).add(row["target"])
            added += 1
        # E30：别名并入（records 行只重建实体原值；别名是 _by_value 独有行）
        for row in data.get("aliases", []):
            key = (row["target"], row["value"])
            if key not in self._by_value:
                self._by_value[key] = row["symbol"]   # 冲突以内存为准（与 records 同纪律）
                added += 1
        if added:
            self._version += 1
            self._kv = None
        self._sig = sig
        return added

    def save(self, path: str | None = None):
        """原子落盘：写临时文件再 os.replace。
        读端（另一个进程）永远不会看到写了一半的 vault。
        写前先把别的进程落盘的新记录并进来——两进程交替写，加法不丢。
        同一 SymbolTable 的多线程保存必须串到 replace 完成，否则快照可能覆盖
        另一线程的新记录，或共用 tmp 名触发 FileNotFoundError。"""
        path = path or self._path
        if not path:
            return
        with self._lock:
            self._merge_disk_locked(path)
            rows = [{"target": t, "symbol": s, "kind": k, "value": v}
                    for (t, s), (k, v) in self._by_key.items()]
            # E30：别名落盘——旧格式只写实体 records，别名只活在 _by_value、
            # 没有序列化路径，活不过一次 reload（历史回归 #1：reload 后主机名裸
            # 出网，violations 空且终检闸对别名的覆盖是假循环）
            alias_rows = [{"target": t, "value": v, "symbol": s}
                          for (t, v), s in self._by_value.items()
                          if (t, s) in self._by_key
                          and self._by_key[(t, s)][1] != v]
            data = {"records": rows, "aliases": alias_rows}
            blob = json.dumps(data, ensure_ascii=False, indent=2).encode()
            if os.environ.get("VAULT_PASS"):
                proc = subprocess.run(self._enc_args(False), input=blob,
                                      capture_output=True, check=True)
                blob = proc.stdout
            tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fd = None
                    fh.write(blob)
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            finally:
                try:
                    if os.path.exists(tmp):
                        os.remove(tmp)
                except OSError:
                    pass
            self._sig = self._stat_sig(path)

    def reload(self, path: str | None = None) -> bool:
        """从 vault 重载（跨进程同步）。文件没变返回 False；变了整体替换并 +version。
        加密态（VAULT_PASS）同样走 openssl；读不动/解密失败直接抛给调用方。"""
        path = path or self._path
        if not path:
            return False
        blob, sig = None, None
        for _ in range(3):
            sig = self._stat_sig(path)
            if sig is None or sig == self._sig:
                return False
            with open(path, "rb") as fh:
                blob = fh.read()
            if self._stat_sig(path) == sig:
                break
        # 三次都在换版：原子 replace 保证 blob 是完整的某一版，按读到的处理
        if blob.startswith(self._OPENSSL_MAGIC):
            proc = subprocess.run(self._enc_args(True), input=blob,
                                  capture_output=True, check=True)
            blob = proc.stdout
        data = json.loads(blob.decode("utf-8"))
        by_key, by_value, by_symbol = {}, {}, {}
        for row in data.get("records", []):
            by_key[(row["target"], row["symbol"])] = (row["kind"], row["value"])
            by_value[(row["target"], row["value"])] = row["symbol"]
            by_symbol.setdefault(row["symbol"], set()).add(row["target"])
        for row in data.get("aliases", []):      # E30：别名随 vault 往返
            by_value[(row["target"], row["value"])] = row["symbol"]
        with self._lock:
            self._by_key, self._by_value, self._by_symbol = by_key, by_value, by_symbol
            self._version += 1
            self._kv = None
        self._sig = sig
        return True

    @classmethod
    def load(cls, secret, path: str):
        table = cls(secret, path)
        with open(path, "rb") as fh:
            blob = fh.read()
        if blob.startswith(cls._OPENSSL_MAGIC):
            proc = subprocess.run(cls._enc_args(True), input=blob,
                                  capture_output=True, check=True)
            blob = proc.stdout
        data = json.loads(blob.decode("utf-8"))
        for row in data.get("records", []):
            table._by_key[(row["target"], row["symbol"])] = (row["kind"], row["value"])
            table._by_value[(row["target"], row["value"])] = row["symbol"]
            table._by_symbol.setdefault(row["symbol"], set()).add(row["target"])
        for row in data.get("aliases", []):      # E30：别名随 vault 往返
            table._by_value[(row["target"], row["value"])] = row["symbol"]
        table._sig = table._stat_sig(path)
        return table
