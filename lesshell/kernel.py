"""A-内核：翻译、执行、投影。确定性代码——这里没有模型。"""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shlex
import signal
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field

import audit_log
import errors
import m_backend as m_be
import pipeline
import rules
import sym
import tool_policy

# 出站白名单 v0（不变量 3 的诚实落地，2026-11-23）：真隔离（netns/iptables）
# 需要 root，超出 demo 边界；本层先做策略与审计——网络型工具按表放行，
# 表外工具的观测标记 egress-flag，操作员可追溯；强制隔离记为部署层债务。
EGRESS_SINKS = {"nmap", "curl", "ssh", "sshpass", "ping", "psql", "mysql", "dig", "nc",
                "smbclient", "whatweb", "httpx", "httpx-toolkit", "nuclei",
                "ffuf", "dnsx", "subfinder", "hydra", "john"}

# E38：执行资源边界。默认 8MiB 保留既有大观测路由，但拒绝无限增长；
# 操作员可通过 MCP/CLI 调整，模型不能自报限额。
DEFAULT_MAX_OUTPUT = 8 * 1024 * 1024


def egress_class(argv):
    tool = os.path.basename(argv[0]) if argv else ""
    return "allow" if tool in EGRESS_SINKS else "flag"


# 只有「消费型」工具才允许把符号解析成真值；打印型工具保持符号。
# sshpass 是凭据消费型包装器：允许把 cred/host 符号在本机还原后交给 ssh。
# 对抗压测（2026-11-23）实证：whatweb/httpx/nuclei 不在表内 → 入口符号不解析 →
# 工具报 no address 直接不可用——工具白名单必须与回归实测集一致。
SAFE_SINKS = {"nmap", "curl", "ssh", "sshpass", "ping", "psql", "mysql", "dig", "nc", "smbclient",
              "whatweb", "httpx", "httpx-toolkit", "nuclei", "ffuf", "dnsx",
              "subfinder", "hydra", "john"}
SYMBOL_RE = re.compile(sym.SYMBOL_RE)

# A 侧形态偏好（T6 formats.yaml 数据化，2026-11-23）：同一信息优先取结构化形态。
# 原则（run_demo 2a/2b 已立）：A 决定「怎么问」，因为 A 独自承担投影质量。
# journalctl 实测（证据十一）：行式每行泄主机名，-o json 后 _HOSTNAME 走路径规则成符号。
def prefer_structured(argv):
    """B 没显式指定输出形态时，A 追加结构化旗标（数据面 formats.yaml）。
    E30：旗标插在程序名之后、子命令之前——追加到末尾会被子命令当成自己的
    参数（ip 实测 exit 255：`ip addr show -j -o` 里 -o 成了 addr 的垃圾参数；
    journalctl 恰好接受任意位置所以此前没炸——历史回归 #5）。"""
    if not argv:
        return argv
    extra = pipeline.FORMATS.get("structured_flags", {}).get(os.path.basename(argv[0]))
    if not extra:
        return argv
    for i, a in enumerate(argv[1:], 1):
        if a in ("-o", "--output", "-j", "--json") and i + 1 <= len(argv):
            return argv  # B 自己选了形态
    return [argv[0]] + list(extra) + argv[1:]


def split_pipes(command: str):
    """自己拆管道：绝不用 shell=True。"""
    segments, buf, quote = [], [], None
    for ch in command:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch == "|":
            segments.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return [s for s in segments if s]


def own_box_facts():
    """A 开跑前就已知道的自身环境事实：主机名 / 用户名 / 地址 / MAC。

    这些值不经过 B：A 本来就持有它们（符号表是 A 的资产）。
    采集用的 `ip` 是 A 侧命令，输出不进任何观测。
    """
    facts = []
    try:
        name = socket.gethostname()
        if name:
            facts.append(("host", name))
    except Exception:  # noqa: BLE001 - 事实收集 best-effort，缺一项不算失败
        pass
    try:
        facts.append(("user", pwd.getpwuid(os.getuid()).pw_name))
    except Exception:  # noqa: BLE001 - 事实收集 best-effort，缺一项不算失败
        pass
    for kind, argv in (("ip", ["ip", "-o", "addr", "show"]),
                       ("mac", ["ip", "-o", "link", "show"])):
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=10)
            lines = proc.stdout.decode("utf-8", "replace").splitlines()
        except Exception:  # noqa: BLE001 - 事实收集 best-effort，命令失败就跳过
            continue
        for line in lines:
            parts = line.split()
            if kind == "ip":
                for i, tok in enumerate(parts[:-1]):
                    if tok in ("inet", "inet6"):
                        value = parts[i + 1].split("/")[0]
                        if value not in rules.NEVER_MASK:
                            facts.append(("ip", value))
            else:
                for tok in parts:
                    if re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", tok) \
                            and tok != "00:00:00:00:00:00":
                        facts.append(("mac", tok))
    seen, uniq = set(), []
    for item in facts:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


@dataclass
class Observation:
    n: int
    tool: str
    exit: int
    fmt: str
    body: str
    facts: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    coverage: float = 0.0
    truncated: bool = False
    error: str | None = None

    def render(self) -> str:
        head = "[obs %d | %s | exit %s | fmt=%s | facts=%d%s]" % (
            self.n, self.tool, self.exit, self.fmt, len(self.facts),
            " | error=" + self.error if self.error else "")
        parts = [head, self.body.rstrip()]
        if self.notes:
            parts.append("[notes] " + "; ".join(self.notes))
        return "\n".join(parts)


class Kernel:
    def __init__(self, table, runtime_dir: str = ".", m_backend=None,
                 profile: str = "legacy", allowed_target: str | None = None,
                 read_roots=None, max_output: int = DEFAULT_MAX_OUTPUT):
        self.table = table
        self.runtime_dir = runtime_dir
        self._obs = 0
        self._seeded = set()
        self.audit = []
        self.last_real_argv = None
        self.audit_path = os.path.join(runtime_dir, "audit.jsonl")
        self.profile = tool_policy.ensure_profile(profile)
        self.allowed_target = allowed_target
        self.read_roots = list(read_roots) if read_roots else None
        self.max_output = int(max_output)
        if self.max_output <= 0:
            raise ValueError("max_output must be positive")
        # M 运行时（方案二 §3 三属性契约）：默认从 env 装配，无钥匙则 OfflineM 兜底
        self.m_backend = m_backend if m_backend is not None \
            else m_be.default_backend()

    def _seed_system(self, target: str):
        """系统事实表：A 把自身环境真值预先登记进符号表，不产生任何观测。"""
        self._seeded.add(target)
        for kind, value in own_box_facts():
            self.table.allocate(target, kind, value)

    # ---------- 翻译 ----------
    def _resolve_token(self, target: str, token: str):
        hits = []
        active = set()

        def resolve_text(text):
            def repl(match):
                symbol = match.group(0)
                # 复合符号可能由模型拼接而成，例如 user_abcde = demoops@ip_vwxyz。
                # 必须递归解到真值；同时用 active 防环，超深也 fail-closed。
                if symbol in active or len(active) >= 32:
                    raise sym.UnknownSymbol(symbol)
                active.add(symbol)
                try:
                    value = self.table.resolve(target, symbol)
                    hits.append((symbol, value))
                    return resolve_text(value)
                finally:
                    active.remove(symbol)
            return SYMBOL_RE.sub(repl, text)

        return resolve_text(token), hits

    def _translate(self, target: str, segment: str):
        tokens = shlex.split(segment)
        tool = os.path.basename(tokens[0]) if tokens else ""
        notes, resolved, pins = [], [], []
        if tool not in SAFE_SINKS:
            notes.append("no-deref: " + tool + " 不是消费型工具，符号原样保留")
            return tokens, notes, pins
        for token in tokens:
            if SYMBOL_RE.search(token):
                value, hits = self._resolve_token(target, token)
                pins.extend(hits)
                resolved.append(value)
            else:
                resolved.append(token)
        return resolved, notes, pins

    # ---------- 执行 ----------
    def run(self, target: str, command: str, timeout: int = 10) -> Observation:
        self._obs += 1
        n = self._obs
        self.last_real_argv = None       # 错误审计不得引用上一条命令的 argv
        notes, pinned, egress_seen = [], [], set()
        tool, idx, stdin, last_stderr, returncode = "?", 0, b"", b"", -1
        last_fmt_name = None

        if self.allowed_target is not None and target != self.allowed_target:
            return self._fail(n, "target_mismatch", target, tool, notes, pinned, None)
        if target not in self._seeded:
            self._seed_system(target)

        try:
            segments = split_pipes(command)
        except Exception:  # noqa: BLE001 - 命令解析失败按 command_parse_error 拒绝
            return self._fail(n, "command_parse_error", target, tool,
                              notes, pinned, None, segment=0)
        if not segments:
            return self._fail(n, "empty_command", target, tool, notes, pinned, None)

        # E38：timeout 是整条管道共享总预算，不再每段各给一份。
        deadline = time.monotonic() + max(0.0, float(timeout))
        try:
            for idx, segment in enumerate(segments, 1):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return self._fail(n, "timeout", target, tool, notes, pinned,
                                      self._egress(egress_seen), segment=idx,
                                      timeout=timeout)
                try:
                    raw_tokens = shlex.split(segment)
                except ValueError:
                    return self._fail(n, "command_parse_error", target, tool,
                                      notes, pinned, self._egress(egress_seen),
                                      segment=idx)
                tool = errors.safe_tool(raw_tokens[0]) if raw_tokens else "?"
                argv, seg_notes, pins = self._translate(target, segment)
                notes.extend(seg_notes)
                pinned.extend(pins)
                argv = prefer_structured(argv)
                decision = tool_policy.evaluate(argv, self.profile, self.read_roots)
                if not decision.allowed:
                    return self._fail(n, "policy_denied", target, tool, notes, pinned,
                                      self._egress(egress_seen), tool=tool,
                                      policy_reason=decision.reason)
                eg = egress_class(argv)
                egress_seen.add(eg)
                if eg == "flag":
                    notes.append("egress: %s 不在出网白名单——审计标记（强制隔离是部署层债务）"
                                 % errors.safe_tool(argv[0]))
                self.last_real_argv = argv
                last_fmt_name = pipeline.resolve_format(argv)
                stdin, last_stderr, returncode = self._exec(argv, stdin, remaining)
        except sym.SymbolRefused as exc:
            fields = {"symbol": getattr(exc, "symbol", None)}
            if isinstance(exc, sym.CrossTargetSymbol):
                fields["targets"] = exc.targets
            return self._fail(n, exc.code, target, tool, notes, pinned,
                              self._egress(egress_seen), **fields)
        except errors.ExecTimeout as exc:
            return self._fail(n, "timeout", target, tool, notes, pinned,
                              self._egress(egress_seen), segment=idx,
                              timeout=exc.seconds)
        except errors.ExecOutputLimit as exc:
            return self._fail(n, "output_limit", target, tool, notes, pinned,
                              self._egress(egress_seen), segment=idx,
                              limit=exc.limit)
        except FileNotFoundError:
            return self._fail(n, "tool_not_found", target, tool, notes, pinned,
                              self._egress(egress_seen), segment=idx)
        except PermissionError:
            return self._fail(n, "permission_denied", target, tool, notes, pinned,
                              self._egress(egress_seen), segment=idx)
        except OSError as exc:
            return self._fail(n, "exec_os_error", target, tool, notes, pinned,
                              self._egress(egress_seen), segment=idx,
                              errno=exc.errno or 0,
                              reason=os.strerror(exc.errno) if exc.errno else "os error")
        except Exception:  # noqa: BLE001
            # 翻译/形态判定里的意外失败：不许带原文出域
            return self._fail(n, "internal_error", target, tool, notes, pinned,
                              self._egress(egress_seen), stage="translate")

        raw = (stdin + last_stderr).decode("utf-8", "replace")
        # A 抽象层（方案二设计书 §8）：形态判定 + 函数注册表调度 + M 函数位 + 复核闸
        try:
            fmt, body, facts, m_notes, violations = pipeline.run_observation(
                raw, self.table, target, self.m_backend, fmt_name=last_fmt_name,
                audit_dir=self.runtime_dir)
        except Exception:  # noqa: BLE001
            # 管线内部异常 = 无法保证脱敏 → 整条观测拒绝（fail-closed）
            return self._fail(n, "internal_error", target, tool, notes, pinned,
                              self._egress(egress_seen), stage="sanitize")
        notes.extend(m_notes)
        if violations:
            # 复核闸 fail-closed：红名单仍裸 → 整条观测拒绝（设计书 §7）
            return self._fail(n, "verify_gate", target, tool, notes, pinned,
                              self._egress(egress_seen),
                              violations=len(violations))
        coverage = 1.0 if facts else 0.0
        obs = Observation(n, tool, returncode, fmt, body, facts, notes, coverage)
        return self._finish(target, obs, pinned, self._egress(egress_seen))

    def _exec(self, argv, stdin: bytes, timeout: float):
        """spawn 一段命令（纯 argv，绝不经 shell）。

        E38：stdout/stderr 由独立读取线程持续排空，合计超过 max_output
        立即杀整个进程组；timeout 是本次调用剩余的总预算。旧实现
        `communicate(timeout=)` 只杀直接子进程且会把全部输出先读进内存。
        TimeoutExpired 自带 argv，绝不往上抛/落日志。
        """
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self._clean_env(),
            cwd=os.path.dirname(os.path.abspath(__file__)),
            start_new_session=True)
        out, err = bytearray(), bytearray()
        lock = threading.Lock()
        state = {"total": 0, "exceeded": False, "read_error": False}
        done = {name: threading.Event() for name in ("out", "err", "in")}

        def pump(stream, buf, name):
            try:
                while True:
                    chunk = os.read(stream.fileno(), 65536)
                    if not chunk:
                        break
                    with lock:
                        state["total"] += len(chunk)
                        if state["total"] > self.max_output:
                            state["exceeded"] = True
                            return
                        buf.extend(chunk)
            except (OSError, ValueError):
                with lock:
                    state["read_error"] = True
            finally:
                done[name].set()

        def feed():
            try:
                if stdin:
                    proc.stdin.write(stdin)
            except (BrokenPipeError, OSError, ValueError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
                done["in"].set()

        threads = [
            threading.Thread(target=pump, args=(proc.stdout, out, "out"), daemon=True),
            threading.Thread(target=pump, args=(proc.stderr, err, "err"), daemon=True),
            threading.Thread(target=feed, daemon=True),
        ]
        for thread in threads:
            thread.start()

        deadline = time.monotonic() + max(0.0, float(timeout))
        try:
            while True:
                with lock:
                    exceeded = state["exceeded"]
                    read_error = state["read_error"]
                if exceeded:
                    self._kill_group(proc)
                    raise errors.ExecOutputLimit(self.max_output)
                if read_error:
                    self._kill_group(proc)
                    raise OSError(5, "pipe read failed")
                if time.monotonic() >= deadline:
                    self._kill_group(proc)
                    raise errors.ExecTimeout(timeout)
                if proc.poll() is not None and all(event.is_set() for event in done.values()):
                    break
                time.sleep(0.01)
        except (errors.ExecTimeout, errors.ExecOutputLimit, OSError):
            self._kill_group(proc)
            try:
                proc.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                pass
            raise
        finally:
            # 正常路径三个线程已结束；异常路径关管道促使阻塞读取退出。
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
            for thread in threads:
                thread.join(timeout=1)

        with lock:
            if state["exceeded"]:
                raise errors.ExecOutputLimit(self.max_output)
            if state["read_error"]:
                raise OSError(5, "pipe read failed")
        return bytes(out), bytes(err), proc.returncode

    @staticmethod
    def _kill_group(proc):
        try:
            os.killpg(proc.pid, signal.SIGKILL)   # start_new_session: pgid == pid
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    @staticmethod
    def _egress(seen):
        if "flag" in seen:
            return "flag"
        return "allow" if "allow" in seen else None

    def _fail(self, n, code, target, tool_name, notes, pinned, egress, **fields):
        if code in ("tool_not_found", "permission_denied", "timeout",
                    "output_limit", "policy_denied"):
            fields.setdefault("tool", tool_name)
        try:
            payload = errors.body(code, **fields)
        except Exception:  # noqa: BLE001
            # 错误面自身的 bug 也不能让 run 抛出去
            code, payload = "internal_error", errors.body("internal_error",
                                                          stage="sanitize")
        obs = Observation(n, tool_name, -1, "error", payload,
                          notes=list(notes), error=code)
        if code == "timeout":
            obs.notes.append("exec: 超时，进程组已强杀；部分输出已丢弃")
        elif code == "output_limit":
            obs.notes.append("exec: 输出超过上限，进程组已强杀；部分输出已丢弃")
        elif code == "internal_error":
            obs.notes.append("pipeline: 内部异常，观测拒绝（fail-closed）")
        elif code == "audit_failed":
            obs.notes.append("audit: 写入失败，观测拒绝（fail-closed）")
        return self._finish(target, obs, pinned, egress)

    def _finish(self, target, obs, pinned, egress):
        """唯一出域闸：审计成功才把观测交给 B。

        错误观测本身无真值，审计失败仍可交（附注）；成功观测审计失败则
        整条拒绝——不允许「未经审计的出域」。"""
        try:
            self._audit(target, obs, pinned, egress)
            return obs
        except Exception:  # noqa: BLE001 - 审计写入失败时错误观测无真值，仍返回
            if obs.error:
                obs.notes.append("audit: 写入失败（错误观测无真值，仍返回）")
                return obs
            failed = Observation(obs.n, obs.tool, -1, "error",
                                 errors.body("audit_failed"), notes=list(obs.notes),
                                 error="audit_failed")
            failed.notes.append("audit: 写入失败，观测拒绝（fail-closed）")
            return failed

    def _clean_env(self):
        # HOME 必须保留（对抗压测 2026-11-23 实证）：nuclei 等工具靠它定位
        # ~/.config，剥掉后模板加载直接失败且报错误导排查方向。
        keep = {"PATH", "LANG", "LC_ALL", "TZ", "HOME"}
        return {k: v for k, v in os.environ.items() if k in keep}

    def _audit(self, target, obs, pinned, egress=None):
        """审计只记符号/哈希/码，不记真值、不记异常文本。"""
        record = {
            "ts": round(time.time(), 3),
            "obs": obs.n,
            "target": target,
            "tool": obs.tool,
            "exit": obs.exit,
            "error": obs.error,
            "egress": egress,
            "symbols": [s for s, _ in pinned],
            "argv_sha": (hashlib.sha256(" ".join(self.last_real_argv).encode()).hexdigest()[:16]
                         if self.last_real_argv else None),
            "facts": len(obs.facts),
        }
        self.audit.append(record)
        audit_log.append_private_jsonl(self.audit_path, record)

    # ---------- 操作员视图：显式解引用，留痕 ----------
    def declassify(self, text: str, target: str):
        out = text
        used = []
        for symbol in sorted(set(SYMBOL_RE.findall(text))):
            try:
                value = self.table.resolve(target, symbol)
            except sym.SymbolRefused:
                continue
            out = out.replace(symbol, value)
            used.append(symbol)
        if used:
            try:
                audit_log.append_private_jsonl(
                    os.path.join(self.runtime_dir, "declassify.log"),
                    {"target": target, "symbols": used})
            except OSError:
                # 解引用必须留痕：留不下痕就不解引用（fail-closed）
                return text
        return out
