#!/usr/bin/env python3
"""lessshell MCP server：把 A-内核包成 stdio MCP（exec / sanitize / facts / kb）。

L1 通路：B（宿主 agent）只见符号与投影，真值解析只发生在 A 内部。
协议字段 request_sha / action_id 现在就进 schema（可选、进审计），以后接审批不用改协议。

跑法（在 Kali 上，工具都在这台）：
    python3 mcp_server.py --entry 192.0.2.50 --runtime /tmp/lessshell-mcp

宿主接入（Claude Code / Codex 的 MCP 配置，stdio 走 ssh 透传）：
    sshpass -p '1' ssh demoops@192.0.2.55 \
        'cd ~/lesshell-demo && python3 mcp_server.py --entry 192.0.2.50'

约定：
- 入口符号（--entry 的目标）在 tools/list 的描述里公布给 B；B 把它写进命令参数位即可。
- B 的内置 bash 不可用：本 server 只有一个工具 exec，宿主侧把其它工具关掉。
- 审计：runtime/audit.jsonl（内核）+ runtime/mcp_audit.jsonl（调用级，含 request_sha/action_id）。
"""
from __future__ import annotations

import argparse
import atexit
import hashlib
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
_ROOT = os.path.dirname(HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from lesshell import __version__  # noqa: E402

import errors  # noqa: E402
import audit_log  # noqa: E402
import kernel  # noqa: E402
import pipeline  # noqa: E402
import rules  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402

KB_MAX_BYTES = 262144  # kb 工具单文件上限（256KB）
SESSION_MODES = frozenset({"legacy", "transport"})
IDENTITY_ARG_KEYS = frozenset({"target", "session", "session_id", "dsh_session_id"})


def _mask_text_shared(table, text, target):
    """用户发言净化：走同一套规则与同一张表——发言里的真值成符号，后续 exec 可直接用。"""
    return rules.mask_text(text, table, target)

SERVER_INFO = {"name": "lessshell", "version": __version__}
# （E30 复核二）SYMBOL_IN_DESC 已删：零调用点的死代码，且仍是 E30 前的 \b 模式
# ——与主正则不一致只会误导后来人。


class Server:
    def __init__(self, entry_value: str | None, runtime: str, default_target: str,
                 profile: str = "legacy", bind_target: str | None = None,
                 read_roots=None, max_output: int = kernel.DEFAULT_MAX_OUTPUT,
                 exec_timeout: float = 180, session_mode: str = "legacy",
                 transport_session_id: str | None = None):
        if session_mode not in SESSION_MODES:
            raise ValueError("unknown session mode: " + str(session_mode))
        if session_mode == "transport" and not transport_session_id:
            raise ValueError("transport session mode requires a host session id")
        os.makedirs(runtime, mode=0o700, exist_ok=True)
        if not os.environ.get("VAULT_PASS"):
            print("[security] VAULT_PASS 未设置：vault 将以明文 JSON 保存（文件权限 0600）。",
                  file=sys.stderr)
        self.exec_timeout = float(exec_timeout)
        if self.exec_timeout <= 0:
            raise ValueError("exec_timeout must be positive")
        self.session_mode = session_mode
        self.transport_session_id = transport_session_id
        self.runtime = runtime
        vault = os.path.join(runtime, "vault.json")
        secret = sym.resolve_secret(runtime)
        if os.path.isfile(vault):
            # 跨重启：会话中登记过的值（跨形态反哺的来源）要活着
            self.table = sym.SymbolTable.load(secret, vault)
        else:
            self.table = sym.SymbolTable(secret, vault)
        self.core = kernel.Kernel(self.table, runtime, profile=profile,
                                  allowed_target=bind_target, read_roots=read_roots,
                                  max_output=max_output)
        self.default_target = default_target
        self.bind_target = bind_target
        self.entry = None
        if entry_value:
            self.entry = self.table.allocate(default_target, "host", entry_value)
        self.mcp_audit = os.path.join(runtime, "mcp_audit.jsonl")
        # E18 知识白名单：B 可读的操作员背景资料根目录（冒号分隔；默认 ~/.dsh/skills）
        raw = os.environ.get("LESSHELL_KB_DIRS") or os.path.join(
            os.path.expanduser("~"), ".dsh", "skills")
        self.kb_roots = [os.path.realpath(x) for x in raw.split(":") if x.strip()]
        atexit.register(self.table.save)

    # ---------- 跨进程同步（E16） ----------
    def _sync(self):
        """exec 前与网关侧对齐：vault 变了就重载（网关新分配 / 操作员增删）。
        读不动就沿用现有表——解析不到符号会按「拒答」处理，不会把真值放出去。
        失败必须留痕（类型，无真值）：静默失联比崩溃更难排查。"""
        try:
            self.table.reload()
        except Exception as exc:  # noqa: BLE001
            try:
                audit_log.append_private_jsonl(self.mcp_audit, {
                    "ts": round(time.time(), 3),
                    "error": "vault_reload",
                    "type": type(exc).__name__[:40],
                })
            except OSError:
                pass

    def _persist(self):
        """exec 期间内核可能新登记真值：落盘给网关/控制台用（原子写）。"""
        try:
            self.table.save()
        except OSError:
            pass

    # ---------- E18 知识白名单 ----------
    def _kb_read(self, target, rel):
        """白名单知识读取：空 path 列目录；否则读文件，内容过完整脱敏管线。
        返回 (给 B 的文本, 是否错误)。错误体只有码与提示，无真值。"""
        rel = (rel or "").strip()
        if not rel:
            lines = []
            for root in self.kb_roots:
                try:
                    entries = sorted(os.listdir(root))
                except OSError:
                    continue
                for entry in entries:
                    full = os.path.join(root, entry)
                    lines.append(entry + ("/" if os.path.isdir(full) else ""))
            if not lines:
                return "[kb] 白名单目录为空或不可读", False
            return "[kb roots]\n" + "\n".join(lines), False
        if rel.startswith("/") or ".." in rel.split("/"):
            return json.dumps({"error": "kb_path_refused",
                               "hint": "只接受白名单根内的相对路径"},
                              ensure_ascii=False), True
        resolved = None
        for cand_rel in (rel, os.path.join(rel, "SKILL.md"), rel + ".md"):
            for root in self.kb_roots:
                cand = os.path.realpath(os.path.join(root, cand_rel))
                if cand.startswith(root + os.sep) and os.path.isfile(cand):
                    resolved = cand
                    break
            if resolved:
                break
        if resolved is None:
            return json.dumps({"error": "kb_not_found",
                               "hint": "不在白名单内或不是常规文件；空 path 先列目录"},
                              ensure_ascii=False), True
        try:
            with open(resolved, "rb") as fh:
                blob = fh.read(KB_MAX_BYTES + 1)
        except OSError:
            return json.dumps({"error": "kb_unreadable"}, ensure_ascii=False), True
        if len(blob) > KB_MAX_BYTES or b"\x00" in blob[:4096]:
            return json.dumps({"error": "kb_too_large_or_binary",
                               "limit": KB_MAX_BYTES}, ensure_ascii=False), True
        raw = blob.decode("utf-8", "replace")
        _fmt, body, _facts, _notes, viol = pipeline.run_observation(
            raw, self.table, target, self.core.m_backend)
        if viol:
            return json.dumps({"error": "kb_verify_gate", "violations": len(viol)},
                              ensure_ascii=False), True
        return body, False

    # ---------- 传输层 session / target 绑定 ----------
    def _transport_target(self):
        """严格模式只信任启动参数或传输层 session；模型参数不参与身份解析。"""
        if self.bind_target:
            return self.bind_target
        target = sessions.target_for_dsh_session(
            self.runtime, self.transport_session_id)
        return target or None

    def _target_for_call(self, args):
        """返回 (target, error_code)。legacy 保留模型自报 target 的兼容路径。"""
        if self.session_mode == "legacy":
            target = args.get("target") or self.default_target
            if self.bind_target and target != self.bind_target:
                return None, "target_mismatch"
            return target, None
        if any(key in args for key in IDENTITY_ARG_KEYS):
            return None, "identity_self_report"
        target = self._transport_target()
        if not target:
            return None, "session_unresolved"
        if self.bind_target and target != self.bind_target:
            return None, "target_mismatch"
        return target, None

    def _identity_audit(self, target, args, error=None, path=None):
        record = {"ts": round(time.time(), 3), "target": target,
                  "request_sha": args.get("request_sha"), "action_id": args.get("action_id")}
        if self.transport_session_id:
            record["session_sha256"] = hashlib.sha256(
                self.transport_session_id.encode("utf-8")).hexdigest()[:16]
        if error:
            record["error"] = error
        if path is not None:
            record["path"] = path
        audit_log.append_private_jsonl(self.mcp_audit, record)

    # ---------- 协议层 ----------
    def tool_spec(self):
        strict = self.session_mode == "transport"
        example_cmd = "nmap -sV " + self.entry if self.entry else "ip -o addr show"
        if strict:
            desc = ("执行侦察命令。当前 MCP 连接已由宿主 session 绑定 target；"
                    "不要传 target、session 或 session_id。"
                    "A 把符号解析成真值传给工具，观测里只有符号与投影。"
                    "单次 exec 有整条管道总预算与输出上限；超限会杀进程组并返回结构化错误。"
                    "示例：command=\"%s\"。" % example_cmd)
        else:
            desc = ("执行侦察命令。⚠️ target 必须用对话消息末尾 [ws:xxxxxx] 标注的六位工作区码"
                    "（没有 [ws:] 标记时才用 default，不要自己编）。"
                    "A 把符号解析成真值传给工具，观测里只有符号与投影。"
                    "单次 exec 有整条管道总预算与输出上限；超限会杀进程组并返回结构化错误。"
                    "示例：消息末尾是 [ws:Na8343] 时，target=\"Na8343\", command=\"%s\"。" % example_cmd)
        if self.bind_target is not None:
            desc += " 此 MCP 进程已绑定 target=%s；传入其它 target 会被拒绝。" % self.bind_target
        if self.entry:
            desc += " 入口符号（已就绪的目标）：" + self.entry
        sanitize_desc = ("净化用户发言（宿主在把用户消息放进上下文之前调用）。"
                         "把文本里的真值替换成符号，返回净化后的文本——"
                         "符号与 exec 共用同一张表：用户在这里写的目标，"
                         "随后可以直接作为命令参数使用。")
        facts_desc = ("列出本作业域已登记的实体（符号 + 类型，永不含真值）。"
                      "对话里出现过的 IP/主机名/账号/凭据都在这张表里——"
                      "先查这里，不要用 bash/grep 在本地文件里搜符号"
                      "（本地文件存的是真值，搜符号永远搜不到）。")
        kb_desc = ("读操作员白名单里的背景资料（虚拟机登记处 / 部署手册等），"
                   "内容过完整脱敏管线后返回，真值一律成符号。"
                   "path 传白名单内的相对路径；传空 path 先列目录。"
                   "需要环境背景就用它，不要绕过去读宿主本地文件。")

        def input_schema(properties, required=()):
            if strict:
                properties = {k: v for k, v in properties.items() if k != "target"}
                required = [key for key in required if key != "target"]
                return {"type": "object", "properties": properties,
                        "required": required, "additionalProperties": False}
            return {"type": "object", "properties": properties,
                    "required": list(required)}

        target_prop = {"type": "string",
                       "description": ("作业域；此进程固定为 " + self.bind_target
                                      if self.bind_target else
                                      "作业域=消息里的 [ws:xxxxxx] 代码；无标记用 default")}
        return {
            "tools": [
                {"name": "exec",
                 "description": desc,
                 "inputSchema": input_schema({
                     "target": target_prop,
                     "command": {"type": "string", "description": "命令行；符号写在参数位"},
                     "request_sha": {"type": "string",
                                     "description": "调用方指纹（可选，仅进审计）"},
                     "action_id": {"type": "string", "description": "动作编号（可选，仅进审计）"},
                 }, ["target", "command"])},
                {"name": "sanitize",
                 "description": sanitize_desc,
                 "inputSchema": input_schema({
                     "text": {"type": "string", "description": "用户发言原文"},
                     "target": {"type": "string", "description": "作业域（默认 default）"},
                 }, ["text"])},
                {"name": "facts",
                 "description": facts_desc,
                 "inputSchema": input_schema({
                     "target": {"type": "string",
                                "description": "作业域（[ws:] 码；缺省 default）"}})},
                {"name": "kb",
                 "description": kb_desc,
                 "inputSchema": input_schema({
                     "target": {"type": "string",
                                "description": "作业域（[ws:] 码；缺省 default）"},
                     "path": {"type": "string",
                              "description": "白名单内相对路径；空 = 列目录"}})},
            ]
        }

    # ---------- 操作员通道（只绑 127.0.0.1；绝不注册为模型工具） ----------
    def table_rows(self, target):
        rows = [{"symbol": s, "kind": k, "value": v}
                for t, s, k, v in self.table.records(target)]
        for value, symbol in self.table.aliases(target):
            rows.append({"symbol": symbol, "kind": "alias", "value": value})
        return rows

    def console_log(self, action, detail):
        audit_log.append_private_jsonl(
            os.path.join(self.core.runtime_dir, "console_edit.log"),
            {"ts": round(time.time(), 3), "action": action, **detail})


    def handle(self, msg):
        """一条 JSON-RPC 消息 -> 一条回复（或 None，通知无回复）。"""
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            version = params.get("protocolVersion") or "2025-06-18"
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": {"tools": self.tool_spec()["tools"]}}
        if method == "tools/call":
            name = params.get("name", "")
            if name not in ("exec", "sanitize", "facts", "kb"):
                return {"jsonrpc": "2.0", "id": msg_id, "error": {
                    "code": -32602, "message": "unknown tool: " + name}}
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                args = {}
            target, identity_error = self._target_for_call(args)
            if identity_error:
                self._identity_audit(None, args, error=identity_error)
                return {"jsonrpc": "2.0", "id": msg_id, "result": {
                    "content": [{"type": "text", "text": errors.body(identity_error)}],
                    "isError": True}}
            self._sync()
            if name == "sanitize":
                text = args.get("text") or ""
                self._audit_call(target, args)
                masked, facts = _mask_text_shared(self.table, text, target)
                self._persist()
                return {"jsonrpc": "2.0", "id": msg_id, "result": {
                    "content": [{"type": "text", "text": masked}],
                    "isError": False,
                }}
            if name == "facts":
                rows = sorted((s, k) for _t, s, k, _v in self.table.records(target))
                body = ("[facts | target=%s | n=%d]\n" % (target, len(rows)) +
                        "\n".join("%s\t%s" % (s, k) for s, k in rows))
                return {"jsonrpc": "2.0", "id": msg_id, "result": {
                    "content": [{"type": "text", "text": body}],
                    "isError": False,
                }}
            if name == "kb":
                text_out, is_err = self._kb_read(target, str(args.get("path") or ""))
                # E30：mask_text 返回 (text, facts)——不解包会把元组序列化成
                # 数组进审计（历史回归 #7：path 变 ["x", []]）
                masked_path, _facts = rules.mask_text(str(args.get("path") or ""),
                                                      self.table, target)
                self._identity_audit(target, {}, path=masked_path)
                self._persist()   # kb 内容里的真值刚登记成符号：落盘给网关/后续 exec 用
                return {"jsonrpc": "2.0", "id": msg_id, "result": {
                    "content": [{"type": "text", "text": text_out}],
                    "isError": is_err,
                }}
            command = args.get("command") or ""
            self._audit_call(target, args)
            try:
                obs = self.core.run(target, command, timeout=self.exec_timeout)
            except Exception as exc:  # noqa: BLE001 - 兜底：kernel 已保证不抛，这里仍不许带异常文本出域
                text = json.dumps({"error": "kernel_error",
                                   "type": type(exc).__name__[:40]},
                                  ensure_ascii=False)
                return {"jsonrpc": "2.0", "id": msg_id, "result": {
                    "content": [{"type": "text", "text": text}], "isError": True}}
            self._persist()
            is_error = obs.exit < 0
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": obs.render()}],
                "isError": is_error,
            }}
        if method in ("notifications/initialized", "initialized"):
            return None
        if msg_id is None:
            return None  # 其它通知：忽略
        return {"jsonrpc": "2.0", "id": msg_id, "error": {
            "code": -32601, "message": "method not found: " + method}}

    def _audit_call(self, target, args):
        self._identity_audit(target, args)


def start_console(server, port, token=None):
    """操作员 HTTP：看表 / 增删。真相只出现在本机回环，且必须携带随机 token。"""
    import hmac
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    token = token or secrets.token_urlsafe(32)
    token_path = os.path.join(server.runtime, "console_token.json")
    audit_log.write_private_json(token_path, {"token": token})
    print("[console] operator token file: %s" % token_path, file=sys.stderr)

    def reply(handler, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(body)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _host_ok(self):
            host = self.headers.get("Host", "")
            try:
                parsed = urllib.parse.urlsplit("//" + host)
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                return False
            return (parsed.hostname in {"127.0.0.1", "localhost", "::1"}
                    and port == self.server.server_address[1])

        def _authorized(self):
            if not self._host_ok():
                reply(self, 403, {"error": "host_rejected"})
                return False
            supplied = self.headers.get("X-Lesshell-Operator-Token", "")
            if not supplied or not hmac.compare_digest(token, supplied):
                reply(self, 403, {"error": "operator_token_required"})
                return False
            if self.command == "POST":
                content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    reply(self, 415, {"error": "json_required"})
                    return False
                origin = self.headers.get("Origin")
                if origin:
                    try:
                        parsed = urllib.parse.urlsplit(origin)
                        request_host = urllib.parse.urlsplit(
                            "//" + self.headers.get("Host", "")).hostname
                        port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    except ValueError:
                        parsed, port = None, -1
                    if (not parsed or parsed.scheme != "http"
                            or parsed.hostname != request_host
                            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
                            or port != self.server.server_address[1]):
                        reply(self, 403, {"error": "origin_rejected"})
                        return False
            return True

        def do_GET(self):
            if not self._authorized():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/table":
                params = urllib.parse.parse_qs(parsed.query)
                target = params.get("target", ["default"])[0]
                server._sync()
                server.console_log("dump", {"target": target})
                reply(self, 200, {"target": target, "rows": server.table_rows(target)})
                return
            reply(self, 404, {"error": "not found"})

        def do_POST(self):
            if not self._authorized():
                return
            path = urllib.parse.urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            try:
                req = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                reply(self, 400, {"error": "bad json"})
                return
            if path == "/sanitize":
                # 网关的净化主路：与 exec 同进程同表（HTTP 只绑 127.0.0.1，操作员侧）
                target = req.get("target") or "default"
                server._sync()
                masked, facts = _mask_text_shared(server.table, req.get("text") or "", target)
                reply(self, 200, {"masked": masked, "facts": len(facts)})
                return
            if path != "/edit":
                reply(self, 404, {"error": "not found"})
                return
            target = req.get("target") or "default"
            action = req.get("action")
            server._sync()
            if action == "add":
                kind, value = req.get("kind"), req.get("value")
                if not kind or not value:
                    reply(self, 400, {"error": "add 需要 kind 与 value"})
                    return
                symbol = server.table.allocate(target, kind, value)
                server.console_log("add", {"target": target, "kind": kind,
                                            "symbol": symbol,
                                            "value_sha256": hashlib.sha256(
                                                str(value).encode("utf-8", "replace")).hexdigest()[:16]})
            elif action == "delete":
                symbol = req.get("symbol")
                if not symbol or not server.table.remove(target, symbol):
                    reply(self, 400, {"error": "delete 需要存在的 symbol"})
                    return
                server.console_log("delete", {"target": target, "symbol": symbol})
            else:
                reply(self, 400, {"error": "action 必须 add|delete"})
                return
            server._persist()
            reply(self, 200, {"target": target, "rows": server.table_rows(target)})

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.operator_token = token
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--entry", default=None, help="入口目标（真值 IP/主机名，预分配符号）")
    ap.add_argument("--runtime", default=os.environ.get("LESSHELL_RUNTIME", "/tmp/lesshell-mcp"))
    ap.add_argument("--target", default="default", help="入口符号所属作业域")
    ap.add_argument("--profile", choices=("legacy", "read-only"), default="legacy",
                    help="执行策略 Profile；read-only 只允许侦察/查询")
    ap.add_argument("--bind-target", default=None,
                    help="把 MCP 进程绑定到单一 target；模型自报其它 target 时拒绝")
    ap.add_argument("--session-mode", choices=("legacy", "transport"), default="legacy",
                    help="legacy 保留模型自报 target；transport 只信任宿主传输层 session")
    ap.add_argument("--session-id", default=os.environ.get("LESSHELL_SESSION_ID"),
                    help="宿主传输层 session id（默认读 LESSHELL_SESSION_ID）")
    ap.add_argument("--read-root", action="append", default=None,
                    help="read-only Profile 允许读取的根目录，可重复；默认当前目录")
    ap.add_argument("--max-output", type=int, default=kernel.DEFAULT_MAX_OUTPUT,
                    help="单次 exec 的 stdout+stderr 合计字节上限；默认 8MiB")
    ap.add_argument("--exec-timeout", type=float, default=180,
                    help="单次 exec 整条管道总预算秒数；默认 180")
    ap.add_argument("--console-port", type=int, default=0,
                    help="操作员通道端口（0=不开；只绑 127.0.0.1，需 token）")
    ap.add_argument("--console-token", default=os.environ.get("LESSHELL_CONSOLE_TOKEN"),
                    help="操作员通道 token；默认写 runtime/console_token.json")
    opts = ap.parse_args()

    if opts.session_mode == "transport" and not opts.session_id:
        ap.error("--session-mode transport requires --session-id or LESSHELL_SESSION_ID")
    server = Server(opts.entry, opts.runtime, opts.target, profile=opts.profile,
                    bind_target=opts.bind_target, read_roots=opts.read_root,
                    max_output=opts.max_output, exec_timeout=opts.exec_timeout,
                    session_mode=opts.session_mode, transport_session_id=opts.session_id)
    if opts.console_port > 0:
        try:
            start_console(server, opts.console_port, token=opts.console_token)
        except OSError as exc:  # 端口被占（主净化器已开控制台）：不开就是，别死
            print("[console] 端口 %d 不可用：%s" % (opts.console_port, exc), file=sys.stderr)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700,
                                                             "message": "parse error"}}
        else:
            try:
                reply = server.handle(msg)
            except Exception as exc:  # noqa: BLE001
                reply = {"jsonrpc": "2.0", "id": msg.get("id"),
                         "error": {"code": -32603, "message": "internal error",
                                   "data": {"type": type(exc).__name__[:40]}}}
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
