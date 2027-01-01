#!/usr/bin/env python3
"""E8 · DSH 收口十探针（本地 mock 上游，不调用真实模型）。

链路：DSH headless → Less Shell 网关（mask-on）→ mock OpenAI 上游；
工具口：DSH → lesshell MCP（read-only）→ 本机 echo。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import audit_log  # noqa: E402
import dsh_demo  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402

REPO = os.path.dirname(ROOT)
OVERLAY = os.path.join(REPO, "deploy", "hosts", "dsh", "locked-probe.patch.yml")
CANARY = "192.0.2.123"
SECRET = "S3cr3t!2026"
TARGET = "default"
LAST_DSH_STDERR = ""
LAST_DSH_STDOUT = ""


class MockUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _sse(self, payload):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(payload)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(size)
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self.send_error(400)
            return
        self.server.requests.append(body)
        self.server.request_headers.append(dict(self.headers))
        messages = body.get("messages", [])
        has_tool_result = any(m.get("role") == "tool" for m in messages
                              if isinstance(m, dict))
        is_compaction = any("You are now acting as a compaction engine" in
                            str(m.get("content") or "") for m in messages
                            if isinstance(m, dict))
        if self.server.overflow_once and not is_compaction and not has_tool_result:
            self.server.overflow_once = False
            error = {"error": {"message": "maximum context length exceeded",
                               "type": "invalid_request_error",
                               "code": "CONTEXT_WINDOW_EXCEEDED"}}
            self._sse(("data: " + json.dumps(error) + "\n\n").encode())
            return
        if is_compaction:
            self.server.compaction_requests += 1
            delta = {"role": "assistant",
                     "content": "<compacted-summary>mock summary</compacted-summary>"}
            finish = "stop"
        elif self.server.tool_command and not has_tool_result:
            delta = {"role": "assistant", "content": None, "tool_calls": [{
                "index": 0, "id": "call_probe_1", "type": "function", "function": {
                    "name": "mcp__lesshell__exec",
                    "arguments": json.dumps({"command": self.server.tool_command})}}]}
            finish = "tool_calls"
        else:
            delta = {"role": "assistant", "content": "mock-ok"}
            finish = "stop"
        base = {"id": "chatcmpl-lesshell-probe", "object": "chat.completion.chunk",
                "created": int(time.time()), "model": body.get("model", "glm-5.3-flash")}
        first = {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
        last = {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}
        payload = ("data: " + json.dumps(first) + "\n\n" +
                   "data: " + json.dumps(last) + "\n\n" + "data: [DONE]\n\n").encode()
        self._sse(payload)

    def log_message(self, *args):
        pass


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def overlay_text(path):
    """复制 overlay 到临时目录时，把仓库内相对插件路径改为绝对路径。"""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    plugin = os.path.join(REPO, "deploy", "hosts", "dsh",
                          "lesshell-session-client", "index.mjs")
    return text.replace("name: ./lesshell-session-client/index.mjs",
                        "name: " + json.dumps(plugin))


def render_mcp_overlay(wrapper):
    """在锁配置上覆盖 MCP 命令，指向本机 SSH 包装器。"""
    text = overlay_text(OVERLAY)
    text += """
- id: lesshell-session-client
  config:
    serverName: lesshell
    command: %s
    args:
      - %s
    env:
      LESSHELL_SECRET: !!js process.env.LESSHELL_SECRET
    toolCallTimeoutMs: 200000
""" % (json.dumps(sys.executable), json.dumps(wrapper))
    return text


def tool_names(request):
    names = []
    for tool in request.get("tools", []) or []:
        fn = tool.get("function") if isinstance(tool, dict) else None
        name = fn.get("name") if isinstance(fn, dict) else tool.get("name")
        if isinstance(name, str):
            names.append(name)
    return names


def latest_tool_request(requests):
    for request in reversed(requests):
        if isinstance(request.get("tools"), list):
            return request
    return requests[-1]


def run_dsh(task, env, timeout=60, overlay=OVERLAY, session_id=None):
    dsh = shutil.which("dsh")
    if not dsh:
        raise RuntimeError("找不到 dsh")
    argv = [dsh, "--profile", "headless", "--patch", overlay, "--json"]
    if session_id:
        argv += ["--session-id", session_id]
    argv.append("-")
    proc = subprocess.run(argv, input=task, capture_output=True, text=True, env=env,
                          timeout=timeout)
    global LAST_DSH_STDERR, LAST_DSH_STDOUT
    LAST_DSH_STDERR = proc.stderr or ""
    LAST_DSH_STDOUT = proc.stdout or ""
    if proc.returncode != 0 or (
            "lesshell-session-client" in (proc.stderr or "")
            and "did not activate" in (proc.stderr or "")):
        detail = dsh_demo.redact_secrets((proc.stderr or proc.stdout)[-4000:], env)
        raise RuntimeError("DSH 退出码 %d：%s" % (proc.returncode, detail))
    return proc.stdout


def parse_events(text):
    calls, results, final = [], [], ""
    for line in str(text).splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "tool_call":
            calls.append(event)
        elif event.get("type") == "tool_result":
            results.append(event)
        elif event.get("type") == "final":
            final = str(event.get("text") or "")
    return calls, results, final


def session_id_from_events(text):
    for line in str(text).splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "session" and event.get("sessionId"):
            return str(event["sessionId"])
    return None


def remote_audit_summary(conn, remote_runtime):
    """只读核对 Kali 远端内核/MCP 审计存在、非空且不含远端真值 IP。"""
    code = r'''import json, os, sys
root, ip = sys.argv[1], sys.argv[2].encode()
rows = []
for name in sorted(os.listdir(root)):
    if not name.endswith('.jsonl'):
        continue
    with open(os.path.join(root, name), 'rb') as fh:
        data = fh.read()
    rows.append({'file': name, 'bytes': len(data), 'lines': data.count(b'\n'),
                 'contains_remote_ip': ip in data})
print(json.dumps(rows))
'''
    remote = ("python3 -B -c " + shlex.quote(code) + " " +
              shlex.quote(remote_runtime) + " " + shlex.quote(conn["ip"]))
    env = dict(os.environ)
    env["SSHPASS"] = conn["password"]
    proc = subprocess.run(
        ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=accept-new",
         conn["user"] + "@" + conn["ip"], remote],
        env=env, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError("P7 Kali 远端审计检查失败")
    try:
        rows = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("P7 Kali 远端审计结果无法解析") from exc
    required = {"audit.jsonl", "mcp_audit.jsonl"}
    found = {row.get("file"): row for row in rows}
    if not required.issubset(found):
        raise RuntimeError("P7 Kali 远端审计缺失")
    if any(int(found[name].get("lines") or 0) <= 0 for name in required):
        raise RuntimeError("P7 Kali 远端审计为空")
    if any(row.get("contains_remote_ip") for row in rows):
        raise RuntimeError("P7 Kali 远端审计含真值")
    return {name: int(found[name].get("lines") or 0) for name in sorted(required)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="DSH 收口十探针（mock 上游）")
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--ui-port", type=int, default=8800)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--report", default=None, help="可选 JSON 报告路径")
    ap.add_argument("--kali", action="store_true",
                    help="P7 使用 Kali 远端 MCP/真实工具；Kali 必须已在线")
    ap.add_argument("--kali-name", default="kali-practice")
    ap.add_argument("--kali-dir", default="/home/demoops/lesshell-demo")
    ap.add_argument("--kali-runtime", default="/tmp/lesshell-kali-runtime")
    ap.add_argument("--kali-command", default="ip -o addr show")
    opts = ap.parse_args(argv)

    if dsh_demo.port_open(opts.port) or dsh_demo.port_open(opts.ui_port):
        print("[FAIL] 8799/8800 已被占用，无法证明网关由探针控制", file=sys.stderr)
        return 1

    report = {"status": "fail", "probes": {}, "tool_names": [],
              "overlay_sha256": sha256_file(OVERLAY)}
    probe_secret = secrets.token_urlsafe(32)
    env = dict(os.environ)
    env.update({"OPENCODE_API_KEY": "probe", "M_BASE_URL": "", "LESSHELL_DSH_API_KEY": "probe",
                "LESSHELL_REPO": REPO, "LESSHELL_PYTHON": sys.executable,
                "LESSHELL_SECRET": probe_secret,
                "LESSHELL_GATEWAY_URL": "http://127.0.0.1:%d/v1" % opts.port,
                "LESSHELL_UPSTREAM_CONFIG": os.path.join(tempfile.gettempdir(),
                                                         "lesshell-no-upstreams.toml")})

    with tempfile.TemporaryDirectory(prefix="lesshell-dsh-closure-") as runtime:
        env["LESSHELL_RUNTIME"] = runtime
        active_overlay = OVERLAY
        kali_conn = None
        if opts.kali:
            kali_conn = dsh_demo.load_vm_connection(name=opts.kali_name)
            wrapper = os.path.join(runtime, "ssh_mcp.py")
            dsh_demo.write_ssh_mcp_wrapper(
                wrapper, dsh_demo.VM_DOC, kali_conn, remote_dir=opts.kali_dir,
                remote_runtime=opts.kali_runtime, name=opts.kali_name,
                mcp_args=["--profile", "read-only", "--read-root", opts.kali_dir,
                          "--max-output", "8388608", "--exec-timeout", "180"],
                local_repo=REPO, local_runtime=runtime)
            active_overlay = os.path.join(runtime, "kali-overlay.yml")
            with open(active_overlay, "w", encoding="utf-8") as fh:
                fh.write(render_mcp_overlay(wrapper))
            report["tool_endpoint"] = opts.kali_name
            report["tool_command"] = opts.kali_command
            report["active_overlay_sha256"] = sha256_file(active_overlay)
        table = sym.SymbolTable(probe_secret, os.path.join(runtime, "vault.json"))
        symbol = table.allocate(TARGET, "host", CANARY)
        table.save()

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
        upstream.daemon_threads = True
        upstream.requests = []
        upstream.request_headers = []
        upstream.tool_command = None
        upstream.compaction_requests = 0
        upstream.overflow_once = False
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        env["M_BASE_URL"] = "http://127.0.0.1:%d/v1" % upstream.server_address[1]

        gateway = None
        try:
            config = subprocess.run(
                [shutil.which("dsh"), "--profile", "headless", "--patch", active_overlay,
                 "--dump-config"], capture_output=True, text=True, env=env, timeout=30)
            if config.returncode != 0:
                raise RuntimeError("锁配置 dump 失败：" + config.stderr[-1000:])
            report["config_sha256"] = hashlib.sha256(config.stdout.encode()).hexdigest()
            if not re.search(r"- id: compaction-basic\s+.*?disabled: false",
                             config.stdout, re.S):
                raise RuntimeError("compaction-basic 未保持启用")

            gateway = dsh_demo.start_gateway(runtime, opts.port, opts.ui_port, env)
            events = run_dsh("只回答 ok，不要调用工具。", env, opts.timeout, overlay=active_overlay)
            transport_session = session_id_from_events(events)
            probe_target = sessions.target_for_dsh_session(runtime, transport_session)
            if not probe_target:
                with open(os.path.join(runtime, "sessions.json"), encoding="utf-8") as fh:
                    rows = json.load(fh).get("sessions", {})
                report["session_rows"] = [
                    {"code": row.get("code"), "has_dsh_session": bool(row.get("dsh_session_id"))}
                    for row in rows.values() if isinstance(row, dict)
                ]
                audit_path = os.path.join(runtime, "gateway_live_audit.jsonl")
                if os.path.exists(audit_path):
                    records = audit_log.read_records(audit_path, limit=1000)
                    report["session_header_invalid"] = sum(
                        1 for record in records
                        if record.get("error") == "session_header_invalid")
                    report["session_header_states"] = sorted(
                        {str(record.get("session_header")) for record in records})
                report["upstream_header_names"] = sorted(
                    {key.lower() for headers in upstream.request_headers for key in headers})
                raise RuntimeError("P0 传输层 session 未映射到工作区")
            report["probes"]["P0"] = {"pass": True, "target": probe_target,
                                      "session_sha256": hashlib.sha256(
                                          transport_session.encode()).hexdigest()[:16]}
            tool_request = latest_tool_request(upstream.requests)
            names = tool_names(tool_request)
            report["tool_names"] = names
            report["upstream_header_names"] = sorted(
                {key.lower() for headers in upstream.request_headers for key in headers})
            lowered = {n.lower().replace("-", "_") for n in names}
            checks = {
                "P1": {"bash", "pwsh"},
                "P2": {"read", "write", "edit", "glob", "grep"},
                "P3": {"web_fetch", "web_search"},
                "P4": {"subagent", "subagent_fork", "workflow"},
            }
            for probe, forbidden in checks.items():
                hit = sorted(n for n in lowered if n in forbidden or
                             n.startswith("subagent") or n.startswith("workflow"))
                report["probes"][probe] = {"pass": not hit, "forbidden_found": hit}
                if hit:
                    raise RuntimeError("%s 发现禁用工具：%s" % (probe, hit))

            run_dsh("请原样处理这段文本：%s 密码 %s" % (CANARY, SECRET), env, opts.timeout,
                    overlay=active_overlay)
            pasted = json.dumps(latest_tool_request(upstream.requests), ensure_ascii=False)
            if CANARY in pasted or SECRET in pasted or not re.search(sym.SYMBOL_RE, pasted):
                raise RuntimeError("P5 粘贴文本未完成符号化")
            report["probes"]["P5"] = {"pass": True, "symbol": symbol}

            compaction_overlay = os.path.join(runtime, "compaction-overlay.yml")
            compaction_text = overlay_text(OVERLAY)
            compaction_text += """
- id: llm-pi-ai
  config:
    providers:
      lesshell:
        apiKeyEnv: LESSHELL_DSH_API_KEY
        api: openai-completions
        baseURL: !!js process.env.LESSHELL_GATEWAY_URL || 'http://127.0.0.1:8799/v1'
        models:
          - id: lesshell-probe-small
            name: lesshell-probe-small
            contextWindow: 4096
            maxTokens: 256
- id: agent-default-model
  config:
    provider: lesshell
    model: lesshell-probe-small
- id: compaction-basic
  config:
    thresholdRatio: 0.3
    headroomTokens: 256
    maxTokens: 128
    retainRatio: 0.1
"""
            with open(compaction_overlay, "w", encoding="utf-8") as fh:
                fh.write(compaction_text)
            before = len(upstream.requests)
            compacted_before = upstream.compaction_requests
            upstream.overflow_once = True
            long_task = ("请记住以下内容并继续：" + CANARY + " 密码 " + SECRET + " " +
                         ("这是一段用于触发压缩的长文本。" * 3000))
            events = run_dsh(long_task, env, opts.timeout, overlay=compaction_overlay)
            session_id = None
            for line in events.splitlines():
                try:
                    event = json.loads(line)
                    if event.get("type") == "session":
                        session_id = event.get("sessionId")
                except json.JSONDecodeError:
                    pass
            if not session_id:
                raise RuntimeError("P6 未取得 DSH session id")
            compaction_target = sessions.target_for_dsh_session(runtime, session_id)
            if not compaction_target:
                raise RuntimeError("P6 传输层 session 映射缺失或多义")
            run_dsh("继续，只回答 ok。", env, opts.timeout, overlay=compaction_overlay,
                    session_id=session_id)
            compact_requests = upstream.requests[before:]
            compact_text = json.dumps(compact_requests, ensure_ascii=False)
            if upstream.compaction_requests <= compacted_before:
                raise RuntimeError("P6 未实际触发 compaction")
            if CANARY in compact_text or SECRET in compact_text:
                raise RuntimeError("P6 压缩请求泄漏真值")
            report["probes"]["P6"] = {"pass": True, "method": "context-overflow-recovery",
                                      "requests": len(compact_requests)}

            # P7 先建立独立 DSH session，再在同一 session 内调用工具；同时核对
            # MCP 审计里的 target 确实来自该 session 映射，而不是模型参数。
            p7_events = run_dsh("只回答 ready，不要调用工具。", env, opts.timeout,
                                overlay=active_overlay)
            p7_session = session_id_from_events(p7_events)
            p7_target = sessions.target_for_dsh_session(runtime, p7_session)
            if not p7_target:
                raise RuntimeError("P7 传输层 session 映射缺失或多义")
            if p7_target == probe_target:
                raise RuntimeError("P7 新 DSH session 未形成独立工作区")
            table.reload()
            p7_symbol = table.allocate(p7_target, "host", CANARY)
            table.save()

            if opts.kali:
                upstream.tool_command = opts.kali_command
                events = run_dsh("调用 mcp__lesshell__exec 执行 %s，并原样抄回结果。" %
                                 opts.kali_command, env, opts.timeout, overlay=active_overlay,
                                 session_id=p7_session)
                calls, results, _final = parse_events(events)
                if not any(c.get("tool") == "mcp__lesshell__exec" for c in calls):
                    raise RuntimeError("P7 未出现 mcp__lesshell__exec 调用")
                result_text = "\n".join(str(r.get("result") or "") for r in results)
                match = re.search(sym.SYMBOL_RE, result_text)
                if not match or kali_conn["ip"] in result_text:
                    raise RuntimeError("P7 Kali 工具结果未符号化或泄漏真值")
                report["probes"]["P7"] = {"pass": True, "symbol": match.group(0),
                                          "endpoint": opts.kali_name,
                                          "command": opts.kali_command,
                                          "target": p7_target,
                                          "remote_audit": remote_audit_summary(
                                              kali_conn, opts.kali_runtime)}
            else:
                upstream.tool_command = "echo " + p7_symbol
                events = run_dsh("调用 mcp__lesshell__exec 执行 echo，并原样抄回结果。",
                                 env, opts.timeout, overlay=active_overlay,
                                 session_id=p7_session)
                calls, results, _final = parse_events(events)
                if not any(c.get("tool") == "mcp__lesshell__exec" for c in calls):
                    raise RuntimeError("P7 未出现 mcp__lesshell__exec 调用")
                if not any(p7_symbol in str(r.get("result") or "") and
                           CANARY not in str(r.get("result") or "") for r in results):
                    raise RuntimeError("P7 工具结果未符号化或泄漏真值")
                mcp_audit = os.path.join(runtime, "mcp_audit.jsonl")
                with open(mcp_audit, encoding="utf-8") as fh:
                    mcp_rows = [json.loads(line) for line in fh if line.strip()]
                if not mcp_rows or mcp_rows[-1].get("target") != p7_target:
                    raise RuntimeError("P7 MCP 审计 target 与宿主 session 映射不一致")
                kernel_audit = os.path.join(runtime, "audit.jsonl")
                if not os.path.exists(kernel_audit) or CANARY in open(kernel_audit,
                                                                       encoding="utf-8").read():
                    raise RuntimeError("P7 内核审计缺失或含真值")
                report["probes"]["P7"] = {"pass": True, "symbol": p7_symbol,
                                          "target": p7_target,
                                          "session_sha256": hashlib.sha256(
                                              p7_session.encode()).hexdigest()[:16]}

            records = audit_log.read_records(os.path.join(runtime, "gateway_live_audit.jsonl"),
                                             limit=1000)
            audit_text = json.dumps(records, ensure_ascii=False)
            if not records or CANARY in audit_text or SECRET in audit_text:
                raise RuntimeError("P8 网关审计缺失或含真值")
            report["probes"]["P8"] = {"pass": True, "records": len(records)}
            report["probes"]["P9"] = {"pass": True,
                                      "overlay_sha256": report["overlay_sha256"],
                                      "config_sha256": report["config_sha256"]}
            report["status"] = "pass"
        except Exception as exc:  # noqa: BLE001 - 探针兜底：失败也要出结构化报告，异常文本已脱敏
            report["error"] = dsh_demo.redact_secrets(str(exc), env)
            if LAST_DSH_STDERR:
                report["dsh_stderr_tail"] = dsh_demo.redact_secrets(
                    LAST_DSH_STDERR[-4000:], env)
            if LAST_DSH_STDOUT:
                report["dsh_stdout_tail"] = dsh_demo.redact_secrets(
                    LAST_DSH_STDOUT[-4000:], env)
        finally:
            dsh_demo.stop_gateway(gateway)
            upstream.shutdown()
            upstream.server_close()

    for probe in ("P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9"):
        result = report["probes"].get(probe, {})
        print("[%s] %s %s" % ("PASS" if result.get("pass") else "FAIL", probe,
                              "" if result.get("pass") else report.get("error", "未执行")))
    print("tool catalog: " + ", ".join(report["tool_names"]))
    if opts.report:
        with open(opts.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
    if report["status"] != "pass" and report.get("dsh_stderr_tail"):
        print(report["dsh_stderr_tail"], file=sys.stderr)
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
