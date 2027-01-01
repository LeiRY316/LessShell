#!/usr/bin/env python3
"""DSH 双路径最小演示：网关开启时过滤，关闭时直连。

    python3 dsh_demo.py            # 先网关过滤，再停网关直连
    python3 dsh_demo.py --mode gateway
    python3 dsh_demo.py --mode direct

密钥只从环境或 ~/.config/m-backend.env 读取，不打印、不落盘。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import sym

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = "glm-5.3-flash"
DIRECT_BASE_URL = "https://opencode.ai/inference/go/openai/v1"
DEFAULT_CANARY = "192.0.2.123"
DEFAULT_ENV_FILE = os.path.join(os.path.expanduser("~"), ".config", "m-backend.env")
VM_DOC = os.path.join(os.path.expanduser("~"), "Documents", "本机信息",
                      "03-SSH-客户端与连接清单.md")
VM_NAME = "ubuntu-practice"
REMOTE_DIR = "/home/demoops/lesshell-calltool-demo"
REMOTE_RUNTIME = "/tmp/lesshell-calltool-runtime"
_ALLOWED_ENV = ("OPENCODE_API_KEY", "OPENCODE_GO_API_KEY", "M_BASE_URL",
                "M_MODEL", "M_SESSION")


class DemoError(RuntimeError):
    pass


def prepare_env(environ=None, env_file=None):
    """合并本机钥匙文件，并让网关与 DSH 直连共用同一把上游钥匙。"""
    env = dict(os.environ if environ is None else environ)
    path = env_file or DEFAULT_ENV_FILE
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if key in _ALLOWED_ENV:
                    env.setdefault(key, value.strip())
    if not env.get("OPENCODE_API_KEY") and env.get("OPENCODE_GO_API_KEY"):
        env["OPENCODE_API_KEY"] = env["OPENCODE_GO_API_KEY"]
    if not env.get("OPENCODE_GO_API_KEY") and env.get("OPENCODE_API_KEY"):
        env["OPENCODE_GO_API_KEY"] = env["OPENCODE_API_KEY"]
    if not env.get("OPENCODE_API_KEY"):
        raise DemoError("缺少 OPENCODE_API_KEY（或 OPENCODE_GO_API_KEY）")
    return env


def load_vm_connection(path=None, name=VM_NAME):
    """从本机信息文档读取 VM 连接；密码只留在内存，不写入仓库或 overlay。"""
    path = path or VM_DOC
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    line = next((ln for ln in lines if name in ln and ":22" in ln), None)
    if line is None:
        raise DemoError("本机信息文档找不到 VM：%s" % name)
    ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+):22", line)
    pw_match = re.search(r"密码\s*`([^`]+)`", line)
    parts = [part.strip() for part in line.split("|")]
    if not ip_match or not pw_match or len(parts) < 5:
        raise DemoError("VM 连接行格式不完整：%s" % name)
    return {"ip": ip_match.group(1), "user": parts[3],
            "password": pw_match.group(1)}


def write_ssh_mcp_wrapper(path, doc_path, conn, remote_dir=REMOTE_DIR,
                          remote_runtime=REMOTE_RUNTIME, name=VM_NAME,
                          entry_ip=None, mcp_args=None, local_repo=None,
                          local_runtime=None):
    """生成不含密码的 SSH 包装器；运行时才从受保护文档读取认证信息。"""
    entry_ip = entry_ip or conn["ip"]
    base_args = ["python3", "mcp_server.py", "--entry", entry_ip,
                 "--runtime", remote_runtime, "--target", "default"]
    base_args.extend(mcp_args or [])
    wrapper = f'''#!/usr/bin/env python3
import os, re, shlex, sys
DOC = {doc_path!r}
NAME = {name!r}
BASE_ARGS = {base_args!r}
LOCAL_REPO = {local_repo!r}
LOCAL_RUNTIME = {local_runtime!r}
text = open(DOC, encoding="utf-8").read()
line = next(x for x in text.splitlines() if NAME in x and ":22" in x)
ip = re.search(r"(\\d+\\.\\d+\\.\\d+\\.\\d+):22", line).group(1)
parts = [part.strip() for part in line.split("|")]
user = parts[3]
pw = re.search(r"密码\\s*`([^`]+)`", line).group(1)
env = dict(os.environ)
env["SSHPASS"] = pw
session_id = os.environ.get("LESSHELL_SESSION_ID")
extra = []
if session_id:
    extra = ["--session-mode", "transport", "--session-id", session_id]
    if LOCAL_RUNTIME:
        if not LOCAL_REPO:
            raise SystemExit("local repo required for session binding")
        sys.path.insert(0, os.path.join(LOCAL_REPO, "demo"))
        from sessions import target_for_dsh_session
        target = target_for_dsh_session(LOCAL_RUNTIME, session_id)
        if not target:
            raise SystemExit("session unresolved")
        extra += ["--bind-target", target]
remote_args = BASE_ARGS + extra
remote = "cd %s && %s" % (shlex.quote({remote_dir!r}), shlex.join(remote_args))
os.execvpe("sshpass", ["sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=accept-new", user + "@" + ip, remote], env)
'''
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(wrapper)
    os.chmod(path, 0o700)


def redact_secrets(text, env):
    out = str(text)
    for key in ("OPENCODE_API_KEY", "OPENCODE_GO_API_KEY"):
        value = env.get(key)
        if value:
            out = out.replace(value, "<redacted>")
    return out


def render_overlay(base_url, mcp_wrapper=None):
    """生成 headless DSH overlay；可选注册 VM 上的 MCP 工具口。"""
    text = f"""- id: llm-pi-ai
  name: '@deepseek-ai/dsh-llm-pi-ai'
  config:
    providers:
      opencode-go:
        apiKeyEnv: OPENCODE_GO_API_KEY
        baseURL: {base_url}
- id: agent-default-model
  name: '@deepseek-ai/dsh-agent-default-model'
  config:
    provider: opencode-go
    model: {MODEL}
"""
    if mcp_wrapper:
        text += f"""- insert:
    - id: mcp-lesshell
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: lesshell
        transport: stdio
        command: {sys.executable}
        args:
          - {mcp_wrapper}
        toolCallTimeoutMs: 200000
"""
    return text


def audit_is_filtered(text, canary):
    """审计必须同时满足：canary 消失，且出网体出现有效符号。"""
    for line in str(text).splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        body = rec.get("outgoing_body")
        if isinstance(body, str) and canary not in body and re.search(sym.SYMBOL_RE, body):
            return True
    return False


def run_dsh(task, base_url, env, timeout, mcp_wrapper=None, json_events=False):
    dsh = shutil.which("dsh")
    if not dsh:
        raise DemoError("找不到 dsh 命令")
    with tempfile.TemporaryDirectory(prefix="lesshell-dsh-overlay-") as td:
        overlay = os.path.join(td, "overlay.yml")
        with open(overlay, "w", encoding="utf-8") as fh:
            fh.write(render_overlay(base_url, mcp_wrapper))
        argv = [dsh, "--profile", "headless", "--patch", overlay]
        if json_events:
            argv.append("--json")
        argv.append(task)
        proc = subprocess.run(
            argv, capture_output=True, text=True, env=env, timeout=timeout)
    if proc.returncode != 0:
        detail = redact_secrets((proc.stderr or proc.stdout)[-2000:], env)
        raise DemoError("DSH 退出码 %d：%s" % (proc.returncode, detail))
    return proc.stdout.strip()


def parse_calltool_events(text, truth):
    """从 DSH --json 事件中提取真实 MCP 调用、结果与最终回答。"""
    call_id = None
    result = None
    final = ""
    for line in str(text).splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "tool_call" and event.get("tool") == "mcp__lesshell__exec":
            call_id = event.get("callId")
        elif event.get("type") == "tool_result" and event.get("callId") == call_id:
            if event.get("status") == "completed":
                result = str(event.get("result") or "")
        elif event.get("type") == "final":
            final = str(event.get("text") or "")
    if not call_id or result is None:
        raise DemoError("DSH 没有完成 mcp__lesshell__exec 工具调用")
    if truth in result:
        raise DemoError("MCP 观测泄漏了 VM 真值")
    match = re.search(sym.SYMBOL_RE, result)
    if not match:
        raise DemoError("MCP 观测中未出现符号")
    if match.group(0) not in final:
        raise DemoError("最终回答未复用工具结果中的符号")
    return match.group(0), final


def port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def wait_url(url, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise DemoError("等待网关就绪超时：%s" % url)


def start_gateway(runtime, port, ui_port, env):
    log_path = os.path.join(runtime, "gateway.log")
    log = open(log_path, "a", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "cli.py"), "gateway",
         "--runtime", runtime, "--port", str(port), "--ui-port", str(ui_port),
         "--m-offline"],
        cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT,
        start_new_session=True)
    log.close()
    try:
        wait_url("http://127.0.0.1:%d/" % ui_port)
    except Exception:  # noqa: BLE001 - 演示脚本清理兜底：启动失败也要停掉网关
        stop_gateway(proc)
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            tail = fh.read()[-2000:]
        raise DemoError("网关启动失败：%s" % redact_secrets(tail, env))
    return proc


def stop_gateway(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait(timeout=5)
    except OSError:
        proc.terminate()


def gateway_demo(port, ui_port, canary, env, timeout):
    if port_open(port) or port_open(ui_port):
        raise DemoError("端口 %d/%d 已被占用，不能证明网关由本演示控制" % (port, ui_port))
    with tempfile.TemporaryDirectory(prefix="lesshell-dsh-gateway-") as runtime:
        proc = start_gateway(runtime, port, ui_port, env)
        try:
            task = "只输出 %s，不要解释，不要加标点。" % canary
            answer = run_dsh(task, "http://127.0.0.1:%d/v1" % port, env, timeout)
            audit_path = os.path.join(runtime, "gateway_live_audit.jsonl")
            with open(audit_path, encoding="utf-8") as fh:
                audit = fh.read()
            if not audit_is_filtered(audit, canary):
                raise DemoError("网关审计未证明过滤：canary 仍在出网体或未出现符号")
            if canary in answer:
                raise DemoError("DSH 回答仍包含真值：%s" % answer)
            print("[PASS] gateway  %s -> %s" % (canary, answer))
        finally:
            stop_gateway(proc)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and (port_open(port) or port_open(ui_port)):
            time.sleep(0.1)
        if port_open(port) or port_open(ui_port):
            raise DemoError("网关停止后端口仍开放，不能继续做直连判据")


def direct_demo(port, ui_port, canary, env, timeout):
    if port_open(port) or port_open(ui_port):
        raise DemoError("网关端口仍开放，拒绝把经网关请求冒充直连")
    task = "只输出 %s，不要解释，不要加标点。" % canary
    answer = run_dsh(task, DIRECT_BASE_URL, env, timeout)
    if canary not in answer:
        raise DemoError("直连回答未包含测试真值：%s" % answer)
    print("[PASS] direct   %s -> %s" % (canary, answer))


def calltool_demo(port, ui_port, env, timeout):
    if port_open(port) or port_open(ui_port):
        raise DemoError("端口 %d/%d 已被占用，不能证明网关由本演示控制" % (port, ui_port))
    conn = load_vm_connection()
    with tempfile.TemporaryDirectory(prefix="lesshell-dsh-calltool-") as runtime:
        wrapper = os.path.join(runtime, "ssh_mcp.py")
        write_ssh_mcp_wrapper(wrapper, VM_DOC, conn)
        proc = start_gateway(runtime, port, ui_port, env)
        try:
            task = ("请调用 mcp__lesshell__exec，target=default，command=ip -o addr show，"
                    "并把返回的第一行非 lo 观测原样抄回。")
            events = run_dsh(task, "http://127.0.0.1:%d/v1" % port, env, timeout,
                             mcp_wrapper=wrapper, json_events=True)
            symbol, final = parse_calltool_events(events, conn["ip"])
            print("[PASS] calltool mcp__lesshell__exec -> %s（VM 真值未出域）" % symbol)
        finally:
            stop_gateway(proc)


def main(argv=None):
    ap = argparse.ArgumentParser(description="DSH 网关开关最小演示（glm-5.3-flash）")
    ap.add_argument("--mode", choices=("both", "gateway", "direct", "calltool", "all"),
                    default="both")
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--ui-port", type=int, default=8800)
    ap.add_argument("--canary", default=DEFAULT_CANARY)
    ap.add_argument("--timeout", type=int, default=180)
    opts = ap.parse_args(argv)
    try:
        env = prepare_env()
        if opts.mode in ("both", "gateway"):
            gateway_demo(opts.port, opts.ui_port, opts.canary, env, opts.timeout)
        if opts.mode in ("both", "direct"):
            direct_demo(opts.port, opts.ui_port, opts.canary, env, opts.timeout)
        if opts.mode in ("calltool", "all"):
            calltool_demo(opts.port, opts.ui_port, env, opts.timeout)
    except (DemoError, subprocess.TimeoutExpired) as exc:
        print("[FAIL] %s" % redact_secrets(exc, locals().get("env", {})), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
