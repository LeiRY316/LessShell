"""E39 Anthropic Messages 协议透传判据锁。

同一 StepFun base_url 同时提供 Responses 与 Messages，但协议头/鉴权不同：
- /v1/messages 只发给 protocol=anthropic 的上游；
- system / content[] / tool_use / tool_result / thinking.signature 原形保留；
- 自由文本仍过完整脱敏管线，协议关联位不被真值回扫改写；
- SSE 字节级透传，Claude Code 的 anthropic-version / anthropic-beta 不丢。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import pipeline  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402
import upstreams  # noqa: E402
from tests.test_gateway_ui import post_json  # noqa: E402
from tests.test_upstreams import write_toml  # noqa: E402

IP = "10.30.0.99"
PASS = "P@ss5shape!"
SIGNATURE = "sig-keep-unchanged"
SSE = (b"event: message_start\n"
       b"data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_test\",\"type\":\"message\"}}\n\n"
       b"event: message_stop\n"
       b"data: {\"type\":\"message_stop\"}\n\n")


class AnthropicMockUp(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        payload = json.loads(raw or b"{}")
        self.server.received.append({
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": raw,
            "payload": payload,
        })
        if payload.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(SSE)
            self.close_connection = True
            return
        data = json.dumps({
            "id": "msg_test", "type": "message", "role": "assistant",
            "model": "step-5", "stop_reason": "end_turn",
            "content": [{"type": "text", "text": "OK"}],
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class TestAnthropicConfig(unittest.TestCase):
    def test_repo_config_declares_stepfun_anthropic(self):
        cfg = upstreams.load(os.path.join(ROOT, "upstreams.toml"))
        name, up = upstreams.resolve(cfg, "step-5", active="stepfun-anthropic")
        self.assertEqual(name, "stepfun-anthropic")
        self.assertEqual(up["protocol"], "anthropic")
        self.assertEqual(up["base_url"], "https://api.stepfun.com/step_plan/v1")
        self.assertTrue(up["auth_passthrough"])

    def test_protocol_default_and_validation(self):
        cfg = upstreams.load(write_toml(
            '[upstreams.a]\nbase_url = "https://a.test/v1"\n'))
        self.assertEqual(cfg["upstreams"]["a"]["protocol"], "openai")
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test/v1"\n'
                'protocol = "grpc"\n'))

    def test_anthropic_tool_block_classification(self):
        payload = {"messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "exec",
             "input": {"command": "nmap 10.30.0.99", "name": "user-data"}},
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"},
        ]}]}
        groups = pipeline.collect_leaf_groups(payload)
        enum = [raw for raw, _ in groups["enum"]]
        free = [raw for raw, _ in groups["free"]]
        self.assertIn("toolu_1", enum)
        self.assertIn("exec", enum)
        self.assertIn("nmap 10.30.0.99", free)
        self.assertIn("user-data", free)
        self.assertIn("ok", free)


class TestAnthropicPassthrough(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-anthropic-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), AnthropicMockUp)
        self.up.daemon_threads = True
        self.up.received = []
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.addCleanup(self.up.shutdown)
        self.addCleanup(self.up.server_close)

        up_url = "http://127.0.0.1:%d" % self.up.server_address[1]
        self.cfg_path = write_toml(
            '[upstreams.stepfun-anthropic]\n'
            'base_url = "%s"\n'
            'api_key_env = "STEP_API_KEY"\n'
            'auth_passthrough = true\n'
            'protocol = "anthropic"\n'
            '[upstreams.openai]\n'
            'base_url = "%s"\n'
            'api_key_env = "STEP_API_KEY"\n'
            'protocol = "openai"\n'
            '[route]\n'
            'default = "stepfun-anthropic"\n' % (up_url, up_url))
        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH", self.cfg_path),
                mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", "stepfun-anthropic"),
                mock.patch.dict(os.environ, {"STEP_API_KEY": "sk-step-test"})):
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"

        self.table = sym.SymbolTable("anthropic-secret")
        self.store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        self.gw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.gw.daemon_threads = True
        self.gw.table = self.table
        self.gw.m_backend = None
        self.gw.sessions = self.store
        threading.Thread(target=self.gw.serve_forever, daemon=True).start()
        self.addCleanup(self.gw.shutdown)
        self.addCleanup(self.gw.server_close)
        self.url = "http://127.0.0.1:%d/v1/messages" % self.gw.server_address[1]

    def payload(self):
        return {
            "model": "step-5",
            "max_tokens": 256,
            "system": [{"type": "text", "text": "系统入口 " + IP}],
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "任务：连接 " + IP + "，密码 " + PASS}]},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "检查目标", "signature": SIGNATURE},
                    {"type": "tool_use", "id": "toolu_1", "name": "exec",
                     "input": {"command": "nmap " + IP}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1",
                     "content": "结果 " + IP},
                ]},
            ],
            "tools": [{
                "name": "exec",
                "description": "在 " + IP + " 上执行命令",
                "input_schema": {"type": "object", "properties": {
                    "command": {"type": "string"}}},
            }],
        }

    def last_audit(self):
        with open(self.audit, encoding="utf-8") as fh:
            return json.loads(fh.readlines()[-1])

    def test_messages_masked_and_protocol_shapes_preserved(self):
        code, out = post_json(self.url, self.payload())
        self.assertEqual(code, 200)
        self.assertEqual(out["content"][0]["text"], "OK")
        sent = self.up.received[-1]
        self.assertEqual(sent["path"], "/messages")
        self.assertEqual(sent["headers"].get("anthropic-version"), "2023-06-01")
        self.assertEqual(sent["headers"].get("x-api-key"), "sk-step-test")
        blob = sent["body"].decode("utf-8")
        self.assertNotIn(IP, blob)
        self.assertNotIn(PASS, blob)

        body = sent["payload"]
        assistant = body["messages"][1]["content"]
        self.assertEqual(assistant[0]["signature"], SIGNATURE)
        self.assertEqual(assistant[1]["id"], "toolu_1")
        self.assertEqual(assistant[1]["name"], "exec")
        self.assertNotIn(IP, assistant[1]["input"]["command"])
        tool_result = body["messages"][2]["content"]
        self.assertEqual(tool_result[0]["tool_use_id"], "toolu_1")
        self.assertNotIn(IP, tool_result[0]["content"])
        self.assertEqual(tool_result[-1]["type"], "text")
        self.assertIn("[ws:", tool_result[-1]["text"])

        line = self.last_audit()
        self.assertEqual(line["protocol"], "anthropic_messages")
        self.assertEqual(line["upstream"], "stepfun-anthropic")
        self.assertEqual(len(line["session"]), 6)
        self.assertIsNotNone(self.store.by_code(line["session"]))

    def test_inbound_auth_and_anthropic_headers_passthrough(self):
        payload = self.payload()
        req = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(),
            headers={"content-type": "application/json",
                     "authorization": "Bearer inbound-step-token",
                     "anthropic-version": "2025-01-01",
                     "anthropic-beta": "test-beta"})
        with mock.patch.dict(os.environ, {"STEP_API_KEY": ""}):
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                resp.read()
        headers = self.up.received[-1]["headers"]
        self.assertEqual(headers.get("authorization"), "Bearer inbound-step-token")
        self.assertEqual(headers.get("anthropic-version"), "2025-01-01")
        self.assertEqual(headers.get("anthropic-beta"), "test-beta")

    def test_protocol_mismatch_rejected_before_upstream(self):
        payload = self.payload()
        with mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", "openai"):
            code, out = post_json(self.url, payload)
        self.assertEqual(code, 422)
        self.assertEqual(out.get("error"), "protocol_mismatch")
        self.assertEqual(len(self.up.received), 0)
        self.assertEqual(self.last_audit()["error"], "protocol_mismatch")

    def test_streaming_sse_bytes_passthrough(self):
        payload = {"model": "step-5", "max_tokens": 32, "stream": True,
                   "messages": [{"role": "user", "content": "hi"}]}
        req = urllib.request.Request(
            self.url, data=json.dumps(payload).encode(),
            headers={"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Content-Type"), "text/event-stream")
            self.assertEqual(resp.read(), SSE)


class TestAnthropicSessions(unittest.TestCase):
    def test_fingerprint_and_title_use_anthropic_message_blocks(self):
        first = {
            "system": "sys",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "任务X：扫 " + IP}]}],
        }
        later = {
            "system": "sys v2",
            "messages": first["messages"] + [
                {"role": "assistant", "content": [
                    {"type": "text", "text": "好的"}]},
                {"role": "user", "content": [
                    {"type": "text", "text": "继续"}]},
            ],
        }
        self.assertEqual(sessions.fingerprint(first), sessions.fingerprint(later))
        self.assertFalse(sessions.is_internal(first))
        self.assertEqual(sessions.title_of(sessions.items_of(first)),
                         "任务X：扫 " + IP)


if __name__ == "__main__":
    unittest.main()
