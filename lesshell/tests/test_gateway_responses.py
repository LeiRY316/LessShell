"""DSH step-5 / OpenAI Responses 适配锁：协议、会话、工作区与鉴权透传。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import dsh_projects  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402

IP = "192.0.2.123"
EMAIL = "alice@example.com"


class ResponsesMock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, payload):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(size)
        self.server.received.append({
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "body": json.loads(raw or b"{}"),
        })
        self._reply({"id": "resp-test", "object": "response", "output": []})

    def log_message(self, *args):
        pass


def post(url, payload, authorization=None):
    headers = {"content-type": "application/json"}
    if authorization:
        headers["authorization"] = authorization
    req = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        finally:
            exc.close()


def responses_payload(text="目标 %s，联系 %s" % (IP, EMAIL)):
    return {
        "model": "step-5",
        "input": [
            {"role": "system", "content": "你是测试助手"},
            {"role": "user", "content": [{"type": "input_text", "text": text}]},
        ],
        "stream": False,
    }


class TestResponsesGateway(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lesshell-responses-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        self.policy_audit = os.path.join(self.tmp, "policy_audit.jsonl")
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), ResponsesMock)
        self.up.daemon_threads = True
        self.up.received = []
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.addCleanup(self.up.shutdown)
        self.addCleanup(self.up.server_close)

        self.cfg_path = os.path.join(self.tmp, "upstreams.toml")
        with open(self.cfg_path, "w", encoding="utf-8") as fh:
            fh.write(
                '[upstreams.stepfun]\n'
                'base_url = "http://127.0.0.1:%d/v1"\n'
                'api_key_env = "STEP_API_KEY"\n'
                'auth_passthrough = true\n'
                '[route]\n'
                'default = "stepfun"\n'
                '"step-" = "stepfun"\n' % self.up.server_address[1])

        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "POLICY_AUDIT", self.policy_audit),
                mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH", self.cfg_path),
                mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", None),
                mock.patch.dict(os.environ, {}, clear=False)):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("STEP_API_KEY", None)
        gateway_live.POLICY["mode"] = "mask-on"

        self.table = sym.SymbolTable("responses-secret")
        self.store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        self.dgw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.dgw.daemon_threads = True
        self.dgw.table = self.table
        self.dgw.m_backend = None
        self.dgw.sessions = self.store
        threading.Thread(target=self.dgw.serve_forever, daemon=True).start()
        self.addCleanup(self.dgw.shutdown)
        self.addCleanup(self.dgw.server_close)
        self.base = "http://127.0.0.1:%d" % self.dgw.server_address[1]

    def last_audit(self):
        with open(self.audit, encoding="utf-8") as fh:
            return json.loads(fh.readlines()[-1])

    def test_responses_masks_input_and_stamps_workspace(self):
        project = {"project_id": "ws-test", "project_title": "测试项目",
                   "project_path": "/work/test", "dsh_session_id": "session-test",
                   "dsh_archived": False}
        with mock.patch.object(dsh_projects, "session_id_of", return_value="session-test"), \
                mock.patch.object(dsh_projects, "project_for_payload", return_value=project):
            code, _ = post(self.base + "/v1/responses", responses_payload())
        self.assertEqual(code, 200)
        sent = self.up.received[-1]
        self.assertEqual(sent["path"], "/v1/responses")
        blob = json.dumps(sent["body"], ensure_ascii=False)
        self.assertNotIn(IP, blob)
        self.assertNotIn(EMAIL, blob)
        self.assertIn("ip_", blob)
        self.assertIn("email_", blob)
        line = self.last_audit()
        self.assertEqual(line["protocol"], "responses")
        self.assertEqual(line["upstream"], "stepfun")
        self.assertEqual(line["session"], self.store.list()[0]["code"])
        self.assertEqual(line["project"], "ws-test")
        self.assertEqual(self.store.list()[0]["project_title"], "测试项目")
        self.assertIn("[ws:" + line["session"] + "]", blob)
        self.assertNotIn("[ws:", self.store.list()[0]["title"])

    def test_inbound_auth_is_forwarded_when_enabled(self):
        code, _ = post(self.base + "/v1/responses", responses_payload(),
                       authorization="Bearer host-step-key")
        self.assertEqual(code, 200)
        self.assertEqual(self.up.received[-1]["authorization"], "Bearer host-step-key")

    def test_env_key_wins_over_inbound_auth(self):
        os.environ["STEP_API_KEY"] = "env-step-key"
        code, _ = post(self.base + "/v1/responses", responses_payload(),
                       authorization="Bearer host-step-key")
        self.assertEqual(code, 200)
        self.assertEqual(self.up.received[-1]["authorization"], "Bearer env-step-key")

    def test_unknown_endpoint_is_audited_without_upstream_call(self):
        code, out = post(self.base + "/v1/embeddings", {"model": "step-5", "input": IP})
        self.assertEqual(code, 404)
        self.assertEqual(out["error"], "unknown_endpoint")
        self.assertEqual(self.up.received, [])
        line = self.last_audit()
        self.assertEqual(line["error"], "unknown_endpoint")
        self.assertNotIn("outgoing_body", line)

    def test_responses_internal_title_request_does_not_create_session(self):
        code, _ = post(self.base + "/v1/responses", responses_payload(
            "Generate the session title from this JSON array of human messages: []"))
        self.assertEqual(code, 200)
        self.assertEqual(self.store.list(), [])
        self.assertIsNone(self.last_audit()["session"])


if __name__ == "__main__":
    unittest.main()
