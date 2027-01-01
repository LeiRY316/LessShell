"""操作员接口与运行时秘密文件的权限/认证回归。"""
from __future__ import annotations

import atexit
import http.client
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import audit_log  # noqa: E402
import mcp_server  # noqa: E402
import sym  # noqa: E402


class RuntimeSecretTest(unittest.TestCase):
    def test_secret_file_is_private_stable_and_env_override_wins(self):
        with tempfile.TemporaryDirectory() as runtime:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("LESSHELL_SECRET", None)
                first = sym.resolve_secret(runtime)
                second = sym.resolve_secret(runtime)
                path = os.path.join(runtime, "secret.key")
                self.assertEqual(first, second)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                os.environ["LESSHELL_SECRET"] = "explicit-secret"
                self.assertEqual(sym.resolve_secret(runtime), "explicit-secret")

    def test_private_jsonl_is_0600(self):
        with tempfile.TemporaryDirectory() as runtime:
            path = os.path.join(runtime, "audit.jsonl")
            audit_log.append_private_jsonl(path, {"ok": True})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_private_text_is_0600(self):
        with tempfile.TemporaryDirectory() as runtime:
            path = os.path.join(runtime, "operator.md")
            audit_log.write_private_text(path, "synthetic truth")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


class McpConsoleSecurityTest(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.TemporaryDirectory(prefix="lesshell-console-")
        self.addCleanup(self.runtime.cleanup)
        self.server = mcp_server.Server(None, self.runtime.name, "default")
        self.addCleanup(atexit.unregister, self.server.table.save)
        self.token = "console-test-token"
        self.httpd = mcp_server.start_console(self.server, 0, token=self.token)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.httpd.shutdown)
        self.addCleanup(self.httpd.server_close)

    def request(self, method, path, payload=None, token=None, origin=None,
                content_type="application/json"):
        headers = {}
        if token:
            headers["x-lesshell-operator-token"] = token
        if origin:
            headers["Origin"] = origin
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["content-type"] = content_type
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=3)
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_console_requires_token(self):
        status, body = self.request("GET", "/table?target=default")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "operator_token_required")
        token_path = os.path.join(self.runtime.name, "console_token.json")
        self.assertEqual(stat.S_IMODE(os.stat(token_path).st_mode), 0o600)

    def test_console_rejects_cross_origin_post(self):
        status, body = self.request(
            "POST", "/edit", {"target": "default", "action": "add",
                               "kind": "ip", "value": "10.1.2.3"},
            token=self.token, origin="https://evil.example")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "origin_rejected")

    def test_console_edit_log_hashes_value_and_is_private(self):
        value = "10.1.2.3"
        status, _ = self.request(
            "POST", "/edit", {"target": "default", "action": "add",
                               "kind": "ip", "value": value},
            token=self.token)
        self.assertEqual(status, 200)
        path = os.path.join(self.runtime.name, "console_edit.log")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(value, text)
        self.assertIn("value_sha256", text)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
