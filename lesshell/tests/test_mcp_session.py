"""MCP 传输层 session 绑定：严格模式与 legacy 兼容回归。"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kernel  # noqa: E402
import mcp_server  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402


class McpSessionBinding(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-mcp-session-")
        self.session_id = "session-transport-test"

    def _write_mapping(self, rows):
        with open(os.path.join(self.runtime, "sessions.json"), "w", encoding="utf-8") as fh:
            json.dump({"sessions": rows}, fh)

    def _server(self, **kwargs):
        return mcp_server.Server(
            None, self.runtime, "default", session_mode="transport",
            transport_session_id=self.session_id, **kwargs)

    def _call(self, server, name, arguments):
        return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": name, "arguments": arguments}})

    def test_strict_schema_hides_model_identity_fields(self):
        server = self._server()
        tools = {t["name"]: t for t in server.tool_spec()["tools"]}
        for tool in tools.values():
            self.assertNotIn("target", tool["inputSchema"]["properties"])
            self.assertFalse(tool["inputSchema"]["additionalProperties"])
        self.assertEqual(tools["exec"]["inputSchema"]["required"], ["command"])

    def test_legacy_schema_keeps_target_compatibility(self):
        server = mcp_server.Server(None, self.runtime, "default")
        tool = server.tool_spec()["tools"][0]
        self.assertIn("target", tool["inputSchema"]["properties"])
        self.assertEqual(tool["inputSchema"]["required"], ["target", "command"])

    def test_strict_call_uses_transport_session_mapping(self):
        self._write_mapping({"k": {"code": "AbCd23", "dsh_session_id": self.session_id}})
        server = self._server()
        obs = kernel.Observation(1, "echo", 0, "lines", "ok")
        with mock.patch.object(server.core, "run", return_value=obs) as run:
            resp = self._call(server, "exec", {"command": "echo ok"})
        self.assertFalse(resp["result"]["isError"])
        run.assert_called_once_with("AbCd23", "echo ok", timeout=180.0)

    def test_strict_call_rejects_identity_self_report_before_exec(self):
        self._write_mapping({"k": {"code": "AbCd23", "dsh_session_id": self.session_id}})
        server = self._server()
        for key in ("target", "session", "session_id", "dsh_session_id"):
            with self.subTest(key=key), mock.patch.object(server.core, "run") as run:
                resp = self._call(server, "exec", {"command": "echo ok", key: "forged"})
                self.assertIn("identity_self_report", resp["result"]["content"][0]["text"])
                run.assert_not_called()

    def test_strict_call_fails_closed_when_session_unresolved(self):
        server = self._server()
        with mock.patch.object(server.core, "run") as run:
            resp = self._call(server, "exec", {"command": "echo ok"})
        self.assertIn("session_unresolved", resp["result"]["content"][0]["text"])
        run.assert_not_called()

    def test_transport_mode_accepts_startup_bind_target(self):
        server = self._server(bind_target="Start01")
        obs = kernel.Observation(1, "echo", 0, "lines", "ok")
        with mock.patch.object(server.core, "run", return_value=obs) as run:
            resp = self._call(server, "exec", {"command": "echo ok"})
        self.assertFalse(resp["result"]["isError"])
        run.assert_called_once_with("Start01", "echo ok", timeout=180.0)

    def test_transport_mode_requires_host_session_id(self):
        with self.assertRaises(ValueError):
            mcp_server.Server(None, self.runtime, "default", session_mode="transport")

    def test_ambiguous_session_mapping_fails_closed(self):
        self._write_mapping({
            "a": {"code": "AbCd23", "dsh_session_id": self.session_id},
            "b": {"code": "Zyxw89", "dsh_session_id": self.session_id},
        })
        server = self._server()
        with mock.patch.object(server.core, "run") as run:
            resp = self._call(server, "exec", {"command": "echo ok"})
        self.assertIn("session_unresolved", resp["result"]["content"][0]["text"])
        run.assert_not_called()

    def test_identity_error_audit_does_not_copy_raw_model_fields(self):
        server = self._server()
        secret_path = "password=do-not-audit"
        with mock.patch.object(server.core, "run") as run:
            resp = self._call(server, "kb", {"path": secret_path, "target": "forged"})
        self.assertIn("identity_self_report", resp["result"]["content"][0]["text"])
        run.assert_not_called()
        with open(server.mcp_audit, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(secret_path, text)
        self.assertNotIn("do-not-audit", text)

    def test_audit_hashes_transport_session_without_raw_id(self):
        self._write_mapping({"k": {"code": "AbCd23", "dsh_session_id": self.session_id}})
        server = self._server()
        obs = kernel.Observation(1, "echo", 0, "lines", "ok")
        with mock.patch.object(server.core, "run", return_value=obs):
            self._call(server, "exec", {"command": "echo ok"})
        with open(server.mcp_audit, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("session_sha256", text)
        self.assertNotIn(self.session_id, text)

    def test_session_header_token_is_secret_and_session_bound(self):
        table = sym.SymbolTable("secret-a")
        token_a = table.session_header_token("session-a")
        self.assertTrue(table.verify_session_header("session-a", token_a))
        self.assertFalse(table.verify_session_header("session-b", token_a))
        self.assertFalse(table.verify_session_header("session-a", "forged"))
        self.assertNotEqual(token_a, sym.SymbolTable("secret-b").session_header_token("session-a"))


if __name__ == "__main__":
    unittest.main()
