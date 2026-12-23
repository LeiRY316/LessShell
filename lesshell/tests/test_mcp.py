"""MCP L1 通路（T1）：stdio JSON-RPC 真握手 + 拒绝路径。"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


class McpSmoke(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-mcp-test-")
        argv = [sys.executable, os.path.join(ROOT, "mcp_server.py"),
                "--runtime", self.runtime]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, cwd=ROOT)
        self.id = 0

    def _send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self.id += 1
            msg["id"] = self.id
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        return json.loads(self.proc.stdout.readline())

    def tearDown(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)

    def test_handshake_and_single_tool(self):
        resp = self._send("initialize", {"protocolVersion": "2025-06-18",
                                         "capabilities": {},
                                         "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(resp["result"]["serverInfo"]["name"], "lessshell")
        self.assertIn("tools", resp["result"]["capabilities"])
        self._send("notifications/initialized", notify=True)
        tools = self._send("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                 ["exec", "sanitize", "facts", "kb"])
        for field in ("target", "command", "request_sha", "action_id"):
            self.assertIn(field, tools[0]["inputSchema"]["properties"])

    def test_exec_runs_and_masks_own_box(self):
        self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "0"}})
        self._send("notifications/initialized", notify=True)
        resp = self._send("tools/call", {"name": "exec", "arguments": {
            "target": "default", "command": "ip -o addr show"}})
        body = resp["result"]["content"][0]["text"]
        self.assertIn("ip_", body)
        self.assertNotIn("192.0.2.55", body)

    def test_forged_symbol_refused(self):
        self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "0"}})
        self._send("notifications/initialized", notify=True)
        resp = self._send("tools/call", {"name": "exec", "arguments": {
            "target": "default", "command": "nmap ip_zzzzz"}})
        body = resp["result"]["content"][0]["text"]
        self.assertIn("symbol_unknown", body)
        self.assertTrue(resp["result"].get("isError"))

    def test_unknown_tool_rejected(self):
        self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "0"}})
        self._send("notifications/initialized", notify=True)
        resp = self._send("tools/call", {"name": "bash", "arguments": {"command": "ls"}})
        self.assertEqual(resp["error"]["code"], -32602)


if __name__ == "__main__":
    unittest.main()
