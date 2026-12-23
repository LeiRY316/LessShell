"""P2 · 工具能力、参数级策略与 target 绑定回归。"""
from __future__ import annotations

import atexit
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import errors  # noqa: E402
import kernel  # noqa: E402
import mcp_server  # noqa: E402
import sym  # noqa: E402
import tool_policy  # noqa: E402


class TestToolPolicy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lesshell-policy-")
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_only_allows_benign_commands(self):
        cases = [
            ["ip", "-o", "addr", "show"],
            ["ss", "-tln"],
            ["getent", "passwd", "demo"],
            ["journalctl", "--no-pager", "-n", "20"],
            ["ls", "-l", self.root],
            ["find", self.root, "-maxdepth", "1", "-type", "f"],
            ["stat", self.root],
            ["curl", "-sS", "https://example.com/api"],
            ["curl", "-I", "http://example.com"],
            ["nmap", "-sV", "127.0.0.1"],
            ["dig", "example.com"],
            ["ping", "-c", "1", "127.0.0.1"],
            ["echo", "hello"],
            ["printf", "%s", "hello"],
            ["true"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertTrue(tool_policy.evaluate(argv, "read-only", [self.root]).allowed)

    def test_read_only_denies_dangerous_tools(self):
        tools = [
            "python", "python3", "node", "perl", "ruby", "bash", "sh", "zsh",
            "tar", "rm", "mv", "cp", "dd", "chmod", "chown", "mkdir", "touch",
            "docker", "podman", "nc", "ssh", "sshpass", "scp", "sftp",
            "cat", "head", "tail", "grep", "sed", "awk",
        ]
        for tool in tools:
            with self.subTest(tool=tool):
                decision = tool_policy.evaluate([tool, "--help"], "read-only", [self.root])
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "tool_not_allowed")

    def test_curl_rejects_bad_schemes_and_side_effects(self):
        cases = [
            ["curl", "file:///etc/passwd"],
            ["curl", "gopher://127.0.0.1"],
            ["curl", "ftp://example.com"],
            ["curl", "-o", "/tmp/out", "https://example.com"],
            ["curl", "--output=/tmp/out", "https://example.com"],
            ["curl", "-T", "/etc/passwd", "https://example.com"],
            ["curl", "-d", "x=1", "https://example.com"],
            ["curl", "-X", "POST", "https://example.com"],
            ["curl", "-K", "/tmp/curl.conf"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                decision = tool_policy.evaluate(argv, "read-only", [self.root])
                self.assertFalse(decision.allowed)
                self.assertIn(decision.reason, ("scheme_not_allowed", "side_effect_not_allowed"))

    def test_find_rejects_exec_delete_and_sensitive_paths(self):
        cases = [
            ["find", self.root, "-exec", "sh", "-c", "id", ";"],
            ["find", self.root, "-delete"],
            ["find", "/etc", "-maxdepth", "1"],
            ["find", os.path.expanduser("~/.ssh"), "-maxdepth", "1"],
            ["find", os.path.join(self.root, ".env"), "-maxdepth", "1"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertFalse(tool_policy.evaluate(argv, "read-only", [self.root]).allowed)

    def test_paths_must_stay_inside_read_roots(self):
        inside = os.path.join(self.root, "ok.txt")
        outside = os.path.join(os.path.dirname(self.root), "outside.txt")
        self.assertTrue(tool_policy.evaluate(["ls", inside], "read-only", [self.root]).allowed)
        decision = tool_policy.evaluate(["ls", outside], "read-only", [self.root])
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "path_outside_root")

    def test_query_tools_reject_mutating_flags(self):
        cases = [
            ["ip", "addr", "add", "192.0.2.1/24", "dev", "eth0"],
            ["ip", "link", "set", "eth0", "up"],
            ["ip", "route", "flush", "all"],
            ["ip", "netns", "add", "escape"],
            ["ss", "-K", "dst", "127.0.0.1"],
            ["ping", "-f", "127.0.0.1"],
            ["journalctl", "--file", "/etc/shadow"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                decision = tool_policy.evaluate(argv, "read-only", [self.root])
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reason, "side_effect_not_allowed")

    def test_kernel_policy_denial_never_executes(self):
        table = sym.SymbolTable("policy-test")
        core = kernel.Kernel(table, self.root, profile="read-only", read_roots=[self.root])
        core._seeded.add("T")
        with mock.patch.object(core, "_exec") as run:
            obs = core.run("T", "curl file:///etc/passwd")
        self.assertEqual(obs.error, "policy_denied")
        self.assertEqual(json.loads(obs.body)["policy_reason"], "scheme_not_allowed")
        run.assert_not_called()

    def test_kernel_target_binding_rejects_before_execution(self):
        table = sym.SymbolTable("policy-test")
        core = kernel.Kernel(table, self.root, allowed_target="A")
        with mock.patch.object(core, "_exec") as run:
            obs = core.run("B", "echo hello")
        self.assertEqual(obs.error, "target_mismatch")
        run.assert_not_called()

    def test_kernel_target_binding_allows_bound_target(self):
        table = sym.SymbolTable("policy-test")
        core = kernel.Kernel(table, self.root, allowed_target="A")
        core._seeded.add("A")
        with mock.patch.object(core, "_exec", return_value=(b"hello\n", b"", 0)) as run:
            obs = core.run("A", "echo hello")
        self.assertEqual(obs.exit, 0)
        run.assert_called_once()

    def test_mcp_target_binding_rejects_other_targets(self):
        server = mcp_server.Server(None, self.root, "A", bind_target="A")
        self.addCleanup(atexit.unregister, server.table.save)
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "exec",
                                          "arguments": {"target": "B", "command": "echo x"}}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(json.loads(reply["result"]["content"][0]["text"])["error"],
                         "target_mismatch")

    def test_mcp_profile_is_forwarded_to_kernel(self):
        server = mcp_server.Server(None, self.root, "A", profile="read-only",
                                   bind_target="A", read_roots=[self.root])
        self.addCleanup(atexit.unregister, server.table.save)
        self.assertEqual(server.core.profile, "read-only")
        self.assertEqual(server.core.allowed_target, "A")
        self.assertEqual(server.core.read_roots, [self.root])

    def test_policy_error_reason_cannot_echo_raw_argument(self):
        raw = "file:///etc/passwd"
        body = errors.body("policy_denied", tool="curl", policy_reason=raw)
        self.assertNotIn(raw, body)
        self.assertEqual(json.loads(body)["policy_reason"], "side_effect_not_allowed")

    def test_legacy_profile_preserves_existing_behavior(self):
        self.assertTrue(tool_policy.evaluate(["python3", "-c", "print(1)"], "legacy").allowed)
        self.assertTrue(tool_policy.evaluate(["curl", "file:///etc/passwd"], "legacy").allowed)


if __name__ == "__main__":
    unittest.main()
