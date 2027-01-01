"""E8 · DSH 锁配置与探针脚本的轻量回归。"""
from __future__ import annotations

import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(ROOT)
EXPERIMENTS = os.path.join(ROOT, "experiments")
sys.path.insert(0, EXPERIMENTS)

import dsh_closure_probe as probe  # noqa: E402


@unittest.skipUnless(os.path.isdir(os.path.join(REPO, "deploy", "hosts", "dsh")),
                     "DSH 资产仅在源码仓库中提供")
class TestDshClosureAssets(unittest.TestCase):
    def test_locked_overlay_disables_direct_surfaces(self):
        with open(probe.OVERLAY, encoding="utf-8") as fh:
            text = fh.read()
        for entry in ("tool-bash", "tool-pwsh", "tool-fs", "tool-fs-search",
                      "tool-web", "tool-subagent", "tool-workflow",
                      "agent-instructions", "skill-filesystem", "tool-skill",
                      "plugin-manager", "session-telemetry-otel"):
            self.assertIn("- id: " + entry, text)
        self.assertIn("- id: compaction-basic\n  disabled: false", text)

    def test_locked_overlay_mcp_is_read_only_and_bounded(self):
        with open(probe.OVERLAY, encoding="utf-8") as fh:
            text = fh.read()
        for token in ("serverName: lesshell", "--profile", "read-only",
                      "--max-output", "8388608", "--exec-timeout", "180",
                      "--session-mode", "transport", "lesshell-session-client",
                      "LESSHELL_SECRET", "toolCallTimeoutMs: 200000"):
            self.assertIn(token, text)
        self.assertIn("- id: mcp-lesshell\n  disabled: true", text)
        self.assertIn("api: openai-completions", text)
        self.assertIn("LESSHELL_GATEWAY_URL", text)
        self.assertIn("http://127.0.0.1:8799/v1", text)

    def test_locked_web_overlay_covers_web_only_surfaces(self):
        path = os.path.join(REPO, "deploy", "hosts", "dsh", "locked-web.patch.yml")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for entry in ("session-reference", "file-reference-local", "schedule",
                      "plugin-market", "desktop-product-telemetry", "product-analytics",
                      "mcp-lesshell"):
            self.assertIn("- id: " + entry, text)
        self.assertIn("defaultPreset: read-only", text)
        self.assertIn("mode: read-only", text)
        self.assertIn("- id: mcp-lesshell\n  disabled: true", text)
        self.assertIn("lesshell-session-client", text)
        self.assertIn("--session-mode", text)
        self.assertIn("transport", text)

    def test_step5_overlay_uses_locked_session_client(self):
        path = os.path.join(REPO, "deploy", "hosts", "dsh", "step5-gateway.patch.yml")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for token in ("lesshell-session-client", "--profile", "read-only",
                      "--session-mode", "transport", "LESSHELL_SECRET"):
            self.assertIn(token, text)
        self.assertIn("- id: mcp-lesshell\n  disabled: true", text)
        self.assertNotIn("lesshell-gateway-secret", text)

    def test_latest_tool_request_skips_title_request(self):
        requests = [
            {"messages": [{"role": "user", "content": "title"}], "model": "glm"},
            {"messages": [{"role": "user", "content": "task"}], "model": "glm",
             "tools": [{"type": "function", "function": {"name": "mcp__lesshell__exec"}}]},
        ]
        selected = probe.latest_tool_request(requests)
        self.assertIs(selected, requests[1])
        self.assertEqual(probe.tool_names(selected), ["mcp__lesshell__exec"])

    def test_render_mcp_overlay_points_to_wrapper(self):
        text = probe.render_mcp_overlay("/tmp/ssh_mcp.py")
        self.assertIn("- id: lesshell-session-client", text)
        self.assertIn("serverName: lesshell", text)
        self.assertIn("/tmp/ssh_mcp.py", text)
        self.assertIn("LESSHELL_SECRET", text)
        self.assertIn("toolCallTimeoutMs: 200000", text)

    def test_parse_events_extracts_mcp_call_and_result(self):
        events = "\n".join(json.dumps(item) for item in [
            {"type": "session", "sessionId": "s1"},
            {"type": "tool_call", "tool": "mcp__lesshell__exec", "callId": "c1"},
            {"type": "tool_result", "callId": "c1", "status": "completed",
             "result": "host_abcde"},
            {"type": "final", "text": "host_abcde"},
        ])
        calls, results, final = probe.parse_events(events)
        self.assertEqual(calls[0]["tool"], "mcp__lesshell__exec")
        self.assertEqual(results[0]["result"], "host_abcde")
        self.assertEqual(final, "host_abcde")

    def test_remote_audit_summary_accepts_clean_nonempty_files(self):
        rows = [
            {"file": "audit.jsonl", "lines": 1, "contains_remote_ip": False},
            {"file": "mcp_audit.jsonl", "lines": 1, "contains_remote_ip": False},
        ]
        proc = mock.Mock(returncode=0, stdout=json.dumps(rows))
        conn = {"ip": "192.0.2.55", "user": "demoops", "password": "not-logged"}
        with mock.patch.object(probe.subprocess, "run", return_value=proc):
            summary = probe.remote_audit_summary(conn, "/tmp/runtime")
        self.assertEqual(summary, {"audit.jsonl": 1, "mcp_audit.jsonl": 1})

    def test_remote_audit_summary_rejects_missing_or_empty_files(self):
        conn = {"ip": "192.0.2.55", "user": "demoops", "password": "not-logged"}
        for rows in (
                [{"file": "audit.jsonl", "lines": 1, "contains_remote_ip": False}],
                [{"file": "audit.jsonl", "lines": 0, "contains_remote_ip": False},
                 {"file": "mcp_audit.jsonl", "lines": 1, "contains_remote_ip": False}]):
            proc = mock.Mock(returncode=0, stdout=json.dumps(rows))
            with mock.patch.object(probe.subprocess, "run", return_value=proc):
                with self.assertRaises(RuntimeError):
                    probe.remote_audit_summary(conn, "/tmp/runtime")

    def test_remote_audit_summary_rejects_truth(self):
        rows = [
            {"file": "audit.jsonl", "lines": 1, "contains_remote_ip": True},
            {"file": "mcp_audit.jsonl", "lines": 1, "contains_remote_ip": False},
        ]
        proc = mock.Mock(returncode=0, stdout=json.dumps(rows))
        conn = {"ip": "192.0.2.55", "user": "demoops", "password": "not-logged"}
        with mock.patch.object(probe.subprocess, "run", return_value=proc):
            with self.assertRaises(RuntimeError):
                probe.remote_audit_summary(conn, "/tmp/runtime")


if __name__ == "__main__":
    unittest.main()
