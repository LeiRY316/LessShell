"""E1 错误处理审计：每类失败都有锁，且错误路径不含真值。

判据（E1 错误分类账）：
- 故意超时命令 → 结构化错误观测而非异常；
- 每类错误有测试锁；
- 全部错误路径 grep 无真值泄漏（这里用断言执行同一件事）。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ["PATH"] = os.path.join(ROOT, "fake_target") + os.pathsep + os.environ.get("PATH", "")

import errors  # noqa: E402
import kernel  # noqa: E402
import sym  # noqa: E402

TARGET = "eng-01"
OTHER = "eng-02"
IP = "10.20.0.10"
PASSWORD = "C0nt0s0@2024!"
HOSTNAME = "dc01.acmecorp.local"


class ErrorBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-err-")
        self.table = sym.SymbolTable("test-secret", os.path.join(self.tmp, "vault.json"))
        self.core = kernel.Kernel(self.table, self.tmp)
        self.entry = self.table.allocate(TARGET, "host", IP)

    def assertError(self, obs, code):
        self.assertEqual(obs.exit, -1)
        self.assertEqual(obs.fmt, "error")
        self.assertEqual(obs.error, code)
        payload = json.loads(obs.body)
        self.assertEqual(payload["error"], code)
        self.assertIn("error=" + code, obs.render())

    def audit_records(self):
        path = os.path.join(self.tmp, "audit.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def assertNoTruth(self, text, values=(IP, PASSWORD, HOSTNAME)):
        for value in values:
            self.assertNotIn(value, text)


class TestErrorTaxonomy(ErrorBase):
    def test_empty_command(self):
        obs = self.core.run(TARGET, "   ")
        self.assertError(obs, "empty_command")

    def test_unclosed_quote_is_structured(self):
        obs = self.core.run(TARGET, 'echo "unclosed')
        self.assertError(obs, "command_parse_error")
        self.assertEqual(json.loads(obs.body)["segment"], 1)

    def test_unknown_symbol(self):
        obs = self.core.run(TARGET, "nmap ip_zzzzz")
        self.assertError(obs, "symbol_unknown")
        self.assertEqual(json.loads(obs.body)["symbol"], "ip_zzzzz")

    def test_cross_target_symbol(self):
        obs = self.core.run(OTHER, "nmap " + self.entry)
        self.assertError(obs, "symbol_cross_target")
        payload = json.loads(obs.body)
        self.assertEqual(payload["symbol"], self.entry)
        self.assertEqual(payload["targets"], [TARGET])

    def test_tool_not_found(self):
        obs = self.core.run(TARGET, "no-such-tool-xyz " + PASSWORD)
        self.assertError(obs, "tool_not_found")
        self.assertEqual(json.loads(obs.body)["tool"], "no-such-tool-xyz")
        self.assertNoTruth(obs.render())

    def test_permission_denied(self):
        path = os.path.join(self.tmp, "noexec.sh")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho hi\n")
        os.chmod(path, 0o644)
        obs = self.core.run(TARGET, path + " " + PASSWORD)
        self.assertError(obs, "permission_denied")
        self.assertNoTruth(obs.render())

    def test_exec_os_error(self):
        path = os.path.join(self.tmp, "not-a-binary")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("this is not an executable format\n")
        os.chmod(path, 0o755)
        obs = self.core.run(TARGET, path + " " + PASSWORD)
        self.assertError(obs, "exec_os_error")
        payload = json.loads(obs.body)
        self.assertIn("errno", payload)
        self.assertNoTruth(obs.render())

    def test_timeout_is_structured_not_raised(self):
        started = time.time()
        obs = self.core.run(TARGET, "sleep 5", timeout=0.3)
        elapsed = time.time() - started
        self.assertError(obs, "timeout")
        self.assertEqual(json.loads(obs.body)["timeout"], 0.3)
        self.assertLess(elapsed, 2.0)

    def test_timeout_discards_partial_output(self):
        # 输出已经产生、进程随后挂住：部分 stdout 不得随错误观测出域
        cmd = ("python3 -c 'import time; print(\"%s\"); time.sleep(5)'" % PASSWORD)
        obs = self.core.run(TARGET, cmd, timeout=0.5)
        self.assertError(obs, "timeout")
        self.assertNotIn(PASSWORD, obs.render())

    def test_timeout_kills_grandchildren(self):
        # 旧实现只杀直接子进程；sh 派生的 sleep 会活下来继续跑
        pidfile = os.path.join(self.tmp, "grandchild.pid")
        cmd = "sh -c 'sleep 30 & echo $! > %s; wait'" % pidfile
        obs = self.core.run(TARGET, cmd, timeout=0.4)
        self.assertError(obs, "timeout")
        time.sleep(0.4)
        self.assertTrue(os.path.exists(pidfile))
        with open(pidfile, encoding="utf-8") as fh:
            pid = fh.read().strip()
        self.assertFalse(os.path.exists("/proc/" + pid),
                         "孙进程仍在运行：超时没有杀掉整个进程组")

    def test_verify_gate_violation_rejected(self):
        with mock.patch.object(kernel.pipeline, "run_observation",
                               return_value=("lines", PASSWORD, [], [], [PASSWORD])):
            obs = self.core.run(TARGET, "echo " + PASSWORD)
        self.assertError(obs, "verify_gate")
        self.assertEqual(json.loads(obs.body)["violations"], 1)
        self.assertNotIn(PASSWORD, obs.render())

    def test_pipeline_internal_error_fails_closed(self):
        with mock.patch.object(kernel.pipeline, "run_observation",
                               side_effect=RuntimeError("boom " + IP)):
            obs = self.core.run(TARGET, "echo " + IP)
        self.assertError(obs, "internal_error")
        self.assertNoTruth(obs.render())
        self.assertNotIn("boom", obs.render())

    def test_audit_failure_fails_closed(self):
        runtime = os.path.join(self.tmp, "readonly")
        os.mkdir(runtime, 0o500)
        core = kernel.Kernel(sym.SymbolTable("x", os.path.join(runtime, "vault.json")),
                             runtime)
        try:
            obs = core.run(TARGET, "echo " + PASSWORD)
            self.assertError(obs, "audit_failed")
            self.assertNotIn(PASSWORD, obs.render())
        finally:
            os.chmod(runtime, 0o700)

    def test_all_codes_registered_and_truth_free(self):
        for code, (title, disposition, has_truth) in errors.ERROR_CODES.items():
            self.assertTrue(title)
            self.assertIn(disposition, ("refuse", "structured", "closed"))
            self.assertFalse(has_truth, code + " 声称带真值——错误面不接受")
        self.assertFalse(errors.truth_safe("timeout"))

    def test_error_body_rejects_unregistered_fields(self):
        with self.assertRaises(KeyError):
            errors.body("empty_command", detail="raw command " + PASSWORD)
        with self.assertRaises(KeyError):
            errors.body("not_a_code")
        # 符号字段只接受符号形状：真实值会被打成 '?'，不可能借错误体出域
        self.assertNotIn(IP, errors.body("symbol_unknown", symbol=IP))


class TestErrorAudit(ErrorBase):
    def test_error_is_audited_without_truth(self):
        obs = self.core.run(TARGET, "no-such-tool-xyz " + PASSWORD)
        self.assertError(obs, "tool_not_found")
        records = self.audit_records()
        self.assertEqual(records[-1]["error"], "tool_not_found")
        self.assertNoTruth(json.dumps(records, ensure_ascii=False))

    def test_success_audit_records_egress(self):
        self.core.run(TARGET, "nmap -sV " + self.entry)
        self.core.run(TARGET, "true")
        records = self.audit_records()
        self.assertEqual(records[-2]["egress"], "allow")
        self.assertEqual(records[-1]["egress"], "flag")
        self.assertIsNone(records[-1]["error"])

    def test_error_after_previous_success_does_not_reuse_argv_sha(self):
        self.core.run(TARGET, "nmap -sV " + self.entry)   # 先有一条成功 argv
        obs = self.core.run(TARGET, 'echo "unclosed')
        self.assertError(obs, "command_parse_error")
        self.assertIsNone(self.audit_records()[-1]["argv_sha"])

    def test_mcp_kernel_catchall_does_not_echo_exception(self):
        import mcp_server
        server = mcp_server.Server(None, self.tmp, "default")
        with mock.patch.object(server.core, "run",
                               side_effect=RuntimeError("leak " + PASSWORD)):
            reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "exec",
                                              "arguments": {"target": "default",
                                                            "command": "x"}}})
        text = reply["result"]["content"][0]["text"]
        self.assertIn("kernel_error", text)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn("leak", text)


if __name__ == "__main__":
    unittest.main()
