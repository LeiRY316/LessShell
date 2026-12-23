"""E38 · 执行资源边界：输出上限与整条命令总预算。"""
from __future__ import annotations

import atexit
import json
import os
import shlex
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import errors  # noqa: E402
import kernel  # noqa: E402
import mcp_server  # noqa: E402
import sym  # noqa: E402

TARGET = "res-01"
SECRET = "C0nt0s0@2024!"


class TestResourceLimits(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lesshell-resource-")
        self.root = self.tmp.name
        self.table = sym.SymbolTable("resource-test", os.path.join(self.root, "vault.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def core(self, max_output=4096):
        core = kernel.Kernel(self.table, self.root, max_output=max_output)
        core._seeded.add(TARGET)
        return core

    @staticmethod
    def py(code):
        return "python3 -c " + shlex.quote(code)

    def assert_error(self, obs, code):
        self.assertEqual(obs.exit, -1)
        self.assertEqual(obs.fmt, "error")
        self.assertEqual(obs.error, code)
        self.assertEqual(json.loads(obs.body)["error"], code)

    def audit_text(self):
        path = os.path.join(self.root, "audit.jsonl")
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_stdout_over_limit_is_killed_without_partial_output(self):
        core = self.core(max_output=1024)
        code = ("import sys,time; sys.stdout.write(%r + 'x'*4096); "
                "sys.stdout.flush(); time.sleep(2)" % SECRET)
        started = time.monotonic()
        obs = core.run(TARGET, self.py(code), timeout=5)
        elapsed = time.monotonic() - started
        self.assert_error(obs, "output_limit")
        self.assertEqual(json.loads(obs.body)["limit"], 1024)
        self.assertLess(elapsed, 1.5)
        self.assertNotIn(SECRET, obs.render())
        self.assertNotIn(SECRET, self.audit_text())

    def test_output_limit_kills_grandchildren(self):
        core = self.core(max_output=1024)
        pidfile = os.path.join(self.root, "output-grandchild.pid")
        inner = "import sys; sys.stdout.write('x'*8192)"
        script = "sleep 30 & echo $! > %s; python3 -c %s" % (
            shlex.quote(pidfile), shlex.quote(inner))
        obs = core.run(TARGET, "sh -c " + shlex.quote(script), timeout=5)
        self.assert_error(obs, "output_limit")
        time.sleep(0.2)
        self.assertTrue(os.path.exists(pidfile))
        with open(pidfile, encoding="utf-8") as fh:
            pid = fh.read().strip()
        self.assertFalse(os.path.exists("/proc/" + pid),
                         "输出超限后孙进程仍在运行：没有杀掉整个进程组")

    def test_stderr_counts_toward_limit(self):
        core = self.core(max_output=1024)
        obs = core.run(TARGET, self.py("import sys; sys.stderr.write('e'*2048)"), timeout=5)
        self.assert_error(obs, "output_limit")
        self.assertEqual(json.loads(obs.body)["limit"], 1024)

    def test_stdout_and_stderr_share_one_limit(self):
        core = self.core(max_output=1024)
        code = "import sys; sys.stdout.write('o'*800); sys.stderr.write('e'*800)"
        obs = core.run(TARGET, self.py(code), timeout=5)
        self.assert_error(obs, "output_limit")

    def test_exact_limit_is_allowed(self):
        core = self.core(max_output=1024)
        obs = core.run(TARGET, self.py("import sys; sys.stdout.write('x'*1024)"), timeout=5)
        self.assertIsNone(obs.error)
        self.assertEqual(obs.exit, 0)

    def test_output_limit_error_body_rejects_raw_fields(self):
        with self.assertRaises(KeyError):
            errors.body("output_limit", stdout=SECRET)
        body = errors.body("output_limit", tool="python3", segment=1, limit=1024)
        self.assertEqual(json.loads(body)["limit"], 1024)
        self.assertNotIn(SECRET, body)

    def test_pipeline_budget_is_shared_across_segments(self):
        core = self.core()
        started = time.monotonic()
        obs = core.run(TARGET, "sleep 0.35 | sleep 0.35", timeout=0.55)
        elapsed = time.monotonic() - started
        self.assert_error(obs, "timeout")
        self.assertLess(elapsed, 1.1)
        self.assertEqual(json.loads(obs.body)["segment"], 2)

    def test_budget_exhausted_before_later_segment(self):
        core = self.core()
        obs = core.run(TARGET, "sleep 0.3 | true | sleep 0.3", timeout=0.45)
        self.assert_error(obs, "timeout")
        self.assertEqual(json.loads(obs.body)["segment"], 3)

    def test_mcp_forwards_operator_resource_limits(self):
        server = mcp_server.Server(None, self.root, TARGET, max_output=128,
                                   exec_timeout=0.5)
        self.addCleanup(atexit.unregister, server.table.save)
        self.assertEqual(server.core.max_output, 128)
        self.assertEqual(server.exec_timeout, 0.5)
        reply = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "exec", "arguments": {
                                   "target": TARGET,
                                   "command": self.py("import sys; sys.stdout.write('z'*256)")}}})
        self.assertTrue(reply["result"]["isError"])
        text = reply["result"]["content"][0]["text"]
        self.assertIn("error=output_limit", text)
        self.assertIn('"limit": 128', text)

    def test_invalid_resource_limits_are_rejected(self):
        with self.assertRaises(ValueError):
            kernel.Kernel(self.table, self.root, max_output=0)
        with self.assertRaises(ValueError):
            mcp_server.Server(None, self.root, TARGET, exec_timeout=0)


if __name__ == "__main__":
    unittest.main()
