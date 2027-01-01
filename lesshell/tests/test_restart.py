"""E19 接力重启：/api/restart 后旧进程退场、新进程接管端口（加载新代码）。

锁住的事实：
  · 按下重启（POST /api/restart）→ 旧进程 exit 0、同端口被新进程接管
  · 事件留痕 policy_audit.jsonl（actor=operator）
  · 新进程起来后 /api/state 正常应答（接力成功，无端口僵死）
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CLI = os.path.join(ROOT, "cli.py")
GW_PORT, UI_PORT = 18791, 18792
MARKER = "--port %d" % GW_PORT


class BatonRestartTest(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-restart-")
        env = dict(os.environ, OPENCODE_API_KEY="x",
                   M_BASE_URL="http://127.0.0.1:9/v1")
        self.proc = subprocess.Popen(
            [sys.executable, CLI, "gateway",
             "--port", str(GW_PORT), "--ui-port", str(UI_PORT),
             "--runtime", self.runtime],
            env=env, cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def tearDown(self):
        subprocess.run(["pkill", "-f", "--", MARKER], check=False)

    def _operator_token(self):
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/" % UI_PORT, timeout=2) as response:
            page = response.read().decode("utf-8")
        match = re.search(r'<meta name="lesshell-operator-token" content="([^"]+)"', page)
        self.assertIsNotNone(match, "operator token missing from UI page")
        return match.group(1)

    def _wait_state(self, timeout=30.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/api/state" % UI_PORT,
                    headers={"x-lesshell-operator-token": self._operator_token()})
                with urllib.request.urlopen(req, timeout=2) as r:
                    return json.load(r)
            except Exception:  # noqa: BLE001 - 轮询等待重启期间连接未就绪
                time.sleep(0.25)
        self.fail("gateway did not answer /api/state in %.0fs" % timeout)

    def test_restart_swaps_process_and_keeps_port(self):
        self._wait_state()
        old_pid = self.proc.pid

        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/restart" % UI_PORT, data=b"{}",
            headers={"content-type": "application/json",
                     "x-lesshell-operator-token": self._operator_token()})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(json.load(r), {"restarting": True})

        # 旧进程干净化退场（接力方已起，不是崩溃）
        self.assertEqual(self.proc.wait(timeout=20), 0)

        # 新进程接管同一端口
        state = self._wait_state()
        self.assertEqual(state.get("mode"), "mask-on")   # 复位默认档
        # 新进程活着且不是旧进程（同 argv 的另一个 pid）
        out = subprocess.run(["pgrep", "-f", "--", MARKER],
                             capture_output=True, text=True).stdout.split()
        pids = [int(p) for p in out if int(p) != old_pid]
        self.assertTrue(pids, "no new gateway process took over")

        # 事件留痕
        audit = open(os.path.join(self.runtime, "policy_audit.jsonl"),
                     encoding="utf-8").read()
        self.assertIn('"event": "restart"', audit)


if __name__ == "__main__":
    unittest.main()
