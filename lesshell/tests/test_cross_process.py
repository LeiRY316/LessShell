"""E16 跨进程同表：网关与 exec 两个进程共用一个 vault、一个 LESSHELL_SECRET。

覆盖：
  · 同密钥下符号派生一致（同一 (target, kind, value) → 同一符号）
  · 一侧分配并落盘 → 另一侧重载后能解析
  · 文件没变时 reload 不动（幂等），变了才整体替换
  · 内核在重载后的表上真能执行符号命令（端到端的最小形态）
  · 原子落盘不留临时文件
"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ["PATH"] = os.path.join(ROOT, "fake_target") + os.pathsep + os.environ.get("PATH", "")

import kernel  # noqa: E402
import sym  # noqa: E402

SECRET = "test-cross-process-secret"
TARGET = "Na8343"


class CrossProcessTableTest(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-sync-")
        self.vault = os.path.join(self.runtime, "vault.json")

    def _gw(self):
        return sym.SymbolTable(SECRET, self.vault)

    def _mcp(self):
        return sym.SymbolTable.load(SECRET, self.vault) if os.path.isfile(self.vault) \
            else sym.SymbolTable(SECRET, self.vault)

    def test_same_secret_same_symbol(self):
        a, b = self._gw(), self._mcp()
        self.assertEqual(a.allocate(TARGET, "host", "10.20.0.10"),
                         b.allocate(TARGET, "host", "10.20.0.10"))

    def test_gateway_symbol_resolves_after_mcp_reload(self):
        gw = self._gw()
        symbol = gw.allocate(TARGET, "host", "10.20.0.10")
        gw.save()
        mcp = self._mcp()
        self.assertEqual(mcp.resolve(TARGET, symbol), "10.20.0.10")

    def test_mcp_symbol_visible_after_gateway_reload(self):
        gw = self._gw()
        gw.allocate(TARGET, "host", "10.20.0.10")
        gw.save()
        mcp = self._mcp()
        fresh = mcp.allocate(TARGET, "cred", "Zx9!Qu7#Jm4")
        mcp.save()
        self.assertTrue(gw.reload())
        self.assertEqual(gw.resolve(TARGET, fresh), "Zx9!Qu7#Jm4")

    def test_reload_is_noop_when_file_unchanged(self):
        gw = self._gw()
        gw.allocate(TARGET, "host", "10.20.0.10")
        gw.save()
        self.assertFalse(gw.reload())
        self.assertFalse(gw.reload())

    def test_kernel_executes_symbol_after_reload(self):
        gw = self._gw()
        entry = gw.allocate(TARGET, "host", "10.20.0.10")
        gw.save()

        mcp = self._mcp()
        core = kernel.Kernel(mcp, self.runtime)
        obs = core.run(TARGET, "echo " + entry)
        rendered = obs.render()
        self.assertIn(entry, rendered)
        self.assertNotIn("10.20.0.10", rendered)

    def test_atomic_save_leaves_no_tmp_file(self):
        gw = self._gw()
        gw.allocate(TARGET, "host", "10.20.0.10")
        gw.save()
        leftovers = [n for n in os.listdir(self.runtime) if ".tmp." in n]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
