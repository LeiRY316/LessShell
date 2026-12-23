"""E18 知识白名单 + 实体清单：B 有「问 A」的正路，不再挖宿主本地文件。

锁住的事实：
  · facts 工具只吐符号+类型，永不含真值
  · kb 空路径列目录；白名单内读文件，内容过完整脱敏管线
  · kb 读到的真值自动登记成符号——后续 exec 直接可用（登记处→符号闭环）
  · kb 拒绝绝对路径与 .. 穿越（结构化错误，无真值）
  · 网关 manifest：每轮附已知实体清单，只有符号与类型
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import mcp_server  # noqa: E402
import sym  # noqa: E402

SECRET = "kb-facts-test-secret"
CODE = "Na8343"
TRUTH = ["10.20.0.99", "dc99.acmecorp.local", "Zx9!Qu7#Jm4"]


def rpc(server, name, **args):
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": args}})
    item = resp["result"]["content"][0]
    return item["text"], resp["result"].get("isError", False)


class KbFactsTest(unittest.TestCase):
    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-kb-")
        self.kbdir = tempfile.mkdtemp(prefix="lesshell-kbroot-")
        # 假技能：登记处风格，含真值
        skill = os.path.join(self.kbdir, "vm-registry")
        os.makedirs(skill, exist_ok=True)
        with open(os.path.join(skill, "SKILL.md"), "w", encoding="utf-8") as fh:
            fh.write("# 虚拟机登记处\n\n入口：10.20.0.99\n"
                     "主机名：dc99.acmecorp.local\n密码：Zx9!Qu7#Jm4\n")
        with open(os.path.join(self.kbdir, "README.md"), "w", encoding="utf-8") as fh:
            fh.write("白名单根目录说明\n")
        os.environ["LESSHELL_KB_DIRS"] = self.kbdir
        self.server = mcp_server.Server(None, self.runtime, "default")

    def tearDown(self):
        os.environ.pop("LESSHELL_KB_DIRS", None)

    def test_facts_lists_symbols_without_values(self):
        self.server.table.allocate(CODE, "ip", "10.20.0.99")
        self.server.table.allocate(CODE, "cred", "Zz1!Qw2#")
        text, err = rpc(self.server, "facts", target=CODE)
        self.assertFalse(err)
        self.assertIn("[facts | target=%s | n=2]" % CODE, text)
        self.assertNotIn("10.20.0.99", text)
        self.assertNotIn("Zz1!Qw2#", text)

    def test_kb_lists_directory(self):
        text, err = rpc(self.server, "kb", target=CODE, path="")
        self.assertFalse(err)
        self.assertIn("vm-registry/", text)
        self.assertIn("README.md", text)

    def test_kb_read_masks_and_registers(self):
        text, err = rpc(self.server, "kb", target=CODE, path="vm-registry")
        self.assertFalse(err)
        for truth in TRUTH:
            self.assertNotIn(truth, text)
        # 读到的真值已登记成符号——后续命令可直接用
        for value in TRUTH:
            hit = self.server.table.lookup(CODE, value)
            self.assertIsNotNone(hit, "kb 读取应把 %r 登记进符号表" % value)
            self.assertIn(hit[0], text)   # kb 输出用的就是表里那个符号

    def test_kb_refuses_traversal(self):
        for bad in ("../etc/passwd", "/etc/passwd", "vm-registry/../../x"):
            text, err = rpc(self.server, "kb", target=CODE, path=bad)
            self.assertTrue(err, bad)
            data = json.loads(text)
            self.assertEqual(data["error"], "kb_path_refused", bad)

    def test_kb_not_found_is_structured(self):
        text, err = rpc(self.server, "kb", target=CODE, path="nope")
        self.assertTrue(err)
        self.assertEqual(json.loads(text)["error"], "kb_not_found")

    def test_workspace_manifest_symbols_only(self):
        table = sym.SymbolTable(SECRET, os.path.join(self.runtime, "vault.json"))
        ip_sym = table.allocate(CODE, "ip", "10.20.0.99")
        cred_sym = table.allocate(CODE, "cred", "Zz1!Qw2#")
        manifest = gateway_live.workspace_manifest(table, CODE)
        self.assertIn(ip_sym, manifest)
        self.assertIn(cred_sym, manifest)
        self.assertIn("kb", manifest)          # 指路：背景资料用 kb
        self.assertNotIn("10.20.0.99", manifest)
        self.assertNotIn("Zz1!Qw2#", manifest)

    def test_workspace_stamp_carries_manifest(self):
        table = sym.SymbolTable(SECRET, os.path.join(self.runtime, "vault2.json"))
        table.allocate(CODE, "ip", "10.20.0.99")
        masked = {"messages": [{"role": "user", "content": "帮我看看这台机器"}]}
        gateway_live._stamp_workspace(masked, CODE, table)
        content = masked["messages"][0]["content"]
        self.assertIn("[ws:%s]" % CODE, content)
        self.assertIn("已知实体:", content)
        self.assertNotIn("10.20.0.99", content)


class CmdCredRules(unittest.TestCase):
    """E18 规则补洞：无冒号凭据标注与 sshpass 命令串（真实 ssh-clients 技能实测）。"""

    def setUp(self):
        self.table = sym.SymbolTable(SECRET, None)

    def _mask(self, text):
        import rules
        out, _facts = rules.mask_text(text, self.table, "T")
        return out

    def test_backtick_label_cred(self):
        out = self._mask("密码 `Demo!Pass-2026`（命令行见下）")
        self.assertNotIn("Demo!Pass-2026", out)
        self.assertIn("cred_", out)

    def test_sshpass_quoted(self):
        out = self._mask("run: sshpass -p 'Ab!12xY' ssh somehost")
        self.assertNotIn("Ab!12xY", out)

    def test_sshpass_bare(self):
        out = self._mask("run: sshpass -pNoSecret9 ssh somehost")
        self.assertNotIn("NoSecret9", out)

    def test_sshpass_password_eq(self):
        out = self._mask("sshpass --password=Zq77!q ssh somehost")
        self.assertNotIn("Zq77!q", out)

    def test_noncred_backtick_not_masked(self):
        out = self._mask("pacman 包 `tabby-bin` 装好了")
        self.assertIn("tabby-bin", out)

    def test_registry_line_combined(self):
        """真实技能里那一行：标注 + sshpass 命令 + root@IP 同现。"""
        line = ("| 阿里云 · demohost | 192.0.2.10:22 | root | "
                "密码 `Demo!Pass-2026`（命令行：`sshpass -p 'Demo!Pass-2026' ssh root@192.0.2.10`）|")
        out = self._mask(line)
        for truth in ("Demo!Pass-2026", "192.0.2.10"):
            self.assertNotIn(truth, out)


if __name__ == "__main__":
    unittest.main()
