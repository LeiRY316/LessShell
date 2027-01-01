"""E30 审查修复批次判据锁（E30 十条修复，2026-12-04 所有者拍板「10 条全修」）。

每条都已经独立复现确认，本文件
把修复行为锁死，防回归：
#1 别名落盘全链路 + aliases() 判据 + 终检闸别名覆盖测真（E29 的假循环一并修）
#2 SessionStore 并发串行
#3 /api/session/delete 先 reload 再删（并集不复活）
#4 符号正则 ASCII 断言（CJK 粘写可解引用）
#5 prefer_structured 旗标前置
#6 known_values/_known_index 版本键闭合
#7 kb 审计 path 标量
#8 mask_obj 空值不配位
#9 test_gateway_ui __main__ 块位于全部类定义之后
#10 验收口径数字与 EXPECTED_TESTS 一致
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import kernel  # noqa: E402
import mcp_server  # noqa: E402
import pipeline  # noqa: E402
import rules  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402
import verify  # noqa: E402
from tests.test_gateway_ui import MockUp, post_json  # noqa: E402

HOSTNAME = "demohost"
ADDR = "192.0.2.50"


def anchor(table, target="T"):
    """锚点观测：`名字 (IP)` → 主机名成为 IP 实体的别名（rules.stage_anchor）。"""
    return rules.mask_text("%s (%s)" % (HOSTNAME, ADDR), table, target)


class TestAliasPersist(unittest.TestCase):
    """#1：别名全链路往返（登记 → 落盘 → reload/load → known 层接住 → 闸覆盖）。"""

    def test_aliases_visible_and_exclude_entity_value(self):
        t = sym.SymbolTable("e30")
        anchor(t)
        rows = t.aliases("T")
        self.assertEqual(len(rows), 1)
        value, symbol = rows[0]
        self.assertEqual(value, HOSTNAME)           # 恒空判据已修
        self.assertTrue(symbol.startswith("ip_"))   # 指向 IP 实体
        # 实体自己的原值不在别名行
        self.assertNotIn((ADDR, symbol), rows)

    def test_alias_roundtrip_through_disk(self):
        d = tempfile.mkdtemp()
        vault = os.path.join(d, "vault.json")
        t = sym.SymbolTable("e30", vault)
        anchor(t)
        t.save()
        t2 = sym.SymbolTable.load("s-e30", vault)
        self.assertIn(HOSTNAME, t2.known_values("T"))   # 别名活过了磁盘
        self.assertEqual(t2.aliases("T"), t.aliases("T"))
        out, _ = rules.mask_text("%s 上跑了什么服务" % HOSTNAME, t2, "T")
        self.assertNotIn(HOSTNAME, out)                 # reload 后仍被掩

    def test_gateway_reload_scenario_masks_hostname(self):
        # 历史回归 #1 的完整场景变绿：网关落盘 → 对端写 → reload → 主机名单独出现
        d = tempfile.mkdtemp()
        vault = os.path.join(d, "vault.json")
        gw = sym.SymbolTable("e30", vault)
        gateway_live.mask_payload(
            {"model": "glm-x", "messages": [{"role": "user",
             "content": "%s (%s)" % (HOSTNAME, ADDR)}]}, gw, "T", None)
        gw.save()
        peer = sym.SymbolTable.load("e30", vault)
        peer.allocate("T", "host", "otherbox")
        peer.save()
        gw.reload()
        masked, viol, _ = gateway_live.mask_payload(
            {"model": "glm-x", "messages": [{"role": "user",
             "content": "%s 上跑了什么服务" % HOSTNAME}]}, gw, "T", None)
        self.assertEqual(viol, [])
        self.assertNotIn(HOSTNAME,
                         json.dumps(masked, ensure_ascii=False))

    def test_final_gate_catches_alias_value(self):
        # E29 终检闸的别名覆盖测真：别名值裸在出网体（walk 不改写的键名位）
        # → 闸必须抓住（修前 aliases() 恒空，闸是假循环）
        t = sym.SymbolTable("e30")
        anchor(t)
        bad = pipeline.final_gate("看 " + HOSTNAME + " 的状态", [], t, "T")
        self.assertIn(HOSTNAME, bad)

    def test_old_vault_without_aliases_still_loads(self):
        d = tempfile.mkdtemp()
        vault = os.path.join(d, "vault.json")
        with open(vault, "w", encoding="utf-8") as fh:
            json.dump({"records": [
                {"target": "T", "symbol": "ip_abc23",
                 "kind": "ip", "value": "1.2.3.4"}]}, fh)
        t = sym.SymbolTable.load("e30", vault)
        self.assertEqual(len(t.records("T")), 1)
        self.assertEqual(t.aliases("T"), [])
        t.save()
        with open(vault, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data.get("aliases"), [])    # 往返后补空别名面


class TestSessionStoreConcurrency(unittest.TestCase):
    """#2：网关每请求一线程，账本读写全串行——并发 0 异常、账本可解析。"""

    def test_concurrent_ensure_zero_errors(self):
        d = tempfile.mkdtemp()
        store = sessions.SessionStore(os.path.join(d, "sessions.json"))
        errors = []
        barrier = threading.Barrier(8)

        def worker(i):
            barrier.wait()
            for n in range(100):
                try:
                    store.ensure({"messages": [{"role": "user",
                                                "content": "任务 %d" % i}]})
                except Exception as exc:  # noqa: BLE001
                    errors.append("%s: %s" % (type(exc).__name__, exc))

        ths = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(store.list()), 8)
        with open(os.path.join(d, "sessions.json"), encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)["sessions"]), 8)

    def test_concurrent_mixed_readers(self):
        d = tempfile.mkdtemp()
        store = sessions.SessionStore(os.path.join(d, "sessions.json"))
        seed = store.ensure({"messages": [{"role": "user",
                                           "content": "种子任务"}]})
        errors = []

        def writer():
            for n in range(60):
                try:
                    store.ensure({"messages": [{"role": "user",
                                                "content": "写 %d" % n}]})
                except Exception as exc:  # noqa: BLE001
                    errors.append(type(exc).__name__)

        def reader():
            for _ in range(120):
                try:
                    store.list()
                    store.by_code(seed["code"])
                except Exception as exc:  # noqa: BLE001
                    errors.append(type(exc).__name__)

        ths = ([threading.Thread(target=writer) for _ in range(2)]
               + [threading.Thread(target=reader) for _ in range(3)])
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        self.assertEqual(errors, [])


class TestDeleteNoResurrect(unittest.TestCase):
    """#3：删除先吸收磁盘新记录——对端写过的条目不再被 save() 并集复活。"""

    def test_delete_survives_peer_write(self):
        d = tempfile.mkdtemp()
        for name in ("AUDIT", "POLICY_AUDIT"):
            path = os.path.join(d, name + ".jsonl")
            patch = mock.patch.object(gateway_live, name, path)
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"
        gateway_live.LAST_SESSION["code"] = None

        vault = os.path.join(d, "vault.json")
        t = sym.SymbolTable("e30", vault)
        t.allocate("OldSes", "ip", "10.9.9.9")
        t.save()
        # 对端进程（exec 侧）又写一条并保存：网关 _sig 落后于磁盘
        peer = sym.SymbolTable.load("e30", vault)
        peer.allocate("OldSes", "host", HOSTNAME)
        peer.save()

        store = sessions.SessionStore(os.path.join(d, "sessions.json"))
        store._sessions["k1"] = {"key": "k1", "code": "OldSes", "title": "旧任务",
                                 "created": 1, "last_seen": 2, "calls": 3}
        store._by_code["OldSes"] = "k1"
        store._save()

        ui = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.UIHandler)
        ui.daemon_threads = True
        ui.table = t
        ui.m_backend = None
        ui.sessions = store
        ui.operator_token = "test-operator-token"
        threading.Thread(target=ui.serve_forever, daemon=True).start()
        self.addCleanup(ui.shutdown)
        self.addCleanup(ui.server_close)

        url = "http://127.0.0.1:%d/api/session/delete" % ui.server_address[1]
        code, out = post_json(url, {"code": "OldSes"})
        self.assertEqual(code, 200)
        disk = sym.SymbolTable.load("e30", vault)
        self.assertEqual(disk.records("OldSes"), [])    # 删除不复活
        self.assertIsNone(store.by_code("OldSes"))


class TestDeclassifyCJK(unittest.TestCase):
    """#4：符号正则 ASCII 断言——中文粘写可解引用、回显可掩。"""

    def test_declassify_cjk_glued(self):
        t = sym.SymbolTable("e30")
        masked, _ = rules.mask_text("对%s进行扫描" % ADDR, t, "T")
        self.assertNotEqual(masked, "对%s进行扫描" % ADDR)
        out, used = gateway_live.declassify(t, masked, "T")
        self.assertIn(ADDR, out)                       # 粘写也能解回真值
        self.assertTrue(used)
        self.assertNotEqual(used, [])

    def test_kernel_symbol_re_matches_cjk_glued(self):
        t = sym.SymbolTable("e30")
        masked, _ = rules.mask_text("对%s进行扫描" % ADDR, t, "T")
        hits = kernel.SYMBOL_RE.findall(masked)
        self.assertEqual(len(hits), 1)                 # 回显掩码不再漏粘写符号

    def test_symbol_re_underscore_adjacency_restored(self):
        # 复核二裁决：断言含 `_` 恢复旧边界语义——符号嵌在更大标识符里
        # （ip_abcde_foo / _ip_abcde）不解引用，避免「真值+后缀」的 argv 垃圾
        pat = re.compile(sym.SYMBOL_RE)
        self.assertEqual(pat.findall("ip_abcde_foo _ip_abcde"), [])
        # 完整符号与 CJK 粘写不受影响
        self.assertEqual(pat.findall("看 ip_abcde 的状态"), ["ip_abcde"])
        self.assertEqual(pat.findall("对ip_abcde进行扫描"), ["ip_abcde"])


class TestPreferStructuredPosition(unittest.TestCase):
    """#5：结构化旗标插在程序名之后、子命令之前。"""

    def test_flags_insert_after_program(self):
        self.assertEqual(kernel.prefer_structured(["ip", "addr", "show"]),
                         ["ip", "-j", "-o", "addr", "show"])
        self.assertEqual(kernel.prefer_structured(["journalctl", "-u", "sshd"]),
                         ["journalctl", "-o", "json", "-u", "sshd"])
        # B 自选形态：不改写
        self.assertEqual(kernel.prefer_structured(["ip", "-o", "addr"]),
                         ["ip", "-o", "addr"])
        self.assertEqual(kernel.prefer_structured(["ls", "-la"]), ["ls", "-la"])

    def test_real_ip_exit_zero(self):
        if not shutil.which("ip"):
            self.skipTest("环境无 ip 命令")
        argv = kernel.prefer_structured(["ip", "addr", "show"])
        r = subprocess.run(argv, capture_output=True, timeout=20)
        self.assertEqual(r.returncode, 0)


class TestKbAuditPath(unittest.TestCase):
    """#7：kb 审计行的 path 必须是字符串（mask_text 返回元组要解包）。"""

    def test_kb_audit_path_is_string(self):
        d = tempfile.mkdtemp()
        kb = os.path.join(d, "kb")
        os.makedirs(kb)
        with open(os.path.join(kb, "note.md"), "w", encoding="utf-8") as fh:
            fh.write("背景资料：某主机的说明文字\n")
        os.environ["LESSHELL_KB_DIRS"] = kb
        self.addCleanup(os.environ.pop, "LESSHELL_KB_DIRS", None)
        srv = mcp_server.Server(None, os.path.join(d, "rt"), "T")
        srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "kb",
                               "arguments": {"path": "note.md"}}})
        with open(srv.mcp_audit, encoding="utf-8") as fh:
            rec = json.loads(fh.readlines()[-1])
        self.assertIsInstance(rec["path"], str)
        self.assertEqual(rec["path"], "note.md")


class TestMaskObjEmptyValue(unittest.TestCase):
    """#8：空串/无字母数字值不配位（JSON 路径分支与行式层同款守卫）。"""

    def test_empty_string_not_registered(self):
        t = sym.SymbolTable("e30")
        out = rules.mask_obj({"password": "", "user": "", "note": ""}, t, "T")
        self.assertEqual(out, {"password": "", "user": "", "note": ""})
        self.assertEqual(t.records("T"), [])          # 符号表不污染

    def test_symbol_punctuation_value_not_registered(self):
        t = sym.SymbolTable("e30")
        out = rules.mask_obj({"password": "!!", "token": "---"}, t, "T")
        self.assertEqual(out, {"password": "!!", "token": "---"})
        self.assertEqual(t.records("T"), [])


class TestKnownValuesVersion(unittest.TestCase):
    """#6：缓存键永远取快照时的版本——并发 allocate 后新值必然可见。"""

    def test_known_values_version_key_closes_race(self):
        # 重演新函数体的交错：快照（锁内配对版本）之后、打键之前并发
        # allocate——旧实现会造「新版本号的旧快照」漏掩（历史回归 #6 实测），
        # 新实现打键用快照版本 → 键不匹配 → 下一次必重建含新值
        t = sym.SymbolTable("e30")
        t.allocate("T", "cred", "knownpw1")
        t.known_values("T")                     # 建缓存
        with t._lock:
            version = t._version
            values = sorted({v for (tt, v) in t._by_value if tt == "T"},
                            key=len, reverse=True)
        t.allocate("T", "cred", "Zx9qNoAbilityPw")   # 模拟并发推高版本
        t._kv = (("T", version), values)        # 打键（快照版本）
        self.assertIn("Zx9qNoAbilityPw", t.known_values("T"))

    def test_stage_known_masks_after_allocate(self):
        # 端到端：AC 索引重建，新登记真值立即可掩
        t = sym.SymbolTable("e30")
        rules.mask_text("密码是 firstpw", t, "T")
        rules.mask_text("无关键词的普通文本", t, "T")   # 建 _ac_cache
        t.allocate("T", "cred", "Zx9qNoAbilityPw")
        out, _ = rules.mask_text("密码是 Zx9qNoAbilityPw", t, "T")
        self.assertNotIn("Zx9qNoAbilityPw", out)

    def test_cross_function_interleave_closes_ac_race(self):
        # 复核二（2026-12-05）：stage_known「快照（配 V）→ _known_index（可能读到
        # V+1）」两步之间插入 allocate——E30 只关了函数内窗口，这条锁跨函数交错：
        # 快照前取版本传入 → 交错窗口内键打的是旧快照版本 → 不落缓存、不污染
        # → 下一次 stage_known 重建含新值
        t = sym.SymbolTable("e30")
        t.allocate("T", "cred", "firstpw")
        t.known_values("T")
        with t._lock:                                   # 线程 A：快照段
            version = t._version
            values = [v for v in t.known_values("T") if len(v) >= 4]
        t.allocate("T", "cred", "Zx9qNoAbilityPw")      # 线程 B：V→V+1
        rules._known_index(t, "T", values, version)     # 线程 A：旧快照打传入版本
        cached = getattr(t, "_ac_cache", None)
        if cached is not None:
            self.assertNotEqual(cached[0][1], t._version)  # 旧快照不得占用新版本号
        out, _ = rules.mask_text("密码是 Zx9qNoAbilityPw", t, "T")
        self.assertNotIn("Zx9qNoAbilityPw", out)        # 后续请求正确掩新值

    def test_known_index_key_uses_passed_version(self):
        # 函数契约：缓存键 = 调用方传入的快照版本，不是打键时刻的版本
        t = sym.SymbolTable("e30")
        t.allocate("T", "cred", "firstpw")
        version = t._version
        values = [v for v in t.known_values("T") if len(v) >= 4]
        rules._known_index(t, "T", values, version)
        self.assertEqual(t._ac_cache[0], ("T", version))


class TestFileHygiene(unittest.TestCase):
    """#9/#10：测试文件结构与验收口径数字。"""

    def test_main_block_after_all_classes(self):
        # 历史回归 #9：__main__ 块若在类定义中间，直接运行会静默跳过其后测试
        path = os.path.join(ROOT, "tests", "test_gateway_ui.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        main_pos = src.index('if __name__ == "__main__"')
        last_class = max(m.start() for m in re.finditer(r"^class ", src, re.M))
        self.assertGreater(main_pos, last_class)

    def test_verify_docstring_matches_expected(self):
        with open(os.path.join(ROOT, "verify.py"), encoding="utf-8") as fh:
            head = fh.read(2000)
        self.assertIn(str(verify.EXPECTED_TESTS), head)

    def test_cli_doctor_help_matches_expected(self):
        with open(os.path.join(ROOT, "cli.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn(str(verify.EXPECTED_TESTS), src)


if __name__ == "__main__":
    unittest.main()
