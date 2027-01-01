"""E14 会话管理锁：指纹、会话账本、每会话符号隔离、UI 增删改、[ws:] 标记。"""
from __future__ import annotations

import json
import os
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
import sessions  # noqa: E402
import sym  # noqa: E402
from tests.test_gateway_ui import MockUp, get_json, post_json  # noqa: E402

IP = "10.20.0.10"
SYS = "你是渗透测试助手，遵守授权边界。"


def msgs(*user_texts, system=SYS):
    out = [{"role": "system", "content": system}]
    for text in user_texts:
        out.append({"role": "user", "content": text})
    return out


def responses_input(*user_texts, system=SYS):
    out = [{"role": "system", "content": system}]
    for text in user_texts:
        out.append({"role": "user", "content": [{"type": "input_text", "text": text}]})
    return out


class TestFingerprint(unittest.TestCase):
    def test_stable_across_turns(self):
        first = sessions.fingerprint({"messages": msgs("任务A：扫段")})
        later = sessions.fingerprint({"messages": msgs("任务A：扫段") + [
            {"role": "assistant", "content": "好的"},
            {"role": "user", "content": "继续"}]})
        self.assertEqual(first, later)          # 同一对话每轮稳定

    def test_different_task_diverges(self):
        a = sessions.fingerprint({"messages": msgs("任务A")})
        b = sessions.fingerprint({"messages": msgs("任务B")})
        self.assertNotEqual(a, b)

    def test_empty_payload_adhoc(self):
        self.assertEqual(sessions.fingerprint({}), "adhoc")


class TestFingerprintStability(unittest.TestCase):
    """E14 残项根治锁（2026-11-25）：指纹只哈希首条任务消息——system 首条随
    设置写入/工具面变化改写不再换工作区（keaPWu→V9j3Vm→qYpdyS 三代换代的根因）。"""

    def test_system_change_does_not_fork_session(self):
        a = sessions.fingerprint({"messages": msgs("任务X：扫段", system="sys v1")})
        b = sessions.fingerprint(
            {"messages": msgs("任务X：扫段", system="sys v2 工具面 +1")})
        self.assertEqual(a, b)                  # 根治锁：工具面漂移不再孤儿化工作区

    def test_injection_user_message_still_skipped(self):
        injected = sessions.fingerprint({"messages": [
            {"role": "system", "content": SYS},
            {"role": "user", "content": "Current runtime context. This snapshot..."},
            {"role": "user", "content": "任务X"}]})
        clean = sessions.fingerprint({"messages": msgs("任务X")})
        self.assertEqual(injected, clean)

    def test_no_task_message_adhoc(self):
        self.assertEqual(sessions.fingerprint(
            {"messages": [{"role": "system", "content": SYS}]}), "adhoc")

    def test_same_opening_text_merges_sessions(self):
        # 边界明写（所有者裁定方向「只哈希任务消息」的语义代价）：
        # 同开场任务文本的两个对话并成一个工作区——同任务=同区，符号延续可用；
        # 要新工作区就换任务措辞。
        a = sessions.fingerprint({"messages": msgs("任务X")})
        b = sessions.fingerprint({"messages": msgs("任务X")})
        self.assertEqual(a, b)

    def test_compaction_auto_check_is_internal(self):
        payload = {"messages": [
            {"role": "user", "content": "This is an automatically generated check. Continue."},
        ]}
        self.assertTrue(sessions.is_internal(payload))

    def test_responses_input_fingerprint_is_stable(self):
        first = sessions.fingerprint({"input": responses_input("任务X：扫段")})
        later = sessions.fingerprint({"input": responses_input("任务X：扫段") + [
            {"role": "assistant", "content": [{"type": "output_text", "text": "好的"}]},
            {"role": "user", "content": [{"type": "input_text", "text": "继续"}]},
        ]})
        self.assertEqual(first, later)
        self.assertNotEqual(first, sessions.fingerprint({"input": responses_input("任务Y")}))

    def test_responses_title_skips_injected_user_items(self):
        items = responses_input(
            "Current runtime context. This snapshot supersedes earlier runtime-context snapshots.",
            "任务X：扫 10.20.0.10")
        self.assertFalse(sessions.is_internal({"input": items}))
        self.assertEqual(sessions.title_of(items), "任务X：扫 10.20.0.10")


class TestSessionStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-sess-")
        self.path = os.path.join(self.tmp, "sessions.json")
        self.store = sessions.SessionStore(self.path)

    def test_ensure_creates_and_persists(self):
        s = self.store.ensure({"messages": msgs("任务A")})
        self.assertEqual(len(s["code"]), 6)
        self.assertEqual(s["calls"], 1)
        again = sessions.SessionStore(self.path)     # 重启恢复
        self.assertIsNotNone(again.by_code(s["code"]))
        self.assertEqual(len(again.list()), 1)

    def test_calls_increment_and_same_code(self):
        a = self.store.ensure({"messages": msgs("任务A")})
        b = self.store.ensure({"messages": msgs("任务A")})
        self.assertEqual(a["code"], b["code"])
        self.assertEqual(self.store.by_code(a["code"])["calls"], 2)

    def test_title_set_once(self):
        s = self.store.ensure({"messages": msgs("任务A")})
        self.store.set_title(s["code"], "第一次")
        self.store.set_title(s["code"], "第二次")
        self.assertEqual(self.store.by_code(s["code"])["title"], "第一次")


class GatewaySessionBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-sess-gw-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        self.policy_audit = os.path.join(self.tmp, "policy_audit.jsonl")
        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "POLICY_AUDIT", self.policy_audit),
                mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH",
                                  os.path.join(self.tmp, "no-such.toml")),
                mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", None)):
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"

        self.table = sym.SymbolTable("sess-secret")
        self.store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))

        self.up = ThreadingHTTPServer(("127.0.0.1", 0), MockUp)
        self.up.daemon_threads = True
        self.up.received = []
        up_patch = mock.patch.object(
            gateway_live, "UPSTREAM",
            "http://127.0.0.1:%d" % self.up.server_address[1])
        up_patch.start()
        self.addCleanup(up_patch.stop)

        self.dgw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.dgw.daemon_threads = True
        self.dgw.table = self.table
        self.dgw.m_backend = None
        self.dgw.sessions = self.store
        self.d_url = "http://127.0.0.1:%d/chat/completions" % self.dgw.server_address[1]

        self.ui = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.UIHandler)
        self.ui.daemon_threads = True
        self.ui.table = self.table
        self.ui.m_backend = None
        self.ui.sessions = self.store
        self.ui.operator_token = "test-operator-token"
        self.ui_url = "http://127.0.0.1:%d" % self.ui.server_address[1]

        for srv in (self.up, self.dgw, self.ui):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            self.addCleanup(srv.server_close)

    def chat(self, *user_texts, system=SYS):
        code, _ = post_json(self.d_url, {"model": "glm-5.3-flash",
                                         "messages": msgs(*user_texts, system=system)})
        self.assertEqual(code, 200)
        return code

    def post_messages(self, messages):
        code, _ = post_json(self.d_url, {"model": "glm-5.3-flash",
                                         "messages": messages})
        self.assertEqual(code, 200)
        return code

    def audit_last(self):
        with open(self.audit, encoding="utf-8") as fh:
            return json.loads(fh.readlines()[-1])

    def sessions_list(self):
        return get_json(self.ui_url + "/api/sessions")[1]


class TestSessionFlow(GatewaySessionBase):
    def test_session_created_and_audited(self):
        self.chat("对192.0.2.50做渗透测试")
        line = self.audit_last()
        self.assertEqual(len(line["session"]), 6)
        data = self.sessions_list()
        self.assertEqual(data["sessions"][0]["code"], line["session"])
        self.assertEqual(data["current"], line["session"])

    def test_workspace_marker_stamped(self):
        self.chat("对192.0.2.50做渗透测试")
        body = json.loads(self.up.received[-1])
        content = body["messages"][-1]["content"]
        code = self.audit_last()["session"]
        self.assertIn("[ws:" + code + "]", content)     # B 拿到工作区码
        self.assertNotIn("192.0.2.50", content)      # 真值仍被过滤

    def test_two_sessions_isolated(self):
        self.chat("任务A：扫 10.20.0.10")
        a = self.audit_last()["session"]
        self.chat("任务B：扫 10.20.0.10")
        b = self.audit_last()["session"]
        self.assertNotEqual(a, b)
        rows_a = get_json(self.ui_url + "/api/session?code=" + a)[1]["rows"]
        rows_b = get_json(self.ui_url + "/api/session?code=" + b)[1]["rows"]
        sym_a = next(r["symbol"] for r in rows_a if r["value"] == IP)
        sym_b = next(r["symbol"] for r in rows_b if r["value"] == IP)
        self.assertNotEqual(sym_a, sym_b)                # 同值不同会话 → 不同符号

    def test_session_edit_add_and_delete(self):
        self.chat("任务A")
        code = self.audit_last()["session"]
        code2, out = post_json(self.ui_url + "/api/session/edit",
                               {"code": code, "action": "add",
                                "kind": "cred", "value": "hunter2-secret"})
        self.assertEqual(code2, 200)
        symbol = out["symbol"]
        rows = get_json(self.ui_url + "/api/session?code=" + code)[1]["rows"]
        self.assertTrue(any(r["symbol"] == symbol and r["value"] == "hunter2-secret"
                            for r in rows))
        code3, out2 = post_json(self.ui_url + "/api/session/edit",
                                {"code": code, "action": "delete", "symbol": symbol})
        self.assertEqual(code3, 200)
        rows = get_json(self.ui_url + "/api/session?code=" + code)[1]["rows"]
        self.assertFalse(any(r["symbol"] == symbol for r in rows))
        with open(self.policy_audit, encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual([e["action"] for e in events], ["add", "delete"])

    def test_edit_unknown_session_404(self):
        code, _ = post_json(self.ui_url + "/api/session/edit",
                            {"code": "zzzzzz", "action": "add",
                             "kind": "ip", "value": IP})
        self.assertEqual(code, 404)

    def test_internal_request_not_listed_as_session(self):
        # DSH 的会话标题生成是内部 LLM 调用：照常过滤，但不该出现在会话列表
        self.post_messages([
            {"role": "system", "content": SYS},
            {"role": "user",
             "content": "Generate the session title from this JSON array of human messages: []"}])
        self.assertEqual(self.sessions_list()["sessions"], [])
        self.assertIsNone(self.audit_last()["session"])   # 审计仍是匿名流量

    def test_title_skips_runtime_context_injection(self):
        # DSH 每轮把 runtime context 作为 user 消息注入——标题要取真任务文本
        self.post_messages([
            {"role": "system", "content": SYS},
            {"role": "user", "content": "任务X：扫 10.20.0.10"},
            {"role": "user",
             "content": "Current runtime context. This snapshot supersedes earlier..."}])
        data = self.sessions_list()
        title = data["sessions"][0]["title"]
        self.assertTrue(title.startswith("任务X：扫 "))     # 真任务文本，不是注入行
        self.assertNotIn("10.20.0.10", title)                # 标题存脱敏版（不囤真值）
        self.assertNotIn("runtime context", title)
        # 同一对话追加更多注入消息仍归同一会话
        self.post_messages([
            {"role": "system", "content": SYS},
            {"role": "user", "content": "任务X：扫 10.20.0.10"},
            {"role": "user", "content": "Time sampled while preparing turn 9, step 1"}])
        self.assertEqual(len(self.sessions_list()["sessions"]), 1)

    def test_audit_filter_by_session(self):
        self.chat("任务A")
        code_a = self.audit_last()["session"]
        self.chat("任务B")
        code_b = self.audit_last()["session"]
        rows = get_json(self.ui_url + "/api/audit?limit=50&session=" + code_a)[1]["rows"]
        self.assertTrue(rows)
        self.assertTrue(all(r.get("session") == code_a for r in rows))
        self.assertNotIn("session", [r.get("session") == code_b for r in rows])

    def test_edit_rejects_bad_kind(self):
        self.chat("任务A")
        code = self.audit_last()["session"]
        code2, _ = post_json(self.ui_url + "/api/session/edit",
                             {"code": code, "action": "add",
                              "kind": "nonsense", "value": "x"})
        self.assertEqual(code2, 400)


if __name__ == "__main__":
    unittest.main()
