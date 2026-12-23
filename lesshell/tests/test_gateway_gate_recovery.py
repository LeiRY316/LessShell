"""#11/#12 终检闸恢复与误报修复判据锁（历史缺陷回归）。

锁死四件事：
① M 红名单只扫自由文本值，不把工具 schema/结构键名里的怀疑当 Ground Truth；
② 低熵身份常见词（root/admin/demoops）补掩码或告警，不再整请求 422；
③ 终检命中后有一轮确定性补掩码，且不新增 M/L4 调用；
④ 高熵 Known 真值在键名/schema 中仍硬拦，错误面与审计只有原因码和 SHA-256。
"""
from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import m_backend  # noqa: E402
import sym  # noqa: E402
from tests.test_gateway_ui import GatewayBase, post_json  # noqa: E402

TABLE_TRUTH = "Zx9qNoShapePw"


class RegisteringM(m_backend.MBackend):
    """在 propose 期间登记真值但不返回提议：逼出终检补掩码路径。"""

    def __init__(self, table, value, kind="user"):
        self.table = table
        self.value = value
        self.kind = kind
        self.n_propose = 0
        self.n_admit = 0

    def propose(self, raw):
        self.n_propose += 1
        self.table.allocate("chat", self.kind, self.value)
        return [], []

    def admit(self, values):
        self.n_admit += 1
        return None


class TestGateClassification(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("gate-recovery")

    def test_m_red_list_ignores_schema_and_structural_keys(self):
        # M 把协议结构词 function 当 host 提议：旧实现会因 dict 键名/type 值
        # 仍在出网体而 422；现在红名单只扫自由文本值。
        response = json.dumps({"facts": [
            {"text": "function", "kind": "host", "action": "mask"}]})
        payload = {"messages": [{"role": "user", "content": "hi"}],
                   "function": 1,
                   "tools": [{"type": "function", "function": {
                       "name": "exec", "description": "run"}}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "chat", m_backend.MockM(response))
        self.assertEqual(violations, [])
        self.assertEqual(masked["tools"][0]["type"], "function")
        self.assertEqual(masked["tools"][0]["function"]["name"], "exec")
        self.assertGreater(stats["schema_leaves"], 0)

    def test_low_entropy_known_key_warns_without_rejecting(self):
        self.table.allocate("chat", "user", "root")
        masked, violations, stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": "hi"}], "root": 1},
            self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertIn("root", masked)
        self.assertEqual(stats["gate_warning_count"], 1)
        warning = stats["gate_warnings"][0]
        self.assertEqual(warning["reason"], "low_entropy_known_value")
        self.assertEqual(warning["scope"], "structure")
        self.assertEqual(len(warning["sha256"]), 64)
        self.assertNotIn("root", json.dumps(warning))

    def test_low_entropy_credential_word_warns_in_structure(self):
        # 真实 422：表内短凭据 pass 命中结构位 pass-through。低熵短凭据
        # 不再硬拦结构位；自由文本仍由 known 层补掩码。
        self.table.allocate("chat", "cred", "pass")
        masked, violations, stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": "password pass"}],
             "pass-through": 1}, self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertNotIn("password pass", masked["messages"][0]["content"])
        self.assertIn("pass-through", masked)
        self.assertEqual(stats["gate_warning_count"], 1)
        self.assertEqual(stats["gate_warnings"][0]["classification"], "low_entropy")

    def test_low_entropy_schema_enum_stays_intact(self):
        self.table.allocate("chat", "user", "root")
        self.table.allocate("chat", "user", "admin")
        payload = {"messages": [{"role": "user", "content": "hi"}],
                   "tools": [{"type": "function", "function": {
                       "name": "exec", "parameters": {"type": "object",
                       "properties": {"user": {"type": "string",
                       "enum": ["root", "admin"]}}}}}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertEqual(masked["tools"][0]["function"]["parameters"]
                         ["properties"]["user"]["enum"], ["root", "admin"])
        self.assertEqual(stats["gate_warning_count"], 2)

    def test_high_entropy_known_key_still_blocks(self):
        self.table.allocate("chat", "cred", TABLE_TRUTH)
        _masked, violations, stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": "hi"}], TABLE_TRUTH: 1},
            self.table, "chat", None)
        self.assertEqual(violations, [TABLE_TRUTH])
        self.assertEqual(stats["gate_hits"], 1)
        finding = stats["gate_findings"][0]
        self.assertEqual(finding["reason"], "known_truth_residual")
        self.assertEqual(finding["scope"], "structure")
        self.assertNotIn(TABLE_TRUTH, json.dumps(finding))
        self.assertEqual(finding["paths"][0]["where"], "key")
        self.assertNotIn(TABLE_TRUTH, finding["paths"][0]["path"])

    def test_gate_path_locator_redacts_key_substring(self):
        self.table.allocate("chat", "cred", TABLE_TRUTH)
        key = "prefix-" + TABLE_TRUTH + "-suffix"
        _masked, violations, stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": "hi"}], key: 1},
            self.table, "chat", None)
        self.assertEqual(violations, [TABLE_TRUTH])
        paths = stats["gate_findings"][0]["paths"]
        self.assertTrue(paths)
        self.assertNotIn(TABLE_TRUTH, json.dumps(paths))

    def test_known_truth_in_inner_json_key_is_masked(self):
        # 工具输出/模型参数里内嵌 JSON 的键名是数据，不是外层协议键：
        # 已知真值键名直接换符号，不再一路升级成整请求 422。
        truth = "alice@host"
        self.table.allocate("chat", "user", truth)
        symbol = self.table.lookup("chat", truth)[0]
        payload = {"messages": [{"role": "user", "content": json.dumps(
            {truth: "value", "note": "ok"}, ensure_ascii=False)}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "chat", None)
        self.assertEqual(violations, [])
        inner = json.loads(masked["messages"][0]["content"])
        self.assertIn(symbol, inner)
        self.assertNotIn(truth, masked["messages"][0]["content"])
        self.assertEqual(stats["gate_hits"], 0)

    def test_template_field_names_are_not_masked_as_truth(self):
        # password/credential_port 是模板 schema 字段名；即使表里恰好有同名单
        # 凭据，也不能掩键，否则 AI 会写出 cred_xxxxx 代替 password 的结果 JSON。
        self.table.allocate("chat", "cred", "password")
        self.table.allocate("chat", "cred", "credential_port")
        payload = {"messages": [{"role": "user", "content": json.dumps({
            "target_ip": "ip_abc23", "credential_port": 18080,
            "credentials": {"username": "demoops", "password": "cred_abc23"}},
            ensure_ascii=False)}]}
        masked, violations, _stats = gateway_live.mask_payload(
            payload, self.table, "chat", None)
        self.assertEqual(violations, [])
        inner = json.loads(masked["messages"][0]["content"])
        self.assertIn("credential_port", inner)
        self.assertIn("password", inner["credentials"])

    def test_known_truth_in_inner_jsonl_key_is_masked(self):
        truth = "bob@host"
        self.table.allocate("chat", "user", truth)
        symbol = self.table.lookup("chat", truth)[0]
        raw = json.dumps({truth: 1}) + "\n" + json.dumps({"truth": 2})
        masked, violations, _stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": raw}]},
            self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertNotIn(truth, masked["messages"][0]["content"])
        self.assertIn(symbol, masked["messages"][0]["content"])

    def test_known_role_word_is_not_masked(self):
        # role=user 是协议结构值；表里存在 user 这个低熵真值也不能把角色改写。
        self.table.allocate("chat", "user", "user")
        masked, violations, stats = gateway_live.mask_payload(
            {"messages": [{"role": "user", "content": "hi"}]},
            self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertEqual(masked["messages"][0]["role"], "user")
        self.assertGreaterEqual(stats["gate_warning_count"], 1)


class TestGateRecovery(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("gate-recovery")

    def payload(self, text):
        return {"messages": [{"role": "user", "content": text}]}

    def test_new_low_entropy_value_is_remasked_without_second_m_call(self):
        backend = RegisteringM(self.table, "root")
        masked, violations, stats = gateway_live.mask_payload(
            self.payload("run as root now"), self.table, "chat", backend)
        self.assertEqual(violations, [])
        self.assertNotIn("root", masked["messages"][0]["content"])
        self.assertEqual(stats["gate_initial"], 1)
        self.assertEqual(stats["gate_recovered"], 1)
        self.assertEqual(backend.n_propose, 1)
        self.assertEqual(backend.n_admit, 0)

    def test_new_high_entropy_value_is_remasked_without_second_m_call(self):
        backend = RegisteringM(self.table, TABLE_TRUTH, "cred")
        masked, violations, stats = gateway_live.mask_payload(
            self.payload("token " + TABLE_TRUTH), self.table, "chat", backend)
        self.assertEqual(violations, [])
        self.assertNotIn(TABLE_TRUTH, json.dumps(masked))
        self.assertEqual(stats["gate_recovered"], 1)
        self.assertEqual(backend.n_propose, 1)

    def test_three_char_low_entropy_value_warns_instead_of_blocking(self):
        # known 层历史上只掩 >=4 字符；abc 这类三字符身份词走告警，不硬拦。
        self.table.allocate("chat", "user", "abc")
        masked, violations, stats = gateway_live.mask_payload(
            self.payload("owner abc"), self.table, "chat", None)
        self.assertEqual(violations, [])
        self.assertIn("abc", masked["messages"][0]["content"])
        self.assertEqual(stats["gate_warning_count"], 1)
        self.assertEqual(stats["gate_warnings"][0]["classification"], "low_entropy")


class TestGateHTTP(GatewayBase):
    def test_high_entropy_key_422_has_safe_reason_and_audit(self):
        self.table.allocate("chat", "cred", TABLE_TRUTH)
        code, out = post_json(self.d_url, {
            "x_dsgw_target": "chat",
            "messages": [{"role": "user", "content": "hi"}],
            TABLE_TRUTH: 1})
        self.assertEqual(code, 422)
        self.assertEqual(out["error"], "verify_gate")
        self.assertIn("known_truth_residual", out["reasons"])
        self.assertEqual(out["violations"], 1)
        self.assertEqual(len(out["findings"][0]["sha256"]), 64)
        self.assertNotIn(TABLE_TRUTH, json.dumps(out))
        self.assertEqual(len(self.up.received), 0)
        audit = self.audit_lines()[-1]
        self.assertEqual(audit["error"], "verify_gate")
        self.assertNotIn(TABLE_TRUTH, json.dumps(audit))

    def test_dsh_like_skill_catalog_does_not_422(self):
        # 复现 #11 的payload形状：大量工具/skill catalog + SSH 凭据语义。
        self.table.allocate("chat", "user", "root")
        self.table.allocate("chat", "user", "admin")
        response = json.dumps({"facts": [
            {"text": "function", "kind": "host", "action": "mask"},
            {"text": "root", "kind": "user", "action": "mask"},
            {"text": "admin", "kind": "user", "action": "mask"}]})
        self.dgw.m_backend = m_backend.MockM(response)
        tools = [{"type": "function", "function": {
            "name": "tool_%02d" % i, "description": "ssh-clients / aliyun-server",
            "parameters": {"type": "object", "properties": {
                "user": {"type": "string", "enum": ["root", "admin"]}}}}}
                 for i in range(52)]
        code, _out = post_json(self.d_url, {
            "x_dsgw_target": "chat",
            "messages": [{"role": "system",
                          "content": "skill catalog: ssh-clients aliyun-server root admin"},
                         {"role": "user", "content": "登录 VM 读取日志"}],
            "tools": tools})
        self.assertEqual(code, 200)
        sent = json.loads(self.up.received[-1])
        self.assertEqual(len(sent["tools"]), 52)
        self.assertTrue(all(t["type"] == "function" for t in sent["tools"]))
        self.assertEqual(sent["tools"][0]["function"]["name"], "tool_00")

    def test_success_audit_records_safe_low_entropy_warning(self):
        self.table.allocate("chat", "user", "root")
        code, _out = post_json(self.d_url, {
            "x_dsgw_target": "chat",
            "messages": [{"role": "user", "content": "hi"}],
            "root": 1})
        self.assertEqual(code, 200)
        audit = self.audit_lines()[-1]
        self.assertEqual(audit["gate_warning_count"], 1)
        self.assertNotIn("root", json.dumps(audit["gate_warnings"]))


if __name__ == "__main__":
    unittest.main()
