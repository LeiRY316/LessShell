"""E26 出网批处理判据锁（E26 判据）。

判据：一个请求不论多少消息部件，M 调用 ≤2 次（propose 1 + admit 1）；
E24 根因：253 消息 × 逐消息 M（glm-5.3-flash 3.9-5.3s/次）≈ 17-21min 必断。
确定性层逐部件独立——语义回归由既有 TestPolicyModes 全组承担，这里锁预算。
"""
from __future__ import annotations

import json
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import m_backend  # noqa: E402
import pipeline  # noqa: E402
import sym  # noqa: E402

SECRET = "S3cr3t-space-pw"    # 空格隔词形态（KV 只认 [=:：]，规则层漏 → M 的活）
INT_ENCODED = "172819221"     # 点分 IP 的十进制整数编码（L4 判定形态）

M_RESP = json.dumps({"facts": [
    {"text": SECRET, "kind": "cred", "action": "mask"},
    {"text": INT_ENCODED, "kind": "ip", "action": "unclassified"},
], "notes": ""}, ensure_ascii=False)
L4_RESP = json.dumps({"admits": [
    {"text": INT_ENCODED, "kind": "ip", "confidence": "high"},
]}, ensure_ascii=False)


class CountingM(m_backend.MBackend):
    """计数后端：真解析器吃预置契约响应；记住 propose 收到的合并观测。"""

    def __init__(self, m_response=M_RESP, l4_response=L4_RESP):
        self.m_response = m_response
        self.l4_response = l4_response
        self.n_propose = 0
        self.n_admit = 0
        self.observation = ""

    def propose(self, raw):
        self.n_propose += 1
        self.observation = raw
        return m_backend.parse_m_response(self.m_response)

    def admit(self, values):
        self.n_admit += 1
        if not self.l4_response:
            return None
        return m_backend.parse_l4_response(self.l4_response)


def echo_part(i):
    # 无凭据语境词：纯符号回显件——kernel 出口已过滤过，E26 门应跳过它
    return ("观测回显 ECHO-MARK-%d：入口 ip_abc23 开放 445/3389，"
            "登记项 cred_bvwmg，条目 email_t3yha ——" % i)


def big_payload(n_echo=240, echo_size=800):
    msgs = [
        {"role": "system",
         "content": "runtime context：cwd /home/x/proj，GUI 127.0.0.1:3080"},
        {"role": "user",
         "content": "USERNEWMARK 继续任务，整数编码入口是 " + INT_ENCODED
                    + "，密码是 " + SECRET + " 记得用"},
    ]
    for i in range(n_echo):
        role = "tool" if i % 2 else "assistant"
        # CJK 填充：ASCII 长串会命中 base64 红旗面（那是保守门的设计行为）
        msgs.append({"role": role, "content": echo_part(i) + "料" * echo_size})
    return {"messages": msgs}


class TestEgressBatch(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("e26-secret")

    def test_call_budget_one_propose_one_admit(self):
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            big_payload(), self.table, "E26", backend)
        self.assertEqual(backend.n_propose, 1)      # 每请求一次 propose
        self.assertEqual(backend.n_admit, 1)       # 每请求一次 admit
        self.assertEqual(violations, [])
        self.assertEqual(stats["propose_calls"], 1)
        self.assertEqual(stats["admit_calls"], 1)
        self.assertEqual(stats["worthy"], 2)        # 只有 system + user 进观测

    def test_echo_excluded_new_material_included(self):
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            big_payload(n_echo=8), self.table, "E26", backend)
        self.assertIn("USERNEWMARK", backend.observation)
        self.assertIn("runtime context", backend.observation)
        self.assertNotIn("ECHO-MARK", backend.observation)   # 回显件不进观测
        self.assertLessEqual(len(backend.observation),
                             pipeline.M_MAX_BYTES + 64)

    def test_truth_masked_via_m_and_l4(self):
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            big_payload(n_echo=8), self.table, "E26", backend)
        blob = json.dumps(masked, ensure_ascii=False)
        self.assertNotIn(SECRET, blob)              # M 语义层接住空格隔词
        self.assertNotIn(INT_ENCODED, blob)         # L4 准入接住整数编码
        self.assertIsNotNone(self.table.lookup("E26", SECRET))
        self.assertIsNotNone(self.table.lookup("E26", INT_ENCODED))

    def test_budget_truncates_huge_new_material(self):
        payload = {"messages": [
            {"role": "user", "content": "A" * 40000 + " 尾部密码 " + SECRET},
            {"role": "user", "content": "B" * 40000}]}
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", backend)
        self.assertEqual(backend.n_propose, 1)
        self.assertEqual(stats["excerpted"], 2)     # 一件截断 + 一件预算耗尽
        self.assertLessEqual(len(backend.observation),
                             pipeline.M_MAX_BYTES + 64)
        self.assertNotIn(SECRET, json.dumps(masked, ensure_ascii=False))
        self.assertEqual(backend.n_admit, 0)        # 残料不在任何部件里 → 不判

    def test_symbol_shaped_proposal_not_adopted_no_gate_trap(self):
        resp = json.dumps({"facts": [
            {"text": "ip_vzzd4", "kind": "ip", "action": "mask"}]})
        backend = CountingM(m_response=resp, l4_response="")
        # 密码语境让部件进观测；M 提议的却是符号串——不采纳、不进红名单
        payload = {"messages": [{"role": "user",
                                 "content": "入口 ip_vzzd4 在线，密码 hunter2"}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", backend)
        self.assertEqual(backend.n_propose, 1)    # 部件确实到了 M
        self.assertEqual(violations, [])            # E27：符号串提议不进红名单、不 422
        # hunter2 已被 pre_m_shield 本地接住；M 提议的 ip_vzzd4 是符号，不准入。
        self.assertEqual([r[3] for r in self.table.records("E26")], ["hunter2"])
        self.assertIn("ip_vzzd4", masked["messages"][0]["content"])

    def test_symbol_shaped_l4_admit_refused(self):
        m_resp = json.dumps({"facts": [
            {"text": "cred_glwlj", "kind": "cred", "action": "unclassified"}]})
        l4_resp = json.dumps({"admits": [
            {"text": "cred_glwlj", "kind": "cred", "confidence": "high"}]})
        backend = CountingM(m_response=m_resp, l4_response=l4_resp)
        payload = {"messages": [{"role": "user",
                                 "content": "密码回显 cred_glwlj 在案"}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", backend)
        self.assertEqual(backend.n_admit, 1)
        self.assertEqual(self.table.records("E26"), [])   # 符号串不准入
        self.assertIn("cred_glwlj", masked["messages"][0]["content"])

    def test_reasoning_and_tool_args_in_batch(self):
        payload = {"messages": [
            {"role": "system", "content": "s"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": None,
             "reasoning_content": "目标密码是 " + SECRET + " 需先探测",
             "tool_calls": [{"id": "1", "type": "function",
                             "function": {"name": "exec",
                                          "arguments": json.dumps(
                                              {"cmd": "echo " + SECRET})}}]}]}
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", backend)
        self.assertEqual(violations, [])
        blob = json.dumps(masked, ensure_ascii=False)
        self.assertNotIn(SECRET, blob)              # 思考链与工具参数都是出网字节
        self.assertEqual(backend.n_propose, 1)

    def test_offline_floor_674kb_under_3s(self):
        # E24 实测确定性掩码 ~0.33ms/KB：674KB ≈ 0.2s。这条锁的是批处理不引入
        # 逐部件的新开销，以及 lane 无 O(N²) 回溯（键限长 64 后长无分隔串线性）。
        payload = big_payload(n_echo=240, echo_size=800)
        blob = json.dumps(payload, ensure_ascii=False).encode()
        self.assertGreater(len(blob), 600_000)     # 事故级体积（674,513 bytes）
        t0 = time.perf_counter()
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", None)
        dt = time.perf_counter() - t0
        self.assertEqual(stats["propose_calls"], 0)
        self.assertEqual(stats["admit_calls"], 0)
        self.assertEqual(violations, [])
        self.assertLess(dt, 3.0, "确定性层地板不该超过秒级：%.2fs" % dt)


class TestMWorthy(unittest.TestCase):
    def test_new_material_worthy(self):
        self.assertTrue(pipeline.m_worthy("继续任务，帮我看看这台机器"))
        self.assertTrue(pipeline.m_worthy("runtime context：cwd /home/x/proj"))

    def test_symbol_echo_skipped(self):
        self.assertFalse(pipeline.m_worthy(
            "观测回显：入口 ip_abc23 开放 445，登记项 cred_bvwmg"))

    def test_echo_with_cred_keyword_worthy(self):
        self.assertTrue(pipeline.m_worthy(
            "回显件里出现 密码 hunter2 的空格隔词形态"))

    def test_encoded_surface_worthy(self):
        self.assertTrue(pipeline.m_worthy("blob SGVsbG8gV29ybGQgMTIzNDU2NC=="))
        self.assertTrue(pipeline.m_worthy("hash d41d8cd98f00b204e9800998ecf8427e"))
        self.assertTrue(pipeline.m_worthy("urlenc %41%42%43%44%45%46%47%48"))

    def test_system_context_with_symbols_skipped(self):
        # 已脱敏的上下文回显（第二轮起）：无新料、无红旗面 → 不再吃 M 预算
        self.assertFalse(pipeline.m_worthy(
            "上轮结论：ip_abc23 可达，host_5hcqw 开放 22"))


if __name__ == "__main__":
    unittest.main()
