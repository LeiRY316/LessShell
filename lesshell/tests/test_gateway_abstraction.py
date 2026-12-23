"""E29 网关抽象化第一刀判据锁（网关抽象化讨论 §4 切法 E-a/E-b）。

上一代假抽象的教训（讨论稿 §1）：mask_payload 押 OpenAI 字段枚举——漏枚举
字段静默出网（tools[] 的道今天就开着）、复核闸只扫 walked bodies；路由
静默落第一个上游；一切 POST 重写成 /chat/completions。

判据（讨论稿 §4）：
① tools[]/未知字段埋真值 → 出网 0；
② 终检闸对键名等 walk 不改写位兜底（422，不静默放行）；
③ 路由不明 route_unknown 显式拒绝，不再误路由；
④ route 级档位表驱动（[route_mode]）——「只对某些模型过滤」是表里一行；
⑤ E26 预算语义不回归（≤1 propose + ≤1 admit/请求）；
⑥ 大体积地板不破（674KB 含终检 <3s）。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import pipeline  # noqa: E402
import sym  # noqa: E402
import upstreams  # noqa: E402
from tests.test_gateway_batch import CountingM, big_payload  # noqa: E402
from tests.test_gateway_ui import GatewayBase, MockUp, post_json  # noqa: E402
from tests.test_upstreams import write_toml  # noqa: E402

IP = "10.30.0.99"
KV_PASS = "P@ss5shape!"
TABLE_TRUTH = "Zx9qNoShapePw"   # 无形状、无键值形态：只有表内回扫/终检闸认识


class TestProtocolBlindWalk(unittest.TestCase):
    """走查全量化（协议盲）：字段枚举 → JSON 值树全量叶。"""

    def setUp(self):
        self.table = sym.SymbolTable("e28-secret")

    def blob(self, masked):
        return json.dumps(masked, ensure_ascii=False)

    def test_tools_description_truth_masked(self):
        # 上一代实锤的道：tools[].description 不在走查里，埋真值静默出网
        payload = {
            "model": "glm-5.3-flash",
            "messages": [{"role": "user", "content": "按工具说明执行"}],
            "tools": [{"type": "function", "function": {
                "name": "exec",
                "description": "在 10.30.0.99 上执行命令，密码 P@ss5shape!",
                "parameters": {"type": "object"}}}],
        }
        masked, violations, _stats = gateway_live.mask_payload(
            payload, self.table, "E29", None)
        self.assertEqual(violations, [])
        blob = self.blob(masked)
        self.assertNotIn(IP, blob)
        self.assertNotIn(KV_PASS, blob)

    def test_unknown_nested_field_truth_masked(self):
        # 漏枚举的下一个候选：协议演进/宿主私货字段（vendor 元数据）埋真值
        payload = {
            "model": "glm-5.3-flash",
            "messages": [{"role": "user", "content": "hi"}],
            "vendor_extra": {"note": "入口 10.30.0.99，密码 P@ss5shape!",
                             "list": ["跳板 10.30.0.99"]},
        }
        masked, violations, _stats = gateway_live.mask_payload(
            payload, self.table, "E29", None)
        self.assertEqual(violations, [])
        blob = self.blob(masked)
        self.assertNotIn(IP, blob)
        self.assertNotIn(KV_PASS, blob)

    def test_model_leaf_typical_name_survives(self):
        # 「不要自己把自己玩死」回归锁：典型模型名不带真值形态，路由位原样
        # 出网——掩了 model 上游就不认了。真值形状的模型名属于 fail-closed
        # 语义（上游显式拒绝），不在本判据内。
        payload = {"model": "glm-5.3-flash",
                   "messages": [{"role": "user", "content": "hi"}]}
        masked, violations, _stats = gateway_live.mask_payload(
            payload, self.table, "E29", None)
        self.assertEqual(violations, [])
        self.assertEqual(masked["model"], "glm-5.3-flash")

    def test_enum_leaf_masked_too(self):
        # 枚举叶（role/type）只是 M 预算位，不是安全豁免：藏真值照样掩
        payload = {"model": "glm-5.3-flash",
                   "messages": [{"role": "user 在 10.30.0.99 上",
                                 "content": "hi"}]}
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E29", None)
        self.assertEqual(violations, [])
        self.assertGreaterEqual(stats["enum_leaves"], 1)
        self.assertNotIn(IP, self.blob(masked))

    def test_collect_leaves_classifies_enums(self):
        # 分类器单元：role 进 enum 桶、content 进自由文本桶、标量跳过
        node = {"messages": [{"role": "user", "content": "hi", "n": 3}],
                "tool_calls": [{"type": "function"}]}
        edits, enum_edits = pipeline.collect_leaves(node)
        self.assertEqual([raw for raw, _s in edits], ["hi"])
        self.assertEqual(sorted(raw for raw, _s in enum_edits),
                         ["function", "user"])

    def test_budget_unchanged_with_full_leaves(self):
        # 全量叶后部件更多，E26 批处理预算不破：仍 ≤1 propose + ≤1 admit
        payload = big_payload()
        payload["tools"] = [{"type": "function", "function": {
            "name": "exec", "description": "工具说明若干",
            "parameters": {"type": "object"}}}]
        backend = CountingM()
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "E26", backend)
        self.assertEqual(violations, [])
        self.assertEqual(backend.n_propose, 1)
        self.assertEqual(backend.n_admit, 1)
        self.assertGreaterEqual(stats["enum_leaves"], 242)   # role 件分类不计 M

    def test_offline_floor_with_gate_under_3s(self):
        # 674KB 级含终检闸的地板：确定性层线性 + 闸的 str 预筛 C 速度
        payload = big_payload(n_echo=240, echo_size=800)
        blob = json.dumps(payload, ensure_ascii=False).encode()
        self.assertGreater(len(blob), 600_000)
        t0 = time.perf_counter()
        masked, violations, _stats = gateway_live.mask_payload(
            payload, self.table, "E26", None)
        dt = time.perf_counter() - t0
        self.assertEqual(violations, [])
        self.assertLess(dt, 3.0, "含终检闸的出网地板不该超过秒级：%.2fs" % dt)


class TestFinalGate(unittest.TestCase):
    """整体终检闸：对序列化出网体做零真值底线检查。"""

    def setUp(self):
        self.table = sym.SymbolTable("e28-gate")
        self.table.allocate("E29", "cred", TABLE_TRUTH)

    def test_gate_catches_known_truth(self):
        bad = pipeline.final_gate(
            "看这串 " + TABLE_TRUTH + " 裸不裸", [], self.table, "E29")
        self.assertEqual(bad, [TABLE_TRUTH])

    def test_gate_word_boundary_substring_not_hit(self):
        # 词内不算出现（与 verify_gate/known 层同一套边界语义）
        bad = pipeline.final_gate(
            "xx" + TABLE_TRUTH + "yy" + TABLE_TRUTH[1:], [], self.table, "E29")
        self.assertEqual(bad, [])

    def test_gate_red_list_catches(self):
        bad = pipeline.final_gate(
            "残料 " + TABLE_TRUTH, [TABLE_TRUTH], self.table, "OTHER")
        self.assertEqual(bad, [TABLE_TRUTH])


class TestKeyNameGate(GatewayBase):
    """闸兜底集成：dict 键名 walk 不改写（键名是协议语义位），键名藏表内
    真值 → 终检闸抓住 → 422。掩码不覆盖键名是显式设计，静默放行才是 bug。"""

    def test_key_name_truth_rejected_at_gate(self):
        # 键名是协议语义位，walk 不改写；表内真值藏进键名 → 终检闸兜底。
        # x_dsgw_target 显式指定工作区：闸按请求 target 扫表（会话隔离语义）
        self.table.allocate("chat", "cred", TABLE_TRUTH)
        code, out = post_json(
            self.d_url,
            {"x_dsgw_target": "chat",
             "messages": [{"role": "user", "content": "hi"}], TABLE_TRUTH: 1})
        self.assertEqual(code, 422)
        self.assertEqual(out.get("error"), "verify_gate")
        self.assertEqual(len(self.up.received), 0)   # 拒绝时零字节出网

    def test_normal_payload_passes_gate(self):
        # 对照：正常请求不被闸误杀（可用性回归）
        code, _out = post_json(self.d_url, {
            "model": "glm-5.3-flash",
            "messages": [{"role": "user", "content": "正常任务文本"}]})
        self.assertEqual(code, 200)
        self.assertEqual(len(self.up.received), 1)


class RouteBase(unittest.TestCase):
    """路由集成底座：mock 上游 + 无 default 路由表的网关。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-e28-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", None)):
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"

        self.up_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUp)
        self.up_srv.daemon_threads = True
        self.up_srv.received = []
        threading.Thread(target=self.up_srv.serve_forever, daemon=True).start()
        self.addCleanup(self.up_srv.shutdown)
        self.addCleanup(self.up_srv.server_close)

        self.table = sym.SymbolTable("e28-route")
        self.dgw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.dgw.daemon_threads = True
        self.dgw.table = self.table
        self.dgw.m_backend = None
        threading.Thread(target=self.dgw.serve_forever, daemon=True).start()
        self.addCleanup(self.dgw.shutdown)
        self.addCleanup(self.dgw.server_close)
        self.d_url = "http://127.0.0.1:%d" % self.dgw.server_address[1]

    def set_toml(self, text):
        path = write_toml(text)
        patch = mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH", path)
        patch.start()
        self.addCleanup(patch.stop)
        return path

    def chat(self, model, text="hi", path="/chat/completions"):
        return post_json("http://127.0.0.1:%d%s" % (
            self.dgw.server_address[1], path),
            {"model": model, "messages": [{"role": "user", "content": text}]})

    def last_audit(self):
        with open(self.audit, encoding="utf-8") as fh:
            return json.loads(fh.readlines()[-1])


NO_DEFAULT_TOML = """
[upstreams.a]
base_url = "http://127.0.0.1:%d"
api_key_env = "K"

[route]
"glm-" = "a"
"""


class TestRouteUnknown(RouteBase):
    """判据③：路由不明是显式错误（route_unknown），不静默误路由。"""

    def setUp(self):
        super().setUp()
        self.set_toml(NO_DEFAULT_TOML % self.up_srv.server_address[1])

    def test_unknown_model_rejected_not_misrouted(self):
        code, out = self.chat("mystery-model")
        self.assertEqual(code, 422)
        self.assertEqual(out.get("error"), "route_unknown")
        self.assertEqual(len(self.up_srv.received), 0)   # 零误路由

    def test_known_prefix_still_routes(self):
        code, _out = self.chat("glm-x")
        self.assertEqual(code, 200)
        self.assertEqual(len(self.up_srv.received), 1)

    def test_unknown_endpoint_404(self):
        # 判据（§1）：一切 POST 静默重写成 /chat/completions 的死法不再有
        code, out = self.chat("glm-x", path="/v1/embeddings")
        self.assertEqual(code, 404)
        self.assertEqual(out.get("error"), "unknown_endpoint")
        self.assertEqual(len(self.up_srv.received), 0)

    def test_models_endpoint_route_unknown_without_default(self):
        # /models 无 default 同样显式拒绝（宿主校验配置要显式设 default）
        url = "http://127.0.0.1:%d/models" % self.dgw.server_address[1]
        try:
            urllib.request.urlopen(url, timeout=5)
            self.fail("应 422")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 422)
            exc.close()


ROUTE_MODE_TOML = """
[upstreams.a]
base_url = "http://127.0.0.1:%d"
api_key_env = "K"

[route]
default = "a"
"glm-" = "a"

[route_mode."glm-"]
mode = "pass-through"
"""


class TestRouteMode(RouteBase):
    """判据④：route 级档位表驱动——「网关只对某些模型过滤」从硬编码事实
    变成表里一行（显式旁路、留痕，与全局 pass-through 同一哲学）。"""

    def setUp(self):
        super().setUp()
        self.set_toml(ROUTE_MODE_TOML % self.up_srv.server_address[1])

    def test_route_passthrough_bytes_untouched_and_audited(self):
        code, _out = self.chat("glm-x", "连接 10.30.0.99 看看")
        self.assertEqual(code, 200)
        sent = self.up_srv.received[0].decode()
        self.assertIn(IP, sent)                      # 显式旁路：字节原样
        line = self.last_audit()
        self.assertEqual(line["mode"], "pass-through")   # 旁路留痕
        self.assertEqual(line["upstream"], "a")

    def test_unrouted_model_inherits_global_mask_on(self):
        # 无档位的模型继承全局档（mask-on）——真值不裸
        code, _out = self.chat("other-model", "连接 10.30.0.99 看看")
        self.assertEqual(code, 200)
        sent = self.up_srv.received[0].decode()
        self.assertNotIn(IP, sent)
        line = self.last_audit()
        self.assertEqual(line["mode"], "mask-on")

    def test_bad_mode_value_rejected_at_load(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test"\n'
                '[route]\n"glm-" = "a"\n'
                '[route_mode."glm-"]\nmode = "yolo"\n'))

    def test_route_mode_for_unknown_prefix_rejected(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test"\n'
                '[route]\n"glm-" = "a"\n'
                '[route_mode."zz-"]\nmode = "pass-through"\n'))


if __name__ == "__main__":
    unittest.main()
