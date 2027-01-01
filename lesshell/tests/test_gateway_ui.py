"""E9 产品壳判据锁（产品壳判据 §5）。

覆盖：三态切换留痕 / pass-through 原样+照记 / mask-on 回归 / declassify 留痕与
fail-closed / T9 双视图哈希一致与零真值日志 / 操作员面只绑回环 / 网关 422 复核闸路径。
全部走真 HTTP（mock 上游 + 回环双面），不 mock Handler 内部。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import dsh_projects  # noqa: E402
import m_backend  # noqa: E402
import sessions  # noqa: E402
import sym  # noqa: E402

IP = "10.20.0.10"
PASS = "S3cr3t!2026"
OPERATOR_TOKEN = "test-operator-token"


class MockUp(BaseHTTPRequestHandler):
    """mock 上游：收下出网体，回一个最小 completion；/models 透传应答。"""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.server.received.append(self.rfile.read(n))
        data = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.received.append(self.path.encode())
        data = json.dumps({"data": [{"id": "glm-5.3-flash"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def post_json(url, payload, timeout=10, operator_token=OPERATOR_TOKEN):
    body = json.dumps(payload).encode()
    headers = {"content-type": "application/json"}
    if operator_token:
        headers["x-lesshell-operator-token"] = operator_token
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def get_json(url, timeout=10, operator_token=OPERATOR_TOKEN):
    headers = {"x-lesshell-operator-token": operator_token} if operator_token else {}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read() or b"{}")


class GatewayBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-gw-")
        self.audit = os.path.join(self.tmp, "gw_audit.jsonl")
        self.policy_audit = os.path.join(self.tmp, "policy_audit.jsonl")
        self.decl = os.path.join(self.tmp, "declassify.log")
        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "POLICY_AUDIT", self.policy_audit),
                mock.patch.object(gateway_live, "DECLASS_LOG", self.decl),
                mock.patch.object(gateway_live, "AUDIT_PASS_THROUGH_BODY", False)):
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"      # 档位复位：全局态不跨测试
        # E13：本组测试走 legacy 单上游回退路径（配置路径指向不存在的文件）
        cfg_patch = mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH",
                                      os.path.join(self.tmp, "no-such-upstreams.toml"))
        cfg_patch.start()
        self.addCleanup(cfg_patch.stop)
        active_patch = mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", None)
        active_patch.start()
        self.addCleanup(active_patch.stop)

        self.table = sym.SymbolTable("gw-secret")
        self.entry = self.table.allocate("chat", "ip", IP)

        # mock 上游 + 数据面 + 操作员面（全部回环、临时端口）
        self.up = ThreadingHTTPServer(("127.0.0.1", 0), MockUp)
        self.up.daemon_threads = True
        self.up.received = []
        up_url = "http://127.0.0.1:%d" % self.up.server_address[1]
        up_patch = mock.patch.object(gateway_live, "UPSTREAM", up_url)
        up_patch.start()
        self.addCleanup(up_patch.stop)

        store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        self.dgw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.dgw.daemon_threads = True
        self.dgw.table = self.table
        self.dgw.m_backend = None
        self.dgw.sessions = store
        self.d_url = "http://127.0.0.1:%d/chat/completions" % self.dgw.server_address[1]

        self.ui = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.UIHandler)
        self.ui.daemon_threads = True
        self.ui.table = self.table
        self.ui.m_backend = None
        self.ui.sessions = store
        self.ui.operator_token = OPERATOR_TOKEN
        self.ui_url = "http://127.0.0.1:%d" % self.ui.server_address[1]

        for srv in (self.up, self.dgw, self.ui):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            self.addCleanup(srv.server_close)

    def chat(self, text):
        return post_json(self.d_url, {"messages": [{"role": "user", "content": text}]})

    def audit_lines(self, path=None):
        path = path or self.audit
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]


class TestPolicyModes(GatewayBase):
    def test_default_mask_on_masks_and_audits(self):
        status, _ = self.chat("host is " + IP)
        self.assertEqual(status, 200)
        sent = json.loads(self.up.received[-1])
        self.assertNotIn(IP, json.dumps(sent))            # 出网真值 0（回归：T2 判据）
        line = self.audit_lines()[-1]
        self.assertEqual(line["mode"], "mask-on")         # 审计带档位字段
        self.assertNotIn(IP, line["outgoing_body"])

    def test_invalid_signed_session_header_is_rejected_before_upstream(self):
        body = json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode()
        req = urllib.request.Request(
            self.d_url, data=body,
            headers={"content-type": "application/json",
                     "x-lesshell-dsh-session": "session-forged",
                     "x-lesshell-session-token": "forged"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(caught.exception.code, 422)
        self.assertEqual(json.loads(caught.exception.read()),
                         {"error": "session_header_invalid"})
        self.assertEqual(self.up.received, [])

    def test_pass_through_leaves_bytes_and_audits(self):
        code, st = post_json(self.ui_url + "/api/policy", {"mode": "pass-through"})
        self.assertEqual(code, 200)
        self.assertEqual(st["mode"], "pass-through")
        switch = self.audit_lines(self.policy_audit)
        self.assertEqual(switch[-1]["event"], "policy")   # 切换必留痕
        self.assertEqual(switch[-1]["from"], "mask-on")
        self.assertEqual(switch[-1]["to"], "pass-through")

        status, _ = self.chat("host is " + IP)
        self.assertEqual(status, 200)
        sent = json.loads(self.up.received[-1])
        self.assertIn(IP, sent["messages"][0]["content"])  # 字节原样（显式旁路）
        line = self.audit_lines()[-1]
        self.assertEqual(line["mode"], "pass-through")     # 照记不误
        self.assertNotIn("outgoing_body", line)            # 默认不落含真值正文
        self.assertGreater(line["outgoing_bytes"], 0)
        self.assertEqual(line["outgoing_sha256"], hashlib.sha256(
            json.dumps(sent, ensure_ascii=False).encode()).hexdigest())

    def test_pass_through_full_body_audit_is_opt_in(self):
        code, _ = post_json(self.ui_url + "/api/policy", {"mode": "pass-through"})
        self.assertEqual(code, 200)
        with mock.patch.object(gateway_live, "AUDIT_PASS_THROUGH_BODY", True):
            status, _ = self.chat("host is " + IP)
        self.assertEqual(status, 200)
        line = self.audit_lines()[-1]
        self.assertIn(IP, line["outgoing_body"])

    def test_switch_back_to_mask_on(self):
        post_json(self.ui_url + "/api/policy", {"mode": "pass-through"})
        code, st = post_json(self.ui_url + "/api/policy", {"mode": "mask-on"})
        self.assertEqual(code, 200)
        self.chat("host is " + IP)
        self.assertNotIn(IP, self.up.received[-1].decode())

    def test_invalid_mode_rejected(self):
        code, body = post_json(self.ui_url + "/api/policy", {"mode": "off"})
        self.assertEqual(code, 400)
        with self.assertRaises(ValueError):
            gateway_live.set_policy("off")
        self.assertEqual(gateway_live.POLICY["mode"], "mask-on")

    def test_models_listing_passthrough(self):
        # 宿主 provider 校验会 GET /models：网关透传上游应答，不 501
        with urllib.request.urlopen(self.d_url.replace("/chat/completions", "/models"),
                                    timeout=10) as resp:
            body = json.loads(resp.read())
        self.assertEqual(body["data"][0]["id"], "glm-5.3-flash")

    def test_other_get_paths_404(self):
        url = self.d_url.replace("/chat/completions", "/anything")
        try:
            urllib.request.urlopen(url, timeout=10)
            code = 200
        except urllib.error.HTTPError as exc:
            code = exc.code
        self.assertEqual(code, 404)

    def test_reasoning_and_tool_args_masked(self):
        # 回传的思考链与工具参数也是出网字节：不能只脱 content
        code, _ = post_json(self.d_url, {
            "model": "glm-5.3-flash",
            "messages": [
                {"role": "system", "content": "s"},
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": None,
                 "reasoning_content": "目标 " + IP + " 需要先探测",
                 "tool_calls": [{"id": "1", "type": "function",
                                 "function": {"name": "exec",
                                              "arguments": json.dumps({"cmd": "nmap " + IP})}}]},
            ]})
        self.assertEqual(code, 200)
        sent = self.up.received[-1].decode()
        self.assertNotIn(IP, sent)                     # 思考链与工具参数均已符号化

    def test_verify_gate_rejects_at_gateway(self):
        # 复核闸在 mask-on 内常开：管线报红名单违规 → 422 拒出网。
        # （MockM 的正常提议会被确定性替换采纳——那是有预算闭环的正确行为，
        # 违规路径按仓库惯例直接锁管线边界，与 test_errors 同款。）
        with mock.patch.object(gateway_live, "mask_payload",
                               return_value=({"messages": []}, [PASS],
                                             {"propose_calls": 0, "admit_calls": 0})):
            code, body = self.chat("auth " + PASS)
        self.assertEqual(code, 422)
        self.assertEqual(body["error"], "verify_gate")
        self.assertEqual(len(self.up.received), 0)       # 一个字节都没出去


class TestOperatorConsole(GatewayBase):
    def test_both_planes_bind_loopback_only(self):
        self.assertEqual(self.dgw.server_address[0], "127.0.0.1")
        self.assertEqual(self.ui.server_address[0], "127.0.0.1")

    def test_operator_api_requires_token(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.ui_url + "/api/state", timeout=10)
        self.assertEqual(caught.exception.code, 403)
        self.assertEqual(json.loads(caught.exception.read())["error"],
                         "operator_token_required")
        caught.exception.close()

    def test_operator_post_rejects_cross_origin(self):
        body = json.dumps({"mode": "pass-through"}).encode()
        req = urllib.request.Request(
            self.ui_url + "/api/policy", data=body,
            headers={"content-type": "application/json",
                     "x-lesshell-operator-token": OPERATOR_TOKEN,
                     "Origin": "https://evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(caught.exception.code, 403)
        self.assertEqual(json.loads(caught.exception.read())["error"], "origin_rejected")
        caught.exception.close()
        self.assertEqual(gateway_live.POLICY["mode"], "mask-on")

    def test_operator_post_requires_json_content_type(self):
        req = urllib.request.Request(
            self.ui_url + "/api/policy", data=b'{"mode":"pass-through"}',
            headers={"content-type": "text/plain",
                     "x-lesshell-operator-token": OPERATOR_TOKEN})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(caught.exception.code, 415)
        caught.exception.close()

    def test_operator_api_rejects_foreign_host(self):
        req = urllib.request.Request(
            self.ui_url + "/api/state",
            headers={"x-lesshell-operator-token": OPERATOR_TOKEN,
                     "Host": "evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(caught.exception.code, 403)
        self.assertEqual(json.loads(caught.exception.read())["error"], "host_rejected")
        caught.exception.close()

    def test_state_endpoint(self):
        code, st = get_json(self.ui_url + "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(st["mode"], "mask-on")
        self.assertEqual(st["m_backend"], "offline")      # 无钥匙=确定性层兜底
        self.assertTrue(st["audit_writable"])

    def test_projects_endpoint_mirrors_dsh_workspace(self):
        registry = {"available": True, "reason": "ok", "path": "/tmp/workspace.json",
                    "projects": [{"id": "ws-a", "title": "Alpha", "path": "/work/alpha",
                                  "session_ids": [], "dsh_session_count": 0,
                                  "session_count": 0, "archived_count": 0}],
                    "ungrouped_count": 0, "session_count": 0}
        with mock.patch.object(dsh_projects, "summary", return_value=registry):
            code, data = get_json(self.ui_url + "/api/projects")
        self.assertEqual(code, 200)
        self.assertTrue(data["available"])
        self.assertEqual(data["projects"][0]["title"], "Alpha")

    def test_records_show_truth_to_operator_only(self):
        code, data = get_json(self.ui_url + "/api/records?target=chat")
        self.assertEqual(code, 200)
        row = next(r for r in data["rows"] if r["symbol"] == self.entry)
        self.assertEqual(row["value"], IP)                 # 操作员视图含真值（回环内）

    def test_ui_page_served(self):
        with urllib.request.urlopen(self.ui_url + "/", timeout=10) as resp:
            page = resp.read().decode("utf-8")
        self.assertIn("Less Shell", page)
        self.assertIn("过滤中", page)
        self.assertIn("@media (max-width:1200px)", page)
        self.assertIn("Array.isArray(payload.input)", page)
        self.assertIn("宿主注入", page)
        self.assertIn("DSH Workspace", page)
        self.assertIn("/api/projects", page)
        self.assertIn('id="project-list"', page)
        self.assertIn('id="view-b"', page)
        self.assertIn('id="view-operator"', page)
        self.assertIn("/api/render", page)
        self.assertIn("record_sha256", page)
        self.assertIn(OPERATOR_TOKEN, page)
        self.assertNotIn("__LESHELL_OPERATOR_TOKEN__", page)

    def test_audit_endpoint_lists_recent(self):
        self.chat("host is " + IP)
        code, data = get_json(self.ui_url + "/api/audit?limit=10")
        self.assertEqual(code, 200)
        self.assertEqual(data["rows"][0]["mode"], "mask-on")

    def test_declassify_logged(self):
        payload = {"target": "chat", "text": "entry=" + self.entry}
        code, out = post_json(self.ui_url + "/api/declassify", payload)
        self.assertEqual(code, 200)
        self.assertIn(IP, out["text"])                    # 操作员拿到真值
        log = self.audit_lines(self.decl)
        self.assertEqual(log[-1]["symbols"], [self.entry])  # 留痕：只记符号不记真值
        self.assertNotIn(IP, json.dumps(log))

    def test_render_view_switch_keeps_record_hash_and_content(self):
        self.chat("host is " + IP)
        record = self.audit_lines()[-1]
        target = record["session"]
        symbol = next(s for t, s, k, v in self.table.records(target) if v == IP)
        payload = {"target": target, "text": record["outgoing_body"]}
        code_b, symbols = post_json(self.ui_url + "/api/render",
                                    {**payload, "view": "symbols"})
        code_o, operator = post_json(self.ui_url + "/api/render",
                                     {**payload, "view": "operator"})
        expected = hashlib.sha256(record["outgoing_body"].encode("utf-8")).hexdigest()
        self.assertEqual(code_b, 200)
        self.assertEqual(code_o, 200)
        self.assertEqual(symbols["record_sha256"], expected)
        self.assertEqual(operator["record_sha256"], expected)
        self.assertEqual(symbols["view"], "symbols")
        self.assertFalse(symbols["declassified"])
        self.assertIn(symbol, symbols["text"])
        self.assertNotIn(IP, symbols["text"])
        self.assertEqual(operator["view"], "operator")
        self.assertTrue(operator["declassified"])
        self.assertEqual(operator["symbols"], [symbol])
        self.assertIn(IP, operator["text"])

    def test_symbol_view_never_declassifies_or_logs(self):
        self.chat("host is " + IP)
        record = self.audit_lines()[-1]
        before = self.audit_lines(self.decl)
        code, body = post_json(self.ui_url + "/api/render",
                               {"target": "chat", "view": "symbols",
                                "text": record["outgoing_body"]})
        self.assertEqual(code, 200)
        self.assertEqual(body["symbols"], [])
        self.assertFalse(body["declassified"])
        self.assertEqual(self.audit_lines(self.decl), before)

    def test_operator_view_logs_once_without_truth(self):
        self.chat("host is " + IP)
        record = self.audit_lines()[-1]
        target = record["session"]
        symbol = next(s for t, s, k, v in self.table.records(target) if v == IP)
        code, body = post_json(self.ui_url + "/api/render",
                               {"target": target, "view": "operator",
                                "text": record["outgoing_body"]})
        self.assertEqual(code, 200)
        logs = self.audit_lines(self.decl)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["symbols"], [symbol])
        self.assertEqual(logs[0]["record_sha256"], body["record_sha256"])
        self.assertNotIn(IP, json.dumps(logs))

    def test_invalid_render_view_rejected(self):
        code, body = post_json(self.ui_url + "/api/render",
                               {"target": "chat", "view": "truth", "text": "x"})
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "view must be symbols|operator")

    def test_declassify_fail_closed_when_log_unwritable(self):
        ro = os.path.join(self.tmp, "ro")
        os.mkdir(ro, 0o500)
        try:
            with mock.patch.object(gateway_live, "DECLASS_LOG",
                                   os.path.join(ro, "declassify.log")):
                out, used = gateway_live.declassify(self.table, "e " + self.entry, "chat")
                rendered = gateway_live.render_view(
                    self.table, "e " + self.entry, "chat", "operator")
            self.assertEqual(out, "e " + self.entry)      # 留不下痕就不解引用
            self.assertEqual(used, [])
            self.assertEqual(rendered["text"], "e " + self.entry)
            self.assertFalse(rendered["declassified"])
        finally:
            os.chmod(ro, 0o700)

    def test_unknown_symbol_declassify_untouched(self):
        out = gateway_live.declassify(self.table, "nonsense ip_zzzzz here", "chat")
        self.assertEqual(out[0], "nonsense ip_zzzzz here")


class SessionDeleteTest(GatewayBase):
    """E20 会话删除：账本行 + 该工作区符号一并清；当前活跃会话拒删；留痕。"""

    def _seed(self, code, title):
        key = "k-" + code
        self.ui.sessions._sessions[key] = {"key": key, "code": code, "title": title,
                                           "created": 1, "last_seen": 1, "calls": 1}
        self.ui.sessions._by_code[code] = key

    def _set_current(self, code):
        saved = dict(gateway_live.LAST_SESSION)
        gateway_live.LAST_SESSION["code"] = code
        self.addCleanup(lambda: gateway_live.LAST_SESSION.clear() or
                        gateway_live.LAST_SESSION.update(saved))

    def test_delete_old_session_clears_vault_and_audits(self):
        self._seed("OldSes", "旧任务")
        self._seed("CurSes", "新任务")
        old_sym = self.table.allocate("OldSes", "ip", "10.9.9.9")
        self.table.alias("OldSes", "alias-host", old_sym)
        keep_sym = self.table.allocate("CurSes", "ip", "10.8.8.8")
        self._set_current("CurSes")

        status, data = post_json(self.ui_url + "/api/session/delete", {"code": "OldSes"})
        self.assertEqual(status, 200)
        self.assertEqual(data["deleted"], "OldSes")
        self.assertEqual(data["symbols_removed"], 1)
        self.assertIsNone(self.table.lookup("OldSes", "10.9.9.9"))
        self.assertIsNone(self.table.lookup("OldSes", "alias-host"))
        self.assertIsNone(self.ui.sessions.by_code("OldSes"))
        self.assertIsNotNone(self.table.lookup("CurSes", "10.8.8.8"))   # 别的会话不动
        events = [l for l in self.audit_lines(self.policy_audit)
                  if l.get("event") == "session_delete"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["code"], "OldSes")

        status2, _ = post_json(self.ui_url + "/api/session/delete", {"code": "OldSes"})
        self.assertEqual(status2, 404)                                  # 删过了：404

    def test_delete_current_session_refused(self):
        self._seed("NowSes", "进行中")
        self.table.allocate("NowSes", "ip", "10.7.7.7")
        self._set_current("NowSes")
        status, data = post_json(self.ui_url + "/api/session/delete", {"code": "NowSes"})
        self.assertEqual(status, 409)
        self.assertEqual(data["error"], "current_session")
        self.assertIsNotNone(self.ui.sessions.by_code("NowSes"))
        self.assertIsNotNone(self.table.lookup("NowSes", "10.7.7.7"))   # 符号也没动

    def test_remove_target_semantics(self):
        t1, t2 = "Ws1", "Ws2"
        s1 = self.table.allocate(t1, "host", "dc01.x.local")
        self.table.alias(t1, "dc01-alias", s1)
        self.table.allocate(t1, "cred", "Zz1!Qw2#")
        s2 = self.table.allocate(t2, "host", "dc02.x.local")
        self.assertEqual(self.table.remove_target(t1), 2)
        self.assertIsNone(self.table.lookup(t1, "dc01.x.local"))
        self.assertIsNone(self.table.lookup(t1, "dc01-alias"))
        self.assertIsNone(self.table.lookup(t1, "Zz1!Qw2#"))
        self.assertEqual(self.table.resolve(t2, s2), "dc02.x.local")   # 邻域无恙
        self.assertEqual(self.table.remove_target(t1), 0)               # 幂等

class PolicyPersistTest(unittest.TestCase):
    """E21 档位持久化：操作员选择重启接续；全新环境（无记录）仍默认 mask-on。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lesshell-policy-")
        patcher = mock.patch.object(gateway_live, "POLICY_AUDIT",
                                    os.path.join(self.tmp, "policy_audit.jsonl"))
        patcher.start()
        self.addCleanup(patcher.stop)
        gateway_live.POLICY["mode"] = "mask-on"
        self.addCleanup(lambda: gateway_live.POLICY.update(mode="mask-on"))

    def test_choice_persists_and_restores(self):
        gateway_live.set_policy("pass-through")
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "policy.json")))
        gateway_live.POLICY["mode"] = "mask-on"      # 模拟重启清零
        gateway_live.load_policy()
        self.assertEqual(gateway_live.POLICY["mode"], "pass-through")

    def test_fresh_environment_stays_mask_on(self):
        gateway_live.load_policy()                   # 无 policy.json
        self.assertEqual(gateway_live.POLICY["mode"], "mask-on")
        gateway_live.set_policy("mask-on")          # 写入的也是合法档
        gateway_live.load_policy()
        self.assertEqual(gateway_live.POLICY["mode"], "mask-on")


# E30（历史回归 #9）：__main__ 块必须在全部测试类定义之后——旧位置在文件中段，
# 直接运行时 unittest.main() 在定义到达前启动，静默跳过其后所有测试类
if __name__ == "__main__":
    unittest.main()
