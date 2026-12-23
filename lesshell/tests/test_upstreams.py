"""E13 上游抽象层锁：路由表解析 + 按模型前缀分流（双 mock 上游实证）。"""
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
import sym  # noqa: E402
import upstreams  # noqa: E402
from tests.test_gateway_ui import MockUp, post_json  # noqa: E402


def write_toml(text):
    tmp = tempfile.mkdtemp(prefix="symshell-up-")
    path = os.path.join(tmp, "upstreams.toml")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


BASE_TOML = """
[upstreams.opencode]
base_url = "https://opencode.test/v1"
api_key_env = "OPENCODE_API_KEY"
[upstreams.opencode.headers]
"x-opencode-session" = "lesshell-gw"

[upstreams.deepseek]
base_url = "https://deepseek.test/v1"
api_key_env = "DEEPSEEK_API_KEY"

[route]
default = "opencode"
"glm-" = "opencode"
"deepseek-" = "deepseek"
"""


class TestUpstreamsConfig(unittest.TestCase):
    def test_valid_config(self):
        cfg = upstreams.load(write_toml(BASE_TOML))
        self.assertEqual(set(cfg["upstreams"]), {"opencode", "deepseek"})
        self.assertEqual(cfg["upstreams"]["opencode"]["base_url"], "https://opencode.test/v1")
        self.assertEqual(cfg["default"], "opencode")
        self.assertEqual(cfg["routes"]["glm-"], "opencode")

    def test_missing_file_is_none(self):
        self.assertIsNone(upstreams.load("/nonexistent/upstreams.toml"))

    def test_missing_base_url_rejected(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml('[upstreams.x]\napi_key_env = "K"\n'))

    def test_unknown_route_target_rejected(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test"\n'
                '[route]\n"x-" = "nope"\n'))

    def test_unknown_field_rejected(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test"\ntypo_field = 1\n'))

    def test_auth_passthrough_must_be_bool(self):
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.load(write_toml(
                '[upstreams.a]\nbase_url = "https://a.test"\nauth_passthrough = "yes"\n'))

    def test_repo_step5_routes_to_stepfun(self):
        cfg = upstreams.load(os.path.join(ROOT, "upstreams.toml"))
        name, up = upstreams.resolve(cfg, "step-5")
        self.assertEqual(name, "stepfun")
        self.assertEqual(up["base_url"], "https://api.stepfun.com/step_plan/v1")
        self.assertTrue(up["auth_passthrough"])

    def test_resolve_longest_prefix_wins(self):
        cfg = upstreams.load(write_toml(BASE_TOML))
        name, up = upstreams.resolve(cfg, "deepseek-reasoner")
        self.assertEqual(name, "deepseek")
        self.assertEqual(up["base_url"], "https://deepseek.test/v1")
        name, _ = upstreams.resolve(cfg, "glm-5.3")
        self.assertEqual(name, "opencode")
        name, _ = upstreams.resolve(cfg, "mystery-model")
        self.assertEqual(name, "opencode")          # default 兜底

    def test_resolve_active_overrides_routing(self):
        cfg = upstreams.load(write_toml(BASE_TOML))
        name, _ = upstreams.resolve(cfg, "glm-5.3", active="deepseek")
        self.assertEqual(name, "deepseek")
        with self.assertRaises(upstreams.UpstreamError):
            upstreams.resolve(cfg, "", active="nope")

    def test_headers_for_with_and_without_key(self):
        up = {"name": "a", "base_url": "https://a.test",
              "headers": {"x-opencode-session": "lesshell-gw"}}
        h = upstreams.headers_for(up, "sk-test")
        self.assertEqual(h["authorization"], "Bearer sk-test")
        self.assertEqual(h["x-opencode-session"], "lesshell-gw")
        self.assertNotIn("authorization", upstreams.headers_for(up, ""))


class TestRoutingIntegration(unittest.TestCase):
    """双 mock 上游：同一网关按 payload.model 前缀分流，审计记上游名。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="symshell-up-int-")
        self.audit = os.path.join(self.tmp, "audit.jsonl")
        for patch in (
                mock.patch.object(gateway_live, "AUDIT", self.audit),
                mock.patch.object(gateway_live, "ACTIVE_UPSTREAM", None)):
            patch.start()
            self.addCleanup(patch.stop)
        gateway_live.POLICY["mode"] = "mask-on"

        self.up_a = ThreadingHTTPServer(("127.0.0.1", 0), MockUp)
        self.up_b = ThreadingHTTPServer(("127.0.0.1", 0), MockUp)
        for srv in (self.up_a, self.up_b):
            srv.daemon_threads = True
            srv.received = []
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            self.addCleanup(srv.server_close)

        self.cfg_path = write_toml(BASE_TOML.replace(
            "https://opencode.test/v1",
            "http://127.0.0.1:%d" % self.up_a.server_address[1]).replace(
            "https://deepseek.test/v1",
            "http://127.0.0.1:%d" % self.up_b.server_address[1]))
        cfg_patch = mock.patch.object(gateway_live, "UPSTREAM_CONFIG_PATH", self.cfg_path)
        cfg_patch.start()
        self.addCleanup(cfg_patch.stop)

        self.table = sym.SymbolTable("up-secret")
        self.dgw = ThreadingHTTPServer(("127.0.0.1", 0), gateway_live.Handler)
        self.dgw.daemon_threads = True
        self.dgw.table = self.table
        self.dgw.m_backend = None
        threading.Thread(target=self.dgw.serve_forever, daemon=True).start()
        self.addCleanup(self.dgw.shutdown)
        self.addCleanup(self.dgw.server_close)
        self.d_url = "http://127.0.0.1:%d/chat/completions" % self.dgw.server_address[1]

    def chat(self, model, text="hi"):
        code, _ = post_json(self.d_url, {"model": model,
                                         "messages": [{"role": "user", "content": text}]})
        self.assertEqual(code, 200)
        with open(self.audit, encoding="utf-8") as fh:
            return json.loads(fh.readlines()[-1])

    def test_deepseek_model_routes_to_b(self):
        line = self.chat("deepseek-reasoner")
        self.assertEqual(line["upstream"], "deepseek")
        self.assertEqual(len(self.up_b.received), 1)
        self.assertEqual(len(self.up_a.received), 0)

    def test_glm_model_routes_to_a(self):
        line = self.chat("glm-5.3")
        self.assertEqual(line["upstream"], "opencode")
        self.assertEqual(len(self.up_a.received), 1)
        self.assertEqual(len(self.up_b.received), 0)

    def test_unknown_model_uses_default(self):
        line = self.chat("mystery-model")
        self.assertEqual(line["upstream"], "opencode")
        self.assertEqual(len(self.up_a.received), 1)


if __name__ == "__main__":
    unittest.main()
