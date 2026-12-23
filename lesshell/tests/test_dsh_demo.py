"""DSH 网关开关最小演示的纯函数判据。"""
import os
import tempfile
import unittest

import dsh_demo


class TestDshDemo(unittest.TestCase):
    def test_gateway_overlay_uses_requested_url_and_model(self):
        text = dsh_demo.render_overlay("http://127.0.0.1:18799/v1")
        self.assertIn("baseURL: http://127.0.0.1:18799/v1", text)
        self.assertIn("model: glm-5.3-flash", text)
        self.assertIn("apiKeyEnv: OPENCODE_GO_API_KEY", text)
        self.assertNotIn("mcp-lesshell", text)

    def test_direct_overlay_uses_real_upstream(self):
        text = dsh_demo.render_overlay(dsh_demo.DIRECT_BASE_URL)
        self.assertIn("baseURL: " + dsh_demo.DIRECT_BASE_URL, text)
        self.assertIn("model: glm-5.3-flash", text)

    def test_gateway_audit_must_hide_canary_and_contain_symbol(self):
        good = '{"outgoing_body":"prefix ip_abcde suffix"}\n'
        leaked = '{"outgoing_body":"prefix 192.0.2.123 suffix"}\n'
        no_symbol = '{"outgoing_body":"prefix nothing suffix"}\n'
        self.assertTrue(dsh_demo.audit_is_filtered(good, "192.0.2.123"))
        self.assertFalse(dsh_demo.audit_is_filtered(leaked, "192.0.2.123"))
        self.assertFalse(dsh_demo.audit_is_filtered(no_symbol, "192.0.2.123"))

    def test_redact_secrets_replaces_all_known_key_values(self):
        env = {"OPENCODE_API_KEY": "secret-a", "OPENCODE_GO_API_KEY": "secret-b"}
        text = "a=secret-a b=secret-b"
        self.assertEqual(dsh_demo.redact_secrets(text, env), "a=<redacted> b=<redacted>")

    def test_load_vm_connection_reads_documented_ubuntu(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "connections.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("| ubuntu-practice | 192.0.2.50:22 | demoops | 密码 `fake-pass` | test |\n")
            conn = dsh_demo.load_vm_connection(path, "ubuntu-practice")
            self.assertEqual(conn["ip"], "192.0.2.50")
            self.assertEqual(conn["user"], "demoops")
            self.assertEqual(conn["password"], "fake-pass")

    def test_render_overlay_registers_mcp_wrapper(self):
        text = dsh_demo.render_overlay("http://127.0.0.1:8799/v1", "/tmp/wrapper.py")
        self.assertIn("id: mcp-lesshell", text)
        self.assertIn("/tmp/wrapper.py", text)
        self.assertIn("toolCallTimeoutMs: 200000", text)

    def test_write_wrapper_contains_no_password(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "wrapper.py")
            conn = {"ip": "192.0.2.50", "user": "demoops", "password": "fake-pass"}
            dsh_demo.write_ssh_mcp_wrapper(path, "/tmp/connections.md", conn,
                                           "/home/demoops/lesshell-calltool-demo",
                                           "/tmp/lesshell-calltool-runtime")
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("fake-pass", text)
            self.assertIn("/tmp/connections.md", text)

    def test_write_wrapper_supports_named_kali_and_read_only_args(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "wrapper.py")
            conn = {"ip": "192.0.2.55", "user": "demoops", "password": "fake-pass"}
            dsh_demo.write_ssh_mcp_wrapper(
                path, "/tmp/connections.md", conn, "/home/demoops/lesshell-demo",
                "/tmp/lesshell-kali-runtime", name="kali-practice",
                mcp_args=["--profile", "read-only", "--read-root", "/home/demoops/lesshell-demo"])
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("fake-pass", text)
            self.assertIn("kali-practice", text)
            self.assertIn("'--profile', 'read-only'", text)
            self.assertIn("/home/demoops/lesshell-demo", text)
            self.assertIn("LESSHELL_SESSION_ID", text)
            self.assertIn("target_for_dsh_session", text)
            self.assertIn("--session-mode", text)
            self.assertIn("--bind-target", text)

    def test_parse_calltool_events_accepts_real_shape(self):
        events = "\n".join([
            '{"type":"tool_call","callId":"c1","tool":"mcp__lesshell__exec","input":{"command":"ip -o addr show"}}',
            '{"type":"tool_result","callId":"c1","status":"completed","result":"2: enp1s0 inet ip_abcde/24"}',
            '{"type":"final","text":"ip_abcde"}',
        ])
        symbol, final = dsh_demo.parse_calltool_events(events, "192.0.2.50")
        self.assertEqual(symbol, "ip_abcde")
        self.assertIn("ip_abcde", final)

    def test_prepare_env_maps_gateway_key_for_direct_dsh(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "m-backend.env")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("OPENCODE_API_KEY=secret-a\nM_BASE_URL=https://example.invalid/v1\n")
            env = dsh_demo.prepare_env({}, path)
            self.assertEqual(env["OPENCODE_API_KEY"], "secret-a")
            self.assertEqual(env["OPENCODE_GO_API_KEY"], "secret-a")
            self.assertEqual(env["M_BASE_URL"], "https://example.invalid/v1")


if __name__ == "__main__":
    unittest.main()
