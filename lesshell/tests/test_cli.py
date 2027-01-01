"""E10 软件化入口锁：CLI 子命令面（doctor/gateway 全链另有冒烟，见证据二十九）。"""
from __future__ import annotations

import argparse
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import cli  # noqa: E402


class TestCli(unittest.TestCase):
    def test_version(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["version"])
        self.assertEqual(code, 0)
        self.assertIn("lesshell 0.2.0", buf.getvalue())

    def test_version_is_single_source_and_desktop_aligned(self):
        import json

        import lesshell
        import mcp_server

        self.assertEqual(cli.VERSION, lesshell.__version__)
        self.assertEqual(mcp_server.SERVER_INFO["version"], lesshell.__version__)
        desktop = os.path.join(os.path.dirname(ROOT),
                               "deploy", "lesshell-desktop", "package.json")
        with open(desktop, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["version"], lesshell.__version__)

    def test_no_command_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()):
                cli.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_gateway_help_lists_ports_and_runtime(self):
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(buf):
                cli.main(["gateway", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        for word in ("--port", "--ui-port", "--runtime", "--m-offline",
                     "--audit-max-bytes", "--audit-backups", "--audit-pass-through-body"):
            self.assertIn(word, buf.getvalue())

    def test_gateway_m_offline_passes_offline_backend(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            opts = argparse.Namespace(upstream=None, runtime=td, port=8799,
                                      ui_port=8800, m_offline=True,
                                      audit_max_bytes=4096, audit_backups=2)
            with mock.patch.object(cli, "_load_m_env"), \
                    mock.patch("sym.SymbolTable"), \
                    mock.patch("gateway_live.serve") as serve:
                self.assertEqual(cli._cmd_gateway(opts), 0)
            import m_backend
            self.assertIsInstance(serve.call_args.kwargs["backend"],
                                  m_backend.OfflineM)
            self.assertEqual(serve.call_args.kwargs["audit_max_bytes"], 4096)
            self.assertEqual(serve.call_args.kwargs["audit_backups"], 2)

    def test_mcp_help_lists_entry_and_console(self):
        buf = io.StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(buf):
                cli.main(["mcp", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        for word in ("--entry", "--console-port", "--max-output", "--exec-timeout"):
            self.assertIn(word, buf.getvalue())


class TestMEnvLoad(unittest.TestCase):
    """E12 接线：网关缺钥匙时从本机 m-backend.env 补，已有 env 不覆盖。"""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="symshell-cli-")
        self.env_file = os.path.join(self.tmp, "m-backend.env")
        with open(self.env_file, "w", encoding="utf-8") as fh:
            fh.write("OPENCODE_API_KEY = oc_sk_test_key_123\n"
                    "M_BASE_URL=https://example.test/v1\n")

    def tearDown(self):
        import shutil
        for key in ("OPENCODE_API_KEY", "M_BASE_URL"):
            os.environ.pop(key, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_loads_when_missing(self):
        with mock.patch.object(cli, "M_ENV_FILE", self.env_file):
            cli._load_m_env()
        self.assertEqual(os.environ.get("OPENCODE_API_KEY"), "oc_sk_test_key_123")
        self.assertEqual(os.environ.get("M_BASE_URL"), "https://example.test/v1")

    def test_existing_env_not_overwritten(self):
        os.environ["OPENCODE_API_KEY"] = "already-set"
        with mock.patch.object(cli, "M_ENV_FILE", self.env_file):
            cli._load_m_env()
        self.assertEqual(os.environ["OPENCODE_API_KEY"], "already-set")


if __name__ == "__main__":
    unittest.main()
