"""本地 M 客户端、严格失败关闭与 CLI 接线回归。"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import cli  # noqa: E402
import gateway_live  # noqa: E402
import local_m  # noqa: E402
import m_backend  # noqa: E402
import pipeline  # noqa: E402
import sym  # noqa: E402


class TestLocalMClient(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lesshell-local-m-")
        self.root = Path(self.tmp.name)
        self.model = self.root / "model"
        self.model.mkdir()
        (self.model / "config.json").write_text("{}", encoding="utf-8")
        self.worker = self.root / "worker.py"
        self.backend = None

    def tearDown(self):
        if self.backend is not None:
            self.backend.close()
        self.tmp.cleanup()

    def _write_worker(self, response=None, mode="ok"):
        if mode == "timeout":
            body = "import time\nwhile True:\n    line=sys.stdin.readline()\n    if not line: break\n    time.sleep(2)\n"
        else:
            payload = json.dumps(response or {"status": "ok", "spans": []}, ensure_ascii=False)
            body = (
                "while True:\n"
                "    line=sys.stdin.readline()\n"
                "    if not line: break\n"
                "    req=json.loads(line)\n"
                f"    print(json.dumps({{'id': req['id'], **{payload}}}, ensure_ascii=False), flush=True)\n"
            )
        self.worker.write_text(
            "import json, sys\n"
            "print(json.dumps({'status':'ready'}), flush=True)\n"
            + body,
            encoding="utf-8",
        )

    def _write_batch_worker(self, results):
        payload = json.dumps(results, ensure_ascii=False)
        self.worker.write_text(
            "import json, sys\n"
            "print(json.dumps({'status':'ready'}), flush=True)\n"
            "while True:\n"
            "    line=sys.stdin.readline()\n"
            "    if not line: break\n"
            "    req=json.loads(line)\n"
            f"    print(json.dumps({{'id': req['id'], 'status':'ok', 'results':{payload}}}, ensure_ascii=False), flush=True)\n",
            encoding="utf-8",
        )

    def _make_backend(self, timeout=0.5):
        self.backend = local_m.LocalM(
            model_path=self.model,
            python_path=sys.executable,
            worker_path=self.worker,
            timeout=timeout,
            startup_timeout=5,
        )
        return self.backend

    def test_propose_maps_value_and_unresolved_to_cred(self):
        text = "alias 'ops-key' password hunter2"
        unresolved_start = text.index("'ops-key'")
        trigger_start = text.index("password")
        value_start = text.index("hunter2")
        self._write_worker({"status": "ok", "spans": [
            {"id": 1, "start": unresolved_start, "end": unresolved_start + len("'ops-key'"),
             "kind": "unresolved_reference"},
            {"id": 2, "start": trigger_start, "end": trigger_start + len("password"),
             "kind": "cred_trigger"},
            {"id": 3, "start": value_start, "end": value_start + len("hunter2"),
             "kind": "cred_value", "trigger_id": 2},
        ]})
        proposals, unclassified = self._make_backend().propose(text)
        self.assertEqual(set(proposals), {("'ops-key'", "cred"), ("hunter2", "cred")})
        self.assertEqual(unclassified, [])

    def test_propose_spans_returns_only_contract_fields(self):
        text = "password hunter2"
        start = text.index("hunter2")
        self._write_worker({"status": "ok", "spans": [
            {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
            {"id": 2, "start": start, "end": len(text), "kind": "cred_value",
             "trigger_id": 1, "text": "must-not-pass-through"},
        ]})
        spans = self._make_backend().propose_spans(text)
        self.assertEqual(spans[1], {
            "id": 2, "start": start, "end": len(text),
            "kind": "cred_value", "trigger_id": 1,
        })
        self.assertNotIn("text", spans[1])

    def test_empty_input_is_noop_without_starting_worker(self):
        backend = local_m.LocalM(
            model_path=self.model,
            python_path=sys.executable,
            worker_path=self.root / "missing.py",
        )
        self.backend = backend
        self.assertEqual(backend.propose(""), ([], []))
        self.assertEqual(backend.last_status, "ok")
        self.assertIsNone(backend._proc)

    def test_propose_batch_returns_validated_spans(self):
        self._write_batch_worker([
            {"index": 0, "status": "ok", "spans": []},
            {"index": 1, "status": "ok", "spans": [
                {"id": 1, "start": 0, "end": 7, "kind": "cred_value", "trigger_id": 1},
            ]},
        ])
        # 第二项故意使用悬空引用，验证批量路径与单条一样拒绝。
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose_batch(["", "unknown"])
        self.assertEqual(ctx.exception.status, "invalid_spans")

    def test_propose_batch_success(self):
        self._write_batch_worker([
            {"index": 0, "status": "ok", "spans": []},
            {"index": 1, "status": "ok", "spans": [
                {"id": 1, "start": 0, "end": 8, "kind": "cred_trigger"},
                {"id": 2, "start": 9, "end": 16, "kind": "cred_value", "trigger_id": 1},
            ]},
        ])
        result = self._make_backend().propose_batch(["", "password hunter2"])
        self.assertEqual(result[0], [])
        self.assertEqual(result[1][1]["kind"], "cred_value")

    def test_propose_batch_item_failure_is_fatal(self):
        self._write_batch_worker([
            {"index": 0, "status": "ok", "spans": []},
            {"index": 1, "status": "input_too_long"},
        ])
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose_batch(["ok", "long"])
        self.assertEqual(ctx.exception.status, "input_too_long")

    def test_batch_timeout_scales_with_batch_size(self):
        backend = local_m.LocalM(
            model_path=self.model, python_path=sys.executable,
            worker_path=self.worker, timeout=0.1,
        )
        self.backend = backend
        self.assertAlmostEqual(backend._timeout_for_batch(1), 0.1)
        self.assertAlmostEqual(backend._timeout_for_batch(8), 0.2)

    def test_batch_timeout_override_allows_slow_worker(self):
        self.worker.write_text(
            "import json, sys, time\n"
            "print(json.dumps({'status':'ready'}), flush=True)\n"
            "while True:\n"
            "    line=sys.stdin.readline()\n"
            "    if not line: break\n"
            "    req=json.loads(line)\n"
            "    time.sleep(0.2)\n"
            "    results=[{'index': i, 'status':'ok', 'spans':[]} "
            "for i in range(len(req['texts']))]\n"
            "    print(json.dumps({'id':req['id'],'status':'ok','results':results}), flush=True)\n",
            encoding="utf-8",
        )
        backend = local_m.LocalM(
            model_path=self.model, python_path=sys.executable,
            worker_path=self.worker, timeout=0.05, batch_timeout=0.5,
            startup_timeout=5,
        )
        self.backend = backend
        self.assertEqual(backend.propose_batch(["a", "b"]), [[], []])

    def test_overlap_must_be_smaller_than_window(self):
        with self.assertRaises(ValueError):
            local_m.LocalM(model_path=self.model, python_path=sys.executable,
                           worker_path=self.worker, max_length=8, overlap=8)

    def test_input_too_long_status_is_preserved(self):
        self._write_worker({"status": "input_too_long", "token_count": 999})
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose("x")
        self.assertEqual(ctx.exception.status, "input_too_long")

    def test_timeout_kills_worker(self):
        self._write_worker(mode="timeout")
        backend = self._make_backend(timeout=0.1)
        with self.assertRaises(local_m.MUnavailable) as ctx:
            backend.propose("password hunter2")
        self.assertEqual(ctx.exception.status, "timeout")
        self.assertIsNone(backend._proc)

    def test_invalid_spans_are_rejected(self):
        self._write_worker({"status": "ok", "spans": [
            {"id": 1, "start": 0, "end": 999, "kind": "cred_trigger"},
        ]})
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose("short")
        self.assertEqual(ctx.exception.status, "invalid_spans")

    def test_dangling_trigger_is_rejected(self):
        self._write_worker({"status": "ok", "spans": [
            {"id": 1, "start": 0, "end": 7, "kind": "cred_value", "trigger_id": 9},
        ]})
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose("unknown")
        self.assertEqual(ctx.exception.status, "invalid_spans")

    def test_unknown_worker_status_is_sanitized(self):
        self._write_worker({"status": "leaked hunter2"})
        with self.assertRaises(local_m.MUnavailable) as ctx:
            self._make_backend().propose("password hunter2")
        self.assertEqual(ctx.exception.status, "worker_protocol")
        self.assertNotIn("hunter2", str(ctx.exception))

    def test_missing_worker_fails_closed(self):
        backend = local_m.LocalM(
            model_path=self.model,
            python_path=sys.executable,
            worker_path=self.root / "missing.py",
        )
        self.backend = backend
        with self.assertRaises(local_m.MUnavailable) as ctx:
            backend.propose("password hunter2")
        self.assertEqual(ctx.exception.status, "worker_missing")

    def test_missing_model_fails_before_worker(self):
        self._write_worker()
        backend = local_m.LocalM(
            model_path=self.root / "missing-model",
            python_path=sys.executable,
            worker_path=self.worker,
        )
        self.backend = backend
        with self.assertRaises(local_m.MUnavailable) as ctx:
            backend.propose("password hunter2")
        self.assertEqual(ctx.exception.status, "model_missing")

    def test_strict_pipeline_failure_raises(self):
        class FailedLocal(m_backend.MBackend):
            fail_closed = True
            last_status = "model_missing"

            def propose(self, raw):
                return None

            def admit(self, values):
                return None

        table = sym.SymbolTable("local-m-test")
        with self.assertRaises(m_backend.MUnavailable) as ctx:
            pipeline.run_observation("password hunter2", table, "T", FailedLocal())
        self.assertEqual(ctx.exception.status, "model_missing")

    def test_non_strict_pipeline_failure_keeps_deterministic_floor(self):
        class FailedLegacy(m_backend.MBackend):
            def propose(self, raw):
                return None

            def admit(self, values):
                return None

        table = sym.SymbolTable("local-m-test")
        _fmt, body, _facts, notes, violations = pipeline.run_observation(
            "password=hunter2", table, "T", FailedLegacy())
        self.assertEqual(violations, [])
        self.assertNotIn("hunter2", body)
        self.assertTrue(any("契约不符" in note for note in notes))


class TestLocalMWiring(unittest.TestCase):
    def test_default_backend_local_never_falls_back_to_http(self):
        sentinel = object()
        with mock.patch.dict(os.environ, {"LESSHELL_M_BACKEND": "local",
                                          "OPENCODE_API_KEY": "x",
                                          "M_BASE_URL": "https://example.test"}, clear=False), \
                mock.patch.object(m_backend.LocalM, "from_env", return_value=sentinel) as local, \
                mock.patch.object(m_backend.HttpM, "from_env") as http:
            self.assertIs(m_backend.default_backend(), sentinel)
        local.assert_called_once_with()
        http.assert_not_called()

    def test_cli_local_backend_is_passed_to_gateway(self):
        with tempfile.TemporaryDirectory() as td:
            opts = argparse.Namespace(
                upstream=None, runtime=td, port=8799, ui_port=8800,
                m_offline=False, m_backend="local", m_model_path=None,
                m_python=None, m_timeout=None, m_max_length=None,
                audit_max_bytes=4096, audit_backups=2,
            )
            with mock.patch.object(cli, "_load_m_env"), \
                    mock.patch("sym.SymbolTable"), \
                    mock.patch("gateway_live.serve") as serve:
                self.assertEqual(cli._cmd_gateway(opts), 0)
            self.assertIsInstance(serve.call_args.kwargs["backend"], m_backend.LocalM)

    def test_gateway_local_failure_raises_before_upstream(self):
        with tempfile.TemporaryDirectory() as td:
            model = Path(td) / "model"
            model.mkdir()
            (model / "config.json").write_text("{}", encoding="utf-8")
            backend = local_m.LocalM(
                model_path=model,
                python_path=sys.executable,
                worker_path=Path(td) / "missing.py",
            )
            table = sym.SymbolTable("local-m-gateway-test")
            with mock.patch("urllib.request.urlopen") as upstream:
                with self.assertRaises(m_backend.MUnavailable):
                    gateway_live.mask_payload(
                        {"messages": [{"role": "user", "content": "password hunter2"}]},
                        table, "T", backend,
                    )
            upstream.assert_not_called()
            backend.close()

    def test_gateway_help_lists_local_options(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            cli.main(["gateway", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        for word in ("--m-backend", "--m-model-path", "--m-python",
                     "--m-timeout", "--m-max-length", "--m-overlap",
                     "--m-batch-timeout"):
            self.assertIn(word, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
