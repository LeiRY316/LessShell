"""E28 · 审计轮转：单文件上限、归档读取、并发与网关集成。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import audit_log  # noqa: E402
import gateway_live  # noqa: E402
from tests.test_gateway_ui import GatewayBase, get_json  # noqa: E402


class TestAuditRotation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lessell-audit-")
        self.root = self.tmp.name
        self.path = os.path.join(self.root, "gateway_live_audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def rec(seq, session="s", size=0):
        return {"seq": seq, "session": session, "payload": "x" * size}

    def test_under_limit_stays_in_active_file(self):
        audit_log.append(self.path, self.rec(1), max_bytes=4096, backup_count=2)
        audit_log.append(self.path, self.rec(2), max_bytes=4096, backup_count=2)
        self.assertEqual(audit_log.files(self.path, 2), [self.path])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual([r["seq"] for r in audit_log.read_records(self.path, 10, backup_count=2)],
                         [2, 1])

    def test_rotates_before_exceeding_cap(self):
        for i in range(6):
            audit_log.append(self.path, self.rec(i, size=180), max_bytes=600,
                             backup_count=2)
        self.assertLessEqual(os.path.getsize(self.path), 600)
        self.assertGreater(len(audit_log.files(self.path, 2)), 1)
        self.assertEqual(len(audit_log.read_records(self.path, 100, backup_count=2)), 6)

    def test_rotation_shifts_and_drops_oldest(self):
        for i in range(20):
            audit_log.append(self.path, self.rec(i, size=120), max_bytes=500,
                             backup_count=2)
        rows = audit_log.stats(self.path, 2)
        self.assertLessEqual(rows["file_count"], 3)
        self.assertLessEqual(rows["active_bytes"], 500)
        self.assertEqual({r["name"] for r in rows["files"]},
                         {"gateway_live_audit.jsonl", "gateway_live_audit.1.jsonl",
                          "gateway_live_audit.2.jsonl"})

    def test_oversized_single_record_is_rejected_without_write(self):
        with self.assertRaises(audit_log.AuditRecordTooLarge):
            audit_log.append(self.path, self.rec(1, size=1000), max_bytes=200,
                             backup_count=2)
        self.assertFalse(os.path.exists(self.path))

    def test_concurrent_appends_are_not_lost(self):
        def writer(worker):
            for i in range(50):
                audit_log.append(self.path, self.rec("%d-%d" % (worker, i)),
                                 max_bytes=1024 * 1024, backup_count=2)

        threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        rows = audit_log.read_records(self.path, 1000, backup_count=2)
        self.assertEqual(len(rows), 400)
        self.assertEqual(len({r["seq"] for r in rows}), 400)

    def test_read_recent_spans_archives_newest_first(self):
        for i in range(12):
            audit_log.append(self.path, self.rec(i, size=100), max_bytes=420,
                             backup_count=3)
        rows = audit_log.read_records(self.path, 5, backup_count=3)
        self.assertEqual([r["seq"] for r in rows], [11, 10, 9, 8, 7])

    def test_session_filter_spans_archives(self):
        for i in range(12):
            audit_log.append(self.path, self.rec(i, session="A" if i % 2 == 0 else "B"),
                             max_bytes=420, backup_count=3)
        rows = audit_log.read_records(self.path, 3, session="A", backup_count=3)
        self.assertEqual([r["seq"] for r in rows], [10, 8, 6])

    def test_stats_reports_bounded_files(self):
        for i in range(10):
            audit_log.append(self.path, self.rec(i, size=100), max_bytes=420,
                             backup_count=2)
        st = audit_log.stats(self.path, 2)
        self.assertEqual(st["file_count"], 3)
        self.assertLessEqual(st["active_bytes"], 420)
        self.assertEqual(st["total_bytes"], sum(r["bytes"] for r in st["files"]))


class TestGatewayAuditRotation(GatewayBase):
    def setUp(self):
        super().setUp()
        for patch in (
                mock.patch.object(gateway_live, "AUDIT_MAX_BYTES", 2048),
                mock.patch.object(gateway_live, "AUDIT_BACKUPS", 4)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_ui_reads_across_rotated_files_and_reports_cap(self):
        for i in range(5):
            status, _ = self.chat("host is " + "10.20.0.10 " + "x" * 1200 + " run=%d" % i)
            self.assertEqual(status, 200)
        st = audit_log.stats(self.audit, 4)
        self.assertGreater(st["file_count"], 1)
        self.assertLessEqual(st["active_bytes"], 2048)

        code, data = get_json(self.ui_url + "/api/audit?limit=10")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["rows"]), 5)
        self.assertTrue(all(row["mode"] == "mask-on" for row in data["rows"]))
        self.assertNotIn("10.20.0.10", json.dumps(data["rows"]))

        code, state = get_json(self.ui_url + "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(state["audit"]["max_bytes"], 2048)
        self.assertEqual(state["audit"]["backup_count"], 4)
        self.assertGreater(state["audit"]["file_count"], 1)


if __name__ == "__main__":
    unittest.main()
