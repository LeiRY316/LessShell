"""DSH Workspace 项目分组镜像：读取、归属、刷新与 GUI 汇总。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import dsh_projects  # noqa: E402
import sessions  # noqa: E402

SID_A = "session-11111111-1111-1111-1111-111111111111"
SID_B = "session-22222222-2222-2222-2222-222222222222"


def write_registry(path):
    data = {
        "unit": {"name": "workspace", "version": 2},
        "global": {
            "workspaceIds": ["ws-a", "ws-b"],
            "archivedSessionIds": [SID_B],
            "pinnedSessionIds": [],
        },
        "tables": {"workspaces": {
            "ws-a": {"path": "/work/alpha", "title": "Alpha", "sessionIds": [SID_A]},
            "ws-b": {"path": "/work/beta", "title": "Beta", "sessionIds": [SID_B]},
        }},
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


def payload(session_id=SID_A, text="任务"):
    return {"prompt_cache_key": session_id,
            "input": [{"role": "user", "content": [{"type": "input_text", "text": text}]}]}


class TestDshProjects(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lesshell-projects-")
        self.path = os.path.join(self.tmp, "workspace.json")
        write_registry(self.path)

    def test_registry_preserves_dsh_order(self):
        reg = dsh_projects.registry(self.path)
        self.assertTrue(reg["available"])
        self.assertEqual([p["id"] for p in reg["projects"]], ["ws-a", "ws-b"])
        self.assertEqual(reg["projects"][0]["session_ids"], [SID_A])

    def test_prompt_cache_key_maps_to_project(self):
        ctx = dsh_projects.project_for_payload(payload(), self.path)
        self.assertEqual(ctx["project_id"], "ws-a")
        self.assertEqual(ctx["project_title"], "Alpha")
        self.assertEqual(ctx["dsh_session_id"], SID_A)
        self.assertFalse(ctx["dsh_archived"])

    def test_cwd_fallback_maps_to_longest_project(self):
        text = 'Current runtime context.\nCurrent working directory: "/work/alpha/subdir"'
        ctx = dsh_projects.project_for_payload(payload(None, text), self.path)
        self.assertEqual(ctx["project_id"], "ws-a")

    def test_missing_and_invalid_registry_degrade_without_raising(self):
        missing = dsh_projects.registry(os.path.join(self.tmp, "missing.json"))
        self.assertFalse(missing["available"])
        self.assertEqual(missing["reason"], "missing")
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("not json")
        invalid = dsh_projects.registry(self.path)
        self.assertFalse(invalid["available"])
        self.assertEqual(invalid["reason"], "invalid")

    def test_summary_counts_linked_and_ungrouped_sessions(self):
        store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        store.ensure(payload(), project=dsh_projects.project_for_payload(payload(), self.path))
        store.ensure(payload("session-untracked", "未分组任务"))
        summary = dsh_projects.summary(store.list(), self.path)
        self.assertEqual(summary["projects"][0]["session_count"], 1)
        self.assertEqual(summary["projects"][0]["dsh_session_count"], 1)
        self.assertEqual(summary["projects"][1]["archived_count"], 1)
        self.assertEqual(summary["ungrouped_count"], 1)

    def test_session_store_persists_project_context(self):
        store = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        ctx = dsh_projects.project_for_payload(payload(), self.path)
        row = store.ensure(payload(), project=ctx, dsh_session_id=SID_A)
        self.assertEqual(row["project_id"], "ws-a")
        self.assertEqual(row["dsh_session_id"], SID_A)
        reloaded = sessions.SessionStore(os.path.join(self.tmp, "sessions.json"))
        self.assertEqual(reloaded.by_code(row["code"])["project_title"], "Alpha")


if __name__ == "__main__":
    unittest.main()
