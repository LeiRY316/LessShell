"""E31 宿主注入识别表驱动判据锁（网关抽象化 E-d 第一刀，2026-12-05）。

上一代：_SKIP_PREFIXES/_INTERNAL_PREFIXES 是 DSH 硬编码（讨论稿 §1 点名
「换宿主即失灵，指纹漂移会重演 E14 孤儿账」）。本刀改 hosts.yaml 数据面：
① 默认行为与现状等价（DSH 前缀照跳）；② 换宿主零改代码；
③ 配置是权威（删默认前缀即不跳）；④ schema 非法加载即拒（fail-closed）。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import sessions  # noqa: E402


def write_hosts(text):
    tmp = tempfile.mkdtemp(prefix="lesshell-host-")
    path = os.path.join(tmp, "hosts.yaml")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class HostDialectBase(unittest.TestCase):
    def setUp(self):
        # 模块缓存与默认路径按用例隔离，退场恢复——不污染后续测试组
        self._saved_cache = dict(sessions._HOST_CACHE)
        self._saved_path = sessions._HOST_DIALECT_PATH
        self.addCleanup(self._restore)

    def _restore(self):
        sessions._HOST_CACHE.clear()
        sessions._HOST_CACHE.update(self._saved_cache)
        sessions._HOST_DIALECT_PATH = self._saved_path

    def use(self, path):
        sessions._HOST_DIALECT_PATH = path
        sessions._HOST_CACHE["path"] = None       # 强制重读
        return sessions.load_host_dialects()


class TestHostDialectConfig(HostDialectBase):
    def test_builtin_fallback_when_file_missing(self):
        # legacy 回退：配置面缺失 = 现状硬编码值，旧形态不破
        d = self.use(os.path.join(tempfile.mkdtemp(), "no-such-hosts.yaml"))
        self.assertEqual(d, sessions._builtin_dialects())
        self.assertTrue(sessions._is_skipped_text(
            "Current runtime context. This snapshot..."))
        self.assertTrue(sessions._is_internal_text(
            "Generate the session title for ..."))

    def test_yaml_authoritative_replaces_defaults(self):
        # 配置是权威：不含 DSH 默认前缀 → 旧前缀不再跳过（换宿主删旧行）
        path = write_hosts(
            'host_dialects:\n'
            '  skip_prefixes: ["Cline injects:"]\n'
            '  internal_prefixes: ["__cdb_internal__"]\n')
        self.use(path)
        self.assertTrue(sessions._is_skipped_text("Cline injects: cwd"))
        self.assertFalse(sessions._is_skipped_text(
            "Current runtime context. This snapshot..."))
        self.assertTrue(sessions._is_internal_text("__cdb_internal__ x"))

    def test_add_prefix_without_code_change(self):
        # 数据驱动加法：默认 + 新宿主前缀并存（接第二宿主的最小场景）
        path = write_hosts(
            'host_dialects:\n'
            '  skip_prefixes: ["Current runtime context",'
            ' "Time sampled while preparing", "Cline injects:"]\n'
            '  internal_prefixes: ["Generate the session title",'
            ' "__cdb_internal__"]\n')
        self.use(path)
        for text in ("Current runtime context. x",
                     "Time sampled while preparing turn",
                     "Cline injects: cwd"):
            self.assertTrue(sessions._is_skipped_text(text), text)
        self.assertTrue(sessions._is_internal_text(
            "Generate the session title for session"))

    def test_bad_schema_rejected_at_load(self):
        # fail-closed：未知键 / 非列表值 / 顶层错键 → HostDialectError
        with self.assertRaises(sessions.HostDialectError):
            self.use(write_hosts('host_dialects:\n  skip_prefixes: ["a"]\n'
                                 '  typo_key: ["b"]\n'))
        with self.assertRaises(sessions.HostDialectError):
            self.use(write_hosts('host_dialects:\n'
                                 '  skip_prefixes: "not-a-list"\n'
                                 '  internal_prefixes: ["a"]\n'))
        with self.assertRaises(sessions.HostDialectError):
            self.use(write_hosts('wrong_top_level:\n'
                                 '  skip_prefixes: ["a"]\n'))

    def test_half_dialect_rejected(self):
        # 半套档案比没有更危险：缺 internal_prefixes → 加载即拒
        with self.assertRaises(sessions.HostDialectError):
            self.use(write_hosts('host_dialects:\n'
                                 '  skip_prefixes: ["a"]\n'))

    def test_repo_hosts_yaml_matches_builtin(self):
        # 入库数据面与内置默认一致——首次加载不改变任何既有行为
        d = sessions._parse_hosts_yaml(
            os.path.join(ROOT, "hosts.yaml"))
        self.assertEqual(d["skip_prefixes"],
                         sessions._builtin_dialects()["skip_prefixes"])
        self.assertEqual(d["internal_prefixes"],
                         sessions._builtin_dialects()["internal_prefixes"])


class TestSessionUsesDialects(HostDialectBase):
    def test_injected_user_message_skipped_by_fingerprint(self):
        # 端到端（E14 根治锁同款形态）：注入消息被档案跳过 → 指纹与干净对话一致
        injected = sessions.fingerprint({"messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "Current runtime context. x"},
            {"role": "user", "content": "任务X"}]})
        clean = sessions.fingerprint(
            {"messages": [{"role": "system", "content": "sys"},
                          {"role": "user", "content": "任务X"}]})
        self.assertEqual(injected, clean)

    def test_custom_dialect_new_host_end_to_end(self):
        # 换宿主零改代码的端到端判据：自定义档案下，新宿主的注入消息不建会话
        path = write_hosts(
            'host_dialects:\n'
            '  skip_prefixes: ["HostB runtime:"]\n'
            '  internal_prefixes: ["__hostb_internal__"]\n')
        self.use(path)
        self.assertTrue(sessions.is_internal({"messages": [
            {"role": "user", "content": "HostB runtime: snapshot"},
            {"role": "user", "content": "HostB runtime: more"}]}))
        code = sessions.fingerprint({"messages": [
            {"role": "user", "content": "HostB runtime: snapshot"},
            {"role": "user", "content": "任务X"}]})
        self.assertEqual(code, sessions.fingerprint(
            {"messages": [{"role": "user", "content": "任务X"}]}))


if __name__ == "__main__":
    unittest.main()
