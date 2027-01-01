"""E17 压力测试：跨进程共享表的并发、丢失更新与失败可见性。

锁住的事实：
  · 两「进程」交替 分配+落盘：并集合并后 0 丢失（修复前丢一半，证据账三十四）
  · 真子进程连打 200 次 save：读端无撕裂、无 tmp 残留、计数单调增
  · 大表（3000 条）save/reload 时间在秒级内
  · 加密 vault（VAULT_PASS）往返一致；解密失败会抛——调用方必须留痕
  · 同尺寸不同内容的重写靠 mtime 也能被 reload 发现
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import sym  # noqa: E402

SECRET = "stress-cross-secret"
TARGET = "Na8343"


class LostUpdateTest(unittest.TestCase):
    """修复目标：两进程交替写，加法不丢。"""

    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-stress-")
        self.vault = os.path.join(self.runtime, "vault.json")

    def test_interleaved_saves_lose_no_records(self):
        a = sym.SymbolTable(SECRET, self.vault)   # 模拟网关进程
        b = sym.SymbolTable(SECRET, self.vault)   # 模拟 exec 进程
        for i in range(30):
            a.allocate(TARGET, "host", "10.0.%d.1" % i)
            a.save()
            b.allocate(TARGET, "host", "10.1.%d.1" % i)
            b.save()
        disk = sym.SymbolTable.load(SECRET, self.vault)
        self.assertEqual(len(disk.records()), 60)

    def test_same_table_threaded_saves_are_serialized(self):
        table = sym.SymbolTable(SECRET, self.vault)
        barrier = threading.Barrier(3)
        errors = []

        def worker(offset):
            try:
                for i in range(20):
                    table.allocate(TARGET, "host", "10.%d.0.%d" % (offset, i))
                barrier.wait(timeout=5)
                table.save()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in (2, 3)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        disk = sym.SymbolTable.load(SECRET, self.vault)
        self.assertEqual(len(disk.records(TARGET)), 40)
        self.assertFalse(any(".tmp." in name for name in os.listdir(self.runtime)))

    def test_both_sides_resolve_after_cross_reload(self):
        a = sym.SymbolTable(SECRET, self.vault)
        b = sym.SymbolTable(SECRET, self.vault)
        sa = a.allocate(TARGET, "host", "192.0.2.7")
        a.save()
        sb = b.allocate(TARGET, "cred", "Zx9!Qu7#Jm4")
        b.save()                      # 并集吸收 a 的记录再写
        self.assertTrue(a.reload())   # a 也吸收 b 的记录
        self.assertEqual(a.resolve(TARGET, sb), "Zx9!Qu7#Jm4")
        self.assertEqual(b.resolve(TARGET, sa), "192.0.2.7")


class SubprocessHammerTest(unittest.TestCase):
    """真子进程连写 200 次，读端反复 reload。"""

    def setUp(self):
        self.runtime = tempfile.mkdtemp(prefix="lesshell-hammer-")
        self.vault = os.path.join(self.runtime, "vault.json")

    WRITER = (
        "import sys\n"
        "sys.path.insert(0, {root!r})\n"
        "import sym\n"
        "t = sym.SymbolTable({secret!r}, {vault!r})\n"
        "for i in range(200):\n"
        "    t.allocate({target!r}, 'host', '198.18.%d.%d' % (i // 256, i % 256))\n"
        "    t.save()\n"
    )

    def test_reader_never_tears_and_converges(self):
        writer = subprocess.Popen(
            [sys.executable, "-c", self.WRITER.format(
                root=ROOT, secret=SECRET, vault=self.vault, target=TARGET)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        reader = sym.SymbolTable(SECRET, self.vault)
        last, torn = 0, 0
        deadline = time.time() + 60
        while writer.poll() is None and time.time() < deadline:
            try:
                reader.reload()
            except Exception:  # noqa: BLE001 - 并发读取异常计数，测试断言其为 0
                torn += 1          # 原子 replace 下不该发生；计下来断言为 0
                time.sleep(0.002)
                continue
            count = len(reader.records(TARGET))
            self.assertGreaterEqual(count, last)   # 并集下计数只增不减
            last = count
            time.sleep(0.002)
        self.assertEqual(writer.wait(timeout=30), 0)
        self.assertEqual(torn, 0)
        reader.reload()
        self.assertEqual(len(reader.records(TARGET)), 200)
        leftovers = [n for n in os.listdir(self.runtime) if ".tmp." in n]
        self.assertEqual(leftovers, [])


class BigTableTimingTest(unittest.TestCase):
    """3000 条记录的 save/reload 落在秒级（防 O(N²) 退化回归）。"""

    def test_big_table_roundtrip(self):
        runtime = tempfile.mkdtemp(prefix="lesshell-bigtab-")
        vault = os.path.join(runtime, "vault.json")
        t = sym.SymbolTable(SECRET, vault)
        for i in range(3000):
            t.allocate(TARGET, "host", "10.%d.%d.1" % (i // 256, i % 256))
        t0 = time.time()
        t.save()
        t1 = time.time()
        t2 = sym.SymbolTable.load(SECRET, vault)
        t3 = time.time()
        self.assertEqual(len(t2.records()), 3000)
        save_s, load_s = t1 - t0, t3 - t1
        print("\n[big-table] save=%.3fs load=%.3fs (3000 records)" % (save_s, load_s))
        self.assertLess(save_s, 5.0)
        self.assertLess(load_s, 5.0)


class EncryptedVaultTest(unittest.TestCase):
    """VAULT_PASS 往返一致；解密失败必须抛（调用方据此留痕）。"""

    def test_roundtrip_and_wrong_pass_raises(self):
        runtime = tempfile.mkdtemp(prefix="lesshell-enc-")
        vault = os.path.join(runtime, "vault.json")
        os.environ["VAULT_PASS"] = "stress-pass-9"
        try:
            t = sym.SymbolTable(SECRET, vault)
            s = t.allocate(TARGET, "host", "10.9.9.9")
            t.save()
            with open(vault, "rb") as fh:
                self.assertTrue(fh.read().startswith(b"Salted__"))   # 真加密
            peer = sym.SymbolTable.load(SECRET, vault)              # 对端：见过 v1
            self.assertEqual(peer.resolve(TARGET, s), "10.9.9.9")
            # 第三方再写一版（同密码）
            third = sym.SymbolTable.load(SECRET, vault)
            third.allocate("OTHER", "host", "10.8.8.8")
            third.save()
            # 对端密码不对 → 它下一次落盘要吸收 v2：解密必须抛，
            # 不许静默装作同步成功（调用方据此写 vault_reload 留痕）
            os.environ["VAULT_PASS"] = "wrong-pass"
            peer.allocate(TARGET, "host", "10.9.9.8")
            with self.assertRaises(Exception):
                peer.save()
        finally:
            os.environ.pop("VAULT_PASS", None)


class SameSizeRewriteTest(unittest.TestCase):
    """同尺寸重写靠 (mtime, size) 里的 mtime 分量也能发现。"""

    def test_reload_detects_same_size_change(self):
        runtime = tempfile.mkdtemp(prefix="lesshell-samesz-")
        vault = os.path.join(runtime, "vault.json")
        t = sym.SymbolTable(SECRET, vault)
        s1 = t.allocate(TARGET, "host", "192.0.2.1")
        t.save()
        reader = sym.SymbolTable.load(SECRET, vault)   # 对端进程：见过 v1
        self.assertFalse(reader.reload())              # 没人动过 → 幂等
        self.assertTrue(reader.reload() is False)      # 再来一次仍幂等
        # 同尺寸重写 + mtime 推进
        raw = open(vault, encoding="utf-8").read()
        raw2 = raw.replace('"value": "192.0.2.1"', '"value": "192.0.2.2"')
        self.assertEqual(len(raw), len(raw2))
        with open(vault, "w", encoding="utf-8") as fh:
            fh.write(raw2)
        st = os.stat(vault)
        os.utime(vault, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        self.assertTrue(reader.reload())               # 对端发现了
        fresh = sym.SymbolTable.load(SECRET, vault)
        self.assertEqual(fresh.resolve(TARGET, s1), "192.0.2.2")


if __name__ == "__main__":
    unittest.main()
