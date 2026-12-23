#!/usr/bin/env python3
"""E3 · 按编号跑六条不变量。

    python3 run_invariants.py              # 六条全跑
    python3 run_invariants.py 2 3          # 只跑有债的这两条
    python3 run_invariants.py --list       # 编目 + 状态 + 债

退出码：0 全绿；1 有失败或编号不存在。
"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import invariants  # noqa: E402
import tests.test_invariants as catalog  # noqa: E402


def show_list(selected):
    print("%-4s %-22s %-6s %s" % ("#", "不变量", "状态", "验收类"))
    print("-" * 78)
    for item in selected:
        mark = "绿" if item["status"] == "green" else "债"
        print("%-4d %-22s [%s]   %s" % (item["id"], item["name"], mark, item["cls"]))
        if item["debt"]:
            print("     └ 债：" + item["debt"])


def main(argv):
    if "--list" in argv:
        show_list(invariants.INVARIANTS)
        return 0
    numbers = []
    for arg in argv:
        if not arg.isdigit() or int(arg) not in invariants.BY_ID:
            print("编号不存在：%r（可用 1-6，--list 看编目）" % arg)
            return 1
        numbers.append(int(arg))
    selected = ([invariants.BY_ID[n] for n in numbers] if numbers
                else invariants.INVARIANTS)

    show_list(selected)
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for item in selected:
        cls = getattr(catalog, item["cls"])
        suite.addTests(loader.loadTestsFromTestCase(cls))

    print()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print()
    if result.wasSuccessful():
        debts = [i["id"] for i in selected if i["status"] == "debt"]
        print("不变量 %s：全绿%s" % (
            ",".join(str(i["id"]) for i in selected),
            "（其中 %s 为策略层绿 + 部署债，见编目）" % ",".join(map(str, debts))
            if debts else ""))
        return 0
    print("不变量失败：errors=%d failures=%d" % (len(result.errors), len(result.failures)))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
