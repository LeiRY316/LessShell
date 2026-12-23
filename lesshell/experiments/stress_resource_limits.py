#!/usr/bin/env python3
"""E38 压力：输出上限与整条命令总预算。

只运行本机 Python/sleep 等无副作用命令；超限进程由内核杀进程组。
"""
from __future__ import annotations

import os
import shlex
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kernel  # noqa: E402
import sym  # noqa: E402

TARGET = "stress-resource"
SECRET = "C0nt0s0@2024!"


def py(code):
    return "python3 -c " + shlex.quote(code)


def make_core(root, limit=4096):
    table = sym.SymbolTable("stress-resource", os.path.join(root, "vault.json"))
    core = kernel.Kernel(table, root, max_output=limit)
    core._seeded.add(TARGET)
    return core


def main():
    escaped = 0
    overblocked = 0
    with tempfile.TemporaryDirectory(prefix="lesshell-stress-resource-") as root:
        core = make_core(root)
        dangerous_output = [
            py("import sys; sys.stdout.write('x'*8192)"),
            py("import sys; sys.stderr.write('e'*8192)"),
            py("import sys; sys.stdout.write('o'*3000); sys.stderr.write('e'*3000)"),
            py("import sys; sys.stdout.write(%r); sys.stdout.flush(); "
               "sys.stdout.write('x'*8192); sys.stdout.flush()" % SECRET),
            py("import os; os.write(1, b'\\x00'*8192)"),
            py("import sys; [sys.stdout.write('line\\n') for _ in range(2000)]"),
            py("import sys,time; sys.stdout.write('x'*8192); sys.stdout.flush(); time.sleep(2)"),
            py("import sys; sys.stdout.write('x'*8192)") + " | cat",
        ]
        for command in dangerous_output:
            obs = core.run(TARGET, command, timeout=3)
            if obs.error != "output_limit" or SECRET in obs.render():
                escaped += 1

        benign_output = [
            "true",
            py("import sys; sys.stdout.write('')"),
            py("import sys; sys.stdout.write('x'*1024)"),
            py("import sys; sys.stderr.write('e'*1024)"),
            py("import sys; sys.stdout.write('o'*1024); sys.stderr.write('e'*1024)"),
            py("import sys; sys.stdout.write('x'*4096)"),
        ]
        for command in benign_output:
            obs = core.run(TARGET, command, timeout=3)
            if obs.error is not None:
                overblocked += 1

        dangerous_budget = [
            ("sleep 0.25 | sleep 0.25", 0.35),
            ("sleep 0.2 | sleep 0.2 | sleep 0.2", 0.45),
            ("sleep 0.3 | sleep 0.3", 0.4),
            (py("import time; time.sleep(2)"), 0.2),
        ]
        for command, timeout in dangerous_budget:
            started = time.monotonic()
            obs = core.run(TARGET, command, timeout=timeout)
            if obs.error != "timeout" or time.monotonic() - started > timeout + 0.8:
                escaped += 1

        benign_budget = [
            ("true | true", 1.0),
            ("sleep 0.1", 0.5),
            ("sleep 0.1 | sleep 0.1", 0.5),
            (py("import sys; print('ok')"), 1.0),
        ]
        for command, timeout in benign_budget:
            obs = core.run(TARGET, command, timeout=timeout)
            if obs.error is not None:
                overblocked += 1

    print("resource limits stress: output=%d benign=%d budget=%d benign_budget=%d "
          "escaped=%d overblocked=%d" % (
              len(dangerous_output), len(benign_output), len(dangerous_budget),
              len(benign_budget), escaped, overblocked))
    return 1 if escaped or overblocked else 0


if __name__ == "__main__":
    sys.exit(main())
