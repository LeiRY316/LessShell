#!/usr/bin/env python3
"""E2 · 冷启动验收：一条命令跑完新机判据，数字不对就非零退出。

    python3 verify.py            # 离线基线（主动剥掉 M 钥匙 / VAULT_PASS）
    python3 verify.py --live     # 保留当前 env（档 A 活 M 形态；数字可能不同）

公开仓库判据（仅合成夹具，不含 captured 真值样本）：
  至少 488 断言全绿 + 六条不变量全绿 + run_demo PASS +
  adv_check 51 case 26/1/23 误杀 0 + l0 四批问题数 2/1/2/27 +
  pre_m 压力 389 秘密 / 24 良性，泄漏 0、过掩 0 +
  tool_policy 压力 87 危险 / 19 良性，逃逸 0、过阻 0 +
  resource_limits 压力 8 输出 / 6 良性 + 4 预算 / 4 良性，逃逸 0、过阻 0 +
  audit_rotation 压力 80 条全部保留，单文件有上限、归档可查。
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
# 下界：新增测试不必改这里，但少于 488 条即视为回归。
EXPECTED_TESTS = 488
EXPECTED_ADV = {"全漏": 26, "部分漏": 1, "防住": 23, "误杀": 0}
EXPECTED_ADV_CASES = 51
EXPECTED_L0 = {"real": 2, "kali": 1, "stress": 2, "adv": 27}

FAILS = []


def env_for_run(live: bool):
    env = dict(os.environ)
    env["PYTHONPATH"] = HERE + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    if not live:
        for key in ("OPENCODE_API_KEY", "STEP_API_KEY", "M_BASE_URL", "M_MODEL",
                    "M_SESSION", "VAULT_PASS", "ANTHROPIC_API_KEY",
                    "ANTHROPIC_AUTH_TOKEN", "LESSHELL_M_BACKEND", "M_BACKEND",
                    "M_MODEL_PATH", "M_LOCAL_PYTHON", "M_LOCAL_WORKER",
                    "M_LOCAL_TIMEOUT", "M_LOCAL_STARTUP_TIMEOUT",
                    "M_LOCAL_MAX_LENGTH", "M_LOCAL_OVERLAP",
                    "M_LOCAL_BATCH_TIMEOUT", "M_LOCAL_MAX_INPUT_BYTES",
                    "LESSHELL_SECRET", "LESSHELL_RUNTIME", "LESSHELL_CONSOLE_TOKEN",
                    "LESSHELL_AUDIT_PASS_THROUGH_BODY"):
            env.pop(key, None)
    return env


def run(argv, env, timeout=300):
    proc = subprocess.run(argv, cwd=HERE, env=env, capture_output=True, text=True,
                          timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def check(name, ok, detail=""):
    print("%-24s %s %s" % (name, "[PASS]" if ok else "[FAIL]", detail))
    if not ok:
        FAILS.append(name + (": " + detail if detail else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="保留 env 中的 M 钥匙（活 M 档）")
    ap.add_argument("--dsh", action="store_true",
                    help="额外运行 DSH 收口十探针（需要本机 dsh；使用 mock 上游）")
    opts = ap.parse_args()
    env = env_for_run(opts.live)
    print("cwd   :", HERE)
    print("python:", sys.version.split()[0], "|", PY)
    print("env   :", "live（保留钥匙）" if opts.live else "offline（已剥 M 钥匙/VAULT_PASS）")
    print("-" * 78)

    # ① 单元测试
    code, out, err = run([PY, "-m", "unittest", "discover", "-s", "tests", "-t", "."], env)
    m = re.search(r"Ran (\d+) tests?", err)
    tests = int(m.group(1)) if m else -1
    check("unit tests", code == 0 and tests >= EXPECTED_TESTS and "\nOK" in err,
          "Ran %d / minimum %d" % (tests, EXPECTED_TESTS))

    # ② 六条不变量（编目过滤运行）
    code, out, err = run([PY, "run_invariants.py"], env)
    check("invariants 1-6", code == 0 and "全绿" in out, "exit=%d" % code)

    # ③ 端到端演示
    code, out, err = run([PY, "run_demo.py"], env)
    check("run_demo", code == 0 and "[PASS]" in out and "[FAIL]" not in out,
          "exit=%d" % code)

    # ④ 对抗批
    code, out, err = run([PY, "adv_check.py"], env)
    found, cases = {}, -1
    m = re.search(r"计 (\d+) case：全漏 (\d+) / 部分漏 (\d+) / 防住 (\d+)；误杀 (\d+)", out)
    if m:
        cases = int(m.group(1))
        found = dict(zip(EXPECTED_ADV, map(int, m.groups()[1:])))
    check("adv_check", code == 0 and cases == EXPECTED_ADV_CASES and found == EXPECTED_ADV,
          "case %s / got %s" % (cases, found or "未解析到计分行"))

    # ④.5 M 输入前硬秘密屏蔽压力：直接/编码/嵌套/随机样本 + 良性过掩
    code, out, err = run([PY, "experiments/stress_pre_m.py"], env)
    expected_stress = "pre_m stress: secret=389 benign=24 leaked=0 overmasked=0"
    check("pre_m stress", code == 0 and expected_stress in out,
          (out.strip().splitlines() or ["无输出"])[-1])

    # ④.6 工具能力/参数策略压力：危险 argv 全拒，良性 argv 全放，target 绑定生效
    code, out, err = run([PY, "experiments/stress_tool_policy.py"], env)
    expected_policy = ("tool_policy stress: dangerous=87 benign=19 "
                       "escaped=0 overblocked=0 target_binding=ok")
    check("tool_policy stress", code == 0 and expected_policy in out,
          (out.strip().splitlines() or ["无输出"])[-1])

    # ④.7 执行资源边界：输出超限杀进程组、整条管道共享总预算
    code, out, err = run([PY, "experiments/stress_resource_limits.py"], env)
    expected_resources = ("resource limits stress: output=8 benign=6 budget=4 "
                          "benign_budget=4 escaped=0 overblocked=0")
    check("resource limits stress", code == 0 and expected_resources in out,
          (out.strip().splitlines() or ["无输出"])[-1])

    # ④.8 审计轮转：活跃文件有上限，归档可查，压力集零丢失
    code, out, err = run([PY, "experiments/stress_audit_rotation.py"], env)
    expected_audit = "audit rotation stress: records=80 retained=80 cap=16384 escaped=0"
    check("audit rotation stress", code == 0 and expected_audit in out,
          (out.strip().splitlines() or ["无输出"])[-1])

    # ④.9 可选 DSH 收口十探针：本机 dsh + mock 上游，不调用真实模型
    if opts.dsh:
        code, out, err = run([PY, "experiments/dsh_closure_probe.py",
                              "--port", "18793", "--ui-port", "18794"], env)
        check("dsh closure probe", code == 0 and "[PASS] P9" in out,
              (out.strip().splitlines() or ["无输出"])[-1])

    # ⑤ l0 四批
    for batch, expected in EXPECTED_L0.items():
        code, out, err = run([PY, "l0_check.py", os.path.join("fixtures", batch)], env)
        m = re.search(r"问题 (\d+) 项", out)
        got = int(m.group(1)) if m else -1
        check("l0 " + batch, code == 0 and got == expected,
              "问题 %s / expected %d" % (got, expected))

    print("-" * 78)
    if FAILS:
        print("验收失败 %d 项：" % len(FAILS))
        for item in FAILS:
            print("  -", item)
        return 1
    print("验收通过：%d 断言 + 六条不变量 + demo + adv + l0 四批 + pre_m/tool_policy/resource_limits/audit_rotation 压力，数字全对。"
          % tests)
    return 0


if __name__ == "__main__":
    sys.exit(main())
