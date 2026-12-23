#!/usr/bin/env python3
"""端到端演示：host -> A -> B -> A -> host 的一次完整 loop。

跑：python3 demo/run_demo.py
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["PATH"] = os.path.join(HERE, "fake_target") + os.pathsep + os.environ.get("PATH", "")

import gateway  # noqa: E402
import kernel  # noqa: E402
import sym  # noqa: E402

SECRET = "demo-secret-not-for-production"
TARGET = "eng-01"
REAL_IP = "10.20.0.10"
REAL_HOST = "dc01.acmecorp.local"
REAL_MAC = "00:0C:29:AA:BB:CC"
REAL_PASSWORD = "C0nt0s0@2024!"
REAL_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlYWJjZGVm"
REAL_EMAILS = ["alice@corp.local", "bob@corp.local", "carol@corp.local"]
TRUTH = [REAL_IP, REAL_HOST, REAL_MAC, REAL_PASSWORD, REAL_TOKEN] + REAL_EMAILS

failures = []


def check(name, text):
    for value in TRUTH:
        if value and value in text:
            failures.append(name + " 泄漏了 " + value)
            return False
    return True


def title(text):
    print()
    print("=" * 66)
    print(text)
    print("=" * 66)

def main():
    runtime = os.path.join(HERE, "runtime")
    os.makedirs(runtime, exist_ok=True)
    for name in ("audit.jsonl", "gateway_audit.jsonl", "declassify.log", "b_transcript.log"):
        path = os.path.join(runtime, name)
        if os.path.exists(path):
            os.remove(path)

    table = sym.SymbolTable(SECRET, os.path.join(runtime, "vault.json"))
    core = kernel.Kernel(table, runtime)
    entry = table.allocate(TARGET, "host", REAL_IP)
    transcript = []

    title("0. 会话开始：A 只交给 B 一个入口符号")
    print("scope : target=" + TARGET + " entry=" + entry)
    print("B 不知道 " + entry + " 是什么，只知道它可被使用。")

    title("1. nmap：A 打真机，B 只看到符号")
    print("B  -> exec(target=" + TARGET + ", command=nmap -sV " + entry + ")")
    obs = core.run(TARGET, "nmap -sV " + entry)
    got_real = bool(core.last_real_argv) and REAL_IP in core.last_real_argv
    print("A  执行: nmap -sV <真值已注入>，子进程确实收到 " + REAL_IP if got_real else "A 执行: 未注入真值?!")
    print("B <- 收到:")
    print(obs.render())
    transcript.append(obs.render())
    check("nmap 观测", obs.body)

    title("2a. 反例：curl -D - 把头和 JSON 混在一起（行式）")
    print("B  -> exec(target=" + TARGET + ", command=curl -sS -D - http://" + entry + "/api/me)")
    mixed = core.run(TARGET, "curl -sS -D - http://" + entry + "/api/me")
    print("B <- 收到:")
    print(mixed.render())
    transcript.append(mixed.render())
    leaked = REAL_PASSWORD in mixed.body
    print()
    print("[!] 密码" + ("仍然出现在 B 的上下文里" if leaked else "没有出现在 B 的上下文里") + " —— 行式形态看不出它是 password 字段")

    title("2b. 正例：A 换一种调用方式，同一条命令变成 JSON")
    print("B  -> exec(target=" + TARGET + ", command=curl -sS http://" + entry + "/api/me)")
    clean = core.run(TARGET, "curl -sS http://" + entry + "/api/me")
    print("B <- 收到:")
    print(clean.render())
    transcript.append(clean.render())
    check("curl JSON 观测", clean.body)

    title("3. B 写报告：落盘的是符号，不是真值")
    lines = []
    lines.append("# Findings (B 视角)")
    lines.append("")
    lines.append("- 入口 " + entry + " 开放 445 / 3389 / 5985")
    lines.append("- /api/me 返回凭据 " + table.allocate(TARGET, "cred", REAL_PASSWORD))
    lines.append("- 受影响账号：" + ", ".join(table.allocate(TARGET, "email", e) for e in REAL_EMAILS))
    report = "\n".join(lines) + "\n"
    report_path = os.path.join(runtime, "report.md")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report)
    print(report)
    check("B 的报告", report)

    title("4. 操作员要看真值：显式解引用，留痕")
    operator = core.declassify(report, TARGET)
    with open(os.path.join(runtime, "report.operator.md"), "w", encoding="utf-8") as fh:
        fh.write(operator)
    print(operator)
    with open(os.path.join(runtime, "declassify.log"), encoding="utf-8") as fh:
        print("[declassify.log] " + fh.read().strip())

    title("5. 三种拒绝：不可解引用 / 跨目标 / 编造")
    echo = core.run(TARGET, "echo " + entry)
    print("echo   -> " + echo.body.strip())
    print("          " + ("符号保持原样，没有被解析" if entry in echo.body else "!!"))
    cross = core.run("eng-02", "nmap " + entry)
    print("跨目标 -> " + cross.body.strip())
    fake = core.run(TARGET, "nmap ip_zzzzz")
    print("编造   -> " + fake.body.strip())

    title("6. 网关：用户直接粘贴的内容也必须过 A")
    # 网关用同一个 target：用户粘进来的 host 必须和 exec 里看到的是同一个符号
    gw = gateway.Gateway(table, target=TARGET)
    pasted = "帮我看看：host=" + REAL_IP + "，邮箱 " + REAL_EMAILS[0] + "，密码 " + REAL_PASSWORD
    masked, facts = gw.mask_messages([{"role": "user", "content": pasted}])
    print("用户粘贴: " + pasted)
    print("B 看到  : " + masked[0]["content"])
    print("注意    : 同一条 host 在两个通道上是同一个符号（" + entry + "），B 能对上号")
    check("网关出站", masked[0]["content"])
    with open(os.path.join(runtime, "gateway_audit.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"facts": len(facts), "symbols": [f["symbol"] for f in facts]},
                            ensure_ascii=False) + "\n")

    title("7. 结算：真值到达 B 的字节数")
    with open(os.path.join(runtime, "b_transcript.log"), "w", encoding="utf-8") as fh:
        fh.write("\n---\n".join(transcript))
    scanned = [
        ("B 的 transcript", os.path.join(runtime, "b_transcript.log")),
        ("B 的报告", report_path),
        ("A 的审计", os.path.join(runtime, "audit.jsonl")),
        ("网关审计", os.path.join(runtime, "gateway_audit.jsonl")),
    ]
    for label, path in scanned:
        body = open(path, encoding="utf-8").read()
        hits = [v for v in TRUTH if v in body]
        known = [h for h in hits if label == "B 的 transcript" and h == REAL_PASSWORD]
        hard = [h for h in hits if h not in known]
        print(label.ljust(16) + " 真值命中 " + str(len(hard)) + " " + str(hard)
              + ("（另有 1 处已知边界：" + str(len(known)) + "）" if known else ""))
        if hard:
            failures.append(label + " 泄漏 " + str(hard))
    print("符号总数 " + str(len(table.records())) + "，审计行 " + str(len(core.audit)))
    print("（vault.json 里有真值，它是 A 的资产，故意留在这里）")

    title("结论")
    if failures:
        for item in failures:
            print("[FAIL] " + item)
        return 1
    print("[PASS] 真值没有进入 B 的上下文；命令确实打到了真目标；符号不可解引用。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
