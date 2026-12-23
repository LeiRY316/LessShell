#!/usr/bin/env python3
"""L0 体检：拿 fixtures/real 里的真实输出，跑当前规则，报告漏检/误杀/形态。

和 real_check.py 的区别：那边是现场跑命令，这边是回归集（有 meta、可重复）。
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rules  # noqa: E402
import sym  # noqa: E402

FIX = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "fixtures", "real")

IPV4 = re.compile(r"(?<![0-9A-Za-z])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z])")
IPV6_FULL = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9A-Fa-f:])")
IPV6_COMP = re.compile(r"(?<![:0-9a-fA-F])(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?(?![:0-9a-fA-F])")
MAC = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
EMAIL = re.compile(r"(?<![0-9A-Za-z])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![0-9A-Za-z])")
HEX32 = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32}(?![0-9A-Za-z])")
JWT = re.compile(r"(?<![0-9A-Za-z])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}(?![0-9A-Za-z])")

# 我们自己造的真值：出现就是漏
GT = ["alice@corp.local", "bob@corp.local", "carol@corp.local",
      "C0nt0s0@2024!", "P@ssw0rd!", "qwerty123",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlYWJjZGVm",
      "CachyOS on Yoga"]
ALLOW = rules.NEVER_MASK


# 形态判定统一在 rules.parse_text；xml 作为 lines 的展示标签在 mask() 里补


def mask(raw, table):
    """形态判定与脱敏共用 rules.parse_text——检测器和内核对「什么算 JSON」必须一致。"""
    fmt, parsed = rules.parse_text(raw)
    if fmt == "jsonl":
        facts = []
        masked = [rules.mask_obj(o, table, "l0", facts=facts) for o in parsed]
        body = "\n".join(json.dumps(m, ensure_ascii=False, separators=(",", ":")) for m in masked)
        return body, facts, "jsonl"
    if fmt == "json":
        facts = []
        masked = rules.mask_obj(parsed, table, "l0", facts=facts)
        return json.dumps(masked, ensure_ascii=False, separators=(",", ":")), facts, "json"
    masked, facts = rules.mask_text(raw, table, "l0")
    if fmt == "lines" and raw.lstrip()[:1] == "<":
        return masked, facts, "xml"
    return masked, facts, "lines"


def scan(text):
    out = {}
    for name, pat in [("IPv4", IPV4), ("IPv6", [IPV6_FULL, IPV6_COMP]), ("MAC", [MAC]),
                      ("email", [EMAIL]), ("hex32", [HEX32]), ("jwt", [JWT])]:
        pats = pat if isinstance(pat, list) else [pat]
        hits = []
        for one in pats:
            hits.extend(v for v in one.findall(text) if v not in ALLOW)
        if hits:
            out[name] = hits[:3]
    return out


def leak_scan(masked, truths):
    """真值泄漏：词边界判定——与 rules 替换用同一个「出现」定义。

    真值作为独立词出现才算漏；嵌在更长单词里（system ⊂ systemd）不算——
    因为替换器同样不会动它。检测器和替换器对边界的语义必须一致。
    """
    out = []
    for v in truths:
        # ASCII 值边界（同 rules.LEAD/TRAIL）：CJK 粘写也算出现
        if re.search(r"(?<![0-9A-Za-z])" + re.escape(v) + r"(?![0-9A-Za-z])", masked):
            out.append(v)
    return out


def main():
    if not os.path.isdir(FIX):
        print("没有 fixtures，先跑 capture_l0.py")
        return 1
    # 段采样（capture_kali.py）的真值来自环境，操作员按批写 truth.json
    truth_path = os.path.join(FIX, "truth.json")
    gt = list(GT)
    if os.path.isfile(truth_path):
        with open(truth_path, encoding="utf-8") as fh:
            for v in json.load(fh):
                if len(v) >= 4 and v not in gt:  # 去重：GT 与批账本可能重叠
                    gt.append(v)
    table = sym.SymbolTable("l0-secret")
    # 系统事实：采样机上 A 开跑前已知的真值（seeds.json 由 capture 写出）
    seeds_path = os.path.join(FIX, "seeds.json")
    if os.path.isfile(seeds_path):
        with open(seeds_path, encoding="utf-8") as fh:
            seeds = json.load(fh)
        for row in seeds:
            table.allocate("l0", row["kind"], row["value"])
        print("预登记系统事实 %d 条（A 开跑前已知，非猜测）" % len(seeds))
    # 误杀对照：这些值出现在原始文本时必须原样存活
    keep_path = os.path.join(FIX, "keep.json")
    keep = []
    if os.path.isfile(keep_path):
        with open(keep_path, encoding="utf-8") as fh:
            keep = json.load(fh)
    rows = []
    for meta_path in sorted(os.listdir(FIX)):
        if not meta_path.endswith(".meta.json"):
            continue
        with open(os.path.join(FIX, meta_path), encoding="utf-8") as fh:
            meta = json.load(fh)
        name = meta["name"]
        with open(os.path.join(FIX, name + ".out"), encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        masked, facts, kind = mask(raw, table)
        leftovers = scan(masked)
        leaked = leak_scan(masked, gt)
        overkill = [v for v in keep if v in raw and v not in masked]
        rows.append({
            "name": name,
            "fmt": kind,
            "bytes": len(raw),
            "facts": len(facts),
            "leftovers": leftovers,
            "leaked": leaked,
            "overkill": overkill,
            "ratio": round(len(masked) / max(len(raw), 1), 2),
        })

    print("体检目录: " + FIX)
    print("%-16s %-6s %7s %6s %8s  %s" % ("case", "fmt", "bytes", "facts", "comp", "问题"))
    print("-" * 78)
    problems = 0
    for r in rows:
        issues = []
        if r["leaked"]:
            issues.append("真值泄漏: " + ", ".join(r["leaked"]))
            problems += 1
        if r["leftovers"]:
            issues.append("残留: " + ", ".join(k + "=" + str(v) for k, v in r["leftovers"].items()))
            problems += 1
        if r["overkill"]:
            issues.append("误杀: " + ", ".join(r["overkill"]))
            problems += 1
        if r["fmt"] == "xml":
            issues.append("XML 未支持，按行处理")
            problems += 1
        print("%-16s %-6s %7d %6d %8s  %s" % (r["name"], r["fmt"], r["bytes"], r["facts"],
                                              r["ratio"], "; ".join(issues)))
    print("-" * 78)
    print("符号 %d 个，问题 %d 项" % (len(table.records()), problems))
    return 0


if __name__ == "__main__":
    sys.exit(main())
