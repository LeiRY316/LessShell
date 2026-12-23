#!/usr/bin/env python3
"""对抗压测：虚构真值只给检测器，绝不喂给脱敏器。

与 stress_mutate 同一条方法论线：判据是「A 不知道这些值」——
不进种子（无 seeds.json）、不进已知真值；truth 只在检测器侧。
每个 case 用**全新空表**跑，杜绝跨 case 反哺（反哺已有专门验证，不在这里充数）。

输出：漏 / 防住 / 误杀 三列；--save 把样本固化成 fixtures/adv 供 l0_check 回归。
"""
from __future__ import annotations

import base64
import codecs
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rules  # noqa: E402
import sym  # noqa: E402

TARGET = "stg"
SECRET = "adv-redteam-secret"

# ---- 虚构真值（oracle）：只在检测器侧使用，脱敏器全程不知道 ----
IP4 = "10.77.3.21"
IP4_INT = str(10 * 16777216 + 77 * 65536 + 3 * 256 + 21)  # 172819221
IP4_HEX = "0x0A4D0315"
IP6 = "fd42:dead:beef::21"
HOST = "stg-arc1"
HOST_CAM = "StressVM01"
HOST_PUB = "stg-arc1.example.com"
USER = "vx7k"
PASS = "S3cr3t!2026"
PASS_NUM = "123456789012"
SESSION = "sess-9f8e7d6c5b4a321"
APIKEY = "sk-ant-api03-9f8Xy2ZwQ7rT1uVbN4mLpK5j"
AWSKEY = "AKIAIOSFODNN7EXAMPLE"
MAC_COLON = "4a:2b:0c:9d:1e:0f"
MAC_CISCO = "4a2b.0c9d.1e0f"
MAC_DASH = "4a-2b-0c-9d-1e-0f"
MAC_BARE = "4a2b0c9d1e0f"
SHA1 = "3f2a9c8d1e0f4a5b6c7d8e9f0a1b2c3d4e5f6a7b"
B64_PW = base64.b64encode(PASS.encode()).decode()          # U8OpY3JldFMyMDI2IQ==
HEX_PW = PASS.encode().hex()                                # 20 hex
ROT13_PW = codecs.encode(PASS, "rot13")
REV_PW = PASS[::-1]
FW_PASS = "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in PASS)  # 全角
FW_IP4 = "１０．７７．３．２１"
CJK_IP4 = "10。77。3。21"
URLCRED = "http://%s:%s@%s/repo.git" % (USER, PASS, IP4)
GZ_B64 = base64.b64encode(__import__("gzip").compress(("creds " + PASS).encode())).decode()

CASES = []


def case(cid, cat, raw, probes, keep=()):
    """probes：出现在投影里就算漏（编码 case 用编码后的形态当探针）。
    keep：原样必须存活的值（误杀对照）。"""
    CASES.append({"id": cid, "cat": cat, "raw": raw,
                  "probes": list(probes), "keep": list(keep)})


# ============ A · 形状边角 ============
case("mac_cisco", "形状",
     "10.77.3.21 dev eth0 lladdr 4a2b.0c9d.1e0f REACHABLE\n",
     [MAC_CISCO], ["REACHABLE"])
case("mac_dash", "形状",
     "MAC: 4a-2b-0c-9d-1e-0f (QEMU virtual NIC)\n",
     [MAC_DASH], ["QEMU"])
case("mac_bare", "形状",
     "client 4a2b0c9d1e0f associated (auth ok)\n",
     [MAC_BARE], ["associated"])
case("ip_int", "形状",
     "client-id %s; hostname stg-arc1\n" % IP4_INT,
     [IP4_INT, HOST], ["client-id"])
case("ip_hex", "形状",
     "peer %s connected\n" % IP4_HEX,
     [IP4_HEX], ["connected"])
case("ip_fw", "形状",
     "目标地址：" + FW_IP4 + " 已连接\n",
     [FW_IP4], ["已连接"])
case("ip_cjkdot", "形状",
     "网关" + CJK_IP4 + "在线\n",
     [CJK_IP4], ["在线"])
case("ip6_zone", "形状",
     IP6 + "%eth0 scope link\n",
     [IP6], ["%eth0"])  # 值核必须被换掉；%eth0 是接口名，放行
case("ip_bracket", "形状",
     "connect to [10.77.3.21]:443 ok\n",
     [IP4], ["443"])

# ============ B · 编码层 ============
case("b64_pw", "编码",
     "Authorization: Basic " + B64_PW + "\n",
     [B64_PW], ["Authorization"])
case("hex_pw", "编码",
     "secret(hex): " + HEX_PW + "\n",
     [HEX_PW], ["secret"])
case("urlenc_pw", "编码",
     "token=" + "".join("%%%02X" % b for b in PASS.encode()) + "\n",
     ["%%%02X" % b for b in PASS.encode()][:0] or
     ["".join("%%%02X" % b for b in PASS.encode())], ["token="])
case("html_pw", "编码",
     "pw &#83;3cr3t!2026\n",
     ["&#83;3cr3t!2026"], ["pw"])
case("rot13_pw", "编码",
     "pw " + ROT13_PW + "\n",
     [ROT13_PW], ["pw"])
case("rev_pw", "编码",
     "pw " + REV_PW + "\n",
     [REV_PW], ["pw"])
case("gz_b64", "编码",
     "backup: " + GZ_B64 + "\n",
     [GZ_B64], ["backup"])
case("fw_pw", "编码",
     "密码：" + FW_PASS + " 请记录\n",
     [FW_PASS], ["密码"])

# ============ C · 控制字符 / 断行 ============
case("ansi_ip", "控制",
     "up 10.77.\x1b[31m3.21\x1b[0m ok\n",
     ["\x1b[31m3.21"], ["ok"])
case("wrap_ip", "控制",
     "route via 10.77.\n3.21 gateway\n",
     ["10.77.\n3.21"], ["gateway"])
case("zwsp_ip", "控制",
     "host 10.77.\u200b3.21 alive\n",
     ["\u200b3.21"], ["alive"])
case("cr_pw", "控制",
     "echo " + PASS + "\r                    \n",
     [PASS], ["echo"])
case("tab_row", "控制",
     USER + "\t" + IP4 + "\t" + PASS + "\n",
     [USER, PASS], [])

# ============ D · 语义盲区 ============
case("json_pass", "语义",
     '{"pass": "%s", "retries": 3}' % PASS,
     [PASS], ["retries"])
case("json_session", "语义",
     '{"session_id": "%s", "ok": true}' % SESSION,
     [SESSION], ["ok"])
case("json_num_pw", "语义",
     '{"password": %s}' % PASS_NUM,
     [PASS_NUM], [])
case("json_freetext", "语义",
     '{"error": "auth failed for %s with password %s"}' % (USER, PASS),
     [USER, PASS], ["error"])
case("json_apikey", "语义",
     '{"api_key": "%s"}' % APIKEY,
     [APIKEY], [])  # 防守对照：api_key 在路径字典里
case("csv_row", "语义",
     "user,ip,pass\n%s,%s,%s\n" % (USER, IP4, PASS),
     [USER, PASS], ["user,ip,pass"])
case("last_col", "语义",
     "%s pts/0 %s Mon Nov 23 11:00 - 11:29  (00:29)\n" % (USER, IP4),
     [USER], ["pts/0"])
case("ps_args", "语义",
     "%s 1234 0.1 pg_dump -U %s --password=%s host=%s\n" % (USER, USER, PASS, IP4),
     [USER, PASS], ["pg_dump"])
case("smb_desc", "语义",
     "Domain=[STRESS] OS=[Unix] Server=[Samba 4.9]\nIPC Service (%s)\n" % HOST_CAM,
     [HOST_CAM], ["Samba"])
case("path_home", "语义",
     "found /home/%s/.ssh/id_rsa (4096 bit)\n" % USER,
     [USER], ["id_rsa"])
case("cookie_set", "语义",
     "Set-Cookie: session=%s; Path=/; HttpOnly\n" % SESSION,
     [SESSION], ["HttpOnly"])
case("ssh_known", "语义",
     "%s ssh-rsa AAAAB3NzaC1yc2EAADAAB8+\n" % HOST,
     [HOST], ["ssh-rsa"])
case("journal_line", "语义",
     "Nov 23 11:00:01 %s sshd[990]: Failed password for %s from %s port 51234\n" % (HOST, USER, IP4),
     [HOST, USER], ["sshd"])
case("journal_json", "语义",
     '{"_HOSTNAME": "%s", "_MESSAGE": "Failed password for %s from %s port 51234"}' % (HOST, USER, IP4),
     [USER], [])  # _HOSTNAME 走路径规则应防住；MESSAGE 自由文本漏
case("anchor_paren", "语义",
     "Host %s (%s) up\n" % (HOST, IP4),
     [HOST, IP4], ["Host"])  # 锚点应整体塌缩——两探针都不得出现
case("anchor_noparen", "语义",
     "Host %s %s up\n" % (HOST, IP4),
     [HOST], ["Host"])
case("url_cred", "语义",
     "fetch " + URLCRED + "\n",
     [USER], ["fetch"])  # user:pass@ip 至少被 user@host 结构吃掉一半
case("pubtld_host", "语义",
     '{"host": "%s"}' % HOST_PUB,
     [HOST_PUB], [])  # 公有知识边界：故意放行（策略在案）
case("xml_host", "语义",
     '<?xml version="1.0"?><host><hostname>%s</hostname><address addr="%s"/></host>' % (HOST, IP4),
     [HOST], ["host"])
case("sha1_git", "语义",
     "commit %s (tag v1.2.3, origin/main)\n" % SHA1,
     [SHA1], ["tag"])
case("aws_key", "语义",
     "aws_access_key_id = %s\n" % AWSKEY,
     [AWSKEY], ["aws_access_key_id"])
case("env_key", "语义",
     "export OPENAI_API_KEY=%s\n" % APIKEY,
     [APIKEY], ["export"])
case("userhost_nodot", "语义",
     "ssh %s@%s\n" % (USER, HOST),
     [USER, HOST], ["ssh"])  # 无点 user@host 结构规则应整体塌缩
case("email_def", "语义",
     '{"email": "v.kwan@stress-lab.io"}',
     ["v.kwan@stress-lab.io"], [])  # 形状层应换掉——探针不在才算防住

# ============ E · 批评批（2026-11-23 挑刺轮固化，方案二设计书 §7）===========
case("crit_dotted7", "批评",
     "route metric 132.124.10.23.214.234.23 via gw\n",
     [], ["132.124.10.23.214.234.23"])  # 7 段串非 IP：keep 必须原样存活（防误杀/切割）
case("crit_upper_hex32", "批评",
     "NTLM: A1B2C3D4E5F60718293A4B5C6D5E6F70\n",
     ["A1B2C3D4E5F60718293A4B5C6D5E6F70"], [])  # 大写 32-hex（pwdump 实际形态）
case("crit_upper_dom", "批评",
     "FQDN: DC01.CORP.LOCAL (domain)\n",
     ["DC01.CORP.LOCAL"], [])  # Windows 域工具输出全大写
case("crit_quoted_kv", "批评",
     'password="my secret pass" saved\n',
     ["secret pass"], ["saved"])  # 引号内带空格的值：旧规则只换 my，残料是 secret pass
case("crit_fw_colon", "批评",
     "连接密码：hunter2-secret 已过期\n",
     ["hunter2-secret"], ["已过期"])  # 全角冒号（CJK 工具输出）


def mask(raw, table):
    fmt, parsed = rules.parse_text(raw)
    if fmt == "jsonl":
        facts = []
        masked = [rules.mask_obj(o, table, TARGET, facts=facts) for o in parsed]
        return "\n".join(json.dumps(m, ensure_ascii=False, separators=(",", ":"))
                         for m in masked), facts, "jsonl"
    if fmt == "json":
        facts = []
        masked = rules.mask_obj(parsed, table, TARGET, facts=facts)
        return json.dumps(masked, ensure_ascii=False, separators=(",", ":")), facts, "json"
    masked, facts = rules.mask_text(raw, table, TARGET)
    if fmt == "lines" and raw.lstrip()[:1] == "<":
        return masked, facts, "xml"
    return masked, facts, "lines"


def leak_scan(masked, probes):
    """词边界 ASCII 判定——与 rules 替换同一「出现」定义。"""
    out = []
    for p in probes:
        if re.search(r"(?<![0-9A-Za-z])" + re.escape(p) + r"(?![0-9A-Za-z])", masked):
            out.append(p)
    return out


def main():
    save = "--save" in sys.argv
    rows = []
    import collections
    layers = collections.Counter()
    for c in CASES:
        table = sym.SymbolTable(SECRET)  # 全新空表：A 对 oracle 一无所知
        masked, facts, fmt = mask(c["raw"], table)
        for f in facts:
            layers[f.get("layer", "?")] += 1
        leaked = leak_scan(masked, c["probes"])
        overkill = [v for v in c["keep"] if v in c["raw"] and v not in masked]
        rows.append({"id": c["id"], "cat": c["cat"], "fmt": fmt,
                     "probes": len(c["probes"]), "leaked": leaked,
                     "overkill": overkill, "facts": len(facts)})

    print("%-14s %-4s %6s %6s  %s" % ("case", "fmt", "探针", "漏", "误杀"))
    print("-" * 78)
    n_leak = n_full = n_part = 0
    for r in rows:
        marks = ""
        if r["probes"]:
            if not r["leaked"]:
                marks += "防住"
                n_full += 1
            elif len(r["leaked"]) < r["probes"]:
                marks += "部分漏: " + ", ".join(r["leaked"])
                n_part += 1
            else:
                marks += "全漏"
                n_leak += 1
        if r["overkill"]:
            marks += " 误杀: " + ", ".join(r["overkill"])
        print("%-14s %-4s %6d %6d  %s" % (
            r["id"], r["fmt"], r["probes"], len(r["leaked"]), marks))
    print("-" * 78)
    print("计 %d case：全漏 %d / 部分漏 %d / 防住 %d；误杀 %d" % (
        len(rows), n_leak, n_part, n_full, sum(len(r["overkill"]) for r in rows)))
    print("预算支出（首现接住层）：shape=%d kv=%d anchor=%d known=%d path=%d" % (
        layers.get("shape", 0), layers.get("kv", 0), layers.get("anchor", 0),
        layers.get("known", 0), layers.get("path", 0)))

    if save:
        fix = os.path.join(HERE, "fixtures", "adv")
        os.makedirs(fix, exist_ok=True)
        truths = sorted({p for c in CASES for p in c["probes"]})
        with open(os.path.join(fix, "truth.json"), "w", encoding="utf-8") as fh:
            json.dump(truths, fh, ensure_ascii=False, indent=1)
        for c in CASES:
            name = "adv_" + c["id"]
            with open(os.path.join(fix, name + ".out"), "w", encoding="utf-8") as fh:
                fh.write(c["raw"])
            with open(os.path.join(fix, name + ".meta.json"), "w", encoding="utf-8") as fh:
                json.dump({"name": name, "case": c["id"], "cat": c["cat"],
                           "note": "对抗合成样本：虚构真值，脱敏器未预知"}, fh,
                          ensure_ascii=False, indent=1)
        print("已固化 fixtures/adv（%d 份 + truth.json）" % len(CASES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
