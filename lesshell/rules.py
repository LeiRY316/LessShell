"""规则：路径优先，形状兜底。顺序不能反——路径命中是语义事实，形状命中是猜测。

mask_text 三层：已知真值（A 持有）→ 锚点配对（结构事实）→ 形状（猜测）。
"""
from __future__ import annotations

import json
import re
import shlex
import shutil
from functools import lru_cache

NEVER_MASK = {"0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255"}

# ---- 流规范化（normalizer v0，对抗压测 2026-11-23 实证必需）----
# whatweb 彩色输出实测：\x1b[22m192.0.2.50\x1b[0m —— 色码尾巴 m 是字母数字，
# 挡住 LEAD 断言，连 A 已登记的入口 IP 都裸奔（证据十五）。零宽字符劈半 IP 同理。
# 这些字节对 B 无语义，是排版噪音：进三层规则前先剥掉；fmt 不变。
ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")


def normalize_stream(text: str) -> str:
    return ZERO_WIDTH.sub("", ANSI_CSI.sub("", text))

# 符号形状的本地副本：rules 保持不依赖 sym，可独立测试
SYMBOLISH = re.compile(r"(?:ip|host|dom|email|user|cred|mac|url|path)_[a-z2-7]{5}")
SYMBOL_TRAILING_CHARS = "\"'`“”‘’「」；;，,。.!?：:｜|│= \t\r\n"


def is_symbol_like(value: str) -> bool:
    """符号核心带包裹标点、表格边界或 base64 尾垫时仍不是新真值。"""

    candidate = str(value or "").strip()
    while candidate and candidate[-1] in SYMBOL_TRAILING_CHARS:
        candidate = candidate[:-1].rstrip()
    return bool(SYMBOLISH.fullmatch(candidate))


@lru_cache(maxsize=256)
def is_executable_name(value: str) -> bool:
    """命令名是协议/工具标识，不是真值。即使表里误登记了 sshpass/curl 这类
    值，也不能把可执行文件位置掩成符号，否则 Kernel 会把符号当程序名执行。"""
    return bool(value) and not SYMBOLISH.fullmatch(value) and shutil.which(value) is not None


def is_command_position(text: str, start: int) -> bool:
    """判断匹配起点是否位于 shell 段落的命令位置（支持 sudo/timeout/env 等包装）。"""
    prefix = text[:start]
    cut = max(prefix.rfind(ch) for ch in "\n;|&")
    before = prefix[cut + 1:].strip()
    if not before:
        return True
    try:
        tokens = shlex.split(before)
    except ValueError:
        return False
    wrappers = {"sudo", "timeout", "env", "command", "exec", "nice", "nohup"}
    return all(tok in wrappers or tok.startswith("-") or tok.isdigit() or "=" in tok
               for tok in tokens)

# 值边界（ASCII 断言）：真值由 ASCII 字母数字与少量符号构成，CJK 是天然分界——
# 中文用户无空格粘写（「对192.0.2.50进行」）不算词内。实测教训：\b 在 Unicode
# 模式下把汉字当词字符，粘写值全部漏掉（证据十三）。
LEAD = r"(?<![0-9A-Za-z])"
TRAIL = r"(?![0-9A-Za-z])"

SHAPES = [
    ("email", re.compile(LEAD + r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}" + TRAIL)),
    # 无点 user@host（ssh 目标型：ll@power / root@IP）。结构即身份，不认拼写。
    # 带点的先被 email 层吃掉；localhost 是协议常量，放行理由同 NEVER_MASK 的 127.0.0.1。
    ("user", re.compile(
        LEAD + r"[A-Za-z][A-Za-z0-9._%+-]{0,64}@"
        r"(?:\d{1,3}(?:\.\d{1,3}){3}|(?!localhost\b)[A-Za-z][A-Za-z0-9_-]*)" + TRAIL)),
    # 密码哈希：crypt 格式自带形状（apr1/bcrypt/sha-crypt），生产 htpasswd 实测逼出
    ("cred", re.compile(r"\$(?:apr1|2[aby]?|1|5|6)\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{20,86}" + TRAIL)),
    # 压缩 IPv6：①前缀 ≥2 组或后缀 ≥1 组；②③前面不能是十六进制字/冒号。
    # ① 杀 `65534::/path`（单组裸 ::）；②③ 杀 passwd 的 `x:103:103::/path`（含数字中途起跳）。
    # 全部是真数据逼出来的：真实 /etc/passwd 上三轮攻防（证据十）。
    ("ip", re.compile(
        r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?(?![0-9A-Fa-f:])"
        r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4})?:{2}(?:[0-9A-Fa-f]{1,4})(?::[0-9A-Fa-f]{1,4}){0,5}(?![0-9A-Fa-f:])")),
    ("ip", re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){6,7}[0-9A-Fa-f]{1,4}" + TRAIL)),
    ("cred", re.compile(LEAD + r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}" + TRAIL)),
    ("mac", re.compile(LEAD + r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}" + TRAIL)),
    # MAC 变体（对抗压测 2026-11-23 逼出）：cisco 点分 / Windows 短横 / 裸 12 hex。
    # 各要求「至少一数字且一字母」：挡 2026.1119.0211 型日期与 deadbeef 型单词；
    # 代价：全数字/全字母的极端 MAC 放行（真实输出未见，记录在案）。
    ("mac", re.compile(LEAD + r"(?=[0-9A-Fa-f]*[0-9])(?=[0-9A-Fa-f]*[A-Fa-f])"
                       r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}" + TRAIL)),
    ("mac", re.compile(LEAD + r"(?=[0-9A-Fa-f]*[0-9])(?=[0-9A-Fa-f]*[A-Fa-f])"
                       r"[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}" + TRAIL)),
    ("mac", re.compile(LEAD + r"(?=[0-9A-Fa-f]*[0-9])(?=[0-9A-Fa-f]*[A-Fa-f])"
                       r"[0-9A-Fa-f]{12}" + TRAIL)),
    # 批评批（2026-11-23）三项：大写 32-hex 是 pwdump/NTLM 实际形态；
    # IP 边界加「点分续写」排除断言（132.124.10.23.214.234.23 不再被切）；
    # 内部 TLD 认大写（Windows 域工具输出全大写 FQDN）。
    ("cred", re.compile(LEAD + r"[0-9a-fA-F]{32}" + TRAIL)),
    ("ip", re.compile(LEAD + r"(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}" + TRAIL + r"(?!\.\d)")),
    ("dom", re.compile(LEAD + r"(?:[A-Za-z0-9-]+\.)+(?:local|corp|internal|lan|test)" + TRAIL,
                       re.I)),
]

# 路径的最后一段（按非字母数字切分）命中即按语义处理
PATH_KINDS = {
    "password": "cred", "passwd": "cred", "pwd": "cred", "secret": "cred",
    "token": "cred", "apikey": "cred", "api_key": "cred", "credential": "cred",
    "email": "email", "mail": "email",
    "user": "user", "username": "user", "login": "user",
    "host": "host", "hostname": "host",
    "ip": "ip", "addr": "ip", "address": "ip",
    # 对抗压测（2026-11-23）逼出的盲区字段：api_key 在旧查找下永远够不着，
    # pass/session/cookie/auth 是真实 API 的常见写法。fail-closed 方向。
    "pass": "cred", "session": "cred", "cookie": "cred", "auth": "cred",
    "credentials": "cred",
    # 双段窗口用（kind_for_path）：aws_access_key_id → access_key
    "access_key": "cred",
}


# 锚点：`名字 (值)` 的配对结构是语义事实——两者是同一实体。
# 覆盖 nmap 的 `host (IP)`、SMB 描述行的同类结构；内层也接受已是符号的情况。
# 名字限长 63（DNS label 惯例；同 KV 键的 O(N²) 债——长 alnum 串后随括号）。
ANCHOR = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]{1,62})\s*\(\s*("
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4})?:{2}(?:[0-9A-Fa-f]{1,4})(?::[0-9A-Fa-f]{1,4}){0,5}"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){6,7}[0-9A-Fa-f]{1,4}"
    r"|(?:ip|host|dom)_[a-z2-7]{5}"
    r")\s*\)")


# 同源语义：结果数组的 kind 由同级的声明字段给出。
# nuclei 实测：{"extractor-name":"password", "extracted-results":["..."]}——
# 字段名本身无语义（extracted-results），语义在配对的 name 上。这是结构事实，
# 对任何「声明 + 结果」配对的工具自动生效，不是给 nuclei 开的后门。
PROVENANCE_KEYS = ("extractor-name", "name", "field")
RESULT_KEYS = ("extracted-results", "results", "extracted", "values")

# ---- 公有知识边界（v0 策略，可推翻）----
# 放行：点分公网域名（subfinder/dnsx 的 host 字段）——枚举结果本身是工作成果，
#       全脱敏等于把 recon 脱没了；且 32 万符号对 B 无用、基数照泄（证据十一实测）。
# 不放行：短主机名（demohost/kali，无点）、内部 TLD（local/corp/internal/lan/test）、
#       一切 IP/账户/凭据/邮箱/MAC——尤其公网 IP：客户端的登录位置就是公网地址
#       （ali_last 实测），「值是不是敏感」看的是谁的数据，不是地址类别。
PUBLIC_DOMAIN = re.compile(r"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")
INTERNAL_TLDS = {"local", "corp", "internal", "lan", "test"}


def host_is_public(value: str) -> bool:
    """点分公网域名 → True（公有知识）；短名/内部 TLD/非域名 → False。"""
    if value in NEVER_MASK or "." not in value:
        return False
    tld = value.rsplit(".", 1)[-1].lower()
    if tld in INTERNAL_TLDS:
        return False
    return bool(PUBLIC_DOMAIN.match(value))


def should_symbolize(kind: str, value: str) -> bool:
    """host/dom 类的公网域名放行，其余一律符号化。"""
    if kind in ("host", "dom") and host_is_public(value):
        return False
    return True


def value_pattern(value: str) -> str:
    """值的匹配形态：ASCII 可见字符（0x21–0x7E）同时接受全角孪生（U+FF01–FF5E）。

    中文输入法会把标点全角化——用户打「密码是C0nt0s0@2024！请」时，
    真值尾部的 ASCII `!` 在文本里是全角 `！`。值照样要被接住（证据十三）。
    """
    parts = []
    for ch in value:
        code = ord(ch)
        if 0x21 <= code <= 0x7E:
            fw = chr(0xFF00 + code - 0x20)
            parts.append("[" + re.escape(ch) + re.escape(fw) + "]")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


def mask_str_as(value: str, kind: str, table, target: str, path: str, facts,
                layer: str = "path"):
    if value in NEVER_MASK or not should_symbolize(kind, value):
        return value
    if SYMBOLISH.fullmatch(value):
        return value    # E27 形状护栏：符号串不是真值——不登记、不出 fact、原样放行
    symbol = table.allocate(target, kind, value)
    if facts is not None:
        facts.append({"path": path, "kind": kind, "symbol": symbol, "layer": layer})
    return symbol


# CJK 键（批评批 2026-11-23）：中文键不进 ASCII 切分体系，整键或后缀直接定 kind。
# 「登录密码」endswith 密码 → cred；「密码学」不 endswith 密码 → 不误伤。
CJK_KEY_KINDS = {"密码": "cred", "口令": "cred", "密钥": "cred",
                 "用户": "user", "账户": "user", "主机": "host", "地址": "ip"}


def kind_for_path(path: str):
    last = path.rsplit(".", 1)[-1]
    # 先按整段查（含下划线）：「api_key」词条在按符号切分下永远够不着——
    # 对抗压测实证它此前是死词条（json_apikey case 全漏）。
    key = last.lower()
    if key in PATH_KINDS:
        return PATH_KINDS[key]
    for word, kind in CJK_KEY_KINDS.items():
        if key == word or (len(key) > len(word) and key.endswith(word)):
            return kind
    parts = re.split(r"[^A-Za-z0-9]+", key)
    # 单段，后缀优先（password_policy.min_length 不被 password 误伤）
    for i in range(len(parts) - 1, -1, -1):
        if parts[i] in PATH_KINDS:
            return PATH_KINDS[parts[i]]
    # 双段窗口：openai_api_key → api_key；aws_access_key_id → access_key
    for i in range(len(parts) - 2, -1, -1):
        pair = parts[i] + "_" + parts[i + 1]
        if pair in PATH_KINDS:
            return PATH_KINDS[pair]
    return None


# ---- 前缀池（2026-11-23 与用户对齐落定）：行式键值对，键定身份 ----
# 数据裁决（四批真机采样实测）：冒号/等号带真值（hydra 凭据列、配置行）；
# 空格直邻 291 处几乎全是英文散文（host up / User Message），不做；
# 空格隔词（password for demoops）的真值与系统账户在形态上不可分，进 L4/T6。
# fail-closed 不加值形护栏：护栏会恰好放过 demoops/admin 这些真实批在漏的短小写名。
# 值若是内层配对的键（Set-Cookie: session=xyz 的外层），让位给最内层；
# 紧随的 == 视作 base64 尾垫放行（token=abc== 只换 abc）。
# 值用原子组：否则引擎回溯把 session 咬成 sessio 躲过拒绝（单测实证）。
# 键的左边界排除 / ：/etc/passwd: 里的 passwd 是路径段不是键——
# stress 批 ssh_err 实测，路径碎片当键会把后面的英文句子误登记成凭据。
# 键限长 64（E26 地板测试逼出的既有债务）：无 [=:：] 的长串（base64/十六进制
# blob、纯 CJK 段）会让贪婪键逐起点回溯，2400 字实测 0.094s/条——O(N²)。
# 键 >64 字不是键；上限让每次失败尝试 O(1)，整段线性。
KV_RE = re.compile(
    r"(?<![0-9A-Za-z_/])([A-Za-z\u4e00-\u9fff][A-Za-z0-9_.\u4e00-\u9fff-]{0,63})[ \t]*[=:：＝][ \t]*"
    r"(?>(?:\"([^\"\n]{1,128})\"|'([^'\n]{1,128})'|([^\s,;:\"'=：＝；]{1,128}(?:==)?)))"
    r"(?!\s*\=(?![\s=]))")


# 治理/协议字段不是凭据真值；与实际 secret key 分开，避免 password=0 被放宽。
NON_TRUTH_KV_KEYS = frozenset({
    "credential_port", "session_timeout", "password_policy",
    "password_policy_min_length",
})


def is_non_truth_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")
    return normalized in NON_TRUTH_KV_KEYS


# ---- A 抽象层种子函数（方案二设计书 §8）：lane 有序是契约，manifest 见 pipeline.py ----
# 签名统一 (text, table, target, facts) -> text；facts 每条带 layer 标签，
# 预算支出表（每值首现被哪层接住）靠它聚合。

def stage_normalize(text, table=None, target=None, facts=None, ctx=None):
    """lane 0 · 流规范化：剥 ANSI/零宽（对 B 无语义的排版噪音）。"""
    return normalize_stream(text)


def stage_anchor(text, table, target, facts, ctx=None):
    """lane 1 · 锚点：`名字 (值)` 配对即实体。必须在已知真值之前（同命令同观测
    的测试锁的就是这个顺序——投影稳定性不依赖表当前登记了什么）。"""
    def repl_anchor(match):
        name, inner = match.group(1), match.group(2)
        if SYMBOLISH.fullmatch(name):
            return match.group(0)  # 名字已是符号（B 粘贴的），值交给后面两层
        if SYMBOLISH.fullmatch(inner):
            symbol = inner
        else:
            if inner in NEVER_MASK:
                return match.group(0)  # localhost (127.0.0.1) 之类，放行
            symbol = table.allocate(target, "ip", inner)
        table.alias(target, name, symbol)
        facts.append({"path": "", "kind": "host", "symbol": symbol, "layer": "anchor"})
        return symbol

    return ANCHOR.sub(repl_anchor, text)


def stage_kv(text, table, target, facts, ctx=None):
    """lane 2 · 前缀池：行式键值对，键定身份（fail-closed；空格形式数据否决不做）。
    引号包裹的键（"password": "x"）不在此列：那是结构化内容被按行处理，
    正解是 A 的形态路由，不是行式启发（run_demo 第 3 步教学反例锁死此边界）。
    值取三选一捕获组：双引号值（可含空格）/ 单引号值 / 裸值。"""
    def repl_kv(match):
        for gi in (2, 3, 4):
            if match.group(gi) is not None:
                break
        value = match.group(gi)
        key = match.group(1)
        # 符号不是键（级联教训：user_bvwmg:x 里符号名含 user 且邻冒号，
        # 曾把 passwd 第 2 列的 x 当值吃掉）——锚点层同款豁免
        if SYMBOLISH.fullmatch(key):
            return match.group(0)
        if is_non_truth_key(key):
            return match.group(0)
        kind = kind_for_path(key)
        # 无字母数字的值、纯标点与模板占位符不配位；真实短凭据不因语境豁免。
        if not kind or is_placeholder_value(value):
            return match.group(0)
        pre = match.group(0)[:match.start(gi) - match.start(0)]
        post = match.group(0)[match.end(gi) - match.start(0):]
        return pre + mask_str_as(match.group(gi), kind, table, target, "kv", facts,
                                 layer="kv") + post

    return KV_RE.sub(repl_kv, text)


# ---- E18 补洞（kb 实测）：无冒号的凭据标注与命令直写凭据 ----
# 「密码 `Demo!Pass-2026`」：凭据键后跟包裹值，没有 [=:：]——KV_RE 失配，真值出网（kb
# 读真实 ssh-clients 技能实测）。引号对各自闭合：`X` "X" 'X' 「X」。
QUOTED_CRED_RE = re.compile(
    r"(?<![0-9A-Za-z_/])(密码|口令|密钥|password|pwd|token|secret"
    r"|api[_-]?key|access[_-]?key|private[_-]?key)"
    r"\s*(`([^`\n]{1,128})`|\"([^\"\n]{1,128})\"|'([^'\n]{1,128})'|「([^「\n]{1,128})」)")
# sshpass -p '<x>' / -p<x> / --password=<x>：命令串里直写凭据（-f 是文件，不碰）。
SSHPASS_RE = re.compile(
    r"(?<![0-9A-Za-z_/-])sshpass\s+(?:-p\s*|--password=)(['\"]?)([^'\"\s]{1,128})\1")


def stage_cmd_cred(text, table, target, facts, ctx=None):
    """lane 2.5 · 标注与命令凭据（E18，kb 实测补洞）。
    值无字母数字不配位（与 KV 同款豁免）；掩不住的走 M/残料通道。
    组号注意：关键词分支不内嵌捕获组——值组从 3 起（组 2 是带引号的整段；
    E27 测试逼出的既有 off-by-one：曾把 `cred_bvwmg` 连引号一起注册成真值，
    引号被吃、裸值进不了 known 层）。"""
    def repl_label(match):
        for gi in (3, 4, 5, 6):
            if match.group(gi) is not None:
                break
        value = match.group(gi)
        if not any(ch.isalnum() for ch in value):
            return match.group(0)
        pre = match.group(0)[:match.start(gi) - match.start(0)]
        post = match.group(0)[match.end(gi) - match.start(0):]
        return pre + mask_str_as(value, "cred", table, target, "cmd_cred", facts,
                                 layer="cmd_cred") + post

    def repl_sshpass(match):
        value = match.group(2)   # 组 1 = 可选引号，组 2 = 值（\1 回引引号）
        if not any(ch.isalnum() for ch in value):
            return match.group(0)
        pre = match.group(0)[:match.start(2) - match.start(0)]
        post = match.group(0)[match.end(2) - match.start(0):]
        return pre + mask_str_as(value, "cred", table, target, "sshpass", facts,
                                 layer="cmd_cred") + post

    out = QUOTED_CRED_RE.sub(repl_label, text)
    out = SSHPASS_RE.sub(repl_sshpass, out)
    return out


# ---- 已知真值单遍索引（q-gram 债的偿还，2026-11-23）----
# 旧实现 O(值数 × 文本长)：subfinder 级表 × 数 MB 文本实锤磨死（证据二十一）。
# Aho-Corasick 单遍扫描：字符类含全角孪生（与 value_pattern 逐字同语义），
# 边界断言与 LEAD/TRAIL 一致；索引按 (target, 表版本) 缓存在表对象上。

from collections import deque as _deque


class _ACNode:
    __slots__ = ("goto", "fail", "out")

    def __init__(self):
        self.goto = {}
        self.fail = None
        self.out = []


def _char_class(ch: str):
    code = ord(ch)
    if 0x21 <= code <= 0x7E:
        return (ch, chr(0xFF00 + code - 0x20))  # 可见 ASCII 带全角孪生
    return (ch,)


def _build_ac(values):
    root = _ACNode()
    for v in values:
        cur = root
        for ch in v:
            nxt = None
            for c in _char_class(ch):
                if c in cur.goto:
                    nxt = cur.goto[c]
                    break
            if nxt is None:
                nxt = _ACNode()
                for c in _char_class(ch):
                    cur.goto[c] = nxt
            cur = nxt
        cur.out.append(v)
    root.fail = None
    q = _deque()
    seen_root = set()
    for child in root.goto.values():
        if id(child) in seen_root:
            continue
        seen_root.add(id(child))
        child.fail = root
        q.append(child)
    while q:
        node = q.popleft()
        seen = set()
        for c, nxt in node.goto.items():
            if id(nxt) in seen:      # 全角孪生共享同一孩子——按节点身份去重
                continue
            seen.add(id(nxt))
            q.append(nxt)
            f = node.fail
            while f is not None and c not in f.goto:
                f = f.fail
            nxt.fail = f.goto[c] if (f is not None and c in f.goto) else root
            if nxt.fail is nxt:
                nxt.fail = root
            nxt.out = nxt.out + nxt.fail.out
    return root


def _boundary_ok(text: str, start: int, end: int) -> bool:
    if start > 0:
        prev = text[start - 1]
        if prev.isascii() and prev.isalnum():
            return False
    if end < len(text):
        nxt = text[end]
        if nxt.isascii() and nxt.isalnum():
            return False
    return True


def _known_index(table, target, values, version):
    """AC 索引缓存（版本化）。E30 关函数内窗口；复核二（2026-12-05）关
    **跨函数**窗口：键的 version 由 stage_known 在取快照**之前**读入并传入
    （values 与 version 永远配对），缓存键永不宣称比快照更新的版本。
    落缓存守卫保留：构建期间版本被并发 allocate 推高就不落——那次索引
    让下一次调用重建，不污染缓存。"""
    cached = getattr(table, "_ac_cache", None)
    if cached is not None and cached[0] == (target, version):
        return cached[1]
    auto = _build_ac(values)
    if table._version == version:       # 构建期间无变更才落缓存；有变更则下次重建
        table._ac_cache = ((target, version), auto)
    return auto


def stage_known(text, table, target, facts, ctx=None):
    """lane 3 · 已知真值回扫：登记过的值直接换（预算机制——首现之后永不再出域）。
    单遍 AC 扫描（旧逐值正则的 O(V×L) 已废）；长值优先消重叠；
    facts 每值一条（与旧语义一致）。
    E30 复核二：版本在快照**之前**读取并传入 _known_index——旧序
    「known_values 快照（配 V）→ _known_index 自读版本（可能 V+1）」
    两步之间插入 allocate 会把旧快照打进新版本号的 AC 索引。"""
    version = table._version                       # 快照之前（values 与 version 配对）
    values = [v for v in table.known_values(target) if len(v) >= 4]
    if not values:
        return text
    root = _known_index(table, target, values, version)
    cur = root
    raw = []
    for i, ch in enumerate(text):
        while cur is not root and ch not in cur.goto:
            cur = cur.fail
        cur = cur.goto.get(ch, root)
        if cur.out:
            for v in cur.out:
                start = i - len(v) + 1
                if start >= 0 and _boundary_ok(text, start, i + 1):
                    raw.append((start, v))
    if not raw:
        return text
    raw.sort(key=lambda m: (m[0], -len(m[1])))
    accepted, last_end = [], -1
    for start, v in raw:
        if start < last_end:
            continue
        if is_command_position(text, start) and is_executable_name(v):
            continue
        accepted.append((start, v))
        last_end = start + len(v)
    out, pos, seen = [], 0, {}
    for start, v in accepted:
        hit = table.lookup(target, v)
        if hit is None:
            continue
        symbol, kind = hit
        out.append(text[pos:start])
        out.append(symbol)
        pos = start + len(v)
        seen[v] = (symbol, kind)
    out.append(text[pos:])
    for v, (symbol, kind) in seen.items():
        facts.append({"path": "", "kind": kind, "symbol": symbol, "layer": "known"})
    return "".join(out)


def stage_shapes(text, table, target, facts, ctx=None):
    """lane 4 · 形态兜底：猜测层，只认完整 token（D/C 分界符原则，批评批固化）。"""
    def repl_shape(match):
        value = match.group(0)
        if value in NEVER_MASK:
            return value
        for kind, pattern in SHAPES:
            if pattern.fullmatch(value):
                sym = table.allocate(target, kind, value)
                facts.append({"path": "", "kind": kind, "symbol": sym, "layer": "shape"})
                return sym
        return value

    out = text
    for kind, pattern in SHAPES:
        out = pattern.sub(repl_shape, out)
    return out


def mask_text(text: str, table, target: str):
    """行式/自由文本五层组合（与 pipeline.run_line 同序——lane 顺序是契约）。"""
    facts = []
    text = stage_normalize(text, table, target, facts)
    text = stage_anchor(text, table, target, facts)
    text = stage_kv(text, table, target, facts)
    text = stage_cmd_cred(text, table, target, facts)
    text = stage_known(text, table, target, facts)
    text = stage_shapes(text, table, target, facts)
    return text, facts


PROTECTED_JSON_KEYS = frozenset({
    "target_ip", "credential_port", "credentials", "username", "password",
    "log_path", "top_source_ips", "ip", "count", "session_timeout",
    "password_policy", "password_policy_min_length",
})


def is_placeholder_value(value: str) -> bool:
    """模板占位符与结构标点不是凭据真值；显式凭据标签下的符号密码仍保护。"""

    stripped = value.strip()
    if not stripped:
        return True
    if stripped in {"|", "||", "|-|", "---", "--", "==", "=", "*", "***", "..."}:
        return True
    if re.fullmatch(r"<[^>\n]+>|\$\{[^}\n]+\}|\{\{[^}\n]+\}", stripped):
        return True
    if re.fullmatch(r"\[(?:redacted|masked|omitted|hidden)\]|<(?:redacted|masked|omitted|hidden)>",
                    stripped, re.I):
        return True
    if re.search(r"[•*]{2,}", stripped) and re.search(r"\|[A-Za-z_]+\=", stripped):
        return True
    return False


def is_non_truth_token(value: str) -> bool:
    """命令名与模板/协议字段名是结构标识，不是真值。"""
    return value in PROTECTED_JSON_KEYS or is_executable_name(value)


def mask_obj(obj, table, target, path="", facts=None, mask_keys=False):
    """结构化数据：路径规则优先，形状兜底。原地不做修改，返回新对象。

    mask_keys 仅供网关自由文本里内嵌的 JSON 数据使用：已知真值若出现在
    JSON 数据键名上也换成符号；外层 API 协议键名不走这里，仍由终检闸兜底。
    模板/协议字段名（password、username、target_ip 等）即使恰好在真值表里
    也不能掩，否则结果 JSON 的 schema 会被破坏。"""
    if facts is None:
        facts = []
    if isinstance(obj, dict):
        # 同源语义：先看有没有「声明 kind + 结果数组」的配对
        hint = None
        for key in PROVENANCE_KEYS:
            value = obj.get(key)
            if isinstance(value, str):
                hint = kind_for_path(value)
                if hint:
                    break
        out = {}
        for key, value in obj.items():
            child = key if not path else path + "." + key
            out_key = key
            if mask_keys and isinstance(key, str) and not SYMBOLISH.fullmatch(key) \
                    and key not in PROTECTED_JSON_KEYS and key not in PATH_KINDS \
                    and key not in CJK_KEY_KINDS:
                hit = table.lookup(target, key)
                if hit is not None:
                    symbol, key_kind = hit
                    out_key = symbol
                    facts.append({"path": child + ".<key>", "kind": key_kind,
                                  "symbol": symbol, "layer": "known_key"})
            if hint and key in RESULT_KEYS and isinstance(value, list) \
                    and all(isinstance(x, str) for x in value):
                out[out_key] = [mask_str_as(x, hint, table, target, child + "[*]", facts)
                                for x in value]
            else:
                out[out_key] = mask_obj(value, table, target, child, facts,
                                        mask_keys=mask_keys)
        return out
    if isinstance(obj, list):
        child = path + "[*]"
        return [mask_obj(v, table, target, child, facts, mask_keys=mask_keys)
                for v in obj]
    if isinstance(obj, str):
        if obj in NEVER_MASK:
            return obj
        kind = kind_for_path(path)
        if kind:
            # E30：空串/纯符号值不配位（历史回归 #8）——行式 stage_kv 有同款守卫，
            # JSON 路径分支漏了：空值照样 allocate 会污染符号表、失真协议语义
            # （「未设置密码」变 cred_xxxxx）
            if not obj or not any(ch.isalnum() for ch in obj):
                return obj
            if SYMBOLISH.fullmatch(obj):
                return obj          # E27：路径语义再强，符号串也不是真值（级联根）
            if not should_symbolize(kind, obj):
                return obj  # 公有知识（公网域名）：不脱敏、不登记、不膨胀符号表
            sym = table.allocate(target, kind, obj)
            facts.append({"path": path, "kind": kind, "symbol": sym})
            return sym
        masked, sub = mask_text(obj, table, target)
        facts.extend({"path": path, **f} for f in sub)
        return masked
    return obj


def flatten(obj, prefix="root"):
    rows = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            rows.extend(flatten(value, prefix + "." + key))
    elif isinstance(obj, list):
        for item in obj:
            rows.extend(flatten(item, prefix + "[*]"))
    else:
        rows.append((prefix, obj))
    return rows


def parse_text(text: str):
    """形态判定：JSON / JSONL / 行式。真实系统里还有 XML/表格/二进制。

    JSONL（一行一个对象，nuclei/httpx/ffuf 的常态）必须逐行按 JSON 处理，
    否则路径规则全丢，只剩形状兜底。
    """
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            return "json", json.loads(stripped)
        except json.JSONDecodeError:
            pass
        lines = [ln for ln in stripped.splitlines() if ln.strip()]
        if len(lines) > 1:
            try:
                return "jsonl", [json.loads(ln) for ln in lines]
            except json.JSONDecodeError:
                pass
    return "lines", None
