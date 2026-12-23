"""A 抽象层（方案二设计书 §8）：过滤是函数，函数带条件与预算。

结构：lane 有序是契约（锚点先于已知值——同命令同观测的测试锁的就是它），
lane 内条件触发自由组合，一次观测可触发多个函数（ffuv stderr+json 混流证明必要）。

manifest 是审计面（回应项目所有者「无从考据」）：不读函数体也能考据
每条过滤「凭什么存在、验过没有、漏了多大代价」。预算类分四档：
red-0（声称挡完，可达：自描述凭证/搭档）· opaque-1（≤1 定价残留）·
white-pass（放行：世界常识）· verify（复核闸）。

M（刀三）将以函数位接入：触发条件「确定性函数标 unclassified / 稀有度超标」。
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass

import pre_m
import rules


# ---- formats.yaml 加载器（受限 YAML 子集，schema 固定，零依赖）----

_FORMATS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "formats.yaml")


def _inline_value(text: str):
    """解析行内值：["a","b"] 列表 | {k: v, k2: v2} 映射 | "裸词" 标量。"""
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_inline_value(x) for x in _split_top(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        out = {}
        if not inner:
            return out
        for part in _split_top(inner):
            k, _, v = part.partition(":")
            key = k.strip().strip('"\'')
            out[int(key) if key.isdigit() else key] = _inline_value(v)
        return out
    return text.strip('"\'') if text else ""


def _split_top(text: str):
    """顶层逗号切分（括号嵌套内不切）。"""
    parts, depth, buf = [], 0, []
    for ch in text:
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return [p for p in (x.strip() for x in parts) if p]


def _load_formats_strict(path: str):
    """加载并严格校验：schema 外的结构当场报错（T6 动机——不装死配置错误）。"""
    out = {}
    with open(path, encoding="utf-8") as fh:
        lines = [ln.split("#", 1)[0].rstrip() for ln in fh]
    section = None
    for ln in lines:
        if not ln.strip():
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        body = ln.strip()
        if indent == 0:
            if body not in ("structured_flags:", "column_semantics:"):
                raise ValueError("formats: 顶层只认 structured_flags/column_semantics，得到 %r" % body)
            section = body.rstrip(":")
            out[section] = {}
            continue
        if section is None or indent != 2:
            raise ValueError("formats: 缩进层级非法 %r" % ln)
        key, _, rest = body.partition(":")
        key = key.strip().strip('"\'')
        value = _inline_value(rest)
        if section == "structured_flags":
            if not isinstance(value, list):
                raise ValueError("formats: structured_flags.%s 必须是旗标列表" % key)
            out[section][key] = value
        else:
            if not isinstance(value, dict):
                raise ValueError("formats: column_semantics.%s 必须是映射" % key)
            for need in ("sep", "columns"):
                if need not in value:
                    raise ValueError("formats: column_semantics.%s 缺 %s" % (key, need))
            if not isinstance(value["columns"], dict):
                raise ValueError("formats: column_semantics.%s.columns 必须是映射" % key)
            value.setdefault("exclude", [])
            value.setdefault("path_hints", [])
            value.setdefault("tools", [])
            out[section][key] = value
    return out


FORMATS = _load_formats_strict(_FORMATS_PATH)


def load_formats(path=None):
    """重载配置（判据测试用：不动 Python 改数据，行为变）。"""
    global FORMATS
    FORMATS = _load_formats_strict(path or _FORMATS_PATH)
    return FORMATS


def resolve_format(argv, formats=None):
    """argv → 格式名：先按工具名，再按路径提示（cat /etc/passwd 的格式在文件里）。"""
    fmts = formats if formats is not None else FORMATS
    if not argv:
        return None
    import os as _os
    tool = _os.path.basename(argv[0])
    for name, spec in fmts.get("column_semantics", {}).items():
        if tool in (spec.get("tools") or []):
            return name
    for name, spec in fmts.get("column_semantics", {}).items():
        for token in argv[1:]:
            for hint in (spec.get("path_hints") or []):
                if hint and hint in token:
                    return name
    return None


def stage_columns(text, table, target, facts, ctx=None):
    """lane 1.5 · 列语义快车道（formats.yaml）：表格位置事实。
    列数不够的行不动；exclude 是策略位；facts 带 layer=columns。"""
    fmt_name = (ctx or {}).get("fmt_name")
    spec = FORMATS.get("column_semantics", {}).get(fmt_name) if fmt_name else None
    if not spec:
        return text
    sep = spec["sep"]
    columns = {int(k): v for k, v in spec["columns"].items()}
    exclude = set(spec.get("exclude", []))
    need_cols = max(columns)
    out_lines = []
    for line in text.split("\n"):
        parts = line.split() if sep == " " else line.split(sep)
        if len(parts) <= need_cols - 1 or len(parts) <= 0:
            out_lines.append(line)
            continue
        joined = False
        for idx, kind in columns.items():
            if idx > len(parts):
                continue
            value = parts[idx - 1].strip()
            if (not value or value in exclude or len(value) > 64
                    or not any(ch.isalnum() for ch in value)
                    or rules.SYMBOLISH.fullmatch(value)):
                continue
            parts[idx - 1] = rules.mask_str_as(value, kind, table, target,
                                                "col:" + str(fmt_name), facts,
                                                layer="columns")
            joined = True
        if joined:
            line = (" " if sep == " " else sep).join(parts)
        out_lines.append(line)
    return "\n".join(out_lines)


@dataclass
class FilterFn:
    name: str
    lane: int
    condition: str
    budget: str      # red-0 / opaque-1 / white-pass / verify
    manifest: dict
    fn: object      # (text, table, target, facts) -> text

    def __call__(self, text, table, target, facts):
        return self.fn(text, table, target, facts)


LINE_PIPELINE = [
    FilterFn(
        "normalize", 0, "always", "white-pass",
        {"来源": "对抗压测证据十五：whatweb 彩色输出把已知入口 IP 裸奔给 B",
         "验收": "test_ansi_wrapped_known_value_masked / test_zwsp_split_value_masked",
         "代价": "ANSI/零宽剥离后不可逆（对 B 无语义，接受）"},
        rules.stage_normalize),
    FilterFn(
        "anchor", 1, "always", "opaque-1",
        {"来源": "证据七：nmap `名字 (IP)` 实测；压测：无括号则失配（在案）",
         "验收": "test_same_value_same_symbol_across_calls（顺序锁：锚点先于回扫）",
         "代价": "无括号的主机名走残余链路"},
        rules.stage_anchor),
    FilterFn(
        "columns", 1.5, "ctx.fmt_name in formats.yaml", "red-0",
        {"来源": "列语义快车道（T6 轻量版）：位置即事实；cat /etc/passwd 的格式在"
                 "文件里——路径提示路由（captured 批 admin 泄漏类的解药）",
         "验收": "TestFormatsConfig 全组",
         "代价": "列数不够的行不动；exclude 是策略位（进审计）",
         "数据面": "formats.yaml（改表不改代码；验收=回归数字不降）"},
        stage_columns),
    FilterFn(
        "kv", 2, "always", "red-0",
        {"来源": "两池设计（证据十六）；批评批补引号空格值/全角冒号",
         "验收": "TestPrefixPool 全组 + crit_quoted_kv / crit_fw_colon",
         "代价": "password_policy 型键、散文误配——journalctl 已被形态路由接管",
         "搭档条款": "凭证在场时搭档（host=/user=/端点）必须符号化——护链不护串"},
        rules.stage_kv),
    FilterFn(
        "cmd_cred", 2.5, "always", "red-0",
        {"来源": "E18 kb 实测：真实 ssh-clients 技能里「密码 `X`」与 "
                 "sshpass -p '<x>' 两形态裸奔——KV 只认 [=:：]",
         "验收": "test_kb_facts.CmdCredRules 全组",
         "代价": "凭据键后的任何包裹值 fail-closed（密码 `tabby-bin` 也会符号化，"
                 "方向安全）；-f 文件参数不碰"},
        rules.stage_cmd_cred),
    FilterFn(
        "known", 3, "always", "opaque-1",
        {"来源": "预算机制：首现登记后永不再出域（反哺实测差值 11 处）",
         "验收": "test_same_value_same_symbol_across_calls",
         "代价": "≥4 字符下限与大小写精确匹配（豁口在案，进待决项）"},
        rules.stage_known),
    FilterFn(
        "shapes", 4, "always", "red-0",
        {"来源": "形态即身份 13 条；批评批补大写 hex32/大写内部 TLD/D-C 分界符",
         "验收": "crit_upper_hex32 / crit_upper_dom / crit_dotted7 + 形状组测试",
         "代价": "版本号 1.2.3.4 形态=角色错位——槽位问题归 T6/M"},
        rules.stage_shapes),
]
LINE_PIPELINE.sort(key=lambda f: f.lane)

STRUCTURED_PIPELINE = [
    FilterFn(
        "provenance+path", 1, "fmt in (json, jsonl)", "red-0",
        {"来源": "证据九/十一：同源语义（nuclei 实测）+ 路径规则（journalctl 150→0）",
         "验收": "test_sibling_declared_results_masked / test_jsonl_detected_and_path_masked",
         "代价": "键位不脱、数字类型直穿（批评批 ②，在案）"},
        rules.mask_obj),
]


def run_line(text, table, target, ctx=None):
    """行式 lane 调度——与 rules.mask_text 同序（lane 顺序是契约，两边由同一套测试锁）。"""
    facts = []
    for f in LINE_PIPELINE:
        text = f.fn(text, table, target, facts, ctx)
    return text, facts


M_MAX_BYTES = 32768  # 体积路由闸：单观测超过此大小不走 M（subfinder 级量走确定性层）


def run_deterministic(raw, table, target, fmt_name=None, mask_json_keys=False):
    """确定性层（E26 拆出，kernel/网关批处理共用）：形态判定 + lane 调度。
    不含 M/L4/复核闸——调用方自行组预算。"""
    fmt, parsed = rules.parse_text(raw)
    ctx = {"fmt_name": fmt_name}
    if fmt == "jsonl":
        facts = []
        masked = [rules.mask_obj(o, table, target, facts=facts,
                                 mask_keys=mask_json_keys) for o in parsed]
        body = "\n".join(json.dumps(m, ensure_ascii=False, separators=(",", ":"))
                         for m in masked)
    elif fmt == "json":
        facts = []
        masked = rules.mask_obj(parsed, table, target, facts=facts,
                                mask_keys=mask_json_keys)
        body = json.dumps(masked, ensure_ascii=False, indent=2)
    else:
        body, facts = run_line(raw, table, target, ctx)
    return fmt, body, facts


def run_observation(raw, table, target, m_backend=None, fmt_name=None, audit_dir=None):
    """kernel 的调用点：形态判定 + 分 lane 调度 + M 函数位 + L4 准入 + 复核闸。
    返回 (fmt, body, facts, notes, violations)。violations 非空 → kernel 拒绝观测。"""
    fmt, body, facts = run_deterministic(raw, table, target, fmt_name)
    notes = []
    body, red_list, unclassified = apply_m(raw, body, table, target,
                                            m_backend, facts, notes)
    body = apply_l4(unclassified, body, table, target, m_backend, facts, notes,
                    audit_dir=audit_dir)
    violations = verify_gate(body, red_list)
    if violations:
        notes.append("复核闸: %d 条红名单仍裸——观测将被拒绝" % len(violations))
    return fmt, body, facts, notes, violations


def adopt_proposals(body, table, target, proposals, facts):
    """M 提议采纳（apply_m 与 E26 网关批处理共用同一语义）：
    边界感知替换（词内不算出现）+ 红名单（每条提议，含未命中）。
    E27：M 把符号串当值提议（回显件里的既有符号）——不是真值，不采纳、
    也不进红名单（进了闸就会对「故意不掩的符号」误报 422）。
    返回 (body, adopted, skipped, red_list)。"""
    adopted = skipped = 0
    red_list = []
    for value, kind in proposals:
        if rules.is_symbol_like(value) or rules.is_non_truth_token(value):
            skipped += 1
            continue
        red_list.append(value)
        # 边界感知替换（教训：裸 str.replace 把 sbin 啃成 s+符号——「出现」的
        # 定义必须与 known/KV 层同一套：ASCII 断言 + 全角孪生，词内不算出现）
        pat = re.compile(r"(?<![0-9A-Za-z])" + rules.value_pattern(value)
                         + r"(?![0-9A-Za-z])")
        hits = pat.findall(body)
        if not hits:
            skipped += 1          # 词内-only 或已确定性层接走——不算出现
            continue
        symbol = table.allocate(target, kind, value)
        body = pat.sub(symbol, body)
        facts.append({"path": "", "kind": kind, "symbol": symbol, "layer": "m"})
        adopted += 1
    return body, adopted, skipped, red_list


def apply_m(raw, body, table, target, backend, facts, notes):
    """M 函数位（设计书 §8 修正三）：硬秘密先本地屏蔽，再交 M 做语义提议。

    M 只看到 protected body，不再看到原始 observation。M 提议仍由 A 确定性
    采纳；unclassified 进 notes 元数据通道。体积路由闸：超大观测走确定性层，
    但硬秘密屏蔽在跳过 M 之前已经生效。"""
    body, shielded = pre_m.hard_secret_shield(body, table, target, facts)
    if shielded:
        notes.append("pre_m_shield: 本地屏蔽 %d 个硬秘密" % shielded)
    if backend is None:
        notes.append("m: offline——确定性层独立承担")
        return body, [], []
    if len(raw) > M_MAX_BYTES:
        if getattr(backend, "fail_closed", False):
            from m_backend import MUnavailable
            raise MUnavailable("input_too_long")
        notes.append("m: 超体积跳过（%dKB > %dKB 上限，确定性层承担）"
                     % (len(raw) // 1024, M_MAX_BYTES // 1024))
        return body, [], []
    parsed = backend.propose(rules.normalize_stream(body))
    if parsed is None:
        if getattr(backend, "fail_closed", False):
            from m_backend import MUnavailable
            raise MUnavailable(getattr(backend, "last_status", "unavailable"))
        notes.append("m: 契约不符或不可达，拒绝采纳（复核闸纪律）")
        return body, [], []
    proposals, unclassified = parsed
    body, adopted, skipped, red_list = adopt_proposals(
        body, table, target, proposals, facts)
    if unclassified:
        notes.append("m: unclassified 残料通道→L4: " + ", ".join(unclassified[:5]))
    notes.append("m: 采纳 %d、跳过 %d" % (adopted, skipped))
    return body, red_list, unclassified


def apply_admits(body, table, target, admits, residuals, facts, notes=None,
                 audit_dir=None):
    """L4 准入应用（apply_l4 与 E26 网关批处理共用同一语义）：
    high 且确在残料里的 → 确定性替换（此后 known 层接管）+ 准入留痕。
    E27：符号串不是真值，不准入。返回 (body, granted)。"""
    notes = notes if notes is not None else []
    granted = 0
    for value, kind, confidence in admits:
        if confidence != "high" or value not in residuals:
            continue
        if rules.is_symbol_like(value) or rules.is_non_truth_token(value):
            continue
        pat = re.compile(r"(?<![0-9A-Za-z])" + rules.value_pattern(value)
                         + r"(?![0-9A-Za-z])")
        if not pat.search(body):
            continue
        symbol = table.allocate(target, kind, value)
        body = pat.sub(symbol, body)
        facts.append({"path": "", "kind": kind, "symbol": symbol, "layer": "l4"})
        # 闸门①：准入留痕（类 declassify 审计）
        if audit_dir:
            try:
                with open(os.path.join(audit_dir, "l4_admission.jsonl"),
                          "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"ts": round(time.time(), 3),
                                         "target": target, "kind": kind,
                                         "confidence": confidence,
                                         "value": value},
                                        ensure_ascii=False) + "\n")
            except OSError:
                pass
        granted += 1
    return body, granted


def apply_l4(unclassified, body, table, target, backend, facts, notes, audit_dir=None):
    """L4 准入判定（设计书 §5 预算 / 三闸门）：真残料（仍裸在 body 的 unclassified）
    交判定；high → 准入留痕 + 确定性替换（此后 known 层接管，永不再出域）；
    low → 留观测走元数据。判定不可达 → 留观测（fail 到地板）。"""
    residuals = [v for v in (unclassified or []) if v and v in body]
    if not residuals or backend is None:
        return body
    admits = backend.admit(residuals)
    if admits is None:
        notes.append("l4: 判定不可达，%d 条残料留观测（定价 ≤1/值）" % len(residuals))
        return body
    body, granted = apply_admits(body, table, target, admits, residuals, facts,
                                 notes=notes, audit_dir=audit_dir)
    notes.append("l4: 准入 %d/%d（high 判定），低置信留观测" % (granted, len(residuals)))
    return body


def verify_gate(body, red_list):
    """复核闸（设计书 §7 挡错/挡漏解法位）：M 红名单零出域检查。
    返回仍裸在 body 里的红名单值——非空即拒绝整条观测（fail-closed）。"""
    import re as _re
    bad = []
    for value in red_list:
        if _re.search(r"(?<![0-9A-Za-z])" + _re.escape(value) + r"(?![0-9A-Za-z])", body):
            bad.append(value)
    return bad


# ---- E26 出网批处理（2026-11-25，E24 根因：253 消息 × 逐消息 M ≈ 17-21min 必断）----
# 预算语义：网关把一个请求的全部消息部件当一个「出网观测包」——
# propose ≤1 次/请求（worthy 部件合并观测，总量 M_MAX_BYTES 截断）；
# admit ≤1 次/请求（跨部件残料合并）。kernel 逐观测路径（run_observation）不变。
# 确定性掩码不慢（674KB ≈ 0.2s）——慢的从来是 M 的调用次数（证据四十）。

M_WORTHY_KW = re.compile(
    r"密码|口令|密钥|凭据|凭证|账号|账户|bearer|authorization|cookie"
    r"|password|passphrase|pwd|token|secret|credential|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|session[_-]?id", re.I)
M_WORTHY_ENC = re.compile(
    r"[A-Za-z0-9+/=]{16,}|(?:%[0-9a-fA-F]{2}){8,}|\\x[0-9a-fA-F]{2}|[0-9a-fA-F]{32}")
M_ECHO_EXCERPT = 8192        # 符号回显部件进合并观测的摘录上限（源头已过滤过）
M_RESIDUAL_CAP = 64          # 单请求交 L4 判定的残料上限（防爆 prompt）


def m_worthy(raw: str) -> bool:
    """E26 · M 值不值得看这条部件（预算门，不是安全豁免）：
    - 有红旗面（凭据语境 / 编码形态）→ 值得（fail-closed 方向：宁可多看）
    - 无红旗面但含符号 → 回显件（kernel 出口已过滤，确定性层逐轮洗）→ 跳过
    - 无符号也无红旗面 → 新料（用户输入 / 系统上下文）→ 值得
    跳过 M 的部件仍过全部确定性层；代价=回显件里只有 M 能判的形态没有第二次
    判定——E24 实测这类件在逐消息 M 下不产真增量，只繁殖符号套符号（E27 级联）。"""
    if M_WORTHY_KW.search(raw) or M_WORTHY_ENC.search(raw):
        return True
    return not rules.SYMBOLISH.search(raw)


def mask_egress(raws, table, target, backend, budget=M_MAX_BYTES,
                mask_json_keys=False):
    """E26 · 网关出网批处理：raws = 各消息部件原文，返回 (bodies, violations, stats)。

    确定性层逐部件独立；M/L4 请求级合并。M 输入使用硬秘密屏蔽后的
    protected body，不再使用原始部件。worthy 判定仍看原始部件，保留 E26
    的预算语义；实际 prompt 只含 protected observation。
    """
    bodies, facts = [], []
    shielded_total = 0
    for raw in raws:
        _fmt, body, part_facts = run_deterministic(
            raw, table, target, mask_json_keys=mask_json_keys)
        body, shielded = pre_m.hard_secret_shield(body, table, target, facts)
        shielded_total += shielded
        bodies.append(body)
        facts.extend(part_facts)
    stats = {"parts": len(raws), "worthy": 0, "excerpted": 0,
             "propose_calls": 0, "admit_calls": 0,
             "pre_m_shielded": shielded_total}
    violations = []
    if backend is None or not raws:
        return bodies, violations, stats
    worthy = [(raw, body) for raw, body in zip(raws, bodies) if m_worthy(raw)]
    # 新料（无符号）优先吃预算，回显件（含符号）按摘录跟进
    fresh = [(r, b) for r, b in worthy if not rules.SYMBOLISH.search(r)]
    echoes = [(r, b) for r, b in worthy if rules.SYMBOLISH.search(r)]
    chunks, left = [], budget
    for raw, body in fresh + echoes:
        is_echo = bool(rules.SYMBOLISH.search(raw))
        cap = min(M_ECHO_EXCERPT, left) if is_echo else left
        if cap <= 0:
            stats["excerpted"] += 1          # 预算耗尽：整件没进观测
            continue
        take = body[:cap]
        if len(take) < len(body):
            stats["excerpted"] += 1
            take += "\n……[截断]"
        chunks.append(take)
        left -= len(take)
    stats["worthy"] = len(worthy)
    if not chunks:
        if worthy and getattr(backend, "fail_closed", False):
            from m_backend import MUnavailable
            raise MUnavailable("input_too_long")
        return bodies, violations, stats
    parsed = backend.propose(rules.normalize_stream("\n\n".join(chunks)))
    stats["propose_calls"] = 1
    if parsed is None:
        if getattr(backend, "fail_closed", False):
            from m_backend import MUnavailable
            raise MUnavailable(getattr(backend, "last_status", "unavailable"))
        return bodies, violations, stats      # 契约不符/不可达：确定性层承担
    proposals, unclassified = parsed
    red_list = []
    for i in range(len(bodies)):
        bodies[i], _adopted, _skipped, red_list = adopt_proposals(
            bodies[i], table, target, proposals, facts)
    residuals, seen = [], set()
    for body in bodies:
        for v in unclassified:
            if v and v not in seen and v in body:
                seen.add(v)
                residuals.append(v)
    if residuals:
        admits = backend.admit(residuals[:M_RESIDUAL_CAP])
        stats["admit_calls"] = 1
        if admits is not None:
            for i in range(len(bodies)):
                bodies[i], _granted = apply_admits(
                    bodies[i], table, target, admits, residuals, facts)
    for body in bodies:
        violations.extend(verify_gate(body, red_list))
    stats["red_list"] = red_list     # E29：交给整体终检闸（内存流转，不落盘）
    return bodies, violations, stats


# ---- E29 出网走查全量化 + 整体终检闸（网关抽象化第一刀，2026-12-04）----
# 上一代的教训（历史网关抽象化讨论 §1）：mask_payload 押 OpenAI 字段枚举，
# 漏枚举的字段静默出网（tools[] 的道今天就开着）；复核闸只对「进过管线的
# 部件」负责。安全覆盖面押在「有人记得枚举新字段」上，就是押在巧合上。
# 新约定：走查按 JSON 值树全量叶（协议盲）——协议知识只做预算/噪音分类，
# 不做安全豁免；序列化后的整个出网体过终检闸做零真值底线检查。

# 协议枚举/路由叶（按叶子所在键名）：role/type 等纯路由/结构位，无自由文本语义。
# 它们照过确定性形状层、照进终检闸，只是不吃 M 预算——M 误判这些词只会破坏
# 协议（budget 位不是安全豁免，manifest 明写）。
ENUM_LEAF_KEYS = frozenset({"role", "type", "finish_reason", "object"})
# Anthropic 的 thinking.signature 是协议状态，不是自由文本；tool_use 的
# id/name 与 tool_result 的 tool_use_id 同样是路由/关联位，不能被真值回扫改写。
STRUCTURAL_LEAF_KEYS = ENUM_LEAF_KEYS | frozenset({"model", "tool_choice", "signature"})
SCHEMA_ROOTS = frozenset({"tools", "functions"})
SCHEMA_TEXT_KEYS = frozenset({"description", "title"})
TOOL_CALL_STRUCTURAL_KEYS = frozenset({"id", "name", "type"})
ANTHROPIC_TOOL_USE_KEYS = frozenset({"id", "name", "type"})
ANTHROPIC_TOOL_RESULT_KEYS = frozenset({"tool_use_id", "is_error"})


def _dict_setter(d, k):
    def set_value(v, _d=d, _k=k):
        _d[_k] = v
    return set_value


def _lst_setter(lst, i):
    def set_value(v, _lst=lst, _i=i):
        _lst[_i] = v
    return set_value


def collect_leaf_groups(node):
    """E29 · JSON 值树分桶：free / enum / schema_text / schema_struct。

    free 吃完整确定性层 + M/L4；enum 与 schema_struct 是协议结构位，只吃
    确定性形状/显式凭据层，不吃 M，也不被 M 红名单终检；schema_text 是工具
    schema 内的描述文本，吃完整确定性层但不吃 M。dict 键名始终不掩， Known
    真值仍由整体终检闸兜底。标量（int/float/bool/None）继续跳过。"""
    groups = {"free": [], "enum": [], "schema_text": [], "schema_struct": []}

    def walk(item, setter, key, path, block_type=None):
        if isinstance(item, str):
            if setter is None:
                raise ValueError("顶层裸字符串没有回写位——请求体必须是 JSON 容器")
            if path and path[0] in SCHEMA_ROOTS:
                group = "schema_text" if key in SCHEMA_TEXT_KEYS else "schema_struct"
            elif key in STRUCTURAL_LEAF_KEYS or (
                    "tool_calls" in path and key in TOOL_CALL_STRUCTURAL_KEYS) or (
                    block_type == "tool_use" and key in ANTHROPIC_TOOL_USE_KEYS) or (
                    block_type == "tool_result" and key in ANTHROPIC_TOOL_RESULT_KEYS):
                group = "enum"
            else:
                group = "free"
            groups[group].append((item, setter))
            return
        if isinstance(item, list):
            for i, child in enumerate(item):
                walk(child, _lst_setter(item, i), key, path, block_type)
            return
        if isinstance(item, dict):
            current_type = item.get("type") if isinstance(item.get("type"), str) else None
            for k, child in item.items():
                # Anthropic content block 的 type 是值不是路径段；只把直接字符串
                # 子键标成关联位，input 内部仍回自由文本桶，避免误分类用户参数。
                walk(child, _dict_setter(item, k), k, path + (k,),
                     current_type if isinstance(child, str) else None)

    walk(node, None, None, ())
    return groups


def collect_leaves(node, set_node=None, key=None, out=None, enum_out=None):
    """兼容入口：返回 (自由文本叶, 协议枚举叶)。schema 叶在旧入口中仍归自由
    文本桶；新调用方应使用 collect_leaf_groups 获取 schema 分桶。"""
    groups = collect_leaf_groups(node)
    return (groups["free"] + groups["schema_text"] + groups["schema_struct"],
            groups["enum"])


def run_structural_deterministic(raw, table, target):
    """协议结构叶的确定性层：规范化 + 显式键值/命令凭据 + 形状兜底。

    故意不跑 anchor 与 known 回扫：role=user、schema enum=root 这类结构值
    不能因为表里存在同名低熵真值就被改写。高熵已知真值若仍出现在结构位，
    由 final_gate 拒绝；低熵常见词只告警。"""
    facts = []
    text = rules.stage_normalize(raw, table, target, facts)
    text = rules.stage_kv(text, table, target, facts)
    text = rules.stage_cmd_cred(text, table, target, facts)
    text = rules.stage_shapes(text, table, target, facts)
    return text, facts


GATE_MIN_LEN = 4           # 硬拦下限，与 known 层同下限
GATE_WARNING_MIN_LEN = 3   # 低熵已知值可短到 demoops：只告警，不硬拦
GATE_LOW_ENTROPY_MAX = 2.6
GATE_LOW_ENTROPY_MAX_LEN = 16


def _entropy_bits(value):
    if not value:
        return 0.0
    n = len(value)
    return -sum((value.count(ch) / n) * math.log2(value.count(ch) / n)
                for ch in set(value))


def _is_low_entropy(value, kind):
    # IP/MAC 不因熵低而降级；其余低熵常见词（包括误登记的 pass/demo 这类
    # 短凭据）在自由文本里补掩码，在结构位只告警，避免 pass-through 被
    # 表内 pass 这类短值硬升级成整请求 422。
    if kind in ("ip", "mac"):
        return False
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
        return False
    return len(value) <= GATE_LOW_ENTROPY_MAX_LEN and \
        _entropy_bits(value) < GATE_LOW_ENTROPY_MAX


def _contains_value(body, value):
    return value in body and bool(re.search(
        r"(?<![0-9A-Za-z])" + re.escape(value) + r"(?![0-9A-Za-z])", body))


def _gate_reason(source, classification):
    if classification == "low_entropy":
        return ("low_entropy_known_value" if source in ("known", "alias")
                else "low_entropy_m_value")
    return ("known_truth_residual" if source in ("known", "alias")
            else "m_red_list_residual")


GATE_SAFE_PATH_SEGMENTS = frozenset({
    "input", "output", "tools", "function", "parameters", "properties", "enum",
    "metadata", "messages", "content", "role", "type", "name", "description",
    "title", "model", "tool_choice", "function_call", "function_call_output",
    "reasoning", "summary", "encrypted_content", "call_id", "arguments",
    "required", "default", "items", "system", "tool_use", "tool_result",
    "tool_use_id", "input_schema", "signature", "thinking", "redacted_thinking",
})


def _safe_gate_path(path, value):
    parts = []
    for segment in path:
        text = str(segment)
        if value in text:
            text = text.replace(value, "<redacted:" + hashlib.sha256(
                value.encode("utf-8")).hexdigest()[:12] + ">")
        elif not text.isdigit() and text not in GATE_SAFE_PATH_SEGMENTS:
            text = "<key:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12] + ">"
        parts.append(text)
    return ".".join(parts)


def _locate_gate_value(payload, value):
    """只返回脱敏路径：真值片段与未知键名都被替换成哈希占位符。"""
    found = []

    def walk(node, path):
        if isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str) and _contains_value(key, value):
                    found.append({"path": _safe_gate_path(path, value) +
                                  ".<key:" + hashlib.sha256(
                                      value.encode("utf-8")).hexdigest()[:12] + ">",
                                  "where": "key"})
                walk(child, path + (key,))
        elif isinstance(node, list):
            for i, child in enumerate(node):
                walk(child, path + (str(i),))
        elif isinstance(node, str) and _contains_value(node, value):
            found.append({"path": _safe_gate_path(path, value), "where": "value"})

    walk(payload, ())
    return found[:8]


def gate_report(body, red_list, table, target, free_text_body=None, payload=None):
    """终检闸结构化报告。M 红名单只扫自由文本值；表内 Known 真值扫整个
    出网体（含键名/schema）。低熵身份常见词标记 warning_only，不硬拦；
    高熵真值仍 fail-closed。返回值仅限进程内，调用方不得直接落盘或回传。"""
    red_scan = body if free_text_body is None else free_text_body
    findings, seen = [], set()

    def check(value, source, kind, scan):
        if not isinstance(value, str) or rules.is_non_truth_token(value):
            return
        classification = "low_entropy" if _is_low_entropy(value, kind) else "high_entropy"
        min_len = (GATE_WARNING_MIN_LEN
                   if classification == "low_entropy" and source in ("known", "alias")
                   else GATE_MIN_LEN)
        if len(value) < min_len or value in seen or not _contains_value(scan, value):
            return
        if free_text_body is None:
            scope = "free_text"
        else:
            scope = ("free_text" if _contains_value(free_text_body, value)
                     else "structure")
        seen.add(value)
        findings.append({"value": value, "source": source, "kind": kind,
                         "classification": classification, "scope": scope,
                         "reason": _gate_reason(source, classification),
                         "warning_only": classification == "low_entropy"})

    for value in red_list:
        check(value, "m_red_list", None, red_scan)
    for _t, _s, kind, value in table.records(target):
        check(value, "known", kind, body)
    for value, _s in table.aliases(target):
        hit = table.lookup(target, value)
        check(value, "alias", hit[1] if hit else "host", body)
    if payload is not None:
        for finding in findings:
            finding["paths"] = _locate_gate_value(payload, finding["value"])
    return findings


def safe_gate_finding(finding):
    """可审计/可回传的安全投影：只有类型与 SHA-256，绝不带真值原文。"""
    return {"reason": finding["reason"], "source": finding["source"],
            "kind": finding["kind"], "classification": finding["classification"],
            "scope": finding["scope"], "paths": finding.get("paths", []),
            "sha256": hashlib.sha256(finding["value"].encode("utf-8")).hexdigest()}


def final_gate(body, red_list, table, target, free_text_body=None):
    """E29 · 整体终检闸兼容入口：返回仍需硬拦的真值列表。

    M 红名单默认扫调用方给出的正文；网关调用时传 free_text_body，避免把
    schema/键名里的 M 怀疑当 Ground Truth。低熵身份常见词只告警，不进入
    返回列表；高熵 Known 真值在键名/schema 中仍必须拒绝。"""
    return [f["value"] for f in gate_report(
        body, red_list, table, target, free_text_body=free_text_body)
        if not f["warning_only"]]


M_PIPELINE = [
    FilterFn(
        "m-worthy-gate", 4.5, "gateway egress batching (E26)", "opaque-1",
        {"来源": "E24 根因实测：253 消息 × 逐消息 M（glm-5.3-flash 3.9-5.3s/次）"
                 "≈ 17-21min 客户端必断；确定性层 674KB 仅 0.2s——慢在调用次数",
         "验收": "tests.test_gateway_batch 全组（≤1 propose + ≤1 admit/请求）+ "
                 "bench_e26.py 真路由延迟",
         "代价": "无红旗面的符号回显件跳过 M（源头已过滤，确定性层照洗）；"
                 "超预算部件只进摘录（截断计数进 stats/审计）",
         "边界": "回显件里只有 M 能判的形态失去第二次判定——E24 实测逐消息 M 对"
                 "回显件不产真增量，只繁殖符号套符号（E27 级联实证 45 条）",
         "运行时": "gateway_live.mask_payload → mask_egress；kernel 逐观测路径不变"},
        None),  # fn 由 mask_egress 显式驱动（预算门 + 合并观测 + 统一采纳）
    FilterFn(
        "m-semantic", 5, "backend available", "opaque-1",
        {"来源": "方案二设计书 §3/附录 A；两回合注入战役（证据十八/十九）实测",
         "验收": "TestKnifeThree 全组 + 真链路冒烟",
         "代价": "每观测一次模型调用；契约不符即拒（复核闸纪律）",
         "运行时": "m_backend.HttpM（legacy）、m_backend.LocalM（本地 v11+R+E，严格失败关闭）或 OfflineM 兜底"},
        None),  # fn 由 run_observation 显式驱动（M 吃 pre_m_shield 后的 protected body）
    FilterFn(
        "verify-gate", 6, "m proposals exist", "verify",
        {"来源": "设计书 §7 挡错解法位；schema 纪律偏差实测（证据十九 1/6）",
         "验收": "test_verify_gate_rejects",
         "代价": "红名单仍裸 → 拒绝整条观测（fail-closed）"},
        None),  # fn 同上，由 run_observation 显式驱动
    FilterFn(
        "final-gate", 6.5, "gateway egress (E29)", "verify",
        {"来源": "网关抽象化讨论 §1/§2.5：漏枚举字段静默出网、复核闸只扫 "
                 "walked bodies——tools[] 的道今天就开着；不变量不能押在"
                 "「有人记得枚举新字段」的巧合上",
         "验收": "tests.test_gateway_abstraction（tools[]/未知字段埋真值出网 0；"
                 "闸对键名等 walk 不改写位兜底；674KB 含闸地板 <3s）",
         "代价": "闸认已知真值不认表外新真值（诚实边界——表外料的防线是确定性"
                 "形状层与 M 语义层）；扫描线性，str 预筛 C 速度",
         "运行时": "gateway_live.mask_payload → collect_leaves 全量叶 + "
                   "final_gate（mask_egress 之后，对序列化出网体）"},
        None),  # fn 由 mask_payload 显式驱动（collect_leaves 产部件，闸收尾）
]


def registry():
    """注册表总览（审计面）：所有函数位一览。"""
    return {"line": [vars(f) for f in LINE_PIPELINE],
            "structured": [vars(f) for f in STRUCTURED_PIPELINE]}
