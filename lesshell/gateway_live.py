"""A-网关 v4（E9 产品壳 + E26 出网批处理）：OpenAI 兼容真上游 + 消息侧脱敏 +
SSE 原样转发 + 操作员主控台。

T2 三判据不变（①出网真值 0 ②打字机不卡 ③分片字节级）。
E26：M/L4 请求级批处理——每请求 ≤1 次 propose + ≤1 次 admit（E24 根因：
253 消息 × 逐消息 M ≈ 17-21min 必断）；审计行新增 mask_ms / m_calls。
E9 产品壳增量：
- 三态策略：mask-on（默认，四层管线+复核闸常开）/ pass-through（显式旁路）。
  没有「无痕旁路」——切换事件进 runtime/policy_audit.jsonl，
  直通期间默认只记录哈希/字节/模式；显式开启 LESSHELL_AUDIT_PASS_THROUGH_BODY=1
  才把完整出网体写入 runtime/gateway_live_audit.jsonl。
- 操作员 UI（127.0.0.1:GW_UI_PORT，默认 8800）：档位 / 状态灯 / 符号表 /
  declassify 留痕 / 流量审计面板。只绑回环并要求随机 operator token；B 永远碰不到这里。
- declassify 与 kernel 同一条纪律：留不下痕就不解引用。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import m_backend
import pipeline
import rules
import sessions
import sym
import upstreams
import dsh_projects
import audit_log

UPSTREAM = os.environ.get("M_BASE_URL", "https://opencode.ai/inference/go/openai/v1")
API_KEY = os.environ.get("OPENCODE_API_KEY", "")
MODEL = os.environ.get("T2_MODEL", "glm-5.3-flash")
AUDIT_DIR = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(AUDIT_DIR, "runtime", "gateway_live_audit.jsonl")
POLICY_AUDIT = os.path.join(AUDIT_DIR, "runtime", "policy_audit.jsonl")
DECLASS_LOG = os.path.join(AUDIT_DIR, "runtime", "declassify.log")
UI_PAGE = os.path.join(AUDIT_DIR, "gateway_ui.html")

# E28：主审计有界轮转。策略/解引用日志仍保持原样；主审计的 pass-through
# 默认只留元数据，显式开启完整正文时才记录含真值出网体。轮转只改变存储边界。
AUDIT_MAX_BYTES = int(os.environ.get(
    "LESSHELL_AUDIT_MAX_BYTES", str(audit_log.DEFAULT_MAX_BYTES)))
AUDIT_BACKUPS = int(os.environ.get(
    "LESSHELL_AUDIT_BACKUPS", str(audit_log.DEFAULT_BACKUPS)))
# pass-through 默认只留哈希/字节/模式，不把含真值的完整请求体落盘。
AUDIT_PASS_THROUGH_BODY = os.environ.get("LESSHELL_AUDIT_PASS_THROUGH_BODY", "0") == "1"
if AUDIT_MAX_BYTES <= 0 or AUDIT_BACKUPS < 1:
    raise ValueError("audit limits must be positive")

# E13 上游抽象层：路由表文件（不存在 → legacy env 单上游，旧形态不破）
UPSTREAM_CONFIG_PATH = os.environ.get(
    "LESSHELL_UPSTREAM_CONFIG",
    os.path.join(AUDIT_DIR, "upstreams.toml"))
ACTIVE_UPSTREAM = os.environ.get("LESSHELL_UPSTREAM") or None
_UPSTREAM_CACHE = {"path": None, "cfg": None}


def _upstream_cfg():
    path = UPSTREAM_CONFIG_PATH
    if _UPSTREAM_CACHE["path"] != path:
        _UPSTREAM_CACHE["cfg"] = upstreams.load(path)
        _UPSTREAM_CACHE["path"] = path
    return _UPSTREAM_CACHE["cfg"]


def select_upstream(model: str = ""):
    """按「实例级 > 模型前缀 > default」选上游。返回 (名字, 上游表, 钥匙)。
    E29：模型不在路由表且无 default → (None, None, "")——调用方回
    route_unknown 4xx（显式错误，不静默误路由）。"""
    cfg = _upstream_cfg()
    if cfg is None:
        return ("legacy",
                {"name": "legacy", "base_url": UPSTREAM,
                 "api_key_env": "OPENCODE_API_KEY", "protocol": "openai",
                 "headers": {"x-opencode-session": "lesshell-gw"}},
                API_KEY)
    name, up = upstreams.resolve(cfg, model, ACTIVE_UPSTREAM)
    if up is None:
        return None, None, ""
    key = os.environ.get(up.get("api_key_env") or "", "")
    return name, up, key


def _upstream_headers(up, key, inbound_headers=None):
    """上游请求头；显式 auth_passthrough 时复用宿主入站鉴权。
    Anthropic 额外透传 anthropic-version / anthropic-beta，避免 Claude Code
    的版本或 beta 能力声明在网关处丢失。"""
    headers = upstreams.headers_for(up, key)
    inbound_headers = inbound_headers or {}
    if not key and up.get("auth_passthrough"):
        auth = inbound_headers.get("Authorization")
        if auth:
            headers["authorization"] = auth
        elif inbound_headers.get("x-api-key"):
            headers["x-api-key"] = inbound_headers["x-api-key"]
    if up.get("protocol") == "anthropic":
        for name in ("anthropic-version", "anthropic-beta"):
            value = inbound_headers.get(name)
            if value:
                headers[name] = value
        headers.setdefault("anthropic-version", "2023-06-01")
    return headers

# 档位：mask-on 默认。pass-through 是显式旁路（切换必留痕）——见模块 docstring。
POLICY = {"mode": "mask-on"}
LAST_SESSION = {"code": None}


def workspace_manifest(table, code, cap=12):
    """E18：已知实体清单（只有符号与类型，无真值）。
    B 不再需要 grep 本地文件找符号的意义——每轮直接看到有什么可用。"""
    rows = sorted((s, k) for t, s, k, _v in table.records(code))
    if not rows:
        return ""
    parts = ["%s(%s)" % (s, k) for s, k in rows[:cap]]
    extra = "" if len(rows) <= cap else " + %d" % (len(rows) - cap)
    return "已知实体: " + " ".join(parts) + extra + (
        "——命令里直接用符号；背景资料用 kb 工具读白名单，别 grep 本地文件（文件里是真值，"
        "搜符号搜不到）。")


def _stamp_workspace(masked, code, table=None, protocol=None):
    """在最后一条 user 消息尾附 [ws:code] 与已知实体清单：B 拿码当 exec 的 target。
    Chat Completions 用 messages/content，Responses 用 input/content[]，
    Anthropic Messages 用 messages/content[]（text / tool_result 等块）。"""
    stamp = "\n[ws:" + code + "]"
    if table is not None:
        manifest = workspace_manifest(table, code)
        if manifest:
            stamp += "\n" + manifest
    items = masked.get("messages")
    if not isinstance(items, list):
        items = masked.get("input")
    if not isinstance(items, list):
        return
    for m in reversed(items):
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        content = m.get("content")
        if isinstance(content, str):
            if "[ws:" not in content:
                m["content"] = content + stamp
        elif isinstance(content, list):
            stamped = False
            for part in reversed(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    if "[ws:" not in part["text"]:
                        part["text"] += stamp
                    stamped = True
                    break
            if not stamped:
                # Anthropic 工具回执user消息常只有 tool_result，没有 text 块；
                # 追加一个协议对应的文本块，否则工作区码不会进入下一轮上下文。
                part_type = "input_text" if protocol == "responses" else "text"
                content.append({"type": part_type, "text": stamp})
        return


def _last_user_text(masked):
    for m in reversed(sessions.items_of(masked)):
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        content = m.get("content")
        if isinstance(content, str):
            return content[:40]
        if isinstance(content, list):
            for part in reversed(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    return part["text"][:40]
    return ""


def _policy_path() -> str:
    return os.path.join(os.path.dirname(POLICY_AUDIT), "policy.json")


def load_policy() -> None:
    """重启接续：沿用操作员上次显式选的档位（E21）。
    没有记录（全新环境）保持 mask-on——陌生机器不默认裸奔。"""
    try:
        with open(_policy_path(), encoding="utf-8") as fh:
            mode = json.load(fh).get("mode")
    except (OSError, json.JSONDecodeError, AttributeError):
        return
    if mode in ("mask-on", "pass-through"):
        POLICY["mode"] = mode


def set_policy(mode: str, actor: str = "operator") -> str:
    """切换档位并留痕。非法档位直接 ValueError——错误面不接受即席扩张。
    E21：选择持久化——重启接续，不再复位；首次无记录仍默认 mask-on。"""
    if mode not in ("mask-on", "pass-through"):
        raise ValueError("mode must be mask-on|pass-through")
    old = POLICY["mode"]
    POLICY["mode"] = mode
    _append(POLICY_AUDIT, {"ts": round(time.time(), 3), "event": "policy",
                           "from": old, "to": mode, "actor": actor})
    try:
        audit_log.write_private_json(_policy_path(), {
            "mode": mode, "updated": round(time.time(), 3)})
    except OSError:
        pass
    return mode


def _append(path, record):
    audit_log.append_private_jsonl(path, record)


def audit_write(record):
    audit_log.append(AUDIT, record, AUDIT_MAX_BYTES, AUDIT_BACKUPS)


def safe_reload(table) -> None:
    """vault 重载；失败留痕（类型，无真值），静默失联比崩溃难排查。"""
    try:
        table.reload()
    except Exception as exc:  # noqa: BLE001
        audit_write({"ts": round(time.time(), 3), "error": "vault_reload",
                     "type": type(exc).__name__[:40]})


def _baton_restart():
    """接力重启（E19）：先起新进程（它会等端口），旧进程随后退场。
    新进程加载当前磁盘代码——改完代码一键换弹匣。事件留痕 policy_audit。"""
    argv = [sys.executable, os.path.abspath(sys.argv[0])] + sys.argv[1:]
    try:
        subprocess.Popen(argv, start_new_session=True)
    except OSError:
        return              # 起不来就不退场：旧进程继续服务，操作员可查日志
    time.sleep(0.5)
    os._exit(0)


def _bind_http(cls, addr, handler, wait_s=15.0, step=0.3):
    """接力重启的接管等待：前任还占着端口时按步重试，超时才抛。"""
    deadline = time.time() + wait_s
    last = None
    while True:
        try:
            return cls(addr, handler)
        except OSError as exc:
            last = exc
            if time.time() >= deadline:
                raise
            time.sleep(step)


def declassify(table, text: str, target: str, record_sha256: str | None = None):
    """操作员显式解引用（与 kernel.declassify 同一条纪律）。
    留不下痕就不解引用——写不进日志时原样返回符号文本。"""
    out, used = text, []
    for symbol in sorted(set(re.findall(sym.SYMBOL_RE, text))):
        try:
            value = table.resolve(target, symbol)
        except sym.SymbolRefused:
            continue
        out = out.replace(symbol, value)
        used.append(symbol)
    if used:
        event = {"ts": round(time.time(), 3),
                 "target": target, "symbols": used}
        if record_sha256:
            event["record_sha256"] = record_sha256
        try:
            _append(DECLASS_LOG, event)
        except OSError:
            return text, []          # fail-closed：没有痕就没有真值
    return out, used


def render_view(table, text: str, target: str, view: str):
    """T9 双视图：同一出网记录的符号投影与操作员解引用。

    `record_sha256` 始终绑定原始出网体，视图切换只改变渲染，不改变数据身份。
    符号视图不读表、不写解引用日志；操作员视图复用 declassify 的显式留痕纪律。
    """
    if view not in ("symbols", "operator"):
        raise ValueError("view must be symbols|operator")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if view == "symbols":
        return {"view": view, "text": text, "symbols": [],
                "declassified": False, "record_sha256": digest}
    out, used = declassify(table, text, target, record_sha256=digest)
    return {"view": view, "text": out, "symbols": used,
            "declassified": bool(used), "record_sha256": digest}


def mask_payload(payload, table, target, backend):
    """消息侧脱敏 v5：JSON 值树分桶 + 终检补掩码。

    自由文本吃完整确定性层与 M/L4；协议枚举和 schema 结构位只吃确定性
    形状/显式凭据层，不吃 M；schema 描述吃完整确定性层但不吃 M。M 红名单
    终检只扫自由文本值，表内 Known 真值仍扫整个出网体（含键名/schema）。
    终检命中后先做一轮确定性补掩码；高熵真值仍残留才 422，低熵身份常见词
    只留安全告警。返回 (masked_payload, violations, stats)，violations 仅含
    需硬拦的原文（进程内兼容接口）；stats 的 gate_findings/gate_warnings
    是无真值安全投影，可回传与审计。"""
    masked = json.loads(json.dumps(payload))
    groups = pipeline.collect_leaf_groups(masked)
    bodies, violations, stats = pipeline.mask_egress(
        [raw for raw, _set in groups["free"]], table, target, backend,
        mask_json_keys=True)
    group_bodies = {"free": bodies}
    for group in ("enum", "schema_text", "schema_struct"):
        if group == "schema_text":
            group_bodies[group] = [pipeline.run_deterministic(
                raw, table, target, mask_json_keys=True)[1]
                for raw, _set in groups[group]]
        else:
            group_bodies[group] = [pipeline.run_structural_deterministic(raw, table, target)[0]
                                   for raw, _set in groups[group]]
    stats["enum_leaves"] = len(groups["enum"])
    stats["schema_leaves"] = len(groups["schema_text"]) + len(groups["schema_struct"])

    def apply_bodies():
        for group, parts in group_bodies.items():
            for (_raw, set_body), body in zip(groups[group], parts):
                set_body(body)

    def snapshots():
        return (json.dumps(masked, ensure_ascii=False),
                "\n".join(group_bodies["free"]))

    apply_bodies()
    blob, free_text = snapshots()
    report = pipeline.gate_report(
        blob, stats.get("red_list") or [], table, target,
        free_text_body=free_text, payload=masked)
    # mask_egress 的复核闸与整体终检正常情况下覆盖同一批值；这里只补
    # 极端不一致的缺口，仍按高熵 M 残留 fail-closed，不静默放过。
    reported = {f["value"] for f in report}
    for value in violations:
        if value in reported:
            continue
        report.append({"value": value, "source": "m_red_list", "kind": None,
                       "classification": "high_entropy", "scope": "free_text",
                       "reason": "m_red_list_residual", "warning_only": False})
        reported.add(value)
    initial = len(report)

    if any((not f["warning_only"]) or f["scope"] == "free_text" for f in report):
        # 只补确定性层，不新增 M/L4 调用：M 本轮可能刚登记了新真值，或
        # 跨部件登记导致前一轮漏掩；再给所有字符串叶一次回归机会。
        for group, parts in group_bodies.items():
            if group in ("free", "schema_text"):
                group_bodies[group] = [pipeline.run_deterministic(
                    body, table, target, mask_json_keys=True)[1]
                    for body in parts]
            else:
                group_bodies[group] = [pipeline.run_structural_deterministic(body, table, target)[0]
                                       for body in parts]
        apply_bodies()
        blob, free_text = snapshots()
        report = pipeline.gate_report(
            blob, stats.get("red_list") or [], table, target,
            free_text_body=free_text, payload=masked)

    remaining = {f["value"] for f in report}
    stats["gate_initial"] = initial
    stats["gate_recovered"] = max(0, initial - len(remaining))
    blocked = [f for f in report if not f["warning_only"]]
    warnings = [f for f in report if f["warning_only"]]
    stats["gate_hits"] = len(blocked)
    stats["gate_findings"] = [pipeline.safe_gate_finding(f) for f in blocked[:32]]
    stats["gate_warnings"] = [pipeline.safe_gate_finding(f) for f in warnings[:32]]
    stats["gate_warning_count"] = len(warnings)
    return masked, [f["value"] for f in blocked], stats


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        """/models 透传（宿主 provider 校验用）：按默认路由选上游，应答原样回。"""
        if not self.path.split("?")[0].endswith("/models"):
            self._plain(404, b'{"error":"not found"}')
            return
        _name, up, key = select_upstream("")
        if up is None:
            # E29：无 default 时路由不明——显式拒绝，不猜一个上游当答案
            self._plain(422, b'{"error":"route_unknown"}')
            return
        try:
            resp = urllib.request.urlopen(urllib.request.Request(
                up["base_url"] + "/models",
                headers=_upstream_headers(up, key, self.headers)), timeout=60)
        except Exception as exc:  # noqa: BLE001
            self._plain(502, json.dumps({"error": "upstream_unavailable",
                                         "type": type(exc).__name__[:40]},
                                        ensure_ascii=False).encode())
            return
        data = resp.read()
        self.send_response(resp.status)
        self.send_header("Content-Type",
                         resp.headers.get("Content-Type", "application/json"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        # E29：路径显式——不认识的端点显式 404，不猜；DSH step-5 走 Responses。
        path = self.path.split("?")[0].rstrip("/")
        if path.endswith("/chat/completions"):
            upstream_path, protocol = "/chat/completions", "chat_completions"
        elif path.endswith("/responses"):
            upstream_path, protocol = "/responses", "responses"
        elif path.endswith("/messages"):
            upstream_path, protocol = "/messages", "anthropic_messages"
        else:
            audit_write({"ts": round(time.time(), 3), "error": "unknown_endpoint",
                         "path": self.path, "mode": POLICY["mode"]})
            self._plain(404, b'{"error":"unknown_endpoint"}')
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) or b"{}"
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self._plain(400, b'{"error":"bad json"}')
            return
        if not isinstance(payload, dict):
            # 请求体必须是 JSON 对象：标量/数组体走查没有回写位（fail-closed）
            self._plain(400, b'{"error":"bad payload"}')
            return
        explicit_target = payload.pop("x_dsgw_target", None)
        model = str(payload.get("model") or "")
        upstream_name, up, key = select_upstream(model)   # E13/E29：按模型路由

        if up is None:
            # E29 route_unknown：模型不在路由表且无 default——显式拒绝，
            # 不静默误路由到第一个上游（错误面零真值：不回显模型名）
            audit_write({"ts": round(time.time(), 3), "error": "route_unknown",
                         "protocol": protocol, "path": self.path, "mode": POLICY["mode"]})
            self._plain(422, b'{"error":"route_unknown"}')
            return

        expected_protocol = "anthropic" if protocol == "anthropic_messages" else "openai"
        if up.get("protocol", "openai") != expected_protocol:
            # E39：同 base_url 不等于同协议。显式拒绝，避免把 Messages 发给
            # Responses 上游或反过来；错误面不回显模型名/URL。
            audit_write({"ts": round(time.time(), 3), "error": "protocol_mismatch",
                         "protocol": protocol, "upstream": upstream_name,
                         "path": self.path, "mode": POLICY["mode"]})
            self._plain(422, b'{"error":"protocol_mismatch"}')
            return

        store = getattr(self.server, "sessions", None)
        session = None
        header_session = self.headers.get("x-lesshell-dsh-session")
        session_header_state = "absent"
        if header_session:
            if (len(header_session) <= 256
                    and self.server.table.verify_session_header(
                        header_session, self.headers.get("x-lesshell-session-token"))):
                dsh_session_id = header_session
                session_header_state = "valid"
            else:
                audit_write({"ts": round(time.time(), 3),
                             "error": "session_header_invalid",
                             "protocol": protocol, "mode": POLICY["mode"]})
                self._plain(422, b'{"error":"session_header_invalid"}')
                return
        else:
            dsh_session_id = dsh_projects.session_id_of(payload)
        if store is not None and not sessions.is_internal(payload):
            # E30：会话账本是功能位不是安全位——写失败降级为无会话继续脱敏
            # （fail-closed 管真值不管可用性），但必须留痕不静默
            try:
                project = dsh_projects.project_for_payload(payload)
                session = store.ensure(payload, project=project,
                                       dsh_session_id=dsh_session_id)
            except Exception as exc:  # noqa: BLE001
                audit_write({"ts": round(time.time(), 3),
                             "error": "session_store",
                             "type": type(exc).__name__[:40]})
        session_code = session["code"] if session else None
        target = explicit_target or session_code or "chat"
        # E29：route 级档位（upstreams.toml [route_mode]）——无命中继承全局档。
        # 审计行带实际生效 mode，显式旁路必留痕（与全局 pass-through 同哲学）
        mode = upstreams.lookup_mode(_upstream_cfg(), model) or POLICY["mode"]

        if mode == "pass-through":
            # 显式旁路：字节原样出网，但账一本不少（方案 §1）
            masked, violations = payload, []
            m_stats = {"propose_calls": 0, "admit_calls": 0}
            mask_ms = 0.0
        else:
            safe_reload(self.server.table)   # E16：exec 侧可能新登记过真值
            t_mask = time.perf_counter()
            try:
                masked, violations, m_stats = mask_payload(
                    payload, self.server.table, target, self.server.m_backend)
            except Exception:  # noqa: BLE001
                # 输入侧脱敏失败 = 无法保证唯一出口：拒绝出网，不带异常文本
                self._plain(500, b'{"error":"sanitize_failed"}')
                return
            mask_ms = round(time.perf_counter() - t_mask, 3)
            # E30：落盘失败只留类型不留真值，且兜住全部异常（VAULT_PASS 不一致
            # 时 openssl 抛 CalledProcessError，原 except OSError 兜不住会打死
            # handler 线程）；本轮新符号没落盘 → exec 侧解析不了，留痕可查
            try:
                self.server.table.save()     # 本轮新符号落盘，exec 才解析得了
            except Exception as exc:  # noqa: BLE001
                audit_write({"ts": round(time.time(), 3), "error": "vault_save",
                             "type": type(exc).__name__[:40]})
            if violations:
                # 复核闸 fail-closed（与 kernel 同一条纪律）：出网前拒绝。
                # 错误面与审计只带安全原因码、类型和 SHA-256，绝不回显真值。
                findings = m_stats.get("gate_findings") or []
                reasons = sorted({f.get("reason") for f in findings
                                  if f.get("reason")})
                if not reasons:
                    reasons = ["verify_gate_residual"]
                try:
                    audit_write({"ts": round(time.time(), 3), "error": "verify_gate",
                                 "protocol": protocol, "session": session_code,
                                 "reasons": reasons, "findings": findings,
                                 "recovered": m_stats.get("gate_recovered", 0)})
                except OSError:
                    pass
                self._plain(422, json.dumps(
                    {"error": "verify_gate",
                     "reason": reasons[0] if len(reasons) == 1 else "multiple_gate_failures",
                     "reasons": reasons, "violations": len(violations),
                     "findings": findings}, ensure_ascii=False).encode())
                return

        if session is not None and mode == "mask-on":
            store.set_title(session_code, sessions.title_of(sessions.items_of(masked)))
            _stamp_workspace(masked, session_code, self.server.table, protocol)
            LAST_SESSION["code"] = session_code
        body = json.dumps(masked, ensure_ascii=False).encode()
        audit_write({
            "ts": round(time.time(), 3),
            "path": self.path,
            "protocol": protocol,
            "session": session_code,
            "session_header": session_header_state,
            "project": session.get("project_id") if session else None,
            "mode": mode,
            "upstream": upstream_name,
            "upstream_url": up["base_url"],
            "outgoing_sha256": hashlib.sha256(body).hexdigest(),
            "outgoing_bytes": len(body),
            **({"outgoing_body": body.decode("utf-8", "replace")}
               if mode != "pass-through" or AUDIT_PASS_THROUGH_BODY else {}),
            "stream": bool(masked.get("stream")),
            "mask_ms": mask_ms,   # E26：脱敏耗时 + M 调用数进审计（生产判据留痕）
            "gate_recovered": m_stats.get("gate_recovered", 0),
            "gate_warning_count": m_stats.get("gate_warning_count", 0),
            "gate_warnings": m_stats.get("gate_warnings") or [],
            "m_calls": m_stats.get("propose_calls", 0)
                       + m_stats.get("admit_calls", 0),
        })

        headers = _upstream_headers(up, key, self.headers)
        headers["content-type"] = "application/json"
        req = urllib.request.Request(
            up["base_url"] + upstream_path, data=body, headers=headers)
        try:
            resp = urllib.request.urlopen(req, timeout=120)
        except Exception as exc:  # noqa: BLE001
            # 错误面只留类型：HTTPError 的 str 带 URL，异常链里可能夹带响应体
            audit_write({"ts": round(time.time(), 3), "error": "upstream",
                         "protocol": protocol, "mode": mode, "upstream": upstream_name,
                         "type": type(exc).__name__[:40]})
            self._plain(502, json.dumps({"error": "upstream_unavailable",
                                         "type": type(exc).__name__[:40]},
                                        ensure_ascii=False).encode())
            return

        self.send_response(resp.status)
        is_stream = bool(masked.get("stream"))
        ctype = resp.headers.get("Content-Type", "application/json")
        self.send_header("Content-Type", ctype)
        if is_stream:
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
        else:
            data = resp.read()
            self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if is_stream:
            # ②③ 判据：SSE 块到即转，字节级，不缓存不重组
            while True:
                chunk = resp.read(1024)
                if not chunk:
                    break
                self.wfile.write(("%x\r\n" % len(chunk)).encode())
                self.wfile.write(chunk)
                self.wfile.write(b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(data)

    def _plain(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class UIHandler(BaseHTTPRequestHandler):
    """操作员面（只绑 127.0.0.1）：状态 / 档位 / 符号表 / declassify / 流量审计。"""

    protocol_version = "HTTP/1.1"

    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        try:
            parsed = urlsplit("//" + host)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        return (parsed.hostname in {"127.0.0.1", "localhost", "::1"}
                and port == self.server.server_address[1])

    def _token_ok(self) -> bool:
        expected = getattr(self.server, "operator_token", "")
        supplied = self.headers.get("X-Lesshell-Operator-Token", "")
        return bool(expected and supplied and hmac.compare_digest(expected, supplied))

    def _json_content_type_ok(self) -> bool:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        return content_type == "application/json"

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urlsplit(origin)
            request_host = urlsplit("//" + self.headers.get("Host", "")).hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        return (parsed.scheme == "http"
                and parsed.hostname == request_host
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
                and port == self.server.server_address[1])

    def _reject(self, status: int, error: str) -> None:
        self._json(status, {"error": error})

    def _authorize_api(self) -> bool:
        if not self._host_ok():
            self._reject(403, "host_rejected")
            return False
        if not self._token_ok():
            self._reject(403, "operator_token_required")
            return False
        if self.command == "POST":
            if not self._json_content_type_ok():
                self._reject(415, "json_required")
                return False
            if not self._origin_ok():
                self._reject(403, "origin_rejected")
                return False
        return True

    def _json(self, code, payload):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if not self._host_ok():
            self._reject(403, "host_rejected")
            return
        if path == "/":
            try:
                with open(UI_PAGE, "rb") as fh:
                    page = fh.read()
            except OSError:
                self._json(500, {"error": "ui_page_missing"})
                return
            token = getattr(self.server, "operator_token", "")
            page = page.replace(b"__LESHELL_OPERATOR_TOKEN__", token.encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                             "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                             "connect-src 'self'; object-src 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(page)
            return
        if path.startswith("/api/") and not self._authorize_api():
            return
        if path == "/api/state":
            backend = self.server.m_backend
            if isinstance(backend, m_backend.LocalM):
                backend_name = "local"
            elif isinstance(backend, m_backend.HttpM):
                backend_name = "live"
            else:
                backend_name = "offline"
            state = {
                "mode": POLICY["mode"],
                "m_backend": backend_name,
                "audit_writable": self._audit_writable(),
                "current_session": LAST_SESSION["code"],
                "host_surface": "unknown",   # E8 探针联动前常亮黄灯（方案 §3）
                "projects_available": dsh_projects.registry()["available"],
                "audit": {
                    **audit_log.stats(AUDIT, AUDIT_BACKUPS),
                    "max_bytes": AUDIT_MAX_BYTES,
                    "backup_count": AUDIT_BACKUPS,
                },
            }
            self._json(200, state)
            return
        if path == "/api/sessions":
            store = getattr(self.server, "sessions", None)
            rows = store.list() if store is not None else []
            self._json(200, {"sessions": dsh_projects.decorate_sessions(rows),
                             "current": LAST_SESSION["code"]})
            return
        if path == "/api/projects":
            store = getattr(self.server, "sessions", None)
            rows = store.list() if store is not None else []
            self._json(200, dsh_projects.summary(rows))
            return
        if path == "/api/session":
            code = self._qs().get("code", [""])[0]
            store = getattr(self.server, "sessions", None)
            if store is None or store.by_code(code) is None:
                self._json(404, {"error": "session_not_found"})
                return
            rows = [{"symbol": s, "kind": k, "value": v}
                    for t, s, k, v in self.server.table.records(code)]
            rows += [{"symbol": s, "kind": "alias", "value": v}
                     for v, s in self.server.table.aliases(code)]
            self._json(200, {"code": code, "rows": rows})
            return
        if path == "/api/records":
            target = self._qs().get("target", ["chat"])[0]
            rows = [{"symbol": s, "kind": k, "value": v}
                    for t, s, k, v in self.server.table.records(target)]
            rows += [{"symbol": s, "kind": "alias", "value": v}
                     for v, s in self.server.table.aliases(target)]
            self._json(200, {"target": target, "rows": rows})
            return
        if path == "/api/audit":
            params = self._qs()
            limit = int(params.get("limit", ["50"])[0])
            want = params.get("session", [None])[0]
            rows = audit_log.read_records(AUDIT, limit=limit, session=want,
                                          backup_count=AUDIT_BACKUPS)
            self._json(200, {"rows": rows})
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._authorize_api():
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "bad json"})
            return
        if self.path == "/api/restart":
            _append(POLICY_AUDIT, {"ts": round(time.time(), 3),
                                   "event": "restart", "actor": "operator"})
            self._json(200, {"restarting": True})
            try:
                self.wfile.flush()
            except OSError:
                pass
            threading.Timer(0.8, _baton_restart).start()
            return
        if self.path == "/api/policy":
            try:
                mode = set_policy(str(payload.get("mode", "")))
            except ValueError:
                self._json(400, {"error": "mode must be mask-on|pass-through"})
                return
            self._json(200, {"mode": mode})
            return
        if self.path == "/api/session/edit":
            store = getattr(self.server, "sessions", None)
            code = str(payload.get("code") or "")
            action = str(payload.get("action") or "")
            if store is None or store.by_code(code) is None:
                self._json(404, {"error": "session_not_found"})
                return
            if action == "add":
                kind = str(payload.get("kind") or "")
                value = str(payload.get("value") or "")
                if kind not in m_backend.VALID_KINDS or not value:
                    self._json(400, {"error": "add 需要 kind（user/host/ip/cred/email/dom/mac）与 value"})
                    return
                safe_reload(self.server.table)
                symbol = self.server.table.allocate(code, kind, value)
                try:
                    self.server.table.save()
                except OSError:
                    pass
                _append(POLICY_AUDIT, {"ts": round(time.time(), 3),
                                       "event": "session_edit", "action": "add",
                                       "code": code, "kind": kind, "symbol": symbol})
                self._json(200, {"symbol": symbol})
                return
            if action == "delete":
                symbol = str(payload.get("symbol") or "")
                safe_reload(self.server.table)
                if not symbol or not self.server.table.remove(code, symbol):
                    self._json(400, {"error": "delete 需要存在的 symbol"})
                    return
                try:
                    self.server.table.save()
                except OSError:
                    pass
                _append(POLICY_AUDIT, {"ts": round(time.time(), 3),
                                       "event": "session_edit", "action": "delete",
                                       "code": code, "symbol": symbol})
                self._json(200, {"removed": symbol})
                return
            self._json(400, {"error": "action 必须 add|delete"})
            return
        if self.path == "/api/session/delete":
            store = getattr(self.server, "sessions", None)
            code = str(payload.get("code") or "")
            if store is None or store.by_code(code) is None:
                self._json(404, {"error": "session_not_found"})
                return
            if code == LAST_SESSION.get("code"):
                self._json(409, {"error": "current_session",
                                 "hint": "当前活跃会话不删——会把进行中对话的工作区腰斩；先切新任务再删"})
                return
            # E30：先吸收磁盘新记录再删——旧序 remove_target 作用在内存旧表上，
            # save() 的并集会把刚删的记录原样复活，接口仍报成功（历史回归 #3）
            safe_reload(self.server.table)
            removed = self.server.table.remove_target(code)
            try:
                self.server.table.save()
            except Exception as exc:  # noqa: BLE001
                audit_write({"ts": round(time.time(), 3), "error": "vault_save",
                             "type": type(exc).__name__[:40]})
            store.delete(code)
            _append(POLICY_AUDIT, {"ts": round(time.time(), 3),
                                   "event": "session_delete", "code": code,
                                   "symbols_removed": removed})
            self._json(200, {"deleted": code, "symbols_removed": removed})
            return
        if self.path == "/api/declassify":
            target = str(payload.get("target") or "chat")
            text = str(payload.get("text") or "")
            safe_reload(self.server.table)
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            out, used = declassify(self.server.table, text, target,
                                   record_sha256=digest)
            self._json(200, {"text": out, "symbols": used,
                             "record_sha256": digest})
            return
        if self.path == "/api/render":
            target = str(payload.get("target") or "chat")
            text = str(payload.get("text") or "")
            view = str(payload.get("view") or "")
            if view not in ("symbols", "operator"):
                self._json(400, {"error": "view must be symbols|operator"})
                return
            if view == "operator":
                safe_reload(self.server.table)
            result = render_view(self.server.table, text, target, view)
            self._json(200, result)
            return
        self._json(404, {"error": "not found"})

    def _qs(self):
        from urllib.parse import urlparse, parse_qs
        return parse_qs(urlparse(self.path).query)

    @staticmethod
    def _audit_writable():
        try:
            os.makedirs(os.path.dirname(AUDIT), exist_ok=True)
            fd = os.open(AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.fchmod(fd, 0o600)
            os.close(fd)
            return True
        except OSError:
            return False

    def log_message(self, *args):
        pass


def serve(table, port=8799, ui_port=None, target="chat", backend=None,
          audit_max_bytes=None, audit_backups=None,
          audit_pass_through_body=None):
    """数据面（宿主 base_url 指向）+ 操作员面（回环 UI）。两台只绑 127.0.0.1。"""
    global AUDIT_MAX_BYTES, AUDIT_BACKUPS, AUDIT_PASS_THROUGH_BODY
    if audit_max_bytes is not None:
        AUDIT_MAX_BYTES = int(audit_max_bytes)
    if audit_backups is not None:
        AUDIT_BACKUPS = int(audit_backups)
    if audit_pass_through_body is not None:
        AUDIT_PASS_THROUGH_BODY = bool(audit_pass_through_body)
    if AUDIT_MAX_BYTES <= 0 or AUDIT_BACKUPS < 1:
        raise ValueError("audit limits must be positive")
    import threading
    # 启动即校验路由表与 active：配置错误不拖到第一个请求才炸（fail-closed）
    cfg = _upstream_cfg()
    if ACTIVE_UPSTREAM:
        if cfg is None:
            raise upstreams.UpstreamError(
                "指定了 LESSHELL_UPSTREAM=%r 但没有找到路由表 %s"
                % (ACTIVE_UPSTREAM, UPSTREAM_CONFIG_PATH))
        upstreams.resolve(cfg, "", ACTIVE_UPSTREAM)
    if cfg is not None:
        default_name, _up = upstreams.resolve(cfg, "")
        print("upstreams: %s（默认 %s，active %s）" % (
            ", ".join(cfg["upstreams"]),
            default_name or "无——未匹配模型将被拒（route_unknown）",
            ACTIVE_UPSTREAM or "-"))
    else:
        print("upstreams: legacy 单上游 %s" % UPSTREAM)

    backend = backend if backend is not None else m_backend.default_backend()
    session_store = sessions.SessionStore(
        os.path.join(os.path.dirname(AUDIT), "sessions.json"))

    load_policy()   # E21：接续操作员上次选的档位（无记录 = mask-on）
    srv = _bind_http(ThreadingHTTPServer, ("127.0.0.1", port), Handler)
    srv.table = table
    srv.m_backend = backend
    srv.sessions = session_store
    print("gateway_live listening on http://127.0.0.1:%d" % port)

    if ui_port:
        ui = _bind_http(ThreadingHTTPServer, ("127.0.0.1", ui_port), UIHandler)
        ui.table = table
        ui.m_backend = backend
        ui.sessions = session_store
        ui.operator_token = secrets.token_urlsafe(32)
        threading.Thread(target=ui.serve_forever, daemon=True).start()
        print("operator console   on http://127.0.0.1:%d" % ui_port)

    srv.serve_forever()


if __name__ == "__main__":
    runtime = os.path.join(AUDIT_DIR, "runtime")
    os.makedirs(runtime, mode=0o700, exist_ok=True)
    t = sym.SymbolTable(sym.resolve_secret(runtime), os.path.join(runtime, "vault.json"))
    serve(t, ui_port=int(os.environ.get("GW_UI_PORT", "8800")))
