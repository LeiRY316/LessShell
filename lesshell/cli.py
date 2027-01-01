#!/usr/bin/env python3
"""lesshell CLI（E10 软件化入口）：doctor / gateway / mcp / version。

零第三方依赖不变。``lesshell/`` 经 pyproject 安装为同名包，
本模块即 ``lesshell.cli``；源码形态下也可以 ``python3 lesshell/cli.py`` 直接跑。
"""
from __future__ import annotations

import argparse
import atexit
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from lesshell import __version__ as VERSION  # noqa: E402

GW_AUDIT_FILES = {"AUDIT": "gateway_live_audit.jsonl",
                  "POLICY_AUDIT": "policy_audit.jsonl",
                  "DECLASS_LOG": "declassify.log"}

M_ENV_FILE = os.path.join(os.path.expanduser("~"), ".config", "m-backend.env")


def _load_m_env():
    """钥匙不进仓库：缺 M 上游 env 时从本机 ~/.config/m-backend.env 补
    （KEY = VALUE 格式，等号两侧空格容忍）。已在 env 里的不覆盖。"""
    if os.environ.get("OPENCODE_API_KEY") and os.environ.get("M_BASE_URL"):
        return
    if not os.path.isfile(M_ENV_FILE):
        return
    with open(M_ENV_FILE, encoding="utf-8") as fh:
        for line in fh:
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() in ("OPENCODE_API_KEY", "STEP_API_KEY", "M_BASE_URL",
                               "M_MODEL", "M_SESSION"):
                os.environ.setdefault(key.strip(), value.strip())


def _cmd_doctor(_opts) -> int:
    sys.path.insert(0, HERE)
    import verify
    sys.argv = ["verify.py"]
    return verify.main()


def _cmd_gateway(opts) -> int:
    _load_m_env()          # 必须在 import gateway_live 之前：UPSTREAM 在 import 时读 env
    sys.path.insert(0, HERE)
    import gateway_live
    import m_backend
    import sym

    if opts.upstream:
        gateway_live.ACTIVE_UPSTREAM = opts.upstream

    os.makedirs(opts.runtime, mode=0o700, exist_ok=True)
    if not os.environ.get("VAULT_PASS"):
        print("[security] VAULT_PASS 未设置：vault 将以明文 JSON 保存（文件权限 0600）。",
              file=sys.stderr)
    # runtime 目录重定向（源码形态默认落模块旁，软件形态落工作目录）
    for attr, name in GW_AUDIT_FILES.items():
        setattr(gateway_live, attr, os.path.join(opts.runtime, name))

    secret = sym.resolve_secret(opts.runtime)
    vault = os.path.join(opts.runtime, "vault.json")
    if os.path.isfile(vault):
        table = sym.SymbolTable.load(secret, vault)
    else:
        table = sym.SymbolTable(secret, vault)
    atexit.register(table.save)

    mode = getattr(opts, "m_backend", "legacy")
    if opts.m_offline or mode == "offline":
        backend = m_backend.OfflineM()
    elif mode == "local":
        local_kwargs = {}
        for attr, key in (("m_model_path", "model_path"),
                          ("m_python", "python_path"),
                          ("m_timeout", "timeout"),
                          ("m_max_length", "max_length"),
                          ("m_overlap", "overlap"),
                          ("m_batch_timeout", "batch_timeout")):
            value = getattr(opts, attr, None)
            if value is not None:
                local_kwargs[key] = value
        backend = m_backend.LocalM(**local_kwargs)
    else:
        backend = None
    gateway_live.serve(table, port=opts.port, ui_port=opts.ui_port, backend=backend,
                       audit_max_bytes=opts.audit_max_bytes,
                       audit_backups=opts.audit_backups,
                       audit_pass_through_body=getattr(
                           opts, "audit_pass_through_body", None))
    return 0


def _cmd_mcp(opts) -> int:
    sys.path.insert(0, HERE)
    import mcp_server
    sys.argv = ["mcp_server.py", "--runtime", opts.runtime, "--target", opts.target,
                "--profile", opts.profile]
    if opts.bind_target:
        sys.argv += ["--bind-target", opts.bind_target]
    sys.argv += ["--session-mode", opts.session_mode]
    if opts.session_id:
        sys.argv += ["--session-id", opts.session_id]
    for root in opts.read_root or []:
        sys.argv += ["--read-root", root]
    sys.argv += ["--max-output", str(opts.max_output),
                 "--exec-timeout", str(opts.exec_timeout)]
    if opts.console_port:
        sys.argv += ["--console-port", str(opts.console_port)]
    if opts.console_token:
        sys.argv += ["--console-token", opts.console_token]
    if opts.entry:
        sys.argv += ["--entry", opts.entry]
    return mcp_server.main()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="lesshell",
        description="Less Shell——B 只见符号与投影，A 持真值执行（说明见仓库 README.md）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="体检：至少 488 断言 + 六条不变量 + demo + adv + l0 四批 + pre_m/tool_policy/resource_limits/audit_rotation 压力")

    gw = sub.add_parser("gateway", help="真网关 + 操作员控制台（常驻形态）")
    gw.add_argument("--port", type=int, default=8799, help="数据面端口（宿主 base_url 指向）")
    gw.add_argument("--ui-port", type=int, default=8800, help="操作员台端口（只绑回环）")
    gw.add_argument("--upstream", default=None,
                    help="实例级上游名（覆盖模型前缀路由；名字见 upstreams.toml）")
    gw.add_argument("--m-offline", action="store_true",
                    help="只用确定性过滤层（演示/排障；上游模型仍真实调用）")
    gw.add_argument("--m-backend", choices=("legacy", "local", "offline"),
                    default=os.environ.get("LESSHELL_M_BACKEND", "legacy"),
                    help="M 后端：legacy=HttpM，local=本地 v11+R+E（严格失败关闭），offline=确定性层")
    gw.add_argument("--m-model-path", default=None,
                    help="本地 M 模型目录；默认 m/models/mdeberta-baseline-sgd-weighted-20261222-v11")
    gw.add_argument("--m-python", default=None,
                    help="运行本地 M worker 的 Python；默认 m/.venv/bin/python")
    gw.add_argument("--m-timeout", type=float, default=None,
                    help="本地 M 单次推理超时秒数；默认 5")
    gw.add_argument("--m-max-length", type=int, default=None,
                    help="本地 M 滑窗 token 上限；默认 384，超过产品字节上限失败关闭")
    gw.add_argument("--m-overlap", type=int, default=None,
                    help="本地 M 滑窗重叠 token 数；默认 64")
    gw.add_argument("--m-batch-timeout", type=float, default=None,
                    help="本地 M 批量推理超时秒数；默认按批量规模放大")
    gw.add_argument("--runtime", default=os.environ.get(
        "LESSHELL_RUNTIME", os.path.join(os.getcwd(), "runtime")),
        help="runtime 目录（vault/审计落这里，默认 ./runtime或 LESSHELL_RUNTIME；"
                         "mcp 要用同一个目录才能跨进程解析符号）")
    gw.add_argument("--audit-max-bytes", type=int, default=32 * 1024 * 1024,
                    help="主审计单文件字节上限；默认 32MiB")
    gw.add_argument("--audit-backups", type=int, default=4,
                    help="主审计保留归档数；默认 4")
    gw.add_argument("--audit-pass-through-body", action="store_true",
                    default=os.environ.get("LESSHELL_AUDIT_PASS_THROUGH_BODY", "0") == "1",
                    help="pass-through 时保留完整出网体（默认只留哈希/字节，避免明文真值落盘）")

    mcp = sub.add_parser("mcp", help="MCP server（stdio，宿主 agent 工具口）")
    mcp.add_argument("--entry", default=None, help="入口目标真值（预分配符号给 B）")
    mcp.add_argument("--runtime", default=os.environ.get("LESSHELL_RUNTIME", "/tmp/lesshell-mcp"),
                     help="与 gateway 用同一个 runtime 目录（共享 vault；"
                          "两边还要同一个 LESSHELL_SECRET）")
    mcp.add_argument("--target", default="default", help="入口符号所属作业域")
    mcp.add_argument("--profile", choices=("legacy", "read-only"), default="legacy",
                     help="执行策略 Profile；read-only 只允许侦察/查询")
    mcp.add_argument("--bind-target", default=None,
                     help="绑定单一 target；模型自报其它 target 时拒绝")
    mcp.add_argument("--session-mode", choices=("legacy", "transport"), default="legacy",
                     help="transport 只信任宿主传输层 session；legacy 保留兼容行为")
    mcp.add_argument("--session-id", default=os.environ.get("LESSHELL_SESSION_ID"),
                     help="宿主传输层 session id（默认读 LESSHELL_SESSION_ID）")
    mcp.add_argument("--read-root", action="append", default=None,
                     help="read-only 允许读取的根目录，可重复；默认当前目录")
    mcp.add_argument("--max-output", type=int, default=8 * 1024 * 1024,
                     help="单次 exec 的 stdout+stderr 合计字节上限；默认 8MiB")
    mcp.add_argument("--exec-timeout", type=float, default=180,
                     help="单次 exec 整条管道总预算秒数；默认 180")
    mcp.add_argument("--console-port", type=int, default=0,
                     help="操作员通道端口（0=不开；只绑 127.0.0.1，需 token）")
    mcp.add_argument("--console-token", default=None,
                     help="操作员通道 token；默认写 runtime/console_token.json")

    sub.add_parser("version", help="打印版本")
    opts = ap.parse_args(argv)

    if opts.cmd == "version":
        print("lesshell " + VERSION)
        return 0
    if opts.cmd == "doctor":
        return _cmd_doctor(opts)
    if opts.cmd == "gateway":
        return _cmd_gateway(opts)
    if opts.cmd == "mcp":
        return _cmd_mcp(opts)
    return 2


if __name__ == "__main__":
    sys.exit(main())
