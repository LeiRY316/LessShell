"""E13/E29/E39 网关上游抽象层：OpenAI / Anthropic 方言路由表（零依赖）。

一个上游 = base_url + 钥匙 env 变量名 + 附加头 + 协议方言 + 可选入站鉴权透传。
路由优先级：实例级 active（--upstream / LESSHELL_UPSTREAM）> 模型前缀（最长优先）
> default。Anthropic Messages 走显式上游，避免与同一 StepFun 的 Responses
路由混用；协议不匹配时网关显式拒绝，不猜 dialect。

E29（网关抽象化讨论 §2）：路由不明是**显式错误**——模型前缀不匹配且无
default 时返回 (None, None)，网关回 route_unknown 4xx；不再静默落第一个
上游（那叫误路由，不叫兜底）。route 级档位走 [route_mode] 表：前缀 →
mask-on|pass-through，缺省继承全局档——「网关只对某些模型过滤」从硬编码
事实变成表里的一行选择（显式旁路、留痕，与全局 pass-through 同一哲学）。

密钥纪律：配置里只写 env 变量名，值从进程环境读——配置文件可以进仓库，
钥匙永远不进。
"""
from __future__ import annotations

import tomllib

_UPSTREAM_FIELDS = {"base_url", "api_key_env", "headers", "auth_passthrough", "protocol"}
_PROTOCOLS = ("openai", "anthropic")
_ROUTE_MODES = ("mask-on", "pass-through")


class UpstreamError(ValueError):
    """配置错误：字段缺失/未知上游/非法表结构——启动即失败（fail-closed）。"""


def load(path):
    """读取路由表。文件不存在 → None（走 legacy env 回退，旧形态不破）。"""
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        return None
    except tomllib.TOMLDecodeError as exc:
        raise UpstreamError("upstreams.toml 解析失败: %s" % exc) from None

    ups = data.get("upstreams")
    if not isinstance(ups, dict) or not ups:
        raise UpstreamError("至少要有一个 [upstreams.<名字>] 表")
    out = {}
    for name, spec in ups.items():
        if not isinstance(spec, dict):
            raise UpstreamError("upstreams.%s 必须是表" % name)
        unknown = set(spec) - _UPSTREAM_FIELDS
        if unknown:
            raise UpstreamError("upstreams.%s 未知字段: %s" % (name, ", ".join(sorted(unknown))))
        base = spec.get("base_url")
        if not isinstance(base, str) or not base.strip():
            raise UpstreamError("upstreams.%s 缺 base_url" % name)
        key_env = spec.get("api_key_env") or ""
        if not isinstance(key_env, str):
            raise UpstreamError("upstreams.%s.api_key_env 必须是字符串" % name)
        headers = spec.get("headers") or {}
        if not isinstance(headers, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
            raise UpstreamError("upstreams.%s.headers 必须是字符串映射" % name)
        auth_passthrough = spec.get("auth_passthrough", False)
        if not isinstance(auth_passthrough, bool):
            raise UpstreamError("upstreams.%s.auth_passthrough 必须是布尔值" % name)
        protocol = spec.get("protocol", "openai")
        if protocol not in _PROTOCOLS:
            raise UpstreamError(
                "upstreams.%s.protocol 必须是 %s（得到 %r）"
                % (name, "|".join(_PROTOCOLS), protocol))
        out[str(name)] = {"name": str(name), "base_url": base.strip().rstrip("/"),
                          "api_key_env": key_env, "headers": dict(headers),
                          "auth_passthrough": auth_passthrough,
                          "protocol": protocol}

    routes = data.get("route") or {}
    if not isinstance(routes, dict):
        raise UpstreamError("[route] 必须是表")
    for prefix, target in routes.items():
        if not isinstance(target, str) or target not in out:
            raise UpstreamError("route.%s → 未知上游 %r" % (prefix, target))

    # E29：route 级档位（显式旁路，缺省继承全局档）——策略与路由两表分离，
    # 各自演进；mode 只认 mask-on|pass-through（错误面不接受即席扩张）
    modes_cfg = data.get("route_mode") or {}
    if not isinstance(modes_cfg, dict):
        raise UpstreamError("[route_mode] 必须是表")
    modes = {}
    for prefix, spec in modes_cfg.items():
        mode = spec.get("mode") if isinstance(spec, dict) else spec
        if mode not in _ROUTE_MODES:
            raise UpstreamError(
                "route_mode.%s.mode 必须是 %s（得到 %r）"
                % (prefix, "|".join(_ROUTE_MODES), mode))
        if str(prefix) not in routes:
            raise UpstreamError("route_mode.%s 不在 [route] 表里" % prefix)
        modes[str(prefix)] = mode
    return {"upstreams": out, "routes": {str(k): str(v) for k, v in routes.items()},
            "default": routes.get("default"), "route_modes": modes}


def _match_prefix(cfg, model: str):
    """最长前缀命中（default 保留给显式兜底，不当普通前缀）。"""
    best = None
    for prefix in cfg["routes"]:
        if prefix == "default" or not model.startswith(prefix):
            continue
        if best is None or len(prefix) > len(best):
            best = prefix
    return best


def resolve(cfg, model: str = "", active: str | None = None):
    """返回 (上游名, 上游表)。active 不存在 → UpstreamError（拒绝启动/请求）。
    E29：无 active、无前缀命中、无 default → (None, None)——路由不明是
    显式错误（route_unknown），不静默落第一个上游。"""
    if cfg is None:
        return None, None
    ups = cfg["upstreams"]
    if active:
        if active not in ups:
            raise UpstreamError("active 上游不存在: %r（可用: %s）"
                                % (active, ", ".join(ups)))
        return active, ups[active]
    best = _match_prefix(cfg, model)
    if best is not None:
        return cfg["routes"][best], ups[cfg["routes"][best]]
    if cfg.get("default"):
        return cfg["default"], ups[cfg["default"]]
    return None, None


def lookup_mode(cfg, model: str = ""):
    """E29/E30：route 级档位——按最长前缀命中 [route_mode]；无前缀命中时
    查 default 自己的 mode；都没有 → None（调用方继承网关全局档）。"""
    if cfg is None:
        return None
    modes = cfg.get("route_modes") or {}
    best = _match_prefix(cfg, model)
    if best is not None and best in modes:
        return modes[best]
    if "default" in modes:
        return modes["default"]
    return None


def headers_for(up, key: str | None = None):
    """请求头：OpenAI 用 Bearer；Anthropic API key 用 x-api-key。
    Anthropic 默认带 2023-06-01 版本头，入站覆盖值由网关显式透传。"""
    h = {"user-agent": "lesshell-gw/0.1"}
    h.update(up.get("headers") or {})
    if up.get("protocol") == "anthropic":
        h.setdefault("anthropic-version", "2023-06-01")
    if key:
        if up.get("protocol") == "anthropic":
            h["x-api-key"] = key
        else:
            h["authorization"] = "Bearer " + key
    return h
