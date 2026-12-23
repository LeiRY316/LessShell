"""P2 · 工具能力与参数级执行策略。

``legacy`` 保持既有行为，默认不变；``read-only`` 是显式启用的最小能力 Profile：
只允许侦察/查询工具，拒绝解释器、shell、写文件、危险 URL scheme、敏感路径与
工具自带副作用参数。策略判定发生在符号解引用之后、真正 spawn 之前。
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str = "allowed"
    tool: str = ""
    capability: str = ""


READ_ONLY_TOOLS = frozenset({
    "ip", "ss", "getent", "journalctl", "ls", "find", "stat",
    "curl", "nmap", "dig", "ping", "echo", "printf", "true", "false",
})
PATH_TOOLS = frozenset({"ls", "find", "stat"})
NETWORK_TOOLS = frozenset({"curl", "nmap", "dig", "ping"})
PROFILES = frozenset({"legacy", "read-only"})

FIND_VALUE_FLAGS = frozenset({
    "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type",
    "-maxdepth", "-mindepth", "-user", "-group", "-perm", "-size",
    "-mtime", "-mmin", "-newer", "-printf", "-fprint", "-fprintf", "-fls",
})
FIND_DENIED_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls",
})
CURL_DENIED_FLAGS = frozenset({
    "-o", "-O", "--output", "--remote-name", "--remote-name-all",
    "-T", "--upload-file", "-d", "--data", "--data-raw",
    "--data-binary", "--data-urlencode", "-X", "--request", "-K", "--config",
    "--netrc-file", "--cookie", "-b", "--cookie-jar", "-c", "--proxy", "-x",
    "--preproxy", "--socks5", "--socks5-hostname",
})
NMAP_DENIED_FLAGS = frozenset({
    "-oN", "-oX", "-oG", "-oS", "-oA", "--script", "--script-args", "--script-help",
})
IP_QUERY_SUBCOMMANDS = frozenset({
    "addr", "address", "link", "route", "neigh", "neighbour", "rule", "maddr",
    "tunnel", "xfrm",
})
IP_MUTATING_OPS = frozenset({
    "add", "del", "delete", "set", "flush", "replace", "change", "append",
    "prepend", "update", "up", "down",
})
JOURNAL_DENIED_FLAGS = frozenset({"--file", "--directory", "--root"})
SS_DENIED_FLAGS = frozenset({"-K", "--kill"})
PING_DENIED_FLAGS = frozenset({"-f", "--flood"})
SENSITIVE_DIRS = frozenset({
    ".ssh", ".aws", ".gcloud", ".azure", ".kube", ".docker", ".gnupg",
})
SENSITIVE_FILES = frozenset({
    ".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "shadow", "gshadow",
    "credentials", "secrets",
})
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore")
SENSITIVE_NAME_PARTS = ("password", "passwd", "secret", "credential")


def ensure_profile(profile: str) -> str:
    if profile not in PROFILES:
        raise ValueError("unknown execution profile: " + str(profile))
    return profile


def _tool_name(argv) -> str:
    return os.path.basename(argv[0]) if argv else ""


def _roots(read_roots):
    if not read_roots:
        return [os.path.realpath(os.getcwd())]
    return [os.path.realpath(os.path.expanduser(str(root))) for root in read_roots]


def _resolve_path(token: str) -> str:
    return os.path.realpath(os.path.abspath(os.path.expanduser(token)))


def _within_roots(path: str, roots) -> bool:
    for root in roots:
        try:
            if os.path.commonpath([path, root]) == root:
                return True
        except ValueError:
            continue
    return False


def _sensitive_path(path: str) -> bool:
    for part in path.split(os.sep):
        low = part.lower()
        if low in SENSITIVE_DIRS or low in SENSITIVE_FILES:
            return True
        if low.endswith(SENSITIVE_SUFFIXES):
            return True
        if any(word in low for word in SENSITIVE_NAME_PARTS):
            return True
    return False


def _path_operands(argv):
    skip_next = False
    for token in argv[1:]:
        if skip_next:
            skip_next = False
            continue
        if token in FIND_VALUE_FLAGS:
            skip_next = True
            continue
        if token.startswith("-"):
            continue
        yield token


def _deny(tool: str, reason: str, capability: str = "") -> PolicyDecision:
    return PolicyDecision(False, reason, tool, capability)


def _check_paths(argv, roots, tool: str) -> PolicyDecision:
    for operand in _path_operands(argv):
        path = _resolve_path(operand)
        if _sensitive_path(path):
            return _deny(tool, "sensitive_path", "read_file")
        if not _within_roots(path, roots):
            return _deny(tool, "path_outside_root", "read_file")
    return PolicyDecision(True, "allowed", tool, "read_file")


def _check_curl(argv) -> PolicyDecision:
    tool = "curl"
    for index, token in enumerate(argv[1:], 1):
        if token in CURL_DENIED_FLAGS or token.startswith(
                ("-o", "-O", "-T", "-d", "-X", "-K", "-b", "-c", "-x")):
            return _deny(tool, "side_effect_not_allowed", "network")
        if token.startswith(("--output=", "--data=", "--data-raw=", "--data-binary=",
                             "--data-urlencode=", "--upload-file=", "--config=")):
            return _deny(tool, "side_effect_not_allowed", "network")
        if "://" in token:
            scheme = token.split("://", 1)[0].lower()
            if scheme not in ("http", "https"):
                return _deny(tool, "scheme_not_allowed", "network")
        elif token.lower().startswith(("file:", "gopher:", "dict:", "ftp:")):
            return _deny(tool, "scheme_not_allowed", "network")
    return PolicyDecision(True, "allowed", tool, "network")


def _check_nmap(argv) -> PolicyDecision:
    tool = "nmap"
    for token in argv[1:]:
        if token in NMAP_DENIED_FLAGS or token.startswith(("-oN", "-oX", "-oG", "-oS", "-oA")):
            return _deny(tool, "side_effect_not_allowed", "network")
        if token.startswith("--script="):
            return _deny(tool, "side_effect_not_allowed", "network")
    return PolicyDecision(True, "allowed", tool, "network")


def _check_ip(argv) -> PolicyDecision:
    tool = "ip"
    subcommand = next((token for token in argv[1:] if not token.startswith("-")), "")
    if subcommand not in IP_QUERY_SUBCOMMANDS:
        return _deny(tool, "side_effect_not_allowed", "network")
    if any(token in IP_MUTATING_OPS for token in argv[1:]):
        return _deny(tool, "side_effect_not_allowed", "network")
    return PolicyDecision(True, "allowed", tool, "query")


def _check_simple_flags(argv, denied, tool, capability="query") -> PolicyDecision:
    if any(token in denied for token in argv[1:]):
        return _deny(tool, "side_effect_not_allowed", capability)
    return PolicyDecision(True, "allowed", tool, capability)


def evaluate(argv, profile: str = "legacy", read_roots=None) -> PolicyDecision:
    """返回确定性策略判定；legacy 永远放行，未知 Profile 直接拒。"""
    try:
        profile = ensure_profile(profile)
    except ValueError:
        return _deny(_tool_name(argv), "unknown_profile", "none")
    if profile == "legacy":
        return PolicyDecision(True, "allowed", _tool_name(argv), "legacy")
    if not argv:
        return _deny("", "empty_command", "none")
    tool = _tool_name(argv)
    if tool not in READ_ONLY_TOOLS:
        return _deny(tool, "tool_not_allowed", "none")
    if tool == "curl":
        return _check_curl(argv)
    if tool == "nmap":
        return _check_nmap(argv)
    if tool == "ip":
        return _check_ip(argv)
    if tool == "journalctl":
        return _check_simple_flags(argv, JOURNAL_DENIED_FLAGS, tool)
    if tool == "ss":
        return _check_simple_flags(argv, SS_DENIED_FLAGS, tool)
    if tool == "ping":
        return _check_simple_flags(argv, PING_DENIED_FLAGS, tool, "network")
    if tool == "find":
        for token in argv[1:]:
            if token in FIND_DENIED_FLAGS:
                return _deny(tool, "side_effect_not_allowed", "read_file")
    if tool in PATH_TOOLS:
        return _check_paths(argv, _roots(read_roots), tool)
    capability = "network" if tool in NETWORK_TOOLS else "query"
    return PolicyDecision(True, "allowed", tool, capability)
