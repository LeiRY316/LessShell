"""六条不变量的单一编目源（工程化 E3）。

本文件是六条不变量的机器编目源；`tests/test_invariants.py` 里
每条一个 `TestInvariantN_*` 类，`run_invariants.py` 按编号过滤运行。

status：
  green  当前代码有可跑断言，且断言覆盖该条的核心性质
  debt   策略/部分性质已锁，但部署层强制手段缺失——债记在 note，不装死
"""
from __future__ import annotations

INVARIANTS = [
    {
        "id": 1,
        "name": "唯一出口",
        "slug": "unique-exit",
        "status": "green",
        "cls": "TestInvariant1_UniqueExit",
        "claim": "B 收到的每个字节都来自 A 的投影（观测、错误、审计、网关出网体）。",
        "debt": None,
    },
    {
        "id": 2,
        "name": "session 来源",
        "slug": "session-source",
        "status": "green",
        "cls": "TestInvariant2_SessionSource",
        "claim": "transport 模式下 session/target 只来自进程启动参数或宿主传输层，不接受模型自报；"
                 "legacy 仅为兼容档，收口 profile 必须启用 transport。",
        "debt": "legacy 兼容档仍允许模型选择 target；不变量 2 的传输层保证仅在 "
                "--session-mode transport 生效，DSH 收口 overlay 已强制启用。",
    },
    {
        "id": 3,
        "name": "副作用走网络白名单",
        "slug": "egress-whitelist",
        "status": "debt",
        "cls": "TestInvariant3_EgressWhitelist",
        "claim": "网络型工具按白名单放行，表外工具进审计标记。",
        "debt": "强制隔离（netns/iptables）需要 root，现为策略 + 审计；部署层债。",
    },
    {
        "id": 4,
        "name": "vault 是资产不是泄漏",
        "slug": "vault-asset",
        "status": "green",
        "cls": "TestInvariant4_VaultAsset",
        "claim": "vault 权限 600；设 VAULT_PASS 则静态加密；真值不进观测/审计。",
        "debt": "明文态（未设 VAULT_PASS）仍是可选项，由操作员按信任域决定。",
    },
    {
        "id": 5,
        "name": "符号不可解引用",
        "slug": "no-dereference",
        "status": "green",
        "cls": "TestInvariant5_NoDereference",
        "claim": "B 没有「符号 → 真值」的接口；未知/跨 target 符号结构化拒绝，不猜。",
        "debt": None,
    },
    {
        "id": 6,
        "name": "审计与落盘无真值",
        "slug": "audit-no-truth",
        "status": "green",
        "cls": "TestInvariant6_AuditNoTruth",
        "claim": "审计只记符号/哈希/错误码；declassify 显式且留痕；错误体不含真值。",
        "debt": "L4 准入留痕按设计记原值（A 侧 operator-only），是唯一显式例外。",
    },
]

BY_ID = {item["id"]: item for item in INVARIANTS}


def get(number):
    return BY_ID[int(number)]
