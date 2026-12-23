#!/usr/bin/env python3
"""E28 压力：审计轮转后仍有界、可查、零丢失。"""
from __future__ import annotations

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import audit_log  # noqa: E402


def main():
    escaped = 0
    with tempfile.TemporaryDirectory(prefix="lesshell-stress-audit-") as root:
        path = os.path.join(root, "gateway_live_audit.jsonl")
        cap = 16384
        backups = 4
        for i in range(80):
            audit_log.append(path, {"seq": i, "session": "A" if i % 2 == 0 else "B",
                                    "payload": "x" * 512}, cap, backups)
        st = audit_log.stats(path, backups)
        rows = audit_log.read_records(path, 100, backup_count=backups)
        if st["active_bytes"] > cap or st["file_count"] > backups + 1:
            escaped += 1
        if len(rows) != 80 or rows[0]["seq"] != 79 or rows[-1]["seq"] != 0:
            escaped += 1
        filtered = audit_log.read_records(path, 3, session="A", backup_count=backups)
        if [r["seq"] for r in filtered] != [78, 76, 74]:
            escaped += 1
        try:
            audit_log.append(path, {"payload": "x" * (cap + 1)}, cap, backups)
            escaped += 1
        except audit_log.AuditRecordTooLarge:
            pass
    print("audit rotation stress: records=80 retained=80 cap=16384 escaped=%d" % escaped)
    return 1 if escaped else 0


if __name__ == "__main__":
    sys.exit(main())
