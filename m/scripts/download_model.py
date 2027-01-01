#!/usr/bin/env python3
"""下载并校验 Less Shell v11 模型权重。

权重通过 GitHub Release 分发，不进入 Git 历史。示例：
    python3 m/scripts/download_model.py \
        --url https://github.com/LeiRY316/LessShell/releases/download/v0.2.0/model.safetensors
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = ROOT / "models" / "mdeberta-baseline-sgd-weighted-20261222-v11"
MAX_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_URL = "https://github.com/LeiRY316/LessShell/releases/download/v0.2.0/model.safetensors"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(model_dir: Path) -> dict:
    path = model_dir / "manifest.json"
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def verify(model_dir: Path) -> int:
    manifest = load_manifest(model_dir)
    failed = False
    for name, meta in manifest["files"].items():
        path = model_dir / name
        if not path.is_file():
            print(f"[MISS] {name}", file=sys.stderr)
            failed = True
            continue
        actual_size = path.stat().st_size
        actual_hash = sha256(path)
        ok = actual_size == meta["bytes"] and actual_hash == meta["sha256"]
        print(f"[{'OK' if ok else 'BAD'}] {name} ({actual_size} bytes)")
        if not ok:
            print(f"  expected sha256={meta['sha256']}", file=sys.stderr)
            print(f"  actual   sha256={actual_hash}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


def download(url: str, model_dir: Path) -> int:
    manifest = load_manifest(model_dir)
    meta = manifest["files"]["model.safetensors"]
    model_dir.mkdir(parents=True, exist_ok=True)
    target = model_dir / "model.safetensors"
    if target.is_file():
        if target.stat().st_size == meta["bytes"] and sha256(target) == meta["sha256"]:
            print(f"[OK] {target} 已存在且校验通过")
            return 0
        raise SystemExit("目标模型已存在但校验失败；请先移走或删除后重试")

    fd, temporary_name = tempfile.mkstemp(prefix=".model-", suffix=".part", dir=model_dir)
    temporary = Path(temporary_name)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "LessShell-Model-Downloader/0.2"})
        with os.fdopen(fd, "wb") as output, urllib.request.urlopen(request, timeout=120) as response:
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BYTES:
                    raise SystemExit("下载文件超过 2GiB 安全上限")
                output.write(chunk)
        if total != meta["bytes"]:
            raise SystemExit(f"模型大小不匹配：expected={meta['bytes']} actual={total}")
        actual = sha256(temporary)
        if actual != meta["sha256"]:
            raise SystemExit(f"模型 SHA-256 不匹配：expected={meta['sha256']} actual={actual}")
        os.replace(temporary, target)
        print(f"[OK] 模型已下载并校验：{target}")
        return 0
    except urllib.error.HTTPError as exc:
        raise SystemExit(
            f"下载失败：HTTP {exc.code} {url}；请确认 GitHub Release 已公开并上传 model.safetensors。")
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        raise SystemExit(f"下载失败：{getattr(exc, 'reason', exc)}；请检查网络或 Release 地址。")
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="下载并校验 Less Shell v11 模型权重")
    parser.add_argument("--url", default=os.environ.get("LESSHELL_MODEL_URL", DEFAULT_URL),
                        help="GitHub Release 权重地址；也可设置 LESSHELL_MODEL_URL")
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--check", action="store_true", help="只校验现有文件，不下载")
    opts = parser.parse_args(argv)
    if opts.check:
        return verify(opts.model_dir)
    if not opts.url:
        parser.error("需要 --url 或 LESSHELL_MODEL_URL；权重不包含在 Git 仓库中")
    if urlparse(opts.url).scheme not in {"http", "https"}:
        parser.error("只允许 http/https 下载地址")
    return download(opts.url, opts.model_dir)


if __name__ == "__main__":
    raise SystemExit(main())
