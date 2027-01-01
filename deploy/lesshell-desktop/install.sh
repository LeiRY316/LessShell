#!/bin/sh
# E11 桌面壳安装（无 root）：核心包装进独立 venv，M 运行时代码装进用户数据目录。
set -eu

usage() {
  cat <<'EOF'
用法：./install.sh [--with-m cpu|cuda128]

默认只安装核心 CLI 与桌面壳。
  --with-m cpu      同时安装 CPU 版 PyTorch 与本地 M 推理依赖
  --with-m cuda128  同时安装 CUDA 12.8 版 PyTorch 与本地 M 推理依赖
EOF
}

WITH_M=""
case "$#" in
  0) ;;
  1)
    if [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
      usage
      exit 0
    fi
    usage >&2
    exit 2
    ;;
  2)
    if [ "$1" != "--with-m" ]; then
      usage >&2
      exit 2
    fi
    WITH_M="$2"
    case "$WITH_M" in
      cpu|cuda128) ;;
      *) usage >&2; exit 2 ;;
    esac
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

SRC="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SRC/../.." && pwd)"
APP="$HOME/.local/opt/lesshell-desktop"
DATA="$HOME/.local/share/lesshell-desktop"
VENV="$DATA/venv"
MODEL="mdeberta-baseline-sgd-weighted-20261222-v11"

mkdir -p "$APP" "$HOME/.local/bin" "$DATA" \
  "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/scalable/apps"

cp "$SRC/main.js" "$SRC/config.cjs" "$SRC/preload.cjs" "$SRC/package.json" \
  "$SRC/settings.html" "$SRC/settings.css" "$SRC/settings.js" "$SRC/error.html" \
  "$APP/"
cp "$SRC/lesshell-desktop" "$HOME/.local/bin/lesshell-desktop"
chmod +x "$HOME/.local/bin/lesshell-desktop"
cp "$SRC/lesshell-desktop.desktop" "$HOME/.local/share/applications/"
cp "$SRC/lesshell-desktop.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/lesshell-desktop.svg"

python3 -m venv "$VENV"
"$VENV/bin/pip" install --no-deps "$REPO"

if [ -n "$WITH_M" ]; then
  case "$WITH_M" in
    cpu)
      "$VENV/bin/pip" install torch --index-url https://download.pytorch.org/whl/cpu
      ;;
    cuda128)
      "$VENV/bin/pip" install torch --index-url https://download.pytorch.org/whl/cu128
      ;;
  esac
  "$VENV/bin/pip" install -r "$REPO/m/requirements.txt"
fi

mkdir -p "$DATA/m/src" "$DATA/m/scripts" "$DATA/m/models/$MODEL"
cp -R "$REPO/m/src/." "$DATA/m/src/"
cp -R "$REPO/m/scripts/." "$DATA/m/scripts/"
cp -R "$REPO/m/models/$MODEL/." "$DATA/m/models/$MODEL/"

update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
echo "installed → $HOME/.local/bin/lesshell-desktop"
echo "core CLI : $VENV/bin/lesshell"
echo "M runtime: $DATA/m"
echo "M deps   : ${WITH_M:-not installed (use --with-m cpu|cuda128)}"
echo "runtime  : \${LESSHELL_RUNTIME:-$DATA/runtime}"
echo "model cmd: python3 \"$DATA/m/scripts/download_model.py\" --model-dir \"$DATA/m/models/$MODEL\""

if [ ! -f "$DATA/m/models/$MODEL/model.safetensors" ]; then
  echo "警告：模型权重尚未安装；请执行上面打印的 model cmd。" >&2
fi
if ! command -v electron43 >/dev/null 2>&1 && ! command -v electron >/dev/null 2>&1; then
  echo "警告：未找到 Electron。请安装 electron/electron43 或设置 LESSHELL_ELECTRON_BIN。" >&2
fi
if [ ! -x "$VENV/bin/python" ]; then
  echo "错误：独立 Python 环境创建失败：$VENV/bin/python" >&2
  exit 1
fi
