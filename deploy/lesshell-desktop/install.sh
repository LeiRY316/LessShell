#!/bin/sh
# E11 桌面壳安装（无 root：全部进 ~/.local，套路见 download-install-rules 第六节）
# 源码以仓库 deploy/lesshell-desktop/ 为准，本脚本只做复制安装。
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"

mkdir -p ~/.local/opt/lesshell-desktop ~/.local/bin \
  ~/.local/share/applications ~/.local/share/icons/hicolor/scalable/apps

cp "$SRC/main.js" "$SRC/config.cjs" "$SRC/preload.cjs" "$SRC/package.json" \
  "$SRC/settings.html" "$SRC/settings.css" "$SRC/settings.js" "$SRC/error.html" \
  ~/.local/opt/lesshell-desktop/
cp "$SRC/lesshell-desktop" ~/.local/bin/lesshell-desktop
chmod +x ~/.local/bin/lesshell-desktop
cp "$SRC/lesshell-desktop.desktop" ~/.local/share/applications/
cp "$SRC/lesshell-desktop.svg" ~/.local/share/icons/hicolor/scalable/apps/lesshell-desktop.svg

update-desktop-database ~/.local/share/applications 2>/dev/null || true
echo "installed → ~/.local/bin/lesshell-desktop（启动器：Less Shell 工作台）"
echo "网关二进制查找序：\$LESSHELL_BIN → ~/Projects/LessShell/.venv/bin/lesshell → ~/.local/bin/lesshell"
