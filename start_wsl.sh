#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[错误] 未检测到 python3，请先运行: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
  echo "[1/3] 正在创建独立虚拟环境 .venv ..."
  if ! python3 -m venv .venv; then
    echo "[错误] 创建 venv 失败。在 Ubuntu 上请先运行: sudo apt update && sudo apt install -y python3-venv"
    exit 1
  fi
  echo "[2/3] 正在安装依赖..."
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
fi

if [ ! -f "config.json" ]; then
  cp config.example.json config.json
  echo "[提示] 首次运行：已为你生成 config.json。"
  echo "请先编辑 config.json（如 nano config.json），将 allowed_dirs 改为你真实存在的目录（例如 ~/projects），保存后重新运行 ./start_wsl.sh"
  exit 0
fi

echo "[3/3] 正在启动 WSL Ubuntu 本地控制 MCP 服务端..."
exec .venv/bin/python server.py
