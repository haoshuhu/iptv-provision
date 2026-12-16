#!/bin/bash
set -u
TOOL="$(cd "$(dirname "$0")" && pwd)/iptv-provision.py"
if command -v python3 >/dev/null 2>&1; then
  python3 "$TOOL" "$@"
  status=$?
elif command -v python >/dev/null 2>&1; then
  python "$TOOL" "$@"
  status=$?
else
  echo "未找到 Python 3。请先安装 Python 3 和 pycryptodome。" >&2
  status=1
fi
if [ "$#" -eq 0 ]; then
  echo
  read -r -p "按回车键关闭窗口..." _ || true
fi
exit "$status"
