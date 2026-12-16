#!/bin/sh
set -eu
TOOL="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/iptv-provision.py"
exec python3 "$TOOL" "$@"
