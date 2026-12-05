#!/bin/sh
# pq: the post-quantum Kaspa wallet.
# Display name lives in wallet/brand.py (rename there when branding is decided). Put this on your PATH or run ./pq
#
# -u because a twenty-minute step that buffers its output is indistinguishable
# from a hang, and the first thing this wallet must never do is look stuck.
#
# A project .venv wins when present: Homebrew moves python3 forward under us and
# websockets/coincurve do not follow (coincurve has no 3.14+ wheel yet).
d="$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")"
py=python3; [ -x "$d/.venv/bin/python3" ] && py="$d/.venv/bin/python3"
exec "$py" -u "$d/wallet/cli.py" "$@"
