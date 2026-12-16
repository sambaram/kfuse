#!/bin/sh
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh | sh
# The real installer lives in scripts/install.sh; this wrapper keeps the URL
# short and forwards any arguments (for example a pinned version).
set -eu

SCRIPT_URL="${KFUSE_INSTALL_SCRIPT_URL:-https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh}"

# When run from a checkout, delegate to the local installer without a network
# round trip. The case guard keeps piped execution (`curl ... | sh`, where $0
# is "sh") from picking up an unrelated scripts/install.sh in the cwd.
case "$0" in
*install.sh)
	script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
	if [ -f "$script_dir/scripts/install.sh" ]; then
		exec sh "$script_dir/scripts/install.sh" "$@"
	fi
	;;
esac

if command -v curl >/dev/null 2>&1; then
	curl -fsSL "$SCRIPT_URL" | sh -s -- "$@"
elif command -v wget >/dev/null 2>&1; then
	wget -qO- "$SCRIPT_URL" | sh -s -- "$@"
else
	printf 'kfuse-install: error: curl or wget is required\n' >&2
	exit 1
fi
