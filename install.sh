#!/bin/sh
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh | sh
# The real installer lives in scripts/install.sh; this wrapper keeps the URL
# short and forwards any arguments (for example a pinned version).
set -eu

BASE="${KFUSE_INSTALL_SCRIPT_URL:-https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh}"
curl -fsSL "$BASE" | sh -s -- "$@"
