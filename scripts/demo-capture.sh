#!/bin/sh
# Capture the real v0.4.0 demonstration transcript for scripts/render_demo.py.
#
# Runs inside the demo environment (WSL on Windows via scripts/record-demo.sh,
# or the local POSIX environment) after scripts/demo-setup.sh has prepared the
# workspace. No provider API is contacted.

set -eu

out_dir=${1:?usage: demo-capture.sh OUT_DIR}
demo_dir=${KFUSE_DEMO_DIR:-/tmp/kfuse-demo}

mkdir -p "$out_dir"
cd "$demo_dir"

export HOME="$demo_dir/home"
export PATH="$HOME/.kfuse/bin:$demo_dir/bin:$demo_dir/realbin:$demo_dir/fakebin:$PATH"

printf 'HOME=%s\nWORKSPACE=%s\n' "$HOME" "$demo_dir" >"$out_dir/env.txt"

# 1. One-install daemon, PATH shims, and shell/hook auto-wire.
kfuse install >"$out_dir/install.txt" 2>&1

# 2. `claude` directly through the invisible PATH shim. The mock agent invokes
#    the wired PreToolUse hook, leaks a synthetic key to the daemon, and
#    receives the SSE firewall's end_turn denial.
claude >"$out_dir/claude.out" 2>"$out_dir/claude.err"

# Let the daemon ledger tick flush the guardrail/secret counters to state.json.
sleep 2

# 3. Local receipt with the blocked threat and redacted secret counters.
kfuse receipt >"$out_dir/receipt.txt" 2>&1

printf 'captured demo transcript in %s\n' "$out_dir"
