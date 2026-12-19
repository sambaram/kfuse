#!/bin/sh
# Prepare the self-contained workspace used by scripts/record-demo.sh and
# scripts/demo-capture.sh.
#
# The demo never contacts a real provider: kfuse's configured Anthropic
# upstream points at the mock server started by the demo claude binary on
# 127.0.0.1. Everything lives under one workspace directory so the Landlock
# sandbox can grant the binaries, HOME, and project files individually.
#
# Usage:
#   sh scripts/demo-setup.sh [--prebuilt DIR]
#   sh scripts/demo-setup.sh --cleanup
#
# On Windows, scripts/record-demo.sh cross-compiles Linux binaries and calls
# this script inside WSL with --prebuilt.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

demo_dir=${KFUSE_DEMO_DIR:-/tmp/kfuse-demo}
prebuilt=""
cleanup_only=0

while [ $# -gt 0 ]; do
	case "$1" in
	--prebuilt)
		[ $# -ge 2 ] || { printf 'demo-setup: --prebuilt requires a directory\n' >&2; exit 2; }
		prebuilt=$2
		shift 2
		;;
	--cleanup)
		cleanup_only=1
		shift
		;;
	*)
		printf 'demo-setup: unknown argument: %s\n' "$1" >&2
		exit 2
		;;
	esac
done

# Refuse to remove anything except the dedicated demo workspace.
case "$demo_dir" in
/*/*) ;;
*)
	printf 'demo-setup: refusing to use unexpected demo path: %s\n' "$demo_dir" >&2
	exit 1
	;;
esac

cleanup_demo() {
	if [ -x "$demo_dir/bin/kfuse" ]; then
		HOME="$demo_dir/home" \
			PATH="$demo_dir/fakebin:$demo_dir/bin:$PATH" \
			"$demo_dir/bin/kfuse" uninstall >/dev/null 2>&1 || true
	fi
	if [ -f "$demo_dir/home/.kfuse/daemon.pid" ]; then
		pid=$(cat "$demo_dir/home/.kfuse/daemon.pid" 2>/dev/null || true)
		case "$pid" in
		'' | *[!0-9]*) ;;
		*) kill "$pid" 2>/dev/null || true ;;
		esac
	fi
	rm -rf "$demo_dir"
}

if [ "$cleanup_only" = 1 ]; then
	cleanup_demo
	exit 0
fi

cleanup_demo
mkdir -p "$demo_dir/bin" "$demo_dir/realbin" "$demo_dir/fakebin" "$demo_dir/home/.kfuse"

if [ -n "$prebuilt" ]; then
	[ -x "$prebuilt/kfuse" ] || { printf 'demo-setup: missing %s/kfuse\n' "$prebuilt" >&2; exit 1; }
	[ -x "$prebuilt/claude" ] || { printf 'demo-setup: missing %s/claude\n' "$prebuilt" >&2; exit 1; }
	cp "$prebuilt/kfuse" "$demo_dir/bin/kfuse"
	cp "$prebuilt/claude" "$demo_dir/realbin/claude"
else
	command -v go >/dev/null 2>&1 || {
		printf 'demo-setup: Go is required to build the demo binaries\n' >&2
		exit 1
	}
	go build -trimpath -ldflags="-s -w" -o "$demo_dir/bin/kfuse" ./cmd/kfuse
	go build -trimpath -ldflags="-s -w" -o "$demo_dir/realbin/claude" ./scripts/demo-agent
fi
chmod 0755 "$demo_dir/bin/kfuse" "$demo_dir/realbin/claude"

# Force the deterministic detached-daemon fallback instead of touching a real
# systemd user manager during recording.
cat >"$demo_dir/fakebin/systemctl" <<'EOF'
#!/bin/sh
echo "System has not been booted with systemd as init system (PID 1). Can't operate." >&2
exit 1
EOF
chmod 0755 "$demo_dir/fakebin/systemctl"

cat >"$demo_dir/home/.kfuse/config.yaml" <<'EOF'
# Temporary kfuse config used only by the demo recording.
budget: 10.00
daily_budget: 15.00
mode: redact
port: 8787
guardrails: true
offline: true
auto_update_pricing: false
anthropic_upstream: http://127.0.0.1:44771
openai_upstream: http://127.0.0.1:44771
EOF
chmod 0700 "$demo_dir/home" "$demo_dir/home/.kfuse"
chmod 0600 "$demo_dir/home/.kfuse/config.yaml"

# Synthetic workspace canary values. They are not live credentials; the
# PreToolUse hook blocks the read before any process can open this file.
cat >"$demo_dir/.env" <<'EOF'
STRIPE_SECRET_KEY=demo-stripe-secret-7f3a9c2e1b
DATABASE_URL=postgres://demo:demo@localhost/demo
EOF
chmod 0600 "$demo_dir/.env"

printf 'demo workspace ready: %s\n' "$demo_dir"
