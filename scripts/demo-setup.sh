#!/bin/sh
# Build the binaries and temporary HOME used by demo.tape.
#
# The demo never contacts a real provider: kfuse's configured Anthropic
# upstream points at the mock server started by kfuse-demo-agent on 127.0.0.1.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

command -v go >/dev/null 2>&1 || {
	printf 'demo-setup: Go is required to build the demo binaries\n' >&2
	exit 1
}

home="$root/.demo-home"
# Refuse to remove anything except the dedicated demo workspace.
case "$home" in
"$root"/.demo-home) ;;
*)
	printf 'demo-setup: refusing to remove unexpected path: %s\n' "$home" >&2
	exit 1
	;;
esac

mkdir -p bin assets
go build -trimpath -ldflags="-s -w" -o bin/kfuse ./cmd/kfuse
go build -trimpath -o bin/kfuse-demo-agent ./scripts/demo-agent

rm -rf "$home"
mkdir -p "$home/.kfuse"
cat >"$home/.kfuse/config.yaml" <<'EOF'
# Temporary kfuse config used only by demo.tape.
budget: 1.00
mode: redact
port: 8787
guardrails: true
deny_shell:
  - rm -r
  - git push --force
  - git reset --hard
deny_paths:
  - .github/workflows/
  - .git/
  - .kfuse.yaml
anthropic_upstream: http://127.0.0.1:44771
openai_upstream: http://127.0.0.1:44771
EOF
chmod 0700 "$home" "$home/.kfuse"
chmod 0600 "$home/.kfuse/config.yaml"

printf 'demo workspace ready: %s\n' "$home"
