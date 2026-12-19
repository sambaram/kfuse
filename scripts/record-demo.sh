#!/bin/sh
# Render assets/demo.gif from a real v0.4.0 demo transcript.
#
# Requires Go (to build the demo binaries) and Python 3 with Pillow. On Windows
# Git Bash, the demo commands run inside WSL so the Linux daemon, PATH shims,
# and Landlock sandbox are exercised; the captured transcript is then rendered
# by scripts/render_demo.py in the restored rich Claude Code TUI style.

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

PYTHON=${PYTHON:-}
if [ -z "$PYTHON" ]; then
	for candidate in python3 python; do
		if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "import PIL" >/dev/null 2>&1; then
			PYTHON=$candidate
			break
		fi
	done
fi
[ -n "$PYTHON" ] || {
	printf 'record-demo: Python 3 with Pillow is required (pip install pillow)\n' >&2
	exit 1
}

use_wsl=0
case "$(uname -s 2>/dev/null || printf unknown)" in
MINGW* | MSYS* | CYGWIN*)
	if command -v wsl.exe >/dev/null 2>&1; then
		use_wsl=1
	fi
	;;
esac

root_wsl=""
stage="$root/.demo-stage"
capture="$root/.demo-capture"

cleanup() {
	if [ "$use_wsl" = 1 ] && [ -n "$root_wsl" ]; then
		MSYS_NO_PATHCONV=1 wsl.exe sh "$root_wsl/scripts/demo-setup.sh" --cleanup >/dev/null 2>&1 || true
	else
		sh scripts/demo-setup.sh --cleanup >/dev/null 2>&1 || true
	fi
	rm -rf "$capture" "$stage"
}
trap cleanup EXIT INT TERM

rm -rf "$capture"
mkdir -p "$capture" assets

if [ "$use_wsl" = 1 ]; then
	command -v go >/dev/null 2>&1 || {
		printf 'record-demo: Go is required to build the demo binaries\n' >&2
		exit 1
	}
	rm -rf "$stage"
	mkdir -p "$stage"
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$stage/kfuse" ./cmd/kfuse
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$stage/claude" ./scripts/demo-agent
	root_win=$(pwd -W 2>/dev/null || pwd)
	root_wsl=$(MSYS_NO_PATHCONV=1 wsl.exe wslpath -u "$root_win" | tr -d '\r')
	MSYS_NO_PATHCONV=1 wsl.exe sh "$root_wsl/scripts/demo-setup.sh" --prebuilt "$root_wsl/.demo-stage"
	MSYS_NO_PATHCONV=1 wsl.exe sh "$root_wsl/scripts/demo-capture.sh" "$root_wsl/.demo-capture"
else
	sh scripts/demo-setup.sh
	sh scripts/demo-capture.sh "$capture"
fi

"$PYTHON" scripts/render_demo.py --input .demo-capture --output assets/demo.gif
printf 'recorded %s\n' "$root/assets/demo.gif"
