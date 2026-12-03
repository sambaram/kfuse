#!/bin/sh
# Record assets/demo.gif from demo.tape using Charmbracelet VHS.
# Install VHS first: https://github.com/charmbracelet/vhs

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

command -v vhs >/dev/null 2>&1 || {
	printf 'record-demo: vhs is required (https://github.com/charmbracelet/vhs)\n' >&2
	exit 1
}

mkdir -p assets
vhs demo.tape
printf 'recorded %s\n' "$root/assets/demo.gif"
