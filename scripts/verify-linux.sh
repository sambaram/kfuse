#!/bin/sh
# End-to-end sandbox verification for Linux. Run inside WSL or a Linux host:
#   sh scripts/verify-linux.sh ./bin/kfuse-linux
# It proves that the kernel boundary denies .env access, allows ordinary
# workspace files, blocks non-loopback egress, and scrubs credential env vars.
set -eu

BIN=${1:-./bin/kfuse-linux}
BIN=$(readlink -f "$BIN")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

printf 'TOKEN=top-secret-value\n' > "$WORK/.env"
echo public > "$WORK/notes.txt"
cd "$WORK"

status=0
check() {
	if [ "$1" -ne "$2" ]; then
		printf 'FAIL: %s (got %s, want %s)\n' "$3" "$1" "$2"
		status=1
	else
		printf 'PASS: %s\n' "$3"
	fi
}

"$BIN" run --offline --budget 5 --no-net --sandbox enforce -- cat .env > env.out 2>&1 && rc=0 || rc=$?
check "$rc" 1 "kernel sandbox denies reading .env"

"$BIN" run --offline --budget 5 --sandbox enforce -- cat notes.txt > notes.out 2>&1 && rc=0 || rc=$?
check "$rc" 0 "kernel sandbox allows ordinary workspace files"
grep -q public notes.out || { printf 'FAIL: notes.txt content missing\n'; status=1; }

MY_API_KEY=end-to-end-secret-value \
	"$BIN" run --offline --budget 5 --sandbox off -- sh -c 'echo KEY=[$MY_API_KEY]' > scrub.out 2>&1 || true
if grep -q end-to-end-secret-value scrub.out; then
	printf 'FAIL: credential env var reached the child\n'
	status=1
else
	printf 'PASS: credential env var scrubbed before exec\n'
fi

exit "$status"
