#!/bin/sh
# Tests for scripts/install.sh.
#
# The unit cases exercise platform/asset resolution without network access. The
# integration cases build a fake GoReleaser release tree on local disk, point
# the installer at it with KFUSE_RELEASES_BASE, and verify that a valid archive
# installs while a tampered checksum fails closed.

set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
installer="$here/install.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/kfuse-install-test.XXXXXX")

cleanup() {
	rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

assert_contains() {
	label=$1
	haystack=$2
	needle=$3
	case "$haystack" in
	*"$needle"*) ;;
	*) fail "${label}: expected output to contain '${needle}'; got: ${haystack}" ;;
	esac
}

sha256_file() {
	file=$1
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$file" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$file" | awk '{print $1}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$file" | sed 's/^.*= //'
	else
		fail "no SHA-256 tool found"
	fi
}

sh -n "$installer" || fail "install.sh failed sh -n"

help=$(sh "$installer" --help) || fail "--help exited nonzero"
assert_contains "--help" "$help" "Usage:"

# Resolution matrix must match .goreleaser.yaml's name_template. Exports are
# Windows .zip, which this installer deliberately rejects.
check_dry_run() {
	os=$1
	arch=$2
	asset=$3
	out=$(KFUSE_OS="$os" KFUSE_ARCH="$arch" KFUSE_VERSION=0.1.0 \
		sh "$installer" --dry-run) ||
		fail "dry-run ${os}/${arch} exited nonzero"
	assert_contains "dry-run ${os}/${arch}" "$out" "asset: ${asset}"
	assert_contains "dry-run ${os}/${arch}" "$out" "tag: v0.1.0"
	assert_contains "dry-run ${os}/${arch}" "$out" "platform: ${os}/${arch}"
}

check_dry_run darwin amd64 kfuse_0.1.0_darwin_amd64.tar.gz
check_dry_run darwin arm64 kfuse_0.1.0_darwin_arm64.tar.gz
check_dry_run linux amd64 kfuse_0.1.0_linux_amd64.tar.gz
check_dry_run linux arm64 kfuse_0.1.0_linux_arm64.tar.gz

# A v-prefixed positional version normalizes to the same asset names.
out=$(KFUSE_OS=darwin KFUSE_ARCH=arm64 sh "$installer" --dry-run v0.1.0) ||
	fail "positional v0.1.0 dry-run exited nonzero"
assert_contains "positional version" "$out" "asset: kfuse_0.1.0_darwin_arm64.tar.gz"

check_unsupported() {
	os=$1
	arch=$2
	needle=$3
	err="$tmp/unsupported.err"
	if KFUSE_OS="$os" KFUSE_ARCH="$arch" KFUSE_VERSION=0.1.0 \
		sh "$installer" --dry-run >/dev/null 2>"$err"; then
		fail "${os}/${arch} should be rejected"
	fi
	err_text=$(cat "$err")
	assert_contains "${os}/${arch} error" "$err_text" "$needle"
}

check_unsupported windows amd64 "Windows is not supported"

# Build a local release layout that mirrors a GitHub release:
#   releases/v0.9.9/kfuse_0.9.9_linux_amd64.tar.gz
#   releases/v0.9.9/checksums.txt
release_root="$tmp/releases"
release_dir="$release_root/v0.9.9"
asset="kfuse_0.9.9_linux_amd64.tar.gz"
mkdir -p "$release_dir" "$tmp/stage"
printf '%s\n' '#!/bin/sh' 'echo fake-kfuse-ok' >"$tmp/stage/kfuse"
chmod 0755 "$tmp/stage/kfuse"
tar -czf "$release_dir/$asset" -C "$tmp/stage" kfuse
hash=$(sha256_file "$release_dir/$asset")
printf '%s  %s\n' "$hash" "$asset" >"$release_dir/checksums.txt"

case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
	if command -v cygpath >/dev/null 2>&1; then
		base_url="file:///$(cygpath -m "$release_root")"
	else
		printf 'SKIP: cannot build a local file URL on this Windows shell\n'
		exit 0
	fi
	;;
*)
	base_url="file://$release_root"
	;;
esac

install_dir="$tmp/bin"
if ! install_out=$(KFUSE_OS=linux KFUSE_ARCH=amd64 KFUSE_VERSION=0.9.9 \
	KFUSE_RELEASES_BASE="$base_url" KFUSE_INSTALL_DIR="$install_dir" \
	sh "$installer" 2>&1); then
	fail "local install failed: ${install_out}"
fi
assert_contains "local install" "$install_out" "Verified SHA-256 checksum"
[ -x "$install_dir/kfuse" ] || fail "kfuse was not installed as executable"
installed=$("$install_dir/kfuse") || fail "installed binary did not run"
assert_contains "installed binary" "$installed" "fake-kfuse-ok"

# Flip the checksum to 64 zeroes. The installer must refuse and leave the
# destination untouched.
zero=$(printf '%64s' '' | tr ' ' '0')
printf '%s  %s\n' "$zero" "$asset" >"$release_dir/checksums.txt"
tampered_dir="$tmp/bin-tampered"
if tamper_out=$(KFUSE_OS=linux KFUSE_ARCH=amd64 KFUSE_VERSION=0.9.9 \
	KFUSE_RELEASES_BASE="$base_url" KFUSE_INSTALL_DIR="$tampered_dir" \
	sh "$installer" 2>&1); then
	fail "tampered checksum was accepted"
fi
assert_contains "tampered checksum" "$tamper_out" "SHA-256 mismatch"
[ ! -e "$tampered_dir/kfuse" ] || fail "tampered archive was installed"

printf 'install.sh: all checks passed\n'
