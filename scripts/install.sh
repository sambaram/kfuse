#!/bin/sh
# kfuse installer for macOS and Linux.
#
# Resolves the latest GitHub release, downloads the exact GoReleaser archive,
# verifies its SHA-256 against checksums.txt, and installs the kfuse binary to
# /usr/local/bin or ~/.local/bin. No Go toolchain or sudo is required.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
#   curl -fsSL ... | sh -s -- v0.1.0
#
# Environment overrides:
#   KFUSE_VERSION         release tag or version (default: latest)
#   KFUSE_INSTALL_DIR     destination directory
#   KFUSE_RELEASES_BASE   alternate release asset base URL (mirrors/tests)
#   GITHUB_TOKEN, GH_TOKEN  optional token for the latest-release API
#   KFUSE_OS, KFUSE_ARCH  platform overrides (used by the test harness)
#
# Options:
#   --dry-run   print the resolved platform, asset, and URLs; change nothing
#   -h, --help  show this help

set -eu

REPO="sambaram/kfuse"
DEFAULT_RELEASES_BASE="https://github.com/${REPO}/releases/download"

DRY_RUN=0
VERSION_INPUT=${KFUSE_VERSION:-}

say() {
	printf '%s\n' "$*"
}

warn() {
	printf 'kfuse-install: %s\n' "$*" >&2
}

fail() {
	printf 'kfuse-install: error: %s\n' "$*" >&2
	exit 1
}

usage() {
	cat <<'EOF'
kfuse installer for macOS and Linux

Usage:
  sh install.sh [VERSION] [--dry-run]

The script downloads the release archive for this OS/architecture, verifies
its SHA-256 against checksums.txt from the same release, and installs kfuse to
/usr/local/bin when writable, otherwise ~/.local/bin.

Options:
  --dry-run   print the resolved platform, version, asset, and URLs
  -h, --help  show this help

Environment overrides:
  KFUSE_VERSION         release tag or version (default: latest)
  KFUSE_INSTALL_DIR     destination directory
  KFUSE_RELEASES_BASE   alternate release asset base URL (mirrors/tests)
  GITHUB_TOKEN, GH_TOKEN  optional token for the latest-release API
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	-h | --help)
		usage
		exit 0
		;;
	--dry-run)
		DRY_RUN=1
		shift
		;;
	--version)
		[ "$#" -ge 2 ] || fail "--version requires an argument"
		VERSION_INPUT=$2
		shift 2
		;;
	--)
		shift
		break
		;;
	-*)
		fail "unknown option: $1 (try --help)"
		;;
	*)
		[ -z "$VERSION_INPUT" ] || fail "unexpected argument: $1"
		VERSION_INPUT=$1
		shift
		;;
	esac
done

detect_os() {
	raw=${KFUSE_OS:-$(uname -s 2>/dev/null || true)}
	case "$raw" in
	Darwin | darwin)
		printf 'darwin\n'
		;;
	Linux | linux)
		printf 'linux\n'
		;;
	MINGW* | MSYS* | CYGWIN* | Windows | windows)
		fail "Windows is not supported by this installer; use https://github.com/${REPO}/blob/main/scripts/install.ps1 in PowerShell"
		;;
	*)
		fail "unsupported operating system: ${raw:-unknown}"
		;;
	esac
}

detect_arch() {
	raw=${KFUSE_ARCH:-$(uname -m 2>/dev/null || true)}
	case "$raw" in
	x86_64 | amd64)
		printf 'amd64\n'
		;;
	arm64 | aarch64)
		printf 'arm64\n'
		;;
	*)
		fail "unsupported architecture: ${raw:-unknown}"
		;;
	esac
}

# normalize_version prints "<tag> <version>". GoReleaser strips the leading "v"
# from the tag when naming archives, so v0.1.0 maps to kfuse_0.1.0_...
normalize_version() {
	input=$1
	case "$input" in
	v*)
		tag=$input
		version=${input#v}
		;;
	*)
		version=$input
		tag="v$input"
		;;
	esac
	[ -n "$version" ] || fail "empty version"
	case "$version" in
	*[!0-9A-Za-z._-]*)
		fail "invalid version: $version"
		;;
	esac
	printf '%s %s\n' "$tag" "$version"
}

fetch_latest_tag() {
	api="https://api.github.com/repos/${REPO}/releases/latest"
	token=${GITHUB_TOKEN:-${GH_TOKEN:-}}
	json=""
	if command -v curl >/dev/null 2>&1; then
		if [ -n "$token" ]; then
			if ! json=$(curl -fsSL --retry 2 --connect-timeout 20 \
				-H "Accept: application/vnd.github+json" \
				-H "Authorization: Bearer ${token}" "$api"); then
				fail "could not query GitHub releases; set GITHUB_TOKEN to avoid rate limits"
			fi
		else
			if ! json=$(curl -fsSL --retry 2 --connect-timeout 20 \
				-H "Accept: application/vnd.github+json" "$api"); then
				fail "could not query GitHub releases; set GITHUB_TOKEN to avoid rate limits"
			fi
		fi
	elif command -v wget >/dev/null 2>&1; then
		if [ -n "$token" ]; then
			if ! json=$(wget -qO- --header="Accept: application/vnd.github+json" \
				--header="Authorization: Bearer ${token}" "$api"); then
				fail "could not query GitHub releases; set GITHUB_TOKEN to avoid rate limits"
			fi
		else
			if ! json=$(wget -qO- --header="Accept: application/vnd.github+json" "$api"); then
				fail "could not query GitHub releases; set GITHUB_TOKEN to avoid rate limits"
			fi
		fi
	else
		fail "curl or wget is required to query GitHub releases"
	fi

	tag=$(printf '%s\n' "$json" |
		sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' |
		head -n 1)
	[ -n "$tag" ] || fail "no published release found for ${REPO}"
	printf '%s\n' "$tag"
}

download_file() {
	url=$1
	out=$2
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 3 --retry-delay 1 --connect-timeout 20 -o "$out" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$out" "$url"
	else
		fail "curl or wget is required to download kfuse"
	fi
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
		fail "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
	fi
}

choose_install_dir() {
	if [ -n "${KFUSE_INSTALL_DIR:-}" ]; then
		printf '%s\n' "$KFUSE_INSTALL_DIR"
		return 0
	fi
	if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
		printf '/usr/local/bin\n'
		return 0
	fi
	# A root install can create /usr/local/bin; this avoids a mkdir side effect
	# during --dry-run for everyone else.
	if [ ! -e /usr/local/bin ] && [ -w /usr/local ]; then
		printf '/usr/local/bin\n'
		return 0
	fi
	[ -n "${HOME:-}" ] || fail "HOME is not set; set KFUSE_INSTALL_DIR"
	printf '%s/.local/bin\n' "$HOME"
}

os=$(detect_os)
arch=$(detect_arch)

# Keep this matrix in sync with .goreleaser.yaml: darwin/amd64, darwin/arm64,
# linux/amd64, and windows/amd64 are the published targets.
case "${os}/${arch}" in
darwin/amd64 | darwin/arm64 | linux/amd64) ;;
linux/arm64)
	fail "Linux arm64 binaries are not published yet; build from source: go install github.com/${REPO}/cmd/kfuse@latest"
	;;
*)
	fail "no prebuilt binary for ${os}/${arch}; build from source: go install github.com/${REPO}/cmd/kfuse@latest"
	;;
esac

if [ -z "$VERSION_INPUT" ]; then
	VERSION_INPUT=$(fetch_latest_tag)
fi
# normalize_version prints "<tag> <version>"; validation above guarantees
# neither field contains whitespace.
normalized=$(normalize_version "$VERSION_INPUT")
tag=${normalized%% *}
version=${normalized#* }

asset="kfuse_${version}_${os}_${arch}.tar.gz"
base=${KFUSE_RELEASES_BASE:-$DEFAULT_RELEASES_BASE}
base=${base%/}
download_url="${base}/${tag}/${asset}"
checksum_url="${base}/${tag}/checksums.txt"
install_dir=$(choose_install_dir)

if [ "$DRY_RUN" -eq 1 ]; then
	say "platform: ${os}/${arch}"
	say "version: ${version}"
	say "tag: ${tag}"
	say "asset: ${asset}"
	say "download: ${download_url}"
	say "checksums: ${checksum_url}"
	say "install_dir: ${install_dir}"
	exit 0
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/kfuse-install.XXXXXX") ||
	fail "could not create a temporary directory"
cleanup() {
	if [ -n "${work:-}" ] && [ -d "$work" ]; then
		rm -rf "$work"
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

say "Installing kfuse ${tag} (${os}/${arch})"
archive="$work/$asset"
checksums="$work/checksums.txt"
download_file "$download_url" "$archive" ||
	fail "failed to download ${download_url}"
download_file "$checksum_url" "$checksums" ||
	fail "failed to download ${checksum_url}"

expected=$(awk -v name="$asset" '
	{
		fname = $2
		sub(/^\*/, "", fname)
		if (fname == name) {
			print $1
			exit
		}
	}
' "$checksums")
[ -n "$expected" ] || fail "checksums.txt has no entry for ${asset}"

actual=$(sha256_file "$archive")
[ "$actual" = "$expected" ] ||
	fail "SHA-256 mismatch for ${asset} (expected ${expected}, got ${actual})"
say "Verified SHA-256 checksum"

extract="$work/extract"
mkdir -p "$extract"
tar -xzf "$archive" -C "$extract" kfuse ||
	fail "could not extract kfuse from ${asset}"
binary="$extract/kfuse"
[ -f "$binary" ] || fail "archive did not contain the kfuse binary"

mkdir -p "$install_dir" || fail "could not create ${install_dir}"
dest="${install_dir}/kfuse"
if command -v install >/dev/null 2>&1; then
	install -m 0755 "$binary" "$dest" || fail "could not install to ${dest}"
else
	cp "$binary" "$dest" || fail "could not copy kfuse to ${dest}"
	chmod 0755 "$dest" || fail "could not make ${dest} executable"
fi

say "kfuse ${tag} installed to ${dest}"
case ":${PATH:-}:" in
*":${install_dir}:"*) ;;
*)
	warn "${install_dir} is not on your PATH"
	warn "Add it with: export PATH=\"${install_dir}:\$PATH\""
	;;
esac
