#!/bin/sh
# Nightjar installer for macOS and Linux. No elevation required; shell
# profiles, hooks, services, and keys are never touched.
set -eu
REPO="jayanthkumarak/nightjar"
TARGETS="darwin_amd64 darwin_arm64 linux_amd64 linux_arm64"
TMP_ROOT=""
STAGED=""
cleanup() {
    [ -z "${TMP_ROOT:-}" ] || rm -rf "$TMP_ROOT"
    [ -z "${STAGED:-}" ] || rm -f "$STAGED"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
die() { printf '%s\n' "nightjar-install: error: $1" >&2; exit 1; }
warn() { printf '%s\n' "nightjar-install: warning: $1" >&2; }
print_help() {
    printf '%s\n' \
        "Usage:" \
        "  install.sh [--version VERSION]   Install latest stable release, or VERSION" \
        "  install.sh VERSION               VERSION may omit the leading v" \
        "  install.sh --uninstall           Remove the installed binary only" \
        "  install.sh --help" \
        "" \
        "Installs to \$HOME/.nightjar/bin. Re-running upgrades in place and" \
        "keeps the previous binary as nightjar.prev next to the new one." \
        "" \
        "Trust model:" \
        "  - The asset and checksums.txt come from the same GitHub release of" \
        "    jayanthkumarak/nightjar; SHA-256 must match or install aborts." \
        "  - If gh is present and authenticated, GitHub attestation is also" \
        "    verified; otherwise trust is same-origin checksum only (warned)." \
        "  - No elevation, no profile/hook/service/key changes; --uninstall" \
        "    removes only nightjar and nightjar.prev from the install dir."
}
VERSION_ARG=""
UNINSTALL=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help|help) print_help; exit 0 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --version)
            [ "$#" -ge 2 ] || die "--version requires a value (e.g. --version v1.2.3)"
            VERSION_ARG=$2; shift 2 ;;
        --version=*) VERSION_ARG=${1#--version=}; shift ;;
        -*) print_help >&2; die "unknown option: $1" ;;
        *)
            [ -z "$VERSION_ARG" ] || { print_help >&2; die "unexpected argument: $1"; }
            VERSION_ARG=$1; shift ;;
    esac
done
[ -n "${HOME:-}" ] || die "HOME is not set; cannot determine install directory"
INSTALL_DIR="$HOME/.nightjar/bin"
INSTALLED_BIN="$INSTALL_DIR/nightjar"
PREV_BIN="$INSTALL_DIR/nightjar.prev"
if [ "$UNINSTALL" -eq 1 ]; then
    [ ! -f "$INSTALLED_BIN" ] || { rm -f "$INSTALLED_BIN"; printf 'Removed: %s\n' "$INSTALLED_BIN"; }
    [ ! -f "$PREV_BIN" ] || { rm -f "$PREV_BIN"; printf 'Removed: %s\n' "$PREV_BIN"; }
    printf '%s\n' "Preserved data: your database and config under $HOME/.nightjar were not touched."
    printf '%s\n' "nightjar uninstall: done (only files in $INSTALL_DIR were removed)."
    exit 0
fi
for tool in curl tar uname awk; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found in PATH: $tool"
done
OS_RAW=$(uname -s)
ARCH_RAW=$(uname -m)
case "$OS_RAW" in
    Darwin) OS_NAME=darwin ;;
    Linux) OS_NAME=linux ;;
    *) die "unsupported operating system: $OS_RAW. Supported targets: $TARGETS" ;;
esac
case "$ARCH_RAW" in
    x86_64|amd64) ARCH_NAME=amd64 ;;
    arm64|aarch64) ARCH_NAME=arm64 ;;
    *) die "unsupported architecture: $ARCH_RAW. Supported targets: $TARGETS" ;;
esac
RAW_VERSION=$VERSION_ARG
if [ -z "$RAW_VERSION" ]; then
    EFFECTIVE_URL=$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null) || EFFECTIVE_URL=""
    RAW_VERSION=${EFFECTIVE_URL##*/}
    case "$RAW_VERSION" in
        v*|latest|"") ;;
        *) RAW_VERSION="" ;;
    esac
    if [ -z "$RAW_VERSION" ] || [ "$RAW_VERSION" = "latest" ]; then
        RAW_VERSION=$(curl --proto '=https' --tlsv1.2 -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1) || RAW_VERSION=""
    fi
    [ -n "$RAW_VERSION" ] && [ "$RAW_VERSION" != "latest" ] \
        || die "release not found: could not resolve the latest release for ${REPO}. See https://github.com/${REPO}/releases"
fi
VERSION_NUM=${RAW_VERSION#v}
[ -n "$VERSION_NUM" ] || die "invalid version: '$RAW_VERSION'"
case "$VERSION_NUM" in
    *[!A-Za-z0-9.+-]*) die "invalid version: '$RAW_VERSION' (expected a tag like v1.2.3)" ;;
esac
TAG="v${VERSION_NUM}"
ASSET="nightjar_${VERSION_NUM}_${OS_NAME}_${ARCH_NAME}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_ROOT=$(mktemp -d) || die "failed to create a temporary directory"
ASSET_PATH="$TMP_ROOT/$ASSET"
CHECKSUMS_PATH="$TMP_ROOT/checksums.txt"
EXTRACT_DIR="$TMP_ROOT/extract"
mkdir -p "$EXTRACT_DIR"
printf 'Downloading %s\n  from %s\n' "$ASSET" "${BASE_URL}/${ASSET}"
curl --proto '=https' --tlsv1.2 -fsSL -o "$ASSET_PATH" "${BASE_URL}/${ASSET}" 2>/dev/null \
    || die "release not found or asset unavailable: ${ASSET} in release ${TAG} of ${REPO} (${BASE_URL}/${ASSET}). See https://github.com/${REPO}/releases"
curl --proto '=https' --tlsv1.2 -fsSL -o "$CHECKSUMS_PATH" "${BASE_URL}/checksums.txt" 2>/dev/null \
    || die "release not found or checksums unavailable: checksums.txt in release ${TAG} of ${REPO} (${BASE_URL}/checksums.txt). See https://github.com/${REPO}/releases"
EXPECTED=$(awk -v asset="$ASSET" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == asset) { print $1; exit } }' "$CHECKSUMS_PATH") || EXPECTED=""
[ -n "$EXPECTED" ] || die "checksums.txt in release ${TAG} of ${REPO} does not list ${ASSET}; aborting before install"
if command -v shasum >/dev/null 2>&1; then
    ACTUAL=$(shasum -a 256 "$ASSET_PATH" | awk '{print $1}')
elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL=$(sha256sum "$ASSET_PATH" | awk '{print $1}')
else
    die "neither shasum nor sha256sum found; cannot verify SHA-256, aborting before install"
fi
EXPECTED=$(printf '%s' "$EXPECTED" | tr '[:upper:]' '[:lower:]')
ACTUAL=$(printf '%s' "$ACTUAL" | tr '[:upper:]' '[:lower:]')
[ "$EXPECTED" = "$ACTUAL" ] \
    || die "SHA-256 mismatch for ${ASSET}: expected ${EXPECTED}, got ${ACTUAL}; aborting before install"
printf 'SHA-256 verified: %s\n' "$ASSET"
if command -v gh >/dev/null 2>&1; then
    if gh auth status >/dev/null 2>&1; then
        printf '%s\n' "Verifying GitHub attestation..."
        gh attestation verify "$ASSET_PATH" --repo "$REPO" \
            || die "GitHub attestation verification failed for ${ASSET}; aborting before install"
        printf '%s\n' "GitHub attestation verified."
    else
        warn "gh CLI is present but not authenticated; skipping attestation. Trust is same-origin checksum only (asset and checksums.txt from the same GitHub release)."
    fi
else
    warn "gh CLI not found; skipping attestation. Trust is same-origin checksum only (asset and checksums.txt from the same GitHub release). With gh installed you can run: gh attestation verify ${ASSET} --repo ${REPO}"
fi
tar -tzf "$ASSET_PATH" > "$TMP_ROOT/entries.txt" || die "failed to list ${ASSET}; aborting before install"
if awk 'substr($0, 1, 1) == "/" { bad = 1 } END { exit bad }' "$TMP_ROOT/entries.txt"; then
    :
else
    die "archive ${ASSET} contains an absolute path entry; aborting before install"
fi
if grep -Eq '(^|/)\.\.(/|$)' "$TMP_ROOT/entries.txt"; then
    die "archive ${ASSET} contains a '..' path traversal entry; aborting before install"
fi
tar -xzf "$ASSET_PATH" -C "$EXTRACT_DIR" || die "failed to extract ${ASSET}; aborting before install"
FOUND_BIN=""
if [ -f "$EXTRACT_DIR/nightjar" ]; then
    FOUND_BIN="$EXTRACT_DIR/nightjar"
else
    FOUND_BIN=$(find "$EXTRACT_DIR" -type f -name nightjar | head -n 1) || FOUND_BIN=""
fi
[ -n "$FOUND_BIN" ] && [ -f "$FOUND_BIN" ] \
    || die "archive ${ASSET} did not contain a nightjar binary; aborting before install"
mkdir -p "$INSTALL_DIR"
STAGED="${INSTALL_DIR}/.nightjar.new.$$"
cp "$FOUND_BIN" "$STAGED" || die "failed to stage the new binary in $INSTALL_DIR"
chmod +x "$STAGED"
SMOKE_OUTPUT=$("$STAGED" --version 2>&1) || die "staged binary failed --version smoke check; existing installation untouched"
HAD_PREV=0
if [ -f "$INSTALLED_BIN" ]; then
    mv -f "$INSTALLED_BIN" "$PREV_BIN" || die "failed to retain the previous binary as $PREV_BIN"
    HAD_PREV=1
fi
if ! mv -f "$STAGED" "$INSTALLED_BIN"; then
    if [ "$HAD_PREV" -eq 1 ]; then
        mv -f "$PREV_BIN" "$INSTALLED_BIN" || warn "failed to restore previous binary from $PREV_BIN"
    fi
    die "failed to install the new binary to $INSTALLED_BIN (previous binary restored when present)"
fi
STAGED=""
chmod +x "$INSTALLED_BIN"
printf 'Installed: %s\n' "$INSTALLED_BIN"
[ ! -f "$PREV_BIN" ] || printf 'Previous binary retained as: %s\n' "$PREV_BIN"
printf '%s\n' "$SMOKE_OUTPUT"
printf '\nNext steps:\n'
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) printf '  %s is already on your PATH.\n' "$INSTALL_DIR" ;;
    *) printf '  Add the install directory to your PATH (not done for you), e.g.:\n    export PATH="%s:$PATH"\n' "$INSTALL_DIR" ;;
esac
printf '%s\n' "  Run: nightjar init"
printf '%s\n' "  Run: nightjar doctor"
printf '%s\n' "  No shell profiles, hooks, services, or keys were modified."
