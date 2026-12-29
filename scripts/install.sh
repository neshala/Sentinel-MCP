#!/bin/sh
# Sentinel-Monitor Non-Root Linux Installer
# Installs the static musl binary into ~/.local/bin without sudo.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | SENTINEL_SERVICE=1 sh
#   curl -fsSL https://raw.githubusercontent.com/neshala/sentinel-monitor/main/scripts/install.sh | SENTINEL_VERSION=v0.6.13 sh

set -eu

REPO="neshala/sentinel-monitor"
BIN_DIR="${SENTINEL_BIN_DIR:-$HOME/.local/bin}"
CFG_DIR="${SENTINEL_CONFIG_DIR:-$HOME/.config/sentinel-monitor}"
DATA_DIR="${SENTINEL_DATA_DIR:-$HOME/.local/share/sentinel-monitor}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' not found in PATH." >&2
        exit 1
    fi
}

need_cmd curl
need_cmd tar
need_cmd uname

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
    echo "Error: prebuilt static musl binaries are for Linux only (detected '$OS')." >&2
    echo "Build from source instead: cargo install --git https://github.com/$REPO" >&2
    exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)
        TARGET="x86_64-unknown-linux-musl"
        ;;
    aarch64|arm64)
        TARGET="aarch64-unknown-linux-musl"
        ;;
    *)
        echo "Error: unsupported architecture '$ARCH' (supported: x86_64, aarch64)." >&2
        exit 1
        ;;
esac

if [ -n "${SENTINEL_VERSION:-}" ]; then
    VERSION="$SENTINEL_VERSION"
else
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
        | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | head -n 1)"
    if [ -z "$VERSION" ]; then
        echo "Error: could not determine latest release tag from GitHub API." >&2
        exit 1
    fi
fi

# Strictly validate release tag format before interpolating into URLs or shell commands
if ! printf '%s' "$VERSION" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$'; then
    echo "Error: invalid release version tag '${VERSION}'." >&2
    exit 1
fi

ARCHIVE="sentinel-monitor-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Installing Sentinel-Monitor ${VERSION} (${TARGET}) without root..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

# Verify detached Ed25519 signature over SHA256SUMS.txt against the pinned release signing key
# when OpenSSL >= 1.1.1 (-rawin) and python3 are available (releases >= v0.6.6 ship SHA256SUMS.txt.sig).
RELEASE_PUBKEY_DER_B64="MCowBQYDK2VwAyEAZNIDp4NtLENSpkcVBiJbpLDCtJiayVJVAG/6+v4cpQc="
if [ "${SENTINEL_ALLOW_UNVERIFIED:-0}" != "1" ]; then
    if command -v openssl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- -rawin; then
        echo "Verifying Ed25519 release signature..."
        if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt.sig" -o "${TMP_DIR}/SHA256SUMS.txt.sig"; then
            echo "Error: failed to download SHA256SUMS.txt.sig (set SENTINEL_ALLOW_UNVERIFIED=1 to bypass)." >&2
            exit 1
        fi
        printf '%s\n%s\n%s\n' '-----BEGIN PUBLIC KEY-----' "$RELEASE_PUBKEY_DER_B64" '-----END PUBLIC KEY-----' > "${TMP_DIR}/release.pub.pem"
        python3 -c 'import sys; open(sys.argv[2], "wb").write(bytes.fromhex(open(sys.argv[1]).read().strip()))' \
            "${TMP_DIR}/SHA256SUMS.txt.sig" "${TMP_DIR}/SHA256SUMS.txt.sig.bin"
        if openssl pkeyutl -verify -pubin -inkey "${TMP_DIR}/release.pub.pem" -rawin \
            -in "${TMP_DIR}/SHA256SUMS.txt" -sigfile "${TMP_DIR}/SHA256SUMS.txt.sig.bin" >/dev/null 2>&1; then
            echo "SHA256SUMS.txt Ed25519 signature: OK"
        else
            echo "Error: Ed25519 signature verification FAILED for SHA256SUMS.txt!" >&2
            exit 1
        fi
    else
        echo "Note: OpenSSL (-rawin) or python3 not available; falling back to SHA-256 verification only." >&2
    fi
fi

echo "Verifying SHA-256 checksum..."
(
    cd "$TMP_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        EXPECTED="$(grep " ${ARCHIVE}\$" SHA256SUMS.txt | awk '{print $1}')"
        ACTUAL="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
        if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
            echo "Error: SHA-256 checksum mismatch for ${ARCHIVE}." >&2
            exit 1
        fi
        echo "${ARCHIVE}: OK"
    elif command -v shasum >/dev/null 2>&1; then
        EXPECTED="$(grep " ${ARCHIVE}\$" SHA256SUMS.txt | awk '{print $1}')"
        ACTUAL="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
        if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
            echo "Error: SHA-256 checksum mismatch for ${ARCHIVE}." >&2
            exit 1
        fi
        echo "${ARCHIVE}: OK"
    elif [ "${SENTINEL_ALLOW_UNVERIFIED:-0}" = "1" ]; then
        echo "Warning: neither sha256sum nor shasum found; proceeding because SENTINEL_ALLOW_UNVERIFIED=1 is set." >&2
    else
        echo "Error: neither sha256sum nor shasum found in PATH; refusing unverified install." >&2
        echo "Install coreutils/shasum, or set SENTINEL_ALLOW_UNVERIFIED=1 to override explicitly." >&2
        exit 1
    fi
)

mkdir -p "$BIN_DIR" "$CFG_DIR" "$DATA_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 0755 "${TMP_DIR}/sentinel-monitor" "${BIN_DIR}/sentinel-monitor"
cp "${TMP_DIR}/config.example.toml" "${CFG_DIR}/config.example.toml"

if [ ! -f "${CFG_DIR}/config.toml" ]; then
    cp "${TMP_DIR}/config.example.toml" "${CFG_DIR}/config.toml"
    chmod 0600 "${CFG_DIR}/config.toml"
    echo "Created initial config at ${CFG_DIR}/config.toml (chmod 0600)."
else
    echo "Existing config preserved at ${CFG_DIR}/config.toml."
fi

if [ "${SENTINEL_SERVICE:-0}" = "1" ]; then
    UNIT_DIR="${HOME}/.config/systemd/user"
    UNIT_FILE="${UNIT_DIR}/sentinel-monitor.service"
    mkdir -p "$UNIT_DIR"
    echo "Installing non-root systemd --user service into ${UNIT_FILE}..."
    if [ -f "${TMP_DIR}/sentinel-monitor.service" ]; then
        install -m 0644 "${TMP_DIR}/sentinel-monitor.service" "$UNIT_FILE"
    else
        # Fallback for older release archives: fetch strictly from the pinned release tag (never mutable main).
        curl -fsSL "https://raw.githubusercontent.com/${REPO}/${VERSION}/deploy/sentinel-monitor.service" -o "$UNIT_FILE"
        chmod 0644 "$UNIT_FILE"
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl --user daemon-reload >/dev/null 2>&1; then
        systemctl --user enable --now sentinel-monitor
        if command -v loginctl >/dev/null 2>&1; then
            loginctl enable-linger "${USER:-$(id -un)}" >/dev/null 2>&1 || true
        fi
        echo "Enabled and started systemd --user service: sentinel-monitor."
    else
        echo "Note: systemd --user is unavailable in this session."
        echo "Start in background instead:"
        echo "  nohup ${BIN_DIR}/sentinel-monitor --config ${CFG_DIR}/config.toml run >> /tmp/sentinel-monitor-${USER:-$(id -un)}.log 2>&1 &"
    fi
fi

echo ""
echo "Installed: ${BIN_DIR}/sentinel-monitor ($("${BIN_DIR}/sentinel-monitor" --version))"
echo "Next steps:"
echo "  1. Edit ${CFG_DIR}/config.toml (set bearer_token, endpoints, logs, alerts, or [fleet])"
echo "  2. Validate: ${BIN_DIR}/sentinel-monitor check-config"
echo "  3. Try TUI:  ${BIN_DIR}/sentinel-monitor tui"
echo "  4. Run:      ${BIN_DIR}/sentinel-monitor run"
