#!/bin/sh
# Star one-click tunnel installer / launcher.
#
#   curl -fsSL https://star.myfastools.com/start.sh | sh -s -- --token <T> --port <P>
#
# Downloads the `star` client to ~/.star/bin/star and either runs it in the
# foreground (default) or installs a persistent systemd service (--service).
# Foreground is equivalent to: star http <port> --token <T> --control <url>
#
# The token IS the credential and is bound (server-side) to a single subdomain,
# so the domain is never written here. For --service the token is stored in a
# 0600 EnvironmentFile (STAR_TOKEN=) and read from the environment by the client
# so it never appears in the unit's ExecStart command line or `ps` output.
set -eu

# ── Defaults ────────────────────────────────────────────────────────────────
CONTROL="https://star.myfastools.com"
RELEASE_BASE="https://github.com/W-World-Labs/w-star/releases/latest/download"
TOKEN=""
PORT=""
SERVICE=0
NAME="default"

BIN_DIR="${HOME}/.star/bin"
BIN="${BIN_DIR}/star"

# ── Helpers ───────────────────────────────────────────────────────────────────
err() { printf 'star: error: %s\n' "$*" >&2; exit 1; }
info() { printf 'star: %s\n' "$*" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: start.sh --token <T> --port <P> [--service] [--control <url>] [--name <n>]

  --token <T>       Per-tunnel connection token (required; binds the subdomain).
  --port <P>        Local TCP port to expose (required; 1-65535).
  --service         Install + start a persistent systemd service instead of
                    running in the foreground.
  --control <url>   Control-plane base URL (default: https://star.myfastools.com).
  --name <n>        Service instance name for --service (default: default).
EOF
    exit 2
}

# ── Parse args ──────────────────────────────────────────────────────────────
while [ $# -gt 0 ]; do
    case "$1" in
        --token)   [ $# -ge 2 ] || err "--token requires a value"; TOKEN="$2"; shift 2 ;;
        --token=*) TOKEN="${1#--token=}"; shift ;;
        --port)    [ $# -ge 2 ] || err "--port requires a value"; PORT="$2"; shift 2 ;;
        --port=*)  PORT="${1#--port=}"; shift ;;
        --control) [ $# -ge 2 ] || err "--control requires a value"; CONTROL="$2"; shift 2 ;;
        --control=*) CONTROL="${1#--control=}"; shift ;;
        --name)    [ $# -ge 2 ] || err "--name requires a value"; NAME="$2"; shift 2 ;;
        --name=*)  NAME="${1#--name=}"; shift ;;
        --service) SERVICE=1; shift ;;
        -h|--help) usage ;;
        *) err "unknown argument: $1 (try --help)" ;;
    esac
done

[ -n "$TOKEN" ] || { info "missing --token"; usage; }
[ -n "$PORT" ] || { info "missing --port"; usage; }

# Validate port is a number in range.
case "$PORT" in
    ''|*[!0-9]*) err "--port must be a number, got: $PORT" ;;
esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || err "--port out of range (1-65535): $PORT"

# Validate service name is a safe single token (used in unit filename).
case "$NAME" in
    *[!A-Za-z0-9_.-]*) err "--name may only contain A-Za-z0-9_.- got: $NAME" ;;
esac

# ── Architecture detection ────────────────────────────────────────────────────
ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$ARCH" in
    x86_64|amd64) ASSET="star-client-linux-amd64" ;;
    *) err "unsupported architecture: $ARCH (only x86_64/amd64 is published today)" ;;
esac

OS="$(uname -s 2>/dev/null || echo unknown)"
[ "$OS" = "Linux" ] || err "unsupported OS: $OS (the published binary is Linux)"

# ── Pick a downloader ─────────────────────────────────────────────────────────
download() {
    # download <url> <dest> ; returns nonzero on failure (no exit, caller decides).
    _url="$1"; _dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$_url" -o "$_dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$_dest" "$_url"
    else
        err "need curl or wget to download $_url"
    fi
}

# ── Download the client ───────────────────────────────────────────────────────
mkdir -p "$BIN_DIR" || err "cannot create $BIN_DIR"
URL="${RELEASE_BASE}/${ASSET}"
info "downloading star client ($ARCH) from $URL"
TMP="${BIN}.tmp.$$"
if ! download "$URL" "$TMP"; then
    rm -f "$TMP"
    err "download failed: $URL"
fi

SUMS_TMP="${TMP}.sums"
trap 'rm -f "$TMP" "$SUMS_TMP"' EXIT
download "${RELEASE_BASE}/SHA256SUMS" "$SUMS_TMP" || err "cannot download SHA256SUMS"
EXPECTED="$(awk -v asset="$ASSET" '$2 == asset { print $1 }' "$SUMS_TMP")"
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$TMP" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "$TMP" | awk '{print $1}')"
else
    err "need sha256sum or shasum to verify the download"
fi
[ -n "$ACTUAL" ] && [ "$ACTUAL" = "$EXPECTED" ] || err "checksum verification failed for $ASSET"
rm -f "$SUMS_TMP"

mv -f "$TMP" "$BIN" || { rm -f "$TMP"; err "cannot install binary to $BIN"; }
chmod +x "$BIN" || err "cannot chmod +x $BIN"
info "installed star client to $BIN"

# ── Foreground mode (default) ───────────────────────────────────────────────────
if [ "$SERVICE" -eq 0 ]; then
    info "starting tunnel: localhost:$PORT -> $CONTROL (foreground)"
    export STAR_TOKEN="$TOKEN"
    exec "$BIN" http "$PORT" --control "$CONTROL"
fi

# ── Service mode (--service): install a systemd unit ────────────────────────────
command -v systemctl >/dev/null 2>&1 || err "--service needs systemd (systemctl not found)"

UNIT_NAME="star-tunnel-${NAME}"
if [ "$(id -u)" = "0" ]; then
    SCOPE="system"
    UNIT_DIR="/etc/systemd/system"
    ENV_DIR="/etc/star"
    SYSTEMCTL="systemctl"
    WANTED_BY="multi-user.target"
else
    SCOPE="user"
    UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    ENV_DIR="${HOME}/.star"
    SYSTEMCTL="systemctl --user"
    WANTED_BY="default.target"
fi

UNIT_FILE="${UNIT_DIR}/${UNIT_NAME}.service"
ENV_FILE="${ENV_DIR}/${UNIT_NAME}.env"

mkdir -p "$UNIT_DIR" || err "cannot create $UNIT_DIR"
mkdir -p "$ENV_DIR" || err "cannot create $ENV_DIR"

# Write the EnvironmentFile first with the token, locked down to 0600 BEFORE the
# secret lands so it is never world-readable even momentarily.
OLD_UMASK="$(umask)"
umask 077
: > "$ENV_FILE" || err "cannot create $ENV_FILE"
chmod 600 "$ENV_FILE" || err "cannot chmod 600 $ENV_FILE"
printf 'STAR_TOKEN=%s\n' "$TOKEN" > "$ENV_FILE" || err "cannot write $ENV_FILE"
umask "$OLD_UMASK"
info "wrote token to $ENV_FILE (mode 600)"

# ExecStart deliberately omits the token; the client reads STAR_TOKEN from the
# EnvironmentFile so the secret never appears in the unit cmdline or `ps`.
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Star tunnel (${NAME}): localhost:${PORT} via ${CONTROL}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN} http ${PORT} --control ${CONTROL}
Restart=always
RestartSec=3

[Install]
WantedBy=${WANTED_BY}
EOF
info "wrote ${SCOPE} unit $UNIT_FILE"

# shellcheck disable=SC2086
$SYSTEMCTL daemon-reload || err "systemctl daemon-reload failed"
# shellcheck disable=SC2086
$SYSTEMCTL enable "${UNIT_NAME}.service" >/dev/null 2>&1 || info "warning: enable failed (continuing)"
# shellcheck disable=SC2086
$SYSTEMCTL restart "${UNIT_NAME}.service" || err "failed to start ${UNIT_NAME}.service"

info "service ${UNIT_NAME} started (scope: ${SCOPE})."
if [ "$SCOPE" = "user" ]; then
    info "  status:  systemctl --user status ${UNIT_NAME}"
    info "  logs:    journalctl --user -u ${UNIT_NAME} -f"
    info "  (tip: 'loginctl enable-linger \$USER' to keep it running after logout)"
else
    info "  status:  systemctl status ${UNIT_NAME}"
    info "  logs:    journalctl -u ${UNIT_NAME} -f"
fi
