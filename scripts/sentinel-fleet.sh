#!/usr/bin/env bash
# Sentinel-Monitor Fleet Control Helper (Non-Root, Zero Secrets in Repo)
#
# Manages a multi-server Sentinel-Monitor Fleet Hub and agents over SSH:
#   sentinel-fleet.sh status               # Live table of all nodes from Hub /api/v1/nodes
#   sentinel-fleet.sh web                  # Live auto-refreshing browser dashboard via local auth proxy
#   sentinel-fleet.sh open [file.html]     # Save static Fleet HTML snapshot and open in browser
#   sentinel-fleet.sh tunnel               # Keep local SSH tunnel open for Fleet MCP (/mcp)
#   sentinel-fleet.sh hub-status|hub-start|hub-stop|hub-restart
#   sentinel-fleet.sh start [host ...]     # Start agent(s) on all configured or listed hosts
#   sentinel-fleet.sh stop [host ...]      # Stop agent(s) on all configured or listed hosts
#   sentinel-fleet.sh restart [host ...]   # Restart agent(s)
#   sentinel-fleet.sh all-start|all-stop   # Start or stop Hub + all agents together
#   sentinel-fleet.sh upgrade [host ...]   # Upgrade binary via install.sh and restart agent(s)
#   sentinel-fleet.sh onboard <host>       # Install latest release, configure Fleet push, and start
#
# Configuration (loaded from ~/.config/sentinel-fleet.env or environment variables):
#   HUB_SSH="my-hub-host"                  # SSH alias of the Hub server
#   HUB_BIND="10.0.0.10:8790"              # Hub bind IP:port on the Hub server
#   LOCAL_PORT="8790"                      # Local forwarded port for tunnel/proxy upstream
#   WEB_PORT="8791"                        # Local loopback port for `web` browser proxy
#   FLEET_HOSTS="web01 web02 db01"         # Space-separated SSH aliases of agent hosts

set -euo pipefail

ENV_FILE="${SENTINEL_FLEET_ENV:-$HOME/.config/sentinel-fleet.env}"
if [ -f "$ENV_FILE" ]; then
    # shellcheck disable=SC1090
    . "$ENV_FILE"
fi

HUB_SSH="${HUB_SSH:-}"
HUB_BIND="${HUB_BIND:-127.0.0.1:8790}"
LOCAL_PORT="${LOCAL_PORT:-8790}"
WEB_PORT="${WEB_PORT:-8791}"
FLEET_HOSTS="${FLEET_HOSTS:-}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o LogLevel=ERROR)
if [ -n "${SENTINEL_SSH_CONFIG:-}" ]; then
    SSH_OPTS+=(-F "$SENTINEL_SSH_CONFIG")
fi
TUNNEL_SUPERVISOR_PID=""

die() {
    echo "Error: $*" >&2
    exit 1
}

require_hub() {
    [ -n "$HUB_SSH" ] || die "HUB_SSH is not set. Create $ENV_FILE or export HUB_SSH=<ssh-alias>."
}

resolve_targets() {
    if [ "$#" -gt 0 ]; then
        printf '%s\n' "$@"
    elif [ -n "$FLEET_HOSTS" ]; then
        for h in $FLEET_HOSTS; do
            printf '%s\n' "$h"
        done
    else
        die "No hosts provided and FLEET_HOSTS is empty in $ENV_FILE."
    fi
}

read_hub_token() {
    local key="$1"
    ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
        "awk -F'\"' '/^${key}[[:space:]]*=/ {print \$2; exit}' \"\$HOME/.config/sentinel-monitor/hub.toml\""
}

open_browser() {
    local target="$1"
    if command -v open >/dev/null 2>&1; then
        open "$target"
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$target" >/dev/null 2>&1 &
    fi
}

cmd_status() {
    require_hub
    local token
    token="$(read_hub_token hub_bearer_token)"
    [ -n "$token" ] || die "Could not read hub_bearer_token from $HUB_SSH:~/.config/sentinel-monitor/hub.toml"

    # Pass Bearer header via curl -K - over stdin so the token never appears in remote `ps` argv.
    printf 'header = "Authorization: Bearer %s"\n' "$token" \
        | ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
            "curl -fsS -K - 'http://${HUB_BIND}/api/v1/nodes'" \
        | python3 -c '
import json, re, sys
def clean(val):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", str(val))
data = json.load(sys.stdin)
nodes = data.get("nodes", [])
online = sum(1 for n in nodes if n.get("status") == "online")
gen = clean(data.get("generated_at", ""))
print(f"Sentinel-Monitor Fleet ({online}/{len(nodes)} online) - {gen}")
print("-" * 108)
print("%-8s %-30s %6s %6s %6s %5s %5s %4s %4s %-7s" % ("STATUS", "HOSTNAME", "CPU", "RAM", "DISK", "CRIT", "HIGH", "KEV", "EOL", "VER"))
print("-" * 108)
for n in nodes:
    st = clean(n.get("status", "?"))
    host = clean(n.get("hostname", "?"))[:30]
    cpu = float(n.get("cpu_usage_percent", 0))
    ram = float(n.get("ram_usage_percent", 0))
    disk = float(n.get("disk_max_used_percent", 0))
    crit = int(n.get("critical_cves", 0))
    high = int(n.get("high_cves", 0))
    kev = int(n.get("kev_cves", 0))
    eol = int(n.get("eol_issues", 0))
    ver = clean(n.get("sentinel_version", "?"))
    scan_err = clean(n.get("scan_error") or "")
    if scan_err and crit == 0 and high == 0 and kev == 0:
        print(f"{st:<8} {host:<30} {cpu:5.1f}% {ram:5.1f}% {disk:5.1f}%   OFFLINE/ERR  {eol:4d} {ver:<7}")
    else:
        print(f"{st:<8} {host:<30} {cpu:5.1f}% {ram:5.1f}% {disk:5.1f}% {crit:5d} {high:5d} {kev:4d} {eol:4d} {ver:<7}")
'
}

cmd_open() {
    require_hub
    local token out_file
    token="$(read_hub_token hub_bearer_token)"
    [ -n "$token" ] || die "Could not read hub_bearer_token from $HUB_SSH"
    if [ -n "${1:-}" ]; then
        out_file="$1"
        if [ -L "$out_file" ]; then
            die "Refusing to write to symlink: $out_file"
        fi
        (
            umask 077
            printf 'header = "Authorization: Bearer %s"\n' "$token" \
                | ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
                    "curl -fsS -K - 'http://${HUB_BIND}/report'" > "$out_file"
        )
    else
        out_file="$(umask 077 && mktemp -t sentinel-fleet-report.XXXXXX.html)"
        printf 'header = "Authorization: Bearer %s"\n' "$token" \
            | ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
                "curl -fsS -K - 'http://${HUB_BIND}/report'" > "$out_file"
    fi
    echo "Saved static Fleet HTML snapshot to $out_file"
    open_browser "$out_file"
}

cleanup_web() {
    if [ -n "${TUNNEL_SUPERVISOR_PID:-}" ]; then
        pkill -P "$TUNNEL_SUPERVISOR_PID" 2>/dev/null || true
        kill "$TUNNEL_SUPERVISOR_PID" 2>/dev/null || true
        TUNNEL_SUPERVISOR_PID=""
    fi
}

cmd_web() {
    command -v python3 >/dev/null 2>&1 || die "python3 is required for the local loopback dashboard proxy."

    local token admin_token hmac_secret upstream_url
    if [ -n "${SENTINEL_LOCAL_UPSTREAM:-}" ]; then
        upstream_url="$SENTINEL_LOCAL_UPSTREAM"
        token="${SENTINEL_LOCAL_TOKEN:-preview-token}"
        admin_token="${SENTINEL_LOCAL_ADMIN_TOKEN:-$token}"
        hmac_secret="${SENTINEL_LOCAL_HMAC_SECRET:-}"
    else
        require_hub
        token="$(read_hub_token hub_bearer_token)"
        [ -n "$token" ] || die "Could not read hub_bearer_token from $HUB_SSH"
        admin_token="$(read_hub_token hub_ingest_token || true)"
        admin_token="${admin_token:-$token}"
        hmac_secret="$(read_hub_token hub_hmac_secret || true)"
        upstream_url="http://127.0.0.1:${LOCAL_PORT}"

        (
            while true; do
                ssh "${SSH_OPTS[@]}" \
                    -o ExitOnForwardFailure=yes \
                    -o ServerAliveInterval=15 \
                    -o ServerAliveCountMax=3 \
                    -o TCPKeepAlive=yes \
                    -N -L "127.0.0.1:${LOCAL_PORT}:${HUB_BIND}" "$HUB_SSH" || true
                echo "[tunnel] SSH tunnel to ${HUB_SSH} disconnected; reconnecting in 3s..." >&2
                sleep 3
            done
        ) &
        TUNNEL_SUPERVISOR_PID=$!
        trap cleanup_web EXIT INT TERM

        local i
        for i in 1 2 3 4 5 6 7 8 9 10; do
            if curl -fsS --max-time 1 "${upstream_url}/healthz" >/dev/null 2>&1; then
                break
            fi
            sleep 0.5
        done
    fi

    local url="http://127.0.0.1:${WEB_PORT}/report"
    echo "Live Fleet Dashboard: ${url} (auto-refreshes every 30s while tab is visible)"
    if [ -n "${SENTINEL_LOCAL_UPSTREAM:-}" ]; then
        echo "Local preview mode (127.0.0.1:${WEB_PORT} -> ${upstream_url})."
    else
        echo "Local loopback only (127.0.0.1:${WEB_PORT} -> auto-reconnecting SSH tunnel -> ${HUB_SSH} ${HUB_BIND})."
    fi
    echo "Press Ctrl+C to stop."

    if [ "${SENTINEL_NO_BROWSER:-0}" != "1" ]; then
        (
            sleep 0.6
            open_browser "$url"
        ) &
    fi

    local self_path
    self_path="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

    SENTINEL_HUB_TOKEN="$token" \
    SENTINEL_ADMIN_TOKEN="$admin_token" \
    SENTINEL_HMAC_SECRET="$hmac_secret" \
    SENTINEL_UPSTREAM="$upstream_url" \
    SENTINEL_WEB_PORT="$WEB_PORT" \
    SENTINEL_HUB_SSH="$HUB_SSH" \
    SENTINEL_HUB_BIND="$HUB_BIND" \
    SENTINEL_LOCAL_PORT="$LOCAL_PORT" \
    SENTINEL_FLEET_HOSTS="$FLEET_HOSTS" \
    SENTINEL_FLEET_SCRIPT="$self_path" \
    SENTINEL_ALLOWED_HOSTS="${SENTINEL_ALLOWED_HOSTS:-}" \
    SENTINEL_SSH_CONFIG="${SENTINEL_SSH_CONFIG:-}" \
    python3 - <<'PY'
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import uuid

TOKEN = os.environ["SENTINEL_HUB_TOKEN"]
ADMIN_TOKEN = os.environ.get("SENTINEL_ADMIN_TOKEN", TOKEN)
HMAC_SECRET = os.environ.get("SENTINEL_HMAC_SECRET", "")
UPSTREAM = os.environ["SENTINEL_UPSTREAM"]
PORT = int(os.environ["SENTINEL_WEB_PORT"])
HUB_SSH = os.environ.get("SENTINEL_HUB_SSH", "")
HUB_BIND = os.environ.get("SENTINEL_HUB_BIND", "127.0.0.1:8790")
LOCAL_PORT = os.environ.get("SENTINEL_LOCAL_PORT", "8790")
FLEET_HOSTS = [h for h in os.environ.get("SENTINEL_FLEET_HOSTS", "").split() if h]
SCRIPT_PATH = os.environ["SENTINEL_FLEET_SCRIPT"]
CSRF_TOKEN = secrets.token_hex(32)
SSH_BASE = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR"]
SSH_CONFIG = os.environ.get("SENTINEL_SSH_CONFIG", "").strip()
if SSH_CONFIG:
    SSH_BASE.extend(["-F", SSH_CONFIG])


def build_host_alias_map(hosts: list[str], hub_ssh: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    all_aliases = list(dict.fromkeys([h for h in hosts if h] + ([hub_ssh] if hub_ssh else [])))
    for alias in all_aliases:
        mapping[alias.lower()] = alias
        try:
            proc = subprocess.run(
                SSH_BASE + ["-G", alias],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if line.startswith("hostname "):
                        fqdn = line.split(" ", 1)[1].strip().lower()
                        if fqdn:
                            mapping[fqdn] = alias
                            short = fqdn.split(".", 1)[0]
                            if short and short not in mapping:
                                mapping[short] = alias
                        break
        except Exception:
            pass
    return mapping


HOST_ALIASES = build_host_alias_map(FLEET_HOSTS, HUB_SSH)

ALLOWED_EXACT = {"/", "/report", "/api/v1/nodes", "/api/v1/alerts", "/api/v1/history", "/api/v1/export", "/healthz"}
ALLOWED_PREFIXES = ("/report/node/", "/api/v1/nodes/")
ALLOWED_ACTIONS = {"all-start", "all-stop", "restart", "start", "stop", "hub-status", "onboard", "upgrade", "rescan", "hub-rescan"}
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ALLOWED_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::[0-9]{1,5})?$")
EXTRA_HOSTS = [
    h.strip().lower()
    for h in re.split(r"[\s,]+", os.environ.get("SENTINEL_ALLOWED_HOSTS", ""))
    if h.strip() and ALLOWED_HOST_RE.match(h.strip().lower())
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect ({code}) blocked", headers, fp)


NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)
ALLOWED_ORIGINS = {
    f"http://127.0.0.1:{PORT}",
    f"http://localhost:{PORT}",
    f"http://[::1]:{PORT}",
}
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"}
for _eh in EXTRA_HOSTS:
    ALLOWED_HOSTS.add(_eh)
    ALLOWED_HOSTS.add(f"{_eh}:{PORT}")
    ALLOWED_ORIGINS.add(f"https://{_eh}")
    ALLOWED_ORIGINS.add(f"http://{_eh}")
    ALLOWED_ORIGINS.add(f"https://{_eh}:{PORT}")
    ALLOWED_ORIGINS.add(f"http://{_eh}:{PORT}")
PASSTHROUGH_HEADERS = (
    "Content-Security-Policy",
    "Content-Disposition",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
)


def is_allowed_path(path: str) -> bool:
    if path in ALLOWED_EXACT:
        return True
    if ".." in path or "\\" in path:
        return False
    for prefix in ALLOWED_PREFIXES:
        if path.startswith(prefix):
            tail = path[len(prefix):]
            return bool(tail) and "/" not in tail
    return False


def extract_toml_str(content: str, key: str) -> str:
    m = re.search(rf'^\s*{re.escape(key)}\s*=\s*"([^"]*)"', content, re.MULTILINE)
    return m.group(1) if m else ""


def build_mcp_info(host: str, kind: str, content: str) -> dict:
    if kind == "hub":
        tok = extract_toml_str(content, "hub_bearer_token") or extract_toml_str(content, "bearer_token")
        return {
            "host": host,
            "kind": "hub",
            "mcp_url": f"http://127.0.0.1:{LOCAL_PORT}/mcp",
            "token": tok,
            "tunnel_cmd": f"sentinel-fleet.sh tunnel   # or: ssh -N -L 127.0.0.1:{LOCAL_PORT}:{HUB_BIND} {host}",
        }
    tok = extract_toml_str(content, "bearer_token")
    bind = extract_toml_str(content, "bind_address") or "127.0.0.1:8787"
    port = bind.rsplit(":", 1)[-1] if ":" in bind else "8787"
    return {
        "host": host,
        "kind": "agent",
        "mcp_url": f"http://127.0.0.1:{port}/mcp",
        "token": tok,
        "tunnel_cmd": f"ssh -N -L 127.0.0.1:{port}:{bind} {host}",
    }


class LoopbackProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_loopback_origin(self, require_same_origin: bool = False) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if not host or host not in ALLOWED_HOSTS:
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in ALLOWED_ORIGINS:
            return False
        if require_same_origin:
            sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sfs and sfs != "same-origin":
                return False
        return True

    def _check_csrf(self) -> bool:
        provided = self.headers.get("X-Fleet-Control-Token", "")
        return hmac.compare_digest(provided, CSRF_TOKEN)

    def _handle_get_config(self, query: str):
        if not self._check_loopback_origin(require_same_origin=True) or not self._check_csrf():
            self._send_json(403, {"ok": False, "error": "Forbidden"})
            return
        params = urllib.parse.parse_qs(query)
        host = (params.get("host", [""])[0] or "").strip()
        kind = (params.get("kind", ["agent"])[0] or "agent").strip()
        if kind not in {"agent", "hub"}:
            self._send_json(400, {"ok": False, "error": "Invalid config kind"})
            return
        allowed_hosts = set(FLEET_HOSTS) | ({HUB_SSH} if HUB_SSH else set())
        if host not in allowed_hosts:
            self._send_json(400, {"ok": False, "error": f"Unknown host '{host}'"})
            return
        rel_path = "~/.config/sentinel-monitor/hub.toml" if kind == "hub" else "~/.config/sentinel-monitor/config.toml"
        remote_cmd = (
            'cat "$HOME/.config/sentinel-monitor/hub.toml"'
            if kind == "hub"
            else 'cat "$HOME/.config/sentinel-monitor/config.toml"'
        )
        try:
            proc = subprocess.run(
                SSH_BASE + [host, remote_cmd],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
                self._send_json(502, {"ok": False, "error": f"SSH read failed: {err}"})
                return
            content = proc.stdout
            self._send_json(
                200,
                {
                    "ok": True,
                    "host": host,
                    "kind": kind,
                    "path": rel_path,
                    "content": content,
                    "mcp": build_mcp_info(host, kind, content),
                },
            )
        except Exception as err:
            self._send_json(502, {"ok": False, "error": str(err)})

    def _handle_save_config(self, req_data: dict):
        host = str(req_data.get("host", "")).strip()
        kind = str(req_data.get("kind", "agent")).strip()
        content = req_data.get("content", "")
        restart = bool(req_data.get("restart", True))
        if kind not in {"agent", "hub"} or not isinstance(content, str) or not content.strip():
            self._send_json(400, {"ok": False, "error": "Invalid config payload"})
            return
        allowed_hosts = set(FLEET_HOSTS) | ({HUB_SSH} if HUB_SSH else set())
        if host not in allowed_hosts:
            self._send_json(400, {"ok": False, "error": f"Unknown host '{host}'"})
            return

        fname = "hub.toml" if kind == "hub" else "config.toml"
        remote_script = (
            f'set -eu; '
            f'CFG_DIR="$HOME/.config/sentinel-monitor"; '
            f'mkdir -p "$CFG_DIR"; chmod 700 "$CFG_DIR"; '
            f'TMP=$(umask 077 && mktemp "$CFG_DIR/.{fname}.tmp.XXXXXX"); '
            f'trap \'rm -f "$TMP"\' EXIT; '
            f'cat > "$TMP"; chmod 600 "$TMP"; '
            f'"$HOME/.local/bin/sentinel-monitor" --config "$TMP" check-config; '
            f'mv -f "$TMP" "$CFG_DIR/{fname}"; chmod 600 "$CFG_DIR/{fname}"'
        )
        try:
            proc = subprocess.run(
                SSH_BASE + [host, remote_script],
                input=content,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
                self._send_json(400, {"ok": False, "error": f"Validation failed (unchanged): {err}"})
                return

            msg = f"Validated and saved {fname} on {host}."
            if restart:
                restart_cmd = [SCRIPT_PATH, "hub-restart"] if kind == "hub" else [SCRIPT_PATH, "restart", host]
                rproc = subprocess.run(
                    restart_cmd,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                rtxt = (rproc.stdout or rproc.stderr or "").strip()
                msg += f" Restart: {rtxt or ('ok' if rproc.returncode == 0 else 'failed')}"

            self._send_json(
                200,
                {
                    "ok": True,
                    "message": msg,
                    "mcp": build_mcp_info(host, kind, content),
                },
            )
        except Exception as err:
            self._send_json(500, {"ok": False, "error": str(err)})

    def do_GET(self):
        if not self._check_loopback_origin():
            self.send_error(403, "Forbidden")
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/local/control/meta":
            if not self._check_loopback_origin(require_same_origin=True):
                self.send_error(403, "Forbidden")
                return
            self._send_json(
                200,
                {
                    "enabled": True,
                    "hub_ssh": HUB_SSH,
                    "hosts": FLEET_HOSTS,
                    "host_aliases": HOST_ALIASES,
                    "csrf_token": CSRF_TOKEN,
                },
            )
            return
        if path == "/local/config":
            self._handle_get_config(parsed.query)
            return

        if not is_allowed_path(path):
            self.send_error(404, "Not Found")
            return
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/report")
            self.end_headers()
            return

        upstream_target = f"{UPSTREAM}{path}?{parsed.query}" if parsed.query else f"{UPSTREAM}{path}"
        req = urllib.request.Request(
            upstream_target,
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read()
                ctype = resp.headers.get("Content-Type", "application/octet-stream")
                self.send_response(resp.status)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                for hdr in PASSTHROUGH_HEADERS:
                    val = resp.headers.get(hdr)
                    if val:
                        self.send_header(hdr, val)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except urllib.error.HTTPError as err:
            if path.startswith("/api/"):
                self._send_json(err.code, {"error": f"Hub returned HTTP {err.code}: {err.reason}"})
            else:
                self.send_error(err.code, str(err.reason))
        except Exception:
            if path.startswith("/api/"):
                self._send_json(502, {"error": "Hub tunnel unreachable (reconnecting automatically...)"})
            else:
                self.send_error(502, "Hub tunnel unreachable - reconnecting automatically")

    def _handle_webhook_test(self, req_data: dict):
        url = str(req_data.get("url", "")).strip()
        name = str(req_data.get("name", "webhook")).strip() or "webhook"
        method = str(req_data.get("method", "POST")).strip().upper() or "POST"
        hmac_secret = str(req_data.get("hmac_secret", "")).strip()
        auth_header = str(req_data.get("auth_header", "")).strip()
        host = str(req_data.get("host", "")).strip()

        if len(url) > 2048 or any(c in url for c in ("\r", "\n", "\x00")):
            self._send_json(400, {"ok": False, "error": "Invalid webhook URL"})
            return
        if len(auth_header) > 2048 or any(c in auth_header for c in ("\r", "\n", "\x00")):
            self._send_json(400, {"ok": False, "error": "Invalid Authorization header value"})
            return
        if len(hmac_secret) > 512 or any(c in hmac_secret for c in ("\r", "\n", "\x00")):
            self._send_json(400, {"ok": False, "error": "Invalid HMAC secret"})
            return

        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            self._send_json(400, {"ok": False, "error": "Webhook URL must start with http:// or https://"})
            return
        if method not in {"POST", "PUT", "PATCH"}:
            self._send_json(400, {"ok": False, "error": f"Unsupported HTTP method '{method}'"})
            return

        # Block link-local, loopback, unspecified, and cloud-metadata IP ranges against SSRF,
        # and pin the first validated IP so DNS rebinding cannot redirect the outbound connection.
        pinned_ip = None
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            addrs = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
            if not addrs:
                self._send_json(400, {"ok": False, "error": "Webhook hostname could not be resolved"})
                return
            for _, _, _, _, sockaddr in addrs:
                ip = ipaddress.ip_address(sockaddr[0])
                if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                    self._send_json(400, {"ok": False, "error": "Blocked destination IP (loopback/link-local/metadata)"})
                    return
                if ip.version == 6 and ip in ipaddress.ip_network("fc00::/7"):
                    self._send_json(400, {"ok": False, "error": "Blocked destination IP (IPv6 ULA)"})
                    return
                if pinned_ip is None:
                    pinned_ip = str(ip)
        except socket.gaierror:
            self._send_json(200, {"ok": False, "error": "DNS resolution failed for webhook host"})
            return
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid webhook destination host"})
            return

        lower_url = url.lower()
        srv = host or HUB_SSH or "sentinel-monitor"
        if "hooks.slack.com/" in lower_url:
            payload = {
                "text": f"*[INFO]* Sentinel-Monitor Webhook Test ({name}) (`{srv}`)\nTest notification sent from Sentinel-Monitor Web UI."
            }
        elif "discord.com/api/webhooks/" in lower_url or "discordapp.com/api/webhooks/" in lower_url:
            payload = {
                "content": f"**[INFO]** Sentinel-Monitor Webhook Test ({name}) (`{srv}`)\nTest notification sent from Sentinel-Monitor Web UI."
            }
        else:
            payload = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "server": srv,
                "category": "info",
                "severity": "info",
                "title": f"Sentinel-Monitor Webhook Test ({name})",
                "summary": f"Test notification sent from Sentinel-Monitor Web UI for webhook '{name}'.",
                "details": {"test": True, "webhook": name},
            }
        raw = json.dumps(payload).encode("utf-8")
        host_hdr = parsed.netloc
        headers = {
            "Host": host_hdr,
            "Content-Type": "application/json",
            "User-Agent": "sentinel-monitor-webhook-test",
        }
        if auth_header:
            auth_clean = re.sub(r"^authorization\s*:\s*", "", auth_header, flags=re.IGNORECASE).strip()
            if auth_clean:
                headers["Authorization"] = auth_clean
        if hmac_secret:
            sig = hmac.new(hmac_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            headers["X-Sentinel-Signature-256"] = f"sha256={sig}"
            headers["X-Hub-Signature-256"] = f"sha256={sig}"

        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"
        conn = None
        try:
            import http.client, ssl
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                raw_sock = socket.create_connection((pinned_ip, port), timeout=10)
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname)
                conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=10, context=ctx)
                conn.sock = tls_sock
            else:
                conn = http.client.HTTPConnection(pinned_ip, port, timeout=10)
            conn.request(method, req_path, body=raw, headers=headers)
            resp = conn.getresponse()
            resp.read(4096)
            if 200 <= resp.status < 300:
                self._send_json(200, {"ok": True, "status": resp.status})
            else:
                self._send_json(200, {"ok": False, "status": resp.status, "error": f"HTTP {resp.status}: {resp.reason}"})
        except TimeoutError:
            self._send_json(200, {"ok": False, "error": "Webhook request timed out after 10s"})
        except Exception:
            self._send_json(200, {"ok": False, "error": "Network error contacting webhook endpoint"})
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path not in {"/local/control/action", "/local/config", "/local/webhook/test"}:
            self.send_error(404, "Not Found")
            return
        if not self._check_loopback_origin(require_same_origin=True):
            self._send_json(403, {"ok": False, "error": "Forbidden origin", "output": "Forbidden origin"})
            return
        if not self._check_csrf():
            self._send_json(403, {"ok": False, "error": "Invalid CSRF token", "output": "Invalid control CSRF token"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        max_len = 262144 if path == "/local/config" else 8192
        if length <= 0 or length > max_len:
            self._send_json(400, {"ok": False, "error": "Invalid request body size", "output": "Invalid request body size"})
            return

        try:
            req_data = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON body", "output": "Invalid JSON body"})
            return

        if path == "/local/config":
            self._handle_save_config(req_data)
            return
        if path == "/local/webhook/test":
            self._handle_webhook_test(req_data)
            return

        action = str(req_data.get("action", "")).strip()
        host = str(req_data.get("host", "")).strip()

        if action not in ALLOWED_ACTIONS:
            self._send_json(400, {"ok": False, "output": f"Disallowed action: {action}"})
            return

        cmd = [SCRIPT_PATH, action]
        if action == "onboard":
            if not HOST_RE.match(host):
                self._send_json(400, {"ok": False, "output": "Invalid SSH host alias for onboard."})
                return
            cmd.append(host)
        elif action == "hub-rescan":
            if host:
                if not HOST_RE.match(host):
                    self._send_json(400, {"ok": False, "output": f"Invalid host '{host}'."})
                    return
                cmd.append(host)
        elif action in {"start", "stop", "restart", "upgrade", "rescan"}:
            if host:
                if host not in FLEET_HOSTS and host != HUB_SSH:
                    self._send_json(400, {"ok": False, "output": f"Unknown fleet host '{host}'."})
                    return
                cmd.append(host)
            elif action not in {"restart", "upgrade", "rescan"}:
                self._send_json(400, {"ok": False, "output": f"Host is required for '{action}'."})
                return

        display_cmd = f"sentinel-fleet.sh {action} {host}".strip()
        def _clean_ssh_noise(text, ok):
            if not text:
                return ""
            noise_prefixes = (
                "@@@@@",
                "@    WARNING:",
                "IT IS POSSIBLE THAT SOMEONE",
                "Someone could be eavesdropping",
                "It is also possible that a host key",
                "The fingerprint for the ",
                "Please contact your system administrator",
                "Add correct host key in ",
                "Offending ",
                "Password authentication is disabled",
                "Keyboard-interactive authentication is disabled",
                "UpdateHostkeys is disabled",
                "** WARNING: connection is not using a post-quantum",
                "** This session may be vulnerable",
                "** The server may need to be upgraded",
                "Warning: Unauthorized access to this system",
                "by law! By logging in, you agree",
                "unauthorized usage is suspected.",
                "\\S",
                "Kernel \\r on an \\m",
            )
            cleaned = []
            for raw_line in text.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if stripped.startswith(noise_prefixes) or (stripped.startswith("SHA256:") and len(stripped) > 40):
                    continue
                cleaned.append(raw_line)
            if cleaned:
                return "\n".join(cleaned)
            return "" if ok else text.strip()

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            combined_raw = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
            combined = _clean_ssh_noise(combined_raw, proc.returncode == 0)
            if action == "onboard" and proc.returncode == 0 and host not in FLEET_HOSTS:
                FLEET_HOSTS.append(host)
            self._send_json(
                200,
                {
                    "ok": proc.returncode == 0,
                    "exit_code": proc.returncode,
                    "command": display_cmd,
                    "output": combined or "(completed)",
                },
            )
        except subprocess.TimeoutExpired:
            self._send_json(
                504,
                {
                    "ok": False,
                    "exit_code": 124,
                    "command": display_cmd,
                    "output": "Command timed out after 180s.",
                },
            )
        except Exception as err:
            self._send_json(
                500,
                {
                    "ok": False,
                    "exit_code": 1,
                    "command": display_cmd,
                    "output": f"Execution error: {err}",
                },
            )

    def do_DELETE(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/api/v1/nodes/") or not is_allowed_path(path):
            self._send_json(404, {"ok": False, "error": "Not Found"})
            return
        if not self._check_loopback_origin(require_same_origin=True):
            self._send_json(403, {"ok": False, "error": "Forbidden origin"})
            return
        if not self._check_csrf():
            self._send_json(403, {"ok": False, "error": "Invalid CSRF token"})
            return
        del_headers = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
        if HMAC_SECRET:
            sig = hmac.new(
                HMAC_SECRET.encode("utf-8"),
                f"DELETE:{path}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            del_headers["X-Sentinel-Signature-256"] = f"sha256={sig}"
        req = urllib.request.Request(
            f"{UPSTREAM}{path}",
            headers=del_headers,
            method="DELETE",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except urllib.error.HTTPError as err:
            self._send_json(err.code, {"ok": False, "error": f"Hub returned HTTP {err.code}: {err.reason}"})
        except Exception:
            self._send_json(502, {"ok": False, "error": "Hub unreachable"})


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


with ReusableTCPServer(("127.0.0.1", PORT), LoopbackProxy) as httpd:
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
PY
}

cmd_hub_rescan() {
    require_hub
    local target="${1:-}"
    if [ -n "$target" ] && ! [[ "$target" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]; then
        die "Invalid target hostname for hub-rescan: $target"
    fi
    local ingest_tok hmac_sec
    ingest_tok="$(read_hub_token hub_ingest_token)"
    [ -n "$ingest_tok" ] || die "Could not read hub_ingest_token from $HUB_SSH:~/.config/sentinel-monitor/hub.toml"
    hmac_sec="$(read_hub_token hub_hmac_secret || true)"
    local body="{}"
    if [ -n "$target" ]; then
        body="$(python3 -c 'import json,sys; print(json.dumps({"hostname": sys.argv[1]}))' "$target")"
    fi
    local sig_hdr=""
    if [ -n "$hmac_sec" ]; then
        local sig
        sig="$(SENTINEL_HMAC_SECRET="$hmac_sec" python3 -c 'import hashlib,hmac,os,sys; print("sha256=" + hmac.new(os.environ["SENTINEL_HMAC_SECRET"].encode(), sys.argv[1].encode(), hashlib.sha256).hexdigest())' "$body")"
        sig_hdr="header = \"X-Sentinel-Signature-256: ${sig}\""
    fi
    {
        printf 'header = "Authorization: Bearer %s"\n' "$ingest_tok"
        printf 'header = "Content-Type: application/json"\n'
        [ -n "$sig_hdr" ] && printf '%s\n' "$sig_hdr"
    } | ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
        "curl -fsS -X POST -K - -d '${body}' 'http://${HUB_BIND}/api/v1/hub-rescan'"
    echo ""
}

cmd_tunnel() {
    require_hub
    echo "Opening SSH tunnel: http://127.0.0.1:${LOCAL_PORT} -> ${HUB_SSH} (${HUB_BIND})"
    echo "  Fleet Dashboard: http://127.0.0.1:${LOCAL_PORT}/report"
    echo "  Fleet JSON API:  http://127.0.0.1:${LOCAL_PORT}/api/v1/nodes"
    echo "  Fleet MCP URL:   http://127.0.0.1:${LOCAL_PORT}/mcp"
    echo "Press Ctrl+C to close tunnel."
    exec ssh "${SSH_OPTS[@]}" -N -L "127.0.0.1:${LOCAL_PORT}:${HUB_BIND}" "$HUB_SSH"
}

cmd_hub_action() {
    require_hub
    local action="$1"
    case "$action" in
        status)
            ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
                "systemctl --user is-active sentinel-hub || true; curl -fsS -o /dev/null -w 'hub_healthz=%{http_code}\n' 'http://${HUB_BIND}/healthz' || true"
            ;;
        start|stop|restart)
            ssh "${SSH_OPTS[@]}" "$HUB_SSH" \
                "systemctl --user ${action} sentinel-hub && sleep 1 && echo hub=\$(systemctl --user is-active sentinel-hub || true)"
            ;;
    esac
}

resolve_release_tag() {
    local tag=""
    if [ -n "${SENTINEL_VERSION:-}" ]; then
        tag="$SENTINEL_VERSION"
    else
        tag="$(curl -fsSL "https://api.github.com/repos/neshala/sentinel-monitor/releases/latest" \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
            | head -n 1)"
    fi
    [ -n "$tag" ] || die "Could not determine latest release tag from GitHub API (set SENTINEL_VERSION=vX.Y.Z)."
    if [[ ! "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$ ]]; then
        die "Refusing invalid release tag format: '$tag'"
    fi
    echo "$tag"
}

remote_agent_action() {
    local host="$1"
    local action="$2"
    local ref="${3:-}"
    printf '[%-16s] %s ... ' "$host" "$action"
    if ssh -n "${SSH_OPTS[@]}" "$host" "
        set -e
        has_sd=0
        linger=\$(loginctl show-user \"\$USER\" -p Linger 2>/dev/null || echo 'Linger=no')
        if [ \"\$linger\" = 'Linger=yes' ] && systemctl --user status >/dev/null 2>&1 && [ -f \"\$HOME/.config/systemd/user/sentinel-monitor.service\" ]; then
            has_sd=1
        fi
        stop_bg() {
            find_agent_pids() {
                ps -ww -u \"\$USER\" -o pid=,comm=,args= | awk '(\$2 == \"sentinel-monito\" || \$0 ~ /sentinel-monitor/) && \$0 ~ / run(\$| )/ && \$0 !~ / hub(\$| )/ && !/awk/ {print \$1}'
            }
            pids=\$(find_agent_pids)
            if [ -n \"\$pids\" ]; then
                kill \$pids >/dev/null 2>&1 || true
                for _i in 1 2 3 4 5; do
                    alive=\$(find_agent_pids)
                    [ -z \"\$alive\" ] && break
                    sleep 0.5
                done
                alive=\$(find_agent_pids)
                if [ -n \"\$alive\" ]; then
                    kill -9 \$alive >/dev/null 2>&1 || true
                    sleep 0.5
                fi
            fi
        }
        case '$action' in
            start)
                if [ \"\$has_sd\" -eq 1 ]; then
                    systemctl --user start sentinel-monitor
                elif ! curl -fsS --max-time 2 http://127.0.0.1:8787/healthz >/dev/null 2>&1; then
                    mkdir -p \"\$HOME/.local/share/sentinel-monitor\"
                    nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$HOME/.config/sentinel-monitor/config.toml\" run </dev/null >> \"\$HOME/.local/share/sentinel-monitor/sentinel.log\" 2>&1 &
                fi
                ;;
            stop)
                if [ \"\$has_sd\" -eq 1 ]; then
                    systemctl --user stop sentinel-monitor || true
                fi
                stop_bg
                ;;
            restart)
                if [ \"\$has_sd\" -eq 1 ]; then
                    systemctl --user restart sentinel-monitor
                else
                    stop_bg
                    sleep 1
                    mkdir -p \"\$HOME/.local/share/sentinel-monitor\"
                    nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$HOME/.config/sentinel-monitor/config.toml\" run </dev/null >> \"\$HOME/.local/share/sentinel-monitor/sentinel.log\" 2>&1 &
                fi
                ;;
            rescan)
                mkdir -p \"\$HOME/.local/share/sentinel-monitor\"
                nohup sh -c '
                    \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$HOME/.config/sentinel-monitor/config.toml\" scan >/dev/null 2>&1 || true
                    if command -v systemctl >/dev/null 2>&1 && systemctl --user status sentinel-monitor >/dev/null 2>&1; then
                        systemctl --user restart sentinel-monitor >/dev/null 2>&1 || true
                    else
                        pkill -x sentinel-monitor 2>/dev/null || true
                        sleep 1
                        nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$HOME/.config/sentinel-monitor/config.toml\" run </dev/null >> \"\$HOME/.local/share/sentinel-monitor/sentinel.log\" 2>&1 &
                    fi
                ' </dev/null >> \"\$HOME/.local/share/sentinel-monitor/sentinel.log\" 2>&1 &
                ;;
            upgrade)
                curl -fsSL \"https://raw.githubusercontent.com/neshala/sentinel-monitor/${ref}/scripts/install.sh\" | SENTINEL_VERSION='${ref}' sh >/dev/null
                if [ \"\$has_sd\" -eq 1 ]; then
                    systemctl --user restart sentinel-monitor
                else
                    stop_bg
                    sleep 1
                    mkdir -p \"\$HOME/.local/share/sentinel-monitor\"
                    nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$HOME/.config/sentinel-monitor/config.toml\" run </dev/null >> \"\$HOME/.local/share/sentinel-monitor/sentinel.log\" 2>&1 &
                fi
                ;;
        esac
        sleep 1
        if [ '$action' = 'stop' ]; then
            echo 'stopped'
        else
            code=\$(curl -fsS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/healthz 2>/dev/null || echo '000')
            ver=\$("\$HOME/.local/bin/sentinel-monitor" --version 2>/dev/null || echo '?')
            echo \"ok (healthz=\${code}, \${ver})\"
        fi
    "; then
        :
    else
        echo "FAILED"
    fi
}

cmd_onboard() {
    require_hub
    local host="${1:-}"
    [ -n "$host" ] || die "Usage: $0 onboard <ssh-host>"
    local ingest_tok hmac_sec ref
    ingest_tok="$(read_hub_token hub_ingest_token)"
    hmac_sec="$(read_hub_token hub_hmac_secret)"
    [ -n "$ingest_tok" ] || die "Could not read hub_ingest_token from $HUB_SSH"
    ref="$(resolve_release_tag)"

    echo "Onboarding $host (${ref}) -> Hub http://${HUB_BIND}/api/v1/ingest ..."
    # Pass secrets via stdin (never in ssh argv) so they never appear in ps/cmdline.
    printf '%s\n%s\n' "$ingest_tok" "$hmac_sec" | ssh "${SSH_OPTS[@]}" "$host" "
        set -eu
        IFS= read -r INGEST_TOK
        IFS= read -r HMAC_SEC
        curl -fsS --max-time 4 http://${HUB_BIND}/healthz >/dev/null || { echo 'Cannot reach Hub at http://${HUB_BIND}/healthz' >&2; exit 1; }
        if [ ! -x \"\$HOME/.local/bin/sentinel-monitor\" ]; then
            curl -fsSL \"https://raw.githubusercontent.com/neshala/sentinel-monitor/${ref}/scripts/install.sh\" | SENTINEL_VERSION='${ref}' sh
        fi
        CFG_DIR=\"\$HOME/.config/sentinel-monitor\"
        DATA_DIR=\"\$HOME/.local/share/sentinel-monitor\"
        mkdir -p \"\$CFG_DIR\" \"\$DATA_DIR\"
        chmod 700 \"\$CFG_DIR\" \"\$DATA_DIR\"
        if ! grep -Eq '^[[:space:]]*push_enabled[[:space:]]*=[[:space:]]*true' \"\$CFG_DIR/config.toml\" 2>/dev/null; then
            MCP_TOK=\$(openssl rand -hex 32 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(32))' 2>/dev/null || od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
            (
                umask 077
                cat > \"\$CFG_DIR/config.toml\" <<EOF
[server]
tags = [\"prod\"]
poll_interval_secs = 30
sqlite_path = \"\${DATA_DIR}/sentinel.db\"
retention_days = 7
top_processes_count = 10

[mcp]
enabled = true
transport = \"http\"
bind_address = \"127.0.0.1:8787\"
bearer_token = \"\${MCP_TOK}\"

[thresholds]
cpu_percent = 85.0
ram_percent = 85.0
disk_percent = 90.0
sustained_secs = 120

[security]
scan_interval_hours = 6
check_eol = true
auto_detect_runtimes = true
check_nvd = true
eol_warn_days = 90

[fleet]
push_enabled = true
hub_url = \"http://${HUB_BIND}/api/v1/ingest\"
hub_token = \"\${INGEST_TOK}\"
hmac_secret = \"\${HMAC_SEC}\"
push_interval_secs = 60
EOF
            )
            chmod 600 \"\$CFG_DIR/config.toml\"
        fi
        if systemctl --user status >/dev/null 2>&1; then
            loginctl enable-linger \"\$USER\" >/dev/null 2>&1 || true
        fi
        linger=\$(loginctl show-user \"\$USER\" -p Linger 2>/dev/null || echo 'Linger=no')
        if [ \"\$linger\" = 'Linger=yes' ] && systemctl --user status >/dev/null 2>&1; then
            mkdir -p \"\$HOME/.config/systemd/user\"
            if [ ! -f \"\$HOME/.config/systemd/user/sentinel-monitor.service\" ]; then
                curl -fsSL \"https://raw.githubusercontent.com/neshala/sentinel-monitor/${ref}/deploy/sentinel-monitor.service\" -o \"\$HOME/.config/systemd/user/sentinel-monitor.service\"
            fi
            sed -i \"s|%h|\$HOME|g\" \"\$HOME/.config/systemd/user/sentinel-monitor.service\"
            systemctl --user daemon-reload
            systemctl --user enable --now sentinel-monitor
        else
            if ! curl -fsS --max-time 2 http://127.0.0.1:8787/healthz >/dev/null 2>&1; then
                nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$CFG_DIR/config.toml\" run </dev/null >> \"\$DATA_DIR/sentinel.log\" 2>&1 &
            fi
            if command -v crontab >/dev/null 2>&1; then
                CRON_LINE=\"@reboot /bin/sh -c 'nohup \\\"\\\$HOME/.local/bin/sentinel-monitor\\\" --config \\\"\\\$HOME/.config/sentinel-monitor/config.toml\\\" run </dev/null >> \\\"\\\$HOME/.local/share/sentinel-monitor/sentinel.log\\\" 2>&1 &'\"
                (crontab -l 2>/dev/null | grep -v 'sentinel-monitor' || true; echo \"\$CRON_LINE\") | crontab -
            fi
        fi
        sleep 2
        curl -fsS -o /dev/null -w 'agent_healthz=%{http_code}\n' http://127.0.0.1:8787/healthz
    "
}

cmd_init() {
    echo "=== Sentinel-Monitor Interactive Fleet Setup Wizard ==="
    echo "This wizard configures a central Fleet Hub (master) over SSH, saves ${ENV_FILE},"
    echo "and lets you onboard client servers one by one without root privileges."
    echo ""

    local hub_ssh=""
    read -r -p "1) Master/Hub SSH host alias (from ~/.ssh/config): " hub_ssh
    hub_ssh="$(echo "$hub_ssh" | tr -d '[:space:]')"
    [ -n "$hub_ssh" ] || die "Hub SSH host alias cannot be empty."
    if ! [[ "$hub_ssh" =~ ^[A-Za-z0-9._-]+$ ]]; then
        die "Invalid SSH host alias: '$hub_ssh'"
    fi

    echo "Testing SSH connectivity to '${hub_ssh}'..."
    local detected_ip=""
    local remote_short=""
    detected_ip="$(ssh "${SSH_OPTS[@]}" "$hub_ssh" "hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|100\.)' | head -n 1 || true" || true)"
    remote_short="$(ssh "${SSH_OPTS[@]}" "$hub_ssh" "hostname -s 2>/dev/null || hostname" | tr -d '[:space:]' || die "SSH connection to '${hub_ssh}' failed.")"
    if ! [[ "$remote_short" =~ ^[A-Za-z0-9._-]+$ ]]; then
        die "Invalid remote hostname returned by '${hub_ssh}': '${remote_short}'"
    fi
    local default_bind="${detected_ip:-127.0.0.1}:8790"

    local hub_bind=""
    read -r -p "2) Hub bind address [default: ${default_bind}]: " hub_bind
    hub_bind="$(echo "$hub_bind" | tr -d '[:space:]')"
    hub_bind="${hub_bind:-$default_bind}"
    if ! [[ "$hub_bind" =~ ^[A-Za-z0-9._:\[\]-]+:[0-9]{1,5}$ ]]; then
        die "Invalid Hub bind address '${hub_bind}' (expected host:port, e.g. 10.0.0.10:8790)."
    fi

    local ref
    ref="$(resolve_release_tag)"
    local bearer_tok ingest_tok hmac_sec
    bearer_tok="$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(24))')"
    ingest_tok="$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(24))')"
    hmac_sec="$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(24))')"

    echo "Installing sentinel-monitor ${ref} and configuring Hub on '${hub_ssh}'..."
    (
        printf 'BEARER_TOK=%s\nINGEST_TOK=%s\nHMAC_SEC=%s\n' "$bearer_tok" "$ingest_tok" "$hmac_sec"
    ) | ssh "${SSH_OPTS[@]}" "$hub_ssh" "
        set -eu
        IFS= read -r l1; BEARER_TOK=\"\${l1#BEARER_TOK=}\"
        IFS= read -r l2; INGEST_TOK=\"\${l2#INGEST_TOK=}\"
        IFS= read -r l3; HMAC_SEC=\"\${l3#HMAC_SEC=}\"
        CFG_DIR=\"\$HOME/.config/sentinel-monitor\"
        DATA_DIR=\"\$HOME/.local/share/sentinel-monitor\"
        mkdir -p \"\$CFG_DIR\" \"\$DATA_DIR\"
        chmod 700 \"\$CFG_DIR\" \"\$DATA_DIR\"
        if [ ! -x \"\$HOME/.local/bin/sentinel-monitor\" ]; then
            curl -fsSL \"https://raw.githubusercontent.com/neshala/sentinel-monitor/${ref}/scripts/install.sh\" | SENTINEL_VERSION='${ref}' sh
        fi
        if [ ! -f \"\$CFG_DIR/hub.toml\" ]; then
            (
                umask 077
                cat > \"\$CFG_DIR/hub.toml\" <<EOF
[server]
hostname = \"${remote_short}\"
sqlite_path = \"\$DATA_DIR/fleet-hub.db\"
auto_update = false

[fleet]
hub_bind_address = \"${hub_bind}\"
hub_bearer_token = \"\${BEARER_TOK}\"
hub_ingest_token = \"\${INGEST_TOK}\"
hub_hmac_secret = \"\${HMAC_SEC}\"
stale_after_secs = 300
EOF
            )
            chmod 600 \"\$CFG_DIR/hub.toml\"
        else
            echo 'Existing hub.toml found; keeping current tokens.'
        fi
        if systemctl --user status >/dev/null 2>&1; then
            loginctl enable-linger \"\$USER\" >/dev/null 2>&1 || true
        fi
        linger=\$(loginctl show-user \"\$USER\" -p Linger 2>/dev/null || echo 'Linger=no')
        if [ \"\$linger\" = 'Linger=yes' ] && systemctl --user status >/dev/null 2>&1; then
            mkdir -p \"\$HOME/.config/systemd/user\"
            cat > \"\$HOME/.config/systemd/user/sentinel-hub.service\" <<UNIT
[Unit]
Description=Sentinel-Monitor Central Fleet Hub (Non-Root)
After=network-online.target
Wants=network-online.target
ConditionHost=${remote_short}*

[Service]
Type=simple
UMask=0077
ExecStart=%h/.local/bin/sentinel-monitor --config %h/.config/sentinel-monitor/hub.toml hub
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target
UNIT
            systemctl --user daemon-reload
            systemctl --user enable --now sentinel-hub
        else
            nohup \"\$HOME/.local/bin/sentinel-monitor\" --config \"\$CFG_DIR/hub.toml\" hub </dev/null >> \"\$DATA_DIR/hub.log\" 2>&1 &
        fi
        sleep 2
        curl -fsS -o /dev/null -w 'hub_healthz=%{http_code}\n' 'http://${hub_bind}/healthz'
    "

    # Save local fleet.env
    mkdir -p "$(dirname "$ENV_FILE")"
    HUB_SSH="$hub_ssh"
    HUB_BIND="$hub_bind"
    local hosts_list=""

    local monitor_hub=""
    read -r -p "3) Also install monitoring agent on the Hub server '${hub_ssh}' itself? [Y/n]: " monitor_hub
    if [[ ! "$monitor_hub" =~ ^[Nn]$ ]]; then
        hosts_list="$hub_ssh"
        cmd_onboard "$hub_ssh"
    fi

    echo ""
    echo "4) Now add client servers to your fleet (enter SSH aliases from ~/.ssh/config)."
    while true; do
        local next_host=""
        read -r -p "   Add server SSH alias (or press Enter to finish): " next_host
        next_host="$(echo "$next_host" | tr -d '[:space:]')"
        [ -z "$next_host" ] && break
        if ! [[ "$next_host" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "   Invalid SSH host alias '${next_host}', skipping."
            continue
        fi
        if cmd_onboard "$next_host"; then
            case " $hosts_list " in
                *" $next_host "*) ;;
                *) hosts_list="${hosts_list:+${hosts_list} }${next_host}" ;;
            esac
        fi
    done

    (
        umask 077
        cat > "$ENV_FILE" <<EOF
HUB_SSH="${HUB_SSH}"
HUB_BIND="${HUB_BIND}"
LOCAL_PORT="${LOCAL_PORT:-8790}"
FLEET_HOSTS="${hosts_list}"
EOF
    )
    chmod 600 "$ENV_FILE"
    echo ""
    echo "Fleet setup complete! Saved config to ${ENV_FILE}"
    echo "  Live Web UI:  $(basename "$0") web"
    echo "  CLI Status:   $(basename "$0") status"
    echo "  Add more:     $(basename "$0") onboard <ssh-alias>"
}

usage() {
    cat <<EOF
Sentinel-Monitor Fleet Control Helper

Usage:
  $(basename "$0") init                  Interactive step-by-step Fleet Hub + nodes setup wizard
  $(basename "$0") status                Show live Fleet node table from Hub
  $(basename "$0") web                   Open live auto-refreshing Fleet dashboard in browser
  $(basename "$0") open [output.html]    Save static Fleet HTML snapshot and open in browser
  $(basename "$0") tunnel                Keep SSH tunnel open to Hub (port ${LOCAL_PORT}) for MCP/UI
  $(basename "$0") hub-status|hub-start|hub-stop|hub-restart
  $(basename "$0") start [host ...]      Start agents (all FLEET_HOSTS or specific hosts)
  $(basename "$0") stop [host ...]       Stop agents
  $(basename "$0") restart [host ...]    Restart agents
  $(basename "$0") all-start             Start Hub and all agents
  $(basename "$0") all-stop              Stop all agents and Hub
  $(basename "$0") upgrade [host ...]    Upgrade sentinel-monitor and restart agents
  $(basename "$0") onboard <host>        Install, configure Fleet push, and start a new host

Config file: ${ENV_FILE}
EOF
}

cmd="${1:-help}"
shift || true

case "$cmd" in
    init|setup) cmd_init ;;
    status|nodes) cmd_status ;;
    web|live) cmd_web ;;
    open|report) cmd_open "$@" ;;
    tunnel) cmd_tunnel ;;
    hub-status) cmd_hub_action status ;;
    hub-rescan) cmd_hub_rescan "${1:-}" ;;
    hub-start) cmd_hub_action start ;;
    hub-stop) cmd_hub_action stop ;;
    hub-restart) cmd_hub_action restart ;;
    all-start)
        cmd_hub_action start
        while IFS= read -r host; do
            remote_agent_action "$host" start
        done < <(resolve_targets "$@")
        ;;
    all-stop)
        while IFS= read -r host; do
            remote_agent_action "$host" stop
        done < <(resolve_targets "$@")
        cmd_hub_action stop
        ;;
    start|stop|restart|rescan)
        while IFS= read -r host; do
            remote_agent_action "$host" "$cmd"
        done < <(resolve_targets "$@")
        ;;
    upgrade)
        tag="$(resolve_release_tag)"
        restarted_hub=0
        while IFS= read -r host; do
            remote_agent_action "$host" upgrade "$tag"
            if [ -n "$HUB_SSH" ] && [ "$host" = "$HUB_SSH" ]; then
                restarted_hub=1
            fi
        done < <(resolve_targets "$@")
        if [ "$restarted_hub" -eq 1 ] || [ "$#" -eq 0 ]; then
            if [ -n "$HUB_SSH" ]; then
                cmd_hub_action restart
            fi
        fi
        ;;
    onboard) cmd_onboard "$@" ;;
    -h|--help|help) usage ;;
    *) die "Unknown command '$cmd'. Run '$0 --help' for usage." ;;
esac
