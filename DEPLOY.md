# Deploying Sentinel-MCP (Non-Root Linux)

Sentinel-MCP is packaged as a **fully static musl Linux binary** with zero external runtime dependencies (no `glibc`, no system `OpenSSL`, no system `libsqlite3`, and no `sudo` required).

## 1. Download and Verify the Static Binary

Pick the archive matching your server architecture (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`) from [GitHub Releases](https://github.com/neshala/Sentinel-MCP/releases):

```bash
VERSION="v0.4.0"
TARGET="x86_64-unknown-linux-musl"

mkdir -p ~/.local/bin ~/.config/sentinel-mcp ~/.local/share/sentinel-mcp
cd /tmp

curl -fsSLO "https://github.com/neshala/Sentinel-MCP/releases/download/${VERSION}/sentinel-mcp-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/neshala/Sentinel-MCP/releases/download/${VERSION}/SHA256SUMS.txt"

sha256sum --ignore-missing -c SHA256SUMS.txt

tar -xzf "sentinel-mcp-${TARGET}.tar.gz"
install -m 0755 sentinel-mcp ~/.local/bin/sentinel-mcp
```

## 2. Configure `config.toml`

Copy the bundled `config.example.toml` into `~/.config/sentinel-mcp/config.toml` and edit it for your server:

```bash
cp -n config.example.toml ~/.config/sentinel-mcp/config.toml
chmod 0600 ~/.config/sentinel-mcp/config.toml
```

Make sure `sqlite_path` points to the user data directory and set a strong random `bearer_token`:

```toml
[server]
sqlite_path = "/home/<your-user>/.local/share/sentinel-mcp/sentinel.db"

[mcp]
enabled = true
transport = "http"
bind_address = "127.0.0.1:8787"
bearer_token = "replace-with-openssl-rand-hex-32"
```

Validate your configuration and test one-shot commands before starting the daemon:

```bash
~/.local/bin/sentinel-mcp --config ~/.config/sentinel-mcp/config.toml check-config
~/.local/bin/sentinel-mcp --config ~/.config/sentinel-mcp/config.toml status
~/.local/bin/sentinel-mcp --config ~/.config/sentinel-mcp/config.toml scan
~/.local/bin/sentinel-mcp --config ~/.config/sentinel-mcp/config.toml report --output /tmp/report.html
```

Or launch the interactive terminal dashboard right over SSH:

```bash
~/.local/bin/sentinel-mcp --config ~/.config/sentinel-mcp/config.toml tui
```

## 3. Run as a Persistent `systemd --user` Service (Recommended)

Install the user unit template from `deploy/sentinel-mcp.service`:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/sentinel-mcp.service ~/.config/systemd/user/sentinel-mcp.service

systemctl --user daemon-reload
systemctl --user enable --now sentinel-mcp
systemctl --user status sentinel-mcp
```

View logs:

```bash
journalctl --user -u sentinel-mcp -f
```

### Keep Running After SSH Logout (`linger`)

By default, `systemd --user` stops user services when the last login session ends. If `loginctl` permits lingering on your server, enable it once:

```bash
loginctl enable-linger "$USER"
```

## 4. Fallback When `systemd --user` or `linger` Is Restricted

If your hosting environment restricts `systemd --user` or `loginctl enable-linger`, you can start Sentinel-MCP in the background with `nohup` and ensure it starts automatically on reboot via user `crontab`:

```bash
# Start immediately in background
nohup ~/.local/bin/sentinel-mcp \
  --config ~/.config/sentinel-mcp/config.toml \
  run >> ~/.local/share/sentinel-mcp/sentinel.log 2>&1 &
```

Add an `@reboot` entry via `crontab -e`:

```cron
@reboot /bin/sh -c 'nohup "$HOME/.local/bin/sentinel-mcp" --config "$HOME/.config/sentinel-mcp/config.toml" run >> "$HOME/.local/share/sentinel-mcp/sentinel.log" 2>&1 &'
```
