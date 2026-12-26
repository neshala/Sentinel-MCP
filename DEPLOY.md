# Deploying Sentinel-Monitor (Non-Root Linux)

Sentinel-Monitor is packaged as a **fully static musl Linux binary** with zero external runtime dependencies (no `glibc`, no system `OpenSSL`, no system `libsqlite3`, and no `sudo` required).

## 1. Download and Verify the Static Binary

Pick the archive matching your server architecture (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`) from [GitHub Releases](https://github.com/neshala/sentinel-monitor/releases):

```bash
VERSION="v0.5.0"
TARGET="x86_64-unknown-linux-musl"

mkdir -p ~/.local/bin ~/.config/sentinel-monitor ~/.local/share/sentinel-monitor
cd /tmp

curl -fsSLO "https://github.com/neshala/sentinel-monitor/releases/download/${VERSION}/sentinel-monitor-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/neshala/sentinel-monitor/releases/download/${VERSION}/SHA256SUMS.txt"

sha256sum --ignore-missing -c SHA256SUMS.txt

tar -xzf "sentinel-monitor-${TARGET}.tar.gz"
install -m 0755 sentinel-monitor ~/.local/bin/sentinel-monitor
```

## 2. Configure `config.toml`

Copy the bundled `config.example.toml` into `~/.config/sentinel-monitor/config.toml` and edit it for your server:

```bash
cp -n config.example.toml ~/.config/sentinel-monitor/config.toml
chmod 0600 ~/.config/sentinel-monitor/config.toml
```

Make sure `sqlite_path` points to the user data directory and set a strong random `bearer_token`:

```toml
[server]
sqlite_path = "/home/<your-user>/.local/share/sentinel-monitor/sentinel.db"

[mcp]
enabled = true
transport = "http"
bind_address = "127.0.0.1:8787"
bearer_token = "replace-with-openssl-rand-hex-32"
```

Validate your configuration and test one-shot commands before starting the daemon:

```bash
~/.local/bin/sentinel-monitor --config ~/.config/sentinel-monitor/config.toml check-config
~/.local/bin/sentinel-monitor --config ~/.config/sentinel-monitor/config.toml status
~/.local/bin/sentinel-monitor --config ~/.config/sentinel-monitor/config.toml scan
~/.local/bin/sentinel-monitor --config ~/.config/sentinel-monitor/config.toml report --output /tmp/report.html
```

Or launch the interactive terminal dashboard right over SSH:

```bash
~/.local/bin/sentinel-monitor --config ~/.config/sentinel-monitor/config.toml tui
```

## 3. Run as a Persistent `systemd --user` Service (Recommended)

Install the user unit template from `deploy/sentinel-monitor.service`:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/sentinel-monitor.service ~/.config/systemd/user/sentinel-monitor.service

systemctl --user daemon-reload
systemctl --user enable --now sentinel-monitor
systemctl --user status sentinel-monitor
```

View logs:

```bash
journalctl --user -u sentinel-monitor -f
```

### Keep Running After SSH Logout (`linger`)

By default, `systemd --user` stops user services when the last login session ends. If `loginctl` permits lingering on your server, enable it once:

```bash
loginctl enable-linger "$USER"
```

## 4. Fallback When `systemd --user` or `linger` Is Restricted

If your hosting environment restricts `systemd --user` or `loginctl enable-linger`, you can start Sentinel-Monitor in the background with `nohup` and ensure it starts automatically on reboot via user `crontab`:

```bash
# Start immediately in background
nohup ~/.local/bin/sentinel-monitor \
  --config ~/.config/sentinel-monitor/config.toml \
  run >> ~/.local/share/sentinel-monitor/sentinel.log 2>&1 &
```

Add an `@reboot` entry via `crontab -e`:

```cron
@reboot /bin/sh -c 'nohup "$HOME/.local/bin/sentinel-monitor" --config "$HOME/.config/sentinel-monitor/config.toml" run >> "$HOME/.local/share/sentinel-monitor/sentinel.log" 2>&1 &'
```
