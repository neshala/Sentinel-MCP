# Non-Root Ansible Fleet Deployment

Deploy or upgrade **Sentinel-Monitor** across dozens or hundreds of heterogeneous Linux servers (`x86_64` and `aarch64`, Debian/Ubuntu/Fedora/RHEL/AlmaLinux/Rocky/Alpine) strictly without `sudo` (`become: false`).

## Quick Start

1. Create an inventory file (`inventory.ini`):

```ini
[linux_fleet]
web-01.example.com ansible_user=deploy
web-02.example.com ansible_user=deploy
db-01.example.com  ansible_user=deploy
```

2. Run the playbook to install the latest SHA-256 verified binary and enable the `systemd --user` service:

```bash
ansible-playbook -i inventory.ini deploy/ansible/playbook.yml
```

3. Optional: connect every agent to your central `sentinel-monitor hub`. Store Hub secrets in an encrypted **Ansible Vault** file (or pass them via environment variables) rather than plaintext `-e` CLI flags so tokens never appear in shell history or process listings:

```bash
# Example using Ansible Vault vars file (recommended):
ansible-playbook -i inventory.ini deploy/ansible/playbook.yml \
  --ask-vault-pass -e @fleet-secrets.vault.yml

# Or via environment variables (no secrets in argv):
export SENTINEL_HUB_URL="https://hub.example.com:8790/api/v1/ingest"
export SENTINEL_HUB_TOKEN="..."
export SENTINEL_HUB_HMAC_SECRET="..."
ansible-playbook -i inventory.ini deploy/ansible/playbook.yml \
  -e 'sentinel_hub_url={{ lookup("env", "SENTINEL_HUB_URL") }}' \
  -e 'sentinel_hub_token={{ lookup("env", "SENTINEL_HUB_TOKEN") }}' \
  -e 'sentinel_hub_hmac_secret={{ lookup("env", "SENTINEL_HUB_HMAC_SECRET") }}'
```

The playbook pins `install.sh` to `sentinel_version` (default `v0.5.4`), writes `config.toml` with mode `0600`, and sets `no_log: true` on tasks handling Hub credentials.
