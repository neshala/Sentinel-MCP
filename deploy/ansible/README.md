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

3. Optional: connect every agent to your central `sentinel-monitor hub`:

```bash
ansible-playbook -i inventory.ini deploy/ansible/playbook.yml \
  -e sentinel_hub_url="https://hub.example.com:8790/api/v1/ingest" \
  -e sentinel_hub_token="YOUR_INGEST_TOKEN" \
  -e sentinel_hub_hmac_secret="YOUR_HMAC_SECRET"
```
