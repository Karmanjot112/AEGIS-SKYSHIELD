#!/usr/bin/env bash
set -Eeuo pipefail
APP_DIR=/opt/aegis-skyshield
STATE_DIR=/var/lib/aegis-skyshield
SERVICE_USER=aegis
REPO_URL=https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
printf '\nAEGIS SKYSHIELD™ | MADE BY SKYKING™\nContinuous defensive monitoring installer\n\n'
[[ "$(id -u)" -eq 0 ]] || { echo 'Run: sudo bash install.sh'; exit 1; }
command -v apt-get >/dev/null 2>&1 || { echo 'Ubuntu/Debian with apt is required.'; exit 1; }
[[ ! -e "$APP_DIR" ]] || { echo "$APP_DIR already exists; refusing to overwrite."; exit 1; }
echo 'Installs a continuous passive monitor and systemd service.'
echo 'It does not automatically change firewall rules or provide upstream scrubbing.'
read -r -p 'Continue? [y/N] ' answer
[[ "$answer" =~ ^[Yy]$ ]] || { echo 'Cancelled.'; exit 0; }
apt-get update
apt-get install -y --no-install-recommends git python3 python3-venv python3-pip ca-certificates openssl
id "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --home "$STATE_DIR" --create-home --shell /usr/sbin/nologin "$SERVICE_USER"
install -d -o root -g "$SERVICE_USER" -m 0750 "$APP_DIR"
git clone --depth 1 "$REPO_URL" "$APP_DIR"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$STATE_DIR" "$STATE_DIR/decoys"
if [[ ! -e "$STATE_DIR/.env" ]]; then
  install -m 0600 "$APP_DIR/.env.example" "$STATE_DIR/.env"
  ADMIN_TOKEN="$(openssl rand -hex 32)"
  NODE_TOKEN="$(openssl rand -hex 32)"
  sed -i "s|^AEGIS_ADMIN_API_TOKEN=.*|AEGIS_ADMIN_API_TOKEN=$ADMIN_TOKEN|" "$STATE_DIR/.env"
  sed -i "s|^AEGIS_NODE_SHARED_TOKEN=.*|AEGIS_NODE_SHARED_TOKEN=$NODE_TOKEN|" "$STATE_DIR/.env"
  echo 'Generated unique admin and node secrets in the protected environment file.'
else
  echo 'Existing environment file preserved.'
fi
chown root:"$SERVICE_USER" "$STATE_DIR/.env"
chmod 0640 "$STATE_DIR/.env"
chown -R root:"$SERVICE_USER" "$APP_DIR"
chmod -R o-rwx "$APP_DIR"
install -m 0644 "$APP_DIR/deploy/aegis-monitor.service" /etc/systemd/system/aegis-monitor.service
printf '#!/usr/bin/env bash\nexec %q -m aegis "$@"\n' "$APP_DIR/.venv/bin/python" > /usr/local/bin/aegis
chmod 0755 /usr/local/bin/aegis
systemctl daemon-reload
systemctl enable --now aegis-monitor.service
echo
echo 'Continuous monitor installed and enabled.'
echo 'Configure Discord webhook in /var/lib/aegis-skyshield/.env, then:'
echo '  sudo systemctl restart aegis-monitor'
echo '  sudo systemctl status aegis-monitor'
echo '  sudo journalctl -u aegis-monitor -f'
echo 'No firewall rules were changed. Protect the API behind TLS/VPN before network exposure.'
echo 'AEGIS SKYSHIELD™ | MADE BY SKYKING™'
