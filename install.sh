#!/usr/bin/env bash
set -Eeuo pipefail
APP_DIR=/opt/aegis-skyshield
STATE_DIR=/var/lib/aegis-skyshield
SERVICE_USER=aegis
REPO_URL=https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
printf '\nAEGIS SKYSHIELD™ | MADE BY SKYKING™\nDefensive monitoring and local API installer\n\n'
[[ "$(id -u)" -eq 0 ]] || { echo 'Run: sudo bash install.sh'; exit 1; }
command -v apt-get >/dev/null 2>&1 || { echo 'Ubuntu/Debian with apt is required.'; exit 1; }
[[ ! -e "$APP_DIR" ]] || { echo "$APP_DIR already exists; refusing to overwrite."; exit 1; }
echo 'Installs a continuous passive monitor and an authenticated API bound to localhost:8787.'
echo 'Also installs (but does not enable) the TLS-required Slave heartbeat unit.'
echo 'No public port or firewall rule is opened. No automatic firewall changes are made.'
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
"$APP_DIR/.venv/bin/pip" install "$APP_DIR"
"$APP_DIR/.venv/bin/python" -c 'import aegis; from aegis.cli import main'
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$STATE_DIR"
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
install -m 0644 "$APP_DIR/deploy/aegis-api.service" /etc/systemd/system/aegis-api.service
install -m 0644 "$APP_DIR/deploy/aegis-slave.service" /etc/systemd/system/aegis-slave.service
printf '#!/usr/bin/env bash\nexec %q -m aegis "$@"\n' "$APP_DIR/.venv/bin/python" > /usr/local/bin/aegis
chmod 0755 /usr/local/bin/aegis
systemctl daemon-reload
systemctl enable --now aegis-monitor.service
systemctl enable --now aegis-api.service
printf '\\nAdministrator security setup (password + authenticator-app 2FA).\\n'
read -r -p 'Create the AEGIS administrator now? [Y/n] ' admin_answer
if [[ -z "$admin_answer" || "$admin_answer" =~ ^[Yy]$ ]]; then
  /usr/local/bin/aegis admin-bootstrap
  systemctl restart aegis-api.service
else
  echo 'Admin login is not configured. Run: sudo /usr/local/bin/aegis admin-bootstrap'
fi
echo
echo 'AEGIS services installed.'
echo 'Monitor: sudo systemctl status aegis-monitor'
echo 'API:     sudo systemctl status aegis-api'
echo 'Slave:   configure AEGIS_MASTER_URL, AEGIS_NODE_ID and shared token first, then enable aegis-slave.'
echo 'Logs:    sudo journalctl -u aegis-monitor -f'
echo 'API health (local only): curl http://127.0.0.1:8787/health'
echo 'Configure Discord webhook in /var/lib/aegis-skyshield/.env, then restart aegis-monitor.'
echo 'The API is not a finished web dashboard and must not be exposed publicly.'
echo 'AEGIS SKYSHIELD™ | MADE BY SKYKING™'
