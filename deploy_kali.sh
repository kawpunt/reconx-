#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/reconx"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[*] Deploying RECONX to ${INSTALL_DIR}..."
sudo mkdir -p "${INSTALL_DIR}/ui" "${INSTALL_DIR}/recon_out"
sudo cp "${SCRIPT_DIR}/reconx.py" "${SCRIPT_DIR}/reconx_web.py" "${INSTALL_DIR}/"
sudo cp -r "${SCRIPT_DIR}/ui/." "${INSTALL_DIR}/ui/"
sudo chmod +x "${INSTALL_DIR}/reconx.py" "${INSTALL_DIR}/reconx_web.py"
sudo chown -R "${USER}:${USER}" "${INSTALL_DIR}"

echo "[*] Creating CLI symlinks in /usr/local/bin..."
sudo ln -sf "${INSTALL_DIR}/reconx.py" /usr/local/bin/reconx
sudo ln -sf "${INSTALL_DIR}/reconx_web.py" /usr/local/bin/reconx-web

if [ "${1:-}" = "--with-tools" ]; then
  bash "${SCRIPT_DIR}/setup_kali.sh"
fi

if [ "${1:-}" = "--systemd" ] || [ "${2:-}" = "--systemd" ]; then
  echo "[*] Installing systemd service..."
  sed "s/User=kali/User=${USER}/g; s|/home/kali|${HOME}|g" "${SCRIPT_DIR}/reconx.service" \
    | sudo tee /etc/systemd/system/reconx.service >/dev/null
  sudo systemctl daemon-reload
  sudo systemctl enable --now reconx.service
  echo "[+] systemd service active: sudo systemctl status reconx"
fi

echo "[+] Deploy complete."
echo "    CLI:    reconx --check"
echo "    Web UI: reconx-web --host 127.0.0.1 --port 8088"
