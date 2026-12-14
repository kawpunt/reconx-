#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Kali packages (golang, amass, findomain, massdns, gobuster, nikto, sqlmap, seclists)..."
sudo apt-get update -y
sudo apt-get install -y golang-go amass findomain massdns gobuster nikto sqlmap seclists || \
  sudo apt-get install -y golang-go amass findomain massdns gobuster nikto sqlmap

export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$GOPATH/bin:$PATH"

echo "[*] Installing Go recon binaries..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest
go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
go install -v github.com/d3mondev/puredns/v2@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/sensepost/gowitness@latest || true
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || true
go install -v github.com/hahwul/dalfox/v2@latest || true

if ! grep -q 'go/bin' "$HOME/.zshrc" 2>/dev/null && [ -f "$HOME/.zshrc" ]; then
  echo 'export PATH="$HOME/go/bin:$PATH"' >> "$HOME/.zshrc"
fi
if ! grep -q 'go/bin' "$HOME/.bashrc" 2>/dev/null && [ -f "$HOME/.bashrc" ]; then
  echo 'export PATH="$HOME/go/bin:$PATH"' >> "$HOME/.bashrc"
fi

echo "[*] Downloading fresh resolvers & DNS wordlist..."
python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/reconx.py" --update-lists || true

echo "[+] Setup complete. Run: reconx --check"
