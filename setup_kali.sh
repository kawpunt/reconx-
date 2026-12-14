#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing Kali packages (golang, amass, findomain)..."
sudo apt-get update -y
sudo apt-get install -y golang-go amass findomain

export GOPATH="${GOPATH:-$HOME/go}"
export PATH="$GOPATH/bin:$PATH"

echo "[*] Installing Go recon binaries..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest

if ! grep -q 'go/bin' "$HOME/.zshrc" 2>/dev/null && [ -f "$HOME/.zshrc" ]; then
  echo 'export PATH="$HOME/go/bin:$PATH"' >> "$HOME/.zshrc"
fi
if ! grep -q 'go/bin' "$HOME/.bashrc" 2>/dev/null && [ -f "$HOME/.bashrc" ]; then
  echo 'export PATH="$HOME/go/bin:$PATH"' >> "$HOME/.bashrc"
fi

echo "[+] Setup complete. Run: python3 reconx.py --check"
