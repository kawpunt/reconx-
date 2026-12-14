# RECONX — Automated Recon & Topology Graph Web UI

Zero-dependency Python 3 recon pipeline and interactive dark-grid topology viewer (`Local PC -> Main Domain -> Subdomain -> Server/Port -> Service -> Version`).

## 1. Docker Deploy (Fastest — All Go Tools Pre-Installed)

```bash
docker compose up -d --build
```
Open `http://127.0.0.1:8088`.

To expose beyond `127.0.0.1` safely, set `RECONX_USER` and `RECONX_PASS` in `docker-compose.yml` (enables HTTP Basic Auth) and place behind Nginx/Caddy with TLS.

## 2. Native Kali Linux Deploy

```bash
chmod +x deploy_kali.sh setup_kali.sh
./deploy_kali.sh --with-tools --systemd
```

Manual run after install:
```bash
reconx --check
reconx -d example.com --rate-limit 30
reconx-web --host 127.0.0.1 --port 8088
```

## 3. Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `RECONX_HOST` | `127.0.0.1` | Bind address |
| `RECONX_PORT` | `8088` | Listen port |
| `RECONX_OUTPUT` | `recon_out` | Directory for saved recon runs |
| `RECONX_USER` | _(unset)_ | Optional HTTP Basic Auth username |
| `RECONX_PASS` | _(unset)_ | Optional HTTP Basic Auth password |

## 4. Endpoints

- `GET /` — Interactive Topology Graph Web UI
- `GET /healthz` — Health check (`{"status": "ok"}`, unauthenticated for Docker/LB probes)
- `GET /api/demo` — Sample topology graph
- `GET /api/runs` — List saved recon folders
- `GET /api/graph?run=<id>` — Build graph JSON from a saved run
- `POST /api/scan` — Start background recon (`{"domain": "example.com", "rate_limit": 40}`)
- `GET /api/status` — Live scan stage and log tail
