#!/usr/bin/env python3
"""
reconx_web.py - Interactive Topology Graph Web UI server for reconx.

Pure Python 3.9+ stdlib (no Flask/FastAPI required).
Serves a dark-grid interactive node-graph UI showing:
  Local PC -> Main Domain -> Subdomains -> Server/Port -> Service -> Version
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hmac
import http.server
import json
import os
import platform
import signal
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

import reconx

BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"

SCAN_LOCK = threading.Lock()
SCAN_STATE: Dict[str, Any] = {
    "running": False,
    "domain": None,
    "stage": "idle",
    "log": [],
    "run_id": None,
    "graph_version": 0,
    "error": None,
}


def _host_info() -> Dict[str, str]:
    hostname = socket.gethostname()
    os_name = f"{platform.system()} {platform.release()}"
    return {"hostname": hostname, "os": os_name}


def build_demo_graph() -> Dict[str, Any]:
    host = _host_info()
    return {
        "id": "local-pc",
        "type": "client",
        "label": host["hostname"],
        "sublabel": f"Workstation / {host['os']}",
        "meta": {"role": "Recon Workstation", "os": host["os"]},
        "children": [
            {
                "id": "domain-example.com",
                "type": "domain",
                "label": "example.com",
                "sublabel": "main domain",
                "meta": {"scope": "root", "subdomains": 3, "live_endpoints": 4},
                "children": [
                    {
                        "id": "sub-api.example.com",
                        "type": "subdomain",
                        "label": "api.example.com",
                        "sublabel": "93.184.216.34",
                        "meta": {"ip": "93.184.216.34", "source": "subfinder, crt.sh"},
                        "children": [
                            {
                                "id": "port-api-443",
                                "type": "server",
                                "label": "Server :443",
                                "sublabel": "TCP / TLS",
                                "meta": {"host": "api.example.com", "ip": "93.184.216.34", "port": 443},
                                "children": [
                                    {
                                        "id": "svc-api-https",
                                        "type": "service",
                                        "label": "HTTPS (200)",
                                        "sublabel": "REST API Gateway",
                                        "meta": {"url": "https://api.example.com", "status": 200, "title": "API v2"},
                                        "children": [
                                            {
                                                "id": "ver-api-nginx",
                                                "type": "version",
                                                "label": "nginx/1.24.0",
                                                "sublabel": "Cloudflare / OpenAPI",
                                                "meta": {"server": "nginx/1.24.0", "tech": ["Nginx", "Cloudflare", "JSON"]},
                                                "children": [],
                                            }
                                        ],
                                    }
                                ],
                            },
                            {
                                "id": "port-api-8443",
                                "type": "server",
                                "label": "Server :8443",
                                "sublabel": "TCP / Alt-HTTPS",
                                "meta": {"host": "api.example.com", "ip": "93.184.216.34", "port": 8443},
                                "children": [
                                    {
                                        "id": "svc-api-metrics",
                                        "type": "service",
                                        "label": "HTTPS (401)",
                                        "sublabel": "Metrics Portal",
                                        "meta": {"url": "https://api.example.com:8443", "status": 401, "title": "Auth Required"},
                                        "children": [
                                            {
                                                "id": "ver-envoy",
                                                "type": "version",
                                                "label": "envoy/1.28",
                                                "sublabel": "Prometheus",
                                                "meta": {"server": "envoy", "tech": ["Envoy", "Prometheus"]},
                                                "children": [],
                                            }
                                        ],
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "id": "sub-app.example.com",
                        "type": "subdomain",
                        "label": "app.example.com",
                        "sublabel": "93.184.216.41",
                        "meta": {"ip": "93.184.216.41", "source": "assetfinder, crt.sh"},
                        "children": [
                            {
                                "id": "port-app-443",
                                "type": "server",
                                "label": "Server :443",
                                "sublabel": "TCP / HTTPS",
                                "meta": {"host": "app.example.com", "ip": "93.184.216.41", "port": 443},
                                "children": [
                                    {
                                        "id": "svc-app-web",
                                        "type": "service",
                                        "label": "HTTPS (200)",
                                        "sublabel": "Web Dashboard",
                                        "meta": {"url": "https://app.example.com", "status": 200, "title": "App Console"},
                                        "children": [
                                            {
                                                "id": "ver-app-next",
                                                "type": "version",
                                                "label": "Next.js 14.2",
                                                "sublabel": "Vercel / React",
                                                "meta": {"server": "Vercel", "tech": ["Next.js", "React", "Tailwind"]},
                                                "children": [],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    },
                    {
                        "id": "sub-cdn.example.com",
                        "type": "subdomain",
                        "label": "cdn.example.com",
                        "sublabel": "93.184.216.55",
                        "meta": {"ip": "93.184.216.55", "source": "subfinder"},
                        "children": [
                            {
                                "id": "port-cdn-80",
                                "type": "server",
                                "label": "Server :80",
                                "sublabel": "TCP / HTTP",
                                "meta": {"host": "cdn.example.com", "ip": "93.184.216.55", "port": 80},
                                "children": [
                                    {
                                        "id": "svc-cdn-http",
                                        "type": "service",
                                        "label": "HTTP (301)",
                                        "sublabel": "Static Edge",
                                        "meta": {"url": "http://cdn.example.com", "status": 301, "title": "Moved Permanently"},
                                        "children": [
                                            {
                                                "id": "ver-cdn-cf",
                                                "type": "version",
                                                "label": "cloudflare",
                                                "sublabel": "Edge Cache",
                                                "meta": {"server": "cloudflare", "tech": ["Cloudflare"]},
                                                "children": [],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        ],
    }


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def build_graph_from_run(run_dir: Path) -> Dict[str, Any]:
    host = _host_info()
    folder_name = run_dir.name
    domain = folder_name.rsplit("_", 2)[0] if "_" in folder_name else folder_name

    subdomains_file = run_dir / "subdomains_unique.txt"
    subdomains: List[str] = []
    if subdomains_file.is_file():
        subdomains = [
            line.strip()
            for line in subdomains_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    resolved_list: List[Dict[str, Any]] = _read_json(run_dir / "resolved.json", [])
    http_list: List[Dict[str, Any]] = _read_json(run_dir / "live_http.json", [])
    vulns_list: List[Dict[str, Any]] = _read_json(run_dir / "vulns.json", [])
    exploits_list: List[Dict[str, Any]] = _read_json(run_dir / "exploits.json", [])

    vulns_by_host: Dict[str, List[Dict[str, Any]]] = {}
    for v in vulns_list:
        vh = str(v.get("host", "")).lower()
        if vh:
            vulns_by_host.setdefault(vh, []).append(v)
    for ex in exploits_list:
        eh = (urllib.parse.urlparse(str(ex.get("url", ""))).hostname or str(ex.get("host", ""))).lower()
        if eh:
            vulns_by_host.setdefault(eh, []).append(
                {
                    "tool": ex.get("tool", "exploit"),
                    "severity": "critical",
                    "name": f"[CONFIRMED] {ex.get('type', 'Injection')} ({ex.get('param', '')})",
                    "url": ex.get("url", ""),
                    "evidence": ex.get("evidence", ""),
                }
            )

    ip_map: Dict[str, List[str]] = {}
    cname_map: Dict[str, List[str]] = {}
    for item in resolved_list:
        h = str(item.get("host", "")).lower()
        ips = item.get("a") or item.get("aaaa") or []
        cnames = item.get("cname") or []
        if h and isinstance(ips, list):
            ip_map[h] = [str(x) for x in ips]
        if h and isinstance(cnames, list):
            cname_map[h] = [str(x) for x in cnames]

    http_by_host: Dict[str, List[Dict[str, Any]]] = {}
    for rec in http_list:
        url = str(rec.get("url", ""))
        parsed = urllib.parse.urlparse(url)
        h = (parsed.hostname or str(rec.get("input", ""))).lower()
        if h:
            http_by_host.setdefault(h, []).append(rec)

    all_hosts = sorted(set(subdomains) | set(ip_map.keys()) | set(http_by_host.keys()))
    sub_nodes: List[Dict[str, Any]] = []

    for h in all_hosts[:150]:
        ips = ip_map.get(h, [])
        cnames = cname_map.get(h, [])
        endpoints = http_by_host.get(h, [])
        server_nodes: List[Dict[str, Any]] = []

        if endpoints:
            by_port: Dict[int, List[Dict[str, Any]]] = {}
            for ep in endpoints:
                parsed = urllib.parse.urlparse(str(ep.get("url", "")))
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                by_port.setdefault(port, []).append(ep)

            for port, eps in sorted(by_port.items()):
                svc_nodes: List[Dict[str, Any]] = []
                for idx, ep in enumerate(eps):
                    scheme = (urllib.parse.urlparse(str(ep.get("url", ""))).scheme or "http").upper()
                    status = ep.get("status_code", "?")
                    title = str(ep.get("title", "") or "No Title")[:42]
                    server_banner = str(ep.get("webserver", "") or "").strip()
                    techs = ep.get("tech") if isinstance(ep.get("tech"), list) else []
                    role = str(ep.get("role") or "")
                    if not role:
                        role, _ = reconx.classify_endpoint(ep, [])
                    signals = ep.get("role_signals") or []
                    interesting_paths = ep.get("interesting_paths") or []
                    fp = ep.get("fingerprint") or {}
                    waf_list = fp.get("waf") or []
                    gateway = str(fp.get("gateway") or "")
                    login_panels = fp.get("login_panels") or []
                    api_specs = fp.get("api_specs") or []
                    js_endpoints = fp.get("js_endpoints") or []
                    sec_hdrs = fp.get("security_headers") or {}
                    cdn_name = str(ep.get("cdn_name") or (", ".join(waf_list) if waf_list else ("CDN" if ep.get("cdn") else "")))

                    route_nodes: List[Dict[str, Any]] = []
                    seen_routes: set[str] = set()
                    for lp in login_panels[:4]:
                        p_str = urllib.parse.urlparse(str(lp)).path or "/"
                        if p_str not in seen_routes:
                            seen_routes.add(p_str)
                            route_nodes.append(
                                {
                                    "id": f"ep-login-{h}-{port}-{idx}-{len(route_nodes)}",
                                    "type": "endpoint",
                                    "label": p_str[:36],
                                    "sublabel": "Login / Auth Panel",
                                    "meta": {"host": h, "category": "login", "full_url": str(lp)},
                                    "children": [],
                                }
                            )
                    for sp in api_specs[:4]:
                        p_str = urllib.parse.urlparse(str(sp)).path or str(sp)
                        if p_str not in seen_routes:
                            seen_routes.add(p_str)
                            route_nodes.append(
                                {
                                    "id": f"ep-api-{h}-{port}-{idx}-{len(route_nodes)}",
                                    "type": "endpoint",
                                    "label": p_str[:36],
                                    "sublabel": "API Spec / Docs",
                                    "meta": {"host": h, "category": "api_spec", "full_url": str(sp)},
                                    "children": [],
                                }
                            )
                    for r_idx, p_str in enumerate([*interesting_paths, *js_endpoints][:8]):
                        p_clean = str(p_str)
                        if p_clean in seen_routes:
                            continue
                        seen_routes.add(p_clean)
                        route_nodes.append(
                            {
                                "id": f"ep-{h}-{port}-{idx}-{r_idx}",
                                "type": "endpoint",
                                "label": p_clean[:36],
                                "sublabel": "API / JS Route",
                                "meta": {"host": h, "path": p_clean, "full_url": f"{scheme.lower()}://{h}{p_clean}"},
                                "children": [],
                            }
                        )

                    vuln_nodes: List[Dict[str, Any]] = []
                    if idx == 0:
                        for v_idx, vf in enumerate(vulns_by_host.get(h, [])[:8]):
                            sev = str(vf.get("severity", "info")).upper()
                            vuln_nodes.append(
                                {
                                    "id": f"vuln-{h}-{port}-{v_idx}",
                                    "type": "vuln",
                                    "label": f"[{sev}] {str(vf.get('name', 'Finding'))[:28]}",
                                    "sublabel": f"{vf.get('tool', 'scanner')} · {str(vf.get('url', ''))[:32]}",
                                    "meta": vf,
                                    "children": [],
                                }
                            )

                    ver_nodes: List[Dict[str, Any]] = []
                    if server_banner or techs or fp.get("tech_hints"):
                        all_techs = list(dict.fromkeys([*(techs or []), *(fp.get("tech_hints") or [])]))
                        ver_label = server_banner or (str(all_techs[0]) if all_techs else "Fingerprint")
                        ver_sub = ", ".join(str(t) for t in all_techs[:3]) if all_techs else "Server Banner"
                        ver_nodes.append(
                            {
                                "id": f"ver-{h}-{port}-{idx}",
                                "type": "version",
                                "label": ver_label[:36],
                                "sublabel": ver_sub[:42],
                                "meta": {
                                    "server": server_banner,
                                    "tech": all_techs,
                                    "cdn": cdn_name,
                                    "gateway": gateway,
                                    "waf": waf_list,
                                },
                                "children": route_nodes + vuln_nodes,
                            }
                        )
                    else:
                        ver_nodes = route_nodes + vuln_nodes

                    svc_nodes.append(
                        {
                            "id": f"svc-{h}-{port}-{idx}",
                            "type": "service",
                            "label": f"{scheme} ({status}) · {role}",
                            "sublabel": title,
                            "meta": {
                                "url": ep.get("url", ""),
                                "status": status,
                                "role": role,
                                "signals": signals,
                                "title": ep.get("title", ""),
                                "location": ep.get("location", ""),
                                "content_length": ep.get("content_length", ""),
                                "cdn": cdn_name,
                                "waf": waf_list,
                                "gateway": gateway,
                                "graphql": fp.get("graphql", False),
                                "security_headers_score": sec_hdrs.get("score"),
                                "missing_security_headers": sec_hdrs.get("missing", []),
                                "login_panels": login_panels,
                                "api_specs": api_specs,
                                "forms": fp.get("forms", []),
                                "tls": fp.get("tls", {}),
                                "discovered_routes": list(seen_routes),
                            },
                            "children": ver_nodes,
                        }
                    )

                server_nodes.append(
                    {
                        "id": f"srv-{h}-{port}",
                        "type": "server",
                        "label": f"Server :{port}",
                        "sublabel": f"{ips[0] if ips else 'TCP'}" + (f" ({cdn_name})" if cdn_name else ""),
                        "meta": {"host": h, "ips": ips, "cnames": cnames, "port": port, "cdn": cdn_name},
                        "children": svc_nodes,
                    }
                )
        elif ips:
            server_nodes.append(
                {
                    "id": f"srv-{h}-dns",
                    "type": "server",
                    "label": ips[0],
                    "sublabel": cnames[0] if cnames else "DNS Resolved",
                    "meta": {"host": h, "ips": ips, "cnames": cnames},
                    "children": [],
                }
            )

        sub_nodes.append(
            {
                "id": f"sub-{h}",
                "type": "subdomain",
                "label": h,
                "sublabel": (ips[0] if ips else "unresolved") + (f" -> {cnames[0]}" if cnames else ""),
                "meta": {"host": h, "ips": ips, "cnames": cnames, "endpoints": len(endpoints)},
                "children": server_nodes,
            }
        )

    return {
        "id": "local-pc",
        "type": "client",
        "label": host["hostname"],
        "sublabel": f"Workstation ({host['os']})",
        "meta": {"role": "Recon Workstation", "run_dir": str(run_dir)},
        "children": [
            {
                "id": f"domain-{domain}",
                "type": "domain",
                "label": domain,
                "sublabel": f"main domain ({len(all_hosts)} hosts)",
                "meta": {
                    "domain": domain,
                    "total_subdomains": len(all_hosts),
                    "resolved_count": len(ip_map),
                    "live_http_count": len(http_list),
                },
                "children": sub_nodes,
            }
        ],
    }


def list_runs(out_base: Path) -> List[Dict[str, str]]:
    if not out_base.is_dir():
        return []
    runs: List[Dict[str, str]] = []
    for p in sorted(out_base.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_dir():
            runs.append({"id": p.name, "path": str(p)})
    return runs


def _run_scan_worker(
    domain: str,
    out_base: Path,
    rate_limit: int,
    use_amass: bool,
    mode: str = "standard",
) -> None:
    def _append(msg: str) -> None:
        with SCAN_LOCK:
            SCAN_STATE["log"].append(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}")
            SCAN_STATE["log"] = SCAN_STATE["log"][-100:]

    def _bump_graph() -> None:
        with SCAN_LOCK:
            SCAN_STATE["graph_version"] = int(SCAN_STATE.get("graph_version", 0)) + 1

    try:
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = out_base / f"{domain}_{stamp}"
        out_dir.mkdir(parents=True, exist_ok=True)
        tools = reconx.which_tools()
        wordlist_path = reconx.find_wordlist(None)
        resolvers_path = reconx.find_resolvers(None)

        with SCAN_LOCK:
            SCAN_STATE["run_id"] = out_dir.name
            SCAN_STATE["stage"] = "passive"
        _bump_graph()
        _append(f"Passive, Web API & search-engine enumeration for {domain}...")
        subs = reconx.stage_passive(domain, tools, [], 90, use_amass, out_dir)
        (out_dir / "subdomains_unique.txt").write_text("\n".join(sorted(subs)) + "\n", encoding="utf-8")
        _bump_graph()
        _append(f"Passive complete: {len(subs)} hosts")

        if mode in ("standard", "deep"):
            with SCAN_LOCK:
                SCAN_STATE["stage"] = "bruteforce"
            _append("Running DNS brute-force...")
            subs.update(reconx.stage_bruteforce(domain, tools, [], wordlist_path, resolvers_path, 30, 120, out_dir))
            (out_dir / "subdomains_unique.txt").write_text("\n".join(sorted(subs)) + "\n", encoding="utf-8")
            _bump_graph()
            _append(f"After brute-force: {len(subs)} candidates")

        if mode == "deep":
            with SCAN_LOCK:
                SCAN_STATE["stage"] = "permute"
            _append("Generating subdomain permutations...")
            subs.update(reconx.stage_permute(domain, subs, tools, [], 90, out_dir))
            (out_dir / "subdomains_unique.txt").write_text("\n".join(sorted(subs)) + "\n", encoding="utf-8")
            _bump_graph()

        with SCAN_LOCK:
            SCAN_STATE["stage"] = "resolve"
        _append("Resolving DNS & filtering wildcards...")
        resolved = reconx.stage_resolve(subs, tools, resolvers_path, 30, 90, out_dir, domain)
        resolved_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
        _bump_graph()
        _append(f"DNS complete: {len(resolved_hosts)} verified hosts")

        http_recs: List[Dict[str, Any]] = []
        urls: set[str] = set()
        vulns: List[Dict[str, Any]] = []
        exploits: List[Dict[str, Any]] = []
        if mode != "passive":
            with SCAN_LOCK:
                SCAN_STATE["stage"] = "http"
            _append("Probing HTTP services & classifying roles...")
            http_recs = reconx.stage_http(resolved_hosts or sorted(subs), tools, 25, rate_limit, 90, out_dir)
            _bump_graph()
            _append(f"HTTP complete: {len(http_recs)} live endpoints")

            with SCAN_LOCK:
                SCAN_STATE["stage"] = "urls"
            _append("Collecting archived URLs & API routes...")
            urls = reconx.stage_urls(domain, tools, http_recs, 90, out_dir)
            _bump_graph()
            _append(f"Collected {len(urls)} archived URLs")

            with SCAN_LOCK:
                SCAN_STATE["stage"] = "vuln"
            _append("Running nuclei + nikto vulnerability discovery...")
            vulns = reconx.stage_vuln(
                tools, http_recs, 25, rate_limit, 90, out_dir,
                severity="medium,high,critical" if mode != "deep" else "low,medium,high,critical",
                full=(mode == "deep"),
            )
            _bump_graph()
            _append(f"Vulnerability discovery complete: {len(vulns)} findings")

            if mode == "deep":
                with SCAN_LOCK:
                    SCAN_STATE["stage"] = "exploit"
                _append("Verifying injection with sqlmap + dalfox...")
                exploits = reconx.stage_exploit(tools, urls, http_recs, 90, out_dir)
                _bump_graph()
                _append(f"Exploit verification complete: {len(exploits)} confirmed")

        with SCAN_LOCK:
            SCAN_STATE["stage"] = "report"
        reconx.stage_report(domain, subs, resolved, http_recs, urls, out_dir, vulns, exploits)
        _append("Scan finished and graph updated.")
        with SCAN_LOCK:
            SCAN_STATE["stage"] = "done"
            SCAN_STATE["graph_version"] = int(SCAN_STATE.get("graph_version", 0)) + 1
    except Exception as exc:
        with SCAN_LOCK:
            SCAN_STATE["error"] = str(exc)
            SCAN_STATE["stage"] = "error"
        _append(f"Error: {exc}")
    finally:
        with SCAN_LOCK:
            SCAN_STATE["running"] = False


def make_handler(
    out_base: Path,
    auth_user: Optional[str] = None,
    auth_pass: Optional[str] = None,
) -> type[http.server.BaseHTTPRequestHandler]:
    expected_auth: Optional[str] = None
    if auth_user and auth_pass:
        token = base64.b64encode(f"{auth_user}:{auth_pass}".encode("utf-8")).decode("ascii")
        expected_auth = f"Basic {token}"

    class ReconHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")

        def _check_auth(self) -> bool:
            if not expected_auth:
                return True
            got = self.headers.get("Authorization", "")
            if hmac.compare_digest(got, expected_auth):
                return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="RECONX"')
            self.send_header("Content-Length", "0")
            self._send_security_headers()
            self.end_headers()
            return False

        def _send_json(self, data: Any, status: int = 200) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _send_file(self, path: Path, content_type: str) -> None:
            if not path.is_file():
                self.send_error(404, "Not found")
                return
            raw = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/healthz":
                self._send_json({"status": "ok", "version": reconx.VERSION})
                return

            if not self._check_auth():
                return

            if parsed.path in ("/", "/index.html"):
                self._send_file(UI_DIR / "index.html", "text/html; charset=utf-8")
            elif parsed.path == "/api/demo":
                self._send_json(build_demo_graph())
            elif parsed.path == "/api/runs":
                self._send_json({"runs": list_runs(out_base)})
            elif parsed.path == "/api/tools":
                self._send_json({"tools": {k: bool(v) for k, v in reconx.which_tools().items()}})
            elif parsed.path == "/api/status":
                with SCAN_LOCK:
                    self._send_json(dict(SCAN_STATE))
            elif parsed.path == "/api/graph":
                run_id = (qs.get("run") or [""])[0]
                if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
                    self._send_json({"error": "invalid run id"}, 400)
                    return
                run_dir = out_base / run_id
                if not run_dir.is_dir():
                    self._send_json({"error": "run not found"}, 404)
                    return
                self._send_json(build_graph_from_run(run_dir))
            else:
                self.send_error(404, "Not found")

        def do_POST(self) -> None:
            if not self._check_auth():
                return

            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/api/scan":
                self.send_error(404, "Not found")
                return

            length = int(self.headers.get("Content-Length", "0"))
            if length > 65536:
                self._send_json({"error": "payload too large"}, 413)
                return
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                payload = json.loads(body) if body else {}
            except json.JSONDecodeError:
                self._send_json({"error": "invalid JSON"}, 400)
                return

            domain = reconx.normalize_domain(str(payload.get("domain", "")))
            if not domain:
                self._send_json({"error": "valid domain required"}, 400)
                return

            rate_limit = max(1, min(200, int(payload.get("rate_limit", 40))))
            use_amass = bool(payload.get("amass", False))
            mode = str(payload.get("mode", "standard")).lower()
            if mode not in ("passive", "standard", "deep"):
                mode = "standard"

            with SCAN_LOCK:
                if SCAN_STATE["running"]:
                    self._send_json({"error": "a scan is already running"}, 409)
                    return
                SCAN_STATE.update(
                    {
                        "running": True,
                        "domain": domain,
                        "stage": "starting",
                        "log": [],
                        "run_id": None,
                        "graph_version": 0,
                        "error": None,
                    }
                )

            t = threading.Thread(
                target=_run_scan_worker,
                args=(domain, out_base, rate_limit, use_amass, mode),
                daemon=True,
            )
            t.start()
            self._send_json({"status": "started", "domain": domain}, 202)

    return ReconHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="reconx Web UI topology server")
    parser.add_argument(
        "--host",
        default=os.environ.get("RECONX_HOST", "127.0.0.1"),
        help="Bind address (default: env RECONX_HOST or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("RECONX_PORT", "8088")),
        help="Bind port (default: env RECONX_PORT or 8088)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=os.environ.get("RECONX_OUTPUT", "recon_out"),
        help="Recon output folder (default: env RECONX_OUTPUT or recon_out)",
    )
    parser.add_argument(
        "--auth-user",
        default=os.environ.get("RECONX_USER"),
        help="Optional HTTP Basic Auth username (or env RECONX_USER)",
    )
    parser.add_argument(
        "--auth-pass",
        default=os.environ.get("RECONX_PASS"),
        help="Optional HTTP Basic Auth password (or env RECONX_PASS)",
    )
    args = parser.parse_args()

    out_base = Path(args.output).resolve()
    out_base.mkdir(parents=True, exist_ok=True)

    server = http.server.ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(out_base, args.auth_user, args.auth_pass),
    )

    def _shutdown(signum: int, frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown)

    auth_note = "Basic Auth ENABLED" if (args.auth_user and args.auth_pass) else "Auth disabled (localhost only recommended)"
    print(
        f"[+] reconx Web UI running at http://{args.host}:{args.port} | {auth_note} | output: {out_base}",
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        print("[*] reconx Web UI server stopped.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
