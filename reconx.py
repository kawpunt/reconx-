#!/usr/bin/env python3
"""
reconx.py - Modular Automated OSINT & Attack Surface Recon Tool for Kali Linux.

Zero external Python dependencies (Python 3.9+ stdlib only).
Pipeline stages:
  1. passive    - Passive enumeration (subfinder, assetfinder, findomain, amass, crt.sh, HackerTarget, OTX,
                  URLScan, DuckDuckGo/Bing/Google, optional Shodan/Censys/SecurityTrails/VirusTotal/GitHub keys)
  2. bruteforce - Active DNS brute-force with resolver rotation (puredns, shuffledns, gobuster, built-in)
  3. permute    - Permutation & alteration (alterx, gotator, built-in prefix/suffix/region/numeric generator)
  4. resolve    - DNS resolution & wildcard filtering (puredns, dnsx, built-in UDP resolver + wildcard A/CNAME check)
  5. http       - HTTP probing, visual recon (gowitness), deep fingerprinting (login panels, API specs, GraphQL,
                  gateway/WAF headers, TLS, security headers, JS routes) & role classification
  6. urls       - Passive archived URL & API route collection (gau, waybackurls)
  7. vuln       - Automated vulnerability discovery (nuclei templates, nikto)
  8. exploit    - Exploit verification on parameterized URLs (sqlmap, dalfox)
  9. report     - Markdown + JSON summary report
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

VERSION = "3.0.0"

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

DATA_DIR = Path(os.environ.get("RECONX_DATA_DIR", Path.home() / ".local" / "share" / "reconx"))

RESOLVERS_URL = "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt"
WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"

DEFAULT_WORDLIST_CANDIDATES = [
    str(DATA_DIR / "wordlist.txt"),
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/amass/wordlists/subdomains-top1mil-5000.txt",
]

DEFAULT_RESOLVERS_CANDIDATES = [
    str(DATA_DIR / "resolvers.txt"),
    "/usr/share/seclists/Miscellaneous/dns-resolvers.txt",
]

BUILTIN_MINI_WORDS = [
    "www", "api", "app", "admin", "portal", "login", "auth", "sso", "oauth",
    "dev", "staging", "test", "uat", "beta", "internal", "vpn", "mail", "webmail",
    "cdn", "static", "assets", "media", "img", "docs", "swagger", "graphql",
    "gateway", "gw", "proxy", "edge", "ws", "socket", "status", "monitor",
    "grafana", "kibana", "jenkins", "git", "gitlab", "ci", "db", "backup",
]

PERMUTE_PREFIXES = ["dev", "stage", "staging", "test", "uat", "api", "v1", "v2", "internal", "admin", "beta", "demo", "old", "new", "backup", "preprod", "prod", "qa", "sandbox", "preview"]
PERMUTE_SUFFIXES = ["dev", "stage", "test", "uat", "api", "admin", "internal", "beta", "backup", "old", "new", "v1", "v2", "preprod", "qa"]
PERMUTE_REGIONS = ["us", "eu", "ap", "us-east", "us-west", "eu-west", "ap-south", "ap-southeast", "us-east-1", "eu-west-1", "ap-southeast-1", "sg", "jp", "th", "uk", "de", "au", "in", "cn", "br"]
PERMUTE_NUMERIC = ["1", "2", "3", "01", "02", "10", "20"]

LOGIN_PATHS = [
    "/login", "/signin", "/sign-in", "/auth/login", "/account/login", "/user/login",
    "/admin/login", "/administrator", "/wp-login.php", "/wp-admin/", "/sso", "/oauth/authorize",
    "/.well-known/openid-configuration", "/cas/login", "/session/new", "/users/sign_in",
]
API_SPEC_PATHS = [
    "/swagger.json", "/openapi.json", "/v3/api-docs", "/api-docs", "/swagger/v1/swagger.json",
    "/api/swagger.json", "/api/openapi.json", "/docs", "/redoc", "/graphql", "/api/graphql",
]
GATEWAY_HEADER_RE = re.compile(
    r"^(x-kong-|x-envoy-|x-amzn-|x-amz-apigw-|x-apigee-|x-ratelimit-|x-forwarded-|x-azure-ref|x-msedge-ref|via$|x-cache)",
    re.I,
)
GATEWAY_BANNER_RE = re.compile(r"(kong|envoy|traefik|nginx-ingress|apigee|api gateway|ambassador|haproxy|istio)", re.I)
WAF_SIGNATURES = {
    "cloudflare": re.compile(r"(cloudflare|cf-ray|__cf_bm)", re.I),
    "akamai": re.compile(r"(akamai|ak-bmsc|akamai-ghost)", re.I),
    "imperva": re.compile(r"(imperva|incapsula|visid_incap)", re.I),
    "aws-waf": re.compile(r"(awswaf|aws-waf|x-amzn-waf)", re.I),
    "f5-bigip": re.compile(r"(big-?ip|bigipserver|tsxxxx)", re.I),
    "sucuri": re.compile(r"(sucuri|x-sucuri)", re.I),
    "fastly": re.compile(r"(fastly|x-served-by|x-fastly)", re.I),
    "azure-frontdoor": re.compile(r"(azurefd|frontdoor|x-azure-ref)", re.I),
}
SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
MAX_PERMUTATIONS = 8000

TOOL_REGISTRY: Dict[str, Dict[str, str]] = {
    "subfinder": {
        "stage": "passive",
        "install": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    },
    "assetfinder": {
        "stage": "passive",
        "install": "go install -v github.com/tomnomnom/assetfinder@latest",
    },
    "amass": {
        "stage": "passive",
        "install": "sudo apt install -y amass",
    },
    "findomain": {
        "stage": "passive",
        "install": "sudo apt install -y findomain",
    },
    "puredns": {
        "stage": "bruteforce",
        "install": "go install -v github.com/d3mondev/puredns/v2@latest",
    },
    "shuffledns": {
        "stage": "bruteforce",
        "install": "go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest",
    },
    "gobuster": {
        "stage": "bruteforce",
        "install": "sudo apt install -y gobuster",
    },
    "alterx": {
        "stage": "permute",
        "install": "go install -v github.com/projectdiscovery/alterx/cmd/alterx@latest",
    },
    "dnsgen": {
        "stage": "permute",
        "install": "pipx install dnsgen",
    },
    "gotator": {
        "stage": "permute",
        "install": "go install -v github.com/Josue87/gotator@latest",
    },
    "dnsx": {
        "stage": "resolve",
        "install": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    },
    "massdns": {
        "stage": "resolve",
        "install": "sudo apt install -y massdns",
    },
    "httpx": {
        "stage": "http",
        "install": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    },
    "gowitness": {
        "stage": "visual",
        "install": "go install -v github.com/sensepost/gowitness@latest",
    },
    "gau": {
        "stage": "urls",
        "install": "go install -v github.com/lc/gau/v2/cmd/gau@latest",
    },
    "waybackurls": {
        "stage": "urls",
        "install": "go install -v github.com/tomnomnom/waybackurls@latest",
    },
    "nuclei": {
        "stage": "vuln",
        "install": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && nuclei -update-templates",
    },
    "nikto": {
        "stage": "vuln",
        "install": "sudo apt install -y nikto",
    },
    "sqlmap": {
        "stage": "exploit",
        "install": "sudo apt install -y sqlmap",
    },
    "dalfox": {
        "stage": "exploit",
        "install": "go install -v github.com/hahwul/dalfox/v2@latest",
    },
}

STOP_EVENT = threading.Event()


def _handle_sigint(signum: int, frame: object) -> None:
    STOP_EVENT.set()
    print("\n[!] Interrupt received — finishing active tasks and saving partial results...", file=sys.stderr)


def log(msg: str, level: str = "*") -> None:
    ts = dt.datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


def normalize_domain(raw: str) -> Optional[str]:
    host = raw.strip().lower()
    if not host:
        return None
    if "://" in host:
        host = urllib.parse.urlparse(host).hostname or ""
    host = host.lstrip("*.").rstrip(".")
    if ":" in host:
        host = host.split(":", 1)[0]
    if DOMAIN_RE.match(host):
        return host
    return None


def in_scope(host: str, root_domain: str, exclude_patterns: List[re.Pattern[str]]) -> bool:
    if host != root_domain and not host.endswith("." + root_domain):
        return False
    for pat in exclude_patterns:
        if pat.search(host):
            return False
    return True


# ---------------------------------------------------------------------------
# Raw DNS client (stdlib UDP/TCP, resolver rotation, no system-resolver dependency)
# ---------------------------------------------------------------------------

def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii", "replace")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _build_query(name: str, qtype: int, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    end = offset
    hops = 0
    while True:
        if offset >= len(data) or hops > 64:
            raise ValueError("truncated DNS name")
        ln = data[offset]
        if ln == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if ln & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated pointer")
            ptr = struct.unpack(">H", data[offset : offset + 2])[0] & 0x3FFF
            offset += 2
            if not jumped:
                end = offset
            jumped = True
            hops += 1
            offset = ptr
            continue
        labels.append(data[offset + 1 : offset + 1 + ln].decode("ascii", "replace"))
        offset += 1 + ln
        if not jumped:
            end = offset
    return ".".join(labels), end


def _parse_dns(data: bytes, qid: int) -> Tuple[int, List[Tuple[int, str]]]:
    if len(data) < 12:
        raise ValueError("short DNS response")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        raise ValueError("DNS id mismatch")
    rcode = flags & 0x000F
    off = 12
    for _ in range(qd):
        _, off = _read_name(data, off)
        off += 4
    answers: List[Tuple[int, str]] = []
    for _ in range(an):
        _, off = _read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off : off + 10])
        off += 10
        rdata = data[off : off + rdlen]
        off += rdlen
        try:
            if rtype == 1:
                val = socket.inet_ntoa(rdata)
            elif rtype == 28:
                val = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (2, 5):
                val = _read_name(data, off - rdlen)[0]
            elif rtype == 15:
                pref = struct.unpack(">H", rdata[:2])[0]
                val = f"{pref} {_read_name(data, off - rdlen + 2)[0]}"
            elif rtype == 16:
                parts: List[str] = []
                i = 0
                while i < len(rdata):
                    ln = rdata[i]
                    parts.append(rdata[i + 1 : i + 1 + ln].decode("utf-8", "replace"))
                    i += 1 + ln
                val = "".join(parts)
            else:
                val = rdata.hex()
        except (OSError, struct.error, ValueError):
            continue
        answers.append((rtype, val))
    return rcode, answers


def dns_query(host: str, qtype: int, resolver: str, timeout: float = 3.0) -> Tuple[int, List[Tuple[int, str]]]:
    qid = secrets.randbits(16)
    packet = _build_query(host, qtype, qid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (resolver, 53))
        data, _ = sock.recvfrom(4096)
    return _parse_dns(data, qid)


def load_resolvers(path: Optional[Path]) -> List[str]:
    if not path or not path.is_file():
        return []
    out: List[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host = line.split(":")[0].split("#")[0].strip()
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            out.append(host)
    return out


def resolve_host(
    host: str,
    resolvers: List[str],
    wildcard_ips: Set[str],
    wildcard_cnames: Set[str],
    timeout: float = 3.0,
) -> Optional[Dict[str, Any]]:
    """Resolve A/AAAA/CNAME through rotating resolvers; drop wildcard-only answers."""
    if STOP_EVENT.is_set():
        return None
    ips: Set[str] = set()
    cnames: Set[str] = set()
    answered = False
    for qname, qtype in (("A", 1), ("AAAA", 28), ("CNAME", 5)):
        for resolver in resolvers:
            try:
                rcode, answers = dns_query(host, qtype, resolver, timeout)
            except (OSError, ValueError, socket.timeout):
                continue
            if rcode == 3:
                return None
            answered = True
            for rtype, val in answers:
                if rtype == 1:
                    ips.add(val)
                elif rtype == 28:
                    ips.add(val)
                elif rtype == 5:
                    cnames.add(val.rstrip("."))
            if ips or cnames:
                break
    if not answered:
        return None
    if wildcard_cnames and cnames and cnames.issubset(wildcard_cnames):
        return None
    if wildcard_ips and ips and ips.issubset(wildcard_ips):
        return None
    if not ips and not cnames:
        return None
    return {"host": host, "a": sorted(ips), "cname": sorted(cnames)}


def _resolve_batch(
    hosts: Iterable[str],
    resolvers: List[str],
    threads: int,
    wildcard_ips: Set[str],
    wildcard_cnames: Set[str],
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []

    def _one(host: str) -> Optional[Dict[str, Any]]:
        return resolve_host(host, resolvers, wildcard_ips, wildcard_cnames)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
        for rec in pool.map(_one, hosts):
            if rec:
                results.append(rec)
    return results


def _find_pd_httpx() -> Optional[str]:
    """Locate ProjectDiscovery httpx, avoiding collision with Python's httpx CLI."""
    candidates: List[str] = []
    go_bin = Path.home() / "go" / "bin" / ("httpx.exe" if os.name == "nt" else "httpx")
    if go_bin.is_file():
        candidates.append(str(go_bin))
    found = shutil.which("httpx")
    if found and found not in candidates:
        candidates.append(found)
    for cand in candidates:
        try:
            proc = subprocess.run([cand, "-version"], capture_output=True, text=True, timeout=5, check=False)
            combined = (proc.stdout + "\n" + proc.stderr).lower()
            if "projectdiscovery" in combined or "current version" in combined:
                return cand
        except OSError:
            continue
    return None


def which_tools() -> Dict[str, Optional[str]]:
    resolved: Dict[str, Optional[str]] = {}
    for name in TOOL_REGISTRY:
        if name == "httpx":
            resolved[name] = _find_pd_httpx()
        else:
            go_cand = Path.home() / "go" / "bin" / (f"{name}.exe" if os.name == "nt" else name)
            resolved[name] = str(go_cand) if go_cand.is_file() else shutil.which(name)
    return resolved


def run_cmd(cmd: List[str], timeout: int, stdin_data: Optional[str] = None) -> Tuple[int, str, str]:
    if STOP_EVENT.is_set():
        return -1, "", "aborted"
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -2, "", f"timed out after {timeout}s"
    except FileNotFoundError:
        return -3, "", f"binary not found: {cmd[0]}"
    except OSError as exc:
        return -4, "", str(exc)


def _http_get_text(url: str, timeout: int, headers: Optional[Dict[str, str]] = None) -> Optional[str]:
    hdrs = {"User-Agent": f"reconx/{VERSION} (authorized-osint)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def update_wordlists() -> int:
    """Download fresh public DNS resolvers and SecLists top-5k DNS wordlist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    ok = True
    for label, url, dest in [
        ("resolvers", RESOLVERS_URL, DATA_DIR / "resolvers.txt"),
        ("wordlist", WORDLIST_URL, DATA_DIR / "wordlist.txt"),
    ]:
        log(f"Downloading {label} from {url} ...")
        data = _http_get_text(url, timeout=30)
        if data and len(data.splitlines()) > 10:
            dest.write_text(data, encoding="utf-8")
            log(f"Saved {len(data.splitlines())} lines to {dest}", "+")
        else:
            log(f"Failed to download {label}", "!")
            ok = False
    return 0 if ok else 1


def find_wordlist(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    for cand in DEFAULT_WORDLIST_CANDIDATES:
        p = Path(cand)
        if p.is_file():
            return p
    return None


def find_resolvers(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    for cand in DEFAULT_RESOLVERS_CANDIDATES:
        p = Path(cand)
        if p.is_file():
            return p
    return None


# ---------------------------------------------------------------------------
# Stage 1: Passive Enumeration + Web / Search Engine APIs
# ---------------------------------------------------------------------------

def fetch_crtsh(domain: str, timeout: int) -> Set[str]:
    found: Set[str] = set()
    raw = _http_get_text(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", min(timeout, 30))
    if not raw:
        return found
    try:
        for item in json.loads(raw):
            for line in str(item.get("name_value", "")).splitlines():
                norm = normalize_domain(line)
                if norm:
                    found.add(norm)
    except json.JSONDecodeError:
        pass
    return found


def fetch_hackertarget(domain: str, timeout: int) -> Set[str]:
    found: Set[str] = set()
    raw = _http_get_text(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", min(timeout, 20))
    if not raw or "error" in raw.lower()[:40]:
        return found
    for line in raw.splitlines():
        host = line.split(",", 1)[0]
        norm = normalize_domain(host)
        if norm:
            found.add(norm)
    return found


def fetch_otx(domain: str, timeout: int) -> Set[str]:
    found: Set[str] = set()
    raw = _http_get_text(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns",
        min(timeout, 25),
    )
    if not raw:
        return found
    try:
        data = json.loads(raw)
        for rec in data.get("passive_dns", []):
            norm = normalize_domain(str(rec.get("hostname", "")))
            if norm:
                found.add(norm)
    except json.JSONDecodeError:
        pass
    return found


def fetch_urlscan(domain: str, timeout: int) -> Set[str]:
    found: Set[str] = set()
    raw = _http_get_text(
        f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=100",
        min(timeout, 25),
    )
    if not raw:
        return found
    try:
        data = json.loads(raw)
        for item in data.get("results", []):
            page = item.get("page", {})
            for key in ("domain", "apexDomain"):
                norm = normalize_domain(str(page.get(key, "")))
                if norm:
                    found.add(norm)
    except json.JSONDecodeError:
        pass
    return found


def _extract_hosts(text: str, domain: str) -> Set[str]:
    """Pull in-scope hostnames out of arbitrary HTML/JSON text."""
    found: Set[str] = set()
    pattern = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + re.escape(domain), re.I)
    for match in pattern.finditer(text):
        norm = normalize_domain(match.group(0))
        if norm and (norm == domain or norm.endswith("." + domain)):
            found.add(norm)
    return found


def fetch_search_engines(domain: str, timeout: int) -> Dict[str, Set[str]]:
    """Scrape search engines for indexed hosts (no key), plus Brave API when keyed."""
    out: Dict[str, Set[str]] = {}
    q = urllib.parse.quote(f"site:{domain}")
    sources = {
        "duckduckgo": f"https://html.duckduckgo.com/html/?q={q}",
        "bing": f"https://www.bing.com/search?q={q}&count=50",
        "google": f"https://www.google.com/search?q={q}&num=100",
    }
    for name, url in sources.items():
        raw = _http_get_text(url, min(timeout, 20), headers={"Accept-Language": "en-US,en;q=0.9"})
        if not raw:
            log(f"  {name}: no response (blocked or empty)", "!")
            continue
        hits = _extract_hosts(raw, domain)
        out[name] = hits
        log(f"  {name}: {len(hits)} in-scope", "+")

    brave_key = os.environ.get("BRAVE_API_KEY")
    if brave_key:
        raw = _http_get_text(
            f"https://api.search.brave.com/res/v1/web/search?q={q}&count=50",
            min(timeout, 20),
            headers={"X-Subscription-Token": brave_key, "Accept": "application/json"},
        )
        if raw:
            out["brave"] = _extract_hosts(raw, domain)
    return out


def fetch_optional_api_keys(domain: str, timeout: int) -> Dict[str, Set[str]]:
    """Query optional paid/free API keys if configured in environment."""
    out: Dict[str, Set[str]] = {}
    sh_key = os.environ.get("SHODAN_API_KEY")
    if sh_key:
        raw = _http_get_text(
            f"https://api.shodan.io/dns/domain/{urllib.parse.quote(domain)}?key={urllib.parse.quote(sh_key)}",
            min(timeout, 20),
        )
        if raw:
            try:
                subs = json.loads(raw).get("subdomains", [])
                out["shodan"] = {f"{s}.{domain}".lower() for s in subs if s}
            except json.JSONDecodeError:
                pass

    cen_id = os.environ.get("CENSYS_API_ID")
    cen_secret = os.environ.get("CENSYS_API_SECRET")
    if cen_id and cen_secret:
        import base64 as _b64

        token = _b64.b64encode(f"{cen_id}:{cen_secret}".encode()).decode()
        raw = _http_get_text(
            f"https://search.censys.io/api/v2/hosts/search?q=names%3A{urllib.parse.quote(domain)}&per_page=100",
            min(timeout, 20),
            headers={"Authorization": f"Basic {token}"},
        )
        if raw:
            out["censys"] = _extract_hosts(raw, domain)

    gh_token = os.environ.get("GITHUB_TOKEN")
    if gh_token:
        raw = _http_get_text(
            f"https://api.github.com/search/code?q=%22{urllib.parse.quote(domain)}%22&per_page=50",
            min(timeout, 20),
            headers={"Authorization": f"Bearer {gh_token}", "Accept": "application/vnd.github+json"},
        )
        if raw:
            out["github_code"] = _extract_hosts(raw, domain)

    st_key = os.environ.get("SECURITYTRAILS_API_KEY")
    if st_key:
        raw = _http_get_text(
            f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(domain)}/subdomains",
            min(timeout, 20),
            headers={"APIKEY": st_key},
        )
        if raw:
            try:
                subs = json.loads(raw).get("subdomains", [])
                out["securitytrails"] = {f"{s}.{domain}".lower() for s in subs if s}
            except json.JSONDecodeError:
                pass

    vt_key = os.environ.get("VT_API_KEY")
    if vt_key:
        raw = _http_get_text(
            f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain)}/subdomains?limit=40",
            min(timeout, 20),
            headers={"x-apikey": vt_key},
        )
        if raw:
            try:
                items = json.loads(raw).get("data", [])
                out["virustotal"] = {
                    norm for it in items if (norm := normalize_domain(str(it.get("id", ""))))
                }
            except json.JSONDecodeError:
                pass
    return out


def stage_passive(
    domain: str,
    tools: Dict[str, Optional[str]],
    exclude_patterns: List[re.Pattern[str]],
    timeout: int,
    use_amass: bool,
    out_dir: Path,
    use_search: bool = True,
) -> Set[str]:
    log(f"Stage 1/9: Passive enumeration, Web APIs & search engines for {domain}")
    tasks: Dict[str, List[str]] = {}
    if tools.get("subfinder"):
        tasks["subfinder"] = [str(tools["subfinder"]), "-d", domain, "-all", "-silent"]
    if tools.get("assetfinder"):
        tasks["assetfinder"] = [str(tools["assetfinder"]), "--subs-only", domain]
    if tools.get("findomain"):
        tasks["findomain"] = [str(tools["findomain"]), "-t", domain, "-q"]
    if use_amass and tools.get("amass"):
        tasks["amass"] = [str(tools["amass"]), "enum", "-passive", "-d", domain, "-silent"]

    per_source: Dict[str, Set[str]] = {}

    def _run_bin(name: str, cmd: List[str]) -> Tuple[str, Set[str]]:
        rc, stdout, stderr = run_cmd(cmd, timeout=timeout)
        hits: Set[str] = set()
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    hits.add(norm)
        else:
            log(f"{name} exited {rc}: {stderr.strip()[:140]}", "!")
        return name, hits

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, len(tasks) + 4)) as pool:
        bin_futs = [pool.submit(_run_bin, n, c) for n, c in tasks.items()]
        api_futs = {
            "crt.sh": pool.submit(fetch_crtsh, domain, timeout),
            "hackertarget": pool.submit(fetch_hackertarget, domain, timeout),
            "alienvault_otx": pool.submit(fetch_otx, domain, timeout),
            "urlscan.io": pool.submit(fetch_urlscan, domain, timeout),
        }
        key_fut = pool.submit(fetch_optional_api_keys, domain, timeout)
        search_fut = pool.submit(fetch_search_engines, domain, timeout) if use_search else None

        for fut in concurrent.futures.as_completed(bin_futs):
            name, hits = fut.result()
            per_source[name] = hits
            log(f"  {name}: {len(hits)} in-scope", "+")

        for name, fut in api_futs.items():
            raw_hits = fut.result()
            scoped = {h for h in raw_hits if in_scope(h, domain, exclude_patterns)}
            per_source[name] = scoped
            log(f"  {name}: {len(scoped)} in-scope", "+")

        for name, raw_hits in key_fut.result().items():
            scoped = {h for h in raw_hits if in_scope(h, domain, exclude_patterns)}
            per_source[name] = scoped
            log(f"  {name}: {len(scoped)} in-scope", "+")

        if search_fut:
            for name, raw_hits in search_fut.result().items():
                scoped = {h for h in raw_hits if in_scope(h, domain, exclude_patterns)}
                per_source[name] = scoped
                log(f"  {name}: {len(scoped)} in-scope", "+")

    merged: Set[str] = {domain}
    for hits in per_source.values():
        merged.update(hits)

    (out_dir / "subdomains_passive.txt").write_text("\n".join(sorted(merged)) + "\n", encoding="utf-8")
    (out_dir / "passive_sources.json").write_text(
        json.dumps({k: len(v) for k, v in per_source.items()}, indent=2) + "\n",
        encoding="utf-8",
    )
    log(f"Passive stage complete: {len(merged)} unique hosts")
    return merged


# ---------------------------------------------------------------------------
# Stage 2: Active Enumeration / DNS Brute-force
# ---------------------------------------------------------------------------

def stage_bruteforce(
    domain: str,
    tools: Dict[str, Optional[str]],
    exclude_patterns: List[re.Pattern[str]],
    wordlist_path: Optional[Path],
    resolvers_path: Optional[Path],
    threads: int,
    timeout: int,
    out_dir: Path,
) -> Set[str]:
    log(f"Stage 2/9: Active DNS brute-force for {domain}")
    hits: Set[str] = set()

    if wordlist_path and tools.get("puredns") and resolvers_path:
        cmd = [
            str(tools["puredns"]),
            "bruteforce",
            str(wordlist_path),
            domain,
            "-r",
            str(resolvers_path),
            "-q",
        ]
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 240))
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    hits.add(norm)
        else:
            log(f"puredns bruteforce exited {rc}: {stderr.strip()[:140]}", "!")
    elif wordlist_path and tools.get("shuffledns") and resolvers_path:
        cmd = [
            str(tools["shuffledns"]),
            "-d",
            domain,
            "-w",
            str(wordlist_path),
            "-r",
            str(resolvers_path),
            "-mode",
            "bruteforce",
            "-silent",
        ]
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 240))
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    hits.add(norm)
        else:
            log(f"shuffledns exited {rc}: {stderr.strip()[:140]}", "!")
    elif wordlist_path and tools.get("gobuster"):
        cmd = [
            str(tools["gobuster"]),
            "dns",
            "-d",
            domain,
            "-w",
            str(wordlist_path),
            "-t",
            str(threads),
            "-q",
            "--no-error",
        ]
        if resolvers_path:
            cmd += ["-r", str(resolvers_path)]
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 240))
        if rc == 0:
            for line in stdout.splitlines():
                cand = line.replace("Found:", "").strip()
                norm = normalize_domain(cand)
                if norm and in_scope(norm, domain, exclude_patterns):
                    hits.add(norm)
        else:
            log(f"gobuster exited {rc}: {stderr.strip()[:140]}", "!")
    else:
        words = BUILTIN_MINI_WORDS
        if wordlist_path:
            words = [
                w.strip()
                for w in wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines()[:20000]
                if w.strip() and not w.startswith("#")
            ]
        resolvers = load_resolvers(resolvers_path)
        wildcard_ips, wildcard_cnames = detect_wildcards(domain, resolvers, timeout=min(timeout, 4))
        if wildcard_ips or wildcard_cnames:
            log(f"Wildcard DNS detected ({len(wildcard_ips)} IPs) — filtering brute-force hits", "!")
        candidates = [f"{w}.{domain}" for w in words]
        log(
            f"No puredns/shuffledns/gobuster found — built-in DNS brute-force "
            f"({len(candidates)} candidates, {len(resolvers) or 'system'} resolvers, {threads} threads)",
            "!",
        )

        done = 0
        lock = threading.Lock()

        def _probe(h: str) -> Optional[str]:
            nonlocal done
            if STOP_EVENT.is_set():
                return None
            if resolvers:
                rec = resolve_host(h, resolvers, wildcard_ips, wildcard_cnames)
                found = h if rec else None
            else:
                try:
                    socket.getaddrinfo(h, None)
                    found = h
                except OSError:
                    found = None
            with lock:
                done += 1
                if done % 1000 == 0:
                    log(f"  brute-force progress: {done}/{len(candidates)} ({len(hits)} hits)")
            return found

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            for res in pool.map(_probe, candidates):
                if res and in_scope(res, domain, exclude_patterns):
                    hits.add(res)

    (out_dir / "subdomains_bruteforce.txt").write_text("\n".join(sorted(hits)) + ("\n" if hits else ""), encoding="utf-8")
    log(f"Active brute-force complete: {len(hits)} candidates found")
    return hits


# ---------------------------------------------------------------------------
# Stage 3: Permutation & Alteration
# ---------------------------------------------------------------------------

def stage_permute(
    domain: str,
    known_hosts: Set[str],
    tools: Dict[str, Optional[str]],
    exclude_patterns: List[re.Pattern[str]],
    timeout: int,
    out_dir: Path,
) -> Set[str]:
    log(f"Stage 3/9: Permutation & alteration from {len(known_hosts)} seed hosts")
    candidates: Set[str] = set()
    seed_list = sorted(known_hosts)[:200]
    seed_stdin = "\n".join(seed_list) + "\n"

    if tools.get("alterx"):
        rc, stdout, stderr = run_cmd([str(tools["alterx"]), "-silent"], timeout=timeout, stdin_data=seed_stdin)
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)
        else:
            log(f"alterx exited {rc}: {stderr.strip()[:140]}", "!")
    elif tools.get("gotator"):
        seed_file = out_dir / "_permute_seeds.txt"
        seed_file.write_text(seed_stdin, encoding="utf-8")
        rc, stdout, stderr = run_cmd(
            [str(tools["gotator"]), "-sub", str(seed_file), "-depth", "1", "-silent"],
            timeout=timeout,
        )
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)
    # Built-in generator always runs: tools alone miss suffix/region/numeric patterns.
    for h in seed_list:
        if h == domain:
            continue
        sub_part = h[: -(len(domain) + 1)]
        labels = sub_part.split(".")
        first_label = labels[0]
        for pfx in PERMUTE_PREFIXES:
            for cand in (
                f"{pfx}-{first_label}.{domain}",
                f"{first_label}-{pfx}.{domain}",
                f"{pfx}.{sub_part}.{domain}",
            ):
                norm = normalize_domain(cand)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)
        for sfx in PERMUTE_SUFFIXES:
            for cand in (f"{first_label}-{sfx}.{domain}", f"{first_label}{sfx}.{domain}"):
                norm = normalize_domain(cand)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)
        for region in PERMUTE_REGIONS:
            for cand in (f"{first_label}-{region}.{domain}", f"{region}-{first_label}.{domain}"):
                norm = normalize_domain(cand)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)
        for num in PERMUTE_NUMERIC:
            for cand in (f"{first_label}{num}.{domain}", f"{first_label}-{num}.{domain}"):
                norm = normalize_domain(cand)
                if norm and in_scope(norm, domain, exclude_patterns):
                    candidates.add(norm)

    candidates -= known_hosts
    # Cap permutations before DNS resolution so huge wordlists don't stall
    capped = set(sorted(candidates)[:MAX_PERMUTATIONS])
    (out_dir / "subdomains_permutations.txt").write_text(
        "\n".join(sorted(capped)) + ("\n" if capped else ""),
        encoding="utf-8",
    )
    log(f"Permutation stage generated {len(capped)} new candidate hosts")
    return capped


# ---------------------------------------------------------------------------
# Stage 4: DNS Resolution & Wildcard Filtering
# ---------------------------------------------------------------------------

def detect_wildcards(
    domain: str, resolvers: List[str], timeout: float = 3.0
) -> Tuple[Set[str], Set[str]]:
    """Probe random non-existent labels to learn wildcard A/AAAA IPs and wildcard CNAME targets."""
    wildcard_ips: Set[str] = set()
    wildcard_cnames: Set[str] = set()
    for _ in range(3):
        probe = f"rx-wc-{secrets.token_hex(6)}.{domain}"
        if resolvers:
            for qtype in (1, 28, 5):
                for resolver in resolvers[:3]:
                    try:
                        _rcode, answers = dns_query(probe, qtype, resolver, timeout)
                    except (OSError, ValueError, socket.timeout):
                        continue
                    for rtype, val in answers:
                        if rtype in (1, 28):
                            wildcard_ips.add(val)
                        elif rtype == 5:
                            wildcard_cnames.add(val.rstrip("."))
                    if answers:
                        break
        else:
            try:
                for info in socket.getaddrinfo(probe, None):
                    wildcard_ips.add(info[4][0])
            except OSError:
                continue
    return wildcard_ips, wildcard_cnames


def _resolve_python(
    hosts: Iterable[str], threads: int, wildcard_ips: Set[str], wildcard_cnames: Set[str]
) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []

    def _lookup(host: str) -> Optional[Dict[str, Any]]:
        if STOP_EVENT.is_set():
            return None
        try:
            infos = socket.getaddrinfo(host, None)
            ips = sorted({info[4][0] for info in infos})
            if not ips:
                return None
            if wildcard_ips and set(ips).issubset(wildcard_ips):
                return None
            cnames: List[str] = []
            try:
                _name, aliases, _ips = socket.gethostbyname_ex(host)
                cnames = [a for a in aliases if a and a.lower() != host.lower()]
            except OSError:
                pass
            if wildcard_cnames and cnames and set(cnames).issubset(wildcard_cnames):
                return None
            return {"host": host, "a": ips, "cname": cnames}
        except OSError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for res in pool.map(_lookup, hosts):
            if res:
                results.append(res)
    return results


def stage_resolve(
    hosts: Set[str],
    tools: Dict[str, Optional[str]],
    resolvers_path: Optional[Path],
    threads: int,
    timeout: int,
    out_dir: Path,
    domain: str = "",
) -> List[Dict[str, Any]]:
    root = domain or (sorted(hosts)[0] if hosts else "")
    log(f"Stage 4/9: DNS resolution & wildcard filtering for {len(hosts)} hosts (root {root})")
    resolvers = load_resolvers(resolvers_path)
    wildcard_ips, wildcard_cnames = detect_wildcards(root, resolvers, timeout=min(timeout, 4))
    if wildcard_ips or wildcard_cnames:
        detail = ", ".join(sorted(wildcard_ips | wildcard_cnames))
        log(f"Wildcard DNS detected ({detail}) — filtering wildcard hits", "!")

    sorted_hosts = sorted(hosts)
    if tools.get("puredns") and resolvers_path:
        in_file = out_dir / "_all_candidates.txt"
        in_file.write_text("\n".join(sorted_hosts) + "\n", encoding="utf-8")
        rc, stdout, stderr = run_cmd(
            [str(tools["puredns"]), "resolve", str(in_file), "-r", str(resolvers_path), "-q"],
            timeout=max(timeout, 180),
        )
        if rc == 0 and stdout.strip():
            sorted_hosts = sorted({line.strip().lower() for line in stdout.splitlines() if line.strip()})
            log(f"puredns wildcard filter kept {len(sorted_hosts)} valid hosts", "+")

    resolved: List[Dict[str, Any]] = []
    if tools.get("dnsx"):
        cmd = [
            str(tools["dnsx"]),
            "-silent",
            "-a",
            "-aaaa",
            "-cname",
            "-resp",
            "-json",
            "-t",
            str(threads),
        ]
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 180), stdin_data="\n".join(sorted_hosts) + "\n")
        if rc == 0:
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ips = set(rec.get("a") or []) | set(rec.get("aaaa") or [])
                cnames = {str(c).rstrip(".") for c in (rec.get("cname") or [])}
                if wildcard_cnames and cnames and cnames.issubset(wildcard_cnames):
                    continue
                if wildcard_ips and ips and ips.issubset(wildcard_ips):
                    continue
                resolved.append(rec)
        else:
            log(f"dnsx failed ({rc}): {stderr.strip()[:140]}; using built-in resolver", "!")
            resolved = (
                _resolve_batch(sorted_hosts, resolvers, threads, wildcard_ips, wildcard_cnames)
                if resolvers
                else _resolve_python(sorted_hosts, threads, wildcard_ips, wildcard_cnames)
            )
    elif resolvers:
        log(f"dnsx not found; using built-in resolver with {len(resolvers)} resolvers", "!")
        resolved = _resolve_batch(sorted_hosts, resolvers, threads, wildcard_ips, wildcard_cnames)
    else:
        log("dnsx and resolvers missing; using system resolver", "!")
        resolved = _resolve_python(sorted_hosts, threads, wildcard_ips, wildcard_cnames)

    live_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
    (out_dir / "resolved.json").write_text(json.dumps(resolved, indent=2) + "\n", encoding="utf-8")
    (out_dir / "resolved.txt").write_text("\n".join(live_hosts) + ("\n" if live_hosts else ""), encoding="utf-8")
    log(f"DNS stage complete: {len(live_hosts)} verified hosts")
    return resolved


# ---------------------------------------------------------------------------
# Stage 5: HTTP Probing, Visual Recon & Endpoint Role Classification
# ---------------------------------------------------------------------------

def classify_endpoint(record: Dict[str, Any], host_urls: List[str]) -> Tuple[str, List[str]]:
    """Classify endpoint role from URL, title, headers and fingerprint evidence."""
    url = str(record.get("url", "")).lower()
    final_url = str(record.get("final_url", "")).lower()
    title = str(record.get("title", "")).lower()
    server = str(record.get("webserver", "")).lower()
    tech_str = " ".join(str(t).lower() for t in (record.get("tech") or []))
    status = int(record.get("status_code") or 0)
    fp = record.get("fingerprint") or {}
    combined = f"{url} {final_url} {title} {server} {tech_str}"

    signals: List[str] = []
    if fp.get("login_panels") or any(k in combined for k in ("login", "sign in", "signin", "auth", "sso", "oauth", "เข้าสู่ระบบ")):
        signals.append("Login / Auth")
    if fp.get("api_specs") or fp.get("graphql") or any(
        k in combined for k in ("swagger", "openapi", "graphql", "/api", "api.", "rest")
    ):
        signals.append("API / Gateway")
    if fp.get("gateway") or any(k in combined for k in ("gateway", "kong", "apigee", "envoy")):
        signals.append("API Gateway")
    if any(k in combined for k in ("admin", "dashboard", "console", "cpanel", "manage", "grafana", "kibana", "jenkins")):
        signals.append("Admin / Panel")
    if any(k in combined for k in ("dev.", "staging.", "test.", "uat.", "sandbox")):
        signals.append("Dev / Staging")
    if any(k in combined for k in ("mail.", "webmail", "roundcube", "zimbra", "exchange")):
        signals.append("Mail / Webmail")
    if fp.get("waf") or record.get("cdn") or any(
        k in combined for k in ("cloudflare", "akamai", "cloudfront", "fastly", "imperva")
    ):
        signals.append("CDN / WAF")
    if status in (401, 403):
        signals.append("Restricted")
    if status in (301, 302, 303, 307, 308):
        signals.append("Redirect")

    for u in host_urls:
        ul = u.lower()
        if any(k in ul for k in ("/api/", "/v1/", "/v2/", "/graphql", "/swagger")) and "API / Gateway" not in signals:
            signals.append("API Routes Found")
        if any(k in ul for k in ("/login", "/signin", "/oauth", "/auth")) and "Login / Auth" not in signals:
            signals.append("Login Route Found")
        if any(k in ul for k in ("/admin", "/dashboard")) and "Admin / Panel" not in signals:
            signals.append("Admin Route Found")

    primary = signals[0] if signals else "Public Web"
    return primary, signals


# ---------------------------------------------------------------------------
# Fingerprinting: headers, TLS, login panels, API specs, gateway/WAF, JS routes
# ---------------------------------------------------------------------------

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
FORM_ACTION_RE = re.compile(r"action=[\"']([^\"']*)[\"']", re.IGNORECASE)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
JS_ROUTE_RE = re.compile(r"[\"'](/(?:api|v\d|graphql|rest|internal|admin)[A-Za-z0-9_./?=&%-]{1,120})[\"']")
PASSWORD_RE = re.compile(r"type=[\"']password[\"']|name=[\"'](?:password|passwd|pass)[\"']", re.IGNORECASE)
TECH_HINTS = {
    "wordpress": re.compile(r"(wp-content|wp-includes|wp-json)", re.I),
    "laravel": re.compile(r"(laravel_session|XSRF-TOKEN)", re.I),
    "django": re.compile(r"(csrftoken|django)", re.I),
    "spring": re.compile(r"(jsessionid|whitelabel error)", re.I),
    "express": re.compile(r"(connect\.sid|x-powered-by: express)", re.I),
    "nextjs": re.compile(r"(__next_data__|/_next/)", re.I),
    "nuxt": re.compile(r"(__nuxt|_nuxt/)", re.I),
    "react": re.compile(r"(react|__react)", re.I),
    "angular": re.compile(r"(ng-version|angular)", re.I),
    "jquery": re.compile(r"(jquery)", re.I),
    "bootstrap": re.compile(r"(bootstrap)", re.I),
    "php": re.compile(r"(phpsessid|x-powered-by: php)", re.I),
    "aspnet": re.compile(r"(asp\.net|__viewstate|aspnet_sessionid)", re.I),
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())


def _fetch_raw(
    opener: urllib.request.OpenerDirector, url: str, timeout: int, max_bytes: int = 65536
) -> Optional[Dict[str, Any]]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"reconx/{VERSION} (authorized-recon)", "Accept": "*/*"},
    )
    try:
        with opener.open(req, timeout=min(timeout, 8)) as resp:
            body = resp.read(max_bytes).decode("utf-8", errors="ignore")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return {"status": resp.status, "headers": headers, "body": body, "length": len(body)}
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in (err.headers or {}).items()}
        try:
            body = err.read(max_bytes).decode("utf-8", errors="ignore")
        except OSError:
            body = ""
        return {"status": err.code, "headers": headers, "body": body, "length": len(body)}
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
        return None


def _tls_info(host: str, port: int, timeout: int) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=min(timeout, 6)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                info["version"] = tls.version()
                info["cipher"] = (tls.cipher() or ["?"])[0]
                if cert:
                    info["issuer"] = dict(x[0] for x in cert.get("issuer", ()) if x)
                    info["subject"] = dict(x[0] for x in cert.get("subject", ()) if x)
                    info["not_after"] = cert.get("notAfter", "")
                    info["san_count"] = len(cert.get("subjectAltName", ()))
                    info["self_signed"] = info.get("issuer") == info.get("subject")
    except (OSError, ssl.SSLError, ValueError):
        return info
    return info


def fingerprint_host(url: str, timeout: int) -> Dict[str, Any]:
    """Collect deep target detail: headers, TLS, login panels, API specs, gateway/WAF, JS routes."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    scheme = parsed.scheme or "http"
    base = f"{scheme}://{host}"
    fp: Dict[str, Any] = {
        "host": host,
        "login_panels": [],
        "api_specs": [],
        "graphql": False,
        "gateway": "",
        "waf": [],
        "tech_hints": [],
        "security_headers": {"present": [], "missing": [], "score": 0},
        "cookies": [],
        "js_endpoints": [],
        "forms": [],
        "robots_disallow": 0,
        "sitemap_urls": 0,
        "favicon_hash": "",
        "tls": {},
        "title": "",
    }
    if not host:
        return fp
    opener = _build_opener()

    root = _fetch_raw(opener, base + "/", timeout)
    if not root:
        return fp
    headers = root["headers"]
    body = root["body"]
    header_blob = " ".join(f"{k}: {v}" for k, v in headers.items())

    m = TITLE_RE.search(body)
    fp["title"] = " ".join(m.group(1).split())[:120] if m else ""

    for name in SECURITY_HEADERS:
        if name in headers:
            fp["security_headers"]["present"].append(name)
        else:
            fp["security_headers"]["missing"].append(name)
    fp["security_headers"]["score"] = round(
        100 * len(fp["security_headers"]["present"]) / len(SECURITY_HEADERS)
    )

    for cookie in headers.get("set-cookie", "").split("\n"):
        if not cookie:
            continue
        flags = [f for f in ("secure", "httponly", "samesite") if f in cookie.lower()]
        name = cookie.split("=", 1)[0].strip()
        if name:
            fp["cookies"].append({"name": name[:40], "flags": flags})

    for waf_name, pattern in WAF_SIGNATURES.items():
        if pattern.search(header_blob) or pattern.search(body[:4096]):
            fp["waf"].append(waf_name)

    for hname, hval in headers.items():
        if GATEWAY_HEADER_RE.search(hname):
            fp["gateway"] = hname
            break
    if not fp["gateway"]:
        banner = f"{headers.get('server', '')} {headers.get('x-powered-by', '')}"
        gm = GATEWAY_BANNER_RE.search(banner)
        if gm:
            fp["gateway"] = gm.group(1)

    for tech, pattern in TECH_HINTS.items():
        if pattern.search(header_blob) or pattern.search(body):
            fp["tech_hints"].append(tech)

    if PASSWORD_RE.search(body):
        fp["login_panels"].append(base + "/")
    for form in FORM_RE.findall(body)[:10]:
        action = FORM_ACTION_RE.search(form)
        method = re.search(r"method=[\"'](\w+)", form, re.I)
        inputs = [re.search(r"name=[\"']([^\"']+)", i) for i in INPUT_RE.findall(body)[:40]]
        names = [i.group(1) for i in inputs if i][:8]
        fp["forms"].append({"action": (action.group(1) if action else "")[:80], "method": (method.group(1) if method else "get").lower(), "inputs": names})

    for route in set(JS_ROUTE_RE.findall(body)):
        if len(fp["js_endpoints"]) < 40:
            fp["js_endpoints"].append(route)

    for path in LOGIN_PATHS:
        if STOP_EVENT.is_set():
            break
        res = _fetch_raw(opener, base + path, timeout, max_bytes=32768)
        if not res:
            continue
        if res["status"] in (200, 401, 403) and (
            PASSWORD_RE.search(res["body"]) or "login" in res["body"][:2048].lower()
        ):
            fp["login_panels"].append(base + path)
            if len(fp["login_panels"]) >= 5:
                break

    for path in API_SPEC_PATHS:
        if STOP_EVENT.is_set():
            break
        if path.endswith("graphql"):
            req = urllib.request.Request(
                base + path,
                data=b'{"query":"{__typename}"}',
                headers={"Content-Type": "application/json", "User-Agent": f"reconx/{VERSION}"},
            )
            try:
                with opener.open(req, timeout=min(timeout, 8)) as resp:
                    payload = resp.read(16384).decode("utf-8", errors="ignore")
                if '"data"' in payload and "__typename" in payload:
                    fp["graphql"] = True
                    fp["api_specs"].append(base + path)
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ssl.SSLError):
                pass
            continue
        res = _fetch_raw(opener, base + path, timeout, max_bytes=262144)
        if not res or res["status"] != 200:
            continue
        head = res["body"][:4096]
        if re.search(r'"(openapi|swagger)"\s*:', head) or '"paths"' in head:
            try:
                spec = json.loads(res["body"])
                paths = spec.get("paths") or {}
                fp["api_specs"].append(base + path)
                for p in list(paths)[:30]:
                    fp["js_endpoints"].append(p)
            except json.JSONDecodeError:
                fp["api_specs"].append(base + path)
        elif "swagger ui" in res["body"][:2048].lower() or "redoc" in res["body"][:2048].lower():
            fp["api_specs"].append(base + path)

    robots = _fetch_raw(opener, base + "/robots.txt", timeout, max_bytes=32768)
    if robots and robots["status"] == 200:
        fp["robots_disallow"] = len(re.findall(r"^disallow:", robots["body"], re.I | re.M))
        for route in re.findall(r"^disallow:\s*(\S+)", robots["body"], re.I | re.M)[:20]:
            if route.startswith("/"):
                fp["js_endpoints"].append(route)

    sitemap = _fetch_raw(opener, base + "/sitemap.xml", timeout, max_bytes=262144)
    if sitemap and sitemap["status"] == 200:
        fp["sitemap_urls"] = len(re.findall(r"<loc>", sitemap["body"]))

    favicon = _fetch_raw(opener, base + "/favicon.ico", timeout, max_bytes=65536)
    if favicon and favicon["status"] == 200 and favicon["body"]:
        fp["favicon_hash"] = hashlib.sha256(favicon["body"].encode("utf-8", "ignore")).hexdigest()[:32]

    if scheme == "https":
        fp["tls"] = _tls_info(host, parsed.port or 443, timeout)

    fp["js_endpoints"] = sorted(set(fp["js_endpoints"]))[:40]
    return fp


def _http_probe_python(hosts: List[str], threads: int, timeout: int) -> List[Dict[str, Any]]:
    """Built-in HTTP/HTTPS prober when ProjectDiscovery httpx is not installed."""
    results: List[Dict[str, Any]] = []
    title_re = TITLE_RE
    opener = _build_opener()

    def _probe_one(host: str) -> List[Dict[str, Any]]:
        found: List[Dict[str, Any]] = []
        for scheme in ("https", "http"):
            if STOP_EVENT.is_set():
                break
            url = f"{scheme}://{host}"
            req = urllib.request.Request(url, headers={"User-Agent": f"reconx/{VERSION}"})
            try:
                with opener.open(req, timeout=min(timeout, 8)) as resp:
                    body = resp.read(32768).decode("utf-8", errors="ignore")
                    m = title_re.search(body)
                    title = " ".join(m.group(1).split())[:80] if m else ""
                    found.append(
                        {
                            "url": url,
                            "input": host,
                            "status_code": resp.status,
                            "title": title,
                            "webserver": resp.headers.get("Server", ""),
                            "content_length": int(resp.headers.get("Content-Length") or len(body)),
                            "location": resp.headers.get("Location", ""),
                            "tech": [],
                        }
                    )
                    break
            except urllib.error.HTTPError as err:
                found.append(
                    {
                        "url": url,
                        "input": host,
                        "status_code": err.code,
                        "title": "",
                        "webserver": err.headers.get("Server", "") if err.headers else "",
                        "location": err.headers.get("Location", "") if err.headers else "",
                        "tech": [],
                    }
                )
                break
            except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
                continue
        return found

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for batch in pool.map(_probe_one, hosts):
            results.extend(batch)
    return results


def stage_http(
    resolved_hosts: List[str],
    tools: Dict[str, Optional[str]],
    threads: int,
    rate_limit: int,
    timeout: int,
    out_dir: Path,
) -> List[Dict[str, Any]]:
    log(f"Stage 5/9: HTTP probing, visual recon & fingerprinting for {len(resolved_hosts)} hosts")
    if not resolved_hosts:
        return []

    records: List[Dict[str, Any]] = []
    if tools.get("httpx"):
        cmd = [
            str(tools["httpx"]),
            "-silent",
            "-json",
            "-status-code",
            "-title",
            "-tech-detect",
            "-server",
            "-content-length",
            "-cdn",
            "-cname",
            "-location",
            "-follow-redirects",
            "-threads",
            str(threads),
            "-rate-limit",
            str(rate_limit),
            "-timeout",
            str(min(timeout, 15)),
        ]
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 180), stdin_data="\n".join(resolved_hosts) + "\n")
        if rc != 0:
            log(f"httpx exited {rc}: {stderr.strip()[:140]}; falling back to Python prober", "!")
            records = _http_probe_python(resolved_hosts, threads, timeout)
        else:
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    else:
        log("httpx not installed — using built-in Python HTTP prober", "!")
        records = _http_probe_python(resolved_hosts, threads, timeout)

    live_urls = sorted({str(r.get("url", "")) for r in records if r.get("url")})
    (out_dir / "live_http.txt").write_text("\n".join(live_urls) + ("\n" if live_urls else ""), encoding="utf-8")

    if records:
        log(f"Fingerprinting {len(records)} endpoints (login panels, API specs, gateway, WAF, TLS, headers)...")
        lock = threading.Lock()
        done = 0

        def _fp(rec: Dict[str, Any]) -> None:
            nonlocal done
            if STOP_EVENT.is_set():
                return
            target = str(rec.get("url", ""))
            fp = fingerprint_host(target, timeout)
            with lock:
                done += 1
                if done % 10 == 0:
                    log(f"  fingerprint progress: {done}/{len(records)}")
            if not fp.get("host"):
                return
            rec["fingerprint"] = fp
            rec["role"], rec["role_signals"] = classify_endpoint(rec, fp.get("js_endpoints") or [])
            rec["interesting_paths"] = (fp.get("login_panels") or []) + (fp.get("api_specs") or []) + (fp.get("js_endpoints") or [])
            if fp.get("title") and not rec.get("title"):
                rec["title"] = fp["title"]
            for tech in fp.get("tech_hints") or []:
                if tech not in (rec.get("tech") or []):
                    rec.setdefault("tech", []).append(tech)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(threads, 20))) as pool:
            list(pool.map(_fp, records))

        (out_dir / "fingerprints.json").write_text(
            json.dumps(
                [{"url": r.get("url"), **(r.get("fingerprint") or {})} for r in records if r.get("fingerprint")],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # Optional visual recon screenshots with gowitness
    if tools.get("gowitness") and live_urls:
        shots_dir = out_dir / "screenshots"
        shots_dir.mkdir(exist_ok=True)
        log("Running gowitness for visual recon screenshots...")
        run_cmd(
            [
                str(tools["gowitness"]),
                "scan",
                "file",
                "-f",
                str(out_dir / "live_http.txt"),
                "--screenshot-path",
                str(shots_dir),
            ],
            timeout=max(timeout, 180),
        )

    (out_dir / "live_http.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    log(f"HTTP stage complete: {len(records)} live web endpoints")
    return records


# ---------------------------------------------------------------------------
# Stage 6: Passive Archived URLs & Endpoint Enrichment
# ---------------------------------------------------------------------------

def stage_urls(
    domain: str,
    tools: Dict[str, Optional[str]],
    http_records: List[Dict[str, Any]],
    timeout: int,
    out_dir: Path,
) -> Set[str]:
    log(f"Stage 6/9: Passive archived URL collection & endpoint classification for {domain}")
    urls: Set[str] = set()

    if tools.get("gau"):
        rc, stdout, stderr = run_cmd([str(tools["gau"]), "--subs", domain], timeout=timeout)
        if rc == 0:
            urls.update(line.strip() for line in stdout.splitlines() if line.strip())
        else:
            log(f"gau exited {rc}: {stderr.strip()[:140]}", "!")

    if tools.get("waybackurls"):
        rc, stdout, stderr = run_cmd([str(tools["waybackurls"])], timeout=timeout, stdin_data=domain + "\n")
        if rc == 0:
            urls.update(line.strip() for line in stdout.splitlines() if line.strip())
        else:
            log(f"waybackurls exited {rc}: {stderr.strip()[:140]}", "!")

    # Map interesting archived paths per host and enrich HTTP records with role classification
    urls_by_host: Dict[str, List[str]] = {}
    interesting_re = re.compile(r"(api|graphql|swagger|openapi|login|signin|auth|admin|dashboard|gateway|v1|v2)", re.I)
    for u in sorted(urls):
        parsed = urllib.parse.urlparse(u)
        h = (parsed.hostname or "").lower()
        if h and interesting_re.search(parsed.path or ""):
            bucket = urls_by_host.setdefault(h, [])
            if len(bucket) < 25 and parsed.path not in bucket:
                bucket.append(parsed.path or "/")

    for rec in http_records:
        parsed = urllib.parse.urlparse(str(rec.get("url", "")))
        h = (parsed.hostname or str(rec.get("input", ""))).lower()
        host_paths = urls_by_host.get(h, [])
        role, signals = classify_endpoint(rec, host_paths)
        rec["role"] = role
        rec["role_signals"] = signals
        rec["interesting_paths"] = host_paths[:10]

    (out_dir / "live_http.json").write_text(json.dumps(http_records, indent=2) + "\n", encoding="utf-8")
    (out_dir / "urls_passive.txt").write_text("\n".join(sorted(urls)) + ("\n" if urls else ""), encoding="utf-8")
    log(f"URL & enrichment stage complete: {len(urls)} archived URLs")
    return urls


# ---------------------------------------------------------------------------
# Stage 7: Automated Vulnerability Discovery (nuclei + nikto)
# ---------------------------------------------------------------------------

def _target_urls(http_records: List[Dict[str, Any]], limit: int) -> List[str]:
    """One URL per host, https preferred, plus explicit API/login routes."""
    by_host: Dict[str, List[str]] = {}
    for rec in http_records:
        url = str(rec.get("url", ""))
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host:
            by_host.setdefault(host, []).append(url)
    targets: List[str] = []
    for host, urls in sorted(by_host.items()):
        urls.sort(key=lambda u: 0 if u.startswith("https://") else 1)
        targets.append(urls[0])
        if len(targets) >= limit:
            break
    return targets


def _norm_vuln(
    tool: str,
    host: str,
    name: str,
    severity: str,
    url: str = "",
    evidence: str = "",
    template: str = "",
    curl: str = "",
) -> Dict[str, Any]:
    return {
        "tool": tool,
        "host": host,
        "name": name[:200],
        "severity": severity.lower() if severity.lower() in SEVERITY_ORDER else "unknown",
        "url": url,
        "evidence": evidence[:600],
        "template": template,
        "curl": curl[:600],
    }


def stage_vuln(
    tools: Dict[str, Optional[str]],
    http_records: List[Dict[str, Any]],
    threads: int,
    rate_limit: int,
    timeout: int,
    out_dir: Path,
    severity: str = "medium,high,critical",
    tags: Optional[str] = None,
    full: bool = False,
    max_hosts: int = 40,
) -> List[Dict[str, Any]]:
    log(f"Stage 7/9: Automated vulnerability discovery (nuclei, nikto) — severity {severity}")
    targets = _target_urls(http_records, max_hosts)
    findings: List[Dict[str, Any]] = []
    if not targets:
        log("No live HTTP targets — vuln stage skipped", "!")
        return findings

    targets_file = out_dir / "vuln_targets.txt"
    targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")

    if tools.get("nuclei"):
        cmd = [
            str(tools["nuclei"]),
            "-l",
            str(targets_file),
            "-jsonl",
            "-silent",
            "-severity",
            severity,
            "-rate-limit",
            str(max(1, rate_limit)),
            "-timeout",
            str(min(timeout, 15)),
            "-retries",
            "1",
            "-stats",
        ]
        if tags:
            cmd += ["-tags", tags]
        if not full:
            cmd += ["-exclude-tags", "intrusive,fuzz,dos"]
        log(f"nuclei: {len(targets)} targets, severity {severity}{', tags ' + tags if tags else ''}")
        rc, stdout, stderr = run_cmd(cmd, timeout=max(timeout, 600))
        if rc not in (0, -2):
            log(f"nuclei exited {rc}: {stderr.strip()[:200]}", "!")
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info") or {}
            host = str(item.get("host", ""))
            findings.append(
                _norm_vuln(
                    "nuclei",
                    urllib.parse.urlparse(host).hostname or host,
                    str(info.get("name") or item.get("template-id") or "unknown"),
                    str(info.get("severity") or "unknown"),
                    url=str(item.get("matched-at") or host),
                    evidence="; ".join(str(x) for x in (item.get("extracted-results") or []))[:600],
                    template=str(item.get("template-id") or ""),
                    curl=str(item.get("curl-command") or ""),
                )
            )
        log(f"nuclei: {len(findings)} findings")

    if tools.get("nikto"):
        nikto_hosts = targets[: min(len(targets), 15)]
        log(f"nikto: scanning {len(nikto_hosts)} hosts")
        for idx, target in enumerate(nikto_hosts, 1):
            if STOP_EVENT.is_set():
                break
            out_file = out_dir / f"_nikto_{idx}.json"
            rc, _stdout, stderr = run_cmd(
                [
                    str(tools["nikto"]),
                    "-h",
                    target,
                    "-nointeractive",
                    "-maxtime",
                    "120s",
                    "-Format",
                    "json",
                    "-output",
                    str(out_file),
                ],
                timeout=max(timeout, 180),
            )
            if rc not in (0, 1) or not out_file.is_file():
                log(f"nikto {target} exited {rc}: {stderr.strip()[:120]}", "!")
                continue
            try:
                data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore") or "{}")
            except json.JSONDecodeError:
                continue
            for item in data.get("vulnerabilities") or []:
                vid = str(item.get("id") or "")
                msg = str(item.get("msg") or "")
                sev = "info"
                if vid.startswith(("0", "1", "2", "3", "4", "5", "6", "7", "8", "9")) and len(vid) >= 6:
                    sev = "medium"
                if any(k in msg.lower() for k in ("remote code", "sql injection", "rce", "arbitrary file")):
                    sev = "high"
                findings.append(
                    _norm_vuln(
                        "nikto",
                        urllib.parse.urlparse(target).hostname or target,
                        msg,
                        sev,
                        url=str(item.get("url") or target),
                        evidence=f"method={item.get('method', '')} osvdb={vid}",
                        template=vid,
                    )
                )
            out_file.unlink(missing_ok=True)
        log(f"nikto done: {len(findings)} total findings")

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["host"]))
    (out_dir / "vulns.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    if findings:
        md = ["# Vulnerability Findings", "", "| Severity | Host | Finding | Tool | URL |", "| --- | --- | --- | --- | --- |"]
        for f in findings[:200]:
            md.append(
                f"| {f['severity']} | {f['host']} | {f['name'].replace('|', '/')} | {f['tool']} | {f['url']} |"
            )
        (out_dir / "vulns.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    counts = Counter(f["severity"] for f in findings)
    log(f"Vuln stage complete: {dict(counts) or 'none'}")
    return findings


# ---------------------------------------------------------------------------
# Stage 8: Exploit Verification (sqlmap, dalfox)
# ---------------------------------------------------------------------------

def _candidate_params(
    urls: Set[str], http_records: List[Dict[str, Any]], limit: int
) -> List[str]:
    """URLs carrying query parameters, from archives and fingerprints, in-scope only."""
    seen: Set[str] = set()
    out: List[str] = []
    for u in sorted(urls):
        if "?" not in u or "=" not in u:
            continue
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
        if len(out) >= limit:
            return out
    for rec in http_records:
        for path in rec.get("interesting_paths") or []:
            if "?" in str(path) and "=" in str(path):
                full = str(rec.get("url", "")).rstrip("/") + path
                if full not in seen:
                    seen.add(full)
                    out.append(full)
                    if len(out) >= limit:
                        return out
    return out


def stage_exploit(
    tools: Dict[str, Optional[str]],
    urls: Set[str],
    http_records: List[Dict[str, Any]],
    timeout: int,
    out_dir: Path,
    max_urls: int = 25,
    risk: int = 1,
) -> List[Dict[str, Any]]:
    log(f"Stage 8/9: Exploit verification (sqlmap, dalfox) — max {max_urls} parameterized URLs")
    candidates = _candidate_params(urls, http_records, max_urls)
    results: List[Dict[str, Any]] = []
    if not candidates:
        log("No parameterized URLs found — exploit stage skipped", "!")
        return results

    cand_file = out_dir / "exploit_candidates.txt"
    cand_file.write_text("\n".join(candidates) + "\n", encoding="utf-8")

    if tools.get("sqlmap"):
        log(f"sqlmap: testing {len(candidates)} URLs (risk {risk})")
        for idx, target in enumerate(candidates, 1):
            if STOP_EVENT.is_set():
                break
            sql_out = out_dir / f"_sqlmap_{idx}"
            rc, stdout, stderr = run_cmd(
                [
                    str(tools["sqlmap"]),
                    "-u",
                    target,
                    "--batch",
                    "--smart",
                    f"--level=2",
                    f"--risk={risk}",
                    "--threads=4",
                    "--timeout=12",
                    "--retries=1",
                    "--disable-coloring",
                    "--output-dir",
                    str(sql_out),
                ],
                timeout=max(timeout, 150),
            )
            blob = f"{stdout}\n{stderr}"
            if "is vulnerable" in blob.lower() or "Parameter:" in blob:
                params = re.findall(r"Parameter:\s*([^\s(]+)", blob)
                types = re.findall(r"Type:\s*([^\n]+)", blob)
                payloads = re.findall(r"Payload:\s*([^\n]+)", blob)
                results.append(
                    {
                        "tool": "sqlmap",
                        "type": "SQLi",
                        "url": target,
                        "params": sorted(set(params)),
                        "technique": sorted(set(t.strip() for t in types)),
                        "payload": (payloads[0].strip() if payloads else ""),
                        "evidence": "sqlmap reported injectable parameter",
                    }
                )
                log(f"  SQLi: {target} params={params}", "+")
            elif rc == -2:
                log(f"  sqlmap timeout: {target}", "!")
        log(f"sqlmap done: {sum(1 for r in results if r['tool'] == 'sqlmap')} injectable")

    if tools.get("dalfox"):
        log(f"dalfox: XSS scan on {len(candidates)} URLs")
        dalfox_out = out_dir / "dalfox.txt"
        rc, _stdout, stderr = run_cmd(
            [
                str(tools["dalfox"]),
                "file",
                str(cand_file),
                "--silence",
                "--no-spinner",
                "--worker",
                "10",
                "--output",
                str(dalfox_out),
            ],
            timeout=max(timeout, 300),
        )
        if rc not in (0, -2):
            log(f"dalfox exited {rc}: {stderr.strip()[:140]}", "!")
        if dalfox_out.is_file():
            for line in dalfox_out.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line.startswith("[VULN]"):
                    continue
                m = re.search(r"\[VULN\]\s*(\S+)\s*(\S+)?", line)
                if not m:
                    continue
                results.append(
                    {
                        "tool": "dalfox",
                        "type": "XSS",
                        "url": m.group(1),
                        "params": [m.group(2)] if m.group(2) else [],
                        "technique": ["reflected"],
                        "payload": line.split("payload:", 1)[1].strip() if "payload:" in line else "",
                        "evidence": line[:400],
                    }
                )
            log(f"dalfox done: {sum(1 for r in results if r['tool'] == 'dalfox')} XSS")

    (out_dir / "exploits.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    log(f"Exploit stage complete: {len(results)} verified findings")
    return results


# ---------------------------------------------------------------------------
# Stage 9: Markdown Summary Report
# ---------------------------------------------------------------------------

def stage_report(
    domain: str,
    subdomains: Set[str],
    resolved: List[Dict[str, Any]],
    http_records: List[Dict[str, Any]],
    urls: Set[str],
    out_dir: Path,
    vulns: Optional[List[Dict[str, Any]]] = None,
    exploits: Optional[List[Dict[str, Any]]] = None,
) -> Path:
    log("Stage 9/9: Generating Markdown summary report")
    vulns = vulns or []
    exploits = exploits or []
    status_counts = Counter(r.get("status_code", "unknown") for r in http_records)
    role_counts = Counter(r.get("role", "Public Web") for r in http_records)
    tech_counts: Counter[str] = Counter()
    for r in http_records:
        for t in (r.get("tech") or []):
            tech_counts[str(t)] += 1
    sev_counts = Counter(v.get("severity", "unknown") for v in vulns)

    login_hosts = [r for r in http_records if "Login / Auth" in (r.get("role_signals") or [])]
    api_hosts = [r for r in http_records if (r.get("fingerprint") or {}).get("api_specs") or (r.get("fingerprint") or {}).get("graphql")]
    gateway_hosts = [r for r in http_records if (r.get("fingerprint") or {}).get("gateway")]
    waf_hosts = [r for r in http_records if (r.get("fingerprint") or {}).get("waf")]
    weak_headers = [r for r in http_records if (r.get("fingerprint") or {}).get("security_headers", {}).get("score", 100) < 50]

    lines: List[str] = [
        f"# Recon Report — `{domain}`",
        "",
        f"- Generated: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Unique In-Scope Subdomains: **{len(subdomains)}**",
        f"- Verified Resolved Hosts (DNS): **{len(resolved)}**",
        f"- Live HTTP Endpoints: **{len(http_records)}**",
        f"- Passive Archived URLs: **{len(urls)}**",
        f"- Vulnerability Findings: **{len(vulns)}**",
        f"- Verified Exploits: **{len(exploits)}**",
        "",
        "## Attack Surface Highlights",
        "",
        f"- Login / Auth panels: **{len(login_hosts)}**",
        f"- Exposed API specs / GraphQL: **{len(api_hosts)}**",
        f"- API gateways: **{len(gateway_hosts)}**",
        f"- WAF / CDN fronted: **{len(waf_hosts)}**",
        f"- Hosts with <50% security headers: **{len(weak_headers)}**",
        "",
        "## Vulnerability Findings",
        "",
    ]
    if sev_counts:
        lines.append("| Severity | Count |")
        lines.append("| --- | --- |")
        for sev, count in sorted(sev_counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)):
            lines.append(f"| {sev} | {count} |")
        lines.extend(["", "| Severity | Host | Finding | Tool | URL |", "| --- | --- | --- | --- | --- |"])
        for v in vulns[:80]:
            name = str(v.get("name", "")).replace("|", "/")[:90]
            lines.append(
                f"| {v.get('severity', '')} | {v.get('host', '')} | {name} | {v.get('tool', '')} | {v.get('url', '')} |"
            )
    else:
        lines.append("_No findings (or nuclei/nikto not installed)._")

    lines.extend(["", "## Verified Exploits", ""])
    if exploits:
        lines.append("| Type | URL | Param | Payload | Tool |")
        lines.append("| --- | --- | --- | --- | --- |")
        for e in exploits[:60]:
            payload = str(e.get("payload", "")).replace("|", "/")[:60]
            lines.append(
                f"| {e.get('type', '')} | {e.get('url', '')} | {', '.join(e.get('params') or [])} | {payload} | {e.get('tool', '')} |"
            )
    else:
        lines.append("_No verified injection (or sqlmap/dalfox not installed)._")

    lines.extend(["", "## Endpoint Role Classification", ""])
    if role_counts:
        lines.append("| Role | Count |")
        lines.append("| --- | --- |")
        for role, count in role_counts.most_common():
            lines.append(f"| {role} | {count} |")
    else:
        lines.append("_No HTTP endpoints classified._")

    lines.extend(["", "## HTTP Status Distribution", ""])
    if status_counts:
        lines.append("| Status Code | Count |")
        lines.append("| --- | --- |")
        for code, count in sorted(status_counts.items(), key=lambda kv: str(kv[0])):
            lines.append(f"| `{code}` | {count} |")

    lines.extend(["", "## Top Detected Technologies", ""])
    if tech_counts:
        for tech, count in tech_counts.most_common(15):
            lines.append(f"- {tech}: {count}")
    else:
        lines.append("_No technology fingerprints recorded._")

    lines.extend(["", "## Live Web Services (first 100)", ""])
    if http_records:
        lines.append("| URL | Status | Role | Title | Server | WAF | Headers % |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for r in http_records[:100]:
            url = str(r.get("url", ""))
            code = str(r.get("status_code", ""))
            role = str(r.get("role", "Public Web"))
            title = str(r.get("title", "")).replace("|", "\\|").replace("\n", " ")[:50]
            server = str(r.get("webserver", "")).replace("|", "\\|")[:30]
            fp = r.get("fingerprint") or {}
            waf = ",".join(fp.get("waf") or []) or "-"
            score = fp.get("security_headers", {}).get("score", "-")
            lines.append(f"| {url} | `{code}` | {role} | {title} | {server} | {waf} | {score} |")

    lines.extend(["", "## Login Panels, API Specs & Gateways", ""])
    detail_rows = 0
    for r in http_records:
        fp = r.get("fingerprint") or {}
        if not (fp.get("login_panels") or fp.get("api_specs") or fp.get("gateway") or fp.get("graphql")):
            continue
        lines.append(f"### {r.get('url', '')}")
        for panel in fp.get("login_panels") or []:
            lines.append(f"- Login panel: `{panel}`")
        for spec in fp.get("api_specs") or []:
            lines.append(f"- API spec: `{spec}`")
        if fp.get("graphql"):
            lines.append("- GraphQL endpoint responds to introspection")
        if fp.get("gateway"):
            lines.append(f"- Gateway header: `{fp['gateway']}`")
        if fp.get("tls"):
            tls = fp["tls"]
            lines.append(
                f"- TLS: {tls.get('version', '?')} issuer={tls.get('issuer', {}).get('organizationName', '?')} "
                f"expires={tls.get('not_after', '?')} self_signed={tls.get('self_signed', False)}"
            )
        lines.append("")
        detail_rows += 1
        if detail_rows >= 40:
            break
    if detail_rows == 0:
        lines.append("_No login panels, API specs or gateways fingerprinted._")

    report_path = out_dir / "summary.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"Report written to {report_path}", "+")
    return report_path


def print_tool_check() -> int:
    tools = which_tools()
    wl = find_wordlist(None)
    rs = find_resolvers(None)
    print(f"reconx v{VERSION} — Kali Tool & Wordlist Availability Check\n")
    missing = 0
    for name, path in tools.items():
        meta = TOOL_REGISTRY[name]
        if path:
            print(f"  [OK]      {name:<14} ({meta['stage']:<10}) -> {path}")
        else:
            missing += 1
            print(f"  [MISSING] {name:<14} ({meta['stage']:<10}) -> {meta['install']}")
    print(f"\n  Wordlist : {wl if wl else 'built-in mini list (run: reconx --update-lists)'}")
    print(f"  Resolvers: {rs if rs else 'system DNS (run: reconx --update-lists)'}")
    print(
        f"\nInstalled: {len(tools) - missing}/{len(tools)} "
        "(crt.sh, HackerTarget, OTX, URLScan, search engines, Python DNS/HTTP built-in)"
    )
    return 0


def load_excludes(exclude_args: List[str], exclude_file: Optional[str]) -> List[re.Pattern[str]]:
    raw_patterns: List[str] = list(exclude_args)
    if exclude_file:
        p = Path(exclude_file)
        if not p.is_file():
            raise FileNotFoundError(f"Exclude file not found: {exclude_file}")
        raw_patterns.extend(
            line.strip()
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
    return [re.compile(pat, re.IGNORECASE) for pat in raw_patterns]


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="reconx",
        description="Automated modular OSINT & attack-surface recon pipeline for Kali Linux.",
    )
    parser.add_argument("-d", "--domain", help="Target root domain (e.g., example.com)")
    parser.add_argument(
        "-s",
        "--stages",
        default="passive,bruteforce,permute,resolve,http,urls,vuln,exploit,report",
        help="Comma-separated stages (default: passive,bruteforce,permute,resolve,http,urls,vuln,exploit,report)",
    )
    parser.add_argument("-o", "--output", default="recon_out", help="Base output directory (default: recon_out)")
    parser.add_argument("-w", "--wordlist", help="Custom DNS brute-force wordlist path")
    parser.add_argument("-r", "--resolvers", help="Custom DNS resolvers file path")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Concurrency level (default: 30)")
    parser.add_argument("--rate-limit", type=int, default=50, help="HTTP requests/sec cap for httpx (default: 50)")
    parser.add_argument("--timeout", type=int, default=120, help="Per-tool timeout in seconds (default: 120)")
    parser.add_argument("--amass", action="store_true", help="Include amass passive mode (slower, deeper)")
    parser.add_argument("--no-search", action="store_true", help="Skip search-engine scraping (DDG/Bing/Google)")
    parser.add_argument(
        "--severity",
        default="medium,high,critical",
        help="nuclei severity filter (default: medium,high,critical)",
    )
    parser.add_argument("--nuclei-tags", help="nuclei tag filter (e.g. sqli,xss,cve,exposure)")
    parser.add_argument("--nuclei-full", action="store_true", help="Include intrusive/fuzz/dos nuclei templates")
    parser.add_argument("--max-vuln-hosts", type=int, default=40, help="Max hosts for nuclei/nikto (default: 40)")
    parser.add_argument("--max-exploit-urls", type=int, default=25, help="Max parameterized URLs for sqlmap/dalfox (default: 25)")
    parser.add_argument("--sqlmap-risk", type=int, default=1, choices=[1, 2, 3], help="sqlmap risk level (default: 1)")
    parser.add_argument("--exclude", action="append", default=[], help="Regex pattern to exclude out-of-scope hosts")
    parser.add_argument("--exclude-file", help="File with newline-separated regex exclude patterns")
    parser.add_argument("--update-lists", action="store_true", help="Download fresh resolvers + DNS wordlist")
    parser.add_argument("--check", action="store_true", help="Check installed Kali recon binaries and exit")
    parser.add_argument("--version", action="version", version=f"reconx {VERSION}")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    signal.signal(signal.SIGINT, _handle_sigint)
    args = parse_args(argv)

    if args.update_lists:
        return update_wordlists()
    if args.check:
        return print_tool_check()

    if not args.domain:
        print("Error: --domain (-d) is required unless --check or --update-lists is specified.", file=sys.stderr)
        return 2

    domain = normalize_domain(args.domain)
    if not domain:
        print(f"Error: invalid domain '{args.domain}'", file=sys.stderr)
        return 2

    stages = [s.strip().lower() for s in args.stages.split(",") if s.strip()]
    valid_stages = {"passive", "bruteforce", "permute", "resolve", "http", "urls", "vuln", "exploit", "report"}
    unknown = set(stages) - valid_stages
    if unknown:
        print(f"Error: unknown stage(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2

    exclude_patterns = load_excludes(args.exclude, args.exclude_file)
    tools = which_tools()
    wordlist_path = find_wordlist(args.wordlist)
    resolvers_path = find_resolvers(args.resolvers)

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.output) / f"{domain}_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    log(f"reconx v{VERSION} starting for {domain} -> {out_dir}")

    subdomains: Set[str] = {domain}
    resolved: List[Dict[str, Any]] = []
    http_records: List[Dict[str, Any]] = []
    urls: Set[str] = set()
    vulns: List[Dict[str, Any]] = []
    exploits: List[Dict[str, Any]] = []

    if "passive" in stages and not STOP_EVENT.is_set():
        subdomains.update(
            stage_passive(domain, tools, exclude_patterns, args.timeout, args.amass, out_dir, not args.no_search)
        )

    if "bruteforce" in stages and not STOP_EVENT.is_set():
        subdomains.update(
            stage_bruteforce(
                domain, tools, exclude_patterns, wordlist_path, resolvers_path, args.threads, args.timeout, out_dir
            )
        )

    if "permute" in stages and not STOP_EVENT.is_set():
        subdomains.update(stage_permute(domain, subdomains, tools, exclude_patterns, args.timeout, out_dir))

    (out_dir / "subdomains_unique.txt").write_text("\n".join(sorted(subdomains)) + "\n", encoding="utf-8")

    if "resolve" in stages and not STOP_EVENT.is_set():
        resolved = stage_resolve(subdomains, tools, resolvers_path, args.threads, args.timeout, out_dir, domain)

    if "http" in stages and not STOP_EVENT.is_set():
        resolved_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
        http_records = stage_http(
            resolved_hosts or sorted(subdomains), tools, args.threads, args.rate_limit, args.timeout, out_dir
        )

    if "urls" in stages and not STOP_EVENT.is_set():
        urls = stage_urls(domain, tools, http_records, args.timeout, out_dir)

    if "vuln" in stages and not STOP_EVENT.is_set():
        vulns = stage_vuln(
            tools,
            http_records,
            args.threads,
            args.rate_limit,
            args.timeout,
            out_dir,
            severity=args.severity,
            tags=args.nuclei_tags,
            full=args.nuclei_full,
            max_hosts=args.max_vuln_hosts,
        )

    if "exploit" in stages and not STOP_EVENT.is_set():
        exploits = stage_exploit(
            tools,
            urls,
            http_records,
            args.timeout,
            out_dir,
            max_urls=args.max_exploit_urls,
            risk=args.sqlmap_risk,
        )

    if "report" in stages:
        stage_report(domain, subdomains, resolved, http_records, urls, out_dir, vulns, exploits)

    log(f"Done. Artifacts saved in {out_dir}", "+")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
