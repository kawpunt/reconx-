#!/usr/bin/env python3
"""
reconx.py - Modular Automated OSINT & Attack Surface Recon Tool for Kali Linux.

Zero external Python dependencies (Python 3.9+ stdlib only).
Pipeline stages:
  1. passive    - Passive enumeration (subfinder, assetfinder, findomain, amass + crt.sh, HackerTarget, OTX, URLScan, optional API keys)
  2. permute    - Permutation & alteration (alterx, dnsgen, gotator, or built-in Python permutator)
  3. bruteforce - Active DNS brute-force (puredns, shuffledns, gobuster) using wordlists + resolvers
  4. resolve    - DNS resolution & wildcard filtering (puredns, dnsx, or Python resolver + wildcard check)
  5. http       - HTTP probing, visual recon (gowitness), & endpoint role classification (Login, API, Gateway, Admin, CDN)
  6. urls       - Passive archived URL & API route collection (gau, waybackurls)
  7. report     - Markdown + JSON summary report
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

VERSION = "2.0.0"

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

PERMUTE_PREFIXES = ["dev", "stage", "staging", "test", "uat", "api", "v1", "v2", "internal", "admin"]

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


def fetch_optional_api_keys(domain: str, timeout: int) -> Dict[str, Set[str]]:
    """Query optional paid/free API keys if configured in environment."""
    out: Dict[str, Set[str]] = {}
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
) -> Set[str]:
    log(f"Stage 1/7: Passive enumeration & Web APIs for {domain}")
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
    log(f"Stage 2/7: Active DNS brute-force for {domain}")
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
                for w in wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines()[:2000]
                if w.strip() and not w.startswith("#")
            ]
        log(f"No puredns/shuffledns/gobuster found — running built-in DNS brute-force ({len(words)} words)", "!")
        candidates = [f"{w}.{domain}" for w in words]

        def _probe(h: str) -> Optional[str]:
            if STOP_EVENT.is_set():
                return None
            try:
                socket.getaddrinfo(h, None)
                return h
            except OSError:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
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
    log(f"Stage 3/7: Permutation & alteration from {len(known_hosts)} seed hosts")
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
    else:
        for h in seed_list:
            if h == domain:
                continue
            sub_part = h[: -(len(domain) + 1)]
            first_label = sub_part.split(".")[0]
            for pfx in PERMUTE_PREFIXES:
                for cand in (f"{pfx}-{first_label}.{domain}", f"{first_label}-{pfx}.{domain}"):
                    norm = normalize_domain(cand)
                    if norm and in_scope(norm, domain, exclude_patterns):
                        candidates.add(norm)

    candidates -= known_hosts
    # Cap permutations before DNS resolution so huge wordlists don't stall
    capped = set(sorted(candidates)[:4000])
    (out_dir / "subdomains_permutations.txt").write_text(
        "\n".join(sorted(capped)) + ("\n" if capped else ""),
        encoding="utf-8",
    )
    log(f"Permutation stage generated {len(capped)} new candidate hosts")
    return capped


# ---------------------------------------------------------------------------
# Stage 4: DNS Resolution & Wildcard Filtering
# ---------------------------------------------------------------------------

def detect_wildcard_ips(domain: str) -> Set[str]:
    """Resolve random non-existent subdomains to detect wildcard DNS A/AAAA records."""
    wildcard_ips: Set[str] = set()
    for _ in range(2):
        probe = f"rx-wc-{secrets.token_hex(6)}.{domain}"
        try:
            infos = socket.getaddrinfo(probe, None)
            for info in infos:
                wildcard_ips.add(info[4][0])
        except OSError:
            continue
    return wildcard_ips


def _resolve_python(hosts: Iterable[str], threads: int, wildcard_ips: Set[str]) -> List[Dict[str, Any]]:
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
            return {"host": host, "a": ips}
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
) -> List[Dict[str, Any]]:
    log(f"Stage 4/7: DNS resolution & wildcard filtering for {len(hosts)} hosts")
    wildcard_ips = detect_wildcard_ips(sorted(hosts)[0] if hosts else "")
    if wildcard_ips:
        log(f"Wildcard DNS detected ({', '.join(sorted(wildcard_ips))}) — filtering wildcard hits", "!")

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
                    ips = set(rec.get("a") or []) | set(rec.get("aaaa") or [])
                    if wildcard_ips and ips and ips.issubset(wildcard_ips):
                        continue
                    resolved.append(rec)
                except json.JSONDecodeError:
                    continue
        else:
            log(f"dnsx failed ({rc}): {stderr.strip()[:140]}; using Python resolver", "!")
            resolved = _resolve_python(sorted_hosts, threads, wildcard_ips)
    else:
        log("dnsx not found; using built-in Python resolver", "!")
        resolved = _resolve_python(sorted_hosts, threads, wildcard_ips)

    live_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
    (out_dir / "resolved.json").write_text(json.dumps(resolved, indent=2) + "\n", encoding="utf-8")
    (out_dir / "resolved.txt").write_text("\n".join(live_hosts) + ("\n" if live_hosts else ""), encoding="utf-8")
    log(f"DNS stage complete: {len(live_hosts)} verified hosts")
    return resolved


# ---------------------------------------------------------------------------
# Stage 5: HTTP Probing, Visual Recon & Endpoint Role Classification
# ---------------------------------------------------------------------------

def classify_endpoint(record: Dict[str, Any], host_urls: List[str]) -> Tuple[str, List[str]]:
    """Classify endpoint role (Login, API/Gateway, Admin, Dev, CDN, Redirect, Public Web)."""
    url = str(record.get("url", "")).lower()
    final_url = str(record.get("final_url", "")).lower()
    title = str(record.get("title", "")).lower()
    server = str(record.get("webserver", "")).lower()
    tech_str = " ".join(str(t).lower() for t in (record.get("tech") or []))
    status = int(record.get("status_code") or 0)
    combined = f"{url} {final_url} {title} {server} {tech_str}"

    signals: List[str] = []
    if any(k in combined for k in ("login", "sign in", "signin", "auth", "sso", "oauth", "เข้าสู่ระบบ")):
        signals.append("Login / Auth")
    if any(k in combined for k in ("swagger", "openapi", "graphql", "/api", "api.", "gateway", "kong", "apigee", "rest")):
        signals.append("API / Gateway")
    if any(k in combined for k in ("admin", "dashboard", "console", "cpanel", "manage", "grafana", "kibana", "jenkins")):
        signals.append("Admin / Panel")
    if any(k in combined for k in ("dev.", "staging.", "test.", "uat.", "sandbox")):
        signals.append("Dev / Staging")
    if any(k in combined for k in ("mail.", "webmail", "roundcube", "zimbra", "exchange")):
        signals.append("Mail / Webmail")
    if record.get("cdn") or any(k in combined for k in ("cloudflare", "akamai", "cloudfront", "fastly", "imperva")):
        signals.append("CDN / WAF")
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


def _http_probe_python(hosts: List[str], threads: int, timeout: int) -> List[Dict[str, Any]]:
    """Built-in HTTP/HTTPS prober when ProjectDiscovery httpx is not installed."""
    results: List[Dict[str, Any]] = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    title_re = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
            return None

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirect(),
    )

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
    log(f"Stage 5/7: HTTP probing & visual recon for {len(resolved_hosts)} hosts")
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
    log(f"Stage 6/7: Passive archived URL collection & endpoint classification for {domain}")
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
# Stage 7: Markdown Summary Report
# ---------------------------------------------------------------------------

def stage_report(
    domain: str,
    subdomains: Set[str],
    resolved: List[Dict[str, Any]],
    http_records: List[Dict[str, Any]],
    urls: Set[str],
    out_dir: Path,
) -> Path:
    log("Stage 7/7: Generating Markdown summary report")
    status_counts = Counter(r.get("status_code", "unknown") for r in http_records)
    role_counts = Counter(r.get("role", "Public Web") for r in http_records)
    tech_counts: Counter[str] = Counter()
    for r in http_records:
        for t in (r.get("tech") or []):
            tech_counts[str(t)] += 1

    lines: List[str] = [
        f"# Recon Report — `{domain}`",
        "",
        f"- Generated: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Unique In-Scope Subdomains: **{len(subdomains)}**",
        f"- Verified Resolved Hosts (DNS): **{len(resolved)}**",
        f"- Live HTTP Endpoints: **{len(http_records)}**",
        f"- Passive Archived URLs: **{len(urls)}**",
        "",
        "## Endpoint Role Classification",
        "",
    ]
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
        lines.append("| URL | Status | Role | Title | Server |")
        lines.append("| --- | --- | --- | --- | --- |")
        for r in http_records[:100]:
            url = str(r.get("url", ""))
            code = str(r.get("status_code", ""))
            role = str(r.get("role", "Public Web"))
            title = str(r.get("title", "")).replace("|", "\\|").replace("\n", " ")[:50]
            server = str(r.get("webserver", "")).replace("|", "\\|")[:30]
            lines.append(f"| {url} | `{code}` | {role} | {title} | {server} |")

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
    print(f"\nInstalled: {len(tools) - missing}/{len(tools)} (crt.sh, HackerTarget, OTX, URLScan, Python DNS/HTTP built-in)")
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
        default="passive,bruteforce,permute,resolve,http,urls,report",
        help="Comma-separated stages (default: passive,bruteforce,permute,resolve,http,urls,report)",
    )
    parser.add_argument("-o", "--output", default="recon_out", help="Base output directory (default: recon_out)")
    parser.add_argument("-w", "--wordlist", help="Custom DNS brute-force wordlist path")
    parser.add_argument("-r", "--resolvers", help="Custom DNS resolvers file path")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Concurrency level (default: 30)")
    parser.add_argument("--rate-limit", type=int, default=50, help="HTTP requests/sec cap for httpx (default: 50)")
    parser.add_argument("--timeout", type=int, default=120, help="Per-tool timeout in seconds (default: 120)")
    parser.add_argument("--amass", action="store_true", help="Include amass passive mode (slower, deeper)")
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
    valid_stages = {"passive", "bruteforce", "permute", "resolve", "http", "urls", "report"}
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

    if "passive" in stages and not STOP_EVENT.is_set():
        subdomains.update(stage_passive(domain, tools, exclude_patterns, args.timeout, args.amass, out_dir))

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
        resolved = stage_resolve(subdomains, tools, resolvers_path, args.threads, args.timeout, out_dir)

    if "http" in stages and not STOP_EVENT.is_set():
        resolved_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
        http_records = stage_http(
            resolved_hosts or sorted(subdomains), tools, args.threads, args.rate_limit, args.timeout, out_dir
        )

    if "urls" in stages and not STOP_EVENT.is_set():
        urls = stage_urls(domain, tools, http_records, args.timeout, out_dir)

    if "report" in stages:
        stage_report(domain, subdomains, resolved, http_records, urls, out_dir)

    log(f"Done. Artifacts saved in {out_dir}", "+")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
