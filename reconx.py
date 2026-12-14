#!/usr/bin/env python3
"""
reconx.py - Modular Automated OSINT & Attack Surface Recon Tool for Kali Linux.

Zero external Python dependencies (Python 3.9+ stdlib only).
Orchestrates passive subdomain discovery, DNS resolution, HTTP probing,
passive URL archival collection, and Markdown/JSON reporting.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

VERSION = "1.0.0"

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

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
    "dnsx": {
        "stage": "resolve",
        "install": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    },
    "httpx": {
        "stage": "http",
        "install": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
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


def fetch_crtsh(domain: str, timeout: int) -> Set[str]:
    """Built-in passive Certificate Transparency lookup via crt.sh."""
    found: Set[str] = set()
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"reconx/{VERSION} (authorized-osint)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        entries = json.loads(raw)
        for item in entries:
            name_val = item.get("name_value", "")
            for line in str(name_val).splitlines():
                norm = normalize_domain(line)
                if norm:
                    found.add(norm)
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError) as exc:
        log(f"crt.sh query failed: {exc}", "!")
    return found


def stage_passive(
    domain: str,
    tools: Dict[str, Optional[str]],
    exclude_patterns: List[re.Pattern[str]],
    timeout: int,
    use_amass: bool,
    out_dir: Path,
) -> Set[str]:
    log(f"Stage 1/5: Passive subdomain enumeration for {domain}")
    tasks: Dict[str, List[str]] = {}
    if tools["subfinder"]:
        tasks["subfinder"] = [tools["subfinder"], "-d", domain, "-all", "-silent"]
    if tools["assetfinder"]:
        tasks["assetfinder"] = [tools["assetfinder"], "--subs-only", domain]
    if tools["findomain"]:
        tasks["findomain"] = [tools["findomain"], "-t", domain, "-q"]
    if use_amass and tools["amass"]:
        tasks["amass"] = [tools["amass"], "enum", "-passive", "-d", domain, "-silent"]

    per_source: Dict[str, Set[str]] = {}

    def _run_source(name: str, cmd: List[str]) -> Tuple[str, Set[str]]:
        rc, stdout, stderr = run_cmd(cmd, timeout=timeout)
        hits: Set[str] = set()
        if rc == 0:
            for line in stdout.splitlines():
                norm = normalize_domain(line)
                if norm and in_scope(norm, domain, exclude_patterns):
                    hits.add(norm)
        else:
            log(f"{name} exited {rc}: {stderr.strip()[:160]}", "!")
        return name, hits

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(tasks) + 1)) as pool:
        futs = [pool.submit(_run_source, n, c) for n, c in tasks.items()]
        crt_fut = pool.submit(fetch_crtsh, domain, min(timeout, 30))

        for fut in concurrent.futures.as_completed(futs):
            name, hits = fut.result()
            per_source[name] = hits
            log(f"  {name}: {len(hits)} in-scope subdomains", "+")

        crt_raw = crt_fut.result()
        crt_scoped = {h for h in crt_raw if in_scope(h, domain, exclude_patterns)}
        per_source["crt.sh"] = crt_scoped
        log(f"  crt.sh: {len(crt_scoped)} in-scope subdomains", "+")

    merged: Set[str] = {domain}
    for hits in per_source.values():
        merged.update(hits)

    (out_dir / "subdomains_unique.txt").write_text("\n".join(sorted(merged)) + "\n", encoding="utf-8")
    (out_dir / "passive_sources.json").write_text(
        json.dumps({k: len(v) for k, v in per_source.items()}, indent=2) + "\n",
        encoding="utf-8",
    )
    log(f"Passive stage complete: {len(merged)} unique in-scope hosts")
    return merged


def _resolve_python(hosts: Iterable[str], threads: int) -> List[Dict[str, object]]:
    results: List[Dict[str, object]] = []

    def _lookup(host: str) -> Optional[Dict[str, object]]:
        if STOP_EVENT.is_set():
            return None
        try:
            infos = socket.getaddrinfo(host, None)
            ips = sorted({info[4][0] for info in infos})
            if ips:
                return {"host": host, "a": ips}
        except OSError:
            return None
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for res in pool.map(_lookup, hosts):
            if res:
                results.append(res)
    return results


def stage_resolve(
    hosts: Set[str],
    tools: Dict[str, Optional[str]],
    threads: int,
    timeout: int,
    out_dir: Path,
) -> List[Dict[str, object]]:
    log(f"Stage 2/5: DNS resolution for {len(hosts)} hosts")
    sorted_hosts = sorted(hosts)
    resolved: List[Dict[str, object]] = []

    if tools["dnsx"]:
        cmd = [
            tools["dnsx"],
            "-silent",
            "-a",
            "-aaaa",
            "-cname",
            "-resp",
            "-json",
            "-t",
            str(threads),
        ]
        rc, stdout, stderr = run_cmd(cmd, timeout=timeout, stdin_data="\n".join(sorted_hosts) + "\n")
        if rc == 0:
            for line in stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    resolved.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        else:
            log(f"dnsx failed ({rc}): {stderr.strip()[:160]}; falling back to Python DNS", "!")
            resolved = _resolve_python(sorted_hosts, threads)
    else:
        log("dnsx not found; using built-in Python resolver", "!")
        resolved = _resolve_python(sorted_hosts, threads)

    live_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
    (out_dir / "resolved.json").write_text(json.dumps(resolved, indent=2) + "\n", encoding="utf-8")
    (out_dir / "resolved.txt").write_text("\n".join(live_hosts) + ("\n" if live_hosts else ""), encoding="utf-8")
    log(f"DNS stage complete: {len(live_hosts)} hosts resolved")
    return resolved


def stage_http(
    resolved_hosts: List[str],
    tools: Dict[str, Optional[str]],
    threads: int,
    rate_limit: int,
    timeout: int,
    out_dir: Path,
) -> List[Dict[str, object]]:
    log(f"Stage 3/5: HTTP probing for {len(resolved_hosts)} resolved hosts")
    if not resolved_hosts:
        return []

    records: List[Dict[str, object]] = []
    if not tools["httpx"]:
        log("httpx not installed — skipping HTTP stage (install via setup_kali.sh)", "!")
        return records

    cmd = [
        tools["httpx"],
        "-silent",
        "-json",
        "-status-code",
        "-title",
        "-tech-detect",
        "-server",
        "-content-length",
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
        log(f"httpx exited {rc}: {stderr.strip()[:160]}", "!")

    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    live_urls = sorted({str(r.get("url", "")) for r in records if r.get("url")})
    (out_dir / "live_http.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    (out_dir / "live_http.txt").write_text("\n".join(live_urls) + ("\n" if live_urls else ""), encoding="utf-8")
    log(f"HTTP stage complete: {len(records)} live web endpoints")
    return records


def stage_urls(
    domain: str,
    tools: Dict[str, Optional[str]],
    timeout: int,
    out_dir: Path,
) -> Set[str]:
    log(f"Stage 4/5: Passive archived URL collection for {domain}")
    urls: Set[str] = set()

    if tools["gau"]:
        rc, stdout, stderr = run_cmd([tools["gau"], "--subs", domain], timeout=timeout)
        if rc == 0:
            urls.update(line.strip() for line in stdout.splitlines() if line.strip())
        else:
            log(f"gau exited {rc}: {stderr.strip()[:140]}", "!")

    if tools["waybackurls"]:
        rc, stdout, stderr = run_cmd([tools["waybackurls"]], timeout=timeout, stdin_data=domain + "\n")
        if rc == 0:
            urls.update(line.strip() for line in stdout.splitlines() if line.strip())
        else:
            log(f"waybackurls exited {rc}: {stderr.strip()[:140]}", "!")

    if not tools["gau"] and not tools["waybackurls"]:
        log("Neither gau nor waybackurls installed — skipping passive URL stage", "!")

    (out_dir / "urls_passive.txt").write_text("\n".join(sorted(urls)) + ("\n" if urls else ""), encoding="utf-8")
    log(f"Passive URL stage complete: {len(urls)} unique URLs")
    return urls


def stage_report(
    domain: str,
    subdomains: Set[str],
    resolved: List[Dict[str, object]],
    http_records: List[Dict[str, object]],
    urls: Set[str],
    out_dir: Path,
) -> Path:
    log("Stage 5/5: Generating Markdown summary report")
    status_counts = Counter(r.get("status_code", "unknown") for r in http_records)
    tech_counts: Counter[str] = Counter()
    for r in http_records:
        techs = r.get("tech") or []
        if isinstance(techs, list):
            for t in techs:
                tech_counts[str(t)] += 1

    lines: List[str] = [
        f"# Recon Report — `{domain}`",
        "",
        f"- Generated: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Unique In-Scope Subdomains: **{len(subdomains)}**",
        f"- Resolved Hosts (DNS): **{len(resolved)}**",
        f"- Live HTTP Endpoints: **{len(http_records)}**",
        f"- Passive Archived URLs: **{len(urls)}**",
        "",
        "## HTTP Status Distribution",
        "",
    ]
    if status_counts:
        lines.append("| Status Code | Count |")
        lines.append("| --- | --- |")
        for code, count in sorted(status_counts.items(), key=lambda kv: str(kv[0])):
            lines.append(f"| `{code}` | {count} |")
    else:
        lines.append("_No HTTP responses recorded._")

    lines.extend(["", "## Top Detected Technologies", ""])
    if tech_counts:
        for tech, count in tech_counts.most_common(15):
            lines.append(f"- {tech}: {count}")
    else:
        lines.append("_No technology fingerprints recorded._")

    lines.extend(["", "## Live Web Services (first 100)", ""])
    if http_records:
        lines.append("| URL | Status | Title | Server |")
        lines.append("| --- | --- | --- | --- |")
        for r in http_records[:100]:
            url = str(r.get("url", ""))
            code = str(r.get("status_code", ""))
            title = str(r.get("title", "")).replace("|", "\\|").replace("\n", " ")[:60]
            server = str(r.get("webserver", "")).replace("|", "\\|")[:40]
            lines.append(f"| {url} | `{code}` | {title} | {server} |")
    else:
        lines.append("_No live HTTP endpoints recorded._")

    report_path = out_dir / "summary.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"Report written to {report_path}", "+")
    return report_path


def print_tool_check() -> int:
    tools = which_tools()
    print(f"reconx v{VERSION} — Kali Tool Availability Check\n")
    missing = 0
    for name, path in tools.items():
        meta = TOOL_REGISTRY[name]
        if path:
            print(f"  [OK]      {name:<14} ({meta['stage']:<7}) -> {path}")
        else:
            missing += 1
            print(f"  [MISSING] {name:<14} ({meta['stage']:<7}) -> {meta['install']}")
    print(f"\nInstalled: {len(tools) - missing}/{len(tools)} (crt.sh + Python DNS always built-in)")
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
        default="passive,resolve,http,urls,report",
        help="Comma-separated stages to run (default: passive,resolve,http,urls,report)",
    )
    parser.add_argument("-o", "--output", default="recon_out", help="Base output directory (default: recon_out)")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Concurrency level (default: 30)")
    parser.add_argument("--rate-limit", type=int, default=50, help="HTTP requests/sec cap for httpx (default: 50)")
    parser.add_argument("--timeout", type=int, default=120, help="Per-tool timeout in seconds (default: 120)")
    parser.add_argument("--amass", action="store_true", help="Include amass passive mode (slower, deeper)")
    parser.add_argument("--exclude", action="append", default=[], help="Regex pattern to exclude out-of-scope hosts")
    parser.add_argument("--exclude-file", help="File with newline-separated regex exclude patterns")
    parser.add_argument("--check", action="store_true", help="Check installed Kali recon binaries and exit")
    parser.add_argument("--version", action="version", version=f"reconx {VERSION}")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    signal.signal(signal.SIGINT, _handle_sigint)
    args = parse_args(argv)

    if args.check:
        return print_tool_check()

    if not args.domain:
        print("Error: --domain (-d) is required unless --check is specified.", file=sys.stderr)
        return 2

    domain = normalize_domain(args.domain)
    if not domain:
        print(f"Error: invalid domain '{args.domain}'", file=sys.stderr)
        return 2

    stages = [s.strip().lower() for s in args.stages.split(",") if s.strip()]
    valid_stages = {"passive", "resolve", "http", "urls", "report"}
    unknown = set(stages) - valid_stages
    if unknown:
        print(f"Error: unknown stage(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2

    exclude_patterns = load_excludes(args.exclude, args.exclude_file)
    tools = which_tools()

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.output) / f"{domain}_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    log(f"reconx v{VERSION} starting for {domain} -> {out_dir}")

    subdomains: Set[str] = {domain}
    resolved: List[Dict[str, object]] = []
    http_records: List[Dict[str, object]] = []
    urls: Set[str] = set()

    if "passive" in stages and not STOP_EVENT.is_set():
        subdomains = stage_passive(domain, tools, exclude_patterns, args.timeout, args.amass, out_dir)

    if "resolve" in stages and not STOP_EVENT.is_set():
        resolved = stage_resolve(subdomains, tools, args.threads, args.timeout, out_dir)

    if "http" in stages and not STOP_EVENT.is_set():
        resolved_hosts = sorted({str(item.get("host", "")) for item in resolved if item.get("host")})
        if not resolved_hosts:
            resolved_hosts = sorted(subdomains)
        http_records = stage_http(resolved_hosts, tools, args.threads, args.rate_limit, args.timeout, out_dir)

    if "urls" in stages and not STOP_EVENT.is_set():
        urls = stage_urls(domain, tools, args.timeout, out_dir)

    if "report" in stages:
        stage_report(domain, subdomains, resolved, http_records, urls, out_dir)

    log(f"Done. Artifacts saved in {out_dir}", "+")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
