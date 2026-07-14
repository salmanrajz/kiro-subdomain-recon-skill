#!/usr/bin/env python3
"""Subdomain recon orchestrator for the Kiro subdomain-recon skill.

Runs an authorized attack-surface reconnaissance pipeline:
  1. Validate scope (explicit authorization required)
  2. Passive enumeration (subfinder, assetfinder, amass, crt.sh)
  3. Active enumeration (amass active) [--deep]
  4. Dedupe
  5. DNS resolution (dnsx, native socket fallback)
  6. HTTP/HTTPS probe (httpx PD, native urllib fallback)
  7. Screenshots (gowitness) [best-effort]
  8. Tech detection + heuristic risk tagging
  9. Write results.json / hosts.csv into a per-target workspace

The script degrades gracefully: if an external tool is missing it uses a
native fallback so a useful baseline scan always runs. It NEVER scans without
explicit authorization (--i-am-authorized or RECON_AUTHORIZED=1).

Reporting (HTML dashboard + executive summary) is handled by
generate_report.py, and monitoring diffs / notifications by notify.py.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TIMEOUT = 8
USER_AGENT = "kiro-subdomain-recon/0.1 (authorized security assessment)"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")

LOGIN_HINTS = ("login", "signin", "sign-in", "sso", "auth", "account", "session")
ADMIN_HINTS = ("admin", "dashboard", "portal", "manage", "cpanel", "phpmyadmin",
               "wp-admin", "console", "jenkins", "grafana", "kibana")
DEV_HINTS = ("dev", "stag", "staging", "test", "uat", "qa", "beta", "sandbox",
             "preprod", "demo", "internal")


def log(message: str) -> None:
    print(f"[recon] {message}", file=sys.stderr, flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def skip_amass() -> bool:
    return os.environ.get("RECON_SKIP_AMASS") == "1"


def is_projectdiscovery_httpx() -> bool:
    """The name `httpx` collides with the Python HTTP client. Only treat it as
    the ProjectDiscovery recon tool if its help text advertises probe flags."""
    if not have("httpx"):
        return False
    try:
        out = subprocess.run(
            ["httpx", "-h"], capture_output=True, text=True, timeout=10
        )
        text = (out.stdout + out.stderr).lower()
        return "-silent" in text and ("-title" in text or "-status-code" in text or "-sc" in text)
    except Exception:
        return False


def run_tool(cmd: list[str], stdin_data: str | None = None, timeout: int = 300) -> str:
    try:
        result = subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout or ""
    except Exception as exc:  # noqa: BLE001
        log(f"tool failed ({' '.join(cmd[:2])}): {exc}")
        return ""


# --------------------------------------------------------------------------
# Step 1: scope validation
# --------------------------------------------------------------------------

def validate_scope(domain: str, authorized: bool) -> str:
    domain = domain.strip().lower().rstrip(".")
    domain = re.sub(r"^https?://", "", domain).split("/")[0]
    if not DOMAIN_RE.match(domain):
        raise SystemExit(f"Invalid domain: {domain!r}")
    if not authorized:
        raise SystemExit(
            "Refusing to scan without authorization.\n"
            "Only scan domains you own or are explicitly authorized to test.\n"
            "Re-run with --i-am-authorized or set RECON_AUTHORIZED=1."
        )
    return domain


# --------------------------------------------------------------------------
# Step 2: passive enumeration
# --------------------------------------------------------------------------

def _fetch(url: str) -> bytes:
    """Fetch a URL, retrying with an unverified TLS context if the environment
    performs TLS interception (self-signed cert in chain)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.read()
    except urllib.error.URLError as exc:
        if isinstance(getattr(exc, "reason", None), ssl.SSLError):
            log("crt.sh: TLS verification failed (interception?), retrying unverified")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
                return resp.read()
        raise


def crtsh(domain: str) -> set[str]:
    found: set[str] = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        data = json.loads(_fetch(url).decode("utf-8", "replace"))
        for row in data:
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and DOMAIN_RE.match(name):
                    found.add(name)
    except Exception as exc:  # noqa: BLE001
        log(f"crt.sh lookup failed: {exc}")
    return found


def passive_enum(domain: str) -> set[str]:
    subs: set[str] = set()

    if have("subfinder"):
        log("passive: subfinder")
        out = run_tool(["subfinder", "-silent", "-d", domain])
        subs.update(line.strip().lower() for line in out.splitlines() if line.strip())

    if have("assetfinder"):
        log("passive: assetfinder")
        out = run_tool(["assetfinder", "--subs-only", domain])
        subs.update(line.strip().lower() for line in out.splitlines() if line.strip())

    if have("amass") and not skip_amass():
        log("passive: amass (passive, capped)")
        out = run_tool(
            ["amass", "enum", "-passive", "-norecursive", "-timeout", "2", "-d", domain],
            timeout=150,
        )
        for line in out.splitlines():
            token = line.strip().lower().split()[0] if line.strip() else ""
            if token.endswith(domain) and DOMAIN_RE.match(token):
                subs.add(token)

    log("passive: crt.sh")
    subs.update(crtsh(domain))

    subs = {s for s in subs if s == domain or s.endswith("." + domain)}
    subs.add(domain)
    return subs


# --------------------------------------------------------------------------
# Step 3: active enumeration
# --------------------------------------------------------------------------

def active_enum(domain: str) -> set[str]:
    subs: set[str] = set()
    if have("amass") and not skip_amass():
        log("active: amass (active, capped)")
        out = run_tool(["amass", "enum", "-active", "-timeout", "5", "-d", domain], timeout=360)
        for line in out.splitlines():
            token = line.strip().lower().split()[0] if line.strip() else ""
            if token.endswith(domain) and DOMAIN_RE.match(token):
                subs.add(token)
    else:
        log("active: amass unavailable or skipped, skipping active enumeration")
    return subs


# --------------------------------------------------------------------------
# Step 5: DNS resolution
# --------------------------------------------------------------------------

def resolve_native(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


def dns_resolution(subs: list[str]) -> dict[str, list[str]]:
    resolved: dict[str, list[str]] = {}
    if have("dnsx"):
        log("dns: dnsx")
        out = run_tool(["dnsx", "-silent", "-a", "-resp", "-json"], stdin_data="\n".join(subs))
        for line in out.splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = row.get("host", "").lower()
            ips = row.get("a") or []
            if host:
                resolved[host] = ips
        if resolved:
            return resolved
        log("dns: dnsx returned nothing, using native resolver")

    log("dns: native socket resolver")
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
        for host, ips in zip(subs, pool.map(resolve_native, subs)):
            if ips:
                resolved[host] = ips
    return resolved


# --------------------------------------------------------------------------
# Step 6 + 8: HTTP probe and tech detection
# --------------------------------------------------------------------------

def probe_native_one(host: str) -> dict | None:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
                body = resp.read(65536).decode("utf-8", "replace")
                headers = {k.lower(): v for k, v in resp.headers.items()}
                status = resp.status
                final_url = resp.geturl()
        except urllib.error.HTTPError as exc:
            body = ""
            headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            status = exc.code
            final_url = url
        except Exception:
            continue

        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else ""
        return {
            "url": final_url,
            "input": host,
            "status_code": status,
            "title": title,
            "webserver": headers.get("server", ""),
            "tech": detect_tech_native(headers, body),
            "content_length": len(body),
            "scheme": scheme,
        }
    return None


def detect_tech_native(headers: dict, body: str) -> list[str]:
    tech: set[str] = set()
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        tech.add(server.split("/")[0])
    if powered:
        tech.add(powered.split("/")[0])
    signatures = {
        "WordPress": ("wp-content", "wp-includes"),
        "Laravel": ("laravel_session", "xsrf-token"),
        "Django": ("csrftoken", "__admin_media_prefix__"),
        "React": ("__react", "data-reactroot", "react-dom"),
        "Vue.js": ("data-v-", "__vue__"),
        "Angular": ("ng-version", "ng-app"),
        "Drupal": ("drupal-settings-json", "sites/default/files"),
        "Joomla": ("joomla", "/media/jui/"),
        "Nginx": ("nginx",),
        "Apache": ("apache",),
        "Cloudflare": ("cloudflare",),
    }
    haystack = (body[:20000] + " " + " ".join(headers.values())).lower()
    for name, needles in signatures.items():
        if any(n in haystack for n in needles):
            tech.add(name)
    return sorted(t for t in tech if t)


def http_probe(subs: list[str]) -> list[dict]:
    results: list[dict] = []
    if is_projectdiscovery_httpx():
        log("http: httpx (ProjectDiscovery)")
        out = run_tool(
            ["httpx", "-silent", "-json", "-title", "-status-code", "-tech-detect",
             "-web-server", "-follow-redirects", "-no-color"],
            stdin_data="\n".join(subs),
            timeout=600,
        )
        for line in out.splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            results.append({
                "url": row.get("url", ""),
                "input": row.get("input") or row.get("host", ""),
                "status_code": row.get("status_code") or row.get("status-code") or 0,
                "title": row.get("title", ""),
                "webserver": row.get("webserver") or row.get("web-server", ""),
                "tech": row.get("tech") or row.get("technologies") or [],
                "content_length": row.get("content_length") or row.get("content-length") or 0,
                "scheme": (row.get("url", "").split("://")[0] or ""),
            })
        if results:
            return results
        log("http: httpx returned nothing, using native prober")
    else:
        log("http: ProjectDiscovery httpx not found, using native urllib prober")

    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as pool:
        for res in pool.map(probe_native_one, subs):
            if res:
                results.append(res)
    return results


# --------------------------------------------------------------------------
# Step 7: screenshots
# --------------------------------------------------------------------------

def screenshots(urls: list[str], out_dir: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not urls:
        return mapping
    shots_dir = out_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    if have("gowitness"):
        log("screenshots: gowitness")
        url_file = out_dir / "_alive_urls.txt"
        url_file.write_text("\n".join(urls), encoding="utf-8")
        run_tool([
            "gowitness", "scan", "file", "-f", str(url_file),
            "--screenshot-path", str(shots_dir),
        ], timeout=600)
        for png in shots_dir.glob("*.png"):
            mapping[png.stem] = str(png.relative_to(out_dir))
    else:
        log("screenshots: gowitness not installed, skipping (install for visual evidence)")
    return mapping


# --------------------------------------------------------------------------
# Step 8: risk tagging
# --------------------------------------------------------------------------

def classify(record: dict) -> dict:
    host = (record.get("input") or "").lower()
    url = (record.get("url") or "").lower()
    title = (record.get("title") or "").lower()
    status = record.get("status_code") or 0
    blob = f"{host} {url} {title}"

    tags: list[str] = []
    if any(h in blob for h in ADMIN_HINTS):
        tags.append("admin-panel")
    if any(h in blob for h in LOGIN_HINTS):
        tags.append("login-page")
    if any(re.search(rf"(^|[.-]){h}", host) for h in DEV_HINTS):
        tags.append("dev-environment")

    risk = "INFO"
    reasons: list[str] = []
    live = 200 <= status < 400
    if "admin-panel" in tags and live:
        risk = "HIGH"
        reasons.append("Administrative interface appears publicly reachable.")
    elif "dev-environment" in tags and live:
        risk = "HIGH"
        reasons.append("Development/staging host is publicly reachable.")
    elif "login-page" in tags and live:
        risk = "MEDIUM"
        reasons.append("Authentication interface exposed to the internet.")
    elif live:
        risk = "LOW"
        reasons.append("Live host contributing to attack surface.")
    else:
        reasons.append(f"Responded with status {status}.")

    record["tags"] = tags
    record["risk"] = risk
    record["risk_reasons"] = reasons
    return record


RISK_WEIGHT = {"HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}


# --------------------------------------------------------------------------
# workspace + orchestration
# --------------------------------------------------------------------------

def write_lines(path: Path, lines) -> None:
    path.write_text("\n".join(sorted(set(lines))) + ("\n" if lines else ""), encoding="utf-8")


def build_csv(records: list[dict]) -> str:
    import csv
    import io
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["host", "url", "status", "title", "webserver", "tech", "tags", "risk"])
    for r in records:
        writer.writerow([
            r.get("input", ""),
            r.get("url", ""),
            r.get("status_code", ""),
            r.get("title", ""),
            r.get("webserver", ""),
            "; ".join(r.get("tech", []) or []),
            "; ".join(r.get("tags", []) or []),
            r.get("risk", ""),
        ])
    return buf.getvalue()


def run(domain: str, workspace: Path, deep: bool) -> dict:
    started = time.time()
    out_dir = workspace / domain
    out_dir.mkdir(parents=True, exist_ok=True)

    log(f"workspace: {out_dir}")

    passive = passive_enum(domain)
    write_lines(out_dir / "passive.txt", passive)
    log(f"passive: {len(passive)} candidates")

    active: set[str] = set()
    if deep:
        active = active_enum(domain)
        write_lines(out_dir / "active.txt", active)
        log(f"active: {len(active)} candidates")

    all_subs = sorted(passive | active)
    write_lines(out_dir / "subdomains.txt", all_subs)
    log(f"unique subdomains: {len(all_subs)}")

    resolved = dns_resolution(all_subs)
    (out_dir / "dns.json").write_text(json.dumps(resolved, indent=2), encoding="utf-8")
    log(f"resolved: {len(resolved)}")

    resolved_hosts = sorted(resolved.keys())
    probed = http_probe(resolved_hosts) if resolved_hosts else []
    probed = [classify(r) for r in probed]
    alive_urls = [r["url"] for r in probed if r.get("url")]
    write_lines(out_dir / "alive.txt", alive_urls)
    log(f"alive http(s): {len(probed)}")

    shot_map = screenshots(alive_urls, out_dir)
    for r in probed:
        host = r.get("input", "")
        for stem, rel in shot_map.items():
            if host and host in stem:
                r["screenshot"] = rel
                break

    tech_index: dict[str, int] = {}
    for r in probed:
        for t in r.get("tech", []) or []:
            tech_index[t] = tech_index.get(t, 0) + 1
    (out_dir / "technologies.json").write_text(json.dumps(tech_index, indent=2), encoding="utf-8")

    risk_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for r in probed:
        risk_counts[r.get("risk", "INFO")] += 1
    risk_score = sum(RISK_WEIGHT[k] * v for k, v in risk_counts.items())

    results = {
        "domain": domain,
        "generated_at": now_iso(),
        "duration_seconds": round(time.time() - started, 1),
        "mode": "deep" if deep else "standard",
        "tools": {
            "subfinder": have("subfinder"),
            "assetfinder": have("assetfinder"),
            "amass": have("amass"),
            "dnsx": have("dnsx"),
            "httpx_projectdiscovery": is_projectdiscovery_httpx(),
            "gowitness": have("gowitness"),
        },
        "counts": {
            "subdomains": len(all_subs),
            "resolved": len(resolved),
            "alive": len(probed),
        },
        "risk_counts": risk_counts,
        "risk_score": risk_score,
        "technologies": tech_index,
        "hosts": probed,
    }
    (out_dir / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out_dir / "hosts.csv").write_text(build_csv(probed), encoding="utf-8")

    log(f"done in {results['duration_seconds']}s -> {out_dir}/results.json")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Authorized subdomain recon orchestrator")
    parser.add_argument("domain", help="Target apex domain (you must be authorized to test it)")
    parser.add_argument("--workspace", default="recon", help="Base workspace directory (default: recon)")
    parser.add_argument("--deep", action="store_true", help="Enable active enumeration (amass active)")
    parser.add_argument("--i-am-authorized", action="store_true",
                        help="Confirm you own or are authorized to test the target")
    args = parser.parse_args()

    authorized = args.i_am_authorized or os.environ.get("RECON_AUTHORIZED") == "1"
    domain = validate_scope(args.domain, authorized)
    workspace = Path(args.workspace).expanduser().resolve()

    results = run(domain, workspace, args.deep)
    print(json.dumps({
        "domain": results["domain"],
        "workspace": str(workspace / domain),
        "counts": results["counts"],
        "risk_counts": results["risk_counts"],
        "risk_score": results["risk_score"],
    }, indent=2))


if __name__ == "__main__":
    main()
