"""IP enrichment: ASN / org / country via Team Cymru (RIPEstat as fallback), CDN vs origin, Shodan InternetDB (passive)."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import dns.reversename
import requests

from dnspector.resolver import query, system_resolver, txt_strings

USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.8; +https://github.com/noobosaurus-r3x/DNSpector)"

# ASN -> network type. "cdn" = reverse proxy hiding the origin; "cloud" = hosting that is often the origin.
CDN_ASNS = {
    13335: "Cloudflare", 209242: "Cloudflare", 20940: "Akamai", 16625: "Akamai", 12222: "Akamai",
    54113: "Fastly", 19551: "Imperva", 30148: "Sucuri", 60068: "CDN77", 22822: "Edgio", 15133: "Edgio",
    199524: "Gcore", 200325: "Bunny", 33438: "StackPath", 21859: "Zenlayer", 13414: "Twitter",
}
CLOUD_ASNS = {
    16509: "AWS", 14618: "AWS", 8987: "AWS", 15169: "Google", 396982: "Google Cloud", 19527: "Google",
    8075: "Microsoft Azure", 8068: "Microsoft", 16276: "OVH", 12876: "Scaleway", 14061: "DigitalOcean",
    24940: "Hetzner", 63949: "Akamai Linode", 20473: "Vultr", 45102: "Alibaba Cloud", 31898: "Oracle Cloud",
    36352: "ColoCrossing", 51167: "Contabo", 9009: "M247", 29802: "HIVELOCITY", 46606: "Unified Layer",
    26496: "GoDaddy", 8560: "IONOS", 21499: "Host Europe", 197540: "netcup", 60781: "Leaseweb", 16265: "Leaseweb",
    54825: "Packet/Equinix", 15817: "Mittwald", 50673: "Serverius", 13238: "Yandex Cloud", 132203: "Tencent Cloud",
    396507: "Vercel", 209: "Lumen", 393406: "DigitalOcean", 36459: "GitHub", 54763: "Netlify", 17012: "Webflow",
}
CDN_CNAME_HINTS = ("cloudfront.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "fastly.net",
                   "azureedge.net", "azurefd.net", "cdn77.org", "incapdns.net", "sucuri.net", "b-cdn.net",
                   "stackpathdns.com", "cdn.cloudflare.net", "gcdn.co", "edgecastcdn.net")


def _cymru_origin_name(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def cymru_bulk_bounded(ips: list[str], deadline: float = 12.0) -> dict[str, dict[str, Any]]:
    """Run the bulk whois in a daemon thread: if port 43 or the resolver hangs, give up after ``deadline`` seconds."""
    box: dict[str, dict[str, Any]] = {}

    def run() -> None:
        box.update(cymru_bulk(ips, timeout=8.0, attempts=2))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(deadline)
    return dict(box) if not worker.is_alive() else {}


RIPESTAT = "https://stat.ripe.net/data/{call}/data.json"


def ripestat_lookup(session: requests.Session, ip: str, timeout: float = 8.0) -> dict[str, Any] | None:
    """ASN, holder, prefix and registry country over HTTPS. None when RIPEstat is unreachable, {} when unrouted."""
    params = {"resource": ip, "sourceapp": "dnspector"}
    try:
        overview = session.get(RIPESTAT.format(call="prefix-overview"), params=params, timeout=timeout).json().get("data", {})
    except (requests.RequestException, ValueError):
        return None
    asns = overview.get("asns") or []
    if not asns:
        return {}
    info: dict[str, Any] = {"asn": int(asns[0]["asn"]), "org": asns[0].get("holder", ""), "prefix": overview.get("resource", ""),
                            "asn_source": "ripestat"}
    try:
        geo = session.get(RIPESTAT.format(call="rir-geo"), params=params, timeout=timeout).json().get("data", {})
        located = geo.get("located_resources") or []
        if located and located[0].get("location"):
            info["country"] = located[0]["location"]
    except (requests.RequestException, ValueError):
        pass
    return info


def cymru_bulk(ips: list[str], timeout: float = 15.0, attempts: int = 3) -> dict[str, dict[str, Any]]:
    """One TCP connection to whois.cymru.com for every IP (fast, recommended for bulk lookups).

    Retried with a pause: after a brute force the local resolver may be throttled and fail to resolve whois.cymru.com.
    """
    if not ips:
        return {}
    payload = "begin\nverbose\n" + "\n".join(ips) + "\nend\n"
    chunks: list[bytes] = []
    for attempt in range(attempts):
        chunks = []
        try:
            with socket.create_connection(("whois.cymru.com", 43), timeout=timeout) as sock:
                sock.sendall(payload.encode())
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
            break
        except OSError:
            time.sleep(2.0 * (attempt + 1))
    if not chunks:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for line in b"".join(chunks).decode(errors="replace").splitlines():
        fields = [f.strip() for f in line.split("|")]
        if len(fields) < 7 or not fields[0].isdigit():
            continue
        out[fields[1]] = {"asn": int(fields[0]), "prefix": fields[2], "country": fields[3],
                          "registry": fields[4], "org": fields[6], "asn_source": "cymru"}
    return out


def _cymru_txt(resolver: dns.resolver.Resolver, name: str, attempts: int = 2) -> list[str]:
    """Cymru's servers are slow to answer cold queries; retry once on timeout."""
    for _ in range(attempts):
        result = query(resolver, name, "TXT")
        if result.status != "TIMEOUT":
            return txt_strings(result.records)
    return []


def asn_lookup(resolver: dns.resolver.Resolver, ip: str, cache: dict[int, str]) -> dict[str, Any]:
    info: dict[str, Any] = {}
    texts = _cymru_txt(resolver, _cymru_origin_name(ip))
    if not texts:
        return info
    # "13335 | 104.16.0.0/13 | US | arin | 2014-03-28" (several lines when multi-origin; keep the first)
    fields = [f.strip() for f in texts[0].split("|")]
    try:
        asn = int(fields[0].split()[0])
    except (ValueError, IndexError):
        return info
    info.update({"asn": asn, "prefix": fields[1] if len(fields) > 1 else "", "country": fields[2] if len(fields) > 2 else ""})
    if asn not in cache:
        org_txt = _cymru_txt(resolver, f"AS{asn}.asn.cymru.com")
        org = org_txt[0].split("|")[-1].strip() if org_txt else ""
        cache[asn] = org
    info["org"] = cache[asn]
    return info


def classify(asn: int | None, org: str, cnames: list[str]) -> tuple[str, str]:
    if asn in CDN_ASNS:
        return "cdn", CDN_ASNS[asn]
    for cname in cnames:
        for hint in CDN_CNAME_HINTS:
            if cname.endswith(hint):
                return "cdn", hint.split(".")[0].title()
    if asn in CLOUD_ASNS:
        return "cloud", CLOUD_ASNS[asn]
    lowered = org.lower()
    for word, label in (("cloudflare", "Cloudflare"), ("akamai", "Akamai"), ("fastly", "Fastly"), ("incapsula", "Imperva")):
        if word in lowered:
            return "cdn", label
    return "other", org.split(",")[0].split(" - ")[-1].strip() if org else ""


def internetdb(ip: str, session: requests.Session, timeout: float, attempts: int = 3) -> dict[str, Any] | None:
    response = None
    for attempt in range(attempts):
        try:
            response = session.get(f"https://internetdb.shodan.io/{ip}", timeout=timeout, headers={"User-Agent": USER_AGENT})
        except requests.RequestException:
            response = None
        if response is not None and response.status_code not in (429, 500, 502, 503, 504):
            break
        time.sleep(1.5 * (attempt + 1))
    if response is None:
        return None
    if response.status_code == 404:
        return {"ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []}
    if response.status_code != 200:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    return {k: data.get(k, []) for k in ("ports", "hostnames", "cpes", "tags", "vulns")}


def ptr(resolver: dns.resolver.Resolver, ip: str) -> str:
    try:
        records = query(resolver, dns.reversename.from_address(ip).to_text(), "PTR").records
    except Exception:
        return ""
    return records[0].rstrip(".") if records else ""


MAIL_OR_INFRA = re.compile(r"^(mx\d*|mail\d*|smtp\d*|email|imap|pop3?|autodiscover|autoconfig|owa|ns\d*|intns\d*|dns\d*|vpn\d*)\.")
SENSITIVE_PORTS = {21, 23, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 11211, 27017}


def enrich(ip_hosts: dict[str, set[str]], host_cnames: dict[str, list[str]] | None = None,
           use_internetdb: bool = True, threads: int = 10, http_timeout: float = 10.0,
           primary_hosts: set[str] | None = None) -> dict[str, Any]:
    """``ip_hosts`` maps every IP to the hostnames that resolved to it."""
    host_cnames = host_cnames or {}
    resolver = system_resolver(5.0)  # Cymru needs recursion; never use the user's authoritative -n here.
    resolver.lifetime = 12.0
    cache: dict[int, str] = {}
    session = requests.Session()
    ips = sorted(ip_hosts, key=lambda ip: (ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)))

    public = [ip for ip in ips if ipaddress.ip_address(ip).is_global]
    bulk = cymru_bulk_bounded(public)
    # RIPEstat (HTTPS) fills whatever Cymru did not answer, e.g. when port 43 is blocked or rate limited.
    missing = [ip for ip in public if ip not in bulk]
    ripe: dict[str, dict[str, Any] | None] = {}
    if missing:
        with ThreadPoolExecutor(max_workers=8) as pool:
            ripe = dict(zip(missing, pool.map(lambda ip: ripestat_lookup(session, ip, min(http_timeout, 8.0)), missing)))
    ripestat_down = bool(missing) and all(v is None for v in ripe.values())

    def one(ip: str) -> dict[str, Any]:
        addr = ipaddress.ip_address(ip)
        row: dict[str, Any] = {"ip": ip, "version": addr.version, "hosts": sorted(ip_hosts[ip])}
        if not addr.is_global:
            row.update({"type": "private", "provider": "private/reserved range"})
            return row
        # Cymru bulk first, then RIPEstat; the slow DNS interface of Cymru only when both are unreachable.
        known = bulk.get(ip) or ripe.get(ip)
        if known:
            row.update(known)
        elif not bulk and ripestat_down:
            dns_info = asn_lookup(resolver, ip, cache)
            if dns_info:
                row.update({**dns_info, "asn_source": "cymru-dns"})
        cnames = [c for h in row["hosts"] for c in host_cnames.get(h, [])]
        row["type"], row["provider"] = classify(row.get("asn"), row.get("org", ""), cnames)
        row["ptr"] = ptr(resolver, ip)
        if use_internetdb:
            idb = internetdb(ip, session, http_timeout)
            if idb is not None:
                row["internetdb"] = idb
        return row

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        rows = list(pool.map(one, ips))

    # Origin hunting only makes sense when the main site hides behind a CDN (or most hosts do).
    primary_hosts = primary_hosts or set()
    primary_rows = [r for r in rows if primary_hosts & set(r["hosts"])]
    public_rows = [r for r in rows if r["type"] != "private"]
    cdn_share = sum(1 for r in public_rows if r["type"] == "cdn") / len(public_rows) if public_rows else 0
    uses_cdn = any(r["type"] == "cdn" for r in primary_rows) or cdn_share >= 0.5
    origin_candidates = [r["ip"] for r in rows if uses_cdn and r["type"] in ("cloud", "other")
                         and not all(MAIL_OR_INFRA.match(h) for h in r["hosts"])]
    asn_summary: dict[str, dict[str, Any]] = {}
    for r in rows:
        key = f"AS{r['asn']}" if r.get("asn") else r.get("type", "unknown")
        entry = asn_summary.setdefault(key, {"asn": key, "org": r.get("org", r.get("provider", "")), "type": r["type"], "ips": 0, "hosts": set()})
        entry["ips"] += 1
        entry["hosts"].update(r["hosts"])
    asns = sorted(({**v, "hosts": len(v["hosts"])} for v in asn_summary.values()), key=lambda v: -v["ips"])
    sources: dict[str, dict[str, int]] = {}  # how many IPs each service answered, for the data-sources summary
    if public:
        sources["Team Cymru"] = {"ok": sum(1 for ip in public if ip in bulk), "total": len(public)}
    if missing:
        sources["RIPEstat"] = {"ok": sum(1 for v in ripe.values() if v is not None), "total": len(missing)}
    if use_internetdb and public:
        sources["Shodan InternetDB"] = {"ok": sum(1 for r in rows if "internetdb" in r), "total": len(public)}
    return {"ips": rows, "asns": asns, "origin_candidates": origin_candidates, "uses_cdn": uses_cdn, "sources": sources}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    by_ip = {r["ip"]: r for r in data.get("ips", [])}
    if data.get("origin_candidates"):
        sample = ", ".join(f"{ip} ({', '.join(by_ip[ip]['hosts'][:2])})" for ip in data["origin_candidates"][:5])
        out.append({"severity": "INFO", "title": f"{len(data['origin_candidates'])} non-CDN IP(s) next to CDN-fronted hosts",
                    "detail": f"possible origin servers or unproxied services: {sample}"})
    for row in data.get("ips", []):
        idb = row.get("internetdb") or {}
        if idb.get("vulns"):
            out.append({"severity": "MEDIUM", "title": f"Shodan lists {len(idb['vulns'])} CVE(s) for {row['ip']}",
                        "detail": f"{', '.join(idb['vulns'][:6])} (banner-based, unverified) - hosts: {', '.join(row['hosts'][:3])}"})
        risky = sorted(set(idb.get("ports", [])) & SENSITIVE_PORTS)
        if risky and row.get("type") != "cdn":
            out.append({"severity": "LOW", "title": f"Sensitive ports exposed on {row['ip']}: {', '.join(map(str, risky))}",
                        "detail": f"per Shodan InternetDB - hosts: {', '.join(row['hosts'][:3])}"})
    return out
