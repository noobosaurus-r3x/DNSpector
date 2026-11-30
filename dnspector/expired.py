"""Domains referenced by the target (CNAME, MX, NS, SPF include, DMARC reports, SRV) that are unregistered or expiring."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import requests

from dnspector.email_security import find_spf
from dnspector.resolver import query, registrable_domain

USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.8; +https://github.com/noobosaurus-r3x/DNSpector)"
IMPACT = {
    "NS": ("HIGH", "whoever registers it controls DNS answers for the delegated zone"),
    "SPF include": ("HIGH", "whoever registers it can publish an SPF record that authorises their own mail servers"),
    "CNAME": ("HIGH", "whoever registers it serves content on the pointing hostname (subdomain takeover)"),
    "MX": ("HIGH", "whoever registers it receives the mail sent to the target"),
    "SRV": ("MEDIUM", "clients following the SRV record would connect to the new owner"),
    "DMARC report": ("LOW", "DMARC reports (sender IPs, volumes) would be delivered to the new owner"),
}


def spf_tree(resolver: dns.resolver.Resolver, domain: str, depth: int = 0, seen: set[str] | None = None) -> set[str]:
    """Every domain reached through include: / redirect= starting from ``domain``."""
    seen = seen if seen is not None else set()
    if depth > 6 or domain in seen:
        return set()
    seen.add(domain)
    spf = find_spf(resolver, domain) or ""
    out: set[str] = set()
    for term in spf.split()[1:]:
        term = term.lstrip("+-~?")
        match = re.match(r"(?:include:|redirect=)([^\s]+)", term, re.I)
        if match and "%{" not in match.group(1):
            target = match.group(1).lower().rstrip(".")
            out.add(target)
            out |= spf_tree(resolver, target, depth + 1, seen)
    return out


def collect_references(resolver: dns.resolver.Resolver, domain: str, result: dict[str, Any]) -> dict[str, set[str]]:
    """host -> set of reference kinds, for every external hostname the target depends on."""
    refs: dict[str, set[str]] = {}

    def add(host: str | None, kind: str) -> None:
        if not host:
            return
        host = host.lower().rstrip(".")
        if host and "." in host:  # keep _spf.* style names: the registrable domain is what matters
            refs.setdefault(host, set()).add(kind)

    records = result.get("records") or {}
    for rec in (records.get("MX") or {}).get("records", []) or query(resolver, domain, "MX").records:
        add(rec.split()[-1], "MX")
    for rec in (records.get("NS") or {}).get("records", []) or query(resolver, domain, "NS").records:
        add(rec, "NS")
    for rec in (records.get("CNAME") or {}).get("records", []):
        add(rec, "CNAME")
    for target in spf_tree(resolver, domain):
        add(target, "SPF include")
    dmarc = ((result.get("email") or {}).get("dmarc_tags") or {})
    for tag in ("rua", "ruf"):
        for address in re.findall(r"mailto:[^@,\s]+@([^,!\s;]+)", dmarc.get(tag, ""), re.I):
            add(address, "DMARC report")
    for host, info in ((result.get("subdomains") or {}).get("resolved") or {}).items():
        add(info.get("cname"), "CNAME")
    for section in ("bruteforce", "permutations"):
        data = result.get(section) or {}
        for info in {**(data.get("found") or {}), **(data.get("recursive") or {})}.values():
            add(info.get("cname"), "CNAME")
    for info in ((result.get("checks") or {}).get("cname_targets") or {}).values():
        add(info.get("target"), "CNAME")
    srv = result.get("srv") or {}
    for item in srv.get("srv", []):
        for record in item["records"]:
            add(record["target"], "SRV")
    for item in srv.get("hosts", []):
        add(item.get("cname"), "CNAME")
    for delegation in (result.get("delegations") or {}).get("delegations", []):
        for ns in delegation["ns"]:
            add(ns, "NS")
    own = registrable_domain(domain)
    return {h: k for h, k in refs.items() if registrable_domain(h) != own}


def rdap_status(session: requests.Session, name: str, timeout: float) -> dict[str, Any]:
    try:
        response = session.get(f"https://rdap.org/domain/{name}", timeout=timeout, headers={"Accept": "application/rdap+json"})
    except requests.RequestException:
        return {"rdap": "unreachable"}
    if response.status_code == 404:
        return {"rdap": "not found"}
    if not response.ok:
        return {"rdap": f"HTTP {response.status_code}"}
    try:
        data = response.json()
    except ValueError:
        return {"rdap": "invalid answer"}
    status = [s.lower() for s in data.get("status", [])]
    expires = next((e.get("eventDate") for e in data.get("events", []) if e.get("eventAction") == "expiration"), None)
    return {"rdap": "registered", "status": status, "expires": expires}


def check(resolver: dns.resolver.Resolver, domain: str, result: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    refs = collect_references(resolver, domain, result)
    by_domain: dict[str, dict[str, Any]] = {}
    for host, kinds in refs.items():
        entry = by_domain.setdefault(registrable_domain(host), {"hosts": set(), "kinds": set()})
        entry["hosts"].add(host)
        entry["kinds"] |= kinds
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT

    def inspect(item: tuple[str, dict[str, Any]]) -> dict[str, Any]:
        name, entry = item
        row: dict[str, Any] = {"domain": name, "hosts": sorted(entry["hosts"]), "kinds": sorted(entry["kinds"])}
        status = query(resolver, name, "NS").status
        row["dns"] = status
        if status == "NXDOMAIN":
            row.update(rdap_status(session, name, timeout))
            row["state"] = "available?" if row["rdap"] in ("not found", "unreachable", "invalid answer") or row["rdap"].startswith("HTTP") else "registered, no NS"
            if row["rdap"] == "not found":
                row["state"] = "unregistered"
        elif status in ("OK", "NOERROR"):
            row["state"] = "registered"
        else:
            row["state"] = f"unknown ({status})"
        if row["state"].startswith("registered") and row.get("status") and any("pending delete" in s or "redemption" in s for s in row["status"]):
            row["state"] = "expiring"
        return row

    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(inspect, sorted(by_domain.items())))
    return {"checked": len(rows), "domains": rows}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    order = ["NS", "SPF include", "CNAME", "MX", "SRV", "DMARC report"]
    for row in data.get("domains", []):
        if row["state"] not in ("unregistered", "available?", "expiring", "registered, no NS"):
            continue
        kind = min(row["kinds"], key=lambda k: order.index(k) if k in order else 99)
        severity, impact = IMPACT.get(kind, ("MEDIUM", "the reference would resolve to the new owner"))
        if row["state"] in ("available?", "registered, no NS"):
            severity = {"HIGH": "MEDIUM", "MEDIUM": "LOW"}.get(severity, severity)
        out.append({"severity": severity, "title": f"Referenced domain {row['domain']} is {row['state']} ({', '.join(row['kinds'])})",
                    "detail": f"used by {', '.join(row['hosts'][:4])}; {impact}. Check availability at a registrar before reporting."})
    return out
