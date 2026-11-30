"""Related root domains: certificates issued to the same organisation (crt.sh) and the brand on other TLDs."""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import requests

from dnspector.resolver import query, registrable_domain

TLDS = ["com", "net", "org", "io", "co", "fr", "de", "eu", "uk", "co.uk", "es", "it", "nl", "be", "ch", "at", "ca", "us",
        "app", "dev", "ai", "tech", "cloud", "info", "biz", "me", "pro", "online", "group", "digital", "finance"]
DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
REDACTED = re.compile(r"redacted|privacy|private|withheld|data protected|not disclosed|proxy|whoisguard|domains by proxy|gdpr", re.I)


def organisations(result: dict[str, Any]) -> list[str]:
    orgs: list[str] = []
    registrant = ((result.get("whois") or {}).get("registrant") or {}).get("organization")
    if registrant and not REDACTED.search(registrant):
        orgs.append(registrant)
    for row in (result.get("http") or {}).get("hosts", []):
        org = (row.get("tls") or {}).get("subject_org")
        if org and not REDACTED.search(org):
            orgs.append(org)
    return list(dict.fromkeys(orgs))[:2]


def crtsh_by_org(session: requests.Session, org: str, timeout: float) -> set[str] | None:
    for attempt in range(2):
        try:
            response = session.get("https://crt.sh/", params={"O": org, "output": "json"}, timeout=timeout)
            if response.status_code in (502, 503, 504):
                time.sleep(3)
                continue
            response.raise_for_status()
            names = {n.strip().lstrip("*.").rstrip(".").lower() for entry in response.json()
                     for n in str(entry.get("name_value", "")).split("\n")}
            return {registrable_domain(n) for n in names if DOMAIN_RE.fullmatch(n)}
        except (requests.RequestException, ValueError):
            if attempt:
                return None
            time.sleep(3)
    return None


def fingerprint(resolver: dns.resolver.Resolver, name: str) -> dict[str, set[str]]:
    return {
        "ns": {r.rstrip(".").lower() for r in query(resolver, name, "NS").records},
        "mx": {r.split()[-1].rstrip(".").lower() for r in query(resolver, name, "MX").records},
        "a": set(query(resolver, name, "A").records),
    }


def find(resolver: dns.resolver.Resolver, domain: str, brands: list[str], result: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0 (compatible; DNSpector/2.6; +https://github.com/noobosaurus-r3x/DNSpector)"
    own = registrable_domain(domain)
    candidates: dict[str, set[str]] = {}
    orgs = organisations(result)
    crt_status: dict[str, str] = {}
    for org in orgs:
        names = crtsh_by_org(session, org, timeout)
        if names is None:
            crt_status[org] = "crt.sh unavailable"
            continue
        crt_status[org] = f"{len(names)} domains"
        for name in names - {own}:
            candidates.setdefault(name, set()).add(f"certificate O={org}")
    for brand in brands:
        for tld in TLDS:
            name = f"{brand}.{tld}"
            if name != own:
                candidates.setdefault(name, set())

    target = fingerprint(resolver, own)

    def inspect(item: tuple[str, set[str]]) -> dict[str, Any] | None:
        name, sources = item
        status = query(resolver, name, "SOA").status
        if status not in ("OK", "NOERROR"):
            return None
        info = fingerprint(resolver, name)
        evidence = sorted(sources)
        if info["ns"] and info["ns"] == target["ns"]:
            evidence.append("identical nameservers")
        elif info["ns"] & target["ns"]:
            evidence.append("shared nameserver")
        if info["mx"] and info["mx"] & target["mx"] and not all(m.endswith(("google.com", "outlook.com", "googlemail.com")) for m in info["mx"] & target["mx"]):
            evidence.append("shared MX")
        if info["a"] & target["a"]:
            evidence.append("shared IP")
        return {"domain": name, "evidence": evidence, "ns": sorted(info["ns"])[:4], "mx": sorted(info["mx"])[:3],
                "a": sorted(info["a"])[:3], "source": "crt.sh" if sources else "TLD sweep"}

    with ThreadPoolExecutor(max_workers=12) as pool:
        rows = [r for r in pool.map(inspect, sorted(candidates.items())) if r]
    rows.sort(key=lambda r: (-len(r["evidence"]), r["domain"]))
    return {"organisations": orgs, "crtsh": crt_status, "domains": rows}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    likely = [r for r in data.get("domains", []) if r["evidence"]]
    if not likely:
        return []
    return [{"severity": "INFO", "title": f"{len(likely)} related root domain(s) likely owned by the same organisation",
             "detail": ", ".join(f"{r['domain']} ({'; '.join(r['evidence'][:2])})" for r in likely[:6])}]
