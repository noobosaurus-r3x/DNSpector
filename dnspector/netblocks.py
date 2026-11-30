"""Netblocks owned by the organisation (SPF ip4/ip6, RIPEstat whois, ASN holder) and a PTR sweep over them."""

from __future__ import annotations

import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import dns.reversename
import requests

from dnspector.email_security import find_spf
from dnspector.resolver import query

RIPESTAT = "https://stat.ripe.net/data/{call}/data.json"
OWNER_KEYS = ("netname", "orgname", "org-name", "organization", "descr", "owner", "org", "customer")


def spf_ranges(resolver: dns.resolver.Resolver, domain: str, depth: int = 0, seen: set[str] | None = None) -> list[dict[str, str]]:
    """ip4/ip6 mechanisms in the domain's SPF and in includes that stay under the same domain."""
    seen = seen if seen is not None else set()
    spf = find_spf(resolver, domain) if domain not in seen else None
    seen.add(domain)
    out: list[dict[str, str]] = []
    if not spf or depth > 4:
        return out
    root = domain.split(".", 1)[1] if depth else domain
    for term in spf.split()[1:]:
        mech, _, arg = term.lstrip("+-~?").partition(":")
        if mech.lower() in ("ip4", "ip6") and arg:
            try:
                out.append({"cidr": str(ipaddress.ip_network(arg, strict=False)), "source": f"SPF {domain}"})
            except ValueError:
                continue
        elif mech.lower() == "include" and (arg == root or arg.endswith("." + root) or arg.endswith("." + domain)):
            out += spf_ranges(resolver, arg, depth + 1, seen)
    return out


def _ripestat(session: requests.Session, call: str, resource: str, timeout: float) -> dict[str, Any]:
    try:
        response = session.get(RIPESTAT.format(call=call), params={"resource": resource, "sourceapp": "dnspector"}, timeout=timeout)
        return response.json().get("data", {}) if response.ok else {}
    except (requests.RequestException, ValueError):
        return {}


def whois_owner(session: requests.Session, ip: str, timeout: float) -> dict[str, str]:
    data = _ripestat(session, "whois", ip, timeout)
    for record in data.get("records", []):
        fields = {item["key"].lower(): item["value"] for item in record}
        cidr = fields.get("cidr") or fields.get("inetnum") or fields.get("inet6num")
        if not cidr:
            continue
        owner = " / ".join(dict.fromkeys(fields[k] for k in OWNER_KEYS if fields.get(k)))
        if " - " in cidr:  # "a.b.c.d - e.f.g.h" ranges -> summarised CIDRs
            first, last = (ipaddress.ip_address(x.strip()) for x in cidr.split(" - "))
            cidr = ", ".join(str(n) for n in ipaddress.summarize_address_range(first, last))
        return {"cidr": cidr.split(",")[0].strip(), "owner": owner}
    return {}


def find_ranges(resolver: dns.resolver.Resolver, domain: str, brands: list[str], ip_rows: list[dict[str, Any]],
                timeout: float = 15.0) -> list[dict[str, str]]:
    session = requests.Session()
    session.headers["User-Agent"] = "DNSpector/2.8 (+https://github.com/noobosaurus-r3x/DNSpector)"
    ranges: dict[str, dict[str, str]] = {}
    for item in spf_ranges(resolver, domain):
        ranges.setdefault(item["cidr"], item)
    candidates = [r for r in ip_rows if r.get("type") in ("other", "cloud") and r.get("version") == 4][:40]

    def owner_of(row: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        return row, whois_owner(session, row["ip"], timeout)

    with ThreadPoolExecutor(max_workers=6) as pool:
        for row, info in pool.map(owner_of, candidates):
            owner = info.get("owner", "")
            if info.get("cidr") and any(b.lower() in owner.lower().replace(" ", "") or b.lower() in owner.lower() for b in brands):
                ranges.setdefault(info["cidr"], {"cidr": info["cidr"], "source": f"whois of {row['ip']}", "owner": owner})
    owned_asns = sorted({r["asn"] for r in ip_rows if r.get("asn") and any(b.lower() in r.get("org", "").lower() for b in brands)})
    for asn in owned_asns[:3]:
        for prefix in _ripestat(session, "announced-prefixes", f"AS{asn}", timeout).get("prefixes", [])[:50]:
            ranges.setdefault(prefix["prefix"], {"cidr": prefix["prefix"], "source": f"announced by AS{asn}"})
    # Drop networks contained in a bigger one we already have.
    nets = sorted(ranges.values(), key=lambda r: ipaddress.ip_network(r["cidr"]).num_addresses, reverse=True)
    kept: list[dict[str, str]] = []
    for item in nets:
        net = ipaddress.ip_network(item["cidr"])
        if not any(net.version == ipaddress.ip_network(k["cidr"]).version and net.subnet_of(ipaddress.ip_network(k["cidr"])) for k in kept):
            kept.append(item)
    return kept


def ptr_sweep(resolver: dns.resolver.Resolver, ranges: list[dict[str, str]], limit: int = 1024, threads: int = 30) -> dict[str, Any]:
    ips: list[str] = []
    # Small, precise ranges first (SPF /28s, /24s), then the big announced blocks.
    for item in sorted(ranges, key=lambda r: ipaddress.ip_network(r["cidr"]).num_addresses):
        net = ipaddress.ip_network(item["cidr"])
        if net.version != 4 or net.num_addresses > 65536:
            continue
        for ip in (net.hosts() if net.num_addresses > 2 else net):
            ips.append(str(ip))
            if len(ips) >= limit:
                break
        if len(ips) >= limit:
            break

    def lookup(ip: str) -> tuple[str, list[str]]:
        records = query(resolver, dns.reversename.from_address(ip).to_text(), "PTR").records
        return ip, [r.rstrip(".").lower() for r in records]

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        results = {ip: names for ip, names in pool.map(lookup, ips) if names}
    return {"swept": len(ips), "truncated": sum(ipaddress.ip_network(r["cidr"]).num_addresses for r in ranges
                                                if ipaddress.ip_network(r["cidr"]).version == 4) > len(ips),
            "ptr": results}


def run(resolver: dns.resolver.Resolver, domain: str, brands: list[str], ip_rows: list[dict[str, Any]],
        limit: int = 1024, threads: int = 30, timeout: float = 15.0) -> dict[str, Any]:
    ranges = find_ranges(resolver, domain, brands, ip_rows, timeout)
    sweep = ptr_sweep(resolver, ranges, limit, threads) if ranges else {"swept": 0, "truncated": False, "ptr": {}}
    in_domain = sorted({n for names in sweep["ptr"].values() for n in names if n == domain or n.endswith("." + domain)})
    return {"ranges": ranges, **sweep, "hosts_in_domain": in_domain}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    if data.get("ranges"):
        out.append({"severity": "INFO", "title": f"{len(data['ranges'])} netblock(s) attributed to the organisation",
                    "detail": ", ".join(r["cidr"] for r in data["ranges"][:8])})
    if data.get("hosts_in_domain"):
        out.append({"severity": "INFO", "title": f"PTR sweep found {len(data['hosts_in_domain'])} hostname(s) in the target domain",
                    "detail": ", ".join(data["hosts_in_domain"][:8])})
    return out
