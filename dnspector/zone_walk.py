"""DNSSEC NSEC zone walking: list every name of a zone signed with plain NSEC (not NSEC3)."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver

from dnspector.resolver import query, resolve_host_ips


def _ask(server: str, name: dns.name.Name, rtype: str, timeout: float) -> dns.message.Message | None:
    request = dns.message.make_query(name, rtype, want_dnssec=True)
    request.flags &= ~dns.flags.RD
    try:
        response = dns.query.udp(request, server, timeout=timeout)
        if response.flags & dns.flags.TC:
            response = dns.query.tcp(request, server, timeout=timeout)
        return response
    except (dns.exception.DNSException, OSError):
        return None


def _nsec_in(response: dns.message.Message | None, owner: dns.name.Name | None = None):
    if response is None:
        return None
    for section in (response.answer, response.authority):
        for rrset in section:
            if rrset.rdtype == dns.rdatatype.NSEC and (owner is None or rrset.name == owner):
                return rrset
    return None


def _types(rdata: Any) -> list[str]:
    try:
        return sorted(dns.rdatatype.to_text(t) for window, bitmap in rdata.windows
                      for i, byte in enumerate(bitmap) for bit in range(8) if byte & (0x80 >> bit)
                      for t in [window * 256 + i * 8 + bit])
    except AttributeError:
        return []


def next_name(server: str, current: dns.name.Name, timeout: float) -> tuple[dns.name.Name, list[str]] | None:
    """Return (next owner, types at ``current``) using three probing strategies."""
    rrset = _nsec_in(_ask(server, current, "NSEC", timeout), current)
    if rrset is None:  # 1. epsilon child: \000.current -> NXDOMAIN covered by current's NSEC
        child = dns.name.Name((b"\x00",) + current.labels)
        rrset = _nsec_in(_ask(server, child, "A", timeout))
    if rrset is None and len(current.labels) > 1:  # 2. sibling just after current (delegations)
        sibling = dns.name.Name((current.labels[0] + b"\x00",) + current.labels[1:])
        rrset = _nsec_in(_ask(server, sibling, "A", timeout))
    if rrset is None:
        return None
    rdata = rrset[0]
    return rdata.next, _types(rdata)


def walk(resolver: dns.resolver.Resolver, domain: str, max_names: int = 2000, timeout: float = 5.0,
         resolve: bool = True, threads: int = 20) -> dict[str, Any]:
    origin = dns.name.from_text(domain)
    result: dict[str, Any] = {"domain": domain, "mode": "unsigned", "walkable": False, "names": {}}
    ns_ips = [ip for ns in query(resolver, domain, "NS").records for ip in resolve_host_ips(ns.rstrip("."), timeout)[:1]]
    ns_ips = [ip for ip in ns_ips if ":" not in ip] or ns_ips
    if not ns_ips:
        result["error"] = "no reachable authoritative nameserver"
        return result
    server = ns_ips[0]
    if not query(resolver, domain, "DNSKEY").records:
        return result
    if query(resolver, domain, "NSEC3PARAM").records:
        result["mode"] = "nsec3"
        result["note"] = "NSEC3 hashes names; walking is not possible (hashes could be collected and cracked offline)"
        return result
    result["mode"] = "nsec"
    start = time.monotonic()
    current = origin
    names: dict[str, list[str]] = {}
    failures = 0
    while len(names) < max_names:
        step = next_name(server, current, timeout)
        if step is None:
            failures += 1
            if failures > 2 or len(ns_ips) <= failures:
                if names:
                    result["error"] = f"walk interrupted after {len(names)} names (no NSEC returned)"
                else:
                    result["mode"] = "dnskey-only"
                    result["note"] = "DNSKEY published but the servers return no NSEC records (zone not fully signed)"
                break
            server = ns_ips[failures % len(ns_ips)]
            continue
        nxt, types = step
        if current != origin:
            names[current.to_text().rstrip(".").lower()] = types
        else:
            result["apex_types"] = types
        if nxt.labels and nxt.labels[0] == b"\x00":
            result["mode"] = "nsec-synthetic"
            result["note"] = "online signing with synthetic NSEC (white/black lies, e.g. Cloudflare): no real names leak"
            names.clear()
            break
        if nxt == origin or not nxt.is_subdomain(origin):
            result["walkable"] = True
            result["complete"] = True
            break
        if nxt.to_text().rstrip(".").lower() in names:
            break
        current = nxt
    else:
        result["walkable"] = True
        result["complete"] = False
        result["note"] = f"stopped at --walk-limit {max_names}"
    if names:
        result["walkable"] = True
    result["names"] = names
    result["duration_seconds"] = round(time.monotonic() - start, 2)
    if resolve and names:
        def addresses(host: str) -> tuple[str, list[str]]:
            types = names[host]
            ips: list[str] = []
            if "A" in types:
                ips += query(resolver, host, "A").records
            if "AAAA" in types:
                ips += query(resolver, host, "AAAA").records
            return host, ips
        candidates = [h for h, t in names.items() if "A" in t or "AAAA" in t]
        with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
            result["resolved"] = {h: ips for h, ips in pool.map(addresses, candidates) if ips}
    return result


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    if data.get("mode") == "nsec" and data.get("names"):
        count = len(data["names"])
        return [{"severity": "LOW", "title": f"DNSSEC NSEC zone walking exposes {count} names",
                 "detail": "Plain NSEC lets anyone enumerate the whole zone; NSEC3 with opt-out or online signing prevents it."}]
    return []
