"""Sub-zone delegations: lame delegations and NS takeover candidates on DNS providers that let anyone create zones."""

from __future__ import annotations

import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from dnspector.resolver import query, resolve_host_ips

# Provider -> claimability, after the community "can-i-take-over-dns" list. Always verify manually.
DNS_PROVIDERS: list[tuple[str, str, str]] = [
    ("awsdns", "AWS Route 53", "edge"), ("azure-dns", "Azure DNS", "vulnerable"),
    ("digitalocean.com", "DigitalOcean", "vulnerable"), ("googledomains.com", "Google Cloud DNS", "vulnerable"),
    ("nsone.net", "NS1", "vulnerable"), ("linode.com", "Linode", "vulnerable"), ("vultr.com", "Vultr", "vulnerable"),
    ("dnsimple.com", "DNSimple", "vulnerable"), ("dnsmadeeasy.com", "DNS Made Easy", "vulnerable"),
    ("he.net", "Hurricane Electric", "vulnerable"), ("domaincontrol.com", "GoDaddy", "vulnerable"),
    ("dreamhost.com", "DreamHost", "vulnerable"), ("bluehost.com", "Bluehost", "vulnerable"),
    ("cloudflare.com", "Cloudflare", "edge"), ("hetzner.com", "Hetzner", "edge"), ("ns.cloudflare.com", "Cloudflare", "edge"),
]


def provider_of(ns_host: str) -> tuple[str, str] | None:
    host = ns_host.lower().rstrip(".")
    for needle, name, status in DNS_PROVIDERS:
        if needle in host:
            return name, status
    return None


def _ask(server: str, name: str, rtype: str, timeout: float) -> dns.message.Message | None:
    request = dns.message.make_query(name, rtype)
    request.flags &= ~dns.flags.RD
    try:
        return dns.query.udp(request, server, timeout=timeout)
    except (dns.exception.DNSException, OSError):
        return None


def referral(parent_ips: list[str], name: str, timeout: float) -> tuple[list[str], dict[str, list[str]]] | None:
    """Ask the parent's authoritative servers for ``name NS``: returns (NS hosts, glue) when it is a delegation."""
    for ip in parent_ips:
        response = _ask(ip, name, "NS", timeout)
        if response is None:
            continue
        # A referral puts the NS set in AUTHORITY; a server that also hosts the child answers it in ANSWER (still a zone cut).
        ns_hosts = sorted({r.target.to_text().rstrip(".").lower() for rrset in response.authority + response.answer
                           if rrset.rdtype == dns.rdatatype.NS and rrset.name.to_text().rstrip(".").lower() == name
                           for r in rrset})
        if not ns_hosts:
            return None  # answered from the parent zone itself (or NXDOMAIN): not delegated
        glue: dict[str, list[str]] = {}
        for rrset in response.additional:
            if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                glue.setdefault(rrset.name.to_text().rstrip(".").lower(), []).extend(r.address for r in rrset)
        return ns_hosts, glue
    return None


def check_server(zone: str, ns_host: str, ips: list[str], timeout: float) -> dict[str, Any]:
    state: dict[str, Any] = {"ns": ns_host, "ips": ips[:2]}
    if not ips:
        state["status"] = "NS does not resolve"
        return state
    for ip in ips[:2]:
        if not ipaddress.ip_address(ip).is_global:
            state["status"] = "private address"
            return state
        response = _ask(ip, zone, "SOA", timeout)
        if response is None:
            state["status"] = "timeout"
            continue
        rcode = dns.rcode.to_text(response.rcode())
        authoritative = bool(response.flags & dns.flags.AA)
        state["status"] = "ok" if rcode == "NOERROR" and authoritative else (rcode if rcode != "NOERROR" else "not authoritative")
        if state["status"] == "ok":
            return state
    return state


def audit(resolver: dns.resolver.Resolver, domain: str, names: set[str], timeout: float = 4.0, threads: int = 10,
          limit: int = 1500) -> dict[str, Any]:
    parent_ips = [ip for ns in query(resolver, domain, "NS").records for ip in resolve_host_ips(ns.rstrip("."), timeout)[:1]]
    parent_ips = [ip for ip in parent_ips if ":" not in ip] or parent_ips
    candidates = sorted({n for n in names if n.endswith("." + domain)})[:limit]
    if not parent_ips or not candidates:
        return {"checked": 0, "delegations": []}

    def inspect(name: str) -> dict[str, Any] | None:
        found = referral(parent_ips, name, timeout)
        if not found:
            return None
        ns_hosts, glue = found
        servers = [check_server(name, ns, glue.get(ns) or resolve_host_ips(ns, timeout), timeout) for ns in ns_hosts]
        ok = any(s["status"] == "ok" for s in servers)
        provider = next((p for p in (provider_of(ns) for ns in ns_hosts) if p), None)
        entry: dict[str, Any] = {"zone": name, "ns": ns_hosts, "servers": servers, "healthy": ok}
        if provider:
            entry["provider"], entry["claimable"] = provider
        return entry

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        delegations = [d for d in pool.map(inspect, candidates) if d]
    return {"checked": len(candidates), "delegations": delegations}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    for d in data.get("delegations", []):
        if d["healthy"]:
            continue
        states = ", ".join(f"{s['ns']}: {s['status']}" for s in d["servers"])
        if d.get("provider") and d["servers"] and all(s["status"] in ("REFUSED", "SERVFAIL", "NXDOMAIN", "not authoritative") for s in d["servers"]):
            severity = "HIGH" if d["claimable"] == "vulnerable" else "MEDIUM"
            out.append({"severity": severity, "title": f"NS delegation takeover candidate: {d['zone']} ({d['provider']})",
                        "detail": f"{states}. Anyone may be able to create this zone at {d['provider']}; verify manually."})
        else:
            out.append({"severity": "LOW", "title": f"Lame delegation: {d['zone']}",
                        "detail": f"{states}. The sub-zone does not resolve; check whether its nameserver domains can be registered."})
    return out
