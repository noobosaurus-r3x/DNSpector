"""AXFR (zone transfer) checks against every authoritative nameserver."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.resolver
import dns.zone

from dnspector.resolver import query_records, resolve_host_ips


@dataclass
class AxfrResult:
    nameserver: str
    ip: str
    success: bool
    records: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"nameserver": self.nameserver, "ip": self.ip, "success": self.success}
        if self.success:
            data["record_count"] = len(self.records)
            data["records"] = self.records
        else:
            data["error"] = self.error
        return data


def attempt_axfr(domain: str, server_ip: str, timeout: float = 10.0) -> tuple[bool, list[str] | str]:
    try:
        xfr = dns.query.xfr(server_ip, domain, lifetime=timeout, timeout=timeout, relativize=False)
        zone = dns.zone.from_xfr(xfr, relativize=False)
    except dns.exception.FormError as exc:
        return False, f"refused (FormError: {exc or 'no records returned'})"
    except dns.exception.Timeout:
        return False, "timed out"
    except (dns.exception.DNSException, OSError, EOFError) as exc:
        return False, str(exc) or exc.__class__.__name__
    records = []
    for name, node in sorted(zone.nodes.items(), key=lambda item: str(item[0])):
        records.extend(node.to_text(name).splitlines())
    return True, records


def pick_ips(ips: list[str], all_ips: bool) -> list[str]:
    """Keep one IPv4 and one IPv6 per nameserver unless ``all_ips`` (anycast NS often have many)."""
    if all_ips:
        return ips
    v4 = [ip for ip in ips if ":" not in ip][:1]
    v6 = [ip for ip in ips if ":" in ip][:1]
    return v4 + v6


def is_authoritative(domain: str, server_ip: str, timeout: float = 5.0) -> bool:
    """True when ``server_ip`` answers for ``domain`` itself (AA flag), not as a recursive resolver."""
    request = dns.message.make_query(domain, "SOA")
    request.flags &= ~dns.flags.RD
    try:
        response = dns.query.udp(request, server_ip, timeout=timeout)
    except (dns.exception.DNSException, OSError):
        return False
    return bool(response.flags & dns.flags.AA) and response.rcode() == dns.rcode.NOERROR


def check_zone_transfer(
    resolver: dns.resolver.Resolver,
    domain: str,
    nameserver: str | None = None,
    timeout: float = 10.0,
    all_ips: bool = False,
) -> list[AxfrResult]:
    """Try AXFR against every NS of ``domain``, plus ``nameserver`` when it is authoritative for it.

    ``nameserver`` is usually the resolver given with -n (1.1.1.1...), which never allows AXFR: it is
    only tried when it answers authoritatively, such as a hidden primary missing from the NS records.
    """
    targets: list[tuple[str, str]] = []
    ns_names = [ns.rstrip(".") for ns in query_records(resolver, domain, "NS")]
    for ns in sorted(ns_names):
        ips = pick_ips(resolve_host_ips(ns, timeout), all_ips)
        if not ips:
            targets.append((ns, ""))
        for ip in ips:
            targets.append((ns, ip))
    if nameserver and nameserver.rstrip(".").lower() not in {ns.lower() for ns in ns_names}:
        known = {ip for _ns, ip in targets}
        extra = [ip for ip in pick_ips(resolve_host_ips(nameserver, timeout), all_ips) if ip not in known]
        for ip in extra:
            if not ns_names or is_authoritative(domain, ip, min(timeout, 5.0)):
                targets.append((nameserver, ip))
    if not targets:
        error = "could not resolve nameserver" if nameserver and not ns_names else "no NS records found for domain"
        return [AxfrResult(nameserver or "", "", False, error=error)]

    results: list[AxfrResult] = []
    for ns, ip in targets:
        if not ip:
            results.append(AxfrResult(ns, "", False, error="could not resolve nameserver"))
            continue
        success, payload = attempt_axfr(domain, ip, timeout)
        if success:
            results.append(AxfrResult(ns, ip, True, records=payload))  # type: ignore[arg-type]
        else:
            results.append(AxfrResult(ns, ip, False, error=payload))  # type: ignore[arg-type]
    return results


def leaked_hosts(results: list[AxfrResult], domain: str) -> dict[str, str]:
    """Return {owner: cname_target} for CNAME records found in successful transfers."""
    cnames: dict[str, str] = {}
    for result in results:
        for record in result.records:
            parts = record.split()
            if len(parts) >= 5 and parts[3] == "CNAME":
                owner = parts[0].rstrip(".").lower()
                target = parts[4]
                if not target.endswith("."):
                    target = f"{target}.{domain}"
                cnames[owner] = target.rstrip(".").lower()
    return cnames


def leaked_names(results: list[AxfrResult], domain: str) -> set[str]:
    """Every owner name under ``domain`` disclosed by a successful transfer."""
    names: set[str] = set()
    suffix = "." + domain
    for result in results:
        for record in result.records:
            owner = record.split(" ", 1)[0].rstrip(".").lower()
            if owner.endswith(suffix) and not owner.startswith("*"):
                names.add(owner)
    return names
