"""Shared DNS resolution helpers built on dnspython (no shelling out to dig)."""

from __future__ import annotations

import ipaddress
import random
import string
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.resolver

DEFAULT_TIMEOUT = 5.0


class ResolverError(Exception):
    """Raised when a nameserver cannot be used."""


def normalize_domain(domain: str) -> str:
    """Lower-case, strip trailing dot and scheme-like prefixes, validate as a DNS name."""
    domain = domain.strip().lower()
    for prefix in ("http://", "https://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    domain = domain.split("/", 1)[0].rstrip(".")
    if not domain:
        raise ValueError("empty domain name")
    try:
        dns.name.from_text(domain)
    except dns.exception.DNSException as exc:
        raise ValueError(f"invalid domain name '{domain}': {exc}") from exc
    return domain


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def random_label(length: int = 12) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def system_resolver(timeout: float = DEFAULT_TIMEOUT) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    return resolver


def resolve_host_ips(host: str, timeout: float = DEFAULT_TIMEOUT) -> list[str]:
    """Return the A/AAAA addresses of ``host`` (or ``[host]`` when it is already an IP)."""
    if is_ip(host):
        return [host]
    resolver = system_resolver(timeout)
    ips: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, rtype)
            ips.extend(r.address for r in answer)
        except dns.exception.DNSException:
            continue
    return ips


def build_resolver(nameserver: str | None = None, timeout: float = DEFAULT_TIMEOUT) -> dns.resolver.Resolver:
    """Return a resolver pointed at ``nameserver`` (IP or hostname) or the system default."""
    resolver = system_resolver(timeout)
    if nameserver:
        ips = resolve_host_ips(nameserver, timeout)
        if not ips:
            raise ResolverError(f"could not resolve nameserver '{nameserver}'")
        resolver.nameservers = ips
    return resolver


@dataclass
class QueryResult:
    """Structured outcome of a single DNS query."""

    name: str
    rtype: str
    status: str  # OK, NOERROR (no data), NXDOMAIN, TIMEOUT, REFUSED, ERROR
    records: list[str] = field(default_factory=list)
    ttl: int | None = None
    canonical_name: str | None = None
    error: str | None = None
    flags: list[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return self.status == "OK" and bool(self.records)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "type": self.rtype,
            "status": self.status,
            "records": self.records,
        }
        if self.ttl is not None:
            data["ttl"] = self.ttl
        if self.canonical_name and self.canonical_name != self.name:
            data["canonical_name"] = self.canonical_name
        if self.error:
            data["error"] = self.error
        if self.flags:
            data["flags"] = self.flags
        return data


def query(resolver: dns.resolver.Resolver, name: str, rtype: str) -> QueryResult:
    """Run one query and return a :class:`QueryResult` instead of raising."""
    rtype = rtype.upper()
    try:
        answer = resolver.resolve(name, rtype, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return QueryResult(name, rtype, "NXDOMAIN")
    except dns.resolver.NoNameservers as exc:
        return QueryResult(name, rtype, "REFUSED", error=str(exc))
    except dns.exception.Timeout:
        return QueryResult(name, rtype, "TIMEOUT", error="query timed out")
    except dns.exception.DNSException as exc:
        return QueryResult(name, rtype, "ERROR", error=str(exc))

    flags = dns.flags.to_text(answer.response.flags).split()
    canonical = answer.canonical_name.to_text().rstrip(".") if answer.canonical_name else None
    if answer.rrset is None:
        return QueryResult(name, rtype, "NOERROR", canonical_name=canonical, flags=flags)

    records = sorted(rdata.to_text() for rdata in answer.rrset)
    return QueryResult(
        name,
        rtype,
        "OK",
        records=records,
        ttl=answer.rrset.ttl,
        canonical_name=canonical,
        flags=flags,
    )


def query_records(resolver: dns.resolver.Resolver, name: str, rtype: str) -> list[str]:
    """Convenience wrapper returning only the record texts (empty list on any failure)."""
    return query(resolver, name, rtype).records


def txt_strings(records: list[str]) -> list[str]:
    """Join the quoted chunks of TXT rdata into plain strings."""
    out: list[str] = []
    for record in records:
        chunks: list[str] = []
        current = ""
        in_quote = False
        escaped = False
        for char in record:
            if escaped:
                current += char
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                if in_quote:
                    chunks.append(current)
                    current = ""
                in_quote = not in_quote
            elif in_quote:
                current += char
        out.append("".join(chunks) if chunks else record.strip('"'))
    return out


def raw_query(
    server_ip: str,
    name: str,
    rtype: str,
    timeout: float = DEFAULT_TIMEOUT,
    recurse: bool = False,
) -> dns.message.Message:
    """Send a single UDP query straight to ``server_ip`` (used for authoritative checks)."""
    request = dns.message.make_query(name, rtype)
    if not recurse:
        request.flags &= ~dns.flags.RD
    return dns.query.udp(request, server_ip, timeout=timeout)


SECOND_LEVEL_SUFFIXES = {"co", "com", "net", "org", "gov", "ac", "edu", "gouv", "asso", "ltd", "plc", "or", "ne", "go",
                         "nom", "sch", "mil", "info", "biz"}


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain (``a.b.example.co.uk`` -> ``example.co.uk``) without a public suffix list."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL_SUFFIXES and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
