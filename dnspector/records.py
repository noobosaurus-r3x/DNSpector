"""Standard record enumeration."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver

from dnspector.resolver import QueryResult, query

VALID_RECORD_TYPES = [
    "A", "AAAA", "CNAME", "DNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA",
    "HTTPS", "SVCB", "SSHFP", "TLSA", "SMIMEA", "OPENPGPKEY", "URI", "NAPTR",
    "CERT", "LOC", "HINFO", "SPF",
    "DNSKEY", "DS", "CDS", "CDNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM",
]

DEFAULT_RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA"]

# DNSSEC internals that stub resolvers often refuse when asked directly; still queryable by name.
EXPLICIT_ONLY_TYPES = {"RRSIG", "NSEC", "NSEC3"}
ALL_RECORD_TYPES = [t for t in VALID_RECORD_TYPES if t not in EXPLICIT_ONLY_TYPES]




def normalize_record_types(requested: list[str] | None) -> tuple[list[str], list[str]]:
    """Return (valid upper-cased types, rejected inputs)."""
    if not requested:
        return list(DEFAULT_RECORD_TYPES), []
    upper = [r.upper() for r in requested]
    if "ALL" in upper:
        extra = [r for r in upper if r in EXPLICIT_ONLY_TYPES]
        return ALL_RECORD_TYPES + extra, [r for r in upper if r not in VALID_RECORD_TYPES and r != "ALL"]
    valid = [r for r in upper if r in VALID_RECORD_TYPES]
    invalid = [r for r in upper if r not in VALID_RECORD_TYPES]
    # Preserve order while removing duplicates.
    seen: set[str] = set()
    valid = [r for r in valid if not (r in seen or seen.add(r))]
    return valid, invalid


def enumerate_records(
    resolver: dns.resolver.Resolver,
    domain: str,
    record_types: list[str],
    threads: int = 8,
) -> list[QueryResult]:
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        results = list(pool.map(lambda rt: query(resolver, domain, rt), record_types))
    return results


def to_dict(results: list[QueryResult]) -> dict[str, Any]:
    return {r.rtype: r.to_dict() for r in results}
