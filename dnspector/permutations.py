"""Subdomain permutations (altdns / dnsgen style) of names already discovered. No wordlist brute force here."""

from __future__ import annotations

import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import dns.resolver

from dnspector.bruteforce import bruteforce, detect_wildcard

ENV_WORDS = ["dev", "develop", "staging", "stage", "stg", "preprod", "prod", "production", "uat", "qa", "test",
             "int", "integration", "sandbox", "demo", "beta", "alpha", "canary", "preview", "next", "old", "new",
             "legacy", "internal", "admin", "api", "app", "v1", "v2", "backup", "mgmt", "monitoring", "eu", "us"]
SWAP_GROUPS = [["dev", "develop", "staging", "stage", "stg", "preprod", "prod", "production", "uat", "qa", "test", "sandbox", "demo"],
               ["eu", "us", "uk", "fr", "de", "asia", "ap"], ["v1", "v2", "v3"], ["api", "app", "admin", "portal"]]



def relative(host: str, domain: str) -> str:
    return host[: -len(domain) - 1] if host.endswith("." + domain) else ""


def generate(known: set[str], domain: str, limit: int = 4000) -> list[str]:
    """Return candidate *relative* names (e.g. ``dev-api.staging``) not already known."""
    rels = sorted({r for r in (relative(h, domain) for h in known) if r and not r.startswith("*")})
    known_rel = set(rels)
    candidates: Counter[str] = Counter()

    def add(name: str, weight: int = 1) -> None:
        name = name.strip(".-").lower()
        if name and name not in known_rel and len(name) <= 200 and re.fullmatch(r"[a-z0-9.-]+", name) \
                and all(0 < len(label) <= 63 for label in name.split(".")):
            candidates[name] += weight

    for rel in rels:
        labels = rel.split(".")
        first, rest = labels[0], ".".join(labels[1:])
        suffix = f".{rest}" if rest else ""
        # 1. swap environment / region / version words inside any label
        for i, label in enumerate(labels):
            for group in SWAP_GROUPS:
                for word in group:
                    if re.search(rf"(^|-){re.escape(word)}(-|$|\d)", label):
                        for other in group:
                            if other != word:
                                swapped = re.sub(rf"(^|-){re.escape(word)}(?=-|$|\d)", rf"\g<1>{other}", label)
                                add(".".join(labels[:i] + [swapped] + labels[i + 1:]), 3)
        # 2. number increments: api1 -> api2, app-02 -> app-03
        for match in re.finditer(r"\d+", first):
            number = int(match.group())
            for delta in (-1, 1, 2):
                if number + delta >= 0:
                    value = str(number + delta).zfill(len(match.group()))
                    add(first[: match.start()] + value + first[match.end():] + suffix, 2)
        # 3. prefix / suffix the first label with environment words, and add a new level
        for word in ENV_WORDS:
            add(f"{word}-{first}{suffix}")
            add(f"{first}-{word}{suffix}")
            add(f"{word}.{rel}")
    ranked = [name for name, _ in candidates.most_common()]
    return ranked[:limit]


def parent_of(name: str) -> str:
    """Relative parent of a relative candidate: ``api.dev.aws`` -> ``dev.aws``, ``web02`` -> ``""`` (the apex)."""
    return name.split(".", 1)[1] if "." in name else ""


def wildcard_zones(resolver: dns.resolver.Resolver, domain: str, parents: set[str], threads: int = 20) -> dict[str, set[str]]:
    """Wildcard answers for every parent zone the candidates live in (``""`` is the apex)."""
    def probe(parent: str) -> tuple[str, set[str]]:
        return parent, detect_wildcard(resolver, f"{parent}.{domain}" if parent else domain, probes=2)

    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(parents) or 1))) as pool:
        return {p: ips for p, ips in pool.map(probe, sorted(parents))}


def run(resolver: dns.resolver.Resolver, domain: str, known: set[str], threads: int = 20, rate: float = 0.0,
        limit: int = 4000, progress: Callable[[int, int], None] | None = None) -> dict[str, Any]:
    words = generate(known, domain, limit)
    # Any name resolves inside a wildcard zone (e.g. *.preview.example.com behind a CDN): guessing there only
    # produces phantom hosts, so candidates under such zones are dropped before a single query is sent.
    wild = wildcard_zones(resolver, domain, {parent_of(w) for w in words}, threads)
    wildcard = {p: ips for p, ips in wild.items() if ips}
    kept = [w for w in words if parent_of(w) not in wildcard]
    perm = bruteforce(resolver, domain, kept, threads=threads, rate=rate, progress=progress) if kept else None
    found = {h: i for h, i in sorted((perm.found if perm else {}).items()) if h not in known}
    return {
        "generated": len(words), "tried": perm.tried if perm else 0, "found": found,
        "wildcard_ips": perm.wildcard_ips if perm else [],
        "wildcard_zones": sorted(f"{p}.{domain}" if p else domain for p in wildcard),
        "skipped_wildcard": len(words) - len(kept),
        "duration_seconds": round((perm.duration if perm else 0.0), 2),
    }
