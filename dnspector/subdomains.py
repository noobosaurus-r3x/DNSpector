"""Passive subdomain enumeration from public sources, with optional resolution."""

from __future__ import annotations

import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import dns.resolver
import requests

from dnspector import wayback
from dnspector.resolver import query

USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.8; +https://github.com/noobosaurus-r3x/DNSpector)"
HTTP_TIMEOUT = 20

Source = Callable[[str, requests.Session, float], set[str]]


def _hostname_pattern(domain: str) -> re.Pattern[str]:
    escaped = re.escape(domain)
    return re.compile(rf"(?<![a-z0-9-])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{escaped})(?![a-z0-9-])", re.IGNORECASE)


def extract_hostnames(text: str, domain: str) -> set[str]:
    """Pull ``*.domain`` hostnames out of arbitrary text, normalised to lower case."""
    found: set[str] = set()
    for match in _hostname_pattern(domain).findall(text):
        host = match.lower().strip(".")
        if host and host != domain and host.endswith("." + domain):
            found.add(host)
    return found


RETRY_STATUS = {429, 500, 502, 503, 504}


def _get(session: requests.Session, url: str, timeout: float | tuple[float, float], retries: int = 1, retry_timeouts: bool = False,
         **kwargs: Any) -> requests.Response:
    """GET with retries on rate-limit / transient server errors, and on timeouts when ``retry_timeouts``."""
    for attempt in range(retries + 1):
        try:
            response = session.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT}, **kwargs)
        except (requests.Timeout, requests.ConnectionError):
            if not retry_timeouts or attempt >= retries:
                raise
            time.sleep(5.0 * (attempt + 1))
            continue
        if response.status_code in RETRY_STATUS and attempt < retries:
            retry_after = response.headers.get("Retry-After", "")
            delay = min(float(retry_after), 10.0) if retry_after.isdigit() else 3.0 * (attempt + 1)
            time.sleep(delay)
            continue
        response.raise_for_status()
        return response
    raise requests.HTTPError(f"giving up on {url}")  # pragma: no cover - loop always returns or raises


def src_crtsh(domain: str, session: requests.Session, timeout: float) -> set[str]:
    """crt.sh is the richest source and often overloaded: long read timeout and three attempts."""
    response = _get(session, f"https://crt.sh/?q=%25.{domain}&output=json", (10.0, max(timeout, 60.0)), retries=2, retry_timeouts=True)
    found: set[str] = set()
    for entry in response.json():
        for name in str(entry.get("name_value", "")).splitlines():
            found |= extract_hostnames(name, domain)
    return found


def src_hackertarget(domain: str, session: requests.Session, timeout: float) -> set[str]:
    response = _get(session, f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout)
    text = response.text.strip()
    if "API count exceeded" in text:
        raise ValueError("daily free quota exceeded (resets every 24 hours)")
    if text and "," not in text:  # any other plain-text answer is an error message, not an empty result
        if "no records found" in text.lower():
            return set()
        raise ValueError(text[:100])
    return extract_hostnames(text, domain)


def src_alienvault(domain: str, session: requests.Session, timeout: float) -> set[str]:
    response = _get(session, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout)
    found: set[str] = set()
    for entry in response.json().get("passive_dns", []):
        found |= extract_hostnames(str(entry.get("hostname", "")), domain)
    return found


def src_urlscan(domain: str, session: requests.Session, timeout: float) -> set[str]:
    response = _get(session, f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000", timeout)
    found: set[str] = set()
    for entry in response.json().get("results", []):
        page = entry.get("page", {})
        for key in ("domain", "url"):
            found |= extract_hostnames(str(page.get(key, "")), domain)
    return found


def src_wayback(domain: str, session: requests.Session, timeout: float) -> set[str]:
    """Shares its download with the archived-URL module (-U): the CDX API is queried once per scan."""
    data = wayback.fetch(domain)
    if data["error"] and not data["rows"]:
        raise ValueError(data["error"])
    return extract_hostnames("\n".join(row[0] for row in data["rows"]), domain)


def src_certspotter(domain: str, session: requests.Session, timeout: float, pages: int = 5) -> set[str]:
    """Unexpired certificates only; results come in pages, followed with ``after`` (a few pages stay within the free quota)."""
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    found: set[str] = set()
    for page in range(pages):
        try:
            entries = _get(session, "https://api.certspotter.com/v1/issuances", timeout, params=params).json()
        except (requests.RequestException, ValueError):
            if page == 0:
                raise
            break  # keep the pages already read
        for entry in entries:
            for name in entry.get("dns_names", []):
                found |= extract_hostnames(name, domain)
        if not entries or entries[-1].get("id") in (None, params.get("after")):
            break
        params["after"] = entries[-1]["id"]
    return found


def src_rapiddns(domain: str, session: requests.Session, timeout: float) -> set[str]:
    response = _get(session, f"https://rapiddns.io/subdomain/{domain}?full=1", timeout)
    return extract_hostnames(response.text, domain)


SOURCES: dict[str, Source] = {
    "crt.sh": src_crtsh,
    "certspotter": src_certspotter,
    "hackertarget": src_hackertarget,
    "alienvault": src_alienvault,
    "urlscan": src_urlscan,
    "wayback": src_wayback,
    "rapiddns": src_rapiddns,
}


@dataclass
class SubdomainReport:
    domain: str
    subdomains: set[str] = field(default_factory=set)
    per_source: dict[str, int] = field(default_factory=dict)
    host_sources: dict[str, set[str]] = field(default_factory=dict)
    source_errors: dict[str, str] = field(default_factory=dict)
    cached: dict[str, str] = field(default_factory=dict)  # failed source -> date of the earlier result reused
    resolved: dict[str, dict[str, Any]] = field(default_factory=dict)

    def add(self, source: str, hosts: set[str]) -> None:
        """Merge ``hosts`` found by ``source`` (any origin: passive API, AXFR, certificates...)."""
        self.per_source[source] = self.per_source.get(source, 0) + len(hosts)
        self.subdomains |= hosts
        for host in hosts:
            self.host_sources.setdefault(host, set()).add(source)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "domain": self.domain,
            "count": len(self.subdomains),
            "subdomains": sorted(self.subdomains),
            "sources": self.per_source,
            "host_sources": {h: sorted(s) for h, s in sorted(self.host_sources.items())},
        }
        if self.source_errors:
            data["source_errors"] = self.source_errors
        if self.cached:
            data["cached"] = self.cached
        if self.resolved:
            data["resolved"] = self.resolved
        return data


CACHE_DAYS = 30


def cache_path(domain: str) -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "dnspector" / "sources" / f"{re.sub(r'[^a-z0-9.-]', '_', domain.lower())}.json"


def _load_cache(domain: str) -> dict[str, Any]:
    try:
        data = json.loads(cache_path(domain).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(domain: str, data: dict[str, Any]) -> None:
    path = cache_path(domain)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def enumerate_passive(domain: str, timeout: float = HTTP_TIMEOUT, sources: dict[str, Source] | None = None,
                      cache: bool = True) -> SubdomainReport:
    """Query every source in parallel. With ``cache``, a source that fails gives back its last result (30 days at most)."""
    report = SubdomainReport(domain=domain)
    sources = sources or SOURCES
    session = requests.Session()
    fresh: dict[str, set[str]] = {}
    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        futures = {pool.submit(fn, domain, session, timeout): name for name, fn in sources.items()}
        for future in as_completed(futures):
            name = futures[future]
            try:
                fresh[name] = future.result()
                report.add(name, fresh[name])
            except (requests.RequestException, ValueError, json.JSONDecodeError) as exc:
                report.source_errors[name] = str(exc).split("\n")[0][:120]
                report.per_source[name] = 0
    if cache:
        stored, now = _load_cache(domain), time.time()
        for name in report.source_errors:
            entry = stored.get(name) or {}
            if entry.get("hosts") and now - entry.get("time", 0) <= CACHE_DAYS * 86400:
                report.add(name, {h for h in entry["hosts"] if h.endswith("." + domain)})
                report.cached[name] = time.strftime("%Y-%m-%d", time.gmtime(entry["time"]))
        stored.update({name: {"time": now, "hosts": sorted(hosts)} for name, hosts in fresh.items() if hosts})
        _save_cache(domain, stored)
    return report


def resolve_all(
    resolver: dns.resolver.Resolver,
    hosts: set[str],
    threads: int = 20,
    wildcard_ips: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve every host (A/AAAA/CNAME). Returns only hosts that got an answer or a dangling CNAME.

    Hosts whose A records are all wildcard answers are kept but tagged ``wildcard``.
    """
    wildcard_ips = wildcard_ips or set()

    def resolve_one(host: str) -> tuple[str, dict[str, Any]] | None:
        a = query(resolver, host, "A")
        info: dict[str, Any] = {}
        if a.records:
            info["a"] = a.records
            if wildcard_ips and set(a.records) <= wildcard_ips:
                info["wildcard"] = True
        if a.canonical_name and a.canonical_name.lower() != host:
            info["cname"] = a.canonical_name.lower()
        if not a.records:
            aaaa = query(resolver, host, "AAAA")
            if aaaa.records:
                info["aaaa"] = aaaa.records
        if not info:
            cname = query(resolver, host, "CNAME")
            if cname.records:
                info["cname"] = cname.records[0].rstrip(".").lower()
                info["dangling"] = True  # CNAME exists but does not resolve further
        if a.status == "NXDOMAIN" and not info:
            return None
        return (host, info) if info else None

    resolved: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        for outcome in pool.map(resolve_one, sorted(hosts)):
            if outcome:
                resolved[outcome[0]] = outcome[1]
    return resolved
