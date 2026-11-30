"""Active subdomain brute force with wildcard filtering."""

from __future__ import annotations

import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import dns.resolver

from dnspector.resolver import query, random_label

BUILTIN_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp", "secure", "vpn", "m",
    "shop", "ftp", "mail2", "test", "portal", "ns", "host", "support", "dev", "web", "bbs",
    "mx", "email", "cloud", "mail1", "forum", "owa", "www2", "gw", "admin", "store",
    "mx1", "cdn", "api", "exchange", "app", "gov", "vps", "news",
    "staging", "stage", "uat", "qa", "preprod", "prod", "beta", "alpha", "demo", "sandbox",
    "internal", "intranet", "corp", "git", "gitlab", "github", "jenkins", "ci", "jira", "confluence",
    "wiki", "docs", "status", "monitor", "grafana", "kibana", "elastic", "prometheus", "auth", "sso",
    "login", "id", "accounts", "oauth", "admin2", "panel", "dashboard", "backend", "assets", "static",
    "img", "images", "media", "files", "download", "upload", "s3", "storage", "backup", "db", "mysql",
    "postgres", "redis", "mongo", "search", "proxy", "gateway", "edge", "lb", "autodiscover",
    "autoconfig", "cpanel", "whm", "webdisk", "imap", "pop", "pop3", "mx2", "relay", "office",
    "crm", "erp", "hr", "pay", "payments", "billing", "checkout", "partners", "partner", "vendor",
    "help", "kb", "careers", "jobs", "events", "go", "link", "links", "track", "tracking", "analytics",
    "metrics", "logs", "sentry", "debug", "old", "new", "legacy", "v1", "v2", "mobile", "ios",
    "android", "graphql", "ws", "socket", "chat", "video", "meet", "zoom", "calendar", "sftp",
    "ssh", "rdp", "citrix", "remote2", "dns", "ns3", "ns4", "smtp2", "mta", "exchange2", "lyncdiscover",
    "sip", "k8s", "kube", "docker", "registry", "harbor", "nexus", "artifactory", "sonar", "vault",
    "consul", "airflow", "jupyter", "notebook", "test2", "dev2", "staging2", "int", "qa2", "preview",
]


@dataclass
class BruteforceReport:
    domain: str
    tried: int = 0
    found: dict[str, dict[str, Any]] = field(default_factory=dict)
    recursive: dict[str, dict[str, Any]] = field(default_factory=dict)
    wildcard_parents: list[str] = field(default_factory=list)
    wildcard_ips: list[str] = field(default_factory=list)
    filtered_wildcard: int = 0
    duration: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "tried": self.tried,
            "found": self.found,
            "recursive": self.recursive,
            "wildcard_parents": self.wildcard_parents,
            "wildcard_ips": self.wildcard_ips,
            "filtered_wildcard": self.filtered_wildcard,
            "duration_seconds": round(self.duration, 2),
        }


def load_wordlist(path: str | None) -> list[str]:
    if not path:
        return list(BUILTIN_WORDLIST)
    words: list[str] = []
    seen: set[str] = set()
    with Path(path).expanduser().open(encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            word = line.strip().lower().strip(".")
            if word and not word.startswith("#") and word not in seen:
                seen.add(word)
                words.append(word)
    return words


class RateLimiter:
    """Simple token-bucket limiter shared by worker threads (0 = unlimited)."""

    def __init__(self, per_second: float) -> None:
        self.interval = 1.0 / per_second if per_second > 0 else 0.0
        self.lock = threading.Lock()
        self.next_slot = time.monotonic()

    def wait(self) -> None:
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            if self.next_slot > now:
                time.sleep(self.next_slot - now)
            self.next_slot = max(now, self.next_slot) + self.interval


def detect_wildcard(resolver: dns.resolver.Resolver, domain: str, probes: int = 3) -> set[str]:
    ips: set[str] = set()
    for _ in range(probes):
        ips.update(query(resolver, f"{random_label()}.{domain}", "A").records)
    return ips


def bruteforce(
    resolver: dns.resolver.Resolver,
    domain: str,
    words: list[str],
    threads: int = 20,
    rate: float = 0.0,
    progress: Callable[[int, int], None] | None = None,
) -> BruteforceReport:
    report = BruteforceReport(domain=domain)
    wildcard = detect_wildcard(resolver, domain)
    report.wildcard_ips = sorted(wildcard)
    limiter = RateLimiter(rate)
    lock = threading.Lock()
    start = time.monotonic()
    done = 0
    total = len(words)

    def worker(word: str) -> None:
        nonlocal done
        host = f"{word}.{domain}"
        limiter.wait()
        result = query(resolver, host, "A")
        with lock:
            done += 1
            if progress is not None:
                progress(done, total)
        if not result.records:
            return
        if wildcard and set(result.records) <= wildcard:
            with lock:
                report.filtered_wildcard += 1
            return
        info: dict[str, Any] = {"a": result.records}
        if result.canonical_name and result.canonical_name != host:
            info["cname"] = result.canonical_name
        with lock:
            report.found[host] = info

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        list(pool.map(worker, words))
    report.tried = total
    report.duration = time.monotonic() - start
    return report


RECURSIVE_WORDS = ["www", "api", "app", "admin", "dev", "staging", "test", "internal", "portal", "auth", "sso", "vpn",
                   "mail", "git", "ci", "jenkins", "grafana", "kibana", "monitor", "metabase", "db", "static", "cdn",
                   "docs", "status", "backend", "frontend", "web", "dashboard", "console", "manager", "control"]


def parent_zones(known: set[str], domain: str, max_parents: int = 10) -> list[str]:
    """Intermediate names that already have children (``staging.aws`` in ``x.staging.aws.example.com``)."""
    parents: Counter[str] = Counter()
    for host in known:
        rel = host[: -len(domain) - 1] if host.endswith("." + domain) else ""
        labels = rel.split(".") if rel else []
        for depth in range(1, len(labels)):
            parents[".".join(labels[depth:])] += 1
    return [p for p, _ in parents.most_common()][:max_parents]


def recursive_bruteforce(resolver: dns.resolver.Resolver, report: BruteforceReport, known: set[str],
                         words: list[str] | None = None, threads: int = 20, rate: float = 0.0,
                         max_parents: int = 10) -> None:
    """Brute force under every discovered sub-zone, with wildcard detection per sub-zone. Updates ``report``."""
    seen = known | set(report.found)
    for parent in parent_zones(seen, report.domain, max_parents):
        zone = f"{parent}.{report.domain}"
        sub = bruteforce(resolver, zone, words or RECURSIVE_WORDS, threads=threads, rate=rate)
        report.tried += sub.tried
        report.duration += sub.duration
        if sub.wildcard_ips:
            report.wildcard_parents.append(zone)
        for host, info in sub.found.items():
            if host not in seen:
                report.recursive[host] = {**info, "parent": zone}
