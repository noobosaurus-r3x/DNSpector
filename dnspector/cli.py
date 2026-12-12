"""Command-line entry point for DNSpector."""

from __future__ import annotations

import argparse
import difflib
import ipaddress
import re
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dnspector import __version__, output
from dnspector import (archive, assets, bruteforce, buckets, checks, cloud, delegations, email_security, expired, history, screenshots,
                       html_report, http_probe, intel, ipintel, js_analysis, netblocks, permutations, propagation, records,
                       related, sources, subdomains, web_extras, wellknown, whois_lookup, zone_transfer, zone_walk)
from dnspector.resolver import ResolverError, build_resolver, normalize_domain, query
from dnspector.term import Terminal

DOCS_URL = "https://github.com/noobosaurus-r3x/DNSpector#readme"
ISSUES_URL = "https://github.com/noobosaurus-r3x/DNSpector/issues"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


EXAMPLES = """examples:
  dnspector example.com                        DNS records and the services they reveal
  dnspector example.com -a --html report.html  every light module, with an HTML report
  dnspector example.com -A                     everything except brute force
  dnspector example.com -e -c                  mail security and DNS posture only
  dnspector -iL scope.txt -a -o -              several targets, JSON on stdout
  dnspector example.com -b -W words.txt        brute force (never part of -a or -A)"""

DESCRIPTION = "DNS reconnaissance and analysis for security assessments. No API key needed."


class Parser(argparse.ArgumentParser):
    """argparse, plus a suggestion when a flag is mistyped (--jsn -> --json)."""

    def error(self, message: str):  # type: ignore[override]
        unknown = re.match(r"unrecognized arguments: (.+)", message)
        if unknown:
            known = [o for action in self._actions for o in action.option_strings]
            hints = [f"{arg} -> {match[0]}" for arg in unknown.group(1).split() if arg.startswith("-")
                     for match in [difflib.get_close_matches(arg.split("=")[0], known, n=1, cutoff=0.6)] if match]
            if hints:
                message += f"\n  did you mean: {', '.join(hints)}"
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n  run '{self.prog} --help' to see every option\n")


def concise_help() -> str:
    """Shown when dnspector runs with no target: what it is, how to start, where to read more."""
    return f"{DESCRIPTION}\n\nusage: dnspector [options] DOMAIN [DOMAIN ...]\n\n{EXAMPLES}\n\nrun 'dnspector --help' to see every option, or read {DOCS_URL}\n"


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="dnspector",
        usage="%(prog)s [options] DOMAIN [DOMAIN ...]",
        description=f"{DESCRIPTION}\n\n{EXAMPLES}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "exit status: 0 success, 1 a target or a module failed, 2 usage error, 130 interrupted\n"
            f"documentation: {DOCS_URL}\n"
            f"report a bug: {ISSUES_URL}\n"
        ),
    )
    parser.add_argument("targets", nargs="*", help="target domain(s)")
    parser.add_argument("-iL", "--input-list", metavar="FILE", help="read targets from a file (one per line)")
    parser.add_argument("-n", "--nameserver", metavar="NS", default="", help="nameserver IP or hostname to query")

    presets = parser.add_argument_group("scan presets")
    presets.add_argument("-a", "--all", action="store_true",
                         help="every light module (-r all -w -e -c -p -zt -zw -s -C -R -U -sd --resolve -i -H)")
    presets.add_argument("-A", "--aggressive", action="store_true",
                         help="-a plus -P -N -B -J -S; brute force stays separate (add -b explicitly)")

    modules = parser.add_argument_group("modules (default: -r when nothing is selected)")
    modules.add_argument("-r", "--records", nargs="*", metavar="TYPE", default=None,
                         help="record types to query; no value = default set, 'all' = every type")
    modules.add_argument("-w", "--whois", action="store_true", help="registration data (RDAP, WHOIS fallback)")
    modules.add_argument("-e", "--email", action="store_true", help="SPF / DMARC / DKIM / MTA-STS analysis")
    modules.add_argument("-c", "--checks", action="store_true",
                         help="DNSSEC, nameservers, delegations, takeovers, expired referenced domains, wildcard")
    modules.add_argument("-p", "--propagation", action="store_true", help="compare answers from 15 public resolvers")
    modules.add_argument("-zt", "--zone-transfer", action="store_true", help="AXFR against every nameserver")
    modules.add_argument("-zw", "--zone-walk", action="store_true", help="DNSSEC NSEC zone walking (lists every name of NSEC-signed zones)")
    modules.add_argument("-s", "--srv", action="store_true", help="SRV services and well-known names (AD, VoIP, Microsoft 365, Intune...)")
    modules.add_argument("-C", "--cloud", action="store_true", help="Microsoft 365 / Entra tenant, SaaS tenants, Firebase exposure")
    modules.add_argument("-sd", "--subdomain", action="store_true", help="passive subdomain enumeration")
    modules.add_argument("-b", "--bruteforce", action="store_true",
                         help="wordlist brute force, at the apex and under discovered sub-zones (never part of -a or -A)")
    modules.add_argument("-P", "--permutations", action="store_true",
                         help="permutations of names already discovered (dev/prod swaps, numbers, prefixes)")
    modules.add_argument("-N", "--netblocks", action="store_true", help="netblocks owned by the organisation + PTR sweep")
    modules.add_argument("-B", "--buckets", action="store_true", help="S3 / GCS / Azure / Spaces buckets named after the brand")
    modules.add_argument("-J", "--js", action="store_true", help="analyse JavaScript: endpoints, hosts, buckets, secrets, source maps (implies -H)")
    modules.add_argument("-R", "--related", action="store_true", help="related root domains (certificate organisation, other TLDs)")
    modules.add_argument("-U", "--urls", action="store_true", help="archived URLs: sensitive files, admin paths, parameters")
    modules.add_argument("-S", "--screenshots", action="store_true",
                         help="screenshot every web service (Playwright, or headless Chromium as a fallback; implies -H)")
    modules.add_argument("-i", "--ip-intel", action="store_true",
                         help="ASN/org/country per IP, CDN vs origin, open ports from Shodan InternetDB")
    modules.add_argument("-H", "--http", action="store_true",
                         help="probe web services: status, title, tech/WAF, headers, CSP, cookies, TLS certificate")

    out = parser.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="print JSON instead of text")
    out.add_argument("--html", metavar="FILE", help="write a self-contained HTML report ('-' for stdout)")
    out.add_argument("-o", "--output", metavar="FILE", help="also write results to FILE (.json, .html, or plain text; '-' = JSON on stdout)")
    out.add_argument("--no-color", action="store_true", help="disable colors")
    out.add_argument("--no-banner", action="store_true", help="do not print the banner")
    out.add_argument("-q", "--quiet", action="store_true", help="no banner and no progress spinner")
    out.add_argument("-v", "--verbose", action="store_true", help="show everything: full dumps, unresolved and dead hosts")
    out.add_argument("--save", action="store_true", help="save the scan in the history (see --state-dir)")
    out.add_argument("--diff", action="store_true", help="show what changed since the last saved scan, then save this one")
    out.add_argument("--state-dir", metavar="DIR", help=f"scan history folder (default: {history.default_state_dir()})")
    out.add_argument("-V", "--version", action="version", version=f"DNSpector {__version__}")

    tuning = parser.add_argument_group("tuning")
    tuning.add_argument("--resolve", action="store_true", help="resolve passive subdomains and check their CNAMEs (implies -sd)")
    tuning.add_argument("-W", "--wordlist", metavar="FILE", help="wordlist for -b (default: built-in ~200 words)")
    tuning.add_argument("--dkim-selectors", metavar="LIST", help="comma-separated DKIM selectors to try in addition to the defaults")
    tuning.add_argument("--http-limit", type=int, default=0, metavar="N", help="max hosts probed by -H (default: 0 = no limit)")
    tuning.add_argument("--perm-limit", type=int, default=4000, metavar="N", help="max permutations resolved by -P (default: 4000)")
    tuning.add_argument("--walk-limit", type=int, default=2000, metavar="N", help="max names collected by -zw (default: 2000)")
    tuning.add_argument("--ptr-limit", type=int, default=1024, metavar="N", help="max IPs reverse-resolved by -N (default: 1024)")
    tuning.add_argument("--no-verify-takeover", action="store_true", help="in -c, do not fetch pages to confirm takeover fingerprints")
    tuning.add_argument("--shot-limit", type=int, default=0, metavar="N",
                        help="max distinct pages captured by -S; identical pages are grouped (default: 0 = no limit)")
    tuning.add_argument("--screenshots-dir", metavar="DIR", help="where -S stores images (default: ~/.local/share/dnspector/screenshots)")
    tuning.add_argument("--screenshot-backend", choices=("auto", "playwright", "cli"), default="auto",
                        help="force a screenshot backend (default: Playwright when installed)")
    tuning.add_argument("--no-internetdb", action="store_true", help="do not query Shodan InternetDB in -i")
    tuning.add_argument("--no-cache", action="store_true",
                        help="never reuse the last result of a passive source that fails (kept 30 days in ~/.cache/dnspector)")
    tuning.add_argument("-T", "--threads", type=int, default=20, help="worker threads (default: 20)")
    tuning.add_argument("--rate", type=float, default=0.0, help="max DNS queries/second for brute force (0 = unlimited)")
    tuning.add_argument("-t", "--timeout", type=float, default=5.0, metavar="SEC", help="DNS timeout in seconds (default: 5)")
    tuning.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds (default: 15)")
    return parser


def collect_targets(args: argparse.Namespace, parser: argparse.ArgumentParser) -> list[str]:
    raw = list(args.targets)
    # "-r A MX example.com" makes argparse swallow the domain into -r; recover it.
    if args.records:
        stray = [r for r in args.records if "." in r]
        if stray:
            args.records = [r for r in args.records if "." not in r]
            raw.extend(stray)
    if args.input_list:
        try:
            text = Path(args.input_list).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            parser.error(f"cannot read {args.input_list}: {exc}")
        raw.extend(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))
    if not raw and not sys.stdin.isatty():
        raw.extend(line.strip() for line in sys.stdin if line.strip())
    targets: list[str] = []
    for item in raw:
        item = item.lstrip("*.")
        try:
            domain = normalize_domain(item)
        except ValueError as exc:
            print(f"skipping {item!r}: {exc}", file=sys.stderr)
            continue
        if domain not in targets:
            targets.append(domain)
    if not targets:
        parser.error("no valid target given (positional, -iL FILE, or stdin)")
    return targets


def apply_defaults(args: argparse.Namespace) -> None:
    if args.aggressive:  # brute force is deliberately left out: it only runs with an explicit -b
        args.all = True
        args.permutations = args.netblocks = args.buckets = args.js = args.screenshots = True
    if args.all:
        args.records = args.records if args.records else ["all"]
        for flag in ("whois", "email", "checks", "propagation", "zone_transfer", "zone_walk", "srv", "cloud", "related",
                     "urls", "subdomain", "resolve", "ip_intel", "http"):
            setattr(args, flag, True)
    if args.resolve:
        args.subdomain = True
    if args.js or args.screenshots:
        args.http = True
    selected = any((args.records is not None, args.whois, args.email, args.checks, args.propagation, args.zone_transfer,
                    args.zone_walk, args.srv, args.cloud, args.subdomain, args.bruteforce, args.permutations,
                    args.netblocks, args.ip_intel, args.http, args.buckets, args.js, args.related, args.urls, args.screenshots))
    if not selected:
        args.records = []


def collect_hosts(resolver, domain: str, result: dict[str, Any]) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Every live host found so far -> its IPs, plus host -> CNAME chain (for CDN detection)."""
    hosts: dict[str, list[str]] = {}
    cnames: dict[str, list[str]] = {}

    def add(host: str, ips: list[str], cname: str | None = None) -> None:
        host = host.lower().rstrip(".")
        bucket = hosts.setdefault(host, [])
        bucket.extend(ip for ip in ips if ip not in bucket)
        if cname:
            cnames.setdefault(host, []).append(cname.lower().rstrip("."))

    rec = result.get("records", {})
    apex = rec.get("A", {}).get("records", []) + rec.get("AAAA", {}).get("records", [])
    if not apex:
        apex = query(resolver, domain, "A").records + query(resolver, domain, "AAAA").records
    if apex:
        add(domain, apex)
    resolved = (result.get("subdomains") or {}).get("resolved")
    if resolved is None:  # nothing resolved yet: at least look at www
        www = query(resolver, f"www.{domain}", "A")
        if www.records:
            add(f"www.{domain}", www.records, www.canonical_name if www.canonical_name != f"www.{domain}" else None)
    for host, info in (resolved or {}).items():
        if not info.get("wildcard") and (info.get("a") or info.get("aaaa")):
            add(host, info.get("a", []) + info.get("aaaa", []), info.get("cname"))
    brute = result.get("bruteforce") or {}
    for host, info in {**(brute.get("found") or {}), **(brute.get("recursive") or {})}.items():
        add(host, info.get("a", []), info.get("cname"))
    for host, info in ((result.get("permutations") or {}).get("found") or {}).items():
        add(host, info.get("a", []), info.get("cname"))
    for host, ips in ((result.get("zone_walk") or {}).get("resolved") or {}).items():
        add(host, ips)
    for item in (result.get("srv") or {}).get("hosts", []):
        if item.get("a"):
            add(item["name"], item["a"], item.get("cname"))
    for axfr in result.get("zone_transfer") or []:
        for line in axfr.get("records", []):
            parts = line.split()
            if len(parts) >= 5 and parts[3] in ("A", "AAAA") and parts[0].rstrip(".").endswith(domain):
                add(parts[0], [parts[4]])
    return {h: ips for h, ips in hosts.items() if ips}, cnames


def firebase_projects(resolver, domain: str, result: dict[str, Any]) -> list[str]:
    texts = (result.get("records") or {}).get("TXT", {}).get("records")
    if texts is None:
        texts = query(resolver, domain, "TXT").records
    return sorted({p.lower() for p in re.findall(r"firebase=([a-z0-9-]{4,})", " ".join(texts), re.I)})


def known_names(domain: str, result: dict[str, Any]) -> set[str]:
    """Every hostname discovered so far (used as seeds for permutations)."""
    names: set[str] = set()
    subs = result.get("subdomains") or {}
    resolved = subs.get("resolved")
    names |= {h for h, i in resolved.items() if not i.get("wildcard")} if resolved else set(subs.get("subdomains", []))
    names |= set(((result.get("bruteforce") or {}).get("found") or {}))
    names |= set(((result.get("bruteforce") or {}).get("recursive") or {}))
    names |= set(((result.get("zone_walk") or {}).get("names") or {}))
    names |= {i["name"] for i in (result.get("srv") or {}).get("hosts", [])}
    for axfr in result.get("zone_transfer") or []:
        names |= {line.split()[0].rstrip(".").lower() for line in axfr.get("records", []) if line.split()}
    return {n for n in names if n.endswith("." + domain) and not n.split(".")[0].startswith(("_", "*"))}


def finding_dicts(items) -> list[dict[str, str]]:
    return [i if isinstance(i, dict) else i.to_dict() for i in items]


class Step:
    """Spinner while a module runs, then one compact progress line (module, summary, duration).

    An unexpected error in a module is recorded in ``result["module_errors"]`` and reported, and the scan goes on:
    one broken module never costs the results of the others. Ctrl-C is never swallowed.
    """

    def __init__(self, term: Terminal | None, result: dict[str, Any], label: str) -> None:
        self.term, self.result, self.label, self.summary, self.live = term, result, label, "", None

    def __enter__(self) -> "Step":
        self.start = time.monotonic()
        if self.term is not None:
            self._ctx = self.term.status(self.label)
            self.live = self._ctx.__enter__()
        return self

    def update(self, message: str) -> None:
        if self.live is not None and hasattr(self.live, "update"):
            self.live.update(f"[cyan]{message}")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if self.term is not None:
            self._ctx.__exit__(exc_type, exc, tb)
        if exc_type is None:
            if self.term is not None:
                self.term.progress(self.label, self.summary, time.monotonic() - self.start)
            return False
        if not issubclass(exc_type, Exception):
            return False
        message = describe_error(exc)
        self.result.setdefault("module_errors", []).append({"module": self.label, "error": message})
        report_internal_error(self.term, f"{self.label} failed ({message}); the scan goes on", exc)
        return True


def describe_error(exc: BaseException) -> str:
    detail = str(exc).splitlines()[0][:160] if str(exc) else ""
    return f"{exc.__class__.__name__}: {detail}" if detail else exc.__class__.__name__


def report_internal_error(term: Terminal | None, message: str, exc: BaseException) -> None:
    """A bug, not a network problem: say so plainly, show the traceback with -v, and where to report it."""
    hint = f"this is a bug in DNSpector, please report it with the command you ran: {ISSUES_URL}"
    if term is not None:
        term.error(message)
        term.err.print(f"    [dim]{hint}[/]")
        if term.verbose:
            term.err.print("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)), markup=False, highlight=False)
    else:
        print(f"dnspector: {message}\n  {hint}", file=sys.stderr)


def expiry_findings(expiration_date: str | None) -> list[dict[str, str]]:
    if not expiration_date:
        return []
    try:
        expires = datetime.fromisoformat(expiration_date.replace("Z", "+00:00"))
    except ValueError:
        return []
    expires = expires if expires.tzinfo else expires.replace(tzinfo=timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    if days < 0:
        return [{"severity": "HIGH", "title": f"Domain registration expired {-days} days ago", "detail": "May be available for registration."}]
    if days < 30:
        return [{"severity": "MEDIUM", "title": f"Domain registration expires in {days} days", "detail": ""}]
    return []


TAKEOVER_TITLES = ("Subdomain takeover", "Possible subdomain takeover", "Dangling CNAME", "NS delegation takeover",
                   "Referenced domain", "Lame delegation")


def scan_safely(domain: str, args: argparse.Namespace, term: Terminal | None) -> dict[str, Any]:
    """Last safety net: an error outside any module keeps what was collected and lets the next target run."""
    result: dict[str, Any] = {"target": domain, "started": datetime.now(timezone.utc).isoformat()}
    try:
        return scan_target(domain, args, term, result)
    except Exception as exc:
        message = describe_error(exc)
        report_internal_error(term, f"scan of {domain} stopped ({message})", exc)
        result["error"] = f"internal error: {message}"
        result.setdefault("findings", [])
        return result


def scan_target(domain: str, args: argparse.Namespace, term: Terminal | None, result: dict[str, Any] | None = None) -> dict[str, Any]:
    if result is None:
        result = {"target": domain, "started": datetime.now(timezone.utc).isoformat()}
    findings: list[dict[str, str]] = []

    def add(items, module: str) -> None:
        for item in finding_dicts(items):
            tag = "Takeover" if item["title"].startswith(TAKEOVER_TITLES) else module
            findings.append({**item, "module": tag})

    try:
        resolver = build_resolver(args.nameserver or None, args.timeout)
    except ResolverError as exc:
        if term:
            term.error(str(exc))
        result["error"] = str(exc)
        return result
    result["resolver"] = list(resolver.nameservers)
    if term:
        term.scan_header(domain, result["resolver"])

    exists = query(resolver, domain, "SOA").status != "NXDOMAIN"
    result["exists"] = exists
    if not exists:
        add([{"severity": "INFO", "title": "Domain does not exist (NXDOMAIN)",
              "detail": "If the target references it (links, CNAMEs, NS), check whether it can be registered."}], "DNS")

    if exists and args.records is not None:
        types, invalid = records.normalize_record_types(args.records)
        if invalid and term:
            term.warn(f"ignored unknown record types: {', '.join(invalid)}")
        with Step(term, result, "DNS records") as step:
            result["records"] = records.to_dict(records.enumerate_records(resolver, domain, types, threads=min(args.threads, 16)))
            step.summary = f"{sum(len(r.get('records', [])) for r in result['records'].values())} records"

    if args.whois:
        with Step(term, result, "Registration") as step:
            info = whois_lookup.lookup(domain, timeout=args.http_timeout)
            result["whois"] = info.to_dict()
            step.summary = info.registrar or info.error or ""
            add(expiry_findings(info.expiration_date), "Registration")

    if exists and args.email:
        selectors = list(email_security.COMMON_DKIM_SELECTORS)
        if args.dkim_selectors:
            selectors = [x.strip() for x in args.dkim_selectors.split(",") if x.strip()] + selectors
        with Step(term, result, "Email security") as step:
            report = email_security.analyze(resolver, domain, selectors)
            result["email"] = report.to_dict()
            step.summary = f"DMARC {report.dmarc_tags.get('p', 'missing')}, SPF {'present' if report.spf else 'missing'}"
            add(report.findings, "Mail")

    if exists and (args.records is not None or args.email):
        with Step(term, result, "Services intel") as step:
            result["intel"] = intel.build(resolver, domain, result)
            step.summary = f"{len(result['intel']['services'])} services, {len(result['intel']['emails'])} emails"
            add(intel.findings(result["intel"], domain), "DNS")

    if exists and args.srv:
        with Step(term, result, "SRV & well-known names") as step:
            result["srv"] = wellknown.discover(resolver, domain, threads=min(args.threads, 16))
            step.summary = f"{len(result['srv']['srv'])} SRV, {len(result['srv']['hosts'])} hosts"
            add(wellknown.findings(result["srv"]), "DNS")

    if exists and args.cloud:
        with Step(term, result, "Cloud tenants & SaaS") as step:
            result["cloud"] = cloud.discover(resolver, domain, firebase_projects(resolver, domain, result),
                                             timeout=min(args.http_timeout, 10.0))
            step.summary = f"Entra {result['cloud']['microsoft'].get('namespace', '?')}, {len(result['cloud']['saas'])} SaaS"
            add(cloud.findings(result["cloud"]), "Cloud")

    if exists and args.propagation:
        with Step(term, result, "Propagation") as step:
            result["propagation"] = propagation.check(domain, timeout=max(3.0, min(args.timeout, 5.0)))
            step.summary = f"{result['propagation']['responding']} resolvers, {len(result['propagation']['outliers'])} differences"
            add(propagation.findings(result["propagation"]), "DNS")

    axfr: list = []
    if exists and args.zone_transfer:
        with Step(term, result, "Zone transfer") as step:
            axfr = zone_transfer.check_zone_transfer(resolver, domain, args.nameserver or None,
                                                     timeout=max(args.timeout, 10), all_ips=args.verbose)
            result["zone_transfer"] = [a.to_dict() for a in axfr]
            leaked_count = sum(1 for a in axfr if a.success)
            step.summary = f"ALLOWED on {leaked_count} server(s)" if leaked_count else "refused everywhere"
            add([{"severity": "HIGH", "title": f"Zone transfer allowed on {a.nameserver} ({a.ip})",
                  "detail": f"{len(a.records)} records disclosed"} for a in axfr if a.success], "DNS")

    if exists and args.zone_walk:
        with Step(term, result, "NSEC zone walking") as step:
            result["zone_walk"] = zone_walk.walk(resolver, domain, max_names=args.walk_limit, timeout=args.timeout, threads=args.threads)
            step.summary = f"{len(result['zone_walk']['names'])} names" if result["zone_walk"]["names"] else result["zone_walk"]["mode"]
            add(zone_walk.findings(result["zone_walk"]), "DNS")

    discovered_cnames: dict[str, str] = zone_transfer.leaked_hosts(axfr, domain) if axfr else {}
    sub_report = None
    if exists and args.subdomain:
        with Step(term, result, "Passive subdomains") as step:
            sub_report = subdomains.enumerate_passive(domain, timeout=args.http_timeout, cache=not args.no_cache)
            leaked = zone_transfer.leaked_names(axfr, domain) if axfr else set()
            if leaked:
                sub_report.add("axfr", leaked)
            walked = {n for n in (result.get("zone_walk") or {}).get("names", {}) if not n.split(".")[0].startswith("_")}
            if walked:
                sub_report.add("nsec", walked)
            step.summary = f"{len(sub_report.subdomains)} names from {sum(1 for v in sub_report.per_source.values() if v)} sources"
            down = [n for n in sorted(sub_report.source_errors) if n not in sub_report.cached]
            if sub_report.cached:
                step.summary += f" · cached: {', '.join(sorted(sub_report.cached))}"
            if down:
                step.summary += f" · no answer: {', '.join(down)}"
    if sub_report is not None:
        if args.resolve:
            with Step(term, result, "Resolution") as step:
                wildcard_ips = bruteforce.detect_wildcard(resolver, domain)
                sub_report.resolved = subdomains.resolve_all(resolver, sub_report.subdomains, threads=args.threads, wildcard_ips=wildcard_ips)
                step.summary = f"{sum(1 for i in sub_report.resolved.values() if not i.get('wildcard'))} live"
                discovered_cnames.update({h: i["cname"] for h, i in sub_report.resolved.items() if "cname" in i})
                add([{"severity": "HIGH", "title": f"Dangling CNAME: {h} -> {i['cname']}",
                      "detail": "Target does not resolve; verify whether the resource can be claimed."}
                     for h, i in sub_report.resolved.items() if i.get("dangling")], "Subdomains")
        result["subdomains"] = sub_report.to_dict()

    if exists and args.urls:
        with Step(term, result, "Archived URLs") as step:
            download = archive.fetch(domain, timeout=75.0)
            known = known_names(domain, result)
            if download["rows"]:
                result["archive"] = archive.analyze(download["rows"], domain, known)
                if not download["complete"]:
                    result["archive"]["partial"] = download["error"]
            else:
                result["archive"] = {"error": f"Wayback Machine: {download['error']}", "urls": 0}
            step.summary = result["archive"].get("error") or (f"{result['archive']['urls']} URLs, {len(result['archive']['sensitive'])} sensitive"
                                                              + (" (partial)" if result["archive"].get("partial") else ""))
            add(archive.findings(result["archive"]), "Recon")

    if exists and args.bruteforce:
        try:
            words = bruteforce.load_wordlist(args.wordlist)
        except OSError as exc:
            words = []
            if term:
                term.error(f"cannot read wordlist: {exc}")
        if words:
            with Step(term, result, "Brute force") as step:
                bf = bruteforce.bruteforce(resolver, domain, words, threads=args.threads, rate=args.rate,
                                           progress=lambda d, t: (d % 25 == 0 or d == t) and step.update(f"brute force {d}/{t}"))
                seeds = known_names(domain, result) | set(bf.found)
                if bruteforce.parent_zones(seeds, domain):
                    step.update("brute forcing discovered sub-zones")
                    bruteforce.recursive_bruteforce(resolver, bf, seeds, threads=args.threads, rate=args.rate)
                result["bruteforce"] = bf.to_dict()
                step.summary = f"{len(bf.found) + len(bf.recursive)} found / {bf.tried} tried"
                discovered_cnames.update({h: i["cname"] for h, i in {**bf.found, **bf.recursive}.items() if "cname" in i})

    if exists and args.permutations:
        seeds = known_names(domain, result)
        if not seeds:
            if term:
                term.warn("-P needs known names: combine it with -sd, -b, -zt or -zw")
        else:
            with Step(term, result, "Permutations") as step:
                perm = permutations.run(resolver, domain, seeds, threads=args.threads, rate=args.rate, limit=args.perm_limit,
                                        progress=lambda d, t: (d % 50 == 0 or d == t) and step.update(f"permutations {d}/{t}"))
                result["permutations"] = perm
                step.summary = f"{len(perm['found'])} found / {perm['tried']} tried"
                discovered_cnames.update({h: i["cname"] for h, i in perm["found"].items() if "cname" in i})
                if perm["found"]:
                    add([{"severity": "INFO", "title": f"{len(perm['found'])} hidden host(s) found by permutations",
                          "detail": ", ".join(list(perm["found"])[:8])}], "Subdomains")

    host_ips: dict[str, list[str]] = {}
    host_cnames: dict[str, list[str]] = {}
    if exists and (args.ip_intel or args.http or args.netblocks):
        host_ips, host_cnames = collect_hosts(resolver, domain, result)
    if exists and args.ip_intel:
        ip_hosts: dict[str, set[str]] = {}
        for host, ips in host_ips.items():
            for ip in ips:
                ip_hosts.setdefault(ip, set()).add(host)
        with Step(term, result, "IP intelligence") as step:
            result["ips"] = ipintel.enrich(ip_hosts, host_cnames, use_internetdb=not args.no_internetdb,
                                           threads=min(args.threads, 10), http_timeout=args.http_timeout,
                                           primary_hosts={domain, f"www.{domain}"})
            step.summary = f"{len(result['ips']['ips'])} IPs in {len(result['ips']['asns'])} networks"
            add(ipintel.findings(result["ips"]), "Infrastructure")

    if exists and args.netblocks:
        rows = (result.get("ips") or {}).get("ips")
        with Step(term, result, "Netblocks & PTR sweep") as step:
            if rows is None:
                ip_map: dict[str, set[str]] = {}
                for host, ips in host_ips.items():
                    for ip in ips:
                        ip_map.setdefault(ip, set()).add(host)
                rows = ipintel.enrich(ip_map, host_cnames, use_internetdb=False, threads=min(args.threads, 10))["ips"]
            result["netblocks"] = netblocks.run(resolver, domain, cloud.brand_candidates(domain), rows,
                                                limit=args.ptr_limit, threads=args.threads, timeout=args.http_timeout)
            step.summary = f"{len(result['netblocks']['ranges'])} ranges, {len(result['netblocks'].get('ptr', {}))} PTR"
            add(netblocks.findings(result["netblocks"]), "Infrastructure")

    if exists and args.http:
        # Never probe names pointing at loopback/private space: a hostile zone could aim the scanner at your own network.
        routable = {h for h, ips in host_ips.items() if all(ipaddress.ip_address(ip).is_global for ip in ips)}
        order = sorted(routable, key=lambda h: (h != domain, h != f"www.{domain}", h))
        with Step(term, result, "Web services") as step:
            result["http"] = http_probe.probe_all(order, domain, threads=args.threads, timeout=min(args.http_timeout, 10.0),
                                                  limit=args.http_limit)
            result["http"]["skipped_private"] = sorted(set(host_ips) - routable)
            step.summary = f"{result['http']['alive']}/{result['http']['probed']} answered" + (
                f", {result['http']['skipped']} not probed (--http-limit)" if result["http"].get("skipped") else "")
            add(http_probe.findings(result["http"]), "Web")
            add(web_extras.findings(result["http"].get("extras") or {}, domain), "Web")
        if args.js and "http" in result:
            with Step(term, result, "JavaScript analysis") as step:
                result["js"] = js_analysis.analyze(result["http"], domain, threads=min(args.threads, 10),
                                                   timeout=min(args.http_timeout, 10.0))
                step.summary = (f"{result['js']['analysed']} files, {len(result['js']['endpoints'])} endpoints, "
                                f"{len(result['js']['secrets'])} secrets")
                add(js_analysis.findings(result["js"], set(host_ips) | known_names(domain, result)), "Web")
        for row in (result.get("http") or {}).get("hosts", []):
            row.pop("inline_js", None)
        if args.screenshots and "http" in result:
            with Step(term, result, "Screenshots") as step:
                targets, beyond_limit = screenshots.select_targets(result["http"].get("hosts", []), domain, args.shot_limit)
                result["screenshots"] = screenshots.capture(targets, domain, args.screenshots_dir, timeout=min(args.http_timeout, 15.0),
                                                            concurrency=min(args.threads, 6), backend=args.screenshot_backend)
                result["screenshots"]["not_captured_limit"] = beyond_limit
                taken = sum(1 for x in result["screenshots"]["shots"] if x.get("file"))
                grouped = sum(len(t.get("similar", [])) for t in targets)
                step.summary = result["screenshots"].get("error") or (
                    f"{taken}/{len(targets)} distinct pages with {result['screenshots']['backend']}"
                    + (f", {grouped} identical hosts grouped" if grouped else "")
                    + (f", {beyond_limit} beyond --shot-limit" if beyond_limit else ""))

    if exists and args.buckets:
        extra = sorted(set((result.get("js") or {}).get("buckets", [])) | set(firebase_projects(resolver, domain, result)))
        with Step(term, result, "Cloud buckets") as step:
            result["buckets"] = buckets.scan(resolver, cloud.brand_candidates(domain), extra, threads=args.threads,
                                             timeout=min(args.http_timeout, 10.0))
            step.summary = f"{len(result['buckets']['found'])} found / {result['buckets']['tested']} names"
            add(buckets.findings(result["buckets"]), "Cloud")

    if exists and args.related:
        with Step(term, result, "Related domains") as step:
            result["related"] = related.find(resolver, domain, cloud.brand_candidates(domain), result,
                                             timeout=max(args.http_timeout, 30.0))
            step.summary = f"{sum(1 for r in result['related']['domains'] if r['evidence'])} likely, {len(result['related']['domains'])} registered"
            add(related.findings(result["related"]), "Recon")

    if exists and args.checks:
        with Step(term, result, "DNS posture & takeovers") as step:
            chk = checks.run_checks(resolver, domain, timeout=args.timeout, extra_cnames=discovered_cnames,
                                    verify_takeovers=not args.no_verify_takeover)
            result["checks"] = chk.to_dict()
            add(chk.findings, "DNS")
            step.update("auditing delegations")
            result["delegations"] = delegations.audit(resolver, domain, known_names(domain, result) | set(host_ips),
                                                      timeout=min(args.timeout, 4.0), threads=min(args.threads, 10))
            add(delegations.findings(result["delegations"]), "DNS")
            step.update("checking referenced domains")
            result["expired"] = expired.check(resolver, domain, result, timeout=min(args.http_timeout, 10.0))
            add(expired.findings(result["expired"]), "Takeover")
            broken = sum(1 for d in result["delegations"]["delegations"] if not d["healthy"])
            available = sum(1 for d in result["expired"]["domains"] if d["state"] != "registered")
            step.summary = f"{len(result['delegations']['delegations'])} delegations ({broken} broken), {available} unregistered references"

    unique: dict[str, dict[str, str]] = {}
    for finding in findings:  # the same issue can be reported by several modules
        key = finding["title"]
        if key not in unique or SEVERITY_ORDER.get(finding["severity"], 9) < SEVERITY_ORDER.get(unique[key]["severity"], 9):
            unique[key] = finding
    result["findings"] = sorted(unique.values(), key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else history.default_state_dir()
    if args.diff:
        previous = history.latest(state_dir, domain)
        if previous is None:
            result["diff"] = {"previous_scan": None, "changes": {}, "compared": []}
        else:
            result["diff"] = history.diff(previous[1], result)
            result["findings"] = sorted(result["findings"] + [{**f, "module": "Changes"} for f in history.findings(result["diff"])],
                                        key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    result["assets"] = assets.build(domain, result)
    result["data_sources"] = sources.collect(result)
    result["overview"] = assets.overview(domain, result)
    result["stats"] = compute_stats(result)
    result["finished"] = datetime.now(timezone.utc).isoformat()
    if term:
        term.report(result)
    if args.save or args.diff:
        saved = history.save(state_dir, result)
        if term:
            term.err.print(f"[dim]scan saved to {saved}[/]")
    return result


def compute_stats(result: dict[str, Any]) -> dict[str, int]:
    stats: dict[str, int] = {}
    if "records" in result:
        stats["DNS records"] = sum(len(r.get("records", [])) for r in result["records"].values())
    if "intel" in result:
        stats["services"] = len(result["intel"].get("services", []))
    if "subdomains" in result:
        stats["subdomains"] = result["subdomains"]["count"]
        if result["subdomains"].get("resolved"):
            stats["resolving"] = sum(1 for i in result["subdomains"]["resolved"].values() if not i.get("wildcard"))
    if "bruteforce" in result:
        stats["via brute force"] = len(result["bruteforce"]["found"]) + len(result["bruteforce"].get("recursive", {}))
    if "permutations" in result:
        stats["via permutations"] = len(result["permutations"]["found"])
    if "zone_walk" in result and result["zone_walk"].get("names"):
        stats["zone walk names"] = len(result["zone_walk"]["names"])
    if "ips" in result:
        stats["unique IPs"] = len(result["ips"].get("ips", []))
    if "netblocks" in result:
        stats["netblocks"] = len(result["netblocks"].get("ranges", []))
    if "http" in result:
        stats["web services"] = result["http"].get("alive", 0)
    stats["findings"] = sum(1 for f in result.get("findings", []) if f["severity"] != "INFO")
    return stats


def write_outputs(args: argparse.Namespace, results: list[dict[str, Any]], term: Terminal | None) -> None:
    payload: Any = results[0] if len(results) == 1 else results
    if args.json:
        print(output.to_json(payload))
    written: list[Path] = []
    if args.html and results:
        if args.html == "-":
            sys.stdout.write(html_report.render(results))
        else:
            path = Path(args.html).expanduser()
            path.write_text(html_report.render(results), encoding="utf-8")
            written.append(path)
    if args.output and results:
        path = Path(args.output).expanduser()
        suffix = path.suffix.lower()
        if suffix == ".json":
            path.write_text(output.to_json(payload) + "\n", encoding="utf-8")
        elif suffix in (".html", ".htm"):
            path.write_text(html_report.render(results), encoding="utf-8")
        elif term is not None:
            path.write_text(term.export_text(), encoding="utf-8")
        written.append(path)
    for path in written:  # messages go to stderr: stdout holds only the report
        if term:
            term.err.print(f"[green]✓[/] report written to [bold]{path}[/]")
        else:
            print(f"report written to {path}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    """Exit status: 0 success, 1 a target or a module failed, 2 usage error, 130 interrupted (Ctrl-C)."""
    if (sys.argv[1:] if argv is None else argv) == [] and sys.stdin.isatty():
        sys.stderr.write(concise_help())
        return 2
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output == "-":  # JSON on stdout, like --json
        args.output, args.json = None, True
    if args.html == "-" and args.json:
        parser.error("--html - and --json (or -o -) both write to stdout: keep one of them")
    quiet_stdout = args.json or args.html == "-"  # stdout carries a document: no text report on it
    color = not (args.no_color or quiet_stdout)
    targets = collect_targets(args, parser)
    apply_defaults(args)
    text_output = bool(args.output) and Path(args.output).suffix.lower() not in (".json", ".html", ".htm")
    term = None if quiet_stdout else Terminal(color=color, verbose=args.verbose, record=text_output, progress=not args.quiet)
    if term and not (args.no_banner or args.quiet):
        term.banner()

    results: list[dict[str, Any]] = []
    interrupted = False
    try:
        for domain in targets:
            results.append(scan_safely(domain, args, term))
    except KeyboardInterrupt:
        interrupted = True
        print("\ninterrupted by user; writing partial results (Ctrl-C again to quit now)", file=sys.stderr)
    try:
        write_outputs(args, results, term)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"dnspector: cannot write the report: {exc}", file=sys.stderr)
        return 1
    if interrupted:
        return 130
    return 1 if any(r.get("error") or r.get("module_errors") for r in results) else 0
