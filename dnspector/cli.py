"""Command-line entry point for DNSpector."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dnspector import __version__, output
from dnspector import (bruteforce, checks, email_security, html_report, http_probe, intel, ipintel, propagation,
                       records, subdomains, whois_lookup, zone_transfer)
from dnspector.resolver import ResolverError, build_resolver, normalize_domain, query
from dnspector.term import Terminal

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnspector",
        description="DNS enumeration and analysis tool for security assessments.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  dnspector example.com                     records + infrastructure/services intel\n"
            "  dnspector example.com -r all              every supported record type\n"
            "  dnspector example.com -e -c               email security + DNS posture\n"
            "  dnspector example.com -sd -i -H           subdomains, IP/ASN intel, web probing\n"
            "  dnspector example.com -a --html report.html\n"
            "  dnspector example.com -b -W words.txt     active brute force\n"
            "  dnspector -iL scope.txt -a --json -o out.json\n"
        ),
    )
    parser.add_argument("targets", nargs="*", help="target domain(s)")
    parser.add_argument("-iL", "--input-list", metavar="FILE", help="read targets from a file (one per line)")
    parser.add_argument("-n", "--nameserver", metavar="NS", default="", help="nameserver IP or hostname to query")

    modules = parser.add_argument_group("modules (default: -r when nothing is selected)")
    modules.add_argument("-r", "--records", nargs="*", metavar="TYPE", default=None,
                         help="record types to query; no value = default set, 'all' = every type")
    modules.add_argument("-w", "--whois", action="store_true", help="registration data (RDAP, WHOIS fallback)")
    modules.add_argument("-e", "--email", action="store_true", help="SPF / DMARC / DKIM / MTA-STS analysis")
    modules.add_argument("-c", "--checks", action="store_true",
                         help="wildcard, DNSSEC, nameserver health, open recursion, CNAME takeover hints")
    modules.add_argument("-p", "--propagation", action="store_true", help="compare answers from 15 public resolvers")
    modules.add_argument("-zt", "--zone-transfer", action="store_true", help="AXFR against every nameserver")
    modules.add_argument("-sd", "--subdomain", action="store_true", help="passive subdomain enumeration")
    modules.add_argument("-b", "--bruteforce", action="store_true", help="active subdomain brute force")
    modules.add_argument("-i", "--ip-intel", action="store_true",
                         help="ASN/org/country per IP, CDN vs origin, open ports from Shodan InternetDB")
    modules.add_argument("-H", "--http", action="store_true",
                         help="probe web services: status, title, tech/WAF, headers, CSP, cookies, TLS certificate")
    modules.add_argument("-a", "--all", action="store_true",
                         help="every module except brute force (-r all -w -e -c -p -zt -sd --resolve -i -H)")

    tuning = parser.add_argument_group("tuning")
    tuning.add_argument("--resolve", action="store_true", help="resolve passive subdomains and check their CNAMEs (implies -sd)")
    tuning.add_argument("-W", "--wordlist", metavar="FILE", help="wordlist for -b (default: built-in ~200 words)")
    tuning.add_argument("--dkim-selectors", metavar="LIST", help="comma-separated DKIM selectors to try in addition to the defaults")
    tuning.add_argument("--http-limit", type=int, default=100, metavar="N", help="max hosts probed by -H (default: 100)")
    tuning.add_argument("--no-internetdb", action="store_true", help="do not query Shodan InternetDB in -i")
    tuning.add_argument("-T", "--threads", type=int, default=20, help="worker threads (default: 20)")
    tuning.add_argument("--rate", type=float, default=0.0, help="max DNS queries/second for brute force (0 = unlimited)")
    tuning.add_argument("-t", "--timeout", type=float, default=5.0, metavar="SEC", help="DNS timeout in seconds (default: 5)")
    tuning.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds (default: 15)")

    out = parser.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="print JSON instead of text")
    out.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    out.add_argument("-o", "--output", metavar="FILE", help="also write results to FILE (.json, .html, or plain text)")
    out.add_argument("--no-color", action="store_true", help="disable colors")
    out.add_argument("--no-banner", action="store_true", help="do not print the banner")
    out.add_argument("-q", "--quiet", action="store_true", help="no banner and no progress spinner")
    out.add_argument("-v", "--verbose", action="store_true", help="show everything: full dumps, unresolved and dead hosts")
    out.add_argument("-V", "--version", action="version", version=f"DNSpector {__version__}")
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
    if args.all:
        args.records = args.records if args.records else ["all"]
        for flag in ("whois", "email", "checks", "propagation", "zone_transfer", "subdomain", "resolve", "ip_intel", "http"):
            setattr(args, flag, True)
    if args.resolve:
        args.subdomain = True
    selected = any((args.records is not None, args.whois, args.email, args.checks, args.propagation,
                    args.zone_transfer, args.subdomain, args.bruteforce, args.ip_intel, args.http))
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
    for host, info in ((result.get("bruteforce") or {}).get("found") or {}).items():
        add(host, info.get("a", []), info.get("cname"))
    for axfr in result.get("zone_transfer") or []:
        for line in axfr.get("records", []):
            parts = line.split()
            if len(parts) >= 5 and parts[3] in ("A", "AAAA") and parts[0].rstrip(".").endswith(domain):
                add(parts[0], [parts[4]])
    return {h: ips for h, ips in hosts.items() if ips}, cnames


def finding_dicts(items) -> list[dict[str, str]]:
    return [i if isinstance(i, dict) else i.to_dict() for i in items]


def scan_target(domain: str, args: argparse.Namespace, term: Terminal | None) -> dict[str, Any]:
    show = term is not None
    status = term.status if term else (lambda _message: nullcontext())
    result: dict[str, Any] = {"target": domain, "started": datetime.now(timezone.utc).isoformat()}
    findings: list[dict[str, str]] = []
    try:
        resolver = build_resolver(args.nameserver or None, args.timeout)
    except ResolverError as exc:
        if show:
            term.error(str(exc))
        result["error"] = str(exc)
        return result
    result["resolver"] = list(resolver.nameservers)
    if show:
        term.target(domain, result["resolver"], result["started"])

    exists = query(resolver, domain, "SOA").status != "NXDOMAIN"
    result["exists"] = exists
    if not exists:
        if show:
            term.error(f"{domain} does not exist (NXDOMAIN): DNS modules skipped")
        findings.append({"severity": "INFO", "title": "Domain does not exist (NXDOMAIN)",
                         "detail": "If the target references it (links, CNAMEs, NS), check whether it can be registered."})

    if exists and args.records is not None:
        types, invalid = records.normalize_record_types(args.records)
        if invalid and show:
            term.warn(f"ignored unknown record types: {', '.join(invalid)}")
        with status("querying records"):
            result["records"] = records.to_dict(records.enumerate_records(resolver, domain, types, threads=min(args.threads, 16)))
        if show:
            term.records(result["records"])

    if args.whois:
        with status("RDAP / WHOIS lookup"):
            info = whois_lookup.lookup(domain, timeout=args.http_timeout)
        result["whois"] = info.to_dict()
        if show:
            term.whois(result["whois"])
        if info.expiration_date:
            try:
                expires = datetime.fromisoformat(info.expiration_date.replace("Z", "+00:00"))
                expires = expires if expires.tzinfo else expires.replace(tzinfo=timezone.utc)
                days = (expires - datetime.now(timezone.utc)).days
                if days < 0:
                    findings.append({"severity": "HIGH", "title": f"Domain registration expired {-days} days ago", "detail": "May be available for registration."})
                elif days < 30:
                    findings.append({"severity": "MEDIUM", "title": f"Domain registration expires in {days} days", "detail": ""})
            except ValueError:
                pass

    if exists and args.email:
        selectors = list(email_security.COMMON_DKIM_SELECTORS)
        if args.dkim_selectors:
            selectors = [s.strip() for s in args.dkim_selectors.split(",") if s.strip()] + selectors
        with status("analysing SPF / DMARC / DKIM"):
            report = email_security.analyze(resolver, domain, selectors)
        result["email"] = report.to_dict()
        findings.extend(finding_dicts(report.findings))
        if show:
            term.email(result["email"])

    if exists and (args.records is not None or args.email):
        with status("deriving infrastructure intel"):
            result["intel"] = intel.build(resolver, domain, result)
        findings.extend(intel.findings(result["intel"], domain))
        if show:
            term.intel(result["intel"])

    if exists and args.propagation:
        with status("querying public resolvers"):
            result["propagation"] = propagation.check(domain, timeout=max(3.0, min(args.timeout, 5.0)))
        findings.extend(propagation.findings(result["propagation"]))
        if show:
            term.propagation(result["propagation"])

    axfr: list = []
    if exists and args.zone_transfer:
        with status("attempting zone transfers"):
            axfr = zone_transfer.check_zone_transfer(resolver, domain, args.nameserver or None,
                                                     timeout=max(args.timeout, 10), all_ips=args.verbose)
        result["zone_transfer"] = [a.to_dict() for a in axfr]
        for a in axfr:
            if a.success:
                findings.append({"severity": "HIGH", "title": f"Zone transfer allowed on {a.nameserver} ({a.ip})",
                                 "detail": f"{len(a.records)} records disclosed"})
        if show:
            term.zone_transfer(result["zone_transfer"])

    discovered_cnames: dict[str, str] = zone_transfer.leaked_hosts(axfr, domain) if axfr else {}
    if exists and args.subdomain:
        with status("querying passive sources"):
            sub_report = subdomains.enumerate_passive(domain, timeout=args.http_timeout)
        leaked = zone_transfer.leaked_names(axfr, domain) if axfr else set()
        if leaked:
            sub_report.add("axfr", leaked)
        if args.resolve:
            with status(f"resolving {len(sub_report.subdomains)} hosts"):
                wildcard_ips = bruteforce.detect_wildcard(resolver, domain)
                sub_report.resolved = subdomains.resolve_all(resolver, sub_report.subdomains, threads=args.threads,
                                                             wildcard_ips=wildcard_ips)
            discovered_cnames.update({h: i["cname"] for h, i in sub_report.resolved.items() if "cname" in i})
            for host, info in sub_report.resolved.items():
                if info.get("dangling"):
                    findings.append({"severity": "HIGH", "title": f"Dangling CNAME: {host} -> {info['cname']}",
                                     "detail": "Target does not resolve; verify whether the resource can be claimed."})
        result["subdomains"] = sub_report.to_dict()
        if show:
            term.subdomains(result["subdomains"])

    if exists and args.bruteforce:
        try:
            words = bruteforce.load_wordlist(args.wordlist)
        except OSError as exc:
            words = []
            if show:
                term.error(f"cannot read wordlist: {exc}")
        if words:
            spinner = status(f"brute forcing {len(words)} names")
            with spinner as live:
                def progress(done: int, total: int) -> None:
                    if live is not None and hasattr(live, "update") and (done % 25 == 0 or done == total):
                        live.update(f"[cyan]brute forcing {done}/{total}")
                bf = bruteforce.bruteforce(resolver, domain, words, threads=args.threads, rate=args.rate, progress=progress)
            result["bruteforce"] = bf.to_dict()
            discovered_cnames.update({h: i["cname"] for h, i in bf.found.items() if "cname" in i})
            if show:
                term.bruteforce(result["bruteforce"])

    if exists and (args.ip_intel or args.http):
        host_ips, host_cnames = collect_hosts(resolver, domain, result)
    if exists and args.ip_intel:
        ip_hosts: dict[str, set[str]] = {}
        for host, ips in host_ips.items():
            for ip in ips:
                ip_hosts.setdefault(ip, set()).add(host)
        with status(f"enriching {len(ip_hosts)} IPs (ASN, Shodan InternetDB)"):
            result["ips"] = ipintel.enrich(ip_hosts, host_cnames, use_internetdb=not args.no_internetdb,
                                           threads=min(args.threads, 10), http_timeout=args.http_timeout,
                                           primary_hosts={domain, f"www.{domain}"})
        findings.extend(ipintel.findings(result["ips"]))
        if show:
            term.ipintel(result["ips"])

    if exists and args.http:
        # Never probe names pointing at loopback/private space: a hostile zone could aim the scanner at your own network.
        routable = {h for h, ips in host_ips.items() if all(ipaddress.ip_address(ip).is_global for ip in ips)}
        skipped_private = sorted(set(host_ips) - routable)
        order = sorted(routable, key=lambda h: (h != domain, h != f"www.{domain}", h))
        with status(f"probing {min(len(order), args.http_limit)} web hosts"):
            result["http"] = http_probe.probe_all(order, domain, threads=args.threads,
                                                  timeout=min(args.http_timeout, 10.0), limit=args.http_limit)
        result["http"]["skipped_private"] = skipped_private
        findings.extend(http_probe.findings(result["http"]))
        if show:
            term.http(result["http"])

    if exists and args.checks:
        with status("checking DNS posture"):
            chk = checks.run_checks(resolver, domain, timeout=args.timeout, extra_cnames=discovered_cnames)
        result["checks"] = chk.to_dict()
        findings.extend(finding_dicts(chk.findings))
        if show:
            term.checks(result["checks"])

    unique: dict[str, dict[str, str]] = {}
    for finding in findings:  # the same issue can be reported by several modules
        key = finding["title"]
        if key not in unique or SEVERITY_ORDER.get(finding["severity"], 9) < SEVERITY_ORDER.get(unique[key]["severity"], 9):
            unique[key] = finding
    result["findings"] = sorted(unique.values(), key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    result["stats"] = compute_stats(result)
    result["finished"] = datetime.now(timezone.utc).isoformat()
    if show:
        term.summary(result)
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
    if "ips" in result:
        stats["unique IPs"] = len(result["ips"].get("ips", []))
    if "http" in result:
        stats["web services"] = result["http"].get("alive", 0)
    stats["findings"] = sum(1 for f in result.get("findings", []) if f["severity"] != "INFO")
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    color = not (args.no_color or args.json)
    targets = collect_targets(args, parser)
    apply_defaults(args)
    text_output = bool(args.output) and Path(args.output).suffix.lower() not in (".json", ".html", ".htm")
    term = None if args.json else Terminal(color=color, verbose=args.verbose, record=text_output, progress=not args.quiet)
    if term and not (args.no_banner or args.quiet):
        term.banner()

    results: list[dict[str, Any]] = []
    try:
        for domain in targets:
            results.append(scan_target(domain, args, term))
    except KeyboardInterrupt:
        print("\ninterrupted by user; writing partial results", file=sys.stderr)

    payload: Any = results[0] if len(results) == 1 else results
    if args.json:
        print(output.to_json(payload))
    written: list[Path] = []
    if args.html and results:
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
    if term:
        for path in written:
            term.console.print(f"[green]✓[/] report written to [bold]{path}[/]")
    elif written:
        for path in written:
            print(f"report written to {path}", file=sys.stderr)
    return 0
