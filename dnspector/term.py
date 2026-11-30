"""Rich terminal renderer. Every function takes the plain dict produced by the scan (same as --json)."""

from __future__ import annotations

import sys
from contextlib import nullcontext
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from dnspector import __version__

SEV_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "bold yellow", "LOW": "cyan", "INFO": "dim"}
TYPE_STYLE = {"cdn": "magenta", "cloud": "cyan", "other": "yellow", "private": "dim"}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}
BANNER = r"""    ____  _   _______                 __
   / __ \/ | / / ___/____  ___  _____/ /_____  _____
  / / / /  |/ /\__ \/ __ \/ _ \/ ___/ __/ __ \/ ___/
 / /_/ / /|  /___/ / /_/ /  __/ /__/ /_/ /_/ / /
/_____/_/ |_//____/ .___/\___/\___/\__/\____/_/
                 /_/"""


def _short(text: Any, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _table(*columns: str, title: str | None = None) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", title=title, title_justify="left",
                  title_style="bold", pad_edge=False, show_edge=False, expand=False)
    for i, column in enumerate(columns):
        table.add_column(column, overflow="fold", no_wrap=(i == 0))
    return table


def styled(text: str, style: str | None) -> str:
    """Wrap already-escaped ``text`` in rich markup, skipping empty styles ("[]x[/]" is invalid markup)."""
    return f"[{style}]{text}[/]" if style else text


def sev(severity: str) -> Text:
    return Text(f"{severity:<6}", style=SEV_STYLE.get(severity, ""))


class Terminal:
    def __init__(self, color: bool = True, verbose: bool = False, record: bool = False, progress: bool = True) -> None:
        width = None if sys.stdout.isatty() else 160
        self.console = Console(no_color=not color, highlight=False, record=record, width=width,
                               force_terminal=None if color else False)
        self.err = Console(stderr=True, highlight=False)
        self.verbose = verbose
        self.progress = progress

    # ---- helpers -----------------------------------------------------------------
    def status(self, message: str):
        if self.progress and self.err.is_terminal:
            return self.err.status(f"[cyan]{message}", spinner="dots")
        return nullcontext()

    def section(self, title: str, note: str = "") -> None:
        self.console.print()
        label = f"[bold cyan]{escape(title)}[/]" + (f"  [dim]{escape(note)}[/]" if note else "")
        self.console.rule(label, align="left", style="cyan")

    def kv(self, rows: list[tuple[str, Any]]) -> None:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold blue", no_wrap=True)
        grid.add_column(overflow="fold")
        for key, value in rows:
            grid.add_row(key, value if isinstance(value, Text) else escape(str(value)))
        self.console.print(grid)

    def inline_findings(self, findings: list[dict[str, str]]) -> None:
        if not findings:
            return
        grid = Table.grid(padding=(0, 1))
        grid.add_column(no_wrap=True)
        grid.add_column(overflow="fold")
        for f in findings:
            detail = f"  [dim]{escape(f.get('detail', ''))}[/]" if f.get("detail") else ""
            grid.add_row(sev(f["severity"]), escape(f["title"]) + detail)
        self.console.print()
        self.console.print(grid)

    def warn(self, message: str) -> None:
        self.console.print(f"[yellow]![/] {escape(message)}")

    def error(self, message: str) -> None:
        self.console.print(f"[red]✗[/] {escape(message)}")

    # ---- sections ----------------------------------------------------------------
    def banner(self) -> None:
        self.console.print(Text(BANNER, style="cyan"))
        self.console.print(f"[bold]DNSpector {__version__}[/]  [dim]DNS enumeration and analysis[/]")

    def target(self, domain: str, resolver: list[str], started: str) -> None:
        self.console.print()
        self.console.rule(f"[bold white] {escape(domain)} [/]", style="bold white")
        self.console.print(f"[dim]resolver {', '.join(resolver)}  ·  {started[:19].replace('T', ' ')} UTC[/]")

    def records(self, data: dict[str, Any]) -> None:
        found = {t: r for t, r in data.items() if r.get("records")}
        self.section("DNS records", f"{sum(len(r['records']) for r in found.values())} records")
        table = _table("Type", "TTL", "Value")
        limit = 400 if self.verbose else 120
        for rtype, rec in found.items():
            values = rec["records"]
            for i, value in enumerate(values):
                table.add_row(f"[bold]{rtype}[/]" if i == 0 else "", str(rec.get("ttl", "")) if i == 0 else "",
                              escape(_short(value, limit)))
        if found:
            self.console.print(table)
        empty = [t for t, r in data.items() if r.get("status") == "NOERROR"]
        errors = [(t, r) for t, r in data.items() if r.get("status") not in ("OK", "NOERROR")]
        if empty:
            self.console.print(f"[dim]no records: {', '.join(empty)}[/]")
        for rtype, rec in errors:
            self.warn(f"{rtype}: {rec.get('status')} {rec.get('error', '')}")

    def intel(self, data: dict[str, Any]) -> None:
        services = data.get("services", [])
        self.section("Infrastructure & third-party services", f"{len(services)} identified")
        if services:
            table = _table("Category", "Service", "Evidence")
            for svc in services:
                evidence = "; ".join(svc["evidence"][:2]) + (f" (+{len(svc['evidence']) - 2})" if len(svc["evidence"]) > 2 else "")
                name = escape(svc["service"]) + (f"\n[yellow]→ {escape(svc['hint'])}[/]" if svc.get("hint") else "")
                table.add_row(svc.get("category", "saas"), name, f"[dim]{escape(_short(evidence, 90))}[/]")
            self.console.print(table)
        if data.get("unclassified_txt"):
            self.console.print(f"[dim]unclassified TXT: {escape(', '.join(_short(t, 60) for t in data['unclassified_txt']))}[/]")
        emails = data.get("emails", [])
        if emails:
            table = _table("Email", "Source", title="Exposed email addresses")
            for e in emails:
                style = "bold" if e.get("on_domain") else "dim"
                table.add_row(f"[{style}]{escape(e['email'])}[/]", ", ".join(e["sources"]))
            self.console.print()
            self.console.print(table)
        caa = data.get("caa", {})
        self.console.print()
        if caa.get("present"):
            self.kv([("CAA issue", ", ".join(caa.get("issue", [])) or "-"),
                     ("CAA issuewild", ", ".join(caa.get("issuewild", [])) or "-"),
                     ("CAA iodef", ", ".join(caa.get("iodef", [])) or "-")])
        else:
            self.console.print("[yellow]CAA[/] none: any certificate authority may issue for this domain")

    def whois(self, data: dict[str, Any]) -> None:
        self.section("Registration", (data.get("source") or "").upper())
        if data.get("error"):
            self.error(f"lookup failed: {data['error']}")
            return
        rows: list[tuple[str, Any]] = [("Registrar", data.get("registrar", "n/a"))]
        if data.get("registrar_abuse_email") or data.get("registrar_abuse_phone"):
            rows.append(("Abuse contact", " / ".join(filter(None, (data.get("registrar_abuse_email"), data.get("registrar_abuse_phone"))))))
        rows += [("Created", data.get("creation_date", "n/a")), ("Updated", data.get("updated_date", "n/a")),
                 ("Expires", data.get("expiration_date", "n/a")), ("DNSSEC", data.get("dnssec", "n/a"))]
        if data.get("name_servers"):
            rows.append(("Name servers", ", ".join(data["name_servers"])))
        if data.get("status"):
            rows.append(("Status", ", ".join(s.split()[0] for s in data["status"])))
        for key, value in (data.get("registrant") or {}).items():
            rows.append((f"Registrant {key}", value))
        self.kv(rows)

    def email(self, data: dict[str, Any]) -> None:
        self.section("Email security", "SPF · DMARC · DKIM · MTA-STS")
        missing = Text("missing", style="red")
        mx = [m.split()[-1].rstrip(".") for m in data.get("mx", [])]
        mx_text = "null MX (domain accepts no mail)" if mx and not any(mx) else (", ".join(mx) or "none")
        rows: list[tuple[str, Any]] = [("MX", mx_text),
                                       ("SPF", data.get("spf") or missing)]
        if data.get("spf"):
            lookups = data.get("spf_dns_lookups", 0)
            rows.append(("SPF lookups", Text(f"{lookups}/10", style="red" if lookups > 10 else ("yellow" if lookups >= 8 else ""))))
        rows.append(("DMARC", data.get("dmarc") or missing))
        for key, label in (("mta_sts", "MTA-STS"), ("tls_rpt", "TLS-RPT"), ("bimi", "BIMI")):
            rows.append((label, data.get(key) or Text("none", style="dim")))
        selectors = data.get("dkim_selectors") or {}
        rows.append(("DKIM", ", ".join(f"{k} ({v})" for k, v in selectors.items()) or Text("no common selector found", style="dim")))
        self.kv(rows)
        self.inline_findings([f for f in data.get("findings", []) if f["severity"] != "INFO" or self.verbose])

    def propagation(self, data: dict[str, Any]) -> None:
        self.section("Propagation", f"{data['responding']}/{data['responding'] + data['failed']} resolvers answered · "
                                    f"avg {data.get('avg_ms')} ms")
        consistency = data.get("consistency", {})
        parts = []
        for rtype, c in consistency.items():
            ratio = c["agree"] / c["total"] if c["total"] else 0
            style = "green" if ratio == 1 else ("yellow" if ratio >= 0.8 else "red")
            parts.append(f"[bold]{rtype}[/] [{style}]{c['agree']}/{c['total']}[/]")
        if parts:
            self.console.print("consistent answers: " + "   ".join(parts))
        table = _table("Resolver", "CC", "ms", "A", "AAAA", "MX", "NS", "Status")
        for row in data["resolvers"]:
            cells = []
            for rtype in ("A", "AAAA", "MX", "NS"):
                answer = row["answers"].get(rtype)
                majority = consistency.get(rtype, {}).get("majority")
                if row["status"] != "OK" and not answer:
                    cells.append("[dim]-[/]")
                elif answer == majority:
                    cells.append("[green]✓[/]")
                else:
                    cells.append(f"[yellow]{escape(_short(', '.join(answer or ['∅']), 40))}[/]")
            status = row["status"]
            status_text = "[green]OK[/]" if status == "OK" else f"[red]{escape(status)}[/]"
            table.add_row(f"{row['resolver']} [dim]{row['ip']}[/]", row["country"], str(row["ms"]), *cells, status_text)
        self.console.print(table)
        if any(r["status"] == "REFUSED" for r in data["resolvers"]):
            self.console.print("[dim]REFUSED usually means the resolver geo-blocks your network (e.g. court-ordered blocking).[/]")

    def zone_transfer(self, data: list[dict[str, Any]]) -> None:
        leaked = [a for a in data if a.get("success")]
        self.section("Zone transfer (AXFR)", f"{len(data)} nameserver address(es) tested")
        table = _table("Nameserver", "IP", "Result")
        for a in data:
            result = (f"[bold red]ALLOWED[/] · {a.get('record_count', 0)} records" if a.get("success")
                      else f"[green]refused[/] [dim]{escape(_short(a.get('error', ''), 60))}[/]")
            table.add_row(a.get("nameserver") or "-", a.get("ip") or "-", result)
        self.console.print(table)
        if leaked:
            records = leaked[0].get("records", [])
            shown = records if self.verbose else records[:30]
            dump = _table("Name", "TTL", "Type", "Value", title=f"Zone content ({len(records)} records)")
            for line in shown:
                parts = line.split(None, 4)
                if len(parts) == 5:
                    dump.add_row(parts[0], parts[1], parts[3], escape(_short(parts[4], 90)))
            self.console.print()
            self.console.print(dump)
            if len(records) > len(shown):
                self.console.print(f"[dim]… {len(records) - len(shown)} more (use -v, --json or --html)[/]")

    def subdomains(self, data: dict[str, Any]) -> None:
        resolved = data.get("resolved") or {}
        alive = {h: i for h, i in resolved.items() if not i.get("wildcard")}
        note = f"{data['count']} unique" + (f" · {len(alive)} resolve" if resolved else "")
        self.section("Subdomains (passive)", note)
        sources = []
        for name, count in sorted(data.get("sources", {}).items(), key=lambda kv: -kv[1]):
            error = (data.get("source_errors") or {}).get(name)
            sources.append(f"[red]{name} ✗[/]" if error and not count else f"{name} [bold]{count}[/]")
        self.console.print("sources: " + "  ".join(sources))
        if self.verbose:
            for name, error in (data.get("source_errors") or {}).items():
                self.console.print(f"  [dim]{name}: {escape(error)}[/]")
        host_sources = data.get("host_sources") or {}
        if resolved:
            table = _table("Host", "Address", "CNAME", "Sources")
            for host in sorted(alive):
                info = alive[host]
                addresses = info.get("a", []) + info.get("aaaa", [])
                cname = info.get("cname", "")
                cname_cell = f"[bold red]DANGLING → {escape(cname)}[/]" if info.get("dangling") else f"[dim]{escape(cname)}[/]"
                table.add_row(host, escape(_short(", ".join(addresses), 48)), cname_cell,
                              f"[dim]{escape(', '.join(host_sources.get(host, [])))}[/]")
            self.console.print(table)
            unresolved = sorted(set(data.get("subdomains", [])) - set(resolved))
            wildcard = len(resolved) - len(alive)
            extra = [f"{len(unresolved)} unresolved"] + ([f"{wildcard} wildcard-only"] if wildcard else [])
            self.console.print(f"[dim]{' · '.join(extra)}{'' if self.verbose else ' (use -v to list)'}[/]")
            if self.verbose and unresolved:
                self.console.print(f"[dim]{escape(', '.join(unresolved))}[/]")
        else:
            table = _table("Host", "Sources")
            for host in data.get("subdomains", []):
                table.add_row(host, f"[dim]{escape(', '.join(host_sources.get(host, [])))}[/]")
            self.console.print(table)

    def bruteforce(self, data: dict[str, Any]) -> None:
        self.section("Subdomain brute force", f"{len(data['found'])} found / {data['tried']} tried in {data['duration_seconds']}s")
        if data.get("wildcard_ips"):
            self.warn(f"wildcard detected ({', '.join(data['wildcard_ips'])}): {data['filtered_wildcard']} hits filtered")
        table = _table("Host", "Address", "CNAME")
        for host, info in sorted(data["found"].items()):
            table.add_row(host, ", ".join(info["a"]), f"[dim]{escape(info.get('cname', ''))}[/]")
        if data["found"]:
            self.console.print(table)

    def ipintel(self, data: dict[str, Any]) -> None:
        rows = data.get("ips", [])
        self.section("IP addresses & hosting", f"{len(rows)} unique IPs · {len(data.get('asns', []))} networks")
        asn_table = _table("ASN", "Organization", "Type", "IPs", "Hosts", title="Networks")
        for a in data.get("asns", []):
            asn_table.add_row(a["asn"], escape(_short(a.get("org", ""), 50)), styled(a["type"], TYPE_STYLE.get(a["type"])),
                              str(a["ips"]), str(a["hosts"]))
        self.console.print(asn_table)
        table = _table("IP", "ASN", "CC", "Type", "Open ports (Shodan)", "Hosts")
        limit = len(rows) if self.verbose else 40
        for r in rows[:limit]:
            idb = r.get("internetdb") or {}
            ports = ", ".join(map(str, idb.get("ports", [])[:10])) + (" …" if len(idb.get("ports", [])) > 10 else "")
            vulns = f" [red]{len(idb['vulns'])} CVE[/]" if idb.get("vulns") else ""
            hosts = ", ".join(r["hosts"][:2]) + (f" +{len(r['hosts']) - 2}" if len(r["hosts"]) > 2 else "")
            table.add_row(r["ip"], f"AS{r['asn']}" if r.get("asn") else "-", r.get("country", "") or "-",
                          styled(escape(r.get("provider") or r["type"]), TYPE_STYLE.get(r["type"])),
                          (ports or "[dim]-[/]") + vulns, f"[dim]{escape(hosts)}[/]")
        self.console.print()
        self.console.print(table)
        if len(rows) > limit:
            self.console.print(f"[dim]… {len(rows) - limit} more IPs (use -v)[/]")
        if data.get("origin_candidates"):
            self.console.print(f"[yellow]Possible origin / unproxied IPs:[/] {', '.join(data['origin_candidates'][:12])}")

    def http(self, data: dict[str, Any]) -> None:
        rows = data.get("hosts", [])
        note = f"{data['alive']}/{data['probed']} answered" + (f" · {data['skipped']} skipped (--http-limit)" if data.get("skipped") else "")
        self.section("Web services", note)
        table = _table("Host", "Status", "Title", "Technologies", "Hdr", "TLS")
        for r in sorted(rows, key=lambda x: ("status" not in x, x["host"])):
            if "status" not in r:
                if self.verbose:
                    table.add_row(f"[dim]{r['host']}[/]", "[dim]-[/]", f"[dim]{escape(r.get('error', ''))}[/]", "", "", "")
                continue
            chain = r.get("chain", [])
            status = " → ".join(str(c["status"]) for c in chain[-3:])
            color = "green" if r["status"] < 300 else ("yellow" if r["status"] < 400 else "red")
            status_cell = f"[{color}]{status}[/]"
            title = escape(_short(r.get("title") or "", 40))
            if r.get("offsite_redirect"):
                title = f"[dim]→ {escape(_short(r['url'], 40))}[/]"
            flags = []
            if r.get("auth_wall"):
                flags.append("[magenta]auth[/]")
            if r.get("non_production"):
                flags.append("[yellow]non-prod[/]")
            if r.get("interesting"):
                flags.append(styled(escape(r["interesting"]["label"]), SEV_STYLE.get(r["interesting"]["severity"])))
            tech = escape(_short(", ".join(r.get("tech", [])), 40)) + (" " + " ".join(flags) if flags else "")
            tls = r.get("tls") or {}
            if not tls:
                tls_cell = "[dim]none[/]"
            elif tls.get("valid") is False:
                tls_cell = f"[red]{escape(_short(tls.get('error', 'invalid'), 24))}[/]"
            else:
                days = tls.get("days_left")
                style = "red" if days is not None and days < 14 else ("yellow" if days is not None and days < 30 else "")
                tls_cell = styled(f"{escape(_short(tls.get('issuer', ''), 18))} {days}d", style) if days is not None else "ok"
            grade = r.get("grade", "-")
            table.add_row(r["host"], status_cell, title, tech, styled(grade, GRADE_STYLE.get(grade)), tls_cell)
        self.console.print(table)
        dead = [r for r in rows if "status" not in r]
        if dead and not self.verbose:
            self.console.print(f"[dim]{len(dead)} host(s) did not answer on 80/443 (use -v to list)[/]")
        if data.get("skipped_private"):
            self.console.print(f"[dim]{len(data['skipped_private'])} host(s) resolving to private/loopback IPs were not probed[/]")
        csp_hosts = [r for r in rows if any(i["severity"] == "HIGH" for i in r.get("csp_issues", []))]
        if csp_hosts:
            self.console.print()
            self.console.print("[bold]Weak CSP[/]")
            for r in csp_hosts[: (len(csp_hosts) if self.verbose else 6)]:
                issues = "; ".join(i["issue"] for i in r["csp_issues"] if i["severity"] in ("HIGH", "MEDIUM"))
                self.console.print(f"  {r['host']}  [dim]{escape(issues)}[/]")
        if data.get("new_names_from_certs"):
            self.console.print(f"[yellow]New names in certificates:[/] {escape(', '.join(data['new_names_from_certs'][:15]))}")

    def checks(self, data: dict[str, Any]) -> None:
        self.section("DNS posture")
        wildcard = data.get("wildcard", {})
        dnssec = data.get("dnssec", {})
        self.kv([("Wildcard", Text("yes → " + ", ".join(wildcard.get("answers", [])), style="yellow") if wildcard.get("detected") else "no"),
                 ("DNSSEC", Text("signed", style="green") if dnssec.get("signed") else Text("not signed", style="yellow"))])
        table = _table("Nameserver", "IP", "Authoritative", "Recursion", "SOA serial")
        for ns in data.get("nameservers", []):
            ips = ", ".join(ns.get("ips", [])[:2]) + (f" +{len(ns['ips']) - 2}" if len(ns.get("ips", [])) > 2 else "")
            if not ns.get("reachable"):
                table.add_row(ns["name"], ips or "-", f"[red]{escape(ns.get('error', 'unreachable'))}[/]", "", "")
                continue
            table.add_row(ns["name"], ips, "[green]yes[/]" if ns.get("authoritative") else "[red]no[/]",
                          "[red]OPEN[/]" if ns.get("recursion_available") else "[green]closed[/]", str(ns.get("soa_serial", "-")))
        self.console.print()
        self.console.print(table)
        if data.get("cname_targets"):
            table = _table("Host", "CNAME target", "Target status", title="CNAME targets")
            for host, info in data["cname_targets"].items():
                status = "[bold red]NXDOMAIN (dangling)[/]" if info.get("dangling") else info.get("target_status", "")
                table.add_row(host, escape(info["target"]), status)
            self.console.print(table)
        self.inline_findings([f for f in data.get("findings", []) if f["severity"] != "INFO" or self.verbose])

    def summary(self, result: dict[str, Any]) -> None:
        findings = result.get("findings", [])
        stats = result.get("stats", {})
        self.section("Summary", result["target"])
        if stats:
            grid = Table.grid(padding=(0, 4))
            for _ in stats:
                grid.add_column(justify="center")
            grid.add_row(*[f"[bold cyan]{v}[/]" for v in stats.values()])
            grid.add_row(*[f"[dim]{k}[/]" for k in stats])
            self.console.print(grid)
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_STYLE}
        self.console.print("  ".join(f"[{SEV_STYLE[s]}]{s} {n}[/]" for s, n in counts.items() if n) or "[green]no findings[/]")
        if findings:
            table = Table(box=box.ROUNDED, header_style="bold", expand=False, show_lines=False)
            table.add_column("Severity", no_wrap=True)
            table.add_column("Finding", overflow="fold")
            table.add_column("Detail", overflow="fold", style="dim", max_width=70)
            for f in findings:
                table.add_row(sev(f["severity"]), escape(f["title"]), escape(_short(f.get("detail", ""), 160)))
            self.console.print(table)

    def export_text(self) -> str:
        return "\n".join(line.rstrip() for line in self.console.export_text().splitlines()) + "\n"
