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
        recursive = data.get("recursive", {})
        total = len(data["found"]) + len(recursive)
        self.section("Subdomain brute force", f"{total} found / {data['tried']} tried in {data['duration_seconds']}s")
        if data.get("wildcard_ips"):
            self.warn(f"wildcard detected ({', '.join(data['wildcard_ips'])}): {data['filtered_wildcard']} hits filtered")
        if data.get("wildcard_parents"):
            self.warn(f"wildcard sub-zones: {', '.join(data['wildcard_parents'])}")
        table = _table("Host", "Address", "CNAME", "Found under")
        for host, info in sorted(data["found"].items()):
            table.add_row(host, ", ".join(info["a"]), f"[dim]{escape(info.get('cname', ''))}[/]", "[dim]apex[/]")
        for host, info in sorted(recursive.items()):
            table.add_row(host, ", ".join(info["a"]), f"[dim]{escape(info.get('cname', ''))}[/]", f"[dim]{escape(info['parent'])}[/]")
        if total:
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
        if data.get("extras"):
            self.http_extras(data["extras"])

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

    def srv(self, data: dict[str, Any]) -> None:
        total = len(data.get("srv", [])) + len(data.get("txt", [])) + len(data.get("hosts", []))
        self.section("SRV & well-known names", f"{total} found")
        if data.get("srv"):
            table = _table("SRV name", "Service", "Target:port")
            for item in data["srv"]:
                targets = ", ".join(f"{r['target']}:{r['port']}" for r in item["records"][:4])
                table.add_row(item["name"], escape(item["service"]), escape(targets))
            self.console.print(table)
        if data.get("hosts"):
            table = _table("Host", "Meaning", "CNAME / address")
            for item in data["hosts"]:
                table.add_row(item["name"], escape(item["meaning"]),
                              f"[dim]{escape(item.get('cname') or ', '.join(item.get('a', [])[:2]))}[/]")
            self.console.print(table)
        if data.get("txt"):
            table = _table("TXT name", "Meaning", "Value")
            for item in data["txt"]:
                table.add_row(item["name"], escape(item["meaning"]), f"[dim]{escape(_short(item['values'][0], 60))}[/]")
            self.console.print(table)
        if not total:
            self.console.print("[dim]no SRV service or well-known name published[/]")

    def cloud(self, data: dict[str, Any]) -> None:
        self.section("Cloud tenants & SaaS", f"brand guess: {', '.join(data.get('brands', []))}")
        ms = data.get("microsoft") or {}
        if ms.get("namespace") in ("Managed", "Federated"):
            rows: list[tuple[str, Any]] = [("Microsoft 365", Text(f"{ms['namespace']} tenant", style="bold")),
                                           ("Tenant ID", ms.get("tenant_id", "?")), ("Region", ms.get("tenant_region") or "?"),
                                           ("Brand name", ms.get("brand") or "-")]
            if ms.get("federation_url"):
                rows.append(("Federation", Text(ms["federation_url"], style="yellow")))
            self.kv(rows)
        else:
            self.console.print(f"[dim]Microsoft 365: {escape(ms.get('error') or 'domain not registered in Entra ID')}[/]")
        if data.get("saas"):
            table = _table("Platform", "Tenant", "Meaning", "Check")
            for item in data["saas"]:
                check = item["method"] + (f" [yellow]({escape(item['unconfirmed'])})[/]" if item.get("unconfirmed") else "")
                table.add_row(item["platform"], escape(item["url"]), escape(item["meaning"]), check)
            self.console.print()
            self.console.print(table)
            self.console.print("[dim]tenants are guessed from the brand name: confirm they belong to the target[/]")
        for fb in data.get("firebase", []):
            states = {**fb["database"], **fb["storage"]}
            line = "  ".join(f"{escape(k.replace('https://', ''))} [{'bold red' if 'PUBLIC' in v else 'green' if v == 'locked' else 'dim'}]{v}[/]"
                             for k, v in states.items())
            self.console.print(f"[bold]Firebase {escape(fb['project'])}[/]  {line}")

    def zone_walk(self, data: dict[str, Any]) -> None:
        names = data.get("names", {})
        self.section("NSEC zone walking", data.get("mode", ""))
        if not names:
            self.console.print(f"[dim]{escape(data.get('note') or data.get('error') or 'zone is not signed: nothing to walk')}[/]")
            return
        state = "complete" if data.get("complete") else escape(data.get("note") or data.get("error") or "partial")
        self.console.print(f"[bold red]{len(names)} names enumerated[/] ({state}, {data.get('duration_seconds')}s)")
        resolved = data.get("resolved", {})
        table = _table("Name", "Types", "Address")
        shown = list(names.items()) if self.verbose else list(names.items())[:40]
        for name, types in shown:
            useful = [t for t in types if t not in ("NSEC", "RRSIG")]
            table.add_row(name, escape(" ".join(useful)), f"[dim]{escape(', '.join(resolved.get(name, [])[:2]))}[/]")
        self.console.print(table)
        if len(names) > len(shown):
            self.console.print(f"[dim]… {len(names) - len(shown)} more (use -v, --json or --html)[/]")

    def permutations(self, data: dict[str, Any]) -> None:
        found = data.get("found", {})
        self.section("Permutations", f"{len(found)} new / {data['tried']} tried ({data['generated']} generated)")
        if data.get("wildcard_ips"):
            self.warn(f"wildcard at the apex ({', '.join(data['wildcard_ips'])}): matching answers filtered")
        if found:
            table = _table("Host", "Address", "CNAME")
            for host, info in sorted(found.items()):
                table.add_row(host, escape(", ".join(info.get("a", [])[:3])), f"[dim]{escape(info.get('cname', ''))}[/]")
            self.console.print(table)
        else:
            self.console.print("[dim]no additional host found[/]")

    def netblocks(self, data: dict[str, Any]) -> None:
        self.section("Organisation netblocks", f"{len(data.get('ranges', []))} ranges · {data.get('swept', 0)} IPs swept")
        if data.get("ranges"):
            table = _table("CIDR", "Source", "Owner")
            for item in data["ranges"]:
                table.add_row(item["cidr"], escape(item["source"]), f"[dim]{escape(_short(item.get('owner', ''), 50))}[/]")
            self.console.print(table)
        else:
            self.console.print("[dim]no netblock attributed to the organisation (SPF ip4/ip6, whois owner or ASN name)[/]")
            return
        ptr = data.get("ptr", {})
        if ptr:
            in_domain = set(data.get("hosts_in_domain", []))
            by_name: dict[str, list[str]] = {}
            for ip, names in ptr.items():
                for name in names:
                    by_name.setdefault(name, []).append(ip)
            ordered = sorted(by_name.items(), key=lambda kv: (kv[0] not in in_domain, kv[0]))
            table = _table("PTR name", "IPs", title=f"Reverse DNS ({len(ptr)} IPs answered, {len(by_name)} distinct names)")
            shown = ordered if self.verbose else ordered[:30]
            for name, ips in shown:
                ip_text = ips[0] if len(ips) == 1 else f"{ips[0]} … {ips[-1]} ({len(ips)})"
                table.add_row(f"[bold]{escape(name)}[/]" if name in in_domain else escape(name), ip_text)
            self.console.print(table)
            if len(ordered) > len(shown):
                self.console.print(f"[dim]… {len(ordered) - len(shown)} more names (use -v)[/]")
        if data.get("truncated"):
            self.console.print("[dim]sweep stopped at --ptr-limit[/]")

    def http_extras(self, data: dict[str, Any]) -> None:
        origins = [o for o in data.get("origins", []) if any(o.get(k) for k in ("security_txt", "robots", "sitemap", "favicon", "favicon_declared"))]
        if not origins:
            return
        self.console.print()
        table = _table("Origin", "security.txt", "robots.txt", "Sitemap", "Favicon hash", title="Origin files")
        for row in origins:
            sec = row.get("security_txt")
            sec_cell = "[dim]-[/]"
            if sec:
                bounty = f" [green]{escape(', '.join(sec['bug_bounty']))}[/]" if sec.get("bug_bounty") else ""
                expired = " [red]expired[/]" if sec.get("expired") else ""
                sec_cell = escape(_short((sec.get("contact") or ["yes"])[0], 30)) + bounty + expired
            robots = row.get("robots")
            robots_cell = (f"{robots['disallow_count']} disallow" + (f" [yellow]{len(robots['interesting'])} sensitive[/]" if robots.get("interesting") else "")) if robots else "[dim]-[/]"
            sitemap = row.get("sitemap")
            sitemap_cell = f"{sitemap['urls']} URLs" if sitemap else "[dim]-[/]"
            hashes = [str(row[k]["hash"]) for k in ("favicon", "favicon_declared") if row.get(k)]
            table.add_row(row["origin"], sec_cell, robots_cell, sitemap_cell, " / ".join(hashes) or "[dim]-[/]")
        self.console.print(table)
        for group in data.get("favicon_groups", [])[:3]:
            self.console.print(f"[dim]favicon[/] {escape(group['shodan'])}  [dim]{escape(group['fofa'])}[/]  [dim]({len(group['origins'])} origin(s))[/]")
        interesting = [(r["origin"], r["robots"]["interesting"]) for r in origins if (r.get("robots") or {}).get("interesting")]
        for origin, paths in interesting[: (len(interesting) if self.verbose else 3)]:
            self.console.print(f"[yellow]robots[/] {escape(origin)}  [dim]{escape(', '.join(paths[:10]))}[/]")
        if data.get("new_hosts"):
            self.console.print(f"[yellow]New names in sitemaps:[/] {escape(', '.join(data['new_hosts'][:15]))}")

    def diff(self, data: dict[str, Any]) -> None:
        if not data.get("previous_scan"):
            self.section("Changes", "no previous scan: this one becomes the baseline")
            return
        changes = data.get("changes", {})
        self.section("Changes", f"since {str(data['previous_scan'])[:19].replace('T', ' ')} UTC")
        if not changes:
            self.console.print(f"[green]nothing changed[/] [dim](compared: {', '.join(data.get('compared', []))})[/]")
            return
        table = _table("What", "Change", "Items")
        for key, change in changes.items():
            for sign, items, style in (("+", change["added"], "green"), ("-", change["removed"], "red")):
                if items:
                    shown = items if self.verbose else items[:6]
                    more = f" (+{len(items) - len(shown)})" if len(items) > len(shown) else ""
                    text = ", ".join(_short(i, 400 if self.verbose else 70) for i in shown)
                    table.add_row(key, f"[{style}]{sign}{len(items)}[/]", escape(text) + more)
        self.console.print(table)
