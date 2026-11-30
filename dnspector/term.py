"""Rich terminal renderer.

During the scan: one compact progress line per module (stderr). At the end: a structured report on stdout,
overview -> findings -> assets -> compact module details. ``-v`` expands every list.
"""

from __future__ import annotations

import sys
from contextlib import nullcontext
from datetime import datetime
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from dnspector import __version__
from dnspector.sources import problems, reason

SEV_BADGE = {"CRITICAL": "bold white on red", "HIGH": "bold white on red3", "MEDIUM": "bold black on yellow3",
             "LOW": "bold black on cyan", "INFO": "white on grey30"}
SEV_SHORT = {"CRITICAL": "CRIT", "HIGH": "HIGH", "MEDIUM": "MED ", "LOW": "LOW ", "INFO": "INFO"}
TYPE_STYLE = {"cdn": "magenta", "cloud": "cyan", "other": "yellow", "private": "dim"}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}
RISKY_FLAGS = ("takeover", "dangling", "lame")
BANNER = r"""    ____  _   _______                 __
   / __ \/ | / / ___/____  ___  _____/ /_____  _____
  / / / /  |/ /\__ \/ __ \/ _ \/ ___/ __/ __ \/ ___/
 / /_/ / /|  /___/ / /_/ /  __/ /__/ /_/ /_/ / /
/_____/_/ |_//____/ .___/\___/\___/\__/\____/_/
                 /_/"""


def _short(text: Any, limit: int) -> str:
    text = str(text if text is not None else "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def styled(text: str, style: str | None) -> str:
    """Wrap already-escaped ``text`` in rich markup, skipping empty styles ("[]x[/]" is invalid markup)."""
    return f"[{style}]{text}[/]" if style else text


def badge(severity: str) -> Text:
    return Text(f" {SEV_SHORT.get(severity, severity)} ", style=SEV_BADGE.get(severity, ""))


def _table(*columns: str, **kwargs: Any) -> Table:
    table = Table(box=box.SIMPLE, header_style="bold dim", pad_edge=False, show_edge=False, expand=False, **kwargs)
    for i, column in enumerate(columns):
        table.add_column(column, overflow="fold", no_wrap=(i == 0))
    return table


class Terminal:
    def __init__(self, color: bool = True, verbose: bool = False, record: bool = False, progress: bool = True) -> None:
        width = None if sys.stdout.isatty() else 160
        self.console = Console(no_color=not color, highlight=False, record=record, width=width,
                               force_terminal=None if color else False)
        self.err = Console(stderr=True, highlight=False, no_color=not color)
        self.verbose = verbose
        self.progress_enabled = progress
        self.started = datetime.now()

    # ---- scan-time feedback (stderr) -----------------------------------------------
    def status(self, message: str):
        if self.progress_enabled and self.err.is_terminal:
            return self.err.status(f"[cyan]{escape(message)}…", spinner="dots")
        return nullcontext()

    def progress(self, label: str, summary: str, seconds: float) -> None:
        if self.progress_enabled:
            self.err.print(f"  [green]✓[/] {escape(label):<26} [dim]{escape(_short(summary, 70))}  {seconds:.1f}s[/]")

    def scan_header(self, domain: str, resolver: list[str]) -> None:
        self.started = datetime.now()
        if self.progress_enabled:
            self.err.print(f"\n[bold]Scanning {escape(domain)}[/] [dim]via {escape(', '.join(resolver[:2]))}[/]")

    def warn(self, message: str) -> None:
        self.err.print(f"  [yellow]![/] {escape(message)}")

    def error(self, message: str) -> None:
        self.err.print(f"  [red]✗[/] {escape(message)}")

    def banner(self) -> None:
        self.err.print(Text(BANNER, style="cyan"))
        self.err.print(f"[bold]DNSpector {__version__}[/]  [dim]DNS enumeration and analysis[/]")

    # ---- report helpers --------------------------------------------------------------
    def section(self, title: str, note: str = "") -> None:
        self.console.print()
        self.console.print(f"[bold cyan]▌ {escape(title)}[/]" + (f"  [dim]{escape(note)}[/]" if note else ""))

    def kv(self, rows: list[tuple[str, Any]], indent: int = 2) -> None:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(overflow="fold")
        for key, value in rows:
            grid.add_row(" " * indent + key, value if isinstance(value, Text) else escape(str(value)))
        self.console.print(grid)

    def line(self, text: str, indent: int = 2) -> None:
        self.console.print(Padding(text, (0, 0, 0, indent)))  # wrapped lines keep the indent

    def more(self, shown: int, total: int, what: str = "more") -> None:
        if total > shown:
            self.line(f"[dim]… {total - shown} {what} (-v or --html)[/]")

    def limit(self, default: int) -> int | None:
        return None if self.verbose else default

    def export_text(self) -> str:
        return "\n".join(line.rstrip() for line in self.console.export_text().splitlines()) + "\n"

    # ---- the report --------------------------------------------------------------------
    def report(self, result: dict[str, Any]) -> None:
        domain = result["target"]
        elapsed = (datetime.now() - self.started).total_seconds()
        self.console.print()
        self.console.rule(f"[bold] DNSpector · {escape(domain)} [/]", style="cyan")
        self.console.print(f"[dim]{result.get('started', '')[:16].replace('T', ' ')} UTC · resolver "
                           f"{escape(', '.join(result.get('resolver', [])[:2]))} · {elapsed:.0f}s[/]", justify="center")
        if result.get("exists") is False:
            self.console.print(f"\n[red]{escape(domain)} does not exist (NXDOMAIN).[/] Only registration data was checked.")
        self.overview(result.get("overview") or {})
        self.data_sources(result.get("data_sources") or [])
        self.findings(result.get("findings", []))
        self.assets(result.get("assets") or [], domain)
        for key, renderer in (("diff", self.diff), ("records", self.records), ("email", self.email), ("intel", self.intel),
                              ("srv", self.srv), ("cloud", self.cloud), ("propagation", self.propagation),
                              ("zone_transfer", self.zone_transfer), ("zone_walk", self.zone_walk),
                              ("delegations", self.delegations), ("expired", self.expired), ("subdomains", self.subdomains),
                              ("bruteforce", self.bruteforce), ("permutations", self.permutations), ("ips", self.ipintel),
                              ("netblocks", self.netblocks), ("http", self.http), ("js", self.js), ("buckets", self.buckets),
                              ("screenshots", self.screenshots), ("related", self.related), ("archive", self.archive), ("checks", self.checks),
                              ("whois", self.whois)):
            if key in result:
                renderer(result[key])
        self.console.print()

    def overview(self, data: dict[str, Any]) -> None:
        if not data:
            return
        self.section("Overview")
        if data.get("facts"):
            self.kv([(k, v) for k, v in data["facts"]])
        surface = "   ".join(f"[bold cyan]{v}[/] [dim]{k}[/]" for k, v in (data.get("surface") or {}).items())
        if surface:
            self.console.print()
            self.line(surface)

    def data_sources(self, rows: list[dict[str, Any]]) -> None:
        """Names every platform that did not answer, so a thin result is never a mystery."""
        if not rows:
            return
        bad = problems(rows)
        self.console.print()
        if not bad:
            self.line(f"[dim]data sources: all {len(rows)} answered[/]")
            return
        self.line(f"[bold yellow]Incomplete data:[/] {len(bad)} of {len(rows)} sources did not answer fully")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(no_wrap=True)
        grid.add_column(style="dim")
        grid.add_column(overflow="fold")
        for r in bad:
            color = "red" if r["state"] == "failed" else "yellow"
            grid.add_row(f"  [{color}]{escape(r['source'])}[/]", escape(r["used_for"]), escape(r["reason"] or r["state"]))
        self.console.print(grid)

    def findings(self, findings: list[dict[str, Any]]) -> None:
        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_BADGE}
        summary = "  ".join(f"{n} {s.lower()}" for s, n in counts.items() if n) or "none"
        self.section("Findings", summary)
        if not findings:
            self.line("[green]nothing to report[/]")
            return
        grid = Table.grid(padding=(0, 1))
        grid.add_column(no_wrap=True)
        grid.add_column(no_wrap=True, style="dim")
        grid.add_column(overflow="fold")
        actionable = [f for f in findings if f["severity"] != "INFO"]
        info = [f for f in findings if f["severity"] == "INFO"]
        for f in actionable:
            text = Text(f["title"], style="bold" if f["severity"] in ("CRITICAL", "HIGH") else "")
            if f.get("detail"):
                text.append("\n" + _short(f["detail"], 400 if self.verbose else 180), style="dim")
            grid.add_row(badge(f["severity"]), f"{_short(f.get('module', ''), 13):<13}", text)
        shown_info = info if self.verbose else info[:10]
        for f in shown_info:
            detail = Text(f["title"])
            if self.verbose and f.get("detail"):
                detail.append("\n" + _short(f["detail"], 400), style="dim")
            grid.add_row(badge("INFO"), f"{_short(f.get('module', ''), 13):<13}", detail)
        self.console.print(grid)
        self.more(len(shown_info), len(info), "informational findings")

    def assets(self, rows: list[dict[str, Any]], domain: str) -> None:
        live = [r for r in rows if r["ips"] or r["flags"]]
        if len(live) <= 1 and not any(r["flags"] for r in live):
            return
        web = sum(1 for r in live if "http" in r)
        self.section("Assets", f"{len(live)} hosts · {web} web services")
        table = _table("Host", "Address", "Network", "Web", "Title / tech", "TLS", "Flags")
        limit = self.limit(30)
        for r in live[:limit]:
            http = r.get("http") or {}
            status = ""
            if http:
                color = "green" if http["status"] < 300 else ("yellow" if http["status"] < 400 else "red")
                status = styled(" → ".join(str(c) for c in http["chain"][-2:]), color)
                grade = http.get("grade")
                status += f" {styled(grade, GRADE_STYLE.get(grade))}" if grade else ""
            title = escape(_short(http.get("title") or ", ".join(http.get("tech", [])), 34)) if http else ""
            if http and http.get("title") and http.get("tech"):
                title += f"\n[dim]{escape(_short(', '.join(http['tech']), 34))}[/]"
            tls = r.get("tls") or {}
            tls_cell = ""
            if tls:
                days = tls.get("days_left")
                tls_cell = "[red]invalid[/]" if tls.get("valid") is False else (
                    styled(f"{days}d", "red" if days is not None and days < 14 else ("yellow" if days is not None and days < 30 else "dim")))
            network = styled(escape(_short(r.get("network", ""), 18)), TYPE_STYLE.get(r.get("network_type", "")))
            flags = " ".join(styled(escape(f), "bold red" if f.startswith(RISKY_FLAGS) else "yellow") for f in r["flags"])
            address = escape(_short(", ".join(r["ips"][:2]) + (f" +{len(r['ips']) - 2}" if len(r["ips"]) > 2 else ""), 34))
            if r.get("cname"):
                address += f"\n[dim]→ {escape(_short(r['cname'], 34))}[/]"
            host_cell = r["host"] + (f"\n[dim]{escape(', '.join(r['sources']))}[/]" if self.verbose and r.get("sources") else "")
            if self.verbose and tls.get("issuer"):
                tls_cell += f"\n[dim]{escape(_short(tls['issuer'], 18))}[/]"
            table.add_row(host_cell, address, network, status, title, tls_cell, flags)
        self.console.print(table)
        self.more(len(live[:limit]), len(live), "more hosts")

    # ---- compact module details -------------------------------------------------------
    DNSSEC_TYPES = ("DNSKEY", "DS", "CDS", "CDNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM")

    def records(self, data: dict[str, Any]) -> None:
        found = {t: r for t, r in data.items() if r.get("records")}
        hidden = [t for t in found if t in self.DNSSEC_TYPES and not self.verbose]
        self.section("DNS records", f"{sum(len(r['records']) for r in found.values())} records")
        table = _table("Type", "TTL", "Value")
        width = 400 if self.verbose else 110
        for rtype, rec in found.items():
            if rtype in hidden:
                continue
            values = [escape(_short(v, width)) for v in rec["records"]]
            table.add_row(f"[bold]{rtype}[/]", f"[dim]{rec.get('ttl', '')}[/]", "\n".join(values))
        self.console.print(table)
        notes = []
        if hidden:
            notes.append(f"DNSSEC records hidden: {', '.join(hidden)}")
        empty = [t for t, r in data.items() if r.get("status") == "NOERROR"]
        if empty and self.verbose:
            notes.append(f"no records: {', '.join(empty)}")
        errors = [f"{t} {r.get('status')}" for t, r in data.items() if r.get("status") not in ("OK", "NOERROR")]
        if errors:
            notes.append(f"errors: {', '.join(errors)}")
        for note in notes:
            self.line(f"[dim]{escape(note)}[/]")

    def email(self, data: dict[str, Any]) -> None:
        self.section("Mail")
        missing = Text("missing", style="red")
        mx = [m.split()[-1].rstrip(".") for m in data.get("mx", [])]
        rows: list[tuple[str, Any]] = [("MX", "null MX (accepts no mail)" if mx and not any(mx) else (", ".join(mx[:4]) or "none")),
                                       ("SPF", _short(data["spf"], 120) if data.get("spf") else missing)]
        if data.get("spf"):
            rows[-1] = ("SPF", f"{_short(data['spf'], 110)}  [{data.get('spf_dns_lookups', 0)}/10 lookups]")
        rows.append(("DMARC", data.get("dmarc") or missing))
        selectors = data.get("dkim_selectors") or {}
        rows.append(("DKIM", ", ".join(f"{k}: {v}" for k, v in selectors.items()) or Text("no common selector", style="dim")))
        policy = data.get("mta_sts_policy") or {}
        if data.get("mta_sts"):
            rows.append(("MTA-STS", f"mode {policy.get('mode', '?')}, mx {', '.join(policy.get('mx', [])) or '?'}"
                         if not policy.get("error") else Text(f"policy error: {policy['error']}", style="red")))
        else:
            rows.append(("MTA-STS", Text("none", style="dim")))
        if data.get("tlsa"):
            rows.append(("DANE", f"TLSA on {', '.join(data['tlsa'])}"))
        if data.get("tls_rpt"):
            rows.append(("TLS-RPT", data["tls_rpt"]))
        if data.get("bimi"):
            rows.append(("BIMI", data["bimi"]))
        self.kv(rows)

    def intel(self, data: dict[str, Any]) -> None:
        services = data.get("services", [])
        self.section("Services seen in DNS", f"{len(services)} identified")
        if self.verbose and services:
            table = _table("Category", "Service", "Evidence")
            for svc in services:
                table.add_row(svc.get("category", "saas"), escape(svc["service"]), f"[dim]{escape(chr(10).join(svc['evidence']))}[/]")
            self.console.print(table)
        else:
            by_category: dict[str, list[str]] = {}
            for svc in services:
                by_category.setdefault(svc.get("category", "saas"), []).append(svc["service"])
            self.kv([(cat, ", ".join(dict.fromkeys(names))) for cat, names in by_category.items()])
        for svc in services:
            if svc.get("hint"):
                self.line(f"[yellow]→[/] {escape(svc['service'])}: [dim]{escape(svc['hint'])}[/]")
        emails = data.get("emails", [])
        if emails:
            self.kv([("emails", ", ".join(f"{e['email']} ({', '.join(e['sources'])})" for e in emails[: self.limit(8) or len(emails)]))])
        caa = data.get("caa", {})
        caa_text = ("issue " + (", ".join(caa.get("issue", [])) or "-") + (f" · issuewild {', '.join(caa['issuewild'])}" if caa.get("issuewild") else "")
                    + (f" · iodef {', '.join(caa['iodef'])}" if caa.get("iodef") else "")) if caa.get("present") else Text("none (any CA may issue)", style="yellow")
        self.kv([("CAA", caa_text)])
        if self.verbose and data.get("unclassified_txt"):
            self.kv([("other TXT", "\n".join(data["unclassified_txt"]))])

    def srv(self, data: dict[str, Any]) -> None:
        total = len(data.get("srv", [])) + len(data.get("txt", [])) + len(data.get("hosts", []))
        if not total:
            return
        self.section("SRV & well-known names", f"{total} found")
        rows = [(i["name"].split(".", 2)[0] + "." + i["name"].split(".", 2)[1], f"{i['service']} → " + ", ".join(
            f"{r['target']}:{r['port']}" for r in i["records"][:3])) for i in data.get("srv", [])]
        rows += [(i["name"], f"{i['meaning']} [dim]→ {escape(i.get('cname') or ', '.join(i.get('a', [])[:2]))}[/]") for i in data.get("hosts", [])]
        rows += [(i["name"], f"{i['meaning']}: [dim]{escape(_short(i['values'][0], 60))}[/]") for i in data.get("txt", [])]
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="dim", no_wrap=True)
        grid.add_column(overflow="fold")
        for key, value in rows:
            grid.add_row("  " + escape(key), value)
        self.console.print(grid)

    def cloud(self, data: dict[str, Any]) -> None:
        ms = data.get("microsoft") or {}
        self.section("Cloud tenants & SaaS", f"brand guess: {', '.join(data.get('brands', []))}")
        rows: list[tuple[str, Any]] = []
        if ms.get("namespace") in ("Managed", "Federated"):
            rows.append(("Microsoft 365", f"{ms['namespace']} tenant {ms.get('tenant_id', '?')} ({ms.get('tenant_region') or '?'})"
                         + (f" · brand {ms['brand']}" if ms.get("brand") else "")))
            if ms.get("federation_url"):
                rows.append(("Federation", Text(ms["federation_url"], style="yellow")))
        else:
            rows.append(("Microsoft 365", Text(ms.get("error") or "not in Entra ID", style="dim")))
        for item in data.get("saas", []):
            check = f"{item['method']}" + (f", {item['unconfirmed']}" if item.get("unconfirmed") else "")
            rows.append((item["platform"], f"{item['url']}  [dim]{escape(item['meaning'])} · {escape(check)} · guessed from the name[/]"))
        for fb in data.get("firebase", []):
            states = {**fb["database"], **fb["storage"]}
            if self.verbose:
                for resource, state in states.items():
                    rows.append((f"Firebase {fb['project']}", Text(f"{resource}: {state}", style="bold red" if "PUBLIC" in state else "")))
            else:
                public = [k for k, v in states.items() if "PUBLIC" in v]
                rows.append((f"Firebase {fb['project']}", Text("PUBLIC: " + ", ".join(public), style="bold red") if public
                             else ", ".join(sorted(set(states.values())))))
        self.kv(rows)

    def propagation(self, data: dict[str, Any]) -> None:
        cons = data.get("consistency", {})
        agree = "  ".join(f"{t} {c['agree']}/{c['total']}" for t, c in cons.items())
        self.section("Propagation", f"{data['responding']}/{data['responding'] + data['failed']} resolvers · avg {data.get('avg_ms')} ms · {agree}")
        if self.verbose:
            table = _table("Resolver", "CC", "ms", "A", "AAAA", "MX", "NS", "Status")
            for row in data["resolvers"]:
                cells = []
                for rtype in ("A", "AAAA", "MX", "NS"):
                    answer = row["answers"].get(rtype)
                    if row["status"] != "OK" and not answer:
                        cells.append("[dim]-[/]")
                    elif answer == cons.get(rtype, {}).get("majority"):
                        cells.append("[green]✓[/]")
                    else:
                        cells.append(f"[yellow]{escape(', '.join(answer or ['∅']))}[/]")
                status = "[green]OK[/]" if row["status"] == "OK" else f"[red]{escape(row['status'])}[/]"
                table.add_row(f"{row['resolver']} [dim]{row['ip']}[/]", row["country"], str(row["ms"]), *cells, status)
            self.console.print(table)
            for rtype, c in cons.items():
                self.line(f"[dim]majority {rtype}:[/] {escape(', '.join(c['majority']) or '∅')}")
            return
        for o in data.get("outliers", [])[:6]:
            self.line(f"[yellow]≠[/] {escape(o['resolver'])} {o['type']}: {escape(_short(', '.join(o['answer']) or '∅', 70))}")
        failed = [f"{r['resolver']} ({r['status']})" for r in data["resolvers"] if r["status"] != "OK"]
        if failed:
            self.line(f"[dim]no or partial answer: {escape(', '.join(failed))}[/]")

    def zone_transfer(self, data: list[dict[str, Any]]) -> None:
        leaked = [a for a in data if a.get("success")]
        self.section("Zone transfer (AXFR)", f"{len(leaked)}/{len(data)} servers allow it")
        for a in data:
            state = f"[bold red]ALLOWED[/] · {a.get('record_count', 0)} records" if a.get("success") else f"[green]refused[/] [dim]{escape(_short(a.get('error', ''), 50))}[/]"
            self.line(f"{escape(a.get('nameserver') or '-')} [dim]{a.get('ip') or ''}[/]  {state}")
        if not leaked:
            return
        records = leaked[0].get("records", [])
        if self.verbose:
            table = _table("Name", "TTL", "Type", "Value")
            for line in records:
                parts = line.split(None, 4)
                if len(parts) == 5:
                    table.add_row(parts[0], f"[dim]{parts[1]}[/]", parts[3], escape(parts[4]))
            self.console.print(table)
            return
        names = sorted({line.split()[0].rstrip(".") for line in records if line.split()})
        shown = names[:12]
        self.line(f"[dim]names:[/] {escape(', '.join(shown))}")
        self.more(len(shown), len(names), "names (records listed with -v)")

    def zone_walk(self, data: dict[str, Any]) -> None:
        names = data.get("names", {})
        if not names:
            if data.get("mode") not in (None, "unsigned"):
                self.section("NSEC zone walking", data.get("mode", ""))
                self.line(f"[dim]{escape(data.get('note') or data.get('error') or '')}[/]")
            return
        self.section("NSEC zone walking", f"{len(names)} names · {'complete' if data.get('complete') else 'partial'}")
        if self.verbose:
            resolved = data.get("resolved", {})
            table = _table("Name", "Types", "Address")
            for name, types in names.items():
                table.add_row(name, escape(" ".join(t for t in types if t not in ("NSEC", "RRSIG"))), f"[dim]{escape(', '.join(resolved.get(name, [])))}[/]")
            self.console.print(table)
            return
        listed = list(names)
        self.line(escape(", ".join(listed[:15])))
        self.more(min(len(listed), 15), len(listed), "names (types and addresses with -v)")

    def delegations(self, data: dict[str, Any]) -> None:
        items = data.get("delegations", [])
        if not items:
            return
        broken = [d for d in items if not d["healthy"]]
        self.section("Sub-zone delegations", f"{len(items)} delegated · {len(broken)} broken")
        for d in (items if self.verbose else broken):
            state = "[green]ok[/]" if d["healthy"] else "[bold red]broken[/]"
            provider = f" [yellow]{escape(d['provider'])} ({d['claimable']})[/]" if d.get("provider") else ""
            servers = ", ".join(f"{s['ns']}: {s['status']}" for s in d["servers"])
            self.line(f"{escape(d['zone'])}  {state}{provider}  [dim]{escape(servers)}[/]")

    def expired(self, data: dict[str, Any]) -> None:
        rows = data.get("domains", [])
        bad = [r for r in rows if r["state"] != "registered"]
        if not bad and not self.verbose:
            return
        self.section("Referenced domains", f"{len(rows)} external domains · {len(bad)} not registered")
        for r in (rows if self.verbose else bad):
            color = "green" if r["state"] == "registered" else "bold red"
            self.line(f"{escape(r['domain'])}  [{color}]{escape(r['state'])}[/]  [dim]{escape(', '.join(r['kinds']))} · {escape(', '.join(r['hosts'][:3]))}[/]")

    def subdomains(self, data: dict[str, Any]) -> None:
        resolved = data.get("resolved") or {}
        alive = sum(1 for i in resolved.values() if not i.get("wildcard"))
        self.section("Subdomain sources", f"{data['count']} names" + (f" · {alive} resolve" if resolved else ""))
        parts = []
        errors, cached = data.get("source_errors") or {}, data.get("cached") or {}
        for name, count in sorted(data.get("sources", {}).items(), key=lambda kv: -kv[1]):
            if name in cached:
                parts.append(f"{escape(name)} [bold]{count}[/] [yellow](cached {escape(cached[name])})[/]")
            elif name in errors:
                parts.append(f"[red]{escape(name)} ✗ {escape(reason(errors[name]))}[/]")
            else:
                parts.append(f"{escape(name)} [bold]{count}[/]")
        self.line("  ".join(parts))
        unresolved = sorted(set(data.get("subdomains", [])) - set(resolved)) if resolved else []
        if unresolved and self.verbose:
            self.line(f"[dim]unresolved: {escape(', '.join(unresolved))}[/]")
        elif not resolved and data.get("subdomains"):
            names = data["subdomains"]
            shown = names[: self.limit(20)] if self.limit(20) else names
            self.line(escape(", ".join(shown)))
            self.more(len(shown), len(names), "names (add --resolve to check them)")

    def bruteforce(self, data: dict[str, Any]) -> None:
        total = len(data["found"]) + len(data.get("recursive", {}))
        note = f"{total} found / {data['tried']} tried in {data['duration_seconds']}s"
        self.section("Brute force", note)
        if data.get("wildcard_ips"):
            self.line(f"[yellow]wildcard[/] {escape(', '.join(data['wildcard_ips']))}: {data['filtered_wildcard']} hits filtered")
        if data.get("wildcard_parents"):
            self.line(f"[yellow]wildcard sub-zones[/] {escape(', '.join(data['wildcard_parents']))}")
        if total:
            names = sorted(data["found"]) + sorted(data.get("recursive", {}))
            self.line(escape(", ".join(names[: self.limit(20)] if self.limit(20) else names)))

    def permutations(self, data: dict[str, Any]) -> None:
        self.section("Permutations", f"{len(data['found'])} found / {data['tried']} tried ({data['generated']} generated)")
        if data.get("wildcard_zones"):
            self.line(f"[yellow]wildcard zones skipped[/] {escape(', '.join(data['wildcard_zones'][: self.limit(8) or 999]))} "
                      f"[dim]({data.get('skipped_wildcard', 0)} guesses not sent: any name resolves there)[/]")
        if data["found"]:
            self.line(escape(", ".join(sorted(data["found"]))))

    def ipintel(self, data: dict[str, Any]) -> None:
        rows = data.get("ips", [])
        self.section("Networks", f"{len(rows)} IPs · {len(data.get('asns', []))} networks")
        table = _table("ASN", "Organization", "Type", "IPs", "Hosts")
        for a in data.get("asns", [])[: self.limit(10)]:
            table.add_row(a["asn"], escape(_short(a.get("org", ""), 48)), styled(a["type"], TYPE_STYLE.get(a["type"])), str(a["ips"]), str(a["hosts"]))
        self.console.print(table)
        if self.verbose:
            detail = _table("IP", "ASN", "CC", "Provider", "Ports (Shodan)", "PTR", "Hosts")
            for r in rows:
                idb = r.get("internetdb") or {}
                vulns = f" [red]{len(idb['vulns'])} CVE: {escape(', '.join(idb['vulns'][:5]))}[/]" if idb.get("vulns") else ""
                detail.add_row(r["ip"], f"AS{r['asn']}" if r.get("asn") else "-", r.get("country", "") or "-",
                               styled(escape(r.get("provider") or r["type"]), TYPE_STYLE.get(r["type"])),
                               escape(", ".join(map(str, idb.get("ports", [])))) + vulns, f"[dim]{escape(r.get('ptr', ''))}[/]",
                               escape(", ".join(r["hosts"])))
            self.console.print(detail)
        else:
            common = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}
            exposed = [r for r in rows if (r.get("internetdb") or {}).get("vulns") or set((r.get("internetdb") or {}).get("ports", [])) - common]
            for r in exposed[:8]:
                idb = r["internetdb"]
                vulns = f" [red]{len(idb['vulns'])} CVE[/]" if idb.get("vulns") else ""
                self.line(f"{r['ip']}  [dim]ports[/] {', '.join(map(str, idb.get('ports', [])[:12]))}{vulns}  [dim]{escape(', '.join(r['hosts'][:2]))}[/]")
        if data.get("origin_candidates"):
            self.line(f"[yellow]possible origin IPs[/] {escape(', '.join(data['origin_candidates'][: self.limit(10) or 999]))}")

    def netblocks(self, data: dict[str, Any]) -> None:
        ranges = data.get("ranges", [])
        self.section("Organisation netblocks", f"{len(ranges)} ranges · {len(data.get('ptr', {}))}/{data.get('swept', 0)} PTR answered")
        for r in ranges[: self.limit(10)]:
            self.line(f"{r['cidr']:<22} [dim]{escape(r['source'])}{(' · ' + escape(_short(r['owner'], 40))) if r.get('owner') else ''}[/]")
        self.more(min(len(ranges), self.limit(10) or len(ranges)), len(ranges), "ranges")
        by_name: dict[str, list[str]] = {}
        for ip, names in data.get("ptr", {}).items():
            for name in names:
                by_name.setdefault(name, []).append(ip)
        in_domain = set(data.get("hosts_in_domain", []))
        ordered = sorted(by_name, key=lambda n: (n not in in_domain, n))
        if ordered:
            shown = ordered[: self.limit(10)] if self.limit(10) else ordered
            self.line("[dim]PTR:[/] " + ", ".join(f"[bold]{escape(n)}[/]" if n in in_domain else escape(n) for n in shown))
            self.more(len(shown), len(ordered), "PTR names")

    def http(self, data: dict[str, Any]) -> None:
        extras = data.get("extras") or {}
        origins = [o for o in extras.get("origins", []) if any(o.get(k) for k in ("security_txt", "robots", "sitemap", "favicon", "favicon_declared"))]
        weak_csp = [r for r in data.get("hosts", []) if any(i["severity"] == "HIGH" for i in r.get("csp_issues", []))]
        alive = [r for r in data.get("hosts", []) if "status" in r]
        if not (origins or weak_csp or data.get("new_names_from_certs") or extras.get("new_hosts") or (self.verbose and alive) or data.get("skipped")):
            return
        self.section("Web details", f"{data['alive']}/{data['probed']} answered" + (f" · {len(data.get('skipped_private', []))} private skipped" if data.get("skipped_private") else ""))
        if data.get("skipped"):
            self.line(f"[yellow]{data['skipped']} live host(s) were not probed because of --http-limit {data['probed']}[/] [dim](raise it to cover them)[/]")
        if self.verbose and alive:
            table = _table("Host", "Chain / final URL", "Headers", "TLS", "CSP / cookies")
            for r in sorted(alive, key=lambda x: x["host"]):
                chain = " → ".join(str(c["status"]) for c in r.get("chain", []))
                missing = [k for k, v in (r.get("headers") or {}).items() if not v]
                headers = styled(r.get("grade", "-"), GRADE_STYLE.get(r.get("grade", ""))) + (f" [dim]no {escape(', '.join(missing))}[/]" if missing else "")
                tls = r.get("tls") or {}
                tls_cell = ("[red]" + escape(tls.get("error", "invalid")) + "[/]") if tls.get("valid") is False else (
                    f"{escape(tls.get('issuer', ''))} [dim]{tls.get('days_left', '?')}d {escape(tls.get('protocol', ''))}[/]" if tls else "[dim]none[/]")
                notes = [f"{i['severity'].lower()}: {i['issue']}" for i in r.get("csp_issues", []) if i["severity"] != "LOW"]
                notes += [f"cookie {c['name']}: {', '.join(c['issues'])}" for c in r.get("cookies", []) if c["issues"]]
                table.add_row(r["host"], f"{escape(chain)}\n[dim]{escape(r.get('url', ''))}[/]", headers, tls_cell, escape("\n".join(notes)) or "[dim]-[/]")
            self.console.print(table)
        for o in origins:
            parts = []
            sec = o.get("security_txt")
            if sec:
                parts.append("security.txt " + escape(", ".join(sec.get("contact", [])[:2]))
                             + (f" [green]{escape(', '.join(sec['bug_bounty']))}[/]" if sec.get("bug_bounty") else "") + (" [red]expired[/]" if sec.get("expired") else ""))
            if o.get("sitemap"):
                parts.append(f"sitemap {o['sitemap']['urls']} URLs")
            hashes = [str(o[k]["hash"]) for k in ("favicon", "favicon_declared") if o.get(k)]
            if hashes:
                parts.append(f"favicon [dim]http.favicon.hash:[/]{' / '.join(hashes)}")
            if parts:
                self.line(f"{escape(o['origin'])}  " + " · ".join(parts))
        self.robots(origins)
        for r in weak_csp[: self.limit(5)]:
            issues = "; ".join(i["issue"] for i in r["csp_issues"] if i["severity"] in ("HIGH", "MEDIUM"))
            self.line(f"[yellow]weak CSP[/] {escape(r['host'])}  [dim]{escape(issues)}[/]")
        names = data.get("new_names_from_certs", []) + extras.get("new_hosts", [])
        if names:
            self.line(f"[yellow]new names[/] [dim](certificates, sitemaps)[/] {escape(', '.join(names[: self.limit(12) or len(names)]))}")

    def robots(self, origins: list[dict[str, Any]]) -> None:
        """Show what each robots.txt actually contains: comments dimmed, sensitive-looking paths highlighted."""
        with_robots = [o for o in origins if o.get("robots", {}).get("raw")]
        if not with_robots:
            return
        groups: dict[str, list[str]] = {}
        for o in with_robots:  # identical files (www and apex, mirrors) are shown once
            groups.setdefault(o["robots"]["raw"], []).append(o["origin"])
        for raw, owners in groups.items():
            robots = next(o["robots"] for o in with_robots if o["robots"]["raw"] == raw)
            interesting = set(robots.get("interesting", []))
            self.console.print()
            self.line(f"[bold]robots.txt[/] {escape(', '.join(owners))}  [dim]{robots['lines']} lines · {robots['disallow_count']} disallow"
                      + (f" · {len(interesting)} sensitive-looking" if interesting else "") + "[/]")
            lines = [line for line in raw.splitlines() if line.strip()]

            def value_of(line: str) -> str:
                return line.split(":", 1)[1].split("#", 1)[0].strip() if ":" in line else ""

            def render(line: str) -> None:
                if line.lstrip().startswith("#"):
                    self.line(f"[dim]{escape(line)}[/]", indent=4)
                elif value_of(line) in interesting:
                    self.line(f"[yellow]{escape(line)}[/]", indent=4)
                else:
                    self.line(escape(line), indent=4)

            if self.verbose or len(lines) <= 40:  # most robots.txt files are short: show them whole
                for line in lines:
                    render(line)
            else:  # long files: the beginning, then every sensitive-looking line wherever it is
                head = lines[:15]
                for line in head:
                    render(line)
                flagged = list(dict.fromkeys(line.strip() for line in lines[15:] if value_of(line) in interesting))[:20]
                if flagged:
                    self.line("[dim]… sensitive-looking lines further down:[/]", indent=4)
                    for line in flagged:
                        render(line)
                self.line(f"[dim]… {len(lines) - len(head) - len(flagged)} other lines (-v or --html)[/]", indent=4)
            if robots.get("truncated"):
                self.line("[dim]file truncated at 100 KB[/]", indent=4)

    def js(self, data: dict[str, Any]) -> None:
        self.section("JavaScript", f"{data['analysed']} files · {len(data['endpoints'])} endpoints · {len(data['secrets'])} secrets")
        for secret in data.get("secrets", [])[: self.limit(10)]:
            style = "bold red" if secret["severity"] in ("HIGH", "CRITICAL") else ("yellow" if secret["severity"] == "MEDIUM" else "dim")
            self.line(f"[{style}]{escape(secret['type'])}[/] {escape(secret['value'])}  [dim]{escape(_short(secret['file'], 80))}[/]")
        if data.get("endpoints"):
            paths = [e["path"] for e in data["endpoints"]]
            shown = paths[: self.limit(15)] if self.limit(15) else paths
            self.line("[dim]endpoints:[/] " + escape(", ".join(shown)))
            self.more(len(shown), len(paths), "endpoints")
        if data.get("hosts"):
            self.line("[dim]hosts:[/] " + escape(", ".join(data["hosts"][:15])))
        if data.get("buckets"):
            self.line("[dim]storage:[/] " + escape(", ".join(data["buckets"][:10])))
        if data.get("source_maps"):
            self.line("[yellow]source maps:[/] " + escape(", ".join(data["source_maps"][:4])))

    def buckets(self, data: dict[str, Any]) -> None:
        found = data.get("found", [])
        self.section("Cloud buckets", f"{len(found)} found / {data['tested']} names tested")
        referenced = [b for b in found if b.get("source") == "referenced by the target"]
        guessed = [b for b in found if b.get("source") != "referenced by the target"]
        for b in referenced:
            style = "bold red" if b["state"] == "PUBLIC LIST" else "dim"
            self.line(f"{escape(b['provider']):<22} {escape(b['name'])}  [{style}]{escape(b['state'])}[/] [dim]referenced by the target[/]")
        public = [b for b in guessed if b["state"] == "PUBLIC LIST"]
        for b in (guessed if self.verbose else public)[: self.limit(8)]:
            self.line(f"{escape(b['provider']):<22} {escape(b['name'])}  [yellow]{escape(b['state'])}[/] [dim]name match only, owner unknown[/]")
        if guessed and not self.verbose:
            self.line(f"[dim]{len(guessed)} bucket(s) match brand-like names; ownership is not verified (-v to list)[/]")

    def related(self, data: dict[str, Any]) -> None:
        rows = data.get("domains", [])
        likely = [r for r in rows if r["evidence"]]
        crt = "; ".join(f"{k}: {v}" for k, v in (data.get("crtsh") or {}).items()) or "no organisation name available"
        self.section("Related domains", f"{len(likely)} likely · {len(rows)} registered · crt.sh {crt}")
        for r in (rows if self.verbose else likely)[: self.limit(12)]:
            self.line(f"{escape(r['domain']):<28} [dim]{escape('; '.join(r['evidence']) or 'registered, no shared infrastructure')}[/]")

    def archive(self, data: dict[str, Any]) -> None:
        if data.get("error"):
            self.section("Archived URLs", data["error"])
            return
        self.section("Archived URLs", f"{data['urls']} URLs · {len(data['sensitive'])} sensitive · {len(data['admin'])} admin"
                     + (" · partial" if data.get("partial") else ""))
        if data.get("partial"):
            self.line(f"[yellow]{escape(data['partial'])}[/]")
        for item in data.get("sensitive", [])[: self.limit(8)]:
            self.line(f"[yellow]file[/]  {escape(_short(item['url'], 110))} [dim]{item['status']}[/]")
        for item in data.get("admin", [])[: self.limit(5)]:
            self.line(f"[yellow]admin[/] {escape(_short(item['url'], 110))} [dim]{item['status']}[/]")
        if data.get("interesting_params"):
            self.line("[dim]params:[/] " + escape(", ".join(f"{k} ({v})" for k, v in list(data["interesting_params"].items())[:12])))
        if self.verbose and data.get("api_endpoints"):
            self.line("[dim]API paths:[/] " + escape(", ".join(data["api_endpoints"][:40])))

    def checks(self, data: dict[str, Any]) -> None:
        self.section("DNS posture")
        dnssec = data.get("dnssec", {})
        signature = dnssec.get("signature") or {}
        sig = f", signatures valid {signature['remaining_hours']:.0f}h more" if signature else ""
        wildcard = data.get("wildcard", {})
        rows: list[tuple[str, Any]] = [
            ("DNSSEC", (f"signed, algorithm {', '.join(map(str, dnssec.get('algorithms', [])))}{sig}") if dnssec.get("signed") else Text("not signed", style="yellow")),
            ("Wildcard", Text("yes → " + ", ".join(wildcard.get("answers", [])), style="yellow") if wildcard.get("detected") else "no"),
        ]
        if not self.verbose:
            ns_rows = []
            for ns in data.get("nameservers", []):
                state = "ok" if ns.get("reachable") and ns.get("authoritative") and not ns.get("recursion_available") else (
                    "OPEN RECURSION" if ns.get("recursion_available") else ("not authoritative" if ns.get("reachable") else ns.get("error", "unreachable")))
                ns_rows.append(f"{ns['name']} {'' if state == 'ok' else '(' + state + ')'}".strip())
            if ns_rows:
                rows.append(("Nameservers", ", ".join(ns_rows)))
        delegation = data.get("delegation") or {}
        if self.verbose and delegation:
            rows.append(("Parent NS", ", ".join(delegation.get("parent_ns", [])) or "-"))
            rows.append(("Zone NS", ", ".join(delegation.get("child_ns", [])) or "-"))
        self.kv(rows)
        if self.verbose and data.get("nameservers"):
            table = _table("Nameserver", "IPs", "Authoritative", "Recursion", "SOA serial")
            for ns in data["nameservers"]:
                if not ns.get("reachable"):
                    table.add_row(ns["name"], escape(", ".join(ns.get("ips", []))) or "-", f"[red]{escape(ns.get('error', 'unreachable'))}[/]", "", "")
                    continue
                table.add_row(ns["name"], escape(", ".join(ns.get("ips", []))), "[green]yes[/]" if ns.get("authoritative") else "[red]no[/]",
                              "[red]OPEN[/]" if ns.get("recursion_available") else "[green]closed[/]", str(ns.get("soa_serial", "-")))
            self.console.print(table)
        if self.verbose and data.get("reverse_dns"):
            for ip, ptrs in data["reverse_dns"].items():
                self.line(f"[dim]PTR[/] {ip} → {escape(', '.join(ptrs) or 'none')}")
        for host, info in (data.get("cname_targets") or {}).items():
            takeover = info.get("takeover") or {}
            verdict = takeover.get("verdict")
            if info.get("dangling") or verdict in ("likely", "fingerprint", "edge case") or self.verbose:
                style = "bold red" if verdict in ("likely", "fingerprint") or info.get("dangling") else ("yellow" if verdict == "edge case" else "dim")
                hint = f" [dim]{escape(info.get('service_hint', ''))}[/]" if self.verbose and info.get("service_hint") else ""
                self.line(f"{escape(host)} → {escape(info['target'])}  [{style}]{escape(verdict or info.get('target_status', ''))}[/]{hint}")

    def whois(self, data: dict[str, Any]) -> None:
        if not self.verbose:
            return  # the essentials are in the overview
        self.section("Registration", (data.get("source") or "").upper())
        if data.get("error"):
            self.line(f"[red]{escape(data['error'])}[/]")
            return
        rows = [(k.replace("_", " "), data[k]) for k in ("registrar", "registrar_abuse_email", "creation_date", "updated_date",
                                                          "expiration_date", "dnssec") if data.get(k)]
        rows += [("status", ", ".join(s.split(" http")[0] for s in data.get("status", [])))] if data.get("status") else []
        rows += [(f"registrant {k}", v) for k, v in (data.get("registrant") or {}).items()]
        self.kv(rows)

    def diff(self, data: dict[str, Any]) -> None:
        if not data.get("previous_scan"):
            self.section("Changes", "no previous scan: this one is the baseline")
            return
        changes = data.get("changes", {})
        self.section("Changes", f"since {str(data['previous_scan'])[:16].replace('T', ' ')} UTC")
        if not changes:
            self.line("[green]nothing changed[/]")
            return
        for key, change in changes.items():
            for sign, items, style in (("+", change["added"], "green"), ("-", change["removed"], "red")):
                if items:
                    shown = items if self.verbose else items[:5]
                    text = ", ".join(_short(i, 300 if self.verbose else 60) for i in shown)
                    more = f" (+{len(items) - len(shown)})" if len(items) > len(shown) else ""
                    self.line(f"[{style}]{sign}{len(items):<3}[/] {escape(key):<18} [dim]{escape(text)}{more}[/]")

    def screenshots(self, data: dict[str, Any]) -> None:
        shots = data.get("shots", [])
        taken = [x for x in shots if x.get("file")]
        grouped = sum(len(x.get("similar", [])) for x in shots)
        note = f"{len(taken)}/{len(shots)} distinct pages captured · {data.get('backend', 'none')}"
        note += f" · {grouped} identical hosts grouped" if grouped else ""
        note += f" · {data['not_captured_limit']} beyond --shot-limit" if data.get("not_captured_limit") else ""
        self.section("Screenshots", note)
        if data.get("error"):
            self.line(f"[red]{escape(data['error'])}[/] [dim](pip install playwright && playwright install chromium, or install Chromium)[/]")
            return
        self.line(f"[dim]saved in[/] {escape(data['dir'])}")
        if data.get("backend") == "chromium-cli":
            self.line("[yellow]command-line Chromium: sub-requests to private addresses are not blocked; install Playwright to filter them[/]")
        for key, style in (("note", "dim"), ("warning", "yellow")):
            if data.get(key):
                self.line(f"[{style}]{escape(data[key])}[/]")
        if data.get("playwright_error"):
            self.line(f"[dim]Playwright failed ({escape(data['playwright_error'])}), fell back to Chromium[/]")
        failed = [x for x in shots if not x.get("file")]
        for x in failed[: self.limit(5)]:
            self.line(f"[dim]{escape(x['host'])}: {escape(x.get('error', 'failed'))}[/]")
        for x in [x for x in shots if x.get("similar")][: self.limit(6) or 999]:
            self.line(f"[dim]{escape(x['host'])} also stands for {len(x['similar'])} identical host(s): "
                      f"{escape(_short(x.get('title') or str(x.get('status', '')), 40))}[/]")
        blocked = sum(x.get("blocked_requests", 0) for x in shots)
        if blocked:
            self.line(f"[yellow]{blocked} request(s) to private or loopback addresses were blocked during captures[/]")
