"""Self-contained HTML report (no external assets) built from the scan result dicts."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

from dnspector import __version__

CSS = """
:root{--bg:#f7f8fa;--panel:#fff;--text:#1d2330;--muted:#6b7385;--line:#e3e6ec;--accent:#0e7490;--code:#f1f3f6;
--crit:#b91c1c;--high:#dc2626;--med:#d97706;--low:#0891b2;--info:#6b7385;--ok:#15803d;--chip:#eef1f5}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0f1218;--panel:#161a22;--text:#e6e9ef;--muted:#8d95a7;
--line:#262c38;--accent:#22d3ee;--code:#1d222c;--chip:#222836;--ok:#4ade80;--info:#8d95a7}}
:root[data-theme=dark]{--bg:#0f1218;--panel:#161a22;--text:#e6e9ef;--muted:#8d95a7;--line:#262c38;--accent:#22d3ee;--code:#1d222c;--chip:#222836;--ok:#4ade80;--info:#8d95a7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1280px;margin:0 auto;padding:24px 16px 64px}
header.top{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:8px}
h1{font-size:22px;margin:0}h1 small{color:var(--muted);font-weight:400;font-size:14px;margin-left:8px}
h2{font-size:17px;margin:0}h3{font-size:14px;margin:18px 0 6px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.meta{color:var(--muted);font-size:12px}
nav.toc{position:sticky;top:0;z-index:5;background:var(--bg);padding:8px 0;border-bottom:1px solid var(--line);margin:12px 0 16px;display:flex;gap:6px;flex-wrap:wrap}
nav.toc a{font-size:12px;padding:3px 9px;border-radius:99px;background:var(--chip);color:var(--text);text-decoration:none}
nav.toc a:hover{background:var(--accent);color:#fff}
section.target{margin-bottom:40px}
details.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:14px 0;overflow:hidden}
details.card>summary{cursor:pointer;padding:12px 16px;display:flex;align-items:center;gap:10px;list-style:none}
details.card>summary::-webkit-details-marker{display:none}
details.card>summary::before{content:"▸";color:var(--muted);transition:transform .15s}
details.card[open]>summary::before{transform:rotate(90deg)}
details.card>summary .note{color:var(--muted);font-size:12px;margin-left:auto}
.body{padding:4px 16px 16px;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600;white-space:nowrap}
td.mono,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
td:first-child{white-space:nowrap}td:first-child .mono{overflow-wrap:normal}
details.sub>summary{cursor:pointer;color:var(--accent);margin:14px 0 6px;font-weight:600}
tr:hover td{background:color-mix(in srgb,var(--accent) 5%,transparent)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.stat b{display:block;font-size:24px;color:var(--accent)}.stat span{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;font-weight:700;letter-spacing:.03em;color:#fff;white-space:nowrap}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.INFO{background:var(--info)}
.chip{display:inline-block;padding:0 7px;margin:1px 2px 1px 0;border-radius:6px;background:var(--chip);font-size:12px;white-space:nowrap}
.ok{color:var(--ok)}.bad{color:var(--high);font-weight:600}.warn{color:var(--med)}.muted{color:var(--muted)}
.gA,.gB{color:var(--ok);font-weight:700}.gC,.gD{color:var(--med);font-weight:700}.gF{color:var(--high);font-weight:700}
.t-cdn{color:#a855f7}.t-cloud{color:var(--low)}.t-other{color:var(--med)}.t-private{color:var(--muted)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 18px}.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
input.filter{width:100%;max-width:340px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text);margin:4px 0 8px}
.net{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin:8px 0}
.net .ips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.net .ip{background:var(--code);border-radius:6px;padding:4px 8px;font-size:12px}
.net .ip b{font-family:ui-monospace,Menlo,monospace}
.sevbar{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 12px}
button.theme{border:1px solid var(--line);background:var(--panel);color:var(--text);border-radius:8px;padding:4px 10px;cursor:pointer}
@media (max-width:640px){th,td{padding:5px 6px}.kv{grid-template-columns:1fr}}
"""

JS = """
document.querySelectorAll('input.filter').forEach(function(inp){inp.addEventListener('input',function(){
var q=inp.value.toLowerCase();document.querySelectorAll('#'+inp.dataset.target+' tbody tr').forEach(function(tr){
tr.style.display=tr.textContent.toLowerCase().indexOf(q)>-1?'':'none';});});});
var tb=document.querySelector('button.theme');if(tb){tb.addEventListener('click',function(){var r=document.documentElement;
var cur=r.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
r.setAttribute('data-theme',cur==='dark'?'light':'dark');});}
"""


def e(value: Any) -> str:
    return escape(str(value if value is not None else ""))


def table(headers: list[str], rows: list[list[str]], table_id: str = "", filterable: bool = False) -> str:
    if not rows:
        return '<p class="muted">Nothing found.</p>'
    out = []
    if filterable and table_id:
        out.append(f'<input class="filter" data-target="{table_id}" placeholder="Filter…" aria-label="Filter table">')
    out.append(f'<table id="{table_id}"><thead><tr>' + "".join(f"<th>{e(h)}</th>" for h in headers) + "</tr></thead><tbody>")
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def card(anchor: str, title: str, note: str, body: str, open_: bool = True) -> str:
    return (f'<details class="card" id="{anchor}"{" open" if open_ else ""}><summary><h2>{e(title)}</h2>'
            f'<span class="note">{e(note)}</span></summary><div class="body">{body}</div></details>')


def kv(rows: list[tuple[str, str]]) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{e(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def badge(severity: str) -> str:
    return f'<span class="badge {e(severity)}">{e(severity)}</span>'


def chips(items: list[str]) -> str:
    return "".join(f'<span class="chip">{e(i)}</span>' for i in items)


def _records(data: dict[str, Any]) -> str:
    rows = []
    for rtype, rec in data.items():
        for i, value in enumerate(rec.get("records", [])):
            rows.append([f"<b>{e(rtype)}</b>" if i == 0 else "", e(rec.get("ttl", "")) if i == 0 else "", f'<span class="mono">{e(value)}</span>'])
    empty = [t for t, r in data.items() if r.get("status") == "NOERROR"]
    return table(["Type", "TTL", "Value"], rows) + (f'<p class="muted">No records: {e(", ".join(empty))}</p>' if empty else "")


def _intel(data: dict[str, Any]) -> str:
    rows = [[e(s.get("category", "")), e(s["service"]) + (f'<br><span class="warn">→ {e(s["hint"])}</span>' if s.get("hint") else ""),
             f'<span class="mono muted">{"<br>".join(e(x) for x in s["evidence"][:3])}'
             f'{"<br>+" + str(len(s["evidence"]) - 3) + " more" if len(s["evidence"]) > 3 else ""}</span>'] for s in data.get("services", [])]
    out = table(["Category", "Service", "Evidence"], rows)
    if data.get("emails"):
        out += "<h3>Exposed email addresses</h3>" + table(["Email", "Sources"], [
            [("<b>" if m.get("on_domain") else "") + e(m["email"]) + ("</b>" if m.get("on_domain") else ""), chips(m["sources"])]
            for m in data["emails"]])
    caa = data.get("caa", {})
    out += "<h3>CAA</h3>" + (kv([("issue", e(", ".join(caa.get("issue", [])) or "-")), ("issuewild", e(", ".join(caa.get("issuewild", [])) or "-")),
                                 ("iodef", e(", ".join(caa.get("iodef", [])) or "-"))]) if caa.get("present")
                             else '<p class="warn">No CAA record: any certificate authority may issue for this domain.</p>')
    if data.get("unclassified_txt"):
        out += "<h3>Unclassified TXT</h3>" + "".join(f'<div class="mono muted">{e(t)}</div>' for t in data["unclassified_txt"])
    return out


def _whois(data: dict[str, Any]) -> str:
    if data.get("error"):
        return f'<p class="bad">Lookup failed: {e(data["error"])}</p>'
    rows = [("Registrar", e(data.get("registrar", "n/a"))), ("Abuse contact", e(" / ".join(filter(None, (data.get("registrar_abuse_email"), data.get("registrar_abuse_phone")))) or "-")),
            ("Created", e(data.get("creation_date", "n/a"))), ("Updated", e(data.get("updated_date", "n/a"))),
            ("Expires", e(data.get("expiration_date", "n/a"))), ("DNSSEC", e(data.get("dnssec", "n/a"))),
            ("Name servers", chips(data.get("name_servers", []))), ("Status", chips([s.split()[0] for s in data.get("status", [])]))]
    rows += [(f"Registrant {k}", e(v)) for k, v in (data.get("registrant") or {}).items()]
    return kv(rows)


def _email(data: dict[str, Any]) -> str:
    missing = '<span class="bad">missing</span>'
    mx = [m.split()[-1].rstrip(".") for m in data.get("mx", [])]
    rows = [("MX", "null MX (domain accepts no mail)" if mx and not any(mx) else (chips(mx) or "none")),
            ("SPF", f'<span class="mono">{e(data["spf"])}</span>' if data.get("spf") else missing),
            ("DMARC", f'<span class="mono">{e(data["dmarc"])}</span>' if data.get("dmarc") else missing),
            ("MTA-STS", e(data.get("mta_sts") or "none")), ("TLS-RPT", e(data.get("tls_rpt") or "none")), ("BIMI", e(data.get("bimi") or "none"))]
    if data.get("spf"):
        rows.insert(2, ("SPF DNS lookups", e(f"{data.get('spf_dns_lookups', 0)}/10")))
    out = kv(rows)
    selectors = data.get("dkim_selectors") or {}
    out += "<h3>DKIM selectors</h3>" + table(["Selector", "Key"], [[e(k), e(v)] for k, v in selectors.items()])
    return out


def _propagation(data: dict[str, Any]) -> str:
    cons = data.get("consistency", {})
    head = " ".join(f'<span class="chip"><b>{e(t)}</b> {c["agree"]}/{c["total"]}</span>' for t, c in cons.items())
    rows = []
    for r in data["resolvers"]:
        cells = []
        for t in ("A", "AAAA", "MX", "NS"):
            answer = r["answers"].get(t)
            if r["status"] != "OK" and not answer:
                cells.append('<span class="muted">-</span>')
            elif answer == cons.get(t, {}).get("majority"):
                cells.append('<span class="ok">✓</span>')
            else:
                cells.append(f'<span class="warn mono">{e(", ".join(answer or ["∅"]))}</span>')
        status = '<span class="ok">OK</span>' if r["status"] == "OK" else f'<span class="bad">{e(r["status"])}</span>'
        rows.append([f'{e(r["resolver"])}<br><span class="mono muted">{e(r["ip"])}</span>', e(r["country"]), e(r["ms"]), *cells, status])
    return f'<div class="sevbar">{head}</div>' + table(["Resolver", "CC", "ms", "A", "AAAA", "MX", "NS", "Status"], rows)


def _axfr(data: list[dict[str, Any]]) -> str:
    out = table(["Nameserver", "IP", "Result"], [[e(a.get("nameserver")), f'<span class="mono">{e(a.get("ip"))}</span>',
                                                   f'<span class="bad">ALLOWED · {a.get("record_count", 0)} records</span>' if a.get("success")
                                                   else f'<span class="ok">refused</span> <span class="muted">{e(a.get("error", ""))}</span>'] for a in data])
    leaked = next((a for a in data if a.get("success")), None)
    if leaked:
        rows = [[f'<span class="mono">{e(p[0])}</span>', e(p[1]), e(p[3]), f'<span class="mono">{e(p[4])}</span>']
                for p in (line.split(None, 4) for line in leaked.get("records", [])) if len(p) == 5]
        out += (f'<details class="sub"><summary>Zone content ({len(rows)} records)</summary>'
                + table(["Name", "TTL", "Type", "Value"], rows, "axfr-table", True) + "</details>")
    return out


def _subdomains(data: dict[str, Any], tid: str) -> str:
    resolved = data.get("resolved") or {}
    sources = data.get("host_sources") or {}
    head = " ".join(f'<span class="chip">{e(k)} <b>{v}</b></span>' for k, v in sorted(data.get("sources", {}).items(), key=lambda kv: -kv[1]))
    errors = "".join(f'<div class="muted">{e(k)}: {e(v)}</div>' for k, v in (data.get("source_errors") or {}).items())
    rows = []
    ordered = sorted(data.get("subdomains", []), key=lambda h: (h not in resolved or bool(resolved[h].get("wildcard")), h))
    for host in ordered:
        info = resolved.get(host)
        if info is None:
            addr = '<span class="muted">unresolved</span>' if resolved else ""
            cname = ""
        else:
            addr = f'<span class="mono">{e(", ".join(info.get("a", []) + info.get("aaaa", [])))}</span>' + (' <span class="chip">wildcard</span>' if info.get("wildcard") else "")
            cname = (f'<span class="bad">DANGLING → {e(info["cname"])}</span>' if info.get("dangling")
                     else f'<span class="mono muted">{e(info.get("cname", ""))}</span>')
        rows.append([f'<span class="mono">{e(host)}</span>', addr, cname, chips(sources.get(host, []))])
    return f'<div class="sevbar">{head}</div>{errors}' + table(["Host", "Address", "CNAME", "Sources"], rows, tid, True)


def _bruteforce(data: dict[str, Any]) -> str:
    note = f'<p class="warn">Wildcard {e(", ".join(data["wildcard_ips"]))}: {data["filtered_wildcard"]} hits filtered</p>' if data.get("wildcard_ips") else ""
    if data.get("wildcard_parents"):
        note += f'<p class="warn">Wildcard sub-zones: {e(", ".join(data["wildcard_parents"]))}</p>'
    rows = [[f'<span class="mono">{e(h)}</span>', e(", ".join(i["a"])), e(i.get("cname", "")), "apex"] for h, i in sorted(data["found"].items())]
    rows += [[f'<span class="mono">{e(h)}</span>', e(", ".join(i["a"])), e(i.get("cname", "")), e(i["parent"])]
             for h, i in sorted((data.get("recursive") or {}).items())]
    return note + table(["Host", "Address", "CNAME", "Found under"], rows)


def _ipintel(data: dict[str, Any], tid: str) -> str:
    by_asn: dict[str, list[dict[str, Any]]] = {}
    for row in data.get("ips", []):
        by_asn.setdefault(f"AS{row['asn']}" if row.get("asn") else row["type"], []).append(row)
    nets = []
    for a in data.get("asns", []):
        members = by_asn.get(a["asn"], [])
        ips = "".join(f'<div class="ip"><b>{e(r["ip"])}</b> <span class="muted">{e(r.get("country", ""))}</span><br>'
                      f'<span class="muted">{e(", ".join(r["hosts"][:4]))}{" +" + str(len(r["hosts"]) - 4) if len(r["hosts"]) > 4 else ""}</span></div>'
                      for r in members)
        nets.append(f'<div class="net"><b>{e(a["asn"])}</b> {e(a.get("org", ""))} <span class="t-{e(a["type"])}">· {e(a["type"])}</span>'
                    f' <span class="muted">· {a["ips"]} IPs · {a["hosts"]} hosts</span><div class="ips">{ips}</div></div>')
    rows = []
    for r in data.get("ips", []):
        idb = r.get("internetdb") or {}
        vulns = f' <span class="bad">{len(idb["vulns"])} CVE</span>' if idb.get("vulns") else ""
        rows.append([f'<span class="mono">{e(r["ip"])}</span>', e(f"AS{r['asn']}" if r.get("asn") else "-"), e(r.get("org", "")),
                     e(r.get("country", "")), f'<span class="t-{e(r["type"])}">{e(r.get("provider") or r["type"])}</span>',
                     e(", ".join(map(str, idb.get("ports", [])))) + vulns, e(r.get("ptr", "")), e(", ".join(r["hosts"]))])
    origin = (f'<p class="warn">Possible origin / unproxied IPs: <span class="mono">{e(", ".join(data["origin_candidates"]))}</span></p>'
              if data.get("origin_candidates") else "")
    return (origin + "<h3>Infrastructure map</h3>" + "".join(nets) + "<h3>All IPs</h3>"
            + table(["IP", "ASN", "Organization", "CC", "Type", "Ports (Shodan)", "PTR", "Hosts"], rows, tid, True))


def _http(data: dict[str, Any], tid: str) -> str:
    rows = []
    for r in sorted(data.get("hosts", []), key=lambda x: ("status" not in x, x["host"])):
        if "status" not in r:
            rows.append([f'<span class="mono muted">{e(r["host"])}</span>', '<span class="muted">-</span>', f'<span class="muted">{e(r.get("error", ""))}</span>', "", "", "", ""])
            continue
        chain = " → ".join(str(c["status"]) for c in r.get("chain", []))
        flags = chips([f for f, on in (("auth wall", r.get("auth_wall")), ("non-prod", r.get("non_production")),
                                       ("no HTTP→HTTPS", r.get("https") and r.get("http_upgrade") is False)) if on])
        if r.get("interesting"):
            flags += " " + badge(r["interesting"]["severity"]) + " " + e(r["interesting"]["label"])
        tls = r.get("tls") or {}
        if not tls:
            tls_cell = '<span class="muted">none</span>'
        elif tls.get("valid") is False:
            tls_cell = f'<span class="bad">{e(tls.get("error", "invalid"))}</span>'
        else:
            tls_cell = f'{e(tls.get("issuer", ""))}<br><span class="muted">{e(tls.get("days_left"))} days · {e(tls.get("protocol", ""))}</span>'
        missing = [k for k, v in (r.get("headers") or {}).items() if not v]
        grade = f'<span class="g{e(r.get("grade", ""))}">{e(r.get("grade", ""))}</span>' + (f'<br><span class="muted">no {e(", ".join(missing))}</span>' if missing else "")
        csp = "".join(f'<div>{badge(i["severity"])} {e(i["issue"])}</div>' for i in r.get("csp_issues", []) if i["severity"] != "LOW")
        cookies = "".join(f'<div class="mono">{e(c["name"])} <span class="warn">{e(", ".join(c["issues"]))}</span></div>' for c in r.get("cookies", []) if c["issues"])
        rows.append([f'<a class="mono" href="{e(r["url"])}" rel="noreferrer noopener" target="_blank">{e(r["host"])}</a><br>{flags}',
                     f'{e(chain)}<br><span class="muted mono">{e(r["url"])}</span>', e(r.get("title", "")),
                     chips(r.get("tech", [])), grade, tls_cell, csp + cookies])
    out = table(["Host", "Status", "Title", "Technologies", "Headers", "TLS", "CSP / cookies"], rows, tid, True)
    if data.get("new_names_from_certs"):
        out += "<h3>New names found in TLS certificates</h3>" + chips(data["new_names_from_certs"])
    if data.get("extras"):
        out += _extras(data["extras"])
    return out


def _checks(data: dict[str, Any]) -> str:
    wc, ds = data.get("wildcard", {}), data.get("dnssec", {})
    out = kv([("Wildcard", f'<span class="warn">yes → {e(", ".join(wc.get("answers", [])))}</span>' if wc.get("detected") else "no"),
              ("DNSSEC", '<span class="ok">signed</span>' if ds.get("signed") else '<span class="warn">not signed</span>'),
              ("Parent NS", chips(data.get("delegation", {}).get("parent_ns", []))),
              ("Zone NS", chips(data.get("delegation", {}).get("child_ns", [])))])
    rows = [[e(n["name"]), f'<span class="mono">{e(", ".join(n.get("ips", [])))}</span>',
             ('<span class="ok">yes</span>' if n.get("authoritative") else '<span class="bad">no</span>') if n.get("reachable") else f'<span class="bad">{e(n.get("error", "unreachable"))}</span>',
             '<span class="bad">OPEN</span>' if n.get("recursion_available") else '<span class="ok">closed</span>', e(n.get("soa_serial", "-"))]
            for n in data.get("nameservers", [])]
    out += "<h3>Nameservers</h3>" + table(["Nameserver", "IPs", "Authoritative", "Recursion", "SOA serial"], rows)
    if data.get("reverse_dns"):
        out += "<h3>Reverse DNS</h3>" + table(["IP", "PTR"], [[f'<span class="mono">{e(ip)}</span>', e(", ".join(p) or "-")] for ip, p in data["reverse_dns"].items()])
    if data.get("cname_targets"):
        out += "<h3>CNAME targets</h3>" + table(["Host", "Target", "Status", "Takeover check", "Hint"], [
            [e(h), f'<span class="mono">{e(i["target"])}</span>', '<span class="bad">NXDOMAIN (dangling)</span>' if i.get("dangling") else e(i.get("target_status", "")),
             (f'<span class="{"bad" if (i.get("takeover") or {}).get("verdict") in ("likely", "fingerprint") else "warn" if (i.get("takeover") or {}).get("verdict") == "edge case" else "muted"}">'
              f'{e((i.get("takeover") or {}).get("verdict", "-"))}</span>'), e(i.get("service_hint", ""))] for h, i in data["cname_targets"].items()])
    return out


def _srv(data: dict[str, Any]) -> str:
    out = ""
    def targets(records: list[dict[str, Any]]) -> str:
        return ", ".join(f"{r['target']}:{r['port']}" for r in records)

    if data.get("srv"):
        out += "<h3>SRV services</h3>" + table(["Name", "Service", "Targets"], [
            [f'<span class="mono">{e(i["name"])}</span>', e(i["service"]), f'<span class="mono">{e(targets(i["records"]))}</span>']
            for i in data["srv"]])
    if data.get("hosts"):
        out += "<h3>Well-known hosts</h3>" + table(["Host", "Meaning", "CNAME / address"], [
            [f'<span class="mono">{e(i["name"])}</span>', e(i["meaning"]), f'<span class="mono muted">{e(i.get("cname") or ", ".join(i.get("a", [])))}</span>']
            for i in data["hosts"]])
    if data.get("txt"):
        out += "<h3>Well-known TXT names</h3>" + table(["Name", "Meaning", "Values"], [
            [f'<span class="mono">{e(i["name"])}</span>', e(i["meaning"]), f'<span class="mono muted">{"<br>".join(e(v) for v in i["values"][:3])}</span>']
            for i in data["txt"]])
    return out or '<p class="muted">No SRV service or well-known name published.</p>'


def _cloud(data: dict[str, Any]) -> str:
    ms = data.get("microsoft") or {}
    if ms.get("namespace") in ("Managed", "Federated"):
        out = kv([("Microsoft 365", f'<b>{e(ms["namespace"])} tenant</b>'), ("Tenant ID", f'<span class="mono">{e(ms.get("tenant_id", "?"))}</span>'),
                  ("Region", e(ms.get("tenant_region") or "?")), ("Brand name", e(ms.get("brand") or "-")),
                  ("Federation", f'<span class="warn mono">{e(ms["federation_url"])}</span>' if ms.get("federation_url") else "-")])
    else:
        out = f'<p class="muted">Microsoft 365: {e(ms.get("error") or "domain not registered in Entra ID")}</p>'
    if data.get("saas"):
        out += f'<h3>Probable SaaS tenants (brand guess: {e(", ".join(data.get("brands", [])))})</h3>' + table(
            ["Platform", "Tenant", "Meaning", "Check"],
            [[e(i["platform"]), f'<span class="mono">{e(i["url"])}</span>', e(i["meaning"]), e(i["method"] + (" · " + i["unconfirmed"] if i.get("unconfirmed") else ""))]
             for i in data["saas"]])
    for fb in data.get("firebase", []):
        rows = [[f'<span class="mono">{e(k)}</span>', f'<span class="{"bad" if "PUBLIC" in v else "ok" if v == "locked" else "muted"}">{e(v)}</span>']
                for k, v in {**fb["database"], **fb["storage"]}.items()]
        out += f'<h3>Firebase project {e(fb["project"])}</h3>' + table(["Resource", "State"], rows)
    return out


def _zone_walk(data: dict[str, Any]) -> str:
    names = data.get("names", {})
    if not names:
        return f'<p class="muted">{e(data.get("note") or data.get("error") or "Zone is not signed: nothing to walk.")}</p>'
    resolved = data.get("resolved", {})
    head = f'<p class="bad">{len(names)} names enumerated through the NSEC chain ({"complete" if data.get("complete") else e(data.get("note") or "partial")}).</p>'
    rows = [[f'<span class="mono">{e(n)}</span>', chips([t for t in types if t not in ("NSEC", "RRSIG")]), f'<span class="mono muted">{e(", ".join(resolved.get(n, [])))}</span>']
            for n, types in names.items()]
    return head + table(["Name", "Types", "Address"], rows, "walk-table", True)


def _permutations(data: dict[str, Any]) -> str:
    notes = f'<p class="muted">{data["generated"]} permutations generated, {data["tried"]} names resolved.</p>'
    rows = [[f'<span class="mono">{e(h)}</span>', f'<span class="mono">{e(", ".join(i.get("a", [])))}</span>', e(i.get("cname", ""))]
            for h, i in sorted(data.get("found", {}).items())]
    return notes + table(["Host", "Address", "CNAME"], rows)


def _netblocks(data: dict[str, Any]) -> str:
    out = table(["CIDR", "Source", "Owner"], [[f'<span class="mono">{e(r["cidr"])}</span>', e(r["source"]), e(r.get("owner", ""))]
                                              for r in data.get("ranges", [])])
    ptr = data.get("ptr", {})
    if ptr:
        in_domain = set(data.get("hosts_in_domain", []))
        by_name: dict[str, list[str]] = {}
        for ip, names in ptr.items():
            for name in names:
                by_name.setdefault(name, []).append(ip)
        rows = [[f'<span class="mono">{"<b>" if n in in_domain else ""}{e(n)}{"</b>" if n in in_domain else ""}</span>',
                 f'<span class="mono">{e(ips[0] if len(ips) == 1 else f"{ips[0]} … {ips[-1]} ({len(ips)} IPs)")}</span>']
                for n, ips in sorted(by_name.items(), key=lambda kv: (kv[0] not in in_domain, kv[0]))]
        out += (f'<h3>Reverse DNS sweep ({data.get("swept", 0)} IPs swept, {len(ptr)} answered, {len(by_name)} names)</h3>'
                + table(["PTR name", "IPs"], rows, "ptr-table", True))
    return out


def _diff(data: dict[str, Any]) -> str:
    if not data.get("previous_scan"):
        return '<p class="muted">No previous scan: this one becomes the baseline.</p>'
    changes = data.get("changes", {})
    if not changes:
        return f'<p class="ok">Nothing changed since {e(str(data["previous_scan"])[:19])}.</p>'
    rows = []
    for key, change in changes.items():
        for sign, items, cls in (("+", change["added"], "ok"), ("-", change["removed"], "bad")):
            if items:
                rows.append([e(key), f'<span class="{cls}">{sign}{len(items)}</span>', "<br>".join(f'<span class="mono">{e(i)}</span>' for i in items[:50])])
    return f'<p class="muted">Compared with the scan of {e(str(data["previous_scan"])[:19])} UTC.</p>' + table(["What", "Change", "Items"], rows)


def _extras(data: dict[str, Any]) -> str:
    rows = []
    for row in data.get("origins", []):
        if not any(row.get(k) for k in ("security_txt", "robots", "sitemap", "favicon", "favicon_declared")):
            continue
        sec = row.get("security_txt") or {}
        sec_cell = ("<br>".join(e(c) for c in sec.get("contact", [])[:2]) + (f'<br>{chips(sec["bug_bounty"])}' if sec.get("bug_bounty") else "")
                    + ('<br><span class="bad">expired</span>' if sec.get("expired") else "")) if sec else '<span class="muted">-</span>'
        robots = row.get("robots") or {}
        robots_cell = (f'{robots["disallow_count"]} disallow' + (f'<br><span class="warn mono">{e(", ".join(robots["interesting"][:12]))}</span>' if robots.get("interesting") else "")) if robots else '<span class="muted">-</span>'
        sitemap = row.get("sitemap") or {}
        sitemap_cell = f'{sitemap["urls"]} URLs' if sitemap else '<span class="muted">-</span>'
        hashes = [str(row[k]["hash"]) for k in ("favicon", "favicon_declared") if row.get(k)]
        fav_cell = f'<span class="mono">{e(" / ".join(hashes))}</span>' if hashes else '<span class="muted">-</span>'
        rows.append([f'<span class="mono">{e(row["origin"])}</span>', sec_cell, robots_cell, sitemap_cell, fav_cell])
    out = "<h3>Origin files</h3>" + table(["Origin", "security.txt", "robots.txt", "Sitemap", "Favicon hash"], rows)
    if data.get("favicon_groups"):
        out += "<h3>Favicon pivots</h3>" + table(["Shodan", "FOFA", "Origins"], [
            [f'<span class="mono">{e(g["shodan"])}</span>', f'<span class="mono">{e(g["fofa"])}</span>', e(", ".join(g["origins"]))] for g in data["favicon_groups"]])
    if data.get("new_hosts"):
        out += "<h3>New names in sitemaps</h3>" + chips(data["new_hosts"])
    return out


SECTIONS = [  # key, anchor, title
    ("diff", "diff", "Changes since last scan"), ("records", "records", "DNS records"), ("intel", "intel", "Infrastructure & services"),
    ("whois", "whois", "Registration"), ("email", "email", "Email security"), ("srv", "srv", "SRV & well-known names"),
    ("cloud", "cloud", "Cloud tenants & SaaS"), ("propagation", "propagation", "Propagation"),
    ("zone_transfer", "axfr", "Zone transfer (AXFR)"), ("zone_walk", "zonewalk", "NSEC zone walking"),
    ("subdomains", "subdomains", "Subdomains"), ("bruteforce", "bruteforce", "Brute force"),
    ("permutations", "permutations", "Permutations"), ("ips", "ips", "IP addresses & hosting"),
    ("netblocks", "netblocks", "Organisation netblocks"), ("http", "http", "Web services"), ("checks", "checks", "DNS posture"),
]


def _target(result: dict[str, Any], index: int) -> str:
    prefix = f"t{index}-"
    findings = result.get("findings", [])
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    stats = "".join(f'<div class="stat"><b>{e(v)}</b><span>{e(k)}</span></div>' for k, v in (result.get("stats") or {}).items())
    sevbar = " ".join(f"{badge(s)} {n}" for s, n in counts.items() if n)
    frows = [[badge(f["severity"]), e(f["title"]), f'<span class="muted">{e(f.get("detail", ""))}</span>'] for f in findings]
    parts = [f'<section class="target" id="{prefix}top"><header class="top"><h1>{e(result["target"])}'
             f'<small>{"" if result.get("exists", True) else "NXDOMAIN"}</small></h1>'
             f'<div class="meta">resolver {e(", ".join(result.get("resolver", [])))} · {e(result.get("started", "")[:19].replace("T", " "))} UTC</div></header>',
             f'<div class="stats">{stats}</div>', card(f"{prefix}findings", "Findings", f"{len(findings)} total",
                                                         f'<div class="sevbar">{sevbar}</div>' + table(["Severity", "Finding", "Detail"], frows, f"{prefix}ftable", True))]
    renderers = {"records": _records, "intel": _intel, "whois": _whois, "email": _email, "propagation": _propagation,
                 "zone_transfer": _axfr, "bruteforce": _bruteforce, "checks": _checks, "srv": _srv, "cloud": _cloud,
                 "zone_walk": _zone_walk, "permutations": _permutations, "netblocks": _netblocks, "diff": _diff}
    for key, anchor, title in SECTIONS:
        if key not in result:
            continue
        data = result[key]
        if key == "subdomains":
            body, note = _subdomains(data, f"{prefix}subs"), f'{data["count"]} unique'
        elif key == "ips":
            body, note = _ipintel(data, f"{prefix}ips"), f'{len(data.get("ips", []))} IPs'
        elif key == "http":
            body, note = _http(data, f"{prefix}http"), f'{data.get("alive", 0)}/{data.get("probed", 0)} answered'
        else:
            body, note = renderers[key](data), ""
        parts.append(card(f"{prefix}{anchor}", title, note, body))
    return "".join(parts) + "</section>"


def render(results: list[dict[str, Any]]) -> str:
    title = results[0]["target"] if len(results) == 1 else f"{len(results)} targets"
    nav_items = []
    for i, r in enumerate(results):
        if len(results) > 1:
            nav_items.append(f'<a href="#t{i}-top"><b>{e(r["target"])}</b></a>')
        for key, anchor, label in [("findings", "findings", "Findings")] + SECTIONS:
            if key == "findings" or key in r:
                nav_items.append(f'<a href="#t{i}-{anchor}">{e(label)}</a>')
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = "".join(_target(r, i) for i, r in enumerate(results))
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>DNSpector · {e(title)}</title><style>{CSS}</style></head><body><main>'
            f'<header class="top"><div class="meta">DNSpector {e(__version__)} · generated {e(generated)}</div>'
            f'<button class="theme" type="button">Toggle theme</button></header>'
            f'<nav class="toc">{"".join(nav_items)}</nav>{body}</main><script>{JS}</script></body></html>')
