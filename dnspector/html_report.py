"""Self-contained HTML report (no external assets): sidebar navigation, overview, filterable findings, assets, details."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

from dnspector import __version__

CSS = """
:root{--bg:#f6f7f9;--panel:#fff;--panel2:#fafbfc;--text:#1c2230;--muted:#687083;--line:#e2e5eb;--accent:#0e7490;--accent-soft:#e0f2f7;
--code:#f1f3f6;--chip:#eef1f5;--crit:#991b1b;--high:#dc2626;--med:#d97706;--low:#0891b2;--info:#64748b;--ok:#15803d;--warn:#b45309;
--shadow:0 1px 2px rgba(16,24,40,.05)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0d1016;--panel:#151a22;--panel2:#11151c;--text:#e5e8ee;--muted:#8b93a5;
--line:#252b36;--accent:#22d3ee;--accent-soft:#0f2f37;--code:#1b2029;--chip:#202633;--ok:#4ade80;--warn:#fbbf24;--info:#8b93a5;--shadow:none}}
:root[data-theme=dark]{--bg:#0d1016;--panel:#151a22;--panel2:#11151c;--text:#e5e8ee;--muted:#8b93a5;--line:#252b36;--accent:#22d3ee;
--accent-soft:#0f2f37;--code:#1b2029;--chip:#202633;--ok:#4ade80;--warn:#fbbf24;--info:#8b93a5;--shadow:none}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:16px}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
.layout{display:grid;grid-template-columns:250px minmax(0,1fr);min-height:100vh}
aside{position:sticky;top:0;height:100vh;overflow:auto;border-right:1px solid var(--line);background:var(--panel2);padding:18px 14px}
aside .brand{font-weight:700;font-size:15px;margin-bottom:2px}aside .ver{color:var(--muted);font-size:12px;margin-bottom:14px}
aside .target{font-weight:600;margin:14px 0 4px;font-size:13px;word-break:break-all}
aside .group{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em;margin:12px 0 4px}
aside a.nav{display:flex;justify-content:space-between;gap:8px;padding:4px 8px;border-radius:6px;color:var(--text);text-decoration:none;font-size:13px}
aside a.nav:hover{background:var(--accent-soft)}aside a.nav span{color:var(--muted);font-size:12px}
aside button{margin-top:16px;width:100%}
main{padding:24px 28px 80px;max-width:1400px}
header.page{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:18px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:16px;margin:0}h3{font-size:12px;margin:18px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.meta{color:var(--muted);font-size:12px}
.sevrow{display:flex;gap:6px;flex-wrap:wrap}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:16px 0;box-shadow:var(--shadow)}
.card>.head,.card>summary{display:flex;align-items:center;gap:10px;padding:14px 18px;list-style:none;cursor:pointer}
.card>.head{cursor:default}.card>summary::-webkit-details-marker{display:none}
.card>summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(-45deg);transition:transform .15s;margin-right:2px}
.card[open]>summary::before{transform:rotate(45deg)}
.card .note{color:var(--muted);font-size:12px;margin-left:auto;text-align:right}
.card .body{padding:0 18px 18px;overflow-x:auto}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px}
.fact{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.fact .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em}.fact .v{margin-top:2px;word-break:break-word}
.counters{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
.counter{background:var(--accent-soft);border-radius:10px;padding:8px 14px}.counter b{font-size:20px;color:var(--accent);margin-right:6px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:600;white-space:nowrap;position:sticky;top:0;background:var(--panel)}
tbody tr:hover td{background:var(--panel2)}td:first-child{white-space:nowrap}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
td:first-child .mono{overflow-wrap:normal}
.badge{display:inline-block;min-width:54px;text-align:center;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.03em;color:#fff}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.INFO{background:var(--info)}
.chip{display:inline-block;padding:1px 8px;margin:1px 3px 1px 0;border-radius:99px;background:var(--chip);font-size:12px;white-space:nowrap}
.chip.risk{background:var(--high);color:#fff}.chip.warn{background:var(--med);color:#fff}
.ok{color:var(--ok)}.bad{color:var(--high);font-weight:600}.warn{color:var(--warn)}.muted{color:var(--muted)}
.gA,.gB{color:var(--ok);font-weight:700}.gC,.gD{color:var(--warn);font-weight:700}.gF{color:var(--high);font-weight:700}
.t-cdn{color:#a855f7}.t-cloud{color:var(--low)}.t-other{color:var(--warn)}.t-private{color:var(--muted)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:5px 20px}.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 10px}
input.filter{flex:1;min-width:180px;max-width:320px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text)}
button{border:1px solid var(--line);background:var(--panel);color:var(--text);border-radius:8px;padding:5px 10px;cursor:pointer;font:inherit;font-size:12px}
button.on{background:var(--accent);border-color:var(--accent);color:#fff}
.finding{display:grid;grid-template-columns:70px 110px 1fr;gap:10px;padding:9px 0;border-bottom:1px solid var(--line)}
.finding .mod{color:var(--muted);font-size:12px;padding-top:2px}.finding .t{font-weight:600}.finding .d{color:var(--muted);font-size:13px;margin-top:2px}
.net{border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:8px 0}
.net .ips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.net .ip{background:var(--code);border-radius:6px;padding:4px 8px;font-size:12px}
.empty{color:var(--muted);font-style:italic}
.clip{display:inline-block;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}
.nowrap{white-space:nowrap}td .ips div{white-space:nowrap}
table.assets td:nth-child(1){min-width:230px;max-width:320px;white-space:normal}table.assets td:nth-child(1) .mono{overflow-wrap:break-word;word-break:break-word}
table.assets td:nth-child(3){max-width:160px}table.assets td:nth-child(4) .clip{max-width:200px}
table.assets td:nth-child(5){max-width:240px}table.assets td:nth-child(6){max-width:120px}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}
.gallery figure{margin:0;background:var(--panel2);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.gallery img,img.shot{display:block;width:100%;aspect-ratio:16/10;object-fit:cover;object-position:top;cursor:zoom-in;background:var(--code)}
.gallery figcaption{padding:8px 10px;font-size:12px}.gallery figcaption b{display:block;font-family:ui-monospace,Menlo,monospace;overflow-wrap:anywhere}
table.assets img.shot{width:140px;border-radius:6px;border:1px solid var(--line)}
#lightbox{position:fixed;inset:0;background:rgba(0,0,0,.82);display:none;align-items:center;justify-content:center;z-index:50;cursor:zoom-out;padding:24px}
#lightbox.on{display:flex}#lightbox img{max-width:100%;max-height:100%;border-radius:8px;box-shadow:0 10px 40px rgba(0,0,0,.5)}
details>summary{cursor:pointer;margin:6px 0}pre.robots{max-height:460px;overflow:auto}
pre.list{background:var(--code);border-radius:8px;padding:10px 12px;white-space:pre-wrap;word-break:break-all;margin:6px 0;font-size:12px}
@media (max-width:900px){.layout{grid-template-columns:1fr}aside{position:static;height:auto;border-right:none;border-bottom:1px solid var(--line)}
main{padding:16px}.finding{grid-template-columns:62px 1fr}.finding .mod{display:none}}
@media print{aside,button,.toolbar{display:none}.layout{display:block}.card{break-inside:avoid;box-shadow:none}details.card>.body{display:block}}
"""

JS = """
function applyFilters(scope){var root=document.getElementById(scope);if(!root)return;
var q=(root.querySelector('input.filter')||{value:''}).value.toLowerCase();
var sev=[].map.call(root.querySelectorAll('button.sev.on'),function(b){return b.dataset.sev});
root.querySelectorAll('[data-row]').forEach(function(el){var okText=el.textContent.toLowerCase().indexOf(q)>-1;
var okSev=!el.dataset.sev||sev.length===0||sev.indexOf(el.dataset.sev)>-1;el.style.display=(okText&&okSev)?'':'none';});}
document.querySelectorAll('input.filter').forEach(function(i){i.addEventListener('input',function(){applyFilters(i.dataset.scope)});});
document.querySelectorAll('button.sev').forEach(function(b){b.addEventListener('click',function(){b.classList.toggle('on');applyFilters(b.dataset.scope)});});
var tb=document.querySelector('button.theme');if(tb){tb.addEventListener('click',function(){var r=document.documentElement;
var cur=r.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');r.setAttribute('data-theme',cur==='dark'?'light':'dark');});}
var lb=document.getElementById('lightbox');document.querySelectorAll('img.shot').forEach(function(i){i.addEventListener('click',function(){
lb.querySelector('img').src=i.src;lb.classList.add('on');});});if(lb){lb.addEventListener('click',function(){lb.classList.remove('on')});}
document.addEventListener('keydown',function(ev){if(ev.key==='Escape'&&lb){lb.classList.remove('on')}});
document.querySelectorAll('button.expand').forEach(function(b){b.addEventListener('click',function(){var open=b.dataset.open!=='1';
document.querySelectorAll('details.card').forEach(function(d){d.open=open});b.dataset.open=open?'1':'0';b.textContent=open?'Collapse all':'Expand all';});});
"""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
RISKY = ("takeover", "dangling", "lame")


def e(value: Any) -> str:
    return escape(str(value if value is not None else ""))


def mono(value: Any) -> str:
    return f'<span class="mono">{e(value)}</span>'


def chips(items: list[str], cls: str = "") -> str:
    return "".join(f'<span class="chip {cls}">{e(i)}</span>' for i in items)


def data_uri(path: str | None, limit: int = 600_000) -> str | None:
    """Embed a local image (screenshots are never linked by path: sharing the report must not leak local folders)."""
    import base64
    import os

    if not path or not os.path.isfile(path) or os.path.getsize(path) > limit:
        return None
    kind = "png" if path.endswith(".png") else "jpeg"
    with open(path, "rb") as handle:
        return f"data:image/{kind};base64," + base64.b64encode(handle.read()).decode()


def badge(severity: str) -> str:
    return f'<span class="badge {e(severity)}">{e(severity)}</span>'


def kv(rows: list[tuple[str, str]]) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{e(k)}</dt><dd>{v}</dd>" for k, v in rows if v not in (None, "")) + "</dl>"


def table(headers: list[str], rows: list[list[str]], scope: str = "", filterable: bool = False, cls: str = "") -> str:
    if not rows:
        return '<p class="empty">Nothing found.</p>'
    toolbar = (f'<div class="toolbar"><input class="filter" data-scope="{scope}" placeholder="Filter {len(rows)} rows…" '
               f'aria-label="Filter rows"></div>') if filterable and scope else ""
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr data-row>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    inner = f'<table class="{cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'
    if scope:
        return f'<div id="{scope}">{toolbar}{inner}</div>'
    return inner


def card(anchor: str, title: str, note: str, body: str, open_: bool = True, collapsible: bool = True) -> str:
    if not collapsible:
        return f'<section class="card" id="{anchor}"><div class="head"><h2>{e(title)}</h2><span class="note">{e(note)}</span></div><div class="body">{body}</div></section>'
    return (f'<details class="card" id="{anchor}"{" open" if open_ else ""}><summary><h2>{e(title)}</h2>'
            f'<span class="note">{e(note)}</span></summary><div class="body">{body}</div></details>')


# ---- summary blocks ----------------------------------------------------------------------
def overview_block(result: dict[str, Any]) -> str:
    data = result.get("overview") or {}
    facts = "".join(f'<div class="fact"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>' for k, v in data.get("facts", []))
    counters = "".join(f'<div class="counter"><b>{e(v)}</b>{e(k)}</div>' for k, v in (data.get("surface") or {}).items())
    return f'<div class="facts">{facts}</div><div class="counters">{counters}</div>' if facts or counters else '<p class="empty">No data.</p>'


def findings_block(findings: list[dict[str, Any]], scope: str) -> str:
    if not findings:
        return '<p class="ok">Nothing to report.</p>'
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    buttons = "".join(f'<button class="sev" data-scope="{scope}" data-sev="{s}">{badge(s)} {n}</button>' for s, n in counts.items() if n)
    rows = []
    for f in findings:
        detail = f'<div class="d">{e(f.get("detail", ""))}</div>' if f.get("detail") else ""
        rows.append(f'<div class="finding" data-row data-sev="{e(f["severity"])}"><div>{badge(f["severity"])}</div>'
                    f'<div class="mod">{e(f.get("module", ""))}</div><div><div class="t">{e(f["title"])}</div>{detail}</div></div>')
    return (f'<div id="{scope}"><div class="toolbar">{buttons}<input class="filter" data-scope="{scope}" placeholder="Filter findings…" '
            f'aria-label="Filter findings"></div>{"".join(rows)}</div>')


def assets_block(assets: list[dict[str, Any]], scope: str) -> str:
    with_shots = any(a.get("screenshot") for a in assets)
    rows = []
    for a in assets:
        http = a.get("http") or {}
        web = ""
        if http:
            cls = "ok" if http["status"] < 300 else ("warn" if http["status"] < 400 else "bad")
            grade = f' <span class="g{e(http.get("grade"))}">{e(http.get("grade"))}</span>' if http.get("grade") else ""
            web = (f'<span class="nowrap"><span class="{cls}">{e(" → ".join(str(c) for c in http["chain"]))}</span>{grade}</span><br>'
                   f'<a class="mono clip" href="{e(http["url"])}" title="{e(http["url"])}" rel="noreferrer noopener" target="_blank">'
                   f'{e(http["url"].split("://", 1)[-1])}</a>')
        title = e(http.get("title", "")) + (f'<br>{chips(http.get("tech", []))}' if http.get("tech") else "")
        tls = a.get("tls") or {}
        tls_cell = ""
        if tls:
            tls_cell = '<span class="bad">invalid</span>' if tls.get("valid") is False else f'{e(tls.get("issuer", ""))}<br><span class="muted">{e(tls.get("days_left"))} days</span>'
        network = f'<span class="t-{e(a.get("network_type", ""))}">{e(a.get("network", ""))}</span>' + (f'<br><span class="muted">AS{e(a["asn"])}</span>' if a.get("asn") else "")
        if a.get("ports"):
            network += f'<br><span class="muted mono">{e(", ".join(map(str, a["ports"])))}</span>'
        address = '<div class="ips mono">' + "".join(f"<div>{e(ip)}</div>" for ip in a["ips"][:4]) + (
            f'<div class="muted">+{len(a["ips"]) - 4} more</div>' if len(a["ips"]) > 4 else "") + "</div>"
        if a.get("cname"):
            address += f'<span class="muted mono clip" title="{e(a["cname"])}">→ {e(a["cname"])}</span>'
        
        flags = "".join(chips([f], "risk" if f.startswith(RISKY) else "warn") for f in a["flags"])
        row = [mono(a["host"]) + f'<br><span class="muted">{e(", ".join(a["sources"]))}</span>', address, network, web, title, tls_cell, flags]
        if with_shots:
            uri = data_uri(a.get("screenshot"))
            row.append(f'<img class="shot" src="{uri}" alt="screenshot of {e(a["host"])}" loading="lazy">' if uri else "")
        rows.append(row)
    headers = ["Host", "Address", "Network", "Web", "Title / technologies", "TLS", "Flags"] + (["Preview"] if with_shots else [])
    return table(headers, rows, scope, True, cls="assets")


# ---- detail sections ---------------------------------------------------------------------
def _records(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[f"<b>{e(t)}</b>", e(r.get("ttl", "")), "<br>".join(mono(v) for v in r["records"])] for t, r in data.items() if r.get("records")]
    empty = [t for t, r in data.items() if r.get("status") == "NOERROR"]
    note = f"{sum(len(r.get('records', [])) for r in data.values())} records"
    return note, table(["Type", "TTL", "Values"], rows) + (f'<p class="muted">No records: {e(", ".join(empty))}</p>' if empty else "")


def _email(data: dict[str, Any]) -> tuple[str, str]:
    missing = '<span class="bad">missing</span>'
    mx = [m.split()[-1].rstrip(".") for m in data.get("mx", [])]
    policy = data.get("mta_sts_policy") or {}
    mta = ("none" if not data.get("mta_sts") else (f'<span class="bad">{e(policy["error"])}</span>' if policy.get("error")
           else f'mode <b>{e(policy.get("mode"))}</b>, mx {chips(policy.get("mx", []))}, max_age {e(policy.get("max_age"))}'))
    rows = [("MX", "null MX (accepts no mail)" if mx and not any(mx) else (chips(mx) or "none")),
            ("SPF", (mono(data["spf"]) + f' <span class="muted">({data.get("spf_dns_lookups", 0)}/10 lookups)</span>') if data.get("spf") else missing),
            ("DMARC", mono(data["dmarc"]) if data.get("dmarc") else missing),
            ("DKIM", "<br>".join(f"{mono(k)} {e(v)}" for k, v in (data.get("dkim_selectors") or {}).items()) or '<span class="muted">no common selector</span>'),
            ("MTA-STS", mta), ("TLS-RPT", e(data.get("tls_rpt") or "none")), ("BIMI", e(data.get("bimi") or "none")),
            ("DANE", "<br>".join(f"{mono(mx_host)}: {e(', '.join(recs))}" for mx_host, recs in (data.get("tlsa") or {}).items()) or "none")]
    return f'DMARC {(data.get("dmarc_tags") or {}).get("p", "missing")}', kv(rows)


def _intel(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[e(s.get("category", "")), e(s["service"]) + (f'<br><span class="warn">→ {e(s["hint"])}</span>' if s.get("hint") else ""),
             "<br>".join(f'<span class="mono muted">{e(x)}</span>' for x in s["evidence"][:3])] for s in data.get("services", [])]
    out = table(["Category", "Service", "Evidence"], rows)
    if data.get("emails"):
        out += "<h3>Exposed email addresses</h3>" + table(["Email", "Sources"], [[("<b>" if m.get("on_domain") else "") + e(m["email"]) + ("</b>" if m.get("on_domain") else ""), chips(m["sources"])] for m in data["emails"]])
    caa = data.get("caa", {})
    out += "<h3>CAA</h3>" + (kv([("issue", e(", ".join(caa.get("issue", [])) or "-")), ("issuewild", e(", ".join(caa.get("issuewild", [])) or "-")),
                                 ("iodef", e(", ".join(caa.get("iodef", [])) or "-"))]) if caa.get("present") else '<p class="warn">No CAA record: any certificate authority may issue.</p>')
    if data.get("unclassified_txt"):
        out += "<h3>Other TXT records</h3>" + "".join(f'<div class="mono muted">{e(t)}</div>' for t in data["unclassified_txt"])
    return f'{len(data.get("services", []))} services', out


def _whois(data: dict[str, Any]) -> tuple[str, str]:
    if data.get("error"):
        return "failed", f'<p class="bad">{e(data["error"])}</p>'
    rows = [(k.replace("_", " ").capitalize(), e(data.get(k))) for k in ("registrar", "registrar_abuse_email", "creation_date", "updated_date", "expiration_date", "dnssec") if data.get(k)]
    rows += [("Name servers", chips(data.get("name_servers", []))), ("Status", chips([s.split(" http")[0] for s in data.get("status", [])]))]
    rows += [(f"Registrant {k}", e(v)) for k, v in (data.get("registrant") or {}).items()]
    return (data.get("source") or "").upper(), kv(rows)


def _srv(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(i["name"]), e(i["service"]), mono(", ".join(f"{r['target']}:{r['port']}" for r in i["records"]))] for i in data.get("srv", [])]
    rows += [[mono(i["name"]), e(i["meaning"]), f'<span class="mono muted">{e(i.get("cname") or ", ".join(i.get("a", [])))}</span>'] for i in data.get("hosts", [])]
    rows += [[mono(i["name"]), e(i["meaning"]), f'<span class="mono muted">{e("; ".join(i["values"][:2]))}</span>'] for i in data.get("txt", [])]
    return f"{len(rows)} found", table(["Name", "Meaning", "Target"], rows)


def _cloud(data: dict[str, Any]) -> tuple[str, str]:
    ms = data.get("microsoft") or {}
    out = (kv([("Microsoft 365", f'<b>{e(ms["namespace"])} tenant</b>'), ("Tenant ID", mono(ms.get("tenant_id", "?"))),
               ("Region", e(ms.get("tenant_region") or "?")), ("Brand", e(ms.get("brand") or "-")),
               ("Federation", f'<span class="warn mono">{e(ms["federation_url"])}</span>' if ms.get("federation_url") else "")])
           if ms.get("namespace") in ("Managed", "Federated") else f'<p class="muted">Microsoft 365: {e(ms.get("error") or "not registered in Entra ID")}</p>')
    if data.get("saas"):
        out += f'<h3>Probable SaaS tenants (guessed from “{e(", ".join(data.get("brands", [])))}”)</h3>' + table(
            ["Platform", "Tenant", "Meaning", "Check"], [[e(s["platform"]), mono(s["url"]), e(s["meaning"]), e(s["method"])] for s in data["saas"]])
    for fb in data.get("firebase", []):
        out += f'<h3>Firebase {e(fb["project"])}</h3>' + table(["Resource", "State"], [
            [mono(k), f'<span class="{"bad" if "PUBLIC" in v else "ok" if v == "locked" else "muted"}">{e(v)}</span>'] for k, v in {**fb["database"], **fb["storage"]}.items()])
    return f'Entra {ms.get("namespace", "?")} · {len(data.get("saas", []))} SaaS', out


def _propagation(data: dict[str, Any]) -> tuple[str, str]:
    cons = data.get("consistency", {})
    rows = []
    for r in data["resolvers"]:
        cells = []
        for t in ("A", "AAAA", "MX", "NS"):
            answer = r["answers"].get(t)
            cells.append('<span class="muted">-</span>' if r["status"] != "OK" and not answer else
                         ('<span class="ok">✓</span>' if answer == cons.get(t, {}).get("majority") else f'<span class="warn mono">{e(", ".join(answer or ["∅"]))}</span>'))
        status = '<span class="ok">OK</span>' if r["status"] == "OK" else f'<span class="bad">{e(r["status"])}</span>'
        rows.append([f'{e(r["resolver"])} <span class="muted mono">{e(r["ip"])}</span>', e(r["country"]), e(r["ms"]), *cells, status])
    note = f'{data["responding"]}/{data["responding"] + data["failed"]} answered · ' + " ".join(f'{t} {c["agree"]}/{c["total"]}' for t, c in cons.items())
    return note, table(["Resolver", "CC", "ms", "A", "AAAA", "MX", "NS", "Status"], rows)


def _axfr(data: list[dict[str, Any]], scope: str) -> tuple[str, str]:
    out = table(["Nameserver", "IP", "Result"], [[e(a.get("nameserver")), mono(a.get("ip")), f'<span class="bad">ALLOWED · {a.get("record_count", 0)} records</span>' if a.get("success")
                                                   else f'<span class="ok">refused</span> <span class="muted">{e(a.get("error", ""))}</span>'] for a in data])
    leaked = next((a for a in data if a.get("success")), None)
    if leaked:
        rows = [[mono(p[0]), e(p[1]), e(p[3]), mono(p[4])] for p in (line.split(None, 4) for line in leaked.get("records", [])) if len(p) == 5]
        out += "<h3>Zone content</h3>" + table(["Name", "TTL", "Type", "Value"], rows, scope, True)
    allowed = sum(1 for a in data if a.get("success"))
    return f"{allowed}/{len(data)} servers allow it", out


def _zone_walk(data: dict[str, Any], scope: str) -> tuple[str, str]:
    names = data.get("names", {})
    if not names:
        return data.get("mode", ""), f'<p class="muted">{e(data.get("note") or data.get("error") or "Zone is not signed.")}</p>'
    resolved = data.get("resolved", {})
    rows = [[mono(n), chips([t for t in types if t not in ("NSEC", "RRSIG")]), mono(", ".join(resolved.get(n, [])))] for n, types in names.items()]
    return f'{len(names)} names · {"complete" if data.get("complete") else "partial"}', table(["Name", "Types", "Address"], rows, scope, True)


def _delegations(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(d["zone"]), '<span class="ok">ok</span>' if d["healthy"] else '<span class="bad">broken</span>',
             e(f'{d["provider"]} ({d["claimable"]})' if d.get("provider") else ""),
             "<br>".join(f'{mono(s["ns"])} <span class="muted">{e(s["status"])}</span>' for s in d["servers"])] for d in data.get("delegations", [])]
    broken = sum(1 for d in data.get("delegations", []) if not d["healthy"])
    return f'{len(rows)} delegated · {broken} broken · {data.get("checked", 0)} names checked', table(["Zone", "State", "Provider", "Nameservers"], rows)


def _expired(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(r["domain"]), f'<span class="{"ok" if r["state"] == "registered" else "bad"}">{e(r["state"])}</span>', chips(r["kinds"]),
             mono(", ".join(r["hosts"][:5]))] for r in data.get("domains", [])]
    bad = sum(1 for r in data.get("domains", []) if r["state"] != "registered")
    return f'{len(rows)} external domains · {bad} not registered', table(["Domain", "State", "Referenced as", "Hosts"], rows)


def _subdomains(data: dict[str, Any], scope: str) -> tuple[str, str]:
    head = " ".join(f'<span class="chip">{e(k)} <b>{v}</b></span>' for k, v in sorted(data.get("sources", {}).items(), key=lambda kv: -kv[1]))
    errors = "".join(f'<div class="muted">{e(k)}: {e(v)}</div>' for k, v in (data.get("source_errors") or {}).items())
    resolved = data.get("resolved") or {}
    unresolved = sorted(set(data.get("subdomains", [])) - set(resolved)) if resolved else data.get("subdomains", [])
    body = f"<div>{head}</div>{errors}"
    if unresolved:
        body += f'<h3>{"Unresolved" if resolved else "All"} names ({len(unresolved)})</h3><pre class="list">{e(chr(10).join(unresolved))}</pre>'
    return f'{data["count"]} names', body


def _found_list(found: dict[str, Any], extra_col: str | None = None) -> str:
    rows = [[mono(h), mono(", ".join(i.get("a", []))), mono(i.get("cname", ""))] + ([e(i.get(extra_col, "apex"))] if extra_col else []) for h, i in sorted(found.items())]
    return table(["Host", "Address", "CNAME"] + (["Found under"] if extra_col else []), rows)


def _bruteforce(data: dict[str, Any]) -> tuple[str, str]:
    found = {**data["found"], **(data.get("recursive") or {})}
    notes = ""
    if data.get("wildcard_ips"):
        notes += f'<p class="warn">Wildcard {e(", ".join(data["wildcard_ips"]))}: {data["filtered_wildcard"]} hits filtered</p>'
    if data.get("wildcard_parents"):
        notes += f'<p class="warn">Wildcard sub-zones: {e(", ".join(data["wildcard_parents"]))}</p>'
    return f'{len(found)} found / {data["tried"]} tried', notes + _found_list(found, "parent")


def _permutations(data: dict[str, Any]) -> tuple[str, str]:
    note = ""
    if data.get("wildcard_zones"):
        note = (f'<p class="warn">Wildcard zones skipped ({data.get("skipped_wildcard", 0)} guesses not sent, any name resolves there): '
                f'{mono(", ".join(data["wildcard_zones"]))}</p>')
    return f'{len(data["found"])} found / {data["tried"]} tried', note + _found_list(data["found"])


def _ips(data: dict[str, Any], scope: str) -> tuple[str, str]:
    by_asn: dict[str, list[dict[str, Any]]] = {}
    for row in data.get("ips", []):
        by_asn.setdefault(f"AS{row['asn']}" if row.get("asn") else row["type"], []).append(row)
    nets = []
    for a in data.get("asns", []):
        ips = "".join(f'<div class="ip"><b class="mono">{e(r["ip"])}</b> <span class="muted">{e(r.get("country", ""))}</span><br>'
                      f'<span class="muted">{e(", ".join(r["hosts"][:3]))}{" +" + str(len(r["hosts"]) - 3) if len(r["hosts"]) > 3 else ""}</span></div>'
                      for r in by_asn.get(a["asn"], []))
        nets.append(f'<div class="net"><b>{e(a["asn"])}</b> {e(a.get("org", ""))} <span class="t-{e(a["type"])}">· {e(a["type"])}</span>'
                    f' <span class="muted">· {a["ips"]} IPs · {a["hosts"]} hosts</span><div class="ips">{ips}</div></div>')
    rows = []
    for r in data.get("ips", []):
        idb = r.get("internetdb") or {}
        vulns = f' <span class="bad">{len(idb["vulns"])} CVE</span>' if idb.get("vulns") else ""
        rows.append([mono(r["ip"]), e(f"AS{r['asn']}" if r.get("asn") else "-"), e(r.get("org", "")), e(r.get("country", "")),
                     f'<span class="t-{e(r["type"])}">{e(r.get("provider") or r["type"])}</span>', mono(", ".join(map(str, idb.get("ports", [])))) + vulns,
                     mono(r.get("ptr", "")), mono(", ".join(r["hosts"]))])
    origin = f'<p class="warn">Possible origin IPs: {mono(", ".join(data["origin_candidates"]))}</p>' if data.get("origin_candidates") else ""
    return (f'{len(data.get("ips", []))} IPs · {len(data.get("asns", []))} networks',
            origin + "<h3>Infrastructure map</h3>" + "".join(nets) + "<h3>All IPs</h3>" +
            table(["IP", "ASN", "Organization", "CC", "Type", "Ports (Shodan)", "PTR", "Hosts"], rows, scope, True))


def _netblocks(data: dict[str, Any], scope: str) -> tuple[str, str]:
    out = table(["CIDR", "Source", "Owner"], [[mono(r["cidr"]), e(r["source"]), e(r.get("owner", ""))] for r in data.get("ranges", [])])
    by_name: dict[str, list[str]] = {}
    for ip, names in data.get("ptr", {}).items():
        for name in names:
            by_name.setdefault(name, []).append(ip)
    in_domain = set(data.get("hosts_in_domain", []))
    if by_name:
        rows = [[mono(n) if n not in in_domain else f"<b>{mono(n)}</b>", mono(ips[0] if len(ips) == 1 else f"{ips[0]} … {ips[-1]} ({len(ips)})")]
                for n, ips in sorted(by_name.items(), key=lambda kv: (kv[0] not in in_domain, kv[0]))]
        out += f'<h3>Reverse DNS ({data.get("swept", 0)} IPs swept)</h3>' + table(["PTR name", "IPs"], rows, scope, True)
    return f'{len(data.get("ranges", []))} ranges · {len(data.get("ptr", {}))} PTR', out


def _http(data: dict[str, Any], scope: str) -> tuple[str, str]:
    rows = []
    for r in sorted(data.get("hosts", []), key=lambda x: ("status" not in x, x["host"])):
        if "status" not in r:
            continue
        csp = "".join(f'<div>{badge(i["severity"])} {e(i["issue"])}</div>' for i in r.get("csp_issues", []) if i["severity"] != "LOW")
        cookies = "".join(f'<div class="mono">{e(c["name"])} <span class="warn">{e(", ".join(c["issues"]))}</span></div>' for c in r.get("cookies", []) if c["issues"])
        missing = [k for k, v in (r.get("headers") or {}).items() if not v]
        grade = f'<span class="g{e(r.get("grade"))}">{e(r.get("grade"))}</span>' + (f'<br><span class="muted">no {e(", ".join(missing))}</span>' if missing else "")
        rows.append([mono(r["host"]), grade, csp + cookies or '<span class="muted">-</span>'])
    out = "<h3>Security headers, CSP and cookies</h3>" + table(["Host", "Headers", "CSP / cookies"], rows, scope, True)
    extras = data.get("extras") or {}
    origin_rows = []
    for o in extras.get("origins", []):
        if not any(o.get(k) for k in ("security_txt", "robots", "sitemap", "favicon", "favicon_declared")):
            continue
        sec = o.get("security_txt") or {}
        sec_cell = ("<br>".join(e(c) for c in sec.get("contact", [])[:2]) + (f'<br>{chips(sec["bug_bounty"])}' if sec.get("bug_bounty") else "")
                    + ('<br><span class="bad">expired</span>' if sec.get("expired") else "")) if sec else '<span class="muted">-</span>'
        robots = o.get("robots") or {}
        robots_cell = (f'{robots["disallow_count"]} disallow' + (f'<br><span class="warn mono">{e(", ".join(robots["interesting"][:12]))}</span>' if robots.get("interesting") else "")) if robots else '<span class="muted">-</span>'
        hashes = [str(o[k]["hash"]) for k in ("favicon", "favicon_declared") if o.get(k)]
        origin_rows.append([mono(o["origin"]), sec_cell, robots_cell, e(f'{o["sitemap"]["urls"]} URLs') if o.get("sitemap") else '<span class="muted">-</span>',
                            mono(" / ".join(hashes)) if hashes else '<span class="muted">-</span>'])
    if origin_rows:
        out += "<h3>Origin files</h3>" + table(["Origin", "security.txt", "robots.txt", "Sitemap", "Favicon hash"], origin_rows)
    out += _robots_files(extras.get("origins", []))
    if extras.get("favicon_groups"):
        out += "<h3>Favicon pivots</h3>" + table(["Shodan", "FOFA", "Origins"], [[mono(g["shodan"]), mono(g["fofa"]), e(", ".join(g["origins"]))] for g in extras["favicon_groups"]])
    names = data.get("new_names_from_certs", []) + extras.get("new_hosts", [])
    if names:
        out += "<h3>New names (certificates, sitemaps)</h3>" + chips(names)
    if data.get("skipped_private"):
        out += f'<p class="muted">Not probed (private or loopback addresses): {e(", ".join(data["skipped_private"]))}</p>'
    if data.get("skipped"):
        out = f'<p class="warn">{data["skipped"]} live host(s) were not probed because of --http-limit {data.get("probed", 0)}.</p>' + out
    return f'{data.get("alive", 0)}/{data.get("probed", 0)} answered', out


def _robots_files(origins: list[dict[str, Any]]) -> str:
    groups: dict[str, list[dict[str, Any]]] = {}
    for o in origins:
        if (o.get("robots") or {}).get("raw"):
            groups.setdefault(o["robots"]["raw"], []).append(o)
    if not groups:
        return ""
    blocks = []
    for raw, owners in groups.items():
        robots = owners[0]["robots"]
        interesting = set(robots.get("interesting", []))
        lines = []
        for line in raw.splitlines():
            value = line.split(":", 1)[1].split("#", 1)[0].strip() if ":" in line else ""
            cls = "muted" if line.lstrip().startswith("#") else ("warn" if value in interesting else "")
            lines.append(f'<span class="{cls}">{e(line)}</span>' if cls else e(line))
        summary = (f'{mono(", ".join(o["origin"] for o in owners))} <span class="muted">· {robots["lines"]} lines · '
                   f'{robots["disallow_count"]} disallow{f" · {len(interesting)} sensitive-looking" if interesting else ""}</span>')
        blocks.append(f'<details open><summary>{summary}</summary><pre class="list robots">{chr(10).join(lines)}</pre>'
                      f'{"<p class=muted>File truncated at 100 KB.</p>" if robots.get("truncated") else ""}</details>')
    return "<h3>robots.txt</h3>" + "".join(blocks)


def _js(data: dict[str, Any], scope: str) -> tuple[str, str]:
    out = ""
    if data.get("secrets"):
        out += "<h3>Secrets (masked)</h3>" + table(["Type", "Value", "Severity", "File"], [[e(s["type"]), mono(s["value"]), badge(s["severity"]), mono(s["file"])] for s in data["secrets"]])
    if data.get("endpoints"):
        out += "<h3>Endpoints</h3>" + table(["Path", "Seen in"], [[mono(x["path"]), f'<span class="muted mono">{e(x["file"])}</span>'] for x in data["endpoints"]], scope, True)
    for title, key in (("Hostnames in the target domain", "hosts"), ("Cloud storage", "buckets"), ("Exposed source maps", "source_maps"), ("Third-party hosts", "external_hosts")):
        if data.get(key):
            out += f"<h3>{e(title)}</h3>" + chips(data[key][:150])
    return f'{data.get("analysed", 0)} files · {len(data.get("endpoints", []))} endpoints · {len(data.get("secrets", []))} secrets', out or '<p class="empty">Nothing found.</p>'


def _screenshots(data: dict[str, Any]) -> tuple[str, str]:
    shots = data.get("shots", [])
    taken = [x for x in shots if x.get("file")]
    if data.get("error"):
        return "unavailable", f'<p class="bad">{e(data["error"])}</p>'
    figures = []
    for x in taken:
        uri = data_uri(x.get("thumb") or x["file"])
        if not uri:
            continue
        status = f' · {e(x["status"])}' if x.get("status") else ""
        similar = x.get("similar", [])
        also = (f'<br><span class="warn" title="{e(", ".join(similar))}">+{len(similar)} identical host(s): '
                f'{e(", ".join(similar[:3]))}{" …" if len(similar) > 3 else ""}</span>') if similar else ""
        figures.append(f'<figure><img class="shot" src="{uri}" alt="screenshot of {e(x["host"])}" loading="lazy">'
                       f'<figcaption><b>{e(x["host"])}</b><span class="muted">{e(x.get("title", ""))}{status}'
                       f'{" · partial" if x.get("partial") else ""}</span>{also}</figcaption></figure>')
    notes = ""
    if data.get("not_captured_limit"):
        notes += f'<p class="warn">{data["not_captured_limit"]} more distinct page(s) were not captured because of --shot-limit.</p>'
    if data.get("backend") == "chromium-cli":
        notes += '<p class="warn">Captured with command-line Chromium: requests to private addresses were not filtered.</p>'
    failed = [x for x in shots if not x.get("file")]
    if failed:
        notes += "<h3>Not captured</h3>" + "".join(f'<div class="muted">{e(x["host"])}: {e(x.get("error", "failed"))}</div>' for x in failed)
    body = (f'<div class="gallery">{"".join(figures)}</div>' if figures else '<p class="empty">No screenshot.</p>') + notes
    grouped = sum(len(x.get("similar", [])) for x in shots)
    return f'{len(taken)} distinct pages · {grouped} identical hosts grouped · {data.get("backend", "")}', body


def _buckets(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[e(b["provider"]), mono(b["name"]), f'<span class="{"bad" if b["state"] == "PUBLIC LIST" else "muted"}">{e(b["state"])}</span>',
             e(b.get("source", "")), mono(b["url"])] for b in sorted(data.get("found", []), key=lambda b: (b.get("source") != "referenced by the target", b["state"] != "PUBLIC LIST", b["name"]))]
    note = '<p class="muted">Buckets guessed from the brand may belong to anyone: only those referenced by the target are attributed to it.</p>'
    return f'{len(rows)} found / {data.get("tested", 0)} names', note + table(["Provider", "Name", "State", "Source", "URL"], rows, "buckets-tbl", True)


def _related(data: dict[str, Any]) -> tuple[str, str]:
    rows = [[mono(r["domain"]), e(r["source"]), chips(r["evidence"]) or '<span class="muted">-</span>', mono(", ".join(r["ns"][:2]))] for r in data.get("domains", [])]
    crt = "; ".join(f"{k}: {v}" for k, v in (data.get("crtsh") or {}).items())
    note = f'<p class="muted">crt.sh organisation search: {e(crt or "no organisation name available")}</p>'
    likely = sum(1 for r in data.get("domains", []) if r["evidence"])
    return f'{likely} likely · {len(rows)} registered', note + table(["Domain", "Source", "Ownership evidence", "NS"], rows)


def _archive(data: dict[str, Any], scope: str) -> tuple[str, str]:
    if data.get("error"):
        return "unavailable", f'<p class="muted">{e(data["error"])}</p>'
    out = f'<p class="warn">{e(data["partial"])}</p>' if data.get("partial") else ""
    if data.get("sensitive"):
        out += "<h3>Sensitive-looking files</h3>" + table(["URL", "Status"], [[mono(u["url"]), e(u["status"])] for u in data["sensitive"]], scope + "-s", True)
    if data.get("admin"):
        out += "<h3>Admin and debug paths</h3>" + table(["URL", "Status"], [[mono(u["url"]), e(u["status"])] for u in data["admin"]], scope + "-a", True)
    if data.get("interesting_params"):
        out += "<h3>Interesting parameters</h3>" + chips([f"{k} ({v})" for k, v in data["interesting_params"].items()])
    if data.get("api_endpoints"):
        out += f'<h3>API paths</h3><pre class="list">{e(chr(10).join(data["api_endpoints"]))}</pre>'
    return f'{data.get("urls", 0)} URLs · {len(data.get("sensitive", []))} sensitive', out or '<p class="empty">Nothing notable.</p>'


def _checks(data: dict[str, Any]) -> tuple[str, str]:
    wc, ds = data.get("wildcard", {}), data.get("dnssec", {})
    sig = ds.get("signature") or {}
    out = kv([("Wildcard", f'<span class="warn">yes → {e(", ".join(wc.get("answers", [])))}</span>' if wc.get("detected") else "no"),
              ("DNSSEC", (f'<span class="ok">signed</span>, algorithm {e(", ".join(map(str, ds.get("algorithms", []))))}'
                          + (f', signatures valid {sig["remaining_hours"]:.0f} more hours' if sig else "")) if ds.get("signed") else '<span class="warn">not signed</span>'),
              ("Parent NS", chips(data.get("delegation", {}).get("parent_ns", []))), ("Zone NS", chips(data.get("delegation", {}).get("child_ns", [])))])
    rows = [[mono(n["name"]), mono(", ".join(n.get("ips", [])[:3])),
             ('<span class="ok">yes</span>' if n.get("authoritative") else '<span class="bad">no</span>') if n.get("reachable") else f'<span class="bad">{e(n.get("error", "unreachable"))}</span>',
             '<span class="bad">OPEN</span>' if n.get("recursion_available") else '<span class="ok">closed</span>', e(n.get("soa_serial", "-"))] for n in data.get("nameservers", [])]
    out += "<h3>Nameservers</h3>" + table(["Nameserver", "IPs", "Authoritative", "Recursion", "SOA serial"], rows)
    if data.get("cname_targets"):
        trows = []
        for host, info in data["cname_targets"].items():
            verdict = (info.get("takeover") or {}).get("verdict", "-")
            cls = "bad" if verdict in ("likely", "fingerprint") or info.get("dangling") else ("warn" if verdict == "edge case" else "muted")
            trows.append([mono(host), mono(info["target"]), e("NXDOMAIN" if info.get("dangling") else info.get("target_status", "")),
                          f'<span class="{cls}">{e(verdict)}</span>', e(info.get("service_hint", ""))])
        out += "<h3>CNAME targets and takeover checks</h3>" + table(["Host", "Target", "Target status", "Takeover", "Hint"], trows)
    if data.get("reverse_dns"):
        out += "<h3>Reverse DNS of the apex</h3>" + table(["IP", "PTR"], [[mono(ip), mono(", ".join(p) or "-")] for ip, p in data["reverse_dns"].items()])
    return "DNSSEC " + ("signed" if ds.get("signed") else "not signed"), out


def _diff(data: dict[str, Any]) -> tuple[str, str]:
    if not data.get("previous_scan"):
        return "baseline", '<p class="muted">No previous scan: this one becomes the baseline.</p>'
    changes = data.get("changes", {})
    rows = []
    for key, change in changes.items():
        for sign, items, cls in (("+", change["added"], "ok"), ("-", change["removed"], "bad")):
            if items:
                rows.append([e(key), f'<span class="{cls}">{sign}{len(items)}</span>', "<br>".join(mono(i) for i in items[:60])])
    return f'since {str(data["previous_scan"])[:16].replace("T", " ")}', table(["What", "Change", "Items"], rows) if rows else '<p class="ok">Nothing changed.</p>'


# ---- page assembly -----------------------------------------------------------------------
SECTIONS: list[tuple[str, str, str, Any, bool]] = [  # group, key, title, renderer, renderer takes a scope id
    ("DNS", "records", "DNS records", _records, False), ("DNS", "intel", "Services seen in DNS", _intel, False),
    ("DNS", "srv", "SRV & well-known names", _srv, False), ("DNS", "propagation", "Propagation", _propagation, False),
    ("DNS", "zone_transfer", "Zone transfer (AXFR)", _axfr, True), ("DNS", "zone_walk", "NSEC zone walking", _zone_walk, True),
    ("DNS", "delegations", "Sub-zone delegations", _delegations, False), ("DNS", "expired", "Referenced domains", _expired, False),
    ("DNS", "checks", "DNS posture", _checks, False),
    ("Mail", "email", "Mail security", _email, False),
    ("Discovery", "subdomains", "Subdomain sources", _subdomains, True), ("Discovery", "bruteforce", "Brute force", _bruteforce, False),
    ("Discovery", "permutations", "Permutations", _permutations, False), ("Discovery", "archive", "Archived URLs", _archive, True),
    ("Discovery", "related", "Related domains", _related, False),
    ("Infrastructure", "ips", "Networks & IPs", _ips, True), ("Infrastructure", "netblocks", "Organisation netblocks", _netblocks, True),
    ("Infrastructure", "cloud", "Cloud tenants & SaaS", _cloud, False), ("Infrastructure", "buckets", "Cloud buckets", _buckets, False),
    ("Web", "screenshots", "Screenshots", _screenshots, False), ("Web", "http", "Web details", _http, True),
    ("Web", "js", "JavaScript", _js, True),
    ("Registration", "whois", "Registration", _whois, False),
]


def _target(result: dict[str, Any], index: int) -> tuple[str, str]:
    p = f"t{index}-"
    findings = result.get("findings", [])
    assets = result.get("assets") or []
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    sev_row = "".join(f"{badge(s)} {n}&nbsp;&nbsp;" for s, n in counts.items() if n)
    nav = [f'<div class="target">{e(result["target"])}</div><div class="group">Summary</div>',
           f'<a class="nav" href="#{p}overview">Overview</a>',
           f'<a class="nav" href="#{p}findings">Findings <span>{len(findings)}</span></a>']
    parts = [f'<header class="page" id="{p}top"><div><h1>{e(result["target"])}</h1>'
             f'<div class="meta">{e(result.get("started", "")[:16].replace("T", " "))} UTC · resolver {e(", ".join(result.get("resolver", [])[:2]))}'
             f'{" · NXDOMAIN" if result.get("exists") is False else ""}</div></div><div class="sevrow">{sev_row}</div></header>',
             card(f"{p}overview", "Overview", "", overview_block(result), collapsible=False),
             card(f"{p}findings", "Findings", f"{len(findings)} total", findings_block(findings, f"{p}f"), collapsible=False)]
    if assets:
        nav.append(f'<a class="nav" href="#{p}assets">Assets <span>{len(assets)}</span></a>')
        parts.append(card(f"{p}assets", "Assets", f'{len(assets)} hosts · {sum(1 for a in assets if a.get("http"))} web services',
                          assets_block(assets, f"{p}a"), collapsible=False))
    if "diff" in result:
        note, body = _diff(result["diff"])
        nav.append(f'<a class="nav" href="#{p}diff">Changes</a>')
        parts.append(card(f"{p}diff", "Changes since last scan", note, body, open_=True))
    group = ""
    for grp, key, title, renderer, scoped in SECTIONS:
        if key not in result:
            continue
        note, body = renderer(result[key], f"{p}{key}-tbl") if scoped else renderer(result[key])
        if grp != group:
            nav.append(f'<div class="group">{e(grp)}</div>')
            group = grp
        nav.append(f'<a class="nav" href="#{p}{key}">{e(title)}</a>')
        has_robots = key == "http" and any((o.get("robots") or {}).get("raw") for o in (result[key].get("extras") or {}).get("origins", []))
        parts.append(card(f"{p}{key}", title, note, body, open_=(key == "screenshots" or has_robots)))
    return "".join(nav), "".join(parts)


def render(results: list[dict[str, Any]]) -> str:
    title = results[0]["target"] if len(results) == 1 else f"{len(results)} targets"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    navs, bodies = zip(*(_target(r, i) for i, r in enumerate(results))) if results else ((), ())
    aside = (f'<aside><div class="brand">DNSpector</div><div class="ver">v{e(__version__)} · {e(generated)}</div>{"".join(navs)}'
             f'<button class="expand" type="button" data-open="0">Expand all</button><button class="theme" type="button">Toggle theme</button></aside>')
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>DNSpector · {e(title)}</title><style>{CSS}</style></head><body><div class="layout">{aside}'
            f'<main>{"<hr>".join(bodies)}</main></div><div id="lightbox" role="dialog" aria-label="Screenshot"><img alt=""></div>'
            f'<script>{JS}</script></body></html>')
