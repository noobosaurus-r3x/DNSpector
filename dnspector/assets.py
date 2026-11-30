"""Consolidated views built from every module: one row per host (assets) and the key facts (overview)."""

from __future__ import annotations

from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def build(domain: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}

    def row(host: str) -> dict[str, Any]:
        host = host.lower().rstrip(".")
        return rows.setdefault(host, {"host": host, "sources": set(), "ips": [], "cname": "", "flags": set()})

    def add_ips(entry: dict[str, Any], ips: list[str]) -> None:
        entry["ips"].extend(ip for ip in ips if ip not in entry["ips"])

    records = result.get("records") or {}
    apex_ips = (records.get("A") or {}).get("records", []) + (records.get("AAAA") or {}).get("records", [])
    if apex_ips:
        add_ips(row(domain), apex_ips)
        row(domain)["sources"].add("apex")
    subs = result.get("subdomains") or {}
    resolved = subs.get("resolved") or {}
    for host in subs.get("subdomains", []):
        entry = row(host)
        entry["sources"].update(subs.get("host_sources", {}).get(host, []))
        info = resolved.get(host) or {}
        add_ips(entry, info.get("a", []) + info.get("aaaa", []))
        entry["cname"] = info.get("cname", entry["cname"])
        if info.get("dangling"):
            entry["flags"].add("dangling CNAME")
        if info.get("wildcard"):
            entry["flags"].add("wildcard")
    brute = result.get("bruteforce") or {}
    for label, items in (("bruteforce", {**(brute.get("found") or {}), **(brute.get("recursive") or {})}),
                         ("permutation", (result.get("permutations") or {}).get("found") or {})):
        for host, info in items.items():
            entry = row(host)
            entry["sources"].add(label)
            add_ips(entry, info.get("a", []))
            entry["cname"] = entry["cname"] or info.get("cname", "")
    walk = result.get("zone_walk") or {}
    for host, ips in (walk.get("resolved") or {}).items():
        entry = row(host)
        entry["sources"].add("nsec")
        add_ips(entry, ips)
    for item in (result.get("srv") or {}).get("hosts", []):
        entry = row(item["name"])
        entry["sources"].add("well-known")
        add_ips(entry, item.get("a", []))
        entry["cname"] = entry["cname"] or item.get("cname", "")

    wildcard_zones = set((result.get("permutations") or {}).get("wildcard_zones", []))
    networks = {r["ip"]: r for r in (result.get("ips") or {}).get("ips", [])}
    shots: dict[str, dict[str, Any]] = {}
    for shot in (result.get("screenshots") or {}).get("shots", []):
        if shot.get("file"):
            for host in [shot["host"], *shot.get("similar", [])]:  # identical pages share one capture
                shots.setdefault(host, shot)
    web = {r["host"]: r for r in (result.get("http") or {}).get("hosts", [])}
    cname_checks = (result.get("checks") or {}).get("cname_targets") or {}
    lame = {d["zone"] for d in (result.get("delegations") or {}).get("delegations", []) if not d["healthy"]}

    out = []
    for host, entry in rows.items():
        if not host.endswith(domain):
            continue
        net = next((networks[ip] for ip in entry["ips"] if ip in networks), None)
        item: dict[str, Any] = {"host": host, "sources": sorted(entry["sources"]), "ips": entry["ips"][:6],
                                "cname": entry["cname"], "flags": set(entry["flags"])}
        if net:
            item["network"] = net.get("provider") or net.get("org", "")
            item["network_type"] = net.get("type")
            item["asn"] = net.get("asn")
            ports = (net.get("internetdb") or {}).get("ports", [])
            if ports:
                item["ports"] = ports[:12]
        http = web.get(host)
        if http and "status" in http:
            item["http"] = {"status": http["status"], "title": http.get("title", ""), "url": http.get("url", ""),
                            "tech": http.get("tech", [])[:6], "grade": http.get("grade"),
                            "chain": [c["status"] for c in http.get("chain", [])]}
            tls = http.get("tls") or {}
            if tls:
                item["tls"] = {"issuer": tls.get("issuer"), "days_left": tls.get("days_left"), "valid": tls.get("valid")}
            if http.get("auth_wall"):
                item["flags"].add("auth")
            if http.get("non_production"):
                item["flags"].add("non-prod")
            if http.get("interesting"):
                item["flags"].add(http["interesting"]["label"].lower())
        if host in shots:
            item["screenshot"] = shots[host].get("thumb") or shots[host]["file"]
        takeover = (cname_checks.get(host) or {}).get("takeover") or {}
        if takeover.get("verdict") in ("likely", "fingerprint", "edge case"):
            item["flags"].add(f"takeover: {takeover['verdict']}")
        if host in lame:
            item["flags"].add("lame delegation")
        if any(host.endswith("." + zone) for zone in wildcard_zones):
            item["flags"].add("wildcard zone")
        item["flags"] = sorted(item["flags"])
        if item["ips"] or item["flags"] or "http" in item:
            out.append(item)

    def rank(item: dict[str, Any]) -> tuple:
        risky = any(f.startswith(("takeover", "dangling", "lame")) for f in item["flags"])
        return (not risky, "http" not in item, item["host"] != domain, item["host"])

    return sorted(out, key=rank)


def overview(domain: str, result: dict[str, Any]) -> dict[str, Any]:
    facts: list[tuple[str, str]] = []
    whois = result.get("whois") or {}
    if whois.get("registrar"):
        expires = (whois.get("expiration_date") or "")[:10]
        facts.append(("Registrar", whois["registrar"] + (f" · expires {expires}" if expires else "")))
    services = (result.get("intel") or {}).get("services", [])
    dns_hosts = [s["service"] for s in services if s.get("category") == "dns"]
    ns = [r.rstrip(".") for r in ((result.get("records") or {}).get("NS") or {}).get("records", [])]
    if dns_hosts or ns:
        facts.append(("DNS hosting", ", ".join(dns_hosts) or ", ".join(ns[:2])))
    mail = [s["service"] for s in services if s.get("category") == "mail"]
    email = result.get("email") or {}
    if mail or email:
        null_mx = any(m.split()[-1] == "." for m in email.get("mx", []))
        facts.append(("Mail", "null MX (no mail)" if null_mx else (", ".join(dict.fromkeys(mail)) or "self-hosted / unknown")))
    if email:
        spf = email.get("spf") or ""
        qualifier = next((t for t in spf.split() if t.lstrip("+-~?").lower() == "all"), "no all") if spf else "missing"
        policy = (email.get("dmarc_tags") or {}).get("p", "missing") if email.get("dmarc") else "missing"
        facts.append(("Email auth", f"SPF {qualifier} · DMARC {policy}" + (" · MTA-STS" if email.get("mta_sts") else "")))
    checks = result.get("checks") or {}
    if checks:
        dnssec = checks.get("dnssec", {})
        facts.append(("DNSSEC", "signed" + (f" (alg {', '.join(map(str, dnssec.get('algorithms', [])))})" if dnssec.get("algorithms") else "")
                      if dnssec.get("signed") else "not signed"))
    ips = {r["ip"]: r for r in (result.get("ips") or {}).get("ips", [])}
    for asset in result.get("assets") or build(domain, result):
        if asset["host"] in (domain, f"www.{domain}") and asset.get("network"):
            facts.append(("Web hosting", f"{asset['network']} ({asset.get('network_type', '?')})"))
            break
    ms = (result.get("cloud") or {}).get("microsoft") or {}
    if ms.get("namespace") in ("Managed", "Federated"):
        facts.append(("Microsoft 365", f"{ms['namespace']} tenant {ms.get('tenant_id', '')}"))
    saas = [s["service"] for s in services if s.get("category") == "saas"]
    if saas:
        facts.append(("SaaS seen in DNS", ", ".join(saas[:6]) + (f" +{len(saas) - 6}" if len(saas) > 6 else "")))
    findings = result.get("findings", [])
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    surface = {
        "subdomains": (result.get("subdomains") or {}).get("count", 0),
        "live hosts": sum(1 for a in (result.get("assets") or []) if a["ips"]),
        "web services": (result.get("http") or {}).get("alive", 0),
        "IPs": len(ips),
    }
    return {"facts": facts, "severity_counts": counts, "surface": {k: v for k, v in surface.items() if v}}
