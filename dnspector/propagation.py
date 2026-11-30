"""Compare answers from public resolvers around the world (propagation / split-horizon / hijack check)."""

from __future__ import annotations

import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

PUBLIC_RESOLVERS: list[tuple[str, str, str]] = [
    ("Google", "8.8.8.8", "US"),
    ("Cloudflare", "1.1.1.1", "US"),
    ("Quad9", "9.9.9.9", "CH"),
    ("OpenDNS", "208.67.222.222", "US"),
    ("AdGuard", "94.140.14.14", "CY"),
    ("Control D", "76.76.2.0", "CA"),
    ("DNS.WATCH", "84.200.69.80", "DE"),
    ("FDN", "80.67.169.12", "FR"),
    ("Level3", "4.2.2.1", "US"),
    ("Comodo", "8.26.56.26", "US"),
    ("CleanBrowsing", "185.228.168.9", "US"),
    ("Yandex", "77.88.8.8", "RU"),
    ("114DNS", "114.114.114.114", "CN"),
    ("AliDNS", "223.5.5.5", "CN"),
    ("DNSPod", "119.29.29.29", "CN"),
]
PROPAGATION_TYPES = ["A", "AAAA", "MX", "NS"]


def _ask(server: str, name: str, rtype: str, timeout: float) -> tuple[str, list[str], float]:
    request = dns.message.make_query(name, rtype)
    start = time.monotonic()
    try:
        response = dns.query.udp(request, server, timeout=timeout)
        if response.flags & dns.flags.TC:
            response = dns.query.tcp(request, server, timeout=timeout)
    except dns.exception.Timeout:
        return "TIMEOUT", [], timeout * 1000
    except (dns.exception.DNSException, OSError) as exc:
        return f"ERROR {exc.__class__.__name__}", [], (time.monotonic() - start) * 1000
    elapsed = (time.monotonic() - start) * 1000
    rcode = dns.rcode.to_text(response.rcode())
    if rcode != "NOERROR":
        return rcode, [], elapsed
    wanted = dns.rdatatype.from_text(rtype)
    values = sorted(r.to_text().lower() for rrset in response.answer if rrset.rdtype == wanted for r in rrset)
    return "OK", values, elapsed


def check(domain: str, timeout: float = 3.0, resolvers: list[tuple[str, str, str]] | None = None) -> dict[str, Any]:
    resolvers = resolvers or PUBLIC_RESOLVERS

    def probe(entry: tuple[str, str, str]) -> dict[str, Any]:
        name, ip, country = entry
        row: dict[str, Any] = {"resolver": name, "ip": ip, "country": country, "answers": {}, "status": "OK"}
        times = []
        for rtype in PROPAGATION_TYPES:
            status, values, ms = _ask(ip, domain, rtype, timeout)
            times.append(ms)
            row["answers"][rtype] = values
            if status != "OK":
                row["status"] = status
                if status == "TIMEOUT" or status.startswith("ERROR"):
                    break
        row["ms"] = round(sum(times) / len(times))
        if row["status"] != "OK" and any(row["answers"].values()):
            row["status"] += " (partial)"
        return row

    with ThreadPoolExecutor(max_workers=len(resolvers)) as pool:
        rows = list(pool.map(probe, resolvers))

    ok_rows = [r for r in rows if r["status"] == "OK"]
    consistency: dict[str, Any] = {}
    outliers: list[dict[str, Any]] = []
    for rtype in PROPAGATION_TYPES:
        answers = Counter(tuple(r["answers"].get(rtype, [])) for r in ok_rows)
        if not answers:
            continue
        majority, count = answers.most_common(1)[0]
        consistency[rtype] = {"majority": list(majority), "agree": count, "total": len(ok_rows)}
        for row in ok_rows:
            if tuple(row["answers"].get(rtype, [])) != majority:
                outliers.append({"resolver": row["resolver"], "ip": row["ip"], "type": rtype,
                                 "answer": row["answers"].get(rtype, []), "majority": list(majority)})
    times = [r["ms"] for r in ok_rows]
    return {
        "resolvers": rows,
        "responding": len(ok_rows),
        "failed": len(rows) - len(ok_rows),
        "avg_ms": round(sum(times) / len(times)) if times else None,
        "min_ms": min(times) if times else None,
        "max_ms": max(times) if times else None,
        "consistency": consistency,
        "outliers": outliers,
    }


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    by_type: dict[str, list[str]] = {}
    for item in data.get("outliers", []):
        by_type.setdefault(item["type"], []).append(item["resolver"])
    for rtype, names in by_type.items():
        out.append({"severity": "INFO", "title": f"Inconsistent {rtype} answers across public resolvers",
                    "detail": f"differs on {', '.join(names)}; geo-DNS, CDN steering, stale cache or filtering"})
    return out
