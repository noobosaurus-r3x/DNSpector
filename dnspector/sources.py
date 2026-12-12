"""Which third-party platforms answered during a scan, and why the others did not."""

from __future__ import annotations

import re
from typing import Any

LABELS = {"crt.sh": "crt.sh", "certspotter": "Cert Spotter", "hackertarget": "HackerTarget", "alienvault": "AlienVault OTX",
          "urlscan": "urlscan.io", "wayback": "Wayback Machine", "rapiddns": "RapidDNS"}


def reason(message: str) -> str:
    """A few plain words instead of a urllib3 exception."""
    text = message or ""
    if "429" in text or "Too Many Requests" in text:
        return "rate limited (HTTP 429)"
    if re.search(r"timed? ?out|timeout", text, re.IGNORECASE):
        return "timed out"
    code = re.search(r"\b([45]\d\d) (?:Client|Server) Error|\bHTTP ([45]\d\d)\b", text)
    if code:
        status = code.group(1) or code.group(2)
        return f"server error (HTTP {status})" if status.startswith("5") else f"refused (HTTP {status})"
    if re.search(r"Max retries|Failed to establish|NameResolution|Name or service|Connection (refused|reset|aborted)|unreachable",
                 text, re.IGNORECASE):
        return "unreachable"
    return text[:90] or "no answer"


def _row(source: str, used_for: str, state: str, count: int | None, unit: str, why: str = "") -> dict[str, Any]:
    return {"source": source, "used_for": used_for, "state": state, "count": count, "unit": unit, "reason": why}


def collect(result: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per platform and use: state is ok, partial, failed or cached (an earlier result reused)."""
    rows: list[dict[str, Any]] = []
    sub = result.get("subdomains") or {}
    errors, cached = sub.get("source_errors") or {}, sub.get("cached") or {}
    for name, label in LABELS.items():
        if name not in (sub.get("sources") or {}) and name not in errors:
            continue
        count = (sub.get("sources") or {}).get(name, 0)
        if name in cached:
            rows.append(_row(label, "subdomains", "cached", count, "names", f"{reason(errors.get(name, ''))}, reused the result of {cached[name]}"))
        elif name in errors:
            rows.append(_row(label, "subdomains", "failed", 0, "names", reason(errors[name])))
        else:
            rows.append(_row(label, "subdomains", "ok", count, "names"))

    archive = result.get("archive")
    if archive:
        wayback = next((r for r in rows if r["source"] == "Wayback Machine"), None)
        if archive.get("error"):
            state, why = "failed", reason(archive["error"])
        elif archive.get("partial"):
            state, why = "partial", archive["partial"]
        else:
            state, why = "ok", ""
        if wayback and wayback["state"] == state:  # one download serves both modules
            wayback["used_for"] += " and archived URLs"
        else:
            rows.append(_row("Wayback Machine", "archived URLs", state, archive.get("urls", 0), "URLs", why))

    ip_sources = (result.get("ips") or {}).get("sources") or {}
    ripe = ip_sources.get("RIPEstat")
    for name, stats in ip_sources.items():
        ok, total = stats["ok"], stats["total"]
        missing = total - ok
        if name == "Team Cymru" and missing and ripe and ripe["ok"] == ripe["total"]:
            rows.append(_row(name, "IP owners", "ok", ok, "IPs", f"RIPEstat answered for the other {missing}"))
            continue
        state = "ok" if not missing else "failed" if not ok else "partial"
        used_for = "open ports and CVEs" if name == "Shodan InternetDB" else "IP owners"
        rows.append(_row(name, used_for, state, ok, "IPs", f"no answer for {missing} of {total} IPs" if missing else ""))

    crtsh_org = (result.get("related") or {}).get("crtsh") or {}
    if crtsh_org:
        down = [org for org, status in crtsh_org.items() if "unavailable" in status]
        rows.append(_row("crt.sh", "related domains (organisation search)", "failed" if down else "ok", None, "",
                         "no answer" if down else ""))
    for err in result.get("module_errors") or []:  # a module that crashed left a gap too
        rows.append(_row(err["module"], "DNSpector module", "failed", None, "", f"internal error ({err['error']})"))
    return rows


def problems(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["state"] != "ok"]


def describe(row: dict[str, Any]) -> str:
    """'crt.sh (subdomains): timed out'."""
    return f"{row['source']} ({row['used_for']}): {row['reason'] or row['state']}"
