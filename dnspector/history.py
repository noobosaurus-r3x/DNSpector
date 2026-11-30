"""Scan history: save every scan as JSON and report what changed since the previous one."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dnspector.output import to_json


def default_state_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "dnspector" / "scans"


def _target_dir(state_dir: Path, domain: str) -> Path:
    return state_dir / domain.replace("/", "_")


def latest(state_dir: Path, domain: str) -> tuple[Path, dict[str, Any]] | None:
    folder = _target_dir(state_dir, domain)
    if not folder.is_dir():
        return None
    for path in sorted(folder.glob("*.json"), reverse=True):
        try:
            return path, json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return None


def save(state_dir: Path, result: dict[str, Any]) -> Path:
    folder = _target_dir(state_dir, result["target"])
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)  # scan data stays private to the user
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = folder / f"{stamp}.json"
    path.write_text(to_json(result) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _sets(result: dict[str, Any]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for rtype, rec in (result.get("records") or {}).items():
        if rtype not in ("RRSIG", "SOA"):  # SOA serial changes on every edit: noise
            out[f"{rtype} records"] = set(rec.get("records", []))
    if "subdomains" in result:
        out["subdomains"] = set(result["subdomains"].get("subdomains", []))
        resolved = result["subdomains"].get("resolved") or {}
        if resolved:
            out["resolving hosts"] = {h for h, i in resolved.items() if not i.get("wildcard")}
    if "intel" in result:
        out["services"] = {s["service"] for s in result["intel"].get("services", [])}
        out["emails"] = {e["email"] for e in result["intel"].get("emails", [])}
    if "ips" in result:
        out["IPs"] = {r["ip"] for r in result["ips"].get("ips", [])}
    if "http" in result:
        out["web services"] = {f"{r['host']} [{r['status']}] {r.get('title', '')[:60]}".strip()
                               for r in result["http"].get("hosts", []) if "status" in r}
    if "bruteforce" in result:
        out["brute-forced hosts"] = set(result["bruteforce"].get("found", {})) | set(result["bruteforce"].get("recursive", {}))
    if "permutations" in result:
        out["permutation hosts"] = set(result["permutations"].get("found", {}))
    if "zone_walk" in result:
        out["zone walk names"] = set(result["zone_walk"].get("names", {}))
    out["findings"] = {f"{f['severity']} {f['title']}" for f in result.get("findings", [])}
    return out


MODULE_KEYS = ("records", "whois", "email", "intel", "srv", "cloud", "propagation", "zone_transfer", "zone_walk",
               "subdomains", "bruteforce", "permutations", "ips", "netblocks", "http", "checks")


def _modules(result: dict[str, Any]) -> set[str]:
    return {k for k in MODULE_KEYS if k in result}


def diff(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    old, new = _sets(previous), _sets(current)
    if _modules(previous) != _modules(current):  # findings depend on which modules ran
        old.pop("findings", None)
        new.pop("findings", None)
    changes: dict[str, dict[str, list[str]]] = {}
    for key in new:
        if key not in old:
            continue  # module (or record type) not run last time: no meaningful comparison
        added, removed = sorted(new[key] - old[key]), sorted(old[key] - new[key])
        if added or removed:
            changes[key] = {"added": added, "removed": removed}
    return {"previous_scan": previous.get("started"), "changes": changes,
            "compared": sorted(k for k in new if k in old)}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    for key in ("subdomains", "resolving hosts", "permutation hosts", "web services", "IPs"):
        added = data.get("changes", {}).get(key, {}).get("added", [])
        if added:
            out.append({"severity": "INFO", "title": f"{len(added)} new {key} since {str(data.get('previous_scan', ''))[:10]}",
                        "detail": ", ".join(added[:8])})
    return out
