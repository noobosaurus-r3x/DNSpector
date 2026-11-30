"""Per-origin web extras: favicon hash (Shodan/FOFA pivot), security.txt, robots.txt and sitemap.xml."""

from __future__ import annotations

import base64
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

MAX_FETCH = 300_000
BUG_BOUNTY_HOSTS = ("hackerone.com", "bugcrowd.com", "yeswehack.com", "intigriti.com", "hackenproof.com", "synack.com",
                    "openbugbounty.org", "federacy.com", "zerocopter.com", "bugbounty.ch", "huntr.dev")
INTERESTING_PATHS = re.compile(r"admin|api|backup|\.git|internal|private|debug|staging|test|dev|config|upload|"
                               r"wp-admin|phpmyadmin|console|dashboard|secret|tmp|old|graphql|swagger|actuator", re.I)


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, signed like Python's mmh3.hash()."""
    c1, c2, mask = 0xCC9E2D51, 0x1B873593, 0xFFFFFFFF
    h, length = seed & mask, len(data)
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k = data[i] | data[i + 1] << 8 | data[i + 2] << 16 | data[i + 3] << 24
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        h ^= (k * c2) & mask
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xE6546B64) & mask
    k, tail = 0, length & 3
    if tail == 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        h ^= (k * c2) & mask
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(content: bytes) -> int:
    """Hash used by Shodan ``http.favicon.hash`` and FOFA ``icon_hash`` (mmh3 of base64 with line breaks)."""
    return murmur3_32(base64.encodebytes(content))


def _get(session: requests.Session, url: str, timeout: float) -> tuple[int, str, bytes] | None:
    try:
        response = session.get(url, timeout=timeout, verify=False, allow_redirects=True, stream=True)
        body = response.raw.read(MAX_FETCH, decode_content=True)
        status, ctype = response.status_code, response.headers.get("Content-Type", "").lower()
        final = response.url
        response.close()
    except (requests.RequestException, OSError):
        return None
    if urlsplit(final).hostname != urlsplit(url).hostname:  # redirected elsewhere: not this origin's file
        return None
    return status, ctype, body


def parse_security_txt(text: str) -> dict[str, Any]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        if ":" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition(":")
            fields.setdefault(key.strip().lower(), []).append(value.strip())
    info: dict[str, Any] = {k: v for k, v in fields.items() if k in ("contact", "policy", "expires", "hiring",
                                                                       "acknowledgments", "preferred-languages", "encryption")}
    expires = (fields.get("expires") or [None])[0]
    if expires:
        try:
            when = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            info["expired"] = when.replace(tzinfo=when.tzinfo or timezone.utc) < datetime.now(timezone.utc)
        except ValueError:
            info["expired"] = None
    links = " ".join(fields.get("policy", []) + fields.get("contact", []))
    info["bug_bounty"] = sorted({h for h in BUG_BOUNTY_HOSTS if h in links})
    return info


MAX_ROBOTS = 100_000


def parse_robots(text: str) -> dict[str, Any]:
    """Directives plus the raw file (capped), so the report can show exactly what the site publishes."""
    disallow, allow, sitemaps, agents = [], [], [], []
    for line in text.splitlines():
        key, _, value = line.split("#", 1)[0].partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "disallow" and value:
            disallow.append(value)
        elif key == "allow" and value:
            allow.append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
        elif key == "user-agent" and value:
            agents.append(value)
    unique = list(dict.fromkeys(disallow))
    raw = text.replace("\r\n", "\n").strip()
    return {"disallow": unique[:500], "disallow_count": len(unique), "allow": list(dict.fromkeys(allow))[:200],
            "sitemaps": sitemaps[:20], "user_agents": list(dict.fromkeys(agents))[:50],
            "interesting": [p for p in unique if INTERESTING_PATHS.search(p)][:60],
            "lines": raw.count("\n") + 1 if raw else 0, "raw": raw[:MAX_ROBOTS], "truncated": len(raw) > MAX_ROBOTS}


def parse_sitemap(xml: str, domain: str) -> dict[str, Any]:
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml, re.I)
    hosts = sorted({(urlsplit(u).hostname or "").lower() for u in locs} - {""})
    return {"urls": len(locs), "sample": locs[:10], "hosts": [h for h in hosts if h == domain or h.endswith("." + domain)],
            "nested": sum(1 for u in locs if u.lower().endswith((".xml", ".xml.gz")))}


def collect_origin(origin: str, icon_url: str | None, domain: str, session: requests.Session, timeout: float) -> dict[str, Any]:
    out: dict[str, Any] = {"origin": origin}
    # Shodan may index /favicon.ico or the icon declared in the page: hash both when they differ.
    for key, url in (("favicon", urljoin(origin, "/favicon.ico")), ("favicon_declared", icon_url)):
        if not url or (key == "favicon_declared" and url == urljoin(origin, "/favicon.ico")):
            continue
        icon = _get(session, url, timeout)
        if icon and icon[0] == 200 and icon[2] and not icon[1].startswith("text/html"):
            out[key] = {"hash": favicon_hash(icon[2]), "url": url, "bytes": len(icon[2])}
    for path in ("/.well-known/security.txt", "/security.txt"):
        got = _get(session, urljoin(origin, path), timeout)
        if got and got[0] == 200 and "text/html" not in got[1]:
            text = got[2].decode(errors="replace")
            if re.search(r"^\s*contact\s*:", text, re.I | re.M):
                out["security_txt"] = {"url": urljoin(origin, path), **parse_security_txt(text)}
                break
    robots = _get(session, urljoin(origin, "/robots.txt"), timeout)
    sitemap_urls = [urljoin(origin, "/sitemap.xml")]
    if robots and robots[0] == 200:
        text = robots[2].decode(errors="replace")
        looks_html = re.search(r"<(html|body|head|!doctype)", text[:2000], re.I)
        if not looks_html and re.search(r"^\s*(user-agent|disallow|allow|sitemap)\s*:", text, re.I | re.M):
            out["robots"] = {"url": urljoin(origin, "/robots.txt"), **parse_robots(text)}
            sitemap_urls = [u for u in out["robots"]["sitemaps"] if urlsplit(u).hostname == urlsplit(origin).hostname][:2] or sitemap_urls
    for url in sitemap_urls:
        got = _get(session, url, timeout)
        if got and got[0] == 200 and b"<loc>" in got[2][:MAX_FETCH].lower():
            out["sitemap"] = {"url": url, **parse_sitemap(got[2].decode(errors="replace"), domain)}
            break
    return out


def collect(origins: dict[str, str | None], domain: str, session: requests.Session, threads: int = 10,
            timeout: float = 8.0, known_hosts: set[str] | None = None) -> dict[str, Any]:
    """``origins`` maps ``https://host`` to an optional favicon URL found in the page."""
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(origins) or 1))) as pool:
        rows = list(pool.map(lambda item: collect_origin(item[0], item[1], domain, session, timeout), origins.items()))
    groups: dict[int, list[str]] = {}
    for row in rows:
        for key in ("favicon", "favicon_declared"):
            if row.get(key) and row["origin"] not in groups.get(row[key]["hash"], []):
                groups.setdefault(row[key]["hash"], []).append(row["origin"])
    known = (known_hosts or set()) | {domain}
    new_hosts = sorted({h for r in rows for h in (r.get("sitemap") or {}).get("hosts", [])} - known)
    return {"origins": rows, "new_hosts": new_hosts,
            "favicon_groups": [{"hash": h, "origins": o, "shodan": f"http.favicon.hash:{h}", "fofa": f'icon_hash="{h}"'}
                               for h, o in sorted(groups.items(), key=lambda kv: -len(kv[1]))]}


def findings(data: dict[str, Any], domain: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for row in data.get("origins", []):
        sec = row.get("security_txt")
        if sec:
            if sec.get("expired"):
                out.append({"severity": "LOW", "title": f"security.txt on {row['origin']} is expired",
                            "detail": f"Expires: {(sec.get('expires') or ['?'])[0]} (RFC 9116 requires a valid date)"})
            if sec.get("bug_bounty"):
                out.append({"severity": "INFO", "title": f"Bug bounty / VDP referenced in security.txt ({', '.join(sec['bug_bounty'])})",
                            "detail": "; ".join(sec.get("policy", [])[:2]) or row["origin"]})
        robots = row.get("robots") or {}
        if robots.get("interesting"):
            out.append({"severity": "INFO", "title": f"robots.txt on {row['origin']} lists {len(robots['interesting'])} sensitive-looking path(s)",
                        "detail": ", ".join(robots["interesting"][:8])})
    new_hosts = data.get("new_hosts", [])
    if new_hosts:
        out.append({"severity": "INFO", "title": f"{len(new_hosts)} new hostname(s) referenced in sitemaps", "detail": ", ".join(new_hosts[:8])})
    if data.get("favicon_groups"):
        top = data["favicon_groups"][0]
        out.append({"severity": "INFO", "title": "Favicon hash available for origin hunting",
                    "detail": f"Shodan {top['shodan']} / FOFA {top['fofa']} ({', '.join(top['origins'][:3])})"})
    return out
