"""JavaScript analysis: endpoints, hostnames, cloud storage, exposed secrets (masked) and source maps."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

MAX_JS = 3_000_000
SECRET_PATTERNS: list[tuple[str, str, str]] = [  # name, regex, severity
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "MEDIUM"),
    ("Stripe live secret key", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b", "HIGH"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "HIGH"),
    ("Slack token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b", "HIGH"),
    ("Slack webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "MEDIUM"),
    ("SendGrid API key", r"\bSG\.[\w-]{22}\.[\w-]{43}\b", "HIGH"),
    ("Mailgun API key", r"\bkey-[0-9a-f]{32}\b", "HIGH"),
    ("Twilio API key", r"\bSK[0-9a-f]{32}\b", "MEDIUM"),
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "HIGH"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", "INFO"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "LOW"),
]
BUCKET_PATTERNS = [
    r"\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com",
    r"//s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?=/|[\"'`\s?]|$)",
    r"\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])",
    r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net",
    r"\b([a-z0-9-]+)\.firebaseio\.com", r"\b([a-z0-9-]+)\.appspot\.com",
]
ENDPOINT = re.compile(r"""["'`](/(?:api|v[0-9]+|graphql|admin|internal|auth|oauth|rest|private|debug|user|users|account|config)"""
                      r"""(?:/[A-Za-z0-9_.{}:$-]*)*)(?:\?[^"'`\s]*)?["'`]""")
URL = re.compile(r"""https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s"'`<>()\\]*)?""")


def mask(secret: str) -> str:
    return secret[:4] + "…" + secret[-4:] if len(secret) > 12 else secret[:3] + "…"


def analyze_text(text: str, domain: str) -> dict[str, Any]:
    found: dict[str, Any] = {"endpoints": set(), "hosts": set(), "external": set(), "buckets": set(), "secrets": []}
    for match in ENDPOINT.finditer(text):
        found["endpoints"].add(match.group(1)[:150])
    for url in URL.findall(text):
        host = (urlsplit(url).hostname or "").lower()
        if host == domain or host.endswith("." + domain):
            found["hosts"].add(host)
            path = urlsplit(url).path
            if re.match(r"/(api|v\d|graphql|admin|internal|auth)", path):
                found["endpoints"].add(path[:150])
        elif host:
            found["external"].add(host)
    for pattern in BUCKET_PATTERNS:
        for name in re.findall(pattern, text, re.I):
            found["buckets"].add(name.lower())
    seen: set[str] = set()
    for name, pattern, severity in SECRET_PATTERNS:
        for value in re.findall(pattern, text):
            if value not in seen:
                seen.add(value)
                found["secrets"].append({"type": name, "value": mask(value), "severity": severity})
    return found


def fetch(session: requests.Session, url: str, timeout: float) -> str | None:
    try:
        response = session.get(url, timeout=timeout, verify=False, stream=True)
        if response.status_code != 200:
            response.close()
            return None
        body = response.raw.read(MAX_JS, decode_content=True)
        response.close()
    except (requests.RequestException, OSError):
        return None
    return body.decode(errors="replace")


def analyze(http_data: dict[str, Any], domain: str, threads: int = 10, timeout: float = 10.0, limit: int = 150) -> dict[str, Any]:
    session = requests.Session()
    session.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36 DNSpector/2.6"
    sources: dict[str, str] = {}  # script URL -> page host that loads it
    texts: list[tuple[str, str]] = []
    for row in http_data.get("hosts", []):
        if row.get("inline_js"):
            texts.append((f"{row['url']} (inline)", row.pop("inline_js")))
        for src in row.get("scripts", []):
            sources.setdefault(src, row["host"])
    urls = list(sources)[:limit]

    def load(url: str) -> tuple[str, str | None]:
        return url, fetch(session, url, timeout)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        texts += [(u, t) for u, t in pool.map(load, urls) if t]

    files: list[dict[str, Any]] = []
    totals: dict[str, Any] = {"endpoints": {}, "hosts": set(), "external": set(), "buckets": set(), "secrets": []}
    source_maps: list[str] = []
    for url, text in texts:
        found = analyze_text(text, domain)
        for endpoint in found["endpoints"]:
            totals["endpoints"].setdefault(endpoint, url)
        totals["hosts"] |= found["hosts"]
        totals["external"] |= found["external"]
        totals["buckets"] |= found["buckets"]
        for secret in found["secrets"]:
            totals["secrets"].append({**secret, "file": url})
        map_ref = re.search(r"//[#@] sourceMappingURL=([^\s'\"]+)", text[-2000:])
        if map_ref and not map_ref.group(1).startswith("data:") and not url.endswith("(inline)"):
            source_maps.append(urljoin(url, map_ref.group(1)))
        files.append({"url": url, "bytes": len(text), "endpoints": len(found["endpoints"]), "secrets": len(found["secrets"])})

    exposed_maps = []
    for map_url in source_maps[:20]:
        try:
            head = session.head(map_url, timeout=timeout, verify=False, allow_redirects=True)
            if head.status_code == 200:
                exposed_maps.append(map_url)
        except requests.RequestException:
            continue
    for row in http_data.get("hosts", []):
        row.pop("inline_js", None)
    return {
        "files": files, "scripts_found": len(sources), "analysed": len(texts),
        "endpoints": [{"path": p, "file": f} for p, f in sorted(totals["endpoints"].items())][:300],
        "hosts": sorted(totals["hosts"]), "external_hosts": sorted(totals["external"])[:200],
        "buckets": sorted(totals["buckets"]), "secrets": totals["secrets"][:100], "source_maps": exposed_maps,
    }


def findings(data: dict[str, Any], known_hosts: set[str]) -> list[dict[str, str]]:
    out = []
    for secret in data.get("secrets", []):
        if secret["severity"] == "INFO":
            continue
        out.append({"severity": secret["severity"], "title": f"{secret['type']} exposed in JavaScript",
                    "detail": f"{secret['value']} in {secret['file']}. Value masked; validate it only within the program rules."})
    google = [s for s in data.get("secrets", []) if s["type"] == "Google API key"]
    if google:
        out.append({"severity": "INFO", "title": f"{len(google)} Google API key(s) in JavaScript",
                    "detail": "usually public browser keys; check their API restrictions"})
    if data.get("source_maps"):
        out.append({"severity": "LOW", "title": f"{len(data['source_maps'])} JavaScript source map(s) publicly accessible",
                    "detail": ", ".join(data["source_maps"][:4]) + " (original source code can be reconstructed)"})
    new_hosts = sorted(set(data.get("hosts", [])) - known_hosts)
    if new_hosts:
        out.append({"severity": "INFO", "title": f"{len(new_hosts)} new hostname(s) referenced in JavaScript", "detail": ", ".join(new_hosts[:8])})
    if data.get("endpoints"):
        out.append({"severity": "INFO", "title": f"{len(data['endpoints'])} API endpoint(s) referenced in JavaScript",
                    "detail": ", ".join(e["path"] for e in data["endpoints"][:8])})
    return out
