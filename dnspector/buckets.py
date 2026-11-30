"""Cloud storage named after the brand: AWS S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces.

Only existence and listability are recorded. Object names and contents are never stored or downloaded.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import requests

from dnspector.resolver import query

USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.4; +https://github.com/noobosaurus-r3x/DNSpector)"
SUFFIXES = ["backup", "backups", "prod", "production", "dev", "staging", "test", "assets", "static", "media", "uploads",
            "files", "data", "logs", "public", "private", "cdn", "images", "img", "web", "www", "internal", "archive",
            "db", "dump", "export", "reports", "documents", "docs", "config", "bucket", "storage", "app", "api"]
SPACES_REGIONS = ["nyc3", "ams3", "fra1", "sfo3", "sgp1"]
AZURE_CONTAINERS = ["public", "assets", "files", "images", "media", "uploads", "backup", "backups", "data", "$web"]


def candidate_names(brands: list[str], extra: list[str] | None = None) -> list[str]:
    names: list[str] = []
    for brand in brands:
        names.append(brand)
        for suffix in SUFFIXES:
            names += [f"{brand}-{suffix}", f"{brand}{suffix}", f"{suffix}-{brand}"]
    names += extra or []
    valid = [n for n in dict.fromkeys(n.lower() for n in names) if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", n)]
    return valid


def _probe(session: requests.Session, url: str, timeout: float) -> tuple[int, str] | None:
    try:
        response = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
        head = response.raw.read(4096, decode_content=True).decode(errors="replace")
        response.close()
        return response.status_code, head
    except requests.RequestException:
        return None


def _state(status: int, head: str) -> str | None:
    if status == 404 or "NoSuchBucket" in head:
        return None
    if status == 200 and ("<ListBucketResult" in head or '"kind": "storage#objects"' in head or "<EnumerationResults" in head):
        return "PUBLIC LIST"
    if status in (301, 307, 400, 401, 403) or "AccessDenied" in head or "PermanentRedirect" in head:
        return "exists (private)"
    if status == 200:
        return "exists (public read?)"
    return None


def scan(resolver: dns.resolver.Resolver, brands: list[str], extra_names: list[str] | None = None,
         threads: int = 20, timeout: float = 8.0) -> dict[str, Any]:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    names = candidate_names(brands, extra_names)
    jobs: list[tuple[str, str, str]] = []
    for name in names:
        jobs.append(("AWS S3", name, f"https://s3.amazonaws.com/{name}/?max-keys=1"))
        jobs.append(("Google Cloud Storage", name, f"https://storage.googleapis.com/{name}/?maxResults=1"))
    for name in names[: 1 + 3 * 8]:  # Spaces: only the most likely names, across regions
        if "." not in name:
            jobs += [("DigitalOcean Spaces", name, f"https://{name}.{region}.digitaloceanspaces.com/?max-keys=1") for region in SPACES_REGIONS]

    referenced = {n.lower() for n in (extra_names or [])}

    def run(job: tuple[str, str, str]) -> dict[str, Any] | None:
        provider, name, url = job
        probed = _probe(session, url, timeout)
        if probed is None:
            return None
        state = _state(*probed)
        source = "referenced by the target" if name in referenced else "guessed from the brand"
        return {"provider": provider, "name": name, "url": url.split("?")[0], "state": state, "source": source} if state else None

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        found = [r for r in pool.map(run, jobs) if r]

    # Azure: storage account names are 3-24 lowercase alphanumerics; existence is visible in DNS.
    accounts = [n.replace("-", "") for n in names if 3 <= len(n.replace("-", "")) <= 24 and "." not in n]
    for account in dict.fromkeys(accounts):
        if query(resolver, f"{account}.blob.core.windows.net", "A").status != "OK":
            continue
        entry = {"provider": "Azure Blob", "name": account, "url": f"https://{account}.blob.core.windows.net/", "state": "exists (private)",
                 "source": "referenced by the target" if account in referenced else "guessed from the brand"}
        for container in AZURE_CONTAINERS:
            probed = _probe(session, f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults=1", timeout)
            if probed and probed[0] == 200 and "<EnumerationResults" in probed[1]:
                entry.update({"state": "PUBLIC LIST", "url": f"https://{account}.blob.core.windows.net/{container}"})
                break
        found.append(entry)
    return {"tested": len(names), "requests": len(jobs), "found": found}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    """Only buckets the target itself references are attributed to it; brand-name matches stay informational."""
    out = []
    found = data.get("found", [])
    for item in found:
        if item["state"] == "PUBLIC LIST" and item.get("source") == "referenced by the target":
            out.append({"severity": "HIGH", "title": f"Publicly listable {item['provider']} bucket referenced by the target: {item['name']}",
                        "detail": f"{item['url']} lists its objects anonymously. Nothing was downloaded."})
    guessed_public = [i for i in found if i["state"] == "PUBLIC LIST" and i.get("source") != "referenced by the target"]
    if guessed_public:
        out.append({"severity": "INFO", "title": f"{len(guessed_public)} publicly listable bucket(s) match brand-like names",
                    "detail": ", ".join(f"{i['provider']}:{i['name']}" for i in guessed_public[:6])
                    + ". Ownership is NOT verified: anyone can create these names. Check for target data before reporting."})
    referenced = [i for i in found if i.get("source") == "referenced by the target" and i["state"] != "PUBLIC LIST"]
    if referenced:
        out.append({"severity": "INFO", "title": f"{len(referenced)} bucket(s) referenced by the target exist and are private",
                    "detail": ", ".join(f"{i['provider']}:{i['name']}" for i in referenced[:6])})
    return out
