"""Archived URLs from the Wayback Machine: sensitive files, admin paths, API endpoints and parameters."""

from __future__ import annotations

import re
import time
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import requests

SENSITIVE_EXT = re.compile(r"\.(env|bak|backup|old|orig|save|swp|sql|sqlite|db|dump|zip|tar|tgz|gz|7z|rar|log|conf|config|cfg|ini|"
                           r"ya?ml|key|pem|p12|pfx|crt|csv|xlsx?|docx?|pdf|ps1|sh|git|svn|htpasswd|DS_Store)$", re.I)
SENSITIVE_PATH = re.compile(r"/(\.git|\.svn|\.env|wp-config|phpinfo|server-status|\.well-known/openid|backup|dump)", re.I)
ADMIN_PATH = re.compile(r"/(admin|administrator|wp-admin|wp-login|phpmyadmin|adminer|manager|dashboard|console|cpanel|"
                        r"jenkins|grafana|kibana|actuator|swagger|api-docs|graphql|graphiql|debug|internal|staff)(/|$|\?|\.)", re.I)
API_PATH = re.compile(r"/(api|rest|v[0-9]+|graphql|rpc|ws|json)(/|$)", re.I)
INTERESTING_PARAMS = {"redirect", "redirect_uri", "redirect_url", "url", "uri", "next", "return", "returnurl", "return_to",
                      "continue", "dest", "destination", "callback", "cb", "jsonp", "file", "filename", "path", "dir", "page",
                      "template", "include", "doc", "document", "folder", "cmd", "exec", "command", "query", "q", "search",
                      "id", "user", "uid", "email", "token", "key", "api_key", "apikey", "secret", "password", "debug", "lang"}


def fetch(domain: str, timeout: float = 40.0, limit: int = 30000) -> list[list[str]] | None:
    params = {"url": f"*.{domain}/*", "output": "json", "fl": "original,statuscode,mimetype", "collapse": "urlkey", "limit": str(limit)}
    headers = {"User-Agent": "Mozilla/5.0 (compatible; DNSpector/2.3; +https://github.com/noobosaurus-r3x/DNSpector)"}
    for attempt in range(2):
        try:
            response = requests.get("https://web.archive.org/cdx/search/cdx", params=params, headers=headers, timeout=timeout)
            if response.status_code in (429, 502, 503, 504):
                time.sleep(5)
                continue
            response.raise_for_status()
            rows = response.json()
            return rows[1:] if rows and rows[0] and rows[0][0] == "original" else rows
        except (requests.RequestException, ValueError):
            if attempt:
                return None
            time.sleep(5)
    return None


def analyze(rows: list[list[str]], domain: str, known_hosts: set[str]) -> dict[str, Any]:
    sensitive, admin, api, hosts = [], [], set(), set()
    params: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    for row in rows:
        url = row[0]
        status = row[1] if len(row) > 1 else ""
        statuses[status] += 1
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if host and (host == domain or host.endswith("." + domain)):
            hosts.add(host)
        path = parts.path or "/"
        if SENSITIVE_EXT.search(path) or SENSITIVE_PATH.search(path):
            sensitive.append({"url": url, "status": status})
        elif ADMIN_PATH.search(path):
            admin.append({"url": url, "status": status})
        if API_PATH.search(path):
            api.add(f"{host}{re.sub(r'/[0-9]+(?=/|$)', '/{id}', path)}")
        for key, _ in parse_qsl(parts.query, keep_blank_values=True):
            params[key.lower()[:40]] += 1
    interesting = {k: v for k, v in params.items() if k in INTERESTING_PARAMS}
    return {
        "urls": len(rows), "statuses": dict(statuses.most_common(6)),
        "sensitive": sensitive[:300], "admin": admin[:200], "api_endpoints": sorted(api)[:300],
        "params": dict(params.most_common(60)), "interesting_params": dict(sorted(interesting.items(), key=lambda kv: -kv[1])),
        "new_hosts": sorted(hosts - known_hosts - {domain}),
    }


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    if data.get("sensitive"):
        out.append({"severity": "INFO", "title": f"{len(data['sensitive'])} archived URL(s) point to sensitive-looking files",
                    "detail": ", ".join(u["url"] for u in data["sensitive"][:5]) + " (archived copies; check whether they are still served)"})
    if data.get("admin"):
        out.append({"severity": "INFO", "title": f"{len(data['admin'])} archived admin / debug URL(s)", "detail": ", ".join(u["url"] for u in data["admin"][:5])})
    if data.get("interesting_params"):
        out.append({"severity": "INFO", "title": f"{len(data['interesting_params'])} interesting parameter name(s) in archived URLs",
                    "detail": ", ".join(f"{k} ({v})" for k, v in list(data["interesting_params"].items())[:10])})
    if data.get("new_hosts"):
        out.append({"severity": "INFO", "title": f"{len(data['new_hosts'])} new hostname(s) in archived URLs", "detail": ", ".join(data["new_hosts"][:8])})
    return out
