"""Cloud tenant and SaaS footprint: Microsoft 365 / Entra ID, SharePoint, Okta, Atlassian, Slack, Zendesk, Firebase..."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver
import requests

from dnspector.resolver import query

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
TWO_LEVEL_SUFFIXES = {"co", "com", "net", "org", "gov", "ac", "edu", "gouv", "asso", "ltd", "plc", "or", "ne", "go"}


def brand_candidates(domain: str) -> list[str]:
    labels = domain.split(".")
    if len(labels) >= 3 and labels[-2] in TWO_LEVEL_SUFFIXES and len(labels[-1]) == 2:
        brand = labels[-3]
    else:
        brand = labels[-2] if len(labels) >= 2 else labels[0]
    out = [brand]
    if "-" in brand:
        out.append(brand.replace("-", ""))
    return out


def microsoft(domain: str, session: requests.Session, timeout: float) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        realm = session.get("https://login.microsoftonline.com/getuserrealm.srf",
                            params={"login": f"nobody@{domain}", "json": "1"}, timeout=timeout).json()
    except (requests.RequestException, ValueError):
        return {"error": "getuserrealm unreachable"}
    namespace = realm.get("NameSpaceType", "Unknown")
    info["namespace"] = namespace
    if namespace == "Unknown":
        return info
    info["brand"] = realm.get("FederationBrandName")
    info["cloud"] = realm.get("CloudInstanceName")
    if realm.get("AuthURL"):
        auth_host = re.sub(r"^https?://([^/]+).*", r"\1", realm["AuthURL"])
        info["federation_url"] = realm["AuthURL"].split("?")[0]
        info["federation_host"] = auth_host
    try:
        oidc = session.get(f"https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration", timeout=timeout)
        if oidc.ok:
            data = oidc.json()
            match = re.search(r"/([0-9a-f-]{36})/", data.get("issuer", ""))
            if match:
                info["tenant_id"] = match.group(1)
            info["tenant_region"] = data.get("tenant_region_scope")
    except (requests.RequestException, ValueError):
        pass
    return info


def _dns_exists(resolver: dns.resolver.Resolver, name: str) -> bool:
    status = query(resolver, name, "A").status
    return status in ("OK", "NOERROR")


# (platform, url template, predicate on response, meaning). Fingerprints checked against real and random tenants.
HTTP_PROBES = [
    ("Okta", "https://{}.okta.com/", lambda r, h: r.status_code in (301, 302) and h in r.headers.get("Location", ""), "SSO tenant"),
    ("Atlassian", "https://{}.atlassian.net/", lambda r, h: r.status_code in (301, 302, 200) and "Page Unavailable" not in r.text[:20000], "Jira / Confluence cloud"),
    ("Slack", "https://{}.slack.com/", lambda r, h: r.status_code in (200, 301, 302, 403), "workspace"),
    ("Zendesk", "https://{}.zendesk.com/", lambda r, h: r.status_code in (200, 301, 302) and "help-center-closed" not in r.headers.get("Location", ""), "help center"),
    ("Freshdesk", "https://{}.freshdesk.com/", lambda r, h: r.status_code in (200, 301, 302), "help desk"),
]
DNS_PROBES = [
    ("Microsoft 365 tenant", "{}.onmicrosoft.com", "default tenant domain"),
    ("SharePoint", "{}.sharepoint.com", "SharePoint Online"),
    ("OneDrive", "{}-my.sharepoint.com", "OneDrive for Business"),
    ("ServiceNow", "{}.service-now.com", "ITSM instance"),
    ("Salesforce", "{}.my.salesforce.com", "Salesforce org"),
    ("Webex", "{}.webex.com", "Webex site"),
    ("Zoom", "{}.zoom.us", "Zoom vanity URL"),
]


def firebase(project: str, session: requests.Session, timeout: float) -> dict[str, Any]:
    """Check whether a Firebase project's Realtime Database / Storage is world-readable. Never stores content."""
    out: dict[str, Any] = {"project": project, "database": {}, "storage": {}}
    for url in (f"https://{project}.firebaseio.com/.json?shallow=true",
                f"https://{project}-default-rtdb.firebaseio.com/.json?shallow=true"):
        try:
            r = session.get(url, timeout=timeout, stream=True)
            status = r.status_code
            r.close()
        except requests.RequestException:
            continue
        state = {200: "PUBLIC READ", 401: "locked", 403: "locked", 423: "disabled"}.get(status, "absent" if status == 404 else f"HTTP {status}")
        out["database"][url.split("/.json")[0]] = state
    for bucket in (f"{project}.appspot.com", f"{project}.firebasestorage.app"):
        try:
            r = session.get(f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o?maxResults=1", timeout=timeout, stream=True)
            status = r.status_code
            r.close()
        except requests.RequestException:
            continue
        out["storage"][bucket] = {200: "PUBLIC LIST", 400: "locked", 401: "locked", 403: "locked"}.get(status, "absent" if status == 404 else f"HTTP {status}")
    return out


def discover(resolver: dns.resolver.Resolver, domain: str, firebase_projects: list[str] | None = None,
             timeout: float = 10.0) -> dict[str, Any]:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    brands = brand_candidates(domain)
    result: dict[str, Any] = {"brands": brands, "microsoft": microsoft(domain, session, timeout), "saas": []}

    def dns_probe(item: tuple[str, str, str, str]) -> dict[str, Any] | None:
        platform, template, meaning, brand = item
        name = template.format(brand)
        return {"platform": platform, "url": name, "meaning": meaning, "method": "dns"} if _dns_exists(resolver, name) else None

    def http_probe(item: tuple[str, str, Any, str, str]) -> dict[str, Any] | None:
        platform, template, predicate, meaning, brand = item
        url = template.format(brand)
        host = url.split("/")[2]
        try:
            r = session.get(url, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            return None
        if r.status_code == 429:
            return {"platform": platform, "url": url, "meaning": meaning, "method": "http", "unconfirmed": "rate limited"}
        return {"platform": platform, "url": url, "meaning": meaning, "method": "http"} if predicate(r, host) else None

    jobs_dns = [(p, t, m, b) for b in brands for p, t, m in DNS_PROBES]
    jobs_http = [(p, t, f, m, b) for b in brands for p, t, f, m in HTTP_PROBES]
    with ThreadPoolExecutor(max_workers=12) as pool:
        found = list(pool.map(dns_probe, jobs_dns)) + list(pool.map(http_probe, jobs_http))
    result["saas"] = [f for f in found if f]
    if firebase_projects:
        with ThreadPoolExecutor(max_workers=4) as pool:
            result["firebase"] = list(pool.map(lambda p: firebase(p, session, timeout), firebase_projects))
    return result


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    ms = data.get("microsoft") or {}
    if ms.get("namespace") in ("Managed", "Federated"):
        detail = f"tenant {ms.get('tenant_id', '?')} ({ms.get('tenant_region', '?')}), {ms['namespace'].lower()} authentication"
        out.append({"severity": "INFO", "title": "Domain is registered in a Microsoft Entra ID tenant", "detail": detail})
    if ms.get("federation_host") and "microsoftonline" not in ms["federation_host"]:
        out.append({"severity": "INFO", "title": f"Federated sign-in via {ms['federation_host']}",
                    "detail": "on-premises identity provider (ADFS/third party) reachable from the internet"})
    for fb in data.get("firebase", []):
        for url, state in fb["database"].items():
            if state == "PUBLIC READ":
                out.append({"severity": "HIGH", "title": f"Firebase Realtime Database is world-readable: {url}",
                            "detail": "anyone can read the database; contents were not downloaded"})
        for bucket, state in fb["storage"].items():
            if state == "PUBLIC LIST":
                out.append({"severity": "MEDIUM", "title": f"Firebase Storage bucket is listable: {bucket}",
                            "detail": "object names can be enumerated; check object permissions manually"})
    tenants = [s for s in data.get("saas", []) if not s.get("unconfirmed")]
    if tenants:
        out.append({"severity": "INFO", "title": f"{len(tenants)} probable SaaS tenant(s) named after the brand",
                    "detail": ", ".join(s["url"] for s in tenants[:8]) + " (name-based guess, verify ownership)"})
    return out
