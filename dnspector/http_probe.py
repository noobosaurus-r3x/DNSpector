"""Light HTTP(S) probing of discovered hosts: redirects, titles, tech/WAF, security headers, CSP, cookies, TLS."""

from __future__ import annotations

import re
import socket
import ssl
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

from dnspector import web_extras

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 DNSpector/2.9"
MAX_BODY = 200_000
MAX_HOPS = 6

SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]
HEADER_LABELS = {"strict-transport-security": "HSTS", "content-security-policy": "CSP", "x-frame-options": "XFO",
                 "x-content-type-options": "XCTO", "referrer-policy": "Referrer", "permissions-policy": "Permissions"}

HEADER_TECH = [
    ("cf-ray", None, "Cloudflare"), ("x-amz-cf-id", None, "AWS CloudFront"), ("x-served-by", "cache-", "Fastly"),
    ("x-fastly-request-id", None, "Fastly"), ("x-akamai-transformed", None, "Akamai"), ("x-vercel-id", None, "Vercel"),
    ("x-nf-request-id", None, "Netlify"), ("x-github-request-id", None, "GitHub Pages"), ("x-azure-ref", None, "Azure Front Door"),
    ("x-sucuri-id", None, "Sucuri WAF"), ("x-iinfo", None, "Imperva WAF"), ("x-cdn", "incapsula", "Imperva WAF"),
    ("x-amz-request-id", None, "AWS S3"), ("x-goog-generation", None, "Google Cloud Storage"), ("x-shopify-stage", None, "Shopify"),
    ("x-wix-request-id", None, "Wix"), ("x-powered-by", "next.js", "Next.js"), ("x-powered-by", "express", "Express"),
    ("x-powered-by", "php", "PHP"), ("x-powered-by", "asp.net", "ASP.NET"), ("x-aspnet-version", None, "ASP.NET"),
    ("x-drupal-cache", None, "Drupal"), ("x-generator", "drupal", "Drupal"), ("x-litespeed-cache", None, "LiteSpeed"),
    ("x-kong-proxy-latency", None, "Kong"), ("x-envoy-upstream-service-time", None, "Envoy"), ("fly-request-id", None, "Fly.io"),
    ("x-render-origin-server", None, "Render"), ("x-railway-request-id", None, "Railway"), ("x-hubspot-correlation-id", None, "HubSpot"),
]
SERVER_TECH = [("cloudflare", "Cloudflare"), ("nginx", "nginx"), ("apache", "Apache"), ("microsoft-iis", "IIS"),
               ("amazons3", "AWS S3"), ("awselb", "AWS ELB"), ("gws", "Google"), ("gse", "Google"), ("envoy", "Envoy"),
               ("caddy", "Caddy"), ("openresty", "OpenResty"), ("litespeed", "LiteSpeed"), ("akamaighost", "Akamai"),
               ("vercel", "Vercel"), ("netlify", "Netlify"), ("github.com", "GitHub Pages"), ("kestrel", "Kestrel"),
               ("gunicorn", "Gunicorn"), ("uvicorn", "Uvicorn"), ("jetty", "Jetty"), ("tomcat", "Tomcat"), ("traefik", "Traefik")]
COOKIE_TECH = [("__cf_bm", "Cloudflare Bot Management"), ("cf_clearance", "Cloudflare"), ("CF_Authorization", "Cloudflare Access"),
               ("AWSALB", "AWS ALB"), ("AWSELB", "AWS ELB"), ("PHPSESSID", "PHP"), ("JSESSIONID", "Java"),
               ("ASP.NET_SessionId", "ASP.NET"), ("laravel_session", "Laravel"), ("csrftoken", "Django"),
               ("incap_ses", "Imperva WAF"), ("visid_incap", "Imperva WAF"), ("_shopify", "Shopify"), ("wp-settings", "WordPress")]
BODY_TECH = [(r"wp-content/|wp-includes/", "WordPress"), (r"data-wf-site=|webflow\.com", "Webflow"), (r"__NEXT_DATA__", "Next.js"),
             (r"__NUXT__|_nuxt/", "Nuxt"), (r"ng-version=", "Angular"), (r"cdn\.shopify\.com", "Shopify"),
             (r"static\.wixstatic\.com", "Wix"), (r"squarespace\.com", "Squarespace"), (r"Drupal\.settings|/sites/default/files", "Drupal"),
             (r"/_next/static", "Next.js"), (r"gatsby-", "Gatsby"), (r"js\.hs-scripts\.com|hs-sites", "HubSpot CMS"),
             (r"googletagmanager\.com", "Google Tag Manager"), (r"posthog", "PostHog"), (r"sentry", "Sentry"),
             (r"<meta[^>]+generator[^>]+Joomla", "Joomla"), (r"grafana", "Grafana"), (r"metabase", "Metabase"),
             (r"kibana", "Kibana"), (r"jenkins", "Jenkins"), (r"gitlab", "GitLab"), (r"swagger-ui|openapi", "Swagger / OpenAPI")]
INTERESTING_TITLES = [(r"index of /", "MEDIUM", "Directory listing"), (r"welcome to nginx|apache2 .*default page|iis windows server|test page for",
                       "LOW", "Default web server page"), (r"phpinfo\(\)", "HIGH", "phpinfo() exposed"),
                      (r"swagger ui|api documentation|redoc", "INFO", "API documentation exposed"),
                      (r"grafana|kibana|jenkins|metabase|gitlab|sonarqube|rabbitmq|airflow|portainer|argo ?cd|prometheus",
                       "INFO", "Admin / DevOps interface")]
SESSION_COOKIE = re.compile(r"sess|auth|token|sid$|^sid|jwt|login|remember|connect\.sid|_session", re.I)
NONPROD = re.compile(r"(^|[.-])(dev|develop|staging|stage|stg|preprod|pre-prod|preproduction|uat|qa|test|testing|sandbox|demo|int)([.-]|\d|$)")


def decode_body(raw: bytes, content_type: str) -> str:
    """Declared charset first (header, then <meta>), else UTF-8; requests' Latin-1 default garbles UTF-8 titles."""
    if not raw:
        return ""
    declared = re.search(r"charset=([\w-]+)", content_type, re.I)
    meta = re.search(rb"<meta[^>]+charset=[\"']?([\w-]+)", raw[:4096], re.I)
    for charset in ([declared.group(1)] if declared else []) + ([meta.group(1).decode()] if meta else []) + ["utf-8"]:
        try:
            return raw.decode(charset)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("latin-1")


def _title(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120] if match else ""


def _set_cookies(response: requests.Response) -> list[str]:
    raw = getattr(response.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    value = response.headers.get("Set-Cookie")
    return [value] if value else []


def parse_cookie(header: str, https: bool) -> dict[str, Any]:
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
    samesite = attrs.get("samesite", "").lower() or None
    issues = []
    if https and "secure" not in attrs:
        issues.append("no Secure")
    if "httponly" not in attrs:
        issues.append("no HttpOnly")
    if samesite in (None, "none"):
        issues.append("SameSite=None" if samesite == "none" else "no SameSite")
    if samesite == "none" and "secure" not in attrs:
        issues.append("SameSite=None without Secure (rejected by browsers)")
    return {"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs, "samesite": samesite,
            "domain": attrs.get("domain"), "issues": issues}


def analyze_csp(csp: str) -> list[dict[str, str]]:
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    issues: list[dict[str, str]] = []
    script = directives.get("script-src", directives.get("default-src"))
    script_name = "script-src" if "script-src" in directives else "default-src"
    if script is None:
        issues.append({"severity": "HIGH", "issue": "no script-src or default-src: scripts are unrestricted"})
    else:
        has_nonce = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script)
        if "'unsafe-inline'" in script and not has_nonce and "'strict-dynamic'" not in script:
            issues.append({"severity": "HIGH", "issue": f"{script_name} allows 'unsafe-inline'"})
        if "'unsafe-eval'" in script:
            issues.append({"severity": "MEDIUM", "issue": f"{script_name} allows 'unsafe-eval'"})
        for token in ("*", "https:", "http:", "data:", "blob:"):
            if token in script:
                issues.append({"severity": "HIGH" if token in ("*", "data:", "http:") else "MEDIUM",
                               "issue": f"{script_name} allows {token} sources"})
    if "object-src" not in directives and "'none'" not in directives.get("default-src", []):
        issues.append({"severity": "LOW", "issue": "object-src missing (plugins not restricted)"})
    if "base-uri" not in directives:
        issues.append({"severity": "LOW", "issue": "base-uri missing (<base> injection)"})
    if "frame-ancestors" not in directives:
        issues.append({"severity": "LOW", "issue": "frame-ancestors missing"})
    if "form-action" not in directives:
        issues.append({"severity": "LOW", "issue": "form-action missing"})
    for name, sources in directives.items():
        if name in ("connect-src", "img-src", "frame-src") and any(s.startswith("http:") or s == "http:" for s in sources):
            issues.append({"severity": "LOW", "issue": f"{name} allows unencrypted http: sources"})
    return issues


def grade(headers: dict[str, str], https: bool) -> tuple[str, dict[str, bool]]:
    present = {HEADER_LABELS[h]: h in headers for h in SECURITY_HEADERS}
    if not https:
        present["HSTS"] = False
    if not present["XFO"] and "frame-ancestors" in headers.get("content-security-policy", "").lower():
        present["XFO"] = True
    score = sum(present.values())
    return {6: "A", 5: "B", 4: "C", 3: "D"}.get(score, "F"), present


def tls_info(host: str, port: int = 443, timeout: float = 6.0) -> dict[str, Any] | None:
    """Grab the leaf certificate; validation errors are reported, not fatal.

    A slow handshake is not a missing TLS service: after a timeout, one more try with twice the time.
    """
    for wait in (timeout, timeout * 2):
        try:
            return _tls_info(host, port, wait)
        except TimeoutError:
            continue
    return None


def _tls_info(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    info: dict[str, Any] = {}
    context = ssl.create_default_context()
    der = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                info["protocol"] = tls.version()
                der = tls.getpeercert(binary_form=True)
                info["valid"] = True
    except ssl.SSLCertVerificationError as exc:
        info["valid"] = False
        info["error"] = exc.verify_message or str(exc)
    except TimeoutError:
        raise
    except (OSError, ssl.SSLError):
        return None  # no TLS service (refused, reset, handshake failure): not a certificate problem
    if der is None:
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        for _ in range(2):
            try:
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with insecure.wrap_socket(sock, server_hostname=host) as tls:
                        info["protocol"] = tls.version()
                        der = tls.getpeercert(binary_form=True)
                break
            except (OSError, ssl.SSLError):
                continue
        if der is None:
            return info or None
    if der:
        info.update(_parse_cert(der))
    return info


def _parse_cert(der: bytes) -> dict[str, Any]:
    try:
        from cryptography import x509  # type: ignore
        from cryptography.x509.oid import NameOID  # type: ignore
    except ImportError:
        return {}
    cert = x509.load_der_x509_certificate(der)

    def name_attr(name: Any, oid: Any) -> str:
        values = name.get_attributes_for_oid(oid)
        return values[0].value if values else ""

    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    issuer = name_attr(cert.issuer, NameOID.ORGANIZATION_NAME) or name_attr(cert.issuer, NameOID.COMMON_NAME)
    return {"subject_cn": name_attr(cert.subject, NameOID.COMMON_NAME), "subject_org": name_attr(cert.subject, NameOID.ORGANIZATION_NAME),
            "issuer": issuer,
            "not_after": not_after.isoformat(), "days_left": (not_after - datetime.now(timezone.utc)).days,
            "sans": sorted({s.lower() for s in sans})}


def _detect_tech(headers: dict[str, str], cookies: list[dict[str, Any]], body: str, final_url: str) -> list[str]:
    tech: list[str] = []

    def add(name: str) -> None:
        if name not in tech:
            tech.append(name)

    for header, needle, name in HEADER_TECH:
        value = headers.get(header)
        if value is not None and (needle is None or needle in value.lower()):
            add(name)
    server = headers.get("server", "").lower()
    for needle, name in SERVER_TECH:
        if needle in server:
            add(name)
    for cookie in cookies:
        for prefix, name in COOKIE_TECH:
            if cookie["name"].startswith(prefix):
                add(name)
    for pattern, name in BODY_TECH:
        if re.search(pattern, body, re.I):
            add(name)
    generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if generator:
        add(generator.group(1).strip()[:40])
    if urlsplit(final_url).hostname and urlsplit(final_url).hostname.endswith("cloudflareaccess.com"):
        add("Cloudflare Access")
    return tech


def _follow(session: requests.Session, url: str, timeout: float, cookies: list[dict[str, Any]]
            ) -> tuple[list[dict[str, Any]], requests.Response | None]:
    """Follow redirects by hand so every hop (and its cookies) is recorded."""
    chain: list[dict[str, Any]] = []
    for _ in range(MAX_HOPS):
        response = session.get(url, allow_redirects=False, timeout=(min(5.0, timeout), timeout), stream=True, verify=False)
        for raw_cookie in _set_cookies(response):
            cookies.append(parse_cookie(raw_cookie, url.startswith("https://")))
        chain.append({"url": url, "status": response.status_code, "server": response.headers.get("Server", "")})
        location = response.headers.get("Location")
        if response.is_redirect and location:
            response.close()
            url = urljoin(url, location)
            continue
        return chain, response
    return chain, None


def probe_host(host: str, domain: str, session: requests.Session, timeout: float = 8.0, with_tls: bool = True) -> dict[str, Any]:
    """HTTPS first (real security posture), then one plain-HTTP request to see whether it upgrades."""
    result: dict[str, Any] = {"host": host, "chain": []}
    cookies: list[dict[str, Any]] = []
    final: requests.Response | None = None
    errors: list[str] = []
    for start in (f"https://{host}/", f"http://{host}/"):
        try:
            chain, final = _follow(session, start, timeout, cookies)
        except requests.RequestException as exc:
            errors.append(f"{start.split(':')[0]}: {exc.__class__.__name__}")
            continue
        result["chain"] = chain
        if final is not None:
            break
    if final is None:
        result["error"] = "; ".join(errors) or "too many redirects"
        if with_tls and any(e.startswith("https") and "SSLError" in e for e in errors):  # TLS answered: show why it failed
            result["tls"] = tls_info(host, timeout=min(timeout, 6.0))
        return result

    raw = final.raw.read(MAX_BODY, decode_content=True) if final.raw else b""
    final.close()
    body = decode_body(raw, final.headers.get("Content-Type", ""))
    headers = {k.lower(): v for k, v in final.headers.items()}
    final_url = result["chain"][-1]["url"]
    final_host = urlsplit(final_url).hostname or ""
    https = final_url.startswith("https://")

    # Does plain HTTP upgrade to HTTPS?
    http_upgrade: bool | None = None
    if result["chain"][0]["url"].startswith("https://"):
        try:
            plain = session.get(f"http://{host}/", allow_redirects=False, timeout=(min(5.0, timeout), timeout), stream=True, verify=False)
            location = plain.headers.get("Location", "")
            http_upgrade = plain.is_redirect and location.startswith("https://")
            result["http_status"] = plain.status_code
            plain.close()
        except requests.RequestException:
            http_upgrade = None  # port 80 closed: nothing served in clear text
    else:
        http_upgrade = False

    result.update({
        "url": final_url, "status": final.status_code, "title": _title(body),
        "server": headers.get("server", ""), "content_length": len(raw),
        "tech": _detect_tech(headers, cookies, body, final_url),
        "https": https, "http_upgrade": http_upgrade,
        "offsite_redirect": final_host not in (host, f"www.{host}") and not final_host.endswith("." + domain)
                            and final_host != domain,
    })
    icon_tag = re.search(r"<link[^>]+rel=[\"'][^\"']*icon[^\"']*[\"'][^>]*>", body, re.I)
    if icon_tag:
        href = re.search(r"href=[\"']([^\"']+)", icon_tag.group(0))
        if href and not href.group(1).startswith("data:"):
            result["icon"] = urljoin(final_url, href.group(1))
    scripts = []
    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.I):
        if not src.startswith(("data:", "javascript:")):
            scripts.append(urljoin(final_url, src))
    result["scripts"] = list(dict.fromkeys(scripts))[:30]
    inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", body, re.I | re.S)
    if inline:
        result["inline_js"] = "\n".join(inline)[:200_000]  # analysed by -J, dropped before output
    result["grade"], result["headers"] = grade(headers, https)
    if "content-security-policy" in headers:
        result["csp"] = headers["content-security-policy"][:2000]
        result["csp_issues"] = analyze_csp(headers["content-security-policy"])
    elif "content-security-policy-report-only" in headers:
        result["csp_report_only"] = True
    if "access-control-allow-origin" in headers:
        result["cors"] = {"allow_origin": headers["access-control-allow-origin"],
                          "allow_credentials": headers.get("access-control-allow-credentials", "")}
    result["cookies"] = cookies
    result["auth_wall"] = ("Cloudflare Access" in result["tech"] or final.status_code in (401, 407)
                           or "www-authenticate" in headers)
    labels = host[: -len(domain)].rstrip(".") if host.endswith(domain) else host
    result["non_production"] = bool(NONPROD.search(labels))
    for pattern, severity, label in INTERESTING_TITLES:
        if re.search(pattern, result["title"], re.I):
            result["interesting"] = {"severity": severity, "label": label}
            break
    if with_tls and (https or any(c["url"].startswith("https://") for c in result["chain"]) or
                     any(e.startswith("https") and "SSLError" in e for e in errors)):
        result["tls"] = tls_info(host, timeout=min(timeout, 6.0))
    return result


def probe_all(hosts: list[str], domain: str, threads: int = 20, timeout: float = 8.0, limit: int = 0,
              extras: bool = True) -> dict[str, Any]:
    try:
        from urllib3.exceptions import InsecureRequestWarning

        warnings.simplefilter("ignore", InsecureRequestWarning)
    except ImportError:  # pragma: no cover
        pass
    selected = hosts[:limit] if limit > 0 else list(hosts)  # 0 = no limit
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
    adapter = requests.adapters.HTTPAdapter(pool_connections=threads, pool_maxsize=threads)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(selected) or 1))) as pool:
        rows = list(pool.map(lambda h: probe_host(h, domain, session, timeout), selected))
    known = set(hosts)
    new_names = sorted({san.lstrip("*.") for r in rows for san in (r.get("tls") or {}).get("sans", [])
                        if (san == domain or san.endswith("." + domain)) and san.lstrip("*.") not in known
                        and san.lstrip("*.") != domain})
    alive = [r for r in rows if "status" in r]
    data = {"hosts": rows, "probed": len(selected), "skipped": len(hosts) - len(selected), "alive": len(alive),
            "new_names_from_certs": new_names}
    if extras:
        origins: dict[str, str | None] = {}
        for r in alive:
            parts = urlsplit(r["url"])
            final_host = parts.hostname or ""
            if final_host == domain or final_host.endswith("." + domain):
                origins.setdefault(f"{parts.scheme}://{final_host}", r.get("icon"))
        if origins:
            data["extras"] = web_extras.collect(origins, domain, session, threads=min(threads, 10), timeout=timeout,
                                                known_hosts=set(hosts) | set(new_names))
    return data


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    rows = data.get("hosts", [])

    def hosts_of(predicate) -> list[str]:
        return [r["host"] for r in rows if predicate(r)]

    for r in rows:
        tls = r.get("tls") or {}
        if tls.get("days_left") is not None and tls["days_left"] < 0:
            out.append({"severity": "HIGH", "title": f"Expired TLS certificate on {r['host']}", "detail": f"expired {tls.get('not_after')}"})
        elif tls.get("days_left") is not None and tls["days_left"] < 14:
            out.append({"severity": "MEDIUM", "title": f"TLS certificate on {r['host']} expires in {tls['days_left']} days"})
        if tls and tls.get("valid") is False and not (tls.get("days_left") is not None and tls["days_left"] < 0):
            error = tls.get("error", "")
            if "local issuer" in error:
                out.append({"severity": "LOW", "title": f"Incomplete TLS certificate chain on {r['host']}",
                            "detail": "intermediate certificate not served; strict clients (curl, Python, Android) fail"})
            elif "self-signed" in error or "self signed" in error:
                out.append({"severity": "MEDIUM", "title": f"Self-signed TLS certificate on {r['host']}", "detail": error})
            elif "hostname" in error.lower() or "mismatch" in error.lower():
                out.append({"severity": "MEDIUM", "title": f"TLS certificate name mismatch on {r['host']}",
                            "detail": f"{error}; certificate CN {tls.get('subject_cn', '?')}"})
            else:
                out.append({"severity": "MEDIUM", "title": f"Invalid TLS certificate on {r['host']}", "detail": error})
        if r.get("interesting"):
            out.append({"severity": r["interesting"]["severity"], "title": f"{r['interesting']['label']}: {r['url']}",
                        "detail": f"title: {r.get('title', '')}"})
        cors = r.get("cors") or {}
        if cors.get("allow_origin") == "*" and cors.get("allow_credentials", "").lower() == "true":
            out.append({"severity": "LOW", "title": f"CORS wildcard with credentials on {r['host']}", "detail": "browsers block this combination, but it shows a misconfigured policy"})
    groups = [
        ("LOW", "non-production host(s) publicly reachable without an auth wall",
         lambda r: r.get("non_production") and r.get("status") and r["status"] < 400 and not r.get("auth_wall")),
        ("LOW", "host(s) without HTTPS", lambda r: r.get("status") and not r.get("https")),
        ("INFO", "host(s) answer on plain HTTP without redirecting to HTTPS",
         lambda r: r.get("https") and r.get("http_upgrade") is False),
        ("LOW", "host(s) with a CSP that allows inline or wildcard scripts",
         lambda r: any(i["severity"] == "HIGH" for i in r.get("csp_issues", []))),
        ("INFO", "host(s) behind Cloudflare Access / HTTP auth", lambda r: r.get("auth_wall")),
        ("INFO", "host(s) with security header grade F", lambda r: r.get("grade") == "F"),
        ("INFO", "host(s) set session-like cookies without Secure/HttpOnly/SameSite",
         lambda r: any(c["issues"] and SESSION_COOKIE.search(c["name"]) for c in r.get("cookies", []))),
    ]
    for severity, label, predicate in groups:
        matched = hosts_of(predicate)
        if matched:
            out.append({"severity": severity, "title": f"{len(matched)} {label}", "detail": ", ".join(matched[:8]) + (" ..." if len(matched) > 8 else "")})
    if data.get("new_names_from_certs"):
        names = data["new_names_from_certs"]
        out.append({"severity": "INFO", "title": f"{len(names)} new hostname(s) found in TLS certificates",
                    "detail": ", ".join(names[:8]) + (" ..." if len(names) > 8 else "")})
    return out
