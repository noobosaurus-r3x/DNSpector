"""DNS posture checks: wildcard, DNSSEC, nameserver health, open recursion, takeover hints."""

from __future__ import annotations

import ipaddress
import re
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename

from dnspector.email_security import Finding
from dnspector.resolver import query, random_label, raw_query, resolve_host_ips

# CNAME targets whose unclaimed resources are commonly takeover-able. Each entry is a
# suffix and a short hint on what to verify manually.
TAKEOVER_FINGERPRINTS: dict[str, str] = {
    "github.io": "GitHub Pages - check for 'There isn't a GitHub Pages site here'",
    "herokuapp.com": "Heroku - check for 'No such app'",
    "herokudns.com": "Heroku - check for 'No such app'",
    "azurewebsites.net": "Azure App Service - check NXDOMAIN / 'Web App - Unavailable'",
    "cloudapp.net": "Azure Cloud Service - check NXDOMAIN",
    "cloudapp.azure.com": "Azure - check NXDOMAIN",
    "trafficmanager.net": "Azure Traffic Manager - check NXDOMAIN",
    "blob.core.windows.net": "Azure Blob - check NXDOMAIN",
    "azureedge.net": "Azure CDN - check NXDOMAIN",
    "s3.amazonaws.com": "S3 - check for 'NoSuchBucket'",
    "s3-website": "S3 website - check for 'NoSuchBucket'",
    "elasticbeanstalk.com": "Elastic Beanstalk - check NXDOMAIN",
    "cloudfront.net": "CloudFront - check for 'Bad request' with missing distribution",
    "ghost.io": "Ghost - check for 'The thing you were looking for is no longer here'",
    "myshopify.com": "Shopify - check for 'Sorry, this shop is currently unavailable'",
    "pantheonsite.io": "Pantheon - check for '404 error unknown site'",
    "wordpress.com": "WordPress.com - check for 'Do you want to register'",
    "zendesk.com": "Zendesk - check for 'Help Center Closed'",
    "surge.sh": "Surge - check for 'project not found'",
    "bitbucket.io": "Bitbucket - check for 'Repository not found'",
    "readthedocs.io": "ReadTheDocs - check for unknown project",
    "helpjuice.com": "Helpjuice - check for 'We could not find what you're looking for'",
    "helpscoutdocs.com": "HelpScout - check for 'No settings were found'",
    "fastly.net": "Fastly - check for 'Fastly error: unknown domain'",
    "netlify.app": "Netlify - check for 'Not Found'",
    "uservoice.com": "UserVoice - check for 'This UserVoice subdomain is currently available'",
    "wixdns.net": "Wix - check for 'Error ConnectYourDomain'",
    "cargocollective.com": "Cargo - check for '404 Not Found'",
    "statuspage.io": "Statuspage - check for 'You are being redirected'",
    "unbouncepages.com": "Unbounce - check for 'The requested URL was not found'",
    "strikinglydns.com": "Strikingly - check for 'page not found'",
    "ngrok.io": "ngrok - tunnel names are reusable",
    "feedpress.me": "FeedPress - check for 'The feed has not been found'",
    "tumblr.com": "Tumblr - check for 'There's nothing here'",
    "webflow.io": "Webflow - check for 'The page you are looking for doesn't exist'",
    "freshdesk.com": "Freshdesk - check for 'Oops! You're lost'",
    "intercom.help": "Intercom - check for 'Uh oh. That page doesn't exist'",
    "launchrock.com": "LaunchRock - check for 'It looks like you may have taken a wrong turn'",
    "teamwork.com": "Teamwork - check for 'Oops - We didn't find your site'",
    "tictail.com": "Tictail - check for 'to target URL'",
    "smartling.com": "Smartling - check for 'Domain is not configured'",
    "acquia-test.co": "Acquia - check for 'The site you are looking for could not be found'",
    "simplebooklet.com": "Simplebooklet - check for 'We can't find this'",
    "getresponse.com": "GetResponse - check for 'With GetResponse Landing Pages'",
    "vendecommerce.com": "Vend - check for 'Looks like you've traveled too far'",
    "kinsta.cloud": "Kinsta - check for 'No Site For Domain'",
    "jetbrains.space": "JetBrains Space - check for 'is not a registered InCloud YouTrack'",
    "myjetbrains.com": "YouTrack InCloud - check for 'is not a registered InCloud YouTrack'",
    "hatenablog.com": "Hatena - check for '404 Blog is not found'",
    "ap-southeast-1.amazonaws.com": "AWS regional endpoint - verify resource exists",
    "awsglobalaccelerator.com": "AWS Global Accelerator - verify",
    "anima.app": "Anima - check for 'Missing Website'",
    "readme.io": "ReadMe - check for 'Project doesnt exist'",
    "canny.io": "Canny - check for 'Company Not Found'",
    "pagefreezer.com": "Pagefreezer - verify",
    "campaignmonitor.com": "Campaign Monitor - verify",
    "aftership.com": "AfterShip - check for 'Oops. The page you're looking for doesn't exist'",
    "agilecrm.com": "Agile CRM - check for 'Sorry, this page is no longer available'",
    "airee.ru": "Airee - verify",
    "bigcartel.com": "Big Cartel - check for 'Oops! We couldn't find that page'",
    "brightcovegallery.com": "Brightcove - verify",
    "gallery.video": "Brightcove - verify",
    "bcvp0rtal.com": "Brightcove - verify",
    "desk.com": "Desk - verify",
    "discourse.cloud": "Discourse - verify",
    "furyns.com": "Gemfury - check for '404: This page could not be found'",
    "hubspot.net": "HubSpot - verify",
    "sites.hubspot.net": "HubSpot - verify",
    "ipaper.io": "iPaper - verify",
    "landingi.com": "Landingi - verify",
    "lemlist.com": "lemlist - verify",
    "ningthemes.com": "Ning - verify",
    "pingdom.com": "Pingdom - verify",
    "shortcm.li": "Short.io - check for 'Link does not exist'",
    "sprintful.com": "Sprintful - verify",
    "surveysparrow.com": "SurveySparrow - verify",
    "tave.com": "Tave - verify",
    "thinkific.com": "Thinkific - verify",
    "uberflip.com": "Uberflip - check for 'Non-hub domain, The URL you've accessed does not provide a hub'",
    "uptimerobot.com": "UptimeRobot - verify",
    "worksites.net": "Worksites - check for 'Hello! Sorry, but the website you're looking for doesn't exist'",
    "clients.pingdom.com": "Pingdom - verify",
}


# Body fingerprints of unclaimed resources, adapted from the community "can-i-take-over-xyz" list.
# status: "vulnerable" = known to be claimable, "edge" = claimable only in some cases. Always verify manually.
TAKEOVER_SERVICES: list[tuple[str, str, str | None, bool, str]] = [  # suffix, service, body regex, NXDOMAIN claimable, status
    ("github.io", "GitHub Pages", r"There isn't a GitHub Pages site here", False, "vulnerable"),
    ("s3.amazonaws.com", "AWS S3", r"NoSuchBucket|The specified bucket does not exist", False, "vulnerable"),
    ("s3-website", "AWS S3 website", r"NoSuchBucket|The specified bucket does not exist", False, "vulnerable"),
    ("amazonaws.com", "AWS S3", r"<Code>NoSuchBucket</Code>", False, "vulnerable"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", None, True, "vulnerable"),
    ("azurewebsites.net", "Azure App Service", r"404 Web Site not found", True, "vulnerable"),
    ("cloudapp.net", "Azure Cloud Services", None, True, "vulnerable"),
    ("cloudapp.azure.com", "Azure VM", None, True, "vulnerable"),
    ("trafficmanager.net", "Azure Traffic Manager", None, True, "vulnerable"),
    ("blob.core.windows.net", "Azure Blob Storage", None, True, "vulnerable"),
    ("azureedge.net", "Azure CDN", None, True, "vulnerable"),
    ("azure-api.net", "Azure API Management", None, True, "vulnerable"),
    ("azurecontainer.io", "Azure Container Instances", None, True, "vulnerable"),
    ("herokuapp.com", "Heroku", r"No such app|There's nothing here, yet", False, "edge"),
    ("herokudns.com", "Heroku", r"No such app|There's nothing here, yet", False, "edge"),
    ("ghost.io", "Ghost", r"Domain error|Failed to resolve DNS path for this host|The thing you were looking for is no longer here", False, "vulnerable"),
    ("pantheonsite.io", "Pantheon", r"404 error unknown site", False, "vulnerable"),
    ("wordpress.com", "WordPress.com", r"Do you want to register", False, "vulnerable"),
    ("surge.sh", "Surge.sh", r"project not found", False, "vulnerable"),
    ("bitbucket.io", "Bitbucket", r"Repository not found", False, "vulnerable"),
    ("readthedocs.io", "Read the Docs", r"unknown to Read the Docs", False, "vulnerable"),
    ("helpjuice.com", "Helpjuice", r"We could not find what you're looking for", False, "vulnerable"),
    ("helpscoutdocs.com", "Help Scout", r"No settings were found for this company", False, "vulnerable"),
    ("uservoice.com", "UserVoice", r"This UserVoice subdomain is currently available", False, "vulnerable"),
    ("ngrok.io", "ngrok", r"Tunnel .* not found|ERR_NGROK_3200", False, "vulnerable"),
    ("ngrok-free.app", "ngrok", r"ERR_NGROK_3200", False, "vulnerable"),
    ("feedpress.me", "FeedPress", r"The feed has not been found", False, "vulnerable"),
    ("launchrock.com", "LaunchRock", r"It looks like you may have taken a wrong turn somewhere", False, "vulnerable"),
    ("myjetbrains.com", "JetBrains YouTrack", r"is not a registered InCloud YouTrack", False, "vulnerable"),
    ("hatenablog.com", "Hatena Blog", r"404 Blog is not found", False, "vulnerable"),
    ("readme.io", "ReadMe", r"Project doesnt exist\.\.\. yet!", False, "vulnerable"),
    ("canny.io", "Canny", r"Company Not Found|There is no such company", False, "vulnerable"),
    ("agilecrm.com", "Agile CRM", r"Sorry, this page is no longer available", False, "vulnerable"),
    ("furyns.com", "Gemfury", r"404: This page could not be found", False, "vulnerable"),
    ("shortcm.li", "Short.io", r"Link does not exist", False, "vulnerable"),
    ("uberflip.com", "Uberflip", r"The URL you've accessed does not provide a hub", False, "vulnerable"),
    ("worksites.net", "Worksites", r"Sorry, but the website you.{1,8}re looking for doesn.{1,8}t exist", False, "vulnerable"),
    ("surveysparrow.com", "SurveySparrow", r"Account not found", False, "vulnerable"),
    ("lemlist.com", "lemlist", r"Team with this subdomain not found", False, "vulnerable"),
    ("pingdom.com", "Pingdom", r"Sorry, couldn.t find the status page", False, "vulnerable"),
    ("createsend.com", "Campaign Monitor", r"Trying to access your account\?", False, "vulnerable"),
    ("smartjobboard.com", "SmartJobBoard", r"This job board website is either expired or its domain name is invalid", False, "vulnerable"),
    ("airee.ru", "Airee.ru", r"Ошибка 402", False, "vulnerable"),
    ("myshopify.com", "Shopify", r"Sorry, this shop is currently unavailable", False, "edge"),
    ("zendesk.com", "Zendesk", r"Help Center Closed", False, "edge"),
    ("fastly.net", "Fastly", r"Fastly error: unknown domain", False, "edge"),
    ("netlify.app", "Netlify", r"Not Found - Request ID", False, "edge"),
    ("netlify.com", "Netlify", r"Not Found - Request ID", False, "edge"),
    ("webflow.io", "Webflow", r"The page you are looking for doesn.t exist or has been moved", False, "edge"),
    ("tumblr.com", "Tumblr", r"Whatever you were looking for doesn't currently exist at this address", False, "edge"),
    ("kinsta.cloud", "Kinsta", r"No Site For Domain", False, "edge"),
    ("unbouncepages.com", "Unbounce", r"The requested URL was not found on this server", False, "edge"),
    ("strikinglydns.com", "Strikingly", r"PAGE NOT FOUND", False, "edge"),
    ("bigcartel.com", "Big Cartel", r"Oops! We couldn.{1,8}t find that page", False, "edge"),
    ("digitaloceanspaces.com", "DigitalOcean Spaces", r"NoSuchBucket", False, "edge"),
    ("tilda.ws", "Tilda", r"Please renew your subscription", False, "edge"),
    ("intercom.help", "Intercom", r"Uh oh\. That page doesn.t exist", False, "edge"),
]


def takeover_service(target: str) -> tuple[str, str, str | None, bool, str] | None:
    target = target.rstrip(".").lower()
    for entry in TAKEOVER_SERVICES:
        suffix = entry[0]
        if target == suffix or target.endswith("." + suffix) or (suffix == "s3-website" and suffix in target):
            return entry
    return None


def verify_takeover(host: str, info: dict[str, Any], timeout: float = 8.0) -> dict[str, Any] | None:
    """Confirm a takeover candidate: NXDOMAIN on a claimable service, or the service's 'unclaimed' page."""
    entry = takeover_service(info["target"])
    if entry is None:
        return None
    _suffix, service, pattern, nxdomain_claimable, status = entry
    verdict: dict[str, Any] = {"service": service, "status": status}
    if info.get("dangling") and nxdomain_claimable:
        verdict.update({"verdict": "likely", "evidence": f"{info['target']} is NXDOMAIN and {service} names can be re-registered"})
        return verdict
    if pattern is None:
        verdict["verdict"] = "not vulnerable"
        return verdict
    ips = resolve_host_ips(host, timeout)
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        verdict["verdict"] = "not checked"
        return verdict
    import requests  # local import: checks stays usable without network libraries in tests

    try:
        from urllib3.exceptions import InsecureRequestWarning

        warnings.simplefilter("ignore", InsecureRequestWarning)
    except ImportError:  # pragma: no cover
        pass
    for scheme in ("https", "http"):
        try:
            response = requests.get(f"{scheme}://{host}/", timeout=timeout, verify=False, allow_redirects=True,
                                    headers={"User-Agent": "Mozilla/5.0 DNSpector/2.8"}, stream=True)
            body = response.raw.read(150_000, decode_content=True).decode(errors="replace")
            response.close()
        except Exception:
            continue
        match = re.search(pattern, body, re.I)
        if match:
            verdict.update({"verdict": "fingerprint" if status == "vulnerable" else "edge case",
                            "evidence": f"{scheme}://{host}/ returned \"{match.group(0)[:80]}\""})
            return verdict
        verdict["verdict"] = "not vulnerable"
        return verdict
    verdict["verdict"] = "unreachable"
    return verdict


@dataclass
class NameserverHealth:
    name: str
    ips: list[str] = field(default_factory=list)
    reachable: bool = False
    authoritative: bool = False
    recursion_available: bool = False
    soa_serial: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [])}


@dataclass
class ChecksReport:
    domain: str
    wildcard: dict[str, Any] = field(default_factory=dict)
    dnssec: dict[str, Any] = field(default_factory=dict)
    nameservers: list[NameserverHealth] = field(default_factory=list)
    delegation: dict[str, Any] = field(default_factory=dict)
    reverse_dns: dict[str, list[str]] = field(default_factory=dict)
    cname_targets: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, title: str, detail: str = "") -> None:
        self.findings.append(Finding(severity, title, detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "wildcard": self.wildcard,
            "dnssec": self.dnssec,
            "nameservers": [ns.to_dict() for ns in self.nameservers],
            "delegation": self.delegation,
            "reverse_dns": self.reverse_dns,
            "cname_targets": self.cname_targets,
            "findings": [f.to_dict() for f in self.findings],
        }


def check_wildcard(resolver: dns.resolver.Resolver, report: ChecksReport) -> None:
    probes = [f"{random_label()}.{report.domain}" for _ in range(2)]
    answers = [query(resolver, probe, "A") for probe in probes]
    hits = [a for a in answers if a.records]
    report.wildcard = {"probes": probes, "detected": bool(hits), "answers": sorted({r for a in hits for r in a.records})}
    if hits:
        report.add("INFO", "Wildcard DNS detected", f"Random subdomains resolve to {', '.join(report.wildcard['answers'])}; brute-force results need filtering.")


DEPRECATED_ALGORITHMS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 12: "ECC-GOST"}


def signature_validity(resolver: dns.resolver.Resolver, domain: str, timeout: float = 5.0) -> dict[str, Any] | None:
    """RRSIG over the apex SOA, asked straight to an authoritative server."""
    import time as _time

    for ns in query(resolver, domain, "NS").records[:2]:
        for ip in resolve_host_ips(ns.rstrip("."), timeout)[:1]:
            request = dns.message.make_query(domain, "SOA", want_dnssec=True)
            request.flags &= ~dns.flags.RD
            try:
                response = dns.query.udp(request, ip, timeout=timeout)
            except (dns.exception.DNSException, OSError):
                continue
            for rrset in response.answer:
                if rrset.rdtype == dns.rdatatype.RRSIG:
                    sig = rrset[0]
                    now = _time.time()
                    return {"algorithm": int(sig.algorithm), "inception": int(sig.inception), "expiration": int(sig.expiration),
                            "window_hours": round((sig.expiration - sig.inception) / 3600, 1),
                            "remaining_hours": round((sig.expiration - now) / 3600, 1)}
    return None


def check_dnssec(resolver: dns.resolver.Resolver, report: ChecksReport) -> None:
    ds = query(resolver, report.domain, "DS")
    dnskey = query(resolver, report.domain, "DNSKEY")
    report.dnssec = {"ds_at_parent": ds.records, "dnskey": dnskey.records, "signed": bool(ds.records and dnskey.records)}
    algorithms = sorted({int(r.split()[2]) for r in dnskey.records if len(r.split()) > 2 and r.split()[2].isdigit()})
    report.dnssec["algorithms"] = algorithms
    for alg in algorithms:
        if alg in DEPRECATED_ALGORITHMS:
            report.add("LOW", f"Deprecated DNSSEC algorithm {alg} ({DEPRECATED_ALGORITHMS[alg]})",
                       "RFC 8624 says not to sign with it; move to ECDSAP256SHA256 (13) or Ed25519 (15).")
    digests = {r.split()[2] for r in ds.records if len(r.split()) > 3}
    if digests and digests <= {"1"}:
        report.add("LOW", "DS record uses only a SHA-1 digest", "Publish a SHA-256 (type 2) DS record.")
    if dnskey.records:
        validity = signature_validity(resolver, report.domain)
        if validity:
            report.dnssec["signature"] = validity
            if validity["remaining_hours"] < 0:
                report.add("HIGH", "DNSSEC signatures have expired", "Validating resolvers return SERVFAIL for the whole domain.")
            elif validity["window_hours"] >= 168 and validity["remaining_hours"] < 72:
                report.add("MEDIUM", f"DNSSEC signatures expire in {validity['remaining_hours']:.0f} hours",
                           "Re-signing may be broken; validating resolvers will fail once they expire.")
    if ds.records and dnskey.records:
        report.add("INFO", "DNSSEC enabled (DS at parent + DNSKEY in zone)")
    elif dnskey.records and not ds.records:
        report.add("LOW", "DNSKEY published but no DS at parent", "Zone is signed but the chain of trust is broken; validators treat it as unsigned.")
    elif ds.records and not dnskey.records:
        report.add("HIGH", "DS at parent but no DNSKEY in zone", "Validating resolvers return SERVFAIL for the whole domain.")
    else:
        report.add("LOW", "DNSSEC not enabled", "Responses can be spoofed by cache poisoning; informational for most programs.")


def _probe_nameserver(domain: str, ns: str, timeout: float) -> NameserverHealth:
    health = NameserverHealth(name=ns)
    health.ips = resolve_host_ips(ns, timeout)
    if not health.ips:
        health.error = "nameserver hostname does not resolve"
        return health
    ip = health.ips[0]
    try:
        response = raw_query(ip, domain, "SOA", timeout=timeout, recurse=False)
    except dns.exception.Timeout:
        health.error = "timeout"
        return health
    except (dns.exception.DNSException, OSError) as exc:
        health.error = str(exc) or exc.__class__.__name__
        return health
    health.reachable = True
    health.authoritative = bool(response.flags & dns.flags.AA)
    health.recursion_available = bool(response.flags & dns.flags.RA)
    if response.rcode() != dns.rcode.NOERROR:
        health.error = dns.rcode.to_text(response.rcode())
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.SOA:
            health.soa_serial = rrset[0].serial
    if health.recursion_available:
        # Confirm open recursion with a real recursive query for an unrelated name.
        try:
            probe = raw_query(ip, "www.google.com", "A", timeout=timeout, recurse=True)
            health.recursion_available = bool(probe.answer) and bool(probe.flags & dns.flags.RA)
        except (dns.exception.DNSException, OSError):
            health.recursion_available = False
    return health


def check_nameservers(resolver: dns.resolver.Resolver, report: ChecksReport, timeout: float) -> None:
    child_ns = sorted(ns.rstrip(".").lower() for ns in query(resolver, report.domain, "NS").records)
    if not child_ns:
        report.add("HIGH", "No NS records returned for domain")
        return
    with ThreadPoolExecutor(max_workers=min(8, len(child_ns))) as pool:
        report.nameservers = list(pool.map(lambda ns: _probe_nameserver(report.domain, ns, timeout), child_ns))

    # Parent delegation vs child NS set.
    parent_ns: list[str] = []
    labels = report.domain.split(".")
    if len(labels) > 1:
        parent = ".".join(labels[1:])
        parent_servers = [ns.rstrip(".") for ns in query(resolver, parent, "NS").records]
        for pns in parent_servers[:3]:
            for ip in resolve_host_ips(pns, timeout)[:1]:
                try:
                    response = raw_query(ip, report.domain, "NS", timeout=timeout, recurse=False)
                except (dns.exception.DNSException, OSError):
                    continue
                for section in (response.authority, response.answer):
                    for rrset in section:
                        if rrset.rdtype == dns.rdatatype.NS:
                            parent_ns = sorted(r.target.to_text().rstrip(".").lower() for r in rrset)
                if parent_ns:
                    break
            if parent_ns:
                break
    report.delegation = {"child_ns": child_ns, "parent_ns": parent_ns}
    if parent_ns and set(parent_ns) != set(child_ns):
        only_parent = sorted(set(parent_ns) - set(child_ns))
        only_child = sorted(set(child_ns) - set(parent_ns))
        detail = []
        if only_parent:
            detail.append(f"only at parent: {', '.join(only_parent)}")
        if only_child:
            detail.append(f"only in zone: {', '.join(only_child)}")
        report.add("LOW", "Parent and child NS sets differ", "; ".join(detail))

    if len(child_ns) < 2:
        report.add("LOW", "Single nameserver", "RFC 2182 recommends at least two geographically separate nameservers.")

    serials = {ns.soa_serial for ns in report.nameservers if ns.soa_serial is not None}
    if len(serials) > 1:
        report.add("LOW", "SOA serial mismatch between nameservers", f"serials: {sorted(serials)} - possible stale secondary.")
    for ns in report.nameservers:
        if not ns.ips:
            report.add("HIGH", f"Nameserver {ns.name} does not resolve", "Lame delegation; if the NS domain is unregistered it can be taken over.")
        elif not ns.reachable:
            report.add("MEDIUM", f"Nameserver {ns.name} unreachable ({ns.error})")
        elif not ns.authoritative:
            report.add("MEDIUM", f"Nameserver {ns.name} is not authoritative for the zone", "Lame delegation.")
        if ns.recursion_available:
            report.add("MEDIUM", f"Nameserver {ns.name} is an open resolver", "Authoritative servers should not answer recursive queries (amplification/cache poisoning).")


def check_reverse_dns(resolver: dns.resolver.Resolver, report: ChecksReport) -> None:
    ips = query(resolver, report.domain, "A").records + query(resolver, report.domain, "AAAA").records
    for ip in ips:
        try:
            rev = dns.reversename.from_address(ip)
        except dns.exception.DNSException:
            continue
        ptr = query(resolver, rev.to_text(), "PTR")
        report.reverse_dns[ip] = [r.rstrip(".") for r in ptr.records]


def classify_cname_target(resolver: dns.resolver.Resolver, host: str, target: str) -> dict[str, Any]:
    target = target.rstrip(".").lower()
    info: dict[str, Any] = {"target": target}
    probe = query(resolver, target, "A")
    info["target_status"] = probe.status
    service = next((hint for suffix, hint in TAKEOVER_FINGERPRINTS.items() if target == suffix or target.endswith("." + suffix) or suffix in target), None)
    if service:
        info["service_hint"] = service
    if probe.status == "NXDOMAIN":
        info["dangling"] = True
    return info


def check_cname_takeover(resolver: dns.resolver.Resolver, report: ChecksReport, extra_hosts: dict[str, str] | None = None,
                         verify: bool = True, timeout: float = 8.0) -> None:
    """Inspect CNAME targets of the apex, www and any supplied host->cname map."""
    candidates: dict[str, str] = {}
    for host in (report.domain, f"www.{report.domain}"):
        result = query(resolver, host, "CNAME")
        if result.records:
            candidates[host] = result.records[0]
    if extra_hosts:
        candidates.update(extra_hosts)
    for host, target in candidates.items():
        info = classify_cname_target(resolver, host, target)
        report.cname_targets[host] = info
        if verify:
            takeover = verify_takeover(host, info, timeout)
            if takeover:
                info["takeover"] = takeover
                if takeover.get("verdict") in ("likely", "fingerprint"):
                    report.add("HIGH", f"Subdomain takeover candidate: {host} -> {info['target']} ({takeover['service']})",
                               f"{takeover.get('evidence', '')}. Verify manually before reporting.")
                    continue
                if takeover.get("verdict") == "edge case":
                    report.add("MEDIUM", f"Possible subdomain takeover (edge case): {host} -> {info['target']} ({takeover['service']})",
                               f"{takeover.get('evidence', '')}. Claiming depends on the provider's current rules.")
                    continue
        if info.get("dangling"):
            report.add("HIGH", f"Dangling CNAME: {host} -> {info['target']}", info.get("service_hint", "Target is NXDOMAIN; verify whether the resource can be claimed."))
        elif info.get("service_hint"):
            report.add("INFO", f"{host} -> {info['target']} (third-party service)", info["service_hint"])


def run_checks(resolver: dns.resolver.Resolver, domain: str, timeout: float = 5.0,
               extra_cnames: dict[str, str] | None = None, verify_takeovers: bool = True) -> ChecksReport:
    report = ChecksReport(domain=domain)
    check_wildcard(resolver, report)
    check_dnssec(resolver, report)
    check_nameservers(resolver, report, timeout)
    check_reverse_dns(resolver, report)
    check_cname_takeover(resolver, report, extra_cnames, verify=verify_takeovers, timeout=max(timeout, 8.0))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    report.findings.sort(key=lambda f: order.get(f.severity, 9))
    return report
