"""SPF / DMARC / DKIM / MTA-STS / BIMI posture analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import dns.resolver

from dnspector.intel import rsa_key_bits
from dnspector.resolver import query, random_label, txt_strings

COMMON_DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1", "k2", "k3", "dkim", "mail", "s1", "s2",
    "mandrill", "mxvault", "zendesk1", "zendesk2", "smtp", "sendgrid", "amazonses", "pm", "protonmail",
    "mimecast", "everlytickey1", "everlytickey2", "sig1", "litesrv", "cm", "ctct1", "ctct2", "hs1", "hs2",
]

SPF_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists", "redirect")


@dataclass
class Finding:
    severity: str
    title: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "title": self.title, "detail": self.detail}


@dataclass
class EmailReport:
    domain: str
    mx: list[str] = field(default_factory=list)
    spf: str | None = None
    spf_records: list[str] = field(default_factory=list)
    spf_lookups: int = 0
    dmarc: str | None = None
    dmarc_tags: dict[str, str] = field(default_factory=dict)
    dkim_selectors: dict[str, str] = field(default_factory=dict)
    mta_sts: str | None = None
    tls_rpt: str | None = None
    bimi: str | None = None
    mta_sts_policy: dict[str, Any] = field(default_factory=dict)
    tlsa: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, title: str, detail: str = "") -> None:
        self.findings.append(Finding(severity, title, detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "mx": self.mx,
            "spf": self.spf,
            "spf_dns_lookups": self.spf_lookups,
            "dmarc": self.dmarc,
            "dmarc_tags": self.dmarc_tags,
            "dkim_selectors": self.dkim_selectors,
            "mta_sts": self.mta_sts,
            "tls_rpt": self.tls_rpt,
            "bimi": self.bimi,
            "mta_sts_policy": self.mta_sts_policy,
            "tlsa": self.tlsa,
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_tags(record: str) -> dict[str, str]:
    """Parse ``k=v; k2=v2`` style records (DMARC, DKIM, BIMI, MTA-STS)."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def count_spf_lookups(resolver: dns.resolver.Resolver, spf: str, depth: int = 0, seen: set[str] | None = None) -> int:
    """Count mechanisms that trigger DNS lookups, following include/redirect (RFC 7208 limit: 10)."""
    seen = seen if seen is not None else set()
    if depth > 10:
        return 0
    count = 0
    for term in spf.split()[1:]:
        term_clean = term.lstrip("+-~?")
        mech, _, arg = term_clean.partition(":")
        if "=" in mech:  # modifier such as redirect=
            mech, _, arg = term_clean.partition("=")
        mech = mech.lower().split("/")[0]
        if mech in SPF_LOOKUP_MECHANISMS:
            count += 1
            if mech in ("include", "redirect") and arg and arg not in seen:
                seen.add(arg)
                included = find_spf(resolver, arg)
                if included:
                    count += count_spf_lookups(resolver, included, depth + 1, seen)
    return count


def find_spf(resolver: dns.resolver.Resolver, domain: str) -> str | None:
    for record in txt_strings(query(resolver, domain, "TXT").records):
        if record.lower().startswith("v=spf1"):
            return record
    return None


def analyze_spf(resolver: dns.resolver.Resolver, report: EmailReport) -> None:
    records = [r for r in txt_strings(query(resolver, report.domain, "TXT").records) if r.lower().startswith("v=spf1")]
    report.spf_records = records
    if not records:
        report.add("MEDIUM", "No SPF record", "Envelope sender can be spoofed; impact depends on DMARC. Often out of scope alone in bug bounty programs.")
        return
    if len(records) > 1:
        report.add("HIGH", "Multiple SPF records", "RFC 7208 requires exactly one; receivers treat this as PermError (no protection).")
    spf = records[0]
    report.spf = spf
    terms = spf.split()
    all_mech = next((t for t in terms if t.lstrip("+-~?").lower() == "all"), None)
    if all_mech is None:
        redirect = next((t for t in terms if t.lower().startswith("redirect=")), None)
        if not redirect:
            report.add("MEDIUM", "SPF has no 'all' mechanism", "Unlisted senders get a Neutral result, so SPF is effectively ineffective.")
    elif all_mech.startswith("+") or all_mech == "all":
        report.add("HIGH", "SPF uses +all", "Explicitly authorises every host on the internet to send as this domain.")
    elif all_mech.startswith("?"):
        report.add("MEDIUM", "SPF uses ?all (neutral)", "Neutral result offers no protection against spoofing.")
    elif all_mech.startswith("~"):
        report.add("LOW", "SPF uses ~all (softfail)", "Acceptable when DMARC is enforced; otherwise spoofed mail is often still delivered.")
    if any(t.lstrip("+-~?").lower().startswith("ptr") for t in terms):
        report.add("LOW", "SPF uses deprecated ptr mechanism", "Slow, unreliable and discouraged by RFC 7208.")
    report.spf_lookups = count_spf_lookups(resolver, spf)
    if report.spf_lookups > 10:
        report.add("HIGH", f"SPF exceeds 10 DNS lookups ({report.spf_lookups})", "Receivers return PermError, which disables SPF entirely.")
    elif report.spf_lookups >= 8:
        report.add("INFO", f"SPF close to the 10-lookup limit ({report.spf_lookups})")


def analyze_dmarc(resolver: dns.resolver.Resolver, report: EmailReport) -> None:
    result = query(resolver, f"_dmarc.{report.domain}", "TXT")
    records = [r for r in txt_strings(result.records) if r.lower().startswith("v=dmarc1")]
    if not records:
        report.add("MEDIUM", "No DMARC record", "SPF/DKIM failures are not enforced, so spoofed From: headers are often delivered.")
        return
    if len(records) > 1:
        report.add("MEDIUM", "Multiple DMARC records", "Receivers must ignore all of them.")
    report.dmarc = records[0]
    tags = parse_tags(records[0])
    report.dmarc_tags = tags
    policy = tags.get("p", "").lower()
    if policy == "none":
        report.add("MEDIUM", "DMARC policy is p=none", "Monitoring only; spoofed messages are still delivered.")
    elif policy == "quarantine":
        report.add("LOW", "DMARC policy is p=quarantine", "Good; p=reject is the strongest setting.")
    elif policy == "reject":
        report.add("INFO", "DMARC policy is p=reject")
    else:
        report.add("HIGH", f"DMARC has invalid or missing policy tag (p={policy or 'missing'})")
    pct = tags.get("pct")
    if pct and pct.isdigit() and int(pct) < 100:
        report.add("MEDIUM", f"DMARC pct={pct}", "Policy applies to only a fraction of messages.")
    sp = tags.get("sp", "").lower()
    if sp == "none" and policy in ("quarantine", "reject"):
        report.add("MEDIUM", "DMARC subdomain policy sp=none", "Subdomains can be spoofed even though the apex is protected.")
    if "rua" not in tags:
        report.add("INFO", "DMARC has no rua (aggregate reporting) address")


def analyze_dkim(resolver: dns.resolver.Resolver, report: EmailReport, selectors: list[str]) -> None:
    # A wildcard *._domainkey answers every selector; probe a random one so we report it once.
    probe = query(resolver, f"{random_label()}._domainkey.{report.domain}", "TXT")
    if probe.records:
        selectors = ["*"]
    for selector in selectors:
        if selector == "*":
            texts = txt_strings(probe.records)
            tags = parse_tags(texts[0]) if texts else {}
            report.dkim_selectors["*"] = "wildcard, revoked (empty p=)" if not tags.get("p") else "wildcard key on every selector"
            break
        name = f"{selector}._domainkey.{report.domain}"
        result = query(resolver, name, "TXT")
        texts = txt_strings(result.records)
        if result.status == "OK" and result.canonical_name and result.canonical_name != name and not texts:
            report.dkim_selectors[selector] = f"CNAME -> {result.canonical_name}"
            continue
        for text in texts:
            if "p=" in text or text.lower().startswith("v=dkim1"):
                tags = parse_tags(text)
                key = tags.get("p", "")
                if not key:
                    report.dkim_selectors[selector] = "revoked (empty p=)"
                else:
                    key_type = tags.get("k", "rsa").lower()
                    bits = rsa_key_bits(key) if key_type == "rsa" else None
                    size = f"{bits}-bit " if bits else ""
                    report.dkim_selectors[selector] = f"{size}{key_type} key"
                    if bits and bits < 2048:
                        report.add("LOW", f"Weak DKIM key ({bits}-bit RSA) on selector '{selector}'",
                                   "1024-bit RSA is below current recommendations; 512-bit keys can be factored.")
                break
    if not report.dkim_selectors:
        report.add("INFO", "No DKIM key found for common selectors", "Selectors are often custom; check mail headers for s= to confirm.")


def analyze_extras(resolver: dns.resolver.Resolver, report: EmailReport) -> None:
    mx = query(resolver, report.domain, "MX")
    report.mx = mx.records
    if mx.records and all(r.split()[-1] in (".", "") for r in mx.records):
        report.add("INFO", "Null MX (RFC 7505)", "Domain declares it does not accept mail.")
    elif not mx.records:
        report.add("INFO", "No MX record", "Domain does not receive mail; SPF -all and DMARC reject are still recommended to stop spoofing.")

    for text in txt_strings(query(resolver, f"_mta-sts.{report.domain}", "TXT").records):
        if text.lower().startswith("v=stsv1"):
            report.mta_sts = text
    for text in txt_strings(query(resolver, f"_smtp._tls.{report.domain}", "TXT").records):
        if text.lower().startswith("v=tlsrptv1"):
            report.tls_rpt = text
    for text in txt_strings(query(resolver, f"default._bimi.{report.domain}", "TXT").records):
        if text.lower().startswith("v=bimi1"):
            report.bimi = text
    real_mx = [r.split()[-1].rstrip(".").lower() for r in report.mx if r.split()[-1] != "."]
    if real_mx and not report.mta_sts:
        report.add("LOW", "No MTA-STS policy", "Inbound SMTP TLS can be downgraded by an active attacker.")
    if report.mta_sts:
        check_mta_sts_policy(report, real_mx)
    for mx in real_mx[:6]:
        records = query(resolver, f"_25._tcp.{mx}", "TLSA").records
        if records:
            report.tlsa[mx] = records
    if report.tlsa:
        report.add("INFO", f"DANE TLSA published for {len(report.tlsa)} MX host(s)",
                   "Inbound SMTP TLS is pinned for DANE-aware senders (requires a DNSSEC-signed MX zone).")


def parse_mta_sts(text: str) -> dict[str, Any]:
    policy: dict[str, Any] = {"mx": []}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            policy["mx"].append(value.lower())
        elif key in ("version", "mode", "max_age"):
            policy[key] = value.lower() if key != "max_age" else value
    return policy


def mx_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host.count(".") == pattern.count(".")
    return host == pattern


def check_mta_sts_policy(report: EmailReport, real_mx: list[str], timeout: float = 10.0) -> None:
    """Fetch https://mta-sts.<domain>/.well-known/mta-sts.txt (RFC 8461) and validate it against the live MX set."""
    import requests

    url = f"https://mta-sts.{report.domain}/.well-known/mta-sts.txt"
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=False,
                                headers={"User-Agent": "Mozilla/5.0 (compatible; DNSpector/2.3)"})
    except requests.exceptions.SSLError as exc:
        report.mta_sts_policy = {"url": url, "error": f"TLS error: {str(exc)[:100]}"}
        report.add("MEDIUM", "MTA-STS policy is served without a valid certificate",
                   "Senders ignore the policy, so MTA-STS gives no protection.")
        return
    except requests.RequestException as exc:
        report.mta_sts_policy = {"url": url, "error": exc.__class__.__name__}
        report.add("MEDIUM", "MTA-STS TXT record present but the policy cannot be fetched", url)
        return
    if response.status_code != 200 or "version" not in response.text.lower():
        report.mta_sts_policy = {"url": url, "error": f"HTTP {response.status_code}"}
        report.add("MEDIUM", "MTA-STS TXT record present but the policy cannot be fetched", f"{url} returned HTTP {response.status_code}")
        return
    policy = parse_mta_sts(response.text[:10000])
    policy["url"] = url
    report.mta_sts_policy = policy
    mode = policy.get("mode", "")
    if mode == "testing":
        report.add("LOW", "MTA-STS policy in testing mode", "Failures are only reported; TLS downgrades are not blocked.")
    elif mode == "none":
        report.add("LOW", "MTA-STS policy mode is none", "The policy is disabled.")
    elif mode != "enforce":
        report.add("MEDIUM", f"MTA-STS policy has an invalid mode ({mode or 'missing'})")
    uncovered = [mx for mx in real_mx if not any(mx_matches(mx, p) for p in policy["mx"])]
    if uncovered and mode == "enforce":
        report.add("MEDIUM", f"MX host(s) not covered by the MTA-STS policy: {', '.join(uncovered)}",
                   "Senders enforcing MTA-STS will refuse to deliver to these hosts.")
    try:
        if int(policy.get("max_age", "0")) < 86400:
            report.add("INFO", f"MTA-STS max_age is short ({policy.get('max_age')}s)", "RFC 8461 recommends weeks.")
    except ValueError:
        report.add("LOW", "MTA-STS max_age is not a number")


def analyze(resolver: dns.resolver.Resolver, domain: str, selectors: list[str] | None = None) -> EmailReport:
    report = EmailReport(domain=domain)
    analyze_extras(resolver, report)
    analyze_spf(resolver, report)
    analyze_dmarc(resolver, report)
    analyze_dkim(resolver, report, selectors or COMMON_DKIM_SELECTORS)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    report.findings.sort(key=lambda f: order.get(f.severity, 9))
    return report
