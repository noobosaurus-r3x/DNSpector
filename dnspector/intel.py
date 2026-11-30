"""Intelligence derived from DNS data: third-party services, exposed emails, CAA and DKIM key strength."""

from __future__ import annotations

import base64
import re
from typing import Any

import dns.resolver

from dnspector.resolver import query, txt_strings

# TXT verification tokens -> (service, optional recon hint)
TXT_SERVICES: list[tuple[str, str, str]] = [
    (r"^ms=ms\d+", "Microsoft 365", ""),
    (r"^google-site-verification=", "Google (Search Console / Workspace)", ""),
    (r"^anthropic-domain-verification", "Anthropic (Claude)", ""),
    (r"^openai-domain-verification", "OpenAI", ""),
    (r"^brevo-code:", "Brevo (Sendinblue)", ""),
    (r"^sendinblue-code:", "Brevo (Sendinblue)", ""),
    (r"^cloudflare_dashboard_sso=", "Cloudflare Zero Trust (dashboard SSO)", ""),
    (r"^docusign=", "DocuSign", ""),
    (r"^firebase=", "Firebase", "check https://{value}.firebaseio.com/.json and {value}.appspot.com storage for open access"),
    (r"^hubspot-developer-verification=", "HubSpot", ""),
    (r"^notion-domain-verification=", "Notion", ""),
    (r"^sentinelone-domain-verification=", "SentinelOne (EDR)", ""),
    (r"^facebook-domain-verification=", "Meta / Facebook", ""),
    (r"^apple-domain-verification=", "Apple", ""),
    (r"^atlassian-domain-verification=", "Atlassian", "look for {org}.atlassian.net"),
    (r"^adobe-(idp-site|sign)-verification=", "Adobe", ""),
    (r"^stripe-verification=", "Stripe", ""),
    (r"^(zoom-domain-verification|zoom_verify_)", "Zoom", ""),
    (r"^slack-domain-verification=", "Slack", ""),
    (r"^onetrust-domain-verification=", "OneTrust", ""),
    (r"^_?globalsign-domain-verification=", "GlobalSign", ""),
    (r"^docker-verification=", "Docker Hub", ""),
    (r"^dropbox-domain-verification=", "Dropbox", ""),
    (r"^teamviewer-sso-verification=", "TeamViewer", ""),
    (r"^miro-verification=", "Miro", ""),
    (r"^yandex-verification:", "Yandex", ""),
    (r"^amazonses:", "Amazon SES", ""),
    (r"^knowbe4-site-verification=", "KnowBe4", ""),
    (r"^segment-site-verification=", "Segment", ""),
    (r"^mongodb-site-verification=", "MongoDB Atlas", ""),
    (r"^twilio-domain-verification=", "Twilio", ""),
    (r"^postman-domain-verification=", "Postman", "search public Postman workspaces for the domain"),
    (r"^(cisco-ci-domain-verification|webexdomainverification)", "Cisco Webex", ""),
    (r"^citrix-verification-code=", "Citrix", ""),
    (r"^jamf-site-verification=", "Jamf", ""),
    (r"^workplace-domain-verification=", "Workplace from Meta", ""),
    (r"^dynatrace-site-verification=", "Dynatrace", ""),
    (r"^logmein-verification-code=", "LogMeIn", ""),
    (r"^have-i-been-pwned-verification=", "Have I Been Pwned", ""),
    (r"^(pardot|_pardot)", "Salesforce Pardot", ""),
    (r"^mailru-verification:", "Mail.ru", ""),
    (r"^ahrefs-site-verification_", "Ahrefs", ""),
    (r"^loaderio=", "Loader.io", ""),
    (r"^wrike-verification=", "Wrike", ""),
    (r"^asv=", "Google Workspace (ASV)", ""),
    (r"^keybase-site-verification=", "Keybase", ""),
    (r"^v=spf1", "", ""),
]
GENERIC_VERIFICATION = re.compile(r"^([a-z0-9][a-z0-9_.-]*?)[-_](?:site-|domain-|dns-)?(?:verification|verify|code)[=:_]", re.I)

SPF_PROVIDERS = {
    "_spf.google.com": "Google Workspace", "spf.protection.outlook.com": "Microsoft 365",
    "mailgun.org": "Mailgun", "sendgrid.net": "SendGrid", "hubspotemail.net": "HubSpot",
    "amazonses.com": "Amazon SES", "servers.mcsv.net": "Mailchimp", "mandrillapp.com": "Mandrill",
    "sendinblue.com": "Brevo", "brevo.com": "Brevo", "_spf.salesforce.com": "Salesforce",
    "mail.zendesk.com": "Zendesk", "mtasv.net": "Postmark", "sparkpostmail.com": "SparkPost",
    "zoho.com": "Zoho Mail", "zoho.eu": "Zoho Mail", "mktomail.com": "Marketo", "mailjet.com": "Mailjet",
    "mx.ovh.com": "OVH", "mailchannels.net": "MailChannels", "freshdesk.com": "Freshdesk",
    "messagingengine.com": "Fastmail", "intercom.io": "Intercom", "protonmail.ch": "Proton Mail",
    "gandi.net": "Gandi", "qualtrics.com": "Qualtrics", "atlassian.net": "Atlassian",
    "helpscoutemail.com": "Help Scout", "customer.io": "Customer.io", "emsd1.com": "Klaviyo",
}
MX_PROVIDERS = {
    "google.com": "Google Workspace", "googlemail.com": "Google Workspace",
    "mail.protection.outlook.com": "Microsoft 365", "pphosted.com": "Proofpoint", "ppe-hosted.com": "Proofpoint",
    "mimecast.com": "Mimecast", "protonmail.ch": "Proton Mail", "zoho.com": "Zoho Mail", "zoho.eu": "Zoho Mail",
    "ovh.net": "OVH", "messagingengine.com": "Fastmail", "secureserver.net": "GoDaddy", "mailgun.org": "Mailgun",
    "amazonaws.com": "Amazon SES", "barracudanetworks.com": "Barracuda", "iphmx.com": "Cisco Secure Email",
    "gandi.net": "Gandi", "yandex.net": "Yandex", "yandex.ru": "Yandex", "kundenserver.de": "IONOS", "ionos": "IONOS",
    "mailinblack.com": "Mailinblack", "vadesecure.com": "Vade Secure", "trendmicro": "Trend Micro",
}
NS_PROVIDERS = {
    "cloudflare.com": "Cloudflare", "awsdns": "AWS Route 53", "azure-dns": "Azure DNS",
    "googledomains.com": "Google Domains", "google.com": "Google Cloud DNS", "ovh.net": "OVH", "anycast.me": "OVH",
    "nsone.net": "NS1", "ultradns": "UltraDNS", "dynect.net": "Dyn", "akam.net": "Akamai", "gandi.net": "Gandi",
    "domaincontrol.com": "GoDaddy", "registrar-servers.com": "Namecheap", "dnsimple.com": "DNSimple",
    "digitalocean.com": "DigitalOcean", "linode.com": "Linode", "hetzner": "Hetzner", "ui-dns": "IONOS",
    "name-services.com": "eNom", "dnsmadeeasy.com": "DNS Made Easy", "vercel-dns.com": "Vercel",
    "netlify": "Netlify", "wixdns.net": "Wix", "squarespacedns.com": "Squarespace", "o2switch.net": "o2switch",
    "gandi-dns": "Gandi",
}

EMAIL_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)


def _match_suffix(host: str, table: dict[str, str]) -> str | None:
    host = host.lower().rstrip(".")
    for needle, name in table.items():
        if host == needle or host.endswith("." + needle) or ("." not in needle and needle in host):
            return name
    return None


def classify_txt(records: list[str]) -> tuple[list[dict[str, str]], list[str]]:
    """Return (services, unclassified TXT strings)."""
    services: list[dict[str, str]] = []
    unknown: list[str] = []
    for text in records:
        lower = text.lower()
        matched = False
        for pattern, name, hint in TXT_SERVICES:
            if re.match(pattern, lower):
                matched = True
                if name:
                    value = text.split("=", 1)[1] if "=" in text else ""
                    entry = {"service": name, "evidence": f"TXT {text[:80]}"}
                    if hint:
                        entry["hint"] = hint.format(value=value, org=value)
                    services.append(entry)
                break
        if not matched:
            generic = GENERIC_VERIFICATION.match(text)
            if generic:
                services.append({"service": generic.group(1).replace("_", " ").title(), "evidence": f"TXT {text[:80]}"})
            else:
                unknown.append(text)
    return services, unknown


def soa_email(soa_record: str) -> str | None:
    """Convert the SOA RNAME (``hostmaster.example.com.``) to an email address."""
    parts = soa_record.split()
    if len(parts) < 2:
        return None
    rname = parts[1].rstrip(".")
    placeholder = "\x00"
    rname = rname.replace("\\.", placeholder)
    if "." not in rname:
        return None
    local, domain = rname.split(".", 1)
    return f"{local.replace(placeholder, '.')}@{domain.replace(placeholder, '.')}"


def analyze_caa(records: list[str]) -> dict[str, Any]:
    info: dict[str, Any] = {"present": bool(records), "issue": [], "issuewild": [], "iodef": []}
    for record in records:
        parts = record.split(None, 2)
        if len(parts) == 3:
            tag, value = parts[1].lower(), parts[2].strip('"')
            if tag in info:
                info[tag].append(value)
    return info


def rsa_key_bits(b64_key: str) -> int | None:
    """Return the RSA modulus size of a DKIM ``p=`` value, or None when it cannot be parsed."""
    try:
        der = base64.b64decode(re.sub(r"\s+", "", b64_key) + "==")
    except (ValueError, TypeError):
        return None
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key  # type: ignore

        return load_der_public_key(der).key_size  # type: ignore[attr-defined]
    except Exception:
        pass
    # Fallback: approximate from the encoded length of SubjectPublicKeyInfo.
    for bits, size in ((512, 94), (1024, 162), (2048, 294), (3072, 422), (4096, 550)):
        if abs(len(der) - size) <= 6:
            return bits
    return None


def build(resolver: dns.resolver.Resolver, domain: str, result: dict[str, Any]) -> dict[str, Any]:
    """Derive intel from whatever the scan already collected, querying only what is missing."""
    rec = result.get("records", {})

    def get(rtype: str) -> list[str]:
        if rtype in rec:
            return rec[rtype].get("records", [])
        return query(resolver, domain, rtype).records

    txt = txt_strings(get("TXT"))
    services, unknown_txt = classify_txt(txt)
    for record in get("MX"):
        provider = _match_suffix(record.split()[-1], MX_PROVIDERS)
        if provider:
            services.append({"service": provider, "evidence": f"MX {record}", "category": "mail"})
    for record in get("NS"):
        provider = _match_suffix(record, NS_PROVIDERS)
        if provider:
            services.append({"service": provider, "evidence": f"NS {record}", "category": "dns"})
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), "")
    for term in spf.split():
        if term.lstrip("+-~?").lower().startswith("include:"):
            provider = _match_suffix(term.split(":", 1)[1], SPF_PROVIDERS)
            if provider:
                services.append({"service": provider, "evidence": f"SPF {term}", "category": "mail"})

    # Merge duplicates, keeping every piece of evidence.
    merged: dict[str, dict[str, Any]] = {}
    for svc in services:
        entry = merged.setdefault(svc["service"], {"service": svc["service"], "evidence": [], "category": svc.get("category", "saas")})
        entry["evidence"].append(svc["evidence"])
        if svc.get("hint"):
            entry["hint"] = svc["hint"]

    emails: dict[str, set[str]] = {}

    def add_email(address: str, source: str) -> None:
        emails.setdefault(address.lower(), set()).add(source)

    for record in get("SOA"):
        address = soa_email(record)
        if address:
            add_email(address, "SOA rname")
    dmarc = (result.get("email") or {}).get("dmarc_tags") or {}
    if not dmarc:
        for text in txt_strings(query(resolver, f"_dmarc.{domain}", "TXT").records):
            if text.lower().startswith("v=dmarc1"):
                dmarc = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in text.split(";")) if k.strip()}
    for tag in ("rua", "ruf"):
        for address in EMAIL_RE.findall(dmarc.get(tag, "")):
            add_email(address, f"DMARC {tag}")
    whois = result.get("whois") or {}
    for address in whois.get("emails", []) + [whois.get("registrar_abuse_email") or ""]:
        if address and EMAIL_RE.fullmatch(address):
            add_email(address, "RDAP/WHOIS")
    for text in txt:
        for address in EMAIL_RE.findall(text):
            add_email(address, "TXT")

    caa = analyze_caa(get("CAA"))
    return {
        "services": sorted(merged.values(), key=lambda s: (s["category"], s["service"])),
        "unclassified_txt": unknown_txt,
        "emails": [{"email": e, "sources": sorted(s), "on_domain": e.endswith("@" + domain) or e.endswith("." + domain)}
                   for e, s in sorted(emails.items())],
        "caa": caa,
    }


def findings(intel: dict[str, Any], domain: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    caa = intel.get("caa", {})
    if not caa.get("present"):
        out.append({"severity": "LOW", "title": "No CAA record", "detail": "Any certificate authority may issue certificates for the domain."})
    elif not caa.get("iodef"):
        out.append({"severity": "INFO", "title": "CAA has no iodef contact", "detail": "CAs cannot report mis-issuance attempts."})
    for svc in intel.get("services", []):
        if svc.get("hint"):
            out.append({"severity": "INFO", "title": f"{svc['service']} project referenced in DNS", "detail": svc["hint"]})
    return out
