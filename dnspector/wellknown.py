"""SRV services and well-known names that reveal infrastructure (AD, VoIP, mail, Microsoft 365 / Intune...)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.resolver

from dnspector.resolver import query, txt_strings

SRV_SERVICES: dict[str, str] = {
    "_ldap._tcp": "LDAP", "_ldap._tcp.dc._msdcs": "Active Directory domain controllers",
    "_kerberos._tcp": "Kerberos", "_kerberos._udp": "Kerberos", "_kpasswd._tcp": "Kerberos password change",
    "_gc._tcp": "AD global catalog", "_kerberos._tcp.dc._msdcs": "AD Kerberos", "_vlmcs._tcp": "Windows KMS activation",
    "_autodiscover._tcp": "Exchange autodiscover", "_sip._tcp": "SIP", "_sip._udp": "SIP", "_sip._tls": "SIP over TLS",
    "_sips._tcp": "SIP over TLS", "_sipfederationtls._tcp": "Skype/Teams federation", "_collab-edge._tls": "Cisco Jabber / Expressway",
    "_cisco-uds._tcp": "Cisco UC", "_h323cs._tcp": "H.323", "_xmpp-client._tcp": "XMPP", "_xmpp-server._tcp": "XMPP federation",
    "_jabber._tcp": "Jabber", "_matrix._tcp": "Matrix", "_matrix-fed._tcp": "Matrix federation",
    "_imap._tcp": "IMAP", "_imaps._tcp": "IMAPS", "_pop3._tcp": "POP3", "_pop3s._tcp": "POP3S",
    "_submission._tcp": "SMTP submission", "_submissions._tcp": "SMTP submission (TLS)", "_smtp._tcp": "SMTP",
    "_caldav._tcp": "CalDAV", "_caldavs._tcp": "CalDAV", "_carddav._tcp": "CardDAV", "_carddavs._tcp": "CardDAV",
    "_turn._udp": "TURN", "_turns._tcp": "TURN over TLS", "_stun._udp": "STUN", "_ntp._udp": "NTP",
    "_http._tcp": "HTTP", "_https._tcp": "HTTPS", "_ftp._tcp": "FTP", "_ssh._tcp": "SSH",
    "_mongodb._tcp": "MongoDB (Atlas SRV)", "_puppet._tcp": "Puppet", "_x-puppet._tcp": "Puppet",
    "_minecraft._tcp": "Minecraft", "_ts3._udp": "TeamSpeak", "_avatars-sec._tcp": "Libravatar",
}
TXT_NAMES: dict[str, str] = {
    "_amazonses": "Amazon SES domain verification", "_acme-challenge": "ACME DNS-01 validation (Let's Encrypt automation)",
    "_atproto": "Bluesky / AT Protocol handle", "_discord": "Discord domain verification", "_keybase": "Keybase",
    "_github-pages-challenge": "GitHub Pages verification", "_gitlab-pages-verification-code": "GitLab Pages",
    "_vercel": "Vercel domain verification", "_dnsauth": "DigiCert DNS validation", "_cf-custom-hostname": "Cloudflare for SaaS",
    "_globalsign-domain-verification": "GlobalSign", "_mailchannels": "MailChannels domain lockdown",
    "_spf": "SPF include target", "_domainkey": "DKIM policy",
}
CNAME_NAMES: dict[str, tuple[str, str]] = {  # name -> (expected target suffix, meaning)
    "autodiscover": ("outlook.com", "Exchange Online (Microsoft 365) autodiscover"),
    "lyncdiscover": ("lync.com", "Teams / Skype for Business"),
    "sip": ("lync.com", "Teams / Skype for Business SIP"),
    "enterpriseregistration": ("windows.net", "Entra ID device registration"),
    "enterpriseenrollment": ("manage.microsoft.com", "Intune MDM enrollment"),
    "msoid": ("microsoftonline-p.net", "legacy Microsoft Online sign-in"),
    "mta-sts": ("", "MTA-STS policy host"),
    "_domainconnect": ("", "Domain Connect"),
    "em": ("sendgrid.net", "SendGrid link branding"),
    "email": ("mailgun.org", "Mailgun tracking"),
    "click": ("", "email click tracking"),
    "links": ("", "email link branding"),
    "go": ("", "link shortener / tracking"),
    "status": ("", "status page"),
    "help": ("", "help center"),
    "support": ("", "support portal"),
    "docs": ("", "documentation"),
    "login": ("", "login portal"),
    "sso": ("", "single sign-on"),
    "adfs": ("", "ADFS federation server"),
    "sts": ("", "security token service"),
    "vpn": ("", "VPN gateway"),
}


def discover(resolver: dns.resolver.Resolver, domain: str, threads: int = 16) -> dict[str, Any]:
    def srv(name: str) -> tuple[str, list[dict[str, Any]]]:
        records = []
        for rec in query(resolver, f"{name}.{domain}", "SRV").records:
            parts = rec.split()
            if len(parts) == 4 and parts[3] != ".":
                records.append({"priority": int(parts[0]), "weight": int(parts[1]), "port": int(parts[2]),
                                "target": parts[3].rstrip(".").lower()})
        return name, records

    def txt(name: str) -> tuple[str, list[str]]:
        return name, txt_strings(query(resolver, f"{name}.{domain}", "TXT").records)

    def cname(name: str) -> tuple[str, dict[str, Any]]:
        host = f"{name}.{domain}"
        direct = query(resolver, host, "CNAME").records
        result = query(resolver, host, "A")
        info: dict[str, Any] = {}
        if direct:
            info["cname"] = direct[0].rstrip(".").lower()
        if result.records:
            info["a"] = result.records
        return name, info

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        srv_results = dict(pool.map(srv, SRV_SERVICES))
        txt_results = dict(pool.map(txt, TXT_NAMES))
        cname_results = dict(pool.map(cname, CNAME_NAMES))
    services = [{"name": f"{n}.{domain}", "service": SRV_SERVICES[n], "records": r} for n, r in srv_results.items() if r]
    txts = [{"name": f"{n}.{domain}", "meaning": TXT_NAMES[n], "values": v} for n, v in txt_results.items() if v]
    hosts = []
    for name, info in cname_results.items():
        if not info:
            continue
        suffix, meaning = CNAME_NAMES[name]
        if suffix and not info.get("cname", "").endswith(suffix):
            meaning = f"{name} host" if name not in ("autodiscover", "lyncdiscover", "sip", "enterpriseregistration",
                                                    "enterpriseenrollment", "msoid") else f"{meaning} (custom target)"
        hosts.append({"name": f"{name}.{domain}", "meaning": meaning, **info})
    return {"srv": services, "txt": txts, "hosts": hosts}


def findings(data: dict[str, Any]) -> list[dict[str, str]]:
    out = []
    names = {s["name"].split(".", 2)[0] + "." + s["name"].split(".", 2)[1] for s in data.get("srv", [])}
    ad = [s for s in data.get("srv", []) if "_msdcs" in s["name"] or s["service"].startswith(("AD ", "Kerberos", "LDAP"))]
    if ad:
        targets = sorted({r["target"] for s in ad for r in s["records"]})
        out.append({"severity": "LOW", "title": "Active Directory / Kerberos SRV records in public DNS",
                    "detail": f"internal directory servers disclosed: {', '.join(targets[:6])}"})
    if "_vlmcs._tcp" in names:
        out.append({"severity": "LOW", "title": "Windows KMS activation server published in public DNS"})
    for host in data.get("hosts", []):
        if host["name"].startswith("adfs.") or host["name"].startswith("sts."):
            out.append({"severity": "INFO", "title": f"Federation server exposed: {host['name']}",
                        "detail": "ADFS endpoints are a common password-spraying target"})
    return out
