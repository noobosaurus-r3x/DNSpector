"""Registration data via RDAP (primary) with python-whois as a fallback."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests


RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
USER_AGENT = "Mozilla/5.0 (compatible; DNSpector/2.4; +https://github.com/noobosaurus-r3x/DNSpector)"


@dataclass
class RegistrationInfo:
    domain: str
    source: str
    registrar: str | None = None
    registrar_abuse_email: str | None = None
    registrar_abuse_phone: str | None = None
    creation_date: str | None = None
    updated_date: str | None = None
    expiration_date: str | None = None
    status: list[str] = field(default_factory=list)
    name_servers: list[str] = field(default_factory=list)
    dnssec: str | None = None
    registrant: dict[str, str] = field(default_factory=dict)
    emails: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {k: v for k, v in self.__dict__.items() if v not in (None, [], {})}
        return data


def _vcard_field(vcard: list[Any], key: str) -> str | None:
    for entry in vcard:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == key:
            value = entry[3]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value if v)
            return str(value) if value else None
    return None


def _walk_entities(entities: list[dict[str, Any]], info: RegistrationInfo) -> None:
    for entity in entities:
        roles = [r.lower() for r in entity.get("roles", [])]
        vcard = entity.get("vcardArray", [None, []])
        vcard_entries = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        name = _vcard_field(vcard_entries, "fn")
        email = _vcard_field(vcard_entries, "email")
        phone = _vcard_field(vcard_entries, "tel")
        if "registrar" in roles:
            info.registrar = info.registrar or name
            # Abuse contact is usually a nested entity of the registrar.
            for sub in entity.get("entities", []):
                sub_roles = [r.lower() for r in sub.get("roles", [])]
                sub_vcard = sub.get("vcardArray", [None, []])
                sub_entries = sub_vcard[1] if isinstance(sub_vcard, list) and len(sub_vcard) > 1 else []
                if "abuse" in sub_roles:
                    info.registrar_abuse_email = _vcard_field(sub_entries, "email")
                    info.registrar_abuse_phone = _vcard_field(sub_entries, "tel")
        if "registrant" in roles:
            org = _vcard_field(vcard_entries, "org")
            adr = _vcard_field(vcard_entries, "adr")
            for key, value in (("name", name), ("organization", org), ("email", email),
                               ("phone", phone), ("address", adr)):
                if value and value.strip(", "):
                    info.registrant[key] = value
        if email and email not in info.emails:
            info.emails.append(email)
        if entity.get("entities") and "registrar" not in roles:
            _walk_entities(entity["entities"], info)


def rdap_lookup(domain: str, timeout: float = 10.0) -> RegistrationInfo:
    info = RegistrationInfo(domain=domain, source="rdap")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}
    response = requests.get(RDAP_BOOTSTRAP.format(domain=domain), headers=headers, timeout=timeout)
    if response.status_code == 404:
        raise LookupError("domain not found in RDAP (unregistered or TLD without RDAP)")
    response.raise_for_status()
    data = response.json()

    for event in data.get("events", []):
        action = event.get("eventAction", "").lower()
        when = event.get("eventDate")
        if action == "registration":
            info.creation_date = when
        elif action == "expiration":
            info.expiration_date = when
        elif action in ("last changed", "last update of rdap database") and not info.updated_date:
            info.updated_date = when
    info.status = list(data.get("status", []))
    info.name_servers = sorted({ns.get("ldhName", "").lower().rstrip(".") for ns in data.get("nameservers", []) if ns.get("ldhName")})
    secure = data.get("secureDNS") or {}
    if "delegationSigned" in secure:
        info.dnssec = "signed" if secure["delegationSigned"] else "unsigned"
    _walk_entities(data.get("entities", []), info)
    return info


def whois_fallback(domain: str) -> RegistrationInfo:
    info = RegistrationInfo(domain=domain, source="whois")
    try:
        import whois  # type: ignore
    except ImportError as exc:
        raise LookupError("python-whois is not installed") from exc
    record = whois.whois(domain)

    def first(value: Any) -> str | None:
        if isinstance(value, list):
            value = value[0] if value else None
        return str(value) if value else None

    def many(value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        return [str(v) for v in value if v]

    get = lambda key: record.get(key) if hasattr(record, "get") else None  # noqa: E731
    info.registrar = first(get("registrar"))
    info.creation_date = first(get("creation_date"))
    info.updated_date = first(get("updated_date"))
    info.expiration_date = first(get("expiration_date"))
    info.status = many(get("status"))
    info.name_servers = sorted({ns.lower().rstrip(".") for ns in many(get("name_servers"))})
    info.dnssec = first(get("dnssec"))
    info.emails = many(get("emails"))
    for key, src in (("name", "name"), ("organization", "org"), ("address", "address"),
                     ("city", "city"), ("state", "state"), ("country", "country")):
        value = first(get(src))
        if value:
            info.registrant[key] = value
    if not any((info.registrar, info.creation_date, info.name_servers)):
        raise LookupError("whois returned no usable data")
    return info


def lookup(domain: str, timeout: float = 10.0) -> RegistrationInfo:
    """RDAP first, python-whois second; never raises."""
    errors: list[str] = []
    try:
        return rdap_lookup(domain, timeout)
    except (requests.RequestException, LookupError, ValueError) as exc:
        errors.append(f"rdap: {exc}")
    try:
        return whois_fallback(domain)
    except Exception as exc:  # python-whois raises many different types
        errors.append(f"whois: {exc}")
    return RegistrationInfo(domain=domain, source="none", error="; ".join(errors))
