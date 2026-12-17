"""Offline unit tests (no network). Run with: python3 -m pytest -q  or  python3 -m unittest"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from dnspector import (archive, assets, buckets, screenshots, sources, wayback, delegations, expired, js_analysis, related, bruteforce, checks, cli, cloud, email_security, history, html_report, http_probe, intel, ipintel, netblocks,
                       permutations, propagation, records, subdomains, web_extras, wellknown, zone_transfer, zone_walk)
from dnspector.resolver import QueryResult, normalize_domain, txt_strings
from dnspector.zone_transfer import AxfrResult


# Throwaway key generated for the tests (not taken from any real domain).
KEY_1024 = ("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCzJa1WjuhYJfZJ6ivFxv/JEt3E6B4D4G7pdwSU+bJU2RbKZggigK0rX79waue/stfTR6nz"
            "IUNZp7faitF0XNAiQAiPm6AccOFzb1heFx3ZDOqBT6G3hQ8JrKpzNve2Uu/dzb0ut4GAWkgpFakLU5NRU8fMyP9VAmcSkIpSP3A58QIDAQAB")


def fake_query_factory(table: dict[tuple[str, str], list[str]]):
    """Build a replacement for resolver.query() backed by a dict."""

    def fake_query(_resolver, name, rtype):
        key = (name.lower(), rtype.upper())
        if key in table:
            recs = table[key]
            return QueryResult(name, rtype, "OK" if recs else "NOERROR", records=recs, ttl=300 if recs else None)
        return QueryResult(name, rtype, "NXDOMAIN")

    return fake_query


class ResolverHelpers(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(normalize_domain(" HTTPS://Example.COM/path "), "example.com")
        self.assertEqual(normalize_domain("example.com."), "example.com")
        with self.assertRaises(ValueError):
            normalize_domain("")

    def test_txt_strings_joins_chunks_and_unescapes(self):
        self.assertEqual(txt_strings(['"v=spf1 " "-all"']), ["v=spf1 -all"])
        self.assertEqual(txt_strings(['"a\\"b"']), ['a"b'])


class RecordTypes(unittest.TestCase):
    def test_default_when_empty(self):
        types, invalid = records.normalize_record_types([])
        self.assertEqual(types, records.DEFAULT_RECORD_TYPES)
        self.assertEqual(invalid, [])

    def test_all_excludes_dnssec_internals(self):
        types, _ = records.normalize_record_types(["all"])
        self.assertNotIn("RRSIG", types)
        self.assertIn("HTTPS", types)

    def test_case_dedup_and_invalid(self):
        types, invalid = records.normalize_record_types(["a", "MX", "A", "bogus"])
        self.assertEqual(types, ["A", "MX"])
        self.assertEqual(invalid, ["BOGUS"])


class HostnameExtraction(unittest.TestCase):
    def test_extract_hostnames(self):
        text = "https://Www.Example.com/x *.dev.example.com notexample.com a.example.community foo.example.com."
        self.assertEqual(subdomains.extract_hostnames(text, "example.com"),
                         {"www.example.com", "dev.example.com", "foo.example.com"})

    def test_hackertarget_quota_is_an_error_not_an_empty_result(self):
        def fake_get(text):
            return lambda session, url, timeout, **kw: mock.Mock(text=text)

        with mock.patch.object(subdomains, "_get", fake_get("API count exceeded - Increase Quota with Membership")):
            with self.assertRaises(ValueError):
                subdomains.src_hackertarget("example.com", None, 5)
        with mock.patch.object(subdomains, "_get", fake_get("a.example.com,192.0.2.1\nb.example.com,192.0.2.2")):
            self.assertEqual(subdomains.src_hackertarget("example.com", None, 5), {"a.example.com", "b.example.com"})

    def test_apex_is_not_a_subdomain(self):
        self.assertEqual(subdomains.extract_hostnames("example.com", "example.com"), set())


class SubdomainResolution(unittest.TestCase):
    def test_wildcard_and_dangling_tagging(self):
        table = {
            ("real.example.com", "A"): ["5.5.5.5"],
            ("wild.example.com", "A"): ["9.9.9.9"],
            ("old.example.com", "A"): [],
            ("old.example.com", "AAAA"): [],
            ("old.example.com", "CNAME"): ["gone.herokuapp.com."],
        }
        hosts = {"real.example.com", "wild.example.com", "old.example.com", "missing.example.com"}
        with mock.patch.object(subdomains, "query", fake_query_factory(table)):
            resolved = subdomains.resolve_all(None, hosts, threads=2, wildcard_ips={"9.9.9.9"})
        self.assertEqual(resolved["real.example.com"], {"a": ["5.5.5.5"]})
        self.assertTrue(resolved["wild.example.com"]["wildcard"])
        self.assertTrue(resolved["old.example.com"]["dangling"])
        self.assertNotIn("missing.example.com", resolved)


class EmailSecurity(unittest.TestCase):
    def analyze(self, table):
        with mock.patch.object(email_security, "query", fake_query_factory(table)):
            return email_security.analyze(None, "example.com", selectors=["s1"])

    def titles(self, report):
        return {f.title for f in report.findings}

    def test_missing_spf_and_dmarc(self):
        report = self.analyze({("example.com", "MX"): ["10 mx.example.com."], ("example.com", "TXT"): []})
        self.assertIn("No SPF record", self.titles(report))
        self.assertIn("No DMARC record", self.titles(report))

    def test_plus_all_and_pnone(self):
        report = self.analyze({
            ("example.com", "TXT"): ['"v=spf1 +all"'],
            ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none"'],
        })
        self.assertIn("SPF uses +all", self.titles(report))
        self.assertIn("DMARC policy is p=none", self.titles(report))
        self.assertEqual(report.findings[0].severity, "HIGH")

    def test_multiple_spf_records(self):
        report = self.analyze({("example.com", "TXT"): ['"v=spf1 -all"', '"v=spf1 ~all"']})
        self.assertIn("Multiple SPF records", self.titles(report))

    def test_spf_lookup_counting_follows_includes(self):
        table = {
            ("example.com", "TXT"): ['"v=spf1 include:a.test include:b.test mx -all"'],
            ("a.test", "TXT"): ['"v=spf1 include:c.test a -all"'],
            ("b.test", "TXT"): ['"v=spf1 ip4:1.2.3.4 -all"'],
            ("c.test", "TXT"): ['"v=spf1 exists:%{i}.x.test -all"'],
        }
        with mock.patch.object(email_security, "query", fake_query_factory(table)):
            count = email_security.count_spf_lookups(None, "v=spf1 include:a.test include:b.test mx -all")
        # include:a, include:b, mx, (in a) include:c, a, (in c) exists = 6
        self.assertEqual(count, 6)

    def test_dkim_selector_found_and_revoked(self):
        table = {
            ("s1._domainkey.example.com", "TXT"): [f'"v=DKIM1; k=rsa; p={KEY_1024}"'],
            ("s2._domainkey.example.com", "TXT"): ['"v=DKIM1; p="'],
        }
        with mock.patch.object(email_security, "query", fake_query_factory(table)), \
             mock.patch.object(email_security, "random_label", lambda: "zzrandom"):
            report = email_security.EmailReport(domain="example.com")
            email_security.analyze_dkim(None, report, ["s1", "s2", "s3"])
        self.assertEqual(report.dkim_selectors["s1"], "1024-bit rsa key")
        self.assertTrue(any("Weak DKIM key" in f.title for f in report.findings))
        self.assertEqual(report.dkim_selectors["s2"], "revoked (empty p=)")
        self.assertNotIn("s3", report.dkim_selectors)

    def test_dkim_wildcard_reported_once(self):
        table = {(f"{sel}._domainkey.example.com", "TXT"): ['"v=DKIM1; p="'] for sel in ("zzrandom", "s1", "s2")}
        with mock.patch.object(email_security, "query", fake_query_factory(table)), \
             mock.patch.object(email_security, "random_label", lambda: "zzrandom"):
            report = email_security.EmailReport(domain="example.com")
            email_security.analyze_dkim(None, report, ["s1", "s2"])
        self.assertEqual(report.dkim_selectors, {"*": "wildcard, revoked (empty p=)"})

    def test_parse_tags(self):
        self.assertEqual(email_security.parse_tags("v=DMARC1; p=reject;sp=none ; rua=mailto:a@b"),
                         {"v": "DMARC1", "p": "reject", "sp": "none", "rua": "mailto:a@b"})


class ZoneTransferParsing(unittest.TestCase):
    def setUp(self):
        self.results = [AxfrResult("ns1", "1.1.1.1", True, records=[
            "example.com. 300 IN A 1.2.3.4",
            "www.example.com. 300 IN CNAME example.com.",
            "old.example.com. 300 IN CNAME gone.herokuapp.com.",
            "*.wild.example.com. 300 IN A 1.2.3.4",
        ])]

    def test_leaked_hosts_extracts_cnames(self):
        self.assertEqual(zone_transfer.leaked_hosts(self.results, "example.com"),
                         {"www.example.com": "example.com", "old.example.com": "gone.herokuapp.com"})

    def test_leaked_names_skips_apex_and_wildcards(self):
        self.assertEqual(zone_transfer.leaked_names(self.results, "example.com"),
                         {"www.example.com", "old.example.com"})


class TakeoverClassification(unittest.TestCase):
    def test_dangling_known_service(self):
        with mock.patch.object(checks, "query", fake_query_factory({})):
            info = checks.classify_cname_target(None, "old.example.com", "gone.herokuapp.com.")
        self.assertTrue(info["dangling"])
        self.assertIn("Heroku", info["service_hint"])

    def test_alive_unknown_target(self):
        table = {("cdn.other.net", "A"): ["5.6.7.8"]}
        with mock.patch.object(checks, "query", fake_query_factory(table)):
            info = checks.classify_cname_target(None, "x.example.com", "cdn.other.net")
        self.assertNotIn("dangling", info)
        self.assertNotIn("service_hint", info)


class CliParsing(unittest.TestCase):
    def parse(self, argv):
        parser = cli.build_parser()
        args = parser.parse_args(argv)
        targets = cli.collect_targets(args, parser)
        cli.apply_defaults(args)
        return args, targets

    def test_default_runs_records(self):
        args, targets = self.parse(["Example.com"])
        self.assertEqual(targets, ["example.com"])
        self.assertEqual(args.records, [])

    def test_domain_swallowed_by_records_is_recovered(self):
        args, targets = self.parse(["-r", "A", "MX", "example.com"])
        self.assertEqual(targets, ["example.com"])
        self.assertEqual(args.records, ["A", "MX"])

    def test_all_flag(self):
        args, _ = self.parse(["example.com", "-a"])
        self.assertEqual(args.records, ["all"])
        self.assertTrue(all((args.whois, args.email, args.checks, args.zone_transfer, args.subdomain, args.resolve)))
        self.assertFalse(args.bruteforce)

    def test_short_flags_match_published_version(self):
        args, _ = self.parse(["example.com", "-t", "3", "-q", "-T", "5"])
        self.assertEqual((args.timeout, args.quiet, args.threads), (3.0, True, 5))

    def test_limits_default_to_unlimited(self):
        args, _ = self.parse(["example.com", "-A"])
        self.assertEqual((args.http_limit, args.shot_limit), (0, 0))

    def test_screenshots_imply_http_and_join_aggressive(self):
        args, _ = self.parse(["example.com", "-S"])
        self.assertTrue(args.http)
        args, _ = self.parse(["example.com", "-A"])
        self.assertTrue(args.screenshots)
        args, _ = self.parse(["example.com", "-a"])
        self.assertFalse(args.screenshots)

    def test_brute_force_never_comes_from_presets(self):
        for flags in (["-a"], ["-A"]):
            args, _ = self.parse(["example.com", *flags])
            self.assertFalse(args.bruteforce, flags)
        args, _ = self.parse(["example.com", "-A"])
        self.assertTrue(args.permutations and args.netblocks)
        args, _ = self.parse(["example.com", "-A", "-b"])
        self.assertTrue(args.bruteforce)

    def test_resolve_implies_subdomain(self):
        args, _ = self.parse(["example.com", "--resolve"])
        self.assertTrue(args.subdomain)
        self.assertIsNone(args.records)

    def test_wildcard_prefix_and_dedup(self):
        _, targets = self.parse(["*.example.com", "example.com"])
        self.assertEqual(targets, ["example.com"])



class Intel(unittest.TestCase):
    TXT = ['"MS=ms00000000"', '"firebase=acme-test-0000"', '"notion-domain-verification=TESTTOKEN"', '"1|www.example.com"',
           '"v=spf1 include:000000000.spf08.hubspotemail.net include:_spf.google.com ~all"', '"contact: sec@example.com"']

    def build(self):
        result = {"records": {
            "TXT": {"records": self.TXT}, "MX": {"records": ["1 aspmx.l.google.com."]},
            "NS": {"records": ["delilah.ns.cloudflare.com."]}, "CAA": {"records": []},
            "SOA": {"records": ["delilah.ns.cloudflare.com. dns.cloudflare.com. 1 2 3 4 5"]}},
            "email": {"dmarc_tags": {"rua": "mailto:dmarc@example.com,mailto:x@vendor.io"}}}
        return intel.build(None, "example.com", result)

    def test_services_merged_with_evidence(self):
        services = {s["service"]: s for s in self.build()["services"]}
        self.assertIn("Microsoft 365", services)
        self.assertIn("Notion", services)
        self.assertEqual(services["Cloudflare"]["category"], "dns")
        self.assertEqual(len(services["Google Workspace"]["evidence"]), 2)  # MX + SPF include
        self.assertIn("acme-test-0000.firebaseio.com", services["Firebase"]["hint"])

    def test_emails_and_caa(self):
        data = self.build()
        emails = {m["email"]: m for m in data["emails"]}
        self.assertEqual(set(emails), {"dns@cloudflare.com", "dmarc@example.com", "x@vendor.io", "sec@example.com"})
        self.assertTrue(emails["dmarc@example.com"]["on_domain"])
        self.assertEqual(data["unclassified_txt"], ["1|www.example.com", "contact: sec@example.com"])
        self.assertIn("No CAA record", [f["title"] for f in intel.findings(data, "example.com")])

    def test_rsa_key_bits(self):
        self.assertEqual(intel.rsa_key_bits(KEY_1024), 1024)
        self.assertIsNone(intel.rsa_key_bits("not base64 at all!"))


class HttpAnalysis(unittest.TestCase):
    def test_titles_are_decoded_as_utf8_without_a_declared_charset(self):
        raw = "<title>Café — Menu du jour</title>".encode()
        self.assertEqual(http_probe._title(http_probe.decode_body(raw, "text/html")), "Café — Menu du jour")
        latin = "<title>Caf\xe9</title>".encode("latin-1")
        self.assertEqual(http_probe._title(http_probe.decode_body(latin, "text/html; charset=iso-8859-1")), "Café")

    def test_csp_unsafe_inline_and_missing_directives(self):
        issues = {i["issue"] for i in http_probe.analyze_csp("default-src https: 'unsafe-inline'; connect-src 'self' http://127.0.0.1:*")}
        self.assertIn("default-src allows 'unsafe-inline'", issues)
        self.assertIn("base-uri missing (<base> injection)", issues)
        self.assertIn("connect-src allows unencrypted http: sources", issues)

    def test_csp_nonce_neutralises_unsafe_inline(self):
        issues = http_probe.analyze_csp("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.assertEqual(issues, [])

    def test_cookie_flags(self):
        cookie = http_probe.parse_cookie("sid=1; Path=/; HttpOnly", https=True)
        self.assertEqual(cookie["issues"], ["no Secure", "no SameSite"])
        self.assertEqual(http_probe.parse_cookie("a=1; Secure; HttpOnly; SameSite=Lax", True)["issues"], [])

    def test_grade_counts_frame_ancestors_as_xfo(self):
        headers = {"strict-transport-security": "max-age=1", "content-security-policy": "frame-ancestors 'none'",
                   "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}
        grade, present = http_probe.grade(headers, https=True)
        self.assertEqual((grade, present["XFO"], present["Permissions"]), ("B", True, False))
        self.assertEqual(http_probe.grade(headers, https=False)[0], "C")  # HSTS ignored over HTTP

    def test_probe_all_has_no_limit_by_default(self):
        hosts = [f"h{i}.example.com" for i in range(400)]
        with mock.patch.object(http_probe, "probe_host", lambda h, d, s, t: {"host": h, "chain": []}):
            data = http_probe.probe_all(hosts, "example.com", threads=8, extras=False)
            self.assertEqual((data["probed"], data["skipped"]), (400, 0))
            data = http_probe.probe_all(hosts, "example.com", threads=8, limit=100, extras=False)
            self.assertEqual((data["probed"], data["skipped"]), (100, 300))

    def test_findings_aggregate_nonprod_hosts(self):
        data = {"hosts": [{"host": "app.staging.example.com", "status": 200, "https": True, "non_production": True, "auth_wall": False},
                          {"host": "grafana.dev.example.com", "status": 302, "https": True, "non_production": True, "auth_wall": True}]}
        titles = [f["title"] for f in http_probe.findings(data)]
        self.assertIn("1 non-production host(s) publicly reachable without an auth wall", titles)


class IpIntel(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(ipintel.classify(13335, "CLOUDFLARENET", []), ("cdn", "Cloudflare"))
        self.assertEqual(ipintel.classify(16509, "AMAZON-02", ["d1.cloudfront.net"]), ("cdn", "Cloudfront"))
        self.assertEqual(ipintel.classify(16509, "AMAZON-02", []), ("cloud", "AWS"))
        self.assertEqual(ipintel.classify(64500, "ACME-NET - Acme Hosting, FR", [])[0], "other")

    def test_origin_candidates_only_when_main_site_is_behind_cdn(self):
        rows = {"104.16.0.1": {"example.com"}, "51.15.0.1": {"admin.example.com"}, "51.15.0.2": {"mail.example.com"}}
        bulk = {"104.16.0.1": {"asn": 13335, "org": "CLOUDFLARENET"}, "51.15.0.1": {"asn": 12876, "org": "SCALEWAY"},
                "51.15.0.2": {"asn": 12876, "org": "SCALEWAY"}}
        with mock.patch.object(ipintel, "cymru_bulk_bounded", lambda ips: bulk), mock.patch.object(ipintel, "ptr", lambda r, ip: ""):
            data = ipintel.enrich(rows, use_internetdb=False, primary_hosts={"example.com"})
            self.assertEqual(data["origin_candidates"], ["51.15.0.1"])  # mail host excluded
            data = ipintel.enrich({"51.15.0.1": {"example.com"}, "104.16.0.1": {"cdn.example.com"}, "51.15.0.3": {"x.example.com"}},
                                  use_internetdb=False, primary_hosts={"example.com"})
            self.assertEqual(data["origin_candidates"], [])

    def test_ripestat_fills_what_cymru_misses_and_dns_is_last_resort(self):
        ripe_calls, dns_calls = [], []

        def fake_ripe(session, ip, timeout):
            ripe_calls.append(ip)
            return {"asn": 14061, "org": "DIGITALOCEAN-ASN", "prefix": "167.172.4.0/22", "country": "US", "asn_source": "ripestat"}

        def fake_dns(resolver, ip, cache):
            dns_calls.append(ip)
            return {"asn": 1}

        ips = {"104.16.0.1": {"a.example.com"}, "167.172.5.31": {"b.example.com"}}
        bulk = {"104.16.0.1": {"asn": 13335, "org": "CLOUDFLARENET", "asn_source": "cymru"}}
        with mock.patch.object(ipintel, "cymru_bulk_bounded", lambda ips: bulk), mock.patch.object(ipintel, "ripestat_lookup", fake_ripe), \
             mock.patch.object(ipintel, "asn_lookup", fake_dns), mock.patch.object(ipintel, "ptr", lambda r, ip: ""):
            rows = {r["ip"]: r for r in ipintel.enrich(ips, use_internetdb=False)["ips"]}
        self.assertEqual(ripe_calls, ["167.172.5.31"])  # only the IP Cymru did not answer
        self.assertEqual((rows["104.16.0.1"]["asn_source"], rows["167.172.5.31"]["asn_source"]), ("cymru", "ripestat"))
        self.assertEqual(dns_calls, [])

        with mock.patch.object(ipintel, "cymru_bulk_bounded", lambda ips: {}), mock.patch.object(ipintel, "ripestat_lookup", lambda s, ip, t: None), \
             mock.patch.object(ipintel, "asn_lookup", fake_dns), mock.patch.object(ipintel, "ptr", lambda r, ip: ""):
            rows = {r["ip"]: r for r in ipintel.enrich(ips, use_internetdb=False)["ips"]}
        self.assertEqual(rows["104.16.0.1"]["asn_source"], "cymru-dns")  # both services down: DNS fallback

    def test_cymru_bulk_gives_up_at_the_deadline(self):
        import time

        def hanging(ips, timeout, attempts):
            time.sleep(5)
            return {"1.2.3.4": {"asn": 1}}

        with mock.patch.object(ipintel, "cymru_bulk", hanging):
            start = time.monotonic()
            self.assertEqual(ipintel.cymru_bulk_bounded(["1.2.3.4"], deadline=0.3), {})
            self.assertLess(time.monotonic() - start, 2)

    def test_cymru_names(self):
        self.assertEqual(ipintel._cymru_origin_name("1.2.3.4"), "4.3.2.1.origin.asn.cymru.com")
        self.assertTrue(ipintel._cymru_origin_name("2001:db8::1").endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com"))


class HttpTargetSelection(unittest.TestCase):
    def test_private_hosts_are_not_probed(self):
        result = {"records": {"A": {"records": ["93.184.215.14"]}},
                  "subdomains": {"resolved": {"lo.example.com": {"a": ["127.0.0.1"]}, "api.example.com": {"a": ["93.184.215.15"]},
                                              "mixed.example.com": {"a": ["10.0.0.1", "93.184.215.16"]}}}}
        hosts, _ = cli.collect_hosts(None, "example.com", result)
        args = cli.build_parser().parse_args(["example.com", "-H"])
        cli.apply_defaults(args)
        seen = {}

        def fake_probe_all(order, domain, **kwargs):
            seen["order"] = order
            return {"hosts": [], "probed": len(order), "skipped": 0, "alive": 0, "new_names_from_certs": []}

        with mock.patch.object(cli, "build_resolver", lambda *a: mock.Mock(nameservers=["127.0.0.53"])), \
             mock.patch.object(cli, "query", lambda r, n, t: QueryResult(n, t, "OK", records=["x"])), \
             mock.patch.object(cli, "collect_hosts", lambda r, d, res: (hosts, {})), \
             mock.patch.object(cli.http_probe, "probe_all", fake_probe_all):
            out = cli.scan_target("example.com", args, None)
        self.assertEqual(seen["order"], ["example.com", "api.example.com"])
        self.assertEqual(out["http"]["skipped_private"], ["lo.example.com", "mixed.example.com"])


class Propagation(unittest.TestCase):
    def test_outliers_against_majority(self):
        answers = {"8.8.8.8": ["1.1.1.1"], "1.1.1.1": ["1.1.1.1"], "9.9.9.9": ["6.6.6.6"]}

        def fake_ask(server, name, rtype, timeout):
            return "OK", answers[server] if rtype == "A" else [], 10.0

        resolvers = [("G", "8.8.8.8", "US"), ("C", "1.1.1.1", "US"), ("Q", "9.9.9.9", "CH")]
        with mock.patch.object(propagation, "_ask", fake_ask):
            data = propagation.check("example.com", resolvers=resolvers)
        self.assertEqual(data["consistency"]["A"]["agree"], 2)
        self.assertEqual([o["resolver"] for o in data["outliers"]], ["Q"])


class Permutations(unittest.TestCase):
    def test_generation_covers_env_swaps_numbers_and_new_levels(self):
        known = {"api.staging.aws.example.com", "web01.example.com", "admin-dev.example.com"}
        names = set(permutations.generate(known, "example.com"))
        for expected in ("api.prod.aws", "web02", "admin-staging", "dev-web01", "api.dev.aws"):
            self.assertIn(expected, names)
        self.assertFalse({"api.staging.aws", "web01", "admin-dev"} & names)  # known names are never re-generated
        self.assertTrue(all(len(label) <= 63 for n in names for label in n.split(".")))

    def test_guesses_inside_wildcard_subzones_are_never_sent(self):
        sent = []

        def fake_detect(resolver, zone, probes=3):
            return {"192.0.2.10"} if zone.endswith("preview.example.com") else set()

        def fake_bruteforce(resolver, domain, words, threads=20, rate=0.0, progress=None):
            sent.extend(words)
            return bruteforce.BruteforceReport(domain=domain, tried=len(words))

        known = {"admin.preview.example.com", "api.staging.example.com"}
        with mock.patch.object(permutations, "detect_wildcard", fake_detect), mock.patch.object(permutations, "bruteforce", fake_bruteforce):
            data = permutations.run(None, "example.com", known)
        self.assertTrue(sent)
        self.assertFalse([w for w in sent if w.endswith("preview")])
        self.assertIn("preview.example.com", data["wildcard_zones"])
        self.assertGreater(data["skipped_wildcard"], 0)

    def test_limit_and_parent_zones(self):
        known = {f"h{i}.staging.aws.example.com" for i in range(30)}
        self.assertLessEqual(len(permutations.generate(known, "example.com", limit=50)), 50)
        self.assertEqual(bruteforce.parent_zones(known, "example.com")[:2], ["staging.aws", "aws"])


class RecursiveBruteforce(unittest.TestCase):
    def test_recursion_runs_under_sub_zones_and_skips_known(self):
        calls = []

        def fake_bruteforce(resolver, zone, words, threads=20, rate=0.0, progress=None):
            calls.append(zone)
            sub = bruteforce.BruteforceReport(domain=zone, tried=len(words))
            if zone == "staging.example.com":
                sub.found = {"api.staging.example.com": {"a": ["192.0.2.1"]}, "web.staging.example.com": {"a": ["192.0.2.2"]}}
            return sub

        report = bruteforce.BruteforceReport(domain="example.com")
        with mock.patch.object(bruteforce, "bruteforce", fake_bruteforce):
            bruteforce.recursive_bruteforce(None, report, {"web.staging.example.com"}, words=["api", "web"])
        self.assertEqual(calls, ["staging.example.com"])
        self.assertEqual(report.recursive, {"api.staging.example.com": {"a": ["192.0.2.1"], "parent": "staging.example.com"}})


class ZoneWalk(unittest.TestCase):
    def test_walk_follows_chain_and_detects_black_lies(self):
        import dns.name
        chain = {"example.com.": ("a.example.com.", ["A", "NS", "SOA"]), "a.example.com.": ("mail.example.com.", ["A"]),
                 "mail.example.com.": ("example.com.", ["MX"])}

        def fake_next(server, current, timeout):
            nxt, types = chain[current.to_text()]
            return dns.name.from_text(nxt), types

        table = {("example.com", "NS"): ["ns1.example.com."], ("example.com", "DNSKEY"): ["257 3 13 x"], ("example.com", "NSEC3PARAM"): []}
        with mock.patch.object(zone_walk, "query", fake_query_factory(table)), \
             mock.patch.object(zone_walk, "resolve_host_ips", lambda h, t: ["192.0.2.1"]), \
             mock.patch.object(zone_walk, "next_name", fake_next):
            data = zone_walk.walk(None, "example.com", resolve=False)
        self.assertEqual((data["mode"], data["complete"]), ("nsec", True))
        self.assertEqual(data["names"], {"a.example.com": ["A"], "mail.example.com": ["MX"]})
        self.assertEqual(zone_walk.findings(data)[0]["severity"], "LOW")

        chain = {"example.com.": ("\\000.example.com.", ["A"])}
        with mock.patch.object(zone_walk, "query", fake_query_factory(table)), \
             mock.patch.object(zone_walk, "resolve_host_ips", lambda h, t: ["192.0.2.1"]), \
             mock.patch.object(zone_walk, "next_name", fake_next):
            data = zone_walk.walk(None, "example.com", resolve=False)
        self.assertEqual(data["mode"], "nsec-synthetic")
        self.assertEqual(data["names"], {})

    def test_nsec3_is_not_walked(self):
        table = {("example.com", "NS"): ["ns1.example.com."], ("example.com", "DNSKEY"): ["257 3 13 x"],
                 ("example.com", "NSEC3PARAM"): ["1 0 0 -"]}
        with mock.patch.object(zone_walk, "query", fake_query_factory(table)), \
             mock.patch.object(zone_walk, "resolve_host_ips", lambda h, t: ["192.0.2.1"]):
            self.assertEqual(zone_walk.walk(None, "example.com")["mode"], "nsec3")


class WellKnown(unittest.TestCase):
    def test_active_directory_srv_is_reported(self):
        data = {"srv": [{"name": "_ldap._tcp.dc._msdcs.example.com", "service": "Active Directory domain controllers",
                         "records": [{"target": "dc1.corp.example.com", "port": 389, "priority": 0, "weight": 0}]}],
                "txt": [], "hosts": [{"name": "adfs.example.com", "meaning": "ADFS federation server"}]}
        titles = [f["title"] for f in wellknown.findings(data)]
        self.assertIn("Active Directory / Kerberos SRV records in public DNS", titles)
        self.assertIn("Federation server exposed: adfs.example.com", titles)


class Cloud(unittest.TestCase):
    def test_brand_candidates(self):
        self.assertEqual(cloud.brand_candidates("example.co.uk"), ["example"])
        self.assertEqual(cloud.brand_candidates("my-brand.fr"), ["my-brand", "mybrand"])

    def test_findings_never_expose_content(self):
        data = {"microsoft": {"namespace": "Federated", "tenant_id": "x", "tenant_region": "EU", "federation_host": "adfs.example.com"},
                "saas": [{"platform": "Okta", "url": "https://example.okta.com/", "meaning": "SSO", "method": "http"}],
                "firebase": [{"project": "p", "database": {"https://p.firebaseio.com": "PUBLIC READ"}, "storage": {"p.appspot.com": "locked"}}]}
        by_sev = {f["severity"]: f["title"] for f in cloud.findings(data)}
        self.assertIn("world-readable", by_sev["HIGH"])
        titles = " ".join(f["title"] for f in cloud.findings(data))
        self.assertIn("Federated sign-in via adfs.example.com", titles)


class Takeover(unittest.TestCase):
    def test_nxdomain_on_claimable_service(self):
        verdict = checks.verify_takeover("old.example.com", {"target": "gone.azurewebsites.net", "dangling": True})
        self.assertEqual(verdict["verdict"], "likely")

    def test_fingerprint_match_and_miss(self):
        class FakeRaw:
            def __init__(self, body):
                self.body = body

            def read(self, *_a, **_k):
                return self.body

        def fake_get(body):
            return lambda *a, **k: mock.Mock(raw=FakeRaw(body), close=lambda: None)

        info = {"target": "acme.github.io"}
        with mock.patch.object(checks, "resolve_host_ips", lambda h, t: ["185.199.108.153"]), \
             mock.patch("requests.get", fake_get(b"<h1>There isn't a GitHub Pages site here.</h1>")):
            self.assertEqual(checks.verify_takeover("docs.example.com", info)["verdict"], "fingerprint")
        with mock.patch.object(checks, "resolve_host_ips", lambda h, t: ["185.199.108.153"]), \
             mock.patch("requests.get", fake_get(b"<h1>Welcome</h1>")):
            self.assertEqual(checks.verify_takeover("docs.example.com", info)["verdict"], "not vulnerable")
        with mock.patch.object(checks, "resolve_host_ips", lambda h, t: ["127.0.0.1"]):
            self.assertEqual(checks.verify_takeover("docs.example.com", info)["verdict"], "not checked")


class WebExtras(unittest.TestCase):
    def test_murmur3_matches_mmh3_reference_values(self):
        self.assertEqual(web_extras.murmur3_32(b"foo"), -156908512)
        self.assertEqual(web_extras.murmur3_32(b"hello"), 613153351)
        self.assertEqual(web_extras.murmur3_32(b"Hello, world!"), -1070186941)

    def test_security_txt(self):
        info = web_extras.parse_security_txt("Contact: mailto:security@example.com\nPolicy: https://hackerone.com/example\n"
                                             "Expires: 2001-01-01T00:00:00Z\n# comment: ignored\n")
        self.assertEqual(info["contact"], ["mailto:security@example.com"])
        self.assertEqual(info["bug_bounty"], ["hackerone.com"])
        self.assertTrue(info["expired"])

    def test_robots_content_is_kept_and_rendered(self):
        robots = web_extras.parse_robots("User-agent: *\r\n# internal\r\nDisallow: /admin/\r\nAllow: /admin/help\r\n")
        self.assertEqual((robots["allow"], robots["lines"]), (["/admin/help"], 4))
        self.assertIn("Disallow: /admin/", robots["raw"])
        origins = [{"origin": "https://example.com", "robots": robots}, {"origin": "https://www.example.com", "robots": robots}]
        page = html_report._robots_files(origins)
        self.assertEqual(page.count("<pre"), 1)  # identical files are shown once
        self.assertIn('<span class="warn">Disallow: /admin/</span>', page)
        self.assertIn("https://www.example.com", page)

    def test_robots_and_sitemap(self):
        robots = web_extras.parse_robots("User-agent: *\nDisallow: /admin/\nDisallow: /blog\nDisallow: /admin/\nSitemap: https://example.com/s.xml")
        self.assertEqual((robots["disallow_count"], robots["interesting"], robots["sitemaps"]), (2, ["/admin/"], ["https://example.com/s.xml"]))
        sitemap = web_extras.parse_sitemap("<urlset><url><loc>https://shop.example.com/a</loc></url><url><loc>https://other.org/</loc></url></urlset>", "example.com")
        self.assertEqual((sitemap["urls"], sitemap["hosts"]), (2, ["shop.example.com"]))


class Netblocks(unittest.TestCase):
    def test_spf_ranges_follow_only_same_domain_includes(self):
        table = {("example.com", "TXT"): ['"v=spf1 ip4:192.0.2.0/24 include:_spf.example.com include:_spf.google.com -all"'],
                 ("_spf.example.com", "TXT"): ['"v=spf1 ip4:198.51.100.7 ip6:2001:db8::/48 -all"'],
                 ("_spf.google.com", "TXT"): ['"v=spf1 ip4:203.0.113.0/24 -all"']}
        with mock.patch.object(email_security, "query", fake_query_factory(table)):
            cidrs = [r["cidr"] for r in netblocks.spf_ranges(None, "example.com")]
        self.assertEqual(cidrs, ["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/48"])

    def test_ptr_sweep_prefers_small_ranges(self):
        seen = []

        def fake_query(_r, name, rtype):
            seen.append(name)
            return QueryResult(name, rtype, "OK", records=["host.example.com."])

        ranges = [{"cidr": "10.0.0.0/24", "source": "x"}, {"cidr": "192.0.2.8/30", "source": "spf"}]
        with mock.patch.object(netblocks, "query", fake_query):
            data = netblocks.ptr_sweep(None, ranges, limit=3, threads=1)
        self.assertEqual(data["swept"], 3)
        self.assertTrue(seen[0].startswith("9.2.0.192"))  # the /30 is swept before the /24


class History(unittest.TestCase):
    def test_diff_compares_only_common_types_and_modules(self):
        old = {"started": "2026-01-01", "records": {"A": {"records": ["1.1.1.1"]}, "CERT": {"records": ["x"]}},
               "subdomains": {"subdomains": ["a.example.com"]}, "email": {}, "findings": [{"severity": "LOW", "title": "t"}]}
        new = {"started": "2026-02-01", "records": {"A": {"records": ["2.2.2.2"]}},
               "subdomains": {"subdomains": ["a.example.com", "b.example.com"]}, "findings": []}
        changes = history.diff(old, new)["changes"]
        self.assertEqual(changes["A records"], {"added": ["2.2.2.2"], "removed": ["1.1.1.1"]})
        self.assertEqual(changes["subdomains"]["added"], ["b.example.com"])
        self.assertNotIn("CERT records", changes)
        self.assertNotIn("findings", changes)  # different module sets

    def test_save_is_private_and_latest_reads_it_back(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = history.save(Path(tmp), {"target": "example.com", "started": "x"})
            self.assertEqual(oct(path.stat().st_mode)[-3:], "600")
            self.assertEqual(history.latest(Path(tmp), "example.com")[1]["started"], "x")


class Delegations(unittest.TestCase):
    def test_provider_detection(self):
        self.assertEqual(delegations.provider_of("ns-123.awsdns-45.com."), ("AWS Route 53", "edge"))
        self.assertEqual(delegations.provider_of("ns1.digitalocean.com"), ("DigitalOcean", "vulnerable"))
        self.assertIsNone(delegations.provider_of("ns1.example.com"))

    def test_findings_rank_claimable_providers_high(self):
        data = {"delegations": [
            {"zone": "dev.example.com", "ns": ["ns1.digitalocean.com"], "healthy": False, "provider": "DigitalOcean", "claimable": "vulnerable",
             "servers": [{"ns": "ns1.digitalocean.com", "status": "REFUSED"}]},
            {"zone": "old.example.com", "ns": ["ns.old.example.com"], "healthy": False, "servers": [{"ns": "ns.old.example.com", "status": "timeout"}]},
            {"zone": "ok.example.com", "ns": ["ns1.example.net"], "healthy": True, "servers": [{"ns": "ns1.example.net", "status": "ok"}]}]}
        found = {f["title"]: f["severity"] for f in delegations.findings(data)}
        self.assertEqual(found, {"NS delegation takeover candidate: dev.example.com (DigitalOcean)": "HIGH",
                                 "Lame delegation: old.example.com": "LOW"})


class ExpiredReferences(unittest.TestCase):
    def test_collects_external_references_only(self):
        result = {"records": {"MX": {"records": ["10 mx.mailvendor.io."]}, "NS": {"records": ["ns1.example.com."]}, "CNAME": {"records": []}},
                  "subdomains": {"resolved": {"shop.example.com": {"cname": "shops.gone-vendor.com"}}},
                  "email": {"dmarc_tags": {"rua": "mailto:d@reports.io,mailto:x@example.com"}}}
        with mock.patch.object(expired, "spf_tree", lambda r, d: {"_spf.oldmailer.net"}):
            refs = expired.collect_references(None, "example.com", result)
        self.assertEqual(refs, {"mx.mailvendor.io": {"MX"}, "shops.gone-vendor.com": {"CNAME"}, "_spf.oldmailer.net": {"SPF include"},
                                "reports.io": {"DMARC report"}})

    def test_findings_severity_follows_reference_kind(self):
        data = {"domains": [{"domain": "oldmailer.net", "hosts": ["_spf.oldmailer.net"], "kinds": ["SPF include"], "state": "unregistered"},
                            {"domain": "fine.com", "hosts": ["mx.fine.com"], "kinds": ["MX"], "state": "registered"},
                            {"domain": "maybe.xyz", "hosts": ["a.maybe.xyz"], "kinds": ["CNAME"], "state": "available?"}]}
        found = {f["title"].split(" is ")[0]: f["severity"] for f in expired.findings(data)}
        self.assertEqual(found, {"Referenced domain oldmailer.net": "HIGH", "Referenced domain maybe.xyz": "MEDIUM"})


class Buckets(unittest.TestCase):
    def test_states(self):
        self.assertIsNone(buckets._state(404, "<Code>NoSuchBucket</Code>"))
        self.assertEqual(buckets._state(403, "<Code>AccessDenied</Code>"), "exists (private)")
        self.assertEqual(buckets._state(301, "<Code>PermanentRedirect</Code>"), "exists (private)")
        self.assertEqual(buckets._state(200, "<ListBucketResult xmlns=...>"), "PUBLIC LIST")

    def test_only_referenced_buckets_are_attributed(self):
        data = {"found": [{"provider": "AWS S3", "name": "acme-www", "url": "u1", "state": "PUBLIC LIST", "source": "guessed from the brand"},
                          {"provider": "AWS S3", "name": "acme-assets", "url": "u2", "state": "PUBLIC LIST", "source": "referenced by the target"}]}
        found = {f["severity"]: f["title"] for f in buckets.findings(data)}
        self.assertEqual(found["HIGH"], "Publicly listable AWS S3 bucket referenced by the target: acme-assets")
        self.assertIn("1 publicly listable bucket(s) match brand-like names", found["INFO"])

    def test_candidate_names_are_valid_bucket_names(self):
        names = buckets.candidate_names(["acme"], ["Acme_Bad", "acme-cdn"])
        self.assertIn("acme-backup", names)
        self.assertNotIn("Acme_Bad", names)
        self.assertEqual(len(names), len(set(names)))


class JavaScript(unittest.TestCase):
    def test_extraction_and_masking(self):
        text = ('fetch("/api/v2/users"); u="https://internal.example.com/v1/x"; k="AKIAABCDEFGHIJKLMNOP"; '
                's="https://acme-assets.s3.amazonaws.com/logo.png"; t="sk_live_' + "a" * 24 + '"')
        found = js_analysis.analyze_text(text, "example.com")
        self.assertEqual(found["endpoints"], {"/api/v2/users", "/v1/x"})
        self.assertEqual(found["hosts"], {"internal.example.com"})
        self.assertEqual(found["buckets"], {"acme-assets"})
        values = {s["type"]: s["value"] for s in found["secrets"]}
        self.assertEqual(values["AWS access key ID"], "AKIA…MNOP")
        self.assertNotIn("a" * 24, " ".join(values.values()))  # never the full secret

    def test_findings_skip_known_hosts(self):
        data = {"secrets": [{"type": "Stripe live secret key", "value": "sk_l…aaaa", "severity": "HIGH", "file": "app.js"}],
                "hosts": ["a.example.com", "b.example.com"], "endpoints": [], "source_maps": []}
        titles = {f["title"] for f in js_analysis.findings(data, {"a.example.com"})}
        self.assertIn("Stripe live secret key exposed in JavaScript", titles)
        self.assertIn("1 new hostname(s) referenced in JavaScript", titles)


class RelatedAndArchive(unittest.TestCase):
    def test_organisations_skip_redacted(self):
        result = {"whois": {"registrant": {"organization": "REDACTED FOR PRIVACY"}},
                  "http": {"hosts": [{"tls": {"subject_org": "Acme Corp"}}]}}
        self.assertEqual(related.organisations(result), ["Acme Corp"])

    def test_archive_classification(self):
        rows = [["https://x.example.com/backup.sql", "200", "text/plain"], ["https://example.com/admin/?next=/a", "302", "text/html"],
                ["https://example.com/.well-known/openid-configuration", "200", "application/json"],
                ["https://api.example.com/v1/users/42?id=1", "200", "application/json"]]
        data = archive.analyze(rows, "example.com", {"example.com"})
        self.assertEqual([u["url"] for u in data["sensitive"]], ["https://x.example.com/backup.sql"])
        self.assertEqual(data["api_endpoints"], ["api.example.com/v1/users/{id}"])
        self.assertEqual(set(data["interesting_params"]), {"next", "id"})
        self.assertEqual(data["new_hosts"], ["api.example.com", "x.example.com"])


class MailAndDnssec(unittest.TestCase):
    def test_mta_sts_parsing_and_mx_matching(self):
        policy = email_security.parse_mta_sts("version: STSv1\nmode: enforce\nmx: mx1.example.com\nmx: *.mail.example.net\nmax_age: 604800")
        self.assertEqual((policy["mode"], policy["mx"]), ("enforce", ["mx1.example.com", "*.mail.example.net"]))
        self.assertTrue(email_security.mx_matches("a.mail.example.net", "*.mail.example.net"))
        self.assertFalse(email_security.mx_matches("a.b.mail.example.net", "*.mail.example.net"))

    def test_deprecated_algorithm_and_short_lived_signatures(self):
        table = {("example.com", "DS"): ["1 7 1 abcd"], ("example.com", "DNSKEY"): ["257 3 7 AwEAAa"]}
        report = checks.ChecksReport(domain="example.com")
        with mock.patch.object(checks, "query", fake_query_factory(table)), \
             mock.patch.object(checks, "signature_validity", lambda r, d: {"window_hours": 48, "remaining_hours": 20}):
            checks.check_dnssec(None, report)
        titles = [f.title for f in report.findings]
        self.assertIn("Deprecated DNSSEC algorithm 7 (RSASHA1-NSEC3-SHA1)", titles)
        self.assertIn("DS record uses only a SHA-1 digest", titles)
        self.assertFalse(any("expire" in t for t in titles))  # online signing with a 48h window is normal


class AssetsView(unittest.TestCase):
    def test_merges_modules_and_ranks_risky_hosts_first(self):
        result = {"records": {"A": {"records": ["192.0.2.1"]}},
                  "subdomains": {"subdomains": ["a.example.com", "old.example.com"], "host_sources": {"a.example.com": ["crt.sh"]},
                                 "resolved": {"a.example.com": {"a": ["192.0.2.2"]}, "old.example.com": {"cname": "gone.io", "dangling": True}}},
                  "ips": {"ips": [{"ip": "192.0.2.2", "provider": "Acme Cloud", "type": "cloud", "asn": 64500, "hosts": ["a.example.com"]}]},
                  "http": {"hosts": [{"host": "a.example.com", "status": 200, "title": "Admin", "url": "https://a.example.com/",
                                      "chain": [{"status": 200}], "grade": "F", "non_production": False}]}}
        rows = assets.build("example.com", result)
        self.assertEqual(rows[0]["host"], "old.example.com")
        self.assertIn("dangling CNAME", rows[0]["flags"])
        web = next(r for r in rows if r["host"] == "a.example.com")
        self.assertEqual((web["network"], web["http"]["title"], web["sources"]), ("Acme Cloud", "Admin", ["crt.sh"]))


class Screenshots(unittest.TestCase):
    def test_guard_blocks_private_and_loopback(self):
        guard = screenshots.AddressGuard()
        with mock.patch("socket.getaddrinfo", lambda host, port: [(None, None, None, None, ("10.1.2.3", 0))]):
            self.assertTrue(guard.blocked("http://intranet.example.com/"))
        for url, expected in (("http://127.0.0.1:8080/", True), ("http://[::1]/", True), ("http://192.168.1.1/", True),
                              ("http://localhost:3000/", True), ("https://93.184.215.14/", False), ("data:text/plain,x", False)):
            self.assertEqual(guard.blocked(url), expected, url)

    def test_no_backend_is_reported_not_raised(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(screenshots, "playwright_available", lambda: False), \
             mock.patch.object(screenshots, "chromium_binary", lambda: None):
            data = screenshots.capture([{"host": "a.example.com", "url": "https://a.example.com/"}], "example.com", out_dir=tmp)
        self.assertEqual(data["backend"], "none")
        self.assertIn("neither Playwright nor", data["error"])

    def test_identical_pages_are_grouped_and_real_content_comes_first(self):
        def row(host, status, title):
            return {"host": host, "status": status, "title": title, "chain": [{"url": f"https://{host}/", "status": status}]}

        rows = [row(f"x{i}.preview.example.com", 525, "example.com | 525: SSL handshake failed") for i in range(40)]
        rows += [row(f"app{i}.example.com", 200, "Sign in · Cloudflare Access") for i in range(12)]
        rows += [row("example.com", 200, "Home"), row("api.example.com", 401, "")]
        targets, beyond = screenshots.select_targets(rows, "example.com", limit=3)
        self.assertEqual([t["host"] for t in targets], ["example.com", "api.example.com", "app0.example.com"])
        self.assertEqual(len(targets[2]["similar"]), 11)
        self.assertEqual(beyond, 1)  # the 525 group is last and falls beyond the limit

    def test_zero_limit_means_every_distinct_page(self):
        rows = [{"host": f"h{i}.example.com", "status": 200, "title": f"page {i}", "chain": [{"url": f"https://h{i}.example.com/"}]}
                for i in range(250)]
        targets, beyond = screenshots.select_targets(rows, "example.com")
        self.assertEqual((len(targets), beyond), (250, 0))
        targets, beyond = screenshots.select_targets(rows, "example.com", limit=10)
        self.assertEqual((len(targets), beyond), (10, 240))

    def test_cli_backend_captions_come_from_the_web_probe(self):
        import tempfile
        targets = [{"host": "a.example.com", "url": "https://a.example.com/", "status": 200, "title": "Admin", "similar": ["b.example.com"]}]
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(screenshots, "playwright_available", lambda: False), \
             mock.patch.object(screenshots, "chromium_binary", lambda: "/usr/bin/chromium"), \
             mock.patch.object(screenshots, "_cli_one", lambda b, t, out, timeout: {"host": t["host"], "url": t["url"]}):
            data = screenshots.capture(targets, "example.com", out_dir=tmp)
        shot = data["shots"][0]
        self.assertEqual((shot["status"], shot["title"], shot["similar"]), (200, "Admin", ["b.example.com"]))

    def test_safe_file_names(self):
        self.assertEqual(screenshots.safe_name("A.Example.com"), "a.example.com")
        self.assertNotIn("/", screenshots.safe_name("../../etc/passwd"))

    def test_html_gallery_embeds_images_without_local_paths(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            image = f"{tmp}/a.example.com.jpg"
            with open(image, "wb") as handle:
                handle.write(b"\xff\xd8\xff\xe0fake-jpeg")
            result = {"target": "example.com", "resolver": [], "started": "", "findings": [], "assets": [],
                      "screenshots": {"backend": "playwright", "dir": tmp, "shots": [{"host": "a.example.com", "file": image, "status": 200}]}}
            page = html_report.render([result])
        self.assertIn("data:image/jpeg;base64,", page)
        self.assertNotIn(tmp, page)  # the local folder never appears in the report


class Wayback(unittest.TestCase):
    class FakeResponse:
        def __init__(self, status=200, lines=(), stall_after=None, headers=None):
            self.status_code, self.lines, self.stall_after, self.headers = status, list(lines), stall_after, headers or {}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def raise_for_status(self):
            if self.status_code >= 400:
                raise wayback.requests.HTTPError(str(self.status_code))

        def iter_lines(self, decode_unicode=True):
            for i, line in enumerate(self.lines):
                if self.stall_after is not None and i == self.stall_after:
                    raise wayback.requests.Timeout("stalled")
                yield line

    class FakeSession:
        def __init__(self, responses):
            self.responses, self.calls = list(responses), 0

        def get(self, *args, **kwargs):
            self.calls += 1
            return self.responses.pop(0)

    def setUp(self):
        wayback.clear_cache()

    def test_one_download_is_shared_between_modules(self):
        session = self.FakeSession([self.FakeResponse(lines=["https://a.example.com/x 200 text/html", "https://b.example.com/ 301 text/html"])])
        first = wayback.fetch("example.com", session=session)
        second = wayback.fetch("example.com", session=session)
        self.assertEqual(session.calls, 1)
        self.assertIs(first, second)
        self.assertEqual(first["rows"][0], ["https://a.example.com/x", "200", "text/html"])
        self.assertTrue(first["complete"])

    def test_retries_after_rate_limit(self):
        session = self.FakeSession([self.FakeResponse(status=429, headers={"Retry-After": "0"}),
                                    self.FakeResponse(lines=["https://a.example.com/ 200 text/html"])])
        data = wayback.fetch("example.com", session=session)
        self.assertEqual((session.calls, len(data["rows"]), data["complete"]), (2, 1, True))

    def test_stalled_stream_keeps_partial_rows(self):
        lines = ["https://a.example.com/ 200 text/html", "https://b.example.com/ 200 text/html", "never read"]
        session = self.FakeSession([self.FakeResponse(lines=lines, stall_after=2)])
        data = wayback.fetch("example.com", session=session)
        self.assertEqual(len(data["rows"]), 2)
        self.assertFalse(data["complete"])
        self.assertIn("partial", data["error"])

    def test_subdomain_source_reports_total_failure(self):
        with mock.patch.object(wayback, "fetch", lambda domain, **kw: {"rows": [], "error": "timed out", "complete": False}):
            with self.assertRaises(ValueError):
                subdomains.src_wayback("example.com", None, 5)
        rows = [["https://dev.example.com/a", "200", "text/html"], ["https://other.org/", "200", "text/html"]]
        with mock.patch.object(wayback, "fetch", lambda domain, **kw: {"rows": rows, "error": None, "complete": True}):
            self.assertEqual(subdomains.src_wayback("example.com", None, 5), {"dev.example.com"})


class HtmlReport(unittest.TestCase):
    def test_render_escapes_and_contains_sections(self):
        result = {"target": "example.com", "resolver": ["127.0.0.1"], "started": "2026-01-01T00:00:00",
                  "records": {"TXT": {"records": ['"<script>alert(1)</script>"'], "status": "OK", "ttl": 60}},
                  "findings": [{"severity": "HIGH", "title": "Zone transfer allowed", "detail": "x"}],
                  "stats": {"findings": 1}}
        page = html_report.render([result])
        self.assertIn("<!doctype html>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn('id="t0-records"', page)


class HtmlInteractive(unittest.TestCase):
    def test_finding_hosts_matches_whole_names_only(self):
        hosts = ["api.example.com", "example.com"]
        finding = {"title": "Dangling CNAME: api.example.com -> gone.herokuapp.com", "detail": "seen from example.com.evil.io"}
        self.assertEqual(html_report.finding_hosts(finding, hosts), ["api.example.com"])
        both = {"title": "2 host(s) without HTTPS", "detail": "api.example.com, example.com."}
        self.assertEqual(html_report.finding_hosts(both, hosts), ["api.example.com", "example.com"])

    def test_reproduce_commands(self):
        axfr = {"title": "Zone transfer allowed on ns1.example.com (192.0.2.53)", "detail": ""}
        self.assertEqual(html_report.reproduce(axfr, "example.com"), "dig AXFR example.com @192.0.2.53")
        self.assertEqual(html_report.reproduce({"title": "No DMARC record", "detail": ""}, "example.com"), "dig +short TXT _dmarc.example.com")
        favicon = {"title": "Favicon fingerprint", "detail": "Shodan: http.favicon.hash:-123456"}
        self.assertEqual(html_report.reproduce(favicon, "example.com"), "http.favicon.hash:-123456")
        self.assertIsNone(html_report.reproduce({"title": "Something else", "detail": ""}, "example.com"))

    def _result(self, tmp):
        image = f"{tmp}/www.example.com.jpg"
        with open(image, "wb") as handle:
            handle.write(b"\xff\xd8\xff\xe0fake-jpeg")
        web = {"status": 200, "chain": [301, 200], "url": "https://www.example.com/", "title": "</script><b>x", "tech": ["nginx"], "grade": "C"}
        assets_rows = [
            {"host": "www.example.com", "ips": ["192.0.2.10"], "flags": [], "sources": ["crt.sh"], "network": "Acme", "network_type": "cloud",
             "http": web, "screenshot": image},
            {"host": "web2.example.com", "ips": ["192.0.2.11"], "flags": [], "sources": ["crt.sh"], "http": dict(web), "screenshot": image},
        ]
        return {"target": "example.com", "resolver": [], "started": "", "assets": assets_rows,
                "findings": [{"severity": "LOW", "title": "Weak headers on www.example.com", "detail": ""}],
                "http": {"hosts": [{"host": "www.example.com", "headers": {"strict-transport-security": None, "x-frame-options": "DENY"}}]},
                "screenshots": {"backend": "playwright", "dir": tmp,
                                "shots": [{"host": "www.example.com", "file": image, "status": 200, "similar": ["web2.example.com"]}]}}

    def test_hosts_data_feeds_the_panel(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            html_report._IMAGE_IDS.clear()
            html_report._IMAGE_DATA.clear()
            data = html_report.hosts_data(self._result(tmp))
        www = data["www.example.com"]
        self.assertEqual((www["status"], www["chain"], www["grade"]), (200, [301, 200], "C"))
        self.assertEqual(www["missing_headers"], ["strict-transport-security"])
        self.assertEqual(www["findings"], [{"severity": "LOW", "title": "Weak headers on www.example.com"}])
        self.assertEqual(www["shot"], data["web2.example.com"]["shot"])  # grouped hosts share one image
        self.assertEqual(data["web2.example.com"]["findings"], [])

    def test_render_embeds_each_image_once_and_escapes_json(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            page = html_report.render([self._result(tmp)])
        self.assertEqual(page.count("data:image/jpeg;base64,"), 1)  # used by 2 rows, the gallery and the panel
        self.assertIn('data-shot="i1"', page)
        self.assertNotIn("</script><b>x", page)  # a page title cannot close the JSON block
        self.assertIn("&lt;/script&gt;&lt;b&gt;x", page)
        self.assertIn('id="hosts-data"', page)
        self.assertIn('data-export="csv"', page)

    def test_screenshot_browser_falls_back_when_text_is_missing(self):
        import asyncio

        class Browser:
            def __init__(self, name):
                self.name, self.closed = name, False

            async def close(self):
                self.closed = True

        launched = []

        class Chromium:
            async def launch(self, **kwargs):
                launched.append(Browser("system" if kwargs.get("executable_path") else "bundled"))
                return launched[-1]

        class P:
            chromium = Chromium()

        async def renders(browser):
            return browser.name == "system"

        with mock.patch.object(screenshots, "_text_renders", renders), \
             mock.patch.object(screenshots, "chromium_binary", lambda: "/usr/bin/chromium"):
            browser, info = asyncio.run(screenshots._launch_with_text(P(), RuntimeError))
        self.assertEqual(browser.name, "system")
        self.assertTrue(launched[0].closed)
        self.assertIn("note", info)
        self.assertNotIn("/usr/bin/chromium", str(info))  # no local paths in the report

        async def never(browser):
            return False

        with mock.patch.object(screenshots, "_text_renders", never), \
             mock.patch.object(screenshots, "chromium_binary", lambda: None):
            browser, info = asyncio.run(screenshots._launch_with_text(P(), RuntimeError))
        self.assertIn("warning", info)


class DataSources(unittest.TestCase):
    def test_reason_is_plain_words(self):
        self.assertEqual(sources.reason("HTTPSConnectionPool(host='crt.sh', port=443): Read timed out. (read timeout=15.0)"), "timed out")
        self.assertEqual(sources.reason("502 Server Error: Bad Gateway for url: https://crt.sh/?q=x"), "server error (HTTP 502)")
        self.assertEqual(sources.reason("429 Client Error: Too Many Requests for url: https://otx.alienvault.com/"), "rate limited (HTTP 429)")
        self.assertEqual(sources.reason("HTTP 429"), "rate limited (HTTP 429)")
        self.assertEqual(sources.reason("HTTPSConnectionPool(host='x', port=443): Max retries exceeded"), "unreachable")
        self.assertEqual(sources.reason("daily free quota exceeded"), "daily free quota exceeded")

    def test_collect_names_every_platform(self):
        result = {"subdomains": {"sources": {"crt.sh": 157, "hackertarget": 50, "alienvault": 0, "wayback": 0, "axfr": 3},
                                 "source_errors": {"crt.sh": "Read timed out.", "alienvault": "429 Client Error", "wayback": "HTTP 429"},
                                 "cached": {"crt.sh": "2026-11-30"}},
                  "archive": {"error": "Wayback Machine: HTTP 429", "urls": 0},
                  "ips": {"sources": {"Team Cymru": {"ok": 0, "total": 4}, "RIPEstat": {"ok": 4, "total": 4},
                                      "Shodan InternetDB": {"ok": 3, "total": 4}}},
                  "related": {"crtsh": {"Acme SAS": "crt.sh unavailable"}}}
        rows = {(r["source"], r["used_for"]): r for r in sources.collect(result)}
        self.assertEqual(rows[("crt.sh", "subdomains")]["state"], "cached")
        self.assertEqual(rows[("HackerTarget", "subdomains")]["state"], "ok")
        self.assertEqual(rows[("AlienVault OTX", "subdomains")]["reason"], "rate limited (HTTP 429)")
        self.assertIn(("Wayback Machine", "subdomains and archived URLs"), rows)  # one download, one row
        self.assertEqual(rows[("Team Cymru", "IP owners")]["state"], "ok")  # RIPEstat filled every gap
        self.assertEqual(rows[("Shodan InternetDB", "open ports and CVEs")]["state"], "partial")
        self.assertEqual(rows[("crt.sh", "related domains (organisation search)")]["state"], "failed")
        self.assertNotIn("axfr", str(rows))  # only third-party platforms are listed
        bad = {r["source"] for r in sources.problems(list(rows.values()))}
        self.assertEqual(bad, {"crt.sh", "AlienVault OTX", "Wayback Machine", "Shodan InternetDB"})

    def test_failed_source_reuses_its_last_result(self):
        import tempfile

        def works(domain, session, timeout):
            return {"a.example.com", "b.example.com"}

        def fails(domain, session, timeout):
            raise subdomains.requests.Timeout("Read timed out.")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"XDG_CACHE_HOME": tmp}):
            subdomains.enumerate_passive("example.com", sources={"crt.sh": works})
            report = subdomains.enumerate_passive("example.com", sources={"crt.sh": fails})
            fresh = subdomains.enumerate_passive("example.com", sources={"crt.sh": fails}, cache=False)
        self.assertEqual(report.subdomains, {"a.example.com", "b.example.com"})
        self.assertIn("crt.sh", report.cached)
        self.assertIn("crt.sh", report.source_errors)  # the failure stays visible
        self.assertEqual(fresh.subdomains, set())

    def test_crtsh_retries_timeouts(self):
        calls = []

        class Session:
            def get(self, url, **kwargs):
                calls.append(kwargs["timeout"])
                if len(calls) < 3:
                    raise subdomains.requests.Timeout("Read timed out.")
                response = mock.Mock(status_code=200)
                response.json.return_value = [{"name_value": "a.example.com\n*.b.example.com"}]
                return response

        with mock.patch.object(subdomains.time, "sleep", lambda s: None):
            found = subdomains.src_crtsh("example.com", Session(), 15.0)
        self.assertEqual(found, {"a.example.com", "b.example.com"})
        self.assertEqual(len(calls), 3)
        self.assertGreaterEqual(calls[0][1], 60.0)  # crt.sh gets a long read timeout

    def test_certspotter_follows_pages(self):
        pages = {None: [{"id": "1", "dns_names": ["a.example.com"]}, {"id": "2", "dns_names": ["b.example.com"]}],
                 "2": [{"id": "3", "dns_names": ["c.example.com"]}], "3": []}

        def fake_get(session, url, timeout, params=None, **kwargs):
            response = mock.Mock()
            response.json.return_value = pages[params.get("after")]
            return response

        with mock.patch.object(subdomains, "_get", fake_get):
            found = subdomains.src_certspotter("example.com", None, 10.0)
        self.assertEqual(found, {"a.example.com", "b.example.com", "c.example.com"})

    def test_html_warns_about_failed_sources(self):
        result = {"target": "example.com", "resolver": [], "started": "", "findings": [], "assets": [],
                  "subdomains": {"count": 1, "subdomains": ["a.example.com"], "sources": {"crt.sh": 0, "hackertarget": 1},
                                 "source_errors": {"crt.sh": "Read timed out."}}}
        page = html_report.render([result])
        self.assertIn("Incomplete results", page)
        self.assertIn("crt.sh ✗ timed out", page)
        self.assertNotIn("position:sticky;top:57px", page)  # table headers stay in place


class SubdomainList(unittest.TestCase):
    def test_one_list_with_every_name(self):
        result = {"target": "example.com", "resolver": [], "started": "", "findings": [],
                  "subdomains": {"count": 4, "subdomains": ["a.example.com", "gone.example.com", "old.example.com", "x.example.com"],
                                 "sources": {"crt.sh": 4}, "host_sources": {"a.example.com": ["crt.sh"], "old.example.com": ["crt.sh"]},
                                 "resolved": {"a.example.com": {"a": ["192.0.2.1"]}, "gone.example.com": {"cname": "gone.herokuapp.com", "dangling": True}}},
                  "overview": {"surface": {"subdomains": 5}},
                  "assets": [{"host": "example.com", "ips": ["192.0.2.9"], "flags": [], "sources": ["apex"]},
                             {"host": "a.example.com", "ips": ["192.0.2.1"], "flags": [], "sources": ["crt.sh"]},
                             {"host": "brute.example.com", "ips": ["192.0.2.2"], "flags": [], "sources": ["bruteforce"]}]}
        note, body = html_report.subdomain_list(result, 0, "example.com")
        self.assertEqual(note, "5 names · 2 resolve · 2 without an address")
        self.assertEqual(body.count("<tr data-row"), 5)  # passive names and brute-force finds, never the apex
        self.assertIn('data-host="brute.example.com" data-status="live"', body)
        self.assertIn('data-host="gone.example.com" data-status="dangling"', body)
        self.assertIn('data-host="old.example.com" data-status="none"', body)
        self.assertIn('data-export="names"', body)
        page = html_report.render([result])
        self.assertIn('href="#t0-subdomain-list">Subdomains <span>5</span>', page)
        self.assertIn('<a class="kpi" href="#t0-subdomain-list">', page)


class CliBehaviour(unittest.TestCase):
    """clig.dev basics: errors isolated, meaningful exit codes, help that helps."""

    def offline(self):
        return [mock.patch.object(cli, "build_resolver", lambda *a: mock.Mock(nameservers=["127.0.0.53"])),
                mock.patch.object(cli, "query", lambda r, n, t: QueryResult(n, t, "OK", records=["x"]))]

    def run_main(self, argv, **patches):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            for p in self.offline():
                stack.enter_context(p)
            for target, value in patches.items():
                module, name = target.rsplit(".", 1)
                stack.enter_context(mock.patch.object(getattr(cli, module) if module != "cli" else cli, name, value))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_a_broken_module_does_not_stop_the_scan(self):
        def boom(*a, **k):
            raise KeyError("unexpected field")

        def fine(domain, timeout):
            return {"responding": 1, "outliers": [], "resolvers": [], "failed": 0}

        code, out, err = self.run_main(["example.com", "-s", "-p", "-o", "-"],
                                       **{"wellknown.discover": boom, "propagation.check": fine})
        data = json.loads(out)
        self.assertEqual(code, 1)  # part of the work failed
        self.assertEqual(data["module_errors"], [{"module": "SRV & well-known names", "error": "KeyError: 'unexpected field'"}])
        self.assertIn("propagation", data)  # the next module still ran
        self.assertIn("issues", err)  # says where to report the bug
        self.assertIn("SRV & well-known names", str(data["data_sources"]))

    def test_exit_codes(self):
        ok = {"target": "example.com", "findings": []}
        self.assertEqual(self.run_main(["example.com", "-o", "-"], **{"cli.scan_safely": lambda d, a, t: ok})[0], 0)
        failed = {"target": "example.com", "error": "could not resolve nameserver"}
        self.assertEqual(self.run_main(["example.com", "-o", "-"], **{"cli.scan_safely": lambda d, a, t: failed})[0], 1)

        def interrupted(d, a, t):
            raise KeyboardInterrupt
        self.assertEqual(self.run_main(["example.com", "-o", "-"], **{"cli.scan_safely": interrupted})[0], 130)

    def test_crash_outside_modules_keeps_partial_results(self):
        def broken(domain, result):
            raise ValueError("bad row")

        stubs = {"records.enumerate_records": lambda *a, **k: [], "records.to_dict": lambda recs: {"A": {"records": ["192.0.2.1"]}},
                 "intel.build": lambda r, d, res: {"services": [], "emails": []}, "intel.findings": lambda data, d: []}
        code, out, err = self.run_main(["example.com", "-r", "-o", "-"], **stubs, **{"assets.build": broken})
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertIn("records", data)  # what was collected before the crash is kept
        self.assertEqual(data["error"], "internal error: ValueError: bad row")
        self.assertNotIn("module_errors", data)

    def test_typo_suggestion_and_concise_help(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            cli.build_parser().parse_args(["example.com", "--jsn"])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--jsn -> --json", err.getvalue())
        with mock.patch.object(cli.sys.stdin, "isatty", lambda: True):
            code, out, err = self.run_main([])
        self.assertEqual(code, 2)
        self.assertIn("examples:", err)
        self.assertEqual(out, "")

    def test_missing_dependency_message(self):
        import contextlib
        import io
        from dnspector import entry
        err = io.StringIO()
        missing = ModuleNotFoundError("No module named 'dns'", name="dns")
        with mock.patch.object(entry.importlib, "import_module", side_effect=missing), contextlib.redirect_stderr(err):
            self.assertEqual(entry.run(), 1)
        self.assertIn("'dnspython' is not installed", err.getvalue())
        self.assertIn("pip install -e .", err.getvalue())


class TlsTimeout(unittest.TestCase):
    def test_slow_handshake_gets_a_second_chance(self):
        waits = []

        def slow_then_ok(host, port, timeout):
            waits.append(timeout)
            if len(waits) == 1:
                raise TimeoutError("_ssl.c: The handshake operation timed out")
            return {"valid": False, "error": "unable to get local issuer certificate"}

        with mock.patch.object(http_probe, "_tls_info", slow_then_ok):
            info = http_probe.tls_info("example.com", timeout=6.0)
        self.assertEqual(waits, [6.0, 12.0])
        self.assertEqual(info["error"], "unable to get local issuer certificate")

    def test_two_timeouts_give_up(self):
        def always_slow(host, port, timeout):
            raise TimeoutError

        with mock.patch.object(http_probe, "_tls_info", always_slow):
            self.assertIsNone(http_probe.tls_info("example.com", timeout=1.0))


class ZoneTransferTargets(unittest.TestCase):
    """-n sets the resolver; AXFR must still go to the domain's own nameservers."""

    NS_IPS = {"ns1.example.com": ["192.0.2.1"], "ns2.example.com": ["192.0.2.2"]}

    def run_axfr(self, nameserver, authoritative=False, ns_names=("ns1.example.com.", "ns2.example.com.")):
        ips = {**self.NS_IPS, "1.1.1.1": ["1.1.1.1"], "hidden.example.com": ["192.0.2.9"]}
        with mock.patch.object(zone_transfer, "query_records", return_value=list(ns_names)), \
                mock.patch.object(zone_transfer, "resolve_host_ips", side_effect=lambda host, timeout=0: ips.get(host, [])), \
                mock.patch.object(zone_transfer, "is_authoritative", return_value=authoritative) as aa, \
                mock.patch.object(zone_transfer, "attempt_axfr", return_value=(False, "Zone transfer error: REFUSED")) as axfr:
            results = zone_transfer.check_zone_transfer(mock.Mock(), "example.com", nameserver)
        return [call.args[1] for call in axfr.call_args_list], results, aa

    def test_public_resolver_is_not_the_axfr_target(self):
        tried, _results, _aa = self.run_axfr("1.1.1.1")
        self.assertEqual(tried, ["192.0.2.1", "192.0.2.2"])

    def test_hidden_primary_given_with_n_is_tried_too(self):
        tried, results, _aa = self.run_axfr("hidden.example.com", authoritative=True)
        self.assertEqual(tried, ["192.0.2.1", "192.0.2.2", "192.0.2.9"])
        self.assertEqual(results[-1].nameserver, "hidden.example.com")

    def test_listed_nameserver_given_with_n_is_not_tried_twice(self):
        tried, _results, aa = self.run_axfr("ns1.example.com")
        self.assertEqual(tried, ["192.0.2.1", "192.0.2.2"])
        aa.assert_not_called()

    def test_n_is_used_when_the_domain_has_no_ns_records(self):
        tried, _results, _aa = self.run_axfr("hidden.example.com", ns_names=())
        self.assertEqual(tried, ["192.0.2.9"])

    def test_nothing_to_try(self):
        tried, results, _aa = self.run_axfr(None, ns_names=())
        self.assertEqual(tried, [])
        self.assertEqual(results[0].error, "no NS records found for domain")


if __name__ == "__main__":
    unittest.main()
