# DNSpector

DNS enumeration and analysis tool for security assessments and bug bounty recon.

DNSpector queries DNS directly through `dnspython` (no `dig` subprocess), checks the security posture of a domain, and ends every scan with a severity-sorted summary of findings. Text output is meant for reading; `--json` output is meant for piping into other tools.

## Features

| Module | Flag | What it does |
|---|---|---|
| Records | `-r [TYPES]` | Queries 28 record types in parallel (A, AAAA, CNAME, MX, NS, SOA, TXT, CAA, HTTPS, SVCB, SSHFP, TLSA, DNSKEY, DS, ...). Default set when no type is given, `all` for everything. |
| Infrastructure intel | automatic with `-r` or `-e` | Identifies third-party services from TXT verification tokens, SPF includes, MX and NS (Microsoft 365, Google Workspace, Cloudflare, HubSpot, Firebase, Notion, SentinelOne, ~60 more). Collects exposed email addresses (SOA, DMARC reports, RDAP, TXT). Analyses CAA. |
| Registration | `-w` | RDAP first (structured, registrar abuse contact), python-whois as fallback. Flags expired or soon-to-expire domains. |
| Email security | `-e` | SPF (mechanism analysis, recursive 10-lookup count, `+all`/`?all`/`~all`, multiple records), DMARC (policy, `pct`, `sp`), DKIM selector discovery with key size, MTA-STS policy fetch and validation (mode, MX coverage, max_age), DANE TLSA on MX hosts, TLS-RPT, BIMI, null MX. |
| Propagation | `-p` | Compares A/AAAA/MX/NS answers from 15 public resolvers worldwide, with latency and consistency. Spots geo-DNS, stale caches and filtering. |
| Zone transfer | `-zt` | AXFR against every authoritative nameserver (IPv4 and IPv6). Leaked names feed the subdomain list and CNAME checks. |
| Passive subdomains | `-sd` | crt.sh, CertSpotter, HackerTarget, AlienVault OTX, urlscan.io, Wayback Machine, RapidDNS, queried concurrently, with the source of every name. |
| Resolution | `--resolve` | Resolves passive results (A/AAAA/CNAME), filters wildcard answers and flags dangling CNAMEs. |
| Brute force | `-b` | Wordlist brute force with wildcard detection and filtering, built-in wordlist or `-W`, optional `--rate` limit. Also brute-forces under discovered sub-zones such as `*.staging.aws`, with wildcard detection per sub-zone. Only runs when `-b` is given: `-a` and `-A` never include it. |
| IP intel | `-i` | ASN, organisation and country for every IP (Team Cymru, with RIPEstat over HTTPS when Cymru's whois port is blocked or slow), CDN vs cloud vs other classification, possible origin IPs behind a CDN, open ports and CVEs from Shodan InternetDB (passive, no key). |
| Web probing | `-H` | For every live host: redirect chain, status, title, technologies and WAF/CDN, security header grade (A-F), CSP weaknesses, cookie flags, CORS header, TLS issuer/expiry/validity, new names from certificate SANs. Per origin: security.txt (contacts, bug bounty policy, expiry), robots.txt (full content shown, sensitive paths highlighted), sitemap.xml (new hosts) and favicon hashes ready for Shodan and FOFA. Flags non-production hosts reachable without auth, directory listings, admin panels. |
| SRV & well-known names | `-s` | 45 SRV services (Active Directory, Kerberos, SIP/Teams, XMPP, mail, CalDAV, KMS...), well-known TXT names (`_acme-challenge`, `_amazonses`, `_atproto`...) and hosts that reveal vendors (`autodiscover`, `lyncdiscover`, `enterpriseregistration`, `adfs`...). |
| Cloud tenants & SaaS | `-C` | Microsoft 365 / Entra ID tenant ID, region and federation (ADFS URL), probable SaaS tenants named after the brand (SharePoint, onmicrosoft, Okta, Atlassian, Slack, Zendesk, Freshdesk, ServiceNow, Salesforce, Webex, Zoom), Firebase Realtime Database and Storage exposure for projects referenced in TXT records. |
| NSEC zone walking | `-zw` | Enumerates every name of a zone signed with plain NSEC, like an AXFR. Detects NSEC3 and synthetic answers (Cloudflare) and stops cleanly. |
| Permutations | `-P` | Generates variants of names already discovered (environment swaps, number increments, prefixes, new levels) and resolves them. Sub-zones with a wildcard (any name resolves) are detected first and skipped, so no phantom hosts. No wordlist involved. |
| Netblocks | `-N` | Finds the organisation's own ranges from SPF `ip4`/`ip6`, whois owners (RIPEstat) and ASNs named after the brand, then sweeps PTR records over them. |
| Cloud buckets | `-B` | S3, Google Cloud Storage, Azure Blob and DigitalOcean Spaces buckets named after the brand or seen in JavaScript. Records only whether they exist and are listable; nothing is downloaded. |
| JavaScript | `-J` | Scripts loaded by the probed pages: API endpoints, hostnames, cloud storage, secrets (AWS, Stripe, GitHub, Slack, SendGrid, private keys... always masked) and exposed source maps. Implies `-H`. |
| Screenshots | `-S` | Captures every web service found by `-H`. Uses Playwright when installed, with every request to private or loopback addresses blocked, and falls back to headless Chromium otherwise. Images go to `~/.local/share/dnspector/screenshots` and are embedded in the HTML report as thumbnails. Implies `-H`. |
| Related domains | `-R` | Other root domains of the organisation: certificates issued to the same organisation (crt.sh) and the brand on ~30 TLDs, with ownership evidence (identical nameservers, shared MX or IP). |
| Archived URLs | `-U` | Wayback Machine URLs sorted into sensitive files (`.env`, `.sql`, `.bak`...), admin and debug paths, API paths and interesting parameter names. |
| Posture checks | `-c` | Wildcard DNS, DNSSEC chain (DS vs DNSKEY), nameserver health (lame delegation, authoritative flag, SOA serial drift, parent/child NS mismatch), open recursion on authoritative servers, reverse DNS, deprecated DNSSEC algorithms, SHA-1-only DS and signatures about to expire. Takeovers: CNAME confirmation (NXDOMAIN on a claimable service or the provider's "unclaimed" page, ~55 services), broken sub-zone delegations and NS takeover candidates on Route 53, Azure, DigitalOcean, Google Cloud DNS and others, and referenced domains (CNAME, MX, NS, SPF include, DMARC reports, SRV) that are unregistered. |

## Output

While the scan runs, each module prints one progress line on stderr. The report comes at the end, in this order:

1. **Overview**: registrar, DNS and mail providers, email authentication, DNSSEC, hosting, Microsoft 365 tenant, attack-surface counters. When a platform did not answer (crt.sh, HackerTarget, AlienVault, Wayback, Shodan InternetDB, Team Cymru, RIPEstat...), a warning names it with the reason, such as timed out, rate limited or daily quota exceeded.
2. **Findings**: grouped by severity and tagged by module (DNS, Mail, Takeover, Web, Cloud...). Informational ones are folded unless `-v`.
3. **Assets**: one row per host, merging addresses, network, web status, title, technologies, TLS and risk flags.
4. **Module details**: compact by default, complete with `-v`.

The same structure is used for plain text (`-o report.txt`), JSON (`--json`) and the self-contained HTML report (`--html`). With `--diff`, each scan is saved and compared with the previous one (new subdomains, records, IPs, web services, findings).

### HTML report

The HTML report is a single file with no external resources, so it opens offline and can be shared as is. It follows the system light or dark theme, and the Theme button overrides it.

- **Host panel.** Clicking a host anywhere opens a side panel with its addresses, network, web status, missing headers, TLS, findings and screenshot.
- **Assets table.** Every column sorts on click. Filters cover text, HTTP status, risk flags, screenshots and CDN, and "hide noise" drops wildcard, private and unresolved names.
- **Subdomains.** One list holds every name found, from passive sources, zone transfer, brute force or permutations. It shows where each name points, or that it has no address, and which sources found it. Copy and Download .txt take the names currently shown. The subdomain count in the overview links to it.
- **Exports.** The assets table downloads as CSV, a list of URLs or a list of hosts, respecting the active filters.
- **Findings.** Findings are grouped by severity, with informational ones folded. Module chips filter them, hosts link to their panel, and a Copy button gives the command that checks each one again (`dig`, `curl`, `whois`).
- **Overview charts.** Small bar charts show findings by severity, web responses, hosting networks and technologies.
- **Data sources.** The overview lists every third-party platform used, with what it returned or why it failed.
- **Screenshots.** The gallery filters by text and status, and hosts showing the same page are grouped under one capture. Each image is embedded once, however many places show it.
- **Search.** `Ctrl+K` or `/` searches every table and opens the sections that match. `Esc` closes the panel, the image viewer and the search.

None of the modules needs an API key.

## Installation

```bash
git clone https://github.com/noobosaurus-r3x/DNSpector
cd DNSpector
pip install .            # installs the `dnspector` command
pip install '.[whois]'   # optional WHOIS fallback
pip install '.[screenshots]' && playwright install chromium   # optional, for -S
```

Running from the checkout without installing also works:

```bash
pip install -r requirements.txt
python3 DNSpector.py example.com
```

Python 3.10 or newer is required.

## Usage

```bash
dnspector example.com                    # records + infrastructure/services intel
dnspector example.com -r all             # every record type
dnspector example.com -r A MX TXT        # specific types
dnspector example.com -e -c              # email security + DNS posture
dnspector example.com -sd -i -H          # subdomains, IP/ASN intel, web probing
dnspector example.com -a --html report.html
dnspector example.com -b -W words.txt --rate 50
dnspector example.com -A -n 1.1.1.1      # every module except brute force, on a public resolver
dnspector example.com -A -b -n 1.1.1.1   # same, plus brute force
dnspector example.com -a --diff          # what changed since the last run (cron-friendly)
dnspector example.com -n 1.1.1.1         # use a specific resolver
dnspector example.com -n ns1.example.com -zt
```

Several targets at once:

```bash
dnspector example.com example.org -e
dnspector -iL scope.txt -a -o results.json
cat scope.txt | dnspector -c -o -          # targets on stdin, JSON on stdout
```

### Main options

| Option | Description |
|---|---|
| `-n NS` | Resolver or nameserver to query (IP or hostname). |
| `-iL FILE` | Read targets from a file. `*.` prefixes and comments are handled. |
| `-a` | Run every light module. |
| `-A` | `-a` plus permutations, netblocks, buckets, JavaScript and screenshots. Brute force stays separate: add `-b` explicitly. |
| `--shot-limit N` / `--screenshots-dir DIR` / `--screenshot-backend` | Optional cap and storage for `-S`. No limit by default (`0`): every distinct page is captured, and hosts showing the same page share one capture. The backend is `auto` (Playwright first), `playwright` or `cli`. |
| `--diff` / `--save` | Compare with the last saved scan, or just save it. History lives in `~/.local/share/dnspector/scans` (`--state-dir`), readable by you only. |
| `--perm-limit N` / `--walk-limit N` / `--ptr-limit N` | Caps for `-P`, `-zw` and `-N`. |
| `--no-verify-takeover` | In `-c`, do not fetch pages to confirm takeover fingerprints. |
| `--html FILE` | Write a self-contained HTML report: host panel, sortable and filterable tables, exports, copyable commands, search. See [HTML report](#html-report). `--html -` writes it to stdout. |
| `--http-limit N` | Optional cap on hosts probed by `-H`. No limit by default (`0`); set one for huge scopes or programs with strict rate limits. The report says when a cap left hosts out. |
| `--no-internetdb` | Do not send IPs to Shodan InternetDB in `-i`. |
| `--no-cache` | Never reuse the last result of a passive source that fails. By default, each successful source is kept for 30 days in `~/.cache/dnspector/sources`, and reused (marked "cached") when that source fails on a later scan. |
| `--dkim-selectors a,b` | Extra DKIM selectors to try before the built-in list. |
| `-T N` | Worker threads (default 20). |
| `--rate N` | Max queries per second for brute force. |
| `-t S` / `--http-timeout S` | DNS and HTTP timeouts in seconds. |
| `--json` | JSON on stdout, nothing else. |
| `-o FILE` | Also write results to a file: `.json`, `.html`, or plain text for anything else. `-o -` writes JSON to stdout, like `--json`. |
| `-v` | Full zone dumps, unresolved and dead hosts, every nameserver IP for AXFR. |
| `-q` | No banner and no progress spinner. |
| `--no-color` | Disable colors. Non-TTY output and the `NO_COLOR` variable are detected automatically. |

Run `dnspector -h` for the full list. Running `dnspector` without a target shows a short help with examples, and a mistyped flag gets a suggestion.

### Output streams and exit status

The report goes to stdout. The banner, progress lines, warnings and errors go to stderr, so `dnspector example.com -a -o - > scan.json` gives a clean JSON file.

| Exit status | Meaning |
|---|---|
| `0` | Every target was scanned. Data sources that did not answer are listed in the report but do not count as failures. |
| `1` | A target could not be scanned (for example an unreachable nameserver), or a module failed. |
| `2` | Usage error: unknown flag, no valid target. |
| `130` | Interrupted with Ctrl-C. Partial results are still written; a second Ctrl-C quits at once. |

A module that fails because of a bug does not stop the scan. The other modules still run, the report lists the failed module, and the message says where to report it. Add `-v` to see the traceback.

## Example output

```
Scanning zonetransfer.me via 127.0.0.53
  ✓ DNS records                15 records  0.3s
  ✓ Zone transfer              ALLOWED on 2 server(s)  0.1s
  ✓ Passive subdomains         35 names from 5 sources  10.4s
  ✓ IP intelligence            16 IPs in 12 networks  0.5s
  ✓ Web services               4/14 answered  23.8s

──────────────────────────────  DNSpector · zonetransfer.me  ──────────────────────────────

▌ Overview
  Registrar         Mesh Digital Limited · expires 2028-12-27
  Mail              Google Workspace
  Email auth        SPF missing · DMARC missing
  Web hosting       DigitalOcean (cloud)

  35 subdomains   17 live hosts   4 web services   16 IPs

▌ Findings  2 high  2 medium  6 low  3 info
 HIGH  DNS           Zone transfer allowed on nsztm1.digi.ninja (81.4.108.41)
                     52 records disclosed
 MED   Mail          No DMARC record
                     SPF/DKIM failures are not enforced, so spoofed From: headers are often delivered.

▌ Assets  17 hosts · 4 web services
Host                      Address          Network        Web     Title / tech            Flags
staging.zonetransfer.me   52.222.201.100   Cloudfront     403 F   ERROR: The request...   non-prod
www.zonetransfer.me       167.172.5.31     DigitalOcean   400 F
```

## Notes

- Severities describe the technical posture. Many bug bounty programs list missing SPF/DMARC and DNSSEC as out of scope, so check the program policy before reporting.
- CNAME takeover hints are leads, not confirmations. Verify the service fingerprint and whether the resource can actually be claimed.
- Passive sources rate-limit aggressively (AlienVault and Wayback in particular), and crt.sh is often overloaded. crt.sh gets three attempts with a 60-second read timeout. Failures do not stop the scan: the overview lists them, and the last successful result of that source is reused when one exists. The number of hosts can still change a lot from one scan to the next when crt.sh, the richest source, does not answer.
- Brute force, zone transfers and `-H` send traffic to the target's infrastructure. Stay within scope.
- `-H` never probes hosts that resolve to loopback or private addresses, so a hostile zone cannot point the scanner at your own network.
- `-i` sends the discovered IPs to Team Cymru, RIPEstat (fallback) and Shodan InternetDB. Use `--no-internetdb` to skip Shodan.
- `-C` queries Microsoft and the SaaS platforms about the brand name. SaaS tenants are guesses from the name: confirm ownership before using them. Firebase checks only record whether a resource is readable; no content is downloaded.
- `-b` and `-P` send thousands of queries. Home routers often throttle after a burst, so use `-n 1.1.1.1` or `--rate`.
- Takeover confirmations come from community fingerprints. Always verify by hand before reporting.
- `-J` never prints a full secret, only its first and last characters. Validate a key only if the program rules allow it.
- `-B` and `-R` guess names from the brand: a bucket or a domain named after the target does not prove ownership.
- `-S` runs a real browser on the target's pages. Playwright blocks sub-requests to private, loopback and link-local addresses and uses a throwaway context per page. The Chromium fallback uses a throwaway profile but cannot filter sub-requests, which the report states. The HTML report embeds images and never contains local file paths; the JSON output does list where images were saved. On some distributions, Playwright's bundled Chromium cannot load the system fonts and renders pages without text. DNSpector detects this at launch and switches to the system Chromium or Chrome, still driven by Playwright; if no browser renders text, the report says so and suggests installing fonts such as `fonts-liberation`.
- Some public resolvers geo-block certain countries and answer REFUSED. Propagation reports this instead of treating it as a DNS problem.

## Development

```bash
pip install '.[dev]'
python3 -m pytest
```

The test suite is offline and mocks every DNS answer.

## Project layout

```
dnspector/
  entry.py           console entry point (clear message when a dependency is missing)
  cli.py             argument parsing and orchestration
  resolver.py        dnspython wrapper returning structured results
  records.py         record enumeration
  intel.py           third-party services, exposed emails, CAA, DKIM key size
  whois_lookup.py    RDAP and WHOIS
  email_security.py  SPF / DMARC / DKIM / MTA-STS / BIMI
  propagation.py     public resolver comparison
  zone_transfer.py   AXFR
  subdomains.py      passive sources and resolution
  sources.py         which platforms answered, and why the others did not
  bruteforce.py      wordlist brute force, apex and sub-zones
  ipintel.py         ASN, CDN classification, Shodan InternetDB
  http_probe.py      web probing, headers, CSP, cookies, TLS
  checks.py          posture checks, takeover fingerprints and confirmation
  wellknown.py       SRV services and well-known names
  cloud.py           Microsoft 365 / Entra, SaaS tenants, Firebase
  zone_walk.py       NSEC zone walking
  permutations.py    permutations of discovered names
  netblocks.py       organisation netblocks and PTR sweep
  web_extras.py      favicon hash, security.txt, robots.txt, sitemap
  history.py         scan history and diff
  delegations.py     sub-zone delegations and NS takeover candidates
  expired.py         unregistered domains referenced by the target
  buckets.py         cloud storage named after the brand
  js_analysis.py     JavaScript endpoints, hosts, storage, secrets
  related.py         related root domains
  archive.py         Wayback Machine URL analysis
  assets.py          consolidated host view and overview
  screenshots.py     Playwright / headless Chromium captures
  term.py            terminal renderer (rich)
  html_report.py     self-contained HTML report
  output.py          JSON serialisation
DNSpector.py         backward-compatible entry point
```
