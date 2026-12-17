# DNSpector

DNS reconnaissance for bug bounty and security assessments. One command maps a domain's DNS, mail, subdomains, web services and cloud footprint, then lists what looks exploitable, sorted by severity. No API key needed.

![Findings in the HTML report for zonetransfer.me](docs/findings.png)

*The capture shows a scan of [zonetransfer.me](https://digi.ninja/projects/zonetransferme), a domain set up on purpose to teach zone transfers: everything in it is public.*

Subdomain enumerators give you names. DNSpector tells you what is wrong with them:

- a CNAME pointing to a GitHub Pages site, an S3 bucket or an Azure app that nobody owns any more,
- a sub-zone delegated to a Route 53 or Azure DNS zone that anyone can create,
- an SPF include, MX or nameserver on a domain that has expired,
- a zone transfer left open, or a zone that can be walked through NSEC,
- a staging host reachable without login, a public bucket, a secret in a JavaScript file.

Each finding says why it matters, and the HTML report gives the command that checks it again by hand.

## Quick start

```bash
git clone https://github.com/noobosaurus-r3x/DNSpector
cd DNSpector
pip install .
```

```bash
dnspector example.com                          # DNS records and the services they reveal
dnspector example.com -a --html report.html    # every light module, with an HTML report
dnspector example.com --resolve -c             # takeover checks on every known subdomain
```

Python 3.10 or newer. Optional extras: `pip install '.[whois]'` for the WHOIS fallback, and `pip install '.[screenshots]' && playwright install chromium` for screenshots.

## What it checks

**Takeovers and dangling resources** (`-c`)
- CNAME to a third-party resource that no longer exists: 57 services, checked against the provider's "unclaimed" page or its NXDOMAIN behaviour (GitHub Pages, S3, Azure, Heroku, Shopify, Netlify, Ghost...). The page is fetched to confirm, and the verdict says likely, fingerprint or edge case.
- CNAME whose target does not exist at all, whatever the provider.
- Sub-zones delegated to DNS providers where anyone can create the zone (Route 53, Azure DNS, Google Cloud DNS, DigitalOcean, NS1 and 10 others) and whose servers no longer serve it.
- Domains the target depends on that are unregistered or about to expire: CNAME targets, MX, NS, the whole SPF include tree, DMARC report addresses, SRV targets.

**Mail spoofing** (`-e`): SPF mechanisms and the 10-lookup limit, DMARC policy, DKIM selectors and key sizes, MTA-STS policy checked against the real MX, DANE, TLS-RPT, BIMI.

**DNS misconfigurations** (`-c`, `-zt`, `-zw`): zone transfer on every nameserver, NSEC zone walking, DNSSEC chain and deprecated algorithms, lame delegations, SOA serial drift, parent and child NS mismatch, open recursion, wildcard DNS.

**Attack surface**
- Subdomains from 7 passive sources (crt.sh, CertSpotter, HackerTarget, AlienVault OTX, urlscan.io, Wayback Machine, RapidDNS), zone transfers, zone walking, brute force and permutations, with the source of every name.
- IPs: ASN and network, CDN or cloud, possible origin servers behind a CDN, open ports and CVEs from Shodan InternetDB.
- The organisation's netblocks with a PTR sweep, its other root domains, and archived URLs worth a look (`.env`, backups, admin paths, parameters).
- About 100 third-party services recognised in TXT, SPF, MX and NS records, and Active Directory, VoIP or Microsoft 365 hints from SRV and well-known names.

**Web** (`-H`, `-J`, `-S`): status, title, technologies and WAF for every live host, security header grade, CSP and cookie weaknesses, CORS, TLS certificate, security.txt, robots.txt, sitemap and favicon hashes. Non-production hosts open without login, directory listings and admin panels are flagged. JavaScript is searched for endpoints, hostnames, buckets, secrets (always masked) and source maps. Screenshots of every distinct page.

**Cloud and SaaS** (`-C`, `-B`): Microsoft 365 / Entra tenant and federation, SaaS tenants named after the brand, Firebase databases readable without login, S3 / GCS / Azure / DigitalOcean buckets that can be listed.

## Choosing what to run

| Command | What runs |
|---|---|
| `dnspector example.com` | The main record types and the services they reveal. |
| `-a` | Every light module: `-r all -w -e -c -p -zt -zw -s -C -R -U --resolve -i -H`. |
| `-A` | `-a` plus `-P -N -B -J -S`. |
| `-b` | Brute force. It never runs as part of `-a` or `-A`: add it yourself. |

Each module can also run on its own. The last column matters for scope: rows in bold connect to servers run by the target.

| Flag | Module | Sends traffic to |
|---|---|---|
| `-r [TYPES]` | DNS records: 8 common types by default, `all` for 28, or a list such as `-r A MX TXT` | your resolver |
| `-w` | Registration (RDAP, WHOIS as a fallback) | rdap.org, WHOIS servers |
| `-e` | Mail security | your resolver, **`mta-sts.<domain>`** |
| `-c` | DNS posture and takeovers | **the target's nameservers**, **hosts that look claimable**, rdap.org |
| `-p` | Answers compared across 15 public resolvers | public resolvers |
| `-zt` | Zone transfer | **the target's nameservers** |
| `-zw` | NSEC zone walking | **the target's nameservers** |
| `-s` | SRV services and well-known names | your resolver |
| `-C` | Microsoft 365 tenant, SaaS tenants, Firebase | Microsoft, SaaS platforms, Google |
| `-sd` | Passive subdomains | 7 public sources |
| `--resolve` | Resolves passive subdomains and checks their CNAMEs (implies `-sd`) | your resolver |
| `-b` | Brute force, at the apex and under discovered sub-zones | your resolver (thousands of queries) |
| `-P` | Permutations of known names (dev/prod swaps, numbers, prefixes) | your resolver (up to 4,000 queries) |
| `-i` | IP intelligence | Team Cymru, RIPEstat, Shodan InternetDB |
| `-N` | Organisation netblocks and PTR sweep | RIPEstat, your resolver |
| `-H` | Web probing | **the target's web servers** |
| `-J` | JavaScript analysis (implies `-H`) | **the target's web servers** |
| `-S` | Screenshots in a real browser (implies `-H`) | **the target's web servers** |
| `-B` | Buckets named after the brand or found in JavaScript | AWS, Google, Azure, DigitalOcean |
| `-R` | Related root domains (same certificate organisation, brand on 31 TLDs) | crt.sh, your resolver |
| `-U` | Archived URLs | Wayback Machine |

"Your resolver" is the system resolver, or the server given with `-n`.

## Common recipes

```bash
# New program: every light module on the whole scope, one HTML report
dnspector -iL scope.txt -a --html report.html

# Takeover hunt: resolve every known name, then check CNAMEs, delegations and expired references
dnspector example.com --resolve -P -c

# Can their mail be spoofed?
dnspector example.com -e

# Passive only: third-party sources and your resolver, nothing reaches the target's own servers
dnspector example.com -r -w -sd -U

# Brute force on a public resolver, rate limited
dnspector example.com -b -W words.txt -n 1.1.1.1 --rate 50

# Monitoring: what changed since the last run (new names, records, IPs, web services, findings)
dnspector example.com -a --diff -q
```

## Reading the results

The report has the same four parts in the terminal, in plain text (`-o report.txt`), in JSON and in HTML:

1. **Overview**: registrar, DNS and mail providers, email authentication, DNSSEC, hosting, Microsoft 365 tenant, counters. If a data source did not answer (crt.sh timed out, Wayback rate limited...), it is named here, because the results are then incomplete.
2. **Findings**: sorted by severity and tagged by module (DNS, Mail, Takeover, Web, Cloud...). Informational ones stay folded unless you add `-v`.
3. **Assets**: one row per host, with its addresses, network, web status, title, technologies, TLS and risk flags.
4. **Module details**: compact by default, complete with `-v`.

An excerpt of `dnspector zonetransfer.me -a`:

```
Scanning zonetransfer.me via 127.0.0.53
  ✓ DNS records                15 records  0.1s
  ✓ Zone transfer              ALLOWED on 2 server(s)  0.1s
  ✓ Passive subdomains         35 names from 6 sources · no answer: alienvault  1.1s
  ✓ Resolution                 16 live  0.2s
  ✓ Web services               4/14 answered  25.7s
  ✓ DNS posture & takeovers    1 delegations (0 broken), 0 unregistered references  0.3s

▌ Overview
  Registrar         Mesh Digital Limited · expires 2028-12-27
  DNS hosting       nsztm1.digi.ninja, nsztm2.digi.ninja
  Mail              Google Workspace
  Email auth        SPF missing · DMARC missing
  Web hosting       DigitalOcean (cloud)

  35 subdomains   17 live hosts   4 web services   16 IPs

▌ Findings  2 high  2 medium  6 low  3 info
 HIGH  DNS           Zone transfer allowed on nsztm1.digi.ninja (81.4.108.41)
                     52 records disclosed
 HIGH  DNS           Zone transfer allowed on nsztm2.digi.ninja (5.196.105.10)
                     52 records disclosed
 MED   Mail          No DMARC record
                     SPF/DKIM failures are not enforced, so spoofed From: headers are often delivered.
 LOW   Web           Incomplete TLS certificate chain on zonetransfer.me
                     intermediate certificate not served; strict clients (curl, Python, Android) fail
```

### HTML report

`--html report.html` writes a single file with no external resources: it opens offline and can be sent as is. Several targets go in the same file.

- Click a host anywhere to open its panel: addresses, network, web status, missing headers, TLS, findings, screenshot.
- The assets table sorts on every column and filters by text, HTTP status, risk flag, screenshot and CDN. "Hide noise" drops wildcard, private and unresolved names.
- The subdomain list holds every name found, where it points and which sources found it, with Copy and Download buttons.
- Each finding has a Copy button for the command that checks it again (`dig`, `curl`, `whois`).
- Exports: CSV, a list of URLs or a list of hosts, respecting the active filters.
- `Ctrl+K` or `/` searches everything. Light and dark themes follow the system.

### JSON

`-o -` (or `--json`) prints JSON on stdout and nothing else: progress and warnings go to stderr. One target gives an object, several give a list.

```bash
# HIGH findings only
dnspector example.com -a -o - | jq -r '.findings[] | select(.severity == "HIGH") | .title'

# Every subdomain found
dnspector example.com -sd -o - | jq -r '.subdomains.subdomains[]'

# Hosts with a web service that answered, ready for httpx or nuclei
dnspector example.com --resolve -H -o - | jq -r '.http.hosts[] | select(.status) | .host'
```

DNSpector is a first pass, not a replacement for tools with a narrower job. subfinder knows more sources when you give it API keys, and nuclei has thousands of templates. The JSON is there to feed them.

## Options

| Option | Description |
|---|---|
| `-n NS` | Resolver to query, IP or hostname. Zone transfers still go to the domain's own nameservers; the `-n` server is tried as well only when it answers authoritatively for the domain, such as a hidden primary. |
| `-iL FILE` | Read targets from a file. Targets can also come on stdin. `*.` prefixes and comments are handled. |
| `--html FILE` | Self-contained HTML report. `--html -` writes it to stdout. |
| `-o FILE` | Also write the results to a file: `.json`, `.html`, or plain text for anything else. `-o -` writes JSON to stdout. |
| `--json` | JSON on stdout instead of the text report. |
| `--diff` / `--save` | Compare with the last saved scan, or just save this one. History lives in `~/.local/share/dnspector/scans` (`--state-dir`), readable by you only. |
| `-v` / `-q` | Show everything (full dumps, unresolved and dead hosts) / no banner and no spinner. |
| `--no-color` | No colors. Pipes and the `NO_COLOR` variable are detected automatically. |
| `-W FILE` / `--rate N` | Wordlist for `-b` (built-in: about 200 words) / max queries per second for `-b`. |
| `--http-limit N` / `--shot-limit N` | Cap the hosts probed by `-H` / the pages captured by `-S`. No limit by default. Hosts showing the same page share one screenshot. |
| `--perm-limit N` / `--walk-limit N` / `--ptr-limit N` | Caps for `-P` (4,000), `-zw` (2,000) and `-N` (1,024). |
| `--no-verify-takeover` | In `-c`, do not fetch pages to confirm takeover fingerprints. |
| `--no-internetdb` | In `-i`, do not send IPs to Shodan InternetDB. |
| `--no-cache` | Do not reuse a source's last result when it fails. By default each successful source is kept 30 days in `~/.cache/dnspector/sources`. |
| `--dkim-selectors a,b` | Extra DKIM selectors to try. |
| `--screenshots-dir DIR` / `--screenshot-backend` | Where `-S` stores images, and `auto`, `playwright` or `cli`. |
| `-T N` / `-t S` / `--http-timeout S` | Threads (20), DNS timeout (5 s), HTTP timeout (15 s). |

`dnspector -h` lists everything. Running `dnspector` with no target shows a short help, and a mistyped flag gets a suggestion.

### Output streams and exit status

The report goes to stdout. The banner, progress, warnings and errors go to stderr, so `dnspector example.com -a -o - > scan.json` gives a clean file.

| Exit status | Meaning |
|---|---|
| `0` | Every target was scanned. Data sources that did not answer are listed in the report but do not count as failures. |
| `1` | A target could not be scanned (for example an unreachable nameserver), or a module failed. |
| `2` | Usage error: unknown flag, no valid target. |
| `130` | Interrupted with Ctrl-C. Partial results are still written; a second Ctrl-C quits at once. |

A module that crashes does not stop the scan: the other modules still run, and the report names the failed module. Add `-v` to see the traceback.

## Scope and privacy

- The module table above says where each module sends traffic. `-a` includes zone transfers and web probing, which both reach the target's servers.
- `-b` and `-P` send thousands of DNS queries. Home routers often throttle after a burst: use `-n 1.1.1.1` or `--rate`.
- `-H` never probes hosts that resolve to private or loopback addresses, so a hostile zone cannot point the scanner at your own network. With Playwright, `-S` also blocks sub-requests to private addresses and uses a throwaway browser context per page. The Chromium fallback cannot filter sub-requests, and the report says so.
- Third parties see some of your data: `-i` sends the discovered IPs to Team Cymru, RIPEstat and Shodan InternetDB (`--no-internetdb` skips Shodan), and `-C`, `-B` and `-R` query platforms with the brand name.
- `-J` never prints a full secret, only its first and last characters. Validate a key only if the program rules allow it.
- The HTML report embeds screenshots and never contains local paths. The JSON lists where images were saved.

## Accuracy

- Takeover verdicts come from community fingerprints. They are leads: check by hand that the resource can be claimed, and read the program rules before claiming anything.
- Severities describe the technical posture. Many programs list missing SPF, DMARC or DNSSEC as out of scope.
- `-B`, `-C` and `-R` guess names from the brand. A bucket, a tenant or a domain named after the target does not prove it belongs to the target.
- Passive sources rate-limit, and crt.sh, the richest one, is often overloaded. crt.sh gets three attempts, and a failed source falls back to its last result from the past 30 days. The number of subdomains can still change a lot from one scan to the next.
- Some public resolvers geo-block certain countries and answer REFUSED. Propagation reports this instead of treating it as a DNS problem.
- On some distributions Playwright's bundled Chromium cannot load the system fonts and renders pages without text. DNSpector detects this and switches to the system Chromium or Chrome; if no browser renders text, the report suggests installing fonts such as `fonts-liberation`.

## Development

```bash
pip install '.[dev]'
python3 -m pytest
```

The test suite runs offline and mocks every DNS answer. Running from the checkout without installing also works: `pip install -r requirements.txt`, then `python3 DNSpector.py example.com`.

<details>
<summary>Project layout</summary>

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
  zone_walk.py       NSEC zone walking
  subdomains.py      passive sources and resolution
  sources.py         which platforms answered, and why the others did not
  bruteforce.py      wordlist brute force, apex and sub-zones
  permutations.py    permutations of discovered names
  ipintel.py         ASN, CDN classification, Shodan InternetDB
  netblocks.py       organisation netblocks and PTR sweep
  http_probe.py      web probing, headers, CSP, cookies, TLS
  web_extras.py      favicon hash, security.txt, robots.txt, sitemap
  js_analysis.py     JavaScript endpoints, hosts, storage, secrets
  screenshots.py     Playwright / headless Chromium captures
  checks.py          posture checks, takeover fingerprints and confirmation
  delegations.py     sub-zone delegations and NS takeover candidates
  expired.py         unregistered domains referenced by the target
  wellknown.py       SRV services and well-known names
  cloud.py           Microsoft 365 / Entra, SaaS tenants, Firebase
  buckets.py         cloud storage named after the brand
  related.py         related root domains
  archive.py         Wayback Machine URL analysis
  history.py         scan history and diff
  assets.py          consolidated host view and overview
  term.py            terminal renderer (rich)
  html_report.py     self-contained HTML report
  output.py          JSON serialisation
DNSpector.py         backward-compatible entry point
```

</details>
