# DNSpector

DNS enumeration and analysis tool for security assessments and bug bounty recon.

DNSpector queries DNS directly through `dnspython` (no `dig` subprocess), checks the security posture of a domain, and ends every scan with a severity-sorted summary of findings. Text output is meant for reading; `--json` output is meant for piping into other tools.

## Features

| Module | Flag | What it does |
|---|---|---|
| Records | `-r [TYPES]` | Queries 28 record types in parallel (A, AAAA, CNAME, MX, NS, SOA, TXT, CAA, HTTPS, SVCB, SSHFP, TLSA, DNSKEY, DS, ...). Default set when no type is given, `all` for everything. |
| Infrastructure intel | automatic with `-r` or `-e` | Identifies third-party services from TXT verification tokens, SPF includes, MX and NS (Microsoft 365, Google Workspace, Cloudflare, HubSpot, Firebase, Notion, SentinelOne, ~60 more). Collects exposed email addresses (SOA, DMARC reports, RDAP, TXT). Analyses CAA. |
| Registration | `-w` | RDAP first (structured, registrar abuse contact), python-whois as fallback. Flags expired or soon-to-expire domains. |
| Email security | `-e` | SPF (mechanism analysis, recursive 10-lookup count, `+all`/`?all`/`~all`, multiple records), DMARC (policy, `pct`, `sp`), DKIM selector discovery with key size, MTA-STS, TLS-RPT, BIMI, null MX. |
| Propagation | `-p` | Compares A/AAAA/MX/NS answers from 15 public resolvers worldwide, with latency and consistency. Spots geo-DNS, stale caches and filtering. |
| Zone transfer | `-zt` | AXFR against every authoritative nameserver (IPv4 and IPv6). Leaked names feed the subdomain list and CNAME checks. |
| Passive subdomains | `-sd` | crt.sh, CertSpotter, HackerTarget, AlienVault OTX, urlscan.io, Wayback Machine, RapidDNS, queried concurrently, with the source of every name. |
| Resolution | `--resolve` | Resolves passive results (A/AAAA/CNAME), filters wildcard answers and flags dangling CNAMEs. |
| Brute force | `-b` | Active subdomain brute force with wildcard detection and filtering, built-in wordlist or `-W`, optional `--rate` limit. |
| IP intel | `-i` | ASN, organisation and country for every IP (Team Cymru), CDN vs cloud vs other classification, possible origin IPs behind a CDN, open ports and CVEs from Shodan InternetDB (passive, no key). |
| Web probing | `-H` | For every live host: redirect chain, status, title, technologies and WAF/CDN, security header grade (A-F), CSP weaknesses, cookie flags, CORS header, TLS issuer/expiry/validity, new names from certificate SANs. Flags non-production hosts reachable without auth, directory listings, admin panels. |
| Posture checks | `-c` | Wildcard DNS, DNSSEC chain (DS vs DNSKEY), nameserver health (lame delegation, authoritative flag, SOA serial drift, parent/child NS mismatch), open recursion on authoritative servers, reverse DNS, CNAME takeover hints for ~80 third-party services. |

Every scan ends with a severity-sorted summary. Output is available as a terminal view, plain text, JSON and a self-contained HTML report.

## Installation

```bash
git clone https://github.com/noobosaurus-r3x/DNSpector
cd DNSpector
pip install .            # installs the `dnspector` command
pip install '.[whois]'   # optional WHOIS fallback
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
dnspector example.com -n 1.1.1.1         # use a specific resolver
dnspector example.com -n ns1.example.com -zt
```

Several targets at once:

```bash
dnspector example.com example.org -e
dnspector -iL scope.txt -a --json -o results.json
cat scope.txt | dnspector -c --json
```

### Main options

| Option | Description |
|---|---|
| `-n NS` | Resolver or nameserver to query (IP or hostname). |
| `-iL FILE` | Read targets from a file. `*.` prefixes and comments are handled. |
| `-a` | Run every module except brute force. |
| `--html FILE` | Write a self-contained HTML report (no external assets, light and dark theme, filterable tables). |
| `--http-limit N` | Max hosts probed by `-H` (default 100). |
| `--no-internetdb` | Do not send IPs to Shodan InternetDB in `-i`. |
| `--dkim-selectors a,b` | Extra DKIM selectors to try before the built-in list. |
| `-T N` | Worker threads (default 20). |
| `--rate N` | Max queries per second for brute force. |
| `-t S` / `--http-timeout S` | DNS and HTTP timeouts in seconds. |
| `--json` | JSON on stdout, nothing else. |
| `-o FILE` | Also write results to a file: `.json`, `.html`, or plain text for anything else. |
| `-v` | Full zone dumps, unresolved and dead hosts, every nameserver IP for AXFR. |
| `-q` | No banner and no progress spinner. |
| `--no-color` | Disable colors. Non-TTY output is detected automatically. |

Run `dnspector -h` for the full list.

## Example output

```
Zone transfer (AXFR)  2 nameserver address(es) tested ─────────────────────────────
Nameserver          IP             Result
───────────────────────────────────────────────────────
nsztm1.digi.ninja   81.4.108.41    ALLOWED · 52 records
nsztm2.digi.ninja   5.196.105.10   ALLOWED · 52 records

Summary  zonetransfer.me ──────────────────────────────────────────────────────────
    15            2            35           16            16             4            9
DNS records    services    subdomains    resolving    unique IPs    web services  findings
HIGH 2  MEDIUM 2  LOW 5  INFO 3
╭──────────┬───────────────────────────────────────────────────────────┬──────────────────────╮
│ Severity │ Finding                                                   │ Detail               │
├──────────┼───────────────────────────────────────────────────────────┼──────────────────────┤
│ HIGH     │ Zone transfer allowed on nsztm1.digi.ninja (81.4.108.41)  │ 52 records disclosed │
│ MEDIUM   │ No DMARC record                                           │ SPF/DKIM failures... │
│ LOW      │ Incomplete TLS certificate chain on zonetransfer.me       │ intermediate cert... │
╰──────────┴───────────────────────────────────────────────────────────┴──────────────────────╯
```

## Notes

- Severities describe the technical posture. Many bug bounty programs list missing SPF/DMARC and DNSSEC as out of scope, so check the program policy before reporting.
- CNAME takeover hints are leads, not confirmations. Verify the service fingerprint and whether the resource can actually be claimed.
- Passive sources rate-limit aggressively (AlienVault and Wayback in particular). Failures are reported per source and do not stop the scan.
- Brute force, zone transfers and `-H` send traffic to the target's infrastructure. Stay within scope.
- `-H` never probes hosts that resolve to loopback or private addresses, so a hostile zone cannot point the scanner at your own network.
- `-i` sends the discovered IPs to Team Cymru and Shodan InternetDB. Use `--no-internetdb` to skip Shodan.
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
  cli.py             argument parsing and orchestration
  resolver.py        dnspython wrapper returning structured results
  records.py         record enumeration
  intel.py           third-party services, exposed emails, CAA, DKIM key size
  whois_lookup.py    RDAP and WHOIS
  email_security.py  SPF / DMARC / DKIM / MTA-STS / BIMI
  propagation.py     public resolver comparison
  zone_transfer.py   AXFR
  subdomains.py      passive sources and resolution
  bruteforce.py      active brute force
  ipintel.py         ASN, CDN classification, Shodan InternetDB
  http_probe.py      web probing, headers, CSP, cookies, TLS
  checks.py          posture checks and takeover fingerprints
  term.py            terminal renderer (rich)
  html_report.py     self-contained HTML report
  output.py          JSON serialisation
DNSpector.py         backward-compatible entry point
```
