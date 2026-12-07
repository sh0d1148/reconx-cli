# reconx

`reconx` is a command line reconnaissance tool for authorized security testing. It collects
DNS records, registry data, certificate transparency entries, TLS certificate details, HTTP
fingerprints, open ports and subdomain-takeover candidates, then prints a severity-ranked
table and can write JSON / Markdown reports.

It is a plain CLI, not a scanner platform: no daemon, no database, no web UI.

## What it does

| Module | Type | What it collects |
|---|---|---|
| `dns` | passive | A, AAAA, MX, NS, TXT, SOA, CNAME, SRV, CAA, DS records |
| `rdap` | passive | registrar, status flags, creation/expiry dates, nameservers |
| `crtsh` | passive | subdomains from certificate transparency logs |
| `urlscan` | passive | hosts and URLs previously seen by urlscan.io |
| `github` | passive | code search hits mentioning the domain |
| `shodan` | passive | exposed services (needs `SHODAN_API_KEY`) |
| `subdomains` | active | DNS brute force from a bundled wordlist |
| `wildcard` | active | wildcard DNS detection so brute force hits stay honest |
| `axfr` | active | zone transfer attempt against every nameserver |
| `tls` | active | certificate subject, issuer, SANs, expiry, protocol version |
| `http` | active | status, headers, title, tech hints, missing security headers, exposed `.git` / `.env` |
| `ports` | active | TCP connect scan of common ports with banner-based service detection |
| `takeover` | active | dangling CNAMEs pointing at unclaimed SaaS resources |

## Requirements

- Python 3.10 or newer
- Outbound DNS and HTTPS access
- Optional API keys for the Shodan and GitHub modules

## Install

```bash
git clone <your-repo> reconx-cli
cd reconx-cli
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
cp .env.example .env           # then edit .env
```

Without installing you can also run `python -m reconx ...` from the project root.

## Usage

```bash
# default profile: dns, rdap, crtsh, urlscan, github, wildcard, subdomains, tls, http, takeover
reconx scan example.com

# passive only, no packets to the target itself
reconx scan example.com --profile passive

# everything, including the port scan
reconx scan example.com --profile full --json --md

# pick modules explicitly
reconx scan example.com -m dns,tls,takeover

# passive host discovery only
reconx targets example.com

# list modules
reconx modules
```

### Options

| Flag | Meaning |
|---|---|
| `-m, --modules` | comma separated module names |
| `-p, --profile` | `default`, `passive`, `active`, `full` |
| `--timeout` | per-request timeout in seconds |
| `-c, --concurrency` | parallel tasks |
| `--max-hosts` | cap on hosts the host-based modules process |
| `--proxy` | HTTP(S) proxy, e.g. for Burp |
| `--resolvers` | comma separated DNS resolvers |
| `--json` / `--md` | write reports to `RECONX_OUTPUT_DIR` |
| `-q, --quiet` | only print the final table |

Exit codes: `0` success, `2` bad target or unknown module.

## Configuration

All settings come from the environment or a `.env` file in the working directory. Copy
`.env.example` to `.env` and fill in what you need. Every variable is documented in that file;
`SHODAN_API_KEY`, `GITHUB_TOKEN` and `URLSCAN_API_KEY` are optional and the related modules are
skipped or degraded without them.

## Reading the output

Findings carry a severity:

- `critical` / `high` - act now: takeover candidates, exposed `.git` or `.env`, open Docker API
- `medium` - zone transfer allowed, expired certificate, unauthenticated database, directory listing
- `low` - missing security headers, legacy TLS, exposed databases, discovered subdomains
- `info` - inventory: DNS records, registration data, banners

### Wildcard filtering

A wildcard DNS record makes every random subdomain resolve, which turns brute force output into
noise. `reconx` therefore probes three random labels before brute forcing and collects every IP
the wildcard hands out.

- `wildcard` always runs before `subdomains`, in every profile and in `-m` lists you write
  yourself (`-m subdomains,wildcard` is reordered). Running `-m subdomains` alone still does the
  probe first.
- A brute force hit is dropped when *all* of its addresses are wildcard addresses. Dropped hits
  produce no finding and are not added to the host list, so `tls`, `http` and `takeover` never
  scan them.
- The dropped names are summarised in a single `dns.subdomain.wildcard_filtered` finding, so
  nothing disappears silently.
- A hit that resolves to a wildcard IP *and* something else is kept, because it is probably real.

Caveat: a genuine subdomain that sits on exactly the same addresses as the wildcard is dropped
too. That happens on targets where everything is behind one shared front end - check the
`wildcard_filtered` finding if the host list looks short.

## Scope and etiquette

`reconx` is a connect-scan tool. It sends ordinary DNS queries, HTTPS requests and TCP
handshakes to the target, so run it against hosts you are allowed to test. The port scan is
limited to a fixed list of common ports to stay gentle; `--concurrency` and `--timeout` are the
knobs when a host rate-limits you.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

The tests cover target parsing, the wordlist/signature loaders and report rendering; they do
not touch the network.

## Layout

```
reconx/
  cli.py        typer commands
  engine.py     async module runner
  context.py    per-run state
  net.py        target parsing, DNS, HTTP client, TCP probes
  report.py     console / JSON / Markdown rendering
  registry.py   module registry
  modules/      one file per module group
  wordlists/    subdomain list, service signatures
```

## License

MIT.
