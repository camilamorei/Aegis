# AEGIS

![AEGIS - Network reconnaissance](assets/aegis-banner.webp)

![tests](https://github.com/camilamorei/aegis/actions/workflows/tests.yml/badge.svg)

**A modular network reconnaissance tool written in Python, built for learning.**

Aegis discovers hosts, scans TCP ports, identifies services and enumerates DNS records and subdomains. It is an educational project to study how these techniques work under the hood.

> [!WARNING]
> Only scan systems and networks you own or have explicit permission to test.

## Features

| Command | What it does |
|---|---|
| `discover` | Finds live hosts with ping (single IPv4 or up to a /24) |
| `scan` | Concurrent TCP port scan with banner grabbing |
| `dns` | Queries A, AAAA, MX, NS, TXT and CNAME records |
| `subdomains` | Concurrent subdomain enumeration, with custom wordlists |

Service identification covers HTTP/HTTPS, SSH, FTP, SMTP, POP3, IMAP, Redis, Memcached, MySQL and PostgreSQL, among others. HTTPS scans also report the TLS certificate (subject, issuer, expiry and trust). Results can be exported to JSON and HTML.

## Getting Started

Requirements: Linux, Python 3.11+ and the `ping` command.

```bash
git clone https://github.com/camilamorei/aegis.git
cd aegis/python

python -m venv .venv
source .venv/bin/activate        # Fish: source .venv/bin/activate.fish

python -m pip install -e .
```

## Usage

```bash
# Help
aegis --help

# Host discovery
aegis discover --target 192.168.1.0/24

# Port scan
aegis scan --target 127.0.0.1 --ports 1-1024

# DNS records
aegis dns --domain example.com

# Reverse DNS (PTR records)
aegis reverse --target 8.8.8.8

# HTTP security headers
aegis http --url https://example.com

# TLS and certificate
aegis tls --target example.com

# Subdomains
aegis subdomains --domain example.com --wordlist ../wordlists/basic.txt --workers 10
```

The seven commands accept `--output` (JSON) and `--html` (HTML):

```bash
aegis scan --target 127.0.0.1 --output scan.json --html scan.html
```

## Project Structure

```text
aegis/
├── python/
│   ├── src/aegis/
│   │   ├── discovery/
│   │   ├── dns/
│   │   ├── reports/
│   │   └── scanner/
│   ├── tests/
│   ├── benchmarks/
│   └── pyproject.toml
└── wordlists/
```

## Development

From the `python/` directory:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## Roadmap

- [x] Host discovery and TCP port scanning
- [x] Banner grabbing and service identification
- [x] MySQL, PostgreSQL and Redis recognition
- [x] DNS and subdomain enumeration
- [x] JSON and HTML reports
- [x] Automated tests
- [ ] Expanded protocol detection
- [ ] C implementation (connection handling, scanning, memory management)
- [ ] Cross-language integration

## License

Released under the [MIT License](LICENSE).
