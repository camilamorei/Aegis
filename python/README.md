# AEGIS

![AEGIS - Network reconnaissance](assets/aegis-banner.webp)

![tests](https://github.com/camilamorei/aegis/actions/workflows/tests.yml/badge.svg)

**A modular network reconnaissance tool written in Python, built for learning.**

Aegis discovers hosts, scans TCP ports, identifies services and analyzes network security configurations through DNS, HTTP, TLS and email security checks. It is an educational project to study how these techniques work under the hood.

> [!WARNING]
> Only scan systems and networks you own or have explicit permission to test.

## Features

| Command | What it does |
|---|---|
| `discover` | Finds live hosts with ping (single IPv4 or up to a /24) |
| `scan` | Concurrent TCP port scan with banner grabbing and service identification |
| `dns` | Queries A, AAAA, MX, NS, TXT and CNAME records |
| `reverse` | Performs reverse DNS lookups (PTR records) |
| `http` | Analyzes HTTP security headers |
| `tls` | Analyzes TLS connections and server certificates |
| `email` | Checks SPF and DMARC email security records |
| `subdomains` | Concurrent subdomain enumeration, with custom wordlists |
| `recon` | Combines DNS, subdomain, HTTP, TLS and email security reconnaissance |

Service identification covers HTTP/HTTPS, SSH, FTP, SMTP, POP3, IMAP, Redis, Memcached, MySQL and PostgreSQL, among others.

HTTPS analysis also reports TLS certificate information, including subject, issuer, expiration and trust status.

The `recon` command combines existing reconnaissance modules into a single workflow. Each module runs independently, so a failure in one stage does not prevent the remaining stages from executing.

Results can be exported to JSON and HTML.

The repository also contains a standalone TCP port scanner written in C for Linux. It is maintained separately from the Python CLI; cross-language integration is not currently implemented.

## Getting Started

Aegis runs on Linux and Windows and needs Python 3.11 or newer. Git is not required to install it.

### Windows

Install Python from [python.org](https://www.python.org/downloads/) (check **Add python.exe to PATH** if the option appears). Then run in PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
py -m pipx install "https://github.com/camilamorei/Aegis/archive/refs/heads/main.zip#subdirectory=python"
```

Close PowerShell, open it again and check the installation:

```powershell
aegis --version
```

### Linux

Install `pipx` with your package manager, then run:

```bash
pipx ensurepath
pipx install "https://github.com/camilamorei/Aegis/archive/refs/heads/main.zip#subdirectory=python"
```

Open a new terminal afterwards. Host discovery also needs the `ping` command.

### Updating

Run the install command again with `--force`.

## Usage

```bash
# Help
aegis --help

# Host discovery
aegis discover --target 192.168.1.0/24

# Port scan (default range: 1-1000)
aegis scan --target 127.0.0.1
aegis scan --target 127.0.0.1 --ports 22

# Scan all TCP ports (1-65535)
aegis scan --target 127.0.0.1 --all

# DNS records
aegis dns --domain example.com

# Reverse DNS (PTR records)
aegis reverse --target 8.8.8.8

# HTTP security headers
aegis http --url https://example.com

# TLS and certificate
aegis tls --target example.com

# Email security (SPF and DMARC)
aegis email --domain example.com

# Subdomains
aegis subdomains --domain example.com

# Subdomains with a custom wordlist (from the repository root)
aegis subdomains --domain example.com --wordlist wordlists/basic.txt --workers 10

# Combined domain reconnaissance
aegis recon --target example.com
```

### Combined Reconnaissance

The `recon` command runs five reconnaissance modules:

1. DNS enumeration
2. Subdomain enumeration
3. HTTP security header analysis
4. TLS and certificate analysis
5. SPF and DMARC checks

It accepts a domain or an HTTP/HTTPS URL:

```bash
aegis recon --target example.com
aegis recon --target https://example.com
```

Custom wordlists and worker counts are optional:

```bash
aegis recon --target example.com --wordlist ../wordlists/basic.txt --workers 10
```

Each module executes independently. If one module fails, the remaining modules continue running.

The command does not perform automatic TCP port scanning. Use `scan` separately when port scanning is required.

### Exporting Reports

All commands accept `--output` (JSON) and `--html` (HTML):

```bash
# Individual scan reports
aegis scan --target 127.0.0.1 --output scan.json --html scan.html

# Combined reconnaissance reports
aegis recon --target example.com --output recon.json --html recon.html
```

## Project Structure

```text
aegis/
├── assets/
│   └── aegis-banner.webp
├── python/
│   ├── src/aegis/
│   │   ├── commands/
│   │   ├── discovery/
│   │   ├── dns/
│   │   ├── reports/
│   │   ├── scanner/
│   │   ├── services/
│   │   ├── main.py
│   │   └── recon.py
│   ├── tests/
│   ├── benchmarks/
│   └── pyproject.toml
├── c/                  # Standalone TCP port scanner (Linux)
├── wordlists/
├── .github/
│   └── workflows/
│       └── tests.yml
├── CHANGELOG.md
├── LICENSE
└── README.md
```

## Development

```bash
git clone https://github.com/camilamorei/Aegis.git
cd Aegis/python
python -m venv .venv
source .venv/bin/activate        # Fish: source .venv/bin/activate.fish
python -m pip install -e ".[dev]"
python -m ruff check src tests
python -m pytest
```

To run the C scanner tests on Linux, install GCC and Make, then:

```bash
cd ../c
make clean test
```

## Roadmap

- [x] Host discovery and TCP port scanning
- [x] Banner grabbing and service identification
- [x] MySQL, PostgreSQL and Redis recognition
- [x] DNS and subdomain enumeration
- [x] HTTP security header analysis
- [x] TLS and certificate analysis
- [x] SPF and DMARC email security checks
- [x] Combined domain reconnaissance
- [x] JSON and HTML reports
- [x] Automated tests
- [x] Windows support
- [x] Standalone TCP port scanner in C
- [ ] Cross-language integration
- [ ] Expanded protocol detection

## License

Released under the [MIT License](LICENSE).
