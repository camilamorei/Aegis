# AEGIS

![AEGIS - Network reconnaissance](https://raw.githubusercontent.com/camilamorei/Aegis/main/assets/aegis-banner.webp)

[![tests](https://github.com/camilamorei/Aegis/actions/workflows/tests.yml/badge.svg)](https://github.com/camilamorei/Aegis/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/aegis-network-recon)](https://pypi.org/project/aegis-network-recon/)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)

**A modular network reconnaissance tool written in Python, built for learning.**

Aegis discovers hosts, scans TCP ports, identifies services and analyzes network security configurations through DNS, HTTP, TLS and email security checks.

It is an educational project to study how these techniques work under the hood.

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

Aegis runs on Linux and Windows and requires **Python 3.11 or newer**.

The recommended installation method is [pipx](https://pipx.pypa.io/). It installs command-line applications in isolated environments, avoiding conflicts with system Python packages.

Git is not required.

### Linux

First, install pipx using your distribution's package manager.

**Arch Linux / CachyOS:**

```bash
sudo pacman -S python-pipx
```

**Ubuntu / Debian:**

```bash
sudo apt update
sudo apt install pipx
```

**Fedora:**

```bash
sudo dnf install pipx
```

Then configure your PATH and install Aegis:

```bash
pipx ensurepath
pipx install aegis-network-recon
```

Close and reopen your terminal if the `aegis` command is not immediately available.

Verify the installation:

```bash
aegis --version
```

Host discovery also requires the `ping` command to be available.

### Windows

1. Install Python 3.11 or newer from [python.org](https://www.python.org/downloads/).
2. During installation, enable **Add python.exe to PATH** if the option appears.
3. Open PowerShell.

Install pipx:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```

Close PowerShell and open it again.

Install Aegis:

```powershell
py -m pipx install aegis-network-recon
```

Verify:

```powershell
aegis --version
```

### Updating

If Aegis was installed with pipx, update it with:

```bash
pipx upgrade aegis-network-recon
```

This command works in Linux terminals and Windows PowerShell.

To update all applications managed by pipx:

```bash
pipx upgrade-all
```

Check installed pipx applications:

```bash
pipx list
```

### Migrating an older pipx installation

If you previously installed an older Aegis release with the package name `aegis`, pipx may still have the `aegis` command linked to that old environment. Installing `aegis-network-recon` does not automatically replace an existing executable link.

Run these commands once:

```bash
pipx uninstall aegis
pipx install aegis-network-recon
aegis --version
```

The version command should now report the version installed from `aegis-network-recon`.

For all future updates, use:

```bash
pipx upgrade aegis-network-recon
```

If pipx reports that `aegis` is not installed, check `pipx list` and inspect the executable selected by your shell with `type -a aegis` (Linux/macOS) or `Get-Command aegis -All` (PowerShell). Do not uninstall the new `aegis-network-recon` environment.

See the [complete pipx migration guide](../docs/PIPX_MIGRATION.md).

### Uninstalling

Remove Aegis with:

```bash
pipx uninstall aegis-network-recon
```

This removes the isolated environment created by pipx.

### Installing with pip (alternative)

pipx is recommended for normal use. If you prefer installing directly with pip, use:

**Linux:**

```bash
python -m pip install --user aegis-network-recon
```

**Windows PowerShell:**

```powershell
py -m pip install --user aegis-network-recon
```

To update a pip installation:

```bash
python -m pip install --user --upgrade aegis-network-recon
```

On Windows, replace `python` with `py`.

Do not mix pip and pipx installations unless you understand which installation your terminal is executing.

## Usage

### Help

```bash
aegis --help
```

Display help for an individual command:

```bash
aegis scan --help
```

### Host discovery

```bash
aegis discover --target 192.168.1.0/24
```

Discovers live hosts using ping.

The command accepts a single IPv4 address or a network containing up to 256 addresses (a `/24`).

### TCP port scanning

```bash
# Default port range: 1-1000
aegis scan --target 127.0.0.1

# Single port
aegis scan --target 127.0.0.1 --ports 22

# All TCP ports: 1-65535
aegis scan --target 127.0.0.1 --all
```

The `scan` command accepts an IPv4 address.

With `--all`, the table and exported reports list only open and filtered ports.

Service identification includes HTTP/HTTPS, SSH, FTP, SMTP, POP3, IMAP, Redis, Memcached, MySQL and PostgreSQL, among others.

On HTTPS ports, certificate subject, issuer, expiration and trust status are also reported.

### DNS records

```bash
aegis dns --domain example.com
```

Queries A, AAAA, MX, NS, TXT and CNAME records.

### Reverse DNS

```bash
aegis reverse --target 8.8.8.8
```

Performs a reverse DNS lookup using PTR records.

### HTTP security headers

```bash
aegis http --url https://example.com
```

Analyzes HTTP security headers.

### TLS and certificates

```bash
aegis tls --target example.com
```

Analyzes TLS connections and server certificate information.

### Email security

```bash
aegis email --domain example.com
```

Checks SPF and DMARC DNS records.

### Subdomain enumeration

```bash
aegis subdomains --domain example.com
```

Use a custom wordlist:

```bash
aegis subdomains --domain example.com --wordlist /path/to/wordlist.txt --workers 10
```

A wordlist is a text file containing one name per line.

Without a custom wordlist, Aegis uses a short built-in list.

The `--workers` option accepts values from 1 to 200. The default is 10.

### Combined reconnaissance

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
aegis recon --target example.com --wordlist /path/to/wordlist.txt --workers 10
```

Each module executes independently. If one module fails, the remaining modules continue running.

The command does not perform automatic TCP port scanning. Use `scan` separately when port scanning is required.

## Exporting Reports

Commands support JSON and HTML report export through `--output` and `--html`.

Individual scan reports:

```bash
aegis scan --target 127.0.0.1 --output scan.json --html scan.html
```

Combined reconnaissance reports:

```bash
aegis recon --target example.com --output recon.json --html recon.html
```

## Troubleshooting

### `aegis` command not found

First, check that Aegis is installed:

```bash
pipx list
```

If it is not listed, install it:

```bash
pipx install aegis-network-recon
```

If it is listed but the command is unavailable, run:

```bash
pipx ensurepath
```

Then close and reopen the terminal.

### Multiple Aegis installations

If the terminal executes an older version, there may be more than one installation on your system.

On Linux:

```bash
command -v aegis
type -a aegis
```

On Windows PowerShell:

```powershell
Get-Command aegis -All
where.exe aegis
```

Check the pipx installation:

```bash
pipx list
```

If you previously installed Aegis using pip, pipx or a GitHub ZIP, remove or update the installation you no longer use.

Avoid testing a global pipx installation while a project virtual environment is active. An activated `.venv` can take precedence in your PATH and cause the terminal to execute a different `aegis` command.

### Version does not change after updating

Run:

```bash
pipx upgrade aegis-network-recon
aegis --version
```

If the version still appears outdated, check which executable is being used with the commands in the previous section.

### Host discovery does not work

Host discovery requires the system `ping` command.

Verify that it is installed and available in your PATH.

### DNS queries return errors

DNS queries depend on network connectivity and DNS resolver availability. A failed query is reported as an error rather than being treated as a successful empty result.

## Development

Clone the repository:

```bash
git clone https://github.com/camilamorei/Aegis.git
cd Aegis/python
```

Create and activate a virtual environment.

**Linux:**

```bash
python -m venv .venv
source .venv/bin/activate
```

**Fish shell:**

```fish
python -m venv .venv
source .venv/bin/activate.fish
```

**Windows PowerShell:**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run linting and tests:

```bash
python -m ruff check src tests
python -m pytest
```

Build the distributions:

```bash
python -m build
```

### C scanner

The repository also contains a standalone TCP port scanner written in C for Linux.

With GCC and Make installed, run:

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

Released under the [MIT License](https://github.com/camilamorei/Aegis/blob/main/LICENSE).
