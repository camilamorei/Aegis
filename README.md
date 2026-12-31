<div align="center">

![AEGIS - Network reconnaissance](assets/aegis-banner.webp)

# AEGIS

**A modular, terminal-native network reconnaissance tool written in Python, built for learning.**

[![tests](https://github.com/camilamorei/Aegis/actions/workflows/tests.yml/badge.svg)](https://github.com/camilamorei/Aegis/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/camilamorei/Aegis)](https://github.com/camilamorei/Aegis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/aegis-network-recon)](https://pypi.org/project/aegis-network-recon/)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Install](#installation) · [Quick start](#quick-start) · [Commands](#commands) · [Reports](#reports) · [Development](#development)

</div>

> [!WARNING]
> Only scan systems and networks you own or have explicit permission to test.

Aegis discovers hosts, scans TCP ports, identifies services and checks DNS, HTTP, TLS and email security configurations. It is an educational project to study how these techniques work under the hood.

## Installation

Aegis requires **Python 3.11 or newer**. The recommended installation method is [pipx](https://pipx.pypa.io/), which installs command-line applications in isolated environments.

Git is not required.

For detailed installation instructions and troubleshooting, see the [Python installation guide](python/README.md#getting-started).

<details open>
<summary><b>Linux</b></summary>

Install pipx using your distribution's package manager.

**CachyOS / Arch Linux:**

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

Then run:

```bash
pipx ensurepath
pipx install aegis-network-recon
```

Open a new terminal and verify:

```bash
aegis --version
```

</details>

<details>
<summary><b>Windows</b></summary>

Install Python 3.11 or newer from [python.org](https://www.python.org/downloads/).

Then open PowerShell:

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```

Close PowerShell, open it again, and install Aegis:

```powershell
py -m pipx install aegis-network-recon
```

Verify:

```powershell
aegis --version
```

</details>

### Updating

If Aegis was installed with pipx:

```bash
pipx upgrade aegis-network-recon
```

To update all pipx applications:

```bash
pipx upgrade-all
```

### Existing pipx installations

If you installed an older Aegis release using the former package name `aegis`, pipx may keep the old `aegis` executable linked to that installation. This can happen even after installing or upgrading `aegis-network-recon`, because both distributions provide a command with the same name.

Perform this one-time migration:

```bash
pipx uninstall aegis
pipx install aegis-network-recon
aegis --version
```

After migrating, future updates use only:

```bash
pipx upgrade aegis-network-recon
```

See the [pipx migration guide](docs/PIPX_MIGRATION.md) for troubleshooting.

### Uninstalling

```bash
pipx uninstall aegis-network-recon
```

## Quick start

```bash
aegis scan --target 127.0.0.1
```

```text
TCP SCANNER
────────────────────────────────────────────────
 TARGET               127.0.0.1
 PORTS                1-1000
PORT    STATE  SERVICE  VERSION               BANNER
──────  ─────  ───────  ────────────────────  ────────────────────
22/tcp  OPEN   SSH      SSH-2.0-OpenSSH_10.6  SSH-2.0-OpenSSH_10.6

SCAN SUMMARY
────────────────────────────────────────────────
 [✓] 1 open, 999 closed, 0 filtered, 0 error(s).
```

## Commands

| Command | What it does | Example |
|---|---|---|
| `discover` | Finds live hosts with ping | `aegis discover --target 192.168.1.0/24` |
| `scan` | Scans TCP ports and identifies services | `aegis scan --target 127.0.0.1 --ports 1-1000` |
| `dns` | Queries A, AAAA, MX, NS, TXT and CNAME records | `aegis dns --domain example.com` |
| `reverse` | Looks up PTR records | `aegis reverse --target 8.8.8.8` |
| `http` | Analyzes HTTP security headers | `aegis http --url https://example.com` |
| `tls` | Analyzes TLS and the server certificate | `aegis tls --target example.com` |
| `email` | Checks SPF and DMARC records | `aegis email --domain example.com` |
| `subdomains` | Finds subdomains from a wordlist | `aegis subdomains --domain example.com` |
| `recon` | Runs combined domain reconnaissance | `aegis recon --target example.com` |

Run `aegis <command> --help` to see every option.

### Port scanning

```bash
aegis scan --target 127.0.0.1 --ports 22
aegis scan --target 127.0.0.1 --all
```

`scan` takes an IPv4 address. With `--all`, the table and exported reports list only open and filtered ports.

Service identification covers HTTP/HTTPS, SSH, FTP, SMTP, POP3, IMAP, Redis, Memcached, MySQL and PostgreSQL, among others. On HTTPS ports, certificate subject, issuer, expiration and trust status are also reported.

### Host discovery

`discover` takes a single IPv4 address or a network of up to 256 addresses (a `/24`).

Host discovery requires the `ping` command to be available on the system.

### Subdomains

```bash
aegis subdomains --domain example.com --wordlist wordlists/basic.txt --workers 20
```

A wordlist is a text file with one name per line. The path above works from a clone of this repository; with a pipx installation, point `--wordlist` to your own file.

Without a custom wordlist, a short built-in list is used.

`--workers` accepts values from 1 to 200 (default: 10).

### Combined reconnaissance

`recon` runs DNS enumeration, subdomain enumeration, HTTP header analysis, TLS analysis and SPF/DMARC checks.

It accepts a domain or an HTTP/HTTPS URL, plus optional `--wordlist` and `--workers`.

Each module runs independently, so a failure in one does not stop the others.

`recon` does not scan TCP ports. Use `scan` separately for that.

### DNS failures

When `dns` or `subdomains` gets no results because queries failed, it reports an error instead of an empty result.

## Reports

Every command can export its results to JSON, HTML or both:

```bash
aegis scan --target 127.0.0.1 --output scan.json --html scan.html
aegis recon --target example.com --output recon.json --html recon.html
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
python -m build
```

On Windows PowerShell, activate the virtual environment with:

```powershell
.\.venv\Scripts\Activate.ps1
```

### C scanner

The repository also contains a standalone TCP port scanner written in C. It is maintained separately and is not integrated with the Python CLI.

On Linux, with GCC and Make installed, run its tests from the repository root:

```bash
make -C c clean test
```

## Project structure

```text
Aegis/
├── assets/
├── python/
│   ├── src/aegis/
│   │   ├── commands/
│   │   ├── core/
│   │   ├── discovery/
│   │   ├── dns/
│   │   ├── presentation/
│   │   ├── reports/
│   │   ├── scanner/
│   │   ├── services/
│   │   ├── cli.py
│   │   ├── main.py
│   │   └── recon.py
│   ├── tests/
│   ├── benchmarks/
│   └── pyproject.toml
├── c/
├── wordlists/
├── .github/workflows/
├── CHANGELOG.md
└── LICENSE
```

## License

Released under the [MIT License](LICENSE).
