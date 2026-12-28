# AEGIS

### Advanced Network Reconnaissance Framework

A modular, multi-language framework for network reconnaissance, host discovery, service detection, and information gathering.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](python/)
[![C](https://img.shields.io/badge/C-Planned-lightgrey?logo=c)](#c-implementation)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active%20Development-orange)]()

---

## Overview

Aegis is an educational network reconnaissance project focused on network discovery, scanning techniques, service identification, and low-level programming.

The project aims to provide independent implementations in different programming languages, with a modular architecture and automated testing.

## Project Structure

```text
Aegis/
├── python/
│   ├── src/
│   ├── tests/
│   ├── benchmarks/
│   └── pyproject.toml
├── wordlists/
├── README.md
├── LICENSE
└── .gitignore
```

## Python Implementation

The first implementation of Aegis.

**Current capabilities:**

- Host discovery
- TCP port scanning
- Service identification
- Banner grabbing
- HTTP and HTTPS detection
- Redis service recognition
- MySQL handshake parsing
- DNS enumeration
- Subdomain enumeration
- Concurrent scanning
- JSON and HTML report generation

The implementation includes an automated test suite.

## C Implementation

A low-level implementation is planned as a future development phase.

**Planned direction:**

- TCP connection handling
- Network scanning
- Service detection
- Memory management
- Low-level network programming

## Getting Started

### Requirements

- Python 3.10 or newer
- pip

### Installation

```bash
git clone <https://github.com/camilamorei/aegis>
cd aegis/python

python -m venv .venv
```

Activate the virtual environment:

**Linux (Bash/Zsh):**

```bash
source .venv/bin/activate
```

**Linux (Fish):**

```fish
source .venv/bin/activate.fish
```

Install Aegis:

```bash
python -m pip install -e .
```

### Usage

Display available commands:

```bash
python -m aegis --help
```

Example of a local TCP scan:

```bash
python -m aegis scan --target 127.0.0.1 --ports 1-1024
```

## Development

Aegis follows these development principles:

- Modular architecture
- Separation of language implementations
- Independent dependencies
- Automated testing
- Readable and maintainable code
- Responsible and authorized security research

Run the Python test suite:

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- [x] Initial Python project structure
- [x] Host discovery
- [x] TCP port scanning
- [x] Service identification
- [x] Banner grabbing
- [x] DNS enumeration
- [x] Subdomain enumeration
- [x] JSON and HTML reporting
- [x] Automated tests
- [ ] PostgreSQL service recognition
- [ ] C implementation
- [ ] Expanded protocol detection
- [ ] Cross-language integration

## Disclaimer

Aegis is intended for educational purposes and authorized security testing only.

Only scan systems and networks for which you have explicit permission.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
