<div align="center">

# 🦅 porthawk

**A fast asynchronous TCP port scanner — pure Python, zero dependencies.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/davidballesteross/porthawk/ci.yml?branch=main)](../../actions)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

</div>

---

## Overview

`porthawk` is a TCP **connect** scanner built on `asyncio`. It opens hundreds of
connections concurrently to find open ports quickly, with optional banner
grabbing and service identification. Because it only performs ordinary TCP
connects, it needs no root/administrator privileges and behaves identically on
Linux, macOS and Windows.

> ⚠️ **Use responsibly.** Only scan hosts you own or have **explicit written
> permission** to test. Unauthorized scanning can be illegal. This tool is for
> learning and for auditing your own networks.

## Features

- ⚡ Concurrent `asyncio` scanning with a bounded connection pool
- 🎯 Flexible port specs: `80`, `1-1024`, `22,80,443`, `top`, `all`
- 🌐 Scan a whole network in CIDR notation (`192.168.1.0/24`), all hosts at once
- 🏷️ Service-name resolution (e.g. `22 → ssh`)
- 📰 Optional banner grabbing (`-b`)
- 🧾 Human-readable table or machine-readable `--json`
- 📊 Live progress indicator on a TTY
- 🪶 No third-party dependencies — just the standard library

## Installation

```bash
git clone https://github.com/davidballesteross/porthawk
cd porthawk
pip install -e .
```

Or run without installing:

```bash
python -m porthawk --help
```

## Usage

```text
porthawk [OPTIONS] TARGET    # TARGET = host name, IP address or CIDR network
```

### Examples

```bash
# Scan the most common ports on your own machine
porthawk 127.0.0.1

# Scan a specific range with a tighter timeout
porthawk 127.0.0.1 -p 1-1024 -t 0.5

# Scan specific ports and grab banners
porthawk 127.0.0.1 -p 22,80,443,8080 --banner

# Scan your own LAN (only hosts with open ports are listed)
porthawk 192.168.1.0/24 -p 22,80,443 -t 0.5

# Full scan, JSON output (e.g. to pipe into jq)
porthawk 127.0.0.1 -p all --json > scan.json
```

### Options

| Flag | Description |
|------|-------------|
| `TARGET`            | Host name, IP address or CIDR network (max 4096 addresses, a `/20`) |
| `-p, --ports`       | Ports to scan (`80`, `1-1024`, `22,80,443`, `top`, `all`) |
| `-t, --timeout`     | Per-port timeout in seconds (default `1.0`) |
| `-c, --concurrency` | Max simultaneous connections (default `500`) |
| `-b, --banner`      | Attempt to grab a service banner |
| `--show-closed`     | Also list closed ports |
| `--json`            | Emit results as JSON |
| `--no-progress`     | Hide the progress indicator |

### Sample output

```
porthawk scan of 127.0.0.1 — 42 ports in 0.08s

   PORT  STATE   SERVICE      BANNER
-------  ------- ------------ --------------------
     80  open    http
    445  open    microsoft-ds

2 open / 42 scanned.
```

## How it works

The target name is resolved **once** (IPv4 preferred) and every port is probed
on that address, so a large scan doesn't trigger one DNS lookup per port.

For each port, `porthawk` runs `asyncio.open_connection()` under a timeout. A
successful connect means the port is **open**; a refused connection or timeout
means **closed/filtered**. A semaphore caps how many sockets are open at once so
large scans stay stable.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

Released under the [MIT License](LICENSE). © ballesteross.
