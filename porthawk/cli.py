"""Command-line interface for porthawk."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time

from . import __version__
from .ports import parse_ports
from .scanner import PortResult, resolve_host, scan, scan_many
from .targets import expand_targets

LEGAL_NOTICE = (
    "Only scan hosts you own or have explicit written permission to test. "
    "Unauthorized port scanning may be illegal in your jurisdiction."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="porthawk",
        description="Fast asynchronous TCP connect scanner.",
        epilog=LEGAL_NOTICE,
    )
    parser.add_argument(
        "host",
        help="target: a host name, an IP address or a CIDR network (e.g. 192.168.1.0/24)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="top",
        help="ports to scan: '80', '1-1024', '22,80,443', 'top' or 'all' (default: top)",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=1.0, help="per-port timeout in seconds"
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        type=int,
        default=500,
        help="maximum simultaneous connections",
    )
    parser.add_argument(
        "-b", "--banner", action="store_true", help="attempt to grab service banners"
    )
    parser.add_argument(
        "--open-only", action="store_true", help="print only open ports (default)"
    )
    parser.add_argument(
        "--show-closed", action="store_true", help="also print closed ports"
    )
    parser.add_argument("--json", action="store_true", help="output results as JSON")
    parser.add_argument("--no-progress", action="store_true", help="hide the progress bar")
    parser.add_argument("--version", action="version", version=f"porthawk {__version__}")
    return parser


class _Progress:
    """A tiny stderr progress indicator."""

    def __init__(self, total: int, enabled: bool):
        self.total = total
        self.done = 0
        self.enabled = enabled and sys.stderr.isatty()

    def tick(self) -> None:
        self.done += 1
        if not self.enabled:
            return
        pct = self.done * 100 // self.total
        print(f"\rscanning… {self.done}/{self.total} ({pct}%)", end="", file=sys.stderr)

    def clear(self) -> None:
        if self.enabled:
            print("\r" + " " * 40 + "\r", end="", file=sys.stderr)


def _target_label(host: str, address: str) -> str:
    return host if host == address else f"{host} ({address})"


def _render_text(
    host: str, address: str, results: list[PortResult], elapsed: float, show_closed: bool
) -> None:
    shown = results if show_closed else [r for r in results if r.is_open]
    open_count = sum(1 for r in results if r.is_open)

    label = _target_label(host, address)
    print(f"\nporthawk scan of {label} — {len(results)} ports in {elapsed:.2f}s\n")
    if not shown:
        print("No open ports found.")
    else:
        _print_table(shown)
    print(f"\n{open_count} open / {len(results)} scanned.")


def _print_table(rows: list[PortResult]) -> None:
    print(f"{'PORT':>7}  {'STATE':<7} {'SERVICE':<12} BANNER")
    print(f"{'-'*7}  {'-'*7} {'-'*12} {'-'*20}")
    for r in rows:
        state = "open" if r.is_open else "closed"
        print(f"{r.port:>7}  {state:<7} {r.service or '-':<12} {r.banner}")


def _open_ports_json(results: list[PortResult]) -> list[dict]:
    return [
        {"port": r.port, "service": r.service, "banner": r.banner}
        for r in results
        if r.is_open
    ]


def _render_network_text(
    network: str,
    scans: list[tuple[str, list[PortResult]]],
    ports: int,
    elapsed: float,
    show_closed: bool,
) -> None:
    print(
        f"\nporthawk scan of {network} — {len(scans)} hosts x {ports} ports "
        f"in {elapsed:.2f}s"
    )
    hosts_up = 0
    open_total = 0
    for host, results in scans:
        open_ports = [r for r in results if r.is_open]
        open_total += len(open_ports)
        hosts_up += bool(open_ports)
        shown = results if show_closed else open_ports
        if shown:
            print(f"\n{host}")
            _print_table(shown)
    if not open_total and not show_closed:
        print("\nNo open ports found.")
    print(f"\n{hosts_up} hosts with open ports / {len(scans)} scanned, {open_total} open ports.")


def _render_network_json(
    network: str, scans: list[tuple[str, list[PortResult]]], ports: int, elapsed: float
) -> None:
    payload = {
        "network": network,
        "elapsed_seconds": round(elapsed, 3),
        "hosts_scanned": len(scans),
        "ports_per_host": ports,
        "hosts": [
            {"address": host, "open": _open_ports_json(results)} for host, results in scans
        ],
    }
    print(json.dumps(payload, indent=2))


def _render_json(host: str, address: str, results: list[PortResult], elapsed: float) -> None:
    payload = {
        "host": host,
        "address": address,
        "elapsed_seconds": round(elapsed, 3),
        "scanned": len(results),
        "open": _open_ports_json(results),
    }
    print(json.dumps(payload, indent=2))


async def _run(args: argparse.Namespace) -> int:
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"porthawk: {exc}", file=sys.stderr)
        return 2

    try:
        targets = expand_targets(args.host)
    except ValueError as exc:
        print(f"porthawk: {exc}", file=sys.stderr)
        return 2

    if len(targets) > 1:
        return await _run_network(args, targets, ports)

    progress = _Progress(len(ports), enabled=not args.no_progress and not args.json)
    start = time.perf_counter()
    try:
        address = await resolve_host(args.host)
        results = await scan(
            address,
            ports,
            timeout=args.timeout,
            concurrency=args.concurrency,
            grab_banner=args.banner,
            progress=progress.tick,
        )
    except OSError as exc:  # name resolution / network errors (gaierror ⊂ OSError)
        progress.clear()
        print(f"porthawk: cannot scan {args.host}: {exc}", file=sys.stderr)
        return 2
    progress.clear()
    elapsed = time.perf_counter() - start

    if args.json:
        _render_json(args.host, address, results, elapsed)
    else:
        _render_text(args.host, address, results, elapsed, show_closed=args.show_closed)
    return 0


async def _run_network(args: argparse.Namespace, hosts: list[str], ports: list[int]) -> int:
    progress = _Progress(
        len(hosts) * len(ports), enabled=not args.no_progress and not args.json
    )
    start = time.perf_counter()
    scans = await scan_many(
        hosts,
        ports,
        timeout=args.timeout,
        concurrency=args.concurrency,
        grab_banner=args.banner,
        progress=progress.tick,
    )
    progress.clear()
    elapsed = time.perf_counter() - start

    if args.json:
        _render_network_json(args.host, scans, len(ports), elapsed)
    else:
        _render_network_text(args.host, scans, len(ports), elapsed, args.show_closed)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
