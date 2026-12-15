"""Command-line interface for porthawk."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time

from . import __version__
from .ports import parse_ports
from .scanner import PortResult, resolve_host, scan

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
    parser.add_argument("host", help="target host (name or IP address)")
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
        print(f"{'PORT':>7}  {'STATE':<7} {'SERVICE':<12} BANNER")
        print(f"{'-'*7}  {'-'*7} {'-'*12} {'-'*20}")
        for r in shown:
            state = "open" if r.is_open else "closed"
            print(f"{r.port:>7}  {state:<7} {r.service or '-':<12} {r.banner}")
    print(f"\n{open_count} open / {len(results)} scanned.")


def _render_json(host: str, address: str, results: list[PortResult], elapsed: float) -> None:
    payload = {
        "host": host,
        "address": address,
        "elapsed_seconds": round(elapsed, 3),
        "scanned": len(results),
        "open": [
            {"port": r.port, "service": r.service, "banner": r.banner}
            for r in results
            if r.is_open
        ],
    }
    print(json.dumps(payload, indent=2))


async def _run(args: argparse.Namespace) -> int:
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"porthawk: {exc}", file=sys.stderr)
        return 2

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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
