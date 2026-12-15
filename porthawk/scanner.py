"""Asynchronous TCP connect scanner built on :mod:`asyncio`.

`porthawk` performs a TCP *connect* scan: it simply tries to open a connection
to each port. This needs no special privileges and works the same on Linux,
macOS and Windows.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class PortResult:
    """Outcome of probing a single port."""

    port: int
    is_open: bool
    service: str = ""
    banner: str = ""


def service_name(port: int) -> str:
    """Best-effort service name for a TCP port (e.g. 22 -> 'ssh')."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


async def resolve_host(host: str) -> str:
    """Resolve ``host`` once and return a single IP address to scan.

    IPv4 addresses are preferred (like most scanners do) so that names such as
    ``localhost`` keep reaching services bound only to ``127.0.0.1``. Raises
    :class:`OSError` (``socket.gaierror``) if the name cannot be resolved.
    """
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"cannot resolve {host!r}")
    for family, *_rest, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    return infos[0][4][0]


async def probe_port(
    host: str,
    port: int,
    timeout: float = 1.0,
    grab_banner: bool = False,
) -> PortResult:
    """Probe a single TCP port and return a :class:`PortResult`."""
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return PortResult(port=port, is_open=False)

    banner = ""
    try:
        if grab_banner:
            try:
                data = await asyncio.wait_for(reader.read(128), timeout=timeout)
                banner = data.decode("utf-8", "replace").strip()
            except (asyncio.TimeoutError, OSError):
                banner = ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    return PortResult(
        port=port,
        is_open=True,
        service=service_name(port),
        banner=banner,
    )


async def scan(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    concurrency: int = 500,
    grab_banner: bool = False,
    progress=None,
    semaphore: asyncio.Semaphore | None = None,
) -> list[PortResult]:
    """Scan ``ports`` on ``host`` concurrently.

    ``host`` may be a name or an IP address; names are resolved once with
    :func:`resolve_host`.

    ``concurrency`` bounds the number of sockets open at once. ``progress``, if
    given, is called with no arguments after each port completes. Results are
    returned sorted by port number. Pass a shared ``semaphore`` to apply one
    connection limit across several concurrent scans (see :func:`scan_many`).
    """
    # Resolve once up front: a bad name fails clearly, and every port is
    # probed on the same address without a DNS lookup per connection.
    address = await resolve_host(host)

    sem = semaphore if semaphore is not None else asyncio.Semaphore(max(1, concurrency))
    results: list[PortResult] = []

    async def worker(port: int) -> None:
        async with sem:
            result = await probe_port(address, port, timeout, grab_banner)
        results.append(result)
        if progress is not None:
            progress()

    await asyncio.gather(*(worker(p) for p in ports))
    results.sort(key=lambda r: r.port)
    return results


async def scan_many(
    hosts: list[str],
    ports: list[int],
    timeout: float = 1.0,
    concurrency: int = 500,
    grab_banner: bool = False,
    progress=None,
) -> list[tuple[str, list[PortResult]]]:
    """Scan the same ``ports`` on several ``hosts`` at once.

    All hosts share one connection limit of ``concurrency`` sockets, so a /24
    is not 254 times more aggressive than a single host. Only as many hosts as
    can keep those sockets busy are in flight at once (at least one), so a
    large network with ``-p all`` never creates millions of pending probes.
    Returns ``(host, results)`` pairs in the order the hosts were given.
    """
    sem = asyncio.Semaphore(max(1, concurrency))
    host_slots = asyncio.Semaphore(max(1, concurrency // max(1, len(ports))))

    async def scan_host(host: str) -> list[PortResult]:
        async with host_slots:
            return await scan(
                host,
                ports,
                timeout=timeout,
                grab_banner=grab_banner,
                progress=progress,
                semaphore=sem,
            )

    per_host = await asyncio.gather(*(scan_host(host) for host in hosts))
    return list(zip(hosts, per_host))
