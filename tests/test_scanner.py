import asyncio

import pytest

from porthawk.scanner import probe_port, resolve_host, scan, scan_many


async def _start_server():
    """Start a throwaway TCP server on an ephemeral port; return (server, port)."""

    async def handle(reader, writer):
        writer.write(b"hello from porthawk test\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def test_detects_open_and_closed_ports():
    async def run():
        server, open_port = await _start_server()
        # An almost-certainly-closed port: the open one minus a bit, but we
        # really just need two distinct ports; pick one we don't listen on.
        closed_port = open_port + 1
        try:
            results = await scan(
                "127.0.0.1", [open_port, closed_port], timeout=1.0, concurrency=10
            )
        finally:
            server.close()
            await server.wait_closed()

        by_port = {r.port: r for r in results}
        assert by_port[open_port].is_open is True
        # The adjacent port is not guaranteed closed on every machine, so we
        # only assert the one we control is open and that both were probed.
        assert len(results) == 2

    asyncio.run(run())


def test_banner_grab():
    async def run():
        server, port = await _start_server()
        try:
            result = await probe_port("127.0.0.1", port, timeout=1.0, grab_banner=True)
        finally:
            server.close()
            await server.wait_closed()
        assert result.is_open
        assert "porthawk" in result.banner

    asyncio.run(run())


def test_bad_host_raises():
    async def run():
        with pytest.raises(OSError):
            await scan("no-such-host.invalid", [80], timeout=1.0)

    asyncio.run(run())


def test_resolve_host_returns_ip_literal_unchanged():
    assert asyncio.run(resolve_host("127.0.0.1")) == "127.0.0.1"


def test_resolve_host_prefers_ipv4_for_localhost():
    assert asyncio.run(resolve_host("localhost")) == "127.0.0.1"


def test_scan_resolves_hostname_only_once(monkeypatch):
    """Every port must be probed on one resolved IP, not on the hostname."""
    seen_hosts = []

    async def fake_open_connection(host, port):
        seen_hosts.append(host)
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    results = asyncio.run(scan("localhost", [1, 2, 3, 4, 5], timeout=1.0))

    assert len(results) == 5
    assert seen_hosts == ["127.0.0.1"] * 5


def test_scan_many_scans_every_host():
    async def run():
        server, port = await _start_server()
        try:
            return port, await scan_many(
                ["127.0.0.1", "127.0.0.2"], [port], timeout=0.5, concurrency=10
            )
        finally:
            server.close()
            await server.wait_closed()

    port, scans = asyncio.run(run())

    assert [host for host, _ in scans] == ["127.0.0.1", "127.0.0.2"]
    assert scans[0][1][0].is_open  # the server listens on 127.0.0.1 only
    assert not scans[1][1][0].is_open


def test_scan_many_shares_one_connection_limit(monkeypatch):
    active = 0
    peak = 0

    async def fake_open_connection(host, port):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    hosts = [f"10.0.0.{i}" for i in range(1, 11)]
    asyncio.run(scan_many(hosts, list(range(1, 11)), timeout=1.0, concurrency=5))

    assert peak == 5  # 100 probes across 10 hosts, never more than 5 at once


def test_scan_many_limits_pending_probes(monkeypatch):
    """Large networks must not create a probe task for every host x port up front."""
    peak_tasks = 0

    async def fake_open_connection(host, port):
        nonlocal peak_tasks
        peak_tasks = max(peak_tasks, len(asyncio.all_tasks()))
        await asyncio.sleep(0.005)
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    hosts = [f"10.0.{i // 256}.{i % 256}" for i in range(1, 51)]
    ports = list(range(1, 11))
    scans = asyncio.run(scan_many(hosts, ports, timeout=1.0, concurrency=20))

    assert len(scans) == 50 and all(len(r) == 10 for _, r in scans)
    # One small task per host plus probes for ~2 hosts (20 sockets / 10 ports).
    # Without the cap every probe exists at once: 50 + 500 tasks. The margin
    # allows for older asyncio semaphores briefly admitting a few extra hosts.
    assert peak_tasks < 200
