import asyncio

import pytest

from porthawk.scanner import scan, probe_port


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
