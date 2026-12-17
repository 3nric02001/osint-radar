"""Regression: Tunnel nach gescheitertem TLS-Handshake hinter HTTPS_PROXY dürfen den Pool nicht füllen."""
import asyncio
import socket

import httpx
import pytest

from app.core.http import Http


async def _fake_connect_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    # Bestätigt CONNECT und schickt dann Müll statt eines TLS-Handshakes → start_tls scheitert.
    try:
        while (await reader.readline()) not in (b"\r\n", b""):
            pass
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        await reader.read(1024)
        writer.write(b"kein TLS\r\n" * 10)
        await writer.drain()
    finally:
        writer.close()


@pytest.fixture
async def proxy_url():
    server = await asyncio.start_server(_fake_connect_proxy, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}"
    server.close()
    await server.wait_closed()


def _active_connections(http: Http) -> int:
    n = 0
    for transport in http.client._mounts.values():
        pool = getattr(transport, "_pool", None)
        n += sum(1 for c in getattr(pool, "_connections", []) if not c.is_closed())
    return n


async def test_failed_tls_through_proxy_does_not_leak_pool(proxy_url, monkeypatch):
    # Nur Loopback zum lokalen Fake-Proxy erlauben; alles andere blockiert weiter no_network.
    guarded = socket.socket.connect
    real_connect = socket._socket.socket.connect  # ungepatchte C-Implementierung

    def loopback_only(self, address):
        if isinstance(address, tuple) and address[0] == "127.0.0.1":
            return real_connect(self, address)
        return guarded(self, address)
    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    for var in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(var, proxy_url)
    for var in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    http = Http("test", timeout=5)
    http._sleep = lambda s: asyncio.sleep(0)
    try:
        for i in range(5):
            with pytest.raises((httpx.ConnectError, httpx.ConnectTimeout)):
                await http.get(f"https://host{i}.example.org/", retries=0)
        assert _active_connections(http) == 0
    finally:
        await http.close()
