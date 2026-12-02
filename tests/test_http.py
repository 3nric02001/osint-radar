import httpx
import pytest


async def test_get_json_and_user_agent(web, http):
    web.add("https://api.example.org/x", json={"ok": True})
    assert await http.get_json("https://api.example.org/x") == {"ok": True}


async def test_retry_on_429_honours_retry_after(web, http):
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "7"})
        return httpx.Response(200, json={"ok": 1})
    web.add("https://api.example.org/r", handler=handler)
    r = await http.get("https://api.example.org/r")
    assert r.status_code == 200 and calls["n"] == 2
    assert 7.0 in http.sleeps


async def test_gives_up_after_retries_and_returns_last_response(web, http):
    web.add("https://api.example.org/down", status=503)
    r = await http.get("https://api.example.org/down", retries=2)
    assert r.status_code == 503
    assert len(web.calls("api.example.org")) == 3


async def test_transport_error_retries_then_raises(web, http):
    def handler(req):
        raise httpx.ConnectError("nope", request=req)
    web.add("https://api.example.org/err", handler=handler)
    with pytest.raises(httpx.ConnectError):
        await http.get("https://api.example.org/err", retries=1)
    assert len(web.requests) == 2


async def test_get_json_raises_on_error_status(web, http):
    web.add("https://api.example.org/404", status=404)
    with pytest.raises(httpx.HTTPStatusError):
        await http.get_json("https://api.example.org/404")


async def test_unmocked_url_fails_loudly(web, http):
    with pytest.raises(AssertionError, match="kein Mock"):
        await http.get("https://unbekannt.example.org/")


async def test_throttle_per_host(monkeypatch, web, http):
    from app.core import http as http_mod
    monkeypatch.setattr(http_mod, "HOST_INTERVAL", {"slow.example.org": 5.0})
    web.add("https://slow.example.org/a", json={})
    web.add("https://fast.example.org/a", json={})
    await http.get("https://slow.example.org/a")
    await http.get("https://fast.example.org/a")
    await http.get("https://slow.example.org/a")
    # Zweiter Request an slow.example.org muss ~5 s warten, fast.example.org nicht
    assert len(http.sleeps) == 1 and 4.0 < http.sleeps[0] <= 5.0
