import pytest

import app.modules.web as webmod
from app.modules.web import WebFingerprint
from tests.conftest import entity_values, findings_by_title


@pytest.fixture(autouse=True)
def resolves(monkeypatch):
    async def ok(host):
        return True
    monkeypatch.setattr(webmod, "_host_resolves", ok)


@pytest.mark.parametrize("title,portal", [
    ("Login – Nextcloud", "Nextcloud"),
    ("Bitwarden Web vault", "Bitwarden/Vaultwarden (Passwort-Tresor)"),
])
async def test_self_hosted_portals_detected(web, store, module_ctx, title, portal):
    """Echter Lauf: Nextcloud- und Bitwarden-Logins im Internet wurden nicht als Portal erkannt."""
    web.add("https://vault.example.de/", text=f"<html><title>{title}</title></html>",
            headers={"content-type": "text/html", "server": "openresty", "strict-transport-security": "max-age=1"})
    ctx, ent = module_ctx(WebFingerprint(), "hostname", "vault.example.de")
    await WebFingerprint().run(ent, ctx)
    assert portal in entity_values(store, "technology")
    assert findings_by_title(store)[f"Exponiertes Portal: {portal} (vault.example.de)"]["severity"] == "medium"


async def test_headers_and_versions(web, store, module_ctx):
    web.add("https://app.example.de/", text="<title>App</title>",
            headers={"content-type": "text/html", "server": "Apache/2.4.41", "x-powered-by": "Express"})
    ctx, ent = module_ctx(WebFingerprint(), "hostname", "app.example.de")
    await WebFingerprint().run(ent, ctx)
    f = findings_by_title(store)
    assert {"HSTS fehlt (app.example.de)", "Server-Version sichtbar (app.example.de)",
            "X-Powered-By sichtbar (app.example.de)"} <= set(f)
    assert "Apache" in entity_values(store, "technology")


async def test_out_of_scope_host_is_not_contacted(web, store, module_ctx):
    ctx, ent = module_ctx(WebFingerprint(), "hostname", "fremd.com")
    await WebFingerprint().run(ent, ctx)
    assert web.requests == []
