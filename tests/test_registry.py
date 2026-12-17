from app.core.module import Module
from app.core.registry import discover
from tests.conftest import make_settings

EXPECTED = {
    "crtsh", "certspotter", "hackertarget", "otx", "urlscan", "subfinder", "dns_bruteforce",
    "dns", "ptr", "rdap", "ripestat", "internetdb", "web", "tls", "wayback", "email_security",
    "org_web", "people", "social", "email_mentions", "email_pattern",
    "hibp_domain", "xposedornot", "github", "hibp_accounts",
    "typosquat", "doc_metadata", "theharvester",
}
EXPECTED |= {"virustotal", "securitytrails", "reverse_pdns", "cloud_ranges", "cloud_storage", "web_links",
             "tracking_pivot", "gleif", "wikidata", "org_netblocks", "netblock_sweep", "m365_tenant", "crtsh_org",
             "related_domains"}
EXPECTED |= {"infostealer", "infostealer_email", "leakcheck", "ransomware_live", "ahmia", "tor_search", "intelx"}


def test_discover_finds_all_modules():
    mods = discover()
    assert set(mods) == EXPECTED
    for name, m in mods.items():
        assert isinstance(m, Module) and m.name == name and m.title
        assert isinstance(m.consumes, tuple)


def test_active_and_default_flags():
    mods = discover()
    assert mods["dns_bruteforce"].default_enabled is False
    assert mods["hibp_accounts"].default_enabled is False
    for name in ("web", "tls", "dns_bruteforce", "doc_metadata"):
        assert mods[name].active, name


def test_availability_requires_keys_and_binaries(monkeypatch):
    mods = discover()
    s = make_settings()
    ok, reason = mods["github"].availability(s)
    assert not ok and "GITHUB_TOKEN" in reason
    assert mods["github"].availability(make_settings(github_token="t"))[0]
    assert not mods["people"].availability(s)[0]
    assert mods["people"].availability(make_settings(searxng_url="http://searx"))[0]

    monkeypatch.setattr("shutil.which", lambda _b: None)
    ok, reason = mods["subfinder"].availability(s)
    assert not ok and "subfinder" in reason
    for name, binary in (("typosquat", "dnstwist"), ("doc_metadata", "exiftool"), ("theharvester", "theHarvester")):
        ok, reason = mods[name].availability(s)
        assert not ok and binary in reason and mods[name].info(s)["default_enabled"] is False
    info = mods["subfinder"].info(s)
    assert info["available"] is False and info["default_enabled"] is False


def test_broken_module_does_not_block_loading(tmp_path, monkeypatch):
    import app.modules as pkg
    broken = tmp_path / "kaputt.py"
    broken.write_text("raise RuntimeError('defekt')\n")
    monkeypatch.setattr(pkg, "__path__", list(pkg.__path__) + [str(tmp_path)])
    assert set(discover()) == EXPECTED
