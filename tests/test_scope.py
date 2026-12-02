import pytest

from app.core.scope import host_in_root, in_scope, normalize


@pytest.mark.parametrize("etype,raw,expected", [
    ("domain", "Example.DE.", "example.de"),
    ("hostname", "*.*.Mail.example.de", "mail.example.de"),
    ("hostname", "_dmarc.example.de", "_dmarc.example.de"),
    ("hostname", "-bad.example.de", None),
    ("hostname", "localhost", None),
    ("hostname", "foo@example.de", None),
    ("hostname", "   ", None),
    ("email", "Max.Muster@Example.de", "max.muster@example.de"),
    ("email", "kein-at.example.de", None),
    ("ip", "010.1.1.1", None),
    ("ip", "2001:DB8::1", "2001:db8::1"),
    ("ip", "1.2.3.4", "1.2.3.4"),
    ("netblock", "192.0.2.17/24", "192.0.2.0/24"),
    ("netblock", "kein-netz", None),
    ("asn", "3320", "AS3320"),
    ("asn", "as3320", "AS3320"),
    ("technology", "  nginx ", "nginx"),
])
def test_normalize(etype, raw, expected):
    assert normalize(etype, raw) == expected


def test_host_in_root_requires_label_boundary():
    assert host_in_root("example.de", "example.de")
    assert host_in_root("a.b.example.de", "example.de")
    assert not host_in_root("badexample.de", "example.de")
    assert not host_in_root("example.de.evil.com", "example.de")


@pytest.mark.parametrize("etype,value,parent,expected", [
    ("hostname", "www.example.de", False, True),       # Hostnamen: nur nach Domain, nicht nach Eltern
    ("hostname", "www.example.com", True, False),
    ("email", "a@sub.example.de", False, True),
    ("email", "a@gmail.com", True, False),
    ("url", "https://www.example.de/login", False, True),
    ("url", "https://evil.example.com/example.de", True, False),
    ("ip", "8.8.8.8", True, True),
    ("ip", "8.8.8.8", False, False),
    ("ip", "10.0.0.1", True, False),                  # private IPs nie expandieren
    ("ip", "127.0.0.1", True, False),
    ("technology", "nginx", True, True),
    ("technology", "nginx", False, False),
])
def test_in_scope(etype, value, parent, expected):
    assert in_scope(etype, value, "example.de", parent) is expected
