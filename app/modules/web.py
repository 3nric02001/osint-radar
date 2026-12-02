"""Aktive, aber unauffällige Web-Checks: eine normale Seitenabfrage pro Host + TLS-Handshake."""
from __future__ import annotations

import asyncio
import html
import re
import socket
import ssl
from datetime import datetime, timezone

from ..core.module import Module

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Signaturen: (Name, Ort, Muster)
TECH_SIGS = [
    ("WordPress", "body", r"/wp-content/|/wp-includes/"), ("Joomla", "body", r"/media/jui/|Joomla!"),
    ("Drupal", "body", r"Drupal\.settings|/sites/default/files"), ("TYPO3", "body", r"typo3temp|TYPO3 CMS"),
    ("Shopware", "body", r"shopware"), ("Magento", "body", r"Mage\.Cookies|/static/frontend/"),
    ("Shopify", "body", r"cdn\.shopify\.com"), ("Wix", "body", r"wixstatic\.com"),
    ("Next.js", "body", r"__NEXT_DATA__"), ("Nuxt", "body", r"__NUXT__"), ("React", "body", r"data-reactroot"),
    ("Angular", "body", r"ng-version="), ("jQuery", "body", r"jquery[.-]?\d"),
    ("Google Tag Manager", "body", r"googletagmanager\.com"), ("HubSpot", "body", r"js\.hs-scripts\.com"),
    ("Cloudflare", "header", r"cf-ray"), ("Akamai", "header", r"akamai"), ("Fastly", "header", r"x-served-by: cache-"),
    ("AWS CloudFront", "header", r"x-amz-cf-id"), ("Azure Front Door", "header", r"x-azure-ref"),
    ("Microsoft IIS", "header", r"server: microsoft-iis"), ("nginx", "header", r"server: nginx"),
    ("Apache", "header", r"server: apache"), ("PHP", "header", r"x-powered-by: php"),
    ("ASP.NET", "header", r"x-aspnet-version|x-powered-by: asp\.net"),
]

# Exponierte Zugänge, die für Angreifer besonders interessant sind
PANEL_SIGS = [
    ("Outlook Web App / Exchange", r"outlook web app|/owa/auth|x-owa-version"),
    ("Citrix Gateway", r"citrix gateway|netscaler|/vpn/index\.html"),
    ("Fortinet SSL-VPN", r"fortinet|/remote/login|fgt_lang"),
    ("Palo Alto GlobalProtect", r"globalprotect"), ("Ivanti/Pulse Secure", r"pulse secure|ivanti connect secure|dana-na"),
    ("Cisco ASA/AnyConnect", r"webvpn|anyconnect"), ("SonicWall", r"sonicwall"),
    ("VMware Horizon", r"vmware horizon"), ("Microsoft RD Web", r"rdweb|remote desktop web"),
    ("Jenkins", r"x-jenkins|jenkins"), ("Grafana", r"grafana"), ("Kibana", r"kibana"),
    ("phpMyAdmin", r"phpmyadmin"), ("GitLab", r"gitlab"), ("Confluence", r"confluence"), ("Jira", r"jira"),
    ("SharePoint", r"microsoftsharepointteamservices|sharepoint"), ("Plesk", r"plesk"), ("cPanel", r"cpanel"),
    ("Nextcloud", r"nextcloud"), ("ownCloud", r"owncloud"),
    ("Bitwarden/Vaultwarden (Passwort-Tresor)", r"bitwarden|vaultwarden"),
    ("Synology DSM", r"synology"), ("QNAP", r"qnap"), ("Proxmox VE", r"proxmox"), ("Zimbra", r"zimbra"),
]
SEC_HEADERS = {
    "strict-transport-security": ("low", "HSTS fehlt"),
    "content-security-policy": ("info", "Content-Security-Policy fehlt"),
    "x-content-type-options": ("info", "X-Content-Type-Options fehlt"),
}


async def _host_resolves(host: str) -> bool:
    try:
        await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False


class WebFingerprint(Module):
    name = "web"
    title = "Web-Fingerprint"
    description = "Titel, Server, Technologien, Security-Header, exponierte VPN-/Admin-Portale"
    category = "Web"
    consumes = ("domain", "hostname")
    active = True
    notes = "Eine normale HTTP(S)-Anfrage pro Host – wie ein Browserbesuch."

    async def run(self, ent, ctx):
        if not ent.in_scope or not await _host_resolves(ent.value):
            return
        resp = None
        for scheme in ("https", "http"):
            try:
                resp = await ctx.http.get(f"{scheme}://{ent.value}/", timeout=12, retries=0)
                break
            except Exception:
                continue
        if resp is None:
            return
        head_txt = "\n".join(f"{k}: {v}" for k, v in resp.headers.items()).lower()
        body = resp.text[:300_000] if "text" in resp.headers.get("content-type", "") else ""
        m = TITLE_RE.search(body)
        title = html.unescape(m.group(1).strip())[:200] if m else ""
        info = {"status": resp.status_code, "final_url": str(resp.url), "title": title,
                "server": resp.headers.get("server"), "powered_by": resp.headers.get("x-powered-by")}
        ctx.update(ent, {"http": info})

        low_body = body.lower()
        for name, where, pat in TECH_SIGS:
            if re.search(pat, head_txt if where == "header" else low_body, re.I):
                ctx.emit("technology", name, {"kind": "Web"}, rel="uses")

        # Nur Header, Titel und URL prüfen (Body würde z. B. bei Links auf "Jira" Fehlalarme liefern),
        # plus wenige eindeutige Pfad-Signaturen im Body.
        hay = f"{head_txt}\n{title.lower()}\n{resp.url}".lower()
        body_hits = re.search(r"/owa/auth|/remote/login|fgt_lang|dana-na|/vpn/index\.html|/rdweb/", low_body[:50_000])
        for name, pat in PANEL_SIGS:
            if re.search(pat, hay) or (body_hits and re.search(pat, body_hits.group(0))):
                ctx.emit("technology", name, {"kind": "Zugangsportal"}, rel="exposes")
                ctx.finding("medium", f"Exponiertes Portal: {name} ({ent.value})",
                            "Beliebtes Angriffsziel (Credential Stuffing, Exploits). MFA, Patchstand und "
                            "Notwendigkeit der Internet-Erreichbarkeit prüfen.", category="Exposure")
                break

        if resp.headers.get("server") and re.search(r"\d", resp.headers["server"]):
            ctx.finding("low", f"Server-Version sichtbar ({ent.value})", resp.headers["server"], category="Web")
        if resp.headers.get("x-powered-by"):
            ctx.finding("low", f"X-Powered-By sichtbar ({ent.value})", resp.headers["x-powered-by"], category="Web")
        if "<title>index of /" in low_body:
            ctx.finding("medium", f"Verzeichnislisting aktiv ({ent.value})", str(resp.url), category="Web")
        if str(resp.url).startswith("https") and resp.status_code < 400:
            main_site = ent.value in (ctx.root, f"www.{ctx.root}")
            for h, (sev, txt) in SEC_HEADERS.items():
                if h not in resp.headers and (main_site or sev != "info"):
                    ctx.finding(sev, f"{txt} ({ent.value})", "", category="Web-Header")
        if str(resp.url).startswith("http://"):
            ctx.finding("medium", f"Keine HTTPS-Weiterleitung ({ent.value})",
                        "Seite wird unverschlüsselt ausgeliefert.", category="TLS")

        if ent.type == "domain":
            await self._well_known(ent, ctx, str(resp.url).split("/")[0] + "//" + ent.value)

    async def _well_known(self, ent, ctx, base):
        try:
            r = await ctx.http.get(f"{base}/.well-known/security.txt", timeout=10, retries=0)
            ok = r.status_code == 200 and "contact:" in r.text.lower()
        except Exception:
            ok = False
        ctx.update(ent, {"security_txt": ok})
        if not ok:
            ctx.finding("info", "Keine security.txt",
                        "RFC 9116: erleichtert Meldern von Schwachstellen die Kontaktaufnahme.", category="Web")
        try:
            r = await ctx.http.get(f"{base}/robots.txt", timeout=10, retries=0)
            if r.status_code == 200:
                dis = [ln.split(":", 1)[1].strip() for ln in r.text.splitlines()
                       if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip() not in ("", "/")]
                if dis:
                    ctx.update(ent, {"robots_disallow": dis[:50]})
        except Exception:
            pass


class TlsCert(Module):
    name = "tls"
    title = "TLS-Zertifikat"
    description = "Zertifikat auf Port 443: SANs (weitere Hosts), Aussteller, Ablauf, Selbstsignierung"
    category = "Web"
    consumes = ("domain", "hostname")
    active = True

    async def run(self, ent, ctx):
        if not ent.in_scope or not await _host_resolves(ent.value):
            return
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID

        sctx = ssl.create_default_context()
        sctx.check_hostname = False
        sctx.verify_mode = ssl.CERT_NONE
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ent.value, 443, ssl=sctx, server_hostname=ent.value), 8)
        except (OSError, asyncio.TimeoutError, ssl.SSLError):
            return
        try:
            sslobj = writer.get_extra_info("ssl_object")
            der = sslobj.getpeercert(binary_form=True)
            proto = sslobj.version()
        finally:
            writer.close()
        if not der:
            return
        cert = x509.load_der_x509_certificate(der)
        try:
            sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value \
                .get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []

        def cn(name):
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME) or name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            return attrs[0].value if attrs else name.rfc4514_string()

        not_after = cert.not_valid_after_utc
        days = (not_after - datetime.now(timezone.utc)).days
        info = {"issuer": cn(cert.issuer), "subject": cn(cert.subject), "not_after": not_after.isoformat(),
                "days_left": days, "sans": sans[:100], "protocol": proto}
        ctx.update(ent, {"tls": info})
        ctx.emit("certificate", f"{cn(cert.subject)} ({cert.serial_number:x})"[:120],
                 {"issuer": info["issuer"], "not_after": info["not_after"]}, rel="presents")
        for s in sans:
            ctx.emit("hostname", s, rel="tls_san")

        names = [s.lower().lstrip("*.") for s in sans] or [str(info["subject"]).lower()]
        matches = any(ent.value == n or ent.value.endswith("." + n) for n in names)
        if days < 0:
            ctx.finding("high", f"Zertifikat abgelaufen ({ent.value})", f"seit {-days} Tagen", category="TLS")
        elif days < 21:
            ctx.finding("medium", f"Zertifikat läuft in {days} Tagen ab ({ent.value})", "", category="TLS")
        if cert.issuer == cert.subject:
            ctx.finding("medium", f"Selbstsigniertes Zertifikat ({ent.value})", info["issuer"], category="TLS")
        elif not matches:
            ctx.finding("low", f"Zertifikat passt nicht zum Hostnamen ({ent.value})",
                        f"Ausgestellt für: {', '.join(sans[:5]) or info['subject']}", category="TLS")
