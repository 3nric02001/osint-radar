"""Datenlecks und Code-Leaks."""
from __future__ import annotations

import re

from ..core.module import Module

SENSITIVE_FILE = re.compile(
    r"(\.env|\.npmrc|\.pypirc|\.netrc|id_rsa|credentials|secrets?|passw|config\.(php|json|ya?ml|js)|"
    r"settings\.py|application\.(properties|ya?ml)|docker-compose|terraform\.tfvars|\.tfstate|web\.config|"
    r"wp-config|\.kube/config|\.pem$|\.ovpn$)", re.I)


class HibpDomainBreach(Module):
    name = "hibp_domain"
    title = "HIBP: Dienst selbst geleakt?"
    description = "Prüft, ob ein Dienst unter dieser Domain in der HIBP-Breach-Liste steht (frei, ohne Key)"
    category = "Leaks"
    consumes = ("domain",)

    async def run(self, ent, ctx):
        r = await ctx.http.get("https://haveibeenpwned.com/api/v3/breaches", params={"domain": ent.value})
        if r.status_code != 200:
            ctx.log(f"HIBP HTTP {r.status_code}", "warn")
            return
        for b in r.json():
            ctx.emit("breach", b["Name"], {"date": b.get("BreachDate"), "pwn_count": b.get("PwnCount"),
                                           "data_classes": b.get("DataClasses", [])}, rel="breached")
            ctx.finding("high", f"Datenleck des eigenen Dienstes: {b.get('Title', b['Name'])}",
                        f"{b.get('BreachDate')} · {b.get('PwnCount', 0):,} Konten · "
                        + ", ".join(b.get("DataClasses", [])[:8]), category="Leaks", kind="own_breach",
                        evidence={"Breach": b.get("Title", b["Name"]), "Datum": b.get("BreachDate"),
                                  "Betroffene Konten": b.get("PwnCount"), "Datenarten": b.get("DataClasses", []),
                                  "Verifiziert": b.get("IsVerified"),
                                  "Quelle": f"https://haveibeenpwned.com/PwnedWebsites#{b['Name']}"})


class XposedOrNot(Module):
    name = "xposedornot"
    title = "XposedOrNot: E-Mails in Leaks"
    description = "Prüft gefundene Firmen-Adressen gegen bekannte Datenlecks (kostenlos, ohne Key)"
    category = "Leaks"
    consumes = ("email",)
    notes = "Nur Adressen im Scope; abgeleitete Adressen werden nicht geprüft."

    async def run(self, ent, ctx):
        if not ent.in_scope:
            return
        r = await ctx.http.get(f"https://api.xposedornot.com/v1/check-email/{ent.value}")
        if r.status_code == 404:
            return
        if r.status_code != 200:
            ctx.log(f"XposedOrNot HTTP {r.status_code}", "warn")
            return
        breaches = [b for group in r.json().get("breaches", []) for b in (group if isinstance(group, list) else [group])]
        if not breaches:
            return
        ctx.update(ent, {"breaches": breaches})
        for b in breaches[:30]:
            ctx.emit("breach", b, {}, rel="exposed_in")
        ctx.finding("medium", f"{ent.value} in {len(breaches)} Datenlecks",
                    ", ".join(breaches[:10]) + " – Passwort-Wiederverwendung ausschließen, MFA erzwingen.",
                    category="Leaks", kind="email_breaches",
                    evidence={"Quelle": "XposedOrNot", "Datenlecks": breaches[:50]})


class HibpAccounts(Module):
    name = "hibp_accounts"
    title = "HIBP: E-Mails in Leaks (API-Key)"
    description = "Ausführlichere Leak-Prüfung je Adresse über HIBP"
    category = "Leaks"
    consumes = ("email",)
    requires_any = ("hibp_api_key",)
    key_note = "kostenpflichtig"
    default_enabled = False

    async def run(self, ent, ctx):
        if not ent.in_scope:
            return
        r = await ctx.http.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{ent.value}",
                               params={"truncateResponse": "true"},
                               headers={"hibp-api-key": ctx.settings.hibp_api_key})
        if r.status_code != 200:
            return
        names = [b["Name"] for b in r.json()]
        ctx.update(ent, {"breaches": names})
        for b in names:
            ctx.emit("breach", b, {}, rel="exposed_in")


class GitHubCode(Module):
    name = "github"
    title = "GitHub Code-Suche"
    description = "Öffentlicher Code, der Ihre Domain nennt – Credentials, Configs, interne Hostnamen"
    category = "Leaks"
    consumes = ("domain",)
    requires_any = ("github_token",)
    key_note = "kostenloser Personal Access Token (ohne Scopes)"
    timeout = 400

    async def run(self, ent, ctx):
        headers = {"Authorization": f"Bearer {ctx.settings.github_token}",
                   "Accept": "application/vnd.github.text-match+json"}
        host_rx = re.compile(r"[a-z0-9][a-z0-9.-]*\." + re.escape(ent.value), re.I)
        for page in (1, 2):
            r = await ctx.http.get("https://api.github.com/search/code", headers=headers,
                                   params={"q": f'"{ent.value}"', "per_page": 100, "page": page})
            if r.status_code != 200:
                ctx.log(f"GitHub HTTP {r.status_code}: {r.text[:150]}", "warn")
                return
            items = r.json().get("items", [])
            for it in items:
                repo = it["repository"]["full_name"]
                path = it["path"]
                rep = ctx.emit("repository", f"github.com/{repo}",
                               {"owner": it["repository"]["owner"]["login"]}, rel="mentioned_in")
                for tm in it.get("text_matches", []):
                    for h in host_rx.findall(tm.get("fragment", "")):
                        ctx.emit("hostname", h, rel="in_code", parent=rep)
                if SENSITIVE_FILE.search(path):
                    ctx.finding("high", f"Domain in sensibler Datei auf GitHub: {repo}/{path}",
                                it.get("html_url", ""), entity=rep, category="Code-Leaks", kind="github_code_leak",
                                evidence={"Repository": f"github.com/{repo}", "Datei": path,
                                          "Link": it.get("html_url", ""),
                                          "Treffer-Muster": SENSITIVE_FILE.search(path).group(0),
                                          "Hinweis": "Code-Ausschnitte werden bewusst nicht gespeichert "
                                                     "(können Zugangsdaten enthalten)."})
            if len(items) < 100:
                break
