"""Verwaltung von Benutzern und API-Tokens auf der Kommandozeile.

    python -m app.cli user add <name>          # fragt das Passwort ab (oder --password-stdin)
    python -m app.cli user passwd <name>
    python -m app.cli user del <name>
    python -m app.cli user list
    python -m app.cli token add <name> [--label Zweck]
    python -m app.cli token list [<name>]
    python -m app.cli token del <id>

Im Container: docker compose exec radar python -m app.cli user add admin
"""
from __future__ import annotations

import argparse
import getpass
import sys
import time

from .config import settings
from .core.auth import AuthError, AuthStore


def _fmt(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "–"


def _read_password(args) -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    pw = getpass.getpass("Passwort: ")
    if pw != getpass.getpass("Passwort wiederholen: "):
        raise AuthError("Passwörter stimmen nicht überein.")
    return pw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli", description="OSINT-Radar: Benutzer und API-Tokens")
    ap.add_argument("--db", default=settings.db_path, help="SQLite-Datei (Standard: OSINT_DB)")
    sub = ap.add_subparsers(dest="area", required=True)

    u = sub.add_parser("user", help="Benutzer verwalten").add_subparsers(dest="cmd", required=True)
    for cmd in ("add", "passwd"):
        p = u.add_parser(cmd)
        p.add_argument("name")
        p.add_argument("--password-stdin", action="store_true", help="Passwort aus stdin lesen")
    u.add_parser("del").add_argument("name")
    u.add_parser("list")

    t = sub.add_parser("token", help="API-Tokens verwalten").add_subparsers(dest="cmd", required=True)
    p = t.add_parser("add")
    p.add_argument("name", help="Benutzer, dem das Token gehört")
    p.add_argument("--label", default="", help="Bezeichnung, z. B. 'Nightly-Skript'")
    t.add_parser("list").add_argument("name", nargs="?")
    t.add_parser("del").add_argument("id")

    args = ap.parse_args(argv)
    store = AuthStore(args.db)
    try:
        if args.area == "user":
            if args.cmd == "add":
                store.create_user(args.name, _read_password(args))
                print(f"Benutzer „{args.name}“ angelegt.")
            elif args.cmd == "passwd":
                store.set_password(args.name, _read_password(args))
                print(f"Passwort für „{args.name}“ geändert, bestehende Sessions beendet.")
            elif args.cmd == "del":
                store.delete_user(args.name)
                print(f"Benutzer „{args.name}“ samt Sessions und Tokens gelöscht.")
            else:
                for r in store.list_users():
                    print(f"{r['username']:<24} angelegt {_fmt(r['created'])}  letzter Login {_fmt(r['last_login'])}")
        else:
            if args.cmd == "add":
                tid, token = store.create_token(args.name, args.label)
                print(f"Token {tid} für „{args.name}“ angelegt. Es wird nur jetzt angezeigt:\n{token}")
            elif args.cmd == "list":
                for r in store.list_tokens(args.name):
                    print(f"{r['id']}  {r['username']:<16} {r['name'] or '–':<24} "
                          f"angelegt {_fmt(r['created'])}  zuletzt {_fmt(r['last_used'])}")
            else:
                if not store.delete_token(args.id):
                    raise AuthError(f"Token {args.id} nicht gefunden.")
                print(f"Token {args.id} gelöscht.")
    except AuthError as e:
        print(f"Fehler: {e}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
