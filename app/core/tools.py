"""Gemeinsamer Aufruf externer Programme (dnstwist, exiftool, theHarvester …).

Ein zentraler Helfer statt verstreuter create_subprocess_exec-Aufrufe: Timeout mit sauberem
Kill, Ausgaben begrenzt, keine Shell (Argumente gehen als Liste, nie als String).
In Tests wird `run_tool` per monkeypatch ersetzt.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

MAX_OUTPUT = 50 * 1024 * 1024  # 50 MB – schützt vor ausufernden Ausgaben


@dataclass
class ToolResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    def tail(self, n: int = 300) -> str:
        """Letzte Zeichen von stderr (oder stdout) – für Logmeldungen."""
        return (self.stderr.strip() or self.stdout.strip())[-n:]


async def run_tool(args: list[str], timeout: float, cwd: str | None = None) -> ToolResult:
    proc = await asyncio.create_subprocess_exec(
        *args, cwd=cwd, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, limit=MAX_OUTPUT)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError) as e:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()
        if isinstance(e, asyncio.CancelledError):
            raise
        return ToolResult(-1, "", f"Timeout nach {timeout:.0f}s", timed_out=True)
    return ToolResult(proc.returncode or 0, out[:MAX_OUTPUT].decode("utf-8", "replace"),
                      err.decode("utf-8", "replace"))
