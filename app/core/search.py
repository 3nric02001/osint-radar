"""Websuche über SearXNG (selbst gehostet, kostenlos) oder optional Brave Search API.

Hinweis: Die Google Custom Search JSON API nimmt keine Neukunden mehr an und wird zum
01.01.2027 eingestellt – deshalb ist SearXNG der Standard.
"""
from __future__ import annotations


class SearchUnavailable(Exception):
    pass


async def web_search(ctx, query: str, pages: int = 1) -> list[dict]:
    s = ctx.settings
    results: list[dict] = []
    if s.brave_api_key:
        for page in range(pages):
            r = await ctx.http.get(
                "https://api.search.brave.com/res/v1/web/search",
                params={"q": query, "count": 20, "offset": page},
                headers={"X-Subscription-Token": s.brave_api_key, "Accept": "application/json"},
            )
            if r.status_code != 200:
                ctx.log(f"Brave-Suche HTTP {r.status_code}", "warn")
                break
            items = r.json().get("web", {}).get("results", [])
            results += [{"title": i.get("title", ""), "url": i.get("url", ""),
                         "snippet": i.get("description", "")} for i in items]
            if len(items) < 20:
                break
        return results
    if s.searxng_url:
        for page in range(1, pages + 1):
            try:
                r = await ctx.http.get(f"{s.searxng_url}/search",
                                       params={"q": query, "format": "json", "pageno": page})
            except Exception as e:
                raise SearchUnavailable(f"SearXNG unter {s.searxng_url} nicht erreichbar ({type(e).__name__})") from e
            if r.status_code != 200:
                ctx.log(f"SearXNG HTTP {r.status_code} – ist format=json in settings.yml aktiviert?", "warn")
                break
            items = r.json().get("results", [])
            results += [{"title": i.get("title", ""), "url": i.get("url", ""),
                         "snippet": i.get("content", "")} for i in items]
            if not items:
                break
        return results
    raise SearchUnavailable("Weder SEARXNG_URL noch BRAVE_API_KEY gesetzt")
