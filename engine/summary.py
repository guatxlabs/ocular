# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Résumé d'un résultat pour une machine : la conclusion et les indicateurs, sans
le trafic complet ni le DOM. Taille bornée quoi que fasse la page."""
from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import urlsplit

_MAX_ITEMS = 50
_MAX_HOSTS = 200
_MAX_CHARS = 2048


def _hosts(urls: list[str]) -> list[str]:
    """Hôtes distincts, dans l'ordre de première apparition."""
    seen: dict[str, None] = {}
    for url in urls:
        try:
            parts = urlsplit(url)
            host = parts.hostname
        except ValueError:
            continue
        if host and parts.scheme in ("http", "https", "ws", "wss"):
            seen.setdefault(host)
    return list(seen)


def _dicts(value: Any) -> list[dict]:
    return [item for item in value or [] if isinstance(item, dict)]


def _shorten(value: Any) -> tuple[Any, bool]:
    """`value` sans chaîne plus longue que `_MAX_CHARS`, et si l'on a coupé."""
    if isinstance(value, str):
        return value[:_MAX_CHARS], len(value) > _MAX_CHARS
    if isinstance(value, dict):
        parts = {key: _shorten(item) for key, item in value.items()}
        return {key: item for key, (item, _) in parts.items()}, any(c for _, c in parts.values())
    if isinstance(value, list):
        items = [_shorten(item) for item in value]
        return [item for item, _ in items], any(c for _, c in items)
    return value, False


def _pick(item: dict, *fields: str) -> dict[str, Any]:
    return {field: item.get(field) for field in fields}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    dom = result.get("dom") or {}
    triage = result.get("triage") or {}
    chain = [url for url in [*(dom.get("redirect_chain") or []), dom.get("final_url")] if url]
    hosts = _hosts([*chain, *(entry.get("url") or "" for entry in _dicts(result.get("network")))])
    hosts = list(dict.fromkeys([*hosts, *(result.get("unseen_hosts") or [])]))
    lists: dict[str, list] = {
        "redirect_chain": dom.get("redirect_chain") or [],
        "domains": _dicts(dom.get("domains")),
        "forms": [_pick(form, "action", "method") for form in _dicts(dom.get("forms"))],
        "mailtos": dom.get("mailtos") or [],
        "popups": dom.get("popups") or [],
        "downloads": [_pick(d, "url", "filename", "sha256", "size", "kind", "executable", "smuggled")
                      for d in _dicts(result.get("downloads"))],
        "yara": [_pick(m, "rule", "ruleset", "level", "description", "content", "source", "sha256")
                 for m in _dicts((result.get("yara") or {}).get("matches"))],
    }
    findings = Counter((f.get("rule"), f.get("severity")) for f in _dicts(result.get("static_findings")) if not f.get("cleared"))
    cut = [name for name, items in lists.items() if len(items) > _MAX_ITEMS]
    if len(hosts) > _MAX_HOSTS:
        cut.append("hosts")
    summary = {
        **_pick(result, "job_id", "profile", "target", "input_hash", "timestamp", "verdict", "incomplete", "first_look"),
        "triage": _pick(triage, "score", "band", "second_opinion") if triage else None,
        "title": dom.get("title"),
        "final_url": dom.get("final_url"),
        "hosts": hosts[:_MAX_HOSTS],
        **{name: items[:_MAX_ITEMS] for name, items in lists.items()},
        "findings": [{"rule": rule, "severity": severity, "count": count}
                     for (rule, severity), count in findings.most_common(_MAX_ITEMS)],
    }
    for name, value in summary.items():
        summary[name], shortened = _shorten(value)
        if shortened and name not in cut:
            cut.append(name)
    # Ce qui manque, dit clairement : par le résumé, ou déjà dans le résultat.
    return {**summary, "cut": cut, "result_truncated": any((result.get("truncation") or {}).values())}
