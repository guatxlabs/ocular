# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Que faire d'un premier regard sous Chromium.

Chromium coûte trois fois moins cher que Camoufox, et se reconnaît : un site piégé peut lui
montrer une page innocente. Son regard peut donc accuser, jamais blanchir. Une page lue en entier
et accusée est rendue telle quelle ; au moindre autre doute elle est revue par Camoufox ; sans
aucun doute, le résultat dit que rien n'a été trouvé, et que rien n'est confirmé."""
from __future__ import annotations

from collections.abc import Callable
from typing import Optional
from urllib.parse import urldefrag, urlsplit

from broker.launcher import edit_result, retriage
from engine.domain_intel import registrable_domain
from engine.result import Doubt, FirstLook, OcularResult
from engine.verdict import HTTP_ERROR, PASSWORD_RULES

# Ce qui accuse la page elle-même. Les autres doutes disent qu'il en manque, ou que le site a pu
# écarter ce navigateur : là, Camoufox peut trouver pire.
_ACCUSING: frozenset[Doubt] = frozenset({"suspicious", "password_field", "high_score"})


def _site(url: str) -> str:
    return registrable_domain(url) or urlsplit(url).netloc


def _doubts(result: OcularResult) -> list[Doubt]:
    """Ce qui empêche de s'en tenir à ce premier regard."""
    arrived = urldefrag(result.dom.final_url)[0]
    error_page = any(f.rule == HTTP_ERROR for f in result.static_findings)
    signs: dict[Doubt, bool] = {
        "suspicious": result.verdict == "suspicious",
        "unreadable": (result.verdict == "unknown" and not error_page) or result.incomplete is not None,
        # Refus, page absente, défi (202) : ce que répond aussi un site qui a reconnu le navigateur.
        "http_error": error_page or any(entry.status not in (None, 200) for entry in result.network
                                        if entry.resource_type == "document" and urldefrag(entry.url)[0] == arrived),
        "password_field": any(f.rule in PASSWORD_RULES for f in result.static_findings),
        "download": bool(result.downloads),
        # Un visiteur indésirable est souvent renvoyé vers un site connu.
        "other_site": _site(result.dom.final_url) != _site(result.target),
        # Un worker arrêté aussitôt emporte le fichier qu'il envoyait ; Camoufox, lui, le lit.
        "unread_body": any(entry.post_data is None and entry.truncated("post_data") for entry in result.network),
        "high_score": result.triage is not None and result.triage.band != "low",
    }
    already = result.first_look.doubts if result.first_look else []
    return [*already, *(doubt for doubt, present in signs.items() if present)]


def _read_whole(result: OcularResult) -> bool:
    """La page d'arrivée a-t-elle répondu, et tout a-t-il été lu ? Un verdict `suspicious` ne le dit
    pas : il l'emporte sur `unknown`, donc sur ce qui manque."""
    arrived = urldefrag(result.dom.final_url)[0]
    return (any(entry.status == 200 and entry.resource_type == "document" and urldefrag(entry.url)[0] == arrived
                for entry in result.network)
            and not (result.yara and result.yara.exhausted)
            and not (result.truncation and result.truncation.html_chars_dropped))


def judge(result_json: Optional[str]) -> tuple[Optional[str], FirstLook]:
    """`(résultat à rendre, premier regard)`. Sans résultat à rendre, il faut une capture
    complète."""
    look = FirstLook(verdict="unknown", doubts=["no_result"])
    if result_json is None:
        return None, look

    def settle(result: OcularResult) -> bool:
        nonlocal look
        look = FirstLook(verdict=result.verdict, doubts=_doubts(result),
                         rules=sorted({f.rule for f in result.static_findings if f.severity != "low" and f.cleared is None}
                                      | {m.rule for m in (result.yara.matches if result.yara else ()) if m.level != "info"}))
        # Une capture complète ne peut plus innocenter une page « suspicious » (cf. `with_first_look`) :
        # la refaire coûterait trois fois ce regard pour le même verdict.
        if result.verdict == "malicious" or (
                result.verdict == "suspicious" and _ACCUSING.issuperset(look.doubts) and _read_whole(result)):
            result.first_look = look
            return True
        if look.doubts:
            return False
        result.verdict, result.incomplete, result.first_look = "unknown", "unconfirmed", look
        retriage(result)
        return True

    return _edited(result_json, settle), look


def with_first_look(result_json: str, look: FirstLook) -> str:
    """Résultat de la capture complète, avec ce que le premier regard avait vu. Un site qui
    ne se montre qu'une fois ne doit pas effacer ce qu'il a montré."""
    def recall(result: OcularResult) -> bool:
        result.first_look = look
        if look.verdict == "suspicious" and result.verdict in ("benign", "unknown"):
            result.verdict = "suspicious"
            retriage(result)
        return True

    return _edited(result_json, recall) or result_json


def _edited(result_json: str, change: Callable[[OcularResult], bool]) -> Optional[str]:
    try:
        return edit_result(result_json, change)
    except ValueError:              # erreur, ou résultat hors schéma
        return None
