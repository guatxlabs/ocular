# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une adresse écrite par une page reste-t-elle sur le site de cette page ?

La page choisit ce texte. Au moindre écart entre notre lecture et celle d'un navigateur (`\\`, `@`,
entité HTML, espace), la réponse est non. `re.ASCII` : sans lui, `ſ` vaut un `s`."""
from __future__ import annotations

import html
import re
from collections.abc import Collection
from typing import NamedTuple, Optional

from engine.domain_intel import registrable_domain

_ADDRESS_RE = re.compile(r"(https?)://([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?(?=([/?#])|$)", re.IGNORECASE | re.ASCII)
_DEFAULT_PORTS = {"http": "80", "https": "443"}


_SCHEME_RE = re.compile(r"([a-z][a-z0-9+.-]*):", re.IGNORECASE | re.ASCII)
_AROUND = "".join(map(chr, range(33)))         # retirés aux deux bouts d'une adresse
_WITHIN = str.maketrans("", "", "\t\n\r")      # et ceux-ci, où qu'ils soient


class _Place(NamedTuple):
    secure: bool
    host: str
    port: str           # vide : celui du protocole


def _place(address: str, document: bool = False) -> Optional[_Place]:
    """`document` : adresse donnée par le navigateur, qui met toujours un `/` après l'hôte. Sans
    lui, elle a été coupée."""
    found = _ADDRESS_RE.match(address)
    if not found or (document and found[4] != "/"):
        return None
    scheme, port = found[1].lower(), found[3] or ""
    return _Place(scheme == "https", found[2].lower(), "" if port == _DEFAULT_PORTS[scheme] else port)


def stays_on_site(target: str, page: str) -> bool:
    """`target` mène-t-elle à l'hôte de `page`, ou à un sous-domaine de celui-ci ? `www.` ne compte
    pas dans l'adresse de la page.

    Deux sous-domaines voisins ne sont PAS un même site : chez un hébergeur, ce sont deux clients.
    Aucune liste d'hébergeurs n'est donc nécessaire, et le doute n'innocente personne."""
    here, there = _place(page, document=True), _place(target)
    if here is None or there is None or here.port != there.port or (here.secure and not there.secure):
        return False
    if there.host == here.host:
        return True
    site = here.host.removeprefix("www.")
    # Un suffixe public (`www.co.uk`) n'est le site de personne.
    return registrable_domain(site) is not None and (there.host == site or there.host.endswith("." + site))


class Base(NamedTuple):
    """D'où partent les adresses incomplètes d'une page : elle-même, ou son `<base>`."""
    scheme: str         # vide : la page n'a pas d'adresse
    away: bool          # mène-t-elle hors du site ?


def _scheme(address: str) -> str:
    found = _SCHEME_RE.match(address)
    return found[1].lower() if found and found[1].lower() in _DEFAULT_PORTS else ""


def _destination(target: str, scheme: str) -> Optional[str]:
    """L'adresse complète que suivrait un navigateur (norme URL, « special authority »), vide si
    `target` n'est qu'un chemin, `None` si elle ne mène à aucun site (`mailto:`, `javascript:`)."""
    try:
        text = html.unescape(target).strip(_AROUND).translate(_WITHIN)
    except ValueError:          # `&#` suivi de milliers de chiffres : illisible, donc hors de tout site
        return "https://"
    if found := _SCHEME_RE.match(text):
        own, text = found[1].lower(), text[found.end():]
        if own not in _DEFAULT_PORTS:
            return None
        if own != scheme or text.startswith("//"):
            return f"{own}://" + text.lstrip("/\\")
        # `https:x` sur une page https n'est qu'un chemin.
    if text[:1] in ("/", "\\") and text[1:2] in ("/", "\\"):
        return f"{scheme or 'https'}://" + text.lstrip("/\\")
    return ""


def base_of(page: str, href: str = "") -> Base:
    """Base d'une page, ou celle que lui donne un `<base href>`."""
    if not href:
        return Base(_scheme(page), False)
    to = _destination(href, _scheme(page))
    if to == "":
        return base_of(page)
    # Un protocole inconnu ne mène nulle part, mais `https:x` redevient une adresse complète.
    return Base("", False) if to is None else Base(_scheme(to), not stays_on_site(to, page))


def leaves_site(target: str, page: str, bases: Collection[Base]) -> bool:
    """Un formulaire envoyé à `target` quitte-t-il le site de `page`, depuis l'une de ces bases ?"""
    if not target:
        return False            # la page elle-même, même avec un `<base>`
    found = {(base, _destination(target, base.scheme)) for base in bases}
    return any(base.away if to == "" else to is not None and not stays_on_site(to, page) for base, to in found)
