# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une adresse écrite par une page reste-t-elle sur le site de cette page ?

La page choisit ce texte. Au moindre écart entre notre lecture et celle d'un navigateur (`\\`, `@`,
entité HTML, espace), la réponse est non. `re.ASCII` : sans lui, `ſ` vaut un `s`."""
from __future__ import annotations

import re
from typing import NamedTuple, Optional

from engine.domain_intel import registrable_domain

_ADDRESS_RE = re.compile(r"(https?)://([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?(?=([/?#])|$)", re.IGNORECASE | re.ASCII)
_DEFAULT_PORTS = {"http": "80", "https": "443"}


# Un chemin, écrit sans rien qu'un navigateur décoderait ou retirerait : `/&#47;ailleurs` et `/<tab>/ailleurs`
# partent ailleurs.
_PATH_RE = re.compile(r"(?!//)[a-z0-9_.~/-]{0,4096}(?:[?#].{0,65536})?", re.IGNORECASE | re.ASCII | re.DOTALL)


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


def is_plain_path(target: str) -> bool:
    """`target` n'est-elle qu'un chemin, relatif à la page (ou à son `<base>`) ?"""
    return _PATH_RE.fullmatch(target) is not None
