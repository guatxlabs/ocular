# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""La page se présente-t-elle comme une marque, pour mener ailleurs ?

Un nom de marque n'accuse pas : un article la cite, une boutique l'accepte, un routeur d'e-mails
fait passer ses liens par chez lui. Partir seule n'accuse pas non plus. Seules accusent deux choses
réunies dans UN document : l'identité qu'il affiche, et une page qui agit contre elle."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from typing import Optional

from engine.brands import BRANDS, Brand, brand_named, owns
from engine.page_content import host_of, is_web, owner_of, read, same_owner
from engine.result import StaticFinding
from engine.same_site import stays_on_site

BRAND_LINK = "Brand link leads elsewhere"
DEPARTURE = "Page leaves on its own"
IMITATION = "Brand imitation"

_MAX_LISTED = 5


def _finding(rule: str, severity: str, match: str, context: str, source: Optional[str]) -> StaticFinding:
    return StaticFinding(rule=rule, severity=severity, match=match[:200], line=0, context=context[:200], source=source)


def departures(left: Sequence[tuple[str, str]], address: str) -> list[StaticFinding]:
    """Départs sans clic, constatés. `address` : celle du document principal, dont la source est `None`."""
    return [_finding(DEPARTURE, "low", to, f"partie seule vers {host_of(to)}", None if start == address or not is_web(start) else start[:500])
            for start, to in left if is_web(to) and not same_owner(start, to)]


def _elsewhere(brand: Brand, to: str, address: str) -> bool:
    return is_web(to) and not owns(brand, to) and not (address and stays_on_site(to, address))


def at_home(documents: Iterable[tuple[str, str]]) -> set[Brand]:
    """Les marques chez elles dans l'un de ces documents (adresse, HTML) : il porte leur nom, sur leur domaine."""
    found = set()
    for address, html in documents:
        if is_web(address) and any(owns(brand, address) for brand in BRANDS):
            brand = brand_named(read(html, address).title)
            if brand and owns(brand, address):
                found.add(brand)
    return found


# Un autre sous-domaine a pu être abandonné, puis repris par n'importe qui.
_FRONT_DOORS = frozenset("www login signin account accounts auth id secure my mon connexion".split())


def host_speaks(brands: Collection[Brand], address: str) -> Optional[str]:
    """Pourquoi une phrase sur « votre compte » n'accuse pas à cette adresse : c'est bien là qu'on l'a.
    Sans chiffrement, rien ne dit qui a répondu."""
    if not address.lower().startswith("https://"):
        return None
    host = host_of(address)
    front, _, rest = host.partition(".")
    return next((f"{brand.name}, sur son propre site" for brand in brands if owns(brand, address)
                 and (host in brand.domains or (front in _FRONT_DOORS and rest in brand.domains))), None)


def judge(states: Sequence[str], address: str, gone_to: Collection[str], source: Optional[str],
          asked_in: Collection[str] = (), logo: Optional[str] = None) -> list[StaticFinding]:
    """Un document, dans tous les états où on l'a lu. `gone_to` : où il est parti seul. `asked_in` : ses
    cadres d'autres sites qui demandent un mot de passe. `logo` : la marque dont il montre le logo. Sans adresse (un fichier reçu), on compte aussi ce
    qu'il a écrit de faire plus tard : il peut attendre plus que nous."""
    address = address if is_web(address) else ""
    contents = [read(html, address) for html in states]
    goals = list(dict.fromkeys([*gone_to, *(to for content in contents if not address for to in content.departures)]))
    named = {(link.url, link.text): (brand, link) for content in contents for link in content.links
             if (brand := brand_named(link.text)) and _elsewhere(brand, link.url, address)}
    links = list(named.values())
    # Un sous-domaine voisin peut être un autre client du même hébergeur : il compte, mais ne se signale pas seul.
    found = [_finding(BRAND_LINK, "low", link.url, f"« {link.text} » mène à {host_of(link.url)}", source)
             for _, link in [pair for pair in links if pair[1].away][:_MAX_LISTED]]
    titles = [title for content in contents for title in (content.title, *content.spare_titles)]
    for posing in dict.fromkeys(brand for title in titles if (brand := brand_named(title))):
        if address and not owns(posing, address) and (any(content.asks_password for content in contents)
                                                      or any(not owns(posing, frame) for frame in asked_in)):
            found.append(_finding(IMITATION, "high", address, f"se présente comme {posing.name} et demande un mot de passe sur {host_of(address)}", source))
        elif not address and (goal := next((to for to in goals if _elsewhere(posing, to, address)), None)):
            found.append(_finding(IMITATION, "high", goal, f"se présente comme {posing.name} et envoie seule vers {host_of(goal)}", source))
    drawn = next((brand for brand in BRANDS if brand.name == logo), None)
    if drawn and address and not owns(drawn, address) and any(content.asks_password for content in contents) \
            and not any(f.rule == IMITATION for f in found):
        found.append(_finding(IMITATION, "high", address, f"montre le logo de {drawn.name} et demande un mot de passe sur {host_of(address)}", source))
    if goals and not any(f.rule == IMITATION for f in found):
        by_owner: dict[str, dict[str, str]] = {}            # propriétaire -> hôte -> adresse
        for to in goals:
            by_owner.setdefault(owner_of(to), {}).setdefault(host_of(to), to)
        # Un même nom vers un même propriétaire ne s'examine qu'une fois.
        for brand, owner in dict.fromkeys((brand, owner_of(link.url)) for brand, link in links):
            if goal := next((to for to in by_owner.get(owner, {}).values() if _elsewhere(brand, to, address)), None):
                found.append(_finding(IMITATION, "high", goal, f"son lien « {brand.name} » et son départ automatique mènent tous deux à {host_of(goal)}", source))
                break
    return found
