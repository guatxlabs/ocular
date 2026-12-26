# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Politique egress + kwargs de lancement Camoufox PARTAGÉS entre le tier batch
(`runner_recon/capture.py`) et le tier interactif (`runner_recon_vnc/
session_server.py`). Source UNIQUE : la décision (démarrer le garde / refuser en
mode strict / avertir) et les kwargs durcis étaient dupliqués à l'identique, y
compris les CHAÎNES d'avertissement — une dérive y serait un trou sécu.

Les deux tiers gardent leur cycle de vie propre (context-manager one-shot vs
`_state` persistant) ; seule la DÉCISION est factorisée ici."""
from __future__ import annotations

from typing import Any, Optional, Protocol

from engine.browser_prefs import HARDENED_FIREFOX_PREFS
from engine.egress_guard import EgressGuard
from engine.egress_relay import ContactedHosts, EgressRelay, FilterUnreachable
from engine.request_journal import RequestJournal
from engine.shared_workers import SharedWorkers
from ocular_logging import get_logger
from ocular_settings import egress_guard_enabled, egress_socket, require_egress_guard

log = get_logger("egress-policy")


class LocalProxy(Protocol):
    """Ce que le navigateur prend pour proxy, sur la boucle locale."""

    async def start(self) -> int: ...
    async def stop(self) -> None: ...


def hardened_launch_kwargs() -> dict[str, Any]:
    """Kwargs de lancement Camoufox durcis (headed Xvfb, anti-detect, prefs
    fermant les canaux egress hors-proxy). Copie fraîche à chaque appel.

    `exclude_addons` : Camoufox charge uBlock Origin par défaut. Dans un outil de
    capture c'est un défaut de PREUVE — il annule des requêtes que la page a bien
    émises (mesuré : `NS_ERROR_ABORT` sur un script tiers qui répond 200 sans
    lui) — et un coût (×2,7 de CPU au repos)."""
    try:
        from camoufox.addons import DefaultAddons
        no_addons = {"exclude_addons": list(DefaultAddons)}
    except ImportError:   # hors de l'image runner (tests unitaires) : rien à exclure
        no_addons = {}
    return dict(
        **no_addons,
        headless=False,
        os="linux",
        humanize=0.3,
        i_know_what_im_doing=True,
        firefox_user_prefs=dict(HARDENED_FIREFOX_PREFS),
        # Donne à NOS scripts d'inspection, et à eux seuls, l'accès aux shadow roots
        # fermés (`engine.browser_js.SHADOW_HTML_JS`). La page n'en voit rien.
        config={"forceScopeAccess": True},
    )


class RoutedBrowser:
    """Navigateur dont chaque page sort par SON relais. Le proxy du navigateur reste en
    place pour ses propres requêtes, qu'on n'attribue ainsi à aucune page."""

    def __init__(self, browser: Any, proxy_kwargs: dict[str, Any],
                 page_options: Optional[dict[str, Any]] = None,
                 journal: Optional[RequestJournal | SharedWorkers] = None) -> None:
        self._browser = browser
        self._journal = journal
        self._page_options = page_options or {}
        self._upstream: str | int | None = None
        if proxy_kwargs:
            self._upstream = egress_socket() or int(proxy_kwargs["proxy"]["server"].rsplit(":", 1)[1])
        self._relays: list[EgressRelay] = []

    async def new_page(self, contacts: ContactedHosts) -> Any:
        """Page dans son propre contexte. Sans filtre de sortie, il n'y a pas de proxy
        et `contacts` reste vide."""
        port, proxy = None, {}
        if self._upstream is not None:
            relay = EgressRelay(self._upstream, contacts)
            self._relays.append(relay)
            port = await relay.start()
            contacts.cut = relay.cut
            proxy = {"proxy": {"server": f"http://127.0.0.1:{port}"}}
        contacts.journal = self._journal.page(port) if self._journal else None
        page = await self._browser.new_page(**self._page_options, **proxy)
        if contacts.journal:
            await contacts.journal.opened(page)
        return page

    async def stop(self) -> None:
        for relay in self._relays:
            await relay.stop()


async def maybe_start_egress_guard() -> tuple[Optional[LocalProxy], dict[str, Any]]:
    """Applique la politique egress AVANT tout lancement navigateur. Retourne
    `(guard | None, proxy_kwargs)` — `proxy_kwargs` à fusionner dans les
    launch kwargs (`{"proxy": {...}}` si garde actif, `{}` sinon).

    - filtre EXTÉRIEUR (`OCULAR_EGRESS_SOCKET`) : le conteneur n'a pas de réseau, un
      simple relais mène au filtre, qui tourne ailleurs. Injoignable : `FilterUnreachable`,
      sinon le navigateur s'ouvrirait pour montrer sa propre page d'erreur ;
    - garde activé (défaut) : démarre l'`EgressGuard` et route le navigateur
      dessus (fail-closed : si `start()` lève, l'exception remonte) ;
    - garde désactivé + **mode strict** (`OCULAR_REQUIRE_EGRESS_GUARD`) : lève
      `RuntimeError` (refus fail-closed d'un egress direct en réseau sensible) ;
    - garde désactivé, non strict : WARNING bruyant + egress DIRECT."""
    shared = egress_socket()
    if shared:
        relay = EgressRelay(shared)
        if not await relay.reachable():
            raise FilterUnreachable("filtre de sortie injoignable")
        port = await relay.start()
        return relay, {"proxy": {"server": f"http://127.0.0.1:{port}"}}
    if egress_guard_enabled():
        guard = EgressGuard()
        port = await guard.start()
        return guard, {"proxy": {"server": f"http://127.0.0.1:{port}"}}
    if require_egress_guard():
        raise RuntimeError(
            "egress guard désactivé alors que OCULAR_REQUIRE_EGRESS_GUARD est actif "
            "— refus de démarrer (fail-closed)"
        )
    log.warning(
        "egress guard DÉSACTIVÉ — navigateur à accès réseau DIRECT non filtré "
        "(pivot SSRF possible vers le réseau interne). Interdit en réseau sensible."
    )
    return None, {}
