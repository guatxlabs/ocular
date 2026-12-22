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
from engine.egress_relay import EgressRelay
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
    )


async def maybe_start_egress_guard() -> tuple[Optional[LocalProxy], dict[str, Any]]:
    """Applique la politique egress AVANT tout lancement navigateur. Retourne
    `(guard | None, proxy_kwargs)` — `proxy_kwargs` à fusionner dans les
    launch kwargs (`{"proxy": {...}}` si garde actif, `{}` sinon).

    - filtre EXTÉRIEUR (`OCULAR_EGRESS_SOCKET`) : le conteneur n'a pas de réseau, un
      simple relais mène au filtre, qui tourne ailleurs ;
    - garde activé (défaut) : démarre l'`EgressGuard` et route le navigateur
      dessus (fail-closed : si `start()` lève, l'exception remonte) ;
    - garde désactivé + **mode strict** (`OCULAR_REQUIRE_EGRESS_GUARD`) : lève
      `RuntimeError` (refus fail-closed d'un egress direct en réseau sensible) ;
    - garde désactivé, non strict : WARNING bruyant + egress DIRECT."""
    shared = egress_socket()
    if shared or egress_guard_enabled():
        guard: LocalProxy = EgressRelay(shared) if shared else EgressGuard()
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
