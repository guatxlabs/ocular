# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""`session_server` — serveur FastAPI PERSISTANT (contrairement à
`runner_recon/capture.py` qui est un one-shot CLI) : garde une session
Camoufox headed vivante entre les appels HTTP `/goto`, `/load`, `/capture`,
pour le tier interactif (VNC) de la phase 3b.

Réutilise `engine.wrapper` (ResultBuilder/NetworkCapture) EXACTEMENT comme
`runner_recon/capture.py` — aucune duplication de la mécanique wrapper
(hash de blobs, construction OcularResult, etc.). Le seul code propre à ce
module est :
  - le pilotage Camoufox (`_ensure_browser`, garde le `page`/`NetworkCapture`
    vivants entre requêtes au lieu d'un `async with` one-shot) ;
  - `build_capture_result(...)`, la composition PURE (sans navigateur) du
    résultat à partir de données déjà capturées — testée sans Camoufox dans
    `tests/test_session_server_logic.py`, à l'image de `build_result` dans
    `runner_recon/capture.py`.

`/capture` renvoie le MÊME format `{result, blobs}` que `capture.py` (via
`engine.wrapper.emit_wrapper`'s payload shape), pour que le reste du pipeline
(broker, stockage `/saved`, UI) n'ait pas à distinguer tier batch vs tier
interactif.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import secrets
import tempfile
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from engine.browser_js import CF_INDICATOR_JS, SCROLL_TO_LOAD_JS
from engine.egress_policy import RoutedBrowser, hardened_launch_kwargs, maybe_start_egress_guard
from engine.egress_relay import ContactedHosts, FilterUnreachable
from engine.limits import max_findings, source_budget
from engine.request_journal import RequestJournal, list_unreported
from engine.result import Download, Incomplete, OcularResult, StealthInfo, Truncation, YaraReport
from engine.submitted import as_file
from engine.urlnorm import url_input_hash
from engine.verdict import compute_capture_verdict, worst_verdict, yara_verdict
from engine.wrapper import NetworkCapture, ResultBuilder, wrapper_payload
from runner_recon.certificates import RefusedCertificates
from runner_recon.observe import Observed, PageObserver, document_id, read_page
from runner_recon.passing_forms import FormWatch
from runner_recon.report import (
    GOTO_LEFT_THE_PAGE,
    NOTHING_OBSERVED,
    dom_info,
    error_page,
    is_browser_error_page,
    page_verdict,
    scan_page,
    with_dropped,
    with_missing,
    with_passing,
)


log = logging.getLogger("ocular.session_server")


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI):
    """Au démarrage : lance le navigateur EN TÂCHE DE FOND (`_boot_browser`).

    C'est le cœur de la correction « disponibilité ≠ vivacité ». Avant, la page
    Camoufox ne démarrait qu'au premier `/goto` (paresseusement) tandis que
    `/health` répondait OK dès qu'uvicorn écoutait : le web annonçait `ready`
    ~4 s avant que la session sache réellement servir, et une capture lancée
    immédiatement après `ready` — ce que le contrat documenté prescrit —
    tombait sur `/capture` -> 409 « no active session », rendu 502 au client.

    La tâche est lancée SANS être attendue : uvicorn doit accepter les
    connexions tout de suite pour que `/health` puisse répondre « pas encore
    prête » (503) au lieu de faire expirer la sonde en connexion refusée. C'est
    `/health` qui porte désormais l'information, pas le fait d'écouter.

    À l'arrêt PROPRE du conteneur
    (SIGTERM géré par uvicorn), ferme au mieux le navigateur puis stoppe le
    garde egress (`_state["guard"]`) — best-effort : ne lève jamais (le
    conteneur s'arrête de toute façon). Si le conteneur est tué net
    (SIGKILL/OOM) ce hook ne s'exécute pas : le garde meurt avec le process,
    accepté (cf. docstring `_ensure_browser`, c'est un enfant du même
    conteneur éphémère — aucune ressource ne fuit au-delà de sa durée de
    vie)."""
    task = asyncio.create_task(_boot_browser())
    yield
    # L'amorçage peut être encore en vol si le conteneur est arrêté tôt : on
    # l'annule avant de démonter, sinon `cm.__aexit__` court contre un
    # `__aenter__` non terminé.
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError, Exception):
        await task
    cm = _state.get("cm")
    if cm is not None:
        with contextlib.suppress(Exception):
            await cm.__aexit__(None, None, None)
    routed = _state.get("routed")
    if routed is not None:
        with contextlib.suppress(Exception):
            await routed.stop()
    guard = _state.get("guard")
    if guard is not None:
        with contextlib.suppress(Exception):
            await guard.stop()


app = FastAPI(lifespan=_lifespan)


def require_session_secret(
    x_session_secret: Optional[str] = Header(default=None),
) -> None:
    """Auth à la frontière conteneur (défense-en-profondeur F1/F2) : les
    endpoints qui pilotent le navigateur (`/goto`, `/load`, `/capture` — PAS
    `/health`) exigent le header `X-Session-Secret` == `OCULAR_SESSION_SECRET`
    (injecté par le broker au `docker run`, connu du seul web). Comparaison en
    **temps constant**. **Fail-closed** : si le secret n'est pas configuré côté
    conteneur, on refuse TOUJOURS (jamais ouvert par défaut). Le secret n'est
    jamais loggé — aucune trace ici."""
    expected = os.environ.get("OCULAR_SESSION_SECRET")
    provided = x_session_secret or ""
    if not expected or not secrets.compare_digest(
        provided.encode("utf-8", "ignore"), expected.encode()
    ):
        raise HTTPException(status_code=403, detail="forbidden")

# État de session unique (un conteneur = une session interactive = une page
# Camoufox vivante). Pas de multi-session dans cette tâche : le broker lance
# un conteneur par session (tâches suivantes de la phase 3b).
# `guard` (plan 3g Task G2) : l'EgressGuard démarré par `_ensure_browser`
# quand `egress_guard_enabled()` — vit tant que la session vit, un seul par
# conteneur (comme `page`/`cap`), stoppé par `_shutdown` (best-effort — cf.
# docstring `_ensure_browser`).
# `boot_error` : pourquoi le navigateur ne s'est pas lancé (`no_egress` ou
# `browser_failed`), lu par `/health` pour rester NON prêt (fail-closed) et le dire,
# plutôt que d'annoncer une session qui ne servira jamais.
_state: dict[str, Any] = {
    "cm": None, "page": None, "cap": None, "target": None, "kind": None,
    "guard": None, "boot_error": None,
    # Ce que la page fait hors de son document, les hôtes qu'elle joint, et ses relais.
    "observer": None, "contacts": None, "routed": None,
    # Ce qu'elle ne montre qu'un moment, depuis la dernière adresse demandée.
    "forms": None,
}

# Sérialise `_ensure_browser` : depuis que le navigateur démarre à l'amorçage,
# un `/goto` peut arriver PENDANT ce lancement. Sans verrou, les deux appels
# voient `page is None` et lancent chacun un Camoufox (et un garde egress) —
# le premier fuirait, écrasé dans `_state`. Créé au niveau module : depuis
# Python 3.10 `asyncio.Lock()` ne se lie plus à une boucle à la construction.
_browser_lock = asyncio.Lock()

# Snippets JS partagés (source unique engine/browser_js) : indicateur de
# challenge Turnstile (on l'évalue à la capture pour distinguer « challenge
# présent » de « aucun challenge ») + parcours pour le lazy-load avant full-page.
_CF_INDICATOR_JS = CF_INDICATOR_JS
_SCROLL_TO_LOAD_JS = SCROLL_TO_LOAD_JS


def build_capture_result(
    target: str,
    kind: Literal["url", "html"],
    png: bytes,
    dom: bytes,
    title: str,
    final: str,
    network: list[dict[str, Any]],
    html_input: str = "",
    console: Optional[list[dict[str, Any]]] = None,
    turnstile_solved: Optional[bool] = None,
    challenge: Optional[str] = None,
    truncation: Optional[Truncation] = None,
    observed: Observed = NOTHING_OBSERVED,
    unseen_hosts: Optional[list[str]] = None,
    browser_error: bool = False,
    incomplete: Optional[Incomplete] = None,
    received: Optional[list[dict[str, Any]]] = None,
) -> tuple[OcularResult, dict[str, bytes]]:
    """Logique pure (aucune dépendance Camoufox) : compose l'`OcularResult`
    à partir de données déjà capturées par le pilotage du navigateur. Miroir
    de `runner_recon.capture.build_result`, adapté aux deux origines possibles
    d'une session interactive : navigation (`kind="url"`, profil `capture`,
    input_hash dérivé de l'URL normalisée) ou injection HTML directe
    (`kind="html"`, profil `analysis`, input_hash dérivé du HTML fourni —
    même convention que `runner_analysis/render.py`).

    `console` (parité avec `runner_analysis/render.py`) : le journal
    console accumulé par `NetworkCapture.attach` sur la page de session (même
    mécanique que le tier statique) — sans ce paramètre, le résultat interactif
    n'était PAS un sur-ensemble du résultat statique (`OcularResult.console`
    restait toujours vide côté interactif)."""
    builder = ResultBuilder()
    if png:
        builder.add_screenshot(0, "interactive", png)
    builder.set_dom(dom)

    scan = scan_page(dom, observed, final)

    if kind == "url":
        profile = "capture"
        input_hash = url_input_hash(target)
    else:
        profile = "analysis"
        input_hash = "sha256:" + hashlib.sha256(html_input.encode()).hexdigest()

    return builder.build(
        job_id="",
        profile=profile,
        target=target,
        input_hash=input_hash,
        verdict=page_verdict(dom, scan, observed, browser_error or incomplete is not None),
        dom_info=dom_info(dom, title, final, observed=observed),
        # Tri-état Turnstile (session interactive : résolution MANUELLE, non
        # introspectable de façon fiable — l'iframe CF subsiste dans le DOM
        # après résolution). turnstile_solved=None quand aucun challenge n'est
        # détecté (pas de faux « non passé ») ; l'analyste peut marquer
        # explicitement « passé manuellement » (True) via l'UI de capture.
        stealth=StealthInfo(engine="camoufox", turnstile_solved=turnstile_solved, challenge=challenge),
        static_findings=scan,
        network=network,
        received=received,
        console=console,
        # Ce que les plafonds anti-OOM de `NetworkCapture` ont déjà rejeté :
        # reporté dans le résultat, jamais tu (cf. `engine.result.Truncation`).
        truncation=with_dropped(truncation, observed.dropped),
        downloads=observed.downloads,
        scripts=observed.scripts,
        unseen_hosts=unseen_hosts,
        incomplete=incomplete,
    )


async def _ensure_browser() -> None:
    """Garantit qu'une page Camoufox est vivante (idempotent, et SÛR en
    concurrence : un seul lancement même si l'amorçage et un `/goto` entrent
    ensemble — cf. `_browser_lock`). Le lancement lui-même est dans
    `_launch_browser`."""
    if _state["page"] is not None:
        return
    async with _browser_lock:
        # Re-vérification SOUS verrou : l'appelant qui attendait le verrou
        # pendant que l'autre lançait ne doit pas relancer derrière lui.
        if _state["page"] is not None:
            return
        await _launch_browser()


async def _boot_browser() -> None:
    """Lancement à l'amorçage du conteneur (tâche de fond de `_lifespan`).

    Ne propage JAMAIS : une panne de lancement ne doit pas tuer le conteneur, elle doit
    rendre la session NON prête, avec sa cause. `/health` la rend, le web la transmet à
    l'analyste et arrête la session sans attendre l'échéance. On ne consigne que le TYPE
    de l'exception : les messages Camoufox portent des chemins internes."""
    try:
        await _ensure_browser()
    except Exception as exc:  # noqa: BLE001 - dite par `/health`
        _state["boot_error"] = "no_egress" if isinstance(exc, FilterUnreachable) else "browser_failed"
        log.warning("session browser boot failed error=%s", type(exc).__name__)


async def _launch_browser() -> None:
    """Démarre la page Camoufox unique de cette session. Appelé UNIQUEMENT
    sous `_browser_lock` (via `_ensure_browser`).

    Egress guard (plan 3g Task G2) : ce tier interactif est réseau-ON comme
    le tier batch (`runner_recon/capture.py`) — même câblage. Quand
    `egress_guard_enabled()` (défaut), un `EgressGuard` local est démarré
    AVANT Camoufox et le navigateur est routé à travers lui via l'option
    `proxy` STANDARD Playwright (`{"server": "http://127.0.0.1:<port>"}`) —
    `AsyncCamoufox` déroule ses kwargs directement dans
    `playwright.firefox.launch(...)`, cf. `runner_recon/capture.py::
    _camoufox_session` pour la vérification détaillée de cette voie.

    Le garde est gardé vivant dans `_state["guard"]` tant que la session vit
    (une page = un garde, pas de restart entre `/goto`/`/load`/`/capture`) et
    stoppé au mieux par `_lifespan` (hook FastAPI, déclenché sur arrêt propre
    du conteneur — SIGTERM). Si le conteneur est tué net
    (SIGKILL/OOM), le garde meurt avec le process : acceptable, c'est un
    process enfant du même conteneur éphémère, aucune ressource ne fuit
    au-delà de sa durée de vie.

    Fail-safe : si `guard.start()` lève, l'exception remonte — jamais de
    fallback silencieux vers un Camoufox sans proxy (même politique que le
    tier batch)."""
    # Kwargs durcis + politique egress (garde/strict/warning) FACTORISÉS dans
    # engine.egress_policy — source unique partagée avec le tier batch.
    launch_kwargs = hardened_launch_kwargs()
    guard, proxy_kwargs = await maybe_start_egress_guard()
    launch_kwargs.update(proxy_kwargs)
    if guard is not None:
        _state["guard"] = guard
    journal = RequestJournal()
    launch_kwargs["env"] = journal.env()

    from camoufox.async_api import AsyncCamoufox
    # Si le lancement Camoufox échoue APRÈS le démarrage du garde, on doit
    # STOPPER le garde : sinon `_state["page"]` reste None, la requête suivante
    # re-rentre dans `_ensure_browser`, crée un NOUVEAU garde et écrase
    # `_state["guard"]` -> l'ancien socket/serveur asyncio fuit à chaque retry.
    try:
        cm = AsyncCamoufox(**launch_kwargs)
        routed = RoutedBrowser(await cm.__aenter__(), guard, journal=journal)
        contacts = ContactedHosts(keep="last")
        page = await routed.new_page(contacts)
    except Exception:
        journal.close()
        g = _state.get("guard")
        if g is not None:
            with contextlib.suppress(Exception):
                await g.stop()
            _state["guard"] = None
        raise
    # `keep="last"` : le tier interactif INVERSE le choix du tier batch. La
    # capture est armée UNE fois pour toute la session (ni `/goto` ni `/load` ne
    # la réarment), donc le plafond de cardinalité est CUMULÉ sur la session
    # entière ; or l'analyste pilote la page précisément pour DÉCLENCHER
    # l'exfiltration, qui arrive donc en fin de session. Garder les premières
    # entrées y jetait en silence exactement la preuve recherchée.
    cap = NetworkCapture(keep="last")
    observer = PageObserver(cap, interactive=True, run=_bounded_scan)
    observer.attach(page)
    forms = FormWatch("camoufox", lambda: [page, *observer.popups], typed=True)
    await forms.start()
    certificates = RefusedCertificates(page, cap.console)
    certificates.watch()
    _state.update(certificates=certificates, forms=forms, cm=cm, page=page, cap=cap, observer=observer, contacts=contacts, routed=routed)
    # Le plein écran de la fenêtre est assuré par matchbox-window-manager, démarré
    # dans entrypoint_vnc.sh (kiosk) : la fenêtre couvre exactement l'Xvfb (défaut
    # 1920x1080, OCULAR_SESSION_SCREEN), plus de crop bas/droite. Rien à faire ici.


@app.get("/health")
async def health() -> Any:
    """DISPONIBILITÉ réelle, pas vivacité du process : vert UNIQUEMENT quand la
    page Camoufox est vivante, donc quand `/goto` et `/capture` savent servir.

    C'est le signal que consomme `web._session_state`, partagée par
    `GET /sessions/{id}` et `_wait_session_ready` : une réponse 2xx vaut prête, un
    503 avec un `code` vaut échec définitif, tout autre 503 vaut « en démarrage ».

    Le signal est un ÉTAT OBSERVÉ (`_state["page"]`), jamais une temporisation :
    il arrive exactement quand le navigateur est prêt, aussi vite sur une
    machine rapide que tard sur une machine chargée.

    Reste la seule route SANS secret (cf. `require_session_secret`) : c'est une
    sonde d'infrastructure, et elle ne divulgue que « prête », « pas encore » ou la
    cause de l'échec."""
    page = _state["page"]
    if page is not None and not page.is_closed():
        return {"ok": True, "state": "ready"}
    code = "browser_failed" if page is not None else _state.get("boot_error")
    if code:
        return JSONResponse({"ok": False, "state": "error", "code": code}, status_code=503)
    return JSONResponse({"ok": False, "state": "starting"}, status_code=503)


def _what_is_missing(page: Any) -> Optional[Incomplete]:
    """Pourquoi la session n'a pas tout vu. Un filtre perdu puis revenu compte pour toute
    la session : ce qui a échoué entre-temps manque toujours au relevé."""
    contacts = _state.get("contacts")
    if page.is_closed():
        return "browser_failed"
    if contacts is None:
        return None
    return "no_egress" if contacts.filter_lost else "no_dns" if contacts.dns_lost else None


async def _forget_what_was_shown() -> None:
    forms = _state.get("forms")
    if forms is not None:
        forms.forget(await document_id(_state["page"], "camoufox"))


def _with_what_was_shown(observed: Observed, dom: bytes, url: str, last_id: Optional[str]) -> Observed:
    forms, certificates = _state.get("forms"), _state.get("certificates")
    if certificates is not None:
        observed = observed._replace(refused=certificates.on(url))
    return with_passing(observed, forms.seen_on(last_id), (dom, "", url), last_id) if forms is not None else observed


async def _with_error_page(observed: Observed, page: Any) -> Observed:
    return observed._replace(refused=(*observed.refused, *await error_page(page, _ANSWER_TIMEOUT_S)))


@app.post("/goto", dependencies=[Depends(require_session_secret)])
async def goto(body: dict[str, Any]) -> dict[str, Any]:
    # Valider AVANT de démarrer le navigateur / muter l'état : un body sans `url`
    # -> 400 propre (pas un KeyError 500, et pas de mutation d'état partielle).
    url = body.get("url")
    if not isinstance(url, str) or not url:
        return JSONResponse({"error": "url requis"}, status_code=400)
    await _ensure_browser()
    _state["target"], _state["kind"] = url, "url"
    return await _go_to(url)


async def _go_to(url: str) -> Any:
    await _forget_what_was_shown()
    try:
        await _state["page"].goto(url, wait_until="domcontentloaded", timeout=45000)
    except Exception as exc:  # pragma: no cover - dépend du réseau/cible réelle
        # L'URL a livré un fichier, ou la page est déjà repartie : rien n'a échoué.
        if any(mark in str(exc) for mark in GOTO_LEFT_THE_PAGE):
            return {"ok": True}
        certificates = _state.get("certificates")
        if certificates is not None and await certificates.opens_after(exc, 20.0):
            return {"ok": True}
        return JSONResponse({"error": type(exc).__name__}, status_code=502)
    return {"ok": True}


@app.post("/load", dependencies=[Depends(require_session_secret)])
async def load(body: dict[str, Any]) -> dict[str, Any]:
    html = body.get("html")
    if not isinstance(html, str) or not html:
        return JSONResponse({"error": "html requis"}, status_code=400)
    await _ensure_browser()
    _state["target"], _state["kind"] = "inline-html", "html"
    _state["html_input"] = html
    # Un dossier neuf à chaque fois : à la même adresse, le navigateur croirait à la même page.
    address = as_file(html, tempfile.mkdtemp())
    if _state["cap"]:
        _state["cap"].own_address = address
    return await _go_to(address)


# Mémo d'analyse de `/live`, clefé par empreinte du DOM. `/live` est pollé
# toutes les 2 s PAR SESSION (web/ui/views/interactive.js) et `analyze_html`
# balaye 64 regex sur le document ENTIER. Recalculer à chaque tour, c'est offrir
# à la page ANALYSÉE — donc hostile — un cœur en permanence par session.
# Un conteneur = une page : une seule entrée suffit (DOM inchangé -> zéro coût).
#
# CE QUI BORNE RÉELLEMENT CE CHEMIN — et ce que ce mémo ne borne PAS.
#
# Le mémo ne fait qu'éviter de REFAIRE une analyse ; il ne borne pas ce qu'UNE
# analyse coûte, et une page qui mute d'un octet par poll ne le rencontre jamais
# (le single-flight non plus : sa clef est la même empreinte de DOM). Ce qui
# borne le coût est dans `engine.static`, en deux temps : des motifs à
# quantificateurs BORNÉS (coût linéaire en la taille, quelle que soit la forme du
# contenu) et une FENÊTRE d'analyse `OCULAR_MAX_ANALYZED_HTML_CHARS` qui borne la
# taille balayée et déclare ce qu'elle écarte dans `truncation.html_chars_dropped`.
# Chiffres et réglage : docs/DEPLOY-SECURITY.md §2.10 (b bis).
#
# Ce plafond-là se compte en secondes pour une page fabriquée exprès, et l'échéance
# du client est de 5,0 s : la réponse n'attend donc l'analyse que `_ANALYSIS_WAIT_S`.
#
# Pour référence, l'état AVANT ce correctif, mesuré de la même façon : la forme
# `eval(` répétée coûtait 27 295 ms à 128 Kio et la forme `<input` 52 608 ms, en
# produisant ZÉRO détection — 64 Kio suffisaient à faire rendre 502 à CHAQUE
# poll, indéfiniment. `OCULAR_MAX_HTML_BYTES` ne borne PAS ce chemin (il ne borne
# que le `html` SOUMIS à l'API) : le DOM live est ce que la page rend.
_LIVE_ANALYSIS: dict[str, dict[str, Any]] = {}


def _analyze_dom(dom: str, seen: Observed, url: str) -> dict[str, Any]:
    """Analyse complète de ce qui est à l'écran : le document courant, son shadow DOM,
    ses iframes et ses fenêtres, avec ce qu'ils n'ont montré qu'un moment, lus et jugés
    comme par `/capture`. SYNCHRONE et pure : appelée via
    `run_in_threadpool` pour ne jamais tenir la boucle d'évènements (celle qui
    pilote Camoufox et sert `/health`, `/goto`, `/capture`).

    SEUL producteur d'une analyse live — donc le seul endroit où décider ce que
    la session RETIENT. `max_findings()` s'applique ICI, avant la mise en mémo,
    et pas plus loin : appliqué à la réponse seulement, il bornait ce que
    l'analyste voit sans borner ce que le conteneur garde. Mesuré avant, DOM
    hostile de 1 Mio : 65 536 détections produites, 5 000 rendues, 65 536
    RETENUES dans `_LIVE_ANALYSIS`, RSS 47 -> 140 Mio après UN poll. Le mémo
    survit tant que le DOM ne change pas : la part écartée n'avait aucune borne.

    Le verdict, lui, porte sur toutes les règles vues : en noyer une sous les
    répétitions d'une autre ne la fait pas disparaître."""
    page = dom.encode("utf-8", "replace")
    scan, info = scan_page(page, seen, url), dom_info(page, "", url, observed=seen)
    kept = scan.findings[:max_findings()]
    return {
        "findings": [f.model_dump(mode="json") for f in kept],
        "findings_dropped": scan.findings_dropped + len(scan.findings) - len(kept),
        "html_chars_dropped": scan.chars_dropped,
        "forms": info.forms,
        "mailtos": info.mailtos,
        "yara": [m.model_dump(mode="json") for m in scan.yara.matches] if scan.yara else [],
        "verdict": page_verdict(page, scan, seen),
    }


# Analyses EN VOL, clefées comme le mémo. Le mémo seul ne déduplique que les
# polls SÉQUENTIELS : il est écrit APRÈS l'analyse, donc N polls concurrents du
# même DOM le manquent tous et lancent N analyses (mesuré : 20 polls -> pic de
# concurrence 20). Or `analyze_html` était auparavant appelée en ligne dans la
# coroutine, donc STRICTEMENT sérialisée : mémoïser sans single-flight
# remplaçait une sérialisation par une concurrence non bornée.
#
# CE DICTIONNAIRE PORTE LA BORNE DE CONCURRENCE, et il la porte PAR
# CONSTRUCTION : `_live_analysis` est le seul endroit qui y écrit, et il n'y
# écrit QUE quand il est vide. Sa taille est donc <= 1 à tout instant, quel que
# soit le nombre de polls simultanés et quel que soit le nombre d'onglets — un
# onglet de plus n'ajoute pas un cœur de plus. Un appelant ajouté demain hérite
# de la borne sans avoir à la connaître : elle est dans la fonction, pas dans
# ses appelants.
#
# CE QUE ÇA FERME, mesuré sur 651840c (uvicorn servant cette app + le vrai
# client `web.internal_http.internal_get_json` et son échéance de 5,0 s, DOM
# mutant d'un octet par poll pour contourner mémo ET single-flight, 512 Kio de
# `atob(`) : N polls SIMULTANÉS -> N analyses sérialisées par le GIL, donc une
# latence qui croît avec N jusqu'à franchir l'échéance du client. Balayage :
# N=1 -> 1/1 servi ; N=2 -> 2/2 ; N=4 -> 0/4 ; N=20 -> 0/20 (toutes en 502).
_LIVE_INFLIGHT: dict[str, "asyncio.Future[dict[str, Any]]"] = {}

# LA PLACE UNIQUE DU TRAVAIL COÛTEUX, pour TOUT le conteneur. `_LIVE_INFLIGHT`
# borne les analyses de `/live` ; il ne bornait pas l'AUTRE porte du même
# balayage — `build_capture_result` appelle `scan_html` + `extract_forms` +
# `extract_mailtos`, et `/capture` l'appelait EN LIGNE dans sa coroutine, donc
# sans threadpool et sans borne. Mesuré sur 5d37457 (uvicorn + le vrai client
# interne et son échéance de 5,0 s, page de 512 Kio de contenu hostile) :
#   1 /capture concurrent -> polls /live servis 4/4 (pire latence 3 960 ms)
#   6 /capture concurrents -> polls /live servis 0/4, tous en 502 « timed out »
# Le symptôme opérationnel fermé côté `/live` était donc reproductible par une
# route du même fichier.
#
# Toute analyse coûteuse passe désormais par `_bounded_scan` : une à la fois,
# toujours hors de la boucle d'évènements. Un appelant ajouté demain hérite de la
# borne, et une garde dérivée d'`engine.static` refuse tout balayage qui
# court-circuiterait ce passage (tests/test_session_server_capture_bounds.py).
_SCAN_SLOT = asyncio.Lock()


async def _bounded_scan(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """SEUL chemin d'exécution d'un balayage de document. Déporte hors de la
    boucle (`run_in_threadpool`) ET sérialise (`_SCAN_SLOT`) : sans la seconde,
    N appels concurrents redeviennent N balayages que le GIL sérialise de toute
    façon, avec une latence qui croît avec N jusqu'à franchir l'échéance du
    client."""
    async with _SCAN_SLOT:
        return await run_in_threadpool(fn, *args, **kwargs)


def _no_analysis() -> dict[str, Any]:
    """Analyse VIDE, rendue tant qu'aucune n'est encore connue : la première n'est pas
    finie, ou une `/capture` tient la place unique. Toujours accompagnée de
    `analysis_stale=True` : le panneau dit qu'il ne montre pas le DOM de ce tour, au
    lieu d'attendre son tour et de franchir l'échéance du client."""
    return {"findings": [], "findings_dropped": 0, "html_chars_dropped": 0,
            "forms": [], "mailtos": [], "yara": [], "verdict": "unknown"}


async def _live_analysis(dom: str, seen: Observed, url: str) -> tuple[dict[str, Any], bool]:
    """`_analyze_dom` mémoïsé sur l'empreinte de ce qu'il lit, déporté hors de la
    boucle, à UNE SEULE analyse en vol pour tout le conteneur.

    Rend `(analyse, périmée)`. `périmée=True` signale que l'analyse rendue N'EST
    PAS celle du DOM demandé : la place unique était prise, ou l'analyse dure plus que
    `_ANALYSIS_WAIT_S`. Servir le dernier résultat connu coûte O(1) là où attendre son
    tour coûte N analyses : c'est ce qui borne la latence, quels que soient le nombre de
    polls simultanés et ce que la page a mis dans son document. L'analyse trop longue
    n'est pas perdue : elle finit en arrière-plan, et le tour suivant la trouve.

    La péremption est TOUJOURS dite à l'appelant, jamais absorbée : un panneau
    qui affiche une analyse d'un autre tour sans le dire est un angle mort, pas
    une optimisation. Le réseau et la console, eux, restent ceux du tour courant
    (ils viennent du tampon de capture, pas de l'analyse)."""
    # `repr` sépare les morceaux : du texte ne passe pas d'un document à l'autre sans être vu.
    digest = hashlib.sha256(repr((url, dom, seen.documents, seen.shadow_address, seen.earlier, seen.texts, seen.refused))
                            .encode("utf-8", "replace")).hexdigest()
    cached = _LIVE_ANALYSIS.get(digest)
    if cached is not None:
        return cached, False
    running, stale = _LIVE_INFLIGHT.get(digest), False
    if running is None and (_LIVE_INFLIGHT or _SCAN_SLOT.locked()):
        # La place unique est prise — par l'analyse d'un AUTRE DOM, ou par une
        # `/capture`. Aucun `await` ne sépare ce test de l'inscription
        # ci-dessous : deux polls ne peuvent pas la prendre tous les deux.
        # Rien de connu à servir ? On attend l'analyse en vol plutôt que d'en
        # lancer une seconde ; pas une `/capture`, qui balaye bien plus longtemps.
        running, stale = next(iter(_LIVE_INFLIGHT.values()), None), True
        if _LIVE_ANALYSIS or running is None:
            return _last_analysis(), True
    if running is None:
        running = _LIVE_INFLIGHT[digest] = asyncio.ensure_future(_analyze(digest, dom, seen, url))
        # Consomme un échec que plus personne n'attendrait.
        running.add_done_callback(lambda task: task.cancelled() or task.exception())
    try:
        # `shield` : un appelant qui abandonne (poll annulé, client parti, délai) ne
        # doit pas annuler l'analyse partagée par les autres.
        return await asyncio.wait_for(asyncio.shield(running), _ANALYSIS_WAIT_S), stale
    except asyncio.TimeoutError:
        return _last_analysis(), True


async def _analyze(digest: str, dom: str, seen: Observed, url: str) -> dict[str, Any]:
    try:
        analysis = await _bounded_scan(_analyze_dom, dom, seen, url)
        _LIVE_ANALYSIS.clear()  # une seule entrée : le DOM courant
        _LIVE_ANALYSIS[digest] = analysis
        return analysis
    finally:
        _LIVE_INFLIGHT.pop(digest, None)


def _last_analysis() -> dict[str, Any]:
    return next(iter(_LIVE_ANALYSIS.values()), None) or _no_analysis()


_LIVE_WINDOW = 500
_LIVE_RECEIVED = 50
_ANSWER_TIMEOUT_S = 1.0
# Lire la page, l'analyser, l'interroger : ensemble, sous les 5 s du client.
_CONTENT_TIMEOUT_S = 2.0
_ANALYSIS_WAIT_S = 1.5
_OBSERVED_TIMEOUT_S = 4.0


async def _on_screen(page: Any, observer: Optional[PageObserver]) -> tuple[str, Observed, int, str]:
    """Le document courant ; ceux qu'il embarque ou a ouverts, et ce qui n'y est plus ; combien il en
    manque ; et où il se trouvait quand on l'a lu."""
    async def main() -> tuple[tuple[str, str], int]:
        try:
            return await asyncio.wait_for(read_page(page), _CONTENT_TIMEOUT_S), 0
        except Exception:  # noqa: BLE001 - page occupée ou en train de changer
            return ("", str(getattr(page, "url", "") or "")), 1

    async def others() -> tuple[list[tuple[str, str]], int, str]:
        try:
            return await observer.documents() if observer else ([], 0, "")
        except Exception:  # noqa: BLE001 - page morte
            return [], 1, ""
    ((dom, address), unread), (documents, missing, shadow_address), last_id = await asyncio.gather(main(), others(), document_id(page, "camoufox"))
    address = _state["cap"].address(address) if _state["cap"] else address
    seen = _with_what_was_shown(NOTHING_OBSERVED._replace(documents=documents, shadow_address=shadow_address),
                                dom.encode("utf-8", "replace"), address, last_id)
    return dom, seen, unread + missing + seen.dropped, address


def _unseen_hosts() -> list[str]:
    contacts, cap = _state.get("contacts"), _state["cap"]
    return contacts.absent_from(cap.network) if contacts and cap else []


async def _list_unreported(wait: bool) -> bool:
    contacts, cap = _state.get("contacts"), _state["cap"]
    return await list_unreported(cap, contacts, wait) if contacts and cap else True


def _forgotten_hosts() -> int:
    contacts = _state.get("contacts")
    return contacts.dropped if contacts else 0


def _max_live_json_bytes() -> int:
    """Budget de la réponse `/live` SÉRIALISÉE (`OCULAR_MAX_LIVE_JSON_BYTES`,
    défaut 8 Mio). L'écart avec `OCULAR_MAX_INTERNAL_JSON_BYTES` (16 Mio, le
    plafond de LECTURE côté web) est ce qui empêche la page analysée de
    transformer le fail-closed en refus permanent — et cet écart est désormais
    GARANTI, pas espéré : `engine.limits.resolve` lit les DEUX variables et
    ramène ce budget sous le plafond de lecture si la configuration l'y fait
    passer. Mesuré avant, avec `=33554432` (la borne haute que le code
    AUTORISAIT) : corps `/live` de 23,45 Mio annoncé COMPLET et `502` à chaque
    poll, sans le moindre WARNING."""
    return source_budget("live")


def _variable_windows(
    payload: dict[str, Any],
) -> list[tuple[dict[str, Any], str]]:
    """Fenêtres de VOLUME VARIABLE du payload `/live`, LUES SUR LA STRUCTURE :
    toute valeur dont la taille sérialisée n'est pas bornée par sa NATURE. Aucun
    nom de champ n'est écrit ici.

    TROIS natures que JSON laisse varier avec ce que la page émet, et TROIS
    seulement — l'ensemble est CLOS par le format, contrairement à un ensemble de
    noms de champs : c'est ce qui rend cette énumération-ci légitime là où celle
    des noms ne l'était pas.

      - une CHAÎNE (`str`) : on la coupe en octets ;
      - un TABLEAU JSON, qu'il vienne d'une `list` OU d'un `tuple` Python : on en
        retire des éléments. `json.dumps` rend les deux comme un tableau, donc
        les deux grandissent identiquement avec la page — le tampon Python est
        indifférent, et un `tuple` traversait la garde `isinstance(value, list)` ;
      - un OBJET JSON (`dict`) : ses CLEFS AUTANT que ses valeurs sont dictées
        par la page — une balise `<meta name="…">` dicte le nom autant que le
        contenu. On le borne comme un TOUT, sur clef+valeur, en retirant des
        paires : exactement la règle que `engine.wrapper._clip_mapping` applique
        déjà à `NetworkEntry.headers`. C'est son pendant dans le chemin `/live`.

    Un entier, un booléen, `null` : la nature les borne, ils ne peuvent pas
    grandir avec la page.

    On ne DESCEND PAS dans un objet pour en réduire les valeurs une à une : la
    CLEF échapperait alors à la borne — elle resterait dans la charpente, dictée
    par la page. Mesuré sur 28ddf1c, en configuration PAR DÉFAUT, page portant un
    `<meta name="AAA…20 000 000">` : corps `/live` de 40 000 435 octets (il
    DOUBLAIT) pour un budget de 8 388 608, donc 502 aux polls 1, 2 et 3 — le refus
    PERMANENT était de retour, au défaut, et la suite restait verte parce que la
    page hostile du test n'exerçait que des VALEURS, jamais une clef ni un tuple.
    Une paire est bornée sur ses deux moitiés à la fois, ou pas du tout.

    PORTÉE : cette borne suppose des clefs d'objet SÉRIALISABLES en JSON (`str`),
    ce que la couche HTTP impose de toute façon — une réponse dont une clef est un
    `tuple`/`set` échoue à `json.dumps` (500) avant toute borne, ici comme chez
    Starlette. Tous les producteurs de payload `/live` construisent des clefs
    `str` ; un champ futur à clef non-`str` ne serait de toute façon pas servable."""
    return [
        (payload, key)
        for key, value in payload.items()
        if isinstance(value, (str, list, tuple, dict))
    ]


def _fit_live_payload(payload: dict[str, Any], cap: int) -> dict[str, Any]:
    """Ramène la réponse `/live` sérialisée sous `cap` octets en réduisant TOUTES
    ses fenêtres de volume variable (cf. `_variable_windows`) et en COMPTANT tout
    dans `truncation`, sous un compteur DÉRIVÉ du nom du champ ET de sa nature :

      - liste  -> `<champ>_dropped`, le nombre d'ÉLÉMENTS retirés. Les trois
        compteurs du modèle (`network_dropped`, `console_dropped`,
        `findings_dropped`) sont ceux de ses trois premières listes ;
      - chaîne -> `<champ>_chars_dropped`, le nombre de CARACTÈRES coupés — même
        vocabulaire que `html_chars_dropped` dans le modèle.

    Côté UI, `truncationNotice` (web/ui/filter.js) énumère les compteurs REÇUS et
    non une liste écrite d'avance, et dérive leur libellé du SUFFIXE : un
    compteur neuf atteint l'analyste sans passer par personne.

    Mesure avec `json.dumps` par défaut (`ensure_ascii=True`) : Starlette
    sérialise en `ensure_ascii=False`, toujours plus compact, donc la mesure est
    pessimiste — jamais optimiste.

    PARTAGE ÉQUITABLE plutôt que ratio uniforme. Un même ratio appliqué à toutes
    les fenêtres ampute une chaîne de 9 caractères dictée par le CODE
    (`verdict`) autant, en proportion, que la liste de 9 Mio dictée par la PAGE
    qui fait déborder la réponse. Chaque fenêtre reçoit donc une PART du budget
    (partage max-min : qui tient sous sa part garde tout, et libère son reste
    pour les autres) — seules les fenêtres qui débordent réellement sont
    réduites, et elles le sont d'autant plus qu'elles pèsent.

    TERMINAISON, sans compteur de tours : tant que la réponse dépasse `cap`, la
    part de la fenêtre la plus lourde est STRICTEMENT inférieure à son coût
    (marge de 10 %), donc chaque passe lui retire au moins un élément ou un
    caractère. La masse variable est finie et décroît strictement : la boucle
    s'arrête, soit sous le plafond, soit quand il n'y a plus rien à réduire (il
    ne reste alors que la charpente du payload, dictée par le CODE et non par la
    page)."""
    truncation = payload.setdefault("truncation", {})
    while True:
        size = len(json.dumps(payload))
        if size <= cap:
            return payload
        fenetres = [(owner, key)
                    for owner, key in _variable_windows(payload)
                    if owner[key] is not truncation]   # les compteurs ne sont pas une fenêtre
        couts = [len(json.dumps(owner[key])) for owner, key in fenetres]
        # Budget des fenêtres = le plafond moins la charpente (clefs, compteurs,
        # scalaires bornés). Marge de 10 % : chaque fenêtre est ramenée SOUS sa part
        # par accumulation de coût (éléments/paires entiers), donc la somme repasse
        # sous le plafond en UNE passe, quel que soit l'ordre des éléments.
        allouable = max(0.0, (cap - (size - sum(couts))) * 0.9)
        parts: dict[int, float] = {}
        reste, restantes = allouable, len(fenetres)
        for rang in sorted(range(len(fenetres)), key=lambda i: couts[i]):
            part = min(couts[rang], reste / restantes) if restantes else 0.0
            parts[rang] = part
            reste -= part
            restantes -= 1
        reduit = 0
        for rang, (owner, key) in enumerate(fenetres):
            value, cout, part = owner[key], couts[rang], parts[rang]
            if isinstance(value, dict):
                # Objet JSON : on retient les premières paires tant que clef+valeur
                # tient dans la part (règle `_clip_mapping`), et on retire les
                # autres. La clef géante est ainsi dans la fenêtre, pas dans la
                # charpente — elle rétrécit au lieu de doubler la réponse.
                kept: dict[Any, Any] = {}
                used = 0
                for k, v in value.items():
                    cout_paire = len(json.dumps(k)) + len(json.dumps(v))
                    if used + cout_paire > part:
                        break
                    kept[k] = v
                    used += cout_paire
                perdu = len(value) - len(kept)
                if not perdu:
                    continue
                owner[key], suffixe = kept, "_dropped"
            elif isinstance(value, str):
                # Chaîne : coupe proportionnelle en octets — le coût est uniforme le
                # long de la chaîne, donc `[:n]` la ramène sous la part en une passe.
                n = int(len(value) * part / cout) if cout else 0
                if n >= len(value):
                    continue
                perdu = len(value) - n
                owner[key] = value[:n]
                suffixe = "_chars_dropped"
            else:
                # Tableau (`list` ou `tuple`) : on RETIENT les premiers éléments tant
                # que le coût CUMULÉ tient dans la part, puis on s'arrête — comme les
                # paires d'un objet. Une coupe proportionnelle `[:n]` garderait le
                # préfixe quel que soit son POIDS : un élément géant en tête resterait,
                # la réponse ne descendrait pas sous la part, et il faudrait des dizaines
                # de passes (mesuré, ordre-dépendant). L'accumulation par coût ramène la
                # fenêtre sous sa part en UNE passe, quel que soit l'ordre. `value[:kept]`
                # rend le même type — un tuple reste un tuple.
                kept_n, used = 0, 0
                for el in value:
                    used += len(json.dumps(el))
                    if used > part:
                        break
                    kept_n += 1
                if kept_n >= len(value):
                    continue
                perdu = len(value) - kept_n
                owner[key] = value[:kept_n]
                suffixe = "_dropped"
            truncation[key + suffixe] = truncation.get(key + suffixe, 0) + perdu
            reduit += perdu
        if not reduit:
            return payload


@app.get("/live", dependencies=[Depends(require_session_secret)])
async def live() -> dict[str, Any]:
    """Panneau live (canal données séparé du flux pixels VNC, ~C4) : appels
    réseau + console capturés jusqu'ici + analyse de ce qui est À L'ÉCRAN (pas
    figée à la dernière `/capture`), par les fonctions mêmes de `/capture`.

    Bornage `[-500:]` sur le réseau ET la console : `counts` porte le compte
    total NON BORNÉ des éléments émis depuis le début de la session, y compris
    ceux que le plafond de cardinalité a écartés du tampon — la garantie est
    tenue, pas retirée de la docstring. Ce que le tampon ne contient plus est
    dit explicitement par `truncation`, jamais tu : sans ce marqueur, un POST
    d'exfiltration écarté par le plafond disparaissait sans trace côté analyste.

    La réponse entière est ramenée sous `OCULAR_MAX_LIVE_JSON_BYTES` par
    `_fit_live_payload`, qui délestre TOUTES les listes du payload — celles
    d'aujourd'hui comme celles d'après-demain, cf. `_sheddable_windows`. Ce
    budget est lui-même tenu sous le plafond de lecture du web par
    `engine.limits` : une page hostile ne peut donc pas se rendre illisible et
    provoquer un `502` à chaque poll pour le restant de la session.

    L'analyse passe par `_live_analysis` : mémoïsée sur l'empreinte des documents,
    exécutée dans le threadpool, à une seule analyse en vol pour tout le
    conteneur, et `analysis_stale` dit quand le résultat rendu vient d'un tour
    précédent."""
    page, cap = _state["page"], _state["cap"]
    empty_truncation = Truncation().model_dump(mode="json")
    if page is None:
        return {
            "network": [], "console": [], "received": [], "findings": [],
            "counts": {"network": 0, "findings": 0, "console": 0},
            "truncation": empty_truncation,
            "analysis_stale": False,
            "incomplete": None,
            "verdict": "unknown",
        }

    observer = _state.get("observer")
    dom, on_screen, missing, address = await _on_screen(page, observer)
    missing += not await _list_unreported(wait=False)
    on_screen = await _with_error_page(on_screen, page)

    analysis, stale = await _live_analysis(dom, on_screen, address)
    network = cap.network if cap else []
    console = cap.console if cap else []
    forms, mailtos = analysis["forms"], analysis["mailtos"]
    # Ce que la capture a déjà écarté sur la durée de la session, plus ce que le
    # plafond de détections écarte ici : le résultat dit ce qu'il ne contient pas.
    # `getattr` : une capture qui ne tient pas de compteurs de rejet n'a, par
    # définition, rien rejeté à déclarer. Le `NetworkCapture` réel en tient
    # toujours — ce repli ne masque donc aucune troncature, il tolère un double
    # de test réduit à `.network`/`.console`.
    _truncation_of = getattr(cap, "truncation", None)
    truncation = (_truncation_of() if callable(_truncation_of) else Truncation()).model_dump(
        mode="json"
    )
    # Le plafond de détections a déjà mordu dans `_analyze_dom` (là où la
    # session RETIENT la liste) ; ici on ne fait que reporter ce qu'il a écarté.
    findings = analysis["findings"]
    truncation["findings_dropped"] += analysis["findings_dropped"]
    truncation["html_chars_dropped"] += analysis["html_chars_dropped"]
    truncation["other_dropped"] += (observer.dropped + observer.unread_imports if observer else 0) + _forgotten_hosts() + missing
    incomplete = _what_is_missing(page)
    # Après la dernière attente : ce qui s'est achevé pendant l'analyse y est.
    downloads: list[Download] = observer.downloads if observer else []
    seen = observer.yara.report() if observer else YaraReport()      # scripts et fichiers
    verdict = worst_verdict(analysis["verdict"], compute_capture_verdict([], downloads), yara_verdict(seen.matches))
    # Même règle que `page_verdict` : ce qui n'a pas été lu n'est jamais « benign ».
    unread = stale or missing or seen.exhausted or (observer is not None and observer.unread)
    if verdict == "benign" and (incomplete or unread
                                or await is_browser_error_page(page, _ANSWER_TIMEOUT_S)):
        verdict = "unknown"
    payload = {
        "network": network[-_LIVE_WINDOW:],
        "console": console[-_LIVE_WINDOW:],
        "received": cap.received.kept()[-_LIVE_RECEIVED:] if isinstance(cap, NetworkCapture) else [],
        "findings": findings,
        "forms": forms,
        "mailtos": mailtos,
        "downloads": [d.model_dump(mode="json") for d in downloads],
        "yara": analysis["yara"] + [m.model_dump(mode="json") for m in seen.matches],
        "unseen_hosts": _unseen_hosts(),
        # Compte TOTAL émis depuis le début de la session : le tampon est borné,
        # pas le compteur.
        "counts": {"network": len(network) + truncation["network_dropped"],
                   "findings": len(findings) + analysis["findings_dropped"],
                   "console": len(console) + truncation["console_dropped"],
                   "forms": len(forms), "mailtos": len(mailtos)},
        "truncation": truncation,
        # L'analyse rendue n'est pas celle du DOM de CE poll : la place unique
        # d'analyse était prise (cf. `_live_analysis`). Dit, jamais absorbé.
        "analysis_stale": stale,
        # Pourquoi une partie de la page manque, ou None (cf. `engine.result.Incomplete`).
        "incomplete": incomplete,
        "verdict": verdict,
    }
    return _fit_live_payload(payload, _max_live_json_bytes())


@app.post("/capture", dependencies=[Depends(require_session_secret)])
async def capture(body: dict[str, Any]) -> dict[str, Any]:
    page, cap = _state["page"], _state["cap"]
    if page is None:
        return JSONResponse({"error": "no active session — call /goto or /load first"}, status_code=409)

    # L'analyste peut déclarer avoir passé le Turnstile à la main (impossible à
    # introspecter de façon fiable — cf. build_capture_result). `turnstile_passed`
    # True -> turnstile_solved=True. Sinon on détecte la simple présence d'un
    # challenge CF dans le DOM courant pour un statut honnête : présent -> False
    # (challenge non déclaré passé) ; absent -> None (aucun challenge, N.A.).
    manual_passed = bool(body.get("turnstile_passed"))
    try:
        # full_page=True : capture la page ENTIÈRE (pas seulement le viewport
        # visible ~1/3). Parcours préalable (pas à pas) pour déclencher le
        # lazy-loading, PUIS attente que le réseau se calme -> la capture ne part
        # qu'une fois le scroll ET les chargements déclenchés terminés. Best-effort.
        with contextlib.suppress(Exception):
            await page.evaluate(_SCROLL_TO_LOAD_JS)
        with contextlib.suppress(Exception):
            await page.wait_for_load_state("networkidle", timeout=5000)
        png = await page.screenshot(full_page=True)
        html, final = await read_page(page)
        final = cap.address(final) if cap else final
        dom = html.encode()
        title = await page.title()
        try:
            challenge_present = bool(await page.evaluate(_CF_INDICATOR_JS))
        except Exception:  # pragma: no cover - page instable
            challenge_present = False
        browser_error = await is_browser_error_page(page, _ANSWER_TIMEOUT_S)
        observer = _state.get("observer")
        observed = await observer.finish(_OBSERVED_TIMEOUT_S, final=False) if observer else NOTHING_OBSERVED
        observed = _with_what_was_shown(observed, dom, final, await document_id(page, "camoufox"))
        observed = await _with_error_page(observed, page)
        if not await _list_unreported(wait=True):
            observed = with_missing(observed)
    except Exception as exc:  # pragma: no cover - dépend de l'état réel de la page
        return JSONResponse({"error": type(exc).__name__}, status_code=502)

    if manual_passed:
        turnstile_solved, challenge = True, "cloudflare-turnstile"
    elif challenge_present:
        turnstile_solved, challenge = False, "cloudflare-turnstile"
    else:
        turnstile_solved, challenge = None, None

    # MÊME PLACE UNIQUE que `/live` : `build_capture_result` balaye le document
    # entier (`scan_html` + `extract_forms` + `extract_mailtos`). Appelé en ligne,
    # il tenait la boucle d'évènements pendant tout le balayage et N `/capture`
    # concurrentes affamaient le panneau live (mesuré : 6 -> 0/4 poll servi).
    result, blobs = await _bounded_scan(
        build_capture_result,
        target=_state["target"] or "",
        kind=_state["kind"] or "url",
        png=png,
        dom=dom,
        title=title,
        final=final,
        network=cap.network if cap else [],
        received=cap.received.kept() if cap else [],
        html_input=_state.get("html_input", ""),
        console=cap.console if cap else [],
        turnstile_solved=turnstile_solved,
        challenge=challenge,
        truncation=with_dropped(cap.truncation(), _forgotten_hosts()) if cap else None,
        observed=observed,
        unseen_hosts=_unseen_hosts(),
        browser_error=browser_error,
        incomplete=_what_is_missing(page),
    )
    return wrapper_payload(result, blobs)
