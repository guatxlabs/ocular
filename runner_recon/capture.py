# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import os
import sys
import time
from collections.abc import Awaitable, Callable
from typing import Any, AsyncIterator, Literal, Optional
from urllib.parse import urlsplit, urlunsplit

from ocular_logging import get_logger

# CRITIQUE : comme runner_analysis/render.py — stdout = wrapper JSON pur consommé
# par broker/launcher.py. Tous les logs partent sur stderr.
#
# L'ORDRE DES IMPORTS N'EST PLUS SENSIBLE. Historiquement, cette ligne devait
# s'exécuter AVANT tout import déclenchant un premier `get_logger(...)` sans
# `stream` (notamment `engine.egress_guard`, qui appelle `get_logger(
# "egress_guard")` À SON IMPORT) : `get_logger` configure un handler UNIQUE
# partagé par tout le process (`ocular_logging._CONFIGURED`), donc le PREMIER
# appelant gagnait le flux pour TOUS les loggers "ocular.*". Les logs du garde
# (ex. "egress blocked host=...") atterrissaient alors sur stdout et
# corrompaient le JSON du wrapper lu par `broker/launcher.py` — régression
# réelle observée en intégration (cf. tests/test_egress_integration.py, échec
# `JSONDecodeError: Extra data`).
# `get_logger` n'expose plus de paramètre `stream` et écrit toujours sur
# stderr : aucun ordre d'import ni aucun appelant ne peut plus casser ce
# contrat. Le placement ci-dessous est conservé par simple cohérence de lecture.
log = get_logger("runner-recon")

from engine.browser_js import CF_INDICATOR_JS, SCROLL_TO_LOAD_JS  # noqa: E402
from engine.egress_policy import RoutedBrowser, hardened_launch_kwargs, maybe_start_egress_guard  # noqa: E402
from engine.dns_health import EXIT_DNS_UNREACHABLE, DnsUnreachable  # noqa: E402
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, ContactedHosts, FilterUnreachable  # noqa: E402
from engine.request_journal import RequestJournal, list_unreported  # noqa: E402
from engine.result import DynamicStep, Incomplete, OcularResult, StealthInfo, Truncation  # noqa: E402
from engine.steps import StepValidationError, validate_steps  # noqa: E402
from engine.urlnorm import url_input_hash  # noqa: E402
from engine.wrapper import (  # noqa: E402
    EXIT_BROWSER_FAILED,
    BrowserFailed,
    NetworkCapture,
    ResultBuilder,
    emit_job,
    emit_wrapper,
    is_main_frame_navigation,
)
from ocular_settings import capture_observe_seconds, egress_socket  # noqa: E402
from runner_recon.certificates import RefusedCertificates  # noqa: E402
from runner_recon.observe import Observed, PageObserver, document_id, read_page  # noqa: E402
from runner_recon.passing_forms import FormWatch  # noqa: E402
from runner_recon.report import (  # noqa: E402
    GOTO_LEFT_THE_PAGE,
    NOTHING_OBSERVED,
    Opening,
    dom_info,
    error_page,
    is_browser_error_page,
    page_verdict,
    scan_page,
    with_dropped,
    with_departures,
    with_earlier,
    with_passing,
    with_tried,
    with_missing,
)
from runner_recon.steps_exec import run_steps  # noqa: E402
from runner_recon.shown_logo import LOOK_S, shown_logo  # noqa: E402
from runner_recon.tried_forms import TRIAL_S, before, try_forms  # noqa: E402

Engine = Literal["camoufox", "chromium"]

# Durée totale visée d'une capture one-shot, lancement compris, sous le timeout du
# broker (`sandbox/containers.py:TIMEOUTS`, 90 s), et la part que
# l'observation doit laisser à la suite : DOM, écrans, bilan.
_CAPTURE_BUDGET_S = 75.0
_MAX_ARRIVALS = 3              # pages observées à leur tour, derrière un certificat refusé
_AFTER_OBSERVATION_S = 30.0
_FINISH_TIMEOUT_S = 18.0         # un téléchargement en cours a 15 s
_SCREENSHOT_TIMEOUT_S = 5.0
# Une page figée ne répond plus à rien. Playwright borne ses écrans, pas ses lectures.
_FIRST_SCREENSHOT_TIMEOUT_S = 30.0
_FIRST_DOM_TIMEOUT_S = 5.0
_REREAD_S = 0.3
_MAX_REREADS = 6                 # une page qui refuse toujours, aussitôt, ne répondra plus
_DISPLAYED_S = 1.0               # moins longtemps, un visiteur n'a rien le temps de saisir
_MAX_OPENINGS = 8                # au-delà, la suite est dite non lue
_MAX_OPENINGS_BYTES = 12 * 1024 * 1024       # tous ensemble : leur analyse suit l'échéance (~0,25 s par Mio)
_TURNSTILE_TIMEOUT_S = 40.0      # résolution normale : moins de 20 s
_ANSWER_TIMEOUT_S = 2.0


# Budget wall-clock TOTAL de l'exécution des steps scriptés (3c Global
# Constraint : « timeout d'exécution total 120s -> arrêt + résultat partiel »).
# Séparé du timeout conteneur broker (`sandbox/containers.py:TIMEOUTS`,
# 180s) : ce budget est appliqué PAR le runner (via `run_steps(deadline=...)`)
# pour émettre un résultat partiel AVANT que le broker ne `docker kill` le
# conteneur — la marge de 60s couvre le démarrage Camoufox + l'extraction DOM
# finale après l'arrêt du budget.
SCRIPTED_EXEC_TIMEOUT_S = 120


def _scripted_deadline() -> float:
    """Instant absolu `time.monotonic()` au-delà duquel le budget wall-clock
    total de la séquence de steps est épuisé. Fonction pure, isolée pour être
    testable sans navigateur (cf. tests/test_capture_scripted_logic.py)."""
    return time.monotonic() + SCRIPTED_EXEC_TIMEOUT_S


# Snippet partagé (source unique engine/browser_js) — parcours pas-à-pas pour
# déclencher le lazy-load avant une capture full-page.
_SCROLL_TO_LOAD_JS = SCROLL_TO_LOAD_JS


async def _scroll_to_load(page: Any) -> None:
    """Parcourt la page (pas à pas) pour déclencher le lazy-loading AVANT une
    capture full-page, puis attend que le réseau se calme (contenus déclenchés
    par le scroll effectivement chargés) — la capture ne part QU'APRÈS. Tout est
    best-effort et borné : une page hostile/instable ne fait jamais échouer la
    capture ni dépasser le budget."""
    with contextlib.suppress(Exception):
        await page.evaluate(_SCROLL_TO_LOAD_JS)          # attend la FIN du parcours
    with contextlib.suppress(Exception):
        await page.wait_for_load_state("networkidle", timeout=5000)  # réseau calmé


def journal_to_dynamic_steps(
    journal: list[dict[str, Any]], capture_refs: list[str]
) -> list[DynamicStep]:
    """Traduit le journal `run_steps` (déjà redigé — chaque entrée porte
    `step` passé par `engine.steps.redact_step`, jamais de valeur `fill` en
    clair) en `list[DynamicStep]` — le schéma EXISTANT de `OcularResult`
    (pas de nouveau champ `actions`, cf. plan 3c). Fonction pure, testable
    sans navigateur.

    `action` : libellé lisible du step (JSON compact du step redigé).
    `screenshot_ref` : renseigné UNIQUEMENT pour un step `capture`, associé
    PAR ORDRE (Nième `capture` du journal <-> Nième ref) et NON par label —
    `screenshot_cb` est appelé une fois par `capture` dans l'ordre et empile
    les refs dans une liste ordonnée (cf. `capture_scripted`). Associer par
    label écraserait la clé pour deux captures homonymes -> les deux
    `DynamicStep` pointeraient le même (dernier) screenshot : preuve
    forensique mal associée. Un `capture` en échec (ex. screenshot qui lève,
    toujours le dernier step puisque l'échec arrête la séquence) n'a produit
    aucune ref -> `screenshot_ref=None`.
    `ok`/`duration_ms`/`error` : issus tels quels du journal.
    """
    refs_iter = iter(capture_refs)
    out: list[DynamicStep] = []
    for entry in journal:
        step = entry["step"]
        verb = next(iter(step))
        ref = next(refs_iter, None) if verb == "capture" else None
        out.append(
            DynamicStep(
                action=json.dumps(step, sort_keys=True, ensure_ascii=False),
                screenshot_ref=ref,
                ok=entry["ok"],
                duration_ms=entry.get("ms"),
                error=entry.get("error"),
            )
        )
    return out


def build_result(
    url: str,
    screenshots: list[tuple[int, str, bytes]],
    network: list[dict],
    console: list[dict],
    dom_html: bytes,
    title: str,
    final_url: str,
    turnstile_solved: bool,
    truncation: Optional[Truncation] = None,
    redirect_chain: Optional[list[str]] = None,
    observed: Observed = NOTHING_OBSERVED,
    browser_error: bool = False,
    unseen_hosts: Optional[list[str]] = None,
    incomplete: Optional[Incomplete] = None,
    engine: Engine = "camoufox",
    received: Optional[list[dict]] = None,
) -> tuple[OcularResult, dict[str, bytes]]:
    """Logique pure (aucune dépendance navigateur) : compose l'`OcularResult`
    profil `capture` à partir de données déjà capturées. Testable directement
    sans Camoufox — c'est `capture_url` qui pilote le navigateur et lui fournit
    ces données.

    `truncation` : ce que les plafonds anti-OOM de `NetworkCapture` ont déjà
    rejeté (cf. `NetworkCapture.truncation()`), reporté tel quel dans le
    résultat pour que l'analyste sache qu'il ne voit pas tout."""
    builder = ResultBuilder()
    for step, phase, png in screenshots:
        builder.add_screenshot(step, phase, png)
    builder.set_dom(dom_html)

    scan = scan_page(dom_html, observed, final_url)

    return builder.build(
        job_id="",
        profile="capture",
        target=url,
        input_hash=url_input_hash(url),
        verdict=page_verdict(dom_html, scan, observed, browser_error or incomplete is not None),
        dom_info=dom_info(dom_html, title, final_url, redirect_chain, observed),
        stealth=StealthInfo(engine=engine, turnstile_solved=turnstile_solved),
        static_findings=scan,
        network=network,
        received=received,
        console=console,
        truncation=with_dropped(truncation, observed.dropped),
        downloads=observed.downloads,
        scripts=observed.scripts,
        unseen_hosts=unseen_hosts,
        incomplete=incomplete,
    )


# Boucle de détection Turnstile : ~6 tentatives x 0.8s (5 pauses) = 4s de
# budget total avant d'abandonner (pas de Turnstile sur cette page -> chemin
# 3a inchangé, cf. solve_turnstile). Attente post-clic séparée (le widget met
# un instant à se mettre à jour après le clic avant de re-vérifier).
_TURNSTILE_RETRY_ATTEMPTS = 6
_TURNSTILE_RETRY_INTERVAL_S = 0.8
_TURNSTILE_POST_CLICK_WAIT_S = 4

# Gating (phase3f-F1a) : indicateur DOM booléen, PELÉ au tout début de
# `solve_turnstile`, AVANT tout screenshot/detect/clic. Le div `[data-sitekey]`/
# `.cf-turnstile` et le `<script>`/`<iframe>` `challenges.cloudflare.com`
# marquent la présence d'un challenge Cloudflare.
#
# ATTENTION (régression corrigée) : ces éléments NE sont PAS forcément
# présents dès `goto` — certains sites les injectent de façon ASYNCHRONE (script CF
# chargé puis DOM muté après coup). Un check one-shot juste après `goto`
# manquait donc l'indicateur et sautait la résolution à tort. On POLL donc
# l'indicateur sur une courte fenêtre bornée (`_CF_INDICATOR_POLL_ATTEMPTS` x
# `_CF_INDICATOR_POLL_INTERVAL_S` ~ 3.6s) : l'injection async a le temps
# d'apparaître. Absent après toute la fenêtre -> pas de Turnstile sur cette
# page -> `return False` (aucune tentative de clic ; latence bornée par des
# `evaluate` légers, moins chers que les anciens screenshots+opencv). Présent
# (même tardivement) -> la boucle de retry vision + solve EXISTANTE s'exécute
# inchangée.
# Indicateur CF partagé (source unique engine/browser_js).
_CF_INDICATOR_JS = CF_INDICATOR_JS
_CF_INDICATOR_POLL_ATTEMPTS = 6
_CF_INDICATOR_POLL_INTERVAL_S = 0.6
_CF_SEARCH_S = _CF_INDICATOR_POLL_ATTEMPTS * _CF_INDICATOR_POLL_INTERVAL_S


async def _challenge_present(page: Any) -> bool:
    """Un challenge Cloudflare apparaît-il dans la fenêtre d'injection ?"""
    for _ in range(_CF_INDICATOR_POLL_ATTEMPTS):
        if await page.evaluate(_CF_INDICATOR_JS):
            return True
        await asyncio.sleep(_CF_INDICATOR_POLL_INTERVAL_S)
    return False


async def solve_turnstile(
    page: Any,
    screenshots: list[tuple[int, str, bytes]],
    console: list[dict],
    vision_mod: Any,
    next_index: int = 1,
) -> "bool | None":
    """Détecte + résout un challenge Turnstile Cloudflare sur `page` (vision
    template matching + clic OS xdotool), appelée après le screenshot initial
    de `capture_url`. `vision_mod` est injecté (jamais un `import vision`
    local ici) : garde cette fonction testable avec un module mocké, sans
    navigateur ni dépendance opencv/numpy réelle (cf. tests/test_capture_logic.py).

    Corrige 2 causes racines (plan phase3d-2b) :
    - **timing** : le widget Turnstile se charge dans une iframe async, donc
      souvent absent du tout premier screenshot -> re-screenshot + re-détecte
      jusqu'à `_TURNSTILE_RETRY_ATTEMPTS` fois (~4s au total). Aucun match
      après toutes les tentatives -> pas de Turnstile sur cette page,
      comportement 3a inchangé (retourne `False` sans jamais cliquer).
    - **mapping** : `vision_mod.detect()` renvoie des px IMAGE (viewport du
      screenshot) alors que `human_click_xdotool` clique en px ÉCRAN -> offset
      via `window.mozInnerScreenX/Y` + `devicePixelRatio`
      (`vision_mod.image_to_screen`).

    Après le clic, attend `_TURNSTILE_POST_CLICK_WAIT_S` puis re-vérifie : la
    case a disparu du nouveau screenshot -> résolu (`True`) ; toujours
    présente -> pas résolu (`False`, logué en warning dans `console`).
    `turnstile_solved` reflète donc la réalité, jamais un optimiste `True` non
    vérifié (3e cause corrigée par le plan).

    Ne journalise jamais d'URL/secret : uniquement des coordonnées px et un
    booléen.

    **Gating (phase3f-F1a)** : avant tout screenshot/detect/clic, POLL
    l'indicateur DOM `_CF_INDICATOR_JS` (booléen, `page.evaluate`) sur une
    courte fenêtre bornée — l'injection Cloudflare est ASYNCHRONE (un site protege par Turnstile),
    donc un check one-shot juste après `goto` la manquerait. Absent après
    toute la fenêtre -> `return False` (0 screenshot, 0 detect, 0 clic) : une
    page sans Turnstile ne paie plus les ~4s de screenshots+opencv de la
    boucle de retry, juste des `evaluate` légers. Présent (même tardivement)
    -> la boucle de retry vision + solve ci-dessous s'exécute exactement comme
    avant."""
    if not await _challenge_present(page):
        return None  # AUCUN challenge CF -> tri-état N.A. (pas un « non passé »)

    det = None
    for attempt in range(_TURNSTILE_RETRY_ATTEMPTS):
        png = await page.screenshot(full_page=False)
        det = vision_mod.detect(vision_mod.png_to_bgr(png), strategy="turnstile")
        if det is not None:
            break
        if attempt < _TURNSTILE_RETRY_ATTEMPTS - 1:
            await asyncio.sleep(_TURNSTILE_RETRY_INTERVAL_S)

    if det is None:
        # Indicateur CF présent mais widget non localisé par la vision : il Y A
        # un challenge, non résolu -> False (« non passé » honnête), pas None.
        return False

    off = await page.evaluate(
        "() => ({x: window.mozInnerScreenX, y: window.mozInnerScreenY, "
        "d: window.devicePixelRatio || 1})"
    )
    sx, sy = vision_mod.image_to_screen((det[0], det[1]), off["x"], off["y"], off["d"])
    log.info("turnstile detected img=(%d,%d) screen=(%d,%d)", det[0], det[1], sx, sy)
    await vision_mod.human_click_xdotool(sx, sy)

    await asyncio.sleep(_TURNSTILE_POST_CLICK_WAIT_S)
    png1 = await page.screenshot(full_page=False)
    screenshots.append((next_index, "post-turnstile", png1))

    still_there = vision_mod.detect(vision_mod.png_to_bgr(png1), strategy="turnstile") is not None
    solved = not still_there
    log.info("turnstile solved=%s", solved)
    if not solved:
        console.append({"level": "warning", "text": "turnstile: non résolu"})
    return solved


async def _goto_with_fallback(page: Any, url: str, timeout_ms: int, console: list[dict],
                              certificates: Optional[RefusedCertificates] = None) -> None:
    """Navigue `page` vers `url` ; si CETTE PREMIÈRE tentative lève ET que le
    schéma est `https`, retente UNE SEULE fois avec le même hôte/chemin/query
    en `http://` (jamais de boucle : au plus un fallback). Journalise l'échec
    initial (`console` "error", comme avant — inchangé) puis, si le fallback
    réussit, un `console` "warning" `scheme-fallback https->http` (jamais
    l'URL en clair). Un `goto` déjà en `http` qui échoue n'a PAS de fallback
    (il n'y a pas de schéma plus permissif à essayer).

    Factorisé entre `capture_url` (chemin 3a) et `capture_scripted` (chemin
    3c) : même politique de résilience réseau, une seule implémentation.
    Pas de valeur de retour : `page` porte déjà l'état de navigation (succès
    ou dernier échec) que les appelants lisent ensuite via `page.url` /
    `page.content()` / `page.title()`, exactement comme avant l'introduction
    du fallback.

    Un certificat refusé n'a pas de repli en `http` : la page qu'on y trouverait n'est pas celle
    du lien, et un site n'aurait qu'à l'y faire anodine. Un `https` qui échoue autrement ne s'ouvre
    pour personne : on lit la page en `http`, en disant que ce n'est pas celle du lien."""
    async def refused(exc: Exception) -> bool:
        return certificates is not None and await certificates.opens_after(exc, timeout_ms / 1000) is not None

    why: Optional[str] = None
    try:
        await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        return
    except Exception as exc:
        if any(mark in str(exc) for mark in GOTO_LEFT_THE_PAGE):
            return
        console.append({"level": "error", "text": f"goto: {type(exc).__name__}"})
        if await refused(exc):
            return
        if urlsplit(url).scheme.lower() != "https":
            return
        if certificates is not None:
            why = await certificates.https_failure(exc)

    def note(opened: bool) -> None:
        if certificates is not None and why is not None:
            certificates.read_in_http(url, why, opened)

    parts = urlsplit(url)
    fallback_url = urlunsplit(("http", parts.netloc, parts.path, parts.query, parts.fragment))

    try:
        await page.goto(fallback_url, wait_until="domcontentloaded", timeout=timeout_ms)
    except Exception as exc:
        console.append({"level": "error", "text": f"goto: {type(exc).__name__}"})
        if not await refused(exc):
            note(opened=any(mark in str(exc) for mark in GOTO_LEFT_THE_PAGE))        # un fichier livré
        return

    console.append({"level": "warning", "text": "scheme-fallback https->http"})
    note(opened=True)


async def _open_page(page: Any, url: str, timeout_ms: int, console: list[dict],
                     contacts: ContactedHosts, certificates: Optional[RefusedCertificates] = None) -> None:
    """`_goto_with_fallback`, sauf si le filtre est tombé avant toute sortie, ou s'il n'a plus
    de DNS : la page affichée serait celle du navigateur, et la juger mentirait sur le site."""
    await _goto_with_fallback(page, url, timeout_ms, console, certificates)
    if contacts.cut_off:
        raise FilterUnreachable("filtre de sortie perdu avant l'ouverture de la page")
    if contacts.without_dns:
        raise DnsUnreachable("DNS injoignable à l'ouverture de la page")


async def _is_lost(page: Any, unread: bool) -> bool:
    """La page a-t-elle disparu : navigateur ou onglet mort, ou `window.close()` ? La mort du
    pilote Playwright, elle, ne se découvre qu'en l'interrogeant."""
    if page.is_closed():
        return True
    if not unread:
        return False
    try:
        await asyncio.wait_for(page.evaluate("0"), _ANSWER_TIMEOUT_S)
    except asyncio.TimeoutError:                 # figée, donc vivante
        return False
    except Exception as exc:  # noqa: BLE001 - le type ne distingue pas les causes
        return page.is_closed() or "onnection closed" in str(exc)
    return False


_MISSING: dict[Incomplete, str] = {
    "browser_failed": "navigateur arrêté ou page fermée pendant la capture",
    "no_egress": "filtre de sortie perdu pendant la capture",
    "no_dns": "DNS injoignable pendant la capture",
    "page_unreadable": "page figée, document final illisible",
}


def _what_is_missing(capture: NetworkCapture, contacts: ContactedHosts, lost: bool,
                     unread: bool) -> Optional[Incomplete]:
    """Capture interrompue EN COURS de route : on garde ce qu'on a vu, sans le dire complet.
    En faire un échec laisserait une page tuer son navigateur, ou saturer le filtre, pour
    effacer ses traces. Rien vu du tout : `BrowserFailed`."""
    cause: Optional[Incomplete] = ("browser_failed" if lost else "no_egress" if contacts.filter_lost
                                   else "no_dns" if contacts.dns_lost else "page_unreadable" if unread else None)
    if lost and not any(entry.get("status") for entry in capture.network):
        raise BrowserFailed("navigateur arrêté avant toute réponse du site")
    if cause:
        capture.console.append({"level": "error", "text": f"{_MISSING[cause]} : résultat incomplet"})
    return cause


# Budget de finalisation DOM (phase3f-F1c) : appliqué UNIQUEMENT au chemin
# scripté (`capture_scripted`), dont `page` peut être dans un état dégradé
# après un `run_steps` bancal (cf. commentaire au point d'appel). Court
# (15s) car résiduel : il mord sur la marge de `sandbox`, pas sur le
# budget `SCRIPTED_EXEC_TIMEOUT_S` (déjà épuisé à ce stade dans le cas visé).
_DOM_FINALIZE_TIMEOUT_S = 15


async def _capture_dom(page: Any, url: str) -> tuple[bytes, str, str]:
    """Extraction DOM finale — factorisée entre `capture_url` (3a) et
    `capture_scripted` (3c) : avant (phase3f-F1), ces deux fonctions
    dupliquaient ~5 lignes identiques (`page.content()`/`title()`/`url` sous
    try/except) — un risque de dérive relevé en revue. Une seule
    implémentation désormais.

    Ne lève JAMAIS : toute exception (driver Camoufox mort, page hostile) est
    absorbée ici, loguée (avec le contexte `url` forensique), et remplacée par
    dom/title vides — même politique d'erreur qu'avant le factoring (résultat
    partiel plutôt qu'un crash qui priverait le broker de tout résultat).
    `final_url` retombe sur `url` (l'URL cible), PAS sur `""` : avant le
    refactor les appelants prédéclaraient `final_url = url` et ne l'écrasaient
    qu'en cas de succès -> même comportement ici."""
    try:
        dom_html, final_url = await read_page(page)
        title = await page.title()
        return dom_html.encode(), title, final_url
    except Exception as exc:
        log.warning("url=%s dom capture failed err=%s", url, type(exc).__name__)
        return b"", "", url


class _Openings:
    """Ce que la page affiche avant la dernière lecture : elle peut l'effacer, ou partir ailleurs.

    Une lecture lancée attend aussi longtemps qu'il faut, pendant que la capture avance. Si le
    document disparaît sans avoir répondu, il MANQUE : tant qu'un départ est en cours,
    Chromium suspend toute lecture d'une page qui, elle, reste affichée et utilisable. Un
    serveur d'arrivée lent suffisait à cacher un faux formulaire."""

    def __init__(self, page: Any, url: str, console: list[dict], engine: str):
        self._page, self._url, self._console, self._engine = page, url, console, engine
        self._read: list[Opening] = []
        self._tasks: list[asyncio.Task] = []
        self._moved, self._closed = asyncio.Event(), asyncio.Event()
        self._watching: Optional[asyncio.Task] = None
        self._kept = 0
        self._leaving: set[Any] = set()     # départs demandés, sans réponse
        self._departures = 0
        page.on("framenavigated", self._on_navigated)
        page.on("request", self._on_request)
        page.on("response", lambda response: self._leaving.discard(response.request))
        page.on("requestfailed", lambda request: self._leaving.discard(request))

    def _on_navigated(self, frame: Any) -> None:
        if frame == getattr(self._page, "main_frame", None):
            self._moved.set()

    def _on_request(self, request: Any) -> None:
        if is_main_frame_navigation(self._page, request):
            self._leaving.add(request)
            self._departures += 1

    def departures(self) -> tuple[bool, int]:
        return bool(self._leaving), self._departures

    async def _pause(self, seconds: float) -> None:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(self._closed.wait(), seconds)

    def _missed(self) -> Opening:
        self._read.append(Opening((b"", "", self._url)))
        return self._read[-1]

    def read(self, timeout: float, passing: bool = False) -> asyncio.Task:
        opening = self._missed()            # jusqu'à preuve du contraire
        opening.passing = passing
        self._tasks.append(asyncio.create_task(self._fill(opening, timeout)))
        return self._tasks[-1]

    async def _fill(self, opening: Opening, timeout: float) -> None:
        """Le changement de document coupe une lecture en cours : on relit celui d'arrivée.
        L'identité se prend APRÈS la lecture (et AVANT la dernière de la capture) : prise entre
        deux pages, elle les confond au lieu de les séparer à tort."""
        until = time.monotonic() + timeout
        for _ in range(_MAX_REREADS):
            asked, held, departures = time.monotonic(), bool(self._leaving), self._departures
            opening.document = await bounded_dom(self._page, self._url, self._console, max(0.1, until - asked))
            waited = time.monotonic() - asked > _DISPLAYED_S
            if opening.document[0]:
                if waited and (held or departures != self._departures):
                    self._missed()          # départ sans suite (204) : la page a pu tout effacer avant
                self._kept += len(opening.document[0])
                if self._kept > _MAX_OPENINGS_BYTES:
                    opening.document = (b"", *opening.document[1:])
                    return
                if not opening.passing:
                    opening.id = await document_id(self._page, self._engine)
                return
            if self._closed.is_set() or self._page.is_closed() or time.monotonic() + _REREAD_S >= until:
                return
            if waited:
                self._missed()
            await self._pause(_REREAD_S)

    def watch(self, timeout: float) -> None:
        """Lit aussi, une fois, chaque document resté affiché, dès l'ouverture : un script lent
        à venir la fait durer, et peut tout effacer avant qu'elle soit finie."""
        self._watching = asyncio.create_task(self._watch(timeout))

    async def _watch(self, timeout: float) -> None:
        for _ in range(_MAX_OPENINGS):
            await self._moved.wait()
            self._moved.clear()
            # Délai fixe : relancé à chaque changement d'adresse, une page le repousserait sans fin.
            await self._pause(_DISPLAYED_S)
            self.read(timeout, passing=True)
        await self._moved.wait()
        self._missed()                      # la suite n'a pas été lue

    def stop_watching(self) -> None:
        if self._watching:
            self._watching.cancel()

    async def documents(self, timeout: float) -> list[Opening]:
        """À la fin de l'observation : plus rien n'est lu ensuite."""
        self.stop_watching()
        if self._tasks:
            await asyncio.wait(self._tasks, timeout=timeout)
        return self._read

    def close(self) -> None:
        self._closed.set()
        self.stop_watching()
        for task in self._tasks:
            task.cancel()


async def bounded_dom(page: Any, url: str, console: list[dict],
                       timeout: Optional[float] = None) -> tuple[bytes, str, str]:
    """`_capture_dom` en temps borné, pour les deux chemins : une page peut retenir
    `content()` indéfiniment (boucle synchrone), et le broker tuerait le conteneur
    avec tout ce qu'on a déjà vu d'elle."""
    timeout = _DOM_FINALIZE_TIMEOUT_S if timeout is None else timeout
    try:
        return await asyncio.wait_for(_capture_dom(page, url), timeout=timeout)
    except asyncio.TimeoutError:
        log.warning("url=%s dom capture timed out after %.0fs", url, timeout)
        console.append({"level": "warning", "text": f"dom capture: timeout après {timeout:.0f}s"})
        return b"", "", url


# Options de lancement communes Camoufox (3a et 3c) : navigateur headed
# (Xvfb), anti-detect, curseur humanisé. Factorisées ici (une seule fois),
# le `proxy` egress guard y est mergé conditionnellement par
# `_camoufox_session` ci-dessous.
#
# WebRTC OFF : le garde egress est un proxy TCP HTTP/CONNECT ;
# le moteur ICE/STUN de Firefox (WebRTC) sort en UDP DIRECT, HORS proxy — une
# page hostile pourrait donc joindre une IP interne via
# `new RTCPeerConnection({iceServers:[{urls:"stun:169.254.169.254:3478"}]})`,
# contournant totalement le garde. On désactive WebRTC via la préférence
# Firefox `media.peerconnection.enabled=false` (passée en `firefox_user_prefs`,
# que Camoufox merge tel quel dans `playwright.firefox.launch`, cf.
# camoufox.utils.launch_options) : `RTCPeerConnection` devient alors
# indisponible dans la page -> vecteur UDP fermé. (Équivaut au paramètre
# `block_webrtc=True` de Camoufox, qui pose exactement cette même pref ; on
# passe la pref explicitement pour rendre l'intention et le test unitaire
# lisibles.) Vérifié empiriquement : Turnstile reste résolu sur un site protégé et
# `typeof RTCPeerConnection === "undefined"` dans le DOM capturé (cf.
# tests/test_egress_integration.py).
# Kwargs de lancement Camoufox : factorisés dans engine.egress_policy (source
# unique, partagée avec le tier interactif). Conservé comme constante module pour
# compat (tests + lisibilité) ; le `proxy` egress est mergé par `_camoufox_session`.
_CAMOUFOX_LAUNCH_KWARGS: dict[str, Any] = hardened_launch_kwargs()


@contextlib.asynccontextmanager
async def _camoufox_session() -> AsyncIterator[Any]:
    """Lance Camoufox (headed, anti-detect) routé — quand
    `ocular_settings.egress_guard_enabled()` est vrai (défaut) — à travers
    un `engine.egress_guard.EgressGuard` local, factorisé entre `capture_url`
    (3a) et `capture_scripted` (3c) : même pilotage réseau, une seule
    implémentation (DRY, cf. plan 3g Task G2).

    **Voie proxy retenue (vérifiée empiriquement)** : `AsyncCamoufox` déroule
    ses `**launch_options` directement dans `playwright.firefox.launch(...)`
    (cf. camoufox.utils.launch_options / camoufox.async_api.AsyncNewBrowser)
    — le paramètre `proxy` est donc le `ProxySettings` STANDARD de Playwright
    (`{"server": "http://host:port"}`), pas un hack `firefox_user_prefs`.
    C'est la voie utilisée ici : `proxy={"server": f"http://127.0.0.1:{port}"}`.

    **Fail-safe (décision tranchée)** : si le garde ne démarre pas
    (`guard.start()` lève), l'exception REMONTE — on ne bascule JAMAIS sur un
    lancement Camoufox sans proxy (ce serait un fetch direct non filtré,
    silencieusement moins sûr que ce que `egress_guard_enabled()` a demandé).
    Les appelants (`capture_url`/`capture_scripted`, via `main()`) traitent
    déjà toute exception de ce type comme un échec (code de sortie, aucun
    résultat) — pas de crash silencieux, pas de bypass silencieux.

    Le garde est arrêté en `finally`, que la session Camoufox se termine
    normalement ou lève."""
    # Politique egress (garde / strict / warning) factorisée dans engine
    # (source unique, partagée avec le tier interactif). Décidée AVANT l'import
    # Camoufox pour que le refus fail-closed soit immédiat.
    launch_kwargs = hardened_launch_kwargs()
    guard, proxy_kwargs = await maybe_start_egress_guard()
    launch_kwargs.update(proxy_kwargs)
    # Sans clic, Firefox bloque `window.open` et la page ouvre dans le vide : on
    # laisse faire pour VOIR la popup (bornées par `observe.MAX_POPUPS`). Tier
    # batch seulement : en interactif, l'analyste subirait les fenêtres.
    launch_kwargs["firefox_user_prefs"]["dom.disable_open_during_load"] = False
    journal = RequestJournal()
    launch_kwargs["env"] = journal.env()

    try:
        # import DANS le try : s'il lève (camoufox absent/cassé), le `finally`
        # stoppe quand même le garde déjà démarré (pas de socket fuité).
        from camoufox.async_api import AsyncCamoufox
        async with AsyncCamoufox(**launch_kwargs) as browser:
            routed = RoutedBrowser(browser, guard, journal=journal)
            try:
                yield routed
            finally:
                await routed.stop()
    finally:
        journal.close()
        if guard is not None:
            await guard.stop()


_Capture = tuple[OcularResult, dict[str, bytes]]


async def _in_own_browser(work: Callable[[Any], Awaitable[_Capture]]) -> _Capture:
    """`work(navigateur)`. Un navigateur mort peut échouer à se FERMER : ce qu'il a déjà
    rendu n'est pas perdu pour autant."""
    done: Optional[_Capture] = None
    try:
        async with _camoufox_session() as browser:
            done = await work(browser)
    except Exception as exc:  # noqa: BLE001 - relancée si elle a coûté le résultat
        if done is None:
            raise
        log.warning("browser close failed err=%s", type(exc).__name__)
    return done


async def capture_url(url: str, timeout_ms: int = 45000) -> _Capture:
    """Capture dans un navigateur À ELLE : lancé pour cette URL, jeté après."""
    started = time.monotonic()
    return await _in_own_browser(lambda browser: _capture_in(browser, url, started, timeout_ms))


class NeedsOwnBrowser(Exception):
    """La page ne peut pas être capturée dans un navigateur partagé."""


async def _capture_in(browser: Any, url: str, started: float, timeout_ms: int = 45000,
                      shared: bool = False, engine: Engine = "camoufox") -> _Capture:
    """Pilote Camoufox (anti-detect Firefox headed, Xvfb) : navigue vers `url`,
    tente de résoudre un Turnstile interactif via la vision (template matching)
    + clic OS xdotool (cf. runner_recon/vision.py, porté d'un socle
    d'automatisation navigateur interne), observe la page, capture
    screenshots/réseau/DOM, puis délègue l'assemblage à `build_result`.

    `shared` : d'autres pages sont ouvertes dans ce navigateur. Un challenge y
    lève `NeedsOwnBrowser` — sa résolution clique À L'ÉCRAN, où les fenêtres se
    recouvrent : le clic irait à une autre page. Une page perdue ou illisible le lève
    aussi : la faute est peut-être celle d'une voisine."""
    capture = NetworkCapture()
    screenshots: list[tuple[int, str, bytes]] = []
    turnstile_solved = None   # tri-état : None = aucun challenge (défaut), True/False sinon

    contacts = ContactedHosts()
    page = await browser.new_page(contacts)
    openings = _Openings(page, url, capture.console, engine)
    observer = PageObserver(capture, pierce=engine == "chromium")
    forms = FormWatch(engine, lambda: [page, *observer.popups], openings.departures)
    certificates = RefusedCertificates(page, capture.console, engine, alone=not shared)
    try:
        observer.attach(page)

        openings.watch(_CAPTURE_BUDGET_S)
        await forms.start()
        asked = time.monotonic()
        await _open_page(page, url, timeout_ms, capture.console, contacts, certificates)
        loaded = time.monotonic()

        # UNE échéance pour tout ce qui suit : le broker tue le conteneur à 90 s,
        # et le résultat avec. Une page lente est observée moins longtemps, pas
        # perdue ; une page qui fait traîner une étape n'en paie pas une seconde.
        def left(reserve: float = 0.0) -> float:
            return max(1.0, started + _CAPTURE_BUDGET_S - reserve - time.monotonic())

        async def read_now() -> None:
            await asyncio.wait([openings.read(left(_AFTER_OBSERVATION_S))],
                               timeout=min(_FIRST_DOM_TIMEOUT_S, left(_AFTER_OBSERVATION_S)))
        # Figée tout ce temps, à l'ouverture ou juste après : personne n'a vu ce qu'elle montrait.
        opening_seen = loaded - asked < _FIRST_SCREENSHOT_TIMEOUT_S

        try:
            png0 = await page.screenshot(full_page=False, timeout=1000 * min(
                _FIRST_SCREENSHOT_TIMEOUT_S, left(_AFTER_OBSERVATION_S)))
            screenshots.append((0, "initial", png0))
        except Exception as exc:  # noqa: BLE001 - page morte ou figée : le trafic reste
            if shared:
                raise
            capture.console.append({"level": "warning", "text": f"écran initial: {type(exc).__name__}"})
            opening_seen = False
        await read_now()

        # Turnstile : détection vision (template matching, retry le temps du
        # rendu async du widget) + mapping viewport->écran + clic OS xdotool +
        # vérif post-clic (cf. solve_turnstile, cause racine détaillée là-bas).
        try:
            if shared:
                if await asyncio.wait_for(_challenge_present(page), _TURNSTILE_TIMEOUT_S):
                    raise NeedsOwnBrowser(url)
            else:
                import vision  # copié dans runner_recon/, sur le PYTHONPATH du conteneur
                turnstile_solved = await asyncio.wait_for(
                    solve_turnstile(page, screenshots, capture.console, vision, next_index=len(screenshots)),
                    min(_TURNSTILE_TIMEOUT_S, left(_AFTER_OBSERVATION_S)))
                if turnstile_solved:
                    await read_now()        # en plus : un kit peut poser un vrai challenge sur son formulaire
        except NeedsOwnBrowser:
            raise
        except Exception as exc:
            capture.console.append({"level": "warning", "text": f"turnstile: {type(exc).__name__}"})

        # Un challenge résolu amène une AUTRE page : l'observation repart de zéro.
        # Le temps passé à en chercher un compte, mais pas au-delà de sa durée normale :
        # une page qui gèle son script pendant ce temps n'a rien montré.
        since = max(loaded, time.monotonic() - _CF_SEARCH_S) if turnstile_solved is None else None
        spent = time.monotonic() - since if since is not None else 0.0
        low, high = capture_observe_seconds()
        for _ in range(_MAX_ARRIVALS):
            if page.is_closed():
                break
            await observer.settle(min(low, spent + left(_AFTER_OBSERVATION_S)),
                                  min(high, spent + left(_AFTER_OBSERVATION_S)),
                                  expects_redirect=lambda: announces_redirect(page), since=since)
            if not await certificates.pass_through(left(_AFTER_OBSERVATION_S), observer.popups):
                break
            since, spent = None, 0.0        # autre page : observée à son tour
            await read_now()
        if shared and engine == "camoufox" and certificates.refused:
            raise NeedsOwnBrowser(url)

        await forms.stop()
        opened = await openings.documents(min(_FIRST_DOM_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
        last_id = await document_id(page, engine)
        last = await bounded_dom(
            page, url, capture.console, min(_DOM_FINALIZE_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
        unread = not last[0]
        dom_html, title, final_url = shown = last if not unread else next(
            (o.document for o in reversed(opened) if o.document[0]), last)
        browser_error, error = await asyncio.gather(is_browser_error_page(page, _ANSWER_TIMEOUT_S),
                                                    error_page(page, _ANSWER_TIMEOUT_S))
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(final_screenshots(page, observer, screenshots),
                                   min(2 * _SCREENSHOT_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
        logo = await shown_logo(page, min(LOOK_S, left(_FINISH_TIMEOUT_S)))
        observed = with_earlier(await observer.finish(min(_FINISH_TIMEOUT_S, left())), opened, shown, last_id)
        observed = with_passing(observed, forms, shown, last_id, observer.closed_roots)
        if not opening_seen:
            observed = with_missing(observed)
        if not await list_unreported(capture, contacts):
            observed = with_missing(observed)
        lost = await _is_lost(page, unread)
        if shared and (lost or unread):
            raise NeedsOwnBrowser(url)
        incomplete = _what_is_missing(capture, contacts, lost, unread)
        observed = with_departures(observed, capture)._replace(refused=(*certificates.findings, *error), logo=logo)
        unseen = contacts.absent_from(capture.network)
        capture.over = True
        if not unread:
            observed = with_tried(observed, await try_forms(page, observer.popups, contacts.cut, min(TRIAL_S, left()),
                                                             before(capture), contacts.journal))
    finally:
        openings.close()
        await forms.stop()
        if shared:
            # Ferme le CONTEXTE (cookies, stockage, popups), pas seulement la page.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(page.context.close(), 5)

    # Hors de la boucle : l'analyse d'une page fabriquée pour être lente dure des secondes,
    # pendant lesquelles les autres pages du lot ne répondraient plus à temps.
    return await asyncio.to_thread(
        build_result, url, screenshots, capture.network, capture.console, dom_html, title,
        final_url, turnstile_solved, truncation=with_dropped(capture.truncation(), contacts.dropped),
        redirect_chain=capture.redirect_chain(), observed=observed, browser_error=browser_error,
        unseen_hosts=unseen, incomplete=incomplete, engine=engine, received=capture.received.kept(),
    )


async def capture_batch(jobs: list[dict[str, str]], emit: Any,
                        session: Optional[Callable[[], Any]] = None, engine: Engine = "camoufox") -> None:
    """Captures de plusieurs URL dans UN navigateur, chacune dans son contexte.

    `emit(job_id, résultat, blobs)` est appelé dès qu'une capture aboutit. Un job
    qui échoue, ou qui exige son propre navigateur, n'est PAS émis : le broker le
    rejoue seul. Un résultat d'erreur ici mentirait — la panne peut venir d'une
    autre page du lot."""
    started = time.monotonic()
    async with (session or _camoufox_session)() as browser:
        async def one(job: dict[str, str]) -> None:
            try:
                result, blobs = await _capture_in(browser, job["url"], started, shared=True, engine=engine)
            except Exception as exc:  # noqa: BLE001 - rejoué seul par le broker
                log.warning("job_id=%s shared capture abandoned err=%s", job["job_id"], type(exc).__name__)
                return
            emit(job["job_id"], result, blobs)
        await asyncio.gather(*(one(job) for job in jobs))


# Compte à rebours vers une autre page. `location` seul ne suffit pas (il est dans
# la moitié des gestionnaires de clic) : il faut aussi une minuterie. Une
# redirection cachée dans un script externe ou obfusqué échappe à ce test ; c'est
# le minimum d'observation qui la rattrape.
_META_REFRESH_RE = re.compile(r"http-equiv=[\"']?refresh", re.IGNORECASE)
_TIMER_RE = re.compile(r"set(?:Timeout|Interval)\(")
_LEAVES_RE = re.compile(r"location(?:\.href)?[ ]{0,8}=[^=]|location\.(?:replace|assign)\(")


async def announces_redirect(page: Any) -> bool:
    """La page porte-t-elle une redirection qui n'a pas encore eu lieu ?"""
    try:
        html = await page.content()
    except Exception:  # noqa: BLE001 - page en cours de navigation : elle bouge, justement
        return True
    return bool(_META_REFRESH_RE.search(html)
                or (_TIMER_RE.search(html) and _LEAVES_RE.search(html)))


async def final_screenshots(page: Any, observer: PageObserver,
                             screenshots: list[tuple[int, str, bytes]]) -> None:
    """L'état APRÈS observation, s'il diffère de l'état initial (faux login affiché
    par une redirection tardive), et les premières popups."""
    for phase, target in [("final", page), *(("popup", p) for p in observer.popups[:2])]:
        with contextlib.suppress(Exception):
            png = await target.screenshot(full_page=False, timeout=_SCREENSHOT_TIMEOUT_S * 1000)
            if all(png != known for _, _, known in screenshots):
                screenshots.append((len(screenshots), phase, png))


async def capture_scripted(
    url: str, steps: list, timeout_ms: int = 45000
) -> _Capture:
    """Mode scripté (3c) : rejoue `steps` sur `url` (même pilotage Camoufox
    headed que `capture_url`, NetworkCapture armé de la même façon) pour
    révéler les appels réseau post-interaction (ex. un `fetch` déclenché par
    un clic). Assemble l'`OcularResult` via `ResultBuilder`/`DynamicStep`
    déjà existants — aucune nouvelle structure de résultat.

    DÉCISION D'ARCHI (tranchée) : `url` (top-level) N'EST PAS re-SSRF-validée
    ici. Source unique de validation SSRF pour l'URL de soumission :
    `engine.ssrf.validate_capture_url`, appelée côté web à la soumission du
    job (Task 5 du plan 3c) — ce runner ne reçoit `url` QUE via le broker de
    confiance (jamais d'entrée utilisateur directe sur ce process). En
    revanche `validate_steps(steps)` ci-dessous SSRF-valide bien CHAQUE step
    `goto` (la seule navigation réellement pilotée par l'utilisateur dans le
    DSL) — défense en profondeur, pas duplication de la validation `url`. Ce
    choix est aussi ce qui permet à la fixture d'intégration privée (réseau
    docker dédié, IP non routable publiquement) de fonctionner : re-valider
    `url` la rejetterait à tort alors qu'elle vient déjà d'une source de
    confiance.
    """
    # défense en profondeur AVANT tout lancement navigateur : des steps
    # invalides (verbe hors allowlist, `goto` SSRF, bornes) lèvent ici, sans
    # payer le coût d'un démarrage Camoufox — et l'exception remonte à `main()`
    # qui émet quand même un wrapper valide (chemin résilient).
    # Sans réseau, ce conteneur ne résout aucun nom : le filtre extérieur le fait, et
    # refuse, à la connexion.
    validated_steps = validate_steps(steps, resolve=not egress_socket())  # cf. docstring (SSRF des `goto`)
    # Budget wall-clock TOTAL démarré ICI (avant le lancement Camoufox, qui a
    # lui-même un coût non négligeable) -> `run_steps` reçoit un `deadline`
    # absolu et coupe la séquence net (résultat partiel) avant que le broker
    # ne tue le conteneur (cf. SCRIPTED_EXEC_TIMEOUT_S ci-dessus).
    deadline = _scripted_deadline()

    capture = NetworkCapture()
    builder = ResultBuilder()
    # refs des screenshots `capture` empilées DANS L'ORDRE des appels (une par
    # step `capture`) — association par ordre, pas par label (cf.
    # journal_to_dynamic_steps).
    capture_refs: list[str] = []
    shot_idx = 0
    turnstile_solved = None   # tri-état : None = aucun challenge (défaut), True/False sinon
    page = None  # affecté dans `play` ci-dessous, capturé par le closure

    async def screenshot_cb(label: str, *, selector: str | None = None, full_page: bool = False) -> None:
        nonlocal shot_idx
        # `selector` -> capture de RÉGION (élément) ; `full_page` -> page entière ;
        # sinon viewport visible (défaut). selector/full_page validés+exclusifs
        # côté engine.steps ; ici on exécute simplement le mode demandé.
        if selector:
            png = await page.locator(selector).first.screenshot()
        else:
            if full_page:
                # Déclenche le lazy-loading (images/div/scripts liés au scroll,
                # IntersectionObserver…) : sans ce parcours, une capture full-page
                # rate les éléments jamais entrés dans le viewport. JS FIXE.
                await _scroll_to_load(page)
            png = await page.screenshot(full_page=full_page)
        ref = builder.add_screenshot(shot_idx, label, png)
        capture_refs.append(ref)
        shot_idx += 1

    contacts = ContactedHosts()

    async def play(browser: Any) -> _Capture:
        nonlocal page, turnstile_solved
        page = await browser.new_page(contacts)
        observer = PageObserver(capture)
        observer.attach(page)

        openings = _Openings(page, url, capture.console, "camoufox")
        openings.watch(_FIRST_DOM_TIMEOUT_S)
        forms = FormWatch("camoufox", lambda: [page, *observer.popups], typed=True)
        await forms.start()
        certificates = RefusedCertificates(page, capture.console)
        await _open_page(page, url, timeout_ms, capture.console, contacts, certificates)
        await openings.read(_FIRST_DOM_TIMEOUT_S)

        # Turnstile AVANT de rejouer les steps : sinon le script (sleep/click/
        # full_page/selecteur…) s'exécute sur la page de CHALLENGE Cloudflare et
        # non sur le contenu réel -> capture « turnstile non passé ». Même
        # mécanique que capture_url (gating indicateur CF + vision + clic OS).
        #
        # IMPORTANT : en mode scripté, l'analyste contrôle EXACTEMENT les captures
        # via le DSL (`capture` full_page / région / après-clic). On NE conserve
        # donc PAS le screenshot post-turnstile dans le résultat — seules les
        # captures explicitement demandées apparaissent (pas de capture auto
        # parasite). `ts_shots` est jeté (solve_turnstile exige une liste ; le
        # Turnstile est bien résolu, juste sans screenshot ajouté au résultat).
        ts_shots: list[tuple[int, str, bytes]] = []
        try:
            import vision  # copié dans runner_recon/, sur le PYTHONPATH du conteneur
            turnstile_solved = await asyncio.wait_for(
                solve_turnstile(page, ts_shots, capture.console, vision, next_index=0), _TURNSTILE_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001 - la résolution ne doit jamais casser le scripté
            capture.console.append({"level": "warning", "text": f"turnstile: {type(exc).__name__}"})

        # Chaîne figée AVANT les steps : les navigations qu'ils déclenchent
        # (`goto`, clic sur un lien) sont voulues par l'analyste, pas des
        # redirections de la cible.
        redirect_chain = capture.redirect_chain()
        await openings.read(_FIRST_DOM_TIMEOUT_S)
        openings.stop_watching()        # les pages suivantes sont celles que l'analyste demande
        journal = await run_steps(
            page, validated_steps, screenshot_cb=screenshot_cb, deadline=deadline,
            on_action=observer.note_action, certificates=certificates,
        )
        # Ce que le DERNIER step a déclenché (envoi, téléchargement) arrive après
        # lui. Court, et jamais au-delà du budget total des steps.
        left = max(0.0, deadline - time.monotonic())
        low, _high = capture_observe_seconds()
        await observer.settle(min(left, low, 2.0), min(left, low, 5.0))
        await certificates.pass_through(max(1.0, min(left, 10.0)), observer.popups)
        if journal and journal[-1].get("error") == "timeout budget":
            # Note console (pas une exception) : le résultat partiel (journal +
            # screenshots déjà pris) est quand même émis ci-dessous — jamais de
            # stdout vide sur dépassement de budget.
            capture.console.append({
                "level": "warning",
                "text": f"scripted execution: budget de {SCRIPTED_EXEC_TIMEOUT_S}s atteint, steps restants abandonnés",
            })

        # Finalisation sous timeout (phase3f-F1c) : après un `run_steps`
        # bancal (ex. step qui a lui-même timeout), `page` peut être dans un
        # état dégradé où `page.content()/title()` PEND indéfiniment (pas
        # d'exception, juste un blocage) — sans budget propre ici, ça peut
        # dépasser la marge broker et priver le broker de tout résultat
        # (stdout vide). `_capture_dom` a son propre budget court
        # (`_DOM_FINALIZE_TIMEOUT_S`) : sur dépassement, dom vide + warning
        # console, mais on continue jusqu'à `emit_wrapper` (résultat partiel
        # garanti, jamais de stdout vide).
        await forms.stop()
        last_id = await document_id(page, "camoufox")
        dom_html, title, final_url = last = await bounded_dom(page, url, capture.console)
        browser_error, error = await asyncio.gather(is_browser_error_page(page, _ANSWER_TIMEOUT_S),
                                                    error_page(page, _ANSWER_TIMEOUT_S))
        observed = with_earlier(await observer.finish(_FINISH_TIMEOUT_S),
                                await openings.documents(_ANSWER_TIMEOUT_S), last, last_id)
        observed = with_passing(observed, forms, last, last_id)
        if not await list_unreported(capture, contacts):
            observed = with_missing(observed)
        incomplete = _what_is_missing(capture, contacts, await _is_lost(page, not dom_html), not dom_html)
        observed = observed._replace(refused=(*certificates.findings, *error))

        builder.set_dom(dom_html)
        scan = scan_page(dom_html, observed, final_url)
        return builder.build(
            job_id="",
            profile="capture",
            target=url,
            input_hash=url_input_hash(url),
            verdict=page_verdict(dom_html, scan, observed, browser_error or incomplete is not None),
            dom_info=dom_info(dom_html, title, final_url, redirect_chain, observed),
            stealth=StealthInfo(engine="camoufox", turnstile_solved=turnstile_solved),
            static_findings=scan,
            network=capture.network,
            received=capture.received.kept(),
            console=capture.console,
            dynamic_steps=journal_to_dynamic_steps(journal, capture_refs),
            truncation=with_dropped(capture.truncation(), observed.dropped + contacts.dropped),
            downloads=observed.downloads,
            scripts=observed.scripts,
            unseen_hosts=contacts.absent_from(capture.network),
            incomplete=incomplete,
        )

    return await _in_own_browser(play)


def _read_stdin_payload() -> Optional[dict[str, Any]]:
    """Lit un éventuel job scripté JSON `{"url":..., "steps":[...]}` sur
    stdin. Retourne `None` si stdin est vide/absente/non-scripté — dans ce cas
    le chemin 3a (`--url`) prend le relais, STRICTEMENT inchangé (aucun step).

    `sys.stdin.isatty()` : en CLI interactive (terminal), `sys.stdin.read()`
    bloquerait sur EOF ; on saute donc la lecture et on bascule sur le chemin
    3a argparse. Le chemin de production (broker sans `-i`, stdin fermé) n'est
    pas un TTY -> lecture normale. La lecture reste protégée par `try/except`
    (isatty ET read) : certains contextes n'ont aucun stdin exploitable (ex.
    la capture par défaut de pytest hors `-s`) — ce n'est pas une erreur de
    payload, juste l'absence de stdin.

    LÈVE `ValueError` (anti double-fault) quand stdin porte CLAIREMENT un job
    scripté (dict avec les clés `url` ET `steps`) mais avec des TYPES
    invalides (`url` non-str, `steps` non-list) : si cette fonction RETOURNE un
    payload, `url` est TOUJOURS un str et `steps` une list."""
    try:
        if sys.stdin.isatty():
            return None
        raw = sys.stdin.read()
    except Exception:
        return None
    raw = raw.strip()
    if not raw:
        return None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict) or "url" not in payload or "steps" not in payload:
        return None
    # Dès ici stdin contient clairement un job scripté : valider les types
    # (voir docstring — garantie "url toujours str dans le chemin scripté").
    if not isinstance(payload["url"], str):
        raise ValueError("scripted payload: 'url' doit être une chaîne")
    if not isinstance(payload["steps"], list):
        raise ValueError("scripted payload: 'steps' doit être une liste")
    return payload


def _emit(url: str, capture: Callable[[], Awaitable[_Capture]]) -> int:
    """Joue `capture`, écrit son résultat, rend le code de sortie. Une panne n'écrit RIEN :
    elle ne dit rien du site, et le broker la rend en erreur au lieu d'un « unknown » qu'on
    prendrait pour un avis."""
    async def run() -> _Capture:
        return await capture()
    try:
        result, blobs = asyncio.run(run())
    except FilterUnreachable:
        log.error("url=%s egress filter unreachable", url)
        return EXIT_FILTER_UNREACHABLE
    except DnsUnreachable:
        log.error("url=%s dns unreachable", url)
        return EXIT_DNS_UNREACHABLE
    except StepValidationError as exc:
        log.error("url=%s invalid script err=%s", url, exc)
        return 1
    except Exception as exc:  # noqa: BLE001 - navigateur absent, mort, ou jamais ouvert
        log.error("url=%s capture failed err=%s %s", url, type(exc).__name__, str(exc)[:200])
        return EXIT_BROWSER_FAILED
    emit_wrapper(result, blobs)
    return 0


def main() -> int:
    """Code de sortie du conteneur."""
    ap = argparse.ArgumentParser()
    # --url reste l'entrée du chemin 3a (one-shot classique). En mode
    # scripté (3c) l'URL vient du JSON stdin {"url","steps"} (jamais d'un
    # argument CLI/env — pas de fuite dans `docker inspect`) : optionnel ici,
    # re-imposé plus bas seulement si aucun job scripté n'est reçu.
    ap.add_argument("--url", required=False, default=None)
    # Plusieurs URL dans un navigateur, `{"jobs": [{"job_id", "url"}]}` sur stdin.
    ap.add_argument("--batch", action="store_true")
    args = ap.parse_args()

    if args.batch:
        asyncio.run(capture_batch(json.load(sys.stdin)["jobs"], emit_job))
        return 0

    try:
        payload = _read_stdin_payload()
    except ValueError as exc:
        # Job scripté malformé : jamais de bascule à tort sur le chemin 3a.
        log.error("invalid script err=%s", exc)
        return 1

    if payload is not None:
        # `url` garanti str, `steps` garanti list par `_read_stdin_payload`.
        return _emit(payload["url"], lambda: capture_scripted(payload["url"], payload["steps"]))

    # Chemin 3a : sans job scripté sur stdin, --url reste requis.
    if args.url is None:
        ap.error("--url requis (aucun job scripté valide reçu sur stdin)")
    return _emit(args.url, lambda: capture_url(args.url))


def leave(code: int) -> None:
    """Sortie immédiate. Python attendrait sinon les threads encore
    occupés, et une page peut en laisser derrière elle (noms que le DNS ne résout
    jamais) : le conteneur dépasserait son échéance, résultat écrit mais perdu."""
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)


if __name__ == "__main__":
    leave(main())
