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
from typing import Any, AsyncIterator, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit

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
from engine.egress_policy import hardened_launch_kwargs, maybe_start_egress_guard  # noqa: E402
from engine.result import DomInfo, DynamicStep, OcularResult, StealthInfo, Truncation, Verdict  # noqa: E402
from engine.static import HtmlScan, extract_forms, extract_mailtos, scan_html  # noqa: E402
from engine.steps import validate_steps  # noqa: E402
from engine.urlnorm import url_input_hash  # noqa: E402
from engine.verdict import compute_capture_verdict  # noqa: E402
from engine.wrapper import NetworkCapture, ResultBuilder, emit_job, emit_wrapper  # noqa: E402
from ocular_settings import capture_observe_seconds, egress_socket  # noqa: E402
from runner_recon.observe import Observed, PageObserver  # noqa: E402
from runner_recon.steps_exec import run_steps  # noqa: E402

# Durée totale visée d'une capture one-shot, lancement compris, sous le timeout du
# broker (`sandbox/containers.py:TIMEOUTS`, 90 s), et la part que
# l'observation doit laisser à la suite : DOM, écrans, bilan.
_CAPTURE_BUDGET_S = 75.0
_AFTER_OBSERVATION_S = 30.0
_FINISH_TIMEOUT_S = 18.0         # un téléchargement en cours a 15 s
_SCREENSHOT_TIMEOUT_S = 5.0

_NOTHING_OBSERVED = Observed(downloads=[], scripts=[], popups=[], documents=[], dropped=0)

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


def _analyze(dom_html: bytes) -> HtmlScan:
    """Factorisé entre le chemin 3a (`build_result`) et le chemin scripté 3c
    (`capture_scripted`) — même calcul de findings statiques à partir du DOM
    capturé, une seule implémentation.

    Rend l'`HtmlScan` COMPLET (détections + part du document non balayée) et non
    la seule liste : c'est ce qui garantit que le marqueur de troncature suit les
    détections jusqu'au résultat, sans avoir à le rebrancher tier par tier."""
    return scan_html(dom_html.decode("utf-8", "replace")) if dom_html else HtmlScan([], 0)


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


def _dom_info(
    dom_html: bytes, title: str, final_url: str, redirect_chain: Optional[list[str]] = None,
    observed: Observed = _NOTHING_OBSERVED,
) -> DomInfo:
    """DomInfo enrichi des formulaires (action+méthode) et cibles mailto extraits
    du DOM (indicateurs d'exfiltration ; cf. static.extract_forms/extract_mailtos).
    Factorisé entre les deux chemins de capture (3a et scripté).

    Un formulaire trouvé dans une iframe, une popup ou un shadow DOM porte
    `source` ; il n'est pas répété s'il figure déjà dans le document principal
    (dont les scripts contiennent souvent le HTML qu'ils injectent)."""
    dom_str = dom_html.decode("utf-8", "replace") if dom_html else ""
    forms, mailtos = extract_forms(dom_str), extract_mailtos(dom_str)

    # Comparés par DESTINATION : `/p` dans la page et `/p` dans une iframe d'un
    # autre site ne partent pas au même endroit.
    def key_of(form: dict, base: str) -> tuple[str, str]:
        try:
            return urljoin(base, form["action"]), form["method"]
        except ValueError:
            return form["action"], form["method"]
    seen = {key_of(f, final_url) for f in forms}
    for source, html in observed.documents:
        base = source if source.startswith(("http://", "https://")) else final_url
        for form in extract_forms(html):
            key = key_of(form, base)
            if key not in seen:
                seen.add(key)
                forms.append({**form, "source": source})
        mailtos += [m for m in extract_mailtos(html) if m not in mailtos]
    return DomInfo(
        title=title, final_url=final_url, redirect_chain=redirect_chain or [],
        forms=forms, mailtos=mailtos, popups=observed.popups,
    )


def _scan_page(dom_html: bytes, documents: list[tuple[str, str]]) -> HtmlScan:
    """Balayage du document principal ET de ceux qu'il embarque ou ouvre. Chaque
    détection secondaire NOMME son document : le verdict ne corrobore qu'à
    l'intérieur d'un même document (cf. `engine.verdict.compute_capture_verdict`)."""
    main = _analyze(dom_html)
    findings, dropped = list(main.findings), main.chars_dropped
    for source, html in documents:
        scan = scan_html(html)
        findings += [f.model_copy(update={"source": source}) for f in scan.findings]
        dropped += scan.chars_dropped
    return HtmlScan(findings, dropped)


def _verdict(dom_html: bytes, scan: HtmlScan, observed: Observed, browser_error: bool = False) -> Verdict:
    """Jamais `benign` si le document PRINCIPAL n'a pas été lu : navigateur mort,
    connexion refusée, page qui retient sa propre lecture, URL qui livre un
    fichier. Sans cela, faire ÉCHOUER la capture suffisait à passer — ou ouvrir
    une popup anodine à côté. Ce qui a été vu ailleurs garde son poids."""
    verdict = compute_capture_verdict(scan.findings, observed.downloads)
    unread = not _EMPTY_DOCUMENT_RE.sub("", dom_html.decode("utf-8", "replace")).strip()
    return "unknown" if (unread or browser_error) and verdict == "benign" else verdict


# Ce que `content()` rend d'un `about:blank`.
_EMPTY_DOCUMENT_RE = re.compile(r"</?(?:html|head|body)>|<!doctype html>", re.IGNORECASE)


def _with_dropped(truncation: Optional[Truncation], dropped: int) -> Truncation:
    base = truncation or Truncation()
    return base.model_copy(update={"other_dropped": base.other_dropped + dropped})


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
    observed: Observed = _NOTHING_OBSERVED,
    browser_error: bool = False,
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

    scan = _scan_page(dom_html, observed.documents)

    return builder.build(
        job_id="",
        profile="capture",
        target=url,
        input_hash=url_input_hash(url),
        verdict=_verdict(dom_html, scan, observed, browser_error),
        dom_info=_dom_info(dom_html, title, final_url, redirect_chain, observed),
        stealth=StealthInfo(engine="camoufox", turnstile_solved=turnstile_solved),
        static_findings=scan,
        network=network,
        console=console,
        truncation=_with_dropped(truncation, observed.dropped),
        downloads=observed.downloads,
        scripts=observed.scripts,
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


# Messages de `page.goto` qui ne sont PAS un échec de connexion : l'URL a livré un
# fichier, ou la page est partie ailleurs avant d'avoir fini de charger. Rejouer
# en http redemanderait le fichier, ou ramènerait au point de départ une page qui
# vient justement de rediriger.
_GOTO_LEFT_THE_PAGE = ("ownload is starting", "interrupted by another navigation", "NS_BINDING_ABORTED")


async def _goto_with_fallback(page: Any, url: str, timeout_ms: int, console: list[dict]) -> None:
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
    du fallback."""
    try:
        await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        return
    except Exception as exc:
        if any(mark in str(exc) for mark in _GOTO_LEFT_THE_PAGE):
            return
        console.append({"level": "error", "text": f"goto: {type(exc).__name__}"})

    scheme = urlsplit(url).scheme.lower()
    if scheme != "https":
        return

    parts = urlsplit(url)
    fallback_url = urlunsplit(("http", parts.netloc, parts.path, parts.query, parts.fragment))

    try:
        await page.goto(fallback_url, wait_until="domcontentloaded", timeout=timeout_ms)
    except Exception as exc:
        console.append({"level": "error", "text": f"goto: {type(exc).__name__}"})
        return

    console.append({"level": "warning", "text": "scheme-fallback https->http"})


# Budget de finalisation DOM (phase3f-F1c) : appliqué UNIQUEMENT au chemin
# scripté (`capture_scripted`), dont `page` peut être dans un état dégradé
# après un `run_steps` bancal (cf. commentaire au point d'appel). Court
# (15s) car résiduel : il mord sur la marge de `sandbox`, pas sur le
# budget `SCRIPTED_EXEC_TIMEOUT_S` (déjà épuisé à ce stade dans le cas visé).
_DOM_FINALIZE_TIMEOUT_S = 15


async def _is_browser_error_page(page: Any) -> bool:
    """La page affichée est-elle celle du NAVIGATEUR (« Problem loading page ») ?
    Elle garde l'URL demandée et a du contenu : sans ce contrôle, un site qui n'a
    jamais répondu était jugé « benign ». Ne sert qu'à retirer un « benign » : un
    site qui imiterait cet état n'efface aucun indice."""
    with contextlib.suppress(Exception):
        uri = await asyncio.wait_for(page.evaluate("document.documentURI"), 2)
        return str(uri).startswith(("about:neterror", "about:certerror"))
    return False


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
    qu'en cas de succès -> même comportement ici, cohérent avec
    `_error_wrapper` (qui restaure aussi `final_url=url`)."""
    try:
        dom_html = (await page.content()).encode()
        title = await page.title()
        final_url = page.url
        return dom_html, title, final_url
    except Exception as exc:
        log.warning("url=%s dom capture failed err=%s", url, type(exc).__name__)
        return b"", "", url


async def _bounded_dom(page: Any, url: str, console: list[dict],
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
    déjà toute exception de ce type comme un échec propre (`_error_wrapper`,
    wrapper `OcularResult` valide sur stdout) — pas de crash silencieux, pas
    de bypass silencieux.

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

    try:
        # import DANS le try : s'il lève (camoufox absent/cassé), le `finally`
        # stoppe quand même le garde déjà démarré (pas de socket fuité).
        from camoufox.async_api import AsyncCamoufox
        async with AsyncCamoufox(**launch_kwargs) as ctx:
            yield ctx
    finally:
        if guard is not None:
            await guard.stop()


async def capture_url(url: str, timeout_ms: int = 45000) -> tuple[OcularResult, dict[str, bytes]]:
    """Capture dans un navigateur À ELLE : lancé pour cette URL, jeté après."""
    started = time.monotonic()
    async with _camoufox_session() as browser:
        return await _capture_in(browser, url, started, timeout_ms)


class NeedsOwnBrowser(Exception):
    """La page ne peut pas être capturée dans un navigateur partagé."""


async def _capture_in(browser: Any, url: str, started: float, timeout_ms: int = 45000,
                      shared: bool = False) -> tuple[OcularResult, dict[str, bytes]]:
    """Pilote Camoufox (anti-detect Firefox headed, Xvfb) : navigue vers `url`,
    tente de résoudre un Turnstile interactif via la vision (template matching)
    + clic OS xdotool (cf. runner_recon/vision.py, porté d'un socle
    d'automatisation navigateur interne), observe la page, capture
    screenshots/réseau/DOM, puis délègue l'assemblage à `build_result`.

    `shared` : d'autres pages sont ouvertes dans ce navigateur. Un challenge y
    lève `NeedsOwnBrowser` — sa résolution clique À L'ÉCRAN, où les fenêtres se
    recouvrent : le clic irait à une autre page."""
    capture = NetworkCapture()
    screenshots: list[tuple[int, str, bytes]] = []
    turnstile_solved = None   # tri-état : None = aucun challenge (défaut), True/False sinon

    page = await browser.new_page()
    try:
        observer = PageObserver(capture)
        observer.attach(page)

        await _goto_with_fallback(page, url, timeout_ms, capture.console)
        loaded = time.monotonic()

        png0 = await page.screenshot(full_page=False)
        screenshots.append((0, "initial", png0))

        # Turnstile : détection vision (template matching, retry le temps du
        # rendu async du widget) + mapping viewport->écran + clic OS xdotool +
        # vérif post-clic (cf. solve_turnstile, cause racine détaillée là-bas).
        try:
            if shared:
                if await _challenge_present(page):
                    raise NeedsOwnBrowser(url)
            else:
                import vision  # copié dans runner_recon/, sur le PYTHONPATH du conteneur
                turnstile_solved = await solve_turnstile(
                    page, screenshots, capture.console, vision, next_index=len(screenshots)
                )
        except NeedsOwnBrowser:
            raise
        except Exception as exc:
            capture.console.append({"level": "warning", "text": f"turnstile: {type(exc).__name__}"})

        # UNE échéance pour tout ce qui suit : le broker tue le conteneur à 90 s,
        # et le résultat avec. Une page lente est observée moins longtemps, pas
        # perdue ; une page qui fait traîner une étape n'en paie pas une seconde.
        def left(reserve: float = 0.0) -> float:
            return max(1.0, started + _CAPTURE_BUDGET_S - reserve - time.monotonic())

        # Un challenge résolu amène une AUTRE page : l'observation repart de zéro.
        # Le temps passé à en chercher un compte, mais pas au-delà de sa durée normale :
        # une page qui gèle son script pendant ce temps n'a rien montré.
        since = max(loaded, time.monotonic() - _CF_SEARCH_S) if turnstile_solved is None else None
        spent = time.monotonic() - since if since is not None else 0.0
        low, high = capture_observe_seconds()
        await observer.settle(min(low, spent + left(_AFTER_OBSERVATION_S)),
                              min(high, spent + left(_AFTER_OBSERVATION_S)),
                              expects_redirect=lambda: _announces_redirect(page), since=since)

        dom_html, title, final_url = await _bounded_dom(
            page, url, capture.console, min(_DOM_FINALIZE_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
        browser_error = await _is_browser_error_page(page)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(_final_screenshots(page, observer, screenshots),
                                   min(2 * _SCREENSHOT_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
        observed = await observer.finish(min(_FINISH_TIMEOUT_S, left()))
    finally:
        if shared:
            # Ferme le CONTEXTE (cookies, stockage, popups), pas seulement la page.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(page.context.close(), 5)

    return build_result(
        url, screenshots, capture.network, capture.console, dom_html, title,
        final_url, turnstile_solved, truncation=capture.truncation(),
        redirect_chain=capture.redirect_chain(), observed=observed, browser_error=browser_error,
    )


async def capture_batch(jobs: list[dict[str, str]], emit: Any) -> None:
    """Captures de plusieurs URL dans UN navigateur, chacune dans son contexte.

    `emit(job_id, résultat, blobs)` est appelé dès qu'une capture aboutit. Un job
    qui échoue, ou qui exige son propre navigateur, n'est PAS émis : le broker le
    rejoue seul. Un résultat d'erreur ici mentirait — la panne peut venir d'une
    autre page du lot."""
    started = time.monotonic()
    async with _camoufox_session() as browser:
        async def one(job: dict[str, str]) -> None:
            try:
                result, blobs = await _capture_in(browser, job["url"], started, shared=True)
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


async def _announces_redirect(page: Any) -> bool:
    """La page porte-t-elle une redirection qui n'a pas encore eu lieu ?"""
    try:
        html = await page.content()
    except Exception:  # noqa: BLE001 - page en cours de navigation : elle bouge, justement
        return True
    return bool(_META_REFRESH_RE.search(html)
                or (_TIMER_RE.search(html) and _LEAVES_RE.search(html)))


async def _final_screenshots(page: Any, observer: PageObserver,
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
) -> tuple[OcularResult, dict[str, bytes]]:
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
    page = None  # affecté dans le `async with` ci-dessous, capturé par le closure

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

    async with _camoufox_session() as ctx:
        page = await ctx.new_page()
        observer = PageObserver(capture)
        observer.attach(page)

        await _goto_with_fallback(page, url, timeout_ms, capture.console)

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
            turnstile_solved = await solve_turnstile(
                page, ts_shots, capture.console, vision, next_index=0
            )
        except Exception as exc:  # noqa: BLE001 - la résolution ne doit jamais casser le scripté
            capture.console.append({"level": "warning", "text": f"turnstile: {type(exc).__name__}"})

        # Chaîne figée AVANT les steps : les navigations qu'ils déclenchent
        # (`goto`, clic sur un lien) sont voulues par l'analyste, pas des
        # redirections de la cible.
        redirect_chain = capture.redirect_chain()
        journal = await run_steps(
            page, validated_steps, screenshot_cb=screenshot_cb, deadline=deadline,
            on_action=observer.note_action,
        )
        # Ce que le DERNIER step a déclenché (envoi, téléchargement) arrive après
        # lui. Court, et jamais au-delà du budget total des steps.
        left = max(0.0, deadline - time.monotonic())
        low, _high = capture_observe_seconds()
        await observer.settle(min(left, low, 2.0), min(left, low, 5.0))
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
        dom_html, title, final_url = await _bounded_dom(page, url, capture.console)
        browser_error = await _is_browser_error_page(page)
        observed = await observer.finish(_FINISH_TIMEOUT_S)

    builder.set_dom(dom_html)
    scan = _scan_page(dom_html, observed.documents)

    return builder.build(
        job_id="",
        profile="capture",
        target=url,
        input_hash=url_input_hash(url),
        verdict=_verdict(dom_html, scan, observed, browser_error),
        dom_info=_dom_info(dom_html, title, final_url, redirect_chain, observed),
        stealth=StealthInfo(engine="camoufox", turnstile_solved=turnstile_solved),
        static_findings=scan,
        network=capture.network,
        console=capture.console,
        dynamic_steps=journal_to_dynamic_steps(journal, capture_refs),
        truncation=_with_dropped(capture.truncation(), observed.dropped),
        downloads=observed.downloads,
        scripts=observed.scripts,
    )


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
    invalides (`url` non-str, `steps` non-list). Garantit ainsi que si cette
    fonction RETOURNE un payload, `url` est TOUJOURS un str et `steps` une
    list — le fallback résilient de `main()` (`build_result(url=...)`) ne peut
    donc plus re-crasher sur un `url` None (double-fault -> zéro octet stdout,
    interdit par le contrat runner). `main()` traite ce `ValueError` comme un
    payload scripté invalide et émet quand même un wrapper valide."""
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


def _error_wrapper(url: str, text: str) -> tuple[OcularResult, dict[str, bytes]]:
    """Wrapper `OcularResult` minimal mais VALIDE, émis quand la capture ne
    peut pas produire de résultat exploitable (page hostile, driver Camoufox
    mort, payload scripté malformé, steps invalides). Contrat runner : stdout
    ne doit JAMAIS être vide, sinon broker/launcher.py perd tout résultat.
    `url` DOIT être un str (garanti par les appelants ; `""` si inconnu)."""
    return build_result(
        url=url,
        screenshots=[],
        network=[],
        console=[{"level": "error", "text": text}],
        dom_html=b"",
        title="",
        final_url=url,
        turnstile_solved=False,
    )


def main() -> None:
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
        return

    try:
        payload = _read_stdin_payload()
    except ValueError as exc:
        # stdin porte un job scripté mais malformé (types url/steps invalides).
        # Résilience : émettre quand même un wrapper valide (jamais zéro octet,
        # jamais de bascule à tort sur le chemin 3a). `url` inconnu -> "".
        log.warning("scripted payload invalide err=%s", exc)
        emit_wrapper(*_error_wrapper("", f"scripted payload invalide: {exc}"))
        return

    if payload is not None:
        # `url` garanti str, `steps` garanti list par `_read_stdin_payload`.
        url = payload["url"]
        steps = payload["steps"]
        # CRITIQUE (résilience, même contrat que le chemin 3a ci-dessous) :
        # toute exception (page hostile, driver Camoufox mort en cours de
        # route, steps invalides détectés par validate_steps en défense en
        # profondeur, ...) doit quand même produire un wrapper `OcularResult`
        # valide sur stdout.
        try:
            result, blobs = asyncio.run(capture_scripted(url, steps))
        except Exception as exc:
            log.warning("url=%s scripted capture failed err=%s", url, type(exc).__name__)
            result, blobs = _error_wrapper(url, f"capture failed: {type(exc).__name__}")
        emit_wrapper(result, blobs)
        return

    # Chemin 3a strictement inchangé : sans job scripté valide sur stdin,
    # --url reste requis (comme avant l'introduction du mode scripté).
    if args.url is None:
        ap.error("--url requis (aucun job scripté valide reçu sur stdin)")

    # CRITIQUE (résilience) : les pages visitées sont hostiles (Cloudflare/Auth0)
    # et peuvent faire mourir le driver/navigateur Camoufox en cours de capture
    # (ex. "Connection closed"). On n'a plus de patch driver pour absorber ça
    # (cf. Dockerfile) : toute exception non catchée par `capture_url` doit
    # quand même produire un wrapper `OcularResult` valide sur stdout, sinon le
    # broker/launcher.py qui lit stdout reste sans résultat exploitable.
    try:
        result, blobs = asyncio.run(capture_url(args.url))
    except Exception as exc:
        log.warning("url=%s capture failed err=%s", args.url, type(exc).__name__)
        result, blobs = _error_wrapper(args.url, f"capture failed: {type(exc).__name__}")
    emit_wrapper(result, blobs)


def run() -> None:
    """`main`, puis sortie immédiate. Python attendrait sinon les threads encore
    occupés, et une page peut en laisser derrière elle (noms que le DNS ne résout
    jamais) : le conteneur dépasserait son échéance, résultat écrit mais perdu."""
    main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


if __name__ == "__main__":
    run()
