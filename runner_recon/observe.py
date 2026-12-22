# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que la page fait APRÈS son chargement, et hors de son document principal.

`NetworkCapture` relève le trafic. Ici : téléchargements, popups, contenu des
scripts externes, iframes et shadow DOM — et surtout le temps de les voir. Mesuré
avant ce module : la capture s'arrêtait ~2 s après le chargement, une redirection
JavaScript à 6 s vers un faux formulaire de connexion sortait « benign ».

Règles tenues partout dans ce fichier :
- un écouteur ne lève JAMAIS (il casserait la collecte réseau entière) ;
- tout ce que la page peut multiplier est borné, et ce qui dépasse est COMPTÉ
  (`dropped`, reporté dans `OcularResult.truncation`) ;
- un fichier téléchargé n'est ni conservé ni ouvert : empreinte, taille,
  signature, puis suppression."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any, NamedTuple, Optional

from engine.browser_js import SHADOW_HTML_JS
from engine.downloads import fingerprint, identify, is_smuggled
from engine.result import Download, ScriptInfo
from engine.static import analyze_html
from engine.verdict import _OBF, SHADOW_SOURCE
from engine.wrapper import NetworkCapture

MAX_DOWNLOADS = 20
MAX_SCRIPTS = 150   # mesuré : ~140 sur la page d'accueil d'un grand site d'annonces
MAX_POPUPS = 5
MAX_FRAMES = 20
# Un script plus gros est quand même haché ; seule l'analyse de motifs s'arrête
# là (~0,8 s de CPU par Mio).
_MAX_ANALYZED_SCRIPT_CHARS = 512 * 1024
_MAX_ANALYZED_TOTAL_CHARS = 2 * 1024 * 1024
_MAX_DOCUMENT_CHARS = 1024 * 1024
# Cumul sur tous les documents secondaires : chacun est balayé, et le balayage
# coûte ~0,5 s de CPU par Mio — vingt iframes pleines dépasseraient l'échéance.
_MAX_DOCUMENTS_TOTAL_CHARS = 3 * 1024 * 1024
_SOURCE_CHARS = 500
# La page choisit l'adresse de ses popups : non bornée, elle gonflerait le résultat
# jusqu'à en faire délester le reste.
_POPUP_URL_CHARS = 2000
_BODY_TIMEOUT_S = 5
# Corps de scripts en mémoire. Le navigateur ne donne un corps qu'ENTIER et
# décompressé : on borne donc avant la lecture (taille annoncée, resserrée quand
# elle est compressée), le nombre de lectures simultanées, et le cumul. Une bombe
# de décompression qui passerait encore butte sur la limite mémoire du conteneur :
# le job échoue bruyamment, il ne ressort pas « benign ».
_MAX_SCRIPT_BYTES = 8 * 1024 * 1024
_MAX_COMPRESSED_SCRIPT_BYTES = 2 * 1024 * 1024
_MAX_SCRIPTS_TOTAL_BYTES = 64 * 1024 * 1024
_PARALLEL_BODIES = 4
# Délai pendant lequel un téléchargement est tenu pour la réponse à un geste de
# l'analyste. Au-delà, la page a agi d'elle-même.
_ACTION_WINDOW_S = 5.0
_DOWNLOAD_TIMEOUT_S = 15
_FRAME_TIMEOUT_S = 2
_POLL_S = 0.25
# Silence réseau au-delà duquel une page est tenue pour calme. Couvre l'écart
# entre une réponse et la requête que son traitement déclenche.
_QUIET_S = 1.5


class Observed(NamedTuple):
    downloads: list[Download]
    scripts: list[ScriptInfo]
    popups: list[str]
    documents: list[tuple[str, str]]   # (source, html) hors document principal
    dropped: int


class PageObserver:
    def __init__(self, capture: NetworkCapture, clock: Callable[[], float] = time.monotonic) -> None:
        self._capture = capture
        self._clock = clock
        self._last_activity = clock()
        self._page: Any = None
        self._popups: list[Any] = []
        self._popup_urls: list[str] = []
        # La fiche existe dès l'événement, la tâche la complète : une lecture
        # interrompue laisse une fiche PARTIELLE, jamais un trou.
        self._scripts: dict[str, tuple[ScriptInfo, asyncio.Future]] = {}
        self._downloads: list[tuple[Download, asyncio.Future]] = []
        self._bodies = asyncio.Semaphore(_PARALLEL_BODIES)
        self._script_bytes = 0
        self._analyzed_chars = 0
        self._last_action: Optional[float] = None
        # Vrai dès que la page soumise a affiché un document. Jamais remis à faux :
        # une page peut repasser par `about:blank` pour se faire passer pour un
        # simple lien vers un fichier.
        self._displayed = False
        self.dropped = 0

    def attach(self, page: Any, popup: bool = False) -> None:
        if not popup:
            self._page = page
        self._capture.attach(page, main=not popup)
        page.on("request", lambda _req: self._touch())
        page.on("response", self._on_response)
        page.on("download", lambda download: self._on_download(download, popup))
        page.on("popup", self._on_popup)
        if not popup:
            page.on("framenavigated", self._on_navigated)

    def note_action(self) -> None:
        """L'analyste vient d'agir (step scripté)."""
        self._last_action = self._clock()

    @property
    def popups(self) -> list[Any]:
        return self._popups

    # -- écouteurs ---------------------------------------------------------

    def _touch(self) -> None:
        self._last_activity = self._clock()

    def _on_navigated(self, frame: Any) -> None:
        if frame == getattr(self._page, "main_frame", None) \
                and str(getattr(frame, "url", "")) not in ("", "about:blank"):
            self._displayed = True

    def _on_response(self, resp: Any) -> None:
        try:
            if resp.request.resource_type != "script" or not 200 <= resp.status < 300:
                return
            url = str(resp.url)
            if url in self._scripts:
                return
            if len(self._scripts) >= MAX_SCRIPTS:
                self.dropped += 1
                return
            info = ScriptInfo(url=url)
            self._scripts[url] = (info, asyncio.ensure_future(self._read_script(info, resp)))
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    def _trigger(self, url: str, popup: bool) -> str:
        """Qui a voulu ce fichier. Dans le doute, LA PAGE : c'est la seule réponse
        qui pèse sur le verdict, et la seule qu'elle ait intérêt à éviter."""
        if self._last_action is not None and self._clock() - self._last_action <= _ACTION_WINDOW_S:
            return "steps"
        if popup or self._displayed or is_smuggled(url):
            return "page"
        return "navigation"

    def _on_download(self, download: Any, popup: bool) -> None:
        try:
            self._touch()
            url = str(download.url)
            trigger = self._trigger(url, popup)
            self._capture.forget_download_navigation(url)
            name = str(getattr(download, "suggested_filename", "") or "")
            # L'extension suffit à classer un fichier qu'on n'arrivera pas à lire.
            info = Download(url=url, filename=name, trigger=trigger, smuggled=is_smuggled(url),
                            executable=identify(b"", name).executable, error="lecture interrompue")
            if len(self._downloads) >= MAX_DOWNLOADS:
                self.dropped += 1
                if not self._make_room_for(info):
                    asyncio.ensure_future(_quietly(download.cancel()))
                    return
            self._downloads.append((info, asyncio.ensure_future(self._read_download(info, download))))
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    def _make_room_for(self, info: Download) -> bool:
        """Liste pleine : un fichier à risque prend la place d'un anodin. Sans cela,
        vingt archives vides suffiraient à cacher l'exécutable qui les suit."""
        if not (info.executable or info.smuggled):
            return False
        for i, (kept, task) in enumerate(self._downloads):
            if not (kept.executable or kept.smuggled):
                task.cancel()
                del self._downloads[i]
                return True
        return False

    def _on_popup(self, popup: Any) -> None:
        try:
            self._touch()
            if len(self._popups) >= MAX_POPUPS:
                self.dropped += 1
                asyncio.ensure_future(_quietly(popup.close()))
                return
            self._popups.append(popup)
            self.attach(popup, popup=True)
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    # -- lecture des contenus ----------------------------------------------

    async def _read_script(self, info: ScriptInfo, resp: Any) -> None:
        with contextlib.suppress(Exception):
            if not self._affordable(getattr(resp, "headers", None) or {}):
                self.dropped += 1
                return
            async with self._bodies:
                if self._script_bytes >= _MAX_SCRIPTS_TOTAL_BYTES:
                    self.dropped += 1
                    return
                try:
                    body = await asyncio.wait_for(resp.body(), _BODY_TIMEOUT_S)
                except Exception:  # noqa: BLE001 - corps retenu, expulsé du cache…
                    self.dropped += 1
                    return
                self._script_bytes += len(body)
                digest = await asyncio.to_thread(hashlib.sha256, body)
                info.sha256, info.size = "sha256:" + digest.hexdigest(), len(body)
                text = body[:_MAX_ANALYZED_SCRIPT_CHARS].decode("utf-8", "replace")
                del body
            if self._analyzed_chars + len(text) <= _MAX_ANALYZED_TOTAL_CHARS:
                self._analyzed_chars += len(text)
                found = await asyncio.to_thread(analyze_html, text)
                info.rules = sorted({f.rule for f in found} & _OBF)

    @staticmethod
    def _affordable(headers: dict[str, str]) -> bool:
        """Taille ANNONCÉE acceptable ? Sans annonce (`chunked`), on lit : c'est le
        cas ordinaire, et le cumul borne la suite."""
        try:
            announced = int(headers.get("content-length", "0"))
        except ValueError:
            return True
        return announced <= (_MAX_COMPRESSED_SCRIPT_BYTES if headers.get("content-encoding")
                             else _MAX_SCRIPT_BYTES)

    async def _read_download(self, info: Download, download: Any) -> None:
        path = None
        try:
            path = await asyncio.wait_for(download.path(), _DOWNLOAD_TIMEOUT_S)
            info.sha256, info.size, (info.kind, info.executable) = await asyncio.to_thread(
                fingerprint, str(path), info.filename)
            info.error = None
        except asyncio.TimeoutError:
            info.error = f"non terminé après {_DOWNLOAD_TIMEOUT_S} s"
            await _quietly(download.cancel())
        except Exception as exc:  # noqa: BLE001 - téléchargement annulé, espace épuisé…
            info.error = type(exc).__name__
        finally:
            if path:
                with contextlib.suppress(OSError):
                    os.unlink(path)

    # -- temps -------------------------------------------------------------

    async def settle(self, minimum: float, maximum: float,
                     expects_redirect: Optional[Callable[[], Awaitable[bool]]] = None,
                     since: Optional[float] = None) -> None:
        """Attend que la page ait fini d'agir : au moins `minimum`, puis jusqu'au
        calme réseau, au plus `maximum`.

        `expects_redirect` est interrogé UNE fois au minimum : une page qui porte
        une redirection différée et n'a pas encore bougé est observée jusqu'au
        maximum. Le silence d'une page à compte à rebours n'est pas du calme.

        `since` : instant du chargement, si du temps d'observation s'est déjà
        écoulé (recherche d'un challenge). La page n'a pas arrêté d'agir pendant."""
        start = self._clock() if since is None else since
        hops = len(self._capture.navigations)
        waiting: Optional[bool] = None
        while (elapsed := self._clock() - start) < maximum:
            if elapsed >= minimum:
                moved = len(self._capture.navigations) != hops
                if waiting is None:
                    waiting = not moved and await self._ask(expects_redirect, maximum - elapsed)
                if (moved or not waiting) and self._clock() - self._last_activity >= _QUIET_S:
                    return
            await asyncio.sleep(min(_POLL_S, max(0.0, maximum - elapsed)))

    @staticmethod
    async def _ask(question: Optional[Callable[[], Awaitable[bool]]], left: float) -> bool:
        """Interroge la page sans lui laisser le contrôle du temps. Une page qui ne
        répond pas est occupée : on continue de l'observer."""
        if question is None:
            return False
        try:
            return await asyncio.wait_for(question(), max(0.1, min(left, _FRAME_TIMEOUT_S)))
        except Exception:  # noqa: BLE001
            return True

    # -- bilan -------------------------------------------------------------

    async def _documents(self) -> list[tuple[str, str]]:
        """Documents hors du principal, lus EN PARALLÈLE. La borne porte sur les
        iframes ESSAYÉES : portée sur les lectures réussies, une page à cent
        iframes muettes aurait consommé cent délais à la suite."""
        reads: list[tuple[str, Awaitable[str]]] = []
        frames: list[tuple[str, Any]] = []
        for page in [self._page, *self._popups]:
            popup = page is not self._page
            # Shadow DOM d'une popup : même document que la popup elle-même.
            label = str(getattr(page, "url", "") or "popup") if popup else SHADOW_SOURCE
            if page is not None and hasattr(page, "evaluate"):
                reads.append((label, page.evaluate(SHADOW_HTML_JS)))
            for frame in list(getattr(page, "frames", None) or []):
                if frame == getattr(page, "main_frame", None):
                    # Document d'une popup : HORS quota, sans quoi vingt iframes
                    # vides suffiraient à le cacher. Celui de la page soumise est
                    # déjà lu par `capture._capture_dom`.
                    if popup:
                        reads.append((label, frame.content()))
                else:
                    frames.append((str(getattr(frame, "url", "") or ""), frame))
        # Les iframes qui ont une adresse d'abord ; celles qui n'en ont pas
        # (`srcdoc`, écrites par script) ensuite — contenant classique de faux
        # formulaire, on les lit aussi, mais elles ne coûtent rien à multiplier.
        frames.sort(key=lambda f: f[0] in ("", "about:blank"))
        self.dropped += len(frames[MAX_FRAMES:])
        reads += [(url or "iframe", frame.content()) for url, frame in frames[:MAX_FRAMES]]

        async def read(source: str, content: Awaitable[str]) -> Optional[tuple[str, str]]:
            try:
                html = await asyncio.wait_for(content, _FRAME_TIMEOUT_S)
            except Exception:  # noqa: BLE001 - cadre détaché, muet ou inaccessible
                self.dropped += 1
                return None
            return (source[:_SOURCE_CHARS], html[:_MAX_DOCUMENT_CHARS]) if html and html.strip() else None

        kept, total = [], 0
        for doc in await asyncio.gather(*(read(*r) for r in reads)):
            if doc is None:
                continue
            total += len(doc[1])
            if total > _MAX_DOCUMENTS_TOTAL_CHARS:
                self.dropped += 1
                continue
            kept.append(doc)
        return kept

    async def finish(self, timeout: float) -> Observed:
        """Rassemble tout en `timeout` secondes au plus. À appeler page OUVERTE
        (iframes et corps de script ne se lisent plus après), et sans jamais lever.

        Ce qui n'a pas abouti est rendu PARTIEL et compté dans `dropped`. Une page
        ne doit pas pouvoir échanger sa lenteur contre un résultat vide qui
        s'annonce complet."""
        deadline = time.monotonic() + timeout
        documents: list[tuple[str, str]] = []
        try:
            documents = await self._documents()
        except Exception:  # noqa: BLE001 - page morte : on garde le reste
            self.dropped += 1
        for popup in self._popups:
            self._popup_urls.append(str(getattr(popup, "url", "") or "about:blank")[:_POPUP_URL_CHARS])
        tasks = [task for _, task in [*self._downloads, *self._scripts.values()]]
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline - time.monotonic()))
            for task in pending:
                self.dropped += 1
                task.cancel()
        return Observed(
            downloads=[info for info, _ in self._downloads],
            scripts=[info for info, _ in self._scripts.values()],
            popups=self._popup_urls,
            documents=documents,
            dropped=self.dropped,
        )


async def _quietly(awaitable: Awaitable[Any]) -> None:
    with contextlib.suppress(Exception):
        await awaitable
