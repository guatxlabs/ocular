# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce que la page fait APRÈS son chargement, et hors de son document principal.

`NetworkCapture` relève le trafic. Ici : téléchargements, popups, contenu des
scripts externes, iframes, shadow DOM et Web Workers — et surtout le temps de les voir. Mesuré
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
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, NamedTuple, Optional
from urllib.parse import urlsplit

from engine.browser_js import PAGE_BLOB_JS, SHADOW_HTML_JS, WORKER_SOURCES_JS, WORKER_URLS_JS, shadow_html
from engine.downloads import fingerprint, identify, is_smuggled
from engine.result import Download, ScriptInfo, StaticFinding
from engine.static import analyze_html
from engine.verdict import _OBF, SHADOW_SOURCE
from engine.wrapper import NetworkCapture
from engine.yara_scan import YaraScan

MAX_DOWNLOADS = 20
_MAX_READING = 2 * MAX_DOWNLOADS
MAX_SCRIPTS = 1000  # mesuré : 660 sur la page de connexion d'une grande messagerie ; le cumul borne la mémoire
MAX_POPUPS = 5
MAX_FRAMES = 20
_MAX_MAKERS = 3         # documents à qui demander le code d'un worker
# Ce code en charge peut-être un autre : il le nomme, l'écrit en échappements ou en morceaux, prend
# l'objet global autrement que par un nom en clair (`self[nom]`, `e.target`), ou se sert d'une minuterie,
# qui exécute aussi du texte. Mesuré : aucun des workers brefs de grands sites n'en a besoin.
_LOADS_MORE = re.compile(
    r"import|eval|Function|constructor|\\[ux0-7]|\b(?:self|this|globalThis)\b(?!\s*\.\s*[\w$])"
    r"|[tT]arget|srcElement|composedPath|valueOf|setTimeout|setInterval"
    r"|atob|\$\{|\.\s*concat\b|/\*|[\"'`]\s*\+\s*[\"'`]")
MAX_WORKERS = 20        # vivants en même temps
_MAX_WORKER_URLS = 500  # requêtes de workers retenues, toutes sources confondues
_WORKER_POLL_S = 1.0
_MAX_WORKER_SCRIPT_BYTES = 2 * 1024 * 1024
# Un worker déclare son code lui-même : budgets à part, pour qu'il ne puisse ni remplacer
# le script d'une page ni en épuiser la place.
_MAX_WORKER_SCRIPTS = 40
_MAX_WORKER_SCRIPTS_TOTAL_BYTES = 8 * 1024 * 1024
_MAX_WORKER_ANALYZED_CHARS = 1024 * 1024
# En session, les budgets d'une page repartent à la page suivante, mais pas plus souvent :
# une page qui se recharge en boucle occuperait sinon l'analyse sans fin.
_BUDGET_PERIOD_S = 30.0
# Un script plus gros est quand même haché ; seule l'analyse de motifs s'arrête
# là (~0,8 s de CPU par Mio).
_MAX_ANALYZED_SCRIPT_CHARS = 512 * 1024
_MAX_ANALYZED_TOTAL_CHARS = 2 * 1024 * 1024
_MAX_DOCUMENT_CHARS = 1024 * 1024
# Cumul sur tous les documents secondaires : chacun est balayé, et le balayage
# coûte ~0,5 s de CPU par Mio — vingt iframes pleines dépasseraient l'échéance.
_MAX_DOCUMENTS_TOTAL_CHARS = 3 * 1024 * 1024
SOURCE_CHARS = 500
# La page choisit l'adresse de ses popups : non bornée, elle gonflerait le résultat
# jusqu'à en faire délester le reste.
_POPUP_URL_CHARS = 2000
_BODY_TIMEOUT_S = 5
# Huit pages par navigateur saturent le processeur : relire un script déjà arrivé y prend
# souvent 3 à 5 s. Trop court, ce délai perdait des scripts ordinaires.
_SCRIPT_TIMEOUT_S = 20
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
_SESSION_DOWNLOAD_TIMEOUT_S = 60
_FRAME_TIMEOUT_S = 2
_PIERCE_TIMEOUT_S = 5            # 60 000 nœuds : 1,5 s
_DOCUMENT_ID_TIMEOUT_S = 2
_MAX_CLOSED_ROOTS = 200
_POLL_S = 0.25
_MAX_REREADS = 3
# Silence réseau au-delà duquel une page est tenue pour calme. Couvre l'écart
# entre une réponse et la requête que son traitement déclenche.
_QUIET_S = 1.5


class Observed(NamedTuple):
    downloads: list[Download]
    scripts: list[ScriptInfo]
    popups: list[str]
    documents: list[tuple[str, str]]   # (source, html) hors document principal
    dropped: int
    yara: Optional[YaraScan] = None    # ce que les scripts et les fichiers ont déjà donné
    # Ce que la page montrait à l'ouverture, si elle l'a changé depuis. Source `None` : c'est
    # le même document (cf. `report.with_earlier`). En dernier, l'adresse d'où elle le montrait.
    earlier: tuple[tuple[Optional[str], str, str], ...] = ()
    # Textes qu'elle a montrés un moment, par document.
    texts: tuple[tuple[Optional[str], str, str], ...] = ()     # le dernier : l'adresse, vide s'il y en a eu plusieurs
    # Où se trouvait la page quand son shadow DOM a été lu. Vide : on ne sait pas.
    shadow_address: str = ""
    # Où sont partis les mots de passe essayés (cf. `tried_forms`) : document, son adresse,
    # destination, méthode.
    sent: tuple[tuple[Optional[str], str, str, str], ...] = ()
    # D'où et vers où la page est partie sans clic (cf. `NetworkCapture.departures`). Vide
    # quand quelqu'un la pilote : on ne sait plus qui l'a voulu.
    left: tuple[tuple[str, str], ...] = ()
    # Ce que l'ouverture dit du site : certificat refusé, `https` en échec (cf. `certificates`), page d'erreur.
    refused: tuple[StaticFinding, ...] = ()
    # La marque dont la page montre le logo au-dessus d'un mot de passe (cf. `shown_logo`).
    logo: Optional[str] = None


def same_origin(one: str, other: str) -> bool:
    """Une adresse que Python refuse (`data://[`) n'a que la sienne propre."""
    try:
        return one == other or urlsplit(one)[:2] == urlsplit(other)[:2]
    except ValueError:
        return False


async def read_page(page: Any) -> tuple[str, str]:
    """`(html, adresse)` du document principal. Une page qui part pendant la lecture est relue :
    montrer un formulaire puis filer chez celui qui le reçoit ferait passer ce formulaire pour le
    sien. Lève si elle n'arrête pas de partir."""
    for _ in range(_MAX_REREADS):
        before = str(getattr(page, "url", "") or "")
        html = await page.content()
        address = str(getattr(page, "url", "") or "")
        if same_origin(before, address):
            return html, address
    raise RuntimeError("la page change de site à chaque lecture")


class PageObserver:
    """`interactive` : la page est pilotée par un analyste, pendant des heures peut-être.
    On ne ferme alors aucune de ses fenêtres, on oublie le plus ancien plutôt que d'ignorer
    le plus récent, et `finish(final=False)` se rappelle à
    volonté. `run` : où jouer le balayage d'un script, hors de la boucle. `pierce` : lire
    aussi les shadow roots fermés de Chromium, qui ne les montre pas aux scripts."""

    def __init__(self, capture: NetworkCapture, clock: Callable[[], float] = time.monotonic,
                 interactive: bool = False, run: Callable[..., Awaitable[Any]] = asyncio.to_thread,
                 pierce: bool = False) -> None:
        self._capture = capture
        self._pierce = pierce
        self._interactive = interactive
        self._run = run
        self._download_timeout = _SESSION_DOWNLOAD_TIMEOUT_S if interactive else _DOWNLOAD_TIMEOUT_S
        self._clock = clock
        self._last_activity = clock()
        self._page: Any = None
        self._popups: list[Any] = []
        self._closed_popups: deque[str] = deque(maxlen=MAX_FRAMES)
        self._workers: dict[Any, asyncio.Future] = {}
        self._worker_reads = asyncio.Semaphore(_PARALLEL_BODIES)
        self._page_reads = asyncio.Semaphore(2)
        self._unread_workers: set[Any] = set()     # dont le code n'a pas (encore) été lu
        self._missing_imports: set[str] = set()
        self._worker_scripts: dict[tuple[str, int], tuple[ScriptInfo, asyncio.Future]] = {}
        self._worker_script_bytes = 0
        # Empreintes, pas les adresses : une page les choisit, et elles peuvent être énormes.
        self._worker_urls: set[int] = set()
        self._worker_urls_full = False
        # La fiche existe dès l'événement, la tâche la complète : une lecture
        # interrompue laisse une fiche PARTIELLE, jamais un trou.
        self._scripts: dict[str, tuple[ScriptInfo, asyncio.Future]] = {}
        self._downloads: list[tuple[Download, asyncio.Future]] = []
        self._reading: set[asyncio.Future] = set()     # fichiers sur le disque, listés ou non
        self._bodies = asyncio.Semaphore(_PARALLEL_BODIES)
        self._script_bytes = 0
        self._analyzed = {False: 0, True: 0}       # scripts de la page, code de workers
        self._budget_start = clock()
        self._last_action: Optional[float] = None
        # Vrai dès que la page soumise a affiché un document. Jamais remis à faux :
        # une page peut repasser par `about:blank` pour se faire passer pour un
        # simple lien vers un fichier.
        self._displayed = False
        self.dropped = 0
        self.closed_roots = False       # vus au dernier relevé, avec `pierce`
        self.yara = YaraScan()

    def attach(self, page: Any, popup: bool = False) -> None:
        if not popup:
            self._page = page
        self._capture.attach(page, main=not popup)
        page.on("request", lambda _req: self._touch())
        page.on("response", self._on_response)
        page.on("download", lambda download: self._on_download(download, popup))
        page.on("popup", self._on_popup)
        page.on("worker", self._on_worker)
        if not popup:
            page.on("framenavigated", self._on_navigated)
            page.on("domcontentloaded", lambda _page: self._renew_budgets())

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

    def _renew_budgets(self) -> None:
        """Nouveau DOCUMENT (`framenavigated` se déclenche aussi sur un simple `#ancre`)."""
        now = self._clock()
        if not self._interactive or now - self._budget_start < _BUDGET_PERIOD_S:
            return
        self._budget_start = now
        self.yara.renew()
        self._script_bytes = self._worker_script_bytes = 0
        self._analyzed = {False: 0, True: 0}
        self._worker_urls.clear()
        self._worker_urls_full = False

    def _on_response(self, resp: Any) -> None:
        try:
            if resp.request.resource_type != "script" or not 200 <= resp.status < 300:
                return
            self._keep_script(str(resp.url), lambda info: self._read_script(info, resp))
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    def _keep_script(self, url: str, read: Callable[[ScriptInfo], Any]) -> None:
        if url in self._scripts:
            return
        if len(self._scripts) >= MAX_SCRIPTS:
            self._skip()
            if not self._interactive:
                return
            _, task = self._scripts.pop(next(iter(self._scripts)))
            task.cancel()
        info = ScriptInfo(url=url)
        self._scripts[url] = (info, asyncio.ensure_future(read(info)))

    def _trigger(self, url: str, popup: bool) -> str:
        """Qui a voulu ce fichier. Dans le doute, LA PAGE : c'est la seule réponse
        qui pèse sur le verdict, et la seule qu'elle ait intérêt à éviter."""
        if self._last_action is not None and self._clock() - self._last_action <= _ACTION_WINDOW_S:
            return "steps"
        if self._interactive:
            opened = not (self._displayed or popup or is_smuggled(url))
            return "navigation" if opened else "session"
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
            # Tout de suite : l'adresse d'un fichier fabriqué dans la page EST le fichier.
            self._capture.clip(info, Download)
            listed = len(self._downloads) < MAX_DOWNLOADS
            if not listed:
                self.dropped += 1
                listed = self._make_room_for(info)
            if len(self._reading) >= _MAX_READING or not (listed or self._interactive):
                info.error = "non lu : trop de téléchargements"
                self.yara.skip()
                task = asyncio.ensure_future(_discard(download))
            else:
                # Lu même sans place : c'est ce qui supprime le fichier, et ce qui révèle
                # un exécutable sous un autre nom.
                task = asyncio.ensure_future(self._read_download(info, download))
            self._reading.add(task)
            task.add_done_callback(self._reading.discard)
            if listed:
                self._downloads.append((info, task))
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    def _make_room_for(self, info: Download) -> bool:
        """Liste pleine : un fichier à risque prend la place d'un anodin. Sans cela,
        vingt archives vides suffiraient à cacher l'exécutable qui les suit.

        En session, le moins risqué cède la place, puis le plus ancien ; sa lecture s'achève,
        on n'interrompt pas un fichier demandé par l'analyste. Jamais un exécutable pour
        moins que lui : c'est lui qui pèse sur le verdict."""
        if self._interactive:
            risks = [(d.executable, d.smuggled) for d, _ in self._downloads]
            least = min(risks)
            if least[0] and not info.executable:
                return False
            del self._downloads[risks.index(least)]
            return True
        if not (info.executable or info.smuggled):
            return False
        for i, (kept, task) in enumerate(self._downloads):
            if not (kept.executable or kept.smuggled):
                if not task.done():
                    self.yara.skip()
                task.cancel()
                del self._downloads[i]
                return True
        return False

    def _on_popup(self, popup: Any) -> None:
        try:
            self._touch()
            self._forget_closed_popups()
            if len(self._popups) >= MAX_POPUPS:
                self._skip()
                if not self._interactive:
                    asyncio.ensure_future(_quietly(popup.close()))
                    return
                self._closed_popups.append(_address(self._popups.pop(0)))   # son contenu ne sera pas lu
            self._popups.append(popup)
            self.attach(popup, popup=True)
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    def _forget_closed_popups(self) -> None:
        """En session, une fenêtre refermée libère sa place ; son adresse reste."""
        for popup in [p for p in self._popups if self._interactive and p.is_closed()]:
            self._popups.remove(popup)
            self._closed_popups.append(_address(popup))

    def _on_worker(self, worker: Any) -> None:
        try:
            self._touch()
            if len(self._workers) >= MAX_WORKERS:
                self._skip()
                return
            self._unread_workers.add(worker)
            self._workers[worker] = asyncio.ensure_future(self._follow_worker(worker))
        except Exception:  # noqa: BLE001 - un écouteur ne doit jamais lever
            pass

    # -- Web Workers -------------------------------------------------------

    async def _follow_worker(self, worker: Any) -> None:
        """Relit le worker tant qu'il vit : une fois terminé, il n'est plus lisible. Le
        navigateur (`engine.request_journal`) dit aussi ses requêtes, pas toujours leur provenance exacte. Son
        code se lit à côté, dès le départ :
        l'attendre laisserait mourir un worker avant qu'on ait vu ses requêtes."""
        code = asyncio.ensure_future(self._read_worker_code(worker))
        counted = False
        try:
            while True:
                pause = _WORKER_POLL_S
                try:
                    await self._read_worker_urls(worker)
                except asyncio.TimeoutError:      # boucle synchrone : il finira par répondre
                    # Un code jamais lu est compté à part, et une seule fois.
                    self.dropped += not counted and worker not in self._unread_workers
                    counted, pause = True, 10 * pause
                await asyncio.sleep(pause)
        except asyncio.CancelledError:
            code.cancel()
            raise
        except Exception:  # noqa: BLE001 - terminé ; la lecture du code l'apprend aussi
            await code
        finally:
            self._workers.pop(worker, None)

    # Les réponses viennent du worker, donc de la page : rien n'y est tenu pour bien formé.

    async def _read_worker_urls(self, worker: Any) -> None:
        urls = await asyncio.wait_for(worker.evaluate(WORKER_URLS_JS, _MAX_WORKER_URLS + 1), _BODY_TIMEOUT_S)
        initiator = str(worker.url)[:SOURCE_CHARS]
        for url in _items(urls)[:_MAX_WORKER_URLS + 1]:
            if not isinstance(url, str) or not url.startswith(("http://", "https://")) \
                    or hash((initiator, url)) in self._worker_urls:
                continue
            if len(self._worker_urls) >= _MAX_WORKER_URLS:
                self.dropped += not self._worker_urls_full     # une fois, pas à chaque relecture
                self._worker_urls_full = True
                break
            self._worker_urls.add(hash((initiator, url)))
            self._touch()
            # Ni la méthode ni le corps ne sont connus : on ne les invente pas.
            self._capture.note(url, "", "worker", initiator=initiator)

    async def _read_worker_code(self, worker: Any) -> None:
        # Demandé des deux côtés à la fois : bien des workers finissent en moins d'une seconde.
        from_page = asyncio.ensure_future(self._code_from_page(str(worker.url)))
        try:
            while worker in self._unread_workers:
                try:
                    await self._read_worker_sources(worker)
                except asyncio.TimeoutError:          # occupé : `finish` compte ce qui manque
                    continue
                except Exception:  # noqa: BLE001 - terminé avant d'avoir répondu
                    code = await from_page
                    if code:
                        self._keep_worker_script(*code, self._worker_room())
                    if code is None or not isinstance(code[2], str) or _LOADS_MORE.search(code[2]):
                        self._skip()
                self._unread_workers.discard(worker)
        finally:
            from_page.cancel()

    async def _code_from_page(self, url: str) -> Optional[tuple[str, Any, Any]]:
        """Le code d'un worker fabriqué dans la page, tant qu'elle ne l'a pas effacé.

        Jamais dans Chromium : on y lit avec le `fetch` de la page, qui rendrait le code qu'elle veut."""
        if self._pierce or not url.startswith("blob:"):
            return None
        origin = "/".join(url[len("blob:"):].split("/")[:3]) + "/"
        frames = [frame for page in [self._page, *self._popups] if page is not None for frame in page.frames]
        makers = [frame for frame in frames if str(frame.url).startswith(origin)] or frames[:1]
        async with self._page_reads:
            for frame in makers[:_MAX_MAKERS]:
                with contextlib.suppress(Exception):      # effacé, ou fabriqué par un autre document
                    _, size, text = _items(await asyncio.wait_for(
                        frame.evaluate(PAGE_BLOB_JS, [url, self._worker_room()]), _BODY_TIMEOUT_S))
                    return url, size, text
        return None

    def _worker_room(self) -> int:
        return max(0, min(_MAX_WORKER_SCRIPT_BYTES, _MAX_WORKER_SCRIPTS_TOTAL_BYTES - self._worker_script_bytes))

    async def _read_worker_sources(self, worker: Any) -> None:
        async with self._worker_reads:
            room = self._worker_room()
            answer = _items(await asyncio.wait_for(worker.evaluate(WORKER_SOURCES_JS, room), _BODY_TIMEOUT_S))
            sources, missing = answer if len(answer) == 2 else ((), None)
            for url in _items(missing)[:_MAX_WORKER_SCRIPTS] if isinstance(missing, list) else [""]:
                if len(self._missing_imports) < _MAX_WORKER_URLS:      # au-delà, la page est déjà « unknown »
                    self._missing_imports.add(url[:_POPUP_URL_CHARS] if isinstance(url, str) else "")
            for source in _items(sources)[:MAX_WORKERS]:
                if len(_items(source)) == 3 and isinstance(source[0], str):
                    self._keep_worker_script(*source, room)

    def _keep_worker_script(self, url: str, size: Any, text: Any, room: int) -> None:
        if isinstance(text, str) and len(text) > room:       # il devait ne donner que la taille
            size, text = len(text), None
        key = (url[:_POPUP_URL_CHARS], hash(text))
        if key in self._worker_scripts:
            return
        if len(self._worker_scripts) >= _MAX_WORKER_SCRIPTS:
            self._skip()
            if not self._interactive:
                return
            _, task = self._worker_scripts.pop(next(iter(self._worker_scripts)))
            task.cancel()
        info = ScriptInfo(url=key[0], worker=True)
        if text is None or not isinstance(text, str):
            self._skip()
            read = _sized(info, size)
        else:
            body = text.encode("latin-1", "replace")
            self._worker_script_bytes += len(body)
            read = self._describe(info, body)
        self._worker_scripts[key] = (info, asyncio.ensure_future(read))

    # -- lecture des contenus ----------------------------------------------

    async def _read_script(self, info: ScriptInfo, resp: Any) -> None:
        with contextlib.suppress(Exception):
            if not self._affordable(getattr(resp, "headers", None) or {}):
                self._skip()
                return
            # Attendu HORS des places de lecture : un script retenu n'en prive pas les autres.
            try:
                await asyncio.wait_for(resp.finished(), _SCRIPT_TIMEOUT_S)
            except asyncio.TimeoutError:
                self._skip()
                return
            except Exception:  # noqa: BLE001 - requête interrompue : la lecture le dira
                pass
            async with self._bodies:
                if self._script_bytes >= _MAX_SCRIPTS_TOTAL_BYTES:
                    self._skip()
                    return
                try:
                    body = await asyncio.wait_for(resp.body(), _SCRIPT_TIMEOUT_S)
                except Exception:  # noqa: BLE001 - corps retenu, expulsé du cache…
                    self._skip()
                    return
                self._script_bytes += len(body)
                await self._describe(info, body)

    def _skip(self) -> None:
        self.dropped += 1
        self.yara.skip()

    async def _describe(self, info: ScriptInfo, body: bytes) -> None:
        digest = await asyncio.to_thread(hashlib.sha256, body)
        info.sha256, info.size = "sha256:" + digest.hexdigest(), len(body)
        text = body[:_MAX_ANALYZED_SCRIPT_CHARS].decode("utf-8", "replace")
        budget = _MAX_WORKER_ANALYZED_CHARS if info.worker else _MAX_ANALYZED_TOTAL_CHARS
        if self._analyzed[info.worker] + len(text) <= budget:
            self._analyzed[info.worker] += len(text)
            found = await self._run(analyze_html, text)
            info.rules = sorted({f.rule for f in found} & _OBF)
        await self._run(self.yara.read, body, content="script", source=info.url, sha256=info.sha256)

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
        path, known = None, info.executable
        try:
            path = await asyncio.wait_for(download.path(), self._download_timeout)
            info.sha256, info.size, (info.kind, info.executable) = await asyncio.to_thread(
                fingerprint, str(path), info.filename)
            await self._run(self.yara.read_file, str(path), filename=info.filename,
                            source=info.filename or info.url, sha256=info.sha256)
            info.error = None
            # Écarté sur son nom, avant ou pendant sa lecture : son contenu lui rend sa place.
            if info.executable and not known and all(d is not info for d, _ in self._downloads) \
                    and self._make_room_for(info):
                self._downloads.append((info, asyncio.ensure_future(asyncio.sleep(0))))
        except asyncio.TimeoutError:
            info.error = f"non terminé après {self._download_timeout} s"
            self.yara.skip()
            await _discard(download)
        except Exception as exc:  # noqa: BLE001 - téléchargement annulé, espace épuisé…
            info.error = type(exc).__name__
            self.yara.skip()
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

    async def documents(self) -> tuple[list[tuple[str, str]], int, str]:
        """Documents hors du principal, lus EN PARALLÈLE. La borne porte sur les
        iframes ESSAYÉES : portée sur les lectures réussies, une page à cent
        iframes muettes aurait consommé cent délais à la suite.

        Rend aussi le nombre de documents qui manquent, et l'adresse de la page quand son shadow DOM
        a été lu (vide : inconnue)."""
        self._forget_closed_popups()
        missing = 0
        reads: list[tuple[str, Awaitable[str], Any]] = []
        shadow_at: set[str] = set()
        moved: set[int] = set()         # iframes et popups parties sur un autre site pendant la lecture
        frames: list[tuple[str, Any]] = []
        for page in [self._page, *self._popups]:
            popup = page is not self._page
            # Shadow DOM d'une popup : même document que la popup elle-même.
            label = str(getattr(page, "url", "") or "popup") if popup else SHADOW_SOURCE
            if page is not None and hasattr(page, "evaluate"):
                reads.append((label, page.evaluate(SHADOW_HTML_JS), page))
            for frame in list(getattr(page, "frames", None) or []):
                if frame == getattr(page, "main_frame", None):
                    # Document d'une popup : HORS quota, sans quoi vingt iframes
                    # vides suffiraient à le cacher. Celui de la page soumise est
                    # déjà lu par `capture._capture_dom`.
                    if popup:
                        reads.append((label, frame.content(), page))
                else:
                    frames.append((str(getattr(frame, "url", "") or ""), frame))
        # Les iframes qui ont une adresse d'abord ; celles qui n'en ont pas
        # (`srcdoc`, écrites par script) ensuite — contenant classique de faux
        # formulaire, on les lit aussi, mais elles ne coûtent rien à multiplier.
        frames.sort(key=lambda f: f[0] in ("", "about:blank"))
        missing += len(frames[MAX_FRAMES:])
        for url, frame in frames[:MAX_FRAMES]:
            reads.append((url or "iframe", frame.content(), frame))
            if hasattr(frame, "evaluate"):
                reads.append((url or "iframe", frame.evaluate(SHADOW_HTML_JS), frame))

        def kind(page: Any) -> str:
            return "popup" if page in self._popups else "iframe"

        async def read(source: str, content: Awaitable[str], place: Any) -> Optional[tuple[str, str]]:
            nonlocal missing
            before = str(getattr(place, "url", "") or "")
            try:
                answer = await asyncio.wait_for(content, _FRAME_TIMEOUT_S)
            except Exception:  # noqa: BLE001 - cadre détaché, muet ou inaccessible
                missing += 1
                return None
            after = str(getattr(place, "url", "") or "")
            if source == SHADOW_SOURCE:
                shadow_at.add(after if same_origin(before, after) else "")
            elif not same_origin(source, after):
                moved.add(id(place))
            html, cut = shadow_html(answer)     # `content()` rend une simple chaîne
            missing += cut or len(html) > _MAX_DOCUMENT_CHARS
            return (source[:SOURCE_CHARS], html[:_MAX_DOCUMENT_CHARS]) if html and html.strip() else None

        kept, total = [], 0
        closed = [closed_shadows(page, SHADOW_SOURCE if page is self._page else str(page.url or "popup"))
                  for page in [self._page, *self._popups] if self._pierce and page is not None]
        *found, hidden = await asyncio.gather(*(read(*r) for r in reads), asyncio.gather(*closed))
        # Le nom d'un document réunit ses indices : il ne suit pas une adresse qui change sans quitter le
        # site. S'il l'a quitté, tout ce qu'on en a lu perd son adresse, mais reste ensemble.
        found = [(kind(place), doc[1]) if doc and id(place) in moved else doc for doc, (_, _, place) in zip(found, reads)]
        self.closed_roots = any(some for _, _, some, _ in hidden)
        for documents, cut, _, address in hidden:
            if any(source == SHADOW_SOURCE for source, _ in documents):
                shadow_at.add(address)
            found += documents
            missing += cut
        for doc in found:
            if doc is None:
                continue
            total += len(doc[1])
            if total > _MAX_DOCUMENTS_TOTAL_CHARS:
                missing += 1
                continue
            kept.append(doc)
        # Deux lectures, une seule étiquette : elles doivent s'accorder.
        agreed = bool(shadow_at) and all(same_origin(one, other) for one in shadow_at for other in shadow_at)
        return kept, missing, next(iter(shadow_at)) if agreed else ""

    async def _last_look_at_workers(self) -> None:
        """Ce que les workers ont demandé depuis la dernière relecture."""
        await asyncio.gather(*(asyncio.wait_for(self._read_worker_urls(w), _FRAME_TIMEOUT_S)
                               for w in list(self._workers)), return_exceptions=True)

    async def finish(self, timeout: float, final: bool = True) -> Observed:
        """Rassemble tout en `timeout` secondes au plus. À appeler page OUVERTE
        (iframes et corps de script ne se lisent plus après), et sans jamais lever.

        Ce qui n'a pas abouti est rendu PARTIEL et compté dans `dropped`. Une page
        ne doit pas pouvoir échanger sa lenteur contre un résultat vide qui
        s'annonce complet.

        `final=False` : un simple état des lieux. Rien n'est interrompu."""
        deadline = time.monotonic() + timeout
        documents: list[tuple[str, str]] = []
        shadow_address = ""
        try:
            (documents, missing, shadow_address), _ = await asyncio.gather(self.documents(), self._last_look_at_workers())
        except Exception:  # noqa: BLE001 - page morte : on garde le reste
            missing = 1
        unread = missing
        if final:
            for follower in self._workers.values():
                follower.cancel()
        scripts = [*self._scripts.values(), *self._worker_scripts.values()]
        tasks = [task for _, task in [*self._downloads, *scripts]]
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline - time.monotonic()))
            missing += len(pending)
        missing += len(self._unread_workers) + self.unread_imports
        unread += self.unread
        if final:
            for task in self._being_read():
                task.cancel()
        # En session, une copie : ce qui manque à ce relevé ne manquera peut-être pas au suivant.
        yara = self.yara if final else self.yara.fork()
        for _ in range(unread):
            yara.skip()
        # Des copies : en session, les fiches continuent de se remplir.
        return Observed(
            downloads=self.downloads,
            scripts=[info.model_copy() for info, _ in scripts],
            popups=[*self._closed_popups, *map(_address, self._popups)],
            documents=documents,
            dropped=self.dropped + missing,
            yara=yara,
            shadow_address=shadow_address,
        )

    def _being_read(self) -> list[Any]:
        """Fichiers (même évincés de la liste) et scripts dont la lecture n'est pas finie."""
        scripts = [task for _, task in [*self._scripts.values(), *self._worker_scripts.values()]]
        return [task for task in [*self._reading, *scripts] if not task.done()]

    @property
    def unread(self) -> int:
        return len(self._being_read()) + len(self._unread_workers) + self.unread_imports

    @property
    def unread_imports(self) -> int:
        """Scripts qu'un worker a importés sans pouvoir les relire, sauf ceux que la page a
        chargés aussi : on les a lus par elle."""
        known = {url for url, (info, _) in self._scripts.items() if info.sha256}
        return len(self._missing_imports - known)

    @property
    def downloads(self) -> list[Download]:
        return [info.model_copy() for info, _ in self._downloads]


async def closed_shadows(page: Any, label: str) -> tuple[list[tuple[str, str]], int, bool, str]:
    """`(source, html)` des shadow roots FERMÉS de la page (`label`) et de ses iframes, avec
    ceux qu'ils contiennent, ce qui en manque, s'il y en a, et l'adresse de la page. Chromium ne les livre qu'au protocole de
    débogage. Un seul document par source : c'est ensemble qu'ils s'affichent."""
    roots: list[tuple[str, int]] = []
    texts: dict[str, list[str]] = {}
    address = ""
    try:
        async with asyncio.timeout(_PIERCE_TIMEOUT_S):
            session = await page.context.new_cdp_session(page)
            tree = await session.send("DOM.getDocument", {"depth": -1, "pierce": True})
            address = str(tree["root"].get("documentURL") or "")
            if label != SHADOW_SOURCE and address and not same_origin(label, address):
                label = address
            todo = [(tree["root"], label, False)]
            while todo:
                node, source, inside = todo.pop()
                for root in node.get("shadowRoots", ()):
                    kind = root.get("shadowRootType")
                    # Ouvert dans un fermé : tout aussi hors de portée des scripts.
                    hidden = kind == "closed" or (inside and kind == "open")
                    if hidden:
                        roots.append((source, root["nodeId"]))
                    todo.append((root, source, hidden))
                todo += [(child, source, inside) for child in node.get("children", ())]
                if frame := node.get("contentDocument"):
                    # `frame.content()` ne lit pas ce que l'iframe porte dans SES shadow roots
                    # fermés ; ses roots ouverts, si, où qu'elle soit posée.
                    todo.append((frame, str(frame.get("documentURL") or "iframe"), False))
            for source, node_id in roots[:_MAX_CLOSED_ROOTS]:
                answer = await session.send("DOM.getOuterHTML", {"nodeId": node_id})
                texts.setdefault(source, []).append(answer["outerHTML"])
            await session.detach()
    except Exception:  # noqa: BLE001 - page morte, figée ou démesurée
        cut = 1
    else:
        cut = max(0, len(roots) - _MAX_CLOSED_ROOTS)
    joined = {source: "\n".join(parts) for source, parts in texts.items()}
    cut += sum(len(html) > _MAX_DOCUMENT_CHARS for html in joined.values())
    return [(source[:SOURCE_CHARS], html[:_MAX_DOCUMENT_CHARS]) for source, html in joined.items()], cut, bool(roots), address


async def document_id(page: Any, engine: str) -> Optional[str]:
    """Ce qui distingue le DOCUMENT affiché d'un autre, hors de portée de la page : son adresse
    ne dit rien, `history.pushState` la change sans rien charger. `None` : inconnu."""
    with contextlib.suppress(Exception):
        async with asyncio.timeout(_DOCUMENT_ID_TIMEOUT_S):
            if engine != "chromium":
                # Camoufox évalue dans un contexte isolé : la page ne peut pas y mentir.
                return str(await page.evaluate("performance.timeOrigin"))
            session = await page.context.new_cdp_session(page)
            tree = await session.send("Page.getFrameTree")
            await session.detach()
            return str(tree["frameTree"]["frame"]["loaderId"])
    return None


def _address(popup: Any) -> str:
    return str(getattr(popup, "url", "") or "about:blank")[:_POPUP_URL_CHARS]


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


async def _sized(info: ScriptInfo, size: Any) -> None:
    info.size = size if isinstance(size, int) else None


async def _discard(download: Any) -> None:
    """Interrompt et supprime : annuler un téléchargement DÉJÀ fini laisse son fichier."""
    for action in ("cancel", "delete"):
        with contextlib.suppress(Exception):
            await asyncio.wait_for(getattr(download, action)(), _BODY_TIMEOUT_S)


async def _quietly(awaitable: Awaitable[Any]) -> None:
    with contextlib.suppress(Exception):
        await awaitable
