# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTML soumis, ouvert sans réseau. Mêmes relevés que la capture d'une URL
(`runner_recon.observe`) : un fichier qui construit son piège à l'ouverture vaut la page
qui l'affiche en clair. Le texte soumis est jugé aussi, car ses scripts peuvent l'effacer."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from playwright.async_api import async_playwright

from engine.result import Incomplete, OcularResult, StealthInfo
from engine.static import HtmlScan, scan_html
from engine.wrapper import NetworkCapture, ResultBuilder, emit_wrapper, sha256_ref
from engine.yara_scan import YaraScan
from ocular_logging import get_logger
from ocular_settings import capture_observe_seconds
from runner_recon.capture import announces_redirect, bounded_dom, final_screenshots, leave
from runner_recon.observe import Observed, PageObserver
from runner_recon.report import NOTHING_OBSERVED, dom_info, is_browser_error_page, page_verdict, scan_page, with_dropped

# CRITIQUE : stdout du runner = wrapper JSON pur consommé par broker/launcher.py.
# Tous les logs partent donc sur stderr, jamais sur stdout — garanti par
# `ocular_logging.get_logger` lui-même, qui n'expose PLUS de paramètre `stream`
# (le flux n'est pas un choix d'appelant : cf. sa docstring).
log = get_logger("runner")

# Durée totale visée, sous l'échéance du broker (`sandbox/containers.py:TIMEOUTS`, 60 s).
# Une page figée se fait lire moins longtemps ; elle ne fait pas perdre le résultat.
_BUDGET_S = 34.0
_AFTER_OBSERVATION_S = 18.0
_FINISH_TIMEOUT_S = 8.0
_SCREENSHOT_TIMEOUT_S = 5.0
_DOM_TIMEOUT_S = 5.0
_ANSWER_TIMEOUT_S = 2.0

# Sans rien de tout cela, un document ne peut plus changer une fois chargé : l'observer
# des secondes n'apprendrait rien. Dans le doute, on observe.
_CAN_ACT_RE = re.compile(r"<script|<i?frame|<object|<embed|http-equiv|\bon[a-z]+\s*=", re.IGNORECASE)

_Document = tuple[bytes, str, str]      # DOM, titre, adresse
_NO_DOCUMENT: _Document = (b"", "", "about:blank")


@dataclass
class _Seen:
    """Rempli au fil de l'eau : une panne garde ce qui a déjà été vu."""
    first: _Document = _NO_DOCUMENT          # à l'affichage : ce que la page peut effacer ensuite
    document: _Document = _NO_DOCUMENT
    screenshots: list[tuple[int, str, bytes]] = field(default_factory=list)
    observed: Observed = NOTHING_OBSERVED
    browser_error: bool = False
    incomplete: Optional[Incomplete] = None


async def _open(html: str, capture: NetworkCapture, yara: YaraScan, seen: _Seen, timeout_ms: int,
                deadline: float) -> None:
    def left(reserve: float = 0.0) -> float:
        return max(1.0, deadline - reserve - time.monotonic())

    async def read(page: Any) -> _Document:
        """Le document affiché, s'il est bien celui de la page : partie ailleurs, elle
        n'a trouvé que l'erreur du navigateur, faute de réseau."""
        seen.browser_error = await is_browser_error_page(page, _ANSWER_TIMEOUT_S)
        if seen.browser_error:
            return _NO_DOCUMENT
        return await bounded_dom(page, "about:blank", capture.console, min(_DOM_TIMEOUT_S, left()))

    async with async_playwright() as p:
        # isolation réseau assurée par le conteneur (--network none) ; on désactive la
        # same-origin policy pour que les réponses réseau (y compris cross-origin) soient
        # bien remontées via l'event "response" (sinon CORS masque le status même quand le
        # réseau est réellement joignable, cf. task-6-report.md)
        browser = await p.chromium.launch(args=["--no-sandbox", "--disable-web-security"])
        page = await (await browser.new_context(viewport={"width": 1280, "height": 720})).new_page()
        observer = PageObserver(capture, pierce=True)
        observer.yara = yara
        observer.attach(page)
        observer.note_document()
        try:
            await page.set_content(html, wait_until="load", timeout=timeout_ms)
        except Exception as exc:  # noqa: BLE001 - rendu partiel : on capture ce qu'on peut
            capture.console.append({"level": "error", "text": f"render timeout/error: {type(exc).__name__}",
                                    "location": "ocular-runner"})
        seen.first = seen.document = await read(page)
        with contextlib.suppress(Exception):
            png = await page.screenshot(full_page=True, timeout=1000 * min(_SCREENSHOT_TIMEOUT_S, left()))
            seen.screenshots.append((0, "initial", png))
        if _CAN_ACT_RE.search(html) and not page.is_closed():
            low, high = capture_observe_seconds()
            room = left(_AFTER_OBSERVATION_S)
            await observer.settle(min(low, room), min(high, room), expects_redirect=lambda: announces_redirect(page))
            last = await read(page)
            seen.document = last if last[0] else seen.document
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(final_screenshots(page, observer, seen.screenshots),
                                       min(2 * _SCREENSHOT_TIMEOUT_S, left(_FINISH_TIMEOUT_S)))
            if not last[0] and not seen.browser_error:
                seen.incomplete = "page_unreadable"
        elif not seen.document[0]:
            seen.incomplete = "page_unreadable"
        seen.observed = await observer.finish(min(_FINISH_TIMEOUT_S, left()))
        if page.is_closed():
            seen.incomplete = "browser_failed"
        with contextlib.suppress(Exception):
            await asyncio.wait_for(browser.close(), _ANSWER_TIMEOUT_S)


def _same_page(earlier: HtmlScan, later: HtmlScan) -> HtmlScan:
    """Le texte soumis et ce qu'il devient sont UNE page : leurs indices se corroborent.
    Ce qui figure dans les deux n'est compté qu'une fois."""
    known = {(f.rule, f.match, f.deep) for f in earlier.findings if not f.source}
    added = [f for f in later.findings if f.source or (f.rule, f.match, f.deep) not in known]
    return later._replace(
        findings=[*earlier.findings, *added],
        chars_dropped=max(earlier.chars_dropped, later.chars_dropped),
        findings_dropped=max(earlier.findings_dropped, later.findings_dropped))


def render_html(html: str, job_id: str, render_timeout_ms: int = 15000) -> tuple[OcularResult, dict[str, bytes]]:
    started = time.monotonic()
    raw = html.encode("utf-8", "replace")
    log.info("job_id=%s render start html_bytes=%d", job_id, len(raw))
    # Ne dépend PAS du navigateur : toujours disponible, même si le rendu échoue.
    submitted = scan_html(html)
    yara = YaraScan()
    yara.read(raw, content="document", source="")
    capture = NetworkCapture()
    seen = _Seen(observed=NOTHING_OBSERVED._replace(yara=yara))
    try:
        deadline = started + _BUDGET_S
        asyncio.run(asyncio.wait_for(_open(html, capture, yara, seen, render_timeout_ms, deadline),
                                     deadline + _FINISH_TIMEOUT_S - time.monotonic()))
    except Exception as exc:  # noqa: BLE001 - navigateur absent, mort ou figé : on rend ce qu'on a
        seen.incomplete = seen.incomplete or "browser_failed"
        capture.console.append({"level": "error", "text": f"browser failure: {type(exc).__name__}",
                                "location": "ocular-runner"})
        log.warning("job_id=%s browser failure err=%s", job_id, type(exc).__name__)

    dom_html, title, final_url = seen.document
    shown, earlier = seen.observed, submitted
    if seen.first[0] != dom_html:
        first = seen.first[0].decode("utf-8", "replace")
        yara.read(seen.first[0], content="document", source="")
        earlier = _same_page(submitted, scan_html(first))
        shown = shown._replace(documents=[*shown.documents, ("initial", first)])     # pour ses formulaires
    scan = _same_page(earlier, scan_page(dom_html, seen.observed))
    builder = ResultBuilder()
    for shot in seen.screenshots:
        builder.add_screenshot(*shot)
    builder.set_dom(dom_html)
    result, blobs = builder.build(
        job_id=job_id,
        profile="analysis",
        target="inline-html",
        input_hash=sha256_ref(raw),
        verdict=page_verdict(dom_html, scan, seen.observed, seen.browser_error or seen.incomplete is not None),
        dom_info=dom_info(dom_html or raw, title, final_url, capture.redirect_chain(), shown),
        stealth=StealthInfo(engine="chromium"),
        static_findings=scan,
        network=capture.network,
        console=capture.console,
        truncation=with_dropped(capture.truncation(), seen.observed.dropped),
        downloads=seen.observed.downloads,
        scripts=seen.observed.scripts,
        incomplete=seen.incomplete,
    )
    duration_ms = int((time.monotonic() - started) * 1000)
    log.info("job_id=%s render done verdict=%s duration_ms=%d",
              job_id, result.verdict, duration_ms)
    return result, blobs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-id", required=True)
    args = ap.parse_args()
    html = sys.stdin.read()
    result, blobs = render_html(html, args.job_id)
    emit_wrapper(result, blobs)
    return 0


if __name__ == "__main__":
    leave(main())
