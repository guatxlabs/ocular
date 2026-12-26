# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture légère : les relevés de `runner_recon.capture`, sous Chromium sans interface.

Mesuré sur de vraies pages, seules dans leur conteneur : ~3 s de CPU, contre ~10 sous Camoufox. Deux limites en
découlent, et le broker en tient compte (`broker.light`) :
- un site peut reconnaître ce navigateur, on ne cherche pas à le tromper au-delà de l'évidence ;
- Chromium ne démarre pas avec son propre bac à sable dans un conteneur sans privilèges. Le
  conteneur est sa seule prison : pas de réseau, et V8 sans compilation à la volée, d'où
  viennent la plupart de ses failles."""
from __future__ import annotations

import asyncio
import contextlib
import html
import json
import os
import re
import sys
from collections.abc import AsyncIterator
from typing import Any

from engine import sent_bodies
from engine.egress_policy import RoutedBrowser, maybe_start_egress_guard
from engine.result import FirstLook, OcularResult
from engine.shared_workers import LEFT_TO_US, SharedWorkers
from engine.wrapper import _max_post_data_bytes, emit_job
from runner_recon.capture import capture_batch, leave

_ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--disable-quic",
    "--js-flags=--jitless",
]
# Réglage d'accessibilité ordinaire. Sans carte graphique, une page animée coûte sinon jusqu'à
# trois fois son prix, à redessiner soixante fois par seconde ce que personne ne regarde.
_PAGE_OPTIONS = {"reduced_motion": "reduce", "viewport": {"width": 1280, "height": 720}}
_MIN_TEXT = 20
_WORDLESS = ("script", "style", "noscript", "template", "title")


def _user_agent(playwright: Any) -> str:
    """Celui de Chrome sous Linux, à la version réellement lancée. Par défaut, il annonce
    `HeadlessChrome`."""
    known = playwright.devices["Desktop Chrome"]["user_agent"]
    return re.sub(r"\([^)]*\)", "(X11; Linux x86_64)", known, count=1)


@contextlib.asynccontextmanager
async def _chromium_session() -> AsyncIterator[RoutedBrowser]:
    guard, proxy_kwargs = await maybe_start_egress_guard()
    try:
        from playwright.async_api import async_playwright
        os.environ[LEFT_TO_US] = "1"
        sent_bodies.ask_for_them(_max_post_data_bytes() + 1)      # un octet de plus que gardé : la coupe se voit
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                args=[*_ARGS, f"--user-agent={_user_agent(playwright)}"], **proxy_kwargs)
            routed = None
            try:
                routed = RoutedBrowser(browser, proxy_kwargs, _PAGE_OPTIONS, await SharedWorkers.start(browser))
                yield routed
            finally:
                if routed is not None:
                    await routed.stop()
                await browser.close()
    finally:
        if guard is not None:
            await guard.stop()


def has_text(document: str) -> bool:
    """La page affiche-t-elle des mots ? Une page blanche, ou faite d'une seule image, est ce
    qu'un site montre volontiers à un robot. Avance toujours, quel que soit le document."""
    folded, at, seen = document.lower(), 0, 0
    while at < len(document):
        tag = folded.find("<", at)
        end = len(document) if tag < 0 else tag
        # `unescape` : des espaces insécables ne sont pas des mots.
        seen += len("".join(html.unescape(document[at:end][:1000]).split()))
        if seen >= _MIN_TEXT:
            return True
        if tag < 0:
            return False
        closing = "-->" if folded.startswith("<!--", tag) else next(
            (f"</{name}" for name in _WORDLESS if folded.startswith(name, tag + 1)), "")
        if closing:
            tag = folded.find(closing, tag + 1)
            if tag < 0:
                return False
        at = folded.find(">", tag) + 1
        if not at:
            return False
    return False


def _emit(job_id: str, result: OcularResult, blobs: dict[str, bytes]) -> None:
    document = blobs.get(result.artifacts.dom_html_ref or "", b"")
    if document and not has_text(document.decode("utf-8", "replace")):
        result.first_look = FirstLook(verdict=result.verdict, doubts=["no_text"])
    emit_job(job_id, result, blobs)


def main() -> int:
    """`{"jobs": [{"job_id", "url"}]}` sur l'entrée, un résultat par ligne sur la sortie."""
    asyncio.run(capture_batch(json.load(sys.stdin)["jobs"], _emit, _chromium_session, "chromium"))
    return 0


if __name__ == "__main__":
    leave(main())
