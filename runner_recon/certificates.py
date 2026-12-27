# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sites dont le navigateur refuse le certificat : on passe l'avertissement, et on le dit.

Le geste est celui d'un visiteur, dans la même page (« accepter le risque ») : les cookies, la
chaîne de redirections et un lien qui ne marche qu'une fois sont gardés. Tolérer d'avance tous
les certificats serait plus simple, mais une page le verrait, en chargeant une image d'un site
au certificat faux. Un site sous HSTS reste fermé : personne ne peut y passer outre.

L'exception vaut pour tout le navigateur : jamais dans un navigateur partagé, où une autre page
du même site s'ouvrirait sans qu'on sache que son certificat est refusé."""
from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import urlsplit

from engine.result import StaticFinding
from engine.verdict import UNTRUSTED_CERTIFICATE
from engine.wrapper import is_main_frame_navigation
from runner_recon.report import GOTO_LEFT_THE_PAGE

_TLS_ERROR_RE = re.compile(r"SEC_ERROR_|SSL_ERROR_|MOZILLA_PKIX_|ERR_CERT_")
_CODE_RE = re.compile(r"(?:SEC_ERROR|SSL_ERROR|MOZILLA_PKIX|ERR_CERT)_[A-Z_]{1,60}")
_REASONS = {
    "SEC_ERROR_EXPIRED_CERTIFICATE": "expiré",
    "ERR_CERT_DATE_INVALID": "expiré, ou pas encore valable",
    "MOZILLA_PKIX_ERROR_NOT_YET_VALID_CERTIFICATE": "pas encore valable",
    "SSL_ERROR_BAD_CERT_DOMAIN": "fait pour un autre site",
    "ERR_CERT_COMMON_NAME_INVALID": "fait pour un autre site",
    "SEC_ERROR_UNKNOWN_ISSUER": "émis par une autorité inconnue",
    "ERR_CERT_AUTHORITY_INVALID": "émis par une autorité inconnue",
    "MOZILLA_PKIX_ERROR_SELF_SIGNED_CERT": "signé par le site lui-même",
}
_MAX_IN_A_ROW = 3           # un site refusé peut mener à un autre
_MAX_POPUPS = 3
_MAX_FRAMES = 20
_MAX_FOUND = 50
_ANSWER_S = 3.0
_WARNING_S = 3.0            # `goto` échoue avant que l'avertissement soit affiché
_OPENS_S = 20.0

# `null` : ni avertissement, ni autre page d'erreur du navigateur.
_WARNING_JS = """() => {
  if (!document.documentURI.startsWith("about:certerror")) return document.documentURI.startsWith("about:neterror") ? {} : null;
  let code = "";
  try { code = String(document.getFailedCertSecurityInfo().errorCodeString); } catch (_) {}
  return {address: location.href.slice(0, 2000), code};
}"""
_ACCEPT_JS = "async () => { await document.addCertException(true); location.reload(); }"


def _host(address: str) -> str:
    try:
        return urlsplit(address).netloc.lower()
    except ValueError:
        return address


class RefusedCertificates:
    """`alone` : ce navigateur n'a pas d'autre page, on peut y accepter un certificat."""

    def __init__(self, page: Any, console: list[dict], engine: str = "camoufox", alone: bool = True) -> None:
        self._page, self._console = page, console
        self._firefox = engine == "camoufox"
        self._accepts = self._firefox and alone
        self._looks: set[asyncio.Task] = set()
        self._found: dict[tuple[Optional[str], str, str], StaticFinding] = {}

    @property
    def findings(self) -> tuple[StaticFinding, ...]:
        return tuple(self._found.values())

    def on(self, address: str) -> tuple[StaticFinding, ...]:
        """Ceux du site de `address` seulement : une session en visite plusieurs."""
        return tuple(f for f in self._found.values() if _host(f.match) == _host(address))

    def watch(self) -> None:
        """Session : l'analyste peut passer un avertissement à la main. On note chacun dès qu'il s'affiche."""
        def failed(request: Any) -> None:
            if is_main_frame_navigation(self._page, request) and _TLS_ERROR_RE.search(str(request.failure or "")):
                task = asyncio.create_task(self._shown())
                self._looks.add(task)
                task.add_done_callback(self._looks.discard)
        self._page.on("requestfailed", failed)

    async def _shown(self) -> Optional[dict]:
        until = time.monotonic() + _WARNING_S
        while (warning := await self._warning(self._page)) is None and time.monotonic() < until:
            await asyncio.sleep(0.1)
        if not warning or not warning.get("address"):
            return None
        self._note(str(warning["address"]), str(warning.get("code")))
        return warning

    def _note(self, address: str, code: str, source: Optional[str] = None) -> None:
        known = (source, _host(address), code)
        if known in self._found or len(self._found) >= _MAX_FOUND:
            return
        code = code if _CODE_RE.fullmatch(code) else ""
        reason = _REASONS.get(code) or (f"refusé ({code})" if code else "refusé")
        self._found[known] = StaticFinding(rule=UNTRUSTED_CERTIFICATE, severity="medium", match=address[:200], line=0,
                                           context=f"certificat {reason} : le navigateur avertit avant d'ouvrir ce site",
                                           source=source)
        self._console.append({"level": "warning", "text": f"certificat {reason}"})

    async def _warning(self, place: Any) -> Optional[dict]:
        with contextlib.suppress(Exception):            # page qui part, cadre détaché
            said = await asyncio.wait_for(place.evaluate(_WARNING_JS), _ANSWER_S)
            return said if isinstance(said, dict) else None
        return None

    async def opens_after(self, failure: Exception, timeout: float) -> Optional[bool]:
        """Après un `goto` qui a échoué. `None` : ce n'est pas affaire de certificat."""
        said = str(failure)
        if not _TLS_ERROR_RE.search(said):
            return None
        if not self._firefox:
            if not (code := re.search(r"ERR_CERT_[A-Z_]{1,60}", said)):
                return None
            self._note(str(getattr(self._page, "url", "") or ""), code.group())
            return False
        return await self._pass(self._page, timeout) if await self._shown() else None

    async def pass_through(self, timeout: float, popups: Sequence[Any] = ()) -> bool:
        """La page, ou une fenêtre qu'elle a ouverte, bute-t-elle sur un avertissement ? `True` :
        il est passé, il y a autre chose à voir. Une iframe refusée ne s'ouvre pas : on le note."""
        if not self._firefox:
            return False
        until = time.monotonic() + timeout
        opened = False
        for place in (self._page, *popups[:_MAX_POPUPS]):
            opened |= await self._pass(place, max(0.1, until - time.monotonic()))
        framed = [frame for page in (self._page, *popups[:_MAX_POPUPS]) for frame in list(getattr(page, "frames", None) or [])
                  if frame != getattr(page, "main_frame", None)][:_MAX_FRAMES]
        for warning in await asyncio.gather(*map(self._warning, framed)):
            if warning and warning.get("address"):      # le cadre lui-même n'a plus d'adresse
                self._note(str(warning["address"]), str(warning.get("code")), str(warning["address"]))
        return opened

    async def _pass(self, page: Any, timeout: float) -> bool:
        until = time.monotonic() + min(timeout, _OPENS_S)
        opened, before = False, None
        for _ in range(_MAX_IN_A_ROW):
            warning = await self._warning(page)
            if not warning or not warning.get("address"):
                return opened
            address = str(warning["address"])
            self._note(address, str(warning.get("code")), None if page is self._page else address)
            if not self._accepts or (address, warning.get("code")) == before:       # l'accepter n'a rien changé
                return opened
            before = address, warning.get("code")
            try:
                async with page.expect_navigation(wait_until="domcontentloaded",
                                                  timeout=1000 * max(0.1, until - time.monotonic())):
                    await page.evaluate(_ACCEPT_JS)
            except Exception as exc:  # noqa: BLE001 - l'état de la page dit ce qu'il en est
                if any(mark in str(exc) for mark in GOTO_LEFT_THE_PAGE):
                    return True
                if not _TLS_ERROR_RE.search(str(exc)):
                    self._console.append({"level": "warning", "text": f"certificat accepté : {type(exc).__name__}"})
                    return True
                await asyncio.sleep(0.3)        # l'avertissement suivant s'affiche
            else:
                opened = True
        return opened
