# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sites dont le navigateur refuse le certificat : on passe l'avertissement, et on le dit.

Le geste est celui d'un visiteur, dans la même page (« accepter le risque ») : les cookies, la
chaîne de redirections et un lien qui ne marche qu'une fois sont gardés. Tolérer d'avance tous
les certificats serait plus simple, mais une page le verrait, en chargeant une image d'un site
au certificat faux. Un site sous HSTS reste fermé : personne ne peut y passer outre.

L'exception vaut pour tout le navigateur : jamais dans un navigateur partagé, où une autre page
du même site s'ouvrirait sans qu'on sache que son certificat est refusé.

Quand la connexion chiffrée échoue pour une autre raison, personne ne peut ouvrir le lien. La même
adresse est relue en `http` ; sauf si rien n'écoutait en `https`, on dit que ce n'est pas la page du lien."""
from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import urlsplit

from engine.result import StaticFinding
from engine.verdict import HTTPS_FAILED, UNTRUSTED_CERTIFICATE
from runner_recon.observe import MAX_POPUPS, SOURCE_CHARS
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
# Le code est lu en tête du message : la suite cite le lien, donc du texte choisi par la page.
_GOTO_CODE_RE = re.compile(r"Page\.goto: (?:net::)?([A-Z_]{4,80}|Timeout )")
# Rien n'écoute en https, ou le nom n'existe pas. `PROXY`, `TUNNEL` : c'est notre filtre qui le dit.
_NOBODY_RE = re.compile(r"NS_ERROR_(CONNECTION_REFUSED|UNKNOWN_HOST|PROXY_[A-Z_]+)"
                        r"|ERR_(CONNECTION_REFUSED|NAME_NOT_RESOLVED|TUNNEL_CONNECTION_FAILED|PROXY_CONNECTION_FAILED)")
_SAYS_ERROR = "répond par une erreur"
_HTTPS_FAILURES = (
    (re.compile("VERSION|CYPHER|CIPHER"), "n'accepte pas le chiffrement d'un navigateur actuel"),
    (re.compile("RX_RECORD_TOO_LONG|ERR_SSL_PROTOCOL_ERROR"), "ne parle pas https"),
    (re.compile("ERROR_RESPONSE|HTTP_RESPONSE_CODE_FAILURE"), _SAYS_ERROR),
    (re.compile("RESET|CLOSED|EMPTY_RESPONSE"), "coupe la connexion"),
    (re.compile("^Timeout |TIMEOUT|TIMED_OUT"), "ne répond pas à temps"),
)
_MAX_IN_A_ROW = 3           # un site refusé peut mener à un autre
_MAX_FRAMES = 40
_MAX_ALIKE = 30
_ANSWER_S = 3.0
_WARNING_S = 3.0            # `goto` échoue avant que l'avertissement soit affiché
_OPENS_S = 20.0

# `null` : ni avertissement, ni autre page d'erreur du navigateur. Sans `address` : une autre erreur.
_WARNING_JS = """() => {
  if (document.documentURI.startsWith("about:neterror")) {
    try { return {code: String(document.getNetErrorInfo().errorCodeString)}; } catch (_) { return {}; }
  }
  if (!document.documentURI.startsWith("about:certerror")) return null;
  let code = "";
  try { code = String(document.getFailedCertSecurityInfo().errorCodeString); } catch (_) {}
  // Sans les identifiants (`https://xxx@site`) : assez longs, ils repousseraient le nom du site hors de la coupe.
  return {address: (location.protocol + "//" + location.host + location.pathname + location.search).slice(0, 2000), code};
}"""
_ACCEPT_JS = "async () => { await document.addCertException(true); location.reload(); }"


def _site(address: str) -> str:
    """Hôte et port : ce que vise un certificat."""
    try:
        parts = urlsplit(address)
        return f"{parts.hostname}:{parts.port or 443}"
    except ValueError:
        return address


def _is_frame(place: Any) -> bool:
    return hasattr(place, "is_detached")


class RefusedCertificates:
    """`alone` : ce navigateur n'a pas d'autre page, on peut y accepter un certificat."""

    def __init__(self, page: Any, console: list[dict], engine: str = "camoufox", alone: bool = True) -> None:
        self._page, self._console = page, console
        self._firefox = engine == "camoufox"
        self._accepts = self._firefox and alone
        self._looks: set[asyncio.Task] = set()
        # (document, site, raison) -> détection, et la fenêtre ou le cadre où on l'a vue (`None` : la page).
        self._found: dict[tuple[int, str, str], tuple[StaticFinding, Any]] = {}
        self._elsewhere: tuple[StaticFinding, ...] = ()     # la page lue n'est pas celle du lien
        self._answered = False                              # même par une simple redirection
        self._status: Any = None                            # de la dernière réponse
        page.on("response", self._heard)

    def _heard(self, response: Any) -> None:
        self._answered, self._status = True, getattr(response, "status", None)

    @property
    def refused(self) -> bool:
        return bool(self._found)

    @property
    def findings(self) -> tuple[StaticFinding, ...]:
        return (*(finding for finding, _ in self._found.values()), *self._elsewhere)

    async def https_failure(self, failure: Exception) -> Optional[str]:
        """Pourquoi le lien `https` n'a rien donné. `None` : ce site n'a pas de `https`."""
        read = _GOTO_CODE_RE.match(str(failure))
        code = read.group(1) if read else ""
        if _NOBODY_RE.fullmatch(code) and not self._answered:
            return None
        if "EMPTY_RESPONSE" in code and isinstance(self._status, int) and self._status >= 400:
            return _SAYS_ERROR                          # même message que pour une connexion coupée
        if self._firefox and "SSL_ERROR" in code:       # souvent `UNKNOWN` ; sa page d'erreur est plus précise
            code = str((await self._warning(self._page) or {}).get("code") or code)
        return next((why for known, why in _HTTPS_FAILURES if known.search(code)), "échoue")

    def read_in_http(self, link: str, why: str, opened: bool) -> None:
        now = str(self._page.url)
        if opened and urlsplit(now).scheme == "https" and _site(now) == _site(link):
            return                                      # le second essai a bien ouvert ce site
        read = "la page lue est celle de l'adresse en http, pas celle du lien" if opened else "aucune page n'a pu être lue"
        self._elsewhere = (StaticFinding(rule=HTTPS_FAILED, severity="medium", match=link[:200], line=0,
                                         context=f"en https, ce site {why} : {read}"),)

    def on(self, address: str) -> tuple[StaticFinding, ...]:
        """Ceux de ce qui est à l'écran seulement : une session visite plusieurs sites."""
        sites = {_site(address)} | {_site(str(frame.url)) for page in self._page.context.pages for frame in page.frames}
        return tuple(finding for (_, site, _), (finding, place) in self._found.items()
                     if site in sites or (_is_frame(place) and not place.is_detached()))

    def watch(self) -> None:
        """Session : l'analyste peut passer un avertissement à la main. On note chacun dès qu'il
        s'affiche, dans la page, ses fenêtres et leurs cadres."""
        def look(place: Any) -> None:
            task = asyncio.create_task(self._shown(place))
            self._looks.add(task)
            task.add_done_callback(self._looks.discard)

        def failed(request: Any) -> None:
            # Le premier départ d'une fenêtre n'a pas encore de cadre : `page` s'en charge.
            with contextlib.suppress(Exception):
                if request.is_navigation_request() and _TLS_ERROR_RE.search(str(request.failure or "")):
                    frame = request.frame
                    look(frame.page if frame == frame.page.main_frame else frame)
        self._page.context.on("requestfailed", failed)
        self._page.context.on("page", look)

    async def _shown(self, place: Any) -> bool:
        until = time.monotonic() + _WARNING_S
        while (warning := await self._warning(place)) is None and time.monotonic() < until:
            await asyncio.sleep(0.1)
        return self._note(warning, place)

    def _note(self, warning: Optional[dict], place: Any) -> bool:
        """`False` : ce n'est pas un certificat refusé."""
        if not warning or not warning.get("address"):
            return False
        place = None if place == self._page else place
        address, code = str(warning["address"]), str(warning.get("code"))
        known = (id(place), _site(address), code)
        if known in self._found:
            return True
        # Chacun sa place : une rafale de cadres refusés n'efface ni la page ni ses fenêtres.
        alike = [key for key, (_, at) in self._found.items() if (at is None, _is_frame(at)) == (place is None, _is_frame(place))]
        if len(alike) >= _MAX_ALIKE:
            del self._found[alike[0]]
        code = code if _CODE_RE.fullmatch(code) else ""
        reason = _REASONS.get(code) or (f"refusé ({code})" if code else "refusé")
        self._found[known] = StaticFinding(
            rule=UNTRUSTED_CERTIFICATE, severity="low" if _is_frame(place) else "medium", match=address[:200], line=0,
            context=f"certificat {reason} : le navigateur avertit avant d'ouvrir ce site",
            source=None if place is None else address[:SOURCE_CHARS]), place
        self._console.append({"level": "warning", "text": f"certificat {reason}"})
        return True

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
            self._note({"address": str(getattr(self._page, "url", "") or "") or "?", "code": code.group()}, self._page)
            return False
        return await self._pass(self._page, timeout) if await self._shown(self._page) else None

    async def pass_through(self, timeout: float, popups: Sequence[Any] = ()) -> bool:
        """La page, ou une fenêtre qu'elle a ouverte, bute-t-elle sur un avertissement ? `True` :
        il est passé, il y a autre chose à voir. Une iframe refusée ne s'ouvre pas : on le note."""
        if not self._firefox:
            return False
        until = time.monotonic() + timeout
        opened = False
        pages = [self._page, *popups[:MAX_POPUPS]]
        for place in pages:
            opened |= await self._pass(place, max(0.1, until - time.monotonic()))
        framed = [frame for page in pages for frame in list(getattr(page, "frames", None) or [])
                  if frame != getattr(page, "main_frame", None)][:_MAX_FRAMES]
        for frame, warning in zip(framed, await asyncio.gather(*map(self._warning, framed))):
            self._note(warning, frame)
        return opened

    async def _pass(self, page: Any, timeout: float) -> bool:
        until = time.monotonic() + min(timeout, _OPENS_S)
        opened, before = False, None
        for _ in range(_MAX_IN_A_ROW):
            warning = await self._warning(page)
            if not warning or not warning.get("address"):
                return opened
            self._note(warning, page)
            if not self._accepts or warning == before:       # l'accepter n'a rien changé
                return opened
            before = warning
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
