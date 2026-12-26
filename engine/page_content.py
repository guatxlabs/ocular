# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qu'une page porte et qu'un analyste veut lire sans ouvrir son code : ses liens (ce qu'ils
affichent, où ils mènent) et les scripts écrits dedans.

La page est hostile : elle est lue en une passe, chaque caractère une fois ou presque. Les
quantificateurs sont possessifs (`*+`) : ils n'essaient jamais deux découpages d'un même texte."""
from __future__ import annotations

import hashlib
import html as entities
import re
from collections.abc import Iterator
from functools import lru_cache
from typing import NamedTuple, Optional
from posixpath import normpath
from urllib.parse import urljoin, unquote, urlsplit

from engine.domain_intel import registrable_domain
from engine.result import InlineScript, LinkInfo
from engine.same_site import _AROUND, _WITHIN, _destination
from engine.static import analysis_window

MAX_LINKS = 300
MAX_SCRIPTS = 40
SCRIPT_CHARS = 2000
_URL_CHARS = 2000
_TEXT_CHARS = 200
_MAX_READ_LINKS = 20_000        # avant le choix de ceux qu'on garde
_MAX_READ_CHARS = 5_000_000            # d'adresses complétées : un long `<base>` se répète dans chacune
_MAX_SPARE = 20
_MAX_DEPARTURES = 5000

_WS = r"[ \t\n\f\r]"
# Groupes : fermante, nom ; sinon un commentaire (`<!--`) ou ce qu'un navigateur prend pour tel.
_MARK_RE = re.compile(r"<(?:(/?)([a-z][^ \t\n\f\r/>]*+)|!--|[!?]|/(?!>))", re.IGNORECASE)
# Une balise selon la norme HTML (« before attribute name state » et suivants) : un `=` en tête
# appartient au nom, et un guillemet n'ouvre une valeur qu'après un nom et un `=`.
_NAME = r"[^ \t\n\f\r/>][^ \t\n\f\r/>=]*+"
_VALUE = rf"{_WS}*+={_WS}*+(?:\"([^\"]*+)\"|'([^']*+)'|(?![\"'])([^ \t\n\f\r>]*+))"
_TAG_END_RE = re.compile(rf"(?:[ \t\n\f\r/]++|{_NAME}(?:{_VALUE})?+)*+>")
_ATTRIBUTE_RE = re.compile(rf"({_NAME})(?:{_VALUE})?+")
_COMMENT_END_RE = re.compile(r"--!?>")
# Dans un script, `<!--` puis `<script` : le `</script>` suivant n'est encore que du texte.
_SCRIPT_MARK_RE = re.compile(r"<!--|-->|<(/?)script(?=[ \t\n\f\r/>])", re.IGNORECASE)
# Leur contenu n'est pas du balisage, ou n'est pas affiché.
_RAW = ("script", "style", "title", "textarea", "noscript", "iframe", "noembed", "noframes", "xmp")
_RAW_END_RE = {name: re.compile(rf"</{name}(?=[ \t\n\f\r/>])", re.IGNORECASE) for name in _RAW}
# Dans un dessin, `<title>` et les autres sont des balises ordinaires, sauf sous l'un de ces éléments,
# où le HTML reprend.
_DRAWINGS = ("svg", "math")
_BACK_TO_HTML = ("foreignobject", "desc", "title", "mi", "mo", "mn", "ms", "mtext", "annotation-xml")
_NESTING = frozenset(_DRAWINGS + _BACK_TO_HTML)
_MAX_DEPTH = 500
_AUTHORITY_RE = re.compile(r"https?:[/\\]{2}([^/\\?#]*+)", re.IGNORECASE)
_BLOCKS = {"br", "p", "div", "li", "td", "th", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}
_SPACES_RE = re.compile(r"\s++")
_INVISIBLE_RE = re.compile("[\u00ad\u034f\u115f\u1160\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]++")
# Les types que la norme MIME tient pour du JavaScript, et le module.
_JAVASCRIPT = {"", "module", *(f"{family}/{name}" for family in ("text", "application")
                               for name in ("javascript", "ecmascript", "x-javascript", "x-ecmascript")),
               "text/jscript", "text/livescript", *(f"text/javascript1.{n}" for n in range(6))}
_NOWHERE = ("javascript:", "mailto:", "about:")
_REFRESH_RE = re.compile(rf"{_WS}*+[0-9.]*+{_WS}*+[;,]?{_WS}*+(?:url{_WS}*+={_WS}*+)?[\"']?([^\"']*+)", re.IGNORECASE)


_LEAVES_RE = re.compile(r"location(?:\.href)?\s{0,8}=\s{0,8}[\"'`]([^\"'`]{1,2000})"
                        r"|location\.(?:replace|assign)\(\s{0,8}[\"'`]([^\"'`]{1,2000})")


class PageContent(NamedTuple):
    title: str
    spare_titles: list[str]             # ceux de ses `<template>`
    links: list[LinkInfo]               # tous, dans l'ordre de la page
    links_unread: bool                  # trop de liens ou de départs : une page qui les cache ainsi n'est pas innocentée
    scripts: list[InlineScript]
    scripts_dropped: int
    departures: list[str]               # où il est écrit qu'elle partira : `<meta refresh>`, `location =`…
    asks_password: bool


def text_of(raw: str) -> str:
    """Ce qui se voit de `raw`, en entier : le couper avant laisserait des blancs le cacher."""
    try:
        raw = entities.unescape(raw)
    except ValueError:                  # `&#` suivi de milliers de chiffres
        pass
    return _SPACES_RE.sub(" ", _INVISIBLE_RE.sub("", raw)).strip()


def is_web(address: str) -> bool:
    return address[:8].lower().startswith(("http://", "https://"))


def host_of(address: str) -> str:
    """L'hôte que joindrait un navigateur : pour lui, `\\` vaut `/`, donc `https://vol.example\\@site.example`
    mène à `vol.example`."""
    found = _AUTHORITY_RE.match(address)
    try:
        return (urlsplit("//" + found[1].rpartition("@")[2]).hostname or "").strip(".") if found else ""
    except ValueError:
        return ""


def _decoded(value: str) -> str:
    try:
        return entities.unescape(value)
    except ValueError:                  # `&#` suivi de milliers de chiffres
        return value


def _word(attributes: dict[str, str], name: str) -> str:
    return _decoded(attributes.get(name, "")).strip().lower()


def path_of(address: str) -> str:
    """Son chemin, décodé, tel que le lirait le serveur."""
    found = _AUTHORITY_RE.match(address)
    path = unquote(re.split(r"[?#]", address[found.end():], maxsplit=1)[0]).replace("\\", "/") if found else ""
    return normpath("/" + path.lstrip("/"))


def owner_of(address: str) -> str:
    """Le domaine enregistré, ou l'hôte s'il n'en a pas ; vide si l'adresse ne mène à aucun site."""
    host = host_of(address)
    return (registrable_domain(host) or host) if host else ""


def same_owner(one: str, other: str) -> bool:
    """Deux adresses d'un même domaine enregistré. Large : sert à décrire, pas à innocenter."""
    return owner_of(one) != "" and owner_of(one) == owner_of(other)


def resolve(href: str, base: str) -> str:
    """L'adresse que suivrait un navigateur ; telle qu'écrite si la page n'en a pas. Vide : nulle part.
    Coupée un caractère au-delà de ce qu'on garde, pour que la coupe se voie."""
    to = _destination(href, base.split(":", 1)[0].lower() if is_web(base) else "")
    if to:
        return to[:_URL_CHARS + 1]
    written = _decoded(href).strip(_AROUND).translate(_WITHIN)[:_URL_CHARS + 1]
    if not written or written.startswith("#") or written.lower().startswith(_NOWHERE):
        return ""
    if to is None or not is_web(base):
        return written
    try:
        return urljoin(base[:_URL_CHARS], written)[:_URL_CHARS + 1]
    except ValueError:
        return written


def _attributes(html: str, start: int, end: int) -> dict[str, str]:
    """Le premier de chaque nom compte, comme dans un navigateur."""
    found: dict[str, str] = {}
    for name, double, single, bare in _ATTRIBUTE_RE.findall(html, start, end):
        found.setdefault(name.lower(), double or single or bare)
    return found


def _comment_end(html: str, opened: re.Match[str]) -> int:
    """0 : il emporte la suite."""
    start = opened.end()
    if opened[0] != "<!--":
        return html.find(">", start) + 1
    for short in (">", "->"):
        if html.startswith(short, start):
            return start + len(short)
    closed = _COMMENT_END_RE.search(html, start)
    return closed.end() if closed else 0


def _script_end(html: str, at: int) -> int:
    commented = nested = False
    while found := _SCRIPT_MARK_RE.search(html, at):
        at = found.end()
        if found[0] == "<!--":
            commented, at = True, found.start() + 2         # `<!-->` se referme aussitôt
        elif found[0] == "-->":
            commented = nested = False
        elif not found[1]:
            nested = commented
        elif nested:
            nested = False
        else:
            return found.start()
    return len(html)


def _marks(html: str) -> Iterator[tuple[str, str, int, int]]:
    """`(genre, nom, début, fin)` : `text`, `open` (ses attributs), `close`, `raw` (contenu brut)."""
    at = listed = 0                     # `listed` : fin du dernier script de dessin, pour n'en rien relire
    within: list[str] = []              # dessins ouverts, et ce qui y ramène au HTML
    while found := _MARK_RE.search(html, at):
        if found.start() > at:
            yield "text", "", at, found.start()
        if found[2] is None:
            at = _comment_end(html, found)
            if not at:
                return
            continue
        ended = _TAG_END_RE.match(html, found.end())
        if not ended:
            return                      # une balise jamais fermée emporte la suite
        name, at = found[2].lower(), ended.end()
        yield ("close" if found[1] else "open"), name, found.end(), at - 1
        drawing = bool(within) and within[-1] in _DRAWINGS
        if found[1]:
            if name in _NESTING and name in within:
                del within[len(within) - 1 - within[::-1].index(name):]
        elif (name in _DRAWINGS or (drawing and name in _BACK_TO_HTML)) and html[at - 2] != "/" and len(within) < _MAX_DEPTH:
            within.append(name)
        if drawing and name == "script" and not found[1] and at >= listed:
            listed = _script_end(html, at)
            yield "raw", name, at, listed                       # il s'exécute ; ce qu'il contient reste du balisage
        elif name in _RAW and not found[1] and not drawing:
            close = _RAW_END_RE[name].search(html, at)
            stop = _script_end(html, at) if name == "script" else close.start() if close else len(html)
            yield "raw", name, at, stop
            at = stop
    if at < len(html):
        yield "text", "", at, len(html)


def read(html: str, address: str = "") -> PageContent:
    """À ne pas modifier : un même document sert au verdict puis au résultat, il n'est lu qu'une fois."""
    return _read(analysis_window(html)[0], address if is_web(address) else "")


@lru_cache(maxsize=8)
def _read(html: str, address: str) -> PageContent:
    links: dict[tuple[str, str], None] = {}
    scripts: list[InlineScript] = []
    leaving: dict[str, None] = {}
    title, dropped, asks, unread, templates = None, 0, False, False, 0
    spare: list[str] = []
    base: Optional[str] = None
    attributes: dict[str, str] = {}
    href, shown, instead = "", [], ""

    def end_link() -> None:
        nonlocal href, unread
        if href and len(links) >= _MAX_READ_LINKS:
            unread = True
        elif href:
            links.setdefault((href, text_of("".join(shown)) or text_of(instead)))
        href = ""

    def leave(to: str) -> None:
        nonlocal unread
        if len(leaving) < _MAX_DEPARTURES:
            leaving.setdefault(to)
        else:
            unread = unread or to not in leaving

    for kind, name, start, end in _marks(html):
        if name == "template" and kind != "raw":
            templates = max(0, templates + (1 if kind == "open" else -1))
        if templates and name == "base":
            continue                    # sans effet dans un `<template>`
        if kind == "text":
            if href:
                shown.append(html[start:end])
        elif kind == "raw":
            if name == "title":
                if templates:           # d'ordinaire invisible, sauf si la page l'en sort
                    spare.append(text_of(html[start:end])) if len(spare) < _MAX_SPARE else None
                elif title is None:
                    title = text_of(html[start:end])
            elif name == "script" and "src" not in attributes and _word(attributes, "type") in _JAVASCRIPT:
                code = html[start:end]
                if not code.strip():
                    continue
                # Dans le script entier, même au-delà de ce qu'on en montre.
                for pair in _LEAVES_RE.finditer(code):
                    leave(pair[1] or pair[2])
                if len(scripts) >= MAX_SCRIPTS:
                    dropped += 1
                    continue
                scripts.append(_script(code))
        elif kind == "close":
            if name == "a":
                end_link()
            elif name in _BLOCKS and href:
                shown.append(" ")
        elif name in ("a", "area"):
            end_link()
            attributes = _attributes(html, start, end)
            href = attributes.get("href") or attributes.get("xlink:href", "")
            shown, instead = [], attributes.get("aria-label") or attributes.get("alt") or attributes.get("title", "")
            if name == "area":
                end_link()
        elif name == "img" and href:
            shown.append(f" {_attributes(html, start, end).get('alt', '')} ")
        elif name == "script":
            attributes = _attributes(html, start, end)
        elif name == "base" and base is None:
            to = _attributes(html, start, end).get("href", "")
            base = resolve(to, address) if to else None
        elif name == "meta":
            found = _attributes(html, start, end)
            if _word(found, "http-equiv") == "refresh" and (goal := _REFRESH_RE.match(_decoded(found.get("content", "")))):
                leave(goal[1].replace("&", "&amp;"))        # `resolve` décode
        elif name == "input":
            asks = asks or _word(_attributes(html, start, end), "type") == "password"
        elif name in _BLOCKS and href:
            shown.append(" ")
    end_link()

    start_from = base if base and is_web(base) else address
    listed: dict[tuple[str, str], LinkInfo] = {}
    owned: dict[str, bool] = {}
    room = _MAX_READ_CHARS
    for written, text in links:
        url = resolve(written, start_from)
        room -= len(url)
        if room < 0:
            unread = True
            break
        if not url or (url, text) in listed:
            continue
        host = host_of(url)
        if host not in owned:
            owned[host] = not address or not same_owner(url, address)
        link = LinkInfo(url=url[:_URL_CHARS], text=text[:_TEXT_CHARS], away=is_web(url) and (not host or owned[host]))
        link.truncated_fields = [field for field, whole, kept in (("url", url, _URL_CHARS), ("text", text, _TEXT_CHARS))
                                 if len(whole) > kept]
        listed[(url, text)] = link
    goals: list[str] = []
    room = _MAX_READ_CHARS
    for written in leaving:
        to = resolve(written, start_from)
        room -= len(to)
        if room < 0:
            unread = True
            break
        if is_web(to):
            goals.append(to)
    return PageContent(title or "", spare, list(listed.values()), unread, scripts, dropped, goals, asks)


def _script(code: str) -> InlineScript:
    code = code.replace("\r\n", "\n").replace("\r", "\n")        # comme le navigateur
    body, shown = code.encode("utf-8", "replace"), code.strip()
    return InlineScript(code=shown[:SCRIPT_CHARS], size=len(body), sha256="sha256:" + hashlib.sha256(body).hexdigest(),
                        truncated_fields=["code"] if len(shown) > SCRIPT_CHARS else [])


def keep_links(links: list[LinkInfo]) -> tuple[list[LinkInfo], int]:
    """Ceux qui quittent le site d'abord : ce sont eux qu'on cherche."""
    ordered = sorted(links, key=lambda link: not link.away)
    return ordered[:MAX_LINKS], max(0, len(ordered) - MAX_LINKS)


def links_of(html: str, address: str = "") -> tuple[list[LinkInfo], int]:
    return keep_links(read(html, address).links)


def scripts_of(html: str) -> tuple[list[InlineScript], int]:
    content = read(html)
    return content.scripts, content.scripts_dropped
