# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les balises d'une page, lues comme le ferait un navigateur : ni dans un commentaire, ni dans le
texte d'un script.

La page est hostile : elle est lue en une passe, chaque caractère une fois ou presque. Les
quantificateurs sont possessifs (`*+`) : ils n'essaient jamais deux découpages d'un même texte."""
from __future__ import annotations

import html as entities
import re
from collections.abc import Iterator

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


def decoded(value: str) -> str:
    try:
        return entities.unescape(value)
    except ValueError:                  # `&#` suivi de milliers de chiffres
        return value


def word(attributes: dict[str, str], name: str) -> str:
    return decoded(attributes.get(name, "")).strip().lower()


def attributes_of(html: str, start: int, end: int) -> dict[str, str]:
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


def marks(html: str) -> Iterator[tuple[str, str, int, int]]:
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
