# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Constats dont on sait prouver l'innocence : ils restent affichés, avec leur raison, et n'accusent plus.

La page est hostile et connaît ces raisons. Aucune ne repose donc sur ce qu'elle dit d'elle-même :
chacune vérifie que la forme trouvée ne peut pas porter ce que la règle cherche. Dans le doute, le
constat accuse. Celles d'`UNPROVEN` ne disent que ce que la page fait sous nos yeux : elle peut montrer
la phrase plus tard, ou recopier un mot de passe dans le champ de recherche. Près d'un champ
d'identifiant, elle n'est donc jamais « benign » (cf. engine.verdict)."""
from __future__ import annotations

import re
from bisect import bisect_right
from functools import cached_property
from typing import NamedTuple, Optional
from urllib.parse import unquote

from engine.markup import attributes_of, marks, word

TAG_PIECE = "simple morceau de balise, lisible une fois décodé"
TEXT_TABLE = "phrase rangée dans une table de textes d'un script, pas vue à l'écran"
SEARCH_FORM = "formulaire de recherche : aucun mot de passe ne s'y saisit"
GLOBAL_OBJECT = "« return this » : ne rend que l'objet global, sans exécuter de texte"
UNPROVEN = frozenset({TEXT_TABLE, SEARCH_FORM})

# --- Un morceau de balise décodé : `unescape("%3Cscript src='")`, l'écriture d'usage des vieux scripts.
_MAX_PIECE = 80
_CALL_END_RE = re.compile(r"\s{0,32}\)")
_PIECE_RE = re.compile(r"['\"]?>?(?:</?[a-z]{1,10})(?: (?:type|language)=(?:'(?:text/)?javascript'|\"(?:text/)?javascript\"))?(?: src=['\"]?)?>?",
                       re.IGNORECASE)

# --- Une table de textes : des dizaines de `"clé":"valeur"` à la suite.
_MIN_ENTRIES = 20
# Un guillemet échappé n'en ouvre aucune : lue de là, une chaîne courrait jusqu'au bout du script, et
# chacun de ses guillemets la relirait. Entre deux débuts permis, rien n'est lu deux fois.
_STRING = r"(?<!\\)(?:\"(?:[^\"\\\n]|\\.)*+\"|'(?:[^'\\\n]|\\.)*+'|\\\"(?:[^\"\\\n]|\\\\\\\"|\\[^\"\n])*+\\\")"
_ENTRY_RE = re.compile(rf"(?:{_STRING}|(?<![\w$])[\w$]{{1,100}}+)\s{{0,32}}:\s{{0,32}}{_STRING}(\s{{0,32}},\s{{0,32}})?")

# --- Un formulaire de recherche : un seul champ, au nom sans équivoque, et rien qui en change la nature.
_SEARCH_FIELDS = frozenset("q s k query search term terms keyword keywords recherche suche buscar".split())
_HARMLESS_TAGS = frozenset("div span p label i b strong em small img br fieldset legend"
                           " svg path g circle rect line polyline polygon ellipse use defs".split())
_CREDENTIALS = ("pass", "email", "user")        # comme les règles de `engine.static`
_OWNER_RE = re.compile(r"[\s\"'/]form\s{0,32}=", re.IGNORECASE)


class _Markup(NamedTuple):
    scripts: list[tuple[int, int]]
    searches: frozenset[int]            # fin du nom des balises `<form` de recherche


def _asks_a_secret(attributes: dict[str, str]) -> bool:
    return word(attributes, "type") == "password" or word(attributes, "name").startswith(_CREDENTIALS)


def _read(html: str) -> _Markup:
    scripts: list[tuple[int, int]] = []
    searches: set[int] = set()
    opened: Optional[int] = None        # formulaire en cours de lecture
    fields, plain, stray = 0, True, False
    owned = _OWNER_RE.search(html) is not None      # un champ peut se dire d'un formulaire où il n'est pas
    for kind, name, start, end in marks(html):
        if kind == "raw":
            if name == "script":
                scripts.append((start, end))
        elif name == "form":
            if kind == "close":
                if opened is not None and plain and fields == 1:
                    searches.add(opened)
                opened = None
            elif opened is None:
                attributes = attributes_of(html, start, end)
                opened, fields = start, 0
                plain = (word(attributes, "method") in ("", "get") and not _scripted(attributes)
                         and not ("id" in attributes and owned))
            else:
                plain = False
        elif kind == "open" and opened is not None and plain:
            attributes = attributes_of(html, start, end)
            if name == "input" and word(attributes, "type") not in ("hidden", "submit"):
                fields += 1
                plain = word(attributes, "type") in ("", "text", "search") and word(attributes, "name") in _SEARCH_FIELDS
            elif name not in ("input", "button"):
                plain = name in _HARMLESS_TAGS
            plain = plain and not _scripted(attributes) and "formaction" not in attributes
        elif kind == "open" and name == "input" and opened is None:
            # Un navigateur peut rattacher ce champ à un formulaire dont il a refermé le parent.
            stray = stray or _asks_a_secret(attributes_of(html, start, end))
    return _Markup(scripts, frozenset() if stray else frozenset(searches))


def _scripted(attributes: dict[str, str]) -> bool:
    return any(name.startswith("on") for name in attributes)


class Clearing:
    """Ce qui innocente les constats d'UN document. Rien n'en est lu avant qu'un constat le demande."""

    def __init__(self, html: str) -> None:
        self._html = html

    @cached_property
    def _markup(self) -> _Markup:
        return _read(self._html)

    @cached_property
    def _tables(self) -> list[tuple[int, int]]:
        found: list[tuple[int, int]] = []
        for start, end in self._markup.scripts:
            begun, reached, entries = start, -1, 0
            for entry in _ENTRY_RE.finditer(self._html, start, end):
                if entry.start() != reached:
                    begun, entries = entry.start(), 0
                entries += 1
                reached = entry.end() if entry[1] else -1
                if entries == _MIN_ENTRIES:
                    found.append((begun, entry.end()))
                elif entries > _MIN_ENTRIES:
                    found[-1] = (begun, entry.end())
        return found

    def tag_piece(self, call: re.Match[str]) -> Optional[str]:
        """`call` : un `unescape("…"`, dont le motif s'arrête au premier guillemet venu."""
        html, start = self._html, call.start(1)
        end = html.find(html[start - 1], start, start + _MAX_PIECE)
        written = html[start:end]
        if end < 0 or "\\" in written or "%u" in written.lower() or not _CALL_END_RE.match(html, end + 1):
            return None
        return TAG_PIECE if _PIECE_RE.fullmatch(unquote(written, "latin-1")) else None

    def global_object(self, call: re.Match[str]) -> Optional[str]:
        """`call` : un `Function("…"`. Presque tout site assemblé par un outil contient `Function("return this")()`."""
        html = self._html
        closed = html[call.start(1) - 1] == html[call.end(1)] and _CALL_END_RE.match(html, call.end())
        return GLOBAL_OBJECT if closed and call[1].strip(" ;") == "return this" else None

    def in_a_table(self, phrase: re.Match[str]) -> Optional[str]:
        at = bisect_right(self._tables, (phrase.start(), len(self._html))) - 1
        return TEXT_TABLE if at >= 0 and phrase.end() <= self._tables[at][1] else None

    def search_form(self, tag: re.Match[str]) -> Optional[str]:
        return SEARCH_FORM if tag.start() + len("<form") in self._markup.searches else None
