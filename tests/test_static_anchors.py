# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le balayage saute aux endroits où un motif peut commencer. Il doit trouver EXACTEMENT
ce que trouve un balayage complet : un raccourci qui en manque un cacherait un indice."""
import random
import re
import sys
import time

import pytest

from engine import static

_PATTERNS = [p for p, _, _ in static.PATTERNS]


def _full(rx, text):
    return [m.span() for m in rx.finditer(text)]


def _jumping(i, text):
    rx, _, _, anchors = static._COMPILED[i]
    return [m.span() for m in static._occurrences(rx, anchors, text, static._fold(text))]


@pytest.mark.parametrize("i", range(len(_PATTERNS)), ids=lambda i: _PATTERNS[i][:30])
def test_every_pattern_knows_where_it_can_start(i):
    anchors = static._COMPILED[i][3]
    assert anchors and all(len(a) >= 4 for a in anchors)


def test_folding_agrees_with_the_regex_engine_on_every_character():
    """Un caractère que `re` prendrait pour un `s` et pas nous cacherait un `eval` : la page
    choisit ses caractères."""
    everything = "".join(chr(n) for n in range(sys.maxunicode + 1) if not 0xD800 <= n < 0xE000)
    folded = static._fold(everything)
    assert len(folded) == len(everything)       # sinon les positions se décalent
    for letter in {c for *_, anchors in static._COMPILED for a in anchors for c in a}:
        accepted = set(re.findall(re.escape(letter), everything, re.IGNORECASE))
        assert accepted == {c for c, f in zip(everything, folded) if f == letter}


_PIECES = [
    "eval(", "EVAL (", "eval(x)", "Function('a')", "setTimeout('a',1)", "setT\u0130meout('a')", "\u017fetTimeout('b')",
    "window.location = '", "location.href='x'", "document.write(1)", "innerHTML = a;", "<form ", "<FORM action='x' method=\"post\">",
    "<form action=\"https://a.example/\">", "<input ", "type='password'", "name='pass", "onclick='a'", "onsubmit=", "on",
    "screen.width", "SCREEN.HEIGHT", "Votre compte est suspendu", "v\u00c9rifiez votre compte", "verifique su cuenta", "Konto best\u00c4tigen",
    "best\u00e4tigen Sie Ihr Konto", "identit\u00e4t bestatigen", "zahlung aktualisieren", "mettre a jour le paiement", "mise a jour paiement",
    "suspended account", "\n", " ", "'", '"', ">", ";", ")", "\u0130", "\u212a", "\u00df", "\U0001f600", "atob(", "atob('YQ==')", "String.fromCharCode(1)",
]


@pytest.mark.parametrize("seed", range(12))
def test_jumping_finds_what_a_full_scan_finds(seed):
    rng = random.Random(seed)
    text = "".join(rng.choice(_PIECES) for _ in range(400))
    for i, pattern in enumerate(_PATTERNS):
        assert _jumping(i, text) == _full(static._COMPILED[i][0], text), pattern


def test_a_page_with_nothing_to_report_costs_almost_nothing():
    """Un motif dont le début n'apparaît nulle part ne relit pas la page. Mesuré avant :
    environ 0,7 s par page d'un demi-Mio, sur chaque document et chaque script."""
    text = "Une phrase ordinaire, sans rien de particulier. " * 10_000
    started = time.process_time()
    static.scan_html(text)
    jumping = time.process_time() - started
    started = time.process_time()
    for rx, *_ in static._COMPILED:
        for _ in rx.finditer(text[:524_288]):
            pass
    assert jumping < (time.process_time() - started) / 5
