# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un fichier reçu qui se fait passer pour une marque, puis emmène ailleurs, dans un vrai navigateur."""
from __future__ import annotations

import pytest

from engine.imposture import BRAND_LINK, DEPARTURE, IMITATION

render = pytest.importorskip("runner_analysis.render")
pytestmark = pytest.mark.integration

_AWAY = "https://vol.example/images/x"
_LOGO = f"<a href={_AWAY}>pay<i>pal</i>.</a> <p>Un client vous attend</p> <a href='{_AWAY}'>Voir la commande</a>"


@pytest.fixture(autouse=True)
def _watch_for_a_while(monkeypatch):
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "3")


def _judge(body: str):
    result = render.render_html(f"<!doctype html><title>Commande</title><body>{body}</body>", "job")[0]
    return result, {f.rule for f in result.static_findings}


@pytest.mark.parametrize("leave", [
    "<script>setTimeout(function () { location.replace('%s') }, 2000)</script>",
    "<script>location.href = '%s'</script>",
    "<script>setTimeout(function () { location.assign('%s') }, 60000)</script>",       # plus tard que nous
    "<meta http-equiv=refresh content='1;url=%s'>",
    "<script>setTimeout(() => { const a = document.createElement('a'); a.href = ['https:', '', 'vol.example', 'images', 'x'].join('/'); a.click() }, 500)//%s</script>",
], ids=["minuterie", "tout de suite", "trop tard pour nous", "meta", "lien cliqué par un script"])
def test_a_file_posing_as_a_brand_is_accused(leave):
    result, rules = _judge(_LOGO + leave % _AWAY)
    assert result.verdict == "suspicious" and {IMITATION, BRAND_LINK} <= rules
    assert result.triage.second_opinion == "suspicious"
    assert [(link.url, link.text) for link in result.dom.links] == [(_AWAY, "paypal."), (_AWAY, "Voir la commande")]


def test_the_code_of_the_page_is_shown():
    result, _ = _judge(_LOGO + f"<script>setTimeout(function () {{ location.replace('{_AWAY}') }}, 500)</script>")
    assert [_AWAY in script.code for script in result.dom.inline_scripts] == [True]


def test_leaving_alone_is_said_but_does_not_accuse():
    result, rules = _judge(f"<p>Vous allez être redirigé</p><script>setTimeout(() => location.replace('{_AWAY}'), 500)</script>")
    assert DEPARTURE in rules and IMITATION not in rules and result.verdict in ("benign", "unknown")


def test_a_brand_link_alone_does_not_accuse():
    result, rules = _judge(_LOGO)
    assert result.verdict == "benign" and rules == {BRAND_LINK}
