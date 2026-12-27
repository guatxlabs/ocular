# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ce qu'on conclut d'un formulaire essayé. Les vrais envois : `test_render_tried_forms`,
`test_tried_forms_integration`."""
from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import urlsplit

import pytest

from runner_recon.report import NOTHING_OBSERVED, dom_info, page_verdict, scan_page, with_tried
from runner_recon.tried_forms import Sent, Tried, _login, _password, carries, try_forms

_PAGE = "https://site.example/compte"
_DOM = b"<p>Une page ordinaire</p><form action='/login' method='post'><input type='password'></form>"
_SECRET = "zq" + "a1" * 8


def _judged(*sent: Sent, unread: int = 0):
    observed = with_tried(NOTHING_OBSERVED, Tried(sent, unread))
    scan = scan_page(_DOM, observed, _PAGE)
    return page_verdict(_DOM, scan, observed), dom_info(_DOM, "", _PAGE, None, observed).forms


@pytest.mark.parametrize("url, verdict", [
    ("https://vol.example/p", "suspicious"), ("http://site.example/login", "suspicious"),
    ("wss://vol.example/p", "suspicious"), ("ws://site.example/p", "suspicious"), ("wss://api.site.example/p", "benign"),
    ("https://api.site.example/login", "benign"), ("https://site.example/login", "benign"),
])
def test_only_another_site_accuses(url, verdict):
    assert _judged(Sent(None, _PAGE, url, "POST"))[0] == verdict


def test_the_destination_is_listed_unless_the_form_already_says_it():
    said = {"action": "/login", "method": "POST"}
    assert _judged(Sent(None, _PAGE, "https://site.example/login", "POST"))[1] == [said]
    assert _judged(Sent(None, _PAGE, "https://site.example/api", "POST"))[1] == [
        said, {"action": "https://site.example/api", "method": "POST", "source": "submitted"}]


def test_what_an_unrelated_frame_sends_does_not_accuse_the_page():
    assert _judged(Sent("https://pub.example/", "https://pub.example/", "https://vol.example/p", "POST"))[0] == "benign"


def test_an_unreadable_send_is_never_benign():
    assert _judged(unread=1)[0] == "unknown"


@pytest.mark.parametrize("text", [
    f"u=a&p={_SECRET}A%217", _SECRET.upper(), f"{_SECRET}A!7".encode().hex(),
    *(base64.b64encode(("x" * n + _SECRET + "A!7").encode()).decode() for n in range(4)),
    base64.b64encode(json.dumps({"mot": _SECRET + "A!7"}).encode()).decode(),
])
def test_the_password_is_recognised_however_it_is_written(text):
    assert carries(_SECRET, text)


def test_another_text_is_not_taken_for_the_password():
    assert not carries(_SECRET, _SECRET[:-1] + "2 " + base64.b64encode(b"un autre mot de passe").decode())


def test_the_made_up_values_have_nothing_in_common():
    made = [_password() for _ in range(300)]
    assert all(secret in typed and carries(secret, typed) for typed, secret in made)
    assert len({secret for _, secret in made}) == 300 and len({_login() for _ in range(300)}) > 200
    # Collé tel quel dans une adresse, il doit y rester entier : après un `#`, rien n'est envoyé.
    assert all(secret in urlsplit("https://vol.example/?p=" + typed).query for typed, secret in made)
    for end in (0, -1):
        assert len({typed[end] for typed, _ in made}) > 20


def test_a_page_that_cannot_be_cut_off_is_not_tried():
    class Page:
        def __getattr__(self, name):
            raise AssertionError("page touchée")
    assert asyncio.run(try_forms(Page(), [], None, 1)) == Tried()
