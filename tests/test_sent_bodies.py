# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichiers et `Blob` envoyés sous Chromium : Playwright les laisse de côté (`engine.sent_bodies`)."""
from __future__ import annotations

import asyncio
import base64

import pytest

from engine import sent_bodies
from engine.egress_relay import ContactedHosts
from engine.request_journal import list_unreported
from engine.wrapper import NetworkCapture, request_key
from runner_analysis import patch_playwright


class _Page:
    main_frame = None

    def __init__(self):
        self.handlers = {}

    def on(self, name, handler):
        self.handlers[name] = handler


class _Request:
    method, resource_type, redirected_from = "POST", "fetch", None

    def __init__(self, sent, answer=(), url="https://a.test/x"):
        self.post_data, self.answer, self.url = sent, answer, url

    def is_navigation_request(self):
        return False

    async def headers_array(self):
        await asyncio.sleep(0.01)
        if isinstance(self.answer, Exception):
            raise self.answer
        return [{"name": "body", "value": base64.b64encode(a).decode()} for a in self.answer]


@pytest.fixture
def mark(monkeypatch):
    monkeypatch.setenv(sent_bodies.LEFT_OUT, "")            # rendu à la fin
    return sent_bodies.ask_for_them(100)


async def _capture(*requests):
    capture, page = NetworkCapture(), _Page()
    capture.attach(page)
    for request in requests:
        page.handlers["request"](request)
    capture.read = await list_unreported(capture, ContactedHosts())
    return capture


async def test_a_body_left_out_is_asked_for(mark):
    capture = await _capture(_Request(mark, [b"mdp=\xc3\xa9"]), _Request("texte"))
    assert [n["post_data"] for n in capture.network] == ["mdp=é", "texte"]
    assert capture.reported(request_key("POST", "https://a.test/x", "mdp=é"))
    assert not capture.truncation().post_data_truncated and capture.read


@pytest.mark.parametrize("answer", [(), RuntimeError("Target closed")])
async def test_a_body_that_cannot_be_read_is_said_missing(mark, answer):
    (entry,) = (capture := await _capture(_Request(mark, answer))).network
    assert entry["post_data"] is None and entry["truncated_fields"] == ["post_data"]
    assert capture.truncation().post_data_truncated == 1
    assert not capture.read             # la page ne sera pas « benign »


async def test_a_body_never_given_does_not_hold_the_capture(mark, monkeypatch):
    monkeypatch.setattr(sent_bodies, "_ANSWER_S", 0.005)
    (entry,) = (await _capture(_Request(mark, [b"x"]))).network
    assert entry["truncated_fields"] == ["post_data"]


async def test_an_empty_body_is_nothing_missing(mark):
    (entry,) = (await _capture(_Request(mark, [b""]))).network
    assert entry["post_data"] is None and "truncated_fields" not in entry


@pytest.mark.parametrize("sent, kept", [("mark", None), (b"\xff", "\ufffd"), ("texte", "texte"), ("", "")])
async def test_a_file_sent_on_a_websocket_is_said_missing(mark, sent, kept):
    """Chromium ne rend jamais celui-là."""
    capture, page, socket = NetworkCapture(), _Page(), _Page()
    socket.url = "wss://b.test/ws"
    capture.attach(page)
    page.handlers["websocket"](socket)
    socket.handlers["framesent"](mark.encode() if sent == "mark" else sent)
    opened, message = capture.network
    assert (message["method"], message["post_data"]) == ("SEND", kept)
    assert message.get("truncated_fields") == (["post_data"] if kept is None else None)


async def test_a_long_body_is_cut_and_counted(mark, monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_POST_DATA_BYTES", "1024")
    capture = await _capture(_Request(mark, [b"x" * 5000]))
    assert len(capture.network[0]["post_data"]) == 1024 and capture.truncation().post_data_truncated == 1
    assert capture.retained_bytes("network") < 2000


async def test_a_page_cannot_pass_its_text_for_a_body_left_out(mark):
    """La marque change à chaque navigateur ; sans elle, ce que la page envoie est relevé tel quel."""
    assert sent_bodies.ask_for_them(100) != mark
    assert (await _capture(_Request(mark, [b"autre"]))).network[0]["post_data"] == mark


def test_playwright_is_changed_or_the_build_fails(tmp_path):
    bundle = tmp_path / "coreBundle.js"
    whole = "avant\n" + "\n...\n".join(before for before, _ in patch_playwright.CHANGES) + "\napres"
    bundle.write_text(whole)
    patch_playwright.main(str(bundle))
    changed = bundle.read_text()
    assert changed.startswith("avant\n") and "OCULAR_SHARED_WORKERS" in changed and sent_bodies.LEFT_OUT in changed
    for before, _ in patch_playwright.CHANGES:
        bundle.write_text(whole.replace(before, ""))
        with pytest.raises(SystemExit):
            patch_playwright.main(str(bundle))
        assert bundle.read_text() == whole.replace(before, "")
