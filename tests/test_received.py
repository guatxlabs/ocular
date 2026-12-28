# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages reçus par WebSocket : bornés, à part, et sans effet sur le verdict."""
from __future__ import annotations

import json

from engine.received import MOST_BYTES, Received
from engine.wrapper import NetworkCapture, ResultBuilder
from runner_recon.tried_forms import before
from tests.test_blind_spots import _Page

_URL = "wss://vol.test/s"


def _received(*payloads) -> Received:
    received = Received()
    for payload in payloads:
        received.add(_URL, payload)
    return received


def test_a_message_is_kept_with_its_real_size():
    kept = _received("é" * 3, b"\xff\x00a", "").kept()
    assert [(m["text"], m["size"], m["binary"], m["truncated_fields"]) for m in kept] == [
        ("ééé", 6, False, []), ("\ufffd\x00a", 3, True, []), ("", 0, False, [])]


def test_a_huge_message_is_cut_and_says_so():
    for payload in ("é" * MOST_BYTES, b"a" * (2 * MOST_BYTES), "😀" * MOST_BYTES):
        (message,) = _received(payload).kept()
        assert len(message["text"].encode()) <= MOST_BYTES and message["truncated_fields"] == ["text"]
        assert message["size"] == len(payload if isinstance(payload, bytes) else payload.encode())


def test_a_flood_hides_neither_the_first_nor_the_last():
    received = _received(*map(str, range(1000)))
    said = [m["text"] for m in received.kept()]
    assert len(said) == 200 and said[0] == "0" and said[-1] == "999" and received.dropped == 800


def test_a_lone_surrogate_does_not_break_the_result():
    (message,) = _received("a\ud800b").kept()
    json.dumps(message, ensure_ascii=False).encode()


def _captured(*payloads):
    page, socket, capture = _Page(), _Page(_URL), NetworkCapture()
    capture.attach(page)
    page.fire("websocket", socket)
    for payload in payloads:
        socket.fire("framereceived", payload)
    return capture, socket


def test_what_a_flood_drops_never_costs_a_network_entry():
    capture, socket = _captured(*["x"] * 6000)
    socket.fire("framesent", "mdp=abc")
    assert [n["post_data"] for n in capture.network] == [None, "mdp=abc"] and capture.dropped_network == 0
    assert capture.truncation().received_dropped == 5800


def test_nothing_is_added_once_the_capture_is_over():
    capture, socket = _captured("avant")
    capture.over = True
    socket.fire("framereceived", "après")
    assert [m["text"] for m in capture.received.kept()] == ["avant"]


def test_a_received_message_reaches_the_result_without_accusing():
    hostile = "<form action=https://vol.test/p><input type=password></form> eval(atob('x')) verify your account"
    capture, _ = _captured(hostile, "a" * 20_000)
    result, _ = ResultBuilder().build(job_id="j", profile="capture", target="https://a.test/", input_hash=None, verdict="benign",
                                      network=capture.network, received=capture.received.kept(), truncation=capture.truncation())
    assert [m.text[:5] for m in result.received] == ["<form", "aaaaa"]
    assert result.received[1].truncated("text") and result.truncation.text_truncated == 1
    assert [s.key for s in result.triage.signals] == ["base"] and result.static_findings == []


def test_the_trial_repeats_only_what_was_read_whole():
    capture, _ = _captured("0", "1", "a" * 20_000, "2")
    known = before(capture)
    assert known.replies == {_URL: ["0", "1"]} and known.joined == {"https://vol.test/s"}
    assert before(_captured(b"\x00")[0]).replies == {}
    assert before(_captured(*map(str, range(50)))[0]).replies == {_URL: ["0", "1", "2", "3", "4"]}
