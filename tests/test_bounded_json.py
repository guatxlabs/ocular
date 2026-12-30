# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le JSON d'un conteneur qui a ouvert une page hostile ne dicte pas la mémoire de qui le lit."""
import json
import time

import pytest

from engine import bounded_json


def test_an_ordinary_document_reads_as_with_json():
    value = {"a": [1, "deux, [trois] {quatre}", None], 'cle "citee" \\': {"b": "\\\"["}, "vide": ""}
    assert bounded_json.loads(json.dumps(value).encode()) == value


@pytest.mark.parametrize("raw", [b"[" + b"[]," * 50 + b"0]", b"[" + b"0," * 50 + b"0]",
                                 b"[" + b"{}," * 50 + b"0]"])
def test_too_many_elements_are_refused_before_reading(raw, monkeypatch):
    monkeypatch.setattr(bounded_json.json, "loads", lambda *_: pytest.fail("lu avant d'être compté"))
    with pytest.raises(ValueError, match="trop d'éléments"):
        bounded_json.loads(raw, max_elements=40)


def test_what_a_string_contains_is_not_counted():
    raw = json.dumps(["[,{" * 1000 + '"' + "\\"]).encode()
    assert len(bounded_json.loads(raw, max_elements=3)) == 1


@pytest.mark.parametrize("raw", [b"[" * 100_000, b'"abc', b"{", b""])
def test_unreadable_is_a_value_error(raw):
    with pytest.raises(ValueError):
        bounded_json.loads(raw)


def test_a_string_never_closed_costs_one_reading():
    started = time.monotonic()
    with pytest.raises(ValueError):
        bounded_json.loads(b'"' + b'\\"' * 2_000_000)
    assert time.monotonic() - started < 5
