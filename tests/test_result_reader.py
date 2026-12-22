# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Lecture d'une sortie hostile, dans son vrai processus."""
import base64
import hashlib
import json
import tempfile

import fakeredis
import pytest

import broker.gc as gc
import broker.launcher as launcher
import engine.artifacts as artifacts

_MIB = 1024 * 1024


@pytest.fixture
def read(monkeypatch, tmp_path):
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path / "artefacts"))

    def _read(content, expected=None):
        with tempfile.TemporaryFile(dir=tmp_path) as out:
            out.write(content.encode())
            return dict(launcher._read_output(out, expected))
    return _read


@pytest.fixture
def warnings(monkeypatch):
    seen = []
    monkeypatch.setattr(launcher.log, "warning", lambda message, *args: seen.append(message % args))
    return seen


def _blob(data):
    return "sha256:" + hashlib.sha256(data).hexdigest(), base64.b64encode(data).decode()


def test_the_result_comes_back_without_its_blobs_which_are_stored(read, tmp_path):
    ref, encoded = _blob(b"image")
    out = read(json.dumps({"result": {"job_id": "j", "titre": "é"},
                           "blobs": {ref: encoded, "../evasion": encoded}}))
    assert json.loads(out[""]) == {"job_id": "j", "titre": "é"}
    stored = list((tmp_path / "artefacts").glob("sha256_*"))
    assert [f.read_bytes() for f in stored] == [b"image"]
    assert not (tmp_path / "evasion").exists()


def test_a_flood_of_tiny_artifacts_is_refused(read, tmp_path):
    with pytest.raises(RuntimeError, match="artefacts"):
        read(json.dumps({"result": {"job_id": "j"}, "blobs": dict(_blob(b"%d" % i) for i in range(501))}))
    assert not list((tmp_path / "artefacts").glob("*sha256*"))


def test_an_artifact_appears_only_once_complete(tmp_path, monkeypatch):
    """Lecteur tué en pleine écriture : le nom définitif n'existe pas, et le
    ramasse-miettes retire le reste."""
    ref, encoded = _blob(b"image")
    monkeypatch.setattr(artifacts.os, "replace", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        artifacts.store_blobs({ref: encoded}, str(tmp_path))
    (left,) = tmp_path.iterdir()
    assert not left.name.startswith("sha256_")
    redis = fakeredis.FakeStrictRedis()
    assert gc.collect(str(tmp_path), redis) == 0                 # peut-être en cours
    assert gc.collect(str(tmp_path), redis, min_age_seconds=0) == 1


def test_the_largest_allowed_output_is_readable(read):
    """La borne de mémoire ne doit pas refuser un résultat honnête : trois artefacts au
    plafond, près des 160 Mio permis."""
    blobs = dict(_blob(bytes([i]) * (39 * _MIB)) for i in range(3))
    assert read(json.dumps({"result": {"job_id": "j"}, "blobs": blobs}))


@pytest.mark.parametrize("result,refusal", [
    ("[" + "[]," * 15_000_000 + "[]]", "MemoryError"),      # 45 Mio de texte, plus d'un Gio une fois lu
    ("[" + "{}," * 700_000 + "{}]", "éléments"),            # se lit, mais écraserait qui le relit
    ("[" * 1_000_000 + "]" * 1_000_000, "RecursionError"),
], ids=["memoire", "elements", "profondeur"])
def test_a_json_bomb_is_refused_and_the_broker_survives(read, result, refusal):
    with pytest.raises(RuntimeError, match=refusal):
        read('{"result": {"x": ' + result + '}, "blobs": {}}')


def test_a_bomb_in_a_batch_only_costs_its_own_line(read):
    def line(job_id, extra="1"):
        return '{"job_id": "%s", "result": {"target": "u", "x": %s}, "blobs": {}}' % (job_id, extra)
    out = read("\n".join([line("a"), line("b", "[" + "{}," * 700_000 + "{}]"), line("c")]),
               {"a": "u", "b": "u", "c": "u"})
    assert list(out) == ["a", "c"]


def test_a_truncated_result_leaves_a_trace_for_the_operator(read, warnings):
    """Le runner le dit aussi, mais sur une sortie que personne ne lit quand il réussit."""
    read(json.dumps({"result": {"job_id": "job-1", "truncation": {"network_dropped": 1200, "console_dropped": 0}},
                     "blobs": {}}))
    assert len(warnings) == 1 and "tronqué" in warnings[0]
    assert "job-1" in warnings[0] and "network_dropped=1200" in warnings[0] and "console" not in warnings[0]


def test_a_result_cannot_forge_lines_in_the_log(read, warnings):
    read(json.dumps({"result": {"job_id": "a\nERROR faux", "truncation": {"x": "1\nfaux\x1b[2J"}}, "blobs": {}}))
    assert len(warnings) == 1 and warnings[0].isprintable()


@pytest.mark.parametrize("result", [{"job_id": "j"}, {"job_id": "j", "truncation": {"network_dropped": 0}}])
def test_a_complete_result_makes_no_noise(read, warnings, result):
    read(json.dumps({"result": result, "blobs": {}}))
    assert warnings == []
