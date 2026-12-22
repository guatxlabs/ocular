# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cycle de vie des sessions vu du broker : registre, expiration, balayage, purge. Les
commandes Docker elles-mêmes : `test_sandbox_sessions.py`."""
import fakeredis
import pytest

import broker.sessions as sessions_mod
from broker.sessions import reap, stop_session, sweep_orphans


def _fake_redis(keys=None):
    """Vraie fakeredis pré-seedée (plus de faux client Redis maison)."""
    r = fakeredis.FakeStrictRedis()
    for k in keys or []:
        r.set(k, b"1")
    return r


def _keys(r):
    return {k.decode() if isinstance(k, bytes) else k for k in r.keys()}


class _FakeRegistry:
    """`get` renvoie toujours None : simule la course où le conteneur a
    expiré mais l'entrée registre a déjà disparu (ou n'a jamais reflété le
    conteneur) — `reap` doit rester robuste et stopper par nom déterministe
    sans jamais consulter `get`."""

    def __init__(self, expired_ids, redis_keys=None):
        self._expired_ids = expired_ids
        self.deleted = []
        self._r = _fake_redis(redis_keys)
        self.client = self._r  # cf. SessionRegistry.client (prod appelle registry.client)

    def expired(self, now_epoch, ttl, idle, disconnect_grace=None):
        return self._expired_ids

    def get(self, session_id):
        return None

    def delete(self, session_id):
        self.deleted.append(session_id)


def test_reap_stops_by_deterministic_name_and_deletes_each_expired_session(monkeypatch):
    stopped = []
    monkeypatch.setattr(sessions_mod, "stop_session", lambda c: stopped.append(c))

    registry = _FakeRegistry(expired_ids=["s1", "s2"])

    count = reap(registry, now_epoch=1000.0, ttl=3600, idle=600)

    assert count == 2
    assert stopped == ["s1", "s2"]
    assert registry.deleted == ["s1", "s2"]


def test_reap_stops_even_when_registry_get_returns_none(monkeypatch):
    """Le coeur du fix : `reap` ne doit JAMAIS dépendre de `registry.get`
    (peut renvoyer None sur une course) pour retrouver le conteneur à
    stopper — le nom est dérivé directement du session_id."""
    stopped = []
    monkeypatch.setattr(sessions_mod, "stop_session", lambda c: stopped.append(c))

    registry = _FakeRegistry(expired_ids=["ghost"])
    assert registry.get("ghost") is None  # confirme la course simulée

    count = reap(registry, now_epoch=1000.0, ttl=3600, idle=600)

    assert count == 1
    assert stopped == ["ghost"]
    assert registry.deleted == ["ghost"]


def test_reap_returns_zero_when_nothing_expired(monkeypatch):
    stopped = []
    monkeypatch.setattr(sessions_mod, "stop_session", lambda c: stopped.append(c))

    registry = _FakeRegistry(expired_ids=[])

    count = reap(registry, now_epoch=1000.0, ttl=3600, idle=600)

    assert count == 0
    assert stopped == []
    assert registry.deleted == []


# --- Phase 3j : purge des captures interactives éphémères -------------------
from broker.sessions import purge_session_results  # noqa: E402


def test_purge_session_results_removes_only_that_sessions_sesscap_keys():
    r = _fake_redis([
        "ocular:result:sesscap-s1-aaaa",
        "ocular:result:sesscap-s1-bbbb",
        "ocular:result:sesscap-s2-cccc",   # autre session -> conservée
        "ocular:result:job-normal",        # job normal -> conservé
    ])
    removed = purge_session_results(r, "s1")
    assert removed == 2
    assert _keys(r) == {"ocular:result:sesscap-s2-cccc", "ocular:result:job-normal"}


def test_purge_session_results_never_globs_across_sessions():
    """Défaut E (sécurité) : `scan_iter(match=...)` prend un GLOB Redis. Un
    session_id contenant `*` (ou `?`, `[...]`) élargissait le motif à
    `ocular:result:sesscap-*-*` -> purge des captures éphémères de TOUTES les
    sessions actives, tous analystes confondus. `purge_session_results` ne doit
    supprimer QUE les clés de la session LITTÉRALEMENT nommée ainsi."""
    seeded = [
        "ocular:result:sesscap-s1-aaaa",
        "ocular:result:sesscap-s2-bbbb",
        "ocular:result:job-normal",
    ]
    for hostile in ("*", "?", "[a-z]1", "s*"):
        r = _fake_redis(seeded)
        assert purge_session_results(r, hostile) == 0
        assert _keys(r) == set(seeded), f"purge élargie par {hostile!r}"


def test_purge_session_results_best_effort_on_error(monkeypatch):
    r = _fake_redis(["ocular:result:sesscap-s1-x"])

    def _boom(*a, **k):
        raise RuntimeError("redis down")

    monkeypatch.setattr(r, "scan_iter", _boom)
    assert purge_session_results(r, "s1") == 0  # ne lève jamais


def test_reap_purges_session_results(monkeypatch):
    monkeypatch.setattr(sessions_mod, "stop_session", lambda c: None)
    registry = _FakeRegistry(
        expired_ids=["s1"],
        redis_keys=["ocular:result:sesscap-s1-xyz", "ocular:result:sesscap-s2-keep"],
    )
    reap(registry, now_epoch=1000.0, ttl=3600, idle=600)
    assert _keys(registry._r) == {"ocular:result:sesscap-s2-keep"}  # s1 purgée, s2 intacte


def test_session_screen_default_and_validation(monkeypatch):
    from ocular_settings import session_screen
    monkeypatch.delenv("OCULAR_SESSION_SCREEN", raising=False)
    assert session_screen() == "1920x1080"                 # défaut
    monkeypatch.setenv("OCULAR_SESSION_SCREEN", "2560x1440")
    assert session_screen() == "2560x1440"                 # valeur valide
    monkeypatch.setenv("OCULAR_SESSION_SCREEN", "; rm -rf /")  # injection -> défaut
    assert session_screen() == "1920x1080"


# --- balayage et arrêt -------------------------------------------------------------------

class _FakeReg:
    """Registre minimal : seules les sessions listées sont vivantes."""
    def __init__(self, alive):
        self._alive = set(alive)

    def get(self, session_id):
        return {"session_id": session_id} if session_id in self._alive else None


def test_sweep_stops_what_has_no_living_session(monkeypatch):
    """Conteneur ou réseau : l'un ou l'autre suffit, une seule fois chacun. Un réseau
    oublié retient un sous-réseau d'un pool fini."""
    stopped = []
    monkeypatch.setattr(sessions_mod.sandbox, "stop_session", stopped.append)
    monkeypatch.setattr(sessions_mod.sandbox, "list_sessions", lambda: {
        "containers": ["morte", "vive"], "networks": ["vive", "morte", "reseau-seul"]})
    assert sweep_orphans(_FakeReg(alive={"vive"})) == 2
    assert stopped == ["morte", "reseau-seul"]


def test_stop_session_refuses_a_container_name(monkeypatch):
    """Les deux sont des `str` : inversés, on viserait un conteneur inexistant et le
    réseau de la session fuirait en silence."""
    stopped = []
    monkeypatch.setattr(sessions_mod.sandbox, "stop_session", stopped.append)
    with pytest.raises(ValueError, match="session_id"):
        stop_session("ocular-sess-s1")
    assert stopped == []
    stop_session("s1")
    assert stopped == ["s1"]


def test_reap_goes_on_and_retries_when_a_session_will_not_stop(monkeypatch):
    def stop(session_id):
        if session_id == "bloquee":
            raise RuntimeError("service sandbox injoignable")
    monkeypatch.setattr(sessions_mod, "stop_session", stop)
    registry = _FakeRegistry(expired_ids=["bloquee", "s2"])
    assert reap(registry, now_epoch=1000.0, ttl=3600, idle=600) == 1
    assert registry.deleted == ["s2"]                 # l'autre reste au registre, donc sera reprise
