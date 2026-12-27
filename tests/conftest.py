# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixtures partagées. Les tests web surchargent `web.app.app.dependency_overrides`
(le singleton FastAPI global) ; sans reset entre tests, un override laissé en
place fuit sur les tests suivants selon l'ordre d'exécution (bug latent d'ordre
d'exécution). Ce nettoyage autouse le supprime après chaque test."""
import pytest


@pytest.fixture(autouse=True)
def _clear_dependency_overrides():
    yield
    try:
        from web.app import app
        app.dependency_overrides.clear()
    except Exception:  # noqa: BLE001 - un test sans FastAPI ne doit pas échouer ici
        pass


@pytest.fixture(autouse=True)
def _reset_limit_warnings():
    """Les WARNING de configuration sont mémoïsés PAR PROCESSUS (sans quoi leur
    volume est dicté par le trafic de la page analysée, cf.
    `engine.limits.warn_once`). Les tests, eux, doivent pouvoir observer
    l'émission dans chaque cas : on vide la mémoire entre eux."""
    from engine.limits import reset_warnings
    reset_warnings()
    yield
    reset_warnings()


@pytest.fixture(autouse=True)
def _no_observation_wait(monkeypatch):
    """La capture observe chaque page 8 s par défaut : sans objet avec un
    navigateur factice. Les tests de la durée elle-même posent leurs valeurs."""
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_S", "0")
    monkeypatch.setenv("OCULAR_CAPTURE_OBSERVE_MAX_S", "0")


@pytest.fixture(autouse=True)
def _single_worker(monkeypatch):
    """Un seul travailleur, dans le thread du test : le parallélisme a ses propres
    tests (tests/test_capacity.py)."""
    monkeypatch.setenv("OCULAR_MAX_PARALLEL_JOBS", "1")


@pytest.fixture(autouse=True)
def _no_dns_probe(request, monkeypatch):
    """Le filtre de sortie sonde son DNS quand un nom ne se résout pas : un test unitaire
    n'interroge pas celui de la machine. Ses propres tests donnent leurs serveurs."""
    if request.node.get_closest_marker("integration") is None:
        import engine.dns_health
        monkeypatch.setattr(engine.dns_health, "servers", lambda path="": [])


@pytest.fixture(autouse=True)
def _no_preflight(monkeypatch):
    """Le broker se connecte au site avant d'ouvrir un navigateur : aucun test
    unitaire ne sort sur le réseau. Ses propres tests injectent leurs connexions."""
    monkeypatch.setenv("OCULAR_PREFLIGHT", "0")
