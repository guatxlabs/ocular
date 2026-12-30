# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le web face à un conteneur de session compromis, et à un client qui choisit ses en-têtes."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import web.app as app_mod

ROOT = Path(__file__).resolve().parents[1]
_SID = "sess-0123456789ab"


# --- le chemin protégé est celui de la route ---------------------------------

@pytest.mark.parametrize("scope", [
    {"path": "/saved", "headers": [(b"host", b"x/?")]},
    {"path": "/ocular/saved", "root_path": "/ocular", "headers": []},
    {"path": "/saved", "root_path": "/ocular", "headers": []},
])
def test_no_header_or_prefix_moves_a_protected_path(scope):
    request = app_mod.Request({"type": "http", "method": "GET", "scheme": "http", "query_string": b"",
                               "server": ("web", 8000), **scope})
    assert app_mod._routed_path(request) == "/saved"


def test_a_deployment_prefix_does_not_open_the_api(monkeypatch):
    monkeypatch.setenv("OCULAR_TOKEN", "t")
    client = TestClient(app_mod.app, root_path="/ocular")
    assert client.get("/ocular/auth/whoami").status_code == 401
    assert client.get("/ocular/auth/whoami", headers={"Host": "x/?"}).status_code == 401


def test_the_versions_that_rebuild_the_path_from_the_host_header_are_excluded():
    for name in ("pyproject.toml", "deploy/Dockerfile.web"):
        assert "starlette>=1.0.1" in (ROOT / name).read_text()
