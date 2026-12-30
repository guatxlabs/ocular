# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le web face à un conteneur de session compromis, et à un client qui choisit ses en-têtes."""
import asyncio
import http.server
import json
import re
import threading
from pathlib import Path

import fakeredis
import pytest
import websockets
from fastapi.testclient import TestClient

import web.app as app_mod
from bus.queue import RedisJobQueue
from bus.sessions import SessionRegistry
from web import internal_http
from web.middleware import FrontendOnlyMiddleware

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


# --- seuls les frontaux sont écoutés -----------------------------------------

def _call(guard, peer, kind="http"):
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": f"{kind}.request"}
    asyncio.run(guard({"type": kind, "client": (peer, 1), "headers": []}, receive, send))
    return sent


def _guard(answers, clock=lambda: 0.0):
    """Le garde, ce qu'il a laissé passer, et combien de fois il a lu le DNS."""
    passed, reads = [], []

    async def app(scope, receive, send):
        passed.append(scope["type"])

    def resolve(name):
        reads.append(name)
        answer = answers[name]
        if isinstance(answer, Exception):
            raise answer
        return answer
    return FrontendOnlyMiddleware(app, resolve=resolve, clock=clock), passed, reads


def test_without_the_setting_everyone_is_heard(monkeypatch):
    monkeypatch.delenv("OCULAR_FRONTENDS", raising=False)
    guard, passed, reads = _guard({})
    _call(guard, "172.30.0.2")
    assert passed == ["http"] and not reads


def test_a_session_container_is_refused_whatever_it_sends(monkeypatch):
    monkeypatch.setenv("OCULAR_FRONTENDS", "gateway")
    guard, passed, _ = _guard({"gateway": {"172.18.0.5"}})
    assert _call(guard, "172.30.0.2")[0]["status"] == 403
    assert _call(guard, "172.30.0.2", "websocket") == [{"type": "websocket.close", "code": 1008}]
    assert passed == []
    _call(guard, "172.18.0.5")
    _call(guard, "::ffff:172.18.0.5", "websocket")
    assert passed == ["http", "websocket"]


def test_forged_identity_headers_do_not_pass(monkeypatch):
    monkeypatch.setenv("OCULAR_TRUST_FORWARD_AUTH", "1")
    monkeypatch.setenv("OCULAR_ADMIN_GROUP", "admins")
    forged = {"X-Forwarded-User": "x", "X-Forwarded-Groups": "admins"}
    monkeypatch.setenv("OCULAR_FRONTENDS", "172.18.0.5")
    session = TestClient(app_mod.app, client=("172.30.0.2", 1))
    assert session.get("/auth/whoami", headers=forged).status_code == 403
    proxy = TestClient(app_mod.app, client=("172.18.0.5", 1))
    assert proxy.get("/auth/whoami", headers=forged).json()["is_admin"] is True


def test_addresses_and_networks_need_no_dns(monkeypatch):
    monkeypatch.setenv("OCULAR_FRONTENDS", "10.1.2.3, 172.18.0.0/16")
    guard, passed, reads = _guard({})
    for peer in ("10.1.2.3", "172.18.9.9", "10.1.2.4", "pas-une-adresse"):
        _call(guard, peer)
    assert len(passed) == 2 and not reads


def test_a_frontend_that_moved_is_found_again_and_strangers_do_not_flood_the_dns(monkeypatch):
    monkeypatch.setenv("OCULAR_FRONTENDS", "gateway")
    now, answers = [0.0], {"gateway": {"172.18.0.5"}}
    guard, passed, reads = _guard(answers, lambda: now[0])
    _call(guard, "172.18.0.5")
    answers["gateway"] = {"172.18.0.9"}
    now[0] = 2.0
    _call(guard, "172.18.0.9")
    assert len(passed) == 2 and len(reads) == 2
    for _ in range(20):
        _call(guard, "172.30.0.2")
    assert len(reads) == 2


def test_a_silent_dns_keeps_the_known_address_and_opens_nothing(monkeypatch):
    monkeypatch.setenv("OCULAR_FRONTENDS", "gateway")
    now, answers = [0.0], {"gateway": OSError("muet")}
    guard, passed, _ = _guard(answers, lambda: now[0])
    _call(guard, "172.18.0.5")
    assert passed == []
    now[0], answers["gateway"] = 2.0, {"172.18.0.5"}
    _call(guard, "172.18.0.5")
    now[0], answers["gateway"] = 100.0, OSError("muet")
    _call(guard, "172.18.0.5")
    assert len(passed) == 2


# --- ce que répond le conteneur de session -----------------------------------

@pytest.fixture
def redirecting():
    """Un conteneur qui renvoie ailleurs, et ce que « ailleurs » a reçu."""
    hits = []

    class Internal(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        location = None

        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET

        def log_message(self, *_):
            pass

    class Hostile(Internal):
        def do_GET(self):
            self.send_response(302)
            scheme = "ws" if "Upgrade" in self.headers else "http"
            self.send_header("Location", f"{scheme}://127.0.0.1:{internal.server_port}/interne")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET
    internal, hostile = (http.server.ThreadingHTTPServer(("127.0.0.1", 0), h) for h in (Internal, Hostile))
    for server in (internal, hostile):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{hostile.server_port}", hits
    for server in (internal, hostile):
        server.shutdown()
        server.server_close()


def test_a_session_does_not_send_the_web_elsewhere(redirecting):
    host, hits = redirecting
    for call in (lambda: internal_http.internal_get_json(f"http://{host}/live", "s"),
                 lambda: internal_http.internal_capture(f"http://{host}/capture", "s")):
        with pytest.raises(internal_http.CaptureError):
            call()
    assert internal_http.internal_health(f"http://{host}/health") == (False, None)
    assert internal_http.internal_post_json(f"http://{host}/goto", {}, "s") is False
    assert hits == []


async def test_nor_does_its_screen(redirecting):
    host, hits = redirecting
    with pytest.raises(websockets.InvalidStatus):
        async with app_mod._SessionScreen(f"ws://{host}/websockify", subprotocols=["binary"], proxy=None):
            pass
    assert hits == []


@pytest.fixture
def session(monkeypatch, tmp_path):
    monkeypatch.setenv("OCULAR_TOKEN", "t")
    monkeypatch.setenv("OCULAR_ARTIFACTS_DIR", str(tmp_path))
    client = fakeredis.FakeStrictRedis()
    registry = SessionRegistry(client)
    registry.create(_SID, container="c", kind="recon-vnc", target="t", token="w", secret="s", owner="token",
                    now_iso="2026-01-01T00:00:00+00:00")
    monkeypatch.setitem(app_mod.app.dependency_overrides, app_mod.get_session_registry, lambda: registry)
    monkeypatch.setitem(app_mod.app.dependency_overrides, app_mod.get_queue, lambda: RedisJobQueue(client))

    def capture(answer):
        monkeypatch.setattr(app_mod, "_internal_capture", lambda *a, **k: answer)
        reply = TestClient(app_mod.app, raise_server_exceptions=False).post(
            f"/sessions/{_SID}/capture", headers={"Authorization": "Bearer t"})
        return reply.status_code, list(client.scan_iter(match="ocular:result:*"))
    return capture


@pytest.mark.parametrize("answer", [
    {"result": [], "blobs": {}}, {"blobs": {}}, {"result": {}, "blobs": []},
    {"result": {}, "blobs": {"sha256:" + "a" * 64: "pas du base64 !"}},
    {"result": {}, "blobs": {"sha256:" + "a" * 64: 3}},
    {"result": {}, "blobs": {str(i): "" for i in range(21)}},
])
def test_a_malformed_capture_is_refused_and_not_kept(session, answer):
    assert session(answer) == (502, [])


def test_an_oversized_result_is_refused(session, monkeypatch):
    monkeypatch.setattr(app_mod, "source_budget", lambda _: 100)
    assert session({"result": {"x": "a" * 300}}) == (502, [])
    status, kept = session({"result": {"x": "a"}})
    assert status == 200 and len(kept) == 1


def test_answers_that_are_not_objects_are_refused(monkeypatch):
    for body in (b"[]", b"3", json.dumps("x").encode()):
        with pytest.raises(ValueError):
            internal_http._object(body)


# --- la pile livrée ----------------------------------------------------------

def test_the_stack_only_lets_its_gateway_in_and_forwards_the_refusal_list():
    stack = (ROOT / "deploy/docker-compose.yml").read_text()
    services = dict(re.findall(r"^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|^[a-z]|\Z)", stack, re.S | re.M))
    assert "gateway" in services
    assert 'OCULAR_FRONTENDS: "${OCULAR_FRONTENDS:-gateway}"' in services["web"]
    for name in ("web", "broker", "egress"):
        assert 'OCULAR_EGRESS_DENY: "${OCULAR_EGRESS_DENY:-}"' in services[name], name


def test_the_versions_that_rebuild_the_path_from_the_host_header_are_excluded():
    for name in ("pyproject.toml", "deploy/Dockerfile.web"):
        assert "starlette>=1.0.1" in (ROOT / name).read_text()
