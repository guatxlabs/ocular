# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un site au certificat refusé par le navigateur, contre l'image réelle : la page est lue comme
celle de n'importe quel site, et le refus est dit."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from engine.verdict import HTTP_ERROR, HTTPS_FAILED, UNTRUSTED_CERTIFICATE

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-recon:latest"
_BAD = "https://localhost:9443"

_RUN = r"""
import asyncio, http.server, json, socketserver, ssl, threading
from runner_recon import capture

BAD, LOGIN = "https://localhost:9443", "<title>Compte</title><p>Connexion</p><form action='/in' method=post><input name=u><input type=password name=p></form>"
ORDINARY = "<title>Ordinaire</title><p>Une page ordinaire, avec assez de mots.</p>"
PAGES = {"/ordinaire": ORDINARY, "/connexion": LOGIN,
         "/tardif": ORDINARY + f"<script>setTimeout(() => location = '{BAD}/connexion', 2500)</script>",
         "/cadre": ORDINARY + f"<iframe src='{BAD}/connexion'></iframe>",
         "/repart": ORDINARY + "<script>setTimeout(() => location = '/connexion', 1500)</script>",
         "/fenetre-repart": ORDINARY + f"<script>window.open('{BAD}/repart#ancre')</script>",
         "/fenetre": ORDINARY + f"<script>window.open('{BAD}/connexion')</script>"}
# `/403-texte` : le code, puis ce que la page contient.
ERRORS = {"texte": ORDINARY, "adresse": ORDINARY + "<script>history.pushState({}, '', '/ordinaire')</script>",
          "passe": ORDINARY + "<script>setTimeout(() => location = '/ordinaire', 800)</script>",
          "mene": ORDINARY + "<script>setTimeout(() => location = '/404-texte', 800)</script>"}
used = []

class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/unique":
            used.append(1)
            self.send_response(302)
            self.send_header("Location", f"{BAD}/connexion" if len(used) == 1 else "/ordinaire")
            self.end_headers()
            return
        code, _, name = self.path[1:].partition("-")
        body = PAGES.get(self.path, ERRORS.get(name, "")).encode()
        self.send_response(int(code) if code.isdigit() else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *said): pass

def serve(port, tls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Site)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/tls/c.pem", "/tls/k.pem")
        # Poignée de main dans le fil de la connexion : une seule, lente, bloquerait toutes les autres.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()

class Old(socketserver.BaseRequestHandler):
    # En `https`, un serveur trop vieux ; en `http`, au même port, une page ordinaire.
    def handle(self):
        if self.request.recv(4096)[:1] == b"\x16":
            self.request.sendall(self.server.says)
        else:
            self.request.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n" + ORDINARY.encode())

def serve_old(port, says):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", port), Old)
    server.says = says
    threading.Thread(target=server.serve_forever, daemon=True).start()

async def main():
    serve(9443, True); serve(8080, False); serve(80, False)
    serve_old(9444, b"\x15\x03\x01\x00\x02\x02\x46")          # alerte « version refusée »
    serve_old(9445, b"")                                        # coupe
    turn = asyncio.Semaphore(4)
    async def one(name, work):
        async with turn:
            result, _ = await work()
        print(json.dumps({"name": name, "result": json.loads(result.model_dump_json())}), flush=True)
    plain = "http://localhost:8080"
    urls = {"ordinaire": BAD, "connexion": BAD, "unique": plain, "tardif": plain, "cadre": plain, "fenetre": plain, "fenetre-repart": plain}
    others = {"vieux": "https://localhost:9444/", "coupe": "https://localhost:9445/", "http-seul": "https://localhost/ordinaire",
              **{path: f"{plain}/{path}" for path in ("403-texte", "404-adresse", "500-vide", "403-passe", "200-mene")},
              "404-https": f"{BAD}/404-vide"}
    steps = [{"goto": f"{BAD}/connexion"}, {"capture": "vue"}]
    capture.validate_steps = lambda steps, **_: steps            # `localhost` y est interdit
    await asyncio.gather(*(one(name, lambda n=name, h=host: capture.capture_url(f"{h}/{n}")) for name, host in urls.items()),
                         *(one(name, lambda u=url: capture.capture_url(u)) for name, url in others.items()),
                         one("script", lambda: capture.capture_scripted(f"{plain}/ordinaire", steps)),
                         one("script-404", lambda: capture.capture_scripted(f"{plain}/404-texte", steps[1:])))

asyncio.run(main())
"""


@pytest.fixture(scope="module")
def seen(tmp_path_factory) -> dict[str, dict]:
    if shutil.which("docker") is None or shutil.which("openssl") is None:
        pytest.skip("docker ou openssl absent de l'hôte")
    subprocess.run(["docker", "build", "-q", "-f", "runner_recon/Dockerfile", "-t", _IMAGE, "."], cwd=_ROOT,
                   check=True, capture_output=True)
    tls = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", tls / "k.pem", "-out", tls / "c.pem"],
                   check=True, capture_output=True)
    for path in (tls, *tls.iterdir()):
        path.chmod(0o755)
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--memory", "5g", "--cpus", "4", "--shm-size", "512m",
         "-e", "OCULAR_EGRESS_GUARD=0", "-v", f"{tls}:/tls:ro", "--entrypoint", "bash", _IMAGE, "-c",
         'Xvfb :99 -screen 0 1920x1080x24 >/dev/null 2>&1 & sleep 1; DISPLAY=:99 exec python -c "$0"', _RUN],
        capture_output=True, text=True, timeout=240)
    said = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    found = {line["name"]: line["result"] for line in said}
    assert len(found) == 18, done.stderr[-3000:]
    return found


def _refused(result: dict) -> list[tuple[str, str]]:
    return [(f["match"], f["context"]) for f in result["static_findings"] if f["rule"] == UNTRUSTED_CERTIFICATE]


def _rules(result: dict) -> set[str]:
    return {f["rule"] for f in result["static_findings"]}


def test_an_ordinary_page_is_read_but_never_cleared(seen):
    result = seen["ordinaire"]
    assert (result["dom"]["title"], result["dom"]["final_url"]) == ("Ordinaire", f"{_BAD}/ordinaire")
    assert result["verdict"] == "unknown" and result["incomplete"] is None
    (address, why), = _refused(result)
    assert address == f"{_BAD}/ordinaire" and "signé par le site lui-même" in why
    assert _rules(result) == {UNTRUSTED_CERTIFICATE}         # rouvrir la page n'est pas « partir seule »
    assert result["dom"]["redirect_chain"] == []


def test_a_password_asked_there_is_suspicious(seen):
    assert seen["connexion"]["verdict"] == "suspicious"
    assert "Password input field" in _rules(seen["connexion"])


def test_a_link_that_works_once_is_not_visited_twice(seen):
    result = seen["unique"]
    assert result["dom"]["final_url"] == f"{_BAD}/connexion" and result["verdict"] == "suspicious"
    assert result["dom"]["redirect_chain"] == ["http://localhost:8080/unique", f"{_BAD}/connexion"]


def test_leaving_later_for_such_a_site_is_followed(seen):
    result = seen["tardif"]
    assert result["dom"]["title"] == "Compte" and result["verdict"] == "suspicious" and len(_refused(result)) == 1


def test_a_step_can_go_there(seen):
    result = seen["script"]
    assert [step["ok"] for step in result["dynamic_steps"]] == [True, True]
    assert result["dom"]["title"] == "Compte" and result["verdict"] == "suspicious"


@pytest.mark.parametrize("name", ["fenetre", "fenetre-repart"])
def test_a_window_is_opened_like_the_page(seen, name):
    result = seen[name]
    assert result["dom"]["title"] == "Ordinaire" and result["verdict"] == "suspicious"
    assert ("Password input field", f"{_BAD}/connexion") in {(f["rule"], f["source"]) for f in result["static_findings"]}


def test_a_frame_that_stays_closed_does_not_clear_the_page(seen):
    result = seen["cadre"]
    assert result["dom"]["title"] == "Ordinaire" and result["verdict"] == "unknown"
    assert [(f["match"], f["source"]) for f in result["static_findings"] if f["rule"] == UNTRUSTED_CERTIFICATE] == [(f"{_BAD}/connexion",) * 2]


@pytest.mark.parametrize(("name", "why"), [("vieux", "chiffrement"), ("coupe", "coupe la connexion")])
def test_a_page_read_in_http_does_not_clear_the_https_link(seen, name, why):
    result = seen[name]
    assert result["dom"]["title"] == "Ordinaire" and result["dom"]["final_url"].startswith("http://")
    assert result["verdict"] == "unknown"
    said, = [f["context"] for f in result["static_findings"] if f["rule"] == HTTPS_FAILED]
    assert why in said


def test_a_site_without_https_is_an_ordinary_one(seen):
    result = seen["http-seul"]
    assert result["dom"]["final_url"] == "http://localhost/ordinaire" and result["verdict"] == "benign"
    assert HTTPS_FAILED not in _rules(result)


@pytest.mark.parametrize(("name", "code"), [("403-texte", "403"), ("404-adresse", "404"), ("200-mene", "404"), ("script-404", "404")])
def test_an_error_page_does_not_clear_the_link(seen, name, code):
    result = seen[name]
    assert result["dom"]["title"] == "Ordinaire" and result["verdict"] == "unknown" and result["incomplete"] is None
    said, = [f["context"] for f in result["static_findings"] if f["rule"] == HTTP_ERROR]
    assert code in said


def test_an_error_without_a_page_is_explained(seen):
    assert seen["500-vide"]["verdict"] == "unknown" and HTTP_ERROR in _rules(seen["500-vide"])


def test_an_error_behind_a_refused_certificate_says_both(seen):
    assert seen["404-https"]["verdict"] == "unknown"
    assert {UNTRUSTED_CERTIFICATE, HTTP_ERROR} <= _rules(seen["404-https"])


def test_an_error_on_the_way_to_an_ordinary_page_changes_nothing(seen):
    result = seen["403-passe"]
    assert result["dom"]["final_url"].endswith("/ordinaire") and result["verdict"] == "benign"
    assert HTTP_ERROR not in _rules(result)
