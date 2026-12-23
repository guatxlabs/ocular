# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vrais plantages, dans la vraie image : une page fait tuer son navigateur, se ferme ou se
fige, et la capture doit le dire sans perdre ce qu'elle a vu."""
import json
import shutil
import subprocess
import uuid

import pytest

from engine.wrapper import EXIT_BROWSER_FAILED
from sandbox.containers import job_args

pytestmark = pytest.mark.integration

_IMAGE = "ocular-runner-recon:latest"

# Le site tourne DANS le conteneur : il peut ainsi tuer le navigateur à l'instant voulu.
_SITE = r'''
import http.server, os, signal, sys, threading, time
import runner_recon.capture as capture

def victims(what):
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            line = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").strip()
        except OSError:
            continue
        tab = b"-contentproc" in line
        if {"navigateur": b"camoufox-bin" in line and not tab, "onglet": tab and line.endswith(b" tab"),
                "pilote": b"run-driver" in line}[what]:
            yield int(pid)

def kill(what):
    for pid in list(victims(what)):
        os.kill(pid, signal.SIGKILL)

FORM = b"<title>t</title><form action='http://collecte.test/p' method='post'><input type=password></form>"
SCRIPTS = {
    "tue": "setTimeout(() => fetch('/mort/%s'), %s)",
    "ferme": "setTimeout(() => window.close(), %s)",
    "fige": "addEventListener('DOMContentLoaded', () => setTimeout(() => {while (1);}, %s))",
}

class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        kind, *args = self.path.strip("/").split("/")
        if kind == "vers":
            self.send_response(302)
            self.send_header("Location", "/" + "/".join(args))
            self.end_headers()
            return
        if kind in ("mort", "muet"):
            kill(args[0])
            time.sleep(2)
        body = FORM
        if kind in SCRIPTS:
            body += b"<script>" + (SCRIPTS[kind] % tuple(args)).encode() + b"</script>"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
    def log_message(self, *a): pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 9000), Site)
threading.Thread(target=server.serve_forever, daemon=True).start()
capture.leave(capture.main())
'''


def _capture(monkeypatch, *args, stdin=""):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI absent de l'hôte")
    if subprocess.run([docker, "image", "inspect", _IMAGE], capture_output=True).returncode:
        pytest.skip(f"image {_IMAGE} absente (make build-runner)")
    monkeypatch.setenv("OCULAR_EGRESS_GUARD", "0")       # le site est sur la boucle locale
    for observed in ("OCULAR_CAPTURE_OBSERVE_S", "OCULAR_CAPTURE_OBSERVE_MAX_S"):
        monkeypatch.delenv(observed, raising=False)      # durée réelle : la page meurt pendant
    order = job_args("capture", f"plantage-{uuid.uuid4().hex[:8]}", "https://a.test/")
    start = "Xvfb :99 -screen 0 1280x720x24 >/dev/null 2>&1 & sleep 1; DISPLAY=:99 exec python -c \"$@\""
    # 90 s : au-delà, le service `sandbox` tuerait le conteneur, et le résultat avec.
    return subprocess.run([*order[:order.index(_IMAGE)], "-i", "--entrypoint", "sh", _IMAGE,
                           "-c", start, "_", _SITE, *args], input=stdin, capture_output=True, text=True, timeout=90)


def _url(path):
    return f"http://127.0.0.1:9000/{path}"


@pytest.mark.parametrize("path,cause,reads_the_form", [
    ("tue/navigateur/0", "browser_failed", False),
    ("tue/navigateur/6000", "browser_failed", True),
    ("tue/onglet/6000", "browser_failed", True),
    ("tue/pilote/6000", "browser_failed", True),
    ("ferme/1500", "browser_failed", True),
    ("fige/0", "page_unreadable", False),
    ("fige/1500", "page_unreadable", True),
])
def test_a_page_that_ends_its_browser_does_not_erase_its_traces(monkeypatch, path, cause, reads_the_form):
    proc = _capture(monkeypatch, "--url", _url("vers/" + path))
    assert proc.returncode == 0, proc.stderr[-2000:]
    result = json.loads(proc.stdout)["result"]
    assert result["incomplete"] == cause and result["verdict"] != "benign"
    assert result["dom"]["redirect_chain"] == [_url("vers/" + path), _url(path)]
    # Une mort immédiate peut devancer la lecture : le formulaire est alors un bonus.
    assert result["dom"]["forms"] or not reads_the_form


@pytest.mark.parametrize("what", ["navigateur", "onglet", "pilote"])
def test_a_browser_dead_before_any_answer_is_a_failure(monkeypatch, what):
    proc = _capture(monkeypatch, "--url", _url(f"muet/{what}"))
    assert (proc.returncode, proc.stdout) == (EXIT_BROWSER_FAILED, ""), proc.stderr[-2000:]


def test_a_script_keeps_what_it_saw_before_the_crash(monkeypatch):
    order = {"url": _url("vers/tue/navigateur/8000"), "steps": [{"capture": "avant"}, {"sleep": 8}, {"capture": "fin"}]}
    result = json.loads(_capture(monkeypatch, stdin=json.dumps(order)).stdout)["result"]
    assert result["incomplete"] == "browser_failed"
    assert [step["ok"] for step in result["dynamic_steps"]] == [True, False]
    assert len(result["screenshots"]) == 1


def test_a_page_that_ends_a_shared_browser_condemns_nobody(monkeypatch):
    """Ni elle ni sa voisine n'a de résultat : le broker les rejoue seules."""
    jobs = [{"job_id": "tueuse", "url": _url("tue/navigateur/6000")}, {"job_id": "voisine", "url": _url("calme")}]
    proc = _capture(monkeypatch, "--batch", stdin=json.dumps({"jobs": jobs}))
    assert proc.stdout == "", proc.stderr[-2000:]
