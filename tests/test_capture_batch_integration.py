# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mode lot contre l'image runner réelle : plusieurs pages dans un navigateur, sans
que l'une déteigne sur l'autre. Passe par `broker.launcher.run_batch`, seul le
réseau docker (cible privée, garde coupé) est propre au test."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

import broker.launcher as launcher
import sandbox.containers as containers
from bus.queue import Job

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-recon:latest"

_SITE = r'''
import http.server
PAGES = {
    "/pose": b"<title>pose</title><script>document.cookie='secret=1';localStorage.x='1'</script>",
    "/lit": b"<title>lit</title><script>setTimeout(()=>{document.title='vu:'+document.cookie+(localStorage.x||'')},3000)</script>",
    "/tard": b"<title>tard</title><script>for(const t of [500,3000,6500])setTimeout(()=>fetch('/t'+t),t)</script>",
    "/part": b"<title>part</title><script>setTimeout(()=>{location.href='/arrive'},5000)</script>",
    "/arrive": b"<title>arrive</title><form action='http://collecte.test/p' method='post'></form>",
    "/fichier": b"<title>f</title><script>const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['MZx']));a.download='c.exe';document.documentElement.append(a);a.click()</script>",
    "/defi": b"<title>defi</title><div class='cf-turnstile' data-sitekey='x'></div>",
}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path, b"ok")
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 9000), H).serve_forever()
'''


def test_pages_share_a_browser_and_nothing_else(monkeypatch, tmp_path):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI absent de l'hôte")
    subprocess.run([docker, "build", "-f", "runner_recon/Dockerfile", "-t", _IMAGE, "."],
                   cwd=_ROOT, check=True, capture_output=True, timeout=900)
    suffix = uuid.uuid4().hex[:8]
    net, site = f"ocular-batch-net-{suffix}", f"ocular-batch-site-{suffix}"
    job_args = containers.job_args
    monkeypatch.setattr(containers, "job_args",
                        lambda *a: [*job_args(*a)[:2], "--network", net, *job_args(*a)[2:]])
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setenv("OCULAR_EGRESS_GUARD", "0")
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
    monkeypatch.delenv("OCULAR_CAPTURE_OBSERVE_S")
    monkeypatch.delenv("OCULAR_CAPTURE_OBSERVE_MAX_S")
    monkeypatch.chdir(_ROOT)
    subprocess.run([docker, "network", "create", net], check=True, capture_output=True)
    try:
        subprocess.run([docker, "run", "-d", "--rm", "--name", site, "--network", net,
                        "python:3.11-slim", "python3", "-c", _SITE], check=True, capture_output=True)
        time.sleep(1.5)
        names = ["pose", "lit", "tard", "part", "fichier", "defi"]
        out = launcher.run_batch([Job(job_id=f"{n}-{suffix}", profile="capture", url=f"http://{site}:9000/{n}")
                                  for n in names])
    finally:
        subprocess.run([docker, "rm", "-f", site], capture_output=True)
        subprocess.run([docker, "network", "rm", net], capture_output=True)

    r = {n: json.loads(out[f"{n}-{suffix}"]) for n in names if f"{n}-{suffix}" in out}
    # Un challenge se résout par un clic À L'ÉCRAN : ce job doit être rejoué seul.
    assert sorted(r) == ["fichier", "lit", "part", "pose", "tard"]
    assert r["lit"]["dom"]["title"] == "vu:"                 # ni cookie ni stockage d'à côté
    seen = {n["url"].rsplit("/", 1)[-1] for n in r["tard"]["network"]}
    assert {"t500", "t3000", "t6500"} <= seen                # une fenêtre recouverte agit quand même
    assert r["part"]["dom"]["title"] == "arrive" and len(r["part"]["dom"]["redirect_chain"]) == 2
    assert [d["filename"] for d in r["fichier"]["downloads"]] == ["c.exe"]
    assert all(not r[n]["downloads"] for n in r if n != "fichier")     # chacun ses événements
    for n, result in r.items():
        assert {u["url"].split("/")[2] for u in result["network"]} == {f"{site}:9000"}
        assert result["screenshots"] and result["target"].endswith("/" + n)
