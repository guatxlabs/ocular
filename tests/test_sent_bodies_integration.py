# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tout ce qu'une page peut envoyer, au premier regard, contre l'image réelle. En HTTPS et HTTP/2 :
Chromium n'envoie un flux que là."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from broker.light import judge

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-analysis:latest"

_SERVER = r"""
const http2 = require("http2"), crypto = require("crypto"), fs = require("fs");
const FILE = "new Blob(['mdp=', 'abc'])", STREAM = "new ReadableStream({start(c) { c.enqueue(new Uint8Array([65])); c.close(); }})";
const send = (name, body, more = "") => `fetch('/${name}', {method: 'POST', body: ${body}, ${more}});`;
const PAGES = {
  "/lus": `const f = new FormData(); f.append("mot", "abc"); f.append("f", new File(["contenu-du-fichier"], "x.txt")); f.append("fin", "xyz");
    ${send("formulaire", "f")} ${send("seul", FILE)} ${send("octets", "new Blob([new Uint8Array([255, 65])])")} ${send("texte", "'abc'")}
    navigator.sendBeacon("/signal", new Blob(["parti"])); navigator.sendBeacon("/signal-vide"); fetch("/rien", {method: "POST"});
    const x = new XMLHttpRequest(); x.open("POST", "/xhr"); x.send();
    window.w = new Worker(URL.createObjectURL(new Blob(["fetch('" + location.origin + "/du-worker', {method: 'POST', body: new Blob(['mdp=abc'])})"])));`,
  "/flux": send("flux", STREAM, "duplex: 'half'"),
  "/flux-options": send("options", STREAM, "duplex: 'half'").replace("POST", "OPTIONS")
    + "fetch('https://127.0.0.1:9443/ailleurs', {method: 'PUT', body: 'abc'});",
  "/message": `const s = new WebSocket("wss://localhost:9443/ws"); s.onopen = () => { s.send("bonjour"); s.send(${FILE}); };`,
};
const server = http2.createSecureServer({key: fs.readFileSync("/tls/k.pem"), cert: fs.readFileSync("/tls/c.pem"), allowHTTP1: true});
server.on("request", (q, r) => { q.resume(); q.on("end", () => {
  const script = PAGES[q.url];
  r.setHeader("content-type", "text/html"); r.setHeader("access-control-allow-origin", "*"); r.setHeader("access-control-allow-methods", "PUT");
  r.end(script ? "<!doctype html><title>Envois</title><p>Une page ordinaire, avec assez de mots.</p><script>" + script + "</script>" : "");
}); });
server.on("upgrade", (q, socket) => { socket.on("error", () => {}); socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
  + crypto.createHash("sha1").update(q.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64") + "\r\n\r\n"); });
server.listen(9443);
"""

_RUN = """
import os, subprocess, sys, time
import playwright
from runner_recon import light
subprocess.Popen([os.path.dirname(playwright.__file__) + "/driver/node", "-e", sys.argv[1]])
time.sleep(1)
light._PAGE_OPTIONS["ignore_https_errors"] = True
light.leave(light.main())
"""


@pytest.fixture(scope="module")
def seen(tmp_path_factory) -> dict[str, str]:
    if shutil.which("docker") is None or shutil.which("openssl") is None:
        pytest.skip("docker ou openssl absent de l'hôte")
    subprocess.run(["docker", "build", "-q", "-f", "runner_analysis/Dockerfile", "-t", _IMAGE, "."], cwd=_ROOT,
                   check=True, capture_output=True)
    tls = tmp_path_factory.mktemp("tls")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-keyout", tls / "k.pem", "-out", tls / "c.pem"], check=True, capture_output=True)
    for path in (tls, *tls.iterdir()):
        path.chmod(0o755)
    names = ("lus", "flux", "flux-options", "message")
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "2g", "--cpus", "2", "--shm-size", "256m",
         "--tmpfs", "/work:size=256m,mode=1777", "--tmpfs", "/tmp:size=64m,mode=1777", "-e", "OCULAR_EGRESS_GUARD=0",
         "-v", f"{tls}:/tls:ro", "--entrypoint", "python", _IMAGE, "-c", _RUN, _SERVER],
        input=json.dumps({"jobs": [{"job_id": name, "url": f"https://localhost:9443/{name}"} for name in names]}),
        capture_output=True, text=True, timeout=120)
    said = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
    found = {line["job_id"]: json.dumps(line["result"]) for line in said if line.get("result")}
    assert set(found) == set(names), done.stderr[-2000:]
    return found


def _sent(seen: dict[str, str], name: str) -> dict[str, dict]:
    return {n["url"].rsplit("/", 1)[-1]: n for n in json.loads(seen[name])["network"] if n["method"] == "POST"}


def test_files_are_read_wherever_they_are_sent_from(seen):
    sent = _sent(seen, "lus")
    form = sent.pop("formulaire")["post_data"]
    assert form.index("abc") < form.index("contenu-du-fichier") < form.index("xyz")
    assert {name: n["post_data"] for name, n in sent.items()} == {
        "seul": "mdp=abc", "octets": "\ufffdA", "texte": "abc", "signal": "parti", "signal-vide": None, "rien": None,
        "xhr": None, "du-worker": "mdp=abc"}
    assert not any(n["truncated_fields"] for n in sent.values()) and judge(seen["lus"])[1].doubts == []


def test_a_stream_is_said_unread(seen):
    assert _sent(seen, "flux")["flux"]["truncated_fields"] == ["post_data"]
    assert judge(seen["flux"])[1].doubts == ["unreadable", "unread_body"]


def test_only_a_preflight_is_taken_for_empty(seen):
    sent = {(n["method"], n["url"].rsplit("/", 1)[-1]): n for n in json.loads(seen["flux-options"])["network"]}
    assert sent["OPTIONS", "options"]["truncated_fields"] == ["post_data"]
    assert sent["PUT", "ailleurs"]["post_data"] == "abc"
    assert not any(n["truncated_fields"] for key, n in sent.items() if key != ("OPTIONS", "options"))


def test_a_file_sent_on_a_websocket_is_said_unread(seen):
    messages = [(n["post_data"], n["truncated_fields"]) for n in json.loads(seen["message"])["network"] if n["method"] == "SEND"]
    assert messages == [("bonjour", []), (None, ["post_data"])]
    assert judge(seen["message"])[1].doubts == ["unreadable", "unread_body"]
