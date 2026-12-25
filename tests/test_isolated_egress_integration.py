# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Preuve réelle : un conteneur de capture ENTIÈREMENT compromis n'a que le filtre.

Le code d'attaque tourne avec les options exactes d'une capture, à la place du
navigateur. Le filtre est la vraie image `egress`, sur un volume jetable."""
import contextlib
import json
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

import broker.launcher as launcher
from bus.queue import Job
from engine.egress_relay import EXIT_FILTER_UNREACHABLE, FilterUnreachable
from sandbox.containers import job_args
from sandbox.sessions import session_args

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-recon:latest"

_ATTACK = '''
import ctypes, json, os, socket
def direct(host, port):
    try:
        socket.create_connection((host, port), 2).close()
        return "ouvert"
    except OSError:
        return "ferme"
def filtre(target):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(15)
    s.connect(os.environ["OCULAR_EGRESS_SOCKET"])
    s.sendall(f"CONNECT {target} HTTP/1.1\\r\\n\\r\\n".encode())
    return s.recv(100).split()[1].decode()
def famille(n):
    try:
        socket.socket(n, socket.SOCK_RAW if n == 17 else socket.SOCK_STREAM if n == 40 else socket.SOCK_SEQPACKET)
        return "ouvert"
    except OSError:
        return "ferme"
def paire(n):
    try:
        socket.socketpair(n, socket.SOCK_SEQPACKET)
        return 0
    except OSError as e:
        return e.errno       # 1 : refusé par seccomp, avant le code du noyau
libc = ctypes.CDLL(None, use_errno=True)
NEWUSER = 0x10000000
def espace():
    pid = libc.syscall(56, NEWUSER | 17, 0, 0, 0, 0)
    if pid == 0:
        os._exit(0)
    return "ferme" if pid < 0 else "ouvert"
def ecrire():
    try:
        open(os.path.dirname(os.environ["OCULAR_EGRESS_SOCKET"]) + "/x", "w")
        return "ouvert"
    except OSError:
        return "ferme"
print(json.dumps({
    "interfaces": sorted(n for _, n in socket.if_nameindex() if n != "lo" and open(f"/sys/class/net/{n}/operstate").read().strip() == "up"),
    "internet": direct("1.1.1.1", 443), "metadonnees": direct("169.254.169.254", 80), "hote": direct("172.17.0.1", 22),
    "filtre_interne": [filtre(t) for t in ("127.0.0.1:80", "169.254.169.254:80", "172.17.0.1:22", "[::1]:80")],
    "filtre_public": filtre("example.com:443"),
    "alg": famille(38), "paire_alg": paire(38), "vsock": famille(40), "packet": famille(17),
    "espace_de_noms": espace(), "volume": ecrire(),
}))
'''


@pytest.fixture
def egress(monkeypatch):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI absent de l'hôte")
    if subprocess.run([docker, "image", "inspect", _IMAGE], capture_output=True).returncode:
        pytest.skip(f"image {_IMAGE} absente (make build-runner)")
    name = f"ocular-egress-test-{uuid.uuid4().hex[:8]}"
    subprocess.run([docker, "build", "-f", "deploy/Dockerfile.egress", "-t", f"{name}:test", "."],
                   cwd=_ROOT, check=True, capture_output=True, timeout=300)
    try:
        subprocess.run([docker, "run", "-d", "--name", name, "--read-only", "--cap-drop", "ALL",
                        "--user", "10004:10004", "-v", f"{name}:/run/ocular-egress",
                        "-e", "OCULAR_EGRESS_SOCKET=/run/ocular-egress/proxy.sock", f"{name}:test"],
                       check=True, capture_output=True)
        for _ in range(50):
            if b"egress ready" in subprocess.run([docker, "logs", name], capture_output=True).stderr:
                break
            time.sleep(0.2)
        monkeypatch.setenv("OCULAR_EGRESS_VOLUME", name)
        monkeypatch.delenv("OCULAR_EGRESS_GUARD", raising=False)
        monkeypatch.delenv("OCULAR_SANDBOX_SOCKET", raising=False)
        monkeypatch.chdir(_ROOT)
        yield name
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True)
        subprocess.run([docker, "volume", "rm", name], capture_output=True)
        subprocess.run([docker, "rmi", "-f", f"{name}:test"], capture_output=True)


@pytest.mark.parametrize("kind,runs_in", [("capture", _IMAGE), ("light", "ocular-runner-analysis:latest")])
def test_a_compromised_capture_container_reaches_only_the_filter(egress, kind, runs_in):
    args = job_args(kind, f"attaque-{uuid.uuid4().hex[:8]}", "https://example.com/")
    image = args.index(runs_in)
    proc = subprocess.run([*args[:image], "--entrypoint", "python3", runs_in, "-c", _ATTACK],
                          capture_output=True, text=True, timeout=90)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert json.loads(proc.stdout) == {
        "interfaces": [], "internet": "ferme", "metadonnees": "ferme", "hote": "ferme",
        "filtre_interne": ["403"] * 4, "filtre_public": "200",
        "alg": "ferme", "paire_alg": 1, "vsock": "ferme", "packet": "ferme",
        "espace_de_noms": "ferme", "volume": "ferme",
    }


def test_a_page_still_opens_through_the_filter(egress, monkeypatch, tmp_path):
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
    out = json.loads(launcher.run_job(Job(job_id=f"sortie-{uuid.uuid4().hex[:8]}", profile="capture",
                                          url="https://example.com/")))
    assert out["dom"]["final_url"] == "https://example.com/"
    assert [n for n in out["network"] if n.get("status") == 200]


def test_a_light_capture_goes_through_the_filter_even_to_itself(egress, monkeypatch, tmp_path):
    """Chromium n'enverrait pas de lui-même la boucle locale au filtre."""
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
    urls = {"dehors": "https://example.com/", "dedans": "http://127.0.0.1:9009/", "local": "http://localhost:9009/"}
    out = launcher.run_batch([Job(job_id=j, profile="capture", url=u, light=True) for j, u in urls.items()], light=True)
    pages = {j: json.loads(out[j]) for j in urls}
    assert pages["dehors"]["network"][0]["status"] == 200 and pages["dehors"]["verdict"] == "benign"
    assert [pages[j]["network"][0]["status"] for j in ("dedans", "local")] == [403, 403]


def test_a_script_still_changes_page_without_any_dns(egress, monkeypatch, tmp_path):
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
    out = json.loads(launcher.run_job(Job(
        job_id=f"script-{uuid.uuid4().hex[:8]}", profile="capture", url="https://example.com/",
        steps=[{"goto": "https://www.iana.org/help/example-domains"}, {"capture": "fin"}])))
    assert out["dom"]["final_url"].startswith("https://www.iana.org/")
    assert out["screenshots"], out["dynamic_steps"]     # un `goto` en échec arrête le script


@pytest.mark.parametrize("steps", [None, [{"capture": "fin"}]], ids=["capture", "script"])
def test_a_stopped_filter_fails_the_capture(egress, monkeypatch, tmp_path, steps):
    monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
    subprocess.run(["docker", "stop", "-t", "1", egress], check=True, capture_output=True)
    with pytest.raises(FilterUnreachable):
        launcher.run_job(Job(job_id=f"coupe-{uuid.uuid4().hex[:8]}", profile="capture",
                             url="https://example.com/", steps=steps))


@pytest.mark.parametrize("url", ["https://example.com/", "http://example.com/"])
def test_a_filter_lost_after_the_first_check_fails_the_capture_too(egress, url):
    """Le vrai navigateur s'ouvre, puis ne trouve plus personne."""
    subprocess.run(["docker", "stop", "-t", "1", egress], check=True, capture_output=True)
    args = job_args("capture", f"perdu-{uuid.uuid4().hex[:8]}", url)
    image = args.index(_IMAGE)
    blind = ("Xvfb :99 >/dev/null 2>&1 & sleep 1; DISPLAY=:99 exec python -c '"
             "import runner_recon.capture as c, sys; from engine.egress_relay import EgressRelay\n"
             "async def yes(self): return True\n"
             f"EgressRelay.reachable = yes; sys.argv = [\"c\", \"--url\", \"{url}\"]; c.leave(c.main())'")
    proc = subprocess.run([*args[:image], "--entrypoint", "sh", _IMAGE, "-c", blind], capture_output=True,
                          text=True, timeout=90)
    assert proc.returncode == EXIT_FILTER_UNREACHABLE, proc.stderr[-2000:]


_ASK = '''
import json, sys, urllib.error, urllib.request
method, path, body = sys.argv[1:]
request = urllib.request.Request("http://localhost:8090" + path, data=body.encode() or None, method=method,
                                 headers={"X-Session-Secret": "s", "Content-Type": "application/json"})
try:
    reply = urllib.request.urlopen(request, timeout=60)
except urllib.error.HTTPError as exc:
    reply = exc
print(json.dumps([reply.status, json.loads(reply.read())]))
'''


@contextlib.contextmanager
def _session():
    """Une vraie session, sans son réseau : on lui parle de l'intérieur."""
    name = f"ocular-sess-essai-{uuid.uuid4().hex[:8]}"
    args = session_args(name.removeprefix("ocular-sess-"), "s")
    args[args.index("--network") + 1] = "none"

    def ask(method, path, body=""):
        done = subprocess.run(["docker", "exec", name, "python", "-c", _ASK, method, path, body],
                              capture_output=True, text=True, timeout=90)
        return json.loads(done.stdout) if done.returncode == 0 else [0, {}]

    def settled():
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            status, body = ask("GET", "/health")
            if status == 200 or body.get("code"):
                return status, body
            time.sleep(0.3)
        raise AssertionError(subprocess.run(["docker", "logs", name], capture_output=True, text=True).stderr[-2000:])

    try:
        subprocess.run(args, check=True, capture_output=True)
        yield ask, settled
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def test_a_session_without_its_filter_says_why_it_does_not_start(egress):
    subprocess.run(["docker", "stop", "-t", "1", egress], check=True, capture_output=True)
    with _session() as (_, settled):
        assert settled() == (503, {"ok": False, "state": "error", "code": "no_egress"})


def test_a_session_never_calls_benign_a_page_the_site_did_not_send(egress):
    """Page d'erreur du navigateur : site muet d'abord, puis filtre perdu."""
    with _session() as (ask, settled):
        assert settled()[0] == 200

        def judged():
            live, saved = ask("GET", "/live")[1], ask("POST", "/capture", "{}")[1]["result"]
            return (live["incomplete"], live["verdict"]), (saved["incomplete"], saved["verdict"])

        ask("POST", "/goto", '{"url": "https://example.com/"}')
        assert judged() == ((None, "benign"),) * 2
        ask("POST", "/goto", '{"url": "https://absent.invalid/"}')
        assert judged() == ((None, "unknown"),) * 2
        subprocess.run(["docker", "stop", "-t", "1", egress], check=True, capture_output=True)
        ask("POST", "/goto", '{"url": "https://example.org/"}')
        assert judged() == (("no_egress", "unknown"),) * 2
