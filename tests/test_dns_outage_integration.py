# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Le vrai filtre de sortie, dont on coupe le serveur DNS : il le dit, une capture prise dans
la coupure ne rend pas d'avis sur le site, et Docker relance le filtre."""
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from broker import launcher
from bus.queue import Job
from engine.dns_health import DnsUnreachable

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-recon:latest"
_ADDRESS = "198.51.100.53"      # fixe : un conteneur relancé pourrait en changer
_SOCKET = "/run/ocular-egress/proxy.sock"

# Répond à toute question, sans rien donner : assez pour être vivant.
_SERVER = '''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 53))
while True:
    q, peer = s.recvfrom(512)
    s.sendto(q[:2] + b"\\x81\\x80" + q[4:6] + b"\\0" * 6 + q[12:], peer)
'''


def _docker(*args, check=True):
    return subprocess.run([shutil.which("docker"), *args], cwd=_ROOT, capture_output=True, text=True,
                          check=check, timeout=300).stdout.strip()


def _until(ready, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if ready():
            return True
        time.sleep(1)
    return False


@pytest.fixture
def cut(monkeypatch, tmp_path):
    """`(nom du filtre, nom du serveur DNS)`, sur un réseau à eux."""
    if shutil.which("docker") is None:
        pytest.skip("docker CLI absent de l'hôte")
    if not _docker("images", "-q", _IMAGE):
        pytest.skip(f"image {_IMAGE} absente (make build-runner)")
    name = f"ocular-dns-test-{uuid.uuid4().hex[:8]}"
    server = f"{name}-ns"
    _docker("build", "-f", "deploy/Dockerfile.egress", "-t", f"{name}:test", ".")
    try:
        _docker("network", "create", "--subnet", "198.51.100.0/24", name)
        _docker("run", "-d", "--name", server, "--network", name, "--ip", _ADDRESS, f"{name}:test", "python", "-c", _SERVER)
        _docker("run", "-d", "--name", name, "--network", name, "--dns", _ADDRESS, "--restart", "unless-stopped",
                "--read-only", "--cap-drop", "ALL", "--user", "10004:10004", "-v", f"{name}:/run/ocular-egress",
                "-e", f"OCULAR_EGRESS_SOCKET={_SOCKET}", "-e", "OCULAR_DNS_WATCH=1", f"{name}:test")
        monkeypatch.setenv("OCULAR_EGRESS_VOLUME", name)
        monkeypatch.setenv("OCULAR_DOMAIN_INTEL", "0")
        for unset in ("OCULAR_EGRESS_GUARD", "OCULAR_SANDBOX_SOCKET", "OCULAR_EGRESS_SOCKET"):
            monkeypatch.delenv(unset, raising=False)
        monkeypatch.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path))
        yield name, server
    finally:
        for args in (("rm", "-f", name, server), ("volume", "rm", name), ("network", "rm", name),
                     ("rmi", "-f", f"{name}:test")):
            _docker(*args, check=False)


def _resolves(name):
    return _docker("exec", name, "python", "-c",
                   f"from engine.dns_health import filter_resolves; print(filter_resolves('{_SOCKET}'))", check=False)


def test_the_filter_follows_a_dns_that_vanished(cut):
    name, server = cut
    assert _until(lambda: _resolves(name) == "True", 20)
    _docker("kill", server)
    assert _until(lambda: _resolves(name) == "False", 20)
    with pytest.raises(DnsUnreachable, match="DNS injoignable"):
        launcher.run_job(Job(job_id=f"coupure-{uuid.uuid4().hex[:8]}", profile="capture", url="https://a.example/"))
    assert _until(lambda: int(_docker("inspect", "-f", "{{.RestartCount}}", name)) >= 1, 60)
    assert "egress dns unreachable: restarting" in subprocess.run(
        [shutil.which("docker"), "logs", name], capture_output=True, text=True).stderr
    _docker("start", server)
    assert _until(lambda: _resolves(name) == "True", 60)
