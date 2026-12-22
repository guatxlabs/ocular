# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""La frontière du projet : ce qu'un broker compromis peut demander au seul service qui
tient Docker, et l'échange entre les deux."""
import json
import os
import socket
import tempfile
import threading

import pytest

import sandbox.client as client
import sandbox.requests as requests
import sandbox.server as server

_RUN = {"op": "run", "kind": "capture", "job_id": "job-1", "url": "https://a.test/"}


@pytest.fixture
def done(monkeypatch):
    """Ce qui serait réellement exécuté."""
    calls = []

    def record(name, value=None):
        def call(*args, **kwargs):
            calls.append((name, *args))
            return value
        return call
    monkeypatch.setattr(requests.containers, "run_job", record("run", 0))
    monkeypatch.setattr(requests.containers, "kill_job", record("kill"))
    monkeypatch.setattr(requests.containers, "sweep_jobs", record("sweep", 3))
    monkeypatch.setattr(requests.sessions, "launch", record("launch", "ocular-sess-s"))
    monkeypatch.setattr(requests.sessions, "stop", record("stop"))
    monkeypatch.setattr(requests.sessions, "existing", record("list", {"containers": [], "networks": []}))
    return calls


@pytest.mark.parametrize("request_", [
    None, [], "run", {}, {"op": "exec"}, {"op": ["run"]},
    _RUN | {"kind": "privileged"}, _RUN | {"kind": None}, _RUN | {"kind": ["capture"]},
    _RUN | {"job_id": "--privileged x"}, _RUN | {"job_id": "a/b"}, _RUN | {"job_id": ""},
    _RUN | {"job_id": "a\n"}, _RUN | {"job_id": 1}, _RUN | {"job_id": "x" * 200},
    _RUN | {"url": "--batch"}, _RUN | {"url": "file:///etc/passwd"}, _RUN | {"url": "https://a\x00b"},
    _RUN | {"url": None}, _RUN | {"kind": "scripted", "url": "-x"},
    {"op": "kill", "job_id": "../redis"}, {"op": "kill"},
    {"op": "session_launch", "session_id": "s 1", "secret": "x"},
    {"op": "session_launch", "session_id": "s", "secret": "x\nOCULAR_EGRESS_GUARD=0"},
    {"op": "session_launch", "session_id": "s"},
    {"op": "session_stop", "session_id": "a b"},
])
def test_anything_outside_the_contract_is_refused(done, request_):
    with pytest.raises(requests.Refused):
        requests.handle(request_, [0, 1, 2])
    assert done == []


@pytest.mark.parametrize("fds", [[], [0], [0, 1, 2, 3]])
def test_a_job_needs_exactly_its_three_streams(done, fds):
    with pytest.raises(requests.Refused):
        requests.handle(_RUN, fds)
    assert done == []


def test_extra_fields_choose_nothing(done):
    requests.handle(_RUN | {"image": "autre", "args": ["--privileged"], "volume": "/:/h"}, [0, 1, 2])
    assert done == [("run", "capture", "job-1", "https://a.test/", 0, 1, 2)]


def test_a_batch_carries_no_url_on_the_command_line(done):
    requests.handle(_RUN | {"kind": "batch", "url": "https://secret.test/"}, [0, 1, 2])
    assert done == [("run", "batch", "job-1", "", 0, 1, 2)]


# --- échange ------------------------------------------------------------------------------

@pytest.fixture
def service(monkeypatch):
    # Chemin court : un socket Unix ne dépasse pas 108 caractères.
    with tempfile.TemporaryDirectory(prefix="oc-") as folder:
        path = os.path.join(folder, "s.sock")
        listener = server.listen(path)
        threading.Thread(target=server.serve, args=(listener,), daemon=True).start()
        monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", path)
        monkeypatch.setattr(client, "_CONNECT_WINDOW", 0.3)
        yield path


@pytest.fixture(params=["service", "sur place"])
def either(request, monkeypatch):
    if request.param == "service":
        request.getfixturevalue("service")
    else:
        monkeypatch.delenv("OCULAR_SANDBOX_SOCKET", raising=False)


def test_both_ways_of_asking_do_the_same(either, done):
    assert client.sweep_jobs() == 3
    client.kill_job("lot-a")
    assert client.launch_session("s", "x") == "ocular-sess-s"
    client.stop_session("s")
    assert client.list_sessions() == {"containers": [], "networks": []}
    assert done == [("sweep",), ("kill", "lot-a"), ("launch", "s", "x"), ("stop", "s"), ("list",)]


def test_both_ways_connect_the_container_to_the_files_of_the_broker(either, monkeypatch):
    """Les octets de la page ne traversent pas le service : il ne passe que les fichiers."""
    def cat(kind, job_id, url, stdin, stdout, stderr, requester=None):
        os.write(stdout, os.read(stdin, 100).upper())
        os.write(stderr, b"journal")
        return 5
    monkeypatch.setattr(requests.containers, "run_job", cat)
    with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        given.write(b"entree")
        given.seek(0)
        assert client.run_job("capture", "j", "https://a.test/", given.fileno(), out.fileno(), err.fileno()) == 5
        out.seek(0)
        err.seek(0)
        assert (out.read(), err.read()) == (b"ENTREE", b"journal")


def test_a_refusal_reaches_the_broker_and_the_service_goes_on(service, done):
    with pytest.raises(client.SandboxError, match="refusée"):
        client.kill_job("../redis")
    assert client.sweep_jobs() == 3


def test_a_failure_says_its_kind_not_its_detail(service, monkeypatch):
    def boom():
        raise OSError("chemin interne")
    monkeypatch.setattr(requests.containers, "sweep_jobs", boom)
    with pytest.raises(client.SandboxError, match="OSError") as failure:
        client.sweep_jobs()
    assert "chemin interne" not in str(failure.value)


@pytest.mark.parametrize("message", [b"", b"pas du json", b"\xff\xfe", b"[" * 60_000, b'{"op": "run"}', b"x" * 100_000])
def test_garbage_does_not_stop_the_service(service, done, message):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.connect(service)
        conn.send(message)
        if message:
            assert "error" in json.loads(conn.recv(65536))
    assert client.sweep_jobs() == 3


def test_received_streams_are_always_closed(service, done):
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        with tempfile.TemporaryFile() as f, pytest.raises(client.SandboxError):
            client._call({"op": "inconnue"}, (f.fileno(),) * 3)
    assert len(os.listdir("/proc/self/fd")) <= before + 2


def test_the_service_notices_that_the_broker_left(service, monkeypatch):
    """C'est à cette connexion que `run_job` voit partir le broker, et retire le conteneur."""
    left = threading.Event()

    def wait_for_departure(kind, job_id, url, *fds, requester=None):
        assert requester is not None and requester.recv(1) == b""
        left.set()
    monkeypatch.setattr(requests.containers, "run_job", wait_for_departure)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn, tempfile.TemporaryFile() as f:
        conn.connect(service)
        socket.send_fds(conn, [json.dumps(_RUN).encode()], [f.fileno()] * 3)
    assert left.wait(3)


def test_every_answer_frees_its_slot(monkeypatch, done):
    monkeypatch.setattr(server, "_MAX_CONNECTIONS", 2)
    with tempfile.TemporaryDirectory(prefix="oc-") as folder:
        path = os.path.join(folder, "s.sock")
        threading.Thread(target=server.serve, args=(server.listen(path),), daemon=True).start()
        monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", path)
        monkeypatch.setattr(client, "_COMMAND_TIMEOUT", 2.0)
        assert [client.sweep_jobs() for _ in range(5)] == [3] * 5


def test_a_missing_service_is_named(service, monkeypatch):
    monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", service + ".absent")
    with pytest.raises(client.SandboxUnavailable, match="injoignable"):
        client.sweep_jobs()


def test_a_service_that_dies_mid_request_is_named(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="oc-") as folder:
        path = os.path.join(folder, "s.sock")
        listener = server.listen(path)

        def accept_then_die():
            conn, _ = listener.accept()
            conn.recv(1000)
            conn.close()
        threading.Thread(target=accept_then_die, daemon=True).start()
        monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", path)
        with pytest.raises(client.SandboxError, match="interrompu") as failure:
            client.sweep_jobs()
        assert not isinstance(failure.value, client.SandboxUnavailable)      # la demande est peut-être partie
        listener.close()


def test_the_service_cleans_up_when_it_starts_and_when_it_stops(monkeypatch, tmp_path):
    seen, handlers = [], {}
    monkeypatch.setattr(server.signal, "signal", handlers.__setitem__)
    monkeypatch.setattr(server, "sweep_jobs", lambda: seen.append("menage"))
    monkeypatch.setattr(server, "warn_if_host_reachable", lambda: None)
    monkeypatch.setattr(server, "listen", lambda path: seen.append("ecoute"))
    monkeypatch.setattr(server, "serve", lambda listener: seen.append("service"))
    monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", str(tmp_path / "s"))
    server.main()
    assert seen == ["ecoute", "menage", "service"]
    with pytest.raises(SystemExit):
        handlers[server.signal.SIGTERM]()
    assert seen[-1] == "menage"


def test_a_full_service_says_so(service, monkeypatch):
    def full(*args, **kwargs):
        raise requests.containers.Full("32 jobs déjà en cours")
    monkeypatch.setattr(requests.sessions, "launch", full)
    with pytest.raises(client.SandboxError, match="32 jobs"):
        client.launch_session("s", "x")


def test_a_bad_setting_stops_the_service_at_startup(monkeypatch, tmp_path):
    monkeypatch.setattr(server.signal, "signal", lambda *_: None)
    monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", str(tmp_path / "s"))
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "x,y")
    with pytest.raises(ValueError, match="OCULAR_EGRESS_VOLUME"):
        server.main()
    monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", "")
    with pytest.raises(SystemExit):
        server.main()
