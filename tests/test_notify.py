# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import hmac
import importlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import fakeredis
import pytest

from broker import notify
from bus.events import EventLog


@pytest.fixture
def client():
    return fakeredis.FakeStrictRedis()


def _webhook(client, answers, ping=None):
    """Webhook dont l'envoi rend tour à tour `answers` (statut, ou exception), et
    `ping` à l'essai neutre qui suit un échec (en panne par défaut)."""
    sent, answers = [], list(answers)

    def post(event):
        if "ping" in event.data:
            assert event.data == {"ping": True}
            return ping
        sent.append(event.data["n"])
        answer = answers.pop(0) if answers else 200
        if isinstance(answer, Exception):
            raise answer
        return answer
    hook = notify.Webhook(client, post)
    hook.step()                                      # pose le curseur sur « maintenant »
    return hook, sent


def test_history_is_not_replayed_then_every_event_is_sent_once(client):
    log = EventLog(client)
    log.append({"n": "avant"})
    hook, sent = _webhook(client, [])
    log.append({"n": 1})
    log.append({"n": 2})
    assert [hook.step() for _ in range(3)] == [0.0, 0.0, notify._IDLE_S] and sent == [1, 2]
    notify.Webhook(client, lambda e: pytest.fail("déjà envoyé")).step()      # broker redémarré


@pytest.mark.parametrize("answer", [OSError("réseau"), 500, 302, 401, 404, 429])
def test_a_receiver_in_trouble_loses_nothing(client, answer):
    hook, sent = _webhook(client, [answer] * 12)
    EventLog(client).append({"n": 1})
    EventLog(client).append({"n": 2})
    waits = [hook.step() for _ in range(12)]
    assert waits[:3] == [2.0, 4.0, 8.0] and max(waits) == notify._BACKOFF_MAX_S
    assert set(sent) == {1}
    assert hook.step() == 0.0 and hook.step() == 0.0 and sent[-1] == 2


def test_an_event_always_refused_does_not_block_the_next(client):
    """Une URL hostile qu'un pare-feu applicatif rejette couperait sinon tout."""
    hook, sent = _webhook(client, [403, 403, 403, 403, 200])
    for n in (1, 2):
        EventLog(client).append({"n": n})
    for _ in range(5):
        hook.step()
    assert sent == [1, 1, 1, 1, 2]


@pytest.mark.parametrize("answer", [OSError("coupé"), 500, 503, 302, 401])
def test_whatever_the_refusal_an_event_alone_in_failing_is_skipped(client, answer):
    """Tous les pare-feux ne répondent pas 403 : le destinataire accepte le reste."""
    hook, sent = _webhook(client, [answer] * 4, ping=204)
    for n in (1, 2):
        EventLog(client).append({"n": n})
    waits = [hook.step() for _ in range(5)]
    assert sent == [1, 1, 1, 1, 2] and waits == [2.0, 4.0, 8.0, 0.0, 0.0]


def test_the_address_never_reaches_the_logs(client, monkeypatch):
    lines = []
    # Pas `caplog` : le niveau du logger dépend des tests joués avant.
    monkeypatch.setattr(notify.log, "warning", lambda text, *args: lines.append(text % args))
    hook, _ = _webhook(client, [OSError("https://siem.test/jeton-secret")])
    EventLog(client).append({"n": 1})
    hook.step()
    assert "OSError" in " ".join(lines) and "jeton-secret" not in " ".join(lines)


@pytest.fixture
def receiver(monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(302 if self.path == "/ailleurs" else 204)
            self.send_header("Location", "/volé")
            self.end_headers()

        def log_message(self, *a):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("OCULAR_WEBHOOK_URL", base + "/hook")
    monkeypatch.setenv("OCULAR_WEBHOOK_SECRET", "clé")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")       # celui des captures : ignoré
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    importlib.reload(notify)                         # urllib lit le proxy à la création de l'ouvreur
    yield base, seen
    server.shutdown()
    server.server_close()


def test_the_body_is_signed(client, receiver):
    EventLog(client).append({"job_id": "j", "verdict": "malicious"})
    [event] = EventLog(client).after("0", 1)
    assert notify.post_event(event) == 204
    [(path, headers, body)] = receiver[1]
    assert path == "/hook" and json.loads(body) == {"id": event.id, "job_id": "j", "verdict": "malicious"}
    expected = hmac.new("clé".encode(), headers["X-Ocular-Timestamp"].encode() + b"." + body, hashlib.sha256)
    assert headers["X-Ocular-Signature"] == "sha256=" + expected.hexdigest()


def test_a_redirect_is_not_followed(client, receiver, monkeypatch):
    monkeypatch.setenv("OCULAR_WEBHOOK_URL", receiver[0] + "/ailleurs")
    EventLog(client).append({"n": 1})
    assert notify.post_event(EventLog(client).after("0", 1)[0]) == 302
    assert [path for path, *_ in receiver[1]] == ["/ailleurs"]


@pytest.mark.parametrize("env,starts", [
    ({}, False),
    ({"URL": "https://siem.test/h"}, False),                                       # sans signature
    ({"URL": "http://siem.test/h", "SECRET": "s"}, False),
    ({"URL": "file:///etc/passwd", "SECRET": "s", "ALLOW_INSECURE": "1"}, False),
    ({"URL": "http://siem.test/h", "SECRET": "s", "ALLOW_INSECURE": "1"}, True),
    ({"URL": "https://siem.test/h", "SECRET": "s"}, True),
])
def test_it_starts_only_when_safe(client, monkeypatch, env, starts):
    for name in ("URL", "SECRET", "ALLOW_INSECURE"):
        monkeypatch.delenv("OCULAR_WEBHOOK_" + name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv("OCULAR_WEBHOOK_" + name, value)
    monkeypatch.setattr(notify.Webhook, "run", lambda self: None)
    assert bool(notify.start_webhook(client)) is starts
