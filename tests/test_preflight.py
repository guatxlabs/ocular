# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import errno
import json
import socket

import fakeredis
import pytest

import broker.main as main
from broker.preflight import Preflight
from bus.queue import Job, RedisJobQueue

PUBLIC, OTHER = "93.184.216.34", "93.184.216.35"


@pytest.fixture(autouse=True)
def _enabled(monkeypatch):
    monkeypatch.setenv("OCULAR_PREFLIGHT", "1")
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.delenv(name, raising=False)


class _Net:
    """Réseau factice : `answers[(ip, port)]` est une exception, ou `None` si ouvert."""

    def __init__(self, answers, hosts=None):
        self.answers, self.hosts, self.tried, self.now = answers, hosts or {}, [], 0.0
        self.preflight = Preflight(self.resolve, self.connect, lambda: self.now)

    def resolve(self, host, port, type):
        ips = self.hosts.get(host, [PUBLIC])
        if ips is None:
            raise socket.gaierror("inconnu")
        return [(None, None, None, "", (ip, port)) for ip in ips]

    def connect(self, address, timeout):
        self.tried.append(address)
        error = self.answers.get(address)
        if isinstance(error, TimeoutError):
            self.now += timeout
        if error:
            raise error
        return type("S", (), {"close": lambda self: None})()

    def dead(self, url, proven=True, **kw):
        if proven:
            self.preflight._last_success = self.now
        return self.preflight.is_dead(Job(job_id="j", profile="capture", url=url, **kw))


REFUSED, SILENT = ConnectionRefusedError(), TimeoutError()


def test_a_closed_site_is_dead_only_when_both_ports_are():
    assert _Net({(PUBLIC, 443): REFUSED, (PUBLIC, 80): SILENT}).dead("https://a.test/")
    assert not _Net({(PUBLIC, 443): REFUSED}).dead("https://a.test/")
    assert not _Net({(PUBLIC, 80): REFUSED}).dead("http://a.test/")


def test_an_explicit_port_is_the_only_one_tried():
    net = _Net({(PUBLIC, 8443): REFUSED})
    assert net.dead("https://a.test:8443/") and net.tried == [(PUBLIC, 8443)]


def test_every_address_must_refuse():
    hosts = {"a.test": [PUBLIC, OTHER]}
    assert not _Net({(PUBLIC, 443): REFUSED}, hosts).dead("https://a.test:443/")
    assert _Net({(PUBLIC, 8080): REFUSED, (OTHER, 8080): REFUSED}, hosts).dead("https://a.test:8080/")


def test_an_address_this_host_cannot_use_does_not_hide_a_dead_site():
    """Presque tous les sites publient une IPv6, que beaucoup d'hôtes n'ont pas."""
    v6, hosts = "2606:2800:220:1::1", {"a.test": [PUBLIC, "2606:2800:220:1::1"]}
    no_route = OSError(errno.ENETUNREACH, "pas de route")
    assert _Net({(PUBLIC, 81): SILENT, (v6, 81): no_route}, hosts).dead("https://a.test:81/")
    assert not _Net({(v6, 81): no_route}, hosts).dead("https://a.test:81/")
    assert not _Net({(v6, 81): no_route}, {"a.test": [v6]}).dead("https://a.test:81/")


def test_an_ipv4_without_route_is_a_network_problem_not_a_dead_site():
    answers = {(PUBLIC, 81): REFUSED, (OTHER, 81): OSError(errno.ENETUNREACH, "plus de réseau")}
    assert not _Net(answers, {"a.test": [PUBLIC, OTHER]}).dead("https://a.test:81/")


@pytest.mark.parametrize("answers,hosts", [
    ({(PUBLIC, 8080): OSError(errno.ENETUNREACH, "plus de réseau")}, None),
    ({(PUBLIC, 8080): OSError(errno.EHOSTUNREACH, "hôte sans route")}, None),
    ({}, {"a.test": None}),                                              # DNS muet
    ({}, {"a.test": ["10.0.0.1"]}),                                      # interne : au garde egress
    ({(PUBLIC, 8080): REFUSED}, {"a.test": [PUBLIC, "10.0.0.1"]}),
    ({}, {"a.test": []}),
    ({}, {"a.test": [f"93.184.216.{i}" for i in range(5)]}),             # trop d'adresses pour conclure
])
def test_doubt_goes_to_the_browser(answers, hosts):
    net = _Net(answers, hosts)
    assert not net.dead("https://a.test:8080/")
    assert not [ip for ip, _ in net.tried if ip.startswith("10.")]       # jamais de connexion interne


def test_failures_prove_nothing_without_a_recent_success():
    net = _Net({(PUBLIC, 443): REFUSED, (PUBLIC, 80): REFUSED})
    assert not net.dead("https://a.test/", proven=False)
    assert not net.dead("https://ouvert.test:8080/")
    assert net.dead("https://a.test/", proven=False)                     # la connexion ci-dessus fait preuve
    net.now += 601
    assert not net.dead("https://a.test/", proven=False)


def test_a_slow_site_cannot_hold_the_worker():
    ips = [f"93.184.216.{i}" for i in range(4)]
    net = _Net({(ip, port): SILENT for ip in ips for port in (80, 443)}, {"a.test": ips})
    assert not net.dead("https://a.test/")                               # pas tout essayé : on ne conclut pas
    assert net.now <= 14


def test_it_stays_out_of_the_way(monkeypatch):
    net = _Net({(PUBLIC, 443): REFUSED, (PUBLIC, 80): REFUSED})
    assert not net.preflight.is_dead(Job(job_id="j", profile="analysis", html="x"))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:3128")          # seul le proxy sort
    assert not net.dead("https://a.test/")
    monkeypatch.delenv("HTTPS_PROXY")
    monkeypatch.setenv("OCULAR_PREFLIGHT", "0")
    assert not net.dead("https://a.test/")
    assert net.tried == []


def test_dead_jobs_end_with_a_clear_error_and_the_others_go_on():
    q = RedisJobQueue(fakeredis.FakeStrictRedis())
    net = _Net({(PUBLIC, 8080): REFUSED})
    net.preflight._last_success = 0.0
    jobs = [Job(job_id=i, profile="capture", url=u) for i, u in
            (("mort", "https://a.test:8080/"), ("vif", "https://b.test/"))]
    assert [j.job_id for j in main._drop_dead(q, jobs, net.preflight)] == ["vif"]
    result = json.loads(q.get_result("mort"))
    assert result["status"] == "error" and result["code"] == "unreachable" and "injoignable" in result["error"]
    assert q.get_result("vif") is None
