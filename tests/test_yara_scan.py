# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Balayage YARA : ce qu'une règle apporte au résultat, et ce qui arrive quand elle est
fausse, lente, ou qu'une page cherche à épuiser l'analyse."""
import json
import time
from pathlib import Path

import pytest

import engine.yara_scan as ys
from broker.launcher import enrich_domains, read_outcome
from broker.light import judge
from bus.events import _readable
from engine.browser_js import SHADOW_HTML_JS
from engine.result import DomainInfo, DomInfo, Download, NetworkEntry, OcularResult, ScriptInfo, YaraMatch, YaraReport
from engine.summary import summarize
from engine.triage import compute_triage
from engine.verdict import compute_capture_verdict
from runner_recon.capture import build_result
from runner_recon.observe import PageObserver
from runner_recon.report import NOTHING_OBSERVED, page_verdict, scan_page
from sandbox.containers import job_args
from sandbox.sessions import session_args

LOCAL = '''
rule Marque_piegee { meta: verdict = "malicious" description = "faux portail" strings: $a = "PORTAIL-PIEGE" condition: $a }
rule Sans_avis { strings: $a = "MOT-LOCAL" condition: $a }
rule A_noter { meta: verdict = "info" strings: $a = "A-NOTER" condition: $a }
rule Fichier_seul { condition: content == "download" and extension == ".xyz" and filename contains "facture" }
'''


@pytest.fixture
def local(monkeypatch, tmp_path):
    """Règles de l'exploitant, relues à chaque essai."""
    def install(**files):
        for name, text in files.items():
            (tmp_path / f"{name}.yar").write_text(text)
        monkeypatch.setenv("OCULAR_YARA_RULES_DIR", str(tmp_path))
        ys.load_rules.cache_clear()
    yield install
    ys.load_rules.cache_clear()


def _read(*texts, **kw):
    scan = ys.YaraScan()
    for text in texts:
        scan.read(text, **{"content": "document", "source": "", **kw})
    return scan.report()


def test_a_rule_gives_its_name_its_weight_and_its_reason(local):
    local(a=LOCAL)
    report = _read(b"<p>PORTAIL-PIEGE MOT-LOCAL A-NOTER")
    assert {(m.rule, m.level, m.ruleset) for m in report.matches} == {
        ("Marque_piegee", "malicious", "local"), ("Sans_avis", "suspicious", "local"), ("A_noter", "info", "local")}
    assert next(m for m in report.matches if m.level == "malicious").description == "faux portail"
    assert report.rules > 10 and (report.ignored, report.unscanned) == (0, 0)


def test_ocular_brings_its_own_rules(local):
    local()
    assert _read(b"<p>bonjour").rules >= 10 and _read(b"<p>bonjour").matches == []


def test_a_rule_knows_what_it_reads(local, tmp_path):
    local(a=LOCAL)
    path = tmp_path / "contenu"
    path.write_bytes(b"rien")
    scan = ys.YaraScan()
    scan.read_file(str(path), filename="facture-12.XYZ", source="facture-12.XYZ", sha256="sha256:0")
    scan.read(b"rien", content="script", source="https://a.example/facture.xyz")
    (match,) = scan.report().matches
    assert (match.rule, match.content, match.source, match.sha256) == (
        "Fichier_seul", "download", "facture-12.XYZ", "sha256:0")


def test_a_broken_file_does_not_take_the_others_down(local):
    local(a=LOCAL, b="rule cassee { condition: $rien }", c="ceci n'est pas une règle",
          d='rule Bonne { condition: true } rule cassee { condition: $rien }')
    report = _read(b"MOT-LOCAL")
    assert {m.rule for m in report.matches} == {"Sans_avis", "Bonne"} and report.ignored == 3


def test_two_files_may_use_the_same_rule_name(local):
    local(a=LOCAL, b='rule Sans_avis { strings: $a = "AUTRE" condition: $a }')
    report = _read(b"AUTRE")
    assert [m.rule for m in report.matches] == ["Sans_avis"] and report.ignored == 0


def test_rules_cannot_read_the_disk(local, tmp_path, monkeypatch):
    (tmp_path / "ailleurs").mkdir()
    (tmp_path / "ailleurs" / "secret.txt").write_text('rule Vue { condition: true }')
    monkeypatch.chdir(tmp_path / "ailleurs")       # le moteur n'inclut que depuis le dossier courant
    local(a='include "secret.txt"\n' + LOCAL)
    report = _read(b"x")
    assert report.matches == [] and report.ignored == 1


def test_an_endless_rule_stops_and_says_so(local):
    local(a='rule Sans_fin { condition: for any i in (0..filesize) : (for any j in (0..filesize) : (uint8(i) + uint8(j) == 999)) }')
    started = time.monotonic()
    report = _read(*[b"x" * 200_000] * 20)
    assert report.unscanned == 20 and time.monotonic() - started < ys.BUDGET_S + 2


def test_a_page_cannot_bury_the_worst_match(local):
    local(a=LOCAL)
    scan = ys.YaraScan()
    for i in range(ys.MAX_MATCHES + 50):
        scan.read(b"A-NOTER", content="script", source=f"https://a.example/{i}")
    scan.read(b"PORTAIL-PIEGE", content="script", source="https://a.example/fin")
    report = scan.report()
    assert len(report.matches) == ys.MAX_MATCHES and report.dropped == 51
    assert report.matches[0].rule == "Marque_piegee"


def test_the_same_match_is_told_once(local):
    local(a=LOCAL)
    assert len(_read(b"MOT-LOCAL", b"MOT-LOCAL").matches) == 1


def test_a_report_does_not_change_after_it_is_given(local):
    local(a=LOCAL)
    scan = ys.YaraScan()
    before = scan.report()
    scan.read(b"MOT-LOCAL", content="document", source="")
    assert before.matches == [] and len(scan.report().matches) == 1


def test_without_the_engine_nothing_is_claimed(monkeypatch, local):
    local()
    monkeypatch.setattr(ys, "_engine", lambda: None)
    ys.load_rules.cache_clear()
    report = _read(b"x")
    assert (report.rules, report.unscanned) == (0, 1)


# --- poids dans la conclusion -----------------------------------------------------

def _match(level, **kw):
    return YaraMatch(**{"rule": "R", "ruleset": "local", "level": level, "content": "script", "source": "s", **kw})


@pytest.mark.parametrize("level,verdict,band", [
    ("info", "benign", "low"), ("suspicious", "suspicious", "medium"), ("malicious", "malicious", "high")])
def test_the_weight_of_a_rule_is_the_one_it_declares(level, verdict, band):
    assert compute_capture_verdict([], yara=YaraReport(rules=1, matches=[_match(level)])) == verdict
    assert compute_triage([], verdict=verdict, yara=[_match(level)]).band == band


def test_the_triage_does_not_name_private_rules():
    """Son détail peut partir vers un résumé externe (web/llm.py)."""
    triage = compute_triage([], verdict="malicious", yara=[_match("malicious", rule="Client_secret")])
    assert "Client_secret" not in triage.model_dump_json()


def _result(**kw):
    return OcularResult(job_id="j", profile="capture", target="https://a.example/", timestamp="t",
                        verdict="suspicious", network=[NetworkEntry(url="https://a.example/", method="GET", status=200)],
                        yara=YaraReport(rules=3, matches=[_match("suspicious"), _match("info", rule="Note")]), **kw)


def test_the_summary_and_the_event_name_the_rules():
    result = _result()
    assert summarize(result.model_dump(mode="json"))["yara"][0]["rule"] == "R"
    assert read_outcome(result.model_dump_json())["yara"] == ["R"]


@pytest.mark.parametrize("report", [
    "x", ["x"], {"matches": "x"}, {"matches": {"a": 1}}, {"matches": ["x", None, {}, {"rule": ["x"], "level": "malicious"}]}])
def test_a_forged_report_neither_breaks_nor_fills_the_event_log(report):
    result = {**json.loads(_result().model_dump_json()), "yara": report}
    outcome = read_outcome(json.dumps(result))
    assert outcome["yara"] == [] and outcome["verdict"] == "suspicious"


def test_a_forged_rule_name_is_cut_and_stays_readable():
    long = {"rule": "\ud800" + "x" * 100_000, "level": "malicious"}
    outcome = read_outcome(json.dumps({"verdict": "malicious", "yara": {"matches": [long] * 3}}))
    [name] = _readable(outcome["yara"])
    assert len(name) == 128 and name.encode()


def test_an_older_result_still_reads():
    old = json.loads(_result().model_dump_json())
    del old["yara"]
    assert OcularResult.model_validate(old).yara is None
    assert summarize(old)["yara"] == [] and read_outcome(json.dumps(old))["yara"] == []


def test_the_first_look_tells_its_yara_rules():
    assert judge(_result().model_dump_json())[1].rules == ["R"]


# --- installation des règles de l'exploitant ----------------------------------------

def test_installing_rules_replaces_the_previous_ones(tmp_path, capsys):
    src, dst = tmp_path / "in", tmp_path / "out"
    (src / "sous").mkdir(parents=True)
    dst.mkdir()
    (dst / "ancienne.yar").write_text(LOCAL)
    (src / "a.yar").write_text(LOCAL)
    (src / "sous" / "b.yara").write_text('rule B { condition: true }')
    (src / "lisez-moi.txt").write_text("rien")
    assert ys.install(str(src), str(dst)) == 0
    assert len(list(dst.iterdir())) == 2 and not (dst / "ancienne.yar").exists()
    assert "5 règles" in capsys.readouterr().out


def test_installing_only_broken_rules_changes_nothing(tmp_path, capsys):
    src, dst = tmp_path / "in", tmp_path / "out"
    src.mkdir()
    dst.mkdir()
    (dst / "ancienne.yar").write_text(LOCAL)
    (src / "a.yar").write_text("rule x { condition: $z }")
    assert ys.install(str(src), str(dst)) == 1
    assert [p.name for p in dst.iterdir()] == ["ancienne.yar"] and "a.yar" in capsys.readouterr().out


# --- branchements -------------------------------------------------------------------

def _observed(download=None, script=b"", trigger=None):
    """Ce que rend l'observateur d'une page qui remet `download` et charge `script`."""
    from test_observe import _Download, _observer, _Script

    async def play(tmp_path):
        obs, page, _ = _observer()
        if script:
            page.fire("response", _Script("https://a.example/a.js", script))
        if download:
            page.fire("download", _Download(tmp_path, "https://a.example/f", download[0], download[1]))
        return await obs.finish(5)
    return play


def test_a_download_and_a_script_are_read_before_they_disappear(local, tmp_path):
    import asyncio
    local(a=LOCAL)
    observed = asyncio.run(_observed(("facture.xyz", b"PORTAIL-PIEGE"), b"MOT-LOCAL")(tmp_path))
    scan = scan_page(b"<html>A-NOTER</html>", observed)
    assert {(m.rule, m.content, m.source) for m in scan.yara.matches} == {
        ("Marque_piegee", "download", "facture.xyz"), ("Fichier_seul", "download", "facture.xyz"),
        ("Sans_avis", "script", "https://a.example/a.js"), ("A_noter", "document", "")}
    assert all(m.sha256 for m in scan.yara.matches if m.content != "document")
    assert page_verdict(b"<html>A-NOTER</html>", scan, observed) == "malicious"


def test_a_capture_carries_its_matches_to_the_result(local):
    local(a=LOCAL)
    observed = NOTHING_OBSERVED._replace(documents=[("https://b.example/cadre", "<p>PORTAIL-PIEGE")])
    result, _ = build_result("https://a.example/", [], [], [], b"<p>MOT-LOCAL", "", "https://a.example/", False,
                             observed=observed)
    assert result.verdict == "malicious" and result.triage.band == "high"
    assert [(m.rule, m.source) for m in result.yara.matches] == [
        ("Marque_piegee", "https://b.example/cadre"), ("Sans_avis", "")]


def test_reading_a_session_twice_does_not_mix_its_documents(local):
    local(a=LOCAL)
    observed = NOTHING_OBSERVED._replace(yara=ys.YaraScan())
    assert len(scan_page(b"<p>PORTAIL-PIEGE", observed).yara.matches) == 1
    assert scan_page(b"<p>autre page", observed).yara.matches == []


def test_costly_scripts_do_not_shield_a_file(local):
    local(a=LOCAL + 'rule Lente { condition: content == "script" and for any i in (0..filesize) : '
          '(for any j in (0..filesize) : (uint8(i) + uint8(j) == 999)) }')
    scan = ys.YaraScan()
    for i in range(5):
        scan.read(b"x" * 200_000, content="script", source=str(i))
    scan.read(b"PORTAIL-PIEGE", content="download", source="f")
    assert [m.rule for m in scan.report().matches] == ["Marque_piegee"] and scan.report().unscanned == 5


def test_a_slow_local_rule_does_not_shield_a_file_from_ours(local):
    local(a='rule Lente { condition: for any i in (0..filesize) : (for any j in (0..filesize) : (uint8(i) + uint8(j) == 999)) }')
    lure = b"PK\x03\x04" + bytes(26) + b"facture.pdf.exe"
    report = _read(*[lure + b"x" * 200_000 + bytes([i]) for i in range(2)], content="download")
    assert [m.rule for m in report.matches] == ["Archive_fausse_extension"] and report.unscanned == 2


def test_a_page_that_exhausts_our_rules_is_never_benign(local, monkeypatch):
    local()
    assert ys.load_rules().rules.keys() == {"ocular", "local"}
    monkeypatch.setattr(ys, "BUDGET_S", 0.0)
    scan = scan_page(b"<p>bonjour, une page", NOTHING_OBSERVED)
    assert scan.yara.exhausted and scan.yara.unscanned == 1
    assert page_verdict(b"<p>bonjour, une page", scan, NOTHING_OBSERVED) == "unknown"


def test_a_slow_local_rule_does_not_take_the_verdict_away(local):
    local(a='rule Lente { condition: for any i in (0..filesize) : (for any j in (0..filesize) : (uint8(i) + uint8(j) == 999)) }')
    page = b"<p>bonjour" + b"x" * 200_000
    scan = scan_page(page, NOTHING_OBSERVED)
    assert scan.yara.unscanned == 1 and not scan.yara.exhausted
    assert page_verdict(page, scan, NOTHING_OBSERVED) == "benign"


def test_a_quick_scan_is_never_given_up(local):
    """Le minuteur du moteur avance par tics d'une seconde, partagés par tous les balayages."""
    local(a=LOCAL)
    scan, end = ys.YaraScan(), time.monotonic() + 2.5
    while time.monotonic() < end:
        scan.renew()
        scan.read(b"function a() {}" * 60_000, content="script", source="s")
    assert scan.report().unscanned == 0


def test_a_huge_file_is_read_at_both_ends_and_never_cleared(local, tmp_path, monkeypatch):
    local(a=LOCAL)
    monkeypatch.setattr(ys, "_MAX_FILE_BYTES", 100)
    monkeypatch.setattr(ys, "_TAIL_BYTES", 30)
    path = tmp_path / "gros"
    path.write_bytes(b"MOT-LOCAL" + bytes(100) + b"A-NOTER" + bytes(100) + b"PORTAIL-PIEGE")
    scan = ys.YaraScan()
    scan.read_file(str(path), filename="gros", source="gros")
    report = scan.report()
    assert [m.rule for m in report.matches] == ["Marque_piegee", "Sans_avis"] and report.unscanned == 1
    assert compute_capture_verdict([], yara=YaraReport(rules=1, exhausted=report.exhausted)) == "unknown"


@pytest.mark.parametrize("kind", ["analysis", "capture", "scripted", "batch", "light"])
def test_every_runner_reads_the_rules_of_the_operator_and_none_can_write_them(monkeypatch, kind):
    monkeypatch.setenv("OCULAR_EGRESS_VOLUME", "ocular-egress")
    monkeypatch.delenv("OCULAR_YARA_VOLUME", raising=False)
    assert "yara" not in " ".join(job_args(kind, "j", "https://a.example/"))
    monkeypatch.setenv("OCULAR_YARA_VOLUME", "ocular-yara")
    mount = f"type=volume,src=ocular-yara,dst={ys._LOCAL_DIR},readonly,volume-nocopy"
    assert mount in job_args(kind, "j", "https://a.example/") and mount in session_args("s")
    monkeypatch.setenv("OCULAR_YARA_VOLUME", "/etc:/x")
    with pytest.raises(ValueError):
        job_args(kind, "j", "https://a.example/")


def test_the_compose_mounts_the_volume_it_declares():
    compose = (Path(__file__).parents[1] / "deploy" / "docker-compose.yml").read_text()
    assert 'OCULAR_YARA_VOLUME: "ocular-yara"' in compose and "    name: ocular-yara\n" in compose
    assert "YARA_VOLUME ?= ocular-yara\n" in (Path(__file__).parents[1] / "Makefile").read_text()


class _LivePage:
    url = "https://a.example/"

    def __init__(self, html, cut=False):
        self.html, self.cut = html, cut

    def on(self, *_):
        pass

    def is_closed(self):
        return False

    async def content(self):
        return self.html

    async def evaluate(self, js, *_):
        return ["", self.cut] if js == SHADOW_HTML_JS else False


@pytest.mark.parametrize("html,download,exhausted,verdict,rules", [
    ("<p>PORTAIL-PIEGE", b"", None, "malicious", ["Marque_piegee"]),
    ("<p>une page", b"PORTAIL-PIEGE", None, "malicious", ["Marque_piegee"]),
    ("<p>MOT-LOCAL", b"PORTAIL-PIEGE", None, "malicious", ["Sans_avis", "Marque_piegee"]),
    ("<p>une page", b"", None, "benign", []),
    ("<p>une page", b"", "document", "unknown", []),
    ("<p>une page", b"", "script", "unknown", []),
    ("<p>une page", b"", "download", "unknown", []),
    ("<p>une page", b"", "reading", "unknown", []),
    ("<p>une page", b"", "meanwhile", "unknown", []),
    ("<p>une page", b"", "shadow", "unknown", []),
    ("<p>une page", b"", "stale", "unknown", []),
    ("<p>PORTAIL-PIEGE", b"", "download", "malicious", ["Marque_piegee"]),
])
def test_the_live_panel_judges_with_the_rules(local, monkeypatch, html, download, exhausted, verdict, rules):
    import asyncio

    import runner_recon_vnc.session_server as ss
    from engine.wrapper import NetworkCapture
    local(a=LOCAL)
    before = dict(ss._state)
    ss._LIVE_ANALYSIS.clear()

    async def poll():
        observer = PageObserver(NetworkCapture(keep="last"), interactive=True, run=ss._bounded_scan)
        if download:
            observer.yara.read(download, content="download", source="f")
        if exhausted == "script":
            observer.yara._exhausted = True
        if exhausted == "download":      # encore en cours de lecture
            observer._downloads.append((Download(url="https://a.example/f", error="lecture interrompue"), None))
        if exhausted == "reading":
            observer._scripts["https://a.example/s.js"] = (ScriptInfo(url="s"), asyncio.get_running_loop().create_future())
        if exhausted == "meanwhile":     # abandonné pendant l'analyse du document
            analyse = ss._live_analysis

            async def analysis(*args):
                observer.yara.skip()
                return await analyse(*args)
            monkeypatch.setattr(ss, "_live_analysis", analysis)
        if exhausted == "stale":         # l'analyse rendue est celle d'un autre document
            async def other(*_):
                return ss._no_analysis(), True
            monkeypatch.setattr(ss, "_live_analysis", other)
        if exhausted == "document":
            monkeypatch.setattr(ys, "BUDGET_S", 0.0)
        page = _LivePage(html, cut=exhausted == "shadow")
        observer.attach(page)
        ss._state.update(page=page, cap=NetworkCapture(keep="last"), observer=observer, contacts=None)
        return await ss.live()
    try:
        live = asyncio.run(poll())
    finally:
        ss._state.clear()
        ss._state.update(before)
        ss._LIVE_ANALYSIS.clear()
    assert (live["verdict"], [m["rule"] for m in live["yara"]]) == (verdict, rules)


def test_a_new_page_of_a_session_gets_a_new_budget(local):
    from engine.wrapper import NetworkCapture
    local(a=LOCAL)
    now = [0.0]
    observer = PageObserver(NetworkCapture(keep="last"), clock=lambda: now[0], interactive=True)
    observer.yara._left = dict.fromkeys(observer.yara._left, 0.0)
    now[0] = 3600.0
    observer._renew_budgets()
    observer.yara.read(b"MOT-LOCAL", content="script", source="s")
    assert observer.yara.report().unscanned == 0 and len(observer.yara.report().matches) == 1


def test_the_age_of_the_domain_is_added_to_the_weight_of_the_rules():
    """Le broker recalcule le triage : il ne doit pas y perdre les règles."""
    result = _result(dom=DomInfo(redirect_chain=["https://a.example/"]))
    out = json.loads(enrich_domains(result.model_dump_json(), lookup_chain=lambda _: [DomainInfo(domain="a.example", age_days=3)]))
    assert {"yara_suspicious", "young_domain"} <= {s["key"] for s in out["triage"]["signals"]}


def test_a_malformed_volume_name_stops_the_service_at_startup(monkeypatch, tmp_path):
    from sandbox import server
    monkeypatch.setenv("OCULAR_SANDBOX_SOCKET", str(tmp_path / "s"))
    monkeypatch.setenv("OCULAR_YARA_VOLUME", "x,dst=/")
    monkeypatch.setattr(server.signal, "signal", lambda *_: None)
    monkeypatch.setattr(server, "listen", lambda _: pytest.fail("le service a démarré"))
    with pytest.raises(ValueError, match="OCULAR_YARA_VOLUME"):
        server.main()
