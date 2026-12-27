# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un constat dont on sait prouver l'innocence reste affiché, avec sa raison, et n'accuse plus.
Chaque raison est suivie des pièges qui voudraient en profiter."""
from __future__ import annotations

import time

import pytest

from engine.static import scan_html
from engine.triage import compute_triage
from engine.verdict import compute_capture_verdict, compute_verdict
from runner_recon.passing_forms import FormWatch, PassingText
from runner_recon.report import NOTHING_OBSERVED, page_verdict, scan_page, with_passing

_PASSWORD = '<form action="/entrer" method="post"><input type="password" name="secret"></form>'
_URGENT = "Update your payment"
_TABLE = "{" + ",".join(f'"cle{i}":"Texte {i}"' for i in range(30)) + f',"paie":"{_URGENT}","fin":"Fin"}}'


def _judged(html: str, address: str = "https://site.example/", observed=NOTHING_OBSERVED):
    page = f"<p>Une page ordinaire</p>{html}".encode()
    scan = scan_page(page, observed, address)
    return page_verdict(page, scan, observed), scan.findings


def _accusing(html: str, rule: str) -> bool:
    found = [f for f in scan_html(html, "https://site.example/").findings if f.rule == rule]
    assert found, "le constat doit rester affiché"
    return any(not f.cleared for f in found)


# --- un morceau de balise décodé

@pytest.mark.parametrize("code", [
    "unescape('%3C%73')", "unescape(\"%3Cscript type='text/javascript'\")", "unescape('%3C/script%3E')", "unescape( \"%3Cscript src='\" )",
])
def test_a_piece_of_a_tag_hides_nothing(code):
    page = f"<script>document.write({code} + 'tyle>body{{display:block}}</style>')</script>"
    assert not _accusing(page, "URL decode")
    verdict, findings = _judged(page)
    assert verdict == "benign" and compute_triage(findings, verdict=verdict).second_opinion == "benign"


@pytest.mark.parametrize("code", [
    "unescape('%66%6f%72%6d')", "unescape('%3Cscript src=https://vol.example/x%3E')", "unescape('%3Cform%20action=//vol.example')",
    "unescape(\"%3Cscript type='text/javascript'%3Evoler()%3C/script%3E\")", "unescape('%3Cimg onerror=voler()%3E')",
    "unescape('%u003Cs')", "unescape('\\x253Cs')", "unescape('%3Cs" + " " * 90 + "')", "unescape('%3Cs' + cache)", "unescape(\"%3Cscript src='//vol.example/x'%3E\")",
])
def test_what_is_really_hidden_still_accuses(code):
    page = f"<script>document.write({code} + 'x')</script>"
    assert _accusing(page, "URL decode") and _judged(page)[0] == "malicious"


# --- l'objet global, comme le retrouvent les outils d'assemblage

@pytest.mark.parametrize("code", ['Function("return this")()', "new Function('return this;')()", 'Function( "return this" )()'])
def test_reaching_the_global_object_runs_no_text(code):
    page = f"<script>try {{ g = g || {code} }} catch (e) {{}}</script><input type=password>"
    assert not _accusing(page, "Dynamic function creation") and _judged(page)[0] == "benign"


@pytest.mark.parametrize("code", [
    'Function("return this" + voler)()', 'Function("return this", voler)()', 'Function("return this.x")()', """Function("return this')")()""",
    'Function("return this;voler()")()', 'Function(voler, "return this")(), Function("voler()")()',
])
def test_any_other_function_made_from_text_still_accuses(code):
    page = f"<script>{code}</script><input type=password>"
    assert _accusing(page, "Dynamic function creation") and _judged(page)[0] != "benign"


# --- une phrase rangée dans une table de textes

@pytest.mark.parametrize("table", [
    _TABLE, _TABLE.replace(" your ", "\\x20your\\x20"), _TABLE.replace('"', '\\"'), _TABLE.replace(_URGENT, f'<b class=\\"x\\">{_URGENT}</b>'),
    _TABLE.replace(_URGENT, f'<b class=~x~>{_URGENT}</b>').replace('"', '\\"').replace("~", '\\\\\\"'), _TABLE.replace('"', "'"),
    _TABLE.replace('"paie"', "paie"), _TABLE.replace(":", " : ").replace(_URGENT, f"Don't worry. {_URGENT}"),
])
def test_a_translation_nobody_sees_does_not_accuse(table):
    """Ni accusée, ni innocentée : la page peut encore la montrer après notre départ."""
    page = f"<script>textes = {table}</script>"
    verdict, findings = _judged(page + _PASSWORD)
    assert _judged(page)[0] == "benign" and compute_triage(findings, verdict=verdict).second_opinion == "benign"
    assert verdict == "unknown" and [bool(f.cleared) for f in findings if f.rule == "Payment update text"] == [True]


@pytest.mark.parametrize("html", [
    f"<p>{_URGENT}</p>", f"<script>alert('{_URGENT}')</script>", f"<script>alert(x ? 'a' : '{_URGENT}')</script>",
    f"<script>afficher({{title:'{_URGENT}'}})</script>", f"<p>{_TABLE}</p>", f"<textarea>{_TABLE}</textarea>", f"<div title='{_TABLE}'></div>",
    f"<script>t = {_TABLE}</script><p>{_URGENT}</p>", f"<script>t = {_TABLE}; alert('{_URGENT}')</script>",
    f"<!-- <script> --><p>{_TABLE}</p>",
])
def test_the_same_words_elsewhere_still_accuse(html):
    assert _judged(html + _PASSWORD)[0] == "suspicious"


def test_a_brand_keeps_its_translations_at_home():
    page = f"<title>Netflix</title><script>textes = {_TABLE}</script>{_PASSWORD}"
    assert _judged(page, "https://www.netflix.com/login")[0] == "benign"
    assert _judged(page, "https://netflix.vol.example/login")[0] in ("suspicious", "malicious")


def test_a_translation_once_shown_accuses():
    """La table dans le fichier reçu, la phrase à l'écran ensuite : l'une ne cache pas l'autre."""
    observed = NOTHING_OBSERVED._replace(earlier=((None, f"<script>t = {_TABLE}</script>", "https://site.example/"),))
    assert _judged(f"<p>{_URGENT}</p>{_PASSWORD}", observed=observed)[0] == "suspicious"
    observed = NOTHING_OBSERVED._replace(texts=((None, _URGENT, ""),))
    assert _judged(f"<script>t = {_TABLE}</script>{_PASSWORD}", observed=observed)[0] == "suspicious"
    observed = NOTHING_OBSERVED._replace(documents=[("https://cadre.example/", f"<script>t = {_TABLE}</script>{_PASSWORD}")],
                                         texts=(("https://cadre.example/", _URGENT, "https://cadre.example/"),))
    assert _judged("", observed=observed)[0] == "suspicious"


# --- une marque chez elle

_HOME = f"<title>Log in to your PayPal account</title><div class=hide>We were unable to confirm your identity.</div>{_PASSWORD}"


@pytest.mark.parametrize("address", ["https://www.paypal.com/signin", "https://paypal.com/"])
def test_a_brand_may_speak_of_your_account_on_its_own_site(address):
    verdict, findings = _judged(_HOME, address)
    assert verdict == "benign" and {f.cleared for f in findings if f.rule == "Identity confirmation text"} == {"PayPal, sur son propre site"}


@pytest.mark.parametrize("html, address", [
    (_HOME, "https://www.paypal.com.vol.example/signin"), (_HOME, "https://vol.example\\@www.paypal.com/"), (_HOME, "http://www.paypal.com/signin"),
    (_HOME, ""), (_HOME, "https://pages.paypal.com/x"), (_HOME.replace("PayPal", "Netflix"), "https://www.paypal.com/"),
    (_HOME.replace("Log in to your PayPal account", ""), "https://www.paypal.com/"),
    (_HOME.replace("PayPal", "Google"), "https://sites.google.com/view/x"), (_HOME.replace("PayPal", "Google"), "https://www.google.com/amp/s/x"),
    (_HOME.replace('"/entrer"', '"https://vol.example/"'), "https://www.paypal.com/signin"),
])
def test_nobody_else_may(html, address):
    assert _judged(html, address)[0] in ("suspicious", "malicious")


def test_a_brand_in_a_frame_is_at_home_there_only():
    home = NOTHING_OBSERVED._replace(documents=[("https://www.paypal.com/signin", _HOME)])
    assert _judged("", observed=home)[0] == "benign"
    assert _judged(_HOME, "https://vol.example/", home)[0] == "suspicious"


@pytest.mark.parametrize("said_at, verdict", [
    (["https://www.paypal.com/signin?a=1"], "benign"), (["https://vol.example/"], "suspicious"), ([""], "suspicious"),
    (["https://www.paypal.com/", "https://vol.example/"], "suspicious"), (["https://vol.example/", "https://www.paypal.com/"], "suspicious"),
])
def test_a_passing_text_speaks_from_where_it_was_shown(said_at, verdict):
    """Une page piégée qui finit chez la marque n'y fait pas entrer ses phrases."""
    watch = FormWatch("camoufox", lambda: [])
    watch.texts = [PassingText(None, _URGENT, None, address) for address in said_at]
    page = f"<title>PayPal</title>{_PASSWORD}"
    observed = with_passing(NOTHING_OBSERVED, watch, (page.encode(), "", "https://www.paypal.com/signin"))
    assert _judged(page, "https://www.paypal.com/signin", observed)[0] == verdict


# --- un formulaire de recherche

_SEARCH = ('<form role="search" action="https://boutique.example/search" method="GET"><input type="hidden" name="snr" value="1">'
           '<div><input type="text" name="term"></div><button type="submit"><svg><path d="M1 1"></path></svg></button></form>')


def test_a_search_form_receives_no_password():
    """Ni accusée, ni innocentée : en session, personne n'essaie si un script y recopie le mot de passe."""
    verdict, findings = _judged(_SEARCH + _PASSWORD, "")
    assert _judged(_SEARCH, "")[0] == "benign"
    assert verdict == "unknown" and [bool(f.cleared) for f in findings if f.rule == "External form action"] == [True]
    assert compute_triage(findings, verdict=verdict).second_opinion == "benign"


@pytest.mark.parametrize("change", [
    ('type="text"', 'type="password"'), ('type="text"', 'type="&#112;assword"'), ('method="GET"', 'method="post"'),
    ('name="term"', 'name="user"'), ('name="term"', 'name="email"'), ('name="term"', 'name="passe"'), ('name="term"', 'name="term" onchange="x()"'),
    ("</form>", '<input type="text" name="deux"></form>'), ("</form>", "<textarea></textarea></form>"),
    ("</form>", '<!-- </form> --><input type="password"></form>'), ("</form>", '<i title="</form>"></i><input type="password"></form>'),
    ("</form>", ""), ('<input type="text" name="term">', ""), ("<button ", '<button formaction="https://vol.example/" '),
    ('role="search" ', 'role="search" method="post" '), ("</form>", "<script>x()</script></form>"), ("</form>", "<iframe></iframe></form>"),
], ids=lambda change: change[1][:40])
def test_a_form_that_may_receive_one_still_accuses(change):
    assert change[0] in _SEARCH
    assert _judged(_SEARCH.replace(*change, 1) + _PASSWORD, "")[0] == "suspicious"


@pytest.mark.parametrize("field", ['<input type="password">', '<input type="text" name="username">'])
def test_a_field_of_no_form_may_belong_to_the_search_form(field):
    """Un navigateur l'y rattache quand le parent du formulaire se referme avant lui."""
    assert _judged(_SEARCH + field, "")[0] == "suspicious"


def test_a_field_may_belong_to_a_form_from_outside():
    page = _SEARCH.replace("<form ", '<form id="r" ') + '<input type="password" form="r">'
    assert _judged(page, "")[0] == "suspicious"


def test_a_password_seen_leaving_still_accuses_beside_a_search_form():
    observed = NOTHING_OBSERVED._replace(sent=((None, "https://site.example/", "https://vol.example/", "POST"),))
    page = _SEARCH + _PASSWORD
    assert _judged(page, "https://site.example/", observed)[0] == "suspicious"


# --- le reste

def test_innocent_repeats_do_not_hide_a_guilty_one(monkeypatch):
    monkeypatch.setenv("OCULAR_MAX_FINDINGS", "50")
    page = "<script>" + "unescape('%3Cs');" * 500 + "document.write(unescape('%66%6f%72%6d'))</script>"
    assert compute_verdict(scan_html(page).findings) == "malicious"


def test_a_cleared_finding_counts_nowhere():
    findings = scan_html(f"<script>unescape('%3Cs'); t = {_TABLE}</script>").findings
    assert all(f.cleared for f in findings) and len(findings) == 2
    assert compute_verdict(findings) == compute_capture_verdict(findings) == "benign"
    assert {s.key for s in compute_triage(findings, verdict="benign").signals} == {"base"}


@pytest.mark.parametrize("page", [
    "<script>t={" + f'"a":"{_URGENT}",' * 60_000 + "}</script>", "<script>" + "unescape('%3Cs');" * 120_000 + "</script>",
    "<script>" + '\\"a\\":\\"b\\",' * 60_000 + _URGENT + "</script>", "<script>" + '"a\\"' * 100_000 + _URGENT + "</script>",
    _SEARCH * 6_000, _SEARCH.replace("<form ", '<form id="r" ') * 6_000, '<form action="https://vol.example/" method=get><input>' * 30_000, "<script></script>" * 100_000 + _URGENT * 20_000,
], ids=["table", "morceaux", "guillemets échappés", "chaîne sans fin", "recherches", "recherches nommées", "jamais fermés", "scripts vides"])
def test_a_page_made_of_them_stays_quick(page):
    started = time.monotonic()
    scan_html(page)
    assert time.monotonic() - started < 6
