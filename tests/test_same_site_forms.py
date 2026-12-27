# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Un formulaire qui reste sur le site de sa page n'est pas « externe », et une page ne peut pas le
faire croire d'un formulaire qui part ailleurs."""
import asyncio

import pytest

from engine.same_site import stays_on_site
from engine.static import scan_html
from runner_recon.passing_forms import FormWatch, PassingForm
from runner_recon.report import NOTHING_OBSERVED, Opening, page_verdict, scan_page, with_earlier, with_passing

_RULE = "External form action"


def _external(html, address):
    return [f.match for f in scan_html(html, address).findings if f.rule == _RULE]


def _form(action):
    return f'<form method="post" action="{action}"><input type="password"></form>'


@pytest.mark.parametrize("address,action", [
    ("https://site.example/a", "https://site.example/b"),
    ("https://site.example/a", "https://SITE.example"),
    ("https://site.example/a", "https://site.example?q=1"),
    ("https://site.example/a", "https://site.example:443/b"),
    ("https://site.example:8443/a", "https://site.example:8443/b"),
    ("http://site.example/a", "http://site.example/b"),
    ("http://site.example/a", "https://site.example/b"),
    ("https://www.site.example/a", "https://site.example/b"),
    ("https://www.site.example/a", "https://moteur.site.example/b"),
    ("https://site.example/a", "https://www.site.example/b"),
    ("https://192.0.2.7/a", "https://192.0.2.7/b"),
])
def test_a_form_that_stays_on_its_site_is_not_external(address, action):
    assert _external(_form(action), address) == []


@pytest.mark.parametrize("address,action", [
    ("", "https://site.example/b"),                                         # page sans adresse
    ("about:blank", "https://site.example/b"),
    ("blob:https://site.example/1", "https://site.example/b"),
    ("https://site.example/a", "https://autre.example/b"),
    ("https://site.example/a", "https://site.example.autre.test/b"),
    ("https://site.example/a", "https://monsite.example/b"),
    # Voisins chez un hébergeur : deux locataires.
    ("https://piege.hebergeur.example/a", "https://collecte.hebergeur.example/b"),
    ("https://piege.hebergeur.example/a", "https://hebergeur.example/b"),
    ("https://www.co.uk/a", "https://autre.co.uk/b"),
    ("https://192.0.2.7/a", "https://1.192.0.2.7/b"),
    # Autre service, ou sans chiffrement.
    ("https://site.example/a", "https://site.example:8443/b"),
    ("https://site.example/a", "http://site.example/b"),
    # Lus autrement par un navigateur que par nous.
    ("https://site.example/a", "https://site.example\\@autre.test/b"),
    ("https://site.example/a", "https://site.example@autre.test/b"),
    ("https://site.example/a", "https://site.example&#64;autre.test/b"),
    ("https://site.example/a", "https://site.example&#46;autre.test/b"),
    ("https://site.example/a", "https://site.example\t.autre.test/b"),
    ("https://site.example/a", "https://site.example%2eautre.test/b"),
    ("https://site.example/a", "https://site.example\u3002autre.test/b"),
    ("https://site.example@autre.test/a", "https://site.example/b"),
    ("https://site.example", "https://site.example/b"),                     # adresse peut-être coupée
])
def test_a_form_that_leaves_or_might_is_external(address, action):
    assert _external(_form(action), address)


_HERE, _AWAY = "https://site.example/b", "https://autre.test/b"


@pytest.mark.parametrize("tag", [
    f'<form data-action="{_HERE}" action="{_AWAY}">',
    f'<form action="{_AWAY}" data-action="{_HERE}">',
    f'<form action="{_AWAY}" action="{_HERE}">',                            # le premier compte
    f'<form data-action="{_HERE}" action={_AWAY}>',
    f'<form data-action="{_HERE}" title=">" action="{_AWAY}">',
    f'<form title=\' action="{_HERE}"\' action="{_AWAY}">',
    f'<form title="x"data-action="{_HERE}"action="{_AWAY}">',
    f'<form data-action="{_HERE}">',                                        # adresse inconnue
    f'<form ACTION="{_AWAY}" data-action="{_HERE}">',
    # Ce que Python prend pour une espace, et qu'un navigateur garde dans le nom.
    *(f'<form {c}action="{_HERE}" action="{_AWAY}">' for c in "\u00a0\u0085\u2003\u3000\x0b\x1c\x1f\x00"),
    f'<form action\u00a0="{_HERE}" action="{_AWAY}">',
    *(f'<form {"x" * n}action="{_HERE}" action="{_AWAY}">' for n in (250, 255, 256, 257, 512, 5000)),
    f'<form action=\u00a0"{_HERE}" action="{_AWAY}">',
])
def test_the_address_read_is_the_one_the_browser_follows(tag):
    assert _external(tag, "https://site.example/a")


@pytest.mark.parametrize("scheme", ["http\u017f", "HTTP\u017f"])
def test_a_letter_that_only_looks_like_another_changes_nothing(scheme):
    """`ſ` est un `s` pour qui ignore la casse sans s'en tenir à l'ASCII."""
    scan_html(_form(f"{scheme}://site.example/b"), "https://site.example/a")
    assert not stays_on_site(f"{scheme}://site.example/b", "https://site.example/a")
    assert not stays_on_site("https://\u212aiosque.example/b", "https://kiosque.example/a")


_ODD_WAYS = ["//{}", "//{}/p", "\\\\{}", "/\\{}", "\\/{}", "https:\\\\{}", "https:/\\{}", "HTTPS://{}", " //{}", "\t//{}", "/\t/{}", "/\n/{}",
             "ht\ntps://{}", "\x01//{}", "/&#47;{}", "&#x2f;/{}", "/&sol;{}", "/&Tab;/{}", "https&colon;//{}", "///{}", "https:///{}"]


@pytest.mark.parametrize("way", _ODD_WAYS)
@pytest.mark.parametrize("tag", ["<form action='{}'>", "<form action='/p'><button formaction='{}'>", "<form><input type=\"submit\" formaction='{}'>"])
def test_every_way_to_leave_is_external(way, tag):
    for page in ("https://site.example/a", ""):
        assert _external(tag.format(way.format("autre.test")), page)
    assert not _external(tag.format(way.format("site.example")), "https://site.example/a")


@pytest.mark.parametrize("target", ["/p", "p", "?x=1", "#x", "", "https:p", "https:/p", "/p//autre.test", "?//autre.test", "./", "..//autre.test",
                                    "javascript:void(0)", "mailto:x@autre.test", "javascript://autre.test", "/%2fautre.test", "p://autre.test"])
def test_what_goes_nowhere_else_is_not_external(target):
    for page in ("https://site.example/a", "https://[2001:db8::1]/a", "https://mon_site.example/a"):
        assert not _external(_form(target), page)


@pytest.mark.parametrize("page,target,external", [
    ("http://site.example/a", "//site.example/b", False),
    ("http://site.example/a", "https:autre.test", True),        # autre protocole : c'est une adresse complète
    ("https://site.example/a", "http:site.example/b", True),    # et celle-ci perd le chiffrement
    ("https://site.example/a", "//site.example:8443/b", True),
])
def test_the_protocol_of_the_page_counts(page, target, external):
    assert bool(_external(_form(target), page)) is external


@pytest.mark.parametrize("base,target,external", [
    ("https://autre.test/", "/p", True), ("//autre.test", "p", True), ("https://autre.test/", "", False),
    ("https://autre.test/", _HERE, False), ("https://www.site.example/x/", "p", False), ("/x/", "p", False),
    ("http://site.example/", "p", True), ("javascript:x", "p", False), ("data:x", "p", False),
    ("autre://x/", "p", False), ("autre://x/", "https:p", True),
])
def test_a_base_moves_the_paths_of_a_page(base, target, external):
    html = f'<base target="_top"><base href="{base}">{_form(target)}'
    assert bool(_external(html, "https://site.example/a")) is external
    assert bool(_external(_form(target) + html, "https://site.example/a")) is external


_LONG = 300_000


@pytest.mark.parametrize("before", [
    'title=">"', "title='<form>'", 'a<b=""', "a\"b=''", "\u00e9='x'", "=", '="x"', "=>='" , "x=y/z", "a = b", "a=''b", "//", 'x="\'"',
    "x" * 70_000, f'x="{"y" * 70_000}"', " " * 70_000,
])
@pytest.mark.parametrize("target,external", [("//autre.test/p", True), ("/p", False), (_HERE, False)])
def test_nothing_before_the_address_hides_or_fakes_it(before, target, external):
    if before == "=>='":                        # se ferme avant : pas d'adresse du tout
        target, external = "/p", False
    found = _external(f'<form {before} action="{target}">', "https://site.example/a")
    assert bool(found) is (external or len(before) > 65536 and before[0] == "x" and before[1] == "x")


@pytest.mark.parametrize("tag", [
    f'<form action="/{"x" * _LONG}">', f'<form action = "/{"x" * _LONG}">', f"<form action{' ' * _LONG}='//autre.test'>",
    f'<form x="{"y" * _LONG}" action="//autre.test">', f'<form x={"y" * _LONG} action="//autre.test">',
])
def test_what_is_too_long_to_be_read_is_external(tag):
    assert _external(tag, "https://site.example/a")


@pytest.mark.parametrize("html", ['<form action="/p"', "<form", "<form ", '<form action="/p', f'<formx action="{_AWAY}">',
                                  f'<form\u00a0action="{_AWAY}">', f'<input name="action" value="{_AWAY}">', "<form =>"])
def test_what_is_not_a_form_that_leaves_is_not_external(html):
    assert not _external(html, "https://site.example/a") or html == '<form action="/p'


@pytest.mark.parametrize("source", ["shadow-dom", None])
def test_the_base_of_a_page_moves_its_shadow_dom_too(source):
    at, piece = "https://site.example/", _form("/p")
    observed = (NOTHING_OBSERVED._replace(documents=[(source, piece)], shadow_address=at) if source
                else NOTHING_OBSERVED._replace(earlier=((None, piece, at),)))
    assert _verdict(b"<p>page</p>", observed, at) == "benign"
    assert _verdict(b'<base href="https://autre.test/"><p>page</p>', observed, at) == "suspicious"


@pytest.mark.parametrize("later", [False, True])
def test_a_frame_has_its_own_base(later):
    at, piece, frame = "https://site.example/", _form("/p"), "https://cadre.test/"
    based = '<base href="https://autre.test/"><p>texte</p>'

    def judged(main, *documents):
        pieces = [(frame, piece)]
        observed = NOTHING_OBSERVED._replace(
            documents=[(source, html) for source, html in documents] + ([] if later else pieces),
            earlier=tuple((source, html, source) for source, html in pieces) if later else ())
        return _verdict(main.encode(), observed, at)
    assert judged(based) == "benign"
    assert judged("<p>page</p>", (frame, based)) == "suspicious"
    assert judged("<p>page</p>", ("https://voisin.test/", based)) == "benign"


def test_every_form_is_looked_at():
    html = "\n".join(_form(action) for action in (_HERE, _AWAY, _HERE, _AWAY))
    found = [f for f in scan_html(html, "https://site.example/a").findings if f.rule == _RULE]
    assert [f.line for f in found] == [2, 4]


@pytest.mark.parametrize("tag", ["button", "input"])
def test_a_button_can_send_the_form_elsewhere(tag):
    """`formaction` l'emporte sur l'adresse du formulaire."""
    def page(target):
        return f'{_form(_HERE)[:-7]}<{tag} type="submit" formaction="{target}"></form>'
    assert _external(page(_AWAY), "https://site.example/a") and not _external(page(_HERE), "https://site.example/a")
    assert _external(page(_AWAY), "")


@pytest.mark.parametrize("target,external", [
    ("/suite", False), ("suite?x=1&amp;y=2", False), ("", False), (_HERE, False),
    ("//autre.test/p", True), ("https:\\\\autre.test/p", True), ("\\\\autre.test/p", True), (" https://autre.test/p", True),
    ("/&#47;autre.test/p", True), ("/\t/autre.test/p", True), ("https&#58;//autre.test/p", True), ("ftp://autre.test", False),
])
@pytest.mark.parametrize("button", ['<button formaction="{}">', '<input type="submit" title="a" formaction=\'{}\'>'])
def test_a_button_we_cannot_vouch_for_leaves_the_form_external(button, target, external):
    page = _form(_HERE)[:-7] + button.format(target) + "</form>"
    assert bool(_external(page, "https://site.example/a")) is external


@pytest.mark.parametrize("rest,external", [
    ("<button formaction=//autre.test/p>", True),
    ('<button \u00a0formaction="/p" formaction="//autre.test/p">', True),
    ('<button\x0c formaction="//autre.test/p">', True),
    ("<BUTTON FORMACTION='//autre.test/p'>", True),
    (f'<button {"x" * 256}formaction="/p" formaction="//autre.test/p">', True),
    ('<button title=">" formaction="//autre.test/p">', True),
    ('<base href="https://autre.test/"><button formaction="/p">', True),
    ('<base href="https://autre.test/"><button formaction="">', False),      # la page elle-même
    ('<base href="https://autre.test/">', False),            # sans effet sur une adresse complète
    ("<script>b.setAttribute('formaction', x)</script><input name=\"q\">", False),
])
def test_what_changes_where_a_button_sends(rest, external):
    assert bool(_external(_form(_HERE) + rest, "https://site.example/a")) is external


def _verdict(dom, observed, address):
    return page_verdict(dom, scan_page(dom, observed, address), observed)


def _whole(way, dom, observed, address):
    """Verdict et règles, par chacun des chemins qui jugent une page ouverte."""
    if way == "live":
        import runner_recon_vnc.session_server as server
        live = server._analyze_dom(dom, observed, address)
        return live["verdict"], {f["rule"] for f in live["findings"]}
    if way == "session":
        from runner_recon_vnc.session_server import build_capture_result
        result, _ = build_capture_result(address, "url", b"", dom.encode(), "", address, [], observed=observed)
    else:
        from runner_recon.capture import build_result
        result, _ = build_result("https://demande.test/", [], [], [], dom.encode(), "", address, None, observed=observed)
    return result.verdict, {f.rule for f in result.static_findings}


@pytest.mark.parametrize("way", ["capture", "session", "live"])
def test_every_way_to_judge_a_page_knows_its_address(way):
    verdict, rules = _whole(way, _form(_HERE), NOTHING_OBSERVED, "https://www.site.example/")
    assert verdict == "benign" and _RULE not in rules
    verdict, rules = _whole(way, _form(_AWAY), NOTHING_OBSERVED, "https://www.site.example/")
    assert verdict == "suspicious" and _RULE in rules


def test_a_site_login_is_not_accused_and_a_collector_still_is():
    for action, verdict in ((_HERE, "benign"), (_AWAY, "suspicious")):
        assert _verdict(_form(action).encode(), NOTHING_OBSERVED, "https://www.site.example/") == verdict


@pytest.mark.parametrize("source,verdict", [
    ("https://site.example/cadre", "benign"),
    ("https://autre.test/", "suspicious"),
    ("popup", "suspicious"), ("about:blank", "suspicious"),
])
def test_an_embedded_document_is_judged_by_its_own_address(source, verdict):
    observed = NOTHING_OBSERVED._replace(documents=[(source, _form(_HERE))])
    assert _verdict(b"<p>page</p>", observed, "https://site.example/") == verdict


@pytest.mark.parametrize("read_at,verdict", [
    ("https://site.example/", "benign"), ("https://piege.test/", "suspicious"), ("", "suspicious")])
def test_a_shadow_dom_is_judged_by_the_address_it_was_read_at(read_at, verdict):
    observed = NOTHING_OBSERVED._replace(documents=[("shadow-dom", _form(_HERE))], shadow_address=read_at)
    assert _verdict(b"<p>page</p>", observed, "https://site.example/") == verdict


@pytest.mark.parametrize("page,verdict", [
    ('<base href="https://autre.test/"><p>page</p>', "benign"),     # sans effet sur une adresse complète
    ('<form id="f"></form><button form="f" formaction="//autre.test/p">', "suspicious"),
])
@pytest.mark.parametrize("source", ["shadow-dom", "https://site.example/cadre", None])
def test_a_piece_of_a_page_is_not_cleared_when_a_button_may_send_it_elsewhere(source, page, verdict):
    """Un morceau (shadow DOM, formulaire de passage) ne montre ni le `<base>` ni les boutons du reste."""
    at = "https://site.example/"
    if source:
        observed = NOTHING_OBSERVED._replace(documents=[(source, _form(_HERE))], shadow_address=at)
    else:
        observed = NOTHING_OBSERVED._replace(earlier=((None, _form(_HERE), at),))
    assert _verdict(page.encode(), observed, at) == verdict
    piece = _form(_HERE)[:-7] + '<button formaction="/p"></form>'       # d'où part ce chemin ?
    observed = observed._replace(documents=[(source, piece)]) if source else observed._replace(earlier=((None, piece, at),))
    assert _verdict(b"<p>page</p>", observed, at) == "suspicious"


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("shown_at,verdict", [("https://site.example/", "benign"), ("https://piege.test/", "suspicious")])
def test_leaving_for_the_collector_does_not_make_the_form_its_own(shown_at, verdict, known):
    """La page montre le formulaire, puis part sur le site qui le reçoit."""
    last = (b"<p>arrivee</p>", "", "https://site.example/")
    ids = ("1", "2") if known else (None, None)
    observed = with_earlier(NOTHING_OBSERVED, [Opening((_form(_HERE).encode(), "", shown_at), ids[0])], last, ids[1])
    assert _verdict(last[0], observed, last[2]) == verdict
    for source in (None, "shadow-dom"):
        watch = FormWatch("camoufox", lambda: [])
        watch.shown = [PassingForm(source, _form(_HERE), ids[0], shown_at)]
        observed = with_passing(NOTHING_OBSERVED, watch, last, ids[1])
        assert _verdict(last[0], observed, last[2]) == verdict


def test_the_same_content_seen_on_two_sites_is_judged_on_both():
    """Le piège et le site qui reçoit la saisie servent la même page."""
    page = _form(_HERE)
    last = (page.encode(), "", "https://site.example/")
    observed = with_earlier(NOTHING_OBSERVED, [Opening((page.encode(), "", "https://piege.test/"), "1")], last, "2")
    assert _verdict(last[0], observed, last[2]) == "suspicious"
    watch = FormWatch("camoufox", lambda: [])
    watch.shown = [PassingForm(None, page, "1", "https://piege.test/")]
    observed = with_passing(NOTHING_OBSERVED, watch, last, "2")
    assert _verdict(last[0], observed, last[2]) == "suspicious"
    for ids in (("1", "1"), ("1", "2")):        # même site : rien à ajouter
        assert with_earlier(NOTHING_OBSERVED, [Opening((page.encode(), "", _HERE), ids[0])], last, ids[1]).earlier == ()


class _Moving:
    """Navigue dès que son contenu est lu : l'adresse à retenir est celle du contenu."""
    def __init__(self, later="https://site.example/"):
        self.url, self._later = "https://piege.test/", later
        self.frames, self.main_frame = [], None

    async def content(self):
        return _form(_HERE)

    async def title(self):
        self.url = self._later
        return "t"


@pytest.mark.asyncio
async def test_the_address_kept_is_that_of_the_content():
    from runner_recon.capture import _capture_dom
    assert (await _capture_dom(_Moving(), "https://demande.test/"))[2] == "https://piege.test/"


class _Leaving:
    """Change de site pendant qu'on lit son contenu, les `moves` premières fois."""
    def __init__(self, moves):
        self.url, self._moves = "https://piege.test/", moves

    async def content(self):
        read = self.url
        if self._moves:
            self._moves -= 1
            self.url = "https://site.example/" if "piege" in read else "https://piege.test/"
        return f"<p>{read}</p>"

    async def title(self):
        return "t"


@pytest.mark.asyncio
async def test_a_page_that_leaves_while_it_is_read_is_read_again():
    from runner_recon.capture import _capture_dom
    assert await _capture_dom(_Leaving(1), "") == (b"<p>https://site.example/</p>", "t", "https://site.example/")
    assert (await _capture_dom(_Leaving(99), ""))[0] == b""         # jamais sûrs : non lue, donc « unknown »


@pytest.mark.asyncio
async def test_the_live_panel_keeps_the_address_of_what_it_read(monkeypatch):
    import runner_recon_vnc.session_server as server
    page = _Moving()

    async def leaves(*_):
        for _ in range(5):                  # après la lecture, avant la fin du relevé
            await asyncio.sleep(0)
        page.url = "https://site.example/"
    monkeypatch.setattr(server, "document_id", leaves)
    dom, _, _, address = await server._on_screen(page, None)
    assert dom == _form(_HERE) and address == "https://piege.test/"


class _LateFrame:
    url = "https://site.example/"

    async def content(self):
        self.url = "https://piege.test/"
        return _form(_HERE)


@pytest.mark.asyncio
async def test_a_frame_that_moves_while_it_is_read_has_no_address():
    from engine.wrapper import NetworkCapture
    from runner_recon.observe import PageObserver
    page = _Moving()
    page.frames = [_LateFrame()]
    observer = PageObserver(NetworkCapture())
    observer._page = page
    documents, _, _ = await observer.documents()
    assert [source for source, _ in documents] == ["iframe"]


class _Shadowed(_Moving):
    frames = ()

    def __init__(self, later):
        super().__init__(later)
        self.frames = []

    async def evaluate(self, _):
        self.url = self._later
        return [_form(_HERE), 0]


@pytest.mark.asyncio
@pytest.mark.parametrize("later,address", [("https://piege.test/", "https://piege.test/"), ("https://site.example/", "")])
async def test_the_address_of_a_shadow_dom_is_the_one_it_was_read_at(later, address):
    from engine.wrapper import NetworkCapture
    from runner_recon.observe import PageObserver
    observer = PageObserver(NetworkCapture())
    observer._page = _Shadowed(later)
    observed = await observer.finish(1)
    assert observed.shadow_address == address and [source for source, _ in observed.documents] == ["shadow-dom"]


def test_a_popup_that_moved_is_named_by_where_it_is():
    from runner_recon.passing_forms import _ChromiumLooks
    looks = _ChromiumLooks(None, "https://site.example/", lambda *_: None)
    looks._shown = {"url": "https://piege.test/", "loaderId": "2"}
    assert looks._source(1) == "https://piege.test/"


@pytest.mark.asyncio
@pytest.mark.parametrize("closed_at,address", [
    ("https://piege.test/b", "https://piege.test/"), ("https://site.example/", ""), ("", "")])
async def test_both_readings_of_a_shadow_dom_must_agree(monkeypatch, closed_at, address):
    from engine.wrapper import NetworkCapture
    from runner_recon import observe

    async def closed(_page, label):
        return [(label, _form(_HERE))], 0, True, closed_at
    monkeypatch.setattr(observe, "closed_shadows", closed)
    observer = observe.PageObserver(NetworkCapture(), pierce=True)
    observer._page = _Shadowed("https://piege.test/")
    found = (await observer.finish(1)).shadow_address
    assert observe.same_origin(found, address)


@pytest.mark.asyncio
async def test_closed_shadows_of_a_popup_are_named_by_what_was_read():
    from runner_recon.observe import closed_shadows
    from tests.test_observe import _debugged, _root
    page, _ = _debugged({"documentURL": "https://piege.test/", "children": [{"shadowRoots": [_root(1)]}]})
    assert [source for source, _ in (await closed_shadows(page, "https://site.example/"))[0]] == ["https://piege.test/"]


def test_a_popup_in_camoufox_is_named_by_where_it_spoke():
    import json
    from types import SimpleNamespace

    from engine.browser_js import OWN_MARK
    from runner_recon.passing_forms import _CamoufoxLooks
    told = []
    looks = _CamoufoxLooks(SimpleNamespace(url="https://page.test/"), None, lambda forms, *_: told.extend(forms))
    said = ["form", _form(_HERE), False, "", 1, "https://piege.test/", "moi", 1]
    looks._on_console(SimpleNamespace(text=OWN_MARK + json.dumps(said), page=SimpleNamespace(url="https://site.example/")))
    assert [form.source for form in told] == ["https://piege.test/"]


@pytest.fixture
def server(monkeypatch):
    import runner_recon_vnc.session_server as server
    from engine.wrapper import NetworkCapture
    for memory in (server._LIVE_ANALYSIS, server._LIVE_INFLIGHT):
        memory.clear()
    before = dict(server._state)
    server._state.update(cap=NetworkCapture(keep="last"), target="https://piege.test/", kind="url", html_input="", observer=None)
    yield server
    server._state.clear()
    server._state.update(before)
    server._LIVE_ANALYSIS.clear()


@pytest.mark.asyncio
async def test_a_session_judges_the_page_where_it_read_it(server):
    page = _Moving("https://site.example/")
    page.screenshot = page.evaluate = page.wait_for_load_state = _nothing
    page.is_closed = lambda: False
    server._state["page"] = page
    result = (await server.capture({}))["result"]
    assert result["dom"]["final_url"] == "https://piege.test/" and result["verdict"] == "suspicious"
    for address, verdict in (("https://piege.test/", "suspicious"), ("https://site.example/", "benign")):
        page.url = address                      # même contenu, autre site
        assert (await server.live())["verdict"] == verdict


async def _nothing(*_, **__):
    return b""


@pytest.mark.asyncio
async def test_the_panel_does_not_reuse_the_answer_of_another_address(server):
    seen = NOTHING_OBSERVED._replace(documents=[("shadow-dom", _form(_HERE))])
    for address, verdict in (("https://site.example/", "benign"), ("", "suspicious")):
        analysis, _ = await server._live_analysis("<p>page</p>", seen._replace(shadow_address=address), "https://site.example/")
        assert analysis["verdict"] == verdict


@pytest.mark.asyncio
async def test_an_address_python_cannot_read_hides_no_document():
    """`data://[` est une adresse valable pour un navigateur."""
    from types import SimpleNamespace

    from engine.wrapper import NetworkCapture
    from runner_recon.observe import PageObserver, same_origin

    async def content():
        return _form(_AWAY)
    odd = "data://[,<p>x</p>"
    assert same_origin(odd, odd) and not same_origin(odd, "https://site.example/") and not same_origin("", odd)
    page = _Moving()
    page.frames = [SimpleNamespace(url=url, content=content) for url in (odd, "https://cadre.test/")]
    observer = PageObserver(NetworkCapture())
    observer._page = page
    documents, missing, _ = await observer.documents()
    assert sorted(source for source, _ in documents) == [odd, "https://cadre.test/"] and not missing


class _Restless:
    """Popup ou iframe qui change d'adresse à chaque lecture. `at` : ses adresses, dans l'ordre."""
    def __init__(self, *at):
        self._at, self.url, self.frames, self.main_frame = iter(at[1:]), at[0], [], self

    def _read(self, answer):
        self.url = next(self._at, self.url)
        return answer

    async def content(self):
        return self._read('<input type="password">')

    async def evaluate(self, _):
        return self._read([_form(_AWAY).replace('<input type="password">', ""), 0])


@pytest.mark.asyncio
@pytest.mark.parametrize("popup", [True, False])
@pytest.mark.parametrize("at,label", [
    (("https://piege.test/", "https://piege.test/#1", "https://piege.test/autre"), "https://piege.test/"),
    (("https://piege.test/", "https://piege.test/", "https://site.example/"), None),
    (("https://piege.test/", "https://site.example/", "https://site.example/"), None),
])
async def test_a_restless_document_stays_in_one_piece(popup, at, label):
    """Son champ et son formulaire se corroborent, quoi qu'elle fasse de son adresse."""
    from engine.wrapper import NetworkCapture
    from runner_recon.observe import PageObserver
    page, other = _Moving(), _Restless(*at)
    if popup:
        other.frames = [other]
    else:
        page.frames = [other]
    observer = PageObserver(NetworkCapture())
    observer._page, observer._popups = page, [other] if popup else []
    observed = await observer.finish(1)
    assert [source for source, _ in observed.documents] == [label or ("popup" if popup else "iframe")] * 2
    assert _verdict(b"<p>page</p>", observed, "https://page.test/") == "suspicious"


@pytest.mark.asyncio
async def test_closed_shadows_of_a_restless_popup_keep_its_name():
    from runner_recon.observe import closed_shadows
    from tests.test_observe import _debugged, _root
    page, _ = _debugged({"documentURL": "https://piege.test/#2", "children": [{"shadowRoots": [_root(1)]}]})
    assert [source for source, _ in (await closed_shadows(page, "https://piege.test/#1"))[0]] == ["https://piege.test/#1"]


@pytest.mark.parametrize("unit", ["<form a a a a", "<form a='", "<form a=", "<form" + " " * 12_000, "<form a='" + "x" * 12_000,
                                  "<base x='", "<input a=b c=d>", "<form/a=", "<form/action=", "<base/a=", "<input/formaction=", "<button a='", '<form action="/p">'])
def test_reading_the_tags_of_a_hostile_page_stays_linear(unit):
    """Une balise jamais fermée court jusqu'au bout de la page : sans borne, chacune relit la suite."""
    def cost(size):
        page = "<p formaction>" + _form("/p") + unit * (size // len(unit))
        return min(_timed(lambda: scan_html(page, "https://site.example/a")) for _ in range(2))
    small = cost(100_000)
    assert cost(400_000) < 8 * max(small, 0.02)


def _timed(run):
    import time
    start = time.process_time()
    run()
    return time.process_time() - start


def test_a_page_too_costly_to_read_is_external():
    page = "<form a='" * 40_000 + _form("/p")
    assert _external(page, "https://site.example/a")


_ENDLESS = "&#" + "0" * 5000 + "47;x"        # Python refuse d'en faire un nombre


@pytest.mark.parametrize("html", [f'<form action="{_ENDLESS}">', f'<base href="{_ENDLESS}">' + _form("/p"),
                                  f'<p>{_form("/p")}<button formaction="{_ENDLESS}">'])
def test_an_address_python_cannot_decode_is_external(html):
    assert _external(html, "https://site.example/a")


@pytest.mark.parametrize("name", ["about:srcdoc", "about:blank", "iframe", "popup"])
@pytest.mark.parametrize("later", [False, True])
def test_a_document_without_address_inherits_the_base_of_its_page(name, later):
    at, based = "https://site.example/", '<base href="https://autre.test/"><p>texte</p>'
    documents, earlier = ([], ((name, _form("/p"), name),)) if later else ([(name, _form("/p"))], ())
    observed = NOTHING_OBSERVED._replace(documents=documents, earlier=earlier)
    assert _verdict(based.encode(), observed, at) == "suspicious"
    assert _verdict(b"<p>page</p>", observed, at) == "benign"
    # Son parent peut être une autre iframe.
    inside = observed._replace(documents=[*documents, ("https://cadre.test/", based)])
    assert _verdict(b"<p>page</p>", inside, at) == "suspicious"


@pytest.mark.parametrize("source,name", [(None, None), (None, "shadow-dom"), (None, "about:srcdoc"),
                                         ("https://cadre.test/", "https://cadre.test/")])
def test_a_base_taken_away_still_counts(source, name):
    at, based = "https://site.example/", '<base href="https://autre.test/"><p>texte</p>'
    observed = NOTHING_OBSERVED._replace(documents=[(name, _form("/p"))] if name else [], shadow_address=at,
                                         earlier=((source, based, source or at),))
    page = b"<p>page</p>" if name else _form("/p").encode()
    assert _verdict(page, observed, at) == "suspicious"


def test_a_frame_that_changes_its_address_keeps_its_base():
    based = '<base href="https://autre.test/">'
    observed = NOTHING_OBSERVED._replace(documents=[("https://cadre.test/b", _form("/p"))])
    before = observed._replace(earlier=(("https://cadre.test/a", based, "https://cadre.test/a"),))
    elsewhere = observed._replace(earlier=(("https://voisin.test/a", based, "https://voisin.test/a"),))
    assert _verdict(b"<p>page</p>", before, "https://site.example/") == "suspicious"
    assert _verdict(b"<p>page</p>", elsewhere, "https://site.example/") == "benign"


def test_a_page_full_of_ordinary_fields_is_read_to_its_end():
    field = '<input type="text" name="ligne" class="champ large" value="12" required>'
    page = _form("/p") + '<button formaction="/q">ok</button>' + field * 20_000
    assert not _external(page, "https://site.example/a")
    assert _external(page + '<button formaction="//autre.test">', "https://site.example/a")


@pytest.mark.parametrize("fields, verdict", [
    ('<input type="email" name="email">', "benign"),
    ('<input type="email" name="email"><input type="password">', "suspicious"),
    ('<input type="email" name="email"><input type="password" style="display:none">', "suspicious"),
    ('<input type="email" name="email"><input type="text" name="username">', "suspicious"),
    ('<input type="email" name="email"><p>Votre compte est suspendu</p>', "malicious"),
])
def test_an_email_alone_may_leave_the_site(fields, verdict):
    page = f'<p>Une page ordinaire</p><form method="post" action="https://autre.example/b">{fields}</form>'.encode()
    scan = scan_page(page, NOTHING_OBSERVED, "https://site.example/a")
    assert _RULE in {f.rule for f in scan.findings}
    assert page_verdict(page, scan, NOTHING_OBSERVED) == verdict
