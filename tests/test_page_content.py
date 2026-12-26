# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Les liens et les scripts qu'une page porte : ce qu'un analyste veut lire sans ouvrir son code."""
from __future__ import annotations

import hashlib
import time

import pytest

from engine.page_content import MAX_LINKS, MAX_SCRIPTS, SCRIPT_CHARS, links_of, scripts_of
from runner_recon.report import NOTHING_OBSERVED, dom_info

_PAGE = "https://site.example/dossier/page"


def _links(html: str, address: str = _PAGE) -> list[tuple[str, str, bool]]:
    return [(link.url, link.text, link.away) for link in links_of(html, address)[0]]


@pytest.mark.parametrize("tag, found", [
    ("<a href=https://vol.example/x>Voir</a>", ("https://vol.example/x", "Voir", True)),
    ('<A class="b" HREF = "https://vol.example/x" >Voir <b>le</b>\n dossier</A>', ("https://vol.example/x", "Voir le dossier", True)),
    ("<a href='//vol.example/x'>V</a>", ("https://vol.example/x", "V", True)),
    ("<a href=/x?a=1&amp;b=2>V</a>", ("https://site.example/x?a=1&b=2", "V", False)),
    ("<a href=suite>V</a>", ("https://site.example/dossier/suite", "V", False)),
    ("<a href=https://vol.example/><img src=l.png alt='Une &amp; marque'></a>", ("https://vol.example/", "Une & marque", True)),
    ("<area href=https://vol.example/z alt=Zone>", ("https://vol.example/z", "Zone", True)),
    ('<a title="a > b" href="https://vol.example/x">Voir</a>', ("https://vol.example/x", "Voir", True)),
])
def test_a_link_says_what_it_shows_and_where_it_leads(tag, found):
    assert _links(f"<p>{tag}</p>") == [found]


@pytest.mark.parametrize("before", [
    "<p ='a>", "<p =\"a>", "<p ='a=\"\">", "<p a=b'c>", "<p a'b='>'>", "<p / =x>", "<p a= >",
    "<!--!><title>-->", "<!-->", "<!--->", "<!--x--!>", "<!-- > <title> -->", "<!x '>", "<?x <title>", "</ <title>", "<!doctype html>",
    "<script>'<!--<script></script><title>'</script>", "<script>'<!--><script>'</script>", "<script><!-- x --> '<script>'</script>",
    "<title>a</titlex></title>", "<style>'</style>",
])
def test_nothing_written_before_a_link_hides_it(before):
    """Chacun ferme là où un navigateur ferme : un lien qui suit reste lu."""
    assert _links(f"{before}<a href=https://vol.example/x>Voir</a><p>'\"</p>") == [("https://vol.example/x", "Voir", True)]


@pytest.mark.parametrize("html", [
    "<svg><title>LINK</title></svg>", "<svg><style>LINK</style></svg>", "<math><xmp>LINK</xmp></math>", "<svg><script>LINK</script></svg>",
    "<svg><foreignObject><style><!--</style>LINK</foreignObject></svg>", "<svg><title><style><!--</style></title></svg>LINK",
    "<svg></svg><style><!--</style>LINK", "<svg/><style><!--</style>LINK", "<svg><g></g></svg></svg><title><!--</title>LINK",
])
def test_a_drawing_has_its_own_rules(html):
    assert _links(html.replace("LINK", "<a href=https://vol.example/x>V</a>")) == [("https://vol.example/x", "V", True)]


def test_a_script_in_a_drawing_is_listed():
    assert [s.code for s in scripts_of("<svg><script>a()</script></svg>")[0]] == ["a()"]


def test_what_a_template_holds_does_nothing():
    from engine.page_content import read
    page = read("<template><title>Leurre</title><base href=https://leurre.example/><script>x</script></template><title>Page</title><a href=x>V</a>", _PAGE)
    assert page.title == "Page" and [link.url for link in page.links] == ["https://site.example/dossier/x"]


@pytest.mark.parametrize("kind", ["text/javascript; charset=utf-8", "text/javascript1.5", "text/livescript", "text/x-ecmascript", " MODULE "])
def test_every_way_to_say_javascript_is_known(kind):
    """Le premier n'en est pas une pour un navigateur : il n'exécute pas ce script."""
    assert bool(scripts_of(f"<script type='{kind}'>a</script>")[0]) == (";" not in kind)


def test_the_title_of_a_drawing_is_not_the_title_of_the_page():
    from engine.page_content import read
    assert read("<svg><title>Logo</title></svg><title>Page</title>").title == "Page"


@pytest.mark.parametrize("href, host", [
    ("https://vol.example\\@site.example/", "vol.example"), ("https://site.example@vol.example/", "vol.example"),
    ("https:\\\\vol.example\\x", "vol.example"), ("https://vol.example?@site.example/", "vol.example"),
    ("https://vol.example#@site.example/", "vol.example"), ("https://a@site.example@vol.example:8443/x", "vol.example"),
    ("https://a:[b@vol.example/", "vol.example"), ("https://VOL.example./", "vol.example"), ("https://[::1]/", "::1"), ("https://", ""),
])
def test_the_host_is_the_one_a_browser_would_reach(href, host):
    from engine.page_content import host_of
    assert host_of(href) == host
    assert [away for _, _, away in _links(f'<a href="{href}">V</a>')] == [True]


def test_an_unreadable_address_counts_as_leaving():
    assert [away for _, _, away in _links("<a href='https://[vol/'>V</a>")] == [True]


def test_what_leads_nowhere_is_not_a_link():
    assert _links("<a>x</a><a href=''>x</a><a href=#haut>x</a><a href='javascript:void(0)'>x</a><a href=mailto:a@b.example>x</a>"
                  "<abbr href=https://vol.example>x</abbr>") == []


def test_a_base_moves_the_incomplete_links():
    assert _links("<base href=https://vol.example/d/><a href=x>V</a>") == [("https://vol.example/d/x", "V", True)]


def test_a_file_without_an_address_keeps_its_links_as_written():
    assert _links("<a href=/x>V</a><a href=https://vol.example/>W</a>", "") == [
        ("https://vol.example/", "W", True), ("/x", "V", False)]


def test_the_links_that_leave_are_kept_first_and_the_rest_is_counted():
    html = "".join(f"<a href=/p{i}>p</a>" for i in range(MAX_LINKS + 50)) + "<a href=https://vol.example/>V</a>"
    links, dropped = links_of(html, _PAGE)
    assert links[0].url == "https://vol.example/" and len(links) == MAX_LINKS and dropped == 51


def test_a_link_repeated_is_listed_once():
    assert len(_links("<a href=/x>V</a>" * 5 + "<a href=/x>Autre</a>")) == 2


def test_a_script_written_in_the_page_is_shown():
    code = "setTimeout(function () { location.replace('https://vol.example/'); }, 7000);"
    html = (f"<script>\n{code}\n</script><SCRIPT type=module>é</SCRIPT><script src=/x.js>rien</script><script> </script>"
            "<script type='application/ld+json'>{}</script><script data-a='>' type='text/javascript'>b</script>")
    scripts, dropped = scripts_of(html)
    assert [s.code for s in scripts] == [code, "é", "b"] and dropped == 0
    assert scripts[1].size == 2 and scripts[1].sha256 == "sha256:" + hashlib.sha256("é".encode()).hexdigest()


def test_a_long_script_is_cut_and_says_so():
    (script,), _ = scripts_of(f"<script>{'a' * (SCRIPT_CHARS + 1)}</script>")
    assert len(script.code) == SCRIPT_CHARS and script.size == SCRIPT_CHARS + 1 and script.truncated("code")
    assert scripts_of("<script>a</script>")[0][0].truncated_fields == []


def test_the_file_and_the_browser_show_the_same_script():
    """Le navigateur rend des fins de ligne simples, un fichier Windows en a d'autres."""
    (written,), _ = scripts_of("<script>a\r\nb\rc</script>")
    (rendered,), _ = scripts_of("<script>a\nb\nc</script>")
    assert written == rendered


def test_too_many_scripts_are_counted_and_an_open_one_is_read():
    scripts, dropped = scripts_of("".join(f"<script>a{i}</script>" for i in range(MAX_SCRIPTS + 3)))
    assert len(scripts) == MAX_SCRIPTS and dropped == 3
    assert [s.code for s in scripts_of("<script>jamais fermé")[0]] == ["jamais fermé"]


def test_a_giant_base_does_not_fill_the_memory():
    import tracemalloc
    html = f"<base href='https://vol.example/{'a' * 1_000_000}/'>" + "".join(f"<a href=p{i}>V</a>" for i in range(5000))
    tracemalloc.start()
    links, _ = links_of(html, _PAGE)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert links[0].away and peak < 100_000_000


def test_a_long_base_repeated_by_every_link_is_bounded():
    from engine.page_content import read
    page = read(f"<base href='https://vol.example/{'a' * 1900}/'>" + "".join(f"<a href={i}>" for i in range(19_000)), _PAGE)
    assert page.links_unread and sum(len(link.url) for link in page.links) < 10_000_000


def test_attributes_are_read_decoded():
    from engine.page_content import read
    page = read("<input type='&#112;assword'><script type='text&#47;javascript'>a</script>"
                "<meta http-equiv='re&#102;resh' content='0&#59;url=https://vol.example/?a=1&amp;amp;b'>", _PAGE)
    assert page.asks_password and len(page.scripts) == 1 and page.departures == ["https://vol.example/?a=1&amp;b"]


def test_a_title_inside_a_link_is_still_the_title():
    from engine.page_content import read
    assert read("<a href=/x><title>PayPal</title>Voir</a><title>Bienvenue</title>", _PAGE).title == "PayPal"


def test_departures_are_bounded_and_the_page_says_so():
    from engine.page_content import read
    page = read(f"<base href='https://vol.example/{'a' * 1900}/'>" + "".join(f"<script>location='{i}'</script>" for i in range(20_000)), _PAGE)
    assert page.links_unread and sum(map(len, page.departures)) < 10_000_000


def test_an_address_hidden_behind_blanks_is_read():
    assert _links(f"<a href='{' ' * 20_000}https://vol.example/x'>V</a>") == [("https://vol.example/x", "V", True)]
    assert _links(f"<a href='{'&#32;' * 5000}suite'>V</a>") == [("https://site.example/dossier/suite", "V", False)]


@pytest.mark.parametrize("shape", ["<a ", "<a href=", "<a href='", "<a href=x>", "<script>", "<script ", "<a x='>' ", "<a b=\"", "<!--", "=\"<", "<a b='x' ", "<title>", "<p =", "<!x", "</ ", "<script><!--<script>", "<script>'<!--", "<svg><title>", "<svg><script>", "</svg>"])
def test_a_page_built_to_be_slow_is_not(shape):
    started = time.monotonic()
    html = shape * (600_000 // len(shape))
    links_of(html, _PAGE), scripts_of(html)
    assert time.monotonic() - started < 3


def test_the_result_gathers_every_document():
    observed = NOTHING_OBSERVED._replace(
        documents=[("https://cadre.example/", "<a href=/dans>C</a><script>c</script>")],
        earlier=((None, "<a href=https://vol.example/>Avant</a><script>p</script>", _PAGE),))
    info = dom_info(b"<a href=/x>V</a><script>p</script>", "", _PAGE, observed=observed, submitted="<a href=https://soumis.example/>S</a>")
    assert [(link.url, link.source) for link in info.links] == [
        ("https://vol.example/", "initial"), ("https://soumis.example/", "initial"),
        ("https://site.example/x", None), ("https://cadre.example/dans", "https://cadre.example/")]
    assert [(s.code, s.source) for s in info.inline_scripts] == [("p", None), ("c", "https://cadre.example/")]
