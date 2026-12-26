# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une page qui se présente comme une marque et mène ailleurs. Le nom seul n'accuse jamais."""
from __future__ import annotations

import time

import pytest

from engine.brands import BRANDS, brand_named, owns
from engine.imposture import BRAND_LINK, DEPARTURE, IMITATION, judge
from engine.triage import compute_triage
from engine.wrapper import NetworkCapture
from runner_recon.report import NOTHING_OBSERVED, page_verdict, scan_page, with_departures

_AWAY = "https://vol.example/images/x"
_LOGO = f"<a class=brand href={_AWAY}>pay<i>pal</i>.</a>"
_LEAVES = f"<script>setTimeout(function () {{ location.replace('{_AWAY}') }}, 7000)</script>"
_LOGIN = "<form action=/login method=post><input type=\"password\"></form>"


def _judged(html: str, address: str = "", left=()):
    observed = NOTHING_OBSERVED._replace(left=tuple(left))
    page = f"<p>Une page ordinaire</p>{html}".encode()
    scan = scan_page(page, observed, address)
    return page_verdict(page, scan, observed), {f.rule for f in scan.findings} & {BRAND_LINK, DEPARTURE, IMITATION}, scan.findings


@pytest.mark.parametrize("html, address, left", [
    (_LOGO + _LEAVES, "", ()),
    (_LOGO, "", [("about:blank", _AWAY)]),
    (_LOGO, "https://piege.example/", [("https://piege.example/", "https://www.vol.example/autre")]),
    (f'<a href={_AWAY}><img alt="PayPal logo"></a>{_LEAVES}', "", ()),
    (f"<title>PayPal - Connexion</title>{_LEAVES}", "", ()),
    (_LOGO + _LEAVES.replace("<script>", "<script>/*" + "x" * 5000 + "*/"), "", ()),          # rembourré
    (_LOGO + "<script>a</script>" * 60 + _LEAVES, "", ()),                                   # noyé
    (_LOGO + "".join(f"<meta http-equiv=refresh content='9;url=https://a{i}.example/'>" for i in range(200)) + _LEAVES, "", ()),
    (f"<title>PayPal</title><meta http-equiv=refresh content='3; url={_AWAY}'>", "", ()),
    (f"<title>Log in to your PayPal account</title>{_LOGIN}", "https://piege.example/", ()),
    (f"<title>PayPal: Login</title>{_LOGIN}", "https://paypal.com.piege.example/", ()),
])
def test_a_page_posing_as_a_brand_accuses(html, address, left):
    verdict, rules, findings = _judged(html, address, left)
    assert verdict == "suspicious" and IMITATION in rules
    assert "PayPal" in next(f.context for f in findings if f.rule == IMITATION)
    assert compute_triage(findings, verdict=verdict).second_opinion == "suspicious"


@pytest.mark.parametrize("html, address, left, rules", [
    # La vraie page, et ce qui mène à la marque elle-même.
    (f"<title>PayPal - Login</title>{_LOGIN}", "https://www.paypal.com/signin", (), set()),
    ("<title>PayPal</title><a href=https://www.paypal.com/>PayPal</a><script>location.href='https://www.paypal.com/'</script>", "", (), set()),
    # Un nom cité, un partenaire, un pied de page suivi par un routeur d'e-mails.
    (f"<title>Payer avec PayPal | Boutique</title>{_LOGIN}", "https://boutique.example/", (), set()),
    (f"<title>Login with Facebook | Boutique</title>{_LOGIN}", "https://boutique.example/", (), set()),
    ("<a href=https://suivi.example/1>Facebook</a>", "", (), {BRAND_LINK}),
    ("<a href=/avis/paypal>PayPal</a>", "https://avis.example/", (), set()),
    (f"<a href=https://suivi.example/1>Facebook</a>{_LOGIN}", "https://boutique.example/", (), {BRAND_LINK}),
    # Partir ailleurs que là où mène le lien de la marque.
    ("<a href=https://suivi.example/1>Facebook</a>", "https://a.example/", [("https://a.example/", "https://b.example/")], {BRAND_LINK, DEPARTURE}),
    ("Bonjour", "https://a.example/", [("https://a.example/", "https://b.example/")], {DEPARTURE}),
    ("Bonjour", "https://a.example/", [("https://a.example/", "https://www.a.example/x")], set()),
    (_LEAVES, "", (), set()),
])
def test_an_honest_page_is_not_accused(html, address, left, rules):
    verdict, found, _ = _judged(html, address, left)
    assert verdict == "benign" and found == rules


def test_a_page_already_left_is_still_judged():
    """La page piégée est partie : le document final est celui du site d'arrivée."""
    observed = NOTHING_OBSERVED._replace(
        left=(("https://piege.example/", _AWAY),), earlier=(("https://piege.example/", _LOGO, "https://piege.example/"),))
    page = b"<p>Une page d'arrivee</p>"
    scan = scan_page(page, observed, _AWAY)
    assert page_verdict(page, scan, observed) == "suspicious"
    assert {f.source for f in scan.findings if f.rule in (IMITATION, DEPARTURE)} == {"https://piege.example/"}


@pytest.mark.parametrize("page, hidden", [
    ("<title>PayPal</title><p>Connexion</p>", _LOGIN),
    ("<p>Un client vous attend</p>", _LOGO),
])
def test_the_shadow_dom_is_the_same_page(page, hidden):
    observed = NOTHING_OBSERVED._replace(documents=[("shadow-dom", hidden)], left=(("https://piege.example/", _AWAY),))
    scan = scan_page(page.encode(), observed, "https://piege.example/")
    assert page_verdict(page.encode(), scan, observed) == "suspicious"
    assert [f.source for f in scan.findings if f.rule == IMITATION] == [None]


def test_the_states_of_a_page_are_the_same_page():
    """Le nom d'abord, le mot de passe ensuite : effacer l'un avant de montrer l'autre ne les sépare pas."""
    here = "https://piege.example/"
    observed = NOTHING_OBSERVED._replace(earlier=((None, "<title>PayPal</title>", here), (None, _LOGIN, here + "suite")))
    page = b"<title>Bienvenue</title><p>Bonjour</p>"
    scan = scan_page(page, observed, here)
    assert page_verdict(page, scan, observed) == "suspicious"
    assert [f.source for f in scan.findings if f.rule == IMITATION] == [None]


@pytest.mark.parametrize("frame", ["about:srcdoc", "about:blank"])
def test_a_frame_without_an_address_is_part_of_the_page(frame):
    observed = NOTHING_OBSERVED._replace(documents=[(frame, _LOGIN)])
    scan = scan_page(b"<title>PayPal</title><p>Bonjour</p>", observed, "https://piege.example/")
    assert IMITATION in {f.rule for f in scan.findings}


@pytest.mark.parametrize("frame", ["https://piege.example/connexion", "https://login.piege.example/", "https://autre.example/formulaire"])
def test_a_password_asked_in_a_frame_is_asked_by_the_page(frame):
    observed = NOTHING_OBSERVED._replace(documents=[(frame, _LOGIN)])
    scan = scan_page(b"<title>PayPal</title><p>Bonjour</p>", observed, "https://piege.example/")
    assert IMITATION in {f.rule for f in scan.findings}


@pytest.mark.parametrize("source", ["https://piege.example/connexion", "https://autre.example/formulaire", "shadow-dom", "about:srcdoc"])
def test_a_password_asked_for_a_moment_is_asked_by_the_page(source):
    observed = NOTHING_OBSERVED._replace(earlier=((source, _LOGIN, source),))
    scan = scan_page(b"<title>PayPal</title><p>Bonjour</p>", observed, "https://piege.example/")
    assert IMITATION in {f.rule for f in scan.findings}


def test_the_next_page_of_a_site_is_the_same_page():
    here = "https://piege.example/"
    observed = NOTHING_OBSERVED._replace(earlier=((here, "<title>PayPal</title>", here),), left=((here, here + "suite"),))
    assert IMITATION in {f.rule for f in scan_page(_LOGIN.encode(), observed, here + "suite").findings}


def test_a_page_that_moves_too_often_to_be_followed_is_not_innocent():
    capture = NetworkCapture()
    for i in range(40):
        capture._record_navigation(f"https://site.example/{i}")
    page = b"<p>Bonjour</p>"
    observed = with_departures(NOTHING_OBSERVED, capture)
    assert page_verdict(page, scan_page(page, observed), observed) == "unknown"


@pytest.mark.parametrize("name, url", [
    ("Google", "https://www.google.com/url?q=https://vol.example/"), ("Google", "https://www.google.com/amp/s/vol.example/"),
    ("Facebook", "https://l.facebook.com/l.php?u=x"), ("Facebook", "https://l.messenger.com/l.php?u=x"), ("Microsoft", "https://www.bing.com/ck/a?u=x"),
    ("LinkedIn", "https://www.linkedin.com/redir/redirect?url=x"), ("Google", "https://www.youtube.com/redirect?q=x"),
    ("Dropbox", "https://www.dropbox.com/scl/fi/x"), ("Google", "https://www.google.com//url?q=x"), ("Google", "https://www.google.fr/url?q=x"), ("Google", "https://www.google.co.uk/amp/s/x"),
    ("Google", "https://www.google.com/./url?q=x"), ("Google", "https://www.google.com/x/../url?q=x"), ("Google", "https://www.google.com/x/%2e%2E/url?q=x"),
])
def test_a_brand_address_that_leads_anywhere_is_not_its_own(name, url):
    assert not owns(brand_named(name), url)
    assert owns(brand_named("Google"), "https://www.google.com/urls")


@pytest.mark.parametrize("trap, then", [
    ("https://sites.google.com/view/x", "https://accounts.google.com/"), ("https://docs.google.com/forms/d/x", "https://www.google.com/"),
])
def test_a_client_page_that_ends_at_the_brand_is_still_judged(trap, then):
    page = f"<title>Google</title>{_LOGIN}"
    observed = NOTHING_OBSERVED._replace(earlier=((trap, page, trap),), left=((trap, then),))
    assert IMITATION in {f.rule for f in scan_page(page.encode(), observed, then).findings}


@pytest.mark.parametrize("title", ["PayPal" + " ·" * 200, "- " * 200 + "PayPal", "Pay\u034fPal", "PayPal" + "\u2800" * 300, "P\u20e3ayPal", "Pay\U000e0020Pal"])
def test_what_does_not_read_does_not_hide_a_name(title):
    assert (brand_named(title) or [None])[0] == "PayPal"


def test_a_long_text_is_not_a_name():
    assert brand_named("PayPal " + "votre compte " * 5000) is None


def test_the_login_of_the_brand_in_a_frame_does_not_accuse():
    observed = NOTHING_OBSERVED._replace(documents=[("https://www.paypal.com/signin", _LOGIN)])
    assert IMITATION not in {f.rule for f in scan_page(b"<title>PayPal</title>", observed, "https://forum.example/").findings}


def test_a_form_a_browser_takes_out_of_its_template_counts():
    page = f"<title>PayPal</title><div><template shadowrootmode=open>{_LOGIN}</template></div>"
    assert _judged(page, "https://piege.example/")[0] == "suspicious"
    page = f"<div><template shadowrootmode=open><title>PayPal</title></template></div>{_LOGIN}"
    assert _judged(page, "https://piege.example/")[0] == "suspicious"


def test_a_frame_at_the_address_of_the_page_does_not_hide_its_departure():
    here = "https://piege.example/"
    observed = NOTHING_OBSERVED._replace(documents=[(here, "<p>Bonjour</p>")], earlier=((here, _LOGO, here),), left=((here, _AWAY),))
    page = b"<p>Une page d'arrivee</p>"
    assert page_verdict(page, scan_page(page, observed, _AWAY), observed) == "suspicious"


def test_decoys_do_not_hide_a_link():
    page = ("".join(f"<a href=/p{i}>p</a>" for i in range(20_001)) + _LOGO + _LEAVES).encode()
    assert page_verdict(page, scan_page(page, NOTHING_OBSERVED), NOTHING_OBSERVED) != "benign"


def test_neighbours_on_a_shared_host_are_two_sites():
    verdict, rules, _ = _judged("<a href=https://deux.hebergeur.example/x>PayPal</a>", "https://un.hebergeur.example/",
                                [("https://un.hebergeur.example/", "https://deux.hebergeur.example/x")])
    assert verdict == "suspicious" and IMITATION in rules


@pytest.mark.parametrize("padding", [" " * 5000, "&nbsp;" * 5000, "\u200b" * 5000, "\n<!-- -->" * 500])
def test_a_padded_name_is_still_a_name(padding):
    assert _judged(f"<title>{padding if '<' not in padding else ''}PayPal</title>{_LOGIN}", "https://piege.example/")[0] == "suspicious"
    assert _judged(f"<a href={_AWAY}>{padding}PayPal</a>{_LEAVES}")[0] == "suspicious"


def test_the_title_of_a_foreign_frame_is_not_the_title_of_the_page():
    """Un bouton de paiement dans un cadre, un mot de passe sur la page : rien à réunir."""
    observed = NOTHING_OBSERVED._replace(documents=[("https://cadre.example/", "<title>PayPal</title><button>Payer</button>")])
    page = f"<title>Ma boutique</title>{_LOGIN}".encode()
    assert IMITATION not in {f.rule for f in scan_page(page, observed, "https://boutique.example/").findings}


@pytest.mark.parametrize("text, brand", [
    ("PayPal", "PayPal"), (" paypal. ", "PayPal"), ("PAYPAL®", "PayPal"), ("PayPal logo", "PayPal"),
    ("Mon compte PayPal", "PayPal"), ("La Banque Postale", "La Banque Postale"), ("CRÉDIT AGRICOLE", "Crédit Agricole"),
    ("Payer avec PayPal", None), ("PayPal Developer", None), ("paypalais", None), ("", None), ("Connexion", None),
])
def test_a_name_is_recognised_alone(text, brand):
    assert (brand_named(text) or [None])[0] == brand


def test_only_the_domains_of_a_brand_are_its_own():
    paypal = brand_named("PayPal")
    assert owns(paypal, "https://www.paypal.com/x") and owns(paypal, "https://paypal.me/x")
    assert not any(owns(paypal, url) for url in ("https://paypal.com.vol.example/", "https://monpaypal.com/", "https://paypal.example/", "/x", ""))


def test_an_address_written_to_look_owned_is_not():
    paypal = brand_named("PayPal")
    assert not owns(paypal, "https://vol.example\\@www.paypal.com/") and not owns(paypal, "https://www.paypal.com@vol.example/")
    verdict, rules, _ = _judged(f"<a href='https://vol.example\\@www.paypal.com/'>PayPal</a>{_LEAVES}")
    assert verdict == "suspicious" and IMITATION in rules


def test_a_page_full_of_brand_links_and_departures_stays_quick():
    links = "".join(f"<a href=https://a{i}.example/>PayPal</a>" for i in range(20_000))
    leaves = "".join(f"<meta http-equiv=refresh content='1;url=https://b{i}.example/'>" for i in range(20_000))
    started = time.monotonic()
    judge([links + leaves], "", [], None)
    assert time.monotonic() - started < 5


def test_pages_hosted_by_a_brand_are_not_its_own():
    for name, url in (("GitHub", "https://quelquun.github.io/"), ("Microsoft", "https://x.blob.core.windows.net/a.html"),
                      ("Amazon", "https://x.s3.amazonaws.com/a.html"), ("Microsoft", "https://x.azurewebsites.net/"),
                      ("Microsoft", "https://x.westeurope.cloudapp.azure.com/"), ("GitHub", "https://x-8080.app.github.dev/"),
                      ("OVH", "https://vps-0a0a0a0a.vps.ovh.net/"), ("OVH", "https://x.cluster001.hosting.ovh.net/"),
                      ("Google", "https://sites.google.com/view/x"), ("Google", "https://script.google.com/macros/s/x/exec"),
                      ("Google", "https://goo.gl/x"), ("Google", "https://docs.google.com/forms/d/x"),
                      ("Microsoft", "https://locataire.sharepoint.com/x"), ("Microsoft", "https://forms.office.com/r/x"),
                      ("Microsoft", "https://forms.cloud.microsoft/r/x"), ("Microsoft", "https://sway.cloud.microsoft/x"),
                      ("Microsoft", "https://onedrive.live.com/x"), ("Microsoft", "https://x.euw.tunnels.api.visualstudio.com/"),
                      ("Microsoft", "https://eur01.safelinks.protection.outlook.com/?url=x"), ("Google", "https://drive.google.com/x"),
                      ("Adobe", "https://new.express.adobe.com/x"), ("Adobe", "https://indd.adobe.com/x"),
                      ("Orange", "https://perso.orange.fr/x"), ("LinkedIn", "https://lnkd.in/x")):
        assert not owns(brand_named(name), url)


def test_the_services_of_a_brand_stay_its_own():
    for name, url in (("Microsoft", "https://portal.azure.com/"), ("Google", "https://accounts.google.com/"), ("OVH", "https://www.ovh.com/auth/")):
        assert owns(brand_named(name), url)


def test_the_list_is_well_formed():
    assert all(brand_named(name) == brand for brand in BRANDS for name in (brand.name, *brand.aliases))
    assert all(owns(brand, f"https://www.{domain}/") and domain == domain.lower().strip(".") for brand in BRANDS for domain in brand.domains)
