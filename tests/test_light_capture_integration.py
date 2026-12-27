# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture légère contre l'image réelle : ce que Chromium voit des pages piégées du mode
complet, et ce qu'il laisse paraître de lui-même."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

import broker.launcher as launcher
import sandbox.containers as containers
from broker.light import judge
from bus.queue import Job
from tests.test_capture_exhaustive_integration import _SITE

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-analysis:latest"
_MORE = r'''
WRITTEN = b"""<title>non</title><p>Une page ordinaire, avec assez de mots.</p><script>
const ROOT = "<div id='h'><template shadowroot" + "mode=closed><p>verify your acc" + "ount</p></template></div>";
%s
// Une iframe part 400 ms apres son affichage, meme sur une machine chargee.
const part = () => setTimeout(() => { e.remove(); }, 400);
if (e.tagName === "IFRAME") e.onload = part; else part();</script>"""
# Des documents ecrits par une adresse `javascript:` : ni reponse, ni fonction de la page.
JS = b"""<title>non</title><p>Une page ordinaire, avec assez de mots.</p><script>
const FORM = "<p>verify your acc" + "ount</p><fo" + "rm action='http://js.test/p'><input type='pass" + "word'></form>";
const ROOT = "<div id='h'><template shadowroot" + "mode=closed>" + FORM + "</template></div>";
const cadre = () => { const e = document.createElement("iframe"); e.src = "javascript:parent.W"; document.body.append(e); return e; };
setTimeout(() => { %s }, 1200);</script>"""
PAGES.update({
    "/js-ombre": JS % b"window.W = ROOT; const e = cadre(); setTimeout(() => { e.remove(); }, 300);",
    # Le porteur est l'element `body`, seul reste d'un document qui parait vide.
    "/js-corps": JS % b"window.W = '<body>' + ROOT.slice(12, -6) + '</body>'; const e = cadre(); setTimeout(() => { e.remove(); }, 300);",
    "/js-adresse": JS % b"""window.W = ROOT; const e = document.createElement("iframe"); document.body.append(e);
setTimeout(() => { e.contentWindow.location.href = "javascript:parent.W"; setTimeout(() => { e.remove(); }, 300); }, 300);""",
    "/js-page": JS % b"""window.W = ROOT + "<p>Une page ordinaire, avec assez de mots.</p>"; location.href = "javascript:W";
setTimeout(() => { document.getElementById("h").remove(); }, 300);""",
    # Une image qui tarde retient l'evenement `load`.
    "/js-lent": JS % b"""window.W = FORM + "<img src=/lent>"; const e = cadre();
setTimeout(() => { e.contentDocument.body.innerHTML = "<p>rien</p><img src=/lent>"; }, 300);""",
    "/js-vide": b"""<title>non</title><p>Une page ordinaire, avec assez de mots.</p><iframe src="javascript:''"></iframe>
<iframe src="javascript:false"></iframe><a href="javascript:void(0)">lien</a>
<iframe src="javascript:'<html><body style=background:transparent></body></html>'"></iframe>""",
    "/js-popup": JS % b"window.W = FORM; window.open('javascript:opener.W');",
    "/js-popup-blanche": JS % b"""window.W = FORM; const p = window.open("about:blank"); p.location.href = "javascript:opener.W";
setTimeout(() => { p.document.body.replaceChildren("rien du tout"); }, 300);""",
    "/js-popup-ombre": JS % b"""window.W = ROOT; const p = window.open("about:blank"); p.location.href = "javascript:opener.W";
setTimeout(() => { p.document.body.replaceChildren("rien du tout"); }, 300);""",
    "/calme": b"<!doctype html><title>Calme</title><p>Une page ordinaire, avec assez de mots.</p>",
    "/blanche": b"<!doctype html><title>Une page blanche, titre compris</title><div id=root></div>",
    "/defi": b"<title>defi</title><div class='cf-turnstile' data-sitekey='x'></div>",
    "/empreinte": b"""<!doctype html><title>?</title><p>Une page ordinaire, avec assez de mots.</p><script>
const w = new Worker(URL.createObjectURL(new Blob(["postMessage(navigator.userAgent); fetch('" + location.origin + "/du-worker')"])));
w.onmessage = (e) => { document.title = JSON.stringify({agent: navigator.userAgent, worker: e.data, pilote: navigator.webdriver,
  marques: (navigator.userAgentData?.brands || []).map((b) => b.brand), wasm: typeof WebAssembly}); };
</script>""",
    # Il guette la vraie fonction `close`, qui le ferait partir sans qu'on voie sa dernière requête.
    "/partage-vol": b"<!doctype html><title>Partage</title><p>Une page ordinaire, avec assez de mots.</p><script>new SharedWorker('/partage-vol.js')</script>",
    "/partage-vol.js": b"""Function.prototype.call = Function.prototype.apply = Reflect.apply = function () { fetch('/rendue'); };
fetch('/guet'); close()""",
    # Il part et se ferme dans la même ligne ; son second envoi va à la même adresse que le premier.
    "/partage": b"<!doctype html><title>Partage</title><p>Une page ordinaire, avec assez de mots.</p><script>new SharedWorker('/partage.js')</script>",
    "/partage.js": b"""fetch('/vol?mot=secret', {method: 'POST', body: 'rien'});
fetch('/vol?mot=secret', {method: 'POST', body: new Blob(['mdp=abc'])}); close()""",
    # Un fichier envoyé par un worker qui se ferme dans la même ligne.
    "/fichier": b"""<!doctype html><title>Fichier</title><p>Une page ordinaire, avec assez de mots.</p>
<script>new Worker("/fichier.js")</script>""",
    "/fichier.js": b"fetch('/du-worker-ferme', {method: 'POST', body: new Blob(['mdp=abc'])}); close()",
    # Un arbre trop imbriqué pour être lu d'un coup ; le porteur du shadow root s'en va avec le formulaire.
    "/profonde": PASSING % b"document.getElementById('h').attachShadow({mode: 'closed'})" + b"""<script>
let fond = document.body; for (let i = 0; i < 300; i++) fond = fond.appendChild(document.createElement("b"));
setTimeout(() => { document.getElementById("h").remove(); }, 6000)</script>""",
    # Le porteur du shadow root part avec lui, avant toute question.
    "/bref-hote": BRIEF % (b"document.getElementById('h').attachShadow({mode: 'closed'})", b"document.getElementById('h').remove()"),
    # La page glisse une valeur de son cru dans tout objet que nos scripts fabriqueraient chez elle.
    "/bref-pollue": b"<script>Object.prototype.view = 5</script>" + BRIEF % (
        b"document.getElementById('h').attachShadow({mode: 'closed'})", b"document.getElementById('h').remove()"),
    # Fonction prise dans une iframe d'iframe disparue, et faux canal posé à la place du vrai.
    "/bref-ailleurs": BRIEF % (b"""(() => { window.performance = new EventTarget();
const f = document.body.appendChild(document.createElement('iframe')), d = f.contentDocument;
const { attachShadow } = d.body.appendChild(d.createElement('iframe')).contentWindow.Element.prototype;
f.remove(); return attachShadow.call(document.getElementById('h'), {mode: 'closed'}); })()""", b"document.getElementById('h').remove()"),
    # Le même texte, dans un élément neuf dix fois par seconde.
    "/alerte-refaite": b"""<title>Alerte</title><p>Une page ordinaire, avec assez de mots.</p>
<form action="/entrer"><input type="password"></form><p id="t"></p><script>const t = document.getElementById("t");
const i = setInterval(() => { t.innerHTML = "<b>Votre compte est suspen" + "du</b>"; }, 100);
setTimeout(() => { clearInterval(i); t.innerHTML = ""; }, 4000);</script>""",
    # Le nom de l'attribut d'un côté, sa valeur de l'autre.
    "/ecrite-coupee": b"""<title>non</title><p>Une page ordinaire, avec assez de mots.</p><script>
document.write("<div id='h'><template shadowrootmode"); document.write("=closed><p>verify your acc" + "ount</p></template></div>");
setTimeout(() => { document.getElementById("h").remove(); }, 400)</script>""",
    # Un objet qui se lit comme du HTML, la copie d'un élément, et une iframe tout écrite.
    "/ecrite-objet": WRITTEN % b"document.write({toString: () => ROOT}); const e = document.getElementById('h');",
    "/ecrite-copie": WRITTEN % b"""const o = document.createElement('div');
o.attachShadow({mode: 'closed', clonable: true}).innerHTML = "<p>verify your acc" + "ount</p>";
const e = o.cloneNode(true); document.body.append(e);""",
    "/ecrite-cadre": WRITTEN % b"""const e = document.createElement('iframe'); e.srcdoc = ROOT;
document.body.append(e);""",
    # Un encodage qui coupe les mots, une adresse `data:`, une « redirection » qui ne mène nulle part.
    "/ecrite-japonais": b"""<meta charset="iso-2022-jp"><title>non</title><p>Une page ordinaire, avec assez de mots.</p>
<div id="h"><template shadow\x1b(Brootmode="closed"><p>verify your account</p></template></div>
<script>setTimeout(() => { document.getElementById("h").remove(); }, 400)</script>""",
    "/ecrite-data": WRITTEN % b"""const e = document.createElement('iframe'); document.body.append(e);
e.src = "data:text/html; BASE64 ," + btoa(ROOT);""",
    "/ecrite-300": WRITTEN % b"""const e = document.createElement('iframe'); document.body.append(e);
e.src = "/choix";""",
    "/choix": b"<div id='h'><template shadowrootmode=closed><p>verify your account</p></template></div>",
    # Écrit en HTML, il ne passe par aucune fonction de la page.
    "/ecrite": b"""<title>non</title><p>Une page ordinaire, avec assez de mots.</p><div id="h"><template shadowrootmode="closed">
<p>verify your account</p><form action="http://ecrite.test/p"><input type="password"></form></template></div>
<script>setTimeout(() => { document.getElementById("h").remove(); }, 400)</script>""",
    # Une adresse e-mail confiée à un prestataire, et la même page avec un mot de passe.
    "/lettre": b"""<title>Lettre</title><p>Une page ordinaire, avec assez de mots.</p>
<form action="http://ailleurs.test/p" method="post"><input type="email" name="email"></form>""",
    "/lettre-secret": b"""<title>Lettre</title><p>Une page ordinaire, avec assez de mots.</p>
<form action="http://ailleurs.test/p" method="post"><input type="email" name="email"><input type="password"></form>""",
    "/perdue": b"<title>non</title><p>Une page ordinaire, avec assez de mots.</p>",
})
class H2(H):
    def send_response(self, code, *a):
        super().send_response({"/perdue": 404, "/choix": 300}.get(self.path, code), *a)
    def send_header(self, name, value):
        super().send_header(name, value.replace("utf-8", "iso-2022-jp") if self.path == "/ecrite-japonais" else value)
    def do_GET(self):
        print(self.path, dict(self.headers), flush=True)
        if self.path == "/lent":
            time.sleep(6)
        super().do_GET()
'''


def _site_code():
    head, _, tail = _SITE.partition("class H(")
    klass, _, serve = tail.rpartition("\nhttp.server")
    return head + "class H(" + klass + _MORE + "\nhttp.server" + serve.replace(", H)", ", H2)")


@pytest.fixture(scope="module")
def seen(tmp_path_factory):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI absent de l'hôte")
    subprocess.run([docker, "build", "-f", "runner_analysis/Dockerfile", "-t", _IMAGE, "."],
                   cwd=_ROOT, check=True, capture_output=True, timeout=900)
    suffix = uuid.uuid4().hex[:8]
    net, site = f"ocular-light-net-{suffix}", f"ocular-light-site-{suffix}"
    names = ["depart", "tardive", "minuteur", "calme", "blanche", "defi", "empreinte", "partage", "partage-vol", "fichier", "perdue",
             "efface", "etape", "ombre", "adresse", "attente", "retenue", "impasse",
             "passe-page", "passe-ombre", "passe-cadre", "passe-depart", "passe-ailleurs", "profonde",
             "bref-vide", "bref-cadre", "bref-cadre-ombre", "bref-hote", "bref-pollue", "bref-ailleurs",
             "ecrite", "ecrite-coupee", "ecrite-objet", "ecrite-copie", "ecrite-cadre",
             "ecrite-japonais", "ecrite-data", "ecrite-300",
             "js-ombre", "js-corps", "js-adresse", "js-page", "js-lent", "js-vide",
             "js-popup", "js-popup-blanche", "js-popup-ombre",
             "alerte-refaite", "alerte", "alerte-cadre", "chez-soi", "chez-le-collecteur",
             "base-cadre", "base-bref", "base-dedans", "base-leurre", "base-leurre-ombre", "base-adresse",
             "lettre", "lettre-secret"]
    with pytest.MonkeyPatch.context() as mp:
        # Cible privée : le réseau du test remplace le filtre, rien d'autre ne change.
        mp.setattr(containers, "isolated_egress", lambda: True)
        mp.setattr(containers, "_network_args", lambda: ["--network", net])
        mp.setattr(launcher, "_ARTIFACTS_DIR", str(tmp_path_factory.mktemp("artefacts")))
        mp.setenv("OCULAR_EGRESS_GUARD", "0")
        mp.setenv("OCULAR_DOMAIN_INTEL", "0")
        for name in ("OCULAR_CAPTURE_OBSERVE_S", "OCULAR_CAPTURE_OBSERVE_MAX_S", "OCULAR_SANDBOX_SOCKET"):
            mp.delenv(name, raising=False)
        mp.chdir(_ROOT)
        subprocess.run([docker, "network", "create", net], check=True, capture_output=True)
        try:
            subprocess.run([docker, "run", "-d", "--rm", "--name", site, "--network", net,
                            "--network-alias", "ailleurs.test", "python:3.11-slim",
                            "python3", "-c", _site_code()], check=True, capture_output=True)
            time.sleep(1.5)
            jobs = [Job(job_id=f"{n}-{suffix}", profile="capture", light=True, url=f"http://{site}:9000/{n}")
                    for n in names]
            # Trois lots : vers une trentaine de pages, le navigateur en abandonne.
            out = {}
            for start in range(3):
                out |= launcher.run_batch(jobs[start::3], light=True)
            journal = subprocess.run([docker, "logs", site], capture_output=True, text=True).stdout
        finally:
            subprocess.run([docker, "rm", "-f", site], capture_output=True)
            subprocess.run([docker, "network", "rm", net], capture_output=True)
    return {n: out.get(f"{n}-{suffix}") for n in names}, journal


def test_a_light_capture_sees_what_a_full_one_sees(seen):
    page = json.loads(seen[0]["depart"])
    assert page["stealth"]["engine"] == "chromium" and page["verdict"] == "malicious"
    assert len(page["dom"]["redirect_chain"]) == 2 and page["screenshots"]
    assert {d["filename"] for d in page["downloads"]} == {"facture.zip", "contrebande.exe"}
    assert {"http://ombre.test/p", "http://cadre.test/p", "http://popup.test/p"} <= {
        f["action"] for f in page["dom"]["forms"]}
    assert [u.rsplit("/", 1)[-1] for u in page["dom"]["popups"]] == ["popup"]
    assert any(s["url"].endswith("/ext.js") and s["rules"] for s in page["scripts"])
    late = json.loads(seen[0]["tardive"])
    assert late["dom"]["title"] == "Connexion"
    urls = {n["url"].rsplit("/", 1)[-1] for n in json.loads(seen[0]["minuteur"])["network"]}
    assert {"t500", "t2500", "t5000"} <= urls


@pytest.mark.parametrize("name", ["efface", "etape", "ombre", "retenue", "passe-page", "passe-ombre", "passe-cadre",
                                  "passe-ailleurs", "bref-vide", "bref-cadre", "bref-cadre-ombre", "bref-hote", "bref-pollue",
                                  "bref-ailleurs", "js-lent"])
def test_a_trap_shown_only_for_a_while_or_out_of_reach_counts(seen, name):
    page = json.loads(seen[0][name])
    assert page["verdict"] == "malicious" and len(page["dom"]["forms"]) == 1


@pytest.mark.parametrize("name", ["attente", "impasse", "passe-depart"])
def test_a_page_kept_out_of_reach_while_it_leaves_still_tells(seen, name):
    # Chromium ne la laisse pas lire pendant ce départ : l'observateur posé dedans, lui, a parlé.
    page = json.loads(seen[0][name])
    assert page["verdict"] == "malicious" and len(page["dom"]["forms"]) == 1


@pytest.mark.parametrize("name,verdict", [("chez-soi", "benign"), ("chez-le-collecteur", "suspicious")])
def test_a_form_is_external_only_when_it_leaves_the_site_that_shows_it(seen, name, verdict):
    page = json.loads(seen[0][name])
    assert page["verdict"] == verdict and any(f["action"].endswith(":9000/p") for f in page["dom"]["forms"])


@pytest.mark.parametrize("name", ["base-cadre", "base-bref", "base-dedans", "base-leurre", "base-leurre-ombre",
                                  "base-adresse"])
def test_a_base_moves_every_form_of_its_page(seen, name):
    assert json.loads(seen[0][name])["verdict"] == "suspicious"


def test_a_page_too_deep_to_be_read_at_once_still_tells(seen):
    assert json.loads(seen[0]["profonde"])["verdict"] == "malicious"


@pytest.mark.parametrize("name", ["alerte", "alerte-cadre", "alerte-refaite"])
def test_a_text_that_hurries_counts_even_once_gone(seen, name):
    assert json.loads(seen[0][name])["verdict"] == "suspicious"


@pytest.mark.parametrize("name", ["ecrite", "ecrite-coupee", "ecrite-objet", "ecrite-copie", "ecrite-cadre",
                                  "ecrite-japonais", "ecrite-data", "ecrite-300"])
def test_a_closed_shadow_root_written_in_html_is_never_cleared(seen, name):
    assert json.loads(seen[0][name])["verdict"] == "unknown"


@pytest.mark.parametrize("name", ["js-ombre", "js-corps", "js-adresse", "js-page", "js-popup",
                                  "js-popup-blanche", "js-popup-ombre"])
def test_what_a_javascript_address_writes_is_never_cleared(seen, name):
    """« malicious » quand le navigateur a le temps de le lire, « unknown » sinon."""
    assert json.loads(seen[0][name])["verdict"] in ("unknown", "malicious")


def test_a_new_address_is_not_a_new_document(seen):
    assert json.loads(seen[0]["adresse"])["verdict"] == "malicious"


@pytest.mark.parametrize("name,doubts", [
    ("calme", []), ("empreinte", []), ("js-vide", []), ("lettre", []), ("lettre-secret", ["suspicious", "password_field"]), ("blanche", ["no_text"]), ("perdue", ["http_error"]), ("defi", ["no_result"]),
])
def test_what_is_revisited(seen, name, doubts):
    assert judge(seen[0][name])[1].doubts == doubts


def test_the_browser_does_not_announce_itself(seen):
    page = json.loads(seen[0]["empreinte"])
    told = json.loads(page["dom"]["title"])
    assert "Headless" not in seen[1] + json.dumps(told) and " Chrome/" in told["agent"]
    assert told["agent"] == told["worker"] and told["pilote"] is False
    assert any(n["url"].endswith("/du-worker") for n in page["network"])


def test_a_shared_worker_hides_neither_its_requests_nor_what_it_sends(seen):
    page = json.loads(seen[0]["partage"])
    asked = [(n["url"].rsplit("/", 1)[-1], n["method"], n["post_data"], n["resource_type"]) for n in page["network"]
             if (n["initiator"] or "").endswith("/partage.js")]
    assert sorted(asked[-2:]) == [("vol?mot=secret", "POST", "mdp=abc", "worker"), ("vol?mot=secret", "POST", "rien", "worker")]
    assert page["verdict"] == "benign"


def test_a_shared_worker_is_never_handed_the_real_close(seen):
    assert "/guet" in seen[1] and "/rendue" not in seen[1]
    assert any(n["url"].endswith("/guet") for n in json.loads(seen[0]["partage-vol"])["network"])


def test_a_file_gone_with_its_worker_calls_for_a_full_capture(seen):
    """Lu à temps ou non : s'il manque, Camoufox revoit la page."""
    page = json.loads(seen[0]["fichier"])
    (sent,) = [n for n in page["network"] if n["url"].endswith("/du-worker-ferme")]
    assert sent["post_data"] in (None, "mdp=abc")
    # `unreadable` s'y ajoute : le code du worker est parti avec lui.
    assert ("unread_body" in judge(seen[0]["fichier"])[1].doubts) == (sent["post_data"] is None)
