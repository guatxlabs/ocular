# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""La règle « formulaire externe » contre le vrai Chromium, sur des pages tordues tirées au hasard :
un formulaire à l'adresse complète qu'elle dit resté sur son site y reste-t-il ?

Une balise se lit de bien des façons ; celle qui compte est celle du navigateur."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration
_ROOT = Path(__file__).resolve().parent.parent
_IMAGE = "ocular-runner-analysis:latest"

_COMPARE = r'''
import asyncio, json, random, re, sys
from urllib.parse import urlsplit
from playwright.async_api import async_playwright
from engine.static import scan_html

PAGE, HOST = "https://site.example/a", "site.example"
AWAY = ["https://autre.test/b", "//autre.test/b", "https:\\\\autre.test", "https://site.example@autre.test/",
        "https://site.example.autre.test/", "/\\autre.test", "http://site.example/b"]
HERE = ["https://site.example/b", "https://www.site.example/", "HTTPS://SITE.example:443/x", "/p", "p?x=1", ""]
ODD = [*" \t\n\f\r/\x0b\x1c\x1f\x00\u00a0\u0085\u2003\ufeff\u017f\u212a\u0130\\@:.='\"><&\u3002\uff0f#?-",
       "&#9;", "&#47;", "&#64;", "&period;", "%2f", "data-", "x" * 255, "x" * 256, " " * 40, " " * 70]
NAMES = ["action", "action", "ACTION", "formaction", "FormAction", "data-action", "title", "act\u0131on"]
# Collés devant un nom d'attribut : ce qu'on pourrait prendre pour la fin du précédent.
GLUED = [*"\x0b\x1c\u00a0\u0085\u2003", "x" * 255, "x" * 256, "x" * 512]
AROUND = ["<!--", "-->", "<textarea>", "</textarea>", "<svg>", "<template>", '<base href="https://autre.test/">']
# Ce que la règle voit, sans adresse de page : un formulaire à l'adresse complète.
SEEN = re.compile(r"<form[^<>]*action\s{0,32}=\s{0,32}[\"']https?://[^\"'<>]+[\"']", re.I)
READ = """pages => pages.map(html => {
  const doc = new DOMParser().parseFromString(html, 'text/html'), sent = [];
  const go = (to) => { try { return new URL(to || doc.URL, doc.baseURI).href; } catch { return ''; } };
  for (const form of doc.querySelectorAll('form[action]')) {
    if (!(form instanceof HTMLFormElement)) continue;
    sent.push(go(form.getAttribute('action')));
    for (const b of doc.querySelectorAll('button[formaction],input[formaction]'))
      if (b.form === form) sent.push(go(b.getAttribute('formaction')));
  }
  return [doc.documentElement.outerHTML, sent];
})"""


def twisted(r, text):
    for _ in range(r.choice((0, 0, 0, 1, 1, 2))):
        i = r.randint(0, len(text))
        text = text[:i] + r.choice(ODD) + text[i + r.choice((0, 0, 1)):]
    return text


def tag(r, name):
    out = "<" + name
    for _ in range(r.randint(1, 4)):
        quote = r.choice("\"\"\"\"'")
        glued = r.choice(GLUED) if r.random() < .15 else ""
        out += (r.choice((" ", " ", " ", "\n", "/", "", "\f")) + glued + twisted(r, r.choice(NAMES)) + r.choice(("=", "=", " = "))
                + quote + twisted(r, r.choice(HERE + HERE + AWAY)) + quote)
    return out + r.choice((">", ">", "/>"))


def page(r):
    tags = [tag(r, "form"), *(tag(r, r.choice(("button", "input"))) for _ in range(r.choice((0, 0, 1, 2))))]
    if r.random() < .2:
        tags.insert(r.randint(0, len(tags)), r.choice(AROUND))
    if r.random() < .1:
        tags.insert(0, AROUND[-1])
    return "".join(tags)


def stays(address):
    to = urlsplit(address)
    return to.scheme not in ("http", "https") or (
        to.scheme == "https" and ("." + to.hostname).endswith("." + HOST) and to.port is None)


def external(html, address=""):
    return any(f.rule == "External form action" for f in scan_html(html, address).findings)


async def main(seed, rounds):
    r, cleared, wrong = random.Random(seed), 0, []
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        tab = await browser.new_page()
        await tab.route("**/*", lambda route: route.fulfill(body="<p>x</p>", content_type="text/html"))
        await tab.goto(PAGE)
        for _ in range(rounds):
            pages = [page(r) for _ in range(400)]
            for raw, (written, sent) in zip(pages, await tab.evaluate(READ, pages)):
                for html in (raw, written):
                    if SEEN.search(html) and not external(html, PAGE):
                        cleared += 1
                        if not all(map(stays, sent)):
                            wrong.append([html, sent])
    print(json.dumps({"cleared": cleared, "wrong": wrong[:5]}))

asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))
'''


@pytest.mark.parametrize("seed", [1, 2])
def test_no_form_that_leaves_is_said_to_stay(seed, rounds=80):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker CLI absent de l'hôte")
    subprocess.run([docker, "build", "-f", "runner_analysis/Dockerfile", "-t", _IMAGE, "."],
                   cwd=_ROOT, check=True, capture_output=True, timeout=900)
    ran = subprocess.run(
        [docker, "run", "--rm", "--network", "none", "--memory", "2g", "--cpus", "2", "--cap-drop", "ALL",
         "--security-opt", "seccomp=schemas/seccomp-analysis.json", "--tmpfs", "/work:size=256m,mode=1777",
         "--tmpfs", "/tmp:size=64m,mode=1777", "--entrypoint", "python", _IMAGE, "-c", _COMPARE, str(seed), str(rounds)],
        cwd=_ROOT, capture_output=True, text=True, timeout=300)
    assert ran.returncode == 0, ran.stderr[-2000:]
    found = json.loads(ran.stdout)
    assert not found["wrong"], found["wrong"]
    assert found["cleared"] > 100          # sinon, rien n'a été comparé
