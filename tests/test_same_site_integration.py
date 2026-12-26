# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""La règle « formulaire externe » contre le vrai Chromium, sur des pages tordues tirées au hasard :
un formulaire qu'elle dit resté sur son site y reste-t-il ? Celui qu'elle dit parti est-il parti ?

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
import asyncio, json, random, sys
from urllib.parse import urlsplit
from playwright.async_api import async_playwright
from engine.static import scan_html

PAGE, HOST = "https://site.example/a", "site.example"
AWAY = ["https://autre.test/b", "//autre.test/b", "https:\\\\autre.test", "https://site.example@autre.test/",
        "https://site.example.autre.test/", "/\\autre.test", "http://site.example/b"]
HERE = ["https://site.example/b", "https://www.site.example/", "HTTPS://SITE.example:443/x", "/p", "p?x=1", "https:p", ""]
ODD = [*" \t\n\f\r/\x0b\x1c\x1f\x00\u00a0\u0085\u2003\ufeff\u017f\u212a\u0130\\@:.='\"><&\u3002\uff0f#?-",
       "&#9;", "&#47;", "&#64;", "&period;", "%2f", "data-", "x" * 255, "x" * 256, " " * 40, " " * 70]
NAMES = ["action", "action", "ACTION", "formaction", "FormAction", "data-action", "title", "act\u0131on"]
# Collés devant un nom d'attribut : ce qu'on pourrait prendre pour la fin du précédent.
GLUED = [*"\x0b\x1c\u00a0\u0085\u2003", "x" * 255, "x" * 256, "x" * 512]
AROUND = ["<!--", "-->", "<textarea>", "</textarea>", "<svg>", "<template>"]
READ = """pages => pages.map(html => {
  const doc = new DOMParser().parseFromString(html, 'text/html'), sent = [];
  const go = (to) => { try { return new URL(to || doc.URL, doc.baseURI).href; } catch { return ''; } };
  for (const form of doc.querySelectorAll('form')) {
    if (!(form instanceof HTMLFormElement)) continue;
    if (form.hasAttribute('action')) sent.push(go(form.getAttribute('action')));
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


def tag(r, name, odd):
    out = "<" + name
    for _ in range(r.randint(1, 4)):
        to = r.choice(HERE + HERE + AWAY)
        if odd:
            quote, glued = r.choice("\"\"\"\"'"), r.choice(GLUED) if r.random() < .15 else ""
            out += (r.choice((" ", " ", " ", "\n", "/", "", "\f")) + glued + twisted(r, r.choice(NAMES))
                    + r.choice(("=", "=", " = ")) + quote + twisted(r, to) + quote)
        else:
            out += f' {r.choice(("action" if name == "form" else "formaction", "title"))}="{to}"'
    return out + ">"


def page(r, odd):
    tags = [tag(r, "form", odd), *(tag(r, r.choice(("button", "input")), odd) for _ in range(r.choice((0, 0, 1, 2))))]
    if odd and r.random() < .2:
        tags.insert(r.randint(0, len(tags)), r.choice(AROUND))
    if r.random() < .2:
        tags.insert(0, f'<base href="{twisted(r, r.choice(HERE + AWAY)) if odd else r.choice(HERE + AWAY)}">')
    return "".join(tags)


def stays(address):
    to = urlsplit(address)
    return to.scheme not in ("http", "https") or (
        to.scheme == "https" and ("." + to.hostname).endswith("." + HOST) and to.port is None)


def external(html, address=""):
    return any(f.rule == "External form action" for f in scan_html(html, address).findings)


async def main(seed, rounds):
    r, stay, leave, wrong = random.Random(seed), 0, 0, []
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        tab = await browser.new_page()
        await tab.route("**/*", lambda route: route.fulfill(body="<p>x</p>", content_type="text/html"))
        await tab.goto(PAGE)
        for _ in range(rounds):
            # Une page tordue ne doit pas passer ; une page ordinaire ne doit pas non plus être accusée.
            odd = [r.random() < .7 for _ in range(400)]
            pages = [page(r, it) for it in odd]
            for it, (written, sent) in zip(odd, await tab.evaluate(READ, pages)):
                left = not all(map(stays, sent))
                # `written` : ce que le navigateur en a fait, et la seule forme qu'ocular lit d'une page ouverte.
                said = external(written, PAGE)
                stay, leave = stay + (not said), leave + said
                if said < left or not it and said != left:
                    wrong.append(["parti" if left else "resté", written, sent])
    print(json.dumps({"stay": stay, "leave": leave, "wrong": wrong[:5]}))

asyncio.run(main(int(sys.argv[1]), int(sys.argv[2])))
'''


@pytest.mark.parametrize("seed", [1, 2])
def test_the_rule_agrees_with_the_browser(seed, rounds=80):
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
    assert min(found["stay"], found["leave"]) > 1000       # sinon, rien n'a été comparé
