# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une page qui demande un mot de passe sous le logo d'une marque, sans jamais la nommer, dans les deux moteurs."""
from __future__ import annotations

import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.test_tried_forms_integration import _IMAGES, _RUN

pytestmark = pytest.mark.integration

_DROPBOX = ("<svg viewBox='0 0 24 24' width=64 height=64><path fill='#0061ff' d='M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822"
            " 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822"
            " 6-3.822-6-3.822L6 18.371z'/></svg>")


def _squares(*colours: str) -> str:
    return "<svg xmlns='http://www.w3.org/2000/svg' width='23' height='23'>" + "".join(
        f"<rect x='{1 + 11 * (i % 2)}' y='{1 + 11 * (i // 2)}' width='10' height='10' fill='{c}'/>" for i, c in enumerate(colours)) + "</svg>"


_MICROSOFT = _squares("#f25022", "#7fba00", "#00a4ef", "#ffb900")
_FORM = "<h1>Sign in</h1><form action=/entrer method=post><input type=email name=e><input type=password name=p><button>Next</button></form>"
_OWN = "<svg width=60 height=60><circle cx=30 cy=30 r=25 fill=#803080 /></svg>"
_TRAPS = {
    "image": f"<img src=/quatre.svg width=46 height=46>{_FORM}",
    "fond": f"<div style='width:108px;height:24px;background:url(/quatre.svg) no-repeat'></div>{_FORM}",
    "accueil": f"<a href='https://www.marque.test/'>{_DROPBOX}</a>{_FORM}",
}
_HONEST = {
    "bouton": f"{_FORM}<button>{_MICROSOFT} Sign in with Microsoft</button>",
    "bouton-avant": f"<a href=/oauth/m>{_MICROSOFT} Sign in with Microsoft</a><div style='cursor:pointer'>{_DROPBOX}</div>{_FORM}",
    "relie": f"{_OWN} {_DROPBOX}{_FORM}",
    "grille": f"{_squares('#456', '#456', '#456', '#456')}{_FORM}",
    "sans-mot-de-passe": f"{_MICROSOFT}<p>We work with them every day, and here is how.</p>",
}
_SITE = f"""
import http.server, threading
PAGES = {json.dumps({**_TRAPS, **_HONEST})}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        page = self.path.strip("/")
        body = {_MICROSOFT!r} if page == "quatre.svg" else "<!doctype html><title>Sign in</title><body>" + PAGES[page] if page in PAGES else None
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "image/svg+xml" if page == "quatre.svg" else "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write((body or "").encode())
    def log_message(self, *a): pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 9000), H)
threading.Thread(target=server.serve_forever, daemon=True).start()
"""


@pytest.fixture(scope="module")
def seen(tmp_path_factory) -> dict[tuple[str, str], dict]:
    if shutil.which("docker") is None:
        pytest.skip("docker CLI absent de l'hôte")
    if subprocess.run(["docker", "image", "inspect", *(image for image, _ in _IMAGES.values())], capture_output=True).returncode:
        pytest.skip("images runner absentes (make build-runner)")
    patch = tmp_path_factory.mktemp("patch") / "sitecustomize.py"
    patch.write_text("import engine.ssrf\nengine.ssrf.resolve_allowed_ip = lambda host, port=0: '127.0.0.1'\n")
    patch.chmod(0o644)

    def capture(engine: str, pages: list[str]) -> dict[tuple[str, str], dict]:
        image, module = _IMAGES[engine]
        jobs = [{"job_id": page, "url": f"http://site.test:9000/{page}"} for page in pages]
        done = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none", "--memory", "2g", "--shm-size", "512m",
             "--tmpfs", "/work:size=512m,mode=1777", "--tmpfs", "/tmp:size=64m,mode=1777", "-v", f"{patch}:/patch/sitecustomize.py:ro",
             "-e", "PYTHONPATH=/patch:/app", "-w", "/app", "--entrypoint", "python", image, "-c", _RUN, _SITE, module,
             *([] if engine == "chromium" else ["--url", jobs[0]["url"]])],
            input=json.dumps({"jobs": jobs}) if engine == "chromium" else "", capture_output=True, text=True, timeout=150)
        said = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
        assert len(said) == len(pages), done.stderr[-2000:]
        return {(engine, one["job_id"] if engine == "chromium" else pages[0]): one["result"] for one in said}

    every = [*_TRAPS, *_HONEST]
    # Le moteur furtif ouvre une page à la fois.
    asked = [("chromium", every), *(("camoufox", [page]) for page in every)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        return {key: result for results in pool.map(lambda ask: capture(*ask), asked) for key, result in results.items()}


def _named(result: dict) -> list[str]:
    return [f["context"] for f in result["static_findings"] if f["rule"] == "Brand imitation"]


@pytest.mark.parametrize("engine", _IMAGES)
@pytest.mark.parametrize("page", _TRAPS)
def test_a_password_asked_under_the_logo_of_another_accuses(seen, engine, page):
    brand = "Dropbox" if page == "accueil" else "Microsoft"
    assert _named(seen[engine, page]) == [f"montre le logo de {brand} et demande un mot de passe sur site.test"]
    assert seen[engine, page]["verdict"] == "suspicious"


@pytest.mark.parametrize("engine", _IMAGES)
@pytest.mark.parametrize("page", _HONEST)
def test_a_logo_the_page_does_not_wear_accuses_nobody(seen, engine, page):
    assert _named(seen[engine, page]) == [] and seen[engine, page]["verdict"] == "benign"
