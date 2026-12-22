# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import io
import re
import zipfile
from pathlib import Path

import pytest

from runner_recon import install_camoufox


def test_recon_dockerfile_nonroot_no_novnc():
    df = Path("runner_recon/Dockerfile").read_text()
    assert "USER 10001" in df and "camoufox" in df
    assert "novnc" not in df.lower()  # noVNC = 3b, pas 3a


def test_browser_is_pinned_by_version_and_digest():
    """`camoufox fetch` installe la DERNIÈRE version parue : épingler la
    bibliothèque pip n'épinglait donc pas le navigateur."""
    df = Path("runner_recon/Dockerfile").read_text()
    commands = [line for line in df.splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in commands if "camoufox fetch" in line]
    args = dict(re.findall(r"^ARG (CAMOUFOX_\w+)=(\S+)$", df, re.M))
    assert re.fullmatch(r"\d+(\.\d+)+", args["CAMOUFOX_VERSION"])
    assert args["CAMOUFOX_RELEASE"]
    assert re.fullmatch(r"[0-9a-f]{64}", args["CAMOUFOX_SHA256"])


def test_installer_refuses_a_wrong_digest_and_skips_the_ad_blocker(tmp_path, monkeypatch):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("camoufox-bin", "addons/UBO/manifest.json", "fonts/W/arial.ttf", "fonts/L/dejavu.ttf"):
            z.writestr(name, name)
    data = archive.getvalue()
    monkeypatch.setattr(install_camoufox.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(data))
    with pytest.raises(SystemExit, match="sha256 attendu"):
        install_camoufox.main("1.0", "b.1", "0" * 64, str(tmp_path / "refus"))
    assert not (tmp_path / "refus").exists()              # rien n'est extrait avant la vérification
    dest = tmp_path / "ok"
    install_camoufox.main("1.0", "b.1", hashlib.sha256(data).hexdigest(), str(dest))
    files = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
    assert files == ["camoufox-bin", "fonts/L/dejavu.ttf", "version.json"]
