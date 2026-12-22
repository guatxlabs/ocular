# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import json

import pytest

from broker.launcher import run_analysis_job
from bus.queue import Job


@pytest.mark.integration
def test_runner_has_no_network_egress():
    # HTML tentant un fetch externe : la requête ne doit jamais aboutir (network=none)
    html = '<script>fetch("http://example.com/steal").catch(()=>{})</script>'
    out = run_analysis_job(Job(job_id="net-test", profile="analysis", html=html))
    result = json.loads(out)
    # la requête peut être *tentée* (listée) mais ne peut jamais avoir de status (pas de réseau)
    external = [n for n in result["network"] if "example.com" in n["url"]]
    assert all(n.get("status") is None for n in external)
