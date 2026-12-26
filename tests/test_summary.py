# SPDX-FileCopyrightText: 2026 GuatX
# SPDX-License-Identifier: AGPL-3.0-or-later
import json

from engine.result import OcularResult
from engine.summary import summarize


def _result(**kw):
    return OcularResult(job_id="j", profile="capture", target="https://a.test/", timestamp="t",
                        verdict="malicious", **kw).model_dump()


def test_summary_keeps_the_indicators_and_drops_the_traffic():
    out = summarize(_result(
        network=[{"url": u, "method": "POST", "post_data": "motdepasse"} for u in
                 ("https://c2.test/x", "https://c2.test/y", "data:text/html,x", "http://[mauvais")],
        dom={"final_url": "https://b.test/fin", "redirect_chain": ["https://a.test/"], "links": ["https://lien.test/"],
             "forms": [{"action": "https://vol.test/p", "method": "post", "source": "s"}]},
        unseen_hosts=["cache.test", "c2.test"],
        downloads=[{"url": "https://b.test/f", "filename": "f.exe", "sha256": "0" * 64, "kind": "pe", "executable": True}],
        static_findings=[{"rule": "r", "severity": "high", "match": "m", "line": 1, "context": "c"}] * 3
        + [{"rule": "innocenté", "severity": "medium", "match": "m", "line": 1, "context": "c", "cleared": "raison"}]))
    assert out["hosts"] == ["a.test", "b.test", "c2.test", "cache.test"]
    assert out["forms"] == [{"action": "https://vol.test/p", "method": "post"}]
    assert out["downloads"][0]["sha256"] == "0" * 64 and out["downloads"][0]["executable"] is True
    assert out["findings"] == [{"rule": "r", "severity": "high", "count": 3}]
    assert out["cut"] == [] and out["result_truncated"] is False
    assert "motdepasse" not in json.dumps(out) and "lien.test" not in json.dumps(out)


def test_a_page_cannot_inflate_the_summary_and_the_cut_is_said():
    out = summarize(_result(
        network=[{"url": f"https://h{i}.test/", "method": "GET"} for i in range(5000)],
        dom={"popups": [f"https://p{i}.test/" for i in range(500)]}, truncation={"network_dropped": 2}))
    assert len(out["hosts"]) == 200 and len(out["popups"]) == 50
    assert set(out["cut"]) == {"hosts", "popups"} and out["result_truncated"] is True


def test_long_strings_are_cut_and_said():
    long = "https://a.test/" + "x" * 30_000
    out = summarize(_result(dom={"title": "t" * 30_000, "redirect_chain": [long] * 50,
                                 "forms": [{"action": long, "method": "post"}] * 50}))
    assert len(json.dumps(out)) < 50 * 2 * 2200 and len(out["title"]) == 2048
    assert {"title", "redirect_chain", "forms"} <= set(out["cut"]) and "popups" not in out["cut"]


def test_a_bare_result_is_summarized_too():
    assert summarize({"job_id": "j"})["verdict"] is None


def test_the_summary_says_why_a_capture_is_incomplete():
    assert summarize(_result(incomplete="browser_failed"))["incomplete"] == "browser_failed"
    assert summarize(_result())["incomplete"] is None
