"""Unit tests for proxyip.py."""

from __future__ import annotations

import json
from pathlib import Path

import proxyip


def test_parse_host_port_variants():
    assert proxyip.parse_host_port("ProxyIP.CMLiussss.net") == ("ProxyIP.CMLiussss.net", 443)
    assert proxyip.parse_host_port("proxy.example.com:8443 # note") == ("proxy.example.com", 8443)
    assert proxyip.parse_host_port("") is None
    assert proxyip.parse_host_port("# only comment") is None
    assert proxyip.parse_host_port("bad host!") is None
    assert proxyip.parse_host_port("bad.com:99999") is None
    assert proxyip.parse_host_port("bad..com") is None


def test_load_candidates_dedupes_case_insensitively():
    items = proxyip.load_candidates(
        "ProxyIP.CMLiussss.net, proxyip.cmliussss.net\nfoo.example.com:8443",
        defaults=("ProxyIP.CMLiussss.net", "bar.example.com"),
    )
    assert items == [
        ("ProxyIP.CMLiussss.net", 443),
        ("foo.example.com", 8443),
        ("bar.example.com", 443),
    ]


def test_parse_http_status():
    assert proxyip.parse_http_status(b"HTTP/1.1 200 OK\r\n") == 200
    assert proxyip.parse_http_status(b"HTTP/2 403 Forbidden\r\n") == 403
    assert proxyip.parse_http_status(b"GARBAGE") is None


def test_select_best_prefers_x_200_then_latency():
    results = [
        {"entry": "fast-403", "ok": True, "avg_ms": 100.0, "statuses": {"x.com": 403}},
        {"entry": "slow-200", "ok": True, "avg_ms": 300.0, "statuses": {"x.com": 200}},
        {"entry": "fast-200", "ok": True, "avg_ms": 150.0, "statuses": {"x.com": 200}},
        {"entry": "dead", "ok": False, "avg_ms": 10.0, "statuses": {"x.com": None}},
    ]
    best = proxyip.select_best(results, top_n=2)
    assert [r["entry"] for r in best] == ["fast-200", "slow-200"]


def test_write_outputs_preserves_existing_file_on_empty(tmp_path: Path):
    txt = tmp_path / "proxyip.txt"
    txt.write_text("ProxyIP.CMLiussss.net\n", encoding="utf-8")

    ok, lines = proxyip.write_outputs(tmp_path, [], [{"entry": "bad", "ok": False, "avg_ms": 0, "statuses": {}, "errors": {}}])
    assert ok is True
    assert lines == ["ProxyIP.CMLiussss.net"]
    assert txt.read_text(encoding="utf-8") == "ProxyIP.CMLiussss.net\n"

    meta = json.loads((tmp_path / "proxyip.json").read_text(encoding="utf-8"))
    assert meta["used_fallback"] is True
    assert meta["selected"] == ["ProxyIP.CMLiussss.net"]


def test_write_outputs_uses_remote_fallback_when_no_local(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(proxyip, "fetch_fallback_txt", lambda url: "ProxyIP.SG.CMLiussss.net\n")
    ok, lines = proxyip.write_outputs(tmp_path, [], [], fallback_url="https://example.invalid/proxyip.txt")
    assert ok is True
    assert lines == ["ProxyIP.SG.CMLiussss.net"]
    assert (tmp_path / "proxyip.txt").read_text(encoding="utf-8") == "ProxyIP.SG.CMLiussss.net\n"
