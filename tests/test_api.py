"""Automated test suite for the SafeLink Flask REST API and heuristic engine."""

from __future__ import annotations

import socket
import sys
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_safelink.db"
    flask_app = create_app({"TESTING": True, "DATABASE": str(db_file)})
    with flask_app.test_client() as test_client:
        yield test_client


def test_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["status"] == "ok"
    assert data["database"]["status"] == "connected"
    assert data["database"]["storedScans"] == 0
    assert data["analysisCapabilities"]["heuristicEngine"] is True
    assert data["analysisCapabilities"]["verifiedPhishingIntelligence"] is False
    assert data["analysisCapabilities"]["activeUrlFetching"] is False


def test_frontend_serving_and_source_protection(client):
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert b"SafeLink - Smart Phishing Detector" in index_resp.data
    assert b"Ramco Institute of Technology" in index_resp.data
    assert b"About Project" in index_resp.data
    assert b"Team Members" in index_resp.data
    for member in (b"YUVASRI.S", b"PRAVEENA. P. M", b"RAJA DEVI.B", b"RICHITHA.S"):
        assert member in index_resp.data
    assert b"<img" not in index_resp.data.lower()
    assert index_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert index_resp.headers["X-Frame-Options"] == "DENY"

    for asset in ("styles.css", "analyzer.js", "app.js"):
        asset_resp = client.get(f"/{asset}")
        assert asset_resp.status_code == 200

    for sensitive in ("app.py", "database.py", "scanner.py", "safelink.db", "requirements.txt"):
        blocked_resp = client.get(f"/{sensitive}")
        assert blocked_resp.status_code == 404


def test_scan_safe_and_phishing_urls_and_distinction(client):
    safe_resp = client.post("/api/scan", json={"url": "https://github.com/security/advisories"})
    assert safe_resp.status_code == 200
    safe_data = safe_resp.get_json()
    assert safe_data["ok"] is True
    assert safe_data["verdictLevel"] == "safe"
    assert safe_data["score"] < 28
    assert safe_data["analysisType"] == "heuristic"
    assert safe_data["verifiedIntelligence"] is False
    assert safe_data["analysisMetadata"]["verifiedIntelligence"] is False
    assert len(safe_data["checks"]) == 12

    phish_resp = client.post(
        "/api/scan",
        json={"url": "http://paypal.com.account-verify-urgent.tk/login?session=9a8f2c"},
    )
    assert phish_resp.status_code == 200
    phish_data = phish_resp.get_json()
    assert phish_data["ok"] is True
    assert phish_data["verdictLevel"] == "danger"
    assert phish_data["score"] >= 65
    assert phish_data["analysisType"] == "heuristic"
    assert phish_data["verifiedIntelligence"] is False

    exec_resp = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert exec_resp.status_code == 200
    exec_data = exec_resp.get_json()
    assert exec_data["score"] == 98
    assert exec_data["verdictLevel"] == "danger"
    assert exec_data["verifiedIntelligence"] is False


def test_scan_never_opens_submitted_urls(client, monkeypatch):
    def fail_network(*_args, **_kwargs):
        raise AssertionError("Submitted URLs must never be opened or resolved over the network")

    monkeypatch.setattr(urllib.request, "urlopen", fail_network)
    monkeypatch.setattr(socket, "create_connection", fail_network)
    monkeypatch.setattr(socket, "getaddrinfo", fail_network)

    resp = client.post(
        "/api/scan",
        json={"url": "https://xn--pple-43d.com@192.168.45.12:8080/signin/otp"},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["verdictLevel"] == "danger"
    assert data["score"] >= 65


def test_scan_input_validation_and_error_handling(client):
    assert client.post("/api/scan", data="not json", content_type="text/plain").status_code == 400
    assert client.post("/api/scan", json={}).status_code == 400
    assert client.post("/api/scan", json={"url": ""}).status_code == 400
    assert client.post("/api/scan", json={"url": 12345}).status_code == 400
    assert client.post("/api/scan", json={"url": "https://exa mple.com"}).status_code == 400
    assert client.post("/api/scan", json={"url": "notadomain"}).status_code == 400
    assert client.post("/api/scan", json={"url": "https://example.com:99999"}).status_code == 400
    assert client.post("/api/scan", json={"url": "https://example.com/" + ("a" * 2100)}).status_code == 400
    assert client.post("/api/scan", json={"url": "https://example.com/\x00test"}).status_code == 400


def test_history_persistence_and_clear(client):
    empty_resp = client.get("/api/history")
    assert empty_resp.status_code == 200
    assert empty_resp.get_json()["history"] == []

    client.post("/api/scan", json={"url": "https://github.com/security/advisories"})
    client.post("/api/scan", json={"url": "https://bit.ly/3xVerifyAccount?next=portal"})

    hist_resp = client.get("/api/history")
    assert hist_resp.status_code == 200
    hist_data = hist_resp.get_json()
    assert hist_data["ok"] is True
    assert hist_data["count"] == 2
    assert hist_data["history"][0]["url"] == "https://bit.ly/3xVerifyAccount?next=portal"
    assert hist_data["history"][1]["url"] == "https://github.com/security/advisories"

    limit_resp = client.get("/api/history?limit=1")
    assert limit_resp.status_code == 200
    assert limit_resp.get_json()["count"] == 1

    bad_limit = client.get("/api/history?limit=abc")
    assert bad_limit.status_code == 400
    out_of_range = client.get("/api/history?limit=500")
    assert out_of_range.status_code == 400

    health_resp = client.get("/api/health")
    assert health_resp.get_json()["database"]["storedScans"] == 2

    del_resp = client.delete("/api/history")
    assert del_resp.status_code == 200
    del_data = del_resp.get_json()
    assert del_data["ok"] is True
    assert del_data["deletedCount"] == 2

    after_del = client.get("/api/history")
    assert after_del.get_json()["count"] == 0
