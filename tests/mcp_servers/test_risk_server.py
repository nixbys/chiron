import asyncio
import json
import sqlite3
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import mcp_servers.risk_server as risk

LISTED = "CVE-2021-44228"
FEED = {"catalogVersion": "2026.12.23", "vulnerabilities": [{"cveID": LISTED}]}


@pytest.fixture
def get(tmp_path, monkeypatch):
    monkeypatch.setattr(risk, "_KEV_FILE", tmp_path / "cisa_kev.json")
    monkeypatch.setattr(risk, "_DB_PATH", tmp_path / "assets.db")
    monkeypatch.setattr(risk, "_kev", None)
    monkeypatch.setattr(risk, "_kev_next_try", 0.0)
    mock = Mock(return_value=Mock(json=lambda: FEED))
    monkeypatch.setattr(risk.requests, "get", mock)
    return mock


def _add_findings(rows):
    conn = sqlite3.connect(risk._DB_PATH)
    conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, ip TEXT, criticality TEXT)")
    conn.execute(
        "CREATE TABLE findings (id INTEGER PRIMARY KEY, asset_id INT, title TEXT, severity TEXT, "
        "cvss REAL, cve_id TEXT, tool TEXT, description TEXT, status TEXT DEFAULT 'open')"
    )
    conn.execute("INSERT INTO assets VALUES (1, '10.0.0.1', 'medium')")
    conn.executemany(
        "INSERT INTO findings (asset_id, title, severity, cvss, cve_id) VALUES (1, ?, ?, ?, ?)", rows
    )
    conn.commit()
    conn.close()


def _call(name, **args):
    return asyncio.run(risk.call_tool(name, args))[0].text


def test_only_listed_cves_get_the_bonus(get):
    assert risk._risk_score(6.0, "medium", "medium", LISTED.lower()) == 7.8
    # A high score alone is not evidence of exploitation.
    assert risk._risk_score(9.8, "critical", "medium", "CVE-2020-0001") == 9.8


def test_no_download_without_a_cve(get):
    assert risk._risk_score(9.8, "critical", "medium", None) == 9.8
    get.assert_not_called()


def test_request_does_not_name_the_finding(get):
    risk._risk_score(9.8, "critical", "medium", LISTED)
    get.assert_called_once_with(risk._KEV_URL, timeout=20)


def test_catalog_is_cached_on_disk(get, monkeypatch):
    risk._load_kev()
    monkeypatch.setattr(risk, "_kev", None)
    assert LISTED in risk._load_kev()["cves"]
    assert get.call_count == 1


def test_old_copy_is_used_when_the_download_fails(get):
    risk._KEV_FILE.write_text(json.dumps({"version": "old", "checked": 0, "cves": [LISTED]}))
    get.side_effect = requests.ConnectionError
    assert risk._is_known_exploited(LISTED)
    assert "old" in risk._kev_note([LISTED])
    assert get.call_count == 1  # no retry on every finding


def test_missing_catalog_is_reported(get):
    get.side_effect = requests.ConnectionError
    _add_findings([("a", "high", 8.0, LISTED)])
    assert "catalog unavailable" in _call("risk_summary")


def test_tools_mark_listed_findings_and_accept_equal_scores(get):
    _add_findings([("one", "high", 8.0, "CVE-2020-0001"), ("two", "high", 8.0, "CVE-2020-0002"), ("log4j", "high", 8.0, LISTED)])
    summary = _call("risk_summary")
    assert "[KEV] log4j" in summary and "[KEV] one" not in summary
    assert summary.index("log4j") < summary.index("one")
    assert "[KEV] log4j" in _call("asset_risk", ip="10.0.0.1")
    assert "(known exploited)" in _call("remediation_plan")
    assert "KEV): yes" in _call("risk_score_finding", finding_id=3)
