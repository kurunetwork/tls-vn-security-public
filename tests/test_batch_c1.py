import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from backend.schemas import ScanConfig, normalize_domain
from backend.worker import process_one
from engine.verify_report import main as verify_report
from rules.engine import OUT_OF_SCOPE_RULES, PACKS, evaluate, rule_catalog
from scanner import demo


@pytest.mark.parametrize(("supported", "status"), [(True, "pass"), (False, "fail"), (None, "unknown")])
def test_tls12_support_uses_normalized_probe(supported, status):
    normalized = {"negotiated_version": "TLSv1.3", "supported_versions": {"TLSv1.2": supported}}
    evaluation = evaluate(normalized, "fixture", "2026-12-03T00:00:00Z")
    finding = next(item for item in evaluation["findings"] if item["rule_id"] == "NIST-TLS12-SUPPORTED")
    assert finding["status"] == status
    assert finding["rule_source"]["risk_weight"] == 20


def test_tls13_effective_date_excludes_earlier_measurements_from_score_and_coverage():
    normalized = {"negotiated_version": "TLSv1.2", "supported_versions": {"TLSv1.3": False}}
    before = evaluate(normalized, "fixture", "2023-12-31T23:59:59Z")
    effective = evaluate(normalized, "fixture", "2024-01-01T00:00:00Z")
    past_finding, current_finding = (
        next(item for item in evaluation["findings"] if item["rule_id"] == "NIST-TLS13-SUPPORTED")
        for evaluation in (before, effective)
    )
    assert past_finding["status"] == "not_applicable"
    assert past_finding["evidence"][0]["reason"] == "before_effective_date"
    assert current_finding["status"] == "fail"
    assert effective["risk_score"] == before["risk_score"] + 20
    assert effective["coverage"]["total"] == before["coverage"]["total"] + 1
    assert effective["coverage"]["out_of_scope"] == before["coverage"]["out_of_scope"] == len(OUT_OF_SCOPE_RULES)


def test_rule_catalog_api_contract_and_auth(database_url):
    path = "/api/v1/rules"
    with TestClient(create_app(Settings(database_url=database_url, api_token="fixture"))) as client:
        assert client.get(path).status_code == 401
        response = client.get(path, headers={"Authorization": "Bearer fixture"})
    assert response.status_code == 200
    assert response.json() == rule_catalog()
    catalog = {rule["id"]: rule for rule in response.json()}
    assert len(catalog) == len(response.json())
    assert catalog.keys() == {"rfc6797.hsts"} | {rule["id"] for pack in PACKS.values() for rule in pack["rules"]}
    assert {rule_id for rule_id, rule in catalog.items() if rule["out_of_scope"]} == OUT_OF_SCOPE_RULES
    standard_fields = {"id", "standard", "section", "page", "requirement_level", "risk_group",
                       "risk_weight", "out_of_scope", "url"}
    for rule_id, rule in catalog.items():
        assert set(rule) == standard_fields | ({"effective_from"} if rule_id == "NIST-TLS13-SUPPORTED" else set())
        assert type(rule["out_of_scope"]) is bool
    tls12 = catalog["NIST-TLS12-SUPPORTED"]
    assert (tls12["standard"], tls12["section"], tls12["page"], tls12["requirement_level"]) == (
        "nist-2019", "3.1", "8", "criterion")
    assert catalog["NIST-TLS13-SUPPORTED"]["effective_from"] == "2024-01-01"
    assert catalog["rfc6797.hsts"]["standard"] == "rfc6797"


def test_domain_input_port_message_points_to_scan_config():
    assert normalize_domain("example.vn:443") == normalize_domain("http://example.vn:80/") == "example.vn"
    with pytest.raises(ValueError, match=r"cổng 80 hoặc 443.*cấu hình quét"):
        normalize_domain("https://example.vn:8443/")
    assert ScanConfig(port=8443).port == 8443


@pytest.fixture
def job_report(client):
    def scan(host, config, mode):
        result = demo.scan(host, config)
        result["started_at"] = result["finished_at"] = datetime(2023, 12, 31, tzinfo=timezone.utc)
        return result

    domain = client.post("/api/v1/domains", json={"name": "example.vn"}).json()
    job = client.post("/api/v1/scan-jobs", json={"domain_id": domain["id"]}).json()
    assert process_one(client.app.state.sessions, "demo", scan)
    response = client.get(f"/api/v1/scan-jobs/{job['id']}/report")
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize(("changed", "code", "message"), [
    (None, 0, "KHỚP"),
    ("status", 1, "LỆCH"),
    ("risk_score", 1, "LỆCH"),
    ("coverage", 1, "LỆCH"),
    ("version", 2, "không thể đối chiếu"),
])
def test_verify_report_compares_latest_evaluation(job_report, tmp_path, capsys, changed, code, message):
    result, = job_report["results"]
    latest, = result["evaluations"]
    result["evaluations"].append({"ruleset_version": "older"})
    if changed == "status":
        finding = next(item for item in latest["findings"] if item["rule_id"] == "NIST-TLS13-SUPPORTED")
        assert finding["status"] == "not_applicable"
        finding["status"] = "fail"
    elif changed == "risk_score":
        latest["risk_score"] += 1
    elif changed == "coverage":
        latest["coverage"]["known"] += 1
    elif changed == "version":
        latest["ruleset_version"] = "different"
    path = tmp_path / "report.json"
    path.write_text(json.dumps(job_report), encoding="utf-8")
    assert verify_report([str(path)]) == code
    output = capsys.readouterr().out
    assert message in output and result["id"] in output
