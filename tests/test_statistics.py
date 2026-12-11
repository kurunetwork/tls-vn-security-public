from datetime import datetime, timezone

from backend.models import Domain, Evaluation, Finding, ScanJob, ScanResult
from backend.statistics import legacy_tls_accepted, suffix_group


STATS = "/api/v1/statistics"


def add_observation(db, domain_id, *, mode, day, score, normalized=None, ratio=0.5, hsts="unknown",
                    model="fixture-v1", extra_rules=(), status="success"):
    timestamp = datetime(2026, 4, day, tzinfo=timezone.utc)
    job = ScanJob(domain_id=domain_id, config={}, status="completed")
    db.add(job)
    db.flush()
    result = ScanResult(
        job_id=job.id, status=status, endpoint={}, tool_name="fixture", tool_version="1",
        parameters={"mode": mode} if mode else {}, started_at=timestamp, finished_at=timestamp,
        raw={}, normalized=normalized or {},
    )
    db.add(result)
    db.flush()
    evaluation = Evaluation(
        result_id=result.id, ruleset_version="fixture", risk_model_version=model, risk_score=score, created_at=timestamp,
        coverage={"ratio": ratio, "standards": {
            "nist-2019": {"status": "COMPLIANT" if hsts == "pass" else "INDETERMINATE"},
            "bsi-2026": {"status": "TRANSITIONAL"},
        }},
    )
    db.add(evaluation)
    db.flush()
    for rule_id, status, group in (("rfc6797.hsts", hsts, "hsts"), ("fixture.unmeasured", "unknown", "fixture"),
                                   ("fixture.inapplicable", "not_applicable", "fixture"), *extra_rules):
        db.add(Finding(evaluation_id=evaluation.id, rule_id=rule_id, status=status, severity="medium",
                       evidence=[], rule_source={"risk_group": group, "risk_weight": 15}, recommendation=""))
    return result.id


def test_statistics_by_mode_uses_latest_and_reports_measured_shares(client):
    with client.app.state.sessions() as db:
        for index, score in enumerate((0, 19, 20, 59, 60, 100, None)):
            domain = Domain(name=f"fixture-{index}.vn", source="fixture")
            db.add(domain)
            db.flush()
            version_data = [
                {"negotiated_version": "TLSv1.3", "supported_versions": {"TLSv1": False}},
                {"negotiated_version": "TLSv1.2", "supported_versions": {"TLSv1.3": False, "TLSv1": True}},
                {"supported_versions": {"TLSv1.3": True, "TLSv1": None}},
            ]
            add_observation(db, domain.id, mode=None if index == 2 else "live", day=6 + index, score=score,
                            normalized=version_data[index % 3] if index < 3 else None,
                            ratio=index / 10, hsts={0: "pass", 1: "fail", 2: "fail"}.get(index, "unknown"))
            if index == 0:
                add_observation(db, domain.id, mode="live", day=1, score=99, hsts="fail")
                add_observation(db, domain.id, mode="demo", day=20, score=99, hsts="fail")
            if index < 4:
                add_observation(db, domain.id, mode="baseline", day=5, score=(10, 20, 30, None)[index])
            if index == 6:
                add_observation(db, domain.id, mode="baseline", day=4, score=200, hsts="fail")
        demo_domain = Domain(name="demo-only.vn", source="fixture")
        db.add(demo_domain)
        db.flush()
        add_observation(db, demo_domain.id, mode="demo", day=22, score=90, hsts="fail")
        db.commit()

    response = client.get(STATS)
    assert response.status_code == 200, response.text
    live = response.json()
    assert live["mode"] == "live" and live["domains"] == 7
    assert live["observed_from"] == "2026-04-06T00:00:00+00:00"
    assert live["observed_to"] == "2026-04-12T00:00:00+00:00"
    assert live["tls_version"] == {
        "TLSv1.3": {"count": 1, "measured": 2, "share": 0.5},
        "TLSv1.2": {"count": 1, "measured": 2, "share": 0.5},
    }
    assert live["tls13_supported"] == {"count": 2, "measured": 3, "share": 2 / 3}
    assert live["tls10_accepted"] == {"count": 1, "measured": 2, "share": 0.5}
    assert live["hsts"] == {"count": 1, "measured": 3, "share": 1 / 3}
    assert live["risk_score"] == {
        "histogram": dict.fromkeys(("0", "1-19", "20-39", "40-59", "60-79", "80+", "null"), 1),
        "median": 39.5, "percentiles": {"p25": 19.25, "p50": 39.5, "p75": 59.75, "p90": 80},
    }
    assert live["coverage_median"] == 0.3
    assert live["standards"] == {"nist-2019": {"COMPLIANT": 1, "INDETERMINATE": 6},
                                 "bsi-2026": {"TRANSITIONAL": 7}}
    assert live["top_failing_rules"] == [{"rule_id": "rfc6797.hsts", "count": 2, "measured": 3, "share": 2 / 3}]
    assert live["rule_measured_counts"] == {"rfc6797.hsts": 3, "fixture.unmeasured": 0, "fixture.inapplicable": 0}

    baseline = client.get(STATS, params={"mode": "baseline"}).json()
    assert baseline["domains"] == 5 and baseline["risk_score"]["median"] == 25
    assert baseline["hsts"]["measured"] == 1
    assert "bộ thu thập lịch sử" in baseline["baseline_note"]
    assert client.get(STATS, params={"mode": "demo"}).status_code == 422

    response = client.get(f"{STATS}/percentile", params={"mode": "baseline", "risk_score": 20})
    assert response.status_code == 200, response.text
    comparison = response.json()
    assert comparison["comparable"] is False and comparison["measured"] == 0
    assert comparison["coverage"]["dataset_scored"] == 4
    assert comparison["coverage"]["lower_coverage_groups"] == ["hsts"]
    assert "thấp hơn" in comparison["reason"]


def test_percentile_uses_result_coverage_and_preserves_numeric_fields(client):
    with client.app.state.sessions() as db:
        wide, narrow = Domain(name="wide.vn", source="fixture"), Domain(name="narrow.vn", source="fixture")
        db.add_all([wide, narrow])
        db.flush()
        wide_id = add_observation(db, wide.id, mode="live", day=3, score=20, hsts="pass",
                                  extra_rules=(("fixture.extra", "pass", "hsts"),))
        narrow_id = add_observation(db, narrow.id, mode="live", day=3, score=20, hsts="fail")
        add_observation(db, wide.id, mode="baseline", day=2, score=10, hsts="pass")
        add_observation(db, narrow.id, mode="baseline", day=2, score=20, hsts="fail")
        db.commit()

    def compare(**params):
        response = client.get(f"{STATS}/percentile", params={"risk_score": 20, **params})
        assert response.status_code == 200
        return response.json()

    compatible = compare(result_id=narrow_id)
    assert compatible["comparable"] is True and compatible["reason"] is None
    assert [compatible[key] for key in ("measured", "lower", "equal", "higher")] == [2, 0.5, 0.5, 0]
    incompatible = compare(result_id=wide_id)
    assert incompatible["comparable"] is False
    # Group count alone is insufficient when the observed rules within it differ.
    assert incompatible["coverage"]["lower_coverage_groups"] == ["hsts"]
    assert compare()["comparable"] is False  # A tied score cannot select one arbitrary live result.
    assert compare(result_id="missing")["comparable"] is False


def test_percentile_rejects_different_risk_model_versions(client):
    with client.app.state.sessions() as db:
        domain = Domain(name="version.vn", source="fixture")
        db.add(domain)
        db.flush()
        result_id = add_observation(db, domain.id, mode="live", day=3, score=20, hsts="fail")
        add_observation(db, domain.id, mode="baseline", day=2, score=20, hsts="fail", model="fixture-v0")
        db.commit()
    data = client.get(f"{STATS}/percentile", params={"risk_score": 20, "result_id": result_id}).json()
    assert data["comparable"] is False and "phiên bản" in data["reason"]


def test_statistics_uses_latest_successful_observation_before_evaluation_date(client):
    with client.app.state.sessions() as db:
        domain = Domain(name="rescan.vn", source="fixture")
        failed_only = Domain(name="failed-only.vn", source="fixture")
        db.add_all([domain, failed_only])
        db.flush()
        older = add_observation(db, domain.id, mode="live", day=1, score=80)
        recent = add_observation(db, domain.id, mode="live", day=2, score=20, status="partial")
        add_observation(db, domain.id, mode="live", day=3, score=90, status="timeout")
        add_observation(db, failed_only.id, mode="live", day=4, score=100, status="error")
        db.add_all([
            Evaluation(result_id=older, ruleset_version="rescored", risk_score=85, coverage={},
                       created_at=datetime(2026, 4, 6, tzinfo=timezone.utc)),
            Evaluation(result_id=recent, ruleset_version="rescored", risk_score=30, coverage={},
                       created_at=datetime(2026, 4, 5, tzinfo=timezone.utc)),
        ])
        db.commit()

    stats = client.get(STATS).json()
    assert stats["domains"] == 1
    assert stats["observed_to"] == "2026-04-02T00:00:00+00:00"
    assert stats["risk_score"]["median"] == 30


def test_percentile_uses_requested_evaluation_of_same_result(client):
    with client.app.state.sessions() as db:
        domain = Domain(name="revised.vn", source="fixture")
        db.add(domain)
        db.flush()
        result_id = add_observation(db, domain.id, mode="live", day=3, score=20, hsts="fail")
        original_id = db.query(Evaluation).filter_by(result_id=result_id).one().id
        add_observation(db, domain.id, mode="baseline", day=1, score=20, hsts="fail")
        db.add(Evaluation(result_id=result_id, ruleset_version="rescored", risk_score=20, coverage={},
                          created_at=datetime(2026, 4, 4, tzinfo=timezone.utc)))
        db.commit()

    def compare(**params):
        return client.get(f"{STATS}/percentile", params={"risk_score": 20, **params}).json()

    assert compare(result_id=result_id)["comparable"] is False
    assert compare(result_id=result_id, evaluation_id=original_id)["comparable"] is True
    assert compare(evaluation_id=original_id)["comparable"] is True
    assert compare(result_id="missing", evaluation_id=original_id)["comparable"] is False
    assert compare(result_id=result_id, evaluation_id="missing")["comparable"] is False
    assert client.get(f"{STATS}/percentile", params={"risk_score": 30, "evaluation_id": original_id}).json()[
        "comparable"] is False


def test_empty_statistics_and_percentile(client):
    response = client.get(STATS)
    assert response.status_code == 200, response.text
    empty = response.json()
    assert empty["domains"] == 0
    assert empty["observed_from"] is None and empty["observed_to"] is None
    assert empty["tls_version"] == {}
    assert empty["hsts"] == empty["tls13_supported"] == {"count": 0, "measured": 0, "share": 0.0}
    assert empty["standards"] == {"nist-2019": {}, "bsi-2026": {}}
    assert empty["risk_score"]["median"] is empty["coverage_median"] is None
    assert len(empty["risk_score"]["histogram"]) == 7 and not any(empty["risk_score"]["histogram"].values())
    assert empty["risk_score"]["percentiles"] == dict.fromkeys(("p25", "p50", "p75", "p90"))
    assert empty["top_failing_rules"] == [] and empty["rule_measured_counts"] == {}
    comparison = client.get(f"{STATS}/percentile", params={"risk_score": 20}).json()
    assert comparison["comparable"] is False and comparison["reason"]
    assert [comparison[key] for key in ("measured", "lower", "equal", "higher")] == [0, 0, 0, 0]
    assert comparison["coverage"]["dataset_scored"] == 0
    assert client.get(f"{STATS}/percentile", params={"risk_score": -1}).status_code == 422
    assert client.get(f"{STATS}/percentile", params={"risk_score": "inf"}).status_code == 422


def test_indicator_value_names_the_measured_subset():
    from dashboard.statistics import indicator_value
    from dashboard.view import MISSING

    subset = {"count": 5066, "measured": 5066, "share": 1.0}
    assert indicator_value(subset) == "100%"
    assert indicator_value(subset, 6599) == "100% (5.066/6.599 có dữ liệu)"
    assert indicator_value({"count": 3, "measured": 4, "share": 0.75}, 4) == "75%"
    assert indicator_value({"count": 0, "measured": 0, "share": 0.0}, 9) == MISSING


def test_suffix_indicator_classification():
    assert [suffix_group(name) for name in (
        "a.gov.vn", "a.edu.vn", "a.com.vn", "a.notgov.vn", "a.gov.vn.example",
    )] == [".gov.vn", ".edu.vn", ".com.vn", "khác", None]
    assert legacy_tls_accepted(False, True) is True
    assert legacy_tls_accepted(False, False) is False
    assert legacy_tls_accepted(True, None) is None
    assert legacy_tls_accepted(None, False) is None


def test_statistics_by_suffix_uses_latest_and_counts_measured_per_indicator(client):
    with client.app.state.sessions() as db:
        fixtures = [
            ("a.gov.vn", "TLSv1.1", {"TLSv1": False}, True, "pass"),
            ("b.gov.vn", "TLSv1.3", {"TLSv1": False, "TLSv1.1": False}, False, "fail"),
            ("c.gov.vn", None, {"TLSv1": True, "TLSv1.3": False}, None, "unknown"),
            ("a.edu.vn", "TLSv1", {"TLSv1.1": False}, None, "not_applicable"),
            ("a.com.vn", None, {}, True, "pass"),
            ("a.vn", None, {}, None, "unknown"),
            ("a.com", "TLSv1.3", {}, True, "pass"),
        ]
        for name, negotiated, supported, p256, hsts in fixtures:
            domain = Domain(name=name, source="fixture")
            db.add(domain)
            db.flush()
            if name == "a.gov.vn":
                add_observation(db, domain.id, mode="live", day=1, score=30, hsts="fail")
                add_observation(db, domain.id, mode="live", day=3, score=30, hsts="fail", status="error")
            add_observation(db, domain.id, mode="live", day=2, score=20, hsts=hsts, normalized={
                "negotiated_version": negotiated,
                "supported_versions": supported,
                "observation_fields": {"chain_ca_p256": p256},
            })
        db.commit()

    response = client.get(STATS)
    assert response.status_code == 200, response.text
    stats = response.json()
    assert stats["domains"] == 7
    groups = stats["by_suffix"]
    assert {suffix: group["domains"] for suffix, group in groups.items()} == {
        ".gov.vn": 3, ".edu.vn": 1, ".com.vn": 1, "khác": 1,
    }
    assert groups[".gov.vn"] == {
        "domains": 3,
        **dict.fromkeys(("legacy_tls_accepted", "tls13_supported", "hsts", "chain_ca_p256"),
                        {"count": 1, "measured": 2, "share": 0.5}),
    }
    assert groups[".edu.vn"]["legacy_tls_accepted"]["share"] == 1.0
    assert groups[".edu.vn"]["hsts"]["measured"] == 0
    assert groups[".com.vn"]["chain_ca_p256"]["share"] == 1.0
    assert groups["khác"]["chain_ca_p256"]["measured"] == 0
    assert all(group["domains"] == 0 for group in client.get(STATS, params={"mode": "baseline"}).json()["by_suffix"].values())


def test_reevaluate_adds_current_ruleset_evaluation_once(client):
    from backend.reevaluate import reevaluate
    from rules.engine import RULESET_VERSION

    normalized = {"negotiated_version": "TLSv1.3", "supported_versions": {"TLSv1.3": True}, "certificate_verified": True,
                  "http": {"certificate_verified": True, "hsts": ["max-age=31536000", "max-age=31536000"]}}
    sessions = client.app.state.sessions
    with sessions() as db:
        domain = Domain(name="dup-hsts.vn", source="fixture")
        db.add(domain)
        db.flush()
        add_observation(db, domain.id, mode="live", day=6, score=0, normalized=normalized)
        db.commit()
    assert reevaluate(sessions) == 1
    assert reevaluate(sessions) == 0
    with sessions() as db:
        latest = db.query(Evaluation).filter_by(ruleset_version=RULESET_VERSION).one()
        hsts = db.query(Finding).filter_by(evaluation_id=latest.id, rule_id="rfc6797.hsts").one()
        assert hsts.status == "fail"
