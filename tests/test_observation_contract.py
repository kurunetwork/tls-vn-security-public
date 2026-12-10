import json
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.database import make_engine, make_session_factory
from backend.models import Domain, Evaluation, Finding, ScanJob, ScanResult


def test_observation_fixtures_persist_without_inventing_measurements(database_url):
    fixtures = json.loads((Path(__file__).parent / "fixtures/observations.json").read_text(encoding="utf-8"))
    engine = make_engine(database_url)
    sessions = make_session_factory(engine)
    with sessions() as db:
        domain = Domain(name="example.vn", source="fixture")
        db.add(domain)
        db.flush()
        job = ScanJob(domain_id=domain.id, config={"port": 443, "timeout_seconds": 30})
        db.add(job)
        db.flush()
        for fixture in fixtures:
            payload = {key: value for key, value in fixture.items() if key not in {"id", "job_id"}}
            for key in ("started_at", "finished_at"):
                payload[key] = datetime.fromisoformat(payload[key].replace("Z", "+00:00"))
            db.add(ScanResult(job_id=job.id, **payload))
        db.commit()
        results = db.scalars(select(ScanResult)).all()
        assert {result.status for result in results} == {"success", "partial", "timeout"}
        assert all(result.normalized["supported_versions"] is None for result in results)
        partial = next(result for result in results if result.status == "partial")
        evaluation = Evaluation(result_id=partial.id, ruleset_version="fixture-only-0", coverage={"unknown": 1})
        db.add(evaluation)
        db.flush()
        finding = Finding(evaluation_id=evaluation.id, rule_id="demo.supported_versions",
                          status="unknown", severity="info",
                          evidence=[{"result_id": partial.id, "path": "normalized.supported_versions", "value": None}],
                          rule_source={"document": "fixture-only", "version": "0", "section": None},
                          recommendation="Collect enumeration evidence")
        db.add(finding)
        db.commit()
        assert finding.status == "unknown" and evaluation.risk_score is None
        db.add(Evaluation(result_id=partial.id, ruleset_version="fixture-only-0", coverage={}))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    engine.dispose()
