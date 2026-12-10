from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm.exc import StaleDataError

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.main import create_app
from backend.models import ScanJob


def domain(client, name="example.vn"):
    response = client.post("/api/v1/domains", json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


def job(client):
    response = client.post("/api/v1/scan-jobs", json={"domain_id": domain(client)["id"]})
    assert response.status_code == 201
    return response.json()


def test_normalization_duplicates_import(client):
    first = domain(client, " ExAmPle.VN. ")
    assert first["name"] == "example.vn"
    assert client.post("/api/v1/domains", json={"name": "example.vn"}).status_code == 409
    assert client.post("/api/v1/domains", json={"name": "ＥＸＡＭＰＬＥ。ＶＮ。"}).status_code == 409
    response = client.post("/api/v1/domains/import", json={
        "domains": ["example.vn", "MỚI.vn", "mới.vn", "ftp://bad.vn", "127.0.0.1"],
        "source": "fixture",
    })
    assert response.status_code == 200
    data = response.json()
    assert len(data["created"]) == 1
    assert data["created"][0]["name"].startswith("xn--")
    assert len(data["duplicates"]) == 2
    assert [item["index"] for item in data["rejected"]] == [3, 4]
    assert len(client.get("/api/v1/domains").json()) == 2
    assert len(client.get("/api/v1/domains?limit=1&offset=1").json()) == 1
    assert client.get(f'/api/v1/domains/{first["id"]}').json() == first


@pytest.mark.parametrize("name", ["", "localhost", "a..vn", "a.vn..", "ftp://a.vn/path", "a.vn:8443", "*.vn", "-a.vn", "a.123", "::1", "a b.vn", "a" * 64 + ".vn"])
def test_invalid_domains(client, name):
    assert client.post("/api/v1/domains", json={"name": name}).status_code == 422


def test_input_bounds(client):
    assert client.post("/api/v1/domains/import", json={"domains": []}).status_code == 422
    assert client.post("/api/v1/domains/import", json={"domains": ["a.vn"] * 1001}).status_code == 422
    assert client.post("/api/v1/domains", json={"name": "a.vn", "extra": True}).status_code == 422
    assert client.get("/api/v1/domains?limit=0").status_code == 422
    assert client.get("/api/v1/scan-jobs?status=bogus").status_code == 422
    assert client.get("/api/v1/domains/bad-id").status_code == 422
    assert client.get(f"/api/v1/domains/{uuid4()}").status_code == 404
    assert client.post("/api/v1/scan-jobs", json={"domain_id": str(uuid4())}).status_code == 404
    identifier = domain(client)["id"]
    assert client.post("/api/v1/scan-jobs", json={"domain_id": identifier, "config": {"port": 0}}).status_code == 422


def test_job_history_failure_and_conflict(client):
    initial = job(client)
    identifier = initial["id"]
    path = f"/api/v1/scan-jobs/{identifier}"
    assert initial["status"] == "queued" and initial["revision"] == 1
    assert initial["error"] is None and initial["started_at"] is None
    assert client.patch(path + "/status", json={"status": "completed", "expected_revision": 1}).status_code == 409
    running = client.patch(path + "/status", json={"status": "running", "expected_revision": 1})
    assert running.status_code == 200
    assert running.json()["started_at"] and running.json()["revision"] == 2
    assert client.patch(path + "/status", json={"status": "failed", "expected_revision": 2}).status_code == 422
    assert client.patch(path + "/status", json={"status": "completed", "expected_revision": 1}).status_code == 409
    error = {"code": "timeout", "message": "Tool timed out"}
    failed = client.patch(path + "/status", json={"status": "failed", "expected_revision": 2, "error": error})
    assert failed.status_code == 200
    assert failed.json()["error"] == error and failed.json()["finished_at"]
    assert client.patch(path + "/status", json={"status": "running", "expected_revision": 3}).status_code == 409
    events = client.get(path + "/events").json()
    assert [event["status"] for event in events] == ["queued", "running", "failed"]
    assert [event["revision"] for event in events] == [1, 2, 3]
    assert events[-1]["error"] == error
    assert len(client.get(f'/api/v1/scan-jobs?domain_id={initial["domain_id"]}&status=failed').json()) == 1
    assert client.get("/api/v1/scan-jobs?status=queued").json() == []


def test_completed_and_preflight_failure(client):
    initial = job(client)
    path = f'/api/v1/scan-jobs/{initial["id"]}/status'
    assert client.patch(path, json={"status": "running", "expected_revision": 1}).status_code == 200
    final = client.patch(path, json={"status": "completed", "expected_revision": 2})
    assert final.status_code == 200 and final.json()["finished_at"]
    other = client.post("/api/v1/scan-jobs", json={"domain_id": initial["domain_id"]}).json()
    final = client.patch(f'/api/v1/scan-jobs/{other["id"]}/status', json={
        "status": "failed", "expected_revision": 1, "error": {"code": "preflight", "message": "Blocked target"},
    })
    assert final.status_code == 200 and final.json()["started_at"] is None
    assert client.get(f"/api/v1/scan-jobs/{uuid4()}/events").status_code == 404


def test_persistence_across_app_restart(client, database_url):
    initial = job(client)
    with TestClient(create_app(Settings(database_url=database_url))) as restarted:
        assert restarted.get(f'/api/v1/scan-jobs/{initial["id"]}').json() == initial
        assert len(restarted.get(f'/api/v1/scan-jobs/{initial["id"]}/events').json()) == 1
        assert restarted.get("/health").status_code == 200
        assert restarted.get("/ready").status_code == 200


def test_optimistic_lock_prevents_lost_update(client, database_url):
    initial = job(client)
    engine = make_engine(database_url)
    sessions = make_session_factory(engine)
    with sessions() as a, sessions() as b:
        first = a.get(ScanJob, initial["id"])
        second = b.get(ScanJob, initial["id"])
        first.status = "running"
        a.commit()
        second.status = "failed"
        with pytest.raises(StaleDataError):
            b.commit()
        b.rollback()
    engine.dispose()


def test_uninitialized_database_is_not_ready(tmp_path):
    with TestClient(create_app(Settings(database_url=f"sqlite:///{tmp_path / 'empty.db'}"))) as app:
        assert app.get("/health").status_code == 200
        response = app.get("/ready")
        assert response.status_code == 503
        assert response.json() == {"detail": "CSDL chưa sẵn sàng"}


def test_openapi(client):
    schema = client.get("/openapi.json").json()
    assert "/api/v1/domains/import" in schema["paths"]
    assert "expected_revision" in schema["components"]["schemas"]["JobTransition"]["required"]


def test_normalize_domain_accepts_pasted_urls():
    import pytest
    from backend.schemas import normalize_domain

    assert normalize_domain("https://truong.example.vn/") == "truong.example.vn"
    assert normalize_domain("HTTPS://Truong.Example.vn:443/path?q=1#x") == "truong.example.vn"
    assert normalize_domain("truong.example.vn/gioi-thieu") == "truong.example.vn"
    assert normalize_domain("truong.example.vn.") == "truong.example.vn"
    assert normalize_domain("truong.example.vn:443") == "truong.example.vn"
    for bad in ("ftp://truong.example.vn/", "https://user@truong.example.vn/", "https://truong.example.vn:8443/",
                "https://127.0.0.1/", "https:///", "https://@truong.example.vn/", "https://:@truong.example.vn/",
                "https://[v1.example]/", "https://[2001:db8::1]/"):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_jobs_carry_domain_name_and_newest_first(client):
    first = domain(client, "a-first.vn")
    second = domain(client, "b-second.vn")
    one = client.post("/api/v1/scan-jobs", json={"domain_id": first["id"]}).json()
    two = client.post("/api/v1/scan-jobs", json={"domain_id": second["id"]}).json()
    assert one["domain_name"] == "a-first.vn"
    listed = client.get("/api/v1/scan-jobs?newest_first=true").json()
    assert [job["id"] for job in listed[:2]] == [two["id"], one["id"]]
    assert listed[0]["domain_name"] == "b-second.vn"
    assert client.get("/api/v1/scan-jobs").json()[0]["id"] == one["id"]
