from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm.exc import StaleDataError

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.main import create_app
from backend.models import ScanJob
from backend.worker import process_one
from scanner import demo


def domain(client, name="example.vn"):
    response = client.post("/api/v1/domains", json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()


def job(client):
    response = client.post("/api/v1/scan-jobs", json={"domain_id": domain(client)["id"]})
    assert response.status_code == 201
    return response.json()


def test_queue_limit_across_api_instances(database_url, monkeypatch):
    monkeypatch.setenv("MAX_QUEUED_JOBS", "1")
    path = "/api/v1/scan-jobs"
    settings = Settings(database_url=database_url)
    with TestClient(create_app(settings)) as first, TestClient(create_app(settings)) as second:
        domain_ids = [domain(first, name)["id"] for name in ("first.vn", "second.vn")]
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(client.post, path, json={"domain_id": domain_id})
                        for client, domain_id in zip((first, second), domain_ids)]
            responses = {response.status_code: response for response in (attempt.result() for attempt in attempts)}
        assert set(responses) == {201, 429}
        assert responses[429].json()["detail"] == "Hàng chờ quét đã đầy. Vui lòng thử lại sau."
        assert len(first.get(path).json()) == 1
        assert process_one(first.app.state.sessions, "demo", lambda host, config, mode: demo.scan(host, config))
        assert second.post(path, json={"domain_id": domain_ids[0]}).status_code == 201


def test_optional_bearer_token(database_url, monkeypatch):
    settings = Settings(database_url=database_url)
    with TestClient(create_app(settings)) as public:
        assert public.get("/api/v1/settings").status_code == 200

    monkeypatch.setenv("API_TOKEN", "test-only")  # read by Settings, like any setting from the config file
    with TestClient(create_app(Settings(database_url=database_url))) as protected:
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic test-only"}):
            response = protected.get("/api/v1/settings", headers=headers)
            assert response.status_code == 401
            assert response.headers["WWW-Authenticate"] == "Bearer"
        assert protected.post("/api/v1/scan-jobs", json={}).status_code == 401
        assert protected.get("/api/v1/settings", headers={"Authorization": "Bearer test-only"}).status_code == 200
        for path in ("/health", "/ready"):
            assert protected.get(path).status_code == 200


@pytest.mark.parametrize(("queued_mode", "worker_mode"), [("demo", "live"), ("live", "demo")])
def test_worker_rejects_jobs_created_in_another_mode(database_url, queued_mode, worker_mode):
    with TestClient(create_app(Settings(database_url=database_url, scan_mode=queued_mode))) as client:
        initial = job(client)
        assert initial["config"] == {"port": 443, "timeout_seconds": 30}
        path = f"/api/v1/scan-jobs/{initial['id']}"

        def unexpected_scan(*args):
            pytest.fail("Worker must not scan when the modes differ")

        assert process_one(client.app.state.sessions, worker_mode, unexpected_scan)
        failed = client.get(path).json()
        assert failed["status"] == "failed" and failed["started_at"] is None and failed["finished_at"]
        assert failed["error"] == {
            "code": "scan_mode_mismatch",
            "message": f"Job tạo ở chế độ {queued_mode}, worker đang chạy {worker_mode}. Hãy tạo lại job.",
        }
        assert [event["status"] for event in client.get(path + "/events").json()] == ["queued", "failed"]
        assert client.get(path + "/results").json() == []


def test_worker_rejects_legacy_job_without_scan_mode(client):
    domain_id = domain(client)["id"]
    with client.app.state.sessions() as db:
        legacy = ScanJob(domain_id=domain_id, config={"port": 443, "timeout_seconds": 30})
        db.add(legacy)
        db.commit()

    def unexpected_scan(*args):
        pytest.fail("Worker must not scan a job without a recorded mode")

    assert process_one(client.app.state.sessions, "demo", unexpected_scan)
    path = f"/api/v1/scan-jobs/{legacy.id}"
    failed = client.get(path).json()
    assert failed["status"] == "failed" and failed["started_at"] is None and failed["finished_at"]
    assert failed["error"] == {
        "code": "scan_mode_missing",
        "message": "Job tạo trước khi ghi chế độ quét; hãy tạo lại job",
    }
    assert client.get(path + "/events").json()[-1]["error"] == failed["error"]
    assert client.get(path + "/results").json() == []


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
    assert client.patch(path + "/status", json={"status": "running", "expected_revision": 1}).status_code == 409
    error = {"code": "timeout", "message": "Tool timed out"}

    def cancel_during_scan(host, config, mode):
        running = client.get(path).json()
        assert running["status"] == "running" and running["started_at"] and running["revision"] == 2
        assert client.patch(path + "/status", json={"status": "failed", "expected_revision": 2}).status_code == 422
        assert client.patch(path + "/status", json={"status": "completed", "expected_revision": 2}).status_code == 409
        body = {"status": "failed", "expected_revision": 1, "error": error}
        assert client.patch(path + "/status", json=body).status_code == 409
        failed = client.patch(path + "/status", json={**body, "expected_revision": 2})
        assert failed.status_code == 200
        assert failed.json()["error"] == error and failed.json()["finished_at"]
        return demo.scan(host, config)

    assert process_one(client.app.state.sessions, "demo", cancel_during_scan)
    assert client.get(path + "/results").json() == []
    assert client.patch(path + "/status", json={"status": "failed", "expected_revision": 3, "error": error}).status_code == 409
    events = client.get(path + "/events").json()
    assert [event["status"] for event in events] == ["queued", "running", "failed"]
    assert [event["revision"] for event in events] == [1, 2, 3]
    assert events[-1]["error"] == error
    assert len(client.get(f'/api/v1/scan-jobs?domain_id={initial["domain_id"]}&status=failed').json()) == 1
    assert client.get("/api/v1/scan-jobs?status=queued").json() == []


def test_completed_and_preflight_failure(client):
    initial = job(client)
    assert process_one(client.app.state.sessions, "demo", lambda host, config, mode: demo.scan(host, config))
    final = client.get(f'/api/v1/scan-jobs/{initial["id"]}').json()
    assert final["status"] == "completed" and final["finished_at"]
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


def test_live_allowlist_matches_domain_and_subdomains():
    from backend.config import live_allowed
    assert live_allowed("any.vn", "")
    assert live_allowed("Www.Example.VN.", " example.vn , other.vn")
    assert not live_allowed("badexample.vn", "example.vn")
    assert not live_allowed("outside.vn", ", ,")  # set but empty fails closed
    assert live_allowed("www.xn--tnmin-hsa0954c.vn", "tênmiền.vn")  # Unicode entry matches stored punycode


def test_live_allowlist_blocks_creation_and_rechecks_in_worker(database_url):
    settings = Settings(database_url=database_url, scan_mode="live", live_allowed_domains="example.vn")
    with TestClient(create_app(settings)) as client:
        outside = domain(client, "outside.vn")["id"]
        assert client.post("/api/v1/scan-jobs", json={"domain_id": outside}).status_code == 403
        queued = job(client)  # example.vn is allowed when the job is created

        def unexpected_scan(*args):
            pytest.fail("Worker must not scan a host outside the live allowlist")

        # The worker's own list no longer includes the host, so it refuses at scan time.
        assert process_one(client.app.state.sessions, "live", unexpected_scan, allowed="other.vn")
        failed = client.get(f"/api/v1/scan-jobs/{queued['id']}").json()
        assert failed["status"] == "failed" and failed["error"]["code"] == "live_not_allowed"
