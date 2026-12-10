from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from scripts import queue_batch


def use_client(monkeypatch, client):
    def request(api, path, body=None):
        assert urlsplit(api).hostname == "127.0.0.1"
        response = client.get(path) if body is None else client.post(path, json=body)
        response.raise_for_status()
        return response.json()

    monkeypatch.setattr(queue_batch, "api_request", request)
    return request


def test_dry_run_counts_without_writes(client, monkeypatch, tmp_path, capsys):
    use_client(monkeypatch, client)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# comment\n\na.example\na.example\nhttps://b.example/path\n", encoding="utf-8")

    assert queue_batch.main(["--hosts", str(hosts), "--limit", "2", "--dry-run"]) == 0

    output = capsys.readouterr().out
    assert "dòng đã chọn 2, lô dự kiến 1, dòng trùng nguyên văn 1" in output
    assert client.get("/api/v1/summary").json()["domains"] == 0
    assert client.get(queue_batch.JOBS).json() == []
    assert list(tmp_path.glob(".queue-batch-*.state")) == []


def test_resume_after_partial_queue_even_if_first_job_finished(client, monkeypatch, tmp_path, capsys):
    request = use_client(monkeypatch, client)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("https://a.example/path\na.example\nb.example\nbad host\n", encoding="utf-8")
    flags = ["--hosts", str(hosts), "--source", "fixture", "--port", "8443", "--timeout", "20"]
    attempts = 0

    def interrupt(api, path, body=None):
        nonlocal attempts
        if path == queue_batch.JOBS and body is not None:
            attempts += 1
            if attempts == 2:
                raise RuntimeError("simulated interruption")
        return request(api, path, body)

    monkeypatch.setattr(queue_batch, "api_request", interrupt)
    assert queue_batch.main(flags) == 1
    first, = client.get(queue_batch.JOBS).json()
    job_path = f"{queue_batch.JOBS}/{first['id']}/status"
    assert client.patch(job_path, json={"status": "running", "expected_revision": 1}).status_code == 200
    assert client.patch(job_path, json={"status": "completed", "expected_revision": 2}).status_code == 200

    monkeypatch.setattr(queue_batch, "api_request", request)
    assert queue_batch.main(flags) == 0
    output = capsys.readouterr().out
    assert "Từ chối mục 4 'bad host'" in output
    assert "đã nhập 0, trùng 3, từ chối 1, đã xếp hàng 1, bỏ qua 1" in output
    assert queue_batch.main(flags) == 0
    jobs = client.get(queue_batch.JOBS).json()
    assert [(job["domain_name"], job["status"]) for job in jobs] == [
        ("a.example", "completed"), ("b.example", "queued"),
    ]
    assert all(job["config"] == {"port": 8443, "timeout_seconds": 20} for job in jobs)


def test_live_queue_requires_yes_for_more_than_100_jobs(database_url, monkeypatch, tmp_path, capsys):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("\n".join(f"host-{index}.example" for index in range(101)), encoding="utf-8")
    with TestClient(create_app(Settings(database_url=database_url, scan_mode="live"))) as client:
        use_client(monkeypatch, client)
        assert queue_batch.main(["--hosts", str(hosts)]) == 2
        assert "--yes" in capsys.readouterr().err
        assert client.get(queue_batch.JOBS).json() == []
        assert client.get("/api/v1/summary").json()["domains"] == 101


def test_import_chunks_and_offsets_rejection_numbers(client, monkeypatch, tmp_path, capsys):
    request = use_client(monkeypatch, client)
    sizes = []

    def count_chunks(api, path, body=None):
        if path == queue_batch.DOMAINS + "/import":
            sizes.append(len(body["domains"]))
        return request(api, path, body)

    monkeypatch.setattr(queue_batch, "api_request", count_chunks)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("a.example\n" * 1000 + "bad host\n", encoding="utf-8")
    assert queue_batch.main(["--hosts", str(hosts)]) == 0
    assert sizes == [1000, 1]
    assert "Từ chối mục 1001" in capsys.readouterr().out
    assert len(client.get(queue_batch.JOBS).json()) == 1


@pytest.mark.parametrize("url", ["http://localhost:8000", "https://example.com",
                                  "http://proxy@127.0.0.1:8000"])
def test_rejects_non_loopback_api(url):
    with pytest.raises(SystemExit, match="2"):
        queue_batch.main(["--hosts", "hosts.txt", "--api", url])
