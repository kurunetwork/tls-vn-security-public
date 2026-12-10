from scripts import benchmark_workers


def test_sqlite_two_workers_verify_every_job(tmp_path, capsys):
    url = f"sqlite:///{tmp_path / 'benchmark.db'}"
    row = benchmark_workers.run_benchmark(url, worker_count=2, job_count=20, delay=0.01)
    assert row["workers"] == 2
    assert row["jobs"] == 20  # run_benchmark requires exactly one result and evaluation for each job.
    assert 0 < row["p50"] <= row["p95"]
    assert row["claims_lost"] >= 0
    benchmark_workers.print_table([row])
    assert "| 2 | 20 |" in capsys.readouterr().out


def test_benchmark_skips_without_test_database_url(monkeypatch, capsys):
    monkeypatch.delenv("TEST_DATABASE_URL", raising=False)
    assert benchmark_workers.main([]) == 0
    assert "chưa đặt TEST_DATABASE_URL" in capsys.readouterr().out
