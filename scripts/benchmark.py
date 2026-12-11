"""Reproducible offline throughput measurement, not a live scanner accuracy claim."""
import argparse
import json
import tempfile
import time
from pathlib import Path

from backend.database import make_engine, make_session_factory
from backend.models import Base, Domain, JobEvent, ScanJob
from backend.worker import process_one
from scanner.demo import scan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.jobs <= 1000:
        raise SystemExit("--jobs must be 1..1000")
    with tempfile.TemporaryDirectory() as directory:
        engine = make_engine(f"sqlite:///{Path(directory) / 'benchmark.db'}")
        Base.metadata.create_all(engine)
        sessions = make_session_factory(engine)
        with sessions() as db:
            for i in range(args.jobs):
                domain = Domain(name=f"demo{i}.example.vn", source="synthetic-benchmark")
                db.add(domain)
                db.flush()
                job = ScanJob(domain_id=domain.id, config={"port": 443, "timeout_seconds": 30, "scan_mode": "demo"})
                db.add(job)
                db.flush()
                db.add(JobEvent(job_id=job.id, revision=1, status="queued"))
            db.commit()
        started = time.perf_counter()
        completed = 0
        while process_one(sessions, "demo", lambda host, config, mode: scan(host, config)):
            completed += 1
        elapsed = time.perf_counter() - started
        print(json.dumps({"mode": "synthetic-demo", "database": "SQLite temporary", "jobs": completed,
                          "seconds": round(elapsed, 3), "jobs_per_second": round(completed / elapsed, 2),
                          "scope": "Worker + persistence + rules; excludes network and subprocess startup"}, indent=2))
        engine.dispose()


if __name__ == "__main__":
    main()
