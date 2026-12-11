"""Measure worker throughput with an offline scanner and an isolated test DB."""

import argparse
import math
import multiprocessing
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from uuid import uuid4

from sqlalchemy import func, inspect, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.database import make_engine, make_session_factory
from backend.models import Base, Domain, Evaluation, JobEvent, ScanJob, ScanResult, now
from backend.worker import process_one
from scanner.demo import scan as demo_scan


def fake_scan(host, config, mode, *, delay):
    started = now()
    time.sleep(delay)
    return {**demo_scan(host, config), "started_at": started}


def benchmark_engine(url, schema=None):
    engine = make_engine(url)
    if schema is not None:
        engine.update_execution_options(schema_translate_map={None: schema})
    return engine


@contextmanager
def benchmark_database(url):
    url = make_url(url)
    dialect = url.get_backend_name()
    if dialect == "postgresql":
        if url.host != "127.0.0.1" or url.query.keys() - {"sslmode", "connect_timeout"}:
            raise ValueError("PostgreSQL phải dùng 127.0.0.1 và không ghi đè địa chỉ trong query")
        url = url.update_query_dict({"hostaddr": "127.0.0.1",
                                     "connect_timeout": url.query.get("connect_timeout", "5")})
    elif dialect != "sqlite" or not url.database or url.database == ":memory:" or url.query:
        raise ValueError("Cần PostgreSQL cục bộ hoặc SQLite dạng tệp")

    schema = f"bench_{uuid4().hex}" if dialect == "postgresql" else None
    engine = benchmark_engine(url, schema)
    try:
        if schema is not None:
            with engine.begin() as connection:
                connection.execute(CreateSchema(schema))
        elif inspect(engine).get_table_names() or inspect(engine).get_view_names():
            raise ValueError("SQLite benchmark cần tệp trống để cô lập hàng đợi")
        try:
            Base.metadata.create_all(engine)
            yield url, engine, schema
        finally:
            Base.metadata.drop_all(engine)
            if schema is not None:
                with engine.begin() as connection:
                    connection.execute(DropSchema(schema))
    finally:
        engine.dispose()


def seed_jobs(sessions, job_count):
    with sessions.begin() as db:
        jobs = [
            ScanJob(domain=Domain(name=f"benchmark-{index}.example", source="worker-benchmark"),
                    config={"port": 443, "timeout_seconds": 30, "scan_mode": "demo"})
            for index in range(job_count)
        ]
        db.add_all(jobs)
        db.flush()
        db.add_all(JobEvent(job_id=job.id, revision=job.revision, status=job.status,
                            occurred_at=job.created_at) for job in jobs)


def work(url, schema, delay, claim_losses, index):
    engine = benchmark_engine(url, schema)
    sessions = make_session_factory(engine)
    scanner = partial(fake_scan, delay=delay)

    def claim_lost():
        claim_losses[index] += 1

    queued = select(ScanJob.id).where(ScanJob.status == "queued").limit(1)
    try:
        while True:
            if not process_one(sessions, scanner=scanner, on_claim_lost=claim_lost):
                # False can also mean that another worker claimed the selected job.
                with sessions() as db:
                    if db.scalar(queued) is None:
                        return
    finally:
        engine.dispose()


def run_workers(url, schema, worker_count, delay):
    context = multiprocessing.get_context("spawn")
    claim_losses = context.Array("Q", worker_count, lock=False)
    processes = []
    started = time.perf_counter()
    try:
        for index in range(worker_count):
            process = context.Process(target=work, args=(url, schema, delay, claim_losses, index))
            process.start()
            processes.append(process)
        for process in processes:
            process.join()
        if any(process.exitcode != 0 for process in processes):
            raise RuntimeError("Có tiến trình worker thoát với lỗi")
        return time.perf_counter() - started, sum(claim_losses)
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join()
            process.close()


def verified_durations(sessions, job_count):
    query = (
        select(ScanJob, func.count(ScanResult.id.distinct()), func.count(Evaluation.id))
        .outerjoin(ScanResult, ScanResult.job_id == ScanJob.id)
        .outerjoin(Evaluation, Evaluation.result_id == ScanResult.id)
        .group_by(ScanJob.id)
    )
    with sessions() as db:
        rows = db.execute(query).all()
        if len(rows) != job_count:
            raise RuntimeError(f"Cần {job_count} job, tìm thấy {len(rows)}")
        durations = []
        for job, results, evaluations in rows:
            if (job.status != "completed" or job.started_at is None or job.finished_at is None
                    or results != 1 or evaluations != 1):
                raise RuntimeError(f"Job {job.id} — {job.status}, {results} kết quả, {evaluations} đánh giá")
            durations.append((job.finished_at - job.started_at).total_seconds())
    return sorted(durations)


def run_benchmark(database_url, worker_count, job_count, delay):
    with benchmark_database(database_url) as (url, engine, schema):
        sessions = make_session_factory(engine)
        seed_jobs(sessions, job_count)
        elapsed, lost = run_workers(url, schema, worker_count, delay)
        durations = verified_durations(sessions, job_count)
        return {"workers": worker_count, "jobs": job_count, "seconds": elapsed, "jobs_per_second": job_count / elapsed,
                "p50": durations[math.ceil(0.50 * job_count) - 1],
                "p95": durations[math.ceil(0.95 * job_count) - 1], "claims_lost": lost}


def print_table(rows):
    print("| Worker | Job xác minh | Thời gian (s) | Job/s | p50 (s) | p95 (s) | Lượt giành job thất bại |")
    print("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in rows:
        print("| {workers} | {jobs} | {seconds:.3f} | {jobs_per_second:.2f} | "
              "{p50:.3f} | {p95:.3f} | {claims_lost} |".format(**row))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4])
    parser.add_argument("--jobs", type=int, default=200)
    parser.add_argument("--sleep", type=float, default=0.5, help="Số giây mô phỏng cho mỗi job")
    parser.add_argument("--sqlite", action="store_true", help="Dùng tệp SQLite tạm thay cho TEST_DATABASE_URL")
    args = parser.parse_args(argv)
    if min(args.workers) < 1 or args.jobs < 1 or not math.isfinite(args.sleep) or args.sleep < 0:
        parser.error("Cần số worker và job dương, cùng thời gian ngủ hữu hạn và không âm")
    url = os.environ.get("TEST_DATABASE_URL")
    if not args.sqlite and not url:
        print("Bỏ qua benchmark vì chưa đặt TEST_DATABASE_URL. Dùng --sqlite để chạy với SQLite tạm.")
        return 0

    try:
        with tempfile.TemporaryDirectory(prefix="benchmark-workers-") as directory:
            if args.sqlite:
                url = f"sqlite:///{Path(directory) / 'benchmark.db'}"
            dialect = make_url(url).get_backend_name()
            if dialect == "sqlite":
                print("SQLite tuần tự hóa ghi. Số liệu không đại diện cho xử lý đồng thời trên PostgreSQL.", flush=True)
            print(f"CSDL {dialect}, scanner giả ngủ {args.sleep:g} s/job, không kết nối đích TLS.", flush=True)
            rows = []
            for workers in args.workers:
                print(f"Đang đo {workers} worker với {args.jobs} job", file=sys.stderr, flush=True)
                rows.append(run_benchmark(url, workers, args.jobs, args.sleep))
            print_table(rows)
            print("Thời gian toàn lượt gồm khởi động worker. p50/p95 tính từ lúc nhận job đến lúc hoàn thành.")
    except SQLAlchemyError as exc:
        print(f"Lỗi CSDL benchmark ({type(exc).__name__})", file=sys.stderr)
        return 1
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Lỗi benchmark — {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
