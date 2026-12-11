"""Durable single-job worker; multiple instances coordinate through optimistic locking."""
import json
import logging
import signal
import subprocess
import sys
import threading
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm.exc import StaleDataError

from backend.config import Settings, live_allowed
from backend.database import make_engine, make_session_factory
from backend.models import Domain, Evaluation, Finding, JobEvent, ScanJob, ScanResult, now
from rules.engine import evaluate

log = logging.getLogger(__name__)


def event(db, job):
    db.flush()
    db.add(JobEvent(job_id=job.id, revision=job.revision, status=job.status, error=job.error))


def run_scan(host, config, mode):
    result = subprocess.run([sys.executable, "-m", "scanner.cli"],
                            input=json.dumps({"host": host, "config": config, "mode": mode}),
                            text=True, capture_output=True, timeout=config["timeout_seconds"] + 10, check=True)
    payload = json.loads(result.stdout)
    for field in ("started_at", "finished_at"):
        payload[field] = datetime.fromisoformat(payload[field])
    return payload


def reap_expired(sessions, lease):
    with sessions() as db:
        identifiers = db.scalars(select(ScanJob.id).where(ScanJob.status == "running",
                                 ScanJob.started_at < now() - timedelta(seconds=lease))).all()
    for identifier in identifiers:
        with sessions() as db:
            job = db.get(ScanJob, identifier)
            if job.status != "running" or job.started_at >= now() - timedelta(seconds=lease):
                continue
            job.status, job.finished_at = "failed", now()
            job.error = {"code": "worker_interrupted", "message": "Worker lease expired; tạo job mới để thử lại"}
            try:
                event(db, job)
                db.commit()
            except StaleDataError:
                db.rollback()


def process_one(sessions, mode="demo", scanner=run_scan, *, on_claim_lost=None, allowed=""):
    with sessions() as db:
        job = db.scalar(select(ScanJob).where(ScanJob.status == "queued").order_by(ScanJob.created_at, ScanJob.id).limit(1))
        if job is None:
            return False
        config = dict(job.config)
        mode_missing = "scan_mode" not in config
        queued_mode = config.pop("scan_mode", None)
        host = db.get(Domain, job.domain_id).name
        # Re-check at scan time: the allowlist may have changed while the job waited.
        blocked = mode == "live" and not live_allowed(host, allowed)
        mode_invalid = mode_missing or queued_mode != mode or blocked
        if blocked and not mode_missing and queued_mode == mode:
            job.status, job.finished_at = "failed", now()
            job.error = {"code": "live_not_allowed",
                         "message": "Tên miền nằm ngoài danh sách được phép quét live (LIVE_ALLOWED_DOMAINS)"}
        elif mode_invalid:
            job.status, job.finished_at = "failed", now()
            if mode_missing:
                job.error = {"code": "scan_mode_missing",
                             "message": "Job tạo trước khi ghi chế độ quét; hãy tạo lại job"}
            else:
                job.error = {"code": "scan_mode_mismatch",
                             "message": f"Job tạo ở chế độ {queued_mode}, worker đang chạy {mode}. Hãy tạo lại job."}
        else:
            job.status, job.started_at = "running", now()
        try:
            event(db, job)
            db.commit()
        except StaleDataError:
            db.rollback()
            if on_claim_lost is not None:
                on_claim_lost()
            return False
        if mode_invalid:
            return True
        job_id, revision = job.id, job.revision
    error_code = "worker_error"
    try:
        observation = scanner(host, config, mode)
        with sessions() as db:
            job = db.get(ScanJob, job_id, with_for_update=True)
            if job.status != "running" or job.revision != revision:
                return True
            result = ScanResult(job_id=job.id, **observation)
            db.add(result)
            db.commit()

        error_code = "evaluation_error"
        output = evaluate(result.normalized, result.id, result.finished_at)
        findings = output.pop("findings")
        error_code = "worker_error"
        with sessions() as db:
            job = db.get(ScanJob, job_id)
            if job.status != "running" or job.revision != revision:
                return True
            evaluation = Evaluation(result_id=result.id, **output)
            db.add(evaluation)
            db.flush()
            db.add_all([Finding(evaluation_id=evaluation.id, **finding) for finding in findings])
            job.status = "failed" if result.status in {"timeout", "error"} else "completed"
            job.error = result.error if job.status == "failed" else None
            job.finished_at = now()
            event(db, job)
            db.commit()
    except Exception as exc:
        log.exception("Job processing failed: %s", job_id)
        with sessions() as db:
            job = db.get(ScanJob, job_id)
            if job.status == "running" and job.revision == revision:
                job.status, job.finished_at = "failed", now()
                job.error = {"code": error_code, "message": f"{type(exc).__name__}: xem worker log"}
                try:
                    event(db, job)
                    db.commit()
                except StaleDataError:
                    db.rollback()
    return True


def main():
    logging.basicConfig(level=logging.INFO)
    settings = Settings()
    if settings.scan_mode not in {"demo", "live"}:
        raise SystemExit("SCAN_MODE phải là demo hoặc live")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    engine = make_engine(settings.database_url)
    sessions = make_session_factory(engine)
    log.info("Worker started, mode=%s", settings.scan_mode)
    try:
        while not stop.is_set():
            try:
                reap_expired(sessions, settings.job_lease_seconds)
                if not process_one(sessions, settings.scan_mode, allowed=settings.live_allowed_domains):
                    stop.wait(settings.worker_poll_seconds)
            except Exception:
                log.exception("Worker cycle failed")
                stop.wait(settings.worker_poll_seconds)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
