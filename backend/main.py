from contextlib import asynccontextmanager
from hmac import compare_digest
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pathlib import Path
from sqlalchemy import select, text, func
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, load_only
from sqlalchemy.orm.exc import StaleDataError

from backend.config import Settings, live_allowed
from backend.database import make_engine, make_session_factory
from backend.models import Domain, JobEvent, ScanJob, ScanResult, Evaluation, Finding, now
from backend.results import job_report, result_payload
from backend.statistics import risk_percentile, statistics_payload
from reports.export import csv_assessments, csv_report, html_report
from backend.schemas import (
    DomainCreate, DomainImport, DomainRead, EventRead, ImportRead,
    JobCreate, JobRead, JobStatus, JobTransition, ResultRead, normalize_domain,
)
from rules.engine import rule_catalog


def get_session(request: Request):
    with request.app.state.sessions() as session:
        yield session


DB = Annotated[Session, Depends(get_session)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]
MinRisk = Annotated[int | None, Query(ge=0)]
AssessmentMode = Literal["demo", "live", "baseline"]
StatisticsMode = Literal["live", "baseline"]
ASSESSMENT_EXPORT_LIMIT = 10_000


def assessment_query(min_risk, mode, all_versions=False, q=None, failed_rule=None):
    query = (select(Evaluation, ScanResult, Domain.name).join(ScanResult, Evaluation.result_id == ScanResult.id)
             .join(ScanJob, ScanResult.job_id == ScanJob.id).join(Domain, ScanJob.domain_id == Domain.id))
    if not all_versions:
        ranked = select(Evaluation.id, func.row_number().over(
            partition_by=Evaluation.result_id,
            order_by=(Evaluation.created_at.desc(), Evaluation.id.desc()),
        ).label("position")).subquery()
        query = query.join(ranked, ranked.c.id == Evaluation.id).where(ranked.c.position == 1)
    if min_risk is not None:
        query = query.where(Evaluation.risk_score >= min_risk)
    if mode is not None:
        query = query.where(func.coalesce(ScanResult.parameters["mode"].as_string(), "live") == mode)
    q = (q or "").strip()
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Domain.name.ilike(f"%{escaped}%", escape="\\"))
    if failed_rule is not None:
        failed = select(Finding.id).where(
            Finding.evaluation_id == Evaluation.id, Finding.rule_id == failed_rule, Finding.status == "fail",
        )
        query = query.where(failed.exists())
    return query.order_by(Evaluation.created_at.desc(), Evaluation.id.desc())


def require_job(session, job_id):
    job = session.get(ScanJob, str(job_id))
    if job is None:
        raise HTTPException(404, "Không tìm thấy tác vụ")
    return job


def create_app(settings: Settings | None = None):
    settings = settings or Settings()
    api_token = settings.api_token.encode("utf-8")

    def require_token(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))],
    ):
        if credentials is None or not compare_digest(credentials.credentials.encode("utf-8"), api_token):
            raise HTTPException(401, "Cần mã xác thực Bearer hợp lệ", headers={"WWW-Authenticate": "Bearer"})

    api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_token)] if api_token else [])

    @asynccontextmanager
    async def lifespan(app):
        engine = make_engine(settings.database_url)
        app.state.sessions = make_session_factory(engine)
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(title="TLS VN Security API", version="0.2.0", lifespan=lifespan)

    @app.exception_handler(SQLAlchemyError)
    async def database_error(request, exc):
        return JSONResponse(status_code=503, content={"detail": "CSDL chưa sẵn sàng"})

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @api.get("/settings")
    def public_settings():
        return {"scan_mode": settings.scan_mode, "prototype": True, "full_compliance": "not_assessed"}

    @api.get("/rules")
    def list_rules():
        return rule_catalog()

    @api.get("/summary")
    def summary(db: DB):
        return {"domains": db.scalar(select(func.count()).select_from(Domain)),
                "jobs": dict(db.execute(select(ScanJob.status, func.count()).group_by(ScanJob.status)).all()),
                "results": db.scalar(select(func.count()).select_from(ScanResult)),
                "findings": dict(db.execute(select(Finding.status, func.count()).group_by(Finding.status)).all())}

    @api.get("/statistics")
    def statistics(db: DB, mode: StatisticsMode = "live"):
        return statistics_payload(db, mode)

    @api.get("/statistics/percentile")
    def statistics_percentile(db: DB, risk_score: Annotated[float, Query(ge=0, allow_inf_nan=False)],
                              mode: StatisticsMode = "baseline", result_id: str | None = None,
                              evaluation_id: str | None = None):
        return risk_percentile(db, mode, risk_score, result_id, evaluation_id)

    @api.get("/assessments")
    def assessments(db: DB, min_risk: MinRisk = None, mode: AssessmentMode | None = None,
                    limit: Limit = 50, offset: Offset = 0, all_versions: bool = False,
                    q: str | None = None, failed_rule: str | None = None):
        rows = db.execute(assessment_query(min_risk, mode, all_versions, q, failed_rule).limit(limit).offset(offset))
        return [{"domain": name, "job_id": result.job_id, "result_id": result.id,
                 "mode": result.parameters.get("mode", "live"), "observed_at": result.finished_at,
                 "risk_score": evaluation.risk_score, "coverage": evaluation.coverage,
                 "ruleset_version": evaluation.ruleset_version} for evaluation, result, name in rows]

    @api.get("/assessments/export")
    def export_assessments(db: DB, format: Literal["csv"] = "csv", min_risk: MinRisk = None,
                           mode: AssessmentMode | None = None, all_versions: bool = False,
                           q: str | None = None, failed_rule: str | None = None):
        query = assessment_query(min_risk, mode, all_versions, q, failed_rule).options(load_only(
            ScanResult.job_id, ScanResult.parameters, ScanResult.finished_at, ScanResult.normalized, ScanResult.endpoint,
        ))
        rows = db.execute(query.limit(ASSESSMENT_EXPORT_LIMIT + 1)).all()
        truncated = len(rows) > ASSESSMENT_EXPORT_LIMIT
        rows = rows[:ASSESSMENT_EXPORT_LIMIT]
        ids = [evaluation.id for evaluation, _, _ in rows]
        findings = {}
        finding_query = (
            select(Finding.evaluation_id, Finding.rule_id, Finding.status)
            .where(Finding.status.in_(("fail", "unknown")))
            .order_by(Finding.rule_id)
        )
        for start in range(0, len(ids), 500):
            batch = finding_query.where(Finding.evaluation_id.in_(ids[start:start + 500]))
            for evaluation_id, rule_id, status in db.execute(batch):
                findings.setdefault(evaluation_id, []).append((rule_id, status))
        headers = {"Content-Disposition": f'attachment; filename="tls-assessments.{format}"'}
        if truncated:
            headers["X-Truncated"] = "true"
        return Response(content=csv_assessments(rows, findings, truncated=truncated), media_type="text/csv",
                        headers=headers)

    @app.get("/ready")
    def ready(db: DB):
        # Also detects an uninitialized database, rather than only checking connectivity.
        db.execute(select(Domain.id).limit(1))
        db.execute(text("SELECT 1"))
        return {"status": "ready"}

    @api.post("/domains", response_model=DomainRead, status_code=201)
    def add_domain(body: DomainCreate, db: DB):
        domain = Domain(**body.model_dump())
        db.add(domain)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Tên miền đã tồn tại") from None
        return domain

    @api.post("/domains/import", response_model=ImportRead)
    def import_domains(body: DomainImport, db: DB):
        created, duplicates, rejected = [], [], []
        for index, value in enumerate(body.domains):
            try:
                name = normalize_domain(value)
            except ValueError as exc:
                rejected.append({"index": index, "value": value, "reason": str(exc)})
                continue
            domain = Domain(name=name, source=body.source)
            try:
                with db.begin_nested():
                    db.add(domain)
                    db.flush()
            except IntegrityError:
                duplicates.append(name)
            else:
                created.append(domain)
        db.commit()
        return {"created": created, "duplicates": duplicates, "rejected": rejected}

    @api.get("/domains", response_model=list[DomainRead])
    def list_domains(db: DB, limit: Limit = 50, offset: Offset = 0):
        return db.scalars(select(Domain).order_by(Domain.created_at, Domain.id).offset(offset).limit(limit)).all()

    @api.get("/domains/{domain_id}", response_model=DomainRead)
    def get_domain(domain_id: UUID, db: DB):
        domain = db.get(Domain, str(domain_id))
        if domain is None:
            raise HTTPException(404, "Không tìm thấy tên miền")
        return domain

    @api.post("/scan-jobs", response_model=JobRead, status_code=201)
    def create_job(body: JobCreate, db: DB):
        # Hold the admission lock across the count and insert, including across API processes.
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(86720, 1)"))
        elif dialect == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))
        domain = db.get(Domain, str(body.domain_id))
        if domain is None:
            raise HTTPException(404, "Không tìm thấy tên miền")
        if settings.scan_mode == "live" and not live_allowed(domain.name, settings.live_allowed_domains):
            raise HTTPException(403, "Tên miền nằm ngoài danh sách được phép quét live (LIVE_ALLOWED_DOMAINS)")
        queued = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == "queued"))
        if queued >= settings.max_queued_jobs:
            raise HTTPException(429, "Hàng chờ quét đã đầy. Vui lòng thử lại sau.")
        job = ScanJob(domain_id=str(body.domain_id), config={**body.config.model_dump(), "scan_mode": settings.scan_mode})
        db.add(job)
        db.flush()
        db.add(JobEvent(job_id=job.id, revision=job.revision, status="queued", occurred_at=job.created_at))
        db.commit()
        return job

    @api.get("/scan-jobs", response_model=list[JobRead])
    def list_jobs(db: DB, domain_id: UUID | None = None, status: JobStatus | None = None,
                  limit: Limit = 50, offset: Offset = 0, newest_first: bool = False):
        query = select(ScanJob)
        if domain_id is not None:
            query = query.where(ScanJob.domain_id == str(domain_id))
        if status is not None:
            query = query.where(ScanJob.status == status)
        order = (ScanJob.created_at.desc(), ScanJob.id.desc()) if newest_first else (ScanJob.created_at, ScanJob.id)
        return db.scalars(query.order_by(*order).offset(offset).limit(limit)).all()

    @api.get("/scan-jobs/{job_id}", response_model=JobRead)
    def get_job(job_id: UUID, db: DB):
        return require_job(db, job_id)

    @api.get("/scan-jobs/{job_id}/events", response_model=list[EventRead])
    def get_events(job_id: UUID, db: DB):
        require_job(db, job_id)
        return db.scalars(select(JobEvent).where(JobEvent.job_id == str(job_id)).order_by(JobEvent.revision)).all()

    @api.patch("/scan-jobs/{job_id}/status", response_model=JobRead)
    def transition_job(job_id: UUID, body: JobTransition, db: DB):
        job = require_job(db, job_id)
        if job.revision != body.expected_revision or job.status not in {"queued", "running"} or body.status != "failed":
            raise HTTPException(409, "Trạng thái hoặc revision không còn phù hợp")
        job.status = body.status
        job.error = body.error.model_dump() if body.error else None
        timestamp = now()
        job.finished_at = timestamp
        try:
            db.flush()  # Versioned UPDATE detects competing worker transitions.
            db.add(JobEvent(job_id=job.id, revision=job.revision, status=job.status,
                            error=job.error, occurred_at=timestamp))
            db.commit()
        except StaleDataError:
            db.rollback()
            raise HTTPException(409, "Tác vụ vừa được cập nhật bởi tiến trình khác") from None
        return job

    @api.get("/scan-jobs/{job_id}/results", response_model=list[ResultRead])
    def get_results(job_id: UUID, db: DB):
        require_job(db, job_id)
        return [result_payload(db, item) for item in db.scalars(select(ScanResult).where(
            ScanResult.job_id == str(job_id)).order_by(ScanResult.started_at, ScanResult.id))]

    @api.get("/scan-jobs/{job_id}/report")
    def report(job_id: UUID, db: DB, format: Annotated[str, Query(pattern="^(json|html|csv)$")] = "json"):
        payload = job_report(db, require_job(db, job_id))
        if format == "json":
            return payload
        export = html_report(payload) if format == "html" else csv_report(payload)
        return Response(content=export, media_type="text/html" if format == "html" else "text/csv",
                        headers={"Content-Disposition": f'attachment; filename="tls-{job_id}.{format}"'})

    @api.get("/templates/{server}")
    def config_template(server: str):
        if server not in {"nginx", "apache"}:
            raise HTTPException(404, "Chỉ có mẫu nginx/apache")
        path = Path(__file__).resolve().parent.parent / "reports" / "templates" / f"{server}.conf"
        return Response(path.read_text(encoding="utf-8"), media_type="text/plain",
                        headers={"Content-Disposition": f'attachment; filename="{server}-example.conf"'})

    app.include_router(api)
    return app


app = create_app()
