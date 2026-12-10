"""Persistence contracts shared by the API, worker and historical importer."""
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, JSON, String, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator


class UTCDateTime(TypeDecorator):
    """Keep API timestamps UTC-aware, including the SQLite test adapter."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


def now():
    return datetime.now(timezone.utc)


def new_id():
    return str(uuid4())


class Base(DeclarativeBase):
    pass


class Domain(Base):
    __tablename__ = "domains"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(253), unique=True)
    source: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (CheckConstraint("status IN ('queued','running','completed','failed')"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    domain_id: Mapped[str] = mapped_column(ForeignKey("domains.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    config: Mapped[dict] = mapped_column(JSON)
    error: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revision: Mapped[int] = mapped_column(default=1)
    domain: Mapped[Domain] = relationship(lazy="selectin")
    __mapper_args__ = {"version_id_col": revision}

    @property
    def domain_name(self):
        return self.domain.name if self.domain else None


class JobEvent(Base):
    __tablename__ = "scan_job_events"
    __table_args__ = (UniqueConstraint("job_id", "revision"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    revision: Mapped[int]
    status: Mapped[str] = mapped_column(String(20))
    error: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class ScanResult(Base):
    __tablename__ = "scan_results"
    __table_args__ = (CheckConstraint("status IN ('success','partial','timeout','error')"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    endpoint: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(20))
    tool_name: Mapped[str] = mapped_column(String(100))
    tool_version: Mapped[str] = mapped_column(String(100))
    parameters: Mapped[dict] = mapped_column(JSON)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime] = mapped_column(UTCDateTime())
    raw: Mapped[dict] = mapped_column(JSON)
    normalized: Mapped[dict] = mapped_column(JSON)
    error: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class Evaluation(Base):
    __tablename__ = "evaluations"
    __table_args__ = (UniqueConstraint("result_id", "ruleset_version"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    result_id: Mapped[str] = mapped_column(ForeignKey("scan_results.id"), index=True)
    ruleset_version: Mapped[str] = mapped_column(String(100))
    risk_model_version: Mapped[str | None] = mapped_column(String(100))
    risk_score: Mapped[float | None]
    coverage: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


FINDING_STATUSES = ('pass', 'fail', 'unknown', 'not_applicable', 'not_listed')


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("evaluation_id", "rule_id"),
        CheckConstraint(f"status IN {FINDING_STATUSES}", name="findings_status_check"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    evaluation_id: Mapped[str] = mapped_column(ForeignKey("evaluations.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(20))
    evidence: Mapped[list] = mapped_column(JSON)
    rule_source: Mapped[dict] = mapped_column(JSON)
    recommendation: Mapped[str]
