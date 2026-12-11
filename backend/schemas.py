import ipaddress
from urllib.parse import urlsplit
from datetime import datetime
from typing import Literal
from uuid import UUID

import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def host_from_url(value: str) -> str:
    """Accept a pasted https:// URL or host/path and keep only the host name."""
    value = value.strip()
    if "://" not in value and "/" not in value and value.count(":") != 1:
        return value  # bare name (an IPv6 literal has several colons and is rejected later)
    try:
        parts = urlsplit(value if "://" in value else "//" + value)
        port = parts.port
    except ValueError:
        raise ValueError("Tên miền không hợp lệ") from None
    if parts.scheme not in ("", "http", "https") or "@" in parts.netloc or "[" in parts.netloc or not parts.hostname:
        raise ValueError("Cần tên miền hoặc URL http(s) hợp lệ")
    if port not in (None, 80, 443):
        raise ValueError("URL chỉ được kèm cổng 80 hoặc 443; cổng khác đặt trong cấu hình quét (port)")
    return parts.hostname


def normalize_domain(value: str) -> str:
    value = host_from_url(value)
    try:
        value = idna.uts46_remap(value.strip(), std3_rules=True).removesuffix(".")
        name = idna.encode(value, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError:
        raise ValueError("Tên miền không hợp lệ") from None
    if len(name) > 253 or "." not in name or name.endswith(".") or name.rsplit(".", 1)[1].isdigit():
        raise ValueError("Cần tên miền đầy đủ, không phải URL/IP/localhost")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    raise ValueError("Không nhận địa chỉ IP")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class DomainCreate(Input):
    name: str = Field(min_length=1, max_length=1024)
    source: str = Field(default="manual", min_length=1, max_length=200)
    _normalize = field_validator("name")(normalize_domain)


class DomainImport(Input):
    domains: list[str] = Field(min_length=1, max_length=1000)
    source: str = Field(default="import", min_length=1, max_length=200)


class DomainRead(Output):
    id: UUID
    name: str
    source: str
    created_at: datetime


class ImportRejected(Output):
    index: int
    value: str
    reason: str


class ImportRead(Output):
    created: list[DomainRead]
    duplicates: list[str]
    rejected: list[ImportRejected]


class ScanConfig(Input):
    port: int = Field(default=443, ge=1, le=65535)
    timeout_seconds: int = Field(default=30, ge=1, le=120)


class JobCreate(Input):
    domain_id: UUID
    config: ScanConfig = Field(default_factory=ScanConfig)


class JobError(Input):
    code: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=2000)


JobStatus = Literal["queued", "running", "completed", "failed"]


class JobTransition(Input):
    status: Literal["running", "completed", "failed"]
    expected_revision: int = Field(ge=1)
    error: JobError | None = None

    @model_validator(mode="after")
    def error_matches_status(self):
        if (self.status == "failed") != (self.error is not None):
            raise ValueError("Chỉ trạng thái failed cần và được chứa error")
        return self


class JobRead(Output):
    id: UUID
    domain_id: UUID
    domain_name: str | None = None
    status: JobStatus
    config: ScanConfig
    error: JobError | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    revision: int

    @field_validator("config", mode="before")
    @classmethod
    def omit_scan_mode(cls, value):
        if isinstance(value, dict) and "scan_mode" in value:
            return {key: item for key, item in value.items() if key != "scan_mode"}
        return value


class EventRead(Output):
    id: UUID
    job_id: UUID
    status: JobStatus
    revision: int
    error: JobError | None
    occurred_at: datetime


class FindingRead(Output):
    id: UUID
    rule_id: str
    status: Literal["pass", "fail", "unknown", "not_applicable", "not_listed"]
    severity: str
    evidence: list
    rule_source: dict
    recommendation: str


class EvaluationRead(Output):
    id: UUID
    result_id: UUID
    ruleset_version: str
    risk_model_version: str | None
    risk_score: float | None
    coverage: dict
    created_at: datetime
    findings: list[FindingRead]


class ResultRead(Output):
    id: UUID
    job_id: UUID
    endpoint: dict
    status: str
    tool_name: str
    tool_version: str
    parameters: dict
    started_at: datetime
    finished_at: datetime
    raw: dict
    normalized: dict
    error: dict | None
    evaluations: list[EvaluationRead]
