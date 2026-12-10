"""Import historical files from tls-vn-assessment without pretending they are live scans."""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.models import Domain, Evaluation, Finding, JobEvent, ScanJob, ScanResult, now
from backend.schemas import DomainCreate
from rules.engine import evaluate


def json_stream(text):
    """httpx -json output: objects one after another, pretty-printed or one per line."""
    decoder, records, index = json.JSONDecoder(), [], 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            return records
        record, index = decoder.raw_decode(text, index)
        records.append(record)


def load_files(tls_path, httpx_path=None, custom_path=None):
    paths = [Path(path) for path in (tls_path, httpx_path, custom_path) if path]
    checksums = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    tls = json.loads(Path(tls_path).read_text(encoding="utf-8-sig"))
    custom = json.loads(Path(custom_path).read_text(encoding="utf-8-sig")) if custom_path else {}
    httpx = {}
    if httpx_path:
        text = Path(httpx_path).read_text(encoding="utf-8-sig")
        try:
            records = json.loads(text)
            records = records if isinstance(records, list) else [records]
        except json.JSONDecodeError:
            records = json_stream(text)
        for record in records:
            value = record.get("input") or record.get("host") or record.get("url", "")
            name = urlsplit(value if "://" in value else "https://" + value).hostname
            if name:
                httpx[name.lower()] = record
    return tls, custom, httpx, checksums


def import_files(sessions, tls_path, observed_at, source="tls-vn-assessment", httpx_path=None, custom_path=None):
    if observed_at.tzinfo is None:
        raise ValueError("Ngày dữ liệu phải có múi giờ, ví dụ 2026-04-05T00:00:00+07:00")
    tls, custom, httpx, checksums = load_files(tls_path, httpx_path, custom_path)
    imported = 0
    with sessions() as db:
        for name, data in tls.items():
            domain_input = DomainCreate(name=name, source=source)
            domain = db.scalar(select(Domain).where(Domain.name == domain_input.name))
            if domain is None:
                domain = Domain(**domain_input.model_dump())
                db.add(domain)
                db.flush()
            http = httpx.get(domain.name)
            # Preserve source fields. Do not guess missing headers or trust from issuer text.
            headers = (http.get("header") or http.get("headers")) if http else None
            hsts = [str(value) for key, value in headers.items() if key.lower().replace("_", "-") == "strict-transport-security"] if isinstance(headers, dict) else None
            normalized = {"negotiated_version": data.get("tls"), "negotiated_cipher": data.get("cipher"),
                          "supported_versions": {}, "supported_ciphers": None,
                          "certificate": {"issuer": data.get("issuer")}, "certificate_verified": None,
                          "alpn": custom.get(domain.name, {}).get("alpn"), "cdn": "unknown",
                          "http": {"hsts": hsts, "status_code": http.get("status_code"), "headers": headers} if http else None}
            for field in ("negotiated_version", "negotiated_cipher", "alpn"):
                if normalized[field] in {"N/A", "", "unknown"}:
                    normalized[field] = None
            # Evidence of a negotiated version proves only that version was observed.
            if normalized["negotiated_version"]:
                normalized["supported_versions"][normalized["negotiated_version"]] = True
            imported_at = now()
            job = ScanJob(domain_id=domain.id, status="completed", revision=3,
                          config={"port": 443, "timeout_seconds": 30}, started_at=imported_at, finished_at=imported_at)
            db.add(job)
            db.flush()
            # Mapper initializes version to 1 on INSERT; use consecutive historical events.
            job.revision = 3
            for revision, status in enumerate(["queued", "running", "completed"], 1):
                db.add(JobEvent(job_id=job.id, revision=revision, status=status,
                                occurred_at=job.created_at))
            result = ScanResult(job_id=job.id, endpoint={"hostname": domain.name, "ip": None, "port": 443,
                                "scope": "historical_baseline", "sni": domain.name}, status="partial",
                                tool_name="legacy-import", tool_version="unknown (historical output)",
                                parameters={"mode": "baseline", "source": source, "checksums": checksums,
                                            "timestamp_basis": "user-supplied historical collection date"},
                                started_at=observed_at, finished_at=observed_at,
                                raw={"tls": data, "httpx": http, "custom": custom.get(domain.name)}, normalized=normalized,
                                error={"code": "historical_incomplete", "message": "Dữ liệu lịch sử; thiếu phiên bản công cụ và một số phép đo"})
            db.add(result)
            db.flush()
            output = evaluate(normalized, result.id, observed_at)
            findings = output.pop("findings")
            evaluation = Evaluation(result_id=result.id, **output)
            db.add(evaluation)
            db.flush()
            db.add_all([Finding(evaluation_id=evaluation.id, **finding) for finding in findings])
            imported += 1
        db.commit()
    return imported


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tls", required=True)
    parser.add_argument("--httpx")
    parser.add_argument("--custom")
    parser.add_argument("--observed-at", required=True, help="Historical collection timestamp with timezone")
    parser.add_argument("--source", default="tls-vn-assessment")
    args = parser.parse_args()
    engine = make_engine(Settings().database_url)
    try:
        count = import_files(make_session_factory(engine), args.tls, datetime.fromisoformat(args.observed_at),
                             args.source, args.httpx, args.custom)
        print(f"Imported {count} historical observations. Reimport creates a separate snapshot.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
