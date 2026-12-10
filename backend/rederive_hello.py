"""Fill TLS 1.0/1.1 support that stored scans left unknown, from their legacy control ServerHellos.

Reads only the stored probe rows (no network) through scanner.native.apply_control_versions.
Changed results keep a `rederived` note in `normalized`; run `python -m backend.reevaluate`
afterwards with a new RULESET_VERSION.
"""
import copy

from sqlalchemy import select

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.models import ScanResult
from scanner.native import apply_control_versions

NOTE = "native.apply_control_versions@2026-12-07"
# Fields an earlier rederive filled from evidence later judged insufficient (SSLv2 "unexpected record",
# CBC-only truncated_hmac refusal); they were absent before and are removed again.
WITHDRAWN = ("accepts_ssl", "truncated_hmac")


def withdraw(normalized, raw):
    note = normalized.pop("rederived", None) or {}
    for name in set(note.get("fields", [])) & set(WITHDRAWN):
        normalized.get("observation_fields", {}).pop(name, None)
        for row in raw.get("hello_probes") or []:
            if name == "accepts_ssl" and row.get("probe") == "sslv2" and row.pop("control_probe", None):
                row.pop("decided", None)
            if name == "truncated_hmac" and row.get("probe") == "truncated_hmac" and row.get("outcome") == "alert":
                row["decided"] = None
    return [field for field in note.get("fields", []) if field not in WITHDRAWN]


def rederive(sessions):
    changed = 0
    with sessions() as db:
        for result in db.scalars(select(ScanResult)):
            raw, normalized = result.raw or {}, result.normalized or {}
            if not isinstance(raw.get("hello_probes"), list) or not isinstance(normalized.get("supported_versions"), dict):
                continue
            raw, normalized = copy.deepcopy(raw), copy.deepcopy(normalized)
            kept = withdraw(normalized, raw)
            before = dict(normalized["supported_versions"])
            apply_control_versions(normalized, raw["hello_probes"], (result.endpoint or {}).get("ip"))
            fields = sorted(set(kept) | {f"supported_versions.{k}" for k, v in normalized["supported_versions"].items()
                                          if before.get(k) != v})
            if fields:
                normalized["rederived"] = {"by": NOTE, "fields": fields}
            if normalized != result.normalized or raw != result.raw:
                result.normalized, result.raw = normalized, raw
                changed += 1
        db.commit()
    return changed


def main():
    engine = make_engine(Settings().database_url)
    try:
        print(f"Updated {rederive(make_session_factory(engine))} stored results.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
