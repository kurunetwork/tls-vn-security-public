"""Fill `chain_ca_p256` for stored scans from the s_client output they kept (no network).

The stored output is cut at MAX_RAW_CHARS, so a result is used only when its "Certificate chain" block
ends inside the kept text and its first certificate is the leaf that was evaluated.
Not a rule: no re-evaluation is needed; the dashboard and report read the field directly.
"""
import copy
import hashlib
import re

from sqlalchemy import select

from backend.config import Settings
from backend.database import make_engine, make_session_factory
from backend.models import ScanResult
from scanner.cert_fields import _chain_ca_p256
from scanner.openssl_probe import _extract_chain_ders

NOTE = "cert_fields.chain_ca_p256@2026-12-10"


def chain_from_raw(raw):
    """The served chain, or None when the stored output cannot show all of it for the evaluated leaf."""
    text = (raw.get("openssl_session") or {}).get("raw") or ""
    start = text.find("Certificate chain")
    if start == -1 or not re.search(r"(?m)^---\r?$", text[start:]):
        return None
    chain = _extract_chain_ders(text)
    leaf_sha256 = (raw.get("cert_parser") or {}).get("leaf_sha256")
    if not chain or hashlib.sha256(chain[0]).hexdigest() != leaf_sha256:
        return None
    return chain


def rederive(sessions):
    changed = 0
    with sessions() as db:
        for result in db.scalars(select(ScanResult)):
            chain = chain_from_raw(result.raw or {})
            value = _chain_ca_p256(chain[1:]) if chain else None
            fields = (result.normalized or {}).get("observation_fields")
            if value is None or not isinstance(fields, dict) or fields.get("chain_ca_p256") == value:
                continue
            normalized = copy.deepcopy(result.normalized)
            normalized["observation_fields"]["chain_ca_p256"] = value
            sources = normalized.setdefault("observation_sources", {})
            if "chain_min_signature_hash_bits" in sources:
                sources["chain_ca_p256"] = sources["chain_min_signature_hash_bits"]
            normalized["rederived_chain"] = NOTE  # kept apart from rederive_hello's `rederived` note
            result.normalized = normalized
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
