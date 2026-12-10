import io
import ssl
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from rules.engine import evaluate
from scanner import native


OBSERVED = datetime(2026, 12, 5, tzinfo=timezone.utc)
IP = "127.0.0.1"


@pytest.fixture
def fixture_scan(monkeypatch):
    def run(*, main_version="TLSv1.2", verified_leaf=b"main", rejected_leaf=None,
            headers_leaf=b"main", hsts=b"max-age=600"):
        block = b"" if hsts is None else b"Strict-Transport-Security: " + hsts + b"\r\n"

        class Connection:
            def __init__(self, version, leaf):
                self.negotiated = version
                self.leaf = leaf

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def version(self):
                return self.negotiated

            def cipher(self):
                return ("FIXTURE", self.negotiated, 128)

            def getpeername(self):
                return (IP, 443)

            def getpeercert(self, *, binary_form):
                assert binary_form
                return self.leaf

            def selected_alpn_protocol(self):
                return "h2"

            def sendall(self, request):
                assert request.startswith(b"GET ")

            def makefile(self, *_):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\n" + block + b"Content-Length: 0\r\n\r\n")

        def tls_connection(host, port, context, timeout, ip=None):
            version, verified, alpn = context.version, context.verified, context.alpn
            if verified and verified_leaf is None:
                if rejected_leaf:
                    der = len(rejected_leaf).to_bytes(3, "big") + rejected_leaf
                    chain = len(der).to_bytes(3, "big") + der
                    message = b"\x0b" + len(chain).to_bytes(3, "big") + chain
                    context._msg_callback(None, "read", ssl.TLSVersion.TLSv1_2, None, 11, message)
                raise ssl.SSLCertVerificationError("fixture verification failed")
            if version is not None and version not in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                error = ssl.SSLError("fixture protocol refusal")
                error.reason = "TLSV1_ALERT_PROTOCOL_VERSION"
                raise error
            leaf = verified_leaf if verified else (headers_leaf if alpn else b"main")
            return Connection("TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else main_version, leaf)

        monkeypatch.setattr(native, "tls_connection", tls_connection)
        monkeypatch.setattr(native, "public_ip", lambda ip: ip == IP)
        monkeypatch.setattr(native, "context_for", lambda version=None, verified=False, alpn=None:
                            SimpleNamespace(version=version, verified=verified, alpn=alpn, _msg_callback=None))
        monkeypatch.setattr(native, "certificate_info", lambda leaf: {"subject": "CN=fixture"})
        monkeypatch.setattr(native, "cipher_details",
                            lambda conn: (0xC014, "ECDHE") if conn.version() == "TLSv1.2" else (0x1301, None))
        monkeypatch.setattr(native.cert_fields, "certificate_fields",
                            lambda *_: {"certificate_key_algorithm": "RSA", "certificate_key_bits": 2048})
        monkeypatch.setattr(native.openssl_probe, "session_probe", lambda *_: {
            "ok": True, "tls_version": main_version[-3:], "cipher": "FIXTURE", "chain_ders": [b"main"],
            "fields": {"encrypt_then_mac": True, "group_id": 23}})
        monkeypatch.setattr(native.openssl_probe, "client_renegotiation_probe", lambda *_: False)
        monkeypatch.setattr(native.openssl_probe, "resumption_probe", lambda *_: {
            "fields": {"early_data_accepted": False}, "raw": {"attempts": [{"early_data": "Early data was rejected"}]}})
        monkeypatch.setattr(native.hello_probe, "probe_capabilities", lambda *_: (
            {"fallback_scsv_rejected": True},
            [{"probe": "fallback_scsv_rejected", "alert": 86, "offered_version": "0x0302"}]))
        result = native.scan("fixture.test", {"port": 443, "timeout_seconds": 30})
        findings = evaluate(result["normalized"], "fixture-id", OBSERVED)["findings"]
        return result, {finding["rule_id"]: finding for finding in findings}

    return run


@pytest.mark.parametrize(("version", "rule", "kind", "raw_key", "conditions"), [
    ("TLSv1.2", "NIST-CIPHER12-GENERAL-LIST", "handshake", "probes", {}),
    ("TLSv1.2", "BSI-NO-TLS11", "version:TLSv1.1", "probes", {}),
    ("TLSv1.2", "project.certificate_trust", "verification", "probes", {}),
    ("TLSv1.2", "rfc6797.hsts", "https_headers", "http", {"http.certificate_verified": True}),
    ("TLSv1.2", "NIST-ETM-CBC", "openssl_session", "openssl_session", {"cipher_id": 0xC014}),
    ("TLSv1.2", "NIST-FALLBACK-SCSV", "hello:fallback_scsv_rejected", "hello_probes", {}),
    ("TLSv1.3", "NIST-NO-EARLY-DATA", "openssl_resumption", "openssl_resumption", {}),
    ("TLSv1.2", "NIST-RSA-MINIMUM", "cert_parser", "cert_parser", {"certificate_key_algorithm": "RSA"}),
    ("TLSv1.3", "BSI-CLIENT-RENEG", "tls12_renegotiation", "tls12_renegotiation", {"tls12_supported": True}),
    ("TLSv1.2", "NIST-RSA-KEX-D1", "handshake", "probes", {"key_exchange": "ECDHE"}),
])
def test_finding_evidence_resolves_to_fixture_probe(fixture_scan, version, rule, kind, raw_key, conditions):
    result, findings = fixture_scan(main_version=version)
    evidence, = findings[rule]["evidence"]
    assert evidence["result_id"] == "fixture-id" and evidence["reason"]
    assert conditions.items() <= evidence["conditions"].items()
    probe = evidence["probe"]
    assert probe == result["normalized"]["observation_sources"][evidence["field"]]
    assert probe["kind"] == kind and probe["raw_key"] == raw_key and probe["ip"] == IP
    record = result["raw"][raw_key]
    if probe["index"] is not None:
        record = record[probe["index"]]
    assert record
    if raw_key == "probes":
        assert record["kind"] == kind.split(":")[0]
    if kind == "version:TLSv1.1":
        assert probe["offered_version"] == record["requested"] == "TLSv1.1"
        assert record["alert"] == "TLSV1_ALERT_PROTOCOL_VERSION" and probe["negotiated_version"] is None


@pytest.mark.parametrize(("verified_leaf", "headers_leaf", "hsts", "trust", "expected"), [
    (b"main", b"main", b"max-age=600", "pass", "pass"),
    (b"main", b"main", None, "pass", "fail"),
    (b"main", b"other", None, "pass", "unknown"),
    (b"main", b"other", b"max-age=600", "pass", "unknown"),
    (b"other", b"other", b"max-age=600", "unknown", "pass"),
    (b"other", b"main", b"max-age=600", "unknown", "unknown"),
    (None, b"main", b"max-age=600", "unknown", "unknown"),
])
def test_hsts_uses_leaf_from_headers_connection(fixture_scan, verified_leaf, headers_leaf, hsts, trust, expected):
    result, findings = fixture_scan(verified_leaf=verified_leaf, headers_leaf=headers_leaf, hsts=hsts)
    assert findings["project.certificate_trust"]["status"] == trust
    assert findings["rfc6797.hsts"]["status"] == expected
    assert result["raw"]["http"]["certificate_verified"] is (True if verified_leaf == headers_leaf else None)


@pytest.mark.parametrize(("leaf", "status"), [(b"main", "fail"), (b"other", "unknown"), (None, "unknown")])
def test_verification_failure_needs_leaf_identity(fixture_scan, leaf, status):
    result, findings = fixture_scan(verified_leaf=None, rejected_leaf=leaf)
    trust = findings["project.certificate_trust"]
    assert trust["status"] == status
    raw = result["raw"]["probes"][trust["evidence"][0]["probe"]["index"]]
    assert raw["verified"] is False and raw["leaf_compared"] is (leaf == b"main")
    assert result["normalized"]["certificate_verified"] is (False if leaf == b"main" else None)
    assert findings["rfc6797.hsts"]["status"] == "unknown"


def test_old_observation_evaluates_without_probe_sources():
    normalized = {"negotiated_version": "TLSv1.2", "certificate_verified": True, "alpn": "h2",
                  "http": {"hsts": ["max-age=600"]}, "observation_fields": {"extended_master_secret": True}}
    findings = {f["rule_id"]: f for f in evaluate(normalized, "old", OBSERVED)["findings"]}
    assert all(e["probe"] is None for f in findings.values() for e in f["evidence"])
    assert findings["NIST-EMS"]["status"] == "pass"
    assert findings["rfc6797.hsts"]["status"] == "unknown"
    trust, alpn = (findings[f"project.{name}"]["rule_source"] for name in ("certificate_trust", "alpn_observed"))
    assert (trust["section"], alpn["section"]) == ("P.1", "P.2") and trust["title"] != alpn["title"]
    assert findings["rfc6797.hsts"]["rule_source"]["document"] == "RFC 6797"
