import json
import socket
import ssl
import subprocess
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from backend.database import make_engine, make_session_factory
from backend.import_legacy import import_files
from backend.models import JobEvent, ScanJob, now
from backend.worker import event, process_one, reap_expired
from rules.engine import OUT_OF_SCOPE_RULES, RULESET_VERSION, evaluate, hsts_status, observation, rule_catalog
from scanner import demo, native


def queue(client):
    domain = client.post("/api/v1/domains", json={"name": "example.vn"}).json()
    return client.post("/api/v1/scan-jobs", json={"domain_id": domain["id"]}).json()


def test_full_demo_job_reports(client, database_url):
    job = queue(client)
    engine = make_engine(database_url)
    sessions = make_session_factory(engine)
    assert process_one(sessions, "demo", lambda host, config, mode: demo.scan(host, config))
    assert not process_one(sessions, "demo")
    path = f'/api/v1/scan-jobs/{job["id"]}'
    assert client.get(path).json()["status"] == "completed"
    results = client.get(path + "/results").json()
    assert results[0]["parameters"]["mode"] == "demo"
    evaluation = results[0]["evaluations"][0]
    assert evaluation["risk_score"] == 45  # NIST OCSP (20), BSI TLS 1.0 (10), project HSTS (15)
    assert evaluation["coverage"]["full_compliance"] == "not_assessed"
    assert {finding["rule_id"] for finding in evaluation["findings"]} == {
        *(rule["id"] for rule in rule_catalog()), "project.certificate_trust", "project.alpn_observed"
    }
    assert set(evaluation["coverage"]["standards"]) == {"nist-2019", "bsi-2026"}
    assert [event["status"] for event in client.get(path + "/events").json()] == ["queued", "running", "completed"]
    assert [event["revision"] for event in client.get(path + "/events").json()] == [1, 2, 3]
    report = client.get(path + "/report").json()
    assert report["domain"]["name"] == "example.vn" and report["limitations"]
    for format in ("csv", "html"):
        response = client.get(path + f"/report?format={format}")
        assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
        assert RULESET_VERSION in response.text
    assert client.get(path + "/report?format=pdf").status_code == 422
    assert client.get("/api/v1/summary").json()["jobs"]["completed"] == 1
    assert len(client.get("/api/v1/assessments?mode=demo&min_risk=10").json()) == 1
    assert client.get("/api/v1/assessments?min_risk=46").json() == []
    assert client.get("/api/v1/assessments?mode=live").json() == []
    for server in ("nginx", "apache"):
        assert client.get(f"/api/v1/templates/{server}").status_code == 200
    assert client.get("/api/v1/templates/bad").status_code == 404
    engine.dispose()


def test_worker_failure_and_lease(client, database_url):
    job = queue(client)
    engine = make_engine(database_url)
    sessions = make_session_factory(engine)
    def broken(*_):
        raise TimeoutError("synthetic worker timeout")
    assert process_one(sessions, "demo", broken)
    assert client.get(f'/api/v1/scan-jobs/{job["id"]}').json()["error"]["code"] == "worker_error"
    other = client.post("/api/v1/scan-jobs", json={"domain_id": job["domain_id"]}).json()
    with sessions() as db:
        stale = db.get(ScanJob, other["id"])
        stale.status = "running"
        stale.started_at = now() - timedelta(seconds=500)
        event(db, stale)
        db.commit()
    reap_expired(sessions, 180)
    expired = client.get(f'/api/v1/scan-jobs/{other["id"]}').json()
    assert expired["status"] == "failed" and expired["error"]["code"] == "worker_interrupted"
    engine.dispose()


def test_worker_timeout_preserves_unknown_observation(client, database_url):
    job = queue(client)
    def timeout(host, config, mode):
        result = demo.scan(host, config)
        result.update(status="timeout", error={"code": "timeout", "message": "synthetic timeout"}, normalized={})
        return result
    engine = make_engine(database_url)
    assert process_one(make_session_factory(engine), "demo", timeout)
    payload = client.get(f'/api/v1/scan-jobs/{job["id"]}/results').json()[0]
    assert all(finding["status"] == "unknown" for finding in payload["evaluations"][0]["findings"]
               if finding["rule_id"] not in OUT_OF_SCOPE_RULES)
    assert payload["evaluations"][0]["risk_score"] is None
    engine.dispose()


def test_worker_commits_observation_before_evaluation_error(client, monkeypatch):
    from backend import worker

    job = queue(client)
    path = f'/api/v1/scan-jobs/{job["id"]}'
    expected = demo.scan("example.vn", job["config"])

    def broken_evaluator(normalized, result_id, finished_at):
        stored, = client.get(path + "/results").json()
        assert stored["id"] == result_id
        assert stored["raw"] == expected["raw"]
        assert stored["normalized"] == normalized == expected["normalized"]
        raise RuntimeError("synthetic evaluation failure")

    monkeypatch.setattr(worker, "evaluate", broken_evaluator)
    assert process_one(client.app.state.sessions, scanner=lambda *_: expected)
    failed = client.get(path).json()
    assert failed["status"] == "failed"
    assert failed["error"]["code"] == "evaluation_error"
    assert failed["error"]["message"].startswith("RuntimeError")
    stored, = client.get(path + "/results").json()
    assert stored["raw"] == expected["raw"] and stored["normalized"] == expected["normalized"]
    assert stored["evaluations"] == []
    events = client.get(path + "/events").json()
    assert [event["status"] for event in events] == ["queued", "running", "failed"]
    assert events[-1]["error"]["code"] == "evaluation_error"


@pytest.mark.parametrize("headers,trusted,status", [([], True, "fail"), (["max-age=0"], True, "fail"),
    (["max-age=86400; includeSubDomains"], True, "pass"), (["max-age=10"], None, "unknown"),
    (["max-age=bad"], True, "fail"), (["max-age=10; max-age=20"], True, "fail"),
    (["max-age=10", "max-age=20"], True, "fail"),
    (["max-age=31536000", "max-age=31536000"], True, "fail"), (["max-age=10", "max-age=20"], None, "unknown"), (None, True, "unknown")])
def test_hsts_evidence(headers, trusted, status):
    assert hsts_status({"hsts": headers}, trusted) == status


def test_hsts_malformed_quotes_and_subdomain_value():
    # RFC 6797 §8.1: browsers ignore a malformed header, so the host has no working HSTS (fail, not unknown).
    assert hsts_status({"hsts": ['max-age="10']}, True) == "fail"
    assert hsts_status({"hsts": ['max-age=10; includeSubDomains=false']}, True) == "fail"
    assert hsts_status({"hsts": ['"max-age=31536000; includeSubDomains" always']}, True) == "fail"
    assert hsts_status({"hsts": ['max-age=600; max-age-policy=foo']}, True) == "pass"
    assert hsts_status({"hsts": ['max-age=1; note="a;b"']}, True) == "pass"
    # delta-seconds is ASCII digits only; LWS is space/tab; quoted-pair unescapes one char.
    assert hsts_status({"hsts": ['max-age="²"']}, True) == "fail"
    assert hsts_status({"hsts": ['max-age=1 ']}, True) == "fail"
    assert hsts_status({"hsts": ['max-age=1; x="a\x7fb"']}, True) == "fail"
    assert hsts_status({"hsts": [r'max-age="\1"']}, True) == "pass"
    assert hsts_status({"hsts": ['max-age="10"']}, True) == "pass"


def test_duplicate_hsts_headers_fail_with_rfc_section_7_1_reason():
    input = {"negotiated_version": "TLSv1.3", "supported_versions": {"TLSv1.3": True}, "certificate_verified": True,
             "http": {"certificate_verified": True, "hsts": ["max-age=31536000", "max-age=31536000"]}}
    hsts = next(f for f in evaluate(input, "r", "2026-12-03T00:00:00Z")["findings"] if f["rule_id"] == "rfc6797.hsts")
    assert hsts["status"] == "fail" and hsts["evidence"][0]["reason"] == "hsts_duplicate_header"
    assert "7.1" in hsts["rule_source"]["section"]


def test_completed_tls13_handshake_counts_as_tls13_support():
    input = {"negotiated_version": "TLSv1.3", "supported_versions": {"TLSv1.3": None}, "certificate_verified": True}
    status = {f["rule_id"]: f["status"] for f in evaluate(input, "r", "2026-12-03T00:00:00Z")["findings"]}
    assert status["NIST-TLS13-SUPPORTED"] == "pass" and status["BSI-TLS13-SUPPORTED"] == "pass"


@pytest.mark.parametrize(("version", "field", "below_12"), [
    ("TLSv1", "accepts_tls10", True),
    ("TLSv1.1", "accepts_tls11", True),
    ("TLSv1.2", "tls12_supported", False),
])
@pytest.mark.parametrize("probe", [None, False])
def test_completed_tls_handshake_proves_support(version, field, below_12, probe):
    versions = dict.fromkeys(("TLSv1", "TLSv1.1", "TLSv1.2"), False)
    versions[version] = probe
    handshake = {"kind": "handshake", "negotiated": version}
    obs = observation({"negotiated_version": version, "supported_versions": versions,
                       "observation_sources": {"tls_version": handshake, field: {"kind": "version"}}}, "r", None)
    assert obs[field] is True
    assert obs["accepts_tls_below_12"] is below_12
    assert obs["observation_sources"][field] == handshake
    if below_12:
        assert obs["observation_sources"]["accepts_tls_below_12"] == handshake
    assert versions[version] is probe


def test_rules_determinism_no_duplicate_penalty():
    input = {"negotiated_version": "TLSv1.2", "supported_versions": {"TLSv1": True, "TLSv1.1": True, "TLSv1.3": False},
             "certificate_verified": False, "http": None}
    first = evaluate(input, "result-id", "2026-12-03T00:00:00Z")
    assert first == evaluate(input, "result-id", "2026-12-03T00:00:00Z")
    # NIST TLS 1.3 (M03, 20) + one BSI version group (M05: TLS 1.0, 1.1, 1.3 fail, counted once, 10) + certificate 30
    assert first["risk_score"] == 60
    assert first["coverage"]["standards"]["nist-2019"]["status"] == "NON_COMPLIANT"
    assert all(finding["evidence"] and finding["rule_source"] and finding["recommendation"] for finding in first["findings"])


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "224.0.0.1", "192.0.2.1", "100.64.0.1", "fec0::1"])
def test_blocks_non_public_targets(ip):
    assert not native.public_ip(ip)


def test_mixed_dns_blocked_before_socket(monkeypatch):
    class Resolved:
        stdout = json.dumps([[socket.AF_INET, socket.SOCK_STREAM, 6, "", ["1.1.1.1", 443]],
                             [socket.AF_INET, socket.SOCK_STREAM, 6, "", ["127.0.0.1", 443]]])
    monkeypatch.setattr(native.subprocess, "run", lambda *args, **kwargs: Resolved())
    with pytest.raises(native.BlockedTarget):
        native.resolve_public("example.vn", 443, 1)


def test_dns_failure_is_a_clean_dns_error(monkeypatch):
    def failed(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0], "", "socket.gaierror: [Errno -2] Name or service not known")
    monkeypatch.setattr(native.subprocess, "run", failed)
    result = native.scan("no-such.example.vn", {"port": 443, "timeout_seconds": 1})
    assert result["status"] == "error" and result["error"]["code"] == "dns_error"
    assert "getaddrinfo" not in result["error"]["message"] and "Name or service not known" in result["error"]["message"]


def test_native_timeout_and_blocked_are_not_compliance_failures(monkeypatch):
    def blocked(*_):
        raise native.BlockedTarget("blocked")
    monkeypatch.setattr(native, "tls_connection", blocked)
    result = native.scan("example.vn", {"port": 443, "timeout_seconds": 1})
    assert result["error"]["code"] == "blocked_target"
    findings = evaluate(result["normalized"], "test")["findings"]
    assert all(finding["status"] == "unknown" for finding in findings if finding["rule_id"] not in OUT_OF_SCOPE_RULES)


def test_legacy_import_is_explicit_baseline(client, database_url, tmp_path):
    tls = tmp_path / "tls_dict.json"
    tls.write_text(json.dumps({"example.vn": {"tls": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "issuer": "Old CA"}}))
    engine = make_engine(database_url)
    assert import_files(make_session_factory(engine), tls, now()) == 1
    job = client.get("/api/v1/scan-jobs").json()[0]
    result = client.get(f'/api/v1/scan-jobs/{job["id"]}/results').json()[0]
    assert result["parameters"]["mode"] == "baseline"
    assert result["normalized"]["certificate_verified"] is None
    assert result["normalized"]["supported_versions"] == {"TLSv1.3": True}
    assert result["parameters"]["checksums"]
    assert job["revision"] == 3
    engine.dispose()


@pytest.mark.parametrize("tls12_only", [False, True])
@pytest.mark.parametrize("trusted", [False, True])
def test_native_against_local_tls_server(monkeypatch, tmp_path, tls12_only, trusted):
    """Real TLS/HTTP exchange; only this test permits the local fixture address."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.vn")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now() - timedelta(days=1))
            .not_valid_after(now() + timedelta(days=5)).sign(key, hashes.SHA256()))
    certfile, keyfile = tmp_path / "cert.pem", tmp_path / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    if trusted:
        context_for = native.context_for

        def local_context(*args, **kwargs):
            client_context = context_for(*args, **kwargs)
            if kwargs.get("verified"):
                client_context.load_verify_locations(cafile=str(certfile))
            return client_context

        monkeypatch.setattr(native, "context_for", local_context)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if tls12_only:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile, keyfile)
    context.set_alpn_protocols(["http/1.1"])
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stopped = threading.Event()
    requests = []
    sni = []
    context.set_servername_callback(lambda conn, name, ctx: sni.append(name))
    def serve():
        while not stopped.is_set():
            try:
                sock, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                sock.settimeout(2)
                with context.wrap_socket(sock, server_side=True) as conn:
                    request = conn.recv(4096)
                    if request:
                        requests.append(request)
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=10\r\n"
                            b"Set-Cookie: secret-one\r\nsEt-CoOkIe: secret-two\r\n"
                            b"COOKIE: secret-three\r\nAuthorization: secret-four\r\n"
                            b"proxy-authorization: secret-five\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
            except OSError:
                sock.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setattr(native, "public_ip", lambda ip: ip == "127.0.0.1")
    resolutions = []

    def changing_resolver(host, port, timeout):
        resolutions.append(host)
        ip = "127.0.0.1" if len(resolutions) == 1 else "127.0.0.2"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(native, "resolve_public", changing_resolver)
    from shutil import which
    if not which("openssl"):
        _stub_probes(monkeypatch, {"ok": True})
    try:
        result = native.scan("example.vn", {"port": port, "timeout_seconds": 15})
        assert result["normalized"]["http"]["status_code"] == 200
        assert result["normalized"]["http"]["hsts"] == ["max-age=10"]
        for layer in ("raw", "normalized"):
            headers = result[layer]["http"]["headers"]
            assert headers == [
                ("Strict-Transport-Security", "max-age=10"),
                ("Set-Cookie", "[redacted]"), ("sEt-CoOkIe", "[redacted]"),
                ("COOKIE", "[redacted]"), ("Authorization", "[redacted]"),
                ("proxy-authorization", "[redacted]"), ("Content-Length", "0"), ("Connection", "close"),
            ]
            assert "secret-" not in json.dumps(result[layer])
        assert resolutions == ["example.vn"]
        assert result["endpoint"]["ip"] == "127.0.0.1"
        assert all(probe["ip"] == "127.0.0.1" for probe in result["raw"]["probes"])
        assert sni and set(sni) == {"example.vn"}
        assert any(f"\r\nHost: example.vn:{port}\r\n".encode() in req for req in requests)
        assert result["normalized"]["certificate_verified"] is trusted
        verification = next(probe for probe in result["raw"]["probes"] if probe["kind"] == "verification")
        assert verification["verified"] is trusted and verification["leaf_compared"] is True
        assert result["normalized"]["certificate"]["subject"] == "CN=example.vn"
        assert result["normalized"]["supported_versions"]["TLSv1.2"] is True
        # A TLS 1.2-only server picks 1.2 although 1.3 was offered: that proves no TLS 1.3 support.
        assert result["normalized"]["supported_versions"]["TLSv1.3"] is (not tls12_only)
        assert result["status"] == "success"
        assert result["normalized"]["supported_versions"]["TLSv1.1"] is False
        assert result["normalized"]["supported_versions"]["TLSv1"] is False
        hsts = next(f for f in evaluate(result["normalized"], "local", result["finished_at"])["findings"]
                    if f["rule_id"] == "rfc6797.hsts")
        assert hsts["status"] == ("pass" if trusted else "unknown")
        # Refused old versions and an untrusted certificate are measurements, not missing data.
        stages = {item["stage"] for item in result["raw"]["errors"]}
        assert not stages & {"TLSv1", "TLSv1.1", "certificate_verification"}
        assert {"TLSv1", "TLSv1.1"} <= {p["requested"] for p in result["raw"]["probes"]
                                        if p.get("kind") == "version" and p.get("supported") is False}
    finally:
        stopped.set()
        listener.close()
        thread.join(timeout=3)


def test_bsi_unlisted_cipher_is_information_only():
    input = {"negotiated_version": "TLSv1.3", "negotiated_cipher_id": 0x1303,
             "supported_versions": {"TLSv1.3": True}, "certificate_verified": True, "alpn": "h2",
             "http": {"hsts": ["max-age=31536000"]}}
    result = evaluate(input, "r", "2026-12-03T00:00:00Z")
    status = {f["rule_id"]: f["status"] for f in result["findings"]}
    # ChaCha20 is outside NIST's list (SHALL NOT, fail) but merely unlisted for BSI (information only).
    assert status["BSI-CIPHER13-LIST"] == "not_listed" and status["NIST-CIPHER13-LIST"] == "fail"
    assert result["risk_score"] == 20
    assert result["coverage"]["standards"]["bsi-2026"]["counts"]["not_listed"] == 1


def test_missing_observed_at_keeps_pack_rules_unknown():
    result = evaluate({"negotiated_version": "TLSv1.3", "negotiated_cipher_id": 0x1301}, "r")
    assert all(f["status"] == "unknown" for f in result["findings"]
               if f["rule_id"][:4] in ("NIST", "BSI-") and f["rule_id"] not in OUT_OF_SCOPE_RULES)


def test_cipher_details_maps_iana_id_and_kex():
    class Context:
        def get_ciphers(self):
            return [{"name": "ECDHE-RSA-AES128-GCM-SHA256", "id": 0x0300C02F, "kea": "kx-ecdhe"},
                    {"name": "TLS_AES_128_GCM_SHA256", "id": 0x03001301, "kea": "kx-any"}]

    class Conn:
        context = Context()

        def __init__(self, name):
            self.name = name

        def cipher(self):
            return (self.name, "TLSv1.2", 128)

    assert native.cipher_details(Conn("ECDHE-RSA-AES128-GCM-SHA256")) == (0xC02F, "ECDHE")
    assert native.cipher_details(Conn("TLS_AES_128_GCM_SHA256")) == (0x1301, None)
    assert native.cipher_details(Conn("UNKNOWN")) == (None, None)


def _stub_probes(monkeypatch, session):
    calls = {}
    monkeypatch.setattr(native.openssl_probe, "session_probe", lambda *a: session)
    monkeypatch.setattr(native.openssl_probe, "client_renegotiation_probe", lambda *a: False)
    monkeypatch.setattr(native.openssl_probe, "resumption_probe", lambda *a: {"fields": {}, "raw": {}})
    monkeypatch.setattr(native.hello_probe, "probe_capabilities",
                        lambda connect, host, deadline: ({"accepts_ssl": False, "accepts_3des": None}, [{"probe": "ssl3"}]))

    def certs(leaf, chain):
        calls["chain"] = chain
        return {"certificate_key_bits": 2048, "certificate_curve": None}
    monkeypatch.setattr(native.cert_fields, "certificate_fields", certs)
    return calls


def test_extended_fields_attribution(monkeypatch):
    import time as _time
    normalized = {"negotiated_version": "TLSv1.2", "negotiated_cipher": "ECDHE-RSA-AES128-SHA",
                  "supported_versions": {"TLSv1.2": True}, "certificate_verified": True}
    session = {"ok": True, "tls_version": "1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
               "fields": {"signature_scheme": 0x0804, "encrypt_then_mac": True, "group_id": 23,
                          "extended_master_secret": True, "ocsp_stapled": True},
               "chain_ders": [b"leaf", b"issuer"]}
    calls = _stub_probes(monkeypatch, session)
    raw = {"errors": []}
    fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", normalized, _time.monotonic() + 30,
                                    raw, lambda stage, exc: raw["errors"].append(stage))
    # Same version, different suite: version-wide values and same-leaf OCSP kept; suite-bound ones dropped.
    assert fields["extended_master_secret"] is True and fields["ocsp_stapled"] is True
    assert not {"signature_scheme", "group_id", "encrypt_then_mac"} & set(fields)
    assert calls["chain"] == [b"issuer"] and raw["openssl_session"]["attributed"] == "same_ip_same_version"
    assert fields["accepts_ssl"] is False and "accepts_3des" not in fields and "certificate_curve" not in fields
    assert fields["client_renegotiation_accepted"] is False and fields["certificate_publicly_trusted"] is True
    # Same suite and leaf: everything attributed.
    fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf",
                                    {**normalized, "negotiated_cipher": session["cipher"]}, _time.monotonic() + 30,
                                    raw, lambda stage, exc: None)
    assert fields["signature_scheme"] == 0x0804 and fields["group_id"] == 23 and fields["encrypt_then_mac"] is True

    # TLS 1.3: the key exchange comes from the session's group and is written to the core field.
    session.update(tls_version="1.3", cipher="TLS_AES_128_GCM_SHA256", fields={"group_id": 4588})
    for group, expected in ((4588, "ECDHE"), (257, "DHE")):
        session.update(fields={"group_id": group})
        normalized13 = {**normalized, "negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                        "key_exchange": None}
        fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", normalized13, _time.monotonic() + 30,
                                        raw, lambda stage, exc: None)
        assert normalized13["key_exchange"] == expected and "key_exchange" not in fields
    session.update(chain_ders=[b"other-leaf", b"issuer"])
    monkeypatch.setattr(native.cert_fields, "certificate_fields",
                        lambda leaf, chain: {"chain_min_signature_hash_bits": 256, "certificate_key_bits": 2048})
    fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", normalized, _time.monotonic() + 30,
                                    raw, lambda stage, exc: None)
    assert "signature_scheme" not in fields and raw["openssl_session"]["attributed"] == "none"
    # Chain not observed for this leaf: no leaf-only chain hash minimum.
    assert "chain_min_signature_hash_bits" not in fields and fields["certificate_key_bits"] == 2048


def test_extended_fields_guards(monkeypatch):
    import time as _time
    calls = _stub_probes(monkeypatch, {"ok": False, "error": "deadline exceeded", "fields": {}})
    monkeypatch.setattr(native.hello_probe, "probe_capabilities",
                        lambda connect, host, deadline: ({"fallback_scsv_rejected": False}, []))
    raw, errors = {"errors": []}, []
    legacy = {"negotiated_version": "TLSv1.1", "negotiated_cipher": "AES128-SHA",
              "supported_versions": {"TLSv1.2": False, "TLSv1.3": False}, "certificate_verified": None}
    fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", legacy, _time.monotonic() + 30,
                                    raw, lambda stage, exc: errors.append(stage))
    # A failed s_client run is recorded; SCSV on a TLS 1.1-max server is not a downgrade test.
    assert errors == ["openssl_session"] and "fallback_scsv_rejected" not in fields and calls["chain"] == ()


def test_tls12_renegotiation_probe_is_independent_of_session_probe(monkeypatch):
    import time

    _stub_probes(monkeypatch, {})

    def broken_session(*_):
        raise TimeoutError("synthetic session error")

    monkeypatch.setattr(native.openssl_probe, "session_probe", broken_session)
    normalized = {"negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                  "supported_versions": {"TLSv1.2": True}, "certificate_verified": True}
    errors = []
    fields = native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", normalized,
                                    time.monotonic() + 30, {}, lambda stage, exc: errors.append(stage))
    assert errors == ["openssl_session"]
    assert fields["client_renegotiation_accepted"] is False


def test_extended_fields_reach_rule_packs():
    normalized = {"negotiated_version": "TLSv1.2", "negotiated_cipher_id": 0xC02F, "key_exchange": "ECDHE",
                  "supported_versions": {"TLSv1.2": True, "TLSv1.3": True},
                  "observation_fields": {"accepts_ssl": False, "extended_master_secret": True,
                                         "tls_version": "1.0"}}
    result = evaluate(normalized, "r", "2026-12-04T00:00:00Z")
    status = {f["rule_id"]: f["status"] for f in result["findings"]}
    assert status["NIST-NO-SSL"] == "pass" and status["NIST-EMS"] == "pass" and status["BSI-EMS"] == "pass"
    # Extra fields can never override the core session fields, even when the core value is unknown.
    assert status["BSI-VERSION-SESSION"] == "pass"
    obs = observation({"negotiated_version": "TLSv1.2", "observation_fields": {"cipher_id": 0x1301}}, "r", None)
    assert "cipher_id" not in obs


def test_pinned_tcp_refuses_non_public_ip():
    with pytest.raises(native.BlockedTarget):
        native.pinned_tcp("127.0.0.1", 443, 1)


@pytest.mark.parametrize("early_data, psk_mode, early_status, psk_status", [
    (True, 1, "fail", "pass"),
    (False, 0, "pass", "fail"),
    (None, None, "unknown", "unknown"),
])
def test_resumption_observations_reach_rule_packs(early_data, psk_mode, early_status, psk_status):
    normalized = {"negotiated_version": "TLSv1.3",
                  "observation_fields": {"early_data_accepted": early_data, "resumption_psk_mode": psk_mode}}
    result = evaluate(normalized, "r", "2027-01-02T00:00:00Z")
    status = {finding["rule_id"]: finding["status"] for finding in result["findings"]}
    assert status["NIST-NO-EARLY-DATA"] == status["BSI-NO-EARLY-DATA"] == early_status
    assert status["BSI-PSK-MODE"] == psk_status


def test_out_of_scope_rules_never_fail_or_count():
    from dashboard.labels import OUT_OF_SCOPE

    assert set(OUT_OF_SCOPE) == OUT_OF_SCOPE_RULES
    # A public server that still accepts TLS 1.0: the US-government-only rule stays out of the result.
    input = {"negotiated_version": "TLSv1.3", "negotiated_cipher_id": 0x1301,
             "supported_versions": {"TLSv1": True, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": True},
             "observation_fields": {"accepts_tls10": True, "accepts_tls11": True}}
    result = evaluate(input, "r", "2026-12-03T00:00:00Z")
    assert result["ruleset_version"].endswith("+project-9")
    assert result["risk_model_version"] == "project-weighted-v6"
    by_id = {finding["rule_id"]: finding for finding in result["findings"]}
    govonly = by_id["NIST-GOVONLY-NO-TLS10"]
    assert govonly["status"] == "not_applicable" and govonly["evidence"][0]["observed_status"] == "unknown"
    assert govonly["evidence"][0]["reason"] == "out_of_scope"
    assert by_id["BSI-NO-TLS10"]["status"] == "fail"
    coverage = result["coverage"]
    assert coverage["out_of_scope"] == len(OUT_OF_SCOPE_RULES)
    assert coverage["total"] == len(result["findings"]) - len(OUT_OF_SCOPE_RULES)
    assert "NIST-GOVONLY-NO-TLS10" not in {f["rule_id"] for f in result["findings"]
                                            if f["status"] == "fail"}


def test_legacy_httpx_stream_of_pretty_printed_objects():
    from backend.import_legacy import json_stream

    text = '{\n  "input": "a.vn"\n}\n{"input": "b.vn"}\n\n{\n "input": "c.vn"}\n'
    assert [record["input"] for record in json_stream(text)] == ["a.vn", "b.vn", "c.vn"]


@pytest.mark.parametrize(("reason", "retried"), [("DH_KEY_TOO_SMALL", True), ("WRONG_SIGNATURE_TYPE", True),
                                                 ("CERTIFICATE_VERIFY_FAILED", False)])
def test_client_policy_refusal_retries_observation_at_seclevel0(monkeypatch, reason, retried):
    contexts = []

    def connect(host, port, context, timeout, ip=None):
        contexts.append(context)
        if len(contexts) == 1:
            exc = ssl.SSLError(1, reason)
            exc.reason = reason
            raise exc
        return "conn"

    monkeypatch.setattr(native, "tls_connection", connect)
    if not retried:
        with pytest.raises(ssl.SSLError):
            native.observing_connection("example.vn", 443, native.context_for, 5)
        return
    assert native.observing_connection("example.vn", 443, native.context_for, 5) == ("conn", reason)
    # The retry offers the same TLS 1.2 suites; only the local security level drops.
    first = {c["name"] for c in contexts[0].get_ciphers() if c["protocol"] != "TLSv1.3"}
    assert first <= {c["name"] for c in contexts[1].get_ciphers()}


def test_openssl_probes_follow_a_relaxed_main_handshake(monkeypatch):
    import time

    _stub_probes(monkeypatch, {})
    calls = []

    def session(*args, **kwargs):
        calls.append(("session", kwargs))
        raise TimeoutError("stop after recording the call")

    def renegotiation(*args, **kwargs):
        calls.append(("reneg", kwargs))
        return False

    monkeypatch.setattr(native.openssl_probe, "session_probe", session)
    monkeypatch.setattr(native.openssl_probe, "client_renegotiation_probe", renegotiation)
    normalized = {"negotiated_version": "TLSv1.2", "supported_versions": {"TLSv1.2": True},
                  "certificate_verified": None}
    raw = {"probes": [{"kind": "handshake", "client_seclevel0_after": "DH_KEY_TOO_SMALL"}]}
    native.extended_fields("example.vn", 443, "1.1.1.1", b"leaf", normalized, time.monotonic() + 30, raw,
                           lambda *_: None)
    assert calls == [("session", {"relaxed": True}), ("reneg", {"relaxed": True})]
    assert native.openssl_probe._policy_args(True) == ["-cipher", "DEFAULT:@SECLEVEL=0"]
    assert native.openssl_probe._policy_args(False) == []


@pytest.mark.parametrize(("tls12", "reason", "control", "expected"), [
    (True, "SSLV3_ALERT_HANDSHAKE_FAILURE", {"outcome": "alert", "alert": 40, "error": None}, False),
    (True, "UNEXPECTED_EOF_WHILE_READING", {"outcome": "no_answer", "alert": None, "error": "closed without reply"}, False),
    (True, "SSLV3_ALERT_HANDSHAKE_FAILURE", {"outcome": "server_hello", "alert": None, "error": None}, None),
    (True, "SSLV3_ALERT_HANDSHAKE_FAILURE", {"outcome": "no_answer", "alert": None, "error": "incomplete response"}, None),
    (True, None, {"outcome": "alert", "alert": 40, "error": None}, None),          # timeout, not a refusal
    (None, "SSLV3_ALERT_HANDSHAKE_FAILURE", {"outcome": "alert", "alert": 40, "error": None}, None),
])
def test_legacy_version_refusal_needs_two_independent_refusals(tls12, reason, control, expected):
    raw = {"probes": [{"kind": "version", "requested": "TLSv1", "alert": reason, "supported": None}],
           "errors": [{"stage": "TLSv1", "message": "x"}, {"stage": "openssl_session", "message": "y"}]}
    normalized = {"supported_versions": {"TLSv1.2": tls12, "TLSv1": None},
                  "observation_sources": {"accepts_tls10": {"index": 0, "kind": "version:TLSv1"}}}
    evidence = [{"probe": "suite_control@tls10", **control}]
    native.confirm_legacy_refusals(normalized, evidence, raw, "1.1.1.1")
    assert normalized["supported_versions"]["TLSv1"] is expected
    if expected is False:
        assert [error["stage"] for error in raw["errors"]] == ["openssl_session"]
        assert normalized["observation_sources"]["accepts_tls10"]["related"][0]["kind"] == "hello:suite_control@tls10"
    else:
        assert len(raw["errors"]) == 2
