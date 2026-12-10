import io
import time

import pytest

from scanner import hello_probe, native
from rules.engine import evaluate
from scanner.hello_probe import probe_capabilities


def record(data, kind=22):
    return bytes([kind, 3, 1]) + len(data).to_bytes(2, "big") + data


def hello(suite=0xC02F, method=0, extensions=None, version=0x0303):
    body = version.to_bytes(2, "big") + bytes(33) + suite.to_bytes(2, "big") + bytes([method])
    if extensions is not None:
        body += len(extensions).to_bytes(2, "big") + extensions
    return b"\x02" + len(body).to_bytes(3, "big") + body


def alert(code, level=2):
    return record(bytes([level, code]), 21)


NAMES = ("sslv3", "sslv2", "accepts_3des", "accepts_3des@tls10", "accepts_3des@tls11", "accepts_null_or_anon",
         "accepts_null_or_anon@tls10", "accepts_null_or_anon@tls11", "accepts_ec_suites",
         "supports_p256_or_p384", "compression_method", "heartbeat", "truncated_hmac", "raw_public_key_accepted",
         "fallback_scsv_rejected", "suite_control@tls12", "suite_control@tls10",
         "suite_control@tls11")


class Socket:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.closed = False

    def settimeout(self, timeout):
        assert 0 < timeout <= 5

    def sendall(self, data):
        assert self.request is None
        self.request = data

    def recv(self, size):
        if isinstance(self.response, Exception):
            raise self.response
        size = min(size, 7)
        data, self.response = self.response[:size], self.response[size:]
        return data

    def close(self):
        self.closed = True


def run(*, host="probe.example", **responses):
    defaults = {"suite_control@tls12": record(hello()),
                "suite_control@tls10": record(hello(0x002F, version=0x0301)),
                "suite_control@tls11": record(hello(0x002F, version=0x0302))}
    sockets = {name: Socket(responses.get(name, defaults.get(name, alert(40)))) for name in NAMES}
    connections = iter(sockets.values())
    fields, evidence = probe_capabilities(lambda: next(connections), host, time.monotonic() + 60)
    assert all(sock.closed for sock in sockets.values())
    assert [row["probe"] for row in evidence] == list(NAMES)
    return fields, {row["probe"]: row for row in evidence}, sockets


@pytest.mark.parametrize("method", [0, 1])
@pytest.mark.parametrize("echo", [True, False])
def test_server_selections(method, echo):
    handshake = hello(0x000A)
    fields, rows, _ = run(
        accepts_3des=record(handshake[:2]) + record(handshake[2:]),
        accepts_ec_suites=record(hello()), compression_method=record(hello(method=method)),
        heartbeat=record(hello(extensions=bytes.fromhex("000f000101") if echo else None)),
        truncated_hmac=record(hello(0x002F, extensions=bytes.fromhex("00040000") if echo else None)),
        raw_public_key_accepted=record(hello(extensions=bytes.fromhex("0014000102") if echo else None)),
        fallback_scsv_rejected=alert(86))
    assert fields == dict(accepts_ssl=False, accepts_3des=True, accepts_null_or_anon=None,
                          accepts_ec_suites=True, supports_p256_or_p384=False,
                          compression_method=method, heartbeat=echo,
                          truncated_hmac=echo, raw_public_key_accepted=echo, fallback_scsv_rejected=True)
    row = rows["accepts_3des"]
    assert (row["outcome"], row["selected_suite"], row["server_version"], row["alert"], row["error"]) == (
        "server_hello", 10, "0x0303", None, None)
    assert rows["accepts_null_or_anon"]["alert"] == 40


@pytest.mark.parametrize(("code", "expected"), [
    (40, False), (71, False), (70, None), (80, None), (112, None), (49, None)])
def test_cipher_suite_alerts(code, expected):
    response = alert(code)
    names = ("accepts_3des", "accepts_null_or_anon", "accepts_ec_suites")
    fields, rows, _ = run(**dict.fromkeys(names, response))
    for name in names:
        assert fields[name] is (expected if name == "accepts_ec_suites" else None)
        assert (rows[name]["outcome"], rows[name]["alert"], rows[name]["decided"]) == ("alert", code, expected)


def test_nist_groups_acceptance_without_point_formats():
    fields, rows, _ = run(supports_p256_or_p384=record(hello(0xC02B)))
    assert fields["accepts_ec_suites"] is False
    assert fields["supports_p256_or_p384"] is True
    assert rows["supports_p256_or_p384"]["selected_suite"] == 0xC02B


@pytest.mark.parametrize("ec_response", [record(hello()), alert(40), b""])
@pytest.mark.parametrize("code", [40, 71, 70, 80, 112, 49])
def test_nist_group_alerts_require_baseline_ec_support(ec_response, code):
    fields, rows, _ = run(accepts_ec_suites=ec_response, supports_p256_or_p384=alert(code))
    expected = False if fields["accepts_ec_suites"] is True and code in (40, 71) else None
    assert fields["supports_p256_or_p384"] is expected
    row = rows["supports_p256_or_p384"]
    assert (row["outcome"], row["alert"], row["decided"]) == ("alert", code, expected)


def test_static_ecdh_only_server_is_not_a_p256_failure():
    # accepts_ec_suites saw static ECDH (0xC031); the ECDHE-only P-256/P-384 probe proves nothing.
    fields, _, _ = run(accepts_ec_suites=record(hello(0xC031)), supports_p256_or_p384=alert(40))
    assert fields["accepts_ec_suites"] is True and fields["supports_p256_or_p384"] is None


@pytest.mark.parametrize("response", [b"", ConnectionResetError()])
def test_nist_groups_without_reply(response):
    fields, _, _ = run(accepts_ec_suites=record(hello()), supports_p256_or_p384=response)
    assert fields["supports_p256_or_p384"] is None


@pytest.mark.parametrize(("response", "expected"), [
    (alert(70), None), (alert(40), None), (alert(86), True),
    (record(hello(0xC009, version=0x0302)), False), (record(hello(0xC00A, version=0x0302)), False)])
def test_fallback_and_x509(response, expected):
    fields, rows, _ = run(fallback_scsv_rejected=response,
                          raw_public_key_accepted=record(hello(extensions=bytes.fromhex("0014000100"))))
    assert fields["fallback_scsv_rejected"] is expected
    assert fields["raw_public_key_accepted"] is False
    assert fields["heartbeat"] is fields["truncated_hmac"] is fields["compression_method"] is None
    row = rows["fallback_scsv_rejected"]
    if row["outcome"] == "alert":
        assert row["decided"] is expected


@pytest.mark.parametrize("suite", [0xFF, 0x5600])
def test_server_cannot_select_offered_scsv(suite):
    name = "fallback_scsv_rejected"
    fields, rows, _ = run(fallback_scsv_rejected=record(hello(suite, version=0x0302)))
    assert suite in rows[name]["offered"]
    assert fields[name] is None
    assert rows[name]["error"] == "unoffered selection"


def test_warning_alert_allows_server_hello():
    fields, rows, _ = run(accepts_ec_suites=alert(112, level=1) + record(hello()))
    assert fields["accepts_ec_suites"] is True
    row = rows["accepts_ec_suites"]
    assert (row["outcome"], row["alert"], row["error"]) == ("server_hello", None, None)


def test_warning_alerts_count_toward_read_limit():
    fields, rows, _ = run(accepts_ec_suites=alert(112, level=1) * 2400 + record(hello()))
    assert fields["accepts_ec_suites"] is None
    assert rows["accepts_ec_suites"]["error"] == "response exceeds read limit"


def test_invalid_alert_level():
    fields, rows, _ = run(accepts_ec_suites=alert(40, level=3) + record(hello()))
    assert fields["accepts_ec_suites"] is None
    assert rows["accepts_ec_suites"]["error"] == "invalid alert level"


@pytest.mark.parametrize("bad", [
    b"", b"HTTP/1.1 200 OK", bytes.fromhex("160301ffff"), record(hello())[:-1],
    record(hello(extensions=bytes.fromhex("000f0002ff"))), record(hello(0x5600)),
    record(b"\x02\xff\xff\xff"), record(bytes([1, 40]), 21), TimeoutError(), ConnectionResetError()])
def test_unknown_responses(bad):
    fields, rows, _ = run(accepts_ec_suites=bad)
    assert fields["accepts_ec_suites"] is None
    assert rows["accepts_ec_suites"]["outcome"] == "no_answer"
    assert rows["accepts_ec_suites"]["error"]


V2_BODY = bytes.fromhex("040001000200010003001000010080") + bytes(16)
V2_HELLO = bytes([128, len(V2_BODY)]) + V2_BODY


@pytest.mark.parametrize(("v3", "v2", "expected"), [
    (alert(40), V2_HELLO, True), (record(hello(10, version=0x0300)), b"", True),
    (alert(40), bytes.fromhex("8003000001"), False), (b"", alert(40), False), (b"", b"", False),
    (alert(40), V2_HELLO[:-1], None), (alert(40), alert(40)[:3], None)])
def test_legacy_versions(v3, v2, expected):
    assert run(sslv3=v3, sslv2=v2)[0]["accepts_ssl"] is expected


def test_closed_ssl_connection_needs_a_working_tls_control():
    # A close before any byte is "not offered" only if the endpoint answers normal TLS.
    fields, rows, _ = run(sslv3=b"", sslv2=b"", **{"suite_control@tls12": alert(40),
                                                   "suite_control@tls10": b"", "suite_control@tls11": b""})
    assert fields["accepts_ssl"] is None and rows["sslv3"]["error"] == "closed without reply"
    fields, rows, _ = run(sslv3=b"", sslv2=b"")
    assert fields["accepts_ssl"] is False
    assert rows["sslv2"]["decided"] is False and rows["sslv2"]["control_probe"] == "suite_control@tls12"


@pytest.mark.parametrize(("code", "expected"), [
    (70, False), (40, False), (47, False), (50, False), (71, None), (80, None), (112, None), (49, None)])
def test_sslv3_alerts(code, expected):
    fields, rows, _ = run(sslv3=alert(code), sslv2=bytes.fromhex("8003000001"))
    assert fields["accepts_ssl"] is expected
    assert (rows["sslv3"]["alert"], rows["sslv3"]["decided"]) == (code, expected)


@pytest.mark.parametrize("code", [1, 2, 4, 6, 80])
def test_sslv2_native_errors(code):
    fields, rows, _ = run(sslv2=b"\x80\x03\x00" + code.to_bytes(2, "big"))
    assert fields["accepts_ssl"] is False
    row = rows["sslv2"]
    assert (row["outcome"], row["alert"], row["decided"]) == ("alert", code, False)


def test_unrelated_tls_alert_during_sslv2_probe():
    fields, rows, _ = run(sslv2=alert(80))
    assert fields["accepts_ssl"] is None
    assert (rows["sslv2"]["alert"], rows["sslv2"]["decided"]) == (80, None)


def test_expired_deadline():
    fields, evidence = probe_capabilities(lambda: pytest.fail("connect called"), "example", time.monotonic() - 1)
    assert len(fields) == 10 and set(fields.values()) == {None}
    assert evidence == []


def test_deadline_reached_mid_run(monkeypatch):
    now = 100
    monkeypatch.setattr(hello_probe.time, "monotonic", lambda: now)
    socket = Socket(record(hello(10, version=0x0300)))

    def close():
        nonlocal now
        now = 101
        Socket.close(socket)

    monkeypatch.setattr(socket, "close", close)

    def connect():
        assert socket.request is None
        return socket

    fields, evidence = probe_capabilities(connect, "example", 101)
    assert fields.pop("accepts_ssl") is True
    assert len(fields) == 9 and set(fields.values()) == {None}
    assert [row["probe"] for row in evidence] == ["sslv3"]
    assert socket.closed


@pytest.mark.parametrize(("name", "extension", "expected"), [
    ("raw_public_key_accepted", "001400020102", None),
    ("heartbeat", "000f000103", None),
    ("heartbeat", "000f000102", True),
    ("truncated_hmac", "0004000100", None),
])
def test_extension_payloads(name, extension, expected):
    suite = 0x002F if name == "truncated_hmac" else 0xC02F
    fields, rows, _ = run(**{name: record(hello(suite, extensions=bytes.fromhex(extension)))})
    assert fields[name] is expected
    assert rows[name]["outcome"] == "server_hello"


def test_accepts_null_or_anon():
    fields, rows, _ = run(accepts_null_or_anon=record(hello(0x0034)))
    assert fields["accepts_null_or_anon"] is True
    assert rows["accepts_null_or_anon"]["selected_suite"] == 0x0034


def test_connect_oserror():
    def connect():
        raise OSError("connect failed")

    fields, evidence = probe_capabilities(connect, "example", time.monotonic() + 60)
    assert set(fields.values()) == {None}
    assert [row["probe"] for row in evidence] == list(NAMES)
    assert all(row["error"] == "connect failed" and row["outcome"] == "no_answer" for row in evidence)


class Wire(io.BytesIO):
    def take(self, count):
        value = self.read(count)
        assert len(value) == count
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return Wire(self.take(self.number(width)))


def tls_offer(request, version):
    wire = Wire(request)
    assert (wire.number(1), wire.number(2)) == (22, version)
    handshake = wire.vector(2)
    assert not wire.read() and handshake.number(1) == 1
    body = handshake.vector(3)
    assert not handshake.read() and body.number(2) == version
    body.take(32)
    assert not body.vector(1).read()
    ids = body.vector(2)
    suites = [ids.number(2) for _ in range(len(ids.getvalue()) // 2)]
    assert suites and not ids.read()
    methods = body.vector(1).read()
    ext = {}
    if version > 0x0300:
        extensions = body.vector(2)
        while extensions.tell() < len(extensions.getvalue()):
            kind = extensions.number(2)
            assert kind not in ext
            ext[kind] = extensions.vector(2).read()
    assert not body.read()
    return suites, methods, ext


@pytest.mark.parametrize(("host", "expected"), [
    ("probe.example.", b"\0\x10\0\0\rprobe.example"),
    ("", None), (".", None), ("127.0.0.1", None), ("127.0.0.1.", None), ("::1", None),
])
def test_sni_on_wire(host, expected):
    _, _, sockets = run(host=host)
    _, _, ext = tls_offer(sockets["accepts_ec_suites"].request, 0x0303)
    assert ext.get(0) == expected


def test_offers_on_wire():
    _, rows, sockets = run()
    for name, sock in sockets.items():
        version = int(rows[name]["offered_version"], 16)
        if name == "sslv2":
            wire = Wire(sock.request)
            assert wire.number(2) == 0x8000 | (len(sock.request) - 2)
            assert (wire.number(1), wire.number(2)) == (1, 2)
            size, session, challenge = (wire.number(2) for _ in range(3))
            assert session == 0 and challenge == 32 and size % 3 == 0
            assert [wire.number(3) for _ in range(size // 3)] == rows[name]["offered"]
            wire.take(challenge)
            assert wire.read() == b""
            continue
        suites, methods, ext = tls_offer(sock.request, version)
        assert methods == (b"\1\0" if name == "compression_method" else b"\0")
        if name == "sslv3":
            assert {0x002F, 0x0035} <= set(suites)
            continue
        assert ext[0] == b"\0\x10\0\0\rprobe.example"
        groups = "000400170018" if name == "supports_p256_or_p384" else "0006001d00170018"
        assert ext[10] == bytes.fromhex(groups) and ext[11] == b"\1\0"
        if version == 0x0303:
            algorithms = Wire(ext[13])
            assert algorithms.vector(2).read() and not algorithms.read()
        if name == "supports_p256_or_p384":
            assert suites == rows[name]["offered"]
            assert set(suites) == {0xC02F, 0xC030, 0xC02B, 0xC02C, 0xC027, 0xC023, 0xC013, 0xC009, 0xFF}
        elif name.startswith("accepts_"):
            assert suites == rows[name]["offered"]
            base, _, scope = name.partition("@")
            assert version == {"tls10": 0x0301, "tls11": 0x0302}.get(scope, 0x0303)
            if base == "accepts_3des":
                assert set(suites) == {10, 19, 22, 0xC003, 0xC008, 0xC00D, 0xC012}
            elif base == "accepts_null_or_anon":
                assert set(suites) <= {1, 2, 59, 0xC001, 0xC006, 0xC00B, 0xC010, 23, 24, 25,
                                       26, 27, 52, 58, 108, 109, 166, 167, *range(0xC015, 0xC01A)}
            else:
                assert set(suites) == {0xC02F, 0xC030, 0xC02B, 0xC02C, 0xC031, 0xC032, 0xC02D, 0xC02E,
                                       0xC027, 0xC023, 0xC013, 0xC009, 0xC00E, 0xC004}
        elif not name.startswith("suite_control"):
            assert 0xFF in suites
        if name == "heartbeat":
            assert ext[15] == b"\1"
        elif name == "truncated_hmac":
            assert ext[4] == b""
            assert set(suites) == {0xC027, 0xC023, 0xC013, 0xC009, 0x0067, 0x0033, 0x003C, 0x002F, 0x0035, 0xFF}
        elif name == "raw_public_key_accepted":
            assert ext[20] == b"\2\2\0"
        elif name == "fallback_scsv_rejected":
            assert version == 0x0302 and 0x5600 in suites
            assert {0xC009, 0xC00A} <= set(suites)


@pytest.mark.parametrize(("at_tls12", "at_tls10", "expected"), [
    (alert(40), record(hello(0x000A, version=0x0301)), True),   # 3DES kept only for TLS 1.0 (CDN case)
    (record(hello(0x000A)), alert(40), True),
    (alert(40), alert(70), None),                                 # Version scope is resolved by the native adapter.
    (alert(40), alert(40), None),
    (alert(70), alert(40), None),                                 # TLS 1.2 result unknown
    (alert(40), b"", None)])
def test_legacy_suites_also_tried_at_tls10(at_tls12, at_tls10, expected):
    fields, rows, _ = run(**{"accepts_3des": at_tls12, "accepts_3des@tls10": at_tls10})
    assert fields["accepts_3des"] is expected
    assert "accepts_3des@tls10" not in fields and rows["accepts_3des@tls10"]["offered_version"] == "0x0301"


@pytest.mark.parametrize("field", ["accepts_3des", "accepts_null_or_anon"])
def test_legacy_suite_refusal_stays_unknown_when_tls10_misses_deadline(monkeypatch, field):
    clock = 0
    probed = NAMES[:NAMES.index(field) + 1]
    sockets = [Socket(alert(40)) for _ in probed]

    def close_last():
        nonlocal clock
        Socket.close(sockets[-1])
        clock = 1

    monkeypatch.setattr(hello_probe.time, "monotonic", lambda: clock)
    monkeypatch.setattr(sockets[-1], "close", close_last)
    connections = iter(sockets)
    fields, evidence = probe_capabilities(lambda: next(connections), "probe.example", deadline=1)
    assert tuple(row["probe"] for row in evidence) == probed
    assert evidence[-1]["decided"] is None  # The matching control missed the deadline.
    assert fields[field] is None


@pytest.mark.parametrize("control", [alert(40), b"", record(hello(0x002F, version=0x0301))])
def test_suite_refusal_requires_control_at_offered_version(control):
    _, rows, _ = run(accepts_3des=alert(40), **{"suite_control@tls12": control})
    refusal = rows["accepts_3des"]
    assert refusal["decided"] is None and refusal["alert_reason"] == "handshake_failure"
    assert "control_probe" not in refusal


@pytest.mark.parametrize(("field", "rule", "suite"), [
    ("accepts_3des", "NIST-NO-3DES", 0x000A),
    ("accepts_null_or_anon", "NIST-NO-NULL-ANON", 0x0034),
])
@pytest.mark.parametrize(("tls11", "tls12_reply", "tls10_reply", "tls11_reply", "expected"), [
    (True, alert(40), alert(71), alert(40), "pass"),      # TLS 1.1 covered by its own probe
    (None, alert(40), alert(71), alert(40), "pass"),
    (True, alert(40), alert(71), b"", "pass"),            # closed before any byte while its control works
    (True, alert(40), alert(71), alert(40)[:3], "unknown"),  # TLS 1.1 accepted, reply cut short
    (False, alert(40), alert(71), b"", "pass"),           # TLS 1.1 refused outright
    (False, alert(80), alert(40), alert(40), "unknown"),
    (False, alert(70), alert(40), alert(40), "unknown"),
    (False, alert(40), b"", alert(40), "pass"),
    (False, alert(40), alert(40)[:3], alert(40), "unknown"),
    (True, alert(40), "selected", alert(40), "fail"),
])
@pytest.mark.parametrize("main_version", ["TLSv1.2", "TLSv1.3"])
def test_weak_suite_verdict_covers_legacy_versions(field, rule, suite, tls11, tls12_reply, tls10_reply, tls11_reply,
                                                  expected, main_version):
    if tls10_reply == "selected":
        tls10_reply = record(hello(suite, version=0x0301))
    caps, rows, _ = run(**{field: tls12_reply, f"{field}@tls10": tls10_reply, f"{field}@tls11": tls11_reply})
    normalized = {"negotiated_version": main_version,
                  "supported_versions": {"TLSv1.2": True, "TLSv1.1": tls11, "TLSv1": True}}
    normalized["observation_fields"] = native.hello_observations(caps, list(rows.values()), normalized, "127.0.0.1")
    finding = next(f for f in evaluate(normalized, "fixture", "2026-12-05T00:00:00Z")["findings"]
                   if f["rule_id"] == rule)
    assert finding["status"] == expected
    assert finding["evidence"][0]["conditions"]["accepts_tls11"] is tls11
    probe = finding["evidence"][0]["probe"]
    assert probe["kind"] == f"hello:{field}{'@tls10' if expected == 'fail' else ''}"
    if expected == "pass":
        assert rows[field]["alert_reason"] == "handshake_failure"
        assert rows[f"{field}@tls10"]["alert_reason"] == ("insufficient_security" if tls10_reply == alert(71) else None)
        offered = {ref["offered_version"] for ref in [probe, *probe["related"]]}
        assert {"TLSv1", "TLSv1.2"} <= offered and (tls11 is False or "TLSv1.1" in offered)


def test_rederive_withdraws_earlier_fields_and_fills_versions(client):
    from datetime import datetime, timezone
    from backend.models import Domain, ScanJob, ScanResult
    from backend.rederive_hello import rederive
    rows = [{"probe": "sslv2", "outcome": "no_answer", "error": "unexpected record", "decided": False,
             "control_probe": "suite_control@tls12"},
            {"probe": "truncated_hmac", "outcome": "alert", "alert": 40, "decided": False},
            {"probe": "suite_control@tls10", "offered_version": "0x0301", "outcome": "server_hello",
             "server_version": "0x0301"}]
    sessions = client.app.state.sessions
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    with sessions() as db:
        domain = Domain(name="rederive.vn", source="fixture")
        db.add(domain)
        db.flush()
        job = ScanJob(domain_id=domain.id, config={}, status="completed")
        db.add(job)
        db.flush()
        db.add(ScanResult(job_id=job.id, status="success", endpoint={"ip": "192.0.2.1"}, tool_name="fixture",
                          tool_version="1", parameters={"mode": "live"}, started_at=now, finished_at=now,
                          raw={"hello_probes": rows},
                          normalized={"supported_versions": {"TLSv1": None, "TLSv1.2": True},
                                      "observation_fields": {"accepts_ssl": False, "truncated_hmac": False},
                                      "rederived": {"by": "old", "fields": ["accepts_ssl", "truncated_hmac"]}}))
        db.commit()
    assert rederive(sessions) == 1
    assert rederive(sessions) == 0
    with sessions() as db:
        stored = db.query(ScanResult).one()
    assert stored.normalized["observation_fields"] == {}
    assert stored.normalized["supported_versions"]["TLSv1"] is True
    assert stored.normalized["rederived"]["fields"] == ["supported_versions.TLSv1"]
    assert "control_probe" not in stored.raw["hello_probes"][0] and stored.raw["hello_probes"][1]["decided"] is None


def test_versions_from_controls_uses_the_version_the_server_chose():
    from scanner.hello_probe import versions_from_controls
    rows = [{"probe": "suite_control@tls10", "offered_version": "0x0301", "outcome": "server_hello", "server_version": "0x0300"},
            {"probe": "suite_control@tls11", "offered_version": "0x0302", "outcome": "server_hello", "server_version": "0x0302"},
            {"probe": "suite_control@tls12", "offered_version": "0x0303", "outcome": "server_hello", "server_version": "0x0303"}]
    assert {k: v[0] for k, v in versions_from_controls(rows).items()} == {"TLSv1": False, "TLSv1.1": True}
    rows[1]["outcome"] = "alert"
    assert set(versions_from_controls(rows)) == {"TLSv1"}
