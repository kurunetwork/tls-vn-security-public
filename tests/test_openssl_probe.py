"""Unit and optional localhost integration tests for scanner.openssl_probe."""

from __future__ import annotations

import io
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from scanner import openssl_probe


def _sample_cert_pem_and_der() -> tuple[str, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        cert.public_bytes(serialization.Encoding.DER),
    )


def test_parse_tls13_golden_output():
    pem, der = _sample_cert_pem_and_der()
    sample = f"""CONNECTED(00000003)
TLS server extension "supported versions" (id=43), len=2
TLS server extension "key share" (id=51), len=1124
OCSP response: no response sent
---
Certificate chain
 0 s:CN=localhost
   i:CN=localhost
{pem}---
Server certificate
{pem}subject=CN=localhost
issuer=CN=localhost
---
Peer signing digest: SHA256
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 18 (self-signed certificate)
---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Verify return code: 18 (self-signed certificate)
---
"""
    parsed = openssl_probe.parse_session_output(sample)
    assert parsed["ok"] is True
    assert parsed["error"] is None
    assert parsed["tls_version"] == "1.3"
    assert parsed["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert parsed["fields"]["signature_scheme"] == 0x0403
    assert parsed["fields"]["group_id"] == 4588
    # Extensions only apply to TLS <= 1.2
    assert parsed["fields"]["encrypt_then_mac"] is None
    assert parsed["fields"]["extended_master_secret"] is None
    assert parsed["fields"]["secure_renegotiation"] is None
    assert parsed["fields"]["ocsp_stapled"] is False
    # Leaf echoed under Server certificate must not duplicate chain_ders[0]
    assert parsed["chain_ders"] == [der]


def test_parse_tls12_golden_extensions_ocsp_and_combo_signature():
    sample = """CONNECTED(00000003)
TLS server extension "renegotiation info" (id=65281), len=1
TLS server extension "encrypt-then-mac" (id=22), len=0
TLS server extension "extended master secret" (id=23), len=0
OCSP response:
======================================
OCSP Response Data:
    OCSP Response Status: successful (0x0)
======================================
---
Peer signing digest: SHA256
Peer signature type: RSA-PSS
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES256-GCM-SHA384
    Verify return code: 0 (ok)
---
"""
    parsed = openssl_probe.parse_session_output(sample)
    assert parsed["ok"] is True
    assert parsed["tls_version"] == "1.2"
    assert parsed["cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
    assert parsed["fields"]["signature_scheme"] == 0x0804
    assert parsed["fields"]["group_id"] == 29
    assert parsed["fields"]["encrypt_then_mac"] is True
    assert parsed["fields"]["extended_master_secret"] is True
    assert parsed["fields"]["secure_renegotiation"] is True
    assert parsed["fields"]["ocsp_stapled"] is True


def test_parse_tls12_absent_extensions_unnamed_dh_and_ecdsa_combo():
    sample = """CONNECTED(00000003)
TLS server extension "session ticket" (id=35), len=0
Peer signing digest: SHA384
Peer signature type: ECDSA
Peer Temp Key: DH, 2048 bits
---
New, TLSv1.2, Cipher is DHE-RSA-AES256-GCM-SHA384
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : DHE-RSA-AES256-GCM-SHA384
    Verify return code: 0 (ok)
---
"""
    parsed = openssl_probe.parse_session_output(sample)
    assert parsed["ok"] is True
    assert parsed["fields"]["signature_scheme"] == 0x0503
    assert parsed["fields"]["group_id"] is None
    assert parsed["fields"]["encrypt_then_mac"] is False
    assert parsed["fields"]["extended_master_secret"] is False
    assert parsed["fields"]["secure_renegotiation"] is False
    assert parsed["fields"]["ocsp_stapled"] is None


def test_parse_tls12_named_ecdh_and_unknown_signature():
    sample = """Peer signing digest: SHA256
Peer signature type: UNKNOWN_ALG
Peer Temp Key: ECDH, P-384, 384 bits
New, TLSv1.2, Cipher is ECDHE-ECDSA-AES256-GCM-SHA384
Verify return code: 0 (ok)
---
"""
    parsed = openssl_probe.parse_session_output(sample)
    assert parsed["ok"] is True
    assert parsed["fields"]["signature_scheme"] is None
    assert parsed["fields"]["group_id"] == 24


def test_parse_failed_handshake_and_raw_truncation():
    stdout = "A" * 9000 + "\nNew, (NONE), Cipher is (NONE)\n"
    stderr = "40A0:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure"
    parsed = openssl_probe.parse_session_output(stdout, stderr)
    assert parsed["ok"] is False
    assert "handshake failure" in parsed["error"]
    assert parsed["tls_version"] is None
    assert parsed["cipher"] is None
    assert all(v is None for v in parsed["fields"].values())
    assert parsed["chain_ders"] == []
    assert len(parsed["raw"]) == 8000


@pytest.mark.parametrize("version", ["1.2", "1.3"])
def test_post_verify_peer_data_cannot_flip_markers(version):
    pem, _ = _sample_cert_pem_and_der()
    cipher = "DHE-RSA-AES256-GCM-SHA384" if version == "1.2" else "TLS_AES_256_GCM_SHA384"
    base = f"CONNECTED(00000003)\nNew, TLSv{version}, Cipher is {cipher}\n"
    if version == "1.2":
        base += f"SSL-Session:\n    Protocol: TLSv1.2\n    Cipher: {cipher}\n    "
    base += "Verify return code: 0 (ok)\n"
    fake_peer_data = (
        "New, (NONE), Cipher is (NONE)\n"
        "SSL-Session:\n"
        "    Protocol: TLSv1.1\n"
        "    Cipher: FAKE-CIPHER\n"
        '    TLS server extension "encrypt-then-mac" (id=22), len=0\n'
        '    TLS server extension "extended master secret" (id=23), len=0\n'
        '    TLS server extension "renegotiation info" (id=65281), len=1\n'
        "    OCSP Response Status: successful (0x0)\n"
        "    Peer signature type: rsa_pss_rsae_sha256\n"
        "    Negotiated TLS1.3 group: X25519MLKEM768\n"
        "    Peer Temp Key: X25519, 253 bits\n"
        f"{pem}\n"
    )
    parsed = openssl_probe.parse_session_output(base + fake_peer_data)
    assert parsed["ok"] is True
    assert (parsed["tls_version"], parsed["cipher"]) == (version, cipher)
    assert all(v is None for v in parsed["fields"].values())
    assert parsed["chain_ders"] == []

    # The fake TLS 1.2 session block cannot supply a missing handshake summary.
    verify_only = "Verify return code: 0 (ok)\n"
    assert openssl_probe.parse_session_output(verify_only + fake_peer_data)["ok"] is False


def test_failed_handshake_incomplete_or_stderr_error_returns_ok_false():
    # Even an SSL-Session block with protocol and cipher needs the verification line.
    incomplete = (
        'TLS server extension "encrypt-then-mac" (id=22), len=0\n'
        "Peer signature type: rsa_pss_rsae_sha256\n"
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
        "SSL-Session:\n"
        "    Protocol  : TLSv1.2\n"
        "    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n"
    )
    res_inc = openssl_probe.parse_session_output(incomplete)
    assert res_inc["ok"] is False
    assert res_inc["tls_version"] is None
    assert res_inc["cipher"] is None
    assert all(v is None for v in res_inc["fields"].values())
    assert res_inc["chain_ders"] == []

    # TLS 1.3 mTLS failure: New + Verify return code printed, then stderr reports alert.
    mtls_stdout = (
        "Peer signature type: ecdsa_secp256r1_sha256\n"
        "Negotiated TLS1.3 group: X25519MLKEM768\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Verify return code: 18 (self-signed certificate)\n"
        "---\n"
    )
    mtls_stderr = (
        "Connecting to 127.0.0.1\n"
        "depth=0 CN=localhost\n"
        "verify error:num=18:self-signed certificate\n"
        "verify return:1\n"
        "B4600000:error:0A00045C:SSL routines:ssl3_read_bytes:"
        "tlsv13 alert certificate required:rec_layer_s3.c:918:SSL alert number 116\n"
    )
    res_mtls = openssl_probe.parse_session_output(mtls_stdout, mtls_stderr)
    assert res_mtls["ok"] is False
    assert res_mtls["tls_version"] is None
    assert res_mtls["cipher"] is None
    assert all(v is None for v in res_mtls["fields"].values())

    # Complete SSL-Session block with stderr handshake failure or errno before DONE -> False.
    complete_stdout = (
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
        "SSL-Session:\n"
        "    Protocol  : TLSv1.2\n"
        "    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n"
        "    Verify return code: 0 (ok)\n"
        "---\n"
    )
    for err_line in (
        "SSL3 alert read:fatal:handshake failure\n",
        "read:errno=104\n",
    ):
        res_err = openssl_probe.parse_session_output(complete_stdout, err_line)
        assert res_err["ok"] is False
        assert all(v is None for v in res_err["fields"].values())

    # Cert subject CN containing 'alert' must NOT falsely fail a good handshake.
    benign_stderr = (
        "Connecting to 127.0.0.1\n"
        "depth=0 CN=alerts.example.test\n"
        "verify error:num=18:self-signed certificate\n"
        "verify return:1\n"
        "DONE\n"
    )
    res_ok = openssl_probe.parse_session_output(complete_stdout, benign_stderr)
    assert res_ok["ok"] is True
    assert openssl_probe.parse_session_output(
        complete_stdout, benign_stderr, returncode=1
    )["ok"] is True
    error = "read:errno=104\n"
    assert openssl_probe.parse_session_output(
        error + complete_stdout, returncode=1
    )["ok"] is False
    assert openssl_probe.parse_session_output(
        complete_stdout + error, returncode=1
    )["ok"] is True


def test_parse_renegotiation_markers():
    ok_stdout = (
        "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
        "SSL-Session:\n"
        "    Protocol  : TLSv1.2\n"
        "    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n"
        "    Verify return code: 0 (ok)\n"
        "---\n"
    )

    accepted_stderr = (
        "RENEGOTIATING\n"
        "SSL_connect:SSL negotiation finished successfully\n"
        "SSL_connect:SSLv3/TLS write client hello\n"
        "SSL_connect:SSLv3/TLS read server hello\n"
        "verify error:num=18:self-signed certificate\n"
        "verify return:1\n"
        "SSL_connect:SSLv3/TLS read finished\n"
        "DONE\n"
        "SSL3 alert write:warning:close notify\n"
    )
    assert openssl_probe.parse_renegotiation_output(ok_stdout, accepted_stderr, 0) is True

    # Completed 2nd handshake followed by peer close_notify must STILL be True (Codex #4).
    accepted_then_close_notify = (
        "RENEGOTIATING\n"
        "SSL_connect:SSL negotiation finished successfully\n"
        "SSL_connect:SSLv3/TLS write client hello\n"
        "SSL_connect:SSLv3/TLS read server hello\n"
        "SSL_connect:SSLv3/TLS read finished\n"
        "SSL3 alert read:warning:close notify\n"
        "DONE\n"
    )
    assert (
        openssl_probe.parse_renegotiation_output(ok_stdout, accepted_then_close_notify, 0)
        is True
    )

    # Completion via SSL negotiation finished successfully AFTER write client hello + close_notify -> True.
    accepted_via_finished_line = (
        "RENEGOTIATING\n"
        "SSL_connect:SSLv3/TLS write client hello\n"
        "SSL_connect:SSLv3/TLS read server hello\n"
        "SSL_connect:SSL negotiation finished successfully\n"
        "SSL3 alert read:warning:close notify\n"
    )
    assert (
        openssl_probe.parse_renegotiation_output(ok_stdout, accepted_via_finished_line, 0)
        is True
    )

    # Real OpenSSL 3 default s_server rejection: leading 'SSL negotiation finished successfully'
    # closes the 1st handshake BEFORE write client hello, then peer sends warning:no renegotiation.
    rejected_stderr = (
        "RENEGOTIATING\n"
        "SSL_connect:SSL negotiation finished successfully\n"
        "SSL_connect:SSLv3/TLS write client hello\n"
        "SSL3 alert read:warning:no renegotiation\n"
        "SSL3 alert write:fatal:handshake failure\n"
        "SSL_connect:error in error\n"
        "0C660000:error:0A000153:SSL routines:ssl3_read_bytes:no renegotiation:rec_layer_s3.c:935:\n"
    )
    assert openssl_probe.parse_renegotiation_output(ok_stdout, rejected_stderr, 1) is False

    # Peer close_notify DURING 2nd handshake (before completion) -> False.
    close_during_reneg = (
        "RENEGOTIATING\n"
        "SSL_connect:SSLv3/TLS write client hello\n"
        "SSL3 alert read:warning:close notify\n"
    )
    assert openssl_probe.parse_renegotiation_output(ok_stdout, close_during_reneg, 0) is False

    closed_stderr = "RENEGOTIATING\nDONE\n"
    assert openssl_probe.parse_renegotiation_output(ok_stdout, closed_stderr, 0) is None

    # Nonzero exit with NO RENEGOTIATING -> None.
    assert openssl_probe.parse_renegotiation_output(ok_stdout, "local error\n", 1) is None

    # Truncated output after RENEGOTIATING with local error / nonzero exit and no peer alert/EOF -> None.
    truncated_stderr = "RENEGOTIATING\nSSL_connect:SSLv3/TLS write client hello\n"
    assert openssl_probe.parse_renegotiation_output(ok_stdout, truncated_stderr, 1) is None

    failed_stdout = "New, (NONE), Cipher is (NONE)\n"
    assert openssl_probe.parse_renegotiation_output(failed_stdout, "", 1) is None

    for peer_error in (
        "error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:"
        "rec_layer_s3.c:SSL alert number 40",
        "error:0A000126:SSL routines:ssl3_read_n:unexpected eof while reading",
        "read:errno=104",
        "read:Connection reset by peer",
    ):
        assert openssl_probe.parse_renegotiation_output(
            ok_stdout, f"RENEGOTIATING\n{peer_error}\n", 1
        ) is False
        assert openssl_probe.parse_renegotiation_output(
            ok_stdout, f"{peer_error}\nRENEGOTIATING\nDONE\n", 1
        ) is None

    for local_error in (
        "SSL_connect:error in error",
        "SSL3 alert write:fatal:handshake failure",
        "error:SSL routines:ssl3_write_bytes:SSL alert number 40",
        "write:errno=32",
        "local error",
    ):
        assert openssl_probe.parse_renegotiation_output(
            ok_stdout, f"RENEGOTIATING\n{local_error}\nDONE\n", 1
        ) is None

    assert openssl_probe.parse_renegotiation_output(
        ok_stdout + rejected_stderr, "", 1
    ) is None


class _FakePopen:
    def __init__(
        self,
        argv,
        *,
        stdout_bytes: bytes = b"",
        stderr_bytes: bytes = b"",
        returncode: int = 0,
        timeout_exc: bool = False,
        on_wait=None,
    ):
        self.argv = argv
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(stdout_bytes)
        self.stderr = io.BytesIO(stderr_bytes)
        self.returncode = returncode
        self._timeout_exc = timeout_exc
        self._on_wait = on_wait
        self.killed = False
        self.wait_timeouts: list[float | None] = []
        self.written_stdin = b""

        orig_close = self.stdin.close

        def _capture_close():
            if not self.stdin.closed:
                self.written_stdin = self.stdin.getvalue()
            orig_close()

        self.stdin.close = _capture_close

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        if self._on_wait is not None:
            self._on_wait(timeout)
        if self._timeout_exc and not self.killed:
            raise subprocess.TimeoutExpired(self.argv, timeout or 0)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.mark.parametrize("bad_ip", ["example.com", "not-an-ip", "999.0.0.1", "127.0.0.1:443", ""])
def test_invalid_ip_raises_value_error(bad_ip):
    deadline = time.monotonic() + 5
    with pytest.raises(ValueError):
        openssl_probe.session_probe(bad_ip, 443, "example.com", deadline)
    with pytest.raises(ValueError):
        openssl_probe.client_renegotiation_probe(bad_ip, 443, "example.com", deadline)


def test_ipv6_brackets_and_argv_without_shell(monkeypatch):
    seen_calls = []

    def fake_popen(argv, **kwargs):
        assert "capture_output" not in kwargs
        if argv[1:] == ["version"]:
            proc = _FakePopen(argv, stdout_bytes=b"OpenSSL 3.5.5\n", returncode=0)
        else:
            proc = _FakePopen(
                argv,
                stdout_bytes=(
                    b"New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
                    b"SSL-Session:\n"
                    b"    Protocol  : TLSv1.3\n"
                    b"    Cipher    : TLS_AES_128_GCM_SHA256\n"
                    b"    Verify return code: 0 (ok)\n"
                    b"---\n"
                ),
                returncode=0,
            )
        seen_calls.append((argv, kwargs, proc))
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setitem(openssl_probe._VERSION_CACHE, "openssl", "OpenSSL 3.5.5")

    res = openssl_probe.session_probe("::1", 8443, "example.test", time.monotonic() + 5)
    assert res["ok"] is True
    argv, kwargs, proc = seen_calls[-1]
    assert "-connect" in argv and argv[argv.index("-connect") + 1] == "[::1]:8443"
    assert "-servername" in argv and argv[argv.index("-servername") + 1] == "example.test"
    assert kwargs.get("shell", False) is False
    assert proc.written_stdin == b""


def test_timeout_path_returns_error_and_none_fields(monkeypatch):
    created = []

    def fake_popen(argv, **kwargs):
        proc = _FakePopen(
            argv,
            stdout_bytes=b"partial",
            stderr_bytes=b"err",
            timeout_exc=True,
        )
        created.append(proc)
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setitem(openssl_probe._VERSION_CACHE, "openssl", "OpenSSL 3.5.5")

    res = openssl_probe.session_probe("127.0.0.1", 443, "localhost", time.monotonic() + 2)
    assert res["tool"] == "openssl s_client"
    assert res["tool_version"] == "OpenSSL 3.5.5"
    assert res["ok"] is False
    assert res["error"] is not None and "timeout" in res["error"].lower()
    assert res["tls_version"] is None
    assert res["cipher"] is None
    assert all(v is None for v in res["fields"].values())
    assert res["chain_ders"] == []
    assert "partial" in res["raw"]
    assert created[-1].killed is True

    reneg = openssl_probe.client_renegotiation_probe(
        "127.0.0.1", 443, "localhost", time.monotonic() + 2
    )
    assert reneg is None
    assert created[-1].killed is True


def test_timeout_capped_at_10s_and_expired_deadline_skips_popen(monkeypatch):
    calls = []

    def fake_popen(argv, **kwargs):
        proc = _FakePopen(
            argv,
            stdout_bytes=(
                b"New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
                b"SSL-Session:\n"
                b"    Protocol  : TLSv1.3\n"
                b"    Cipher    : TLS_AES_128_GCM_SHA256\n"
                b"    Verify return code: 0 (ok)\n"
                b"---\n"
            ),
            returncode=0,
        )
        calls.append((argv, proc))
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setitem(openssl_probe._VERSION_CACHE, "openssl", "OpenSSL 3.5.5")

    # Expired deadline must not spawn any subprocess.
    expired = time.monotonic() - 1.0
    res_dead = openssl_probe.session_probe("127.0.0.1", 443, "localhost", expired)
    assert res_dead["ok"] is False
    assert res_dead["error"] is not None and "deadline" in res_dead["error"].lower()
    assert all(v is None for v in res_dead["fields"].values())
    assert openssl_probe.client_renegotiation_probe("127.0.0.1", 443, "localhost", expired) is None
    assert calls == []

    # Large deadline must cap subprocess timeout to 10 s for both probes.
    far_deadline = time.monotonic() + 60.0
    openssl_probe.session_probe("127.0.0.1", 443, "localhost", far_deadline)
    assert calls[-1][1].wait_timeouts[0] == pytest.approx(10.0, abs=0.05)

    openssl_probe.client_renegotiation_probe("127.0.0.1", 443, "localhost", far_deadline)
    assert calls[-1][1].wait_timeouts[0] == pytest.approx(10.0, abs=0.05)


def test_run_bounded_shares_one_deadline_across_wait_and_reader_joins(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(openssl_probe.time, "monotonic", lambda: now[0])

    def consume_wait(_timeout):
        now[0] += 1.5

    proc = _FakePopen(["openssl"], timeout_exc=True, on_wait=consume_wait)
    monkeypatch.setattr(openssl_probe.subprocess, "Popen", lambda *args, **kwargs: proc)
    joins = []

    class StalledReader:
        def __init__(self, **_kwargs):
            pass

        def start(self):
            pass

        def join(self, timeout):
            joins.append(timeout)
            now[0] += timeout

        def is_alive(self):
            return True

    monkeypatch.setattr(openssl_probe.threading, "Thread", StalledReader)
    result = openssl_probe._run_bounded(["openssl"], timeout=4.0)
    assert proc.killed
    assert proc.wait_timeouts == [4.0, 1.0]
    assert joins == [1.0, 0.0]
    assert now[0] == 104.0
    assert result.incomplete


def test_reader_error_after_valid_handshake_marks_output_incomplete(monkeypatch):
    class BrokenPipe(io.BytesIO):
        def read1(self, size):
            raise OSError("pipe read failed")

    def fake_popen(argv, **_kwargs):
        proc = _FakePopen(
            argv,
            stdout_bytes=(
                b"New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
                b"Verify return code: 0 (ok)\n"
            ),
        )
        proc.stderr = BrokenPipe()
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setitem(openssl_probe._VERSION_CACHE, "openssl", "OpenSSL 3.5.5")
    deadline = time.monotonic() + 5
    res = openssl_probe.session_probe("127.0.0.1", 443, "localhost", deadline)
    assert res["ok"] is False
    assert res["error"] == "incomplete_output"
    assert res["tls_version"] is None and res["cipher"] is None
    assert all(v is None for v in res["fields"].values())
    assert openssl_probe.client_renegotiation_probe(
        "127.0.0.1", 443, "localhost", deadline
    ) is None


def test_version_lookup_respects_deadline_and_recomputes_remaining(monkeypatch):
    fake_now = [100.0]
    monkeypatch.setattr(openssl_probe.time, "monotonic", lambda: fake_now[0])
    binary = "openssl-uncached-test"
    monkeypatch.delitem(openssl_probe._VERSION_CACHE, binary, raising=False)

    calls = []

    def fake_popen(argv, **kwargs):
        if argv[1:] == ["version"]:
            # Advance clock during version lookup to exhaust a tight budget.
            def _consume_budget(_t):
                fake_now[0] += 3.0

            proc = _FakePopen(argv, stdout_bytes=b"OpenSSL 3.5.5\n", on_wait=_consume_budget)
        else:
            proc = _FakePopen(argv, stdout_bytes=b"")
        calls.append((argv, proc))
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)

    # 1. Expired deadline on cache miss: must not run `openssl version` or `s_client`.
    res_exp = openssl_probe.session_probe("127.0.0.1", 443, "localhost", 99.0, openssl=binary)
    assert res_exp["ok"] is False
    assert "deadline" in res_exp["error"].lower()
    assert calls == []

    # 2. Tight deadline (2s): version gets timeout=min(2, 5)=2, exhausts budget -> s_client skipped.
    res_tight = openssl_probe.session_probe("127.0.0.1", 443, "localhost", 102.0, openssl=binary)
    assert res_tight["ok"] is False
    assert "deadline" in res_tight["error"].lower()
    assert len(calls) == 1
    assert calls[0][0] == [binary, "version"]
    assert calls[0][1].wait_timeouts[0] == pytest.approx(2.0)

    # 3. Large deadline (60s) on fresh cache miss: version gets min(60, 5)=5, s_client gets min(57, 10)=10.
    binary2 = "openssl-uncached-test-2"
    monkeypatch.delitem(openssl_probe._VERSION_CACHE, binary2, raising=False)
    calls.clear()
    fake_now[0] = 200.0
    openssl_probe.session_probe("127.0.0.1", 443, "localhost", 260.0, openssl=binary2)
    assert len(calls) == 2
    assert calls[0][0] == [binary2, "version"]
    assert calls[0][1].wait_timeouts[0] == pytest.approx(5.0)
    assert calls[1][0][1] == "s_client"
    assert calls[1][1].wait_timeouts[0] == pytest.approx(10.0)


def test_output_limit_kills_process_and_returns_none_fields(monkeypatch):
    created = []
    half_over = (openssl_probe.MAX_OUTPUT_BYTES // 2) + 4096

    def fake_popen(argv, **kwargs):
        proc = _FakePopen(
            argv,
            stdout_bytes=b"A" * half_over,
            stderr_bytes=b"B" * half_over,
            returncode=0,
        )
        created.append(proc)
        return proc

    monkeypatch.setattr(openssl_probe.subprocess, "Popen", fake_popen)
    monkeypatch.setitem(openssl_probe._VERSION_CACHE, "openssl", "OpenSSL 3.5.5")

    res = openssl_probe.session_probe("127.0.0.1", 443, "localhost", time.monotonic() + 5)
    assert res["ok"] is False
    assert res["error"] == "output_limit"
    assert res["tls_version"] is None
    assert res["cipher"] is None
    assert all(v is None for v in res["fields"].values())
    assert res["chain_ders"] == []
    assert created[-1].killed is True

    reneg = openssl_probe.client_renegotiation_probe(
        "127.0.0.1", 443, "localhost", time.monotonic() + 5
    )
    assert reneg is None
    assert created[-1].killed is True


def _free_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def ascii_tmp():
    # Windows OpenSSL builds cannot open non-ASCII paths (e.g. a Vietnamese user name in %TEMP%).
    root = Path(__file__).resolve().parents[1] / ".tmp"
    root.mkdir(exist_ok=True)
    path = Path(tempfile.mkdtemp(dir=root))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary not on PATH")
@pytest.mark.parametrize("server_options, early_status, accepted, psk_mode", [
    (["-early_data", "-no_anti_replay", "-max_early_data", "16384"], "accepted", True, 1),
    # Stateless tickets: with anti-replay on, s_server drops the stateful session when the
    # ticket connection ends uncleanly (s_server -www does not close after HEAD).
    (["-www", "-max_early_data", "16384", "-no_anti_replay"], "rejected", False, 1),
    (["-www"], "not sent", False, 1),
    (["-www", "-allow_no_dhe_kex", "-prefer_no_dhe_kex"], "not sent", False, 0),
])
def test_resumption_localhost_s_server(ascii_tmp, server_options, early_status, accepted, psk_mode):
    tmp_path = ascii_tmp
    if psk_mode == 0:
        help_text = subprocess.run(["openssl", "s_server", "-help"], capture_output=True, timeout=5).stderr
        if b"-prefer_no_dhe_kex" not in help_text:
            pytest.skip("OpenSSL server cannot prefer psk_ke")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=5)
    port = _free_localhost_port()
    with (tmp_path / "server.log").open("wb") as log:
        server = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(cert),
                                   "-key", str(key), "-tls1_3", "-state", *server_options],
                                  stdin=subprocess.PIPE, stdout=log, stderr=log)

        def send_headers():
            # The interactive -early_data server needs application traffic to service its socket on Windows.
            try:
                server.stdin.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                server.stdin.flush()
                time.sleep(0.3)
                server.stdin.write(b"q\n")  # Close the first connection from s_server.
                server.stdin.flush()
            except OSError:
                pass

        response = threading.Timer(0.3, send_headers)
        try:
            time.sleep(0.35)
            if accepted:
                response.start()
            result = openssl_probe.resumption_probe("127.0.0.1", port, "localhost", time.monotonic() + 8)
        finally:
            server.terminate()
            server.wait(timeout=3)
            if accepted:
                response.cancel()
                response.join(timeout=1)
            server.stdin.close()
    assert result["fields"] == {"early_data_accepted": accepted, "resumption_psk_mode": psk_mode}, result
    ticket, resume = result["raw"]["attempts"]
    assert ticket["ticket_saved"] and ticket["handshake"].startswith("New, TLSv1.3,")
    assert resume["handshake"].startswith("Reused, TLSv1.3,")
    assert resume["early_data"] == f"Early data was {early_status}"
    assert "ServerHello" in resume["server_hello"]
    if early_status == "not sent":
        assert resume["ticket_max_early_data"] == 0
    assert "Resumption PSK" not in str(result) and "BEGIN SSL SESSION PARAMETERS" not in str(result)
    if accepted:
        server_log = (tmp_path / "server.log").read_text()
        assert "Early data received:" in server_log
        assert f"HEAD / HTTP/1.1\nHost: localhost:{port}\nUser-Agent: TLS-VN-Research/0.2\nConnection: close\n\n" in server_log


@pytest.mark.parametrize("handshake, expected", [("New", None), ("Reused", True)])
def test_resumption_requires_reuse_and_complete_server_hello(monkeypatch, handshake, expected):
    calls = []

    def run(argv, *, input_bytes, timeout):
        calls.append(argv)
        assert argv[argv.index("-connect") + 1] == "[::1]:8443"
        assert argv[argv.index("-servername") + 1] == "example.test"
        assert 0 < timeout <= 4
        request = b"HEAD / HTTP/1.1\r\nHost: example.test:8443\r\nUser-Agent: TLS-VN-Research/0.2\r\nConnection: close\r\n\r\n"
        if "-sess_out" in argv:
            assert input_bytes == request
            ticket = Path(argv[argv.index("-sess_out") + 1])
            ticket.write_text("-----BEGIN SSL SESSION PARAMETERS-----\nfake\n-----END SSL SESSION PARAMETERS-----\n")
            stdout = "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nVerify return code: 0 (ok)\n"
        else:
            assert input_bytes == b"" and Path(argv[argv.index("-early_data") + 1]).read_bytes() == request
            assert Path(argv[argv.index("-sess_in") + 1]).is_file()
            stdout = ("<<< TLS 1.3, Handshake [length 0030], ServerHello\n    02 00 00 2c\n"
                      f"{handshake}, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
                      "Early data was accepted\nVerify return code: 0 (ok)\n")
        return openssl_probe._BoundedResult(0, stdout, "", False, False, False)

    monkeypatch.setattr(openssl_probe, "_run_bounded", run)
    result = openssl_probe.resumption_probe("::1", 8443, "example.test", time.monotonic() + 4)
    assert result["fields"] == {"early_data_accepted": expected, "resumption_psk_mode": None}
    assert not Path(calls[0][calls[0].index("-sess_out") + 1]).parent.exists()


def test_resumption_expired_deadline(monkeypatch):
    monkeypatch.setattr(openssl_probe, "_run_bounded", lambda *a, **kw: pytest.fail("unexpected connection"))
    result = openssl_probe.resumption_probe("127.0.0.1", 443, "localhost", time.monotonic())
    assert result["fields"] == {"early_data_accepted": None, "resumption_psk_mode": None}
    assert result["raw"]["attempts"] == []


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl binary not on PATH")
def test_integration_localhost_s_server():
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .sign(key, hashes.SHA256())
    )

    with tempfile.TemporaryDirectory(prefix="openssl-probe-test-") as tmp:
        root = Path(tmp)
        cert_path = root / "cert.pem"
        key_path = root / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

        # 1. Default server (TLS 1.3): verify session_probe end-to-end.
        port = _free_localhost_port()
        srv = subprocess.Popen(
            [
                "openssl",
                "s_server",
                "-accept",
                f"127.0.0.1:{port}",
                "-cert",
                str(cert_path),
                "-key",
                str(key_path),
                "-www",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.35)
            res = openssl_probe.session_probe("127.0.0.1", port, "localhost", time.monotonic() + 8)
            assert res["ok"] is True, res
            assert res["tool"] == "openssl s_client"
            assert res["tool_version"]
            assert res["tls_version"] in ("1.2", "1.3")
            assert res["cipher"] is not None
            assert res["fields"]["signature_scheme"] is not None
            assert len(res["chain_ders"]) >= 1
        finally:
            srv.terminate()
            srv.wait(timeout=3)

        # 2. Default TLS 1.2 s_server (rejects client renegotiation by default) -> False.
        port_no_reneg = _free_localhost_port()
        srv_no = subprocess.Popen(
            [
                "openssl",
                "s_server",
                "-accept",
                f"127.0.0.1:{port_no_reneg}",
                "-cert",
                str(cert_path),
                "-key",
                str(key_path),
                "-no_tls1_3",
                "-www",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.35)
            assert (
                openssl_probe.client_renegotiation_probe(
                    "127.0.0.1", port_no_reneg, "localhost", time.monotonic() + 8
                )
                is False
            )
        finally:
            srv_no.terminate()
            srv_no.wait(timeout=3)

        # 3. TLS 1.2 server allowing client renegotiation -> True.
        port_reneg = _free_localhost_port()
        srv_yes = subprocess.Popen(
            [
                "openssl",
                "s_server",
                "-accept",
                f"127.0.0.1:{port_reneg}",
                "-cert",
                str(cert_path),
                "-key",
                str(key_path),
                "-no_tls1_3",
                "-client_renegotiation",
                "-www",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            time.sleep(0.35)
            assert (
                openssl_probe.client_renegotiation_probe(
                    "127.0.0.1", port_reneg, "localhost", time.monotonic() + 8
                )
                is True
            )
        finally:
            srv_yes.terminate()
            srv_yes.wait(timeout=3)


@pytest.mark.parametrize("line,expected", [("Secure Renegotiation IS NOT supported", False),
                                           ("Secure Renegotiation IS supported", True)])
def test_secure_renegotiation_from_summary_without_extension_lines(line, expected):
    stdout = ("CONNECTED(00000003)\n---\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n"
              f"{line}\n---\nSSL-Session:\n    Protocol  : TLSv1.2\n"
              "    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n    Verify return code: 0 (ok)\n---\n")
    assert openssl_probe.parse_session_output(stdout)["fields"]["secure_renegotiation"] is expected


def test_ticket_without_early_data_proves_no_0rtt_when_resumption_refused(monkeypatch):
    def fake_run(argv, *, input_bytes=b"", timeout, max_bytes=None):
        def out(stdout):
            return openssl_probe._BoundedResult(0, stdout, "", False, False, False)
        if "sess_id" in argv:
            return out("SSL-Session:\n    Max Early Data: 0\n")
        if "-sess_out" in argv:
            Path(argv[argv.index("-sess_out") + 1]).write_text(
                "-----BEGIN SSL SESSION PARAMETERS-----\nx\n-----END SSL SESSION PARAMETERS-----\n")
            return out("New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n    Verify return code: 0 (ok)\n"
                       "Post-Handshake New Session Ticket arrived:\n")
        # The server answers the resumption attempt with a full handshake.
        return out("New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nEarly data was not sent\n"
                   "    Verify return code: 0 (ok)\n")

    monkeypatch.setattr(openssl_probe, "_run_bounded", fake_run)
    result = openssl_probe.resumption_probe("192.0.2.1", 443, "example.vn", time.monotonic() + 30)
    assert result["fields"]["early_data_accepted"] is False
    assert result["raw"]["attempts"][1]["ticket_max_early_data"] == 0


def test_secure_renegotiation_summary_with_crlf():
    stdout = ("New, TLSv1.2, Cipher is AES128-SHA\r\nSecure Renegotiation IS supported\r\n"
              "Verify return code: 0 (ok)\r\n")
    assert openssl_probe.parse_session_output(stdout)["fields"]["secure_renegotiation"] is True
