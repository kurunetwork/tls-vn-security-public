"""OpenSSL s_client session, renegotiation and resumption probes."""

from __future__ import annotations

import ipaddress
import re
import ssl
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from scanner.hello_probe import _Cursor

MAX_RAW_CHARS = 8000
USER_AGENT = "TLS-VN-Research/0.2"  # every HTTP request the scanner sends names the research tool
MAX_OUTPUT_BYTES = 256 * 1024
MAX_SUBPROCESS_TIMEOUT = 10.0
MAX_VERSION_TIMEOUT = 5.0
TICKET_WAIT_SECONDS = 2.0
_READ_CHUNK_BYTES = 8192

_VERSION_CACHE: dict[str, str] = {}

_TLS_VERSION_MAP = {
    "TLSv1.3": "1.3",
    "TLSv1.2": "1.2",
    "TLSv1.1": "1.1",
    "TLSv1": "1.0",
    "TLSv1.0": "1.0",
    "SSLv3": "SSLv3",
    "SSLv2": "SSLv2",
}

_DIRECT_SIGNATURE_SCHEMES = {
    "rsa_pkcs1_sha1": 0x0201,
    "ecdsa_sha1": 0x0203,
    "rsa_pkcs1_sha256": 0x0401,
    "dsa_sha256": 0x0402,
    "ecdsa_secp256r1_sha256": 0x0403,
    "ecdsa_sha256": 0x0403,
    "rsa_pkcs1_sha384": 0x0501,
    "dsa_sha384": 0x0502,
    "ecdsa_secp384r1_sha384": 0x0503,
    "ecdsa_sha384": 0x0503,
    "rsa_pkcs1_sha512": 0x0601,
    "dsa_sha512": 0x0602,
    "ecdsa_secp521r1_sha512": 0x0603,
    "ecdsa_sha512": 0x0603,
    "rsa_pss_rsae_sha256": 0x0804,
    "rsa_pss_rsae_sha384": 0x0805,
    "rsa_pss_rsae_sha512": 0x0806,
    "ed25519": 0x0807,
    "ed448": 0x0808,
    "rsa_pss_pss_sha256": 0x0809,
    "rsa_pss_pss_sha384": 0x080A,
    "rsa_pss_pss_sha512": 0x080B,
    "ecdsa_brainpoolp256r1tls13_sha256": 0x081A,
    "ecdsa_brainpoolp384r1tls13_sha384": 0x081B,
    "ecdsa_brainpoolp512r1tls13_sha512": 0x081C,
}

_COMBO_SIGNATURE_SCHEMES = {
    ("RSA", "SHA1"): 0x0201,
    ("RSA", "SHA256"): 0x0401,
    ("RSA", "SHA384"): 0x0501,
    ("RSA", "SHA512"): 0x0601,
    ("DSA", "SHA256"): 0x0402,
    ("DSA", "SHA384"): 0x0502,
    ("DSA", "SHA512"): 0x0602,
    ("ECDSA", "SHA1"): 0x0203,
    ("ECDSA", "SHA256"): 0x0403,
    ("ECDSA", "SHA384"): 0x0503,
    ("ECDSA", "SHA512"): 0x0603,
    ("RSA-PSS", "SHA256"): 0x0804,
    ("RSA-PSS", "SHA384"): 0x0805,
    ("RSA-PSS", "SHA512"): 0x0806,
}

_NAMED_GROUPS = {
    "secp256r1": 23,
    "prime256v1": 23,
    "p-256": 23,
    "secp384r1": 24,
    "p-384": 24,
    "secp521r1": 25,
    "p-521": 25,
    "brainpoolp256r1": 26,
    "brainpoolp384r1": 27,
    "brainpoolp512r1": 28,
    "x25519": 29,
    "x448": 30,
    "brainpoolp256r1tls13": 31,
    "brainpoolp384r1tls13": 32,
    "brainpoolp512r1tls13": 33,
    "ffdhe2048": 256,
    "ffdhe3072": 257,
    "ffdhe4096": 258,
    "ffdhe6144": 259,
    "ffdhe8192": 260,
    "secp256r1mlkem768": 4587,
    "x25519mlkem768": 4588,
    "secp384r1mlkem1024": 4589,
}

_EXT_ENCRYPT_THEN_MAC = 22
_EXT_EXTENDED_MASTER_SECRET = 23
_EXT_RENEGOTIATION_INFO = 65281

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*.*?\s*-----END CERTIFICATE-----",
    re.DOTALL,
)
_NEW_HANDSHAKE_RE = re.compile(
    r"^(?:New|Reused),[ \t]*([^,\s]+),[ \t]*Cipher is[ \t]+(\S+)",
    re.MULTILINE,
)
_VERIFY_RETURN_CODE_RE = re.compile(
    r"^[ \t]*Verify return code:[ \t]*\d+\b[^\r\n]*", re.MULTILINE
)
_RENEGOTIATING_RE = re.compile(r"^RENEGOTIATING[ \t]*\r?$", re.MULTILINE)
_READ_ALERT_NUMBER_RE = re.compile(
    r":(?:ssl3_read_bytes|tls_get_more_records):.*\bssl alert number \d+\b"
)
_SIG_TYPE_RE = re.compile(r"^\s*Peer signature type:\s*([^\r\n]+)", re.MULTILINE)
_SIG_DIGEST_RE = re.compile(r"^\s*Peer signing digest:\s*([^\r\n]+)", re.MULTILINE)
_TLS13_GROUP_RE = re.compile(r"^\s*Negotiated TLS1\.3 group:\s*([^\r\n]+)", re.MULTILINE)
_TEMP_KEY_RE = re.compile(r"^\s*Peer Temp Key:\s*([^\r\n]+)", re.MULTILINE)
_SERVER_EXT_RE = re.compile(
    r'TLS server extension "([^"]+)" \(id=(\d+)\)',
)


def _policy_args(relaxed: bool) -> list[str]:
    # Same default offer, only the local key-size floor drops (see native.CLIENT_POLICY_REASONS).
    return ["-cipher", "DEFAULT:@SECLEVEL=0"] if relaxed else []


def _empty_fields() -> dict:
    return {
        "signature_scheme": None,
        "group_id": None,
        "encrypt_then_mac": None,
        "extended_master_secret": None,
        "secure_renegotiation": None,
        "ocsp_stapled": None,
    }


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _validate_target(ip: str, port: int) -> str:
    ip_obj = ipaddress.ip_address(ip)
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port!r}")
    if ip_obj.version == 6:
        return f"[{ip_obj}]:{port}"
    return f"{ip_obj}:{port}"


@dataclass
class _BoundedResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    overflowed: bool
    incomplete: bool


def _run_bounded(
    argv: list[str],
    *,
    input_bytes: bytes = b"",
    timeout: float,
    max_bytes: int = MAX_OUTPUT_BYTES,
) -> _BoundedResult:
    """Run a subprocess via Popen with a shared stdout+stderr byte budget and timeout."""
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )

    lock = threading.Lock()
    total_bytes = 0
    overflowed = threading.Event()
    stdout_eof = threading.Event()
    stderr_eof = threading.Event()
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    read_size = min(_READ_CHUNK_BYTES, max(1, max_bytes + 1))

    def _kill_proc() -> None:
        try:
            proc.kill()
        except OSError:
            pass

    def _remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    def _read_stream(stream, chunks: list[bytes], eof: threading.Event) -> None:
        nonlocal total_bytes
        if stream is None:
            return
        read_fn = getattr(stream, "read1", stream.read)
        try:
            while True:
                chunk = read_fn(read_size)
                if not chunk:
                    eof.set()
                    break
                should_kill = False
                with lock:
                    if overflowed.is_set():
                        break
                    remaining_budget = max_bytes - total_bytes
                    if len(chunk) > remaining_budget:
                        if remaining_budget > 0:
                            chunks.append(chunk[:remaining_budget])
                        total_bytes = max_bytes + 1
                        overflowed.set()
                        should_kill = True
                    else:
                        chunks.append(chunk)
                        total_bytes += len(chunk)
                if should_kill:
                    _kill_proc()
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_out = threading.Thread(
        target=_read_stream, args=(proc.stdout, stdout_chunks, stdout_eof), daemon=True
    )
    t_err = threading.Thread(
        target=_read_stream, args=(proc.stderr, stderr_chunks, stderr_eof), daemon=True
    )
    t_out.start()
    t_err.start()

    if proc.stdin is not None:
        try:
            if input_bytes:
                proc.stdin.write(input_bytes)
                proc.stdin.flush()
        except OSError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    timed_out = False
    try:
        remaining = _remaining()
        proc.wait(timeout=min(remaining, 1.0) if overflowed.is_set() else remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_proc()
        try:
            proc.wait(timeout=min(_remaining(), 1.0))
        except subprocess.TimeoutExpired:
            pass

    for thread in (t_out, t_err):
        remaining = _remaining()
        thread.join(timeout=min(remaining, 1.0) if timed_out or overflowed.is_set() else remaining)

    incomplete = (
        t_out.is_alive() or t_err.is_alive() or not (stdout_eof.is_set() and stderr_eof.is_set())
    )

    with lock:
        stdout_text = _as_text(b"".join(stdout_chunks))
        stderr_text = _as_text(b"".join(stderr_chunks))

    return _BoundedResult(
        returncode=proc.returncode,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=timed_out,
        overflowed=overflowed.is_set(),
        incomplete=incomplete,
    )


def _openssl_version(
    openssl: str = "openssl",
    deadline: float | None = None,
) -> str | None:
    cached = _VERSION_CACHE.get(openssl)
    if cached is not None:
        return cached
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        timeout = min(remaining, MAX_VERSION_TIMEOUT)
    else:
        timeout = MAX_VERSION_TIMEOUT
    try:
        res = _run_bounded(
            [openssl, "version"],
            input_bytes=b"",
            timeout=timeout,
            max_bytes=MAX_OUTPUT_BYTES,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.timed_out or res.overflowed or res.incomplete:
        return None
    version = res.stdout.strip()
    if res.returncode == 0 and version:
        _VERSION_CACHE[openssl] = version
        return version
    return None


def _parse_signature_scheme(text: str) -> int | None:
    m_type = _SIG_TYPE_RE.search(text)
    if not m_type:
        return None
    sig_type = m_type.group(1).strip()
    if not sig_type:
        return None

    direct = _DIRECT_SIGNATURE_SCHEMES.get(sig_type.lower())
    if direct is not None:
        return direct

    m_digest = _SIG_DIGEST_RE.search(text)
    if not m_digest:
        return None
    digest = m_digest.group(1).strip().upper().replace("-", "")
    return _COMBO_SIGNATURE_SCHEMES.get((sig_type.upper(), digest))


def _parse_group_id(text: str) -> int | None:
    m13 = _TLS13_GROUP_RE.search(text)
    if m13:
        name = m13.group(1).strip()
        group = _NAMED_GROUPS.get(name.lower())
        if group is not None:
            return group

    m_tmp = _TEMP_KEY_RE.search(text)
    if m_tmp:
        tokens = [part.strip() for part in m_tmp.group(1).split(",")]
        for token in tokens[:2]:
            group = _NAMED_GROUPS.get(token.lower())
            if group is not None:
                return group
    return None


def _extract_chain_ders(text: str) -> list[bytes]:
    # Prefer the Certificate chain block so OpenSSL versions that also echo the
    # leaf under "Server certificate" do not duplicate certificate index 0.
    section = text
    chain_start = text.find("Certificate chain")
    if chain_start != -1:
        m_end = re.search(r"(?m)^---\r?$", text[chain_start:])
        candidate = text[chain_start : chain_start + m_end.start()] if m_end else text[chain_start:]
        if _PEM_CERT_RE.search(candidate):
            section = candidate

    ders: list[bytes] = []
    for pem in _PEM_CERT_RE.findall(section):
        try:
            ders.append(ssl.PEM_cert_to_DER_cert(pem))
        except ValueError:
            continue
    return ders


def _extract_error(stdout: str, stderr: str) -> str:
    for stream in (stderr, stdout):
        for raw_line in stream.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            low = line.lower()
            if (
                ":error:" in line
                or "errno=" in low
                or "alert" in low
                or "connect:" in low
                or "no peer certificate" in low
            ):
                return line[:500]
    return "TLS handshake failed"


def _extract_handshake_diagnostic(stdout: str) -> str:
    """Return stdout through the first verification result, before tickets or peer data."""
    verify = _VERIFY_RETURN_CODE_RE.search(stdout)
    return stdout[:verify.end()] if verify else ""


def _has_handshake_error(text: str, *, stderr: bool = False) -> bool:
    """Return True if diagnostics report a handshake error before DONE."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "DONE":
            break
        low = line.lower()
        if (
            low.startswith("depth=")
            or low.startswith("verify error:")
            or low.startswith("verify return:")
            or low.startswith("connecting to ")
        ):
            continue
        if (
            ":error:" in low
            or low.startswith(("ssl_connect:error", "ssl3 alert read:", "ssl3 alert write:fatal:"))
            or re.search(r"\berrno=\d+\b", low)
            or (
                stderr
                and (
                    "handshake failure" in low
                    or "errno" in low
                    or ("alert" in low and "ssl3 alert write:warning:close notify" not in low)
                )
            )
        ):
            return True
    return False


def _parse_handshake(text: str) -> tuple[str | None, str | None]:
    """Read the negotiated protocol and cipher from the handshake summary."""
    m_new = _NEW_HANDSHAKE_RE.search(text)
    if not m_new:
        return None, None
    tls_version = _TLS_VERSION_MAP.get(m_new.group(1).strip())
    cipher_raw = m_new.group(2).strip()
    cipher = None if cipher_raw in ("", "(NONE)", "0000") else cipher_raw
    if tls_version is None or cipher is None:
        return None, None
    return tls_version, cipher


def parse_session_output(stdout: str, stderr: str = "", *, returncode: int | None = 0) -> dict:
    """Parse captured `openssl s_client` stdout/stderr into normalized session fields."""
    combined = stdout if not stderr else f"{stdout}\n{stderr}" if stdout else stderr
    diag = _extract_handshake_diagnostic(stdout)
    tls_version, cipher = _parse_handshake(diag)
    ok = (
        tls_version is not None
        and cipher is not None
        and not _has_handshake_error(stderr, stderr=True)
        and not (returncode and _has_handshake_error(diag))
    )

    if not ok:
        return {
            "ok": False,
            "error": _extract_error(diag, stderr),
            "tls_version": None,
            "cipher": None,
            "fields": _empty_fields(),
            "chain_ders": [],
            "raw": combined[:MAX_RAW_CHARS],
        }

    fields = _empty_fields()
    fields["signature_scheme"] = _parse_signature_scheme(diag)
    fields["group_id"] = _parse_group_id(diag)

    if tls_version in ("1.0", "1.1", "1.2", "SSLv3"):
        ext_ids = {int(m.group(2)) for m in _SERVER_EXT_RE.finditer(diag)}
        if ext_ids:
            fields["encrypt_then_mac"] = _EXT_ENCRYPT_THEN_MAC in ext_ids
            fields["extended_master_secret"] = _EXT_EXTENDED_MASTER_SECRET in ext_ids
            fields["secure_renegotiation"] = _EXT_RENEGOTIATION_INFO in ext_ids
        else:
            # Without -tlsextdebug lines, s_client's own summary still states RFC 5746 support.
            reneg = re.search(r"^Secure Renegotiation IS (NOT )?supported\r?$", diag, re.MULTILINE)
            if reneg:
                fields["secure_renegotiation"] = reneg[1] is None

    if re.search(r"OCSP Response Status:\s*successful\b", diag, re.IGNORECASE):
        fields["ocsp_stapled"] = True
    elif re.search(r"OCSP response:\s*no response sent\b", diag, re.IGNORECASE):
        fields["ocsp_stapled"] = False

    return {
        "ok": True,
        "error": None,
        "tls_version": tls_version,
        "cipher": cipher,
        "fields": fields,
        "chain_ders": _extract_chain_ders(diag),
        "raw": combined[:MAX_RAW_CHARS],
    }


def _deadline_result(tool_version: str | None) -> dict:
    return {
        "tool": "openssl s_client",
        "tool_version": tool_version,
        "ok": False,
        "error": "deadline exceeded",
        "tls_version": None,
        "cipher": None,
        "fields": _empty_fields(),
        "chain_ders": [],
        "raw": "",
    }


def session_probe(
    ip: str,
    port: int,
    host: str,
    deadline: float,
    openssl: str = "openssl",
    relaxed: bool = False,
) -> dict:
    """Run one `openssl s_client` connection to a validated IP literal and parse results."""
    target = _validate_target(ip, port)

    if deadline - time.monotonic() <= 0:
        return _deadline_result(_VERSION_CACHE.get(openssl))

    tool_version = _openssl_version(openssl, deadline=deadline)

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _deadline_result(tool_version)

    timeout = min(remaining, MAX_SUBPROCESS_TIMEOUT)

    argv = [
        openssl,
        "s_client",
        "-connect",
        target,
    ]
    if host:
        argv.extend(["-servername", host])
    argv.extend(["-tlsextdebug", "-status", "-showcerts", "-no_ign_eof", *_policy_args(relaxed)])

    try:
        res = _run_bounded(
            argv,
            input_bytes=b"",
            timeout=timeout,
            max_bytes=MAX_OUTPUT_BYTES,
        )
    except OSError as exc:
        return {
            "tool": "openssl s_client",
            "tool_version": tool_version,
            "ok": False,
            "error": str(exc),
            "tls_version": None,
            "cipher": None,
            "fields": _empty_fields(),
            "chain_ders": [],
            "raw": "",
        }

    combined = (
        res.stdout
        if not res.stderr
        else f"{res.stdout}\n{res.stderr}"
        if res.stdout
        else res.stderr
    )
    if res.overflowed:
        return {
            "tool": "openssl s_client",
            "tool_version": tool_version,
            "ok": False,
            "error": "output_limit",
            "tls_version": None,
            "cipher": None,
            "fields": _empty_fields(),
            "chain_ders": [],
            "raw": combined[:MAX_RAW_CHARS],
        }
    if res.incomplete:
        return {
            **_deadline_result(tool_version),
            "error": "incomplete_output",
            "raw": combined[:MAX_RAW_CHARS],
        }
    if res.timed_out:
        return {
            "tool": "openssl s_client",
            "tool_version": tool_version,
            "ok": False,
            "error": f"timeout after {timeout:.2f}s",
            "tls_version": None,
            "cipher": None,
            "fields": _empty_fields(),
            "chain_ders": [],
            "raw": combined[:MAX_RAW_CHARS],
        }

    parsed = parse_session_output(res.stdout, res.stderr, returncode=res.returncode)
    return {
        "tool": "openssl s_client",
        "tool_version": tool_version,
        **parsed,
    }


def parse_renegotiation_output(
    stdout: str,
    stderr: str = "",
    returncode: int = 0,
) -> bool | None:
    """Use second-handshake state or peer errors as evidence during renegotiation."""
    diag = _extract_handshake_diagnostic(stdout)
    tls_version, cipher = _parse_handshake(diag)
    if tls_version != "1.2" or cipher is None:
        return None

    stream = stderr
    marker = _RENEGOTIATING_RE.search(stream)
    if marker is None:
        stream = diag
        marker = _RENEGOTIATING_RE.search(stream)
    if marker is None:
        return None

    saw_second_client_hello = False

    for raw_line in stream[marker.end():].splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()

        if line == "DONE":
            break
        if low.startswith(("depth=", "verify error:", "verify return:", "ssl3 alert write:")):
            continue

        if "write client hello" in low:
            saw_second_client_hello = True
            continue

        if "read finished" in low:
            return True
        if "ssl negotiation finished successfully" in low:
            if saw_second_client_hello:
                return True
            continue

        if (
            low.startswith("ssl3 alert read:")
            or _READ_ALERT_NUMBER_RE.search(low)
            or "unexpected eof" in low
            or re.search(r"\berrno=104\b", low)
            or "connection reset" in low
        ):
            return False

    return None


def client_renegotiation_probe(
    ip: str,
    port: int,
    host: str,
    deadline: float,
    openssl: str = "openssl",
    relaxed: bool = False,
) -> bool | None:
    """Probe whether a TLS 1.2 server accepts client-initiated renegotiation ('R\\n')."""
    target = _validate_target(ip, port)

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None

    timeout = min(remaining, MAX_SUBPROCESS_TIMEOUT)

    argv = [
        openssl,
        "s_client",
        "-connect",
        target,
    ]
    if host:
        argv.extend(["-servername", host])
    argv.extend(["-tls1_2", "-state", "-no_ign_eof", *_policy_args(relaxed)])

    try:
        res = _run_bounded(
            argv,
            input_bytes=b"R\n",
            timeout=timeout,
            max_bytes=MAX_OUTPUT_BYTES,
        )
    except OSError:
        return None

    if res.timed_out or res.overflowed or res.incomplete:
        return None

    return parse_renegotiation_output(
        res.stdout,
        res.stderr,
        res.returncode if res.returncode is not None else 1,
    )


_SERVER_HELLO_MSG_RE = re.compile(
    r"^<<< TLS [^,\r\n]+, Handshake \[length ([0-9a-fA-F]+)\], ServerHello\r?\n"
    r"((?:[ \t]+[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*[ \t]*\r?\n)+)",
    re.MULTILINE,
)
_EARLY_DATA_STATUS = {
    "Early data was accepted": True,
    "Early data was rejected": False,
    "Early data was not sent": None,
}


def _server_hello_psk_mode(trace: re.Match) -> int | None:
    message = bytes.fromhex(trace[2])
    cur = _Cursor(message)
    try:
        if len(message) != int(trace[1], 16) or cur.number(1) != 2:
            return None
        body = _Cursor(cur.vector(3))
        if cur.more() or body.take(2) != b"\x03\x03":
            return None
        body.take(32)  # random
        if len(body.vector(1)) > 32:
            return None
        body.take(2)  # cipher suite
        if body.number(1) != 0:
            return None
        block = _Cursor(body.vector(2))
        if body.more():
            return None
        extensions = {}
        while block.more():
            kind = block.number(2)
            if kind in extensions:
                return None
            extensions[kind] = block.vector(2)
        if extensions.get(43) != b"\x03\x04" or len(extensions.get(41, b"")) != 2:
            return None  # Require TLS 1.3 supported_versions and a selected pre_shared_key.
        if 51 not in extensions:
            return 0
        key_share = _Cursor(extensions[51])
        key_share.take(2)  # NamedGroup
        if key_share.vector(2) and not key_share.more():
            return 1
    except ValueError:
        pass
    return None


def _ticket_max_early_data(openssl: str, ticket: Path, deadline: float) -> int | None:
    """Return the ticket's max_early_data_size; only that number leaves this function, never the PSK."""
    timeout = min(5.0, deadline - time.monotonic())
    if timeout <= 0:
        return None
    try:
        run = _run_bounded([openssl, "sess_id", "-in", str(ticket), "-noout", "-text"], input_bytes=b"",
                           timeout=timeout)
    except OSError:
        return None
    match = re.search(r"^\s*Max Early Data: (\d+)\s*$", run.stdout, re.MULTILINE)
    return int(match[1]) if match and run.returncode == 0 and not run.overflowed else None


def resumption_probe(ip: str, port: int, host: str, deadline: float, openssl: str = "openssl") -> dict:
    """Collect a TLS 1.3 ticket, then attempt to resume with a HEAD request in 0-RTT."""
    target = _validate_target(ip, port)
    fields = {"early_data_accepted": None, "resumption_psk_mode": None}
    evidence = {"ip": ip, "sni": host, "attempts": []}
    result = {"fields": fields, "raw": evidence}
    if deadline <= time.monotonic():
        evidence["error"] = "deadline exceeded"
        return result

    if any(char.isspace() for char in host):
        raise ValueError("Invalid HTTP Host")
    host_header = host.encode("idna")
    if port != 443:
        host_header += f":{port}".encode("ascii")
    request = (b"HEAD / HTTP/1.1\r\nHost: " + host_header + b"\r\nUser-Agent: " + USER_AGENT.encode("ascii")
               + b"\r\nConnection: close\r\n\r\n")
    argv = [openssl, "s_client", "-connect", target, "-servername", host, "-alpn", "http/1.1", "-tls1_3"]

    def attempt(stage, options, wait, data=b""):
        row = {"stage": stage}
        evidence["attempts"].append(row)
        timeout = min(wait, deadline - time.monotonic())
        if timeout <= 0:
            row["error"] = "deadline exceeded"
            return row, None
        try:
            run = _run_bounded(argv + options, input_bytes=data, timeout=timeout)
        except OSError as exc:
            row["error"] = str(exc)[:MAX_RAW_CHARS]
            return row, None
        row.update(returncode=run.returncode, timed_out=run.timed_out, incomplete=run.incomplete,
                   overflowed=run.overflowed)
        # Preserve diagnostics without recording the reusable PSK or session ticket.
        row["stderr"] = run.stderr[:MAX_RAW_CHARS]
        return row, run

    with tempfile.TemporaryDirectory(prefix="tls-resumption-") as directory:
        ticket = Path(directory) / "session.pem"
        early = Path(directory) / "early-data.bin"
        first, run = attempt("ticket", ["-sess_out", str(ticket), "-ign_eof"], TICKET_WAIT_SECONDS, request)
        if run is None:
            return result
        hello = _NEW_HANDSHAKE_RE.search(_extract_handshake_diagnostic(run.stdout))
        first["handshake"] = hello[0] if hello else None
        ticket_line = "Post-Handshake New Session Ticket arrived:"
        if ticket_line in run.stdout.splitlines():
            first["new_session_ticket"] = ticket_line
        ticket_saved = ticket.is_file() and ticket.read_bytes().rstrip().endswith(b"-----END SSL SESSION PARAMETERS-----")
        first["ticket_saved"] = ticket_saved
        if not ticket_saved or run.overflowed:
            return result

        early.write_bytes(request)
        second, run = attempt("resume", ["-sess_in", str(ticket), "-early_data", str(early), "-msg",
                                         "-allow_no_dhe_kex", "-no_ign_eof"], MAX_SUBPROCESS_TIMEOUT)
        if run is None:
            return result
        # A complete handshake summary can precede a timeout waiting for the peer to close.
        diag = _extract_handshake_diagnostic(run.stdout)
        hello = _NEW_HANDSHAKE_RE.search(diag)
        second["handshake"] = hello[0] if hello else None
        statuses = [line.strip() for line in diag.splitlines() if line.strip() in _EARLY_DATA_STATUS]
        second["early_data"] = statuses[0] if len(statuses) == 1 else None
        if not run.overflowed and second["early_data"] == "Early data was not sent":
            # s_client sends 0-RTT only if the ticket carries early_data (RFC 8446 4.6.1); read its limit.
            # A ticket without early_data proves the server never offered 0-RTT, even if it refused resumption.
            max_early = _ticket_max_early_data(openssl, ticket, deadline)
            second["ticket_max_early_data"] = max_early
            if max_early == 0:
                fields["early_data_accepted"] = False
        if run.overflowed or not hello or hello[1] != "TLSv1.3" or not hello[0].startswith("Reused,"):
            return result
        if fields["early_data_accepted"] is None:
            fields["early_data_accepted"] = _EARLY_DATA_STATUS.get(second["early_data"])
        trace = list(_SERVER_HELLO_MSG_RE.finditer(diag))
        if trace:
            second["server_hello"] = trace[-1][0][:MAX_RAW_CHARS]
            fields["resumption_psk_mode"] = _server_hello_psk_mode(trace[-1])
        return result
