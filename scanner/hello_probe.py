"""Read the first negotiation response on caller-supplied, pinned sockets."""
import ipaddress
import os
import time


_CBC = (0xC027, 0xC023, 0xC013, 0xC009, 0x0067, 0x0033, 0x003C, 0x002F, 0x0035)
_NORMAL = (0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009E, 0x009F, 0x009C, 0x009D) + _CBC
_DES = (0x000A, 0x0013, 0x0016, 0xC003, 0xC008, 0xC00D, 0xC012)
_NULL_ANON = (0x0001, 0x0002, 0x003B, 0xC001, 0xC006, 0xC00B, 0xC010,
              0x0017, 0x0018, 0x0019, 0x001A, 0x001B, 0x0034, 0x003A,
              0x006C, 0x006D, 0x00A6, 0x00A7, *range(0xC015, 0xC01A))
_ECDHE_GCM = (0xC02F, 0xC030, 0xC02B, 0xC02C)
_ECDHE_CBC = (0xC027, 0xC023, 0xC013, 0xC009)
_EC = _ECDHE_GCM + (0xC031, 0xC032, 0xC02D, 0xC02E) + _ECDHE_CBC + (0xC00E, 0xC004)
_GROUPS = (29, 23, 24)
_NIST_GROUPS = (23, 24)
_CIPHER_REJECTIONS = (40, 71)  # handshake_failure, insufficient_security
_ALERT_REASONS = {40: "handshake_failure", 70: "protocol_version", 71: "insufficient_security",
                  80: "internal_error", 86: "inappropriate_fallback", 112: "unrecognized_name"}
_LEGACY_REJECTIONS = (70, 40, 47, 50)  # protocol_version, handshake_failure, illegal_parameter, decode_error
_V2 = (0x010080, 0x020080, 0x030080, 0x040080, 0x050080, 0x060040, 0x0700C0)
_LIMIT = 16384
_TLS10 = "@tls10"
_TLS11 = "@tls11"
_CLOSED = "closed without reply"
WEAK_SUITE_PROFILES = {
    "accepts_3des": ("accepts_3des", "accepts_3des@tls10", "accepts_3des@tls11"),
    "accepts_null_or_anon": ("accepts_null_or_anon", "accepts_null_or_anon@tls10", "accepts_null_or_anon@tls11"),
}
SUITE_CONTROLS = {0x0303: "suite_control@tls12", 0x0301: "suite_control@tls10", 0x0302: "suite_control@tls11"}


def _vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def _ids(values, width=2):
    return b"".join(value.to_bytes(width, "big") for value in values)


def _extension(kind, value):
    return _ids([kind]) + _vector(value)


def _hello(host, version, suites, methods, extra, groups=_GROUPS):
    random = os.urandom(32)
    if version == 2:
        ciphers = _ids(suites, 3)
        body = b"\x01" + _ids([2, len(ciphers), 0, 32]) + ciphers + random
        return _ids([0x8000 | len(body)]) + body

    body = _ids([version]) + random + b"\x00" + _vector(_ids(suites)) + _vector(methods, 1)
    if version > 0x0300:
        extensions = b""
        host = host.removesuffix(".")
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                sni = _vector(b"\x00" + _vector(host.encode("idna")))
                extensions = _extension(0, sni)
        extensions += _extension(10, _vector(_ids(groups))) + _extension(11, b"\x01\x00")
        if version == 0x0303:
            algorithms = (0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0401, 0x0501, 0x0201)
            extensions += _extension(13, _vector(_ids(algorithms)))
        body += _vector(extensions + extra)
    return b"\x16" + _ids([version]) + _vector(b"\x01" + _vector(body, 3))


class _Cursor:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ValueError("truncated field")
        value = self.data[self.pos:end]
        self.pos = end
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "big")

    def vector(self, width):
        return self.take(self.number(width))

    def more(self):
        return self.pos < len(self.data)


def _server_hello(body, version, suites, methods):
    cur = _Cursor(bytes(body))
    selected_version = cur.number(2)
    cur.take(32)
    if len(cur.vector(1)) > 32 or not 0x0300 <= selected_version <= version:
        raise ValueError("invalid ServerHello")
    suite = cur.number(2)
    method = cur.number(1)
    if suite not in suites or suite in (0xFF, 0x5600) or method not in methods:
        raise ValueError("unoffered selection")
    extensions = {}
    if cur.more():
        block = _Cursor(cur.vector(2))
        if cur.more():
            raise ValueError("trailing ServerHello data")
        while block.more():
            kind = block.number(2)
            if kind in extensions:
                raise ValueError("duplicate extension")
            extensions[kind] = block.vector(2)
    return "server_hello", None, selected_version, suite, method, extensions


def _ssl2_reply(body):
    cur = _Cursor(body)
    kind = cur.number(1)
    if kind == 0 and len(body) == 3:
        # SSLv2 ERROR: 0x0001 NO_CIPHER, 0x0002 NO_CERTIFICATE, 0x0004 BAD_CERTIFICATE,
        # 0x0006 UNSUPPORTED_CERTIFICATE_TYPE. Any SSLv2 ERROR counts as rejection.
        return "ssl2_error", cur.number(2), None, None, None, {}
    if kind != 4 or cur.number(1) != 0 or cur.number(1) != 1 or cur.number(2) != 2:
        raise ValueError("invalid SSLv2 response")
    cert, suites, connection_id = (cur.number(2) for _ in range(3))
    if not cert or not suites or suites % 3 or not 16 <= connection_id <= 32:
        raise ValueError("invalid SSLv2 ServerHello lengths")
    cur.take(cert + suites + connection_id)
    if cur.more():
        raise ValueError("trailing SSLv2 data")
    return "server_hello", None, 2, None, None, {}


def _timeout(sock, end):
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError("probe deadline reached")
    sock.settimeout(min(5, left))


def _reply(sock, end, version, suites, methods):
    budget = _LIMIT

    def read(size):
        nonlocal budget
        if size > budget:
            raise ValueError("response exceeds read limit")
        data = bytearray()
        while len(data) < size:
            _timeout(sock, end)
            chunk = sock.recv(size - len(data))
            if not chunk:
                raise EOFError(_CLOSED if budget == _LIMIT and not data else "incomplete response")
            data.extend(chunk)
        budget -= size
        return bytes(data)

    message = bytearray()
    while True:
        kind, major = read(2)
        if kind & 0x80 and version == 2:
            return _ssl2_reply(read(((kind & 0x7F) << 8) | major))
        if major != 3 or kind not in (21, 22):
            raise ValueError("unexpected record")
        header = _Cursor(read(3))
        if header.number(1) > 3:
            raise ValueError("invalid record version")
        size = header.number(2)
        if kind == 21:
            if size != 2:
                raise ValueError("invalid alert size")
            level, code = read(2)
            if level == 1:
                continue
            if level != 2:
                raise ValueError("invalid alert level")
            return "alert", code, None, None, None, {}
        if not 0 < size <= _LIMIT:
            raise ValueError("invalid handshake record size")
        if len(message) < 4:
            part = min(size, 4 - len(message))
            message.extend(read(part))
            size -= part
        if message[0] != 2:
            raise ValueError("expected ServerHello")
        if len(message) >= 4:
            total = 4 + int.from_bytes(message[1:4], "big")
            if total > _LIMIT:
                raise ValueError("ServerHello exceeds read limit")
            message.extend(read(min(size, total - len(message))))
            if len(message) == total:
                return _server_hello(message[4:], version, suites, methods)


LEGACY_CONTROLS = {"suite_control@tls10": ("TLSv1", "accepts_tls10"), "suite_control@tls11": ("TLSv1.1", "accepts_tls11")}


def versions_from_controls(evidence: list) -> dict:
    """{label: (supported, field, index, server_version)} from legacy control ServerHellos.

    A server answers with the highest version it supports up to the offered one (RFC 5246 Appendix E.1):
    the offered version back proves support, a lower one proves the offered version is not supported.
    """
    found = {}
    for index, row in enumerate(evidence):
        label, field = LEGACY_CONTROLS.get(row.get("probe"), (None, None))
        if label and row.get("outcome") == "server_hello" and row.get("server_version"):
            found[label] = (row["server_version"] == row["offered_version"], field, index, row["server_version"])
    return found


def probe_capabilities(connect, host, deadline) -> tuple[dict, list]:
    """Probe fresh connected sockets from connect() until the monotonic deadline."""
    normal = _NORMAL + (0xFF,)
    probes = [
        ("sslv3", 0x0300, (0x000A, 0x0005, 0x0004, 0x002F, 0x0035), b"\0", None, b""),
        ("sslv2", 2, _V2, b"", None, b""),
        ("accepts_3des", 0x0303, _DES, b"\0", None, b""),
        # Servers pick the version first: weak suites kept only for TLS 1.0 (seen on a CDN in the
        # SSL Labs trial) are invisible to a TLS 1.2 hello, so legacy suites are also tried at 1.0
        # and 1.1; a refusal counts only once every legacy version the server accepts is covered.
        ("accepts_3des" + _TLS10, 0x0301, _DES, b"\0", None, b""),
        ("accepts_3des" + _TLS11, 0x0302, _DES, b"\0", None, b""),
        ("accepts_null_or_anon", 0x0303, _NULL_ANON, b"\0", None, b""),
        ("accepts_null_or_anon" + _TLS10, 0x0301, _NULL_ANON, b"\0", None, b""),
        ("accepts_null_or_anon" + _TLS11, 0x0302, _NULL_ANON, b"\0", None, b""),
        ("accepts_ec_suites", 0x0303, _EC, b"\0", None, b""),
        ("supports_p256_or_p384", 0x0303, _ECDHE_GCM + _ECDHE_CBC + (0xFF,), b"\0", None, b""),
        ("compression_method", 0x0303, normal, b"\1\0", None, b""),
        ("heartbeat", 0x0303, normal, b"\0", 15, b"\1"),
        ("truncated_hmac", 0x0303, _CBC + (0xFF,), b"\0", 4, b""),
        ("raw_public_key_accepted", 0x0303, normal, b"\0", 20, b"\2\2\0"),
        ("fallback_scsv_rejected", 0x0302, (0xC013, 0x0033, 0x002F, 0x0035, 0xC009, 0xC00A, 0xFF, 0x5600),
         b"\0", None, b""),
    ]
    fields = dict.fromkeys(["accepts_ssl", *(probe[0] for probe in probes[2:] if "@" not in probe[0])])
    probes.extend((name, version, _NORMAL, b"\0", None, b"") for version, name in SUITE_CONTROLS.items())
    weak_profiles = {name for profiles in WEAK_SUITE_PROFILES.values() for name in profiles}
    evidence = []
    ssl_results = {}
    ec_suite = None
    for name, version, suites, methods, ext, payload in probes:
        started = time.monotonic()
        if started >= deadline:
            break
        end = min(deadline, started + 5)
        row = dict(probe=name, offered_version=f"0x{version:04x}",
                   offered=list(suites) if ext is None else [ext], outcome="no_answer",
                   alert=None, alert_reason=None, selected_suite=None, server_version=None, error=None)
        evidence.append(row)
        sock = None
        decided = None
        try:
            groups = _NIST_GROUPS if name == "supports_p256_or_p384" else _GROUPS
            hello = _hello(host, version, suites, methods, _extension(ext, payload) if ext else b"", groups)
            sock = connect()
            _timeout(sock, end)
            sock.sendall(hello)
            outcome, alert, selected, suite, method, extensions = _reply(sock, end, version, suites, methods)
            ssl2_error = outcome == "ssl2_error"
            if ssl2_error:
                outcome = "alert"
            row.update(outcome=outcome, alert=alert, selected_suite=suite,
                       alert_reason=_ALERT_REASONS.get(alert, f"alert_{alert}") if alert is not None else None,
                       server_version=f"0x{selected:04x}" if selected else None)
            accepted = outcome == "server_hello"
            if name in weak_profiles:
                decided = True if accepted else None
            elif name in ("sslv2", "sslv3"):
                if accepted or ssl2_error or alert in _LEGACY_REJECTIONS:
                    decided = accepted
                ssl_results[name] = decided
            elif name == "fallback_scsv_rejected":
                decided = False if accepted else (True if alert == 86 else None)
            elif name == "compression_method":
                decided = method
            elif ext is None:
                if accepted:
                    decided = True
                elif alert in _CIPHER_REJECTIONS and (
                    # A P-256/P-384 refusal counts only if this server was seen choosing ECDHE,
                    # not just static ECDH (which this probe does not offer).
                    name != "supports_p256_or_p384" or ec_suite in _ECDHE_GCM + _ECDHE_CBC
                ):
                    decided = False
                if name == "accepts_ec_suites" and accepted:
                    ec_suite = suite
            elif accepted:
                choices = {4: {b"": True}, 15: {b"\1": True, b"\2": True},
                           20: {b"\2": True, b"\0": False}}
                decided = choices[ext].get(extensions[ext]) if ext in extensions else False
            if name in fields:
                fields[name] = decided
            if outcome == "alert":
                row["decided"] = decided
        except (OSError, EOFError, ValueError, OverflowError) as exc:
            row["error"] = (str(exc) or type(exc).__name__)[:160]
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    rows = {row["probe"]: row for row in evidence}
    # Like sslyze and testssl.sh, a connection closed before any byte counts as "not offered", but
    # only when the same endpoint completed a normal TLS handshake (a control probe).
    control = next((rows[name] for name in SUITE_CONTROLS.values()
                    if rows.get(name, {}).get("outcome") == "server_hello"), None)
    for name in ("sslv3", "sslv2"):
        row = rows.get(name)
        if control and row and row["error"] == _CLOSED:
            ssl_results[name] = False
            row.update(decided=False, control_probe=control["probe"])
    if any(ssl_results.values()):
        fields["accepts_ssl"] = True
    elif [ssl_results.get("sslv3"), ssl_results.get("sslv2")] == [False, False]:
        fields["accepts_ssl"] = False
    # A generic fatal alert can also reject the ClientHello itself. Attribute it to
    # the weak offer only when the matching version/extension profile works with normal suites.
    for name, profiles in WEAK_SUITE_PROFILES.items():
        for profile in profiles:
            if profile not in rows:
                continue
            row = rows[profile]
            control = rows.get(SUITE_CONTROLS[int(row["offered_version"], 16)], {})
            refused = row["alert"] in _CIPHER_REJECTIONS or row["error"] == _CLOSED
            if refused and control.get("server_version") == row["offered_version"]:
                row.update(decided=False, control_probe=control["probe"])
        if any(rows.get(profile, {}).get("outcome") == "server_hello" for profile in profiles):
            fields[name] = True
        else:
            # The native adapter combines these results with its independent version probes.
            fields[name] = None
    return fields, evidence
