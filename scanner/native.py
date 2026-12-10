"""Small native TLS/HTTPS probe. Each scan pins one public IP."""
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import subprocess
import sys
import time
import warnings
from datetime import datetime, timezone

from scanner import cert_fields, hello_probe, openssl_probe


class BlockedTarget(ValueError):
    pass


class DnsError(OSError):
    pass


def public_ip(address):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast and not ip.is_unspecified and not getattr(ip, 'is_site_local', False)


def resolve_public(host, port, timeout):
    # Separate resolver process gives getaddrinfo a hard deadline without leaking threads.
    script = "import socket,json,sys; print(json.dumps(socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),type=socket.SOCK_STREAM)))"
    try:
        result = subprocess.run([sys.executable, "-c", script, host, str(port)],
                                capture_output=True, text=True, timeout=timeout, check=True)
    except subprocess.CalledProcessError as exc:
        reason = (exc.stderr or "").strip().splitlines()[-1:] or ["không rõ"]
        raise DnsError(f"Không phân giải được tên miền {host} (DNS): {reason[0][:200]}") from None
    addresses = json.loads(result.stdout)
    if not addresses or any(not public_ip(row[4][0]) for row in addresses):
        raise BlockedTarget("Tên miền phân giải tới địa chỉ không public")
    return addresses


def tls_connection(host, port, context, timeout, ip=None):
    started = time.monotonic()
    if ip is not None:
        sock = pinned_tcp(ip, port, timeout)
        return _wrap_tls(sock, host, context, timeout, started)

    addresses = resolve_public(host, port, timeout)
    # Observe one endpoint, prefer IPv4 when present. No implicit DNS lookup at connect.
    family, kind, proto, _, address = sorted(addresses, key=lambda row: row[0] != socket.AF_INET)[0]
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise TimeoutError("DNS deadline exceeded")
    sock = socket.socket(family, kind, proto)
    try:
        sock.settimeout(remaining)
        sock.connect(tuple(address))
    except BaseException:
        sock.close()
        raise
    return _wrap_tls(sock, host, context, timeout, started)


def _wrap_tls(sock, host, context, timeout, started):
    connected_ip = None
    try:
        connected_ip = sock.getpeername()[0]
        if not public_ip(connected_ip):
            raise BlockedTarget("Địa chỉ kết nối không public")
        sock.settimeout(max(0.01, timeout - (time.monotonic() - started)))
        return context.wrap_socket(sock, server_hostname=host)
    except BaseException as exc:
        exc.observed_ip = connected_ip
        sock.close()
        raise


def context_for(version=None, verified=False, alpn=None):
    context = ssl.create_default_context() if verified else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verified:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        # Permit a legacy probe locally. Rejection/timeout still is NOT proof of no support.
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            context.set_ciphers("ALL:@SECLEVEL=0")
    context.set_alpn_protocols(alpn or ["h2", "http/1.1"])
    return context


# Errors where our own OpenSSL security level refuses a weak server parameter. They say nothing
# about the server being unreachable, so observation probes retry once at security level 0.
# Trust verification never relaxes: a weak chain stays unverified.
CLIENT_POLICY_REASONS = {"DH_KEY_TOO_SMALL", "WRONG_SIGNATURE_TYPE", "EE_KEY_TOO_SMALL"}


def observing_connection(host, port, make_context, timeout, ip=None):
    """Return (connection, reason the client policy was relaxed or None)."""
    try:
        return tls_connection(host, port, make_context(), timeout, ip), None
    except ssl.SSLError as exc:
        if exc.reason not in CLIENT_POLICY_REASONS:
            raise
        context = make_context()
        names = ":".join(c["name"] for c in context.get_ciphers() if c.get("protocol") != "TLSv1.3")
        context.set_ciphers(f"{names}:@SECLEVEL=0")  # same offer, only the local key-size floor drops
        return tls_connection(host, port, context, timeout, ip), exc.reason


def certificate_info(der):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_der_x509_certificate(der)
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "serial_number": str(cert.serial_number)}


KEX = {"kx-ecdhe": "ECDHE", "kx-dhe": "DHE", "kx-rsa": "RSA", "kx-ecdh": "ECDH", "kx-dh": "DH", "kx-psk": "PSK"}


def cipher_details(conn):
    """IANA id and key exchange of the negotiated suite. TLS 1.3 kea is 'kx-any': left unknown, not inferred."""
    name = conn.cipher()[0]
    row = next((c for c in conn.context.get_ciphers() if c["name"] == name), None)
    if row is None:
        return None, None
    return row["id"] & 0xFFFF, KEX.get(row.get("kea"))


EC_GROUPS = {23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 4587, 4588, 4589}
VERSION_LABEL = {"1.3": "TLSv1.3", "1.2": "TLSv1.2", "1.1": "TLSv1.1", "1.0": "TLSv1"}
HELLO_VERSION = {"0x0002": "SSLv2", "0x0300": "SSLv3", "0x0301": "TLSv1",
                 "0x0302": "TLSv1.1", "0x0303": "TLSv1.2"}


def probe_source(kind, ip, raw_key, *, index=None, offered=None, negotiated=None):
    return {"kind": kind, "ip": ip, "raw_key": raw_key, "index": index,
            "offered_version": offered, "negotiated_version": negotiated}


def leaf_verification(verification):
    return verification["verified"] if verification.get("leaf_compared") is True else None


def certificate_message_leaf(version, message):
    """Extract the first DER certificate from a TLS Certificate handshake message."""
    if len(message) < 4 or message[0] != 11 or int.from_bytes(message[1:4], "big") != len(message) - 4:
        return None
    offset = 4
    if version == ssl.TLSVersion.TLSv1_3:
        if len(message) == offset:
            return None
        offset += 1 + message[offset]  # TLS 1.3 certificate_request_context
    end = offset + 3
    if len(message) < end + 3 or int.from_bytes(message[offset:end], "big") != len(message) - end:
        return None
    size = int.from_bytes(message[end:end + 3], "big")
    if 0 < size <= len(message) - end - 3:
        return message[end + 3:end + 3 + size]
    return None


# Not every server answers an unsupported version with a protocol_version alert: many send
# handshake_failure or close the connection. Such a refusal is accepted as "not supported" only
# when an independent raw ClientHello at the same version is refused too and TLS 1.2 works.
REFUSAL_REASONS = {"SSLV3_ALERT_HANDSHAKE_FAILURE", "UNEXPECTED_EOF_WHILE_READING", "TLSV1_ALERT_INSUFFICIENT_SECURITY"}
HELLO_REFUSAL_ALERTS = {40, 70, 71}


def apply_control_versions(normalized, evidence, ip):
    """Fill TLS 1.0/1.1 support the ssl-module probe left unknown from the raw control ServerHellos."""
    sources = normalized.setdefault("observation_sources", {})
    for label, (supported, field, index, chosen) in hello_probe.versions_from_controls(evidence).items():
        if normalized["supported_versions"].get(label) is None:
            normalized["supported_versions"][label] = supported
            sources[field] = probe_source(f"hello:{evidence[index]['probe']}", ip, "hello_probes", index=index,
                                          offered=label, negotiated=HELLO_VERSION.get(chosen))


def confirm_legacy_refusals(normalized, evidence, raw, ip):
    versions = normalized["supported_versions"]
    if versions.get("TLSv1.2") is not True:
        return
    sources = normalized.setdefault("observation_sources", {})
    controls = {row["probe"]: (index, row) for index, row in enumerate(evidence)}
    for label, field, control_name in (("TLSv1", "accepts_tls10", "suite_control@tls10"),
                                       ("TLSv1.1", "accepts_tls11", "suite_control@tls11")):
        source = sources.get(field)
        if versions.get(label) is not None or not source or control_name not in controls:
            continue
        probe = raw["probes"][source["index"]]
        index, control = controls[control_name]
        hello_refused = control["outcome"] == "alert" and control["alert"] in HELLO_REFUSAL_ALERTS             or control["error"] == hello_probe._CLOSED
        if probe.get("alert") not in REFUSAL_REASONS or not hello_refused:
            continue
        versions[label] = False
        probe.update(supported=False, basis=f"{probe['alert']} and {control_name} refused while TLS 1.2 works")
        raw["errors"][:] = [error for error in raw["errors"] if error["stage"] != label]
        related = probe_source(f"hello:{control_name}", ip, "hello_probes", index=index, offered=label)
        sources[field] = {**source, "related": [*source.get("related", []), related]}


def hello_observations(caps, evidence, normalized, ip):
    sources = normalized.setdefault("observation_sources", {})
    profiles = {}
    for index, row in enumerate(evidence):
        name = row["probe"]
        profiles[name] = (row, probe_source(
            f"hello:{name}", ip, "hello_probes", index=index,
            offered=HELLO_VERSION.get(row.get("offered_version")),
            negotiated=HELLO_VERSION.get(row.get("server_version"))))
    dependencies = {"accepts_ssl": ("sslv3", "sslv2"),
                    "supports_p256_or_p384": ("supports_p256_or_p384", "accepts_ec_suites"),
                    **hello_probe.WEAK_SUITE_PROFILES}
    for field in caps:
        names = dependencies.get(field, (field,))
        observations = [profiles[name] for name in names if name in profiles]
        if not observations:
            continue
        related = []
        if field in hello_probe.WEAK_SUITE_PROFILES:
            # A positive selection proves acceptance. A negative requires coverage of
            # every legacy TLS version, including versions the server refuses outright.
            decided = {ref["offered_version"] for row, ref in observations if row.get("decided") is False}
            for version, version_field in (("TLSv1", "accepts_tls10"), ("TLSv1.1", "accepts_tls11"),
                                           ("TLSv1.2", "tls12_supported")):
                if normalized["supported_versions"].get(version) is False:
                    decided.add(version)
                if version_field in sources:
                    related.append(sources[version_field])
            if caps[field] is not True:
                caps[field] = False if decided == {"TLSv1", "TLSv1.1", "TLSv1.2"} else None
        related.extend(profiles[row["control_probe"]][1] for row, _ in observations
                       if row.get("control_probe") in profiles)
        primary = next((ref for row, ref in observations if caps[field] is True and row.get("outcome") == "server_hello"),
                       observations[0][1])
        related = [ref for _, ref in observations if ref != primary] + related
        sources[field] = {**primary, **({"related": related} if related else {})}
    return caps


def pinned_tcp(ip, port, timeout):
    """Raw TCP to the already-checked endpoint IP; no DNS. Used by the ClientHello probes."""
    if not public_ip(ip):
        raise BlockedTarget("Địa chỉ kết nối không public")
    family = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if not public_ip(sock.getpeername()[0]):
            raise BlockedTarget("Địa chỉ kết nối không public")
    except BaseException:
        sock.close()
        raise
    return sock


def extended_fields(host, port, ip, leaf_der, normalized, deadline, raw, record_error):
    """Rule-pack fields from extra probes on the same IP. Only values with evidence are kept."""
    if not public_ip(ip):
        raise BlockedTarget("Địa chỉ kết nối không public")
    fields, chain_tail = {}, None
    sources = normalized.setdefault("observation_sources", {})
    main_version = normalized["negotiated_version"]
    policy = {"relaxed": True} if any(row.get("client_seclevel0_after") for row in raw.get("probes", [])
                                        if row.get("kind") == "handshake") else {}
    try:
        session = openssl_probe.session_probe(ip, port, host, deadline, **policy)
        if not session.get("ok"):
            record_error("openssl_session", RuntimeError(session.get("error") or "s_client failed"))
        chain = session.get("chain_ders") or []
        tls13 = normalized["negotiated_version"] == "TLSv1.3"
        same_version = bool(session.get("ok")) and VERSION_LABEL.get(session.get("tls_version")) == normalized["negotiated_version"]
        same_cipher = same_version and session.get("cipher") == normalized["negotiated_cipher"]
        same_leaf = same_version and bool(chain) and chain[0] == leaf_der
        # Another connection: attribute a session value only when that connection matches the
        # evaluated one on what the value depends on (version; suite; leaf certificate).
        needs = {"encrypt_then_mac": same_cipher,
                 "group_id": same_version if tls13 else same_cipher,
                 "signature_scheme": same_leaf and (tls13 or same_cipher),
                 "ocsp_stapled": same_leaf}
        session_source = probe_source("openssl_session", ip, "openssl_session",
                                      negotiated=VERSION_LABEL.get(session.get("tls_version")))
        for key, value in (session.get("fields") or {}).items():
            if needs.get(key, same_version):
                fields[key] = value
                sources[key] = session_source
        raw["openssl_session"] = {**{k: session.get(k) for k in ("tool_version", "ok", "error", "tls_version", "cipher", "raw", "fields")},
                                  "attributed": "same_ip_same_cipher" if same_cipher else ("same_ip_same_version" if same_version else "none")}
        # The chain is used only when the s_client leaf is byte-identical to the leaf we evaluated.
        chain_tail = chain[1:] if chain and chain[0] == leaf_der else None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        record_error("openssl_session", exc)
    if normalized["negotiated_version"] == "TLSv1.2" or normalized["supported_versions"].get("TLSv1.2"):
        try:
            accepted = openssl_probe.client_renegotiation_probe(ip, port, host, deadline, **policy)
            fields["client_renegotiation_accepted"] = accepted
            raw["tls12_renegotiation"] = {"accepted": accepted}
            sources["client_renegotiation_accepted"] = probe_source(
                "tls12_renegotiation", ip, "tls12_renegotiation", offered="TLSv1.2",
                negotiated="TLSv1.2" if accepted is not None else None)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            record_error("tls12_renegotiation", exc)
    parsed = cert_fields.certificate_fields(leaf_der, chain_tail or ())
    if chain_tail is None:
        # Chain not observed for this leaf: a leaf-only hash minimum would overstate the chain.
        parsed["chain_min_signature_hash_bits"] = None
        parsed["chain_ca_p256"] = None
    fields.update(parsed)
    raw["cert_parser"] = {"leaf_sha256": hashlib.sha256(leaf_der).hexdigest(), "fields": parsed}
    cert_source = probe_source("cert_parser", ip, "cert_parser", negotiated=main_version)
    sources.update(dict.fromkeys(parsed, cert_source))
    if chain_tail is not None:
        sources["chain_min_signature_hash_bits"] = {**cert_source, "related": [session_source]}
        sources["chain_ca_p256"] = sources["chain_min_signature_hash_bits"]
    try:
        caps, evidence = hello_probe.probe_capabilities(
            lambda: pinned_tcp(ip, port, max(0.01, min(5, deadline - time.monotonic()))), host, deadline)
        # TLS_FALLBACK_SCSV with TLS 1.1 is a downgrade only if the server does TLS 1.2 or 1.3.
        if not (normalized["supported_versions"].get("TLSv1.2") or normalized["supported_versions"].get("TLSv1.3")
                or normalized["negotiated_version"] in ("TLSv1.2", "TLSv1.3")):
            caps["fallback_scsv_rejected"] = None
        raw["hello_probes"] = evidence
        # Direct ServerHello evidence first; the refusal inference below only fills what is still unknown.
        apply_control_versions(normalized, evidence, ip)
        confirm_legacy_refusals(normalized, evidence, raw, ip)
        fields.update(hello_observations(caps, evidence, normalized, ip))
    except (OSError, ValueError) as exc:
        record_error("hello_probes", exc)
    if normalized["negotiated_version"] == "TLSv1.3" or normalized["supported_versions"].get("TLSv1.3"):
        try:
            resumption = openssl_probe.resumption_probe(ip, port, host, deadline)
            fields.update(resumption["fields"])
            raw["openssl_resumption"] = resumption["raw"]
            for field, value in resumption["fields"].items():
                sources[field] = probe_source("openssl_resumption", ip, "openssl_resumption",
                                              offered="TLSv1.3", negotiated="TLSv1.3" if value is not None else None)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            record_error("openssl_resumption", exc)
    # TLS 1.3 suites do not name the key exchange; the session's key_share group does
    # (hybrid X25519MLKEM768 etc. include an ECDHE share, so they count as ECDHE).
    if normalized["negotiated_version"] == "TLSv1.3" and normalized.get("key_exchange") is None and fields.get("group_id") is not None:
        group = fields["group_id"]
        normalized["key_exchange"] = "DHE" if 256 <= group <= 260 else ("ECDHE" if group in EC_GROUPS else None)
        sources["key_exchange"] = sources["group_id"]
    fields["authentication"] = "certificate"  # full handshake presented a certificate
    if "handshake_success" in sources:
        sources["authentication"] = sources["handshake_success"]
    if normalized["certificate_verified"] is True:
        fields["certificate_publicly_trusted"] = True
    if "certificate_verified" in sources:
        sources["certificate_publicly_trusted"] = sources["certificate_verified"]
    return {key: value for key, value in fields.items() if value is not None}


def scan(host, config):
    started = datetime.now(timezone.utc)
    deadline = time.monotonic() + config["timeout_seconds"]
    port = config["port"]
    normalized = {"negotiated_version": None, "negotiated_cipher": None, "negotiated_cipher_id": None,
                  "key_exchange": None, "alpn": None,
                  "supported_versions": {}, "supported_ciphers": None, "certificate": None,
                  "certificate_verified": None, "http": None, "cdn": "unknown",
                  "observation_fields": {}, "observation_sources": {}}
    raw = {"probes": [], "errors": []}
    endpoint = {"hostname": host, "port": port, "sni": host, "ip": None,
                "scope": "observed_endpoint"}

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError("Scan deadline exceeded")
        return min(5, budget)

    def record_error(stage, exc):
        raw["errors"].append({"stage": stage, "code": type(exc).__name__, "message": str(exc)[:1000],
                              "ip": getattr(exc, "observed_ip", None), "ssl_reason": getattr(exc, "reason", None)})

    sources = normalized["observation_sources"]

    def record_probe(kind, row, *, offered=None, negotiated=None):
        index = len(raw["probes"])
        raw["probes"].append(row)
        return probe_source(kind, endpoint["ip"], "probes", index=index, offered=offered, negotiated=negotiated)

    try:
        # Initial handshake is observational; trust verification is an independent probe.
        conn, relaxed_by = observing_connection(host, port, context_for, remaining())
        with conn:
            endpoint["ip"] = conn.getpeername()[0]
            leaf_der = conn.getpeercert(binary_form=True)
            normalized.update(negotiated_version=conn.version(), negotiated_cipher=conn.cipher()[0],
                              alpn=conn.selected_alpn_protocol(), certificate=certificate_info(leaf_der))
            normalized["negotiated_cipher_id"], normalized["key_exchange"] = cipher_details(conn)
            handshake = record_probe("handshake", {"kind": "handshake", "ip": endpoint["ip"],
                                     "version": conn.version(), "cipher": conn.cipher(),
                                     "cipher_id": normalized["negotiated_cipher_id"],
                                     "key_exchange": normalized["key_exchange"], "alpn": normalized["alpn"],
                                     "leaf_sha256": hashlib.sha256(leaf_der).hexdigest() if leaf_der else None,
                                     "client_seclevel0_after": relaxed_by},
                                     negotiated=conn.version())
            sources.update(dict.fromkeys(("handshake_success", "tls_version", "cipher_id", "key_exchange", "alpn"), handshake))
        version_probes = (("TLSv1.3", ssl.TLSVersion.TLSv1_3, "tls13_supported"),
                          ("TLSv1.2", ssl.TLSVersion.TLSv1_2, "tls12_supported"),
                          ("TLSv1.1", ssl.TLSVersion.TLSv1_1, "accepts_tls11"),
                          ("TLSv1", ssl.TLSVersion.TLSv1, "accepts_tls10"))
        for label, version, field in version_probes:
            try:
                conn, relaxed_by = observing_connection(host, port, lambda: context_for(version), remaining(),
                                                        endpoint["ip"])
                with conn:
                    probe = {"kind": "version", "requested": label, "ip": conn.getpeername()[0],
                             "negotiated": conn.version(), "supported": True, "client_seclevel0_after": relaxed_by}
                    normalized["supported_versions"][label] = True if probe["negotiated"] == label else None
            except BlockedTarget:
                raise
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                rejected = isinstance(exc, ssl.SSLError) and exc.reason == "TLSV1_ALERT_PROTOCOL_VERSION"
                normalized["supported_versions"][label] = False if rejected else None
                probe = {"kind": "version", "requested": label, "ip": endpoint["ip"],
                         "supported": normalized["supported_versions"][label], "alert": getattr(exc, "reason", None)}
                if not rejected:
                    record_error(label, exc)
                    probe["error"] = raw["errors"][-1]["message"]
            sources[field] = record_probe(f"version:{label}", probe, offered=label, negotiated=probe.get("negotiated"))
        main_version = normalized.get("negotiated_version")
        if normalized["supported_versions"].get("TLSv1.3") is None and main_version in ("TLSv1.2", "TLSv1.1", "TLSv1"):
            # The first handshake offered TLS 1.3 and this IP chose an older version; RFC 8446 4.1.3
            # requires a TLS 1.3 server to pick 1.3 when offered, so this is evidence of no support.
            normalized["supported_versions"]["TLSv1.3"] = False
            source = sources["tls13_supported"]
            raw["probes"][source["index"]].update(
                supported=False, basis=f"offered TLS 1.3, server chose {main_version}")
            sources["tls13_supported"] = {**source, "related": [handshake]}
            raw["errors"] = [item for item in raw["errors"] if item["stage"] != "TLSv1.3"]
        legacy_sources = [sources["accepts_tls10"], sources["accepts_tls11"]]
        if normalized["supported_versions"]["TLSv1.1"] is True and normalized["supported_versions"]["TLSv1"] is not True:
            legacy_sources.reverse()
        sources["accepts_tls_below_12"] = {**legacy_sources[0], "related": legacy_sources[1:]}
        verified_leaf = None
        presented_leaf, presented_version = None, None

        def capture_certificate(_conn, direction, version, _content_type, message_type, message):
            nonlocal presented_leaf, presented_version
            if direction == "read" and message_type == 11:
                presented_leaf = certificate_message_leaf(version, message)
                presented_version = version

        try:
            verification_context = context_for(verified=True)
            # CPython's optional message callback sees the leaf before OpenSSL verifies it.
            # When unavailable, the failed handshake provides no peer certificate for comparison.
            if hasattr(verification_context, "_msg_callback"):
                verification_context._msg_callback = capture_certificate
            with tls_connection(host, port, verification_context, remaining(), endpoint["ip"]) as conn:
                # Even on the same IP a different connection can present a different leaf.
                verified_leaf = conn.getpeercert(binary_form=True)
                verification = {"verified": True, "leaf_compared": bool(verified_leaf and verified_leaf == leaf_der),
                                "leaf_sha256": hashlib.sha256(verified_leaf).hexdigest() if verified_leaf else None,
                                "version": conn.version()}
        except ssl.SSLCertVerificationError as exc:
            verification = {"verified": False, "leaf_compared": bool(presented_leaf and presented_leaf == leaf_der),
                            "leaf_sha256": hashlib.sha256(presented_leaf).hexdigest() if presented_leaf else None,
                            "version": next((label for label, version, _ in version_probes if version == presented_version), None),
                            "reason": str(exc)[:300]}
        except BlockedTarget:
            raise
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            record_error("certificate_verification", exc)
            verification = {"verified": None, "leaf_compared": False, "reason": str(exc)[:300]}
        normalized["certificate_verified"] = leaf_verification(verification)
        sources["certificate_verified"] = record_probe("verification",
            {"kind": "verification", "ip": endpoint["ip"], **verification}, negotiated=verification.get("version"))
        try:
            conn, _ = observing_connection(host, port, lambda: context_for(alpn=["http/1.1"]), remaining(),
                                           endpoint["ip"])
            with conn:
                ip = conn.getpeername()[0]
                http_leaf = conn.getpeercert(binary_form=True)
                host_header = host if port == 443 else f"{host}:{port}"
                conn.sendall(f"GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {openssl_probe.USER_AGENT}\r\nConnection: close\r\n\r\n".encode("ascii"))
                response = http.client.HTTPResponse(conn)
                response.begin()
                headers = [
                    (name, "[redacted]" if name.lower() in {
                        "set-cookie", "cookie", "authorization", "proxy-authorization",
                    } else value)
                    for name, value in response.getheaders()
                ]
                # Keep repeated headers, including duplicate HSTS directives, for review.
                http_observation = {"status_code": response.status, "headers": headers,
                        "hsts": [value for key, value in headers if key.lower() == "strict-transport-security"],
                        "ip": ip, "redirect_followed": False, "version": conn.version(),
                        "leaf_sha256": hashlib.sha256(http_leaf).hexdigest() if http_leaf else None,
                        "certificate_verified": True if verified_leaf and http_leaf == verified_leaf else None}
                normalized["http"] = http_observation
                raw["http"] = http_observation
                sources["http"] = {**probe_source("https_headers", ip, "http", negotiated=conn.version()),
                                   "related": [sources["certificate_verified"]]}
                response.close()
        except BlockedTarget:
            raise
        except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as exc:
            record_error("https_headers", exc)
        if leaf_der:
            normalized["observation_fields"] = extended_fields(host, port, endpoint["ip"], leaf_der, normalized,
                                                               deadline, raw, record_error)
        status = "partial" if raw["errors"] or normalized["http"] is None else "success"
        missing = list(dict.fromkeys(item["stage"] for item in raw["errors"]))
        if normalized["http"] is None:
            missing.append("http_headers")
        error = {"code": "incomplete_observation", "stages": missing,
                 "message": "Một số phép đo không lấy được dữ liệu (" + ", ".join(missing)
                            + "); các quy tắc liên quan được ghi là chưa đủ dữ liệu."} if status == "partial" else None
    except BlockedTarget as exc:
        status, error = "error", {"code": "blocked_target", "message": str(exc)}
        record_error("target", exc)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        status = "timeout" if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) else "error"
        error = {"code": "dns_error" if isinstance(exc, DnsError) else status, "message": str(exc)[:1000]}
        record_error("handshake", exc)
    return {"endpoint": endpoint, "status": status, "tool_name": "python-ssl",
            "tool_version": f"Python {sys.version.split()[0]}; {ssl.OPENSSL_VERSION}",
            "parameters": {**config, "adapter": "native-v1", "follows_redirects": False},
            "started_at": started, "finished_at": datetime.now(timezone.utc),
            "raw": raw, "normalized": normalized, "error": error}
