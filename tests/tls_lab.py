"""Local-only TLS evidence experiment; requires installed cryptography. No scanner changes."""
import hashlib
import json
import platform
import socket
import ssl
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def main():
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Local TLS Lab CA')])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
          .sign(key, hashes.SHA256()))
    results = []
    with tempfile.TemporaryDirectory(prefix='tls-local-lab-') as tmp:
        root = Path(tmp)
        (root / 'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for case in ('valid', 'wrong_hostname', 'untrusted', 'expired', 'wrong_eku',
                         'intermediate_valid', 'intermediate_missing', 'bad_signature',
                         'crl_clean', 'crl_revoked', 'crl_missing', 'crl_expired'):
                issuer_name, issuer_key = name, key
                intermediate_pem = b''
                if case.startswith('intermediate_'):
                    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Lab Intermediate')])
                    intermediate = (x509.CertificateBuilder().subject_name(issuer_name).issuer_name(name)
                                    .public_key(issuer_key.public_key()).serial_number(x509.random_serial_number())
                                    .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                                    .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuer_key.public_key()), False)
                                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
                                    .sign(key, hashes.SHA256()))
                    if case == 'intermediate_valid':
                        intermediate_pem = intermediate.public_bytes(serialization.Encoding.PEM)
                leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                cert = (x509.CertificateBuilder()
                        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')]))
                        .issuer_name(issuer_name).public_key(leaf_key.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(now - timedelta(days=2))
                        .not_valid_after(now - timedelta(days=1) if case == 'expired' else now + timedelta(days=1))
                        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), False)
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if case == 'wrong_eku' else ExtendedKeyUsageOID.SERVER_AUTH]), False)
                        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
                        .sign(leaf_key if case == 'bad_signature' else issuer_key, hashes.SHA256()))
                chain_pem = cert.public_bytes(serialization.Encoding.PEM) + intermediate_pem
                (root / 'leaf.pem').write_bytes(chain_pem)
                crl_pem = b''
                if case.startswith('crl_') and case != 'crl_missing':
                    builder = (x509.CertificateRevocationListBuilder().issuer_name(name)
                               .last_update(now - timedelta(days=2))
                               .next_update(now - timedelta(days=1) if case == 'crl_expired' else now + timedelta(days=1))
                               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False))
                    if case == 'crl_revoked':
                        builder = builder.add_revoked_certificate(x509.RevokedCertificateBuilder()
                                  .serial_number(cert.serial_number).revocation_date(now - timedelta(hours=1)).build())
                    crl_pem = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
                trust_pem = ca.public_bytes(serialization.Encoding.PEM) + crl_pem
                (root / 'trust.pem').write_bytes(trust_pem)
                (root / 'leaf.key').write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
                server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server.minimum_version = server.maximum_version = version
                server.load_cert_chain(root / 'leaf.pem', root / 'leaf.key')
                server.set_alpn_protocols(['http/1.1'])
                errors = []
                with socket.socket() as listener:
                    listener.bind(('127.0.0.1', 0))
                    listener.listen(1)
                    listener.settimeout(5)
                    endpoint = listener.getsockname()

                    def serve():
                        try:
                            conn, _ = listener.accept()
                            with conn:
                                conn.settimeout(5)
                                with server.wrap_socket(conn, server_side=True) as tls:
                                    tls.recv(1)
                        except (OSError, ssl.SSLError) as exc:
                            errors.append(type(exc).__name__)

                    worker = threading.Thread(target=serve, daemon=True)
                    worker.start()
                    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    client.minimum_version = client.maximum_version = version
                    if case != 'untrusted':
                        client.load_verify_locations(cafile=str(root / 'trust.pem'))
                    if case.startswith('crl_'):
                        client.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
                    client.set_alpn_protocols(['http/1.1'])
                    record = dict(case=case, profile=version.name, observation_id=str(uuid.uuid4()),
                                  observed_at=datetime.now(timezone.utc).isoformat(), endpoint=list(endpoint),
                                  hostname='wrong.local' if case == 'wrong_hostname' else 'localhost',
                                  trust_store_sha256=hashlib.sha256(trust_pem).hexdigest() if case != 'untrusted' else None,
                                  lab_configured_chain_pem=chain_pem.decode('ascii'),
                                  lab_trust_bundle_pem=trust_pem.decode('ascii') if case != 'untrusted' else None,
                                  revocation_mode='offline_crl_leaf' if case.startswith('crl_') else 'not_checked',
                                  encrypt_then_mac=None, extended_master_secret=None, truncated_hmac=None)
                    try:
                        with socket.create_connection(endpoint, timeout=5) as conn:
                            with client.wrap_socket(conn, server_hostname=record['hostname']) as tls:
                                der = tls.getpeercert(binary_form=True)
                                record.update(handshake_success=True, tls_version=tls.version(), cipher=tls.cipher()[0],
                                              alpn_selected=tls.selected_alpn_protocol(), session_reused=tls.session_reused,
                                              compression_api=tls.compression(), leaf_der_hex=der.hex(),
                                              leaf_sha256=hashlib.sha256(der).hexdigest())
                                tls.sendall(b'x')
                    except ssl.SSLCertVerificationError as exc:
                        record.update(handshake_success=False, verify_code=exc.verify_code, verify_message=exc.verify_message)
                    worker.join(6)
                    assert not worker.is_alive(), 'Lab server did not finish'
                success = case in ('valid', 'intermediate_valid', 'crl_clean')
                assert record['handshake_success'] == success, record
                expected_errors = {'wrong_hostname': 62, 'untrusted': 20, 'expired': 10,
                                   'wrong_eku': 26, 'intermediate_missing': 20, 'bad_signature': 7,
                                   'crl_revoked': 23, 'crl_missing': 3, 'crl_expired': 12}
                if not success:
                    assert record['verify_code'] == expected_errors[case], record
                if success:
                    assert record['session_reused'] is False
                    assert record['alpn_selected'] == 'http/1.1'
                    assert not errors, errors
                record['server_errors'] = errors
                results.append(record)
    report = dict(python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
                  scope='localhost lab only; not scanner adapter acceptance or compliance', results=results)
    output = Path(__file__).resolve().parents[1] / 'standards' / 'lab-results.json'
    output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'PASS: {len(results)} live localhost cases; report: {output}')


if __name__ == '__main__':
    main()
