"""Unit tests for scanner.cert_fields."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    ExtensionOID,
    NameOID,
)

from scanner.cert_fields import FIELD_NAMES, certificate_fields


def _build_cert(
    *,
    subject_cn: str = "example.test",
    issuer_cn: str | None = None,
    subject_key=None,
    issuer_key=None,
    hash_alg=hashes.SHA256(),
    rsa_pss: bool = False,
    pss_salt_length: int | None = None,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    san_dns: list[str] | None = None,
    eku_oids: list[x509.ObjectIdentifier] | None = None,
    aia_descriptions: list[x509.AccessDescription] | None = None,
    include_sct: bool = False,
    is_ca: bool = False,
) -> bytes:
    if subject_key is None:
        subject_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if issuer_key is None:
        issuer_key = subject_key
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or subject_cn)])
    nb = not_before or datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    na = not_after or datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
    if san_dns is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_dns]),
            critical=False,
        )
    if eku_oids is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku_oids), critical=False)
    if aia_descriptions is not None:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(aia_descriptions), critical=False
        )
    if include_sct:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS,
                b"\x04\x02\x00\x00",
            ),
            critical=False,
        )

    if isinstance(issuer_key, ed25519.Ed25519PrivateKey):
        cert = builder.sign(issuer_key, None)
    elif rsa_pss:
        salt_len = hash_alg.digest_size if pss_salt_length is None else pss_salt_length
        cert = builder.sign(
            issuer_key,
            hash_alg,
            rsa_padding=padding.PSS(
                mgf=padding.MGF1(hash_alg),
                salt_length=salt_len,
            ),
        )
    else:
        cert = builder.sign(issuer_key, hash_alg)
    return cert.public_bytes(serialization.Encoding.DER)


def test_rsa_2048_with_full_extensions():
    der = _build_cert(
        san_dns=["example.test"],
        eku_oids=[ExtendedKeyUsageOID.SERVER_AUTH],
        aia_descriptions=[
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.example.test"),
            )
        ],
        include_sct=True,
    )
    fields = certificate_fields(der)
    assert set(fields.keys()) == set(FIELD_NAMES)
    assert fields["certificate_key_algorithm"] == "RSA"
    assert fields["certificate_key_bits"] == 2048
    assert fields["certificate_curve"] is None
    assert fields["certificate_version"] == 3
    assert fields["certificate_eku_server_auth"] is True
    assert fields["certificate_eku_any"] is False
    assert fields["certificate_san_present"] is True
    assert fields["certificate_aia_ocsp_present"] is True
    assert fields["certificate_validity_within_3y"] is True
    assert fields["sct_present"] is True
    assert fields["certificate_signature_scheme"] == 0x0401
    assert fields["chain_min_signature_hash_bits"] == 256


def test_ec_p256_and_p384_without_extensions():
    p256_der = _build_cert(subject_key=ec.generate_private_key(ec.SECP256R1()))
    f256 = certificate_fields(p256_der)
    assert f256["certificate_key_algorithm"] == "ECDSA"
    assert f256["certificate_key_bits"] == 256
    assert f256["certificate_curve"] == "secp256r1"
    assert f256["certificate_san_present"] is False
    assert f256["certificate_aia_ocsp_present"] is False
    # No EKU extension: serverAuth is missing (NIST Table 3-1 "Required"), anyExtendedKeyUsage absent.
    assert f256["certificate_eku_server_auth"] is False
    assert f256["certificate_eku_any"] is False
    assert f256["sct_present"] is None
    # Self-signed ECDSA leaf uses itself as issuer when chain_ders is empty (C3).
    assert f256["certificate_signature_scheme"] == 0x0403

    p384_der = _build_cert(
        subject_key=ec.generate_private_key(ec.SECP384R1()),
        hash_alg=hashes.SHA384(),
    )
    f384 = certificate_fields(p384_der)
    assert f384["certificate_key_algorithm"] == "ECDSA"
    assert f384["certificate_key_bits"] == 384
    assert f384["certificate_curve"] == "secp384r1"
    assert f384["certificate_signature_scheme"] == 0x0503
    assert f384["chain_min_signature_hash_bits"] == 384


def test_ed25519_cert_and_chain_hash_skip():
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_der = _build_cert(subject_key=ed_key, issuer_key=ed_key)
    fields = certificate_fields(ed_der)
    assert fields["certificate_key_algorithm"] == "Ed25519"
    assert fields["certificate_key_bits"] is None
    assert fields["certificate_curve"] is None
    assert fields["certificate_signature_scheme"] == 0x0807
    assert fields["chain_min_signature_hash_bits"] is None


def test_eku_variants_and_aia_without_ocsp():
    any_eku_der = _build_cert(
        eku_oids=[ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE],
        aia_descriptions=[
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier("http://ca.example.test/ca.cer"),
            )
        ],
    )
    fields = certificate_fields(any_eku_der)
    assert fields["certificate_eku_server_auth"] is False
    assert fields["certificate_eku_any"] is True
    assert fields["certificate_aia_ocsp_present"] is False

    client_only_der = _build_cert(eku_oids=[ExtendedKeyUsageOID.CLIENT_AUTH])
    fields_client = certificate_fields(client_only_der)
    assert fields_client["certificate_eku_server_auth"] is False
    assert fields_client["certificate_eku_any"] is False


def test_validity_boundaries_and_leap_day():
    start = datetime(2026, 3, 15, 12, 0, 0, tzinfo=timezone.utc)
    der_1y = _build_cert(not_before=start, not_after=start.replace(year=2027))
    der_3y = _build_cert(not_before=start, not_after=start.replace(year=2029))
    der_3y_1d = _build_cert(
        not_before=start,
        not_after=start.replace(year=2029) + timedelta(days=1),
    )
    assert certificate_fields(der_1y)["certificate_validity_within_3y"] is True
    assert certificate_fields(der_3y)["certificate_validity_within_3y"] is True
    assert certificate_fields(der_3y_1d)["certificate_validity_within_3y"] is False

    leap_start = datetime(2024, 2, 29, 0, 0, 0, tzinfo=timezone.utc)
    der_leap_ok = _build_cert(
        not_before=leap_start,
        not_after=datetime(2027, 2, 28, 0, 0, 0, tzinfo=timezone.utc),
    )
    der_leap_over = _build_cert(
        not_before=leap_start,
        not_after=datetime(2027, 3, 1, 0, 0, 0, tzinfo=timezone.utc),
    )
    assert certificate_fields(der_leap_ok)["certificate_validity_within_3y"] is True
    assert certificate_fields(der_leap_over)["certificate_validity_within_3y"] is False


def test_ec_p384_issuer_signature_scheme_and_mismatch():
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_der = _build_cert(
        subject_cn="EC P-384 CA",
        subject_key=ca_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA384(),
        is_ca=True,
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_der = _build_cert(
        subject_cn="leaf.example.test",
        issuer_cn="EC P-384 CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA384(),
    )
    assert certificate_fields(leaf_der, [ca_der])["certificate_signature_scheme"] == 0x0503
    assert certificate_fields(leaf_der)["certificate_signature_scheme"] is None

    # Hash/curve mismatch: P-384 issuer signing with SHA-256 -> ambiguous -> None.
    mismatched_leaf = _build_cert(
        subject_cn="mismatch.example.test",
        issuer_cn="EC P-384 CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
    )
    assert certificate_fields(mismatched_leaf, [ca_der])["certificate_signature_scheme"] is None


def test_rsa_pss_signed_leaf_with_rsae_issuer():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_der = _build_cert(
        subject_cn="RSAE CA",
        subject_key=ca_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_der = _build_cert(
        subject_cn="pss.example.test",
        issuer_cn="RSAE CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        rsa_pss=True,
    )
    assert certificate_fields(leaf_der, [ca_der])["certificate_signature_scheme"] == 0x0804
    assert certificate_fields(leaf_der)["certificate_signature_scheme"] is None


def test_sha1_intermediate_sets_chain_min_hash_160():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # cryptography 47.0.0 raises UnsupportedAlgorithm('Hash algorithm "sha1" not supported
    # for signatures') when signing with SHA-1, so swap the equal-length
    # sha256WithRSAEncryption OID (1.2.840.113549.1.1.11) -> sha1WithRSAEncryption (.5).
    inter_sha256_der = _build_cert(
        subject_cn="Legacy Intermediate",
        issuer_cn="Legacy Root",
        subject_key=inter_key,
        issuer_key=root_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    inter_der = inter_sha256_der.replace(
        bytes.fromhex("06092a864886f70d01010b"),
        bytes.fromhex("06092a864886f70d010105"),
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_der = _build_cert(
        subject_cn="leaf.example.test",
        issuer_cn="Legacy Intermediate",
        subject_key=leaf_key,
        issuer_key=inter_key,
        hash_alg=hashes.SHA256(),
    )
    fields = certificate_fields(leaf_der, [inter_der])
    assert fields["chain_min_signature_hash_bits"] == 160
    assert certificate_fields(leaf_der, [b"not-a-cert"])["chain_min_signature_hash_bits"] is None


def test_rsa_pss_non_matching_salt_length_returns_none():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_der = _build_cert(
        subject_cn="RSAE CA",
        subject_key=ca_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_der = _build_cert(
        subject_cn="pss-bad-salt.example.test",
        issuer_cn="RSAE CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        rsa_pss=True,
        pss_salt_length=20,
    )
    assert certificate_fields(leaf_der, [ca_der])["certificate_signature_scheme"] is None


def test_rsa_pss_private_mgf_attribute_error_returns_none(monkeypatch):
    from scanner import cert_fields as cf

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_der = _build_cert(
        subject_cn="RSAE CA",
        subject_key=ca_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_der = _build_cert(
        subject_cn="pss-broken-mgf.example.test",
        issuer_cn="RSAE CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        rsa_pss=True,
    )
    real_leaf = x509.load_der_x509_certificate(leaf_der)
    real_ca = x509.load_der_x509_certificate(ca_der)

    class _BrokenMGF1(padding.MGF1):
        def __init__(self):
            pass

        @property
        def _algorithm(self):
            raise AttributeError("no _algorithm")

    class _LeafProxy:
        def __getattr__(self, name):
            if name == "signature_algorithm_parameters":
                return padding.PSS(mgf=_BrokenMGF1(), salt_length=32)
            return getattr(real_leaf, name)

    assert cf._signature_scheme(_LeafProxy(), real_ca) is None


def test_ecdsa_brainpool_issuer_maps_tls13_scheme():
    ca_key = ec.generate_private_key(ec.BrainpoolP256R1())
    ca_der = _build_cert(
        subject_cn="Brainpool CA",
        subject_key=ca_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_der = _build_cert(
        subject_cn="bp-leaf.example.test",
        issuer_cn="Brainpool CA",
        subject_key=leaf_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
    )
    assert certificate_fields(leaf_der, [ca_der])["certificate_signature_scheme"] == 0x081A


def test_chain_min_hash_skips_self_signed_root_but_counts_self_signed_leaf():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_der = _build_cert(
        subject_cn="Self-Signed Root",
        subject_key=root_key,
        issuer_key=root_key,
        hash_alg=hashes.SHA256(),
        is_ca=True,
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_der = _build_cert(
        subject_cn="leaf.example.test",
        issuer_cn="Self-Signed Root",
        subject_key=leaf_key,
        issuer_key=root_key,
        hash_alg=hashes.SHA384(),
    )
    assert certificate_fields(leaf_der, [root_der])["chain_min_signature_hash_bits"] == 384
    assert certificate_fields(root_der)["chain_min_signature_hash_bits"] == 256


def test_self_issued_certificate_signed_by_another_key_is_not_self_signed():
    subject_key = ec.generate_private_key(ec.SECP256R1())
    signing_key = ec.generate_private_key(ec.SECP256R1())
    same_dn_der = _build_cert(
        subject_cn="Rollover CA",
        subject_key=subject_key,
        issuer_key=signing_key,
        is_ca=True,
    )
    leaf_der = _build_cert(
        issuer_cn="Rollover CA",
        issuer_key=subject_key,
        hash_alg=hashes.SHA384(),
    )
    assert certificate_fields(same_dn_der)["certificate_signature_scheme"] is None
    assert certificate_fields(leaf_der, [same_dn_der])["chain_min_signature_hash_bits"] == 256


def test_self_signed_leaf_uses_self_as_issuer_for_signature_scheme():
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_self_der = _build_cert(
        subject_cn="self-ec.example.test",
        subject_key=ec_key,
        issuer_key=ec_key,
        hash_alg=hashes.SHA256(),
    )
    assert certificate_fields(ec_self_der)["certificate_signature_scheme"] == 0x0403

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pss_self_der = _build_cert(
        subject_cn="self-pss.example.test",
        subject_key=rsa_key,
        issuer_key=rsa_key,
        hash_alg=hashes.SHA256(),
        rsa_pss=True,
    )
    assert certificate_fields(pss_self_der)["certificate_signature_scheme"] == 0x0804

    # Non-self-signed EC leaf with no issuer in chain_ders remains None.
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issued_ec_der = _build_cert(
        subject_cn="issued-ec.example.test",
        issuer_cn="External CA",
        subject_key=ec_key,
        issuer_key=ca_key,
        hash_alg=hashes.SHA256(),
    )
    assert certificate_fields(issued_ec_der)["certificate_signature_scheme"] is None


def test_leaf_extensions_error_returns_all_none(monkeypatch):
    from scanner import cert_fields as cf

    real_der = _build_cert(san_dns=["example.test"])
    real_cert = x509.load_der_x509_certificate(real_der)

    class _BadExtCert:
        def __getattr__(self, name):
            if name == "extensions":
                raise x509.DuplicateExtension("duplicate SAN", ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            return getattr(real_cert, name)

    monkeypatch.setattr(cf.x509, "load_der_x509_certificate", lambda _b: _BadExtCert())
    fields = certificate_fields(real_der)
    assert set(fields.keys()) == set(FIELD_NAMES)
    assert all(value is None for value in fields.values())


def test_garbage_bytes_returns_all_none_without_raising():
    fields = certificate_fields(b"not a der certificate at all")
    assert set(fields.keys()) == set(FIELD_NAMES)
    assert all(value is None for value in fields.values())


def test_sha1_self_signed_root_sent_by_server_is_skipped():
    # Real case (site-i.example.vn, site-j.example.vn): servers send the public SHA-1 DigiCert Global Root CA, whose
    # signature cryptography's verify_directly_issued_by refuses; it must still be recognised and skipped.
    from pathlib import Path

    root = x509.load_pem_x509_certificate(
        (Path(__file__).parent / "fixtures" / "digicert-global-root-ca-sha1.pem").read_bytes())
    assert root.signature_hash_algorithm.name == "sha1"
    leaf_der = _build_cert(hash_alg=hashes.SHA256())
    root_der = root.public_bytes(serialization.Encoding.DER)
    assert certificate_fields(leaf_der, [root_der])["chain_min_signature_hash_bits"] == 256


def test_chain_ca_p256_flags_only_p256_ca_keys():
    p256_ca, p384_ca = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())  # a P-256 leaf key alone is not flagged
    p256_der = _build_cert(subject_cn="P256 CA", subject_key=p256_ca, is_ca=True)
    p384_der = _build_cert(subject_cn="P384 CA", subject_key=p384_ca, is_ca=True)
    leaf_p384 = _build_cert(subject_cn="leaf", issuer_cn="P384 CA", subject_key=leaf_key, issuer_key=p384_ca)
    leaf_p256 = _build_cert(subject_cn="leaf", issuer_cn="P256 CA", subject_key=leaf_key, issuer_key=p256_ca)
    assert certificate_fields(leaf_p384, [p384_der])["chain_ca_p256"] is False
    assert certificate_fields(leaf_p256, [p256_der])["chain_ca_p256"] is True
    assert certificate_fields(leaf_p256, [p384_der, p256_der])["chain_ca_p256"] is True
    assert certificate_fields(leaf_p256)["chain_ca_p256"] is None
    leaf_copy = _build_cert(subject_cn="leaf", subject_key=leaf_key)  # P-256 key, not a CA
    assert certificate_fields(leaf_p384, [leaf_copy, p384_der])["chain_ca_p256"] is False
    assert certificate_fields(leaf_p256, [b"not-a-cert"])["chain_ca_p256"] is None


def test_rederive_chain_uses_only_complete_stored_chains():
    import hashlib
    import ssl

    from backend.rederive_chain import chain_from_raw

    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1())
    ca_der = _build_cert(subject_cn="P256 CA", subject_key=ca_key, is_ca=True)
    leaf_der = _build_cert(subject_cn="leaf", issuer_cn="P256 CA", subject_key=leaf_key, issuer_key=ca_key)
    pems = "".join(f" {i} s:x\n{ssl.DER_cert_to_PEM_cert(d)}" for i, d in enumerate((leaf_der, ca_der)))
    text = f"CONNECTED\n---\nCertificate chain\n{pems}---\nServer certificate\n"
    raw = {"openssl_session": {"raw": text}, "cert_parser": {"leaf_sha256": hashlib.sha256(leaf_der).hexdigest()}}
    assert chain_from_raw(raw) == [leaf_der, ca_der]
    truncated = {**raw, "openssl_session": {"raw": text[: text.rindex("---")]}}
    assert chain_from_raw(truncated) is None  # chain block cut off: CAs may be missing
    other_leaf = {**raw, "cert_parser": {"leaf_sha256": "0" * 64}}
    assert chain_from_raw(other_leaf) is None
