"""Offline X.509 certificate and chain field extraction for TLS compliance checks."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
)
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    ExtensionOID,
    PublicKeyAlgorithmOID,
    SignatureAlgorithmOID,
)

FIELD_NAMES = (
    "certificate_key_algorithm",
    "certificate_key_bits",
    "certificate_curve",
    "certificate_version",
    "certificate_eku_server_auth",
    "certificate_eku_any",
    "certificate_san_present",
    "certificate_aia_ocsp_present",
    "certificate_validity_within_3y",
    "sct_present",
    "certificate_signature_scheme",
    "chain_min_signature_hash_bits",
    "chain_ca_p256",
)

_DIRECT_SIG_SCHEMES = {
    SignatureAlgorithmOID.RSA_WITH_SHA256: 0x0401,
    SignatureAlgorithmOID.RSA_WITH_SHA384: 0x0501,
    SignatureAlgorithmOID.RSA_WITH_SHA512: 0x0601,
    SignatureAlgorithmOID.ED25519: 0x0807,
    SignatureAlgorithmOID.ED448: 0x0808,
}

_ECDSA_SIG_SCHEMES = {
    (SignatureAlgorithmOID.ECDSA_WITH_SHA256, "secp256r1"): 0x0403,
    (SignatureAlgorithmOID.ECDSA_WITH_SHA384, "secp384r1"): 0x0503,
    (SignatureAlgorithmOID.ECDSA_WITH_SHA512, "secp521r1"): 0x0603,
    # TLS 1.3 brainpool schemes (RFC 8734); BSI-CERT-SIG13 lists them.
    (SignatureAlgorithmOID.ECDSA_WITH_SHA256, "brainpoolP256r1"): 0x081A,
    (SignatureAlgorithmOID.ECDSA_WITH_SHA384, "brainpoolP384r1"): 0x081B,
    (SignatureAlgorithmOID.ECDSA_WITH_SHA512, "brainpoolP512r1"): 0x081C,
}

_PSS_RSAE_SCHEMES = {
    "sha256": 0x0804,
    "sha384": 0x0805,
    "sha512": 0x0806,
}

_PSS_PSS_SCHEMES = {
    "sha256": 0x0809,
    "sha384": 0x080A,
    "sha512": 0x080B,
}

_EDDSA_SIG_OIDS = (
    SignatureAlgorithmOID.ED25519,
    SignatureAlgorithmOID.ED448,
)


def _empty_fields() -> dict:
    return {name: None for name in FIELD_NAMES}


def _add_calendar_years(dt: datetime, years: int) -> datetime:
    try:
        return dt.replace(year=dt.year + years)
    except ValueError:
        # Leap day (Feb 29) maps to Feb 28 in non-leap years.
        return dt.replace(year=dt.year + years, day=28)


def _public_key_fields(cert: x509.Certificate) -> tuple[str | None, int | None, str | None]:
    try:
        pub = cert.public_key()
    except Exception:
        return None, None, None

    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, None
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", pub.curve.key_size, pub.curve.name
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size, None
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", None, None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", None, None
    return None, None, None


def _signature_scheme(leaf: x509.Certificate, issuer: x509.Certificate | None) -> int | None:
    sig_oid = leaf.signature_algorithm_oid
    if sig_oid in _DIRECT_SIG_SCHEMES:
        return _DIRECT_SIG_SCHEMES[sig_oid]

    if issuer is None or issuer.subject != leaf.issuer:
        return None

    if sig_oid in (
        SignatureAlgorithmOID.ECDSA_WITH_SHA256,
        SignatureAlgorithmOID.ECDSA_WITH_SHA384,
        SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    ):
        try:
            issuer_pub = issuer.public_key()
        except Exception:
            return None
        if not isinstance(issuer_pub, ec.EllipticCurvePublicKey):
            return None
        return _ECDSA_SIG_SCHEMES.get((sig_oid, issuer_pub.curve.name))

    if sig_oid == SignatureAlgorithmOID.RSASSA_PSS:
        try:
            sig_hash = leaf.signature_hash_algorithm
            params = leaf.signature_algorithm_parameters
            issuer_pk_oid = issuer.public_key_algorithm_oid
            if sig_hash is None:
                return None
            if not (isinstance(params, padding.PSS) and isinstance(params.mgf, padding.MGF1)):
                return None
            if params.mgf._algorithm.name != sig_hash.name:
                return None
            salt_len = getattr(params, "salt_length", getattr(params, "_salt_length", None))
            if not isinstance(salt_len, int) or isinstance(salt_len, bool):
                return None
            if salt_len != sig_hash.digest_size:
                return None
        except Exception:
            return None
        if issuer_pk_oid == PublicKeyAlgorithmOID.RSAES_PKCS1_v1_5:
            return _PSS_RSAE_SCHEMES.get(sig_hash.name)
        if issuer_pk_oid == PublicKeyAlgorithmOID.RSASSA_PSS:
            return _PSS_PSS_SCHEMES.get(sig_hash.name)
        return None

    return None


def _is_self_signed(cert: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(cert)
    except ValueError:
        # cryptography refuses SHA-1 signatures here, yet many servers still send SHA-1 roots
        # (e.g. DigiCert Global Root CA); check the self-signature with the key directly.
        return cert.issuer == cert.subject and _verify_own_signature(cert)
    except Exception:
        return False
    return True


def _verify_own_signature(cert: x509.Certificate) -> bool:
    key = cert.public_key()
    try:
        algorithm = cert.signature_hash_algorithm
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algorithm))
        else:
            return False
    except Exception:
        return False
    return True


def _chain_min_hash_bits(
    leaf: x509.Certificate, chain_ders: Sequence[bytes]
) -> int | None:
    certs: list[x509.Certificate] = [leaf]
    for der in chain_ders:
        if not isinstance(der, (bytes, bytearray)):
            return None
        try:
            cert = x509.load_der_x509_certificate(bytes(der))
        except Exception:
            return None
        # Clients do not verify a root's self-signature.
        if _is_self_signed(cert):
            continue
        certs.append(cert)

    bits: list[int] = []
    for cert in certs:
        if cert.signature_algorithm_oid in _EDDSA_SIG_OIDS:
            continue
        try:
            sig_hash = cert.signature_hash_algorithm
        except (UnsupportedAlgorithm, ValueError):
            return None
        if sig_hash is None:
            return None
        bits.append(sig_hash.digest_size * 8)

    return min(bits) if bits else None


def _chain_ca_p256(chain_ders: Sequence[bytes]) -> bool | None:
    """True if a CA certificate the server sent has an ECDSA P-256 key (Chrome/Edge distrust from 2027-03-15).

    shortcut: only certificates the server sent are seen; a P-256 root it does not send stays undetected.
    """
    if not chain_ders:
        return None
    found = False
    for der in chain_ders:
        if not isinstance(der, (bytes, bytearray)):
            return None
        try:
            cert = x509.load_der_x509_certificate(bytes(der))
            key = cert.public_key()
        except Exception:
            return None
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False  # some servers repeat the leaf in the chain; only CA certificates count
        found = found or (is_ca and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
    return found


def certificate_fields(leaf_der: bytes, chain_ders: Sequence[bytes] = ()) -> dict:
    """Extract normalized X.509 compliance fields from a DER leaf and optional chain."""
    result = _empty_fields()
    if not isinstance(leaf_der, (bytes, bytearray)) or not leaf_der:
        return result

    try:
        leaf = x509.load_der_x509_certificate(bytes(leaf_der))
    except Exception:
        return result

    alg, bits, curve = _public_key_fields(leaf)
    result["certificate_key_algorithm"] = alg
    result["certificate_key_bits"] = bits
    result["certificate_curve"] = curve
    result["certificate_version"] = leaf.version.value + 1

    try:
        not_before = leaf.not_valid_before_utc
        not_after = leaf.not_valid_after_utc
        result["certificate_validity_within_3y"] = not_after <= _add_calendar_years(not_before, 3)
    except Exception:
        result["certificate_validity_within_3y"] = None

    try:
        extensions = leaf.extensions
    except Exception:
        return _empty_fields()

    try:
        eku = extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        result["certificate_eku_server_auth"] = ExtendedKeyUsageOID.SERVER_AUTH in eku
        result["certificate_eku_any"] = ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE in eku
    except x509.ExtensionNotFound:
        # A readable certificate without EKU lacks the serverAuth OID NIST Table 3-1 requires.
        result["certificate_eku_server_auth"] = False
        result["certificate_eku_any"] = False
    except Exception:
        pass

    try:
        san = extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        result["certificate_san_present"] = len(san) > 0
    except x509.ExtensionNotFound:
        result["certificate_san_present"] = False
    except Exception:
        pass

    try:
        aia = extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS
        ).value
        result["certificate_aia_ocsp_present"] = any(
            desc.access_method == AuthorityInformationAccessOID.OCSP for desc in aia
        )
    except x509.ExtensionNotFound:
        result["certificate_aia_ocsp_present"] = False
    except Exception:
        pass

    try:
        extensions.get_extension_for_oid(
            ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS
        )
        result["sct_present"] = True
    except x509.ExtensionNotFound:
        result["sct_present"] = None
    except Exception:
        result["sct_present"] = None

    issuer: x509.Certificate | None = None
    if chain_ders:
        first_chain = chain_ders[0]
        if isinstance(first_chain, (bytes, bytearray)):
            try:
                issuer = x509.load_der_x509_certificate(bytes(first_chain))
            except Exception:
                issuer = None
    elif _is_self_signed(leaf):
        issuer = leaf

    result["certificate_signature_scheme"] = _signature_scheme(leaf, issuer)
    result["chain_min_signature_hash_bits"] = _chain_min_hash_bits(leaf, chain_ders)
    result["chain_ca_p256"] = _chain_ca_p256(chain_ders)
    return result
