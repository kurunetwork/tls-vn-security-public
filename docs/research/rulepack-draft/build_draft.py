"""Sinh rule pack nháp 1.1.0 từ pack cũ của tls-vn-assessment cộng luật mới.

Chỉ đọc pack cũ; ghi hai file mới cạnh script này. Mỗi luật mang thêm
`source_level` (mức gốc, giữ chữ của văn bản), `audience` và `matrix` (mã trong
requirements-matrix.md).

Chạy: python docs/research/rulepack-draft/build_draft.py [đường_dẫn_standards]
"""
import copy
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_STANDARDS = pathlib.Path(r"G:\My Drive\tls-vn-assessment\standards")
ALL = "all servers"
PUBLIC = "citizen-or-business"
GOV = "government-only"
T12 = ["1.0", "1.1", "1.2"]
ALLV = ["1.0", "1.1", "1.2", "1.3"]


def rule(id_, section, page, field, op, scope, versions, level, audience, matrix, **extra):
    r = {"id": id_, "section": section, "page_label": page, "field": field, "op": op,
         "claim_scope": scope, "tls_versions": versions,
         "value_type": extra.pop("value_type", "boolean"), "review_status": "source_checked",
         "requirement_level": extra.pop("requirement_level", "criterion"),
         "attempt_aggregation": extra.pop("attempt_aggregation", "each_completed_session"),
         "missing_evidence": "unknown", "source_level": level, "audience": audience,
         "matrix": matrix}
    r.update(extra)
    return r


def entries(codes, until=None, open_horizon=None):
    out = []
    for code, name in codes:
        e = {"value": code, "name": name}
        if until:
            e["until"] = until
            e["open_horizon"] = bool(open_horizon)
        out.append(e)
    return out


# Mức gốc cho 16 luật cũ (không đổi logic).
OLD_LEVELS = {
    "NIST-CIPHER12-GENERAL-LIST": ("MAY (allow-list); suites outside 3.3.1/App. C/App. D SHALL NOT", ALL, "M07"),
    "NIST-CIPHER13-LIST": ("MAY (allow-list); suites outside lists SHALL NOT", ALL, "M15"),
    "NIST-COMPRESSION": ("SHALL (null enabled, others disabled)", ALL, "M49"),
    "NIST-CERT-VERSION": ("SHALL", ALL, "M30"),
    "NIST-RSA-MINIMUM": ("SHOULD (Table 3-1 profile)", "servers without agency-specific profile", "M31"),
    "BSI-VERSION-SESSION": ("recommended until 2031 (TLS 1.2) / 2032+ (TLS 1.3); TLS 1.0/1.1 not recommended", ALL, "M05"),
    "BSI-CIPHER12-LIST": ("recommended (Table 3); can also be used if PFS not possible (Table 4)", ALL, "M11,M12"),
    "BSI-CBC-ETM": ("recommended only in conjunction with Encrypt-then-MAC", "if CBC is used", "M13"),
    "BSI-STATIC-FALLBACK": ("can also be used if PFS not possible", "if static (EC)DH is used", "M12"),
    "BSI-CIPHER13-LIST": ("recommended", ALL, "M16"),
    "BSI-GROUP12-LIST": ("recommended", ALL, "M19"),
    "BSI-GROUP13-LIST": ("recommended", ALL, "M20"),
    "BSI-RSA-MINIMUM": ("recommended minimum key length", ALL, "M34"),
    "BSI-EMS": ("recommended", ALL, "M38"),
    "BSI-TRUNCATED-HMAC": ("SHOULD NOT", ALL, "M43"),
    "BSI-COMPRESSION-CONDITIONAL": ("not recommended if plaintext injection cannot be prevented", ALL, "M49"),
}

# NIST App. D.1 (p51): RSA key transport, chỉ khi cần.
NIST_D1 = [(0xC09C, "TLS_RSA_WITH_AES_128_CCM"), (0xC09D, "TLS_RSA_WITH_AES_256_CCM"),
           (0xC0A0, "TLS_RSA_WITH_AES_128_CCM_8"), (0xC0A1, "TLS_RSA_WITH_AES_256_CCM_8"),
           (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"), (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
           (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"), (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
           (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"), (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384")]

# BSI Bảng 7 x Bảng 8 (TLS 1.2, p10) và RSA-PSS theo ghi chú Bảng 7 -> Bảng 11, cắt ở 2031 (§3.3 p7).
BSI_SIG12 = (entries([(0x0401, "rsa_pkcs1_sha256"), (0x0501, "rsa_pkcs1_sha384"), (0x0601, "rsa_pkcs1_sha512")], "2025-12-31")
             + entries([(0x0402, "dsa_sha256"), (0x0502, "dsa_sha384"), (0x0602, "dsa_sha512")], "2029-12-31")
             + entries([(0x0403, "ecdsa_sha256"), (0x0503, "ecdsa_sha384"), (0x0603, "ecdsa_sha512"),
                        (0x0804, "rsa_pss_rsae_sha256"), (0x0805, "rsa_pss_rsae_sha384"), (0x0806, "rsa_pss_rsae_sha512"),
                        (0x0809, "rsa_pss_pss_sha256"), (0x080A, "rsa_pss_pss_sha384"), (0x080B, "rsa_pss_pss_sha512")],
                       "2031-12-31"))
BSI_SIG13 = [(0x0804, "rsa_pss_rsae_sha256"), (0x0805, "rsa_pss_rsae_sha384"), (0x0806, "rsa_pss_rsae_sha512"),
             (0x0809, "rsa_pss_pss_sha256"), (0x080A, "rsa_pss_pss_sha384"), (0x080B, "rsa_pss_pss_sha512"),
             (0x0403, "ecdsa_secp256r1_sha256"), (0x0503, "ecdsa_secp384r1_sha384"), (0x0603, "ecdsa_secp521r1_sha512"),
             (0x081A, "ecdsa_brainpoolP256r1tls13_sha256"), (0x081B, "ecdsa_brainpoolP384r1tls13_sha384"),
             (0x081C, "ecdsa_brainpoolP512r1tls13_sha512")]
BSI_CERTSIG13 = (entries([(0x0401, "rsa_pkcs1_sha256"), (0x0501, "rsa_pkcs1_sha384"), (0x0601, "rsa_pkcs1_sha512")], "2025-12-31")
                 + entries(BSI_SIG13, "2032-12-31", True))


def nist_new(cbc_ids):
    return [
        rule("NIST-NO-NULL-ANON", "2.1", "4", "accepts_null_or_anon", "equals",
             "Probe result: no NULL-encryption or anonymous suite accepted.", ALLV,
             "must (confidentiality and integrity services)", ALL, "M06", expected=False),
        rule("NIST-NO-3DES", "3.3.1.1", "15", "accepts_3des", "equals",
             "Probe result: no 3DES suite accepted.", T12, "no longer allowed", ALL, "M08", expected=False),
        rule("NIST-NO-SSL", "3.1", "8", "accepts_ssl", "equals",
             "Probe result: SSL 2.0 and SSL 3.0 both refused.", ALLV, "SHALL NOT", f"{GOV}; {PUBLIC}", "M01,M02",
             expected=False),
        rule("NIST-TLS13-SUPPORTED", "3.1", "8", "tls13_supported", "equals",
             "Probe result: a TLS 1.3-only handshake succeeds. SHALL from 2024-01-01.", ALLV,
             "SHALL (from 2024-01-01)", "all agency servers", "M03", expected=True),
        rule("NIST-GOVONLY-NO-TLS10", "3.1", "8", "accepts_tls10", "equals",
             "Probe result: TLS 1.0 refused. Only for government-only audience.", ALLV, "SHALL NOT", GOV, "M01",
             expected=False, applies_when={"audience": [GOV]}),
        rule("NIST-GOVONLY-NO-TLS11", "3.1", "8", "accepts_tls11", "equals",
             "Probe result: TLS 1.1 refused. Only for government-only audience.", ALLV, "SHOULD NOT", GOV, "M01",
             expected=False, requirement_level="recommendation", applies_when={"audience": [GOV]}),
        rule("NIST-RSA-KEX-D1", "D.1", "51", "cipher_id", "table",
             "RSA key-transport session uses a D.1 suite; whether RSA key transport is needed is not assessed.",
             ["1.0", "1.1", "1.2"], "not recommended; MAY use only D.1 list when needed", ALL, "M09",
             value_type="integer", requirement_level="recommendation", entries=entries(NIST_D1),
             applies_when={"key_exchange": ["RSA"]}),
        rule("NIST-ETM-CBC", "3.4.2.7", "26", "encrypt_then_mac", "equals",
             "CBC session negotiates Encrypt-then-MAC.", T12, "SHALL (if CBC negotiated)", "if CBC is used", "M13",
             expected=True, applies_when={"cipher_id": cbc_ids}),
        rule("NIST-EMS", "3.4.1.3", "23", "extended_master_secret", "equals",
             "Session negotiates Extended Master Secret.", T12, "SHALL", ALL, "M38", expected=True),
        rule("NIST-RENEG-INFO", "3.4.1.1", "22", "secure_renegotiation", "equals",
             "Server signals RFC 5746 secure renegotiation.", T12, "SHALL", ALL, "M36", expected=True),
        rule("NIST-OCSP-STAPLING", "3.4.1.5", "23", "ocsp_stapled", "equals",
             "Stapled OCSP response returned when status_request is sent and the leaf has an AIA OCSP URL.",
             ALLV, "SHALL (if CA supports OCSP)", ALL, "M39", expected=True,
             applies_when={"certificate_aia_ocsp_present": [True]}),
        rule("NIST-FALLBACK-SCSV", "3.4.2.1", "24", "fallback_scsv_rejected", "equals",
             "Downgraded ClientHello with TLS_FALLBACK_SCSV is rejected.", ALLV,
             "SHALL (if TLS < 1.2 supported and TLS 1.3 not supported)", ALL, "M41", expected=True,
             applies_when={"accepts_tls_below_12": [True], "tls13_supported": [False]}),
        rule("NIST-EC-P256-P384", "3.4.2.2", "24", "supports_p256_or_p384", "equals",
             "At least one of secp256r1, secp384r1 accepted when EC suites are configured.", ALLV,
             "SHALL (if EC suites configured)", ALL, "M18", expected=True, applies_when={"accepts_ec_suites": [True]}),
        rule("NIST-NO-EARLY-DATA", "3.6", "32", "early_data_accepted", "equals",
             "0-RTT data not accepted on resumption.", ["1.3"], "SHOULD NOT", ALL, "M50", expected=False,
             requirement_level="recommendation"),
        rule("NIST-NO-RAW-PUBLIC-KEY", "3.4.3", "28", "raw_public_key_accepted", "equals",
             "Server does not negotiate RawPublicKey server_certificate_type.", ALLV, "SHALL NOT", ALL, "M46",
             expected=False),
        rule("NIST-CERT-ECDSA-CURVE", "3.2", "9", "certificate_curve", "table",
             "ECDSA leaf uses P-256 or P-384.", ALLV, "SHOULD", ALL, "M29", value_type="string",
             requirement_level="recommendation", entries=[{"value": "secp256r1"}, {"value": "secp384r1"}],
             applies_when={"certificate_key_algorithm": ["ECDSA"]}),
        rule("NIST-CERT-CHAIN-HASH", "3.3.3", "21", "chain_min_signature_hash_bits", "minimum",
             "Weakest signature hash among served chain certificates is SHA-224 or stronger (output bits).",
             ALLV, "SHALL", ALL, "M30", value_type="integer", minimum=224),
        rule("NIST-CERT-AIA-OCSP", "3.2", "9", "certificate_aia_ocsp_present", "equals",
             "Leaf certificate carries an OCSP URL in AIA.", ALLV, "SHALL (source of revocation information)",
             ALL, "M32", expected=True),
        rule("NIST-CERT-EKU-SERVERAUTH", "3.2.1 Table 3-1", "12", "certificate_eku_server_auth", "equals",
             "Leaf EKU contains id-kp-serverAuth.", ALLV, "SHOULD (profile; table says Required)",
             "servers without agency-specific profile", "M31", expected=True, requirement_level="recommendation"),
        rule("NIST-CERT-NO-ANY-EKU", "3.2.1 Table 3-1", "12", "certificate_eku_any", "equals",
             "Leaf EKU does not contain anyExtendedKeyUsage.", ALLV, "SHOULD (profile; table says Prohibited)",
             "servers without agency-specific profile", "M31", expected=False, requirement_level="recommendation"),
        rule("NIST-CERT-SAN", "3.2.1 Table 3-1", "12", "certificate_san_present", "equals",
             "Leaf carries a Subject Alternative Name.", ALLV, "SHOULD (profile; table says Required)",
             "servers without agency-specific profile", "M31", expected=True, requirement_level="recommendation"),
        rule("NIST-CERT-VALIDITY-3Y", "3.2.1 Table 3-1", "11", "certificate_validity_within_3y", "equals",
             "Leaf notAfter - notBefore is 3 years or less (scanner computes).", ALLV, "SHOULD (profile)",
             "servers without agency-specific profile", "M31", expected=True, requirement_level="recommendation"),
        rule("NIST-SCT", "3.4.2.15", "28", "sct_present", "equals",
             "SCTs provided (embedded or TLS extension) for a publicly trusted leaf.", ALLV,
             "SHOULD (if publicly trusted and no embedded SCT list)", ALL, "M45", expected=True,
             requirement_level="recommendation", applies_when={"certificate_publicly_trusted": [True]}),
    ]


def bsi_new():
    return [
        rule("BSI-NO-SSL", "3.2", "6", "accepts_ssl", "equals", "Probe result: SSL v2 and v3 both refused.", ALLV,
             "not recommended", ALL, "M05", expected=False, requirement_level="recommendation"),
        rule("BSI-NO-TLS10", "3.2", "6", "accepts_tls10", "equals", "Probe result: TLS 1.0 refused.", ALLV,
             "not recommended", ALL, "M05", expected=False, requirement_level="recommendation"),
        rule("BSI-NO-TLS11", "3.2", "6", "accepts_tls11", "equals", "Probe result: TLS 1.1 refused.", ALLV,
             "not recommended", ALL, "M05", expected=False, requirement_level="recommendation"),
        rule("BSI-TLS13-SUPPORTED", "3.2", "6", "tls13_supported", "equals",
             "Probe result: TLS 1.3 available (precondition for 'used in preference').", ALLV,
             "SHOULD (used in preference)", ALL, "M05", expected=True, requirement_level="recommendation"),
        rule("BSI-SIG12-LIST", "3.3.3 Tables 7-8", "10", "signature_scheme", "table",
             "TLS 1.2 ServerKeyExchange signature scheme in Tables 7x8 (RSA-PSS via Table 11 note, capped 2031).",
             ["1.2"], "recommended (use up to: rsa 2025, dsa 2029, ecdsa 2031)", ALL, "M25", value_type="integer",
             requirement_level="recommendation", entries=BSI_SIG12),
        rule("BSI-SIG13-CERTVERIFY", "3.4.3 Table 11", "13", "signature_scheme", "table",
             "TLS 1.3 server CertificateVerify scheme in Table 11.", ["1.3"], "recommended", ALL, "M26",
             value_type="integer", requirement_level="recommendation",
             entries=entries(BSI_SIG13, "2032-12-31", True)),
        rule("BSI-CERT-SIG13", "3.4.3 Table 12", "13-14", "certificate_signature_scheme", "table",
             "Leaf certificate signature mapped to a TLS 1.3 scheme code, Table 12.", ["1.3"],
             "recommended (rsa_pkcs1_* only up to 2025)", ALL, "M27", value_type="integer",
             requirement_level="recommendation", entries=BSI_CERTSIG13),
        rule("BSI-ECDSA-MINIMUM", "3.6.1 Table 14", "15", "certificate_key_bits", "minimum",
             "ECDSA leaf key size lower bound only.", ALLV, "recommended minimum key length", ALL, "M34",
             value_type="integer", requirement_level="recommendation", minimum=250, until="2032-12-31",
             open_horizon=True, applies_when={"certificate_key_algorithm": ["ECDSA"]}),
        rule("BSI-HEARTBEAT", "3.3.4.6; 3.4.5.1", "11,14", "heartbeat", "equals",
             "Server does not negotiate the Heartbeat extension.", ["1.2", "1.3"], "not recommended", ALL, "M44",
             expected=False, requirement_level="recommendation"),
        rule("BSI-RENEG-INFO", "3.3.4.1", "10", "secure_renegotiation", "equals",
             "Server signals RFC 5746 secure renegotiation.", ["1.2"], "recommended", ALL, "M36", expected=True,
             requirement_level="recommendation"),
        rule("BSI-CLIENT-RENEG", "3.3.4.1", "10", "client_renegotiation_accepted", "equals",
             "Client-initiated renegotiation is rejected.", ["1.2"], "SHOULD (be rejected)", ALL, "M36",
             expected=False, requirement_level="recommendation"),
        rule("BSI-NO-EARLY-DATA", "3.4.1", "12", "early_data_accepted", "equals",
             "0-RTT data not accepted.", ["1.3"], "not recommended", ALL, "M50", expected=False,
             requirement_level="recommendation"),
        rule("BSI-PSK-MODE", "3.4.1 Table 9", "12", "resumption_psk_mode", "table",
             "PSK mode used for an observed TLS 1.3 resumption.", ["1.3"],
             "recommended (psk_ke until 2026, only special applications; psk_dhe_ke 2032+)", ALL, "M51",
             value_type="integer", requirement_level="recommendation",
             entries=[{"value": 0, "name": "psk_ke", "until": "2026-12-31", "open_horizon": False},
                      {"value": 1, "name": "psk_dhe_ke", "until": "2032-12-31", "open_horizon": True}]),
    ]


def build(standards):
    out = {}
    for name in ("nist-2019", "bsi-2026"):
        pack = json.loads((standards / f"{name}.json").read_text(encoding="utf-8"))
        new = copy.deepcopy(pack)
        new["version"] = "1.1.0-draft"
        new["reviewed_at"] = "2026-12-03"
        new["review_method"] = ("Four blind AI extractions (Claude, Codex, Antigravity, OpenCode) reconciled "
                                "by section/page quotes; no independent human review")
        new["derived_from"] = {"pack": f"{name}@{pack['version']}",
                               "matrix": "tls-vn-security/docs/research/requirements-matrix.md v0.1"}
        for r in new["rules"]:
            level, audience, matrix = OLD_LEVELS[r["id"]]
            r.update(source_level=level, audience=audience, matrix=matrix)
            if r["id"] == "NIST-COMPRESSION":
                r["tls_versions"] = T12  # §3.7 applies to every version with compression
            if r["id"] == "NIST-RSA-MINIMUM":
                r["requirement_level"] = "recommendation"  # quyết định 2 (03/12/2026): Bảng 3-1 là hồ sơ SHOULD
        if name == "nist-2019":
            general = next(r for r in pack["rules"] if r["id"] == "NIST-CIPHER12-GENERAL-LIST")
            cbc = [e["value"] for e in general["entries"] if "_CBC_" in e["name"]]
            cbc += [c for c, n in NIST_D1 if "_CBC_" in n]
            new["rules"] += nist_new(cbc)
        else:
            new["rules"] += bsi_new()
            for r in new["rules"]:
                # quyết định 1 (03/12/2026): BSI §1 p4, cơ chế không liệt kê không nhất thiết là không an toàn.
                # BSI-VERSION-SESSION giữ fail vì §3.2 nêu đích danh TLS 1.0/1.1 là not recommended.
                if r["op"] == "table" and r["id"] != "BSI-VERSION-SESSION":
                    r["unlisted_result"] = "not_listed"
        ids = [r["id"] for r in new["rules"]]
        assert len(ids) == len(set(ids)), "duplicate rule id"
        out[name] = new
        (HERE / f"{name}.draft-1.1.0.json").write_text(json.dumps(new, ensure_ascii=False, indent=2) + "\n",
                                                       encoding="utf-8")
    return out


if __name__ == "__main__":
    packs = build(pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_STANDARDS)
    for k, v in packs.items():
        print(k, v["version"], len(v["rules"]), "rules")
