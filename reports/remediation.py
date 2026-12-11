"""Configuration examples and certificate reissue guidance for individual findings."""

import shlex

from backend.schemas import normalize_domain
from rules.engine import OUT_OF_SCOPE_RULES

TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
)
TLS13_CIPHERS = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
GROUPS = "prime256v1:secp384r1"
SIGNATURES = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384"


def _snippet(nginx=None, apache=None, note=""):
    return {"nginx": nginx, "apache": apache, "note": note}


_PROTOCOL = _snippet(
    "ssl_protocols TLSv1.2 TLSv1.3;",
    "SSLProtocol -all +TLSv1.2 +TLSv1.3",
    "Đặt tại điểm kết cuối TLS. Với Nginx, đặt ở phạm vi http hoặc máy chủ mặc định của cổng HTTPS.",
)
_CIPHER12 = _snippet(
    f"ssl_ciphers {TLS12_CIPHERS};\nssl_prefer_server_ciphers on;",
    f"SSLCipherSuite SSL {TLS12_CIPHERS}\nSSLHonorCipherOrder on",
    "Các bộ mã AES-GCM với ECDHE dùng được với chứng chỉ RSA hoặc ECDSA tương ứng. "
    "Danh sách này cũng loại CBC, 3DES, NULL, bộ mã vô danh và trao đổi khóa tĩnh.",
)
_CIPHER13 = _snippet(
    f"ssl_conf_command Ciphersuites {TLS13_CIPHERS};",
    f"SSLCipherSuite TLSv1.3 {TLS13_CIPHERS}",
    "Dùng danh sách AES-GCM có trong cả hai bộ quy tắc. Cần bản dựng hỗ trợ TLS 1.3.",
)
_CURVES = _snippet(
    f"ssl_ecdh_curve {GROUPS};",
    f"SSLOpenSSLConfCmd Groups {GROUPS}",
    "Giới hạn nhóm vào P-256 và P-384, phù hợp với cả hai bộ quy tắc cho ECDHE.",
)
_SIGNATURE = _snippet(
    f"ssl_conf_command SignatureAlgorithms {SIGNATURES};",
    f"SSLOpenSSLConfCmd SignatureAlgorithms {SIGNATURES}",
    "Kiểm tra chứng chỉ, chuỗi CA và máy khách tương thích với các thuật toán chữ ký đã chọn.",
)
_COMPRESSION = _snippet(
    "ssl_conf_command Options -Compression;",
    "SSLCompression off",
    "Tắt nén TLS. Cấu hình này không điều khiển nén nội dung HTTP.",
)
_EMS = _snippet(
    "ssl_conf_command Options ExtendedMasterSecret;",
    "SSLOpenSSLConfCmd Options ExtendedMasterSecret",
    "Dùng thư viện TLS hỗ trợ RFC 7627 và giữ Extended Master Secret được bật. "
         "Kiểm tra cấu hình OpenSSL dùng chung và cập nhật điểm kết cuối TLS nếu thư viện thiếu EMS.",
)
_CBC_COMMENT = "# Nếu chính sách vẫn cho phép CBC"
_ETM = _snippet(
    _CIPHER12["nginx"] + f"\n{_CBC_COMMENT}\nssl_conf_command Options EncryptThenMac;",
    _CIPHER12["apache"] + f"\n{_CBC_COMMENT}\nSSLOpenSSLConfCmd Options EncryptThenMac",
    "Ưu tiên AES-GCM để loại CBC. Nếu giữ các bộ mã CBC được phép, bật Encrypt-then-MAC "
    "và kiểm tra máy khách thực sự đàm phán tiện ích này.",
)
_SECURE_RENEG = _snippet(
    "ssl_conf_command Options -UnsafeLegacyRenegotiation;",
    "SSLInsecureRenegotiation off",
    "Dùng thư viện TLS hỗ trợ RFC 5746 để máy chủ gửi tín hiệu đàm phán lại an toàn trên TLS 1.2.",
)
_EARLY_DATA = _snippet(
    "ssl_early_data off;",
    note="Apache mod_ssl thông thường không nhận dữ liệu 0-RTT. Nếu đo thấy 0-RTT, "
         "hãy kiểm tra điểm kết cuối TLS phía trước Apache và tắt 0-RTT tại đó.",
)
_RSA = _snippet(
    note="Tạo khóa RSA 3072 bit và CSR, ví dụ openssl req -new -newkey rsa:3072 "
         "-keyout server.key -out server.csr. Gửi CSR cho CA để cấp lại chứng chỉ đúng tên miền.",
)
_ECDSA = _snippet(
    note="Tạo khóa ECDSA P-256 và CSR, ví dụ openssl req -new -newkey ec "
         "-pkeyopt ec_paramgen_curve:prime256v1 -keyout server.key -out server.csr. "
         "Gửi CSR cho CA để cấp lại chứng chỉ đúng tên miền.",
)

RULE_SNIPPETS = {
    "NIST-CIPHER12-GENERAL-LIST": _CIPHER12,
    "NIST-CIPHER13-LIST": _CIPHER13,
    "NIST-COMPRESSION": _COMPRESSION,
    "NIST-CERT-VERSION": _snippet(note="Yêu cầu CA cấp lại chứng chỉ máy chủ X.509 phiên bản 3."),
    "NIST-RSA-MINIMUM": _RSA,
    "NIST-NO-NULL-ANON": _CIPHER12,
    "NIST-NO-3DES": _CIPHER12,
    "NIST-NO-SSL": _PROTOCOL,
    "NIST-TLS12-SUPPORTED": _PROTOCOL,
    "NIST-TLS13-SUPPORTED": _PROTOCOL,
    "NIST-GOVONLY-NO-TLS10": _PROTOCOL,
    "NIST-GOVONLY-NO-TLS11": _PROTOCOL,
    "NIST-RSA-KEX-D1": _CIPHER12,
    "NIST-ETM-CBC": _ETM,
    "NIST-EMS": _EMS,
    "NIST-RENEG-INFO": _SECURE_RENEG,
    "NIST-OCSP-STAPLING": _snippet(
        "ssl_stapling on;\nssl_stapling_verify on;\nssl_trusted_certificate /path/to/ca-chain.pem;",
        "SSLUseStapling on\n\n# Phạm vi cấu hình toàn máy chủ\n"
        "SSLStaplingCache shmcb:/path/to/stapling_cache(128000)",
        "Cài đủ chuỗi CA, đặt bộ phân giải DNS phù hợp cho Nginx và bảo đảm điểm kết cuối "
        "truy cập được địa chỉ OCSP trong AIA của chứng chỉ.",
    ),
    "NIST-FALLBACK-SCSV": _snippet(
        note="Dùng thư viện TLS hỗ trợ RFC 7507. TLS_FALLBACK_SCSV được thư viện xử lý tự động. "
             "Kiểm tra lại điểm kết cuối khi phép thử gửi SCSV với phiên bản thấp hơn mức máy chủ hỗ trợ.",
    ),
    "NIST-EC-P256-P384": _CURVES,
    "NIST-NO-EARLY-DATA": _EARLY_DATA,
    "NIST-NO-RAW-PUBLIC-KEY": _snippet(
        note="Dùng chứng chỉ X.509 và kiểm tra TLS stack tại điểm kết cuối. "
             "Nếu bản dựng tùy chỉnh bật RawPublicKey, hãy tắt hỗ trợ loại chứng chỉ đó tại TLS stack.",
    ),
    "NIST-CERT-ECDSA-CURVE": _ECDSA,
    "NIST-CERT-CHAIN-HASH": _snippet(
        note="Yêu cầu CA cấp lại chứng chỉ hoặc cung cấp chuỗi trung gian ký với SHA-224 trở lên, ví dụ SHA-256.",
    ),
    "NIST-CERT-AIA-OCSP": _snippet(
        note="Yêu cầu CA cấp lại chứng chỉ với URL của máy chủ phản hồi OCSP trong phần mở rộng AIA.",
    ),
    "NIST-CERT-EKU-SERVERAUTH": _snippet(
        note="Yêu cầu CA cấp lại chứng chỉ với EKU id-kp-serverAuth.",
    ),
    "NIST-CERT-NO-ANY-EKU": _snippet(
        note="Yêu cầu CA cấp lại chứng chỉ dành cho máy chủ TLS và bỏ EKU anyExtendedKeyUsage.",
    ),
    "NIST-CERT-SAN": _snippet(
        note="Khai báo đúng tên DNS trong SAN của CSR, ví dụ -addext 'subjectAltName=DNS:example.vn', rồi yêu cầu CA cấp lại.",
    ),
    "NIST-CERT-VALIDITY-3Y": _snippet(
        note="Yêu cầu CA cấp lại với thời hạn tối đa ba năm theo quy tắc này và tuân theo giới hạn ngắn hơn của CA nếu có.",
    ),
    "NIST-SCT": _snippet(
        note="Yêu cầu CA công cộng cung cấp chứng chỉ có SCT nhúng từ các nhật ký Certificate Transparency được công nhận.",
    ),
    "BSI-VERSION-SESSION": _PROTOCOL,
    "BSI-CIPHER12-LIST": _CIPHER12,
    "BSI-CBC-ETM": _ETM,
    "BSI-STATIC-FALLBACK": _CIPHER12,
    "BSI-CIPHER13-LIST": _CIPHER13,
    "BSI-GROUP12-LIST": _CURVES,
    "BSI-GROUP13-LIST": _CURVES,
    "BSI-RSA-MINIMUM": _RSA,
    "BSI-EMS": _EMS,
    "BSI-TRUNCATED-HMAC": _CIPHER12,
    "BSI-COMPRESSION-CONDITIONAL": _COMPRESSION,
    "BSI-NO-SSL": _PROTOCOL,
    "BSI-NO-TLS10": _PROTOCOL,
    "BSI-NO-TLS11": _PROTOCOL,
    "BSI-TLS13-SUPPORTED": _PROTOCOL,
    "BSI-SIG12-LIST": _SIGNATURE,
    "BSI-SIG13-CERTVERIFY": _SIGNATURE,
    "BSI-CERT-SIG13": _snippet(
        note="Yêu cầu CA cấp lại với thuật toán chữ ký chứng chỉ thuộc Bảng 12 còn được khuyến nghị, "
             "ví dụ RSA-PSS với SHA-256 hoặc ECDSA P-256 với SHA-256.",
    ),
    "BSI-ECDSA-MINIMUM": _ECDSA,
    "BSI-HEARTBEAT": _snippet(
        note="Cập nhật thư viện TLS và kiểm tra điểm kết cuối không đàm phán Heartbeat. "
             "Nếu bản dựng tùy chỉnh cung cấp Heartbeat, hãy tắt tiện ích trong TLS stack.",
    ),
    "BSI-RENEG-INFO": _SECURE_RENEG,
    "BSI-CLIENT-RENEG": _snippet(
        "ssl_conf_command Options NoRenegotiation;",
        "SSLOpenSSLConfCmd Options NoRenegotiation",
        "Từ chối đàm phán lại trên TLS 1.2. Với Apache, kiểm tra các cấu hình theo đường dẫn "
        "đòi xác thực máy khách qua đàm phán lại trước khi áp dụng.",
    ),
    "BSI-NO-EARLY-DATA": _EARLY_DATA,
    "BSI-PSK-MODE": _snippet(
        "ssl_conf_command Options -AllowNoDHEKEX;",
        "SSLOpenSSLConfCmd Options -AllowNoDHEKEX",
        "Giữ trao đổi khóa tạm thời khi tiếp tục phiên TLS 1.3 bằng PSK. "
        "Nếu không cần vé phiên, có thể tắt vé bằng ssl_session_tickets off hoặc SSLSessionTickets off.",
    ),
    "rfc6797.hsts": _snippet(
        'add_header Strict-Transport-Security "max-age=86400" always;',
        'Header always set Strict-Transport-Security "max-age=86400"',
        "Đặt trên HTTPS và bảo đảm chỉ có một header HSTS (nếu cả ứng dụng và máy chủ web cùng thêm header thì xóa một chỗ). Rà soát các tên miền con trước khi thêm includeSubDomains.",
    ),
    "project.certificate_trust": _snippet(
        note="Yêu cầu CA cấp chứng chỉ còn hạn với SAN đúng tên miền và cài đủ chuỗi chứng chỉ trung gian tại điểm kết cuối.",
    ),
}


def snippet_for(rule_id: str) -> dict | None:
    return RULE_SNIPPETS.get(rule_id)


_CERTIFICATE_ACTION_RULES = {
    "NIST-CERT-VERSION", "NIST-RSA-MINIMUM", "NIST-CERT-ECDSA-CURVE", "NIST-CERT-CHAIN-HASH",
    "NIST-CERT-AIA-OCSP", "NIST-CERT-EKU-SERVERAUTH", "NIST-CERT-NO-ANY-EKU", "NIST-CERT-SAN",
    "NIST-CERT-VALIDITY-3Y", "NIST-SCT", "BSI-RSA-MINIMUM", "BSI-CERT-SIG13",
    "BSI-ECDSA-MINIMUM", "project.certificate_trust",
}


def _merge_config(snippets, server, options_prefix, terminator=""):
    lines = {}
    options = {}
    for snippet in snippets:
        for line in (snippet[server] or "").splitlines():
            if not line or line == _CBC_COMMENT:
                # The ETM note explains when its flag is relevant.
                continue
            if line.startswith(options_prefix + " "):
                flags = line[len(options_prefix):].strip().removesuffix(terminator).split(",")
                options.update(dict.fromkeys(flags))
                lines[options_prefix] = None
            else:
                lines[line] = None
    if options:
        lines = [f"{options_prefix} {','.join(options)}{terminator}" if line == options_prefix else line
                 for line in lines]
    return "\n".join(lines)


def build_remediation_plan(domain, findings):
    """Combine in-scope failure snippets into staging examples and verification commands."""
    snippets = []
    certificate_actions = {}
    notes = {}
    for finding in findings:
        rule_id = finding["rule_id"]
        if (finding["status"] != "fail" or rule_id in OUT_OF_SCOPE_RULES or finding.get("out_of_scope")
                or (finding.get("rule_source") or {}).get("out_of_scope")):
            continue
        snippet = snippet_for(rule_id)
        if snippet is None:
            continue
        snippets.append(snippet)
        if snippet["note"]:
            destination = certificate_actions if rule_id in _CERTIFICATE_ACTION_RULES else notes
            destination[snippet["note"]] = None

    commands = []
    try:
        host = normalize_domain(domain) if domain else None
    except ValueError:
        host = None
    if host:
        commands = [
            "nginx -t",
            "apachectl configtest",
            f"openssl s_client -connect {shlex.quote(f'{host}:443')} -servername {shlex.quote(host)}",
            f"curl -sI {shlex.quote(f'https://{host}')}",
        ]
    return {
        "nginx": _merge_config(snippets, "nginx", "ssl_conf_command Options", ";"),
        "apache": _merge_config(snippets, "apache", "SSLOpenSSLConfCmd Options"),
        "certificate_actions": list(certificate_actions),
        "notes": list(notes),
        "commands": commands,
    }
