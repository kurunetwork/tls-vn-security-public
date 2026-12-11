"""Vietnamese labels for the assessment dashboard."""

STANDARD_LABELS = {
    "nist-2019": "NIST SP 800-52r2",
    "bsi-2026": "BSI TR-02102-2",
    "rfc6797": "RFC 6797",
    "project": "Quy tắc đồ án",
}
P256_CA_ADVISORY = (
    "Khuyến nghị ngoài chuẩn (chính sách trình duyệt): chuỗi chứng chỉ máy chủ gửi có CA dùng khóa ECDSA P-256. "
    "Windows gỡ các root P-256 từ 23/2/2027; Chrome và Edge ngừng tin CA P-256 từ 15/3/2027, kể cả chứng chỉ còn hạn. "
    "Nên xin cấp lại chứng chỉ từ CA có chuỗi P-384 hoặc RSA trước các mốc này. "
    "Mục này không thuộc NIST SP 800-52r2 hay BSI TR-02102-2 (cả hai vẫn chấp nhận P-256) và không tính vào điểm."
)
STANDARD_COLUMN_HELP = {
    "nist-2019": "NIST SP 800-52r2 (Hoa Kỳ, 2019): hướng dẫn cấu hình TLS. Cột này tóm tắt các quy tắc NIST "
                 "của lượt đo: có quy tắc bắt buộc nào không đạt không. Bấm vào dòng để xem từng quy tắc.",
    "bsi-2026": "BSI TR-02102-2 (Đức, bản 2026-01): khuyến nghị kỹ thuật mật mã cho TLS. Cột này tóm tắt các "
                "quy tắc BSI của lượt đo. Bấm vào dòng để xem từng quy tắc.",
}

MODE_LABELS = {
    "demo": "DEMO (dữ liệu mô phỏng)",
    "live": "LIVE (đo trực tiếp)",
    "baseline": "Baseline (dữ liệu lịch sử)",
}

RISK_LEVEL_LEGEND = (
    "0 Rất thấp · 1–19 Thấp · 20–39 Trung bình · 40–59 Trung bình cao · 60–79 Cao · ≥80 Rất cao. "
    "Điểm cộng dồn điểm phạt (chứng chỉ lỗi 30, yêu cầu bắt buộc NIST 20, thiếu HSTS 15, khuyến nghị 10), "
    "không có trần 100."
)

FINDING_STATUS_LABELS = {
    "pass": "Đạt",
    "fail": "Không đạt",
    "unknown": "Chưa đủ dữ liệu",
    "not_applicable": "Không áp dụng",
    "not_listed": "Ngoài danh mục",
}

FINDING_STATUS_MEANINGS = {
    "pass": "Bằng chứng quan sát được đáp ứng quy tắc trong phạm vi kiểm tra.",
    "fail": "Bằng chứng quan sát được không đáp ứng quy tắc.",
    "unknown": "Thiếu bằng chứng để kết luận. Trạng thái này không được tính là không đạt.",
    "not_applicable": "Điều kiện áp dụng của quy tắc không khớp với phiên được đo.",
    "not_listed": "Giá trị nằm ngoài danh mục được trích dẫn, chưa đủ căn cứ để coi là không an toàn.",
}

SUMMARY_STATUS_LABELS = {
    "NOT_ASSESSED": "Chưa đánh giá được",
    "NON_COMPLIANT": "Không đạt yêu cầu bắt buộc",
    "INDETERMINATE": "Chưa kết luận được",
    "TRANSITIONAL": "Có khuyến nghị chưa đạt",
    "CORE_PASS_RECOMMENDATIONS_UNKNOWN": "Còn khuyến nghị thiếu dữ liệu",
    "COMPLIANT": "Đạt các quy tắc đã đối chiếu",
}

SUMMARY_STATUS_MEANINGS = {
    "NOT_ASSESSED": "Chưa có quy tắc áp dụng để đưa ra kết luận.",
    "NON_COMPLIANT": "Có ít nhất một yêu cầu bắt buộc không đạt.",
    "INDETERMINATE": "Thiếu dữ liệu ở yêu cầu bắt buộc hoặc chưa quan sát thấy quy tắc nào đạt.",
    "TRANSITIONAL": "Có ít nhất một khuyến nghị áp dụng không đạt.",
    "CORE_PASS_RECOMMENDATIONS_UNKNOWN": (
        "Không có quy tắc nào không đạt (các yêu cầu bắt buộc áp dụng, nếu có, đều đạt), "
        "nhưng còn khuyến nghị thiếu dữ liệu."
    ),
    "COMPLIANT": "Các quy tắc áp dụng trong phạm vi kiểm tra đều đạt.",
}

EVIDENCE_REASONS = {
    "rule_definition_unverified": "Định nghĩa quy tắc chưa được xác minh với nguồn.",
    "evidence_missing": "Chưa có bằng chứng cần thiết.",
    "observed_at_invalid": "Thiếu thời điểm quan sát hợp lệ hoặc múi giờ.",
    "before_edition": "Thời điểm quan sát trước ngày áp dụng của phiên bản tiêu chuẩn.",
    "session_not_observed": "Chưa ghi nhận phiên TLS bắt tay thành công.",
    "tls_version_missing_or_invalid": "Thiếu phiên bản TLS hợp lệ.",
    "different_tls_version": "Quy tắc áp dụng cho phiên bản TLS khác.",
    "applicability_unknown": "Thiếu dữ liệu để xác định quy tắc có áp dụng hay không.",
    "applicability_invalid": "Dữ liệu về điều kiện áp dụng không hợp lệ.",
    "different_context": "Phiên được đo nằm ngoài điều kiện áp dụng của quy tắc.",
    "evidence_invalid": "Giá trị quan sát được không hợp lệ.",
    "edition_horizon_exceeded": "Thời điểm quan sát vượt mốc đánh giá của phiên bản này.",
    "recommendation_expired": "Giá trị đã quá thời hạn được khuyến nghị.",
    "not_in_cited_table": "Không tìm thấy giá trị trong bảng được trích dẫn.",
    "out_of_scope": "Ngoài phạm vi đo: không tính vào trạng thái, độ đầy đủ và điểm rủi ro.",
    "criterion_met": "Giá trị quan sát đáp ứng quy tắc.",
    "criterion_met_any_context": "Chưa rõ quy tắc có áp dụng hay không, nhưng giá trị quan sát đáp ứng quy tắc trong mọi trường hợp.",
    "criterion_not_met": "Giá trị quan sát không đáp ứng quy tắc.",
    "covered_by_appendix_D.1": "Bộ mã thuộc Phụ lục D.1 và được đối chiếu theo quy tắc NIST-RSA-KEX-D1.",
    "measured_only_on_tls12": "Phép thử hiện tại chỉ đo trên TLS 1.2, chưa có bằng chứng cho TLS 1.3.",
    "tls12_renegotiation_not_measured": "Chưa có kết quả thử đàm phán lại trên TLS 1.2.",
    "tls12_not_supported": "Điểm đo không hỗ trợ TLS 1.2. TLS 1.3 không có đàm phán lại.",
    "https_headers_trust_unproven": "Chưa chứng minh được độ tin cậy của chứng chỉ trên kết nối lấy header HTTPS.",
    "hsts_duplicate_header": "Máy chủ gửi nhiều header HSTS, vi phạm RFC 6797 mục 7.1. Trình duyệt chỉ dùng header đầu tiên.",
    "hsts_invalid_syntax": "Header HSTS sai cú pháp RFC 6797 mục 6.1, nên trình duyệt bỏ qua header này (mục 8.1).",
}

PROBE_KIND_LABELS = {
    "handshake": "Bắt tay TLS chính",
    "verification": "Xác minh chứng chỉ",
    "https_headers": "Đọc header HTTPS",
    "openssl_session": "Phiên OpenSSL",
    "tls12_renegotiation": "Thử đàm phán lại TLS 1.2",
    "cert_parser": "Phân tích chứng chỉ",
    "openssl_resumption": "Thử nối lại phiên TLS 1.3",
}

CONDITION_LABELS = {
    "tls_version": "Phiên bản TLS",
    "tls12_supported": "Hỗ trợ TLS 1.2",
    "tls13_supported": "Hỗ trợ TLS 1.3",
    "accepts_tls_below_12": "Chấp nhận TLS dưới 1.2",
    "accepts_ec_suites": "Chấp nhận bộ mã EC",
    "certificate_key_algorithm": "Thuật toán khóa chứng chỉ",
    "certificate_aia_ocsp_present": "Chứng chỉ có URL OCSP trong AIA",
    "certificate_publicly_trusted": "Chứng chỉ tin cậy công khai",
    "authentication": "Xác thực",
    "key_exchange": "Trao đổi khóa",
    "cipher_id": "Mã bộ mã",
    "audience": "Đối tượng phục vụ",
    "plaintext_injection_prevented": "Ngăn chèn bản rõ",
    "http.certificate_verified": "Chứng chỉ kết nối HTTPS đã xác minh",
}

CONDITION_VALUE_LABELS = {
    "certificate": "Chứng chỉ",
    "psk": "PSK",
    "anonymous": "Ẩn danh",
    "government-only": "Chỉ phục vụ chính phủ",
}

RULE_LABELS = {
    "NIST-CIPHER12-GENERAL-LIST": "Bộ mã TLS 1.2 thuộc danh mục dùng chung",
    "NIST-CIPHER13-LIST": "Bộ mã TLS 1.3 thuộc danh mục",
    "NIST-COMPRESSION": "Phiên TLS không dùng nén",
    "NIST-CERT-VERSION": "Phiên bản X.509 của chứng chỉ máy chủ",
    "NIST-RSA-MINIMUM": "Độ dài tối thiểu của khóa RSA",
    "NIST-NO-NULL-ANON": "Không chấp nhận bộ mã NULL hoặc ẩn danh",
    "NIST-NO-3DES": "Không chấp nhận bộ mã 3DES",
    "NIST-NO-SSL": "Không chấp nhận SSL 2.0 và 3.0",
    "NIST-TLS12-SUPPORTED": "Hỗ trợ TLS 1.2",
    "NIST-TLS13-SUPPORTED": "Hỗ trợ TLS 1.3",
    "NIST-GOVONLY-NO-TLS10": "Từ chối TLS 1.0 trên máy chủ chỉ phục vụ chính phủ",
    "NIST-GOVONLY-NO-TLS11": "Từ chối TLS 1.1 trên máy chủ chỉ phục vụ chính phủ",
    "NIST-RSA-KEX-D1": "Bộ mã chuyển khóa RSA thuộc Mục D.1",
    "NIST-ETM-CBC": "Phiên dùng CBC có Encrypt-then-MAC",
    "NIST-EMS": "Phiên dùng Extended Master Secret",
    "NIST-RENEG-INFO": "Máy chủ báo hỗ trợ đàm phán lại an toàn",
    "NIST-OCSP-STAPLING": "Máy chủ gửi kèm phản hồi OCSP khi được yêu cầu",
    "NIST-FALLBACK-SCSV": "Từ chối hạ phiên bản có tín hiệu TLS_FALLBACK_SCSV",
    "NIST-EC-P256-P384": "Chấp nhận ít nhất một nhóm P-256 hoặc P-384",
    "NIST-NO-EARLY-DATA": "Không chấp nhận dữ liệu 0-RTT khi nối lại phiên",
    "NIST-NO-RAW-PUBLIC-KEY": "Không đàm phán khóa công khai thô của máy chủ",
    "NIST-CERT-ECDSA-CURVE": "Chứng chỉ ECDSA dùng đường cong P-256 hoặc P-384",
    "NIST-CERT-CHAIN-HASH": "Hàm băm chữ ký trong chuỗi có ít nhất 224 bit",
    "NIST-CERT-AIA-OCSP": "Chứng chỉ máy chủ có địa chỉ OCSP trong AIA",
    "NIST-CERT-EKU-SERVERAUTH": "Chứng chỉ có mục đích xác thực máy chủ",
    "NIST-CERT-NO-ANY-EKU": "Chứng chỉ không có EKU cho mọi mục đích",
    "NIST-CERT-SAN": "Chứng chỉ có trường tên thay thế (SAN)",
    "NIST-CERT-VALIDITY-3Y": "Thời hạn chứng chỉ tối đa 3 năm",
    "NIST-SCT": "Có dấu thời gian SCT cho chứng chỉ tin cậy công khai",
    "BSI-VERSION-SESSION": "Phiên dùng phiên bản TLS được khuyến nghị",
    "BSI-CIPHER12-LIST": "Bộ mã TLS 1.2 dùng chứng chỉ thuộc danh mục",
    "BSI-CBC-ETM": "Phiên dùng CBC có Encrypt-then-MAC",
    "BSI-STATIC-FALLBACK": "Điều kiện dùng (EC)DH tĩnh khi không có PFS",
    "BSI-CIPHER13-LIST": "Bộ mã TLS 1.3 thuộc danh mục",
    "BSI-GROUP12-LIST": "Nhóm trao đổi khóa TLS 1.2 thuộc danh mục",
    "BSI-GROUP13-LIST": "Nhóm trao đổi khóa TLS 1.3 thuộc danh mục",
    "BSI-RSA-MINIMUM": "Độ dài tối thiểu của khóa RSA",
    "BSI-EMS": "Phiên TLS 1.2 dùng Extended Master Secret",
    "BSI-TRUNCATED-HMAC": "Phiên TLS 1.2 không dùng HMAC rút gọn",
    "BSI-COMPRESSION-CONDITIONAL": "Phiên TLS 1.2 không dùng nén",
    "BSI-NO-SSL": "Không chấp nhận SSL 2.0 và 3.0",
    "BSI-NO-TLS10": "Không chấp nhận TLS 1.0",
    "BSI-NO-TLS11": "Không chấp nhận TLS 1.1",
    "BSI-TLS13-SUPPORTED": "Hỗ trợ TLS 1.3",
    "BSI-SIG12-LIST": "Chữ ký trao đổi khóa TLS 1.2 thuộc danh mục",
    "BSI-SIG13-CERTVERIFY": "Chữ ký CertificateVerify TLS 1.3 thuộc danh mục",
    "BSI-CERT-SIG13": "Chữ ký chứng chỉ trong TLS 1.3 thuộc danh mục",
    "BSI-ECDSA-MINIMUM": "Độ dài tối thiểu của khóa ECDSA",
    "BSI-HEARTBEAT": "Máy chủ không đàm phán tiện ích Heartbeat",
    "BSI-RENEG-INFO": "Máy chủ báo hỗ trợ đàm phán lại an toàn",
    "BSI-CLIENT-RENEG": "Từ chối đàm phán lại do máy khách khởi tạo",
    "BSI-NO-EARLY-DATA": "Không chấp nhận dữ liệu 0-RTT",
    "BSI-PSK-MODE": "Chế độ PSK khi nối lại phiên TLS 1.3",
    "project.certificate_trust": "Xác minh chứng chỉ máy chủ",
    "rfc6797.hsts": "HSTS trên phản hồi HTTPS quan sát được",
    "project.alpn_observed": "Giao thức ứng dụng được đàm phán qua ALPN",
}

RULE_ADVICE = {
    "NIST-CIPHER12-GENERAL-LIST": (
        "Đối chiếu bộ mã TLS 1.2 đã đàm phán với danh mục dùng chung và kiểm tra trường hợp "
        "áp dụng Phụ lục C hoặc D trước khi thay đổi cấu hình."
    ),
    "NIST-CIPHER13-LIST": "Cấu hình máy chủ đàm phán bộ mã TLS 1.3 trong danh mục mục 3.3.1.2.",
    "NIST-COMPRESSION": "Cấu hình phiên TLS sử dụng nén null (không nén dữ liệu TLS).",
    "NIST-CERT-VERSION": "Thay chứng chỉ máy chủ bằng chứng chỉ X.509 phiên bản 3.",
    "NIST-RSA-MINIMUM": "Cấp lại chứng chỉ máy chủ với khóa RSA từ 2048 bit theo ngưỡng của Bảng 3-1.",
    "NIST-NO-NULL-ANON": "Loại bộ mã dùng mã hóa NULL và bộ mã xác thực ẩn danh khỏi cấu hình máy chủ.",
    "NIST-NO-3DES": "Loại các bộ mã 3DES khỏi cấu hình TLS của máy chủ.",
    "NIST-NO-SSL": "Tắt SSL 2.0 và SSL 3.0 tại điểm kết cuối TLS.",
    "NIST-TLS12-SUPPORTED": "Bật TLS 1.2 tại điểm kết cuối TLS; NIST yêu cầu máy chủ hỗ trợ TLS 1.2 kể cả khi đã có TLS 1.3, để máy khách chưa có TLS 1.3 vẫn kết nối an toàn.",
    "NIST-TLS13-SUPPORTED": "Bật TLS 1.3 tại điểm kết cuối TLS và xác nhận máy khách chỉ chào TLS 1.3 có thể kết nối.",
    "NIST-GOVONLY-NO-TLS10": "Kiểm tra đối tượng phục vụ. Nếu máy chủ chỉ phục vụ chính phủ, hãy tắt TLS 1.0.",
    "NIST-GOVONLY-NO-TLS11": (
        "Kiểm tra đối tượng phục vụ. Nếu máy chủ chỉ phục vụ chính phủ, hãy xem xét tắt TLS 1.1 theo khuyến nghị."
    ),
    "NIST-RSA-KEX-D1": "Nếu vẫn cần chuyển khóa RSA, cấu hình bộ mã chuyển khóa theo danh mục tại Mục D.1.",
    "NIST-ETM-CBC": "Nếu máy chủ đàm phán bộ mã CBC, cấu hình để phiên đó đàm phán Encrypt-then-MAC.",
    "NIST-EMS": "Cấu hình thư viện TLS của máy chủ để đàm phán Extended Master Secret trong phiên áp dụng.",
    "NIST-RENEG-INFO": "Bật hỗ trợ báo hiệu đàm phán lại an toàn theo RFC 5746.",
    "NIST-OCSP-STAPLING": (
        "Nếu CA hỗ trợ OCSP, bật OCSP stapling và kiểm tra máy chủ gửi kèm phản hồi khi nhận status_request."
    ),
    "NIST-FALLBACK-SCSV": (
        "Nếu máy chủ hỗ trợ TLS dưới 1.2 và chưa hỗ trợ TLS 1.3, cấu hình thư viện TLS "
        "từ chối yêu cầu hạ phiên bản không phù hợp có TLS_FALLBACK_SCSV."
    ),
    "NIST-EC-P256-P384": "Nếu cấu hình bộ mã dùng đường cong elliptic, bật ít nhất một nhóm P-256 hoặc P-384.",
    "NIST-NO-EARLY-DATA": "Kiểm tra cấu hình nối lại phiên và xem xét tắt chấp nhận dữ liệu 0-RTT.",
    "NIST-NO-RAW-PUBLIC-KEY": "Tắt đàm phán loại chứng chỉ máy chủ RawPublicKey.",
    "NIST-CERT-ECDSA-CURVE": "Khi dùng chứng chỉ máy chủ ECDSA, chọn khóa trên đường cong P-256 hoặc P-384.",
    "NIST-CERT-CHAIN-HASH": (
        "Thay chứng chỉ trong chuỗi máy chủ gửi có chữ ký dùng hàm băm dưới ngưỡng SHA-224."
    ),
    "NIST-CERT-AIA-OCSP": (
        "Yêu cầu CA cấp lại chứng chỉ máy chủ có URL OCSP trong phần mở rộng AIA. "
        "Lưu ý: Let's Encrypt đã ngừng gắn URL OCSP vào chứng chỉ mới từ tháng 05/2025 "
        "(https://letsencrypt.org/2024/12/05/ending-ocsp/); kết quả này đối chiếu theo nguyên văn NIST 2019 "
        "và không đồng nghĩa chứng chỉ không an toàn."
    ),
    "NIST-CERT-EKU-SERVERAUTH": "Yêu cầu CA cấp lại chứng chỉ máy chủ có id-kp-serverAuth trong trường EKU.",
    "NIST-CERT-NO-ANY-EKU": "Yêu cầu CA cấp lại chứng chỉ máy chủ với EKU không chứa anyExtendedKeyUsage.",
    "NIST-CERT-SAN": "Yêu cầu CA cấp lại chứng chỉ máy chủ có trường Subject Alternative Name (SAN).",
    "NIST-CERT-VALIDITY-3Y": "Chọn chứng chỉ máy chủ có thời hạn tối đa 3 năm theo hồ sơ Bảng 3-1.",
    "NIST-SCT": (
        "Với chứng chỉ máy chủ được tin cậy công khai, kiểm tra SCT đã nhúng. Nếu thiếu, "
        "cấu hình gửi SCT qua phần mở rộng TLS hoặc phối hợp với CA để cấp chứng chỉ có SCT."
    ),
    "BSI-VERSION-SESSION": (
        "Cấu hình máy chủ ưu tiên TLS 1.3 và đối chiếu phiên bản đàm phán với thời hạn khuyến nghị ở Bảng 2."
    ),
    "BSI-CIPHER12-LIST": (
        "Chọn bộ mã TLS 1.2 dùng chứng chỉ còn được khuyến nghị trong Bảng 3. "
        "Kiểm tra điều kiện ngoại lệ trước khi dùng bộ mã ở Bảng 4."
    ),
    "BSI-CBC-ETM": "Khi dùng CBC, cấu hình để phiên đàm phán kèm Encrypt-then-MAC.",
    "BSI-STATIC-FALLBACK": (
        "Kiểm tra khả năng dùng PFS. Chỉ cân nhắc bộ mã (EC)DH tĩnh trong Bảng 4 nếu PFS không khả thi."
    ),
    "BSI-CIPHER13-LIST": "Chọn bộ mã TLS 1.3 còn trong thời hạn khuyến nghị ở Bảng 13.",
    "BSI-GROUP12-LIST": "Chọn nhóm trao đổi khóa TLS 1.2 còn trong thời hạn khuyến nghị ở Bảng 6.",
    "BSI-GROUP13-LIST": "Chọn nhóm trao đổi khóa TLS 1.3 còn trong thời hạn khuyến nghị ở Bảng 10.",
    "BSI-RSA-MINIMUM": "Cấp lại chứng chỉ máy chủ với khóa RSA từ 3000 bit theo ngưỡng của Bảng 14.",
    "BSI-EMS": "Cấu hình thư viện TLS của máy chủ để phiên TLS 1.2 đàm phán Extended Master Secret.",
    "BSI-TRUNCATED-HMAC": "Tắt đàm phán phần mở rộng truncated_hmac cho TLS 1.2.",
    "BSI-COMPRESSION-CONDITIONAL": (
        "Kiểm tra khả năng ngăn chèn bản rõ. Nếu không bảo đảm ngăn được, hãy tắt nén cho phiên TLS 1.2."
    ),
    "BSI-NO-SSL": "Tắt SSL 2.0 và SSL 3.0 tại điểm kết cuối TLS.",
    "BSI-NO-TLS10": "Tắt TLS 1.0 tại điểm kết cuối TLS.",
    "BSI-NO-TLS11": "Tắt TLS 1.1 tại điểm kết cuối TLS.",
    "BSI-TLS13-SUPPORTED": "Bật TLS 1.3 để máy chủ có thể ưu tiên phiên bản này.",
    "BSI-SIG12-LIST": (
        "Cấu hình chữ ký ServerKeyExchange của TLS 1.2 theo danh mục còn hạn ở Bảng 7–8, "
        "kể cả ghi chú dẫn sang Bảng 11 đối với RSA-PSS."
    ),
    "BSI-SIG13-CERTVERIFY": "Cấu hình chữ ký CertificateVerify của TLS 1.3 theo danh mục còn hạn ở Bảng 11.",
    "BSI-CERT-SIG13": "Chọn chứng chỉ máy chủ có chữ ký còn được khuyến nghị ở Bảng 12 cho TLS 1.3.",
    "BSI-ECDSA-MINIMUM": "Cấp lại chứng chỉ máy chủ với khóa ECDSA từ 250 bit theo ngưỡng của Bảng 14.",
    "BSI-HEARTBEAT": "Tắt đàm phán phần mở rộng Heartbeat tại điểm kết cuối TLS.",
    "BSI-RENEG-INFO": "Bật hỗ trợ báo hiệu đàm phán lại an toàn theo RFC 5746.",
    "BSI-CLIENT-RENEG": "Cấu hình máy chủ từ chối yêu cầu đàm phán lại do máy khách khởi tạo.",
    "BSI-NO-EARLY-DATA": "Kiểm tra cấu hình nối lại phiên TLS 1.3 và xem xét tắt chấp nhận dữ liệu 0-RTT.",
    "BSI-PSK-MODE": (
        "Kiểm tra chế độ PSK dùng khi nối lại phiên TLS 1.3 theo Bảng 9, "
        "gồm thời hạn và điều kiện ứng dụng đặc biệt đối với psk_ke."
    ),
    "project.certificate_trust": "Kiểm tra chuỗi CA máy chủ gửi, tên miền trong chứng chỉ và thời hạn hiệu lực.",
    "rfc6797.hsts": (
        "Khi HTTPS đã ổn định, đặt Strict-Transport-Security với max-age dương phù hợp trên phản hồi HTTPS. "
        "Chỉ gửi một header HSTS, đúng cú pháp (không đặt cả giá trị trong dấu ngoặc kép, không thêm chữ sau max-age): "
        "nếu cả ứng dụng và Nginx/Apache cùng thêm header thì xóa một chỗ. "
        "Rà soát các tên miền con trước khi dùng includeSubDomains."
    ),
    "project.alpn_observed": "Kiểm tra cấu hình ALPN nếu ứng dụng cần đàm phán HTTP/2 qua TLS.",
}

# Presentation only: the rule engine and risk score do not use these groupings.
TOPICS = {
    "versions": ("Phiên bản giao thức", "Máy chủ cho phép những phiên bản TLS nào và có chống hạ cấp phiên bản không."),
    "ciphers": ("Bộ mã", "Thuật toán mã hóa và xác thực dữ liệu mà máy chủ chọn cho phiên kết nối."),
    "key_exchange": ("Trao đổi khóa và đường cong", "Cách hai bên thỏa thuận khóa phiên: nhóm, đường cong elliptic, khóa dùng lại."),
    "certificate": ("Chứng chỉ", "Chứng chỉ máy chủ: tin cậy, độ dài khóa, tên miền, thời hạn, OCSP, SCT."),
    "signatures": ("Thuật toán chữ ký", "Thuật toán ký dùng trong lúc bắt tay và trong chuỗi chứng chỉ."),
    "extensions": ("Phần mở rộng bảo mật", "Các tiện ích vá lỗ hổng cũ: EMS, Encrypt-then-MAC, đàm phán lại an toàn, 0-RTT."),
    "legacy": ("Điểm yếu cũ", "Những thứ lỗi thời phải tắt: SSL, 3DES, nén, Heartbeat."),
    "hsts": ("HSTS", "Trang web có yêu cầu trình duyệt luôn dùng HTTPS hay không."),
}

RULE_TOPIC = {
    **dict.fromkeys([
        "NIST-TLS12-SUPPORTED", "NIST-TLS13-SUPPORTED", "NIST-GOVONLY-NO-TLS10", "NIST-GOVONLY-NO-TLS11", "NIST-FALLBACK-SCSV",
        "BSI-VERSION-SESSION", "BSI-NO-TLS10", "BSI-NO-TLS11", "BSI-TLS13-SUPPORTED",
    ], "versions"),
    **dict.fromkeys([
        "NIST-CIPHER12-GENERAL-LIST", "NIST-CIPHER13-LIST", "NIST-RSA-KEX-D1", "NIST-NO-NULL-ANON",
        "BSI-CIPHER12-LIST", "BSI-CIPHER13-LIST", "BSI-TRUNCATED-HMAC",
    ], "ciphers"),
    **dict.fromkeys([
        "NIST-EC-P256-P384", "BSI-GROUP12-LIST", "BSI-GROUP13-LIST", "BSI-STATIC-FALLBACK", "BSI-PSK-MODE",
    ], "key_exchange"),
    **dict.fromkeys([
        "NIST-CERT-VERSION", "NIST-RSA-MINIMUM", "NIST-CERT-ECDSA-CURVE", "NIST-CERT-AIA-OCSP",
        "NIST-CERT-EKU-SERVERAUTH", "NIST-CERT-NO-ANY-EKU", "NIST-CERT-SAN", "NIST-CERT-VALIDITY-3Y",
        "NIST-SCT", "NIST-OCSP-STAPLING", "NIST-NO-RAW-PUBLIC-KEY", "BSI-RSA-MINIMUM", "BSI-ECDSA-MINIMUM",
        "project.certificate_trust",
    ], "certificate"),
    **dict.fromkeys([
        "NIST-CERT-CHAIN-HASH", "BSI-SIG12-LIST", "BSI-SIG13-CERTVERIFY", "BSI-CERT-SIG13",
    ], "signatures"),
    **dict.fromkeys([
        "NIST-ETM-CBC", "BSI-CBC-ETM", "NIST-EMS", "BSI-EMS", "NIST-RENEG-INFO", "BSI-RENEG-INFO",
        "BSI-CLIENT-RENEG", "NIST-NO-EARLY-DATA", "BSI-NO-EARLY-DATA", "project.alpn_observed",
    ], "extensions"),
    **dict.fromkeys([
        "NIST-NO-SSL", "BSI-NO-SSL", "NIST-NO-3DES", "NIST-COMPRESSION", "BSI-COMPRESSION-CONDITIONAL",
        "BSI-HEARTBEAT",
    ], "legacy"),
    "rfc6797.hsts": "hsts",
}

OUT_OF_SCOPE_LABEL = "Ngoài phạm vi đo"
# Rules a one-off external scan cannot decide; shown apart so they do not read as tool failures.
OUT_OF_SCOPE = {
    "BSI-STATIC-FALLBACK": "Chỉ áp dụng khi máy chủ không thể dùng PFS; điều kiện này không quan sát được từ bên ngoài.",
    "NIST-GOVONLY-NO-TLS10": "Chỉ áp dụng cho máy chủ chỉ phục vụ cơ quan chính phủ Mỹ; quét từ ngoài không biết đối tượng phục vụ.",
    "NIST-GOVONLY-NO-TLS11": "Chỉ áp dụng cho máy chủ chỉ phục vụ cơ quan chính phủ Mỹ; quét từ ngoài không biết đối tượng phục vụ.",
}

GLOSSARY = [
    {
        "Thuật ngữ": "TLS / HTTPS / SSL",
        "Nhóm": "Giao thức",
        "Giải thích ngắn": (
            "SSL là giao thức mã hóa cũ đã ngừng dùng; TLS là phiên bản kế nhiệm bảo vệ kết nối; "
            "HTTPS là HTTP chạy trên nền TLS để mã hóa và xác thực trang web."
        ),
    },
    {
        "Thuật ngữ": "NIST SP 800-52r2 (NIST)",
        "Nhóm": "Tiêu chuẩn",
        "Giải thích ngắn": (
            "Hướng dẫn cấu hình TLS do Viện Tiêu chuẩn và Công nghệ Quốc gia Hoa Kỳ ban hành (2019), "
            "tách rõ yêu cầu bắt buộc và khuyến nghị."
        ),
    },
    {
        "Thuật ngữ": "BSI TR-02102-2 (BSI)",
        "Nhóm": "Tiêu chuẩn",
        "Giải thích ngắn": (
            "Hướng dẫn kỹ thuật mật mã của Cơ quan An toàn Thông tin Liên bang Đức (2026), "
            "nêu khuyến nghị thuật toán, nhóm khóa và thời hạn sử dụng."
        ),
    },
    {
        "Thuật ngữ": "Yêu cầu bắt buộc / Khuyến nghị (shall / should)",
        "Nhóm": "Tiêu chuẩn",
        "Giải thích ngắn": (
            "Bắt buộc là câu \"shall/must\" trong văn bản: không đạt thì cột chuẩn ghi \"Không đạt yêu cầu bắt buộc\". "
            "Khuyến nghị là \"should/recommended\": không đạt thì ghi \"Có khuyến nghị chưa đạt\", nhẹ hơn."
        ),
    },
    {
        "Thuật ngữ": "Nhãn tổng hợp theo chuẩn (cột NIST / BSI)",
        "Nhóm": "Đọc kết quả",
        "Giải thích ngắn": (
            "Một nhãn tóm tắt mọi quy tắc của một chuẩn trong lượt đo, xét theo thứ tự: có bắt buộc không đạt, "
            "thiếu dữ liệu ở bắt buộc, có khuyến nghị không đạt, khuyến nghị thiếu dữ liệu, rồi mới đến đạt. "
            "Bấm vào dòng ở trang Kết quả để xem từng quy tắc."
        ),
    },
    {
        "Thuật ngữ": "Endpoint / Origin",
        "Nhóm": "Đo lường",
        "Giải thích ngắn": (
            "Endpoint là cặp địa chỉ IP và cổng (ví dụ 443) trực tiếp trả lời kết nối TLS; "
            "Origin là bộ giao thức + tên miền + cổng của dịch vụ web."
        ),
    },
    {
        "Thuật ngữ": "SNI (Server Name Indication)",
        "Nhóm": "Bắt tay TLS",
        "Giải thích ngắn": (
            "Phần mở rộng gửi tên miền ngay trong gói ClientHello để máy chủ chọn đúng chứng chỉ "
            "khi nhiều website dùng chung một IP."
        ),
    },
    {
        "Thuật ngữ": "Baseline (dữ liệu lịch sử)",
        "Nhóm": "Đo lường",
        "Giải thích ngắn": (
            "Tập dữ liệu đo hàng loạt tên miền .vn thu thập trước đó bằng công cụ cũ hơn; "
            "chỉ đo được ít trường hơn nên dùng để tham khảo."
        ),
    },
    {
        "Thuật ngữ": "Điểm rủi ro / Mức rủi ro",
        "Nhóm": "Đánh giá",
        "Giải thích ngắn": (
            "Điểm cộng dồn điểm phạt của các nhóm quy tắc không đạt (chứng chỉ lỗi 30, bắt buộc NIST 20, "
            "thiếu HSTS 15, khuyến nghị 10), không có trần 100; quy đổi thành 6 mức từ Rất thấp đến Rất cao."
        ),
    },
    {
        "Thuật ngữ": "Trung vị (Median)",
        "Nhóm": "Thống kê",
        "Giải thích ngắn": (
            "Giá trị nằm chính giữa khi sắp xếp toàn bộ mẫu theo thứ tự tăng dần; "
            "ít bị lệch bởi vài tên miền có điểm quá cao so với trung bình cộng."
        ),
    },
    {
        "Thuật ngữ": "Độ đầy đủ (Coverage)",
        "Nhóm": "Đánh giá",
        "Giải thích ngắn": (
            "Tỷ lệ quy tắc trong phạm vi đo đã xác định được trạng thái rõ ràng "
            "(đạt, không đạt, không áp dụng hoặc ngoài danh mục) trên tổng số quy tắc đo."
        ),
    },
    {
        "Thuật ngữ": "Bộ mã (Cipher suite)",
        "Nhóm": "Mật mã",
        "Giải thích ngắn": (
            "Tổ hợp thuật toán dùng trong phiên TLS gồm trao đổi khóa, xác thực, mã hóa đối xứng và hàm băm/MAC."
        ),
    },
    {
        "Thuật ngữ": "NULL / anon / 3DES / CBC",
        "Nhóm": "Mật mã",
        "Giải thích ngắn": (
            "Các cơ chế yếu hoặc dễ tổn thương: NULL không mã hóa, anon không xác thực máy chủ, "
            "3DES có khối 64-bit lỗi thời, CBC dễ gặp lỗi đệm nếu thiếu bảo vệ phù hợp."
        ),
    },
    {
        "Thuật ngữ": "PFS (Perfect Forward Secrecy)",
        "Nhóm": "Trao đổi khóa",
        "Giải thích ngắn": (
            "Tính chất dùng khóa phiên tạm thời (như ECDHE/DHE) để nếu khóa bí mật dài hạn của máy chủ bị lộ "
            "về sau thì dữ liệu đã ghi lại trước đó vẫn không bị giải mã."
        ),
    },
    {
        "Thuật ngữ": "RSA / ECDSA / P-256 / P-384",
        "Nhóm": "Khóa & đường cong",
        "Giải thích ngắn": (
            "RSA và ECDSA là hai họ thuật toán khóa công khai phổ biến cho chứng chỉ và chữ ký; "
            "P-256 và P-384 là hai đường cong elliptic chuẩn được ưu tiên cho ECDSA và trao đổi khóa ECDHE."
        ),
    },
    {
        "Thuật ngữ": "Chứng chỉ số / CA / Chuỗi chứng chỉ",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "Chứng chỉ số gắn danh tính tên miền với khóa công khai; CA là tổ chức cấp phát và ký chứng chỉ; "
            "chuỗi chứng chỉ nối từ chứng chỉ máy chủ qua CA trung gian tới CA gốc đáng tin cậy."
        ),
    },
    {
        "Thuật ngữ": "SAN (Subject Alternative Name)",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "Trường mở rộng trong chứng chỉ liệt kê chính xác các tên miền hợp lệ mà trình duyệt đối chiếu khi kết nối."
        ),
    },
    {
        "Thuật ngữ": "EKU (Extended Key Usage)",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "Trường giới hạn mục đích sử dụng của chứng chỉ; chứng chỉ web cần id-kp-serverAuth "
            "và tránh dùng giá trị cho mọi mục đích (anyExtendedKeyUsage)."
        ),
    },
    {
        "Thuật ngữ": "OCSP / OCSP Stapling / AIA",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "OCSP kiểm tra chứng chỉ đã bị thu hồi hay chưa; AIA là phần mở rộng chứa URL máy chủ OCSP; "
            "OCSP Stapling giúp máy chủ web đính kèm sẵn bằng chứng OCSP còn hạn ngay trong lúc bắt tay TLS."
        ),
    },
    {
        "Thuật ngữ": "SCT (Signed Certificate Timestamp)",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "Dấu thời gian chứng minh chứng chỉ công khai đã được ghi nhận vào nhật ký Certificate Transparency (CT)."
        ),
    },
    {
        "Thuật ngữ": "RawPublicKey",
        "Nhóm": "Chứng chỉ",
        "Giải thích ngắn": (
            "Chế độ gửi thẳng khóa công khai trần thay vì chứng chỉ X.509 đầy đủ; "
            "không phù hợp cho website công cộng thông thường."
        ),
    },
    {
        "Thuật ngữ": "Chữ ký số / RSA-PSS",
        "Nhóm": "Chữ ký",
        "Giải thích ngắn": (
            "Cơ chế xác thực thông điệp bắt tay và chứng chỉ; RSA-PSS là lược đồ ký RSA hiện đại "
            "có độ an toàn cao hơn PKCS#1 v1.5 và bắt buộc trong TLS 1.3 khi dùng RSA."
        ),
    },
    {
        "Thuật ngữ": "EMS (Extended Master Secret)",
        "Nhóm": "Phần mở rộng",
        "Giải thích ngắn": (
            "Phần mở rộng cho TLS 1.2 (RFC 7627) gắn khóa phiên với toàn bộ lịch sử bắt tay, "
            "giúp chống tấn công chuyển tiếp/nối lại phiên."
        ),
    },
    {
        "Thuật ngữ": "Encrypt-then-MAC (EtM)",
        "Nhóm": "Phần mở rộng",
        "Giải thích ngắn": (
            "Cơ chế tính mã xác thực MAC trên bản mã thay vì bản rõ (RFC 7366), "
            "giảm rủi ro tấn công oracle đệm khi dùng bộ mã CBC."
        ),
    },
    {
        "Thuật ngữ": "Renegotiation (Đàm phán lại)",
        "Nhóm": "Phần mở rộng",
        "Giải thích ngắn": (
            "Quá trình thiết lập lại tham số TLS ngay trên kết nối đang mở; "
            "cần phần mở rộng renegotiation_info (RFC 5746) và tắt đàm phán lại do máy khách khởi tạo."
        ),
    },
    {
        "Thuật ngữ": "TLS_FALLBACK_SCSV",
        "Nhóm": "Giao thức",
        "Giải thích ngắn": (
            "Giá trị báo hiệu cho máy chủ biết máy khách đang hạ phiên bản TLS thử lại, "
            "giúp chặn tấn công ép hạ cấp xuống phiên bản cũ hơn."
        ),
    },
    {
        "Thuật ngữ": "0-RTT (Early Data)",
        "Nhóm": "Phần mở rộng",
        "Giải thích ngắn": (
            "Tính năng của TLS 1.3 cho phép gửi dữ liệu ứng dụng ngay gói đầu khi nối lại phiên, "
            "nhưng có nguy cơ bị phát lại (replay) nếu máy chủ không kiểm soát chặt."
        ),
    },
    {
        "Thuật ngữ": "PSK (Pre-Shared Key)",
        "Nhóm": "Trao đổi khóa",
        "Giải thích ngắn": (
            "Khóa chia sẻ trước dùng để nối lại phiên TLS 1.3 (session ticket); "
            "ưu tiên chế độ psk_dhe_ke có trao đổi khóa tạm thời để giữ PFS."
        ),
    },
    {
        "Thuật ngữ": "Nén TLS / Heartbeat",
        "Nhóm": "Điểm yếu cũ",
        "Giải thích ngắn": (
            "Nén dữ liệu ở tầng TLS dễ lộ thông tin qua độ dài gói (như lỗ hổng CRIME); "
            "tiện ích Heartbeat từng liên quan tới lỗi đọc tràn bộ nhớ Heartbleed nên cần tắt."
        ),
    },
    {
        "Thuật ngữ": "ALPN",
        "Nhóm": "Phần mở rộng",
        "Giải thích ngắn": (
            "Application-Layer Protocol Negotiation: thỏa thuận giao thức ứng dụng (như h2 cho HTTP/2) "
            "ngay trong quá trình bắt tay TLS."
        ),
    },
    {
        "Thuật ngữ": "HSTS / max-age / includeSubDomains",
        "Nhóm": "HTTP bảo mật",
        "Giải thích ngắn": (
            "Header Strict-Transport-Security yêu cầu trình duyệt luôn dùng HTTPS trong khoảng thời gian max-age (giây); "
            "chỉ thị includeSubDomains mở rộng hiệu lực sang mọi tên miền con."
        ),
    },
    {
        "Thuật ngữ": "Chưa đủ dữ liệu (unknown)",
        "Nhóm": "Trạng thái quy tắc",
        "Giải thích ngắn": (
            "Lượt quét không thu được bằng chứng cần thiết để kết luận. "
            "Không bị tính là không đạt và không cộng điểm rủi ro."
        ),
    },
    {
        "Thuật ngữ": "Không áp dụng (not_applicable)",
        "Nhóm": "Trạng thái quy tắc",
        "Giải thích ngắn": (
            "Điều kiện kích hoạt quy tắc không khớp với phiên đo được (ví dụ quy tắc cho TLS 1.2 khi phiên dùng TLS 1.3)."
        ),
    },
    {
        "Thuật ngữ": "Ngoài danh mục (not_listed)",
        "Nhóm": "Trạng thái quy tắc",
        "Giải thích ngắn": (
            "Giá trị đo được không nằm trong bảng trích dẫn của tiêu chuẩn, "
            "nhưng chưa đủ căn cứ để kết luận là không an toàn."
        ),
    },
    {
        "Thuật ngữ": "Ngoài phạm vi đo (out_of_scope)",
        "Nhóm": "Trạng thái quy tắc",
        "Giải thích ngắn": (
            "Quy tắc cần ngữ cảnh nội bộ (như đối tượng phục vụ hoặc khả năng hỗ trợ PFS) không thể quyết định "
            "từ một lượt quét bên ngoài; được tách riêng khỏi điểm rủi ro và độ đầy đủ."
        ),
    },
]

SUFFIX_INDICATOR_LABELS = {
    "legacy_tls_accepted": "Chấp nhận TLS 1.0 hoặc 1.1",
    "tls13_supported": "Hỗ trợ TLS 1.3",
    "hsts": "HSTS hợp lệ",
    "chain_ca_p256": "Có CA P-256 trong chuỗi gửi",
}

CERTIFICATE_EXPIRY_LABELS = {
    "expired": "Đã hết hạn",
    "expiring": "Còn ≤30 ngày",
    "valid": "Còn hạn",
}

EVALUATION_DIFF_LABELS = {
    "fixed": "Đã khắc phục",
    "regressed": "Phát sinh",
    "newly_measured": "Mới đo được",
    "no_longer_measured": "Không còn đo được",
}

EVALUATION_DIFF_WARNINGS = {
    "mode": "Hai lượt dùng chế độ đo khác nhau.",
    "ip": "Hai lượt đo trên địa chỉ IP khác nhau.",
    "ruleset_version": "Hai lượt dùng phiên bản bộ quy tắc khác nhau.",
}
