"""What can go wrong when a rule fails: the known attack or weakness and its primary source.

Shown next to a failing rule in the dashboard and listed in docs/RUI-RO-TAN-CONG.md
(the appendix table of docs/RUI-RO-TAN-CONG.md is `python -m reports.risks` minus its 4 header lines). A failing rule means the
condition for the attack is present, not that the server has been attacked or is exploitable.
"""

RFC7457 = ("RFC 7457 – Summarizing Known Attacks on TLS and DTLS (2015)", "https://www.rfc-editor.org/rfc/rfc7457")
RFC9325 = ("RFC 9325 (BCP 195) – Recommendations for Secure Use of TLS (2022)",
           "https://www.rfc-editor.org/rfc/rfc9325")

RISKS = [
    {
        "rules": ("NIST-NO-SSL", "BSI-NO-SSL"),
        "attack": "DROWN (2016), POODLE (2014)",
        "risk": "SSL 2.0/3.0 đã bị phá. Với DROWN, kẻ tấn công lợi dụng máy chủ còn nhận SSL 2.0 để giải mã "
                "cả phiên TLS dùng cùng khóa RSA. Với POODLE, kẻ đứng giữa ép trình duyệt xuống SSL 3.0 rồi đoán "
                "dần cookie qua lỗi đệm CBC.",
        "sources": [("Aviram và cộng sự, DROWN: Breaking TLS using SSLv2, USENIX Security 2016",
                     "https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/aviram"),
                    ("Möller, Duong, Kotowicz, This POODLE Bites (Google, 2014)",
                     "https://openssl-library.org/files/ssl-poodle.pdf"),
                    ("RFC 7568 – Deprecating SSL 3.0", "https://www.rfc-editor.org/rfc/rfc7568")],
    },
    {
        "rules": ("BSI-NO-TLS10", "BSI-NO-TLS11", "NIST-GOVONLY-NO-TLS10", "NIST-GOVONLY-NO-TLS11",
                  "BSI-VERSION-SESSION"),
        "attack": "BEAST (2011), SLOTH (2016)",
        "risk": "TLS 1.0 dùng IV đoán trước được cho CBC (BEAST giải mã được cookie). TLS 1.0/1.1 còn bắt buộc "
                "dùng MD5 và SHA-1 trong bắt tay, hai hàm băm đã có va chạm (SLOTH chỉ ra hệ quả cho bắt tay TLS). Hai phiên bản này đã bị IETF chính thức "
                "loại bỏ năm 2021.",
        "sources": [("RFC 8996 – Deprecating TLS 1.0 and TLS 1.1", "https://www.rfc-editor.org/rfc/rfc8996"),
                    ("Bhargavan, Leurent, Transcript Collision Attacks (SLOTH), NDSS 2016",
                     "https://www.ndss-symposium.org/wp-content/uploads/2017/09/transcript-collision-attacks-breaking-authentication-tls-ike-ssh.pdf"),
                    RFC7457],
    },
    {
        "rules": ("NIST-TLS13-SUPPORTED", "BSI-TLS13-SUPPORTED"),
        "attack": "Không có tấn công riêng; thiếu lớp phòng thủ",
        "risk": "TLS 1.3 bỏ hẳn RSA trao đổi khóa, CBC, nén và đàm phán lại, đồng thời có cơ chế chống hạ phiên bản "
                "trong ServerHello. Không hỗ trợ TLS 1.3 thì máy chủ phải dựa vào cấu hình TLS 1.2 cẩn thận.",
        "sources": [("RFC 8446 – TLS 1.3, mục 4.1.3 (chống hạ cấp)",
                     "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3")],
    },
    {
        "rules": ("NIST-NO-3DES",),
        "attack": "Sweet32 (2016)",
        "risk": "3DES có khối 64 bit. Sau khoảng vài trăm GB dữ liệu trên một kết nối dài (ví dụ JavaScript gửi liên "
                "tục), va chạm khối giúp kẻ nghe lén khôi phục cookie phiên.",
        "sources": [("Bhargavan, Leurent, On the Practical (In-)Security of 64-bit Block Ciphers, ACM CCS 2016",
                     "https://doi.org/10.1145/2976749.2978423")],
    },
    {
        "rules": ("NIST-NO-NULL-ANON",),
        "attack": "Đọc trộm / kẻ đứng giữa trực tiếp",
        "risk": "Bộ mã NULL không mã hóa: dữ liệu đi dạng rõ. Bộ mã ẩn danh (anon) không xác thực máy chủ: kẻ đứng "
                "giữa tự đóng vai máy chủ mà không cần chứng chỉ.",
        "sources": [RFC9325],
    },
    {
        "rules": ("NIST-CIPHER12-GENERAL-LIST", "NIST-CIPHER13-LIST", "BSI-CIPHER12-LIST", "BSI-CIPHER13-LIST"),
        "attack": "Bộ mã ngoài danh mục (RC4, export, RSA trao đổi khóa…)",
        "risk": "Quy tắc kiểm bộ mã đã đàm phán có nằm trong danh mục của tiêu chuẩn không. Bộ mã ngoài danh mục thường "
                "là loại cũ đã có tấn công: RC4 (thiên lệch thống kê, RFC 7465 cấm), bộ mã export (FREAK/Logjam), "
                "trao đổi khóa RSA (không có bí mật chuyển tiếp). Lưu ý danh mục TLS 1.2 vẫn cho phép một số bộ CBC.",
        "sources": [RFC9325, ("RFC 7465 – Prohibiting RC4 Cipher Suites", "https://www.rfc-editor.org/rfc/rfc7465")],
    },
    {
        "rules": ("NIST-RSA-KEX-D1", "BSI-STATIC-FALLBACK"),
        "attack": "ROBOT (2018), mất bí mật chuyển tiếp (PFS)",
        "risk": "Trao đổi khóa RSA hoặc (EC)DH tĩnh không có bí mật chuyển tiếp: lộ khóa riêng của máy chủ là giải mã "
                "được mọi phiên đã ghi lại. Trao đổi khóa RSA còn là điều kiện cho ROBOT (lỗi đệm RSA kiểu "
                "Bleichenbacher); công cụ chỉ chỉ ra điều kiện, không thử oracle.",
        "sources": [("Böck, Somorovsky, Young, Return Of Bleichenbacher's Oracle Threat, USENIX Security 2018",
                     "https://www.usenix.org/conference/usenixsecurity18/presentation/bock"),
                    RFC9325],
    },
    {
        "rules": ("NIST-ETM-CBC", "BSI-CBC-ETM"),
        "attack": "Lucky13 (2013), POODLE-TLS",
        "risk": "CBC kiểu MAC-then-Encrypt phải giải mã trước rồi mới kiểm toàn vẹn; chênh lệch thời gian xử lý đệm "
                "cho phép khôi phục dần bản rõ. Encrypt-then-MAC kiểm tra trước nên chặn được.",
        "sources": [("AlFardan, Paterson, Lucky Thirteen: Breaking the TLS and DTLS Record Protocols, IEEE S&P 2013",
                     "https://doi.org/10.1109/SP.2013.42"),
                    ("RFC 7366 – Encrypt-then-MAC", "https://www.rfc-editor.org/rfc/rfc7366")],
    },
    {
        "rules": ("NIST-EMS", "BSI-EMS"),
        "attack": "Triple Handshake (2014)",
        "risk": "Không có Extended Master Secret, kẻ đứng giữa có thể tạo hai phiên khác nhau có cùng khóa chính, rồi "
                "lợi dụng nối lại phiên/đàm phán lại để mạo danh máy khách.",
        "sources": [("Bhargavan và cộng sự, Triple Handshakes and Cookie Cutters, IEEE S&P 2014",
                     "https://doi.org/10.1109/SP.2014.14"),
                    ("RFC 7627 – Extended Master Secret", "https://www.rfc-editor.org/rfc/rfc7627")],
    },
    {
        "rules": ("NIST-RENEG-INFO", "BSI-RENEG-INFO"),
        "attack": "Renegotiation attack (CVE-2009-3555)",
        "risk": "Đàm phán lại không an toàn cho phép kẻ đứng giữa chèn yêu cầu của mình vào đầu phiên của nạn nhân. "
                "Tiện ích RFC 5746 gắn lần đàm phán lại với phiên đang có nên chặn được.",
        "sources": [("RFC 5746 – TLS Renegotiation Indication Extension", "https://www.rfc-editor.org/rfc/rfc5746"),
                    RFC7457],
    },
    {
        "rules": ("BSI-CLIENT-RENEG",),
        "attack": "Từ chối dịch vụ bằng đàm phán lại",
        "risk": "Cho phép máy khách tự khởi tạo đàm phán lại thì một máy khách có thể yêu cầu bắt tay lặp đi lặp lại "
                "trên cùng kết nối, buộc máy chủ tốn CPU cho phép tính khóa công khai mỗi lần.",
        "sources": [RFC7457, ("RFC 5746 – TLS Renegotiation Indication Extension",
                              "https://www.rfc-editor.org/rfc/rfc5746")],
    },
    {
        "rules": ("NIST-FALLBACK-SCSV",),
        "attack": "Tấn công hạ cấp phiên bản (downgrade dance, dùng trong POODLE)",
        "risk": "Trình duyệt cũ tự thử lại bằng phiên bản thấp hơn khi kết nối lỗi. Kẻ đứng giữa cố ý làm lỗi kết nối "
                "để ép xuống phiên bản yếu. TLS_FALLBACK_SCSV giúp máy chủ nhận ra và từ chối.",
        "sources": [("RFC 7507 – TLS Fallback SCSV", "https://www.rfc-editor.org/rfc/rfc7507")],
    },
    {
        "rules": ("NIST-COMPRESSION", "BSI-COMPRESSION-CONDITIONAL"),
        "attack": "CRIME (2012)",
        "risk": "Nén trước khi mã hóa làm độ dài bản mã phụ thuộc nội dung. Kẻ tấn công chèn chuỗi đoán vào yêu cầu "
                "và quan sát độ dài để đoán dần cookie.",
        "sources": [RFC7457],
    },
    {
        "rules": ("BSI-HEARTBEAT",),
        "attack": "Heartbleed (CVE-2014-0160)",
        "risk": "Lỗi cài đặt Heartbeat trong OpenSSL cũ cho phép đọc 64 KB bộ nhớ máy chủ mỗi lần (có thể chứa khóa "
                "riêng, mật khẩu). Tắt tiện ích không dùng tới để giảm bề mặt tấn công.",
        "sources": [("Durumeric và cộng sự, The Matter of Heartbleed, ACM IMC 2014", "https://doi.org/10.1145/2663716.2663755"),
                    ("Heartbleed Bug (Codenomicon, 2014)", "https://heartbleed.com/")],
    },
    {
        "rules": ("BSI-TRUNCATED-HMAC",),
        "attack": "Tag size does matter (2011)",
        "risk": "HMAC rút gọn còn 80 bit làm giảm độ an toàn của mã xác thực; MAC ngắn kết hợp đệm độ dài thay đổi cho phép tấn công phân biệt bản rõ (Paterson, Ristenpart, Shrimpton 2011).",
        "sources": [("Paterson, Ristenpart, Shrimpton, Tag Size Does Matter: Attacks and Proofs for the TLS Record "
                     "Protocol, ASIACRYPT 2011", "https://doi.org/10.1007/978-3-642-25385-0_20")],
    },
    {
        "rules": ("NIST-NO-EARLY-DATA", "BSI-NO-EARLY-DATA"),
        "attack": "Phát lại dữ liệu 0-RTT (replay)",
        "risk": "TLS không bảo đảm chống phát lại dữ liệu 0-RTT giữa các kết nối (máy chủ phải tự cài cơ chế chống): kẻ nghe lén gửi lại đúng gói đó, máy chủ có thể thực hiện "
                "yêu cầu hai lần (ví dụ một lệnh chuyển tiền).",
        "sources": [("Fischlin, Günther, Replay Attacks on Zero Round-Trip Time, IEEE EuroS&P 2017",
                     "https://doi.org/10.1109/EuroSP.2017.18"),
                    ("RFC 8446 – TLS 1.3, mục 8 (0-RTT and Anti-Replay)",
                     "https://www.rfc-editor.org/rfc/rfc8446.html#section-8")],
    },
    {
        "rules": ("BSI-PSK-MODE",),
        "attack": "Mất bí mật chuyển tiếp khi nối lại phiên",
        "risk": "Chế độ psk_ke chỉ dùng khóa từ vé phiên. Lộ khóa mã vé phiên (session ticket key) là giải mã được "
                "mọi phiên nối lại đã ghi lại; psk_dhe_ke có thêm trao đổi khóa tạm thời nên tránh được.",
        "sources": [("RFC 8446 – TLS 1.3, mục 2.2 (nối lại phiên và PSK)", "https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2")],
    },
    {
        "rules": ("NIST-RSA-MINIMUM", "BSI-RSA-MINIMUM", "BSI-ECDSA-MINIMUM", "NIST-CERT-ECDSA-CURVE"),
        "attack": "Phân tích thừa số khóa chứng chỉ (RSA-768 bị phá năm 2009)",
        "risk": "Khóa chứng chỉ quá ngắn có thể bị tính ngược ra khóa riêng với đủ tài nguyên; khi đó kẻ tấn công mạo "
                "danh được máy chủ và giải mã các phiên trao đổi khóa RSA. RSA-768 đã bị phân tích thừa số năm 2009.",
        "sources": [("Kleinjung và cộng sự, Factorization of a 768-bit RSA modulus, CRYPTO 2010",
                     "https://doi.org/10.1007/978-3-642-14623-7_18"),
                    ("NIST SP 800-57 Part 1 Rev. 5 – độ mạnh khóa",
                     "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final")],
    },
    {
        "rules": ("NIST-EC-P256-P384", "BSI-GROUP12-LIST", "BSI-GROUP13-LIST"),
        "attack": "Nhóm trao đổi khóa yếu / Logjam (2015)",
        "risk": "Quy tắc kiểm nhóm (đường cong hoặc nhóm Diffie-Hellman) dùng để trao đổi khóa có thuộc danh mục không. "
                "Nhóm yếu làm khóa phiên có thể bị tính ra: Logjam phá được Diffie-Hellman 512 bit trong thực tế và "
                "cho thấy nhóm 1024 bit dùng chung nằm trong khả năng tính toán của cơ quan cấp quốc gia.",
        "sources": [("Adrian và cộng sự, Imperfect Forward Secrecy (Logjam), ACM CCS 2015", "https://doi.org/10.1145/2810103.2813707"),
                    RFC9325],
    },
    {
        "rules": ("BSI-SIG12-LIST", "BSI-SIG13-CERTVERIFY"),
        "attack": "SLOTH (2016): chữ ký bắt tay dùng hàm băm yếu",
        "risk": "Chữ ký máy chủ trong bắt tay dùng MD5 hoặc SHA-1 cho phép tấn công va chạm bản ghi bắt tay để mạo "
                "danh. Danh mục BSI chỉ giữ các lược đồ chữ ký còn an toàn, có hạn dùng cho từng lược đồ.",
        "sources": [("Bhargavan, Leurent, Transcript Collision Attacks (SLOTH), NDSS 2016",
                     "https://doi.org/10.14722/ndss.2016.23418")],
    },
    {
        "rules": ("NIST-CERT-CHAIN-HASH", "BSI-CERT-SIG13"),
        "attack": "Va chạm SHA-1 (SHAttered 2017), chứng chỉ CA giả bằng MD5 (2008)",
        "risk": "Chữ ký chứng chỉ dùng hàm băm yếu cho phép tạo chứng chỉ giả có cùng chữ ký; năm 2008 nhóm nghiên cứu "
                "đã tạo được chứng chỉ CA giả nhờ va chạm MD5. BSI-CERT-SIG13 còn theo lộ trình: chữ ký RSA PKCS#1 "
                "v1.5 chỉ được khuyến nghị đến hết 2025, sau đó nên dùng RSA-PSS hoặc ECDSA.",
        "sources": [("Stevens và cộng sự, The first collision for full SHA-1, CRYPTO 2017", "https://doi.org/10.1007/978-3-319-63688-7_19"),
                    ("Sotirov, Stevens và cộng sự, MD5 considered harmful today (2008)",
                     "https://marc-stevens.nl/research/hashclash/rogue-ca/")],
    },
    {
        "rules": ("project.certificate_trust", "NIST-CERT-SAN", "NIST-CERT-EKU-SERVERAUTH", "NIST-CERT-NO-ANY-EKU",
                  "NIST-CERT-VERSION"),
        "attack": "Kẻ đứng giữa (MITM) với chứng chỉ giả",
        "risk": "Chứng chỉ không xác minh được, hoặc sai hồ sơ X.509 (tên, mục đích, phiên bản), khiến trình duyệt cảnh "
                "báo hoặc từ chối; người dùng quen bấm bỏ qua cảnh báo thì kẻ đứng giữa dùng chứng chỉ tự ký cũng "
                "qua được.",
        "sources": [("RFC 5280 – X.509 Certificate Profile", "https://www.rfc-editor.org/rfc/rfc5280"),
                    ("RFC 6125 – kiểm tra tên máy chủ trong chứng chỉ", "https://www.rfc-editor.org/rfc/rfc6125")],
    },
    {
        "rules": ("NIST-CERT-VALIDITY-3Y",),
        "attack": "Khóa bị lộ dùng được lâu",
        "risk": "Chứng chỉ thời hạn dài kéo dài khoảng thời gian một khóa riêng đã lộ vẫn được tin, nhất là khi kiểm "
                "tra thu hồi không chắc chắn.",
        "sources": [("RFC 5280 – X.509 Certificate Profile", "https://www.rfc-editor.org/rfc/rfc5280")],
    },
    {
        "rules": ("NIST-CERT-AIA-OCSP", "NIST-OCSP-STAPLING"),
        "attack": "Dùng tiếp chứng chỉ đã bị thu hồi",
        "risk": "Không có cách kiểm trạng thái thu hồi thì chứng chỉ có khóa bị lộ vẫn được chấp nhận đến khi hết hạn. "
                "Lưu ý: Let's Encrypt bỏ OCSP năm 2025, Google Trust Services bỏ dần trong 2025–2026, chuyển sang danh sách thu hồi (CRL) "
                "và chứng chỉ ngắn hạn, nên không đạt quy tắc NIST 2019 này không có nghĩa là thiếu cơ chế thu hồi.",
        "sources": [("RFC 6960 – OCSP", "https://www.rfc-editor.org/rfc/rfc6960"),
                    ("Let's Encrypt: Ending OCSP Support in 2025", "https://letsencrypt.org/2024/12/05/ending-ocsp/")],
    },
    {
        "rules": ("NIST-SCT",),
        "attack": "Chứng chỉ cấp sai không bị phát hiện (vụ DigiNotar 2011)",
        "risk": "Không có SCT, chứng chỉ không được ghi vào nhật ký Certificate Transparency công khai, nên chứng chỉ "
                "bị cấp sai hoặc cấp trái phép cho tên miền khó bị chủ sở hữu phát hiện.",
        "sources": [("RFC 6962 – Certificate Transparency", "https://www.rfc-editor.org/rfc/rfc6962"),
                    ("Fox-IT, Black Tulip: báo cáo điều tra vụ DigiNotar cho Bộ Nội vụ Hà Lan (2012)",
                     "https://zoek.officielebekendmakingen.nl/blg-191225.pdf")],
    },
    {
        "rules": ("rfc6797.hsts",),
        "attack": "SSL stripping (2009)",
        "risk": "Không có HSTS (và tên miền không nằm trong danh sách preload của trình duyệt), lần đầu người dùng gõ tên miền trình duyệt đi qua HTTP. Kẻ đứng giữa (ví dụ Wi-Fi công "
                "cộng) giữ kết nối ở HTTP và đọc/sửa toàn bộ nội dung, kể cả mật khẩu.",
        "sources": [("Kranch, Bonneau, Upgrading HTTPS in Mid-Air: An Empirical Study of Strict Transport Security and "
                     "Key Pinning, NDSS 2015", "https://doi.org/10.14722/ndss.2015.23162"),
                    ("Marlinspike, New Tricks for Defeating SSL in Practice, Black Hat DC 2009",
                     "https://www.blackhat.com/presentations/bh-dc-09/Marlinspike/BlackHat-DC-09-Marlinspike-Defeating-SSL.pdf"),
                    ("RFC 6797 – HTTP Strict Transport Security", "https://www.rfc-editor.org/rfc/rfc6797")],
    },
]

# Rules with no attack of their own: observation-only or interoperability checks.
NO_ATTACK = {"NIST-NO-RAW-PUBLIC-KEY", "NIST-TLS12-SUPPORTED", "project.alpn_observed"}

_BY_RULE = {rule: entry for entry in RISKS for rule in entry["rules"]}


def risk_for(rule_id):
    return _BY_RULE.get(rule_id)


def markdown():
    lines = ["# Rủi ro và tấn công đã biết theo từng nhóm quy tắc", "",
             "Sinh từ `reports/risks.py` (`python -m reports.risks > docs/RUI-RO-TAN-CONG.md`). "
             "Một quy tắc không đạt nghĩa là **điều kiện** cho tấn công tồn tại, không có nghĩa máy chủ đã bị tấn "
             "công hay chắc chắn khai thác được: nhiều tấn công còn cần kẻ đứng giữa, lưu lượng lớn hoặc lỗi cài đặt.",
             "", "| Quy tắc | Tấn công / điểm yếu | Nếu không đạt thì sao | Nguồn |", "|---|---|---|---|"]
    for entry in RISKS:
        sources = "<br>".join(f"[{title}]({url})" for title, url in entry["sources"])
        lines.append(f"| {', '.join(f'`{rule}`' for rule in entry['rules'])} | {entry['attack']} | "
                     f"{entry['risk']} | {sources} |")
    lines += ["", "Không gắn tấn công riêng: " + ", ".join(f"`{rule}`" for rule in sorted(NO_ATTACK))
              + " (quy tắc quan sát hoặc tương thích).", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print(markdown())
