"""Hand-written content for the "Cập nhật" page: news, reference documents and risks of old configurations.

Nothing here is scored. Each item keeps its source and whether the primary text was read, so a reader can check it.
"""

UPDATED = "10/12/2026"

NEWS = [
    {
        "title": "Chrome và Edge sẽ không tin CA dùng khóa ECDSA P-256",
        "date": "03–04/12/2026",
        "text": (
            "Từ 15/3/2027, Chrome và Edge không tin chuỗi chứng chỉ có khóa P-256 ở CA (root hoặc trung gian); "
            "Windows gỡ các root P-256 từ 23/2/2027. Khóa P-256 của chính website không bị ảnh hưởng. "
            "NIST SP 800-52r2 và BSI TR-02102-2 vẫn chấp nhận P-256, nên đồ án không chấm điểm mục này mà "
            "hiện cảnh báo riêng ở kết quả quét khi chuỗi chứng chỉ máy chủ gửi có CA P-256. Trong 2.114 tên miền "
            "đọc được trọn chuỗi từ dữ liệu cũ, 33 tên miền (1,6%) có CA P-256; .gov.vn 0/90."
        ),
        "source": "BleepingComputer, gHacks (tin đưa lại thông báo của Google và Microsoft)",
        "url": "https://www.bleepingcomputer.com/news/security/google-chrome-to-block-ecdsa-p-256-ca-certs-amid-cryptography-warnings/",
        "primary_read": False,
    },
    {
        "title": "Thông tư 61/2026/TT-BKHCN về cổng thông tin điện tử",
        "date": "15/10/2026",
        "text": (
            "Theo tin đăng tải, thông tư thay Thông tư 22/2023/TT-BTTTT và yêu cầu cổng thông tin điện tử của "
            "cơ quan nhà nước dùng HTTPS với TLS tối thiểu 1.2. Khớp với quy tắc cấm TLS 1.0/1.1 sẵn có."
        ),
        "source": "LuatVietnam",
        "url": "https://luatvietnam.vn/khoa-hoc/thong-tu-61-2026-tt-bkhcn-quy-dinh-cau-truc-va-yeu-cau-ky-thuat-cho-cong-thong-tin-dien-tu-451362-d1.html",
        "primary_read": False,
    },
    {
        "title": "Luật An ninh mạng 2025 có hiệu lực",
        "date": "01/07/2026",
        "text": (
            "Luật số 116/2025/QH15 là căn cứ pháp lý chung về an ninh mạng, thay khung của Nghị định 85/2016 "
            "về cấp độ an toàn hệ thống thông tin (có thời gian chuyển tiếp 6 tháng). Luật không nêu tiêu chí TLS cụ thể."
        ),
        "source": "Công báo Chính phủ",
        "url": "https://congbao.chinhphu.vn/van-ban/luat-so-116-2025-qh15-468678.htm",
        "primary_read": False,
    },
    {
        "title": "Let's Encrypt bỏ URL OCSP khỏi chứng chỉ",
        "date": "2025",
        "text": (
            "Vì vậy nhiều chứng chỉ không đạt quy tắc NIST-CERT-AIA-OCSP (69,1% trong dữ liệu đo). "
            "Đây là câu chữ NIST 2019 chưa theo kịp thực tế, không có nghĩa chứng chỉ mất an toàn."
        ),
        "source": "Let's Encrypt",
        "url": "https://letsencrypt.org/2024/12/05/ending-ocsp/",
        "primary_read": False,
    },
]

REFERENCES = [
    ("Thông tư 39/2017/TT-BTTTT", "Danh mục tiêu chuẩn kỹ thuật cho cơ quan nhà nước: TLS v1.2 (mục 4.2) và HTTPS (mục 4.3) "
     "ở mức bắt buộc áp dụng.", "Căn cứ trong nước cho quy tắc cấm TLS 1.0/1.1 khi bàn kết quả .gov.vn."),
    ("Thông tư 22/2023/TT-BTTTT", "Cổng thông tin điện tử cơ quan nhà nước dùng HTTPS, TLS từ 1.2 với bộ mã an toàn.",
     "Như trên; được Thông tư 61/2026/TT-BKHCN thay thế theo tin đăng tải."),
    ("TCVN 11930:2017", "Yêu cầu an toàn hệ thống thông tin theo cấp độ; dữ liệu không công khai phải mã hóa khi truyền "
     "bằng phương pháp mạnh, chưa bị công bố điểm yếu. Không nêu phiên bản TLS hay bộ mã.",
     "Đồ án dùng NIST và BSI để cụ thể hóa thế nào là \"mã hóa mạnh\" cho TLS."),
    ("RFC 9325 (BCP 195, IETF 2022)", "Khuyến nghị dùng TLS an toàn của IETF: không dùng SSL, TLS 1.0, 1.1; ưu tiên TLS 1.3, "
     "bộ mã AEAD và trao đổi khóa có PFS.", "Chuẩn quốc tế trung lập, trùng hướng với các quy tắc hiện có."),
    ("Mozilla Server Side TLS", "Ba mức cấu hình mẫu Modern, Intermediate, Old kèm công cụ sinh cấu hình.",
     "Tham khảo thực tế triển khai và mẫu cấu hình; không phải văn bản chính thức."),
    ("OWASP TLS Cheat Sheet", "Hướng dẫn cấu hình TLS cho lập trình viên và quản trị viên.",
     "Tham khảo cho phần khuyến nghị sửa."),
    ("PCI DSS v4.0", "Hệ thống xử lý thẻ thanh toán phải dùng mật mã mạnh, không dùng SSL và TLS đời đầu.",
     "Chỉ áp dụng cho website có thanh toán thẻ."),
    ("CA/Browser Forum Baseline Requirements", "Quy tắc cấp chứng chỉ của các CA: thời hạn, độ dài khóa, SAN, thu hồi.",
     "Trùng phần lớn các quy tắc chứng chỉ của đồ án."),
    ("NCSC (Anh), ANSSI (Pháp)", "Hướng dẫn TLS của cơ quan an ninh mạng chính phủ.",
     "Có thể đặt ngang hàng với BSI khi so sánh."),
]

LEGACY_RISKS = [
    ("SSLv2", "DROWN (2016, CVE-2016-0800)", "Kẻ tấn công lợi dụng máy chủ còn nhận SSLv2 để giải mã phiên TLS dùng chung khóa RSA.",
     "NIST-NO-SSL, BSI-NO-SSL", "66 tên miền còn nhận SSLv2/SSLv3."),
    ("SSLv3", "POODLE (2014, CVE-2014-3566)", "Lỗi đệm CBC của SSLv3 cho phép đoán dần từng byte dữ liệu bí mật như cookie.",
     "NIST-NO-SSL, BSI-NO-SSL", "Tính chung với SSLv2 ở mục trên."),
    ("TLS 1.0 với bộ mã CBC", "BEAST (2011, CVE-2011-3389)", "Vectơ khởi tạo đoán trước được trong TLS 1.0 cho phép giải mã dần cookie.",
     "BSI-NO-TLS10, NIST-GOVONLY-NO-TLS10", "33,1% còn nhận TLS 1.0; riêng .gov.vn 34,6%."),
    ("Bộ mã 3DES", "Sweet32 (2016, CVE-2016-2183)", "Khối 64 bit quá nhỏ: phiên đủ dài sẽ lặp khối và lộ dữ liệu.",
     "NIST-NO-3DES", "13,1% còn nhận 3DES."),
    ("Bộ mã export, DH yếu", "FREAK (2015, CVE-2015-0204), Logjam (2015, CVE-2015-4000)",
     "Ép phiên xuống khóa 512 bit rồi bẻ khóa trong thời gian ngắn.",
     "NIST-CIPHER12-GENERAL-LIST, BSI-CIPHER12-LIST, BSI-GROUP12-LIST", ""),
    ("Trao đổi khóa RSA (không PFS)", "ROBOT (2017)",
     "Lỗi xử lý đệm RSA ở nhiều máy chủ cho phép giải mã hoặc ký thay; lộ khóa riêng thì giải mã được cả phiên cũ.",
     "NIST-RSA-KEX-D1, BSI-CIPHER12-LIST", ""),
    ("Nén TLS", "CRIME (2012, CVE-2012-4929)", "Độ dài bản nén để lộ nội dung bí mật như cookie phiên.",
     "NIST-COMPRESSION, BSI-COMPRESSION-CONDITIONAL", ""),
    ("Phần mở rộng Heartbeat", "Heartbleed (2014, CVE-2014-0160)",
     "Lỗi cài đặt OpenSSL làm lộ bộ nhớ máy chủ, kể cả khóa riêng; tắt Heartbeat loại bỏ đường tấn công này.",
     "BSI-HEARTBEAT", ""),
    ("Đàm phán lại không an toàn", "Tấn công đàm phán lại TLS (2009, CVE-2009-3555)",
     "Kẻ đứng giữa chèn dữ liệu của mình vào đầu phiên của nạn nhân.",
     "NIST-RENEG-INFO, BSI-RENEG-INFO, BSI-CLIENT-RENEG", "2,3% cho máy khách tự đàm phán lại."),
    ("Thiếu Extended Master Secret", "Triple Handshake (2014)", "Hai phiên khác nhau có thể dùng chung khóa chính, làm hỏng xác thực.",
     "NIST-EMS, BSI-EMS", "40,1% phiên TLS 1.2 thiếu EMS."),
    ("Nhận dữ liệu sớm 0-RTT", "Phát lại (replay, RFC 8446 mục 8, 2018)",
     "Dữ liệu 0-RTT có thể bị gửi lại; yêu cầu thay đổi trạng thái có thể chạy hai lần.",
     "NIST-NO-EARLY-DATA, BSI-NO-EARLY-DATA", "10,3% nhận 0-RTT."),
    ("Thiếu HSTS", "SSL stripping (2009)", "Kẻ đứng giữa giữ người dùng ở HTTP thay vì chuyển lên HTTPS.",
     "rfc6797.hsts", "72,0% không đạt quy tắc HSTS."),
]

WHY_NOT_SSLLABS = [
    ("Chấm theo từng điều của chuẩn",
     "SSL Labs cho điểm chữ A–F theo tiêu chí riêng của Qualys. Công cụ này chấm từng quy tắc của NIST SP 800-52r2 "
     "và BSI TR-02102-2, mỗi kết luận ghi rõ mục, trang của văn bản và bằng chứng đo được."),
    ("Nói thật khi chưa đo được",
     "Phép đo lỗi hoặc hết thời gian chờ thì ghi \"chưa đủ dữ liệu\" và giảm độ đầy đủ, không tự coi là đạt hay không đạt."),
    ("Quét hàng loạt để thống kê .vn",
     "SSL Labs quét từng tên miền; API của nó giới hạn số lượt, cần đăng ký email và chấp nhận điều khoản. "
     "Đồ án cần đo hàng nghìn tên miền .vn cùng một cách để so sánh, ví dụ nhóm .gov.vn với phần còn lại."),
    ("Chạy trên máy của mình",
     "Danh sách tên miền và kết quả nằm trong cơ sở dữ liệu tự quản (Docker), không gửi cho bên thứ ba. "
     "Khi dùng SSL Labs, tên miền được gửi cho Qualys và có thể hiện trên bảng kết quả công khai nếu không chọn ẩn."),
    ("Báo cáo tiếng Việt kèm cách sửa",
     "Mỗi quy tắc không đạt có giải thích, mức ưu tiên và đoạn cấu hình mẫu cho Nginx/Apache."),
]
SSLLABS_STRENGTHS = (
    "SSL Labs vẫn mạnh hơn ở vài mặt: liệt kê đủ mọi bộ mã máy chủ hỗ trợ, có nhiều phép thử lỗ hổng hơn và được "
    "dùng rộng rãi. Đồ án dùng chính SSL Labs để kiểm chứng: trên 38 tên miền đối chiếu được, 578/579 quan sát trùng khớp "
    "(xem docs/VALIDATION.md). Công cụ này bổ sung cho SSL Labs, không thay thế nó."
)
