# Đề cương Slide bảo vệ & Kịch bản Demo (7 phút)

Tài liệu chuẩn bị cho buổi bảo vệ đồ án chuyên ngành **TLS VN Security**. Văn phong giải thích trực quan, ưu tiên quy trình và bằng chứng trên giao diện, không suy diễn ngoài phạm vi đã kiểm chứng.

> **Lưu ý trước khi trình bày:** Ô `[điền sau]` còn lại là ngày bảo vệ. Số liệu slide 8 lấy từ lượt quét LIVE 6.599 tên miền ngày 05/12/2026; quét lại sẽ cho số khác. Phần 2 dưới đây là **kịch bản demo đầy đủ 7 phút**; khi cần rút gọn thời gian, dùng **kịch bản demo 5 phút** tại Mục 7 của [PHAN-BIEN.md](PHAN-BIEN.md).

---

## Phần 1: Đề cương Slide bảo vệ (13 slide)

### Slide 1: Trang bìa
- **Tiêu đề:** TLS VN Security — Hệ thống tự động đánh giá an toàn TLS/HTTPS cho tên miền Việt Nam theo NIST và BSI
- **Nội dung trên slide:**
  - Đồ án chuyên ngành Công nghệ thông tin
  - Sinh viên thực hiện: `[họ tên — lớp]`
  - Giảng viên hướng dẫn: `[họ tên]`
  - `[tên trường]` · Ngày bảo vệ: `[điền sau]`
- **Hình ảnh / minh họa gợi ý:** Logo trường + ảnh chụp phần banner đầu trang giao diện web (`TLS VN SECURITY · ĐÁNH GIÁ TUÂN THỦ TLS/HTTPS`).
- **Ghi chú trình bày (Speaker notes):** Kính chào quý thầy cô trong hội đồng. Em là `[họ tên]`, hôm nay em xin trình bày đồ án chuyên ngành xây dựng hệ thống tự động đánh giá cấu hình TLS/HTTPS cho tên miền Việt Nam, đối chiếu theo hai chuẩn quốc tế của NIST và BSI.

---

### Slide 2: Đặt vấn đề & Động lực
- **Tiêu đề:** Vì sao có ổ khóa HTTPS vẫn chưa chắc an toàn?
- **Nội dung trên slide:**
  - Biểu tượng ổ khóa trên trình duyệt chỉ xác nhận có mã hóa đường truyền, không cho biết máy chủ có còn bật SSL 2.0/3.0, TLS 1.0/1.1, bộ mã yếu hay thiếu HSTS.
  - Cấu hình HTTPS trên các tên miền `.vn` chưa đồng đều giữa các đơn vị vận hành.
  - Công cụ sẵn có còn hạn chế khi tích hợp: SSL Labs chấm thang A–F riêng; `sslyze` dùng giấy phép AGPL-3.0 (bắt buộc mở mã nguồn nếu làm dịch vụ mạng); `testssl.sh` là script Bash khó gắn từng giá trị đo với mục/trang tiêu chuẩn.
  - Cần một hệ thống tiếng Việt tự động đo, lưu bằng chứng truy vết và đưa ra khuyến nghị sửa cụ thể.
- **Hình ảnh / minh họa gợi ý:** Sơ đồ so sánh trực quan *"Ổ khóa trình duyệt (chỉ xem được bề mặt)"* vs *"Kiểm tra TLS chuyên sâu (phiên bản, bộ mã, chứng chỉ, phần mở rộng, HSTS)"*.
- **Ghi chú trình bày (Speaker notes):** Nhiều người dùng thấy ổ khóa HTTPS thì nghĩ trang web đã an toàn, nhưng thực tế máy chủ vẫn có thể cho phép giao thức cũ hoặc thiếu cơ chế chống hạ cấp phiên bản. Các công cụ quốc tế như SSL Labs hay `sslyze` rất mạnh nhưng hoặc dùng thang điểm riêng, hoặc vướng giấy phép AGPL-3.0 và thiếu hướng dẫn tiếng Việt gắn trực tiếp với tiêu chuẩn. Đó là lý do em xây dựng hệ thống này.

---

### Slide 3: Mục tiêu & Phạm vi đề tài
- **Tiêu đề:** Mục tiêu & Phạm vi: Đánh giá cấu hình, không phải chứng nhận tuân thủ
- **Nội dung trên slide:**
  - Đối chiếu cấu hình TLS/HTTPS của máy chủ web theo **NIST SP 800-52r2** (Mỹ, 2019) và **BSI TR-02102-2** (Đức, bản 2026-01), cùng **3 quy tắc đồ án** (xác minh chứng chỉ, HSTS theo RFC 6797, ALPN).
  - Xây dựng luồng hoàn chỉnh: nhập tên miền → quét đa lớp → chuẩn hóa dữ liệu → đánh giá quy tắc → giao diện & báo cáo tiếng Việt.
  - **Phạm vi rõ ràng:** chỉ đánh giá tập con quy tắc có thể quan sát từ bên ngoài trên một endpoint tại một thời điểm — **không phải chứng nhận tuân thủ đầy đủ**.
  - An toàn vận hành: chỉ quét tên miền được phép kiểm tra, chặn dải IP nội bộ (chống SSRF).
- **Hình ảnh / minh họa gợi ý:** Bảng 2 cột đối chiếu **"Trong phạm vi đề tài"** và **"Ngoài phạm vi (không tuyên bố)"**, đặt dòng nhấn mạnh *"Đánh giá kỹ thuật ≠ Chứng nhận pháp lý"*.
- **Ghi chú trình bày (Speaker notes):** Mục tiêu của em không phải tạo một chứng chỉ tuân thủ, mà là cung cấp bức tranh minh bạch về cấu hình TLS dựa trên câu chữ của hai bộ chuẩn uy tín là NIST và BSI. Mọi kết quả đều gắn rõ giới hạn: đo từ bên ngoài, không thay thế kiểm định toàn diện hệ thống nội bộ. Hệ thống cũng chặn mọi địa chỉ IP nội bộ để đảm bảo an toàn khi quét.

---

### Slide 4: Kiến trúc hệ thống
- **Tiêu đề:** Kiến trúc tách lớp 6 module: Thu thập — Chuẩn hóa — Đánh giá — Hiển thị (chi tiết trong [THIET-KE.md](THIET-KE.md))
- **Nội dung trên slide:**
  - **Domain Management & Backend/Hàng đợi** (`backend/`): chuẩn hóa IDNA/URL (`schemas.py`); FastAPI nhận yêu cầu không chặn; bảng `scan_jobs` làm hàng đợi bền vững cho Worker dùng khóa lạc quan (`expected_revision`).
  - **TLS/HTTPS Scanner — Máy quét 4 lớp** (`scanner/`): Python `ssl` (`native.py`) → `cryptography` (`cert_fields.py`) → `openssl s_client` (`openssl_probe.py`: phiên, đàm phán lại & nối lại phiên TLS 1.3) → gói `ClientHello` tự dựng (`hello_probe.py`).
  - **Tách dữ liệu:** dữ liệu thô (`raw`) và dữ liệu chuẩn hóa (`normalized`) lưu tách biệt trong PostgreSQL để truy vết.
  - **Security Rule Engine & Risk Assessment** (`rules/engine.py`, `standards/`, `backend/statistics.py`): thuần xác định, không gọi mạng, đọc bộ quy tắc JSON (`nist-2019.json`, `bsi-2026.json`), tính điểm rủi ro theo nhóm (`project-weighted-v6`, không có trần 100), độ đầy đủ (`coverage`), thống kê tổng hợp và phân vị rủi ro so với baseline, hỗ trợ nhập dữ liệu lịch sử (`import_legacy.py`).
  - **Web Dashboard & Report & Recommendation** (`dashboard/`, `reports/`): giao diện Streamlit 5 trang có biểu tượng điều hướng (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ`) + xuất HTML/CSV/JSON (`reports/export.py`) + gợi ý cấu hình Nginx/Apache theo từng quy tắc (`reports/remediation.py`) và mẫu `nginx.conf`/`apache.conf`, đóng gói 5 container Docker (`db`, `migrate`, `api`, `worker`, `dashboard`).
- **Hình ảnh / minh họa gợi ý:** Sơ đồ luồng dữ liệu ngang (`flowchart LR`) ánh xạ 6 module (xem thêm sơ đồ thành phần, Use Case, DFD, ERD và Sequence Diagram trong [THIET-KE.md](THIET-KE.md)):
  ```mermaid
  flowchart LR
      UI["Web Dashboard (Streamlit)"] -->|Domain Management & REST API| API["FastAPI"]
      API --> DB[("PostgreSQL")]
      WK["Worker nền"] -->|Nhận job| DB
      WK --> SC["TLS/HTTPS Scanner (4 lớp)"]
      SC -->|raw + normalized| RE["Security Rule Engine & Risk Assessment"]
      RE -->|evaluation + findings + risk_score| DB
      DB --> RP["Report & Recommendation (HTML/CSV/JSON + Nginx/Apache)"]
  ```
- **Ghi chú trình bày (Speaker notes):** Em thiết kế hệ thống theo 6 module bám sát đề cương (Domain Management, TLS/HTTPS Scanner, Security Rule Engine, Risk Assessment, Web Dashboard, Report & Recommendation) và tách rời từng lớp để dễ kiểm chứng, trình bày chi tiết trong `docs/THIET-KE.md`. Giao diện Streamlit chỉ giao tiếp qua FastAPI; tác vụ quét nặng được đẩy xuống Worker nền để không làm treo API. Toàn bộ dữ liệu thô, dữ liệu đã chuẩn hóa và kết quả đánh giá được lưu vào PostgreSQL và đóng gói chạy qua Docker Compose.

---

### Slide 5: Cách một lượt quét hoạt động
- **Tiêu đề:** Quy trình một lượt quét: Ghim một IP, giữ nguyên SNI/Host
- **Nội dung trên slide:**
  - **Chuẩn hóa đầu vào:** nhận tên miền hoặc dán URL `http(s)` (tự giữ phần tên miền, chuẩn hóa IDNA).
  - **Chống SSRF & DNS rebinding:** tiến trình con phân giải DNS **đúng một lần** có timeout, kiểm tra toàn bộ địa chỉ phải là IP public, rồi **ghim IP của lần bắt tay đầu** (ưu tiên IPv4) để mọi phép đo phụ dùng lại cùng IP đó.
  - **Giữ đúng danh tính đích:** mọi phép thử TLS và HTTP/1.1 gửi đúng **SNI** và header **Host** của tên miền; không đi theo chuyển hướng HTTP.
  - **Gán bằng chứng chặt chẽ:** kết quả phiên từ `openssl s_client` chỉ gán vào đánh giá khi khớp phiên bản/bộ mã/chứng chỉ lá; phép thử nối lại phiên TLS 1.3 (`-sess_out`/`-sess_in -early_data`, chỉ gửi `HEAD`) chạy trên cùng IP và chỉ kết luận 0-RTT/PSK khi phiên thực sự nối lại.
- **Hình ảnh / minh họa gợi ý:** Sơ đồ 5 bước tuần tự của một lượt quét (`Nhập URL` → `Phân giải & kiểm IP public` → `Bắt tay chính + thử phiên bản/trust/HTTP` → `Thử OpenSSL & ClientHello trên cùng IP` → `Lưu normalized & chạy Rule Engine`).
- **Ghi chú trình bày (Speaker notes):** Với các tên miền lớn dùng cân bằng tải hoặc CDN, mỗi lần gọi DNS có thể trả về một máy chủ khác nhau. Vì vậy trước khi quét, bộ thu thập sẽ kiểm tra dải IP an toàn, khóa cứng một IP public duy nhất rồi mới thực hiện hàng loạt phép bắt tay với đúng SNI của tên miền. Nhờ vậy, toàn bộ bằng chứng trong một báo cáo đều đến từ cùng một điểm đo nhất quán.

---

### Slide 6: 56 quy tắc trong 8 chủ đề & mục "Ngoài phạm vi đo"
- **Tiêu đề:** Tổ chức 56 quy tắc thành 8 chủ đề dễ đọc & 3 quy tắc ngoài phạm vi
- **Nội dung trên slide:**
  - Tổng **56 quy tắc**: 29 quy tắc NIST SP 800-52r2 + 24 quy tắc BSI TR-02102-2 + 3 quy tắc đồ án/RFC 6797 (NIST `1.2.0-draft`, BSI `1.1.0-draft`).
  - Gom thành **8 chủ đề** trên giao diện để người vận hành dễ theo dõi theo nhóm lỗi (bộ đánh giá vẫn chấm từng quy tắc độc lập).
  - Mỗi quy tắc gắn nguồn tới **mục và trang** trong tài liệu gốc của NIST/BSI.
  - Tách riêng **3 quy tắc Ngoài phạm vi đo** (`BSI-STATIC-FALLBACK`, `NIST-GOVONLY-NO-TLS10`, `NIST-GOVONLY-NO-TLS11` — cần thông tin quản trị ngoài lượt quét); 3 quy tắc 0-RTT/PSK khi nối lại phiên TLS 1.3 đã được đo trực tiếp, nên **Độ đầy đủ** tính trên **52 quy tắc**.
- **Hình ảnh / minh họa gợi ý:** Bảng tóm tắt 8 chủ đề (trích từ `docs/CHU-DE.md`):

| Chủ đề | Số quy tắc | Ngoài phạm vi đo |
|---|---:|---:|
| Phiên bản giao thức | 8 | 2 |
| Bộ mã | 7 | 0 |
| Trao đổi khóa và đường cong | 5 | 1 |
| Chứng chỉ | 14 | 0 |
| Thuật toán chữ ký | 4 | 0 |
| Phần mở rộng bảo mật | 10 | 0 |
| Điểm yếu cũ | 6 | 0 |
| HSTS | 1 | 0 |
| **Tổng** | **55** | **3** |

- **Ghi chú trình bày (Speaker notes):** Thay vì hiển thị một danh sách dài 55 mã kỹ thuật khó đọc, hệ thống gom chúng vào 8 chủ đề quen thuộc như phiên bản giao thức, bộ mã, chứng chỉ hay HSTS. Đặc biệt, 3 quy tắc mà một lượt quét từ bên ngoài không thể biết chắc — như đối tượng phục vụ chính phủ Mỹ hay điều kiện không thể dùng PFS — được tách riêng vào khối "Ngoài phạm vi đo" để báo cáo trung thực; còn các quy tắc 0-RTT và chế độ PSK khi nối lại phiên TLS 1.3 nay đã được đo trực tiếp.

---

### Slide 7: Năm trạng thái & Mô hình điểm rủi ro
- **Tiêu đề:** Nguyên tắc minh bạch: Thiếu dữ liệu không bao giờ là Không đạt
- **Nội dung trên slide:**
  - **5 trạng thái:** `Đạt`, `Không đạt`, `Chưa đủ dữ liệu` (`unknown`), `Không áp dụng`, `Ngoài danh mục`.
  - **Chưa đủ dữ liệu ≠ Không đạt:** khi không đo được hoặc hết thời gian chờ, hệ thống giữ nguyên trạng thái trung lập và báo kèm **Độ đầy đủ** (`coverage`, tính trên 52 quy tắc trong phạm vi).
  - **Ngoài danh mục ≠ Lỗ hổng:** thuật toán an toàn như `ChaCha20-Poly1305` hoặc `X25519` vắng mặt trong bảng chuẩn NIST 2019 / BSI 2026 được ghi nhận rõ là ngoài danh mục thay vì kết luận yếu.
  - **Điểm rủi ro (`project-weighted-v6`):** mô hình riêng của đồ án (không phải của NIST/BSI); mỗi **nhóm yêu cầu cùng mã** chỉ bị phạt tối đa một lần (30 điểm lỗi xác minh chứng chỉ, 20 điểm bắt buộc NIST, 15 điểm thiếu HSTS, 10 điểm khuyến nghị), **không có trần 100** và quy đổi thành 6 mức rủi ro (`0` Rất thấp đến `≥80` Rất cao); trạng thái `Có khuyến nghị chưa đạt` (`TRANSITIONAL`) dùng màu hổ phách.
- **Hình ảnh / minh họa gợi ý:** Bảng 5 trạng thái kèm huy hiệu màu (Xanh / Đỏ / Cam / Xám / Tím cho `Ngoài phạm vi đo`) + ví dụ minh họa chống phạt trùng (cùng lỗi EMS/renegotiation ở cả NIST và BSI chỉ tính 1 lần).
- **Ghi chú trình bày (Speaker notes):** Đây là nguyên tắc thiết kế quan trọng nhất của đồ án: không suy diễn khi thiếu bằng chứng. Nếu một phép đo bị timeout, quy tắc đó ở trạng thái "Chưa đủ dữ liệu" và làm giảm chỉ số Độ đầy đủ chứ không cộng điểm phạt oan cho máy chủ. Điểm rủi ro là thang tổng hợp mức phạt của đồ án để hỗ trợ sắp xếp ưu tiên sửa, luôn phải đọc song song với độ đầy đủ.

---

### Slide 8: Kết quả khảo sát trên tên miền `.vn` thực tế
- **Tiêu đề:** Kết quả quét 6.599 tên miền `.vn`
- **Nội dung trên slide:**
  - Quét live toàn bộ 6.599 tên miền baseline ngày 05/12/2026 bằng bộ quy tắc `+project-5`, chấm lại bằng `+project-9`. Chạy 4 worker, mất khoảng 1 giờ 50 phút; trung vị 2,5 giây cho mỗi tên miền. Kết quả: 6.246 tên miền đo được (6.071 đủ, 175 thiếu vài phép đo), 262 tên miền không còn DNS, 66 tên miền hết thời gian chờ, 25 tên miền lỗi TLS.
  - Còn nhận TLS 1.0: **33,1%** (2.051/6.205). Còn nhận TLS 1.1: **34,9%**. Chưa hỗ trợ TLS 1.3: **16,5%**.
  - Riêng `.gov.vn`: **39,1%** (61/156) còn nhận TLS 1.0 hoặc 1.1, chỉ **55,9%** hỗ trợ TLS 1.3 (cả tập: 83,5%), dù Thông tư 39/2017 và 22/2023 yêu cầu cơ quan nhà nước dùng TLS từ 1.2.
  - Không đạt quy tắc HSTS: **72,0%** (4.200/5.834). Còn nhận 3DES: **13,1%**. Còn nhận SSLv2/v3: **66 tên miền**. Chứng chỉ không xác minh được: **4,9%**.
  - Nhận dữ liệu sớm 0-RTT: **10,3%** (482/4.688); cả NIST và BSI đều yêu cầu không nhận.
  - Độ lặp lại khi quét 1.167 tên miền hai lần: phiên bản, bộ mã, TLS 1.0/1.1 và chứng chỉ trùng **100%**. Đối chiếu với testssl.sh trên 53 tên miền: trùng **100%** ở các phiên bản TLS/SSL, 3DES và NULL.
  - **Lưu ý bối cảnh thực tế:** từ năm 2025 Let's Encrypt bỏ URL OCSP khỏi chứng chỉ, nên 69,1% không đạt `NIST-CERT-AIA-OCSP`. Con số này phản ánh đúng câu chữ NIST 2019, không có nghĩa chứng chỉ mất an toàn. BSI đòi khóa RSA từ 3000 bit, nên 92,4% chứng chỉ RSA (đa số 2048 bit) không đạt.
- **Hình ảnh / minh họa gợi ý:** Chụp trang "Thống kê" của dashboard: biểu đồ phiên bản TLS, phân bố điểm rủi ro (trung vị 55) và 10 quy tắc không đạt nhiều nhất.
- **Ghi chú trình bày (Speaker notes):** 6.599 tên miền là danh sách baseline cũ, không phải mẫu ngẫu nhiên của toàn bộ `.vn`. Mỗi kết quả chỉ đại diện cho một IP tại thời điểm quét. Tỷ lệ tính trên số tên miền đo được của từng quy tắc; ô "chưa đủ dữ liệu" không bị coi là đạt. Lượt quét lớn còn giúp tìm 5 lỗi ẩn của chính công cụ, đã sửa và ghi trong `docs/VALIDATION.md`.

---

### Slide 9: Kiểm chứng & Đối chiếu với SSL Labs
- **Tiêu đề:** Kiểm chứng 3 lớp & Đối chiếu thực tế với SSL Labs
- **Nội dung trên slide:**
  - **Lớp 1 — Kiểm thử tự động (`pytest`):** **451 ca kiểm thử đạt** ngày 05/12/2026 trên cả SQLite tạm (Windows) và PostgreSQL trong Docker Linux (bao gồm Rule Engine, tạo báo cáo an toàn HTML/CSV, giao diện Streamlit AppTest).
  - **Lớp 2 — Máy chủ OpenSSL cục bộ (`127.0.0.1`):** đối chứng cấu hình biết trước đáp án (bật/tắt TLS 1.0/1.1, chứng chỉ tự ký, đàm phán lại từ máy khách, nối lại phiên TLS 1.3 với 0-RTT và chế độ PSK). Thử mẫu khuyến nghị trên Apache 2.4.58 và Nginx 1.30.8 thật với CA và máy chủ OCSP của phòng thử: điểm rủi ro 65 → 0 và 85 → 0 (`scripts/lab_server.py`).
  - **Đối chiếu thêm testssl.sh 3.2.5** trên 53 tên miền: trùng 100% ở các phiên bản TLS/SSL, 3DES và NULL (`docs/VALIDATION.md`).
  - **Lớp 3 — Đối chiếu SSL Labs API v4** (`scripts/compare_ssllabs.py`): so sánh **17 trường quan sát thực tế** trên 38 tên miền `.vn` ghép được (40 tên miền gửi đi; site-h.example.vn SSL Labs không kết nối được, site-g.example.vn cả hai không kết nối được) (không so thang điểm A–F), tách riêng cặp trùng IP và khác IP.
- **Hình ảnh / minh họa gợi ý:** Bảng kết quả đối chiếu lấy khung từ `docs/VALIDATION.md`:

| Nhóm đối chiếu | Số tên miền | Trùng khớp | Khác biệt | Chưa đối chiếu được | Tỷ lệ đồng thuận |
|---|---:|---:|---:|---:|---:|
| Tất cả cặp | 38 | 578 | 1 | 67 | 99,83% |
| Cặp trùng IP | 32 | 487 | 1 | 56 | 99,80% |
| Cặp khác IP | 6 | 91 | 0 | 11 | 100,00% |

- **Ghi chú trình bày (Speaker notes):** Để đảm bảo công cụ đo đúng chứ không chỉ chạy được giao diện, em kiểm chứng theo ba lớp: kiểm thử tự động trong kho mã, dựng máy chủ OpenSSL cục bộ biết trước cấu hình đúng/sai, và viết script đối chiếu 17 quan sát kỹ thuật với SSL Labs API. Việc tách riêng nhóm trùng IP và khác IP giúp đánh giá công bằng khi tên miền dùng CDN.

---

### Slide 10: Demo trực tiếp hệ thống
- **Tiêu đề:** Minh họa trực tiếp quy trình trên giao diện web (kịch bản 7 phút; bản rút gọn 5 phút ở `docs/PHAN-BIEN.md`)
- **Nội dung trên slide:**
  - **Bước 1 (`Tổng quan`):** xem banner hero, thanh chế độ `LIVE (đo trực tiếp)`, 4 ô chỉ số (gồm `Đang xử lý`) và 3 bước bắt đầu nhanh.
  - **Bước 2 (`Quét tên miền`):** dán URL thực tế, bấm `Quét ngay`, theo dõi tự động cập nhật ở `Lượt quét gần đây`.
  - **Bước 3 (`Kết quả & báo cáo` — Tổng quan & ưu tiên sửa):** xem cột `Mức rủi ro`, 4 KPI + huy hiệu `Mức rủi ro quan sát` và chú giải thang đo, dòng tham chiếu phân vị so với baseline `05/04/2026`, 2 thẻ NIST/BSI (`Có khuyến nghị chưa đạt` màu hổ phách), khối **`Cần xử lý trước`** và hộp chọn **`Xem cách sửa cho quy tắc`** (Nginx/Apache).
  - **Bước 4 (`Kết quả theo chủ đề`):** mở chủ đề có lỗi để xem bằng chứng + nguồn + khuyến nghị tiếng Việt.
  - **Bước 5 (`Ngoài phạm vi đo`):** chỉ khối tím 3 quy tắc ngoài phạm vi (có thể lướt nhanh trang `Thống kê` và trang `Thuật ngữ`).
  - **Bước 6 (Xuất báo cáo):** tải báo cáo HTML (có `Mức rủi ro` và gợi ý cấu hình trong `Cần xử lý`), CSV (có cột `nginx`, `apache`) và xem khả năng lưu PDF.
- **Hình ảnh / minh họa gợi ý:** Ảnh chụp màn hình 5 trang của giao diện (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ`) với thanh điều hướng có biểu tượng tại `http://127.0.0.1:8501`.
- **Ghi chú trình bày (Speaker notes):** Sau đây em xin phép chuyển sang phần demo trực tiếp trên hệ thống chạy cục bộ để thầy cô theo dõi trọn vẹn từ lúc nhập một đường dẫn website đến khi xuất ra báo cáo chi tiết. Nếu mạng hội trường gặp sự cố, em đã chuẩn bị sẵn dữ liệu đã quét và chế độ Demo ngoại tuyến để vẫn trình bày đầy đủ luồng hoạt động.

---

### Slide 11: Giới hạn & Những điểm cần nói thật
- **Tiêu đề:** Các giới hạn hiện tại của hệ thống
- **Nội dung trên slide:**
  - Chỉ đánh giá tập con quy tắc đo được từ bên ngoài trên **một IP tại một thời điểm** (trang dùng CDN có thể cho kết quả khác máy chủ gốc).
  - Chỉ kiểm tra bộ mã của phiên đã đàm phán và vài nhóm yếu (`3DES`, `NULL/anon`, `EC`), **chưa liệt kê toàn bộ bộ mã** (có thể bỏ sót bộ mã yếu ít dùng như `RC4` nếu máy chủ không chọn mặc định).
  - **Không tự truy vấn thu hồi chứng chỉ (OCSP/CRL)** trực tiếp, chỉ kiểm tra địa chỉ OCSP trong AIA và phản hồi OCSP stapling.
  - Bộ quy tắc đang ở mức `1.1.0-draft` (đối soát từ tài liệu gốc, chưa có chuyên gia mật mã độc lập rà soát); bản thử chưa có đăng nhập/phân quyền.
- **Hình ảnh / minh họa gợi ý:** Bảng 2 cột *"Giới hạn kỹ thuật"* và *"Cách hệ thống báo cho người dùng"* (ví dụ: ghi rõ `observed_endpoint`, cảnh báo không phải chứng nhận tuân thủ, gắn nhãn `Ngoài phạm vi đo`).
- **Ghi chú trình bày (Speaker notes):** Em xin trình bày thẳng thắn những giới hạn của bản thử hiện tại. Máy quét mới đo một endpoint và không liệt kê toàn bộ hàng trăm bộ mã hay tự gọi máy chủ CA để kiểm tra thu hồi chứng chỉ. Tất cả các giới hạn này đều được hệ thống hiển thị công khai ngay trong giao diện và phần cuối của mọi báo cáo xuất ra.

---

### Slide 12: Hướng phát triển tiếp theo
- **Tiêu đề:** Hướng hoàn thiện và mở rộng hệ thống
- **Nội dung trên slide:**
  - Đánh giá và tích hợp có chọn lọc các công cụ bổ sung đã khảo sát trong `docs/CONG-CU-BO-SUNG.md` (ví dụ kiểm tra CAA/DNSSEC/DANE hoặc thu hồi chứng chỉ OCSP/CRL tùy quyết định triển khai).
  - Mở rộng phép liệt kê đầy đủ **bộ mã, nhóm khóa và thuật toán chữ ký**, hoặc tích hợp thêm adapter công cụ chuyên dụng (`zgrab2`, `httpx`).
  - Hỗ trợ quét đa IP trên cùng tên miền (phát hiện lệch cấu hình giữa các nút CDN) và theo dõi lịch sử biến động theo thời gian.
  - Benchmark với tải mạng thật khi chạy nhiều worker song song (đã benchmark 1/2/4/8 worker trên PostgreSQL với máy quét giả), bổ sung xác thực người dùng khi triển khai công khai và mời chuyên gia rà soát bộ quy tắc.
- **Hình ảnh / minh họa gợi ý:** Lộ trình 2 chặng: **Ngắn hạn** (liệt kê đầy đủ bộ mã, benchmark đa worker với tải mạng thật) → **Dài hạn** (đa endpoint/CDN, công cụ bổ sung trong `CONG-CU-BO-SUNG.md`, theo dõi định kỳ, phân quyền).
- **Ghi chú trình bày (Speaker notes):** Sau khi đã bổ sung phép đo nối lại phiên TLS 1.3 cho 0-RTT và chế độ PSK, ưu tiên tiếp theo của em là mở rộng khả năng liệt kê đầy đủ bộ mã thay vì chỉ kiểm tra phiên mặc định và các nhóm yếu phổ biến, đồng thời cân nhắc các công cụ bổ sung đã khảo sát trong `docs/CONG-CU-BO-SUNG.md`.

---

### Slide 13: Kết luận & Đóng góp chính
- **Tiêu đề:** Tổng kết đóng góp của đồ án
- **Nội dung trên slide:**
  - **Bộ quy tắc truy vết rõ nguồn:** 56 quy tắc từ NIST SP 800-52r2, BSI TR-02102-2 và chính sách đồ án, trích dẫn tới từng mục và trang.
  - **Đánh giá trung thực theo bằng chứng:** tách rõ `Chưa đủ dữ liệu` khỏi `Không đạt`, phân biệt `Ngoài danh mục` và `Ngoài phạm vi đo`.
  - **Máy quét 4 lớp & kiến trúc sẵn sàng mở rộng:** tự chủ công nghệ (không vướng giấy phép AGPL), tách API/Worker/PostgreSQL, đóng gói Docker Compose.
  - **Giao diện & báo cáo tiếng Việt:** tổ chức theo 8 chủ đề trực quan, kèm khuyến nghị khắc phục và mẫu cấu hình tham khảo Nginx/Apache.
- **Hình ảnh / minh họa gợi ý:** Sơ đồ 4 trụ cột đóng góp đặt xung quanh biểu tượng khóa **TLS VN Security**.
- **Ghi chú trình bày (Speaker notes):** Tóm lại, đồ án đã hoàn thành một hệ thống đánh giá cấu hình TLS/HTTPS hoàn chỉnh bằng tiếng Việt với trọng tâm là tính minh bạch của bằng chứng và nguồn chuẩn quốc tế. Em xin chân thành cảm ơn quý thầy cô đã lắng nghe và rất mong nhận được ý kiến góp ý, câu hỏi phản biện từ hội đồng.

---

## Phần 2: Kịch bản Demo trực tiếp (~7 phút)

> *Đây là kịch bản demo đầy đủ 7 phút khớp thứ tự Slide 10; khi cần rút gọn thời gian, sử dụng **kịch bản 5 phút** tại Mục 7 của [PHAN-BIEN.md](PHAN-BIEN.md).*

### Chuẩn bị trước giờ bảo vệ (làm trước ở ngoài sảnh / trước lượt trình bày)
1. Kiểm tra dịch vụ Docker đã dựng và đang chạy cục bộ (từ thư mục kho):
   - Dựng 1 lần nếu chưa build: `docker compose build migrate`
   - Khởi động các dịch vụ ở chế độ `LIVE` (hoặc có sẵn 1 lượt quét live hoàn thành trong DB): `docker compose up -d --no-build`
2. Mở sẵn trình duyệt tới `http://127.0.0.1:8501` và kiểm tra thanh thông báo đầu trang hiển thị `LIVE (đo trực tiếp)` (hoặc `DEMO (dữ liệu mô phỏng)` nếu dùng phương án dự phòng).
3. Chuẩn bị sẵn ở clipboard một URL `.vn` được phép kiểm tra (ví dụ `https://truong.example.vn/`), kèm sẵn một lượt quét live đã `Hoàn thành` trong danh sách phòng trường hợp mạng chậm.

---

### Diễn tiến từng bước (tổng thời gian ~7 phút)

#### Bước 1 (0:00 – 0:45) — Trang `Tổng quan`
- **Thao tác:**
  - Mở tab trình duyệt đang đứng ở trang `Tổng quan`.
  - Chỉ thanh điều hướng bên trái có biểu tượng cho **5 trang** (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ`).
  - Đưa chuột chỉ vào banner hero `TLS VN SECURITY · ĐÁNH GIÁ TUÂN THỦ TLS/HTTPS` (banner này chỉ hiển thị ở trang `Tổng quan`; các trang khác dùng tiêu đề trang gọn) và thanh thông báo chế độ: **`LIVE (đo trực tiếp)`** — *"Chỉ quét tên miền được phép · Đo 1 endpoint/IP, thiếu bằng chứng giữ là chưa đủ dữ liệu · Không phải chứng nhận tuân thủ."*
  - Lướt nhanh qua 4 ô chỉ số (`Tên miền`, **`Đang xử lý`**, `Hoàn thành`, `Tác vụ lỗi`), khối `Bằng chứng đã lưu` và 3 thẻ `Bắt đầu nhanh`.
  - Bấm nút màu xanh **`Bắt đầu quét tên miền`**.
- **Lời dẫn:**
  > *"Đây là giao diện chính gồm 5 trang của hệ thống TLS VN Security. Riêng trang Tổng quan có banner giới thiệu, bên dưới là thanh trạng thái LIVE (đo trực tiếp) nhắc rõ chỉ quét tên miền được phép, đo 1 endpoint/IP và không phải chứng nhận tuân thủ. Bốn ô chỉ số cho thấy tổng tên miền, số tác vụ đang xử lý, hoàn thành và lỗi. Bây giờ em bấm 'Bắt đầu quét tên miền' để thực hiện một lượt đo trực tiếp."*

#### Bước 2 (0:45 – 2:00) — Trang `Quét tên miền`
- **Thao tác:**
  - Dán URL đã chuẩn bị (ví dụ `https://truong.example.vn/`) vào ô **`Tên miền hoặc đường dẫn website`**.
  - Chỉ nhẹ vào mục `Tùy chọn nâng cao` (nhắc có thể chỉnh cổng 443, timeout hoặc tải tệp `.txt` nhiều tên miền, không cần đổi mặc định).
  - Bấm nút **`Quét ngay`**.
  - Cuộn xuống phần **`Lượt quét gần đây`**, quan sát trạng thái chuyển từ `Đang chờ` → `Đang quét` → `Hoàn thành` (tự cập nhật mỗi 5 giây; nếu cần có thể bấm `Cập nhật`).
  - Khi thấy badge xanh `✓ Hoàn thành`, bấm nút **`Xem kết quả`** ở cột `Thao tác` của dòng vừa quét.
- **Lời dẫn:**
  > *"Người dùng có thể nhập tên miền thuần hoặc dán cả đường dẫn website như `https://truong.example.vn/`, hệ thống tự tách lấy tên miền và chuẩn hóa. Khi em bấm 'Quét ngay', API chỉ đưa yêu cầu vào hàng chờ PostgreSQL và trả về ngay để không treo giao diện; Worker nền nhận tác vụ, tra DNS một lần và khóa cứng IP của lần bắt tay đầu để mọi phép đo phụ dùng lại cùng IP (tránh SSRF và lệch CDN), rồi thực hiện 4 lớp bắt tay TLS và đọc header HTTPS. Danh sách 'Lượt quét gần đây' tự động cập nhật mỗi 5 giây. Lượt quét đã hoàn thành, em bấm 'Xem kết quả' để mở báo cáo."*

#### Bước 3 (2:00 – 3:15) — Trang `Kết quả & báo cáo`: Tổng quan điểm đo, Mức rủi ro & Cần xử lý trước
- **Thao tác:**
  - Khi trang chuyển sang `Kết quả & báo cáo`, chỉ nhanh cột **`Mức rủi ro`** trong bảng `Tra cứu đánh giá` (có chú giải thang đo) và liên kết **`Không hiểu thuật ngữ? Xem trang Thuật ngữ`**, rồi cuộn xuống phần tên miền vừa chọn.
  - Chỉ dòng địa chỉ IP đã đo + chế độ (**`LIVE (đo trực tiếp)`**), `Thời điểm đo`, và dòng tóm tắt `Phiên bản TLS · Bộ mã · Chứng chỉ`.
  - Chỉ lần lượt 4 chỉ số KPI: **`Điểm rủi ro quan sát`**, **`Độ đầy đủ`**, **`Không đạt`**, **`Chưa đủ dữ liệu`**, cùng huy hiệu **`Mức rủi ro quan sát`**, dòng chú giải thang đo (*"0 Rất thấp · 1–19 Thấp · 20–39 Trung bình · 40–59 Trung bình cao · 60–79 Cao · ≥80 Rất cao... không có trần 100"*) và dòng tham chiếu phân vị rủi ro so với baseline `05/04/2026` (kèm lưu ý baseline chỉ đo một phần quy tắc nên chỉ dùng tham khảo).
  - Chỉ 2 thẻ trạng thái **`NIST SP 800-52r2`** và **`BSI TR-02102-2`** bên dưới (gồm kết luận tổng hợp — trạng thái `Có khuyến nghị chưa đạt` hiển thị màu hổ phách — và số lượng từng trạng thái).
  - Mở/chỉ khối **`Cần xử lý trước`** (bảng ưu tiên các quy tắc không đạt, xếp `Bắt buộc` trước `Khuyến nghị`) và hộp chọn **`Xem cách sửa cho quy tắc`** để hiển thị ngay đoạn cấu hình **Nginx / Apache** (hoặc hướng dẫn cấp lại chứng chỉ với CA).
- **Lời dẫn:**
  > *"Tại trang Kết quả & báo cáo, hệ thống ghi rõ điểm đo là một địa chỉ IP cụ thể ở chế độ LIVE (đo trực tiếp) kèm thời điểm đo, giao thức và bộ mã đã đàm phán. Bốn chỉ số chính cho thấy ngay Điểm rủi ro quan sát — kèm Mức rủi ro theo thang 6 bậc không giới hạn trần 100 và vị trí phân vị tham khảo so với tập baseline 05/04/2026 — cùng Độ đầy đủ tính trên 52 quy tắc trong phạm vi. Hai thẻ bên dưới tóm tắt kết quả theo NIST và BSI, tiếp theo là khối 'Cần xử lý trước' liệt kê các lỗi ưu tiên và hộp 'Xem cách sửa cho quy tắc' cung cấp sẵn đoạn cấu hình Nginx/Apache hoặc ghi chú làm việc với CA."*

#### Bước 4 (3:15 – 4:45) — Xem 8 chủ đề & mở chi tiết một quy tắc không đạt
- **Thao tác:**
  - Cuộn xuống mục **`Kết quả theo chủ đề`**, chỉ nhanh danh sách 8 chủ đề được sắp xếp ưu tiên chủ đề có lỗi (`✕ Không đạt`) lên trên cùng.
  - Bấm mở một chủ đề đang có trạng thái `✕ Không đạt` (ví dụ **`Chứng chỉ`** hoặc **`HSTS`** hoặc **`Phiên bản giao thức`**).
  - Lướt nhanh bảng quy tắc bên trong chủ đề.
  - Ở hộp chọn **`Xem chi tiết quy tắc trong chủ đề`**, chọn một quy tắc `Không đạt` (ví dụ `NIST-CERT-AIA-OCSP` ở chủ đề Chứng chỉ, hoặc `rfc6797.hsts` ở chủ đề HSTS).
  - Chỉ rõ 3 mục hiển thị bên dưới: **`Bằng chứng quan sát`** (path + giá trị đo được), **`Nguồn quy tắc`** (tên tài liệu, mục, trang và nút `Mở tài liệu nguồn`), và **`Khuyến nghị`** tiếng Việt.
- **Lời dẫn:**
  > *"Thay vì để người dùng tự tìm trong 55 dòng, hệ thống gom kết quả thành 8 chủ đề và đẩy các chủ đề có quy tắc không đạt lên đầu. Khi mở một chủ đề và chọn một quy tắc cụ thể, người vận hành thấy ngay ba thứ: hệ thống đã quan sát được giá trị gì trên máy chủ, quy tắc đó trích từ mục nào và trang nào của NIST hay BSI, và cuối cùng là khuyến nghị sửa cụ thể bằng tiếng Việt."*

#### Bước 5 (4:45 – 5:30) — Xem khối `Ngoài phạm vi đo`
- **Thao tác:**
  - Đóng hoặc cuộn qua chủ đề trên, bấm mở một trong hai chủ đề có quy tắc ngoài phạm vi đo: **`Phiên bản giao thức`** hoặc **`Trao đổi khóa và đường cong`**.
  - Cuộn xuống khung viền có huy hiệu tím **`◇ Ngoài phạm vi đo`** ở cuối phần mở rộng của chủ đề đó.
  - Chỉ tên quy tắc (ví dụ `NIST-GOVONLY-NO-TLS10` hoặc `BSI-STATIC-FALLBACK`), dòng giải thích lý do ngoài phạm vi và dòng chú thích *"Kết quả đo được (không tính vào đánh giá)"*.
  - Nếu còn dư 15–20 giây, lướt nhanh sang trang **`Thống kê`** (biểu đồ phân bố và bảng `Live vs Baseline 05/04/2026`) hoặc trang **`Thuật ngữ`** (hướng dẫn đọc kết quả trong 30 giây và ô tìm kiếm thuật ngữ).
- **Lời dẫn:**
  > *"Một điểm em muốn nhấn mạnh là khối 'Ngoài phạm vi đo' màu tím trong hai chủ đề Phiên bản giao thức và Trao đổi khóa và đường cong. Hiện chỉ còn 3 quy tắc ngoài phạm vi — là quy tắc dành riêng cho máy chủ chính phủ Mỹ hoặc điều kiện không thể dùng PFS — vì không quan sát được từ bên ngoài; còn các quy tắc 0-RTT và chế độ PSK khi nối lại phiên TLS 1.3 nay đã được đo trực tiếp. Hệ thống tách riêng 3 quy tắc này ra khỏi trạng thái chủ đề, độ đầy đủ và điểm rủi ro để đảm bảo nguyên tắc thiếu bằng chứng không bị tính là lỗi."*

#### Bước 6 (5:30 – 7:00) — Tải và xem Báo cáo HTML
- **Thao tác:**
  - Cuộn xuống phần **`Tải báo cáo`**.
  - Chỉ 3 nút **`Tải JSON`**, **`Tải HTML`**, **`Tải CSV`** và mở nhanh expander **`Mẫu cấu hình tham khảo`** để cho thấy nút `Mẫu nginx`, `Mẫu apache`.
  - Bấm **`Tải HTML`**, mở tệp `.html` vừa tải trong tab mới của trình duyệt.
  - Cuộn lướt các phần trong báo cáo HTML: thông tin điểm đo, thẻ KPI (gồm **`Mức rủi ro`**) & chuẩn NIST/BSI, mục **`Cần xử lý`** (kèm đoạn cấu hình Nginx/Apache hoặc lưu ý cấp lại chứng chỉ cho từng quy tắc), **`Kết quả theo chủ đề`**, **`Phụ lục`**, và hai mục cuối **`Giới hạn`** và **`Phương pháp`**.
- **Lời dẫn:**
  > *"Cuối trang có phần xuất báo cáo ở ba định dạng JSON, HTML và CSV (tệp CSV cũng kèm hai cột cấu hình gợi ý `nginx`, `apache`), cùng tệp mẫu cấu hình tham khảo cho Nginx và Apache để người quản trị đối chiếu. Đây là báo cáo HTML hoàn chỉnh vừa tải về: đầy đủ phần tóm tắt kèm Mức rủi ro, các mục cần xử lý với bằng chứng và đoạn cấu hình sửa cụ thể, bảng phụ lục toàn bộ 56 quy tắc và mục Giới hạn ở cuối trang. Nếu cần nộp hồ sơ, người dùng chỉ cần bấm Ctrl+P trên trình duyệt để lưu thành PDF. Phần demo của em xin kết thúc tại đây ạ."*

---

### Phương án dự phòng nếu mất mạng lúc bảo vệ

- **Phương án A — Dùng lượt quét đã hoàn thành có sẵn trong cơ sở dữ liệu (nhanh nhất, không cần khởi động lại container):**
  1. Bỏ qua Bước 2 (không bấm `Quét ngay` vì không phân giải được DNS/mạng ngoài).
  2. Chuyển thẳng sang tab **`Kết quả & báo cáo`**.
  3. Tại ô **`Chọn lượt quét`**, chọn một lượt quét LIVE đã hoàn thành và lưu sẵn từ trước buổi bảo vệ.
  4. Thực hiện nguyên vẹn **Bước 3 → Bước 6** như kịch bản trên và báo rõ với hội đồng: *"Do mạng phòng bảo vệ hiện không ổn định, em xin phép mở lại kết quả lượt quét live đã thu thập trước đó trong cơ sở dữ liệu."*

- **Phương án B — Chạy chế độ `SCAN_MODE=demo` để trình diễn trọn luồng tạo tác vụ ngoại tuyến:**
  1. Nếu trước buổi bảo vệ đã bật `SCAN_MODE=demo` trong `.env` (hoặc chạy nhanh `docker compose up -d --force-recreate api worker` với `SCAN_MODE=demo`):
  2. Tại trang **`Tổng quan`**, bấm nút **`Tạo một lượt demo`** (gọi `scanner/demo.py` tạo dữ liệu tổng hợp ngoại tuyến cho `example.vn`, không cần Internet).
  3. Đợi vài giây rồi sang **`Kết quả & báo cáo`**, bấm **`Làm mới dữ liệu`** và trình diễn **Bước 3 → Bước 6** (lượt demo có sẵn lỗi minh họa như `NIST-CERT-AIA-OCSP`, `BSI-NO-TLS10`, `rfc6797.hsts` và quy tắc ngoài phạm vi `NIST-GOVONLY-NO-TLS10`).
  4. **Bắt buộc nhắc rõ:** chỉ vào thanh `DEMO (dữ liệu mô phỏng) — Dữ liệu tổng hợp để thử luồng, không kết nối tên miền thực · Không phải chứng nhận tuân thủ.` và nói đây là dữ liệu mô phỏng phục vụ trình diễn luồng khi không có mạng.

---

## Phần 3: Năm câu hỏi phản biện dễ gặp

| # | Câu hỏi phản biện dễ gặp | Slide trả lời | Tra cứu nhanh trong `docs/PHAN-BIEN.md` |
|---|---|---|---|
| 1 | Vì sao em chọn hai chuẩn NIST SP 800-52r2 và BSI TR-02102-2, và tại sao lại tự viết máy quét 4 lớp thay vì dùng sẵn `sslyze` hay `testssl.sh`? | **Slide 3 & Slide 4** | Xem Mục 6, câu 1 và câu 5 trong [PHAN-BIEN.md](PHAN-BIEN.md#L125-L150) |
| 2 | Tại sao trạng thái "Chưa đủ dữ liệu" (`unknown`) không bị tính là lỗi, và điểm rủi ro được tính theo công thức nào (có phải của NIST/BSI không)? | **Slide 7** | Xem Mục 5 và Mục 6, câu 2 & câu 15 trong [PHAN-BIEN.md](PHAN-BIEN.md#L96-L188) |
| 3 | Làm sao chứng minh kết quả đánh giá của công cụ là đúng; nếu khác với SSL Labs hoặc báo `X25519`/`ChaCha20` là "ngoài danh mục" thì giải thích thế nào? | **Slide 9 & Slide 11** | Xem Mục 6, câu 3, câu 18 và câu 21 trong [PHAN-BIEN.md](PHAN-BIEN.md#L135-L217) |
| 4 | Một lượt quét phản ánh phạm vi gì khi tên miền chạy sau CDN hoặc nhiều máy chủ, và việc quét này có an toàn/hợp pháp không? | **Slide 5 & Slide 11** | Xem Mục 6, câu 6 và câu 17 trong [PHAN-BIEN.md](PHAN-BIEN.md#L151-L197) |
| 5 | Vì sao có 3 quy tắc luôn nằm ở "Ngoài phạm vi đo" (quy tắc TLS 1.0/1.1 chính phủ Mỹ của NIST và điều kiện fallback tĩnh của BSI), còn 0-RTT/PSK được đo thế nào, và đóng góp chính của em trong đồ án là gì? | **Slide 6 & Slide 13** | Xem Mục 6, câu 7, câu 8 và câu 19 trong [PHAN-BIEN.md](PHAN-BIEN.md#L154-L209) |
