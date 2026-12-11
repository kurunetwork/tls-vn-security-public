# Kiểm chứng prototype v0.2

Kiểm chứng ban đầu ngày 17/10/2026 (Asia/Saigon), Windows, Python 3.12.14,
OpenSSL 3.5.8, PostgreSQL 18.6; cập nhật bộ pytest và đối chiếu SSL Labs đến 05/12/2026. Phiên bản thư viện đã chốt trong requirements.lock.

| Kiểm tra | Kết quả xác nhận |
| --- | --- |
| Toàn bộ pytest trên SQLite tạm | 451 passed, 2 skipped (cập nhật ngày 05/12/2026 trên Windows) |
| Toàn bộ pytest trên PostgreSQL riêng, rỗng, dùng bỏ | 451 passed, 2 skipped (05/12/2026, trong image Docker Linux, OpenSSL 3.5.9, CSDL `tls_pytest` tạo rồi xóa; 2 ca bỏ qua là phép thử Apache/Nginx chỉ chạy khi bật `RUN_SERVER_LAB=1`) |
| Streamlit AppTest | Tạo demo, chuyển trang tên miền, xem chi tiết kết quả, metric và xuất báo cáo không lỗi |
| Scanner với TLS server cục bộ do test tạo | Probe TLS 1.2/1.3 thành công, 1.0/1.1 bị từ chối rõ ràng, nhận diện chứng chỉ tự ký lỗi trust, đọc HTTP/HSTS, đo nối lại phiên TLS 1.3 (0-RTT và chế độ PSK) với openssl s_server cục bộ |
| Live thử một tên miền example.com | Có handshake, chứng chỉ, ALPN, header HTTPS; đây chỉ là smoke nhỏ, không là thực nghiệm quy mô lớn |
| Ba dịch vụ chạy thật (API + worker + Streamlit), SQLite demo | scripts/smoke.py PASS: domain → queued job → worker → observation/evaluation → JSON/CSV/HTML và dashboard health |
| Rule engine | Cùng input có cùng output; unknown giữ nguyên; lỗi TLS cũ không bị cộng phạt hai lần; HSTS kiểm tra các biên malformed/duplicate/zero; tách 3 quy tắc ngoài phạm vi đo, tính độ đầy đủ trên 52 quy tắc (mô hình project-weighted-v6, hậu tố bộ quy tắc +project-5; bộ mã RSA thuộc Phụ lục D.1 trả not_applicable cho NIST-CIPHER12-GENERAL-LIST và chấm qua NIST-RSA-KEX-D1; heartbeat và raw public key chỉ đo trên TLS 1.2 nên giữ unknown với phiên TLS 1.3; đàm phán lại từ máy khách chấm từ phép thử TLS 1.2 riêng) |
| Baseline import | Có nhãn lịch sử, source/checksum/ngày, không tự coi issuer là chứng chỉ hợp lệ hoặc suy supported từ dữ liệu thiếu |
| Đầu ra báo cáo | HTML escape nội dung chưa tin cậy, hiển thị Mức rủi ro và gợi ý cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ (`reports/remediation.py`) trong mục Cần xử lý; CSV bảo vệ ô bắt đầu như công thức, có nguồn quy tắc, evidence và hai cột `nginx`/`apache` |
| Compose YAML | Parse được, kiểm tra các service/dependency/volume/port bằng test |
| pip check, compileall, git diff --check | Đạt |

PostgreSQL test dùng database riêng; dữ liệu quét và dữ liệu hệ thống có sẵn không
được sử dụng làm test. Bộ test không chạy quét Internet, chỉ dùng fixture/local TLS server.
Lượt live example.com là thao tác riêng, không nằm trong bộ pytest tái lập offline.

## Đo thử offline

Lệnh `python scripts/benchmark.py --jobs 20` chạy worker + persistence + rules với
dữ liệu tổng hợp và SQLite tạm: 20 job trong 0.328 giây, khoảng 60.96 job/giây trên
máy thực hiện. Không bao gồm DNS/mạng/khởi tạo tiến trình scanner, không đại diện
hiệu năng PostgreSQL hoặc tốc độ quét tên miền thật. Chạy lại có thể cho số khác.

## Nhiều worker trên PostgreSQL (05/12/2026)

`scripts/benchmark_workers.py` chạy N tiến trình worker trên một CSDL PostgreSQL thử riêng
(`tls_bench`, tạo trong container `db` rồi xóa), máy quét giả ngủ 0,5 giây mỗi job và không
kết nối mạng, 200 job mỗi lượt:

| Worker | Job xác minh | Thời gian (s) | Job/s | p50 (s) | p95 (s) | Lượt giành job thất bại |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 200 | 104.553 | 1.91 | 0.508 | 0.509 | 0 |
| 2 | 200 | 53.430 | 3.74 | 0.508 | 0.511 | 7 |
| 4 | 200 | 27.208 | 7.35 | 0.508 | 0.510 | 12 |
| 8 | 200 | 14.595 | 13.70 | 0.508 | 0.513 | 27 |

Mỗi job có đúng một kết quả và một lượt đánh giá. "Lượt giành job thất bại" là lần hai worker
cùng nhận một job và khóa `revision` chặn worker đến sau; không có kết quả trùng. Thông lượng
tăng gần tuyến tính vì thời gian chờ mạng chiếm phần lớn mỗi job. Số này không phải tốc độ
quét thật: lượt quét live 40 tên miền ngày 05/12/2026 mất 145 giây với 1 worker (trung vị
2,3 giây/tên miền; 2 máy chủ chặn phép thử phiên bản cũ chiếm 54 giây do chờ hết thời gian), và quét nhanh hơn đồng nghĩa nhiều kết nối hơn tới máy chủ của
bên thứ ba.

## Thử khuyến nghị cấu hình trên Apache và Nginx thật (05/12/2026)

`scripts/lab_server.py` dựng phòng thử trên `127.0.0.1` cho từng máy chủ web: Apache 2.4.58
của XAMPP (OpenSSL 3.1.3) và Nginx 1.30.8 bản Windows chính thức từ nginx.org (OpenSSL 3.5.9),
không sửa cấu hình cài sẵn. Mỗi máy chủ chạy hai lần: một cấu hình cũ (bật TLS 1.0/1.1, tắt
TLS 1.3, ưu tiên CBC/RSA, không OCSP stapling, không HSTS) và đúng mẫu
`reports/templates/apache.conf` / `nginx.conf` (chỉ bật thêm các dòng stapling đã ghi sẵn
trong mẫu). Cả hai được quét bằng máy quét và bộ quy tắc thật trong cùng tiến trình.

Phòng thử tự cấp một CA riêng, chứng chỉ máy chủ ECDSA P-256 có SAN, EKU `serverAuth`, địa
chỉ OCSP trong AIA, và chạy máy chủ phản hồi OCSP trên `127.0.0.1`, nên độ tin cậy chứng chỉ,
HSTS và OCSP stapling đều được đo thật. CA chỉ được tin trong tiến trình thử (`SSL_CERT_FILE`),
không cài vào Windows; chỉ script này cho phép địa chỉ loopback, API và worker vẫn chặn địa
chỉ nội bộ.

| | Apache cũ | Apache theo mẫu | Nginx cũ | Nginx theo mẫu |
|---|---|---|---|---|
| Kiểm tra cú pháp (`httpd -t`, `nginx -t`) | đạt | đạt | đạt | đạt |
| Điểm rủi ro | 65 | **0** | 85 | **0** |
| Không đạt / đạt / chưa đủ dữ liệu | 6 / 30 / 2 | **0** / 31 / 3 | 7 / 29 / 2 | **0** / 31 / 3 |

Quy tắc chuyển từ không đạt sang đạt sau khi áp mẫu: TLS 1.0, TLS 1.1 (BSI), hỗ trợ TLS 1.3
(NIST, BSI), OCSP stapling (NIST), HSTS; với Nginx thêm `NIST-NO-NULL-ANON`. Các quy tắc 0-RTT
và chế độ PSK chuyển sang đạt khi bật TLS 1.3. Ba quy tắc chưa đủ dữ liệu sau khi sửa gồm
Heartbeat và khóa công khai thô (chỉ đo trên TLS 1.2, phiên chính là TLS 1.3) và ALPN.
Giới hạn: máy quét chỉ chấm bộ mã của phiên được chọn, nên cấu hình cũ vẫn đạt các quy tắc bộ
mã (máy khách Python không chào CBC/RSA); cấu hình mẫu chưa thử trên Linux. Chạy lại:
`RUN_SERVER_LAB=1 python -m pytest tests/test_lab_server.py`, hoặc
`python scripts/lab_server.py --server nginx --keep` để giữ cấu hình và log.

## Docker

Đã build và chạy bằng Docker Desktop trên máy thực hiện (`docker compose build`,
`docker compose up -d`): API, worker, dashboard và PostgreSQL đều healthy; quét live tên miền
đã duyệt chạy qua worker trong container. Chưa push nên chưa có kết quả GitHub Actions.

File ZIP bàn giao là **mã nguồn và cấu hình để build bằng Docker**, không phải image
đã build sẵn hay bản cài Docker Desktop. Máy nhận cần Docker Desktop/Linux containers,
Compose v2 và Internet để tải base image/phụ thuộc ở lần build đầu.

## Quét live toàn bộ baseline (05/12/2026)

Quét 6.599 tên miền baseline bằng bản mã cuối (commit `bc6fcf4`, bộ quy tắc `+project-5`; chấm lại bằng `+project-9` ngày 07/12/2026 qua `python -m backend.reevaluate`, xem dưới), 4 worker,
khoảng 1 giờ 50 phút (trung vị 2,5 giây/tên miền, phân vị 95 là 10,7 giây). 166 tên miền hết thời gian
chờ được quét lại với 2 worker; 100 tên miền thành công ở lượt này. Số liệu dưới đây lấy kết quả mới nhất của
mỗi tên miền. Bản đầy đủ do `scripts/audit_scan.py --since 2026-12-05T06:42:46Z` sinh ra.

| Trạng thái | Số tên miền |
| --- | ---: |
| Thành công | 6.071 |
| Thiếu vài phép đo (partial) | 175 |
| Lỗi: DNS không phân giải được | 262 |
| Lỗi: TLS (đóng kết nối, cảnh báo) hoặc từ chối kết nối | 25 |
| Hết thời gian chờ ở cả hai lượt | 66 |

Tỷ lệ tính trên số tên miền đo được của từng quy tắc (đạt + không đạt). Ô chưa đủ dữ liệu không tính vào mẫu.

| Quan sát | Không đạt / đo được | Tỷ lệ |
| --- | ---: | ---: |
| Còn nhận TLS 1.0 | 2.051 / 6.205 | 33,1% |
| Còn nhận TLS 1.1 | 2.169 / 6.207 | 34,9% |
| Chưa hỗ trợ TLS 1.3 | 1.029 / 6.243 | 16,5% |
| Còn nhận SSLv2/SSLv3 | 66 / 6.024 | 1,1% |
| Còn nhận bộ mã 3DES | 799 / 6.098 | 13,1% |
| Còn nhận bộ mã NULL/ẩn danh | 12 / 6.095 | 0,2% |
| Không đạt quy tắc HSTS | 4.200 / 5.834 | 72,0% |
| Chứng chỉ không xác minh được | 307 / 6.230 | 4,9% |
| Nhận dữ liệu sớm 0-RTT | 482 / 4.688 | 10,3% |
| Thiếu Extended Master Secret (phiên TLS 1.2) | 406 / 1.012 | 40,1% |
| Cho máy khách tự đàm phán lại | 140 / 5.966 | 2,3% |
| Khóa RSA dưới 3000 bit (BSI) | 3.715 / 4.019 | 92,4% |
| Chứng chỉ không có URL OCSP (NIST) | 4.319 / 6.246 | 69,1% |

**Theo nhóm tên miền (10/12/2026, cùng dữ liệu, `scripts/suffix_stats.sql`):** Thông tư 39/2017/TT-BTTTT (mục 4.2, mức bắt buộc) và Thông tư 22/2023/TT-BTTTT yêu cầu hệ thống của cơ quan nhà nước dùng TLS từ 1.2 trở lên. Hai văn bản này mới tra qua trang thư viện pháp luật, chưa đối chiếu bản gốc.

| Nhóm | Còn nhận TLS 1.0 | Còn nhận TLS 1.1 | Còn nhận TLS 1.0 hoặc 1.1 | Hỗ trợ TLS 1.3 |
| --- | ---: | ---: | ---: | ---: |
| `.gov.vn` (180 tên miền) | 54/156 (34,6%) | 59/156 (37,8%) | 61/156 (39,1%) | 90/161 (55,9%) |
| `.edu.vn` (662) | 206/600 (34,3%) | 219/601 (36,4%) | 219/600 (36,5%) | 479/603 (79,4%) |
| Còn lại (5.759) | 1.791/5.449 (32,9%) | 1.891/5.450 (34,7%) | 1.892/5.448 (34,7%) | 4.649/5.483 (84,8%) |
| Tất cả (6.601) | 2.051/6.205 (33,1%) | 2.169/6.207 (34,9%) | 2.172/6.204 (35,0%) | 5.218/6.247 (83,5%) |

Danh sách baseline không phải mẫu ngẫu nhiên, nên đây là mô tả trên tập đã đo, không phải ước lượng cho toàn bộ `.gov.vn`. Tên miền `.gov.vn` có thể do đơn vị ngoài cơ quan nhà nước vận hành; bảng không kết luận đơn vị nào vi phạm.

**CA dùng khóa ECDSA P-256 (10/12/2026, `python -m backend.rederive_chain`, không quét lại):** Chrome và Edge ngừng tin CA P-256 từ 15/3/2027 (tin ngày 03–04/12/2026, chưa đọc thông báo gốc). *Đính chính 11/12/2026:* thông báo của Google ("Keeping HTTPS connections safe in Chrome") chỉ nói Chrome; chưa có nguồn cho Edge. Đây là cảnh báo ngoài chuẩn, không phải quy tắc NIST/BSI, không tính vào điểm. Trường `chain_ca_p256` lấy từ chuỗi chứng chỉ máy chủ gửi, chỉ tính chứng chỉ có `BasicConstraints CA=true`. Kết quả cũ chỉ lưu 8.000 ký tự đầu của đầu ra `s_client`, nên chỉ dùng được khi khối "Certificate chain" còn trọn vẹn: 2.114/6.601 tên miền. Trong số đó 33 tên miền (1,6%) có CA P-256 (ZeroSSL ECC DV SSL CA 2, Google Trust Services WE1, Sectigo DV E36, cPanel ECC CA 3); `.gov.vn` 0/90 (*11/12/2026:* truy vấn CSDL qua `statistics_payload` cho 33/2.128 tổng và `.gov.vn` 0/92, sau khi chọn lại lượt đo mới nhất). Mẫu 2.114 tên miền thiên về chuỗi ngắn, nên tỷ lệ này chưa đại diện; từ lượt quét sau máy quét đọc chuỗi đầy đủ trước khi cắt. Root CA máy chủ không gửi kèm thì không thấy. Truy vấn: `scripts/p256_stats.sql`.

**Chấm lại 07/12/2026 (`+project-9`, không quét lại):** rà các trường hợp "đo được nhưng bị ghi chưa đủ dữ liệu".
- HSTS: máy chủ gửi từ 2 header trở lên là không đạt theo RFC 6797 mục 7.1 (68 tên miền, 15 trong số đó gửi các header giống hệt nhau); header sai cú pháp mục 6.1 là không đạt vì trình duyệt bỏ qua header đó (mục 8.1; 29 tên miền, ví dụ cả giá trị nằm trong dấu ngoặc kép kèm chữ `always`). Số tên miền có kết luận HSTS tăng từ 5.737 lên 5.834, tỷ lệ không đạt từ 71,5% lên 72,0%.
- Quy tắc có điều kiện áp dụng chưa rõ nhưng giá trị đo đã đáp ứng trong mọi trường hợp nay là đạt (lý do `criterion_met_any_context`): nén TLS của BSI 1.021, SCT của NIST 293, SCSV 7, đường cong ECDSA 6 tên miền.
- Bắt tay TLS 1.3 thành công được tính là hỗ trợ TLS 1.3 kể cả khi phép thử phiên bản riêng lỗi (3 tên miền).
- Tính lại từ phản hồi thô đã lưu (`python -m backend.rederive_hello`, không kết nối mạng): lời chào TLS 1.0/1.1 của phép đối chứng được máy chủ trả ServerHello. Máy chủ chọn đúng phiên bản được chào thì có hỗ trợ, chọn phiên bản thấp hơn thì không hỗ trợ (RFC 5246 Phụ lục E.1). 21 tên miền có thêm kết luận về TLS 1.0/1.1, trong đó 4 tên miền lộ ra còn nhận TLS 1.0 và 4 tên miền còn nhận TLS 1.1. Hai suy luận khác đã thử rồi bỏ sau review vì bằng chứng chưa đủ chặt: phản hồi "unexpected record" cho lời chào SSLv2, và lời chào chỉ có 9 bộ mã AES-CBC kèm `truncated_hmac` bị từ chối.
- Trung vị điểm rủi ro vẫn là 55; các chỉ số khác trong bảng lệch tối đa 1 tên miền.
- Ba lỗi ở máy quét chỉ có hiệu lực từ lượt quét sau: chứng chỉ không có EKU (17 tên miền), dòng tóm tắt "Secure Renegotiation" của OpenSSL (17), và vé phiên không cho 0-RTT khi máy chủ từ chối nối lại phiên (349 tên miền đang là chưa đủ dữ liệu).

Trung vị điểm rủi ro của 6.246 tên miền đo được là 55.

**So với baseline 05/04/2026:** phiên bản đàm phán trùng ở 5.578 tên miền và khác ở 568. Trong số khác,
485 tên miền chuyển từ TLS 1.2 lên TLS 1.3 và 83 tên miền đi theo chiều ngược lại. *Cập nhật 11/12/2026 (số trên đã lỗi thời):* ma trận `version_transition` theo đánh giá mới nhất của mỗi tên miền (commit `9cab247`) cho 6.272 cặp, trùng 5.692, 496 lên TLS 1.3, 84 xuống TLS 1.2. Kiểm tay một số tên miền
bằng `openssl s_client` cho thấy đây là thay đổi thật của máy chủ sau 8 tháng, không phải lỗi đo.

**Độ lặp lại:** 1.167 tên miền được quét hai lần cách nhau khoảng 1 giờ.

| Trường | Cả hai lần có dữ liệu | Tỷ lệ trùng |
| --- | ---: | ---: |
| Phiên bản, bộ mã đàm phán | 1.094 | 100% |
| Nhận TLS 1.0 / TLS 1.1 | 1.002 / 1.004 | 100% |
| Hỗ trợ TLS 1.3 | 1.093 | 100% |
| Chứng chỉ xác minh được, ALPN | 1.093 / 1.035 | 100% |
| Chứng chỉ lá (SHA-256) | 1.094 | 99,9% (site-c.example.vn đổi chứng chỉ) |
| Trạng thái quét | 1.167 | 96,7% (mạng dao động) |

**Kiểm tra mâu thuẫn nội bộ:** không có tên miền nào bị ghi mâu thuẫn, ví dụ "không nhận TLS 1.2" mà
phiên đàm phán lại là TLS 1.2.

**Lỗi ẩn tìm ra nhờ lượt quét lớn và đã sửa:**

| Commit | Lỗi | Tác động trước khi sửa |
| --- | --- | --- |
| `ef0905b` | Lỗi DNS bị ghi thành lỗi chung | 252 tên miền không phân loại được lý do lỗi |
| `d8157e5` | Chưa thử 3DES/NULL khi máy khách chào TLS 1.1 | Máy chủ chỉ nhận 3DES ở TLS 1.1 bị bỏ sót |
| `418ff7b` | Máy chủ đóng kết nối không trả lời khi chào SSL bị ghi "chưa đủ dữ liệu" | SSL chưa kết luận được ở nhiều máy chủ |
| `8fd2ee6` | OpenSSL phía máy quét tự từ chối khóa DH ngắn hoặc chữ ký cũ, nên ghi "lỗi quét" | 12 máy chủ yếu (ví dụ co-quan.example.gov.vn) không đo được |
| `bc6fcf4` | Từ chối phiên bản cũ bằng `handshake_failure` hoặc đóng kết nối bị ghi "chưa đủ dữ liệu" | Khoảng 500 tên miền chưa kết luận được TLS 1.0/1.1, khoảng 950 tên miền chưa kết luận được NULL |

Sau hai bản sửa cuối, số tên miền chưa đủ dữ liệu giảm từ 893 xuống 401 ở TLS 1.0, từ 974 xuống 495 ở
3DES và từ 1.333 xuống 504 ở NULL. Số tên miền không đạt các quy tắc này gần như không đổi.

## Đối chiếu testssl.sh (05/12/2026)

Dùng testssl.sh 3.2.5 qua image Docker chính thức `ghcr.io/testssl/testssl.sh:3.2`, chạy với tùy chọn
`--ip one -p -s`. Mẫu gồm 53 tên miền baseline:
- 47 tên miền chọn ngẫu nhiên theo từng nhóm kết quả (nhận / không nhận TLS 1.0, 3DES, SSL, NULL), seed 20261205;
- 6 tên miền dùng để thử các bản sửa ở trên.

| Quan sát | Có kết quả ở cả hai | Trùng |
| --- | ---: | ---: |
| TLS 1.0, 1.1, 1.2, 1.3 (mỗi phiên bản) | 53 | 53 |
| SSLv2/SSLv3 | 51 | 51 |
| NULL/ẩn danh | 53 | 53 |
| 3DES | 53 | 53 |

Ở 2 tên miền, công cụ này ghi "chưa đủ dữ liệu" cho SSL. Ban đầu có 3 tên miền lệch về 3DES: site-d.example.vn,
site-e.example.vn và site-f.example.vn. Kiểm từng bộ mã bằng `testssl.sh -e` cho thấy cả 3 chỉ nhận `IDEA-CBC-SHA`, không
nhận bộ mã 3DES nào. Nhóm "3DES_IDEA" của testssl gộp hai loại mã này, nên kết luận "không nhận 3DES" của
công cụ này là đúng.

**Giới hạn rút ra:** công cụ chưa dò riêng IDEA. Quy tắc danh mục bộ mã TLS 1.2 chỉ xét bộ mã đã đàm phán,
nên máy chủ có nhận IDEA nhưng đàm phán TLS 1.3 vẫn không bị phát hiện. Số liệu thô nằm ở
`.tmp/testssl/result.json`, không đưa vào kho.

## Các kết luận chưa được phép suy ra

- Chưa chứng minh toàn bộ tiêu chuẩn NIST/BSI hoặc mọi cipher/group/signature.
- Chưa xác nhận đầy đủ tính đúng của pipeline Bash cũ và số liệu baseline 6.456 domain.
- Kết quả quét live chỉ đại diện cho 6.599 tên miền baseline (danh sách cũ), không phải mẫu ngẫu nhiên của toàn bộ `.vn`; mỗi kết quả là một IP tại một thời điểm.
- Tài liệu thiết kế, đề cương slide, kịch bản demo, sổ tay phản biện và hướng dẫn Docker đã có trong kho; chưa triển khai công khai (public) có xác thực/phân quyền.
- Mã nguồn được đẩy lên GitHub nhánh `merge/one-repo`; chưa gộp vào `main`.
  Điểm bắt đầu phiên sau: [RESUME.md](RESUME.md).

## Đối chiếu SSL Labs

Chọn 30–50 tên miền `.vn` và quét ở chế độ live. Lưu từng báo cáo JSON từ
`GET /api/v1/scan-jobs/{id}/report` vào `data/raw/ours`. Lưu mỗi báo cáo
SSL Labs dạng JSON `analyze` với `all=done` vào `data/raw/ssllabs`.
Chạy đối chiếu ngoại tuyến từ thư mục gốc dự án.

```powershell
.venv\Scripts\python.exe scripts/compare_ssllabs.py compare --ours-dir data/raw/ours --ssllabs-dir data/raw/ssllabs --out reports/output/ssllabs
```

Nếu báo cáo chưa được xuất, có thể đọc trực tiếp các tác vụ đã hoàn thành
từ API cục bộ. Dùng cổng của phiên API đang chạy.

```powershell
.venv\Scripts\python.exe scripts/compare_ssllabs.py compare --ours-api http://127.0.0.1:8000 --ssllabs-dir data/raw/ssllabs --out reports/output/ssllabs
```

Bước tải dưới đây cần Internet. Tạo `hosts.txt` với mỗi dòng một tên miền.
SSL Labs yêu cầu email đã đăng ký qua API v4 `/register` và chấp nhận điều
khoản sử dụng. Lệnh này gửi tên miền cho Qualys.

```powershell
.venv\Scripts\python.exe scripts/compare_ssllabs.py fetch --hosts hosts.txt --email you@example.com --out data/raw/ssllabs
```

Đối chiếu 17 quan sát về phiên bản SSL/TLS, cipher đã thương lượng, nhóm
cipher yếu, nhóm đường cong, thuật toán và độ dài khóa chứng chỉ lá, OCSP
stapling, HSTS, renegotiation, nén TLS, heartbeat và fallback SCSV. Chương
trình ghép theo tên miền và ưu tiên cùng IP. Khi khác IP, chương trình chọn
endpoint Ready đầu tiên và ghi `ip_mismatch`. Kết quả demo và baseline bị bỏ
qua. Điểm xếp hạng SSL Labs nằm ngoài phạm vi đối chiếu.

Dùng `comparisons.csv` để xem từng cặp giá trị và `summary.csv` hoặc
`summary.md` để tổng hợp. Tỷ lệ đồng thuận bằng số phép trùng khớp chia
cho tổng số phép có đủ dữ liệu. Khi trình bày kết quả, ghi riêng nhóm
khác IP và thời điểm đo của hai nguồn.

| Nhóm đối chiếu | Số tên miền | Trùng khớp | Khác biệt | Chưa đối chiếu được | Tỷ lệ đồng thuận |
| --- | ---: | ---: | ---: | ---: | ---: |
| Tất cả cặp | 38 | 578 | 1 | 67 | 99,83% |
| Cặp trùng IP | 32 | 487 | 1 | 56 | 99,80% |
| Cặp khác IP | 6 | 91 | 0 | 11 | 100,00% |

Lần chạy thử ngày 03–04/12/2026 trên 40 tên miền trong `data/validation/hosts.txt`
(lấy từ danh sách Tranco, 20 tên miền đầu bảng và 20 tên miền chọn đều). Hai tên miền
không ghép được: site-g.example.vn (cả hai công cụ đều không kết nối được) và site-h.example.vn (SSL Labs
không kết nối được, công cụ này kết nối được). Khác biệt duy nhất là HSTS của site-a.example.vn:
Cloudflare trả trang chặn 403 cho SSL Labs, trang này không có header HSTS, còn công cụ này
nhận trang 200 có HSTS. Phần lớn ô "chưa đối chiếu được" là renegotiation an toàn và fallback
SCSV, vì SSL Labs không báo hai mục này khi máy chủ chỉ dùng TLS 1.3 hoặc chỉ một phiên bản,
cùng vài máy chủ ngắt kết nối thay vì gửi cảnh báo nên công cụ ghi "không xác định".
