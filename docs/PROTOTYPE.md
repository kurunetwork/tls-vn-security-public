# Prototype v0.2 — hướng dẫn thử và tiếp tục phát triển

Ngày triển khai: 17/10/2026, Asia/Saigon. Nhánh feature/backend-data-api.
Đây là bản thử trọn luồng theo yêu cầu mới, thay cho việc chỉ lập danh sách rồi chờ code.

## Chức năng và giới hạn

| Phần | Bản thử có gì | Cần hoàn thiện sau |
| --- | --- | --- |
| Tên miền/API | Chuẩn hóa IDNA, import TXT qua giao diện/JSON qua API, chống trùng, phân trang | Upload CSV theo schema Tranco, xác thực nếu triển khai ngoài localhost |
| Worker | Job bền vững, nhận bằng optimistic locking, lịch sử, timeout tiến trình, thu hồi lease hết hạn | Retry có chính sách, giám sát và kiểm chứng nhiều worker dưới tải |
| Scanner live | Python ssl/OpenSSL, probe riêng TLS 1.0/1.1/1.2/1.3, cipher đã thương lượng, chứng chỉ, ALPN, HTTP headers/HSTS | Adapter zgrab2/httpx CLI/tls_checker, cipher/group/signature enumeration, OCSP/CRL |
| Quy tắc | 6 finding, nguồn/phiên bản/evidence, pass/fail/unknown, điểm rủi ro tách biệt | Toàn bộ yêu cầu của tiêu chuẩn và phạm vi đối tượng áp dụng |
| Giao diện | Tổng quan, thêm/import, tạo job, lọc điểm rủi ro/nguồn/trạng thái/finding, xem raw/evidence/history | Tự cập nhật tiến độ, nhiều người dùng, lịch quét |
| Báo cáo | JSON/CSV/HTML, nguồn quy tắc, timestamp, nhãn dữ liệu, mẫu Nginx/Apache | PDF tự động, mẫu báo cáo theo trường và báo cáo bảo vệ |
| Dữ liệu cũ | Import TLS dict + HTTPX JSON/JSONL + custom ALPN, checksum, nguồn và ngày lịch sử | Xác minh baseline thật, phép đo/ngày/version còn thiếu |
| Docker | Dockerfile và Compose: PostgreSQL 18 + init + API + worker + Streamlit | Chạy build/smoke Docker thực tế khi có Docker Desktop hoặc CI |

Không coi #3–#6 hoàn tất cho bộ nộp: bản thử chưa thay thế thực nghiệm đầy đủ,
thuyết minh, slide, đối chiếu độc lập và kiểm thử tải lớn. Issue GitHub chưa được đóng.

## Luồng nhanh

1. `docker compose build migrate`, rồi `docker compose up -d --no-build` (xem README).
2. Mở http://localhost:8501, bấm **Tạo một lượt demo**.
3. Đợi worker, vào **Kết quả & báo cáo** rồi **Làm mới dữ liệu**.
4. Xem 6 finding, bằng chứng và tải JSON/CSV/HTML. Demo có nhãn tổng hợp trên kết quả/báo cáo.
5. Muốn live: đặt `SCAN_MODE=live` trong `.env`, chạy lại `docker compose up -d --force-recreate api worker`.
6. Live: thêm một tên miền được phép kiểm tra, tạo tác vụ và xem kết quả. Không có quét lớn tự động.

Chế độ live đo một IP chính. Trước **mỗi** kết nối, tiến trình con phân giải DNS
có timeout, kiểm tra toàn bộ địa chỉ trả về rồi pin IP public bằng socket trực tiếp,
giữ SNI/Host tên miền. Không theo redirect, không lấy nội dung trang, không quét mạng nội bộ.
Kết quả probe IP khác được giữ trong raw và không gắn vào endpoint chính.
Chỉ kết nối thành công với đúng phiên bản yêu cầu mới ghi supported=true;
chỉ alert protocol_version từ cùng IP mới ghi false. Các lỗi khác để unknown.

Xác minh chứng chỉ là probe riêng với trust store hệ điều hành/container. Header
HSTS thu thập qua HTTPS nhưng chỉ kết luận HSTS khi probe trust thành công.
Chưa kiểm tra thu hồi chứng chỉ. Không suy ra tất cả cipher được hỗ trợ từ cipher
đã thương lượng. Giá trị CDN luôn unknown trong native adapter; không đoán origin.

Worker chạy scanner trong tiến trình con, timeout cấu hình + 10 giây khởi tạo.
Job lease mặc định 180 giây, tối thiểu 150 giây, dài hơn giới hạn scanner tối đa 130 giây.
Job gián đoạn chuyển failed sau khi lease hết hạn; quét lại tạo job mới.
Kết quả, evaluation, findings và event cuối cùng commit cùng transaction.
Có thể chạy nhiều worker, nhưng độ đúng dưới tải cạnh tranh thực tế chưa được benchmark.

## Nguồn và ý nghĩa quy tắc

- `nist.tls13`: đối chiếu §3.1 của [NIST SP 800-52 Rev.2, 2019](https://doi.org/10.6028/NIST.SP.800-52r2),
  tập trung TLS 1.3 sau mốc 2024. Phạm vi gốc là máy chủ cơ quan liên bang Hoa Kỳ;
  đây là đối chiếu tự nguyện, không mặc định mọi domain .vn đều thuộc phạm vi bắt buộc.
- Hai luật tắt TLS 1.0/1.1: [BSI TR-02102-2, bản 2025-01, §3.2](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=11).
  Chỉ dùng khuyến nghị phiên bản trong nguồn đã đối chiếu, không tuyên bố dùng bản BSI mới nhất.
  BSI từ chối tải PDF trực tiếp trong môi trường thực hiện; nội dung §3.2 và phiên bản được kiểm tra
  qua kết quả chỉ mục của URL chính thức. Cần lưu và rà soát PDF gốc/checksum trước khi chốt bộ luật nộp.
- `rfc6797.hsts`: [RFC 6797, §6.1 và §8.1](https://www.rfc-editor.org/rfc/rfc6797.html),
  max-age dương trên response được tin cậy; duplicate/malformed/missing evidence giữ unknown.
  HSTS không tự động được gắn nhãn yêu cầu NIST/BSI.
- Trust chứng chỉ và ALPN là chính sách quan sát của đồ án. ALPN không được thương lượng
  không tự động là lỗi cấu hình TLS. Chưa tạo kết luận tuân thủ đầy đủ.

Mỗi finding có rule_id, trạng thái, mức độ, evidence(result_id/path/value), source và
recommendation. `ruleset_version=prototype-2026.10-v1`, tính xác định với cùng input.
Điểm rủi ro là **tổng mức phạt quan sát**, không phải điểm an toàn: thiếu TLS 1.3 = 20,
nhóm TLS cũ = 35 (hai luật chỉ trừ một lần), trust lỗi = 30, HSTS lỗi = 15.
Unknown không cộng phạt nhưng luôn đi kèm coverage. Điểm 0 với coverage thấp không chứng minh an toàn.
Không có đánh giá nào trả full_compliance=pass: trường này luôn not_assessed.

## API bổ sung so với v0.1

| API | Nội dung |
| --- | --- |
| GET /api/v1/settings | demo/live và cờ prototype, không lộ URL/mật khẩu CSDL |
| GET /api/v1/summary | Số domain, job theo trạng thái, observation/finding; gồm mọi lần chạy |
| GET /api/v1/assessments | Danh sách đánh giá endpoint (mặc định bản chấm mới nhất mỗi kết quả), lọc mode, min_risk, q (tên miền), failed_rule, all_versions, limit/offset |
| GET /api/v1/scan-jobs/{id}/results | Raw, normalized, tool/version/error, evaluations/findings |
| GET /api/v1/scan-jobs/{id}/report?format=json hoặc csv hoặc html | Báo cáo có nhãn nguồn, evidence, ruleset và giới hạn |
| GET /api/v1/templates/nginx hoặc apache | Mẫu cấu hình tham khảo, không tự áp dụng |

Schema bảng không đổi so với v0.1; không có migration thay đổi bảng trong v0.2.
Service `migrate` trong Compose chạy lệnh init idempotent, không phải hệ thống migration
phiên bản. Nếu đổi schema ở lần sau phải bổ sung migration giữ dữ liệu.

## Nhập dữ liệu từ tls-vn-assessment

Không tự sao chép dữ liệu lớn hoặc chạy lại pipeline Bash cũ. Đặt file lịch sử vào
`legacy-data/` (được gitignore) rồi nhập bằng CLI. `--observed-at` là ngày thu thập
thực có múi giờ; ví dụ dưới đây chỉ dùng khi đúng với dữ liệu bạn đang có:

```powershell
.venv/Scripts/python.exe -m backend.import_legacy --tls legacy-data/tls_dict.json --httpx legacy-data/httpx.json --custom legacy-data/custom_dict.json --observed-at '2026-04-05T00:00:00+07:00'
```

Trong Docker (thực hiện sau khi ứng dụng đã khởi tạo schema):

```powershell
docker compose run --rm -v "${PWD}/legacy-data:/legacy:ro" migrate python -m backend.import_legacy --tls /legacy/tls_dict.json --httpx /legacy/httpx.json --custom /legacy/custom_dict.json --observed-at '2026-04-05T00:00:00+07:00'
```

Chỉ `--tls` và `--observed-at` bắt buộc. Mỗi lần nhập tạo snapshot mới; không tự loại
trùng snapshot. Dữ liệu nằm trong mode baseline/scope historical_baseline, giữ raw
và SHA256 từng file; tool_version cũ chưa biết được ghi rõ unknown. Timestamp result
là ngày lịch sử do bạn cung cấp; job/event là thời gian chạy tác vụ import hiện tại.
Không gộp `www` với tên miền gốc trong importer. TLS dict cũ đã mất thông tin do
normalization trước đó thì không thể phục hồi từ importer.

## Tái lập kiểm tra

```powershell
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe scripts/benchmark.py --jobs 20
.venv/Scripts/python.exe scripts/smoke.py
```

Smoke cần API, worker và dashboard đang chạy ở demo. Benchmark chỉ đo pipeline
offline với SQLite tạm, không đo tốc độ quét Internet. Để kiểm tra PostgreSQL, tạo
database rỗng dùng bỏ và đặt TEST_DATABASE_URL như README; test xóa bảng sau mỗi ca.
Không dùng database demo đang mở giao diện làm TEST_DATABASE_URL.

Kiểm chứng hiện tại và giới hạn Docker được ghi trong [VALIDATION.md](VALIDATION.md).
Compose CI có bước config, build, khởi động, smoke và dọn volume của môi trường CI.

## Lần phát triển sau

1. Bổ sung code cũ và nguồn/cách cài tls_checker, phiên bản các CLI.
2. Dùng raw mẫu cũ để viết adapter zgrab2/httpx và kiểm tra mapping bằng fixture.
3. Đối chiếu phép đo với công cụ độc lập; rà soát thêm toàn bộ điều kiện NIST/BSI.
4. Nhập baseline có provenance, đo hiệu năng thật theo quy mô tăng dần.
5. Hoàn thiện migration, bảo mật triển khai, tài liệu bộ nộp và slide.

Không cần viết lại mọi thứ: giữ phần có kiểm thử, sửa từng module theo code và yêu cầu mới.
