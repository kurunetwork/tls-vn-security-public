# TLS VN Security

Hệ thống tự động đánh giá an toàn TLS/HTTPS cho tên miền Việt Nam theo tiêu chuẩn NIST và BSI.

Đồ án chuyên ngành Công nghệ thông tin.

## Trạng thái

Prototype v0.2 có luồng nhập tên miền → worker quét → lưu quan sát → đánh giá tập con
quy tắc → xem giao diện và tải báo cáo. Có Docker Compose chạy PostgreSQL, API,
worker và Streamlit. Đây là bản thử để tiếp tục chỉnh sửa, chưa chứng nhận tuân thủ
toàn bộ NIST/BSI. Đọc [phạm vi và kiểm chứng bản thử](docs/PROTOTYPE.md).

## Chạy nhanh bằng Docker

Cài và mở Docker Desktop (Linux containers, Compose v2), mở terminal tại thư mục kho:

Nếu cổng 8501 đang bị bản demo chạy trực tiếp bằng Python chiếm, chạy
`powershell -ExecutionPolicy Bypass -File scripts/stop-preview.ps1` trước.

```powershell
docker compose build migrate
```

```powershell
docker compose up -d --no-build
```

Bốn dịch vụ dùng chung một image; `up --build` dựng song song cả bốn và trên Docker Desktop
29.8 từng lỗi `rpc error ... EOF` (03/12/2026), nên dựng một lần qua `migrate`.

Không mở cổng 8000 hoặc 8501 ra Internet. `API_TOKEN` chỉ bảo vệ API (cổng 8000); giao diện
(cổng 8501) tự gửi token nên ai mở được giao diện là dùng được API. Muốn chia sẻ trong mạng nội bộ,
đặt `API_TOKEN` và đặt giao diện sau reverse proxy có đăng nhập. Image Docker dựng từ repo chứa
PDF tiêu chuẩn: không đẩy image lên registry công khai.

Mở **[giao diện](http://localhost:8501)** → bấm **Tạo một lượt demo** → đợi vài giây
→ chọn **Kết quả & báo cáo**, bấm **Làm mới dữ liệu**. Có thể tải JSON, CSV hoặc HTML;
mở HTML trong trình duyệt để in/lưu PDF. [Swagger API](http://localhost:8000/docs).

Mặc định là **DEMO (dữ liệu mô phỏng)**, không quét mạng, dữ liệu được gắn nhãn minh họa.
Để quét thật (**LIVE (đo trực tiếp)**), tạo `.env` từ `.env.example`, đổi `SCAN_MODE=live`, rồi:

```powershell
docker compose up -d --force-recreate api worker
```

Vào **Quét tên miền** → thêm tên miền bạn được phép kiểm tra → tạo tác vụ → xem kết quả.
Live dùng Python/OpenSSL để đo TLS, chứng chỉ, ALPN và header HTTPS. Không tự chạy
hàng nghìn tên miền. IP private/loopback/link-local bị chặn; không theo redirect. Xem thêm [hướng dẫn Docker](docs/DOCKER.md).

```powershell
docker compose logs -f worker
docker compose down
```

Dừng dịch vụ vẫn giữ dữ liệu PostgreSQL trong volume. Không dùng `down -v` nếu cần
giữ dữ liệu. API và giao diện chỉ được mở trên localhost; bản thử chưa có đăng nhập.
Mật khẩu mặc định chỉ để demo cục bộ. Nếu đổi mật khẩu sau khi volume đã được tạo,
phải đổi role PostgreSQL tương ứng; biến môi trường không tự đổi mật khẩu trong volume cũ.
Docker Compose đã được build và chạy kiểm chứng cục bộ trên Docker Desktop (PostgreSQL, API,
worker và dashboard đều healthy và đã quét live trong container; xem [hướng dẫn Docker](docs/DOCKER.md)
và [kết quả kiểm chứng](docs/VALIDATION.md)).

## Phạm vi

1. Quản lý tên miền và nhập danh sách.
2. Thu thập TLS/HTTPS bằng scanner native Python/OpenSSL; mở rộng adapter zgrab2/httpx sau.
3. Rule Engine có kết quả xác định, bằng chứng và nguồn quy tắc.
4. Đánh giá rủi ro và đối chiếu baseline.
5. Dashboard Streamlit 6 trang (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ`, `Cập nhật`) qua REST API FastAPI.
6. Báo cáo HTML/CSV/JSON kèm gợi ý cấu hình Nginx/Apache theo từng quy tắc (`reports/remediation.py`) và mẫu cấu hình tham khảo.

Đề cương nêu 6.456 tên miền; lượt quét baseline có 6.599 bản ghi. Bản công khai không kèm dữ liệu theo từng tên miền; tự quét lại rồi nhập qua CLI `backend/import_legacy.py`.

## Công nghệ dự kiến

Backend: Python 3.11+, FastAPI, SQLAlchemy 2, PostgreSQL + psycopg 3.
Phụ thuộc trong `pyproject.toml`; phiên bản đã kiểm thử trong `requirements.lock`.
Giao diện Streamlit, scanner native và Docker Compose đã có trong bản thử.

## Cấu trúc

- backend/: API và mô hình dữ liệu
- scanner/: adapter công cụ và chuẩn hóa quan sát
  - `native.py`: bắt tay chính bằng Python `ssl`, phiên bản/cipher, HTTP/HSTS
  - `cert_fields.py`: đọc trường chứng thư (khóa, EKU, SAN, AIA, SCT, thuật toán ký) bằng `cryptography`
  - `openssl_probe.py`: gọi `openssl s_client` (không qua shell) lấy nhóm khóa, signature scheme,
    ETM/EMS, renegotiation, OCSP stapling, chuỗi chứng thư và thử nối lại phiên TLS 1.3 (`-sess_out`/`-sess_in -early_data` gửi `HEAD`) để đo 0-RTT và chế độ PSK
  - `hello_probe.py`: gửi ClientHello tự dựng để kiểm SSLv2/v3, 3DES, NULL/anon, EC, nén,
    heartbeat, truncated HMAC, raw public key, TLS_FALLBACK_SCSV; chỉ đọc gói trả lời đầu tiên
  - Không dùng sslyze vì giấy phép AGPL-3.0; 0-RTT (early data) và chế độ PSK nay đã được đo qua phép thử nối lại phiên TLS 1.3 trong `openssl_probe.py` (giữ `unknown` khi máy chủ không nối lại phiên hoặc không đọc được).
- rules/: quy tắc và nguồn đối chiếu
- dashboard/: giao diện Streamlit 6 trang (gồm `Thống kê`, `Thuật ngữ` và `Cập nhật`)
- reports/: logic xuất báo cáo, gợi ý cấu hình theo từng quy tắc (`remediation.py`) và mẫu Nginx/Apache
- tests/: kiểm thử dữ liệu, luật và tích hợp
- data/: hướng dẫn dữ liệu
- docs/: thiết kế, kế hoạch, kiểm chứng, hướng dẫn Docker, slide và sổ tay phản biện

## Bắt đầu

Đọc [hướng dẫn Docker](docs/DOCKER.md), [kế hoạch](docs/PLAN.md), [kiến trúc/API/ERD](docs/ARCHITECTURE.md) và
[kết quả kiểm tra](docs/IMPLEMENTATION.md). Các issue dành cho một người thực hiện tuần tự.

### Cài đặt (PowerShell, tại thư mục kho)

```powershell
py -3 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.lock
.venv/Scripts/python.exe -m standards.fetch_sources
.venv/Scripts/python.exe -m pip install --no-deps -e .
Copy-Item .env.example .env
```

Nếu lệnh `py` chưa có, thay bằng đường dẫn Python 3.11+ trên máy.
File `.env` không đưa lên Git. Đổi tài khoản/mật khẩu theo PostgreSQL cục bộ.

### PostgreSQL

Cần PostgreSQL đang chạy; tạo role/database riêng bằng tài khoản quản trị cục bộ
(ví dụ chạy trong psql, chỉ một lần; đổi mật khẩu mẫu trước khi dùng):

```sql
CREATE ROLE tls LOGIN PASSWORD 'tls';
CREATE DATABASE tls_vn OWNER tls;
```

`DATABASE_URL` trong `.env.example` dùng database này. Có thể ghi đè bằng biến
môi trường `DATABASE_URL`; biến môi trường ưu tiên hơn `.env`.

```powershell
.venv/Scripts/python.exe -m backend.database init
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Mở hai terminal khác, cùng thư mục và cấu hình DATABASE_URL, chạy:

```powershell
.venv/Scripts/python.exe -m backend.worker
```

```powershell
.venv/Scripts/python.exe -m streamlit run dashboard/app.py --server.address 127.0.0.1
```

Mặc định worker dùng demo. Để live, đặt SCAN_MODE=live cho cả API và worker trước khi
khởi động. API không chờ quét trong request; worker nhận và xử lý tác vụ riêng.

Mở [Swagger UI](http://127.0.0.1:8000/docs), [OpenAPI](http://127.0.0.1:8000/openapi.json),
[readiness](http://127.0.0.1:8000/ready). Chỉ dùng cục bộ: MVP chưa có xác thực.
Khởi tạo schema không tự chạy lúc mở API; `/ready` trả 503 nếu chưa khởi tạo.
`init` không nâng cấp schema cũ; xem giới hạn migration trong tài liệu kiến trúc.

### Thử luồng API

```powershell
$api = 'http://127.0.0.1:8000/api/v1'
$domain = Invoke-RestMethod "$api/domains" -Method Post -ContentType 'application/json' -Body '{"name":"Example.VN.","source":"manual"}'
Invoke-RestMethod "$api/domains/import" -Method Post -ContentType 'application/json' -Body '{"domains":["example.vn","example.org","127.0.0.1"]}'
$body = @{ domain_id = $domain.id; config = @{ port = 443; timeout_seconds = 30 } } | ConvertTo-Json
$job = Invoke-RestMethod "$api/scan-jobs" -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "$api/scan-jobs/$($job.id)"
Invoke-RestMethod "$api/scan-jobs/$($job.id)/events"
```

Chạy lại thêm cùng domain trả 409; dùng GET `/domains` để lấy bản đã tồn tại.
Import nhận JSON tối đa 1000 tên miền và trả `created`, `duplicates`, `rejected`.
Khi worker đang chạy, không PATCH trạng thái thủ công. Nếu dừng worker và muốn thử
lịch sử lỗi bằng dữ liệu tổng hợp trong Swagger: PATCH status lần lượt
`running` với expected_revision=1, rồi `failed` với expected_revision=2 và
`error={"code":"timeout","message":"Synthetic timeout"}`. Thao tác này chỉ
kiểm tra lưu trạng thái, không tạo kết quả quét. Quét lại tạo job mới.

### Kế thừa dữ liệu từ kho cũ

Xem hướng dẫn nhập `tls_dict.json`, `httpx.json`, `custom_dict.json` trong
[PROTOTYPE.md](docs/PROTOTYPE.md). Dữ liệu được gắn baseline lịch sử, không coi là
lượt quét live mới. Đề cương nêu 6.456 tên miền; lượt quét baseline có 6.599 bản ghi. Bản công khai
không kèm các tệp này; muốn nhập phải tự quét lại.

### Kiểm thử

```powershell
.venv/Scripts/python.exe -m pytest -q
```

Mặc định dùng SQLite tạm, không cần PostgreSQL. Để kiểm tra PostgreSQL, tạo database
**riêng, rỗng, dùng bỏ** (ví dụ tls_vn_test), rồi:

```powershell
$env:TEST_DATABASE_URL = 'postgresql+psycopg://tls:tls@localhost:5432/tls_vn_test'
.venv/Scripts/python.exe -m pytest -q
Remove-Item Env:TEST_DATABASE_URL
```

Bộ test tạo/xóa các bảng của ứng dụng trong TEST_DATABASE_URL sau mỗi test;
không trỏ biến này vào database có dữ liệu cần giữ. Có thể thử nhanh API bằng SQLite:
`$env:DATABASE_URL = 'sqlite:///./local.db'`, rồi chạy init/uvicorn như trên.

## Nguyên tắc đánh giá

- Tách dữ liệu thô, dữ liệu chuẩn hóa và kết luận.
- Không suy ra toàn bộ phiên bản/cipher được hỗ trợ từ một handshake.
- Thiếu dữ liệu là unknown, không tự động là đạt hoặc lỗi cấu hình.
- Ghi phiên bản bộ luật và tài liệu nguồn; chỉ gắn kết luận NIST/BSI sau khi đối chiếu tài liệu gốc.
- Điểm rủi ro là mô hình của đồ án và phải được giải thích riêng.
- Quét CDN phản ánh endpoint quan sát được; không mặc định mô tả origin.
- HSTS/ALPN có cơ sở quy tắc riêng và không tự động được gắn là yêu cầu của mọi tiêu chuẩn.

## Quy trình cá nhân

Mỗi việc dùng nhánh feature/<ten-viec>, commit theo đầu việc, kiểm tra rồi hợp nhất main. Giữ main ở trạng thái đã kiểm chứng khi ứng dụng bắt đầu chạy được.

## Sử dụng đúng mục đích

Chỉ quét tên miền bạn quản lý hoặc được chủ hệ thống cho phép. Công cụ chỉ bắt tay TLS và
đọc header HTTPS như một trình duyệt, không khai thác lỗ hổng. Dù vậy, quét hàng loạt
hệ thống của người khác khi chưa được phép vẫn có thể vi phạm pháp luật Việt Nam, ví dụ
Bộ luật Hình sự 2015 (Điều 285, Điều 289) và Luật An ninh mạng. Người chạy công cụ tự chịu
trách nhiệm. Không công bố danh sách tên miền yếu kèm tên chủ sở hữu khi chưa báo cho họ.
Mục này không phải tư vấn pháp lý.

## Giấy phép

Mã nguồn theo [Apache License 2.0](LICENSE); xem [NOTICE](NOTICE). Tài liệu NIST SP 800-52r2
và BSI TR-02102-2 thuộc nhà xuất bản, không nằm trong giấy phép này. Lệnh
`python -m standards.fetch_sources` tải chúng từ trang gốc và kiểm SHA-256; Docker build và
CI tự chạy lệnh này.
