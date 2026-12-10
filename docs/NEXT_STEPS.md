# Danh sách tiếp tục khi bổ sung code

Ghi ngày 17/10/2026. Theo yêu cầu hiện tại: lập danh sách trước, đợi bổ sung mã
nguồn rồi rà soát và điều chỉnh. Chưa triển khai thêm scanner ở phiên này.

**Cập nhật (05/12/2026):** đã hợp nhất hai kho trên nhánh `merge/one-repo`, triển khai bản thử v0.2 đầy đủ luồng và kiểm chứng cục bộ. Trạng thái chi tiết nằm trong [PROTOTYPE.md](PROTOTYPE.md) và [VALIDATION.md](VALIDATION.md). Danh sách dưới đây ghi nhận các mục đã hoàn thành kèm tệp đối chiếu và giữ nguyên các mục còn mở kèm lý do.

## 1. Hai kho đang có

| Kho | Phần đang có | Cách sử dụng dự kiến |
| --- | --- | --- |
| tls-vn-security | Tài liệu thiết kế và backend FastAPI vừa viết cục bộ: tên miền, import, tác vụ, lịch sử trạng thái | Làm nền cho hệ thống ứng dụng, điều chỉnh sau khi đọc code bổ sung |
| [tls-vn-assessment](https://github.com/kurunetwork/tls-vn-assessment) | Script quét và gộp dữ liệu, danh sách tên miền, một số dữ liệu JSON | Kế thừa phần phù hợp sau khi kiểm tra; dữ liệu cũ dùng đối chiếu riêng |

Phần FastAPI chưa commit/push. Không coi mọi chức năng là đã hoàn thiện chỉ vì có
script hoặc dữ liệu; cần chạy kiểm chứng sau khi xác nhận môi trường và công cụ.

## 2. Code và thông tin bổ sung bữa sau

- [x] Bổ sung code mới nhất hoặc chỉ rõ nhánh/thư mục cần dùng. *(Đã gộp vào `legacy/` trên nhánh `merge/one-repo`; xem [legacy/README.md](../legacy/README.md)).*
- [ ] Bổ sung nguồn/cách cài `tls_checker` nếu có: script hiện gọi công cụ này nhưng
  cây mã đã xem chưa có mã nguồn của nó. *(Còn mở: đã ghi nhận nguồn ứng viên và Dockerfile trong [legacy/collector/README.md](../legacy/collector/README.md) và `legacy/collector/Dockerfile`, nhưng chưa xác minh phiên bản nhị phân lịch sử và chưa hoàn tất build/acceptance collector lab; hệ thống hiện dùng scanner native trong `scanner/`).*
- [x] Cho biết môi trường đã chạy thành công: Linux/WSL/Docker, phiên bản công cụ,
  lệnh chạy và cấu hình cần thiết. Không đưa mật khẩu/token vào kho. *(Xem `requirements.lock`, `Dockerfile`, `compose.yaml`, [DOCKER.md](DOCKER.md) và [VALIDATION.md](VALIDATION.md)).*
- [x] Nếu có, bổ sung vài mẫu đầu ra thành công, timeout và lỗi để kiểm thử offline. *(Đã có fixture tại `tests/fixtures/` và `standards/fixtures.json`).*
- [x] Nếu có báo cáo/kết quả cũ, ghi ngày quét, nguồn danh sách và cách tạo kết quả. *(Đã ghi nguồn Tranco ZWLZG, ngày quét 05/04/2026 và cách chạy trong [legacy/README.md](../legacy/README.md) cùng dữ liệu mẫu tại `legacy/data/tls_dict.json`).*

## 3. Thứ tự công việc sau khi nhận code

### Bước 1 — Đọc và phân loại

- [x] Đối chiếu code bổ sung với hai kho, ghi rõ phần giữ lại, sửa và còn thiếu. *(Xem [legacy/README.md](../legacy/README.md), [PROTOTYPE.md](PROTOTYPE.md) và [ADAPTER_EVIDENCE.md](../standards/ADAPTER_EVIDENCE.md)).*
- [x] Kiểm tra đường dẫn file, đầu vào/đầu ra và phụ thuộc của toàn bộ pipeline. *(Xem [README.md](../README.md) và `pyproject.toml` / `requirements.lock`).*
- [x] Chốt cấu trúc dự án sau khi rà soát; cập nhật thiết kế nếu code thực tế yêu cầu. *(Xem [ARCHITECTURE.md](ARCHITECTURE.md) và [THIET-KE.md](THIET-KE.md)).*
- [x] Giữ bản hiện tại để đối chiếu trước khi thay hoặc gộp code. *(Pipeline cũ được giữ nguyên trong `legacy/`).*

### Bước 2 — Kế thừa công cụ quét (Issue #3)

| Script cũ | Phần có thể kế thừa | Cần kiểm tra/sửa |
| --- | --- | --- |
| 01_filter_vn.sh | Lọc danh sách .vn | Định dạng CSV, chuẩn hóa và loại trùng; thống nhất thư mục dữ liệu |
| 02_zgrab_tls.sh | Thu thập TLS, cipher và thông tin chứng chỉ | Phiên bản/khả năng công cụ; negotiated khác supported; chứng chỉ parse được chưa chứng minh hợp lệ |
| 03_httpx_layer7.sh | HTTP, header, thông tin hạ tầng/CDN | Bỏ đường dẫn cố định ~/go/bin/httpx; giữ lỗi; xác định endpoint khi redirect |
| 04_custom_openssl_curl.sh | Thu thập ALPN qua tls_checker | Xác định công cụ thực chạy, phiên bản và định dạng đầu ra; giữ raw để truy vết |
| 05_final_merge.sh | Gộp dữ liệu và thống kê CSV | Không tự gộp www với tên miền gốc; thiếu dữ liệu phải unknown; phân biệt dữ liệu thiếu và kết quả NO |
| run_all.sh | Thứ tự các bước | Dừng/báo lỗi đúng; trạng thái theo tác vụ; không chạy quét lớn ngay |

- [x] Viết lớp nối công cụ quét với backend, nhận domain/config từ job. *(Đã triển khai bằng scanner native Python/OpenSSL qua `scanner/native.py` và `backend/worker.py`; adapter CLI cho `zgrab2`/`httpx`/`tls_checker` chưa dùng trực tiếp trong luồng chính).*
- [x] Lưu raw, normalized, tool_version, timestamps và lỗi riêng. *(Xem `scanner/native.py`, `backend/models.py` và `backend/results.py`).*
- [x] Có giới hạn đồng thời, timeout, kiểm tra đích trước mỗi kết nối. *(Kiểm tra IP public trước mỗi kết nối và timeout theo deadline trong `scanner/native.py` + `scanner/hello_probe.py` + `scanner/openssl_probe.py`; lease worker trong `backend/worker.py`).*
- [x] Nhận job nguyên tử; xử lý tác vụ gián đoạn, tránh chạy trùng. *(Khóa lạc quan theo `revision` và thu hồi lease hết hạn trong `backend/worker.py`, đã benchmark nhiều worker tại [VALIDATION.md](VALIDATION.md)).*
- [x] Kiểm tra fixture offline trước, sau đó mới thử ít tên miền được phép quét. *(Xem `tests/test_hello_probe.py`, `tests/test_openssl_probe.py`, `tests/test_lab_server.py` và kết quả đối chiếu SSL Labs 38/40 tên miền trong [VALIDATION.md](VALIDATION.md); chưa chạy quét live quy mô lớn).*

### Bước 3 — Nối với phần backend (Issue #2/#3)

- [ ] Rà soát lại schema theo đầu ra thật; nếu cần đổi bảng, viết migration để giữ dữ liệu. *(Còn mở: `backend/database.py` hiện mới khởi tạo bảng idempotent, chưa có công cụ migration theo phiên bản như Alembic để nâng cấp bảng cũ).*
- [x] Hoàn thiện luồng: nhập tên miền → tạo job → worker quét → lưu kết quả. *(Xem `backend/main.py`, `backend/worker.py` và `scripts/smoke.py`).*
- [x] Bổ sung API xem kết quả, lỗi, bằng chứng và lịch sử quét theo domain/job. *(Xem các endpoint `/api/v1/assessments`, `/api/v1/scan-jobs/{job_id}/events`, `/results`, `/report` trong `backend/main.py` và `backend/results.py`).*
- [x] Nhập dữ liệu cũ bằng luồng riêng, có nguồn/ngày/checksum; không ghi thành lượt quét mới. *(Xem `backend/import_legacy.py` với chế độ `baseline` và [PROTOTYPE.md](PROTOTYPE.md)).*
- [x] Kiểm thử luồng thành công, timeout, công cụ lỗi và thiếu trường dữ liệu. *(Xem `tests/test_api.py`, `tests/test_prototype.py` và [VALIDATION.md](VALIDATION.md)).*

### Bước 4 — Đánh giá NIST/BSI (Issue #4)

- [x] Đọc tài liệu gốc, chốt phiên bản/mục áp dụng cho từng luật. *(Đã trích từ PDF gốc vào `standards/nist-2019.json` và `standards/bsi-2026.json` bởi 4 AI độc lập; còn thiếu bước chuyên gia độc lập duyệt lại, xem [standards/README.md](../standards/README.md)).*
- [x] Mỗi finding có pass/fail/unknown/not_applicable, bằng chứng và khuyến nghị. *(Xem `standards/evaluate.py`, `rules/engine.py` và `reports/remediation.py`).*
- [x] Không suy việc tắt TLS 1.0/1.1 từ một handshake TLS 1.3. *(Thử riêng từng phiên bản và chỉ ghi `false` khi có cảnh báo từ chối rõ ràng từ cùng IP trong `scanner/native.py`, kèm quy tắc tách phạm vi trong `tests/test_scoped_rules.py`).*
- [x] HSTS/ALPN có nguồn và phạm vi đánh giá riêng. *(Xem `RFC` và `PROJECT` trong `rules/engine.py`; `rfc6797.hsts` tách nhãn `RFC 6797`, chứng chỉ/ALPN gắn `Quy tắc đồ án`).*
- [x] Tách điểm rủi ro của đồ án khỏi kết luận tuân thủ tiêu chuẩn. *(Xem `risk_model_version` và `full_compliance="not_assessed"` trong `rules/engine.py` và `backend/results.py`).*

### Bước 5 — Giao diện và báo cáo (Issue #5)

- [x] Streamlit: nhập/import tên miền, tạo quét và theo dõi trạng thái. *(Xem `dashboard/app.py` trang `Quét tên miền` và `tests/test_dashboard.py`).*
- [x] Danh sách kết quả, bộ lọc, chi tiết bằng chứng và lỗi/unknown. *(Xem `dashboard/app.py` trang `Kết quả & báo cáo` và `dashboard/view.py`).*
- [x] Xuất báo cáo ghi ngày quét, phiên bản bộ luật và giới hạn CDN/endpoint. *(Xem `reports/export.py` và `tests/test_exports.py`).*
- [x] Docker Compose và hướng dẫn chạy thống nhất. *(Xem `Dockerfile`, `compose.yaml`, [DOCKER.md](DOCKER.md) và mục Docker trong [VALIDATION.md](VALIDATION.md)).*

### Bước 6 — Kiểm chứng và cập nhật kho (Issue #6)

- [ ] Chạy kiểm thử, demo luồng đầy đủ; đo độ đúng và hiệu năng theo quy mô tăng dần. *(Còn mở một phần: đã xong 362 ca pytest SQLite+PostgreSQL, đối chiếu SSL Labs 38/40, Apache/Nginx lab và benchmark giả lập 8 worker trong [VALIDATION.md](VALIDATION.md), nhưng quét live quy mô lớn 6.599 tên miền cần người dùng quyết định và chưa đo tải mạng nhiều worker thật).*
- [ ] Cập nhật README, PLAN và trạng thái issue theo kết quả đã kiểm chứng. *(Còn mở: tài liệu nội bộ đã cập nhật theo kết quả kiểm chứng, nhưng các issue #1–#6 trên GitHub chưa được cập nhật/đóng).*
- [ ] Đưa thay đổi lên GitHub theo quy trình của dự án khi thực hiện bước bàn giao. *(Còn mở: mã mới chỉ ở nhánh cục bộ `merge/one-repo`, chưa push lên GitHub và chưa triển khai công khai có xác thực/phân quyền).*

## 4. Điểm bắt đầu phiên sau

Đọc file này và code vừa bổ sung trước. Ưu tiên hoàn thành một luồng nhỏ có thể
chạy và xem kết quả: **một tên miền → quét → lưu → xem kết quả**. Sau khi luồng đó
được kiểm chứng mới mở rộng số lượng tên miền và tính năng.

Danh sách này là kế hoạch có thể điều chỉnh; không phải yêu cầu viết lại toàn bộ
hoặc xác nhận pipeline cũ đã chạy được trong môi trường hiện tại.
