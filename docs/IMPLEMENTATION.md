# Kết quả Issue #1 và #2

Đây là ghi nhận mốc backend v0.1. Sau mốc này đã có prototype v0.2 đầy đủ luồng;
xem [PROTOTYPE.md](PROTOTYPE.md) để đọc trạng thái hiện tại.

Ngày kiểm tra: 17/10/2026 (Asia/Saigon). Nhánh cục bộ: feature/backend-data-api.

## Đầu ra

- #1: ARCHITECTURE.md có use case, giới hạn MVP, ERD, quan hệ/ràng buộc,
  quyết định hàng đợi CSDL, vòng đời job và đặc tả endpoint. Mẫu JSON tổng hợp
  có thành công, timeout, thiếu dữ liệu và finding unknown; tách negotiated/supported.
- #2: backend FastAPI + SQLAlchemy + PostgreSQL, khởi tạo schema có chủ đích,
  import JSON tối đa 1000 tên miền, chuẩn hóa IDNA/UTS46, UNIQUE chống trùng,
  phân trang, tạo/lọc/xem job, chuyển trạng thái có revision, lịch sử lỗi và timestamp UTC.
- Hướng dẫn PostgreSQL/SQLite trong README, cấu hình .env.example, phụ thuộc
  chính trong pyproject.toml và toàn bộ phiên bản môi trường thử trong requirements.lock.
- CI khai báo chạy cùng bộ test trên SQLite và PostgreSQL; chưa có lần chạy GitHub
  Actions được xác nhận vì thay đổi chưa push.

## Kết quả kiểm tra

Môi trường: Windows, Python 3.12.14, FastAPI 0.143.3, SQLAlchemy 2.0.54,
psycopg 3.3.6, PostgreSQL 18.6. PostgreSQL thử nghiệm riêng trên localhost;
không dùng CSDL có sẵn của người dùng.

| Kiểm tra | Kết quả |
| --- | --- |
| pytest trên SQLite tạm | 21 passed |
| Cùng bộ pytest trên PostgreSQL thật | 21 passed |
| Lệnh init schema PostgreSQL, chạy hai lần | Thành công |
| Uvicorn + HTTP thật: readiness, thêm domain, tạo job, đọc OpenAPI | 200/201, job queued revision 1 |
| git diff --check | Đạt |

Bộ test bao gồm input sai/trùng/IDN/dấu chấm cuối, import hỗn hợp, giới hạn nhập,
404/409/422, phân trang/lọc, job completed/failed, lỗi tiền kiểm, lịch sử timeout,
revision cũ và cập nhật cạnh tranh, dữ liệu còn sau khi tạo lại ứng dụng, readiness
khi chưa có schema, round-trip lưu fixture observation/evaluation/finding unknown,
ràng buộc duy nhất trên evaluation. Dữ liệu thử đều tổng hợp, không quét mạng.

Có một cảnh báo deprecation từ Starlette TestClient khi dùng httpx 0.28.1;
không ảnh hưởng kết quả. Khi nâng bộ phụ thuộc tiếp theo cần chuyển test client
theo hướng dẫn Starlette hoặc chọn bộ phiên bản tương thích đã kiểm tra lại.

## Giới hạn và việc tiếp theo

- Chưa có scanner/worker (#3), đánh giá NIST/BSI/rủi ro (#4), dashboard/báo cáo (#5).
  Không có kết quả quét thật hoặc tuyên bố tuân thủ. Bảng result/evaluation/finding
  mới là hợp đồng lưu trữ; chưa có API ghi/đọc kết quả cho dashboard.
- Job queued được lưu bền vững nhưng chưa tự chạy. Endpoint PATCH status phục vụ
  nội bộ/thử nghiệm; chưa kiểm chứng cơ chế worker nhận/phục hồi job hay SSRF.
- Chưa có xác thực, scheduler, CSV upload, retry/lease và migration nâng cấp schema.
  Chỉ khởi chạy API trên localhost. init chỉ tạo bảng ban đầu, không cập nhật bảng cũ.
- Chưa nhập baseline 6.456 tên miền; chưa xác nhận ngưỡng tiêu chuẩn từ tài liệu gốc.
- Thay đổi chưa commit/push; Issue #1/#2 vẫn mở trên GitHub. Khi đưa mã lên kho,
  đính kèm quyết định trong ARCHITECTURE.md và kết quả kiểm tra này trước khi đóng issue.

Ưu tiên tiếp theo là #3: xác minh phiên bản/capability zgrab2 và httpx CLI,
thiết kế adapter theo fixture, kiểm tra đích mỗi kết nối, giới hạn tài nguyên,
nhận job nguyên tử và phục hồi tác vụ gián đoạn. `httpx` trong dependencies hiện là
thư viện Python dùng cho test HTTP, không phải scanner CLI ProjectDiscovery httpx.
