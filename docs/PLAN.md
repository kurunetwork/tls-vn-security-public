# Kế hoạch thực hiện

Mốc dự kiến theo đề cương, bắt đầu từ trạng thái chưa có mã nguồn ngày 16/10/2026. Đây là mục tiêu làm việc, không phải tiến độ đã hoàn thành.

| Hạn mục tiêu | Công việc | Điều kiện xong |
| --- | --- | --- |
| 18/10 | MVP, CSDL, schema quan sát | Có đặc tả API, ERD và mẫu JSON |
| 22/10 | Domain Management và Scanner | Một lượt quét có trạng thái và lưu được dữ liệu |
| 25/10 | Rule Engine và rủi ro | Có bằng chứng, phiên bản luật và kiểm thử |
| 01/11 | Dashboard | Tra cứu chi tiết và lọc kết quả |
| 08/11 | Báo cáo và Docker Compose | Khởi chạy và xuất được báo cáo mẫu |
| 15/11 | Thực nghiệm | Có số liệu độ đúng, lỗi và hiệu năng |
| 22/11 | Hoàn thiện hệ thống | Có bản demo tái lập |
| 29/11 | Báo cáo và bảo vệ | Hoàn thành thuyết minh, slide và hướng dẫn |

## Phiên làm việc đầu tiên

- [x] Chốt luồng nhập tên miền → quét → chuẩn hóa → đánh giá → lưu → hiển thị.
- [x] Vẽ ERD domains, scan_jobs, scan_results, evaluations, findings.
- [x] Định nghĩa mẫu JSON có status, error, timestamps, tool_version và evidence.
- [x] Liệt kê endpoint đầu tiên và tiêu chí nghiệm thu.
- [ ] Cập nhật issue số 1 với quyết định thiết kế. *(Còn mở: chưa push hoặc cập nhật/đóng issue trên GitHub; thiết kế hiện nằm trong [ARCHITECTURE.md](ARCHITECTURE.md) và [THIET-KE.md](THIET-KE.md)).*

## Kết quả triển khai cục bộ 17/10/2026

- #1: có thiết kế trong ARCHITECTURE.md và fixture quan sát cho success/timeout/partial.
- #2: có FastAPI, PostgreSQL, chuẩn hóa/import/loại trùng, job và lịch sử lỗi/trạng thái;
  cấu hình qua biến môi trường, README và CI. Đã kiểm thử trên SQLite và PostgreSQL 18.6.
- Chi tiết kiểm tra và giới hạn: [IMPLEMENTATION.md](IMPLEMENTATION.md).
- Chưa push thay đổi hoặc đóng/cập nhật issue trên GitHub. Các checkbox về cập nhật
  issue vẫn để mở; kết quả ở đây là trạng thái của mã cục bộ.
- #3–#6 chưa triển khai. Mốc 22/10 có cả Scanner nên chưa coi mốc đó hoàn thành.

## Giới hạn MVP

Theo yêu cầu mới: lập [danh sách tiếp tục](NEXT_STEPS.md) trước, đợi bổ sung code
từ tls-vn-assessment rồi rà soát phần kế thừa và điều chỉnh. Chưa viết thêm scanner.

**Yêu cầu tiếp theo đã mở lại triển khai:** có bản thử v0.2 trọn luồng và Docker Compose.
Xem [PROTOTYPE.md](PROTOTYPE.md). Các ghi nhận v0.1 bên trên là lịch sử; #3–#6 có
prototype nhưng chưa coi hoàn thành nghiệm thu/bộ nộp, chưa đóng issue GitHub.

Chưa làm tài khoản nhiều người, lịch quét định kỳ, thông báo hay triển khai public. Ưu tiên một luồng hoàn chỉnh với dữ liệu mẫu trước khi mở rộng. Không tự chạy tập quét lớn khi chưa kiểm chứng adapter và giới hạn tài nguyên.

## Trạng thái cập nhật (05/12/2026)

- [x] Backend API, CSDL, chuẩn hóa/import tên miền, job queue khóa `revision` và worker (`backend/main.py`, `backend/worker.py`, `backend/statistics.py`).
- [x] Scanner native Python/OpenSSL với kiểm tra IP public, probe phiên bản TLS, ClientHello thô, OCSP stapling và TLS 1.3 resumption (`scanner/native.py`, `scanner/cert_fields.py`, `scanner/hello_probe.py`, `scanner/openssl_probe.py`).
- [x] Bộ quy tắc NIST SP 800-52r2 (28 luật), BSI TR-02102-2 (24 luật) và 3 quy tắc đồ án/RFC 6797 tách ngoài phạm vi đo (`standards/nist-2019.json`, `standards/bsi-2026.json`, `rules/engine.py`).
- [x] Giao diện Streamlit 5 trang và xuất báo cáo JSON/HTML/CSV kèm gợi ý Nginx/Apache (`dashboard/app.py`, `dashboard/statistics.py`, `reports/export.py`, `reports/remediation.py`).
- [x] Đóng gói Docker Compose và kiểm chứng offline + SSL Labs 38/40 + lab Apache/Nginx (`Dockerfile`, `compose.yaml`, [DOCKER.md](DOCKER.md), [VALIDATION.md](VALIDATION.md)).
- [ ] Quét live quy mô lớn trên tập 6.599 tên miền baseline và đo hiệu năng mạng thật nhiều worker *(Còn mở: cần người dùng quyết định phạm vi/thời điểm chạy vì gửi nhiều kết nối tới máy chủ bên thứ ba).*
- [ ] Triển khai công khai (public) có xác thực/phân quyền, lịch quét định kỳ và hệ thống migration CSDL theo phiên bản *(Còn mở: chưa triển khai ngoài localhost; `backend/database.py` mới khởi tạo bảng idempotent).*
- [ ] Người duyệt độc lập rà soát bộ luật NIST/BSI và nghiệm thu collector lab cũ `zgrab2`/`httpx`/`tls_checker` *(Còn mở: bộ luật mới đối chiếu chéo 4 AI; collector lab trong `legacy/collector/README.md` chưa build/verify).*
- [ ] Đẩy nhánh `merge/one-repo` lên GitHub và cập nhật/đóng các issue #1–#6 *(Còn mở: thay đổi vẫn ở kho Git cục bộ).*

## Hoàn thành một công việc

Có đầu ra trong kho, kiểm tra phù hợp, hướng dẫn tái lập và cập nhật trạng thái issue. Không đánh dấu xong chỉ vì có thư mục hoặc giao diện mẫu.
