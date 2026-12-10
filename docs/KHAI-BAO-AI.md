# Phụ lục: Khai báo sử dụng trí tuệ nhân tạo (AI)

Đồ án có sử dụng trợ lý AI. Khai báo này ghi rõ công cụ, phạm vi sử dụng và cách sinh viên kiểm chứng, theo tinh
thần "AI là công cụ hỗ trợ, người làm chịu trách nhiệm cuối cùng về nội dung".

> Sinh viên đọc lại, chỉnh cho đúng với thực tế làm việc của mình và ký xác nhận trước khi đưa vào quyển đồ án.

## 1. Công cụ đã dùng

| Công cụ | Mô hình | Dùng vào việc gì |
|---|---|---|
| Claude Code (Anthropic) | Claude Opus 5.5 | Trợ lý chính: viết và sửa mã theo yêu cầu, chạy kiểm thử, soạn tài liệu, điều phối các agent phụ |
| Codex CLI (OpenAI) | gpt-6.2-sol (mặc định của công cụ) | Rà soát mã và tài liệu độc lập; kiểm việc gán tấn công → quy tắc |
| Antigravity (Google Gemini) | theo cấu hình công cụ | Rà soát, làm lại giao diện, trích xuất quy tắc lượt độc lập |
| OpenCode | mô hình miễn phí khả dụng | Rà soát nhỏ, trích xuất quy tắc lượt độc lập |

## 2. Phạm vi sử dụng

| Phần đồ án | AI hỗ trợ | Sinh viên quyết định / kiểm chứng |
|---|---|---|
| Đề tài, đề cương, phạm vi | Không | Chọn đề tài, tiêu chuẩn NIST SP 800-52r2 và BSI TR-02102-2, phạm vi `.vn` |
| Bộ quy tắc (`standards/`) | Trích xuất quy tắc từ PDF tiêu chuẩn, 4 lượt độc lập (`docs/research/extractions/`) | Đối soát câu trích theo mục/trang; duyệt trạng thái `source_checked`; giữ nhãn `draft` |
| Mã nguồn (máy quét, API, worker, giao diện) | Phần lớn mã được AI soạn theo yêu cầu từng bước | Đặt yêu cầu, duyệt thay đổi, chạy thử; chọn kiến trúc (FastAPI, PostgreSQL, Streamlit, Docker) |
| Kiểm thử | Soạn ca kiểm thử | Chạy bộ test trên SQLite và PostgreSQL; xem kết quả |
| Kiểm chứng | Hỗ trợ viết script đối chiếu | Quyết định đối chiếu với SSL Labs, openssl, phòng thử Apache/Nginx, quét lại 6.599 tên miền |
| Tài liệu, slide, phản biện | Soạn nháp, kiểm chứng nguồn (tác giả, năm, CVE, DOI) | Đọc, chỉnh sửa, chịu trách nhiệm nội dung trình bày |

## 3. Những gì không do AI tạo ra

- **Dữ liệu đo:** mọi số liệu quét là kết quả đo thật trên máy chủ (bản ghi gốc lưu trong cơ sở dữ liệu cùng thời
  điểm, IP, phép đo); không có số liệu do AI sinh ra.
- **Tài liệu tham khảo:** mỗi nguồn được kiểm tồn tại và đúng nội dung (DOI, trang gốc); nguồn không kiểm chứng được
  thì bị loại (xem `docs/RUI-RO-TAN-CONG.md` mục 6).
- **Dữ liệu riêng tư:** không gửi mật khẩu, khóa bí mật hay dữ liệu cá nhân cho công cụ AI; danh sách tên miền là
  thông tin công khai.

## 4. Lưu vết

- Lịch sử Git của kho mã (từ 05/04/2026) ghi từng thay đổi và lý do.
- Bảng so sánh các lượt trích xuất: `docs/research/extractions/`. Bản thô của từng lượt không công khai vì chứa trích dẫn BSI (xem README trong thư mục đó).
- Nhật ký làm việc với trợ lý AI được lưu cục bộ, có thể cung cấp khi hội đồng yêu cầu.

## 5. Xác nhận của sinh viên

Tôi xác nhận khai báo trên đúng với quá trình thực hiện đồ án và chịu trách nhiệm về toàn bộ nội dung.

Ngày ..... tháng ..... năm 20.....  Sinh viên (ký, ghi rõ họ tên)
