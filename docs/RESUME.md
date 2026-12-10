# Tiếp tục từ bản thử đã lưu

## Bản đang giữ

- Prototype v0.2 của TLS VN Security, nhánh `feature/backend-data-api`.
- Đã có API, worker, scanner native demo/live, quy tắc đánh giá tập con NIST/BSI,
  giao diện Streamlit, nhập baseline cũ và xuất báo cáo JSON/CSV/HTML.
- Có Dockerfile và compose.yaml. Chưa kiểm tra build/chạy Docker vì máy thực hiện chưa cài Docker.
- Kiểm thử cuối (05/12/2026): 423 bài đạt trên SQLite (Windows) và 423 bài đạt trên PostgreSQL (image Docker Linux).
- Mã được lưu bằng commit Git cục bộ trong lần bàn giao này; chưa push GitHub.
  Xem commit bằng `git log -1 --oneline`.
- Bản ZIP giữ riêng: `dist/tls-vn-security-prototype-v0.2-saved.zip`.

## Lần sau bắt đầu thế nào

1. Đọc README.md, docs/PROTOTYPE.md và docs/VALIDATION.md.
2. Đối chiếu code mới người dùng bổ sung từ kho tls-vn-assessment trước khi thay đổi.
3. Giữ bản thử này làm mốc so sánh; không cần viết lại toàn bộ.
4. Cài/mở Docker Desktop, chạy `docker compose build migrate` rồi `docker compose up -d --no-build` và kiểm tra demo.
5. Sau đó ưu tiên adapter zgrab2/httpx/tls_checker, rà soát bộ luật từ PDF gốc,
   nhập baseline có nguồn và thực nghiệm có đối chiếu độc lập.

## Dữ liệu và bản xem thử

ZIP/commit giữ mã nguồn, cấu hình và fixture; không chứa .env, mật khẩu thật,
môi trường Python, database runtime hoặc bộ baseline lớn.
Bản demo cục bộ dùng `.tmp/demo-preview.db`; nếu còn file này thì dữ liệu demo vẫn còn.
Preview tại localhost:8501 chỉ hoạt động khi các tiến trình còn chạy; có thể khởi động
lại bằng hướng dẫn README. Dừng preview trước khi chạy Compose để nhường cổng 8501:
`powershell -ExecutionPolicy Bypass -File scripts/stop-preview.ps1`.

## Câu nhắc để tiếp tục

“Tiếp tục TLS VN Security từ bản prototype v0.2 đã lưu. Đọc docs/RESUME.md trước,
đối chiếu code tôi bổ sung rồi chỉnh sửa tiếp.”
