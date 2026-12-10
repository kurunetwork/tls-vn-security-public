# Docker trong đồ án: hiểu nhanh để trả lời hội đồng

Tài liệu này giải thích Docker bằng lời đơn giản, dựa đúng vào hai tệp của dự án:
`Dockerfile` (cách đóng gói ứng dụng) và `compose.yaml` (cách chạy cả hệ thống).

## 1. Docker giải quyết vấn đề gì?

Không có Docker, muốn chạy công cụ trên máy khác phải tự cài đúng Python 3.12, OpenSSL,
PostgreSQL, hàng chục thư viện đúng phiên bản, rồi mở 4 cửa sổ dòng lệnh. Sai một phiên bản là
lỗi "máy em chạy được, máy thầy không chạy".

Docker đóng gói ứng dụng cùng mọi thứ nó cần vào một "hộp" chạy giống nhau trên mọi máy.
Chỉ cần cài Docker Desktop, rồi gõ **một lệnh** là cả hệ thống chạy, đúng như đề cương
("Docker Compose, khởi chạy bằng một lệnh").

## 2. Bốn khái niệm cần nhớ

| Khái niệm | Ví dụ đời thường | Trong đồ án |
|---|---|---|
| **Image** (ảnh) | Bản cài đặt đã đóng gói, giống file cài game | `tls-vn-security:prototype`, tạo từ `Dockerfile` |
| **Container** (thùng chứa) | Một lần mở chương trình từ bản cài đó | 4 container chạy từ cùng một image: api, worker, dashboard, migrate |
| **Volume** (ổ lưu) | Ổ cứng gắn ngoài, tắt máy không mất | `postgres_data`: giữ dữ liệu quét khi tắt hoặc tạo lại container |
| **Compose** | Kịch bản bật nhiều chương trình theo thứ tự | `compose.yaml` mô tả 5 dịch vụ và thứ tự khởi động |

Image là "khuôn", container là "bánh" đúc ra từ khuôn. Một khuôn đúc được nhiều bánh: vì thế
`--scale worker=4` tạo 4 worker từ cùng một image.

## 3. Dockerfile: image được tạo thế nào

Mỗi dòng trong `Dockerfile` là một bước:

1. `FROM python:3.12-slim`: lấy sẵn một hệ điều hành Linux gọn có Python 3.12 (và OpenSSL).
2. `apt-get install ca-certificates`: thêm danh sách CA gốc để kiểm tra chứng chỉ.
3. `pip install -r requirements.lock`: cài thư viện **đúng phiên bản đã chốt** (FastAPI,
   SQLAlchemy, Streamlit, cryptography...). Nhờ tệp khóa, lần build nào cũng giống nhau.
4. `COPY backend scanner rules standards engine reports dashboard`: chép mã nguồn vào image.
5. `useradd ... USER appuser`: chạy bằng tài khoản thường, **không dùng root**, để nếu có lỗi
   bảo mật thì kẻ tấn công cũng không có toàn quyền trong container.
6. `CMD ... uvicorn`: lệnh mặc định khi chạy (API); các dịch vụ khác ghi đè lệnh này.

Tệp `.dockerignore` loại `.env`, `.git`, dữ liệu, môi trường ảo khỏi image, nên mật khẩu và dữ
liệu riêng không bị đóng gói theo.

## 4. compose.yaml: 5 dịch vụ và thứ tự khởi động

```mermaid
flowchart LR
    db[(db<br/>PostgreSQL 18)] -->|sẵn sàng| migrate[migrate<br/>tạo bảng CSDL]
    migrate -->|chạy xong| api[api<br/>FastAPI :8000]
    api -->|khỏe| worker[worker<br/>quét TLS]
    api -->|khỏe| dashboard[dashboard<br/>Streamlit :8501]
    user((Người dùng)) -->|trình duyệt| dashboard
    dashboard -->|HTTP| api
    worker -->|đọc job, ghi kết quả| db
    api --> db
```

| Dịch vụ | Làm gì | Ghi chú |
|---|---|---|
| `db` | Cơ sở dữ liệu PostgreSQL lưu tên miền, job, kết quả, đánh giá | Dữ liệu nằm trong volume `postgres_data`; có `healthcheck` bằng `pg_isready` |
| `migrate` | Chạy một lần `python -m backend.database init` để tạo/cập nhật bảng | Chờ `db` khỏe; chạy xong thì tự dừng |
| `api` | FastAPI: nhận tên miền, tạo job, trả kết quả, báo cáo | Chờ `migrate` xong; chỉ mở cổng `127.0.0.1:8000` (máy khác không vào được) |
| `worker` | Lấy job trong CSDL, quét TLS, chạy bộ quy tắc, lưu kết quả | Chờ `api` khỏe; nhiều worker chạy song song an toàn nhờ khóa `revision` |
| `dashboard` | Giao diện Streamlit, gọi API qua địa chỉ nội bộ `http://api:8000` | Chỉ mở `127.0.0.1:8501` |

Ba ý hội đồng hay hỏi:

- **`depends_on` + `healthcheck`**: dịch vụ sau chỉ bật khi dịch vụ trước đã thật sự sẵn sàng
  (không chỉ "đã bật"). Ví dụ worker không chạy khi CSDL chưa có bảng.
- **Mạng nội bộ**: các container gọi nhau bằng tên dịch vụ (`db`, `api`), như danh bạ riêng.
  PostgreSQL không mở cổng ra ngoài máy.
- **`restart: unless-stopped`**: dịch vụ lỗi sẽ tự khởi động lại, trừ khi mình chủ động tắt.

Biến môi trường: `SCAN_MODE` (`demo` mặc định, `live` để quét thật) và `POSTGRES_PASSWORD` đọc
từ tệp `.env` (không đưa lên GitHub). Không có `.env` thì dùng giá trị demo.

## 5. Khởi tạo từ đầu trên máy mới

1. Cài Docker Desktop, mở nó và chờ biểu tượng cá voi báo "running".
2. Mở PowerShell tại thư mục dự án.
3. (Tùy chọn) tạo `.env` từ `.env.example`, đặt `SCAN_MODE=live` nếu muốn quét thật.
4. Build image (lần đầu tải Python và thư viện, mất vài phút):
   ```powershell
   docker compose build migrate
   ```
   Chỉ cần build một dịch vụ vì cả 4 dịch vụ ứng dụng dùng chung image `tls-vn-security:prototype`.
5. Bật cả hệ thống:
   ```powershell
   docker compose up -d --no-build
   ```
   `-d` nghĩa là chạy nền. Docker tự bật theo thứ tự db → migrate → api → worker, dashboard.
6. Mở http://localhost:8501 (giao diện) hoặc http://localhost:8000/docs (tài liệu API).

## 6. Lệnh hay dùng

| Việc | Lệnh |
|---|---|
| Xem trạng thái các dịch vụ | `docker compose ps` |
| Xem log worker đang quét | `docker compose logs -f worker` |
| Áp dụng mã mới sau khi sửa code | `docker compose build migrate` rồi `docker compose up -d --no-build --force-recreate api worker dashboard` |
| Chạy 4 worker song song | `docker compose up -d --scale worker=4` |
| Tắt hệ thống, **giữ** dữ liệu | `docker compose down` |
| Tắt và **xóa hết** dữ liệu | `docker compose down -v` (cẩn thận: mất toàn bộ kết quả quét) |

## 7. Lỗi thường gặp

- **"failed to connect to the docker API"**: Docker Desktop chưa chạy (hay gặp sau khi máy
  ngủ). Mở lại Docker Desktop, chờ vài chục giây, rồi `docker compose up -d --no-build`.
- **Trang 8501 không mở**: chạy `docker compose ps`, dịch vụ nào không "healthy" thì xem log
  bằng `docker compose logs <tên dịch vụ>`.
- **Sửa code mà giao diện không đổi**: container vẫn chạy image cũ; phải build lại (mục 6).

## 8. Câu hỏi hội đồng có thể đặt

**Vì sao dùng Docker?** Để hệ thống chạy giống nhau trên mọi máy và khởi động bằng một lệnh;
thư viện được khóa phiên bản nên kết quả tái lập được.

**Docker khác máy ảo thế nào?** Máy ảo giả lập cả một máy tính với hệ điều hành riêng (nặng,
vài GB). Container dùng chung nhân hệ điều hành với máy chủ, chỉ đóng gói ứng dụng và thư viện
(nhẹ, khởi động trong vài giây).

**Dữ liệu có mất khi tắt container không?** Không. PostgreSQL lưu trong volume
`postgres_data`; chỉ mất khi chạy `docker compose down -v`.

**Vì sao tách api, worker, dashboard thành dịch vụ riêng?** Mỗi phần một việc: quét chậm nằm ở
worker nên giao diện không bị treo; muốn quét nhanh hơn chỉ cần tăng số worker.

**Nhiều worker có quét trùng một job không?** Không. Mỗi job có cột `revision` (khóa lạc
quan): hai worker cùng giành một job thì worker đến sau bị từ chối. Benchmark 8 worker trên
PostgreSQL ghi 27 lần giành thất bại nhưng không có kết quả trùng (xem `VALIDATION.md`).

**Bảo mật của chính hệ thống?** Chạy bằng tài khoản không phải root; cổng chỉ mở cho
`127.0.0.1`; mật khẩu nằm trong `.env` không đưa vào image hay GitHub; bản thử chưa có đăng
nhập nên không được mở ra Internet.
