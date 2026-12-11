# Thiết kế hệ thống TLS VN Security

Tài liệu thiết kế chi tiết cho đồ án chuyên ngành **Phân tích, thiết kế và xây dựng hệ thống tự động đánh giá an toàn giao thức TLS/HTTPS cho không gian tên miền Việt Nam theo tiêu chuẩn NIST và BSI**.

Mọi mô tả dưới đây được đối chiếu trực tiếp từ mã nguồn thực tế trong kho dự án. Các điểm thay đổi hoặc chưa triển khai so với đề cương được tổng hợp minh bạch tại [Mục 8](#8-điểm-khác-so-với-đề-cương).

---

## 1. Kiến trúc tổng thể

![Kiến trúc hệ thống: nhánh quét live và nhánh baseline](kien-truc.svg)

Hệ thống được tổ chức theo kiến trúc tách lớp (Thu thập — Chuẩn hóa — Đánh giá — Lưu trữ — Trình bày/Báo cáo) và ánh xạ trực tiếp 6 module chức năng nêu trong đề cương vào các thành phần mã nguồn và API thực tế như sau:

| STT | Module theo đề cương | Thành phần mã nguồn thực tế | Endpoint REST API / CLI liên quan | Vai trò cụ thể |
|---|---|---|---|---|
| 1 | **Domain Management** (Quản lý tên miền) | `backend/schemas.py` (`host_from_url`, `normalize_domain`, `DomainCreate`, `DomainImport`), `backend/models.py` (`Domain`), `backend/main.py` | `POST /api/v1/domains`, `POST /api/v1/domains/import`, `GET /api/v1/domains`, `GET /api/v1/domains/{domain_id}` | Tách tên miền từ URL `http(s)`, chuẩn hóa IDNA/UTS-46, loại bỏ IP/localhost/cổng khác 80·443, chống trùng lặp theo `domains.name` và phân trang danh sách. |
| 2 | **TLS/HTTPS Scanner** (Lõi quét TLS/HTTPS) | `backend/worker.py` (`process_one`, `run_scan`, `reap_expired`), `scanner/cli.py`, `scanner/native.py`, `scanner/cert_fields.py`, `scanner/openssl_probe.py`, `scanner/hello_probe.py`, `scanner/demo.py` | `POST /api/v1/scan-jobs`, `GET /api/v1/scan-jobs`, `GET /api/v1/scan-jobs/{job_id}`, `GET /api/v1/scan-jobs/{job_id}/events`, `PATCH /api/v1/scan-jobs/{job_id}/status`, `GET /api/v1/scan-jobs/{job_id}/results` | Worker nhận tác vụ qua hàng đợi DB, gọi tiến trình con `scanner.cli` và lưu `ScanResult` trước khi chạy bộ đánh giá (lỗi đánh giá vẫn giữ được dữ liệu đo thô). Ở chế độ `live`, scanner phân giải DNS đúng một lần có timeout, chặn IP nội bộ (chống SSRF), ghim IP public của lần bắt tay đầu (ưu tiên IPv4) để mọi phép đo phụ dùng lại cùng IP với SNI/Host là tên miền, che giấu giá trị `Set-Cookie`/`Cookie`/`Authorization`/`Proxy-Authorization` trong header HTTP đã lưu, và thực hiện 4 lớp đo: Python `ssl`, `cryptography`, `openssl s_client` (phiên, đàm phán lại và nối lại phiên TLS 1.3), và gói `ClientHello` tự dựng. |
| 3 | **Security Rule Engine** (Lõi đánh giá quy tắc) | `rules/engine.py` (`evaluate`, `observation`, `pack_findings`, `hsts_status`, `OUT_OF_SCOPE_RULES`), `standards/evaluate.py` (`load_pack`, `evaluate`), `standards/nist-2019.json`, `standards/bsi-2026.json`, `engine/evaluate_standards.py` (`summarize`) | Chạy nội bộ trong `backend/worker.py` và `backend/import_legacy.py`; kiểm tra phiên bản qua `GET /api/v1/settings` | Bộ đánh giá thuần xác định, không gọi mạng; kiểm tra checksum SHA-256 của PDF chuẩn gốc; đối chiếu dữ liệu `normalized` với 56 quy tắc (28 NIST + 24 BSI + 3 đồ án/RFC 6797) tạo `Evaluation` và `Finding` kèm bằng chứng truy vết. |
| 4 | **Risk Assessment** (Đánh giá rủi ro & đối chiếu) | `rules/engine.py` (`RISK_MODEL_VERSION`, `PACK_WEIGHT`, tính `risk_score` theo `risk_group` và `coverage`), `backend/statistics.py` (`statistics_payload`, `risk_percentile`), `backend/import_legacy.py`, `backend/main.py` | `GET /api/v1/summary`, `GET /api/v1/statistics`, `GET /api/v1/statistics/percentile`, `GET /api/v1/assessments`; CLI `python -m backend.import_legacy` | Tính điểm phạt quan sát theo mô hình `project-weighted-v6` (chống phạt trùng theo mã nhóm yêu cầu, không có trần 100, quy đổi thành 6 mức rủi ro), tính tỷ lệ `coverage` trên 52 quy tắc trong phạm vi, thống kê tổng hợp theo đánh giá mới nhất của từng tên miền, tính phân vị rủi ro so với tập baseline (kèm lưu ý baseline chỉ đo một phần quy tắc), nhập dữ liệu lịch sử `mode="baseline"` từ `tls-vn-assessment` và cho phép lọc/truy vấn danh sách đánh giá. |
| 5 | **Web Dashboard** (Giao diện trực quan) | `dashboard/app.py`, `dashboard/statistics.py`, `dashboard/view.py`, `dashboard/labels.py`, `.streamlit/config.toml` | Giao tiếp REST tới `API_URL` (`http://api:8000` trong Docker / `http://127.0.0.1:8000` cục bộ) | Giao diện Streamlit tiếng Việt gồm **5 trang** có biểu tượng điều hướng (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ` — 33 thuật ngữ, tìm kiếm có/không dấu); banner hero chỉ hiển thị ở `Tổng quan`; dùng nhãn chế độ `LIVE (đo trực tiếp)`, `DEMO (dữ liệu mô phỏng)`, `Baseline (dữ liệu lịch sử)`; KPI `Đang xử lý`; theo dõi tiến độ tự động mỗi 5 giây; hiển thị biểu đồ Altair, bảng `Live vs Baseline 05/04/2026`, 4 KPI + `Mức rủi ro` kèm chú giải thang đo, phân vị so với baseline, 2 thẻ NIST/BSI (`TRANSITIONAL` màu hổ phách), khối `Cần xử lý trước` + `Xem cách sửa cho quy tắc`, 8 chủ đề và khối `Ngoài phạm vi đo`. |
| 6 | **Report & Recommendation** (Báo cáo & khuyến nghị) | `backend/results.py` (`job_report`, `result_payload`), `reports/export.py` (`html_report`, `csv_report`, `csv_assessments`, `safe_csv`), `reports/remediation.py` (`RULE_SNIPPETS`, `snippet_for`), `reports/templates/nginx.conf`, `reports/templates/apache.conf`, `dashboard/labels.py` (`RULE_ADVICE`) | `GET /api/v1/scan-jobs/{job_id}/report`, `GET /api/v1/assessments/export`, `GET /api/v1/templates/{server}` | Tạo báo cáo chi tiết một lượt quét (JSON, HTML có `Mức rủi ro` và gợi ý cấu hình từng quy tắc trong `Cần xử lý`, CSV 27 cột có thêm `nginx`/`apache`) và CSV tổng hợp nhiều đánh giá (chống CSV formula injection); cung cấp khuyến nghị khắc phục tiếng Việt, đoạn cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ cho từng quy tắc (`reports/remediation.py`) và 2 tệp mẫu cấu hình Nginx/Apache. |

### Sơ đồ thành phần và đóng gói Docker Compose

Theo `compose.yaml` và `Dockerfile`, toàn bộ ứng dụng Python được đóng gói trong một image chung (`tls-vn-security:prototype`, nền tảng `python:3.12-slim`, chạy dưới tài khoản không đặc quyền `appuser` UID 10001) và triển khai thành 5 dịch vụ Docker Compose:

```mermaid
flowchart TB
    User["Quản trị viên / Người kiểm tra (Trình duyệt)"] -->|"HTTP 127.0.0.1:8501"| Dash["dashboard (Streamlit - dashboard/app.py)"]
    Dash -->|"REST JSON /api/v1/* (API_URL=http://api:8000)"| Api["api (FastAPI + Uvicorn - backend/main.py, cổng 8000)"]
    Migrate["migrate (python -m backend.database init)"] -->|"Khởi tạo schema một lần"| Db[("db (PostgreSQL 18 + volume postgres_data)")]
    Api -->|"SQLAlchemy 2 + psycopg"| Db
    Worker["worker (python -m backend.worker, stop_grace_period: 150s)"] -->|"Nhận job qua khóa lạc quan & ghi kết quả"| Db
    Worker -->|"subprocess: python -m scanner.cli"| Scanner["TLS/HTTPS Scanner (native.py, cert_fields.py, openssl_probe.py, hello_probe.py, demo.py)"]
    Scanner -->|"TLS/HTTPS cổng 443 (chế độ live)"| Target["Máy chủ web đích (IP public đã ghim)"]
    Worker -->|"Đánh giá đồng bộ"| Engine["Security Rule Engine & Risk Model (rules/engine.py, standards/*.json)"]
    Api -->|"Sinh HTML/CSV/JSON & mẫu conf"| Reports["Report & Recommendation (reports/export.py, reports/remediation.py, reports/templates/*.conf)"]
    ImportCli["CLI Nhập dữ liệu lịch sử (backend/import_legacy.py)"] -->|"Chế độ baseline + chạy Engine"| Db
```

**Ghi chú về triển khai cục bộ và container:**
- Chỉ cổng `127.0.0.1:8501` (`dashboard`) và `127.0.0.1:8000` (`api`) được ánh xạ ra `localhost`; `db` và `worker` chỉ giao tiếp qua mạng nội bộ của Compose.
- `api` và `worker` phụ thuộc vào biến môi trường `DATABASE_URL` và `SCAN_MODE` (`demo` mặc định hoặc `live`).

---

## 2. Phân tích Use Case

Hệ thống xác định hai tác nhân chính:
1. **Quản trị viên / Người kiểm tra**: thao tác qua Web Dashboard (Streamlit), REST API hoặc CLI nhập dữ liệu lịch sử.
2. **Worker / Hệ thống**: tiến trình nền tự động (`backend/worker.py`) thu nhận tác vụ từ hàng đợi PostgreSQL, điều phối máy quét và bộ đánh giá quy tắc.

```mermaid
flowchart LR
    Admin["Quản trị viên / Người kiểm tra"]
    Worker["Worker / Hệ thống"]

    subgraph SYS["Hệ thống TLS VN Security"]
        UC01(["UC01: Thêm tên miền / nhập danh sách URL"])
        UC02(["UC02: Tạo tác vụ quét ngay"])
        UC03(["UC03: Theo dõi tiến độ lượt quét"])
        UC04(["UC04: Xem kết quả đánh giá theo 8 chủ đề"])
        UC05(["UC05: Xem bằng chứng, nguồn & khuyến nghị"])
        UC06(["UC06: Tải báo cáo HTML / CSV / JSON"])
        UC07(["UC07: Xuất CSV tổng hợp nhiều đánh giá"])
        UC08(["UC08: Tải mẫu cấu hình Nginx / Apache"])
        UC09(["UC09: Nhập dữ liệu baseline lịch sử"])
        UC10(["UC10: Nhận và thực thi tác vụ quét nền"])
        UC11(["UC11: Thu hồi tác vụ treo hết hạn lease"])
        UC12(["UC12: Xem trang Thống kê & đối chiếu Baseline"])
        UC13(["UC13: Tra cứu trang Thuật ngữ"])
    end

    Admin --> UC01
    Admin --> UC02
    Admin --> UC03
    Admin --> UC04
    Admin --> UC05
    Admin --> UC06
    Admin --> UC07
    Admin --> UC08
    Admin --> UC09
    Admin --> UC12
    Admin --> UC13

    Worker --> UC10
    Worker --> UC11
```

### Bảng đặc tả tóm tắt các Use Case

| Mã | Tên Use Case | Tác nhân | Mô tả ngắn gọn hành vi thực tế trong hệ thống |
|---|---|---|---|
| **UC01** | Thêm tên miền / nhập danh sách URL | Quản trị viên / Người kiểm tra | Nhập một tên miền hoặc dán nhiều dòng URL/tên miền (hoặc tải tệp `.txt` UTF-8) trên Dashboard hoặc gọi `POST /api/v1/domains`, `POST /api/v1/domains/import`. Hệ thống tách hostname, chuẩn hóa IDNA, phân loại `created`, `duplicates`, `rejected` (tối đa 1.000 dòng/lần import). |
| **UC02** | Tạo tác vụ quét ngay | Quản trị viên / Người kiểm tra | Chọn cổng (`1–65535`, mặc định `443`) và thời gian đo tối đa (`1–120` giây, mặc định `30` trên API; slider UI `10–120` giây), bấm **Quét ngay** (hoặc **Tạo một lượt demo** ở chế độ `demo`). Trên giao diện, mỗi lần bấm tạo tối đa `20` tác vụ (`MAX_SCAN_JOBS_PER_CLICK`). |
| **UC03** | Theo dõi tiến độ lượt quét | Quản trị viên / Người kiểm tra | Theo dõi bảng `Lượt quét gần đây` (tự động làm mới mỗi `5` giây khi có tác vụ `queued`/`running`), lọc danh sách tác vụ theo trạng thái và xem lịch sử chuyển trạng thái (`scan_job_events`). |
| **UC04** | Xem kết quả đánh giá theo 8 chủ đề | Quản trị viên / Người kiểm tra | Lọc danh sách đánh giá theo `min_risk` và `mode` (`demo`, `live`, `baseline`); xem cột `Mức rủi ro` trong bảng tổng hợp; xem chi tiết 1 lượt quét gồm 4 KPI (`Điểm rủi ro quan sát`, `Độ đầy đủ`, `Không đạt`, `Chưa đủ dữ liệu`), huy hiệu `Mức rủi ro quan sát` kèm chú giải thang đo (không có trần 100), dòng tham chiếu phân vị rủi ro so với baseline `05/04/2026` (kèm lưu ý baseline chỉ đo một phần quy tắc), 2 thẻ NIST/BSI (`TRANSITIONAL` màu hổ phách), khối **`Cần xử lý trước`** và hộp chọn **`Xem cách sửa cho quy tắc`** (hiển thị đoạn cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ), 8 chủ đề (ưu tiên chủ đề lỗi lên đầu) và khung `Ngoài phạm vi đo`. |
| **UC05** | Xem bằng chứng, nguồn và khuyến nghị | Quản trị viên / Người kiểm tra | Chọn từng quy tắc trong chủ đề hoặc toàn bảng 56 quy tắc để xem `evidence` (`path`, giá trị quan sát, lý do), `rule_source` (tài liệu, mục, trang, liên kết PDF gốc), khuyến nghị tiếng Việt (`RULE_ADVICE`), cùng dữ liệu JSON `normalized` và `raw`. |
| **UC06** | Tải báo cáo HTML / CSV / JSON | Quản trị viên / Người kiểm tra | Tải báo cáo chi tiết của một `scan_job` ở định dạng JSON, HTML (có `Mức rủi ro`, đoạn cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ theo từng quy tắc trong `Cần xử lý`, cùng CSS `@media print` để lưu PDF qua trình duyệt) hoặc CSV 27 cột (bổ sung cột `nginx`, `apache`) từ `GET /api/v1/scan-jobs/{job_id}/report`. |
| **UC07** | Xuất CSV tổng hợp nhiều đánh giá | Quản trị viên / Người kiểm tra | Chọn bộ lọc `min_risk` và `mode`, nhấn **Chuẩn bị CSV tổng hợp** rồi tải `tls-assessments.csv` từ `GET /api/v1/assessments/export` (tối đa 10.000 đánh giá). |
| **UC08** | Tải mẫu cấu hình Nginx / Apache | Quản trị viên / Người kiểm tra | Mở mục `Mẫu cấu hình tham khảo` và tải `nginx-example.conf` hoặc `apache-example.conf` từ `GET /api/v1/templates/{server}` để tham khảo cấu hình TLS 1.2/1.3 và HSTS. |
| **UC09** | Nhập dữ liệu baseline lịch sử | Quản trị viên / Người kiểm tra | Chạy CLI `python -m backend.import_legacy --tls ... --observed-at ...` (có thể kèm `--httpx`, `--custom`, `--source`) để nhập kết quả lịch sử từ `tls-vn-assessment` vào CSDL dưới dạng `mode="baseline"`, `scope="historical_baseline"` và đánh giá qua Rule Engine. |
| **UC10** | Nhận và thực thi tác vụ quét nền | Worker / Hệ thống | Định kỳ kiểm tra hàng đợi `scan_jobs` (`status="queued"`), chuyển sang `running` bằng khóa lạc quan (`revision`), chạy `scanner.cli` trong tiến trình con (timeout = `timeout_seconds + 10` giây), lưu `scan_results` vào CSDL trước rồi chạy `rules.engine.evaluate` và lưu `evaluations`, `findings`, cập nhật `scan_jobs` + `scan_job_events` (nếu lỗi ở bước đánh giá vẫn giữ được dữ liệu đo thô). |
| **UC11** | Thu hồi tác vụ treo hết hạn lease | Worker / Hệ thống | Ở mỗi chu kỳ (`reap_expired`), kiểm tra các tác vụ `running` có `started_at` quá hạn `job_lease_seconds` (mặc định `180` giây, tối thiểu `150` giây) và chuyển về `failed` với mã lỗi `worker_interrupted`. |
| **UC12** | Xem trang Thống kê & đối chiếu Baseline | Quản trị viên / Người kiểm tra | Mở trang `Thống kê` chọn bộ dữ liệu `Live` hoặc `Baseline 05/04/2026`, xem 4 KPI, các biểu đồ Altair (phiên bản TLS đàm phán, phân bố điểm rủi ro, trạng thái NIST/BSI, 10 quy tắc nhiều tên miền không đạt nhất) và bảng `Live vs Baseline 05/04/2026`. |
| **UC13** | Tra cứu trang Thuật ngữ | Quản trị viên / Người kiểm tra | Mở trang `Thuật ngữ` để xem hướng dẫn đọc kết quả trong 30 giây (5 trạng thái + `Ngoài phạm vi đo`, thang 6 mức rủi ro, phân biệt NIST và BSI) và tìm kiếm 33 thuật ngữ TLS/HTTPS có hỗ trợ tìm không dấu. |

---

## 3. Biểu đồ luồng dữ liệu (DFD mức 0 và mức 1)

### DFD mức 0 (Biểu đồ ngữ cảnh)

```mermaid
flowchart LR
    Admin["Quản trị viên / Người kiểm tra"]
    Target["Máy chủ web đích HTTPS"]
    Legacy["Kho tệp lịch sử tls-vn-assessment (JSON/JSONL)"]
    Sys(["0. Hệ thống đánh giá an toàn TLS/HTTPS"])

    Admin -->|"Tên miền / URL, cấu hình quét, bộ lọc tra cứu"| Sys
    Sys -->|"Tiến độ quét, kết quả 8 chủ đề, báo cáo HTML/CSV/JSON, mẫu conf"| Admin
    Sys -->|"Yêu cầu bắt tay TLS 4 lớp (gồm nối lại phiên TLS 1.3) & HTTP/1.1"| Target
    Target -->|"ServerHello, chuỗi chứng chỉ X.509, OCSP stapling, HTTP headers"| Sys
    Legacy -->|"tls_dict.json, httpx.json, custom_dict.json, observed_at"| Sys
```

### DFD mức 1 (Phân rã 6 tiến trình chính)

```mermaid
flowchart TB
    Admin["Quản trị viên / Người kiểm tra"]
    Target["Máy chủ web đích HTTPS"]
    Legacy["Kho tệp lịch sử tls-vn-assessment"]

    P1(["1.0 Quản lý tên miền & tạo tác vụ"])
    P2(["2.0 Quét TLS/HTTPS"])
    P3(["3.0 Đánh giá quy tắc & tính rủi ro"])
    P4(["4.0 Nhập dữ liệu baseline lịch sử"])
    P5(["5.0 Tra cứu & trực quan hóa Dashboard"])
    P6(["6.0 Xuất báo cáo & mẫu cấu hình"])

    D1[("D1: domains")]
    D2[("D2: scan_jobs & scan_job_events")]
    D3[("D3: scan_results")]
    D4[("D4: evaluations & findings")]
    D5[("D5: standards/*.json")]
    D6[("D6: reports/templates/*.conf")]

    Admin -->|"Tên miền / URL, cổng, timeout"| P1
    P1 -->|"Tên miền chuẩn hóa"| D1
    P1 -->|"Job queued + event rev=1"| D2

    D2 -->|"Job queued & cấu hình"| P2
    D1 -->|"Tên miền đích"| P2
    P2 <-->|"Bắt tay TLS & HTTP/1.1"| Target
    P2 -->|"raw, normalized, endpoint, status"| D3
    P2 -->|"Cập nhật running/completed/failed"| D2

    D3 -->|"normalized, result_id, finished_at"| P3
    D5 -->|"52 quy tắc NIST/BSI + checksum"| P3
    P3 -->|"risk_score, coverage, findings"| D4

    Legacy -->|"Tệp JSON/JSONL + observed_at"| P4
    P4 -->|"Domain mới"| D1
    P4 -->|"Job completed + event rev=3"| D2
    P4 -->|"Kết quả mode=baseline"| D3
    P4 -->|"Chuyển normalized sang đánh giá"| P3

    D1 --> P5
    D2 --> P5
    D3 --> P5
    D4 --> P5
    P5 -->|"KPI, 8 chủ đề, bằng chứng, tiến độ"| Admin

    D1 --> P6
    D2 --> P6
    D3 --> P6
    D4 --> P6
    D6 --> P6
    Admin -->|"Yêu cầu xuất JSON/HTML/CSV hoặc mẫu conf"| P6
    P6 -->|"Tệp báo cáo & nginx/apache.conf"| Admin
```

---

## 4. Thiết kế Cơ sở dữ liệu

Hệ thống sử dụng PostgreSQL 18 trong triển khai Docker Compose (và hỗ trợ SQLite trong bộ kiểm thử tự động thông qua lớp trừu tượng `UTCDateTime` và UUID lưu dạng `String(36)`). Lược đồ CSDL thực tế trong `backend/models.py` gồm **6 bảng**:

```mermaid
erDiagram
    domains ||--o{ scan_jobs : "có các tác vụ"
    scan_jobs ||--|{ scan_job_events : "ghi lịch sử"
    scan_jobs ||--o{ scan_results : "sinh kết quả đo"
    scan_results ||--o{ evaluations : "được đánh giá"
    evaluations ||--o{ findings : "gồm các quy tắc"

    domains {
        string id PK "UUID dạng chuỗi 36 ký tự"
        string name UK "Tên miền đã chuẩn hóa IDNA (tối đa 253)"
        string source "Nguồn nhập (manual, import, dashboard, demo, ...)"
        datetime created_at "Thời điểm tạo (UTC)"
    }

    scan_jobs {
        string id PK "UUID"
        string domain_id FK "Tham chiếu domains.id"
        string status "queued | running | completed | failed"
        json config "Cấu hình {port, timeout_seconds}"
        json error "Thông tin lỗi {code, message} hoặc null"
        datetime created_at "Thời điểm tạo"
        datetime started_at "Thời điểm bắt đầu"
        datetime finished_at "Thời điểm kết thúc"
        int revision "Bộ đếm phiên bản (khóa lạc quan)"
    }

    scan_job_events {
        string id PK "UUID"
        string job_id FK "Tham chiếu scan_jobs.id"
        int revision "Thứ tự revision trong job (UK với job_id)"
        string status "Trạng thái tại thời điểm ghi nhận"
        json error "Lỗi kèm theo (nếu có)"
        datetime occurred_at "Thời điểm chuyển trạng thái"
    }

    scan_results {
        string id PK "UUID"
        string job_id FK "Tham chiếu scan_jobs.id"
        json endpoint "{hostname, port, sni, ip, scope}"
        string status "success | partial | timeout | error"
        string tool_name "python-ssl | demo-fixture | legacy-import"
        string tool_version "Phiên bản công cụ & OpenSSL"
        json parameters "Tham số đo, adapter, mode (live/demo/baseline)"
        datetime started_at "Thời điểm bắt đầu đo"
        datetime finished_at "Thời điểm hoàn tất đo / observed_at"
        json raw "Dữ liệu thô từ các probe"
        json normalized "Dữ liệu chuẩn hóa đưa vào Rule Engine"
        json error "Chi tiết thiếu dữ liệu / lỗi đo"
    }

    evaluations {
        string id PK "UUID"
        string result_id FK "Tham chiếu scan_results.id"
        string ruleset_version "Phiên bản bộ quy tắc (UK với result_id)"
        string risk_model_version "Phiên bản mô hình rủi ro (project-weighted-v6)"
        float risk_score "Điểm rủi ro quan sát (null nếu chưa có quy tắc xác định)"
        json coverage "Độ đầy đủ, out_of_scope, tóm tắt từng chuẩn"
        datetime created_at "Thời điểm đánh giá"
    }

    findings {
        string id PK "UUID"
        string evaluation_id FK "Tham chiếu evaluations.id"
        string rule_id "Mã quy tắc (UK với evaluation_id)"
        string status "pass | fail | unknown | not_applicable | not_listed"
        string severity "high | medium | info"
        json evidence "Danh sách bằng chứng [{result_id, path, value, ...}]"
        json rule_source "Tài liệu, mục, trang, URL, risk_group, risk_weight"
        string recommendation "Khuyến nghị gốc từ bộ đánh giá"
    }
```

### Các ràng buộc toàn vẹn và khác biệt so với đề cương
- **Khóa duy nhất (Unique Constraints):**
  - `domains.name` chống trùng tên miền ngay cả khi nhiều yêu cầu gửi đồng thời.
  - `scan_job_events(job_id, revision)` đảm bảo chuỗi sự kiện của mỗi tác vụ là duy nhất và có thứ tự.
  - `evaluations(result_id, ruleset_version)` ngăn đánh giá trùng trên cùng một kết quả đo và cùng phiên bản bộ quy tắc.
  - `findings(evaluation_id, rule_id)` đảm bảo mỗi quy tắc xuất hiện đúng một lần trong một đánh giá.
- **Khóa lạc quan (Optimistic Locking):** cột `scan_jobs.revision` được SQLAlchemy khai báo qua `__mapper_args__ = {"version_id_col": revision}` giúp phát hiện xung đột khi nhiều worker hoặc API cập nhật đồng thời cùng một tác vụ.
- **Khởi tạo schema:** `python -m backend.database init` gọi `Base.metadata.create_all(engine)` và trên PostgreSQL cập nhật lại ràng buộc `findings_status_check` để bao gồm cả trạng thái `not_listed`.
- **Điểm mở rộng so với đề cương:** Đề cương chỉ nêu 3 bảng (`domains`, `scan_results`, `evaluations`). Mã nguồn thực tế giữ nguyên cả 3 bảng này nhưng bổ sung thêm 3 bảng (`scan_jobs`, `scan_job_events`, `findings`) để: (1) dùng PostgreSQL làm hàng đợi bền vững và lưu lịch sử chuyển trạng thái tác vụ, (2) liên kết `scan_results` qua `job_id` nhằm lưu được nhiều lượt quét theo thời gian cho cùng một tên miền, và (3) chuẩn hóa từng quy tắc, bằng chứng và nguồn trích dẫn vào bảng `findings` thay vì nhồi toàn bộ vào một cột JSON của `evaluations`.

---

## 5. Thiết kế RESTful API (FastAPI)

Ứng dụng FastAPI được khởi tạo trong `backend/main.py` (`title="TLS VN Security API"`, `version="0.2.0"`), hiện cung cấp **20 endpoint**:

| Method | Đường dẫn | Mục đích | Tham số / Dữ liệu đầu vào chính | Mã phản hồi chính |
|---|---|---|---|---|
| `GET` | `/health` | Kiểm tra tiến trình API đang sống | Không | `200` (`{"status": "ok"}`) |
| `GET` | `/ready` | Kiểm tra kết nối CSDL và bảng `domains` đã khởi tạo | Không | `200` (`{"status": "ready"}`) hoặc `503` |
| `GET` | `/api/v1/settings` | Trả cấu hình công khai (không lộ `DATABASE_URL`) | Không | `200` (`scan_mode`, `prototype`, `full_compliance`) |
| `GET` | `/api/v1/summary` | Thống kê số lượng tên miền, job theo trạng thái, kết quả, finding | Không | `200` |
| `GET` | `/api/v1/statistics` | Thống kê tổng hợp theo đánh giá mới nhất của từng tên miền (phiên bản TLS, TLS 1.3, HSTS, phân bố điểm rủi ro, trạng thái NIST/BSI, top 10 quy tắc không đạt) | Query: `mode` (`live \| baseline`, mặc định `live`) | `200` |
| `GET` | `/api/v1/statistics/percentile` | Tính phân vị của một `risk_score` so với tập đánh giá mới nhất của chế độ chỉ định | Query: `risk_score` (`>=0`), `mode` (`live \| baseline`, mặc định `baseline`) | `200`, `422` |
| `GET` | `/api/v1/assessments` | Danh sách các đánh giá (join `Evaluation`, `ScanResult`, `Domain`) | Query: `min_risk` (`>=0`), `mode` (`demo \| live \| baseline`), `limit` (`1..100`, mặc định `50`), `offset` (`>=0`), `q` (tên miền), `failed_rule`, `all_versions` (mặc định chỉ bản chấm mới nhất mỗi kết quả) | `200` |
| `GET` | `/api/v1/assessments/export` | Xuất CSV tổng hợp tối đa 10.000 đánh giá (vượt thì header `X-Truncated: true` và dòng ghi chú cuối tệp) | Query: `format` (`csv`), `min_risk`, `mode`, `q`, `failed_rule`, `all_versions` | `200` (`text/csv`, file `tls-assessments.csv`) |
| `POST` | `/api/v1/domains` | Thêm và chuẩn hóa một tên miền | Body JSON `DomainCreate`: `name`, `source` (mặc định `"manual"`) | `201` (`DomainRead`), `409` (trùng), `422` |
| `POST` | `/api/v1/domains/import` | Nhập hàng loạt danh sách tên miền/URL (1–1.000 mục) | Body JSON `DomainImport`: `domains` (list 1–1000), `source` (mặc định `"import"`) | `200` (`ImportRead`: `created`, `duplicates`, `rejected`), `422` |
| `GET` | `/api/v1/domains` | Lấy danh sách tên miền đã lưu | Query: `limit` (`1..100`), `offset` (`>=0`) | `200` (`list[DomainRead]`) |
| `GET` | `/api/v1/domains/{domain_id}` | Lấy chi tiết một tên miền theo UUID | Path: `domain_id` (UUID) | `200` (`DomainRead`), `404`, `422` |
| `POST` | `/api/v1/scan-jobs` | Đưa một tên miền vào hàng đợi quét (`queued`) và ghi event rev=1 | Body JSON `JobCreate`: `domain_id` (UUID), `config` (`port`: `1..65535`, `timeout_seconds`: `1..120`) | `201` (`JobRead`), `404`, `422` |
| `GET` | `/api/v1/scan-jobs` | Liệt kê và lọc danh sách tác vụ quét | Query: `domain_id`, `status`, `limit`, `offset`, `newest_first` (`bool`) | `200` (`list[JobRead]`) |
| `GET` | `/api/v1/scan-jobs/{job_id}` | Xem trạng thái, cấu hình, thời gian và `revision` của một tác vụ | Path: `job_id` (UUID) | `200` (`JobRead`), `404` |
| `GET` | `/api/v1/scan-jobs/{job_id}/events` | Xem lịch sử chuyển trạng thái theo `revision` tăng dần | Path: `job_id` (UUID) | `200` (`list[EventRead]`), `404` |
| `PATCH` | `/api/v1/scan-jobs/{job_id}/status` | Chuyển trạng thái tác vụ có kiểm tra `expected_revision` (phục vụ kiểm thử/điều phối nội bộ) | Path: `job_id`; Body `JobTransition`: `status` (chỉ `failed`: client chỉ được hủy job; `running`/`completed` do worker đặt), `expected_revision` (`>=1`), `error` (bắt buộc và chỉ hợp lệ khi `status="failed"`) | `200` (`JobRead`), `404`, `409` (xung đột trạng thái/revision), `422` |
| `GET` | `/api/v1/scan-jobs/{job_id}/results` | Lấy toàn bộ `ScanResult`, `Evaluation` và `Finding` của một tác vụ | Path: `job_id` (UUID) | `200` (`list[ResultRead]`), `404` |
| `GET` | `/api/v1/scan-jobs/{job_id}/report` | Xuất báo cáo hoàn chỉnh của một tác vụ (kèm `limitations`) | Path: `job_id`; Query: `format` (`json \| html \| csv`, mặc định `json`) | `200` (JSON, HTML hoặc CSV đính kèm), `404`, `422` |
| `GET` | `/api/v1/templates/{server}` | Tải tệp cấu hình tham khảo | Path: `server` (`nginx \| apache`) | `200` (`text/plain`), `404` |

**Quy ước an toàn dữ liệu API:** Mọi schema đầu vào kế thừa `Input(BaseModel)` với `extra="forbid"` và `str_strip_whitespace=True` trong `backend/schemas.py`. Khi xảy ra `SQLAlchemyError`, handler chung trả mã `503` với thông điệp tiếng Việt `"CSDL chưa sẵn sàng"`, không làm lộ chi tiết kết nối nội bộ.

---

## 6. Lõi đánh giá quy tắc (Rule Engine) và Mô hình rủi ro

### 6.1. Bộ quy tắc và cơ chế đánh giá xác định
- **Phiên bản bộ quy tắc hiện hành (`RULESET_VERSION`):** `nist-2019@1.2.0-draft+bsi-2026@1.1.0-draft+project-9`.
- **Tổng số quy tắc: 56 quy tắc**, phân bổ từ 3 nguồn:
  1. `standards/nist-2019.json` (**29 quy tắc**, `SP 800-52 Rev.2 (2019-08)`): gồm **19** quy tắc `criterion` và **10** quy tắc `recommendation`.
  2. `standards/bsi-2026.json` (**24 quy tắc**, `TR-02102-2 2026-01`): toàn bộ **24** quy tắc ở mức `recommendation`, trong đó **8** quy tắc dạng tra bảng có `unlisted_result: "not_listed"`.
  3. Quy tắc bổ sung trong `rules/engine.py` (**3 quy tắc**):
     - `project.certificate_trust` (xác minh chuỗi chứng chỉ, hostname, thời hạn).
     - `rfc6797.hsts` (kiểm tra header `Strict-Transport-Security` hợp lệ, `max-age > 0`, chỉ đánh giá khi `certificate_verified is True`, gửi từ 2 header trở lên là không đạt theo RFC 6797 mục 7.1, sai cú pháp mục 6.1 cũng là không đạt vì trình duyệt bỏ qua header đó theo mục 8.1).
     - `project.alpn_observed` (ghi nhận giao thức ALPN quan sát được; không bắt buộc, trả `pass` hoặc `unknown`).
- **Tính toàn vẹn nguồn chuẩn:** hàm `standards/evaluate.py::load_pack` kiểm tra mã băm SHA-256 của hai tệp PDF gốc (`standards/sources/nist-sp800-52r2.pdf` và `standards/sources/bsi-tr02102-2.pdf`) trước khi nạp quy tắc.
- **Năm trạng thái quy tắc (`FINDING_STATUSES`):**
  - `pass` (Đạt): có bằng chứng quan sát thỏa mãn điều kiện quy tắc.
  - `fail` (Không đạt): có bằng chứng quan sát vi phạm điều kiện quy tắc hoặc quá thời hạn khuyến nghị (`until` khi `open_horizon` là `false`).
  - `unknown` (Chưa đủ dữ liệu): thiếu bằng chứng, phép đo lỗi/timeout, chưa rõ điều kiện áp dụng (`applicability_unknown`; nếu giá trị đo đã đáp ứng quy tắc thì ghi đạt với lý do `criterion_met_any_context`), hoặc vượt mốc thời gian mở (`open_horizon: true`). **Không bao giờ bị tính là `fail` và không bị cộng điểm phạt.**
  - `not_applicable` (Không áp dụng): phiên TLS đo được nằm ngoài phiên bản hoặc điều kiện `applies_when` của quy tắc, hoặc quy tắc thuộc danh mục `OUT_OF_SCOPE_RULES`.
  - `not_listed` (Ngoài danh mục): giá trị quan sát (ví dụ `ChaCha20-Poly1305` hoặc `X25519`) không nằm trong bảng trích dẫn của chuẩn nhưng quy tắc được cấu hình `unlisted_result="not_listed"` (theo nguyên tắc BSI mục 1, không mặc định là không an toàn).
- **Xử lý theo ngữ cảnh phiên trong `+project-9` (`standards/evaluate.py`):**
  - Bộ mã chuyển khóa RSA thuộc Phụ lục D.1 được trả `not_applicable` (lý do `covered_by_appendix_D.1`) đối với `NIST-CIPHER12-GENERAL-LIST` và được đánh giá riêng qua quy tắc khuyến nghị `NIST-RSA-KEX-D1`.
  - Hai quy tắc `BSI-HEARTBEAT` và `NIST-NO-RAW-PUBLIC-KEY` dựa trên phép thử `ClientHello` vốn chỉ đo trên TLS 1.2 nên khi phiên chính là TLS 1.3 sẽ giữ trạng thái `unknown` (`measured_only_on_tls12`).
  - `BSI-CLIENT-RENEG` được đánh giá từ phép thử đàm phán lại trên TLS 1.2 độc lập kể cả khi phiên chính là TLS 1.3 (trả `not_applicable` nếu máy chủ không hỗ trợ TLS 1.2).

### 6.2. Quy tắc ngoài phạm vi đo (`OUT_OF_SCOPE_RULES`) và Độ đầy đủ (`coverage`)
Trong `rules/engine.py`, **3 quy tắc** không thể kết luận chắc chắn từ một lượt quét bên ngoài được tách vào `OUT_OF_SCOPE_RULES`:
1. `BSI-STATIC-FALLBACK`: đòi hỏi biết máy chủ có thể dùng PFS hay không (bối cảnh vận hành nội bộ).
2. `NIST-GOVONLY-NO-TLS10`, `NIST-GOVONLY-NO-TLS11`: chỉ áp dụng cho máy chủ phục vụ riêng cơ quan chính phủ Hoa Kỳ.

*(Ghi chú: 3 quy tắc `NIST-NO-EARLY-DATA`, `BSI-NO-EARLY-DATA`, `BSI-PSK-MODE` trước đây thuộc nhóm này nay đã được đo trực tiếp bằng phép thử nối lại phiên TLS 1.3 trong `scanner/openssl_probe.py`: dùng `openssl s_client -sess_out/-sess_in -early_data` và chỉ gửi `HEAD`; chấp nhận hay từ chối dữ liệu sớm chỉ được kết luận khi phiên thực sự nối lại, còn chế độ PSK `1` `psk_dhe_ke` / `0` `psk_ke` được đọc từ `pre_shared_key` và `key_share` trong `ServerHello` của phiên nối lại; các trường hợp còn lại giữ `unknown`.)*

Cách xử lý trong `rules/engine.py`:
- Các quy tắc này luôn được gán `status = "not_applicable"`, `reason = "out_of_scope"`, đồng thời giữ lại `observed_status` trong `evidence` để minh bạch.
- Chúng **không** được tính vào trạng thái tổng hợp của từng chuẩn (`standards` trong `coverage`), **không** tính vào `coverage` và **không** tính vào `risk_score`.
- Chỉ số **Độ đầy đủ (`coverage`)** được tính trên **52 quy tắc còn lại** (`55 - 3 = 52`):
  - `known` = số quy tắc có trạng thái thuộc `{pass, fail, not_applicable, not_listed}`.
  - `total` = `52`, `unknown` = `52 - known`, `ratio = round(known / 52, 3)`, `out_of_scope = 3`.
  - `full_compliance` luôn mang giá trị `"not_assessed"` để nhấn mạnh hệ thống không chứng nhận tuân thủ đầy đủ.

### 6.3. Tóm tắt theo chuẩn và Mô hình điểm rủi ro (`project-weighted-v6`)
- Hàm `engine/evaluate_standards.py::summarize` tổng hợp kết luận riêng cho `nist-2019` và `bsi-2026` theo thứ tự ưu tiên: `NOT_ASSESSED` → `NON_COMPLIANT` (có `criterion` bị `fail`) → `INDETERMINATE` (có `criterion` bị `unknown`, hoặc không có quy tắc nào `pass`) → `TRANSITIONAL` (có `recommendation` bị `fail`; hiển thị màu hổ phách trên giao diện và báo cáo HTML) → `CORE_PASS_RECOMMENDATIONS_UNKNOWN` → `COMPLIANT`.
- **Mô hình điểm rủi ro (`RISK_MODEL_VERSION = "project-weighted-v6"`):** Đây là thang đo phạt quan sát riêng của đồ án (không phải thang điểm của NIST/BSI). Để tránh phạt trùng nhiều lần cho cùng một nguyên nhân khi cả hai chuẩn cùng có quy tắc tương đương, các finding được gom theo `risk_group` (mã ma trận đầu tiên trong trường `matrix` của JSON, ví dụ `M13`, `M36`, `M38`, `M49`; hoặc `"certificate"`, `"hsts"`, `"informational"`). Với mỗi `risk_group` có ít nhất một quy tắc `fail`, hệ thống cộng đúng **một lần** giá trị `max(risk_weight)` của các quy tắc `fail` trong nhóm đó (không giới hạn trần 100; trên giao diện và báo cáo HTML quy đổi thành 6 mức rủi ro: `0` Rất thấp, `1–19` Thấp, `20–39` Trung bình, `40–59` Trung bình cao, `60–79` Cao, `≥80` Rất cao):
  - Quy tắc bộ chuẩn có `requirement_level = "criterion"`: `risk_weight = 20`.
  - Quy tắc bộ chuẩn có `requirement_level = "recommendation"`: `risk_weight = 10`.
  - `project.certificate_trust`: `risk_weight = 30`.
  - `rfc6797.hsts`: `risk_weight = 15`.
  - `project.alpn_observed`: `risk_weight = 0`.
  - *Lưu ý:* Nếu hai quy tắc thuộc các mã nhóm khác nhau (ví dụ `NIST-NO-SSL` thuộc `M01` phạt 20 và `BSI-NO-SSL` thuộc `M05` phạt 10), hệ thống vẫn tính riêng từng nhóm. Khi chưa có quy tắc nào xác định được trạng thái (`known == 0`), `risk_score` là `None`.

### 6.4. Bảng ánh xạ mức độ từ đề cương sang cài đặt thực tế

| Mức độ nêu trong đề cương | Giá trị trong mã nguồn (`requirement_level` / `severity`) | Nhãn tiếng Việt trên giao diện (`dashboard/view.py`) | Điểm phạt `risk_weight` (`rules/engine.py`) | Cách cung cấp hướng dẫn khắc phục |
|---|---|---|---|---|
| **Critical** | `requirement_level = "criterion"` (18 quy tắc NIST) và `project.certificate_trust` → `severity = "high"` | **Bắt buộc** (NIST) / **—** (quy tắc đồ án) | **20** (NIST criterion) / **30** (`certificate_trust`) | Khuyến nghị tiếng Việt (`RULE_ADVICE`) kèm trích dẫn mục/trang chuẩn gốc, đoạn cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ cho từng quy tắc (`reports/remediation.py`, hiển thị ở khối `Cần xử lý trước` / `Xem cách sửa cho quy tắc` trên dashboard, mục `Cần xử lý` trong HTML và cột `nginx`/`apache` trong CSV), cùng 2 tệp mẫu tham khảo `nginx.conf`, `apache.conf`. |
| **Warning** | `requirement_level = "recommendation"` (10 NIST + 24 BSI) và `rfc6797.hsts` → `severity = "medium"` | **Khuyến nghị** (NIST/BSI) / **—** (`rfc6797.hsts`) | **10** (recommendation) / **15** (`rfc6797.hsts`) | Tương tự trên (`RULE_ADVICE` + `reports/remediation.py` theo từng quy tắc + tài liệu nguồn + mẫu cấu hình `nginx.conf`, `apache.conf`). |
| **Info** | `project.alpn_observed` → `severity = "info"` (không thuộc bộ chuẩn) | **—** (chỉ cung cấp thông tin quan sát ALPN) | **0** (`risk_group = "informational"`) | Ghi nhận trạng thái ALPN (`pass` hoặc `unknown`) kèm ghi chú xác minh khi cần HTTP/2; không có ALPN không bị tính lỗi. |

---

## 7. Biểu đồ tuần tự (Sequence Diagram) cho một lượt quét

Sơ đồ dưới đây mô tả luồng xử lý hoàn chỉnh của một lượt quét ở chế độ `live` từ lúc người dùng bấm **Quét ngay** trên Dashboard cho đến khi xem kết quả và tải báo cáo:

```mermaid
sequenceDiagram
    actor User as Quản trị viên / Người kiểm tra
    participant UI as Dashboard (Streamlit)
    participant API as REST API (FastAPI)
    participant DB as PostgreSQL
    participant WK as Worker (backend/worker.py)
    participant SC as Scanner CLI & 4 lớp probe
    participant RE as Rule Engine (rules/engine.py)

    User->>UI: Nhập tên miền/URL, port, timeout và bấm "Quét ngay"
    UI->>API: POST /api/v1/domains/import
    API->>API: Chuẩn hóa IDNA (normalize_domain)
    API->>DB: INSERT domains (savepoint chống trùng)
    DB-->>API: created / duplicates / rejected
    API-->>UI: ImportRead (kèm domain_id)

    UI->>API: POST /api/v1/scan-jobs (domain_id, config)
    API->>DB: INSERT scan_jobs (queued, rev=1) + scan_job_events (rev=1)
    DB-->>API: JobRead
    API-->>UI: 201 Created (trả về ngay, không chặn request)

    loop Poll mỗi 2s (worker_poll_seconds)
        WK->>DB: reap_expired() & SELECT scan_jobs WHERE status='queued' LIMIT 1
        DB-->>WK: Trả về 1 job queued
        WK->>DB: UPDATE scan_jobs SET status='running' (khóa lạc quan rev=2) + event rev=2
        DB-->>WK: Thành công (hoặc StaleDataError nếu worker khác đã nhận)
    end

    WK->>SC: subprocess python -m scanner.cli (timeout = timeout_seconds + 10)
    SC->>SC: resolve_public() tra DNS 1 lần, kiểm IP public chống SSRF & ghim IP bắt tay đầu (SNI/Host = tên miền)
    SC->>SC: Lớp 1: Python ssl bắt tay chính + thử TLS 1.3/1.2/1.1/1.0 + verify cert + HTTP/1.1 /
    SC->>SC: Lớp 2: cryptography trích trường X.509 (cert_fields.py)
    SC->>SC: Lớp 3: openssl s_client phiên, client renegotiation & nối lại phiên TLS 1.3 (-sess_out/-sess_in -early_data HEAD cho 0-RTT & PSK)
    SC->>SC: Lớp 4: ClientHello tự dựng kiểm SSLv2/v3, 3DES, NULL/anon, EC, P-256/P-384, nén, Heartbeat, truncated_hmac, RPK, SCSV
    SC-->>WK: Trả JSON observation (endpoint, status, raw, normalized, error)

    WK->>DB: Transaction 1: INSERT scan_results (giữ dữ liệu đo thô nếu bước đánh giá lỗi)
    DB-->>WK: Commit scan_results thành công

    WK->>RE: evaluate(normalized, result_id, finished_at)
    RE->>RE: Ánh xạ observation, đối chiếu 56 quy tắc, tách 3 out_of_scope, tính coverage & risk_score
    RE-->>WK: Trả Evaluation + 55 Findings

    WK->>DB: Transaction 2: INSERT evaluations, findings; UPDATE job completed/failed (rev=3) + event rev=3
    DB-->>WK: Commit thành công

    loop Auto-refresh mỗi 5s trên UI khi còn job queued/running
        UI->>API: GET /api/v1/scan-jobs?newest_first=true&limit=20
        API->>DB: SELECT scan_jobs
        DB-->>API: Danh sách tác vụ
        API-->>UI: Trạng thái mới nhất (completed)
    end

    User->>UI: Bấm "Xem kết quả" / "Tải HTML"
    UI->>API: GET /api/v1/scan-jobs/{job_id}/report?format=json|html|csv
    API->>DB: Truy vấn Domain, Job, Events, ScanResult, Evaluation, Findings
    DB-->>API: Dữ liệu đầy đủ
    API-->>UI: Trả báo cáo kèm limitations
    UI-->>User: Hiển thị 8 chủ đề & tệp báo cáo tải về
```

---

## 8. Điểm khác so với đề cương

Bảng dưới đây đối chiếu trung thực những điểm đã điều chỉnh hoặc chưa hoàn thành so với bản đề cương ban đầu:

| Hạng mục trong đề cương | Thực tế đã xây dựng trong mã nguồn | Lý do và minh chứng cụ thể |
|---|---|---|
| **Lõi quét trực tiếp dùng `zgrab2` và `httpx` đa luồng** | Sử dụng bộ quét 4 lớp bằng Python `ssl` (`scanner/native.py`) + `cryptography` (`scanner/cert_fields.py`) + `openssl s_client` (`scanner/openssl_probe.py`) + `ClientHello` tự dựng (`scanner/hello_probe.py`). `zgrab2` và `httpx` chỉ hiện diện trong pipeline Bash lịch sử ở `legacy/scripts/02_zgrab_tls.sh` và `legacy/scripts/03_httpx_layer7.sh`. | Đảm bảo gán bằng chứng chặt chẽ tới từng quy tắc và từng IP/chứng chỉ lá (không trộn kết quả khi cân bằng tải/CDN đổi IP giữa chừng), phân biệt rõ từ chối giao thức (`TLSV1_ALERT_PROTOCOL_VERSION`) với lỗi/timeout (`unknown`). Xem thêm [PROTOTYPE.md](PROTOTYPE.md) và [PHAN-BIEN.md](PHAN-BIEN.md). |
| **Khả năng dùng thư viện quét sẵn như `sslyze` hoặc `testssl.sh`** | Không dùng `sslyze` hay `testssl.sh` trong lõi quét. `testssl.sh` 3.2.5 chỉ dùng bên ngoài để đối chiếu kết quả (53 tên miền, [VALIDATION.md](VALIDATION.md)). | `sslyze` dùng giấy phép **AGPL-3.0** (bắt buộc công bố mã nguồn nếu tích hợp vào dịch vụ mạng); `testssl.sh` là script Bash (GPL-2.0) khó gắn từng giá trị đo với mục/trang quy tắc và xử lý `unknown` minh bạch. Minh chứng được ghi tại [README.md](../README.md), [PHAN-BIEN.md](PHAN-BIEN.md), [SLIDES.md](SLIDES.md#L28) và khảo sát công cụ bổ sung trong [CONG-CU-BO-SUNG.md](CONG-CU-BO-SUNG.md). |
| **Cơ chế xử lý đồng thời của Worker** | `backend/worker.py` chạy vòng lặp xử lý **tuần tự từng job một** qua hàm `process_one()`, chu kỳ nghỉ `worker_poll_seconds = 2` giây, thời hạn thuê `job_lease_seconds = 180` giây. Trong `compose.yaml`, mặc định khởi chạy **1 container `worker`** (không khai báo `replicas` hay đa luồng trong worker). | Thiết kế dùng khóa lạc quan (`revision`) cho phép chạy nhiều container worker song song khi cần, bản thử mặc định giữ 1 worker để dễ kiểm soát tải mạng; `docker compose up --scale worker=N` chạy được nhiều worker. Benchmark 1/2/4/8 worker trên PostgreSQL với máy quét giả đạt 1,91/3,74/7,35/13,70 job/s, không có kết quả trùng ([VALIDATION.md](VALIDATION.md)). |
| **Schema CSDL gồm 3 bảng (`domains`, `scan_results`, `evaluations`)** | Mở rộng thành **6 bảng**: `domains`, `scan_jobs`, `scan_job_events`, `scan_results`, `evaluations`, `findings` (`backend/models.py`). | Tách hàng đợi tác vụ bền vững không cần Redis/Celery, lưu lịch sử chuyển trạng thái theo `revision`, hỗ trợ nhiều lượt quét/endpoint trên một tên miền và truy vết chi tiết từng quy tắc (`finding`). |
| **Phân loại quy tắc `Critical / Warning / Info`, điểm trừ và câu lệnh khắc phục** | Bộ quy tắc dùng `requirement_level` (`criterion` = Bắt buộc, `recommendation` = Khuyến nghị) và `severity` (`high`, `medium`, `info`), kèm `not_listed` và 3 quy tắc `out_of_scope`. Điểm rủi ro dùng mô hình riêng `project-weighted-v6` (phạt 30/20/15/10 theo `risk_group`, không có trần 100). Hướng dẫn khắc phục gồm khuyến nghị tiếng Việt (`RULE_ADVICE`), đoạn cấu hình Nginx/Apache hoặc ghi chú cấp lại chứng chỉ cho từng quy tắc (`reports/remediation.py`, hiển thị ở khối `Cần xử lý trước`, báo cáo HTML và cột `nginx`/`apache` của CSV) kèm 2 tệp mẫu tổng thể `nginx.conf` / `apache.conf`. | Bám sát ngôn ngữ chuẩn gốc (NIST có `criterion`/`recommendation`, BSI toàn bộ là `recommendation`), chống phạt trùng theo nhóm nguyên nhân và cung cấp đoạn cấu hình tham khảo gắn thẳng với từng quy tắc kèm cảnh báo kiểm thử trên staging trước khi áp dụng. |
| **Kế thừa & tự động so sánh rủi ro với baseline 6.456 tên miền `.vn`** | Có công cụ CLI `backend/import_legacy.py` nhập các tệp `tls_dict.json`, `httpx.json`, `custom_dict.json` với `mode="baseline"` và tham số `--observed-at` có múi giờ (tài liệu hướng dẫn ví dụ ngày thu thập `2026-04-05T00:00:00+07:00` theo `legacy/README.md`, `PROTOTYPE.md`). Kho không tự nạp sẵn baseline khi khởi động; dữ liệu thô `legacy/data/tls_dict.json` hiện có 6.599 khóa. Nay đã có `GET /api/v1/statistics/percentile` hiển thị phân vị điểm rủi ro so với baseline `05/04/2026` ngay trên trang `Kết quả & báo cáo` (kèm lưu ý baseline chỉ đo được một phần quy tắc nên chỉ dùng tham khảo) và bảng đối chiếu `Live vs Baseline 05/04/2026` trên trang `Thống kê`. | Dữ liệu lịch sử thiếu một số phép đo chi tiết (như `supported_versions` đầy đủ, `certificate_verified`, phiên bản công cụ cũ) nên được lưu với `status="partial"` và `tool_name="legacy-import"` để không trộn lẫn với lượt quét `live` mới. |
| **Web Dashboard trực quan hóa biểu đồ thống kê** | Giao diện Streamlit (`dashboard/app.py`, `dashboard/statistics.py`) hiện gồm 5 trang với biểu tượng điều hướng (`Tổng quan`, `Quét tên miền`, `Thống kê`, `Kết quả & báo cáo`, `Thuật ngữ`). Trang **`Thống kê`** (gọi `GET /api/v1/statistics`) vẽ biểu đồ cột Altair (phiên bản TLS đàm phán, phân bố điểm rủi ro, trạng thái NIST/BSI, 10 quy tắc nhiều tên miền không đạt nhất) cùng bảng `Live vs Baseline 05/04/2026`, bên cạnh các trang KPI, 8 chủ đề, tra cứu đánh giá và từ điển thuật ngữ. | Tách riêng dữ liệu `live` và `baseline` (không gộp `demo`) để quan sát bức tranh tổng thể theo đánh giá mới nhất của từng tên miền, đồng thời giữ nguyên ưu tiên bảng bằng chứng truy vết và xuất báo cáo HTML/CSV/JSON sạch. |
