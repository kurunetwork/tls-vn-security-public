# Kiến trúc MVP và hợp đồng dữ liệu/API

Tài liệu này ghi thiết kế nền v0.1. Phần mở rộng v0.2 (worker thực thi, kết quả,
rule engine, baseline import, báo cáo, Streamlit và Docker) được mô tả trong
[PROTOTYPE.md](PROTOTYPE.md); các đoạn “chưa triển khai” bên dưới thuộc mốc v0.1.

Người dùng nhập tên miền qua Streamlit. Dashboard gọi FastAPI. API lưu tên miền và tạo scan_job. Worker scanner thu thập dữ liệu, lưu quan sát; Rule Engine tạo evaluation và findings; dashboard và report đọc kết quả qua API.

## Các ranh giới

- API không chờ một lượt quét dài trong request.
- Worker có giới hạn đồng thời, timeout và trạng thái lỗi theo tên miền.
- Giữ dữ liệu thô cùng công cụ, thời gian và tham số để truy vết.
- Rule Engine nhận dữ liệu chuẩn hóa; không tự truy cập mạng.
- Bộ tính rủi ro nhận findings, tránh tính trùng và thể hiện độ đầy đủ dữ liệu.
- Báo cáo ghi scan_id, ruleset_version, thời gian và giới hạn quan sát.

## Dữ liệu tối thiểu

| Bảng | Mục đích |
| --- | --- |
| domains | Tên miền chuẩn hóa và nguồn nhập |
| scan_jobs | Trạng thái tác vụ, thời gian và cấu hình |
| scan_results | Quan sát theo endpoint, dữ liệu thô và lỗi |
| evaluations | Kết luận theo lượt quét và phiên bản bộ luật |
| findings | Quy tắc, bằng chứng, trạng thái và khuyến nghị |

Quyết định cho Issue #1/#2: FastAPI + SQLAlchemy 2 + PostgreSQL (psycopg).
Mỗi job xử lý một domain với một cấu hình port/timeout; quét lại tạo job mới.
Một job có thể có nhiều kết quả theo IP/endpoint/công cụ. Một evaluation thuộc một
result, duy nhất theo result + ruleset_version. Không gộp các endpoint/CDN thành kết luận origin.

```mermaid
erDiagram
    domains ||--o{ scan_jobs : scans
    scan_jobs ||--|{ scan_job_events : history
    scan_jobs ||--o{ scan_results : observations
    scan_results ||--o{ evaluations : evaluates
    evaluations ||--o{ findings : explains
    domains {
        uuid id PK
        varchar name UK
        varchar source
        timestamptz created_at
    }
    scan_jobs {
        uuid id PK
        uuid domain_id FK
        varchar status
        json config
        json error
        int revision
        timestamptz created_at
        timestamptz started_at
        timestamptz finished_at
    }
    scan_job_events {
        uuid id PK
        uuid job_id FK
        int revision
        varchar status
        json error
        timestamptz occurred_at
    }
    scan_results {
        uuid id PK
        uuid job_id FK
        json endpoint
        varchar status
        varchar tool_name
        varchar tool_version
        json parameters
        timestamptz started_at
        timestamptz finished_at
        json raw
        json normalized
        json error
    }
    evaluations {
        uuid id PK
        uuid result_id FK
        varchar ruleset_version
        varchar risk_model_version
        float risk_score
        json coverage
        timestamptz created_at
    }
    findings {
        uuid id PK
        uuid evaluation_id FK
        varchar rule_id
        varchar status
        varchar severity
        json evidence
        json rule_source
        text recommendation
    }
```

UUID biểu diễn bằng chuỗi 36 ký tự trong SQL để cùng chạy fixture SQLite;
PostgreSQL lưu thời gian bằng TIMESTAMP WITH TIME ZONE và payload bằng JSON.
Các timestamp API trên PostgreSQL có múi giờ UTC. UNIQUE domains.name bảo vệ
loại trùng cả khi request đồng thời. FK không cascade xóa lịch sử. UNIQUE
(job_id, revision), (result_id, ruleset_version), (evaluation_id, rule_id) ngăn trùng.
Mô hình SQL cụ thể: `backend/models.py`; chưa có API ghi observation/evaluation.

### Luồng và lưu trạng thái

Nhập → chuẩn hóa IDNA/UTS46, chữ thường, bỏ khoảng trắng hai đầu và dấu chấm cuối
→ lưu domain → tạo job `queued` + event trong cùng transaction → worker nhận job
→ thu thập raw → chuẩn hóa → lưu result → Rule Engine tạo evaluation/findings
→ API đọc → dashboard/report. Các bước từ worker trở đi thuộc #3–#5.

MVP dùng bảng scan_jobs làm hàng đợi bền vững, chưa cần Redis/Celery. API chỉ
tạo tác vụ, không quét trong request. Worker #3 phải nhận tác vụ nguyên tử (dựa
revision hoặc SELECT FOR UPDATE SKIP LOCKED), có timeout và phục hồi job running
bị gián đoạn. Hiện chưa có worker/lease/retry tự động.

Chuyển trạng thái: queued → running → completed/failed; queued → failed cho lỗi
tiền kiểm. Không mở lại trạng thái kết thúc. `completed` mô tả hoàn tất xử lý,
không đồng nghĩa tuân thủ. `failed` bắt buộc có error code/message. Mỗi chuyển
trạng thái lưu event và timestamp cùng transaction. expected_revision + versioned
UPDATE phát hiện cập nhật cạnh tranh, trả 409. Các endpoint chuyển trạng thái
chỉ dành cho phát triển/worker nội bộ; chưa có xác thực và không triển khai public.

### Hợp đồng API v1 đã triển khai

| Method | Đường dẫn | Đầu vào / kết quả |
| --- | --- | --- |
| GET | /health | 200 tiến trình hoạt động |
| GET | /ready | 200 kết nối + bảng domains có thể đọc; 503 khi chưa sẵn sàng |
| POST | /api/v1/domains | `{ "name": "Example.VN.", "source": "manual" }` → 201 domain chuẩn hóa; 409 trùng |
| POST | /api/v1/domains/import | `{ "domains": ["example.vn", "bad URL"], "source": "import" }` → 200 created/duplicates/rejected |
| GET | /api/v1/domains | Mảng domain, limit 1–100 (mặc định 50), offset ≥ 0 |
| GET | /api/v1/domains/{id} | Chi tiết domain hoặc 404 |
| POST | /api/v1/scan-jobs | `{ "domain_id": "UUID", "config": { "port": 443, "timeout_seconds": 30 } }` → 201 job queued |
| GET | /api/v1/scan-jobs | Mảng job; lọc domain_id/status; limit/offset như domains |
| GET | /api/v1/scan-jobs/{id} | Job, config, error, timestamps và revision hoặc 404 |
| GET | /api/v1/scan-jobs/{id}/events | Lịch sử theo revision tăng dần hoặc 404 |
| PATCH | /api/v1/scan-jobs/{id}/status | `{ "status": "failed", "expected_revision": 1 }` → 200 job (client chỉ được hủy job queued/running; running/completed do worker đặt); 409 sai trạng thái/revision |

Schema đầy đủ sinh từ Pydantic tại `/openapi.json`, giao diện thử tại `/docs`.
Lỗi nghiệp vụ có `{ "detail": "..." }`; lỗi schema 422 có mảng detail của FastAPI.
UUID sai cú pháp trả 422, UUID đúng nhưng không tồn tại trả 404. Port 1–65535,
timeout 1–120 giây. Input thừa field bị từ chối. Domain cần tên đầy đủ, không nhận
URL/path/port/wildcard/IP/localhost; không giới hạn hậu tố .vn để hỗ trợ mẫu đối chứng.
Chuẩn hóa tên không xác nhận DNS tồn tại hay đích mạng an toàn: worker #3 phải kiểm tra
địa chỉ đích và DNS rebinding trước mỗi kết nối.

Import JSON từ 1–1000 chuỗi, chỉ số rejected bắt đầu từ 0; mỗi giá trị được báo
một lần trong created/duplicates/rejected. Dòng sai không chặn dòng hợp lệ.
Các domain mới commit cùng transaction, dùng savepoint xử lý trùng. Nguồn của
domain đã tồn tại giữ nguyên. Chưa có upload CSV, xóa/sửa domain hoặc API kết quả.

### Mẫu quan sát cho Issue #3

Các fixture JSON tại `tests/fixtures/observations.json` mô tả thành công, timeout
và thiếu dữ liệu. Đây là dữ liệu tổng hợp, không phải kết quả quét thực hay kết luận
NIST/BSI. Trường chưa đo = null/unknown; supported_versions/ciphers không suy từ
negotiated. status quan sát: success, partial, timeout, error, tách khỏi finding status.
raw giữ đầu ra gốc dưới dạng JSON (đầu ra văn bản nằm trong raw.stdout), parameters
ghi điều kiện đo, tool_version ghi bản thực chạy. Bằng chứng finding phải trỏ tới
result_id + đường dẫn trường hoặc raw, kèm giới hạn quan sát.

Ví dụ finding thiếu bằng chứng (chỉ hợp đồng, chưa triển khai engine):

```json
{
  "rule_id": "demo.supported_versions",
  "status": "unknown",
  "severity": "info",
  "evidence": [{"result_id": "fixture-partial", "path": "normalized.supported_versions", "value": null}],
  "rule_source": {"document": "fixture-only", "version": "0", "section": null},
  "recommendation": "Thu thập phép đo liệt kê phiên bản trước khi đánh giá."
}
```

### Khởi tạo và thay đổi schema

`python -m backend.database init` tạo schema ban đầu, không xóa dữ liệu; chạy lại
không làm thay đổi bảng đã có. API không tự tạo bảng khi khởi động. Đây là schema
MVP v0.1: chưa có migration nâng cấp. Khi schema thay đổi phải bổ sung migration
có phiên bản trước khi dùng với dữ liệu cần giữ; không dùng create_all để nâng cấp.
SQLite chỉ phục vụ test/quickstart, không thay thế kiểm tra PostgreSQL.

Cơ sở kỹ thuật: [FastAPI lifespan](https://fastapi.tiangolo.com/advanced/events/),
[dependency CSDL](https://fastapi.tiangolo.com/tutorial/dependencies/) và
[SQLAlchemy version counter](https://docs.sqlalchemy.org/en/20/orm/versioning.html).

## Trạng thái quy tắc

pass, fail, unknown, not_applicable. Mỗi luật phải có id, nguồn, phiên bản, điều kiện, mức độ, bằng chứng cần thiết và khuyến nghị. Ngưỡng và mức độ chưa được xem là đã xác nhận theo NIST/BSI.

## Kiểm chứng

Dùng fixture cho pass/fail/unknown; kiểm tra timeout và lỗi công cụ; đối chiếu mẫu với công cụ độc lập; tăng quy mô thử nghiệm dần. Không đưa kết quả baseline vào kết quả quét mới.
