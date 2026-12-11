# Kiểm chứng evidence adapter — 29/10/2026

Bổ sung 31/10/2026: [lab localhost](../tests/TLS_LAB.md) đã chạy 24 ca TLS 1.2/1.3 bằng Python/OpenSSL, gồm intermediate, chữ ký leaf sai và CRL offline; report ở `lab-results.json`. Kết quả này kiểm chứng một lát cắt certificate/session, không thay trạng thái nghiệm thu adapter scanner bên dưới. Các giới hạn công cụ và phần chưa nghiệm thu được ghi cuối tài liệu lab.

Trạng thái: đã kiểm tra mã nguồn và artifact cục bộ; chưa nghiệm thu collector live. Giữ pipeline Bash. Đây là biên bản kiểm chứng và hợp đồng đầu vào, không phải adapter đã triển khai.

## Bằng chứng hiện có

| Nguồn | Quan sát được | Giới hạn |
| --- | --- | --- |
| `legacy/scripts/02_zgrab_tls.sh` | Gọi zgrab2, giữ `scan.json`, xuất TLS/cipher/issuer theo domain | Chỉ xuất tên cipher, chưa có IANA ID; kiểm certificate.parsed không chứng minh chain/hostname hợp lệ; bỏ www và gộp theo domain không giữ định danh từng session |
| `legacy/data/tls_dict.json` | 6599 record; tập field đã kiểm tra là tls/cipher/issuer | Không có thời điểm, session ID, evidence_refs hoặc field extension cần cho pack |
| `legacy/scripts/04_custom_openssl_curl.sh` | Lấy ALPN từ tls_checker sang dictionary | Kết nối riêng; bỏ qua exit failure và xóa raw cuối script, không đủ provenance gắn với session zgrab2 |
| `legacy/data/custom_dict.json` | 6306 record; tập field đã kiểm tra là alpn | Không được ghép ALPN của kết nối này vào TLS session khác |

Trong PowerShell hiện tại không tìm thấy zgrab2 hoặc tls_checker qua Get-Command; WSL chỉ liệt kê docker-desktop. Chưa kiểm tra engine trong container hay cài thêm công cụ. Không suy từ việc thiếu field trong dictionary rằng engine gốc không hỗ trợ field đó. Artifact lịch sử không có version/session provenance đủ để nghiệm thu runtime hiện tại.

## Ma trận evidence cần nghiệm thu

| Field của observation | Evidence bắt buộc | Hiện trạng adapter |
| --- | --- | --- |
| `encrypt_then_mac` | Extension thực sự được thương lượng trong cùng TLS 1.2 handshake, không chỉ ClientHello offer | Chưa có mapping/fixture raw được kiểm chứng |
| `extended_master_secret` | Extension EMS thực sự được thương lượng trong cùng TLS 1.2 handshake | Chưa có mapping/fixture raw được kiểm chứng |
| `truncated_hmac` | Extension thực sự được thương lượng hoặc evidence đủ xác nhận không thương lượng | Chưa có mapping/fixture raw được kiểm chứng |
| `compression_method` | Compression method được chọn từ cùng handshake, mã số giao thức | Chưa có mapping/fixture raw được kiểm chứng |
| `cipher_id`, `group_id` | IANA ID từ parser/engine đã kiểm chứng, cùng kết nối | Dictionary hiện chỉ giữ tên cipher; chưa có group |
| `handshake_success`, `observed_at`, `evidence_refs` | Kết thúc handshake, thời điểm và raw/checksum của đúng attempt | Không có trong dictionary hiện tại |

Tên field phải khớp JSON rule pack; engine có thể dùng tên khác nhưng adapter phải có mapping đã kiểm chứng. Không điền observation bằng giá trị phỏng đoán để chạy được evaluator.

## Điều kiện nghiệm thu tối thiểu

1. Pin engine version/build và profile; ghi chính xác đường dẫn field trong raw/schema. Giữ raw, stderr, exit code, checksum và ID kết nối; xác nhận field không trộn giữa IP/attempt/probe.
2. Với mỗi extension boolean, có raw fixture chứng minh thương lượng, không thương lượng và trường hợp không thu được. Chỉ trả false khi parser/engine và profile có đủ evidence xác nhận không thương lượng; field bị thiếu, truncated raw, parse lỗi hoặc engine không expose → null/omitted → unknown.
3. Compression có fixture method 0, method khác 0 và thiếu field. Các fixture phải đi qua adapter thật rồi evaluator; fixture tổng hợp hiện tại chỉ kiểm evaluator, chưa nghiệm thu adapter.
4. Kiểm tra full handshake profile: không dùng session cache/ticket/PSK/0-RTT; phân biệt nhận ticket với dùng ticket. Lưu ALPN được chọn từ chính kết nối, không dùng kết quả probe khác.
5. Không nhập trực tiếp dictionary lịch sử vào pack rồi bổ sung evidence_refs giả. Thiếu provenance phải giữ unknown hoặc từ chối ingestion với lý do rõ ràng. Không coi certificate parsed là certificate verified.

Chưa có adapter đáp ứng hợp đồng trên trong checkout hiện tại. Việc xây adapter và chạy lab engine là công việc tích hợp tiếp theo; biên bản này không tuyên bố đã hoàn tất chúng.

## Giới hạn đo Heartbeat và Raw Public Key trong TLS 1.3 (11/12/2026)

`BSI-HEARTBEAT` và `NIST-NO-RAW-PUBLIC-KEY` luôn là `unknown` (`measured_only_on_tls12`) với phiên TLS 1.3.
Đây là giới hạn đo, không phải lỗi chấm. Trong TLS 1.3 (RFC 8446 §4.3.1), máy chủ trả các tiện ích này
trong `EncryptedExtensions`, tức phần đã mã hóa sau ServerHello. ClientHello tự dựng (`scanner/hello_probe.py`)
không đọc được phần này. Evaluator chỉ chấm khi có `probe_fields_by_tls_version.1.3`, mà hiện chưa probe nào
ghi trường đó. Muốn chấm được cần bắt tay TLS 1.3 đầy đủ có quyền đọc tiện ích sau giải mã (ví dụ OpenSSL
`-msg`/`-trace`), việc này chưa làm.
