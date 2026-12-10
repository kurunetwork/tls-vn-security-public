# Công cụ bổ sung: khảo sát và quyết định

Khảo sát ngày 05/12/2026: Gemini tra cứu web (giấy phép, ngày phát hành), Codex đối chiếu với mã
nguồn (rule nào thiếu trường gì). Thông tin giấy phép và ngày phát hành lấy từ trang chính thức
tại thời điểm khảo sát; mục ghi "chưa xác minh" là chưa kiểm được.

Nguyên tắc chọn: giấy phép dễ dãi (MIT/BSD/ISC/Apache-2.0), không tự gửi dữ liệu cho bên thứ ba
khi người dùng chưa đồng ý, không thêm tải lớn lên máy chủ được quét. Đã loại từ trước: sslyze
(AGPL-3.0), testssl.sh (GPL-2.0).

## Đã làm (không cần thư viện mới, không gọi bên thứ ba)

| Việc | Lấp khoảng trống nào | Cách làm |
|---|---|---|
| Ghim một IP cho mọi phép đo phụ | Kết quả không lệch khi DNS trả IP khác giữa các lần kết nối | `scanner/native.py`, chỉ tra DNS một lần mỗi lượt quét, dùng lại IP của lần bắt tay đầu với SNI/Host là tên miền |
| Thử nối lại phiên TLS 1.3 | Đo trực tiếp 3 rule trước đây "ngoài phạm vi đo": 0-RTT (`NIST-NO-EARLY-DATA`, `BSI-NO-EARLY-DATA`) và chế độ PSK (`BSI-PSK-MODE`), đưa số rule ngoài phạm vi từ 6 xuống 3 và độ đầy đủ tính trên 52 rule | `openssl s_client -sess_out/-sess_in -early_data`, chỉ gửi `HEAD`; chấp nhận/từ chối dữ liệu sớm chỉ kết luận trên phiên thực sự nối lại; chế độ PSK (`1` `psk_dhe_ke` / `0` `psk_ke`) đọc từ `pre_shared_key` và `key_share` trong `ServerHello` phiên nối lại, ngược lại giữ `unknown`. Khi phiên nối lại báo "Early data was not sent", đọc `Max Early Data` của vé phiên bằng `openssl sess_id` (chỉ giữ con số); `0` nghĩa là máy chủ không hề mời 0-RTT (RFC 8446 mục 4.6.1) nên ghi là không chấp nhận |
| Nạp lô lớn có thể chạy tiếp + đo nhiều worker | Phân tích hiệu năng mà đề cương yêu cầu; `docker compose up --scale worker=N` an toàn theo khóa `revision` | `scripts/queue_batch.py` (chạy tiếp được, cần `--yes` khi quá 100 job live), `scripts/benchmark_workers.py` (máy quét giả); kết quả PostgreSQL trong [VALIDATION.md](VALIDATION.md) |

## Cần người dùng quyết định (tạm gác)

| Công cụ | Giấy phép | Lợi ích | Vì sao cần quyết định |
|---|---|---|---|
| dnspython | ISC | Kiểm tra CAA, DNSSEC, DANE/TLSA, lấy mọi IP A/AAAA | Thêm thư viện mới; mở rộng phạm vi ngoài NIST/BSI hiện có |
| ProjectDiscovery tlsx | MIT | Liệt kê đủ bộ mã, quét mọi IP, song song, JARM | Thêm binary Go; nhiều kết nối hơn tới mỗi máy chủ |
| zgrab2 | Apache-2.0 / ISC | Đúng công cụ đề cương nêu; quét diện rộng | Thêm binary Go; cần kiểm tra ánh xạ dữ liệu trước khi dùng để chấm |
| pyhanko-certvalidator (≥ 0.33.0) | MIT | Kiểm tra thu hồi chứng chỉ OCSP/CRL | Gửi truy vấn tới máy chủ OCSP/CRL của CA (bên thứ ba) |
| crt.sh | Dịch vụ công cộng | Tra cứu Certificate Transparency | Gửi tên miền cho Sectigo; giới hạn tốc độ |
| OSV API | Apache-2.0 (mã), dữ liệu CC-BY | Tra CVE theo phiên bản máy chủ lộ ra | Gọi bên thứ ba; dễ báo nhầm vì bản vá ngược |
| tlsref/data (kế thừa Mozilla SSL Config Generator) | MPL-2.0 | Mẫu cấu hình theo từng loại/phiên bản máy chủ | MPL-2.0 là copyleft theo tệp; khuyến nghị Mozilla không trùng hẳn NIST/BSI |
| TLS-Scanner (TLS-Attacker) | Apache-2.0 | Thăm dò TLS sâu (resumption, lỗ hổng) | Cần thêm Java (~200 MB), chậm, nhiều gói tin |
| Quét live toàn bộ 6.599 tên miền baseline | — | Số liệu thực nghiệm quy mô lớn | Quét hàng nghìn máy chủ của bên thứ ba; ước tính 8–18 giờ với 1 worker |

## Không dùng

| Công cụ | Lý do |
|---|---|
| JA4+ (FoxIO) | Giấy phép FoxIO 1.1 không phải mã nguồn mở dễ dãi |
| MDN HTTP Observatory | MPL-2.0 và cần thêm Node.js; ngoài phạm vi TLS của đề tài |

## Nguồn

- dnspython: https://github.com/rthalley/dnspython
- tlsx: https://github.com/projectdiscovery/tlsx
- zgrab2: https://github.com/zmap/zgrab2
- pyhanko-certvalidator: https://pypi.org/project/pyhanko-certvalidator/
- crt.sh: https://crt.sh/
- OSV: https://osv.dev/
- tlsref: https://github.com/tlsref/data
- TLS-Scanner: https://github.com/tls-attacker/TLS-Scanner
- JA4+: https://github.com/FoxIO-LLC/ja4
- Let's Encrypt kết thúc OCSP: https://letsencrypt.org/2024/12/05/ending-ocsp/
