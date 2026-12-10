# Rule packs — NIST / BSI 1.1.0-draft

**1.1.0-draft (03/12/2026)**: NIST 28 luật, BSI 24 luật, 234 fixture. Lấy từ `tls-vn-security` (nhánh `research/nist-bsi-rules`, commit `d1019c0`, `docs/research/rulepack-draft/`). Bản 1.0.0 / 1.0.1 còn trong lịch sử git (`git show e9922bc:standards/nist-2019.json`). Thay đổi:
- Luật bảng BSI có `unlisted_result: "not_listed"`: giá trị ngoài bảng trả `not_listed / not_in_cited_table`, không trả `fail` (BSI §1). `BSI-VERSION-SESSION` và mọi luật NIST vẫn trả `fail`.
- `NIST-RSA-MINIMUM` là `recommendation` (Bảng 3-1). `NIST-COMPRESSION` áp dụng TLS 1.0–1.2.
- Luật mới đọc các trường quan sát mà bộ quét chưa xuất (`accepts_ssl`, `accepts_tls10`, `signature_scheme`, `heartbeat`, `ocsp_stapled`, `audience`...). Thiếu trường thì luật trả `unknown / evidence_missing`.
- Bốn AI trích độc lập; chưa có người duyệt độc lập. `[CẦN DUYỆT]`

Phần dưới đây mô tả bản 1.0.x và vẫn đúng với 16 luật cũ.


Ngày kiểm tra nguồn: 29/10/2026. Có 16 rule chạy được và 113 observation fixture. Đây là **pack tiêu chí phiên quan sát**, không phải chứng nhận tuân thủ toàn bộ endpoint/domain. Không có phép tổng hợp COMPLIANT trong evaluator này.

## Nguồn được khóa

- `nist-2019.json`: [NIST SP 800-52 Rev.2, August 2019](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf?download=1).
- `bsi-2026.json`: [BSI TR-02102-2, edition 2026-01, 27/01/2026](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=10).

PDF thực tế ở `sources/`, SHA-256 trong từng pack; loader kiểm tra hash trước khi chạy. URL BSI có v=10 nhưng **nội dung tải là 2026-01**, không suy edition từ tham số URL/search snippet. Text trích bằng pdftotext dùng để soát và không đưa vào Git. Nguồn đã được assistant đọc, đối chiếu; chưa có review độc lập của chuyên gia. NIST là đối chiếu cố định edition 2019, không phải tập hợp mọi cập nhật FIPS đến hiện tại.

## Cách chạy

```powershell
python -m unittest discover -s tests -p test_rulepacks.py -v
python -m standards.evaluate nist-2019 standards/example-session.json
python -m standards.evaluate bsi-2026 standards/example-session.json
```

Python standard library, không thêm dependency hoặc thay pipeline Bash. Đây là evaluator tham chiếu offline để kiểm chứng predicates trước khi tích hợp vào tls-vn-security. Không tự chạy scanner hoặc truy cập mạng.

## Hợp đồng observation

Một object là **một session đã hoàn tất**, không phải dữ liệu tổng hợp nhiều IP/attempt. Adapter phải bảo đảm field cùng session và cung cấp:

- `observed_at`: ISO-8601 có timezone; so mốc ngày theo UTC, không dùng thời gian hiện tại.
- `handshake_success`: boolean; `tls_version`: `1.0`, `1.1`, `1.2`, `1.3` dạng chuỗi.
- `evidence_refs`: danh sách ID/đường dẫn raw không rỗng. Evaluator không tự xác minh nội dung raw; adapter/ingestion chịu trách nhiệm kiểm checksum và liên kết.
- `cipher_id`, `group_id`: số nguyên IANA 16-bit, không nhận tên OpenSSL hoặc suy bằng substring.
- `certificate_version`: số phiên bản dễ đọc (3), không phải số DER (2).
- `certificate_key_algorithm`, `certificate_key_bits`: thuật toán và bit của khóa leaf, không lấy từ key exchange.
- `authentication`, `key_exchange`: context đã chuẩn hóa; không suy PSK/PFS từ tên cipher TLS 1.3.
- Các extension boolean chỉ là false khi đã có evidence xác định không thương lượng; thiếu dữ liệu dùng null/không có field.
- `pfs_unavailable`, `plaintext_injection_prevented`: context do người vận hành xác nhận và có evidence riêng, không suy từ mạng. Thiếu context → unknown.

Evaluator trả từng rule với status/reason/scope/section/evidence. Sai kiểu dữ liệu hoặc thiếu trường cần thiết → unknown, không âm thầm ép kiểu. Rule ID/pack không tồn tại hoặc source hash sai → lỗi thực thi, không tiếp tục đánh giá.

## Ma trận rule đã kiểm tra

| Rule | Nguồn | Phát biểu giới hạn |
| --- | --- | --- |
| NIST-CIPHER12-GENERAL-LIST | 3.3.1.1.1–5, tr.16–19 | Thành viên danh sách general-use, 56 cipher; không đánh giá ngoại lệ Appendix C/D |
| NIST-CIPHER13-LIST | 3.3.1.2, tr.19 | Thành viên danh sách TLS 1.3, 4 cipher |
| NIST-COMPRESSION | 3.7, tr.32 | Phiên TLS 1.2 dùng null compression |
| NIST-CERT-VERSION | 3.2.1, tr.10 | Leaf có X.509 version 3 |
| NIST-RSA-MINIMUM | Table 3-1, tr.11 | Kiểm tra riêng ngưỡng RSA 2048 bit; không chứng nhận mọi độ dài/parameter |
| BSI-VERSION-SESSION | Table 2, tr.6 | Phiên bản quan sát thuộc khuyến nghị trong thời hạn |
| BSI-CIPHER12-LIST | Tables 3–4, tr.7–8 | Danh sách cipher certificate-based và thời hạn; chưa đủ để kết luận phù hợp toàn bộ |
| BSI-CBC-ETM | 3.3.4.5 và chú thích Table 3 | CBC trong danh sách cần EtM |
| BSI-STATIC-FALLBACK | 3.3.1.2, tr.8 | Static fallback có context PFS không khả dụng |
| BSI-CIPHER13-LIST | Table 13, tr.14 | Danh sách 3 cipher TLS 1.3 và thời hạn |
| BSI-GROUP12-LIST | Table 6, tr.9 | Named group TLS 1.2 và thời hạn |
| BSI-GROUP13-LIST | Table 10, tr.12–13 | Named group TLS 1.3 và thời hạn |
| BSI-RSA-MINIMUM | Table 14, tr.15 | Ngưỡng riêng 3000 bit, không tự đổi thành 3072 |
| BSI-EMS | 3.3.4.7, tr.11 | Phiên TLS 1.2 thương lượng EMS |
| BSI-TRUNCATED-HMAC | 3.3.4.2, tr.10 | Phiên TLS 1.2 không thương lượng truncated_hmac |
| BSI-COMPRESSION-CONDITIONAL | 3.3.4.3, tr.10 | Null compression khi không bảo đảm ngăn plaintext injection |

Mỗi rule có applicability, field/type, predicate, claim scope, nguồn mục/trang và phiên bản. `pass` của LIST chỉ là **thành viên bảng**, không phải “cipher được phê duyệt đầy đủ”. Ví dụ CBC BSI được liệt kê nhưng thiếu evidence EtM vẫn chưa đạt điều kiện; static DH/ECDH còn cần context ngoại lệ. NIST RSA transport không thuộc general list có thể thuộc Appendix D: LIST fail không được chuyển thẳng thành NIST NON_COMPLIANT.

## Trạng thái và thời gian

- Thiếu evidence, session không thành công hoặc nguồn rule chưa review → unknown.
- Phiên bản/context đã biết và không thuộc đối tượng của rule → not_applicable.
- Dữ liệu đủ → chạy đúng predicate bảng/ngưỡng/boolean, không suy rộng sang các session chưa đo.
- BSI dùng ngày observed_at và hạn cuối năm. DHE TLS 1.2 trong bảng hết hạn cuối 2029; TLS 1.2 cuối 2031. Dấu `+` không phải vô hạn: vượt horizon ghi unknown, cần edition mới.
- Không áp dụng ngược edition BSI 2026 cho observation trước 27/01/2026. NIST pack chỉ áp dụng từ tháng xuất bản 08/2019.
- Metadata requirement_level trong pack mô tả tiêu chí/khuyến nghị, chưa phải quyết định rule bắt buộc của một profile tuân thủ. Backend phải có profile scope được review trước khi tổng hợp.

## Coverage chưa được thực hiện

Các phần dưới đây **không được coi là pass hoặc NA vì thiếu trong pack**. Backend muốn tổng hợp phạm vi rộng hơn phải tạo finding unknown với reason `rule_not_implemented` hoặc giới hạn công bố đúng tập rule trên:

- Khả năng hỗ trợ TLS 1.2/1.3 và legacy toàn endpoint: cần evidence probe cùng context ngoại lệ; không thể suy từ một session.
- NIST Appendix C/D, điều kiện chuyển tiếp theo tài liệu liên quan, key-exchange strength, named-group approval và FIPS module validation.
- Xác minh chain, hostname, thời hạn, thu hồi, EKU/SAN, thuật toán và tham số chữ ký đầy đủ. Không biến hash SHA-256 thành chứng nhận chữ ký hợp lệ.
- BSI signature Tables 7/8/11/12, minimum ECDSA/DH, ưu tiên Brainpool khi có thể, PSK/0-RTT, secure renegotiation, heartbeat và điều kiện vận hành khác.
- FIPS module, RNG, lưu/xóa private keys và các biện pháp nội bộ không thể kiểm chứng chỉ bằng handshake.

Đây là coverage chủ đích của bản đầu, không phải tuyên bố đã triển khai toàn bộ đề cương. Các rule chứng chỉ và chữ ký sẽ cần adapter evidence đã kiểm chứng thay vì thêm phép so chuỗi tên thuật toán.

## Bằng chứng kiểm tra và tích hợp

`fixtures.json` chứa 113 trường hợp với expected status/reason; gồm biên 2047/2048, 2999/3000, CBC thiếu EtM, Brainpool khác mã giữa phiên bản, hạn 2029/2031/2032+, timezone thiếu, boolean giả số nguyên, source chưa review và session không thành công. `tests/test_rulepacks.py` chạy fixture, kiểm tra coverage fixture và hash PDF. Các fixture là dữ liệu tổng hợp, không phải phép quét live.

Không sửa scanner/normalizer để “điền đủ” evidence. Adapter chưa thu được field phải giữ unknown. Kết quả ví dụ không được dùng làm kết quả nghiên cứu thật. Khi chuyển sang backend, pin cả pack version, pack hash và source hash; không thay bảng dưới cùng version của một pack đã phát hành.

## Bản vá 29/10/2026 và hợp đồng tích hợp

BSI 1.0.1 bổ sung horizon 2032+ cho RSA minimum; sau 31/12/2032 UTC trả unknown. Evaluator kiểm miền IANA 16-bit trước khi quyết định applicability của cipher/group. Fixture bổ sung biên âm/65536/boolean, biên hợp lệ ngoài danh sách, ngày cuối horizon và chuyển timezone. Bảng BSI và 56 cipher NIST không đổi.

Applicability endpoint NIST và hợp đồng hiển thị coverage nằm ở [DESIGN_SPEC.md](../docs/DESIGN_SPEC.md) mục 7.2 và 8.2; đây là đặc tả cho bước tích hợp, không phải tính năng mới của evaluator session. Kiểm chứng adapter hiện tại và các điều kiện còn thiếu: [ADAPTER_EVIDENCE.md](ADAPTER_EVIDENCE.md). Fixture extension bị thiếu xác nhận evaluator giữ unknown; không thay thế kiểm chứng collector live.
