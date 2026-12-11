# Tám chủ đề đánh giá TLS

Đồ án trình bày 56 quy tắc theo 8 chủ đề để dễ đọc kết quả và ôn tập. Bộ đánh giá vẫn xét từng quy tắc. Điểm rủi ro lấy từ các quy tắc không đạt và chỉ phạt một lần cho mỗi nhóm yêu cầu cùng mã.

**Ngoài phạm vi đo** là nhãn cho những quy tắc cần thông tin quản trị hoặc bối cảnh vận hành mà lần quét từ bên ngoài không quan sát được. Khi thiếu bằng chứng, kết quả là **Chưa đủ dữ liệu**, không tính là không đạt. Mọi phép đo phụ trong một lượt quét đều dùng lại IP của lần bắt tay đầu (chỉ tra DNS một lần mỗi lượt quét) với SNI/Host là tên miền.

Trong các bảng, NIST là NIST SP 800-52r2 và BSI là BSI TR-02102-2. Dấu **—** ở cột mức nghĩa là mã đánh giá không khai báo mức bắt buộc hay khuyến nghị cho quy tắc đó. Mục nguồn của ba quy tắc bổ sung được ghi theo thông tin trong mã đánh giá.

## 1. Phiên bản giao thức

### Chủ đề này là gì

Phiên bản TLS quy định cách trình duyệt và máy chủ thiết lập kết nối bảo mật. Máy chủ có thể chấp nhận nhiều phiên bản, còn mỗi phiên bắt tay chỉ chọn một phiên bản.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-TLS12-SUPPORTED` | Hỗ trợ TLS 1.2 | NIST | Bắt buộc | 3.1, tr. 8 |
| `NIST-TLS13-SUPPORTED` | Hỗ trợ TLS 1.3 | NIST | Bắt buộc | 3.1, tr. 8 |
| `NIST-GOVONLY-NO-TLS10` | Từ chối TLS 1.0 trên máy chủ chỉ phục vụ chính phủ | NIST | Bắt buộc | 3.1, tr. 8 |
| `NIST-GOVONLY-NO-TLS11` | Từ chối TLS 1.1 trên máy chủ chỉ phục vụ chính phủ | NIST | Khuyến nghị | 3.1, tr. 8 |
| `NIST-FALLBACK-SCSV` | Từ chối hạ phiên bản có tín hiệu TLS_FALLBACK_SCSV | NIST | Bắt buộc | 3.4.2.1, tr. 24 |
| `BSI-VERSION-SESSION` | Phiên dùng phiên bản TLS được khuyến nghị | BSI | Khuyến nghị | 3.2 Bảng 2, tr. 6 |
| `BSI-NO-TLS10` | Không chấp nhận TLS 1.0 | BSI | Khuyến nghị | 3.2, tr. 6 |
| `BSI-NO-TLS11` | Không chấp nhận TLS 1.1 | BSI | Khuyến nghị | 3.2, tr. 6 |
| `BSI-TLS13-SUPPORTED` | Hỗ trợ TLS 1.3 | BSI | Khuyến nghị | 3.2, tr. 6 |

### Đo thế nào

Lớp `ssl` của Python ghi phiên bản đã đàm phán vào `tls_version` và thử bắt tay lại với từng phiên bản được khóa riêng. Bắt tay thành công đúng phiên bản trên cùng IP cho bằng chứng hỗ trợ (`accepts_tls10`, `accepts_tls11`, `tls13_supported`). Cảnh báo từ chối phiên bản trên cùng IP mới cho kết quả từ chối, còn hết thời gian chờ thì chưa đủ dữ liệu.

Phép thử ClientHello tự dựng kiểm tra máy chủ có trả cảnh báo `inappropriate_fallback` khi được chào TLS 1.1 kèm `TLS_FALLBACK_SCSV` hay không (`fallback_scsv_rejected`). Quy tắc NIST này áp dụng khi có bằng chứng máy chủ hỗ trợ TLS dưới 1.2 và từ chối TLS 1.3.

### Vì sao quan trọng

Khi máy chủ giữ phiên bản cũ để tương thích, một số kết nối vẫn có thể dùng cơ chế bảo vệ đời cũ. Tín hiệu SCSV giúp máy chủ nhận ra lần thử lại ở phiên bản thấp hơn không phù hợp, qua đó chống ép hạ phiên bản.

### Ngoài phạm vi đo

- `NIST-GOVONLY-NO-TLS10` — Chỉ áp dụng cho máy chủ chỉ phục vụ cơ quan chính phủ Mỹ; quét từ ngoài không biết đối tượng phục vụ.
- `NIST-GOVONLY-NO-TLS11` — Chỉ áp dụng cho máy chủ chỉ phục vụ cơ quan chính phủ Mỹ; quét từ ngoài không biết đối tượng phục vụ.

### Câu hỏi có thể gặp

- **TLS 1.0 còn bật cho biết gì?** BSI có khuyến nghị tắt TLS 1.0. Để áp dụng quy tắc NIST ở đây còn cần biết máy chủ có chỉ phục vụ cơ quan chính phủ Mỹ hay không.

## 2. Bộ mã

### Chủ đề này là gì

Bộ mã là tổ hợp thuật toán bảo vệ một kết nối. Tên bộ mã TLS 1.2 thường cho biết cả cách trao đổi khóa và xác thực. TLS 1.3 chọn nhóm trao đổi khóa riêng với bộ mã.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-CIPHER12-GENERAL-LIST` | Bộ mã TLS 1.2 thuộc danh mục dùng chung | NIST | Bắt buộc | 3.3.1.1.1–3.3.1.1.5, tr. 16–19 |
| `NIST-CIPHER13-LIST` | Bộ mã TLS 1.3 thuộc danh mục | NIST | Bắt buộc | 3.3.1.2, tr. 19 |
| `NIST-RSA-KEX-D1` | Bộ mã chuyển khóa RSA thuộc Mục D.1 | NIST | Khuyến nghị | D.1, tr. 51 |
| `NIST-NO-NULL-ANON` | Không chấp nhận bộ mã NULL hoặc ẩn danh | NIST | Bắt buộc | 2.1, tr. 4 |
| `BSI-CIPHER12-LIST` | Bộ mã TLS 1.2 dùng chứng chỉ thuộc danh mục | BSI | Khuyến nghị | 3.3.1.1–3.3.1.2 Bảng 3–4, tr. 7–8 |
| `BSI-CIPHER13-LIST` | Bộ mã TLS 1.3 thuộc danh mục | BSI | Khuyến nghị | 3.4.4 Bảng 13, tr. 14 |
| `BSI-TRUNCATED-HMAC` | Phiên TLS 1.2 không dùng HMAC rút gọn | BSI | Khuyến nghị | 3.3.4.2, tr. 10 |

### Đo thế nào

Lớp `ssl` đọc mã IANA của bộ mã đã đàm phán (`cipher_id`) và kiểu trao đổi khóa nếu nhận diện được (`key_exchange`). Bộ đánh giá tra danh mục theo phiên bản và bối cảnh áp dụng; khi phiên TLS 1.2 đàm phán một bộ mã chuyển khóa RSA thuộc Phụ lục D.1, hệ thống trả `Không áp dụng` (`covered_by_appendix_D.1`) cho quy tắc bắt buộc `NIST-CIPHER12-GENERAL-LIST` và đánh giá riêng bằng quy tắc khuyến nghị `NIST-RSA-KEX-D1`. ClientHello tự dựng thử các bộ mã NULL hoặc ẩn danh trong TLS 1.2 và 1.0 (`accepts_null_or_anon`), và đọc phần mở rộng HMAC rút gọn mà máy chủ chọn khi thử TLS 1.2 (`truncated_hmac`).

### Vì sao quan trọng

Bộ mã NULL bỏ phần mã hóa, còn bộ mã ẩn danh bỏ xác thực danh tính bên kia. Bộ mã chuyển khóa RSA thiếu forward secrecy, nên lộ khóa riêng về sau có thể làm lộ lưu lượng cũ đã bị ghi lại.

### Câu hỏi có thể gặp

- **Ngoài danh mục có nghĩa gì?** Giá trị quan sát được vắng trong bảng của phiên bản chuẩn đang dùng. Cần thêm căn cứ để kết luận giá trị đó không an toàn.
- **Phép đo có liệt kê hết bộ mã không?** Nó ghi bộ mã của phiên đã đàm phán và thử riêng một vài nhóm, như NULL hoặc ẩn danh.

## 3. Trao đổi khóa và đường cong

### Chủ đề này là gì

Trao đổi khóa là bước hai bên tạo ra khóa bí mật chung cho phiên. Nhóm hoặc đường cong, chẳng hạn P-256, là tham số dùng trong bước đó.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-EC-P256-P384` | Chấp nhận ít nhất một nhóm P-256 hoặc P-384 | NIST | Bắt buộc | 3.4.2.2, tr. 24 |
| `BSI-GROUP12-LIST` | Nhóm trao đổi khóa TLS 1.2 thuộc danh mục | BSI | Khuyến nghị | 3.3.2 Bảng 6, tr. 9 |
| `BSI-GROUP13-LIST` | Nhóm trao đổi khóa TLS 1.3 thuộc danh mục | BSI | Khuyến nghị | 3.4.2 Bảng 10, tr. 12–13 |
| `BSI-STATIC-FALLBACK` | Điều kiện dùng (EC)DH tĩnh khi không có PFS | BSI | Khuyến nghị | 3.3.1.2, tr. 8 |
| `BSI-PSK-MODE` | Chế độ PSK khi nối lại phiên TLS 1.3 | BSI | Khuyến nghị | 3.4.1 Bảng 9, tr. 12 |

### Đo thế nào

`openssl s_client` báo nhóm đã chọn (`group_id`) trên kết nối bổ sung cùng IP. Máy quét chỉ gán nhóm khi khớp phiên bản TLS và, với TLS 1.2, khớp cả bộ mã. BSI đối chiếu nhóm của phiên ECDHE hoặc DHE với bảng tương ứng. Với quy tắc NIST, ClientHello tự dựng thử bộ mã EC, rồi chào ECDHE với P-256 hoặc P-384 để xem máy chủ có chọn được ít nhất một nhóm (`accepts_ec_suites`, `supports_p256_or_p384`).

Với `BSI-PSK-MODE`, khi máy chủ hỗ trợ TLS 1.3, `openssl s_client` thử nối lại phiên trên cùng IP (`-sess_out`/`-sess_in -early_data`, chỉ gửi `HEAD`) và đọc phần mở rộng `pre_shared_key` và `key_share` trong `ServerHello` của phiên đã nối lại để ghi `resumption_psk_mode` (`1` = `psk_dhe_ke`, `0` = `psk_ke`); nếu không nối lại được phiên hoặc không đọc được thì giữ `unknown`.

### Vì sao quan trọng

ECDHE và DHE dùng khóa trao đổi tạm thời để có forward secrecy. Tính chất này bảo vệ dữ liệu cũ đã bị ghi lại nếu khóa riêng dài hạn của máy chủ bị lộ về sau.

### Ngoài phạm vi đo

- `BSI-STATIC-FALLBACK` — Chỉ áp dụng khi máy chủ không thể dùng PFS; điều kiện này không quan sát được từ bên ngoài.

### Câu hỏi có thể gặp

- **Thấy máy chủ chọn X25519 thì có kết luận được nó từ chối P-256 không?** Cần xem phép thử riêng. Nhóm được chọn trong một lần bắt tay chỉ cho biết kết quả của lần đó.

## 4. Chứng chỉ

### Chủ đề này là gì

Chứng chỉ X.509 giúp máy khách xác minh danh tính máy chủ. CA ký chứng chỉ, trong đó có khóa công khai, thông tin tên miền và thời hạn hiệu lực.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-CERT-VERSION` | Phiên bản X.509 của chứng chỉ máy chủ | NIST | Bắt buộc | 3.2.1, tr. 10 |
| `NIST-RSA-MINIMUM` | Độ dài tối thiểu của khóa RSA | NIST | Khuyến nghị | 3.2.1 Bảng 3-1, tr. 11 |
| `NIST-CERT-ECDSA-CURVE` | Chứng chỉ ECDSA dùng đường cong P-256 hoặc P-384 | NIST | Khuyến nghị | 3.2, tr. 9 |
| `NIST-CERT-AIA-OCSP` | Chứng chỉ máy chủ có địa chỉ OCSP trong AIA | NIST | Bắt buộc | 3.2, tr. 9 |
| `NIST-CERT-EKU-SERVERAUTH` | Chứng chỉ có mục đích xác thực máy chủ | NIST | Khuyến nghị | 3.2.1 Bảng 3-1, tr. 12 |
| `NIST-CERT-NO-ANY-EKU` | Chứng chỉ không có EKU cho mọi mục đích | NIST | Khuyến nghị | 3.2.1 Bảng 3-1, tr. 12 |
| `NIST-CERT-SAN` | Chứng chỉ có trường tên thay thế (SAN) | NIST | Khuyến nghị | 3.2.1 Bảng 3-1, tr. 12 |
| `NIST-CERT-VALIDITY-3Y` | Thời hạn chứng chỉ tối đa 3 năm | NIST | Khuyến nghị | 3.2.1 Bảng 3-1, tr. 11 |
| `NIST-SCT` | Có dấu thời gian SCT cho chứng chỉ tin cậy công khai | NIST | Khuyến nghị | 3.4.2.15, tr. 28 |
| `NIST-OCSP-STAPLING` | Máy chủ gửi kèm phản hồi OCSP khi được yêu cầu | NIST | Bắt buộc | 3.4.1.5, tr. 23 |
| `NIST-NO-RAW-PUBLIC-KEY` | Không đàm phán khóa công khai thô của máy chủ | NIST | Bắt buộc | 3.4.3, tr. 28 |
| `BSI-RSA-MINIMUM` | Độ dài tối thiểu của khóa RSA | BSI | Khuyến nghị | 3.6.1 Bảng 14, tr. 15 |
| `BSI-ECDSA-MINIMUM` | Độ dài tối thiểu của khóa ECDSA | BSI | Khuyến nghị | 3.6.1 Bảng 14, tr. 15 |
| `project.certificate_trust` | Xác minh chứng chỉ máy chủ | Đồ án | — | `observations` |

### Đo thế nào

`cryptography` đọc chứng chỉ máy chủ để lấy phiên bản, loại và độ dài khóa, đường cong, SAN, EKU, mục OCSP trong AIA và thời hạn (`certificate_version`, `certificate_key_algorithm`, `certificate_key_bits`, `certificate_curve`, `certificate_san_present`, `certificate_eku_server_auth`, `certificate_eku_any`, `certificate_aia_ocsp_present`, `certificate_validity_within_3y`). Một lần bắt tay riêng bằng `ssl` có bật xác minh cho kết quả `certificate_verified`.

`openssl s_client` yêu cầu phản hồi OCSP gửi kèm (`ocsp_stapled`), còn ClientHello tự dựng thử trên TLS 1.2 xem máy chủ có chọn khóa công khai thô (`raw_public_key_accepted`; các phiên TLS 1.3 giữ `Chưa đủ dữ liệu` vì phép thử chỉ đo trên TLS 1.2). Với SCT, `cryptography` chỉ đọc dấu nhúng trong chứng chỉ (`sct_present`). Nếu thiếu dấu nhúng, máy quét giữ chưa đủ dữ liệu vì SCT còn có thể được gửi qua phần mở rộng TLS.

### Vì sao quan trọng

Kiểm tra chuỗi CA, tên miền và thời hạn giúp máy khách tránh tin nhầm máy chủ. OCSP stapling giúp máy chủ gửi sẵn thông tin thu hồi để máy khách đỡ phải hỏi CA. SCT cho biết chứng chỉ đã được ghi vào nhật ký công khai.

### Câu hỏi có thể gặp

- **Có địa chỉ OCSP trong AIA đã đủ để biết chứng chỉ còn hiệu lực chưa?** Địa chỉ chỉ cho biết nơi hỏi trạng thái thu hồi. Máy quét ghi địa chỉ và phản hồi gửi kèm, không tự tra OCSP hoặc CRL.

## 5. Thuật toán chữ ký

### Chủ đề này là gì

Máy chủ dùng chữ ký số trong lúc bắt tay để chứng minh mình giữ khóa riêng tương ứng. Chữ ký trên chứng chỉ do bên cấp chứng chỉ tạo ra để xác nhận thông tin gắn với khóa công khai.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-CERT-CHAIN-HASH` | Hàm băm chữ ký trong chuỗi có ít nhất 224 bit | NIST | Bắt buộc | 3.3.3, tr. 21 |
| `BSI-SIG12-LIST` | Chữ ký trao đổi khóa TLS 1.2 thuộc danh mục | BSI | Khuyến nghị | 3.3.3 Bảng 7-8, tr. 10 |
| `BSI-SIG13-CERTVERIFY` | Chữ ký CertificateVerify TLS 1.3 thuộc danh mục | BSI | Khuyến nghị | 3.4.3 Bảng 11, tr. 13 |
| `BSI-CERT-SIG13` | Chữ ký chứng chỉ trong TLS 1.3 thuộc danh mục | BSI | Khuyến nghị | 3.4.3 Bảng 12, tr. 13–14 |

### Đo thế nào

`openssl s_client` đọc thuật toán ký lúc bắt tay (`signature_scheme`), tương ứng với ServerKeyExchange ở TLS 1.2 hoặc CertificateVerify ở TLS 1.3. Máy quét chỉ gán kết quả khi khớp IP, phiên bản và chứng chỉ máy chủ, đồng thời khớp bộ mã đối với TLS 1.2.

`cryptography` đọc thuật toán ký trên chứng chỉ máy chủ (`certificate_signature_scheme`), có dùng thông tin của bên cấp khi cần. Nó cũng tìm hàm băm chữ ký có đầu ra ngắn nhất trong chuỗi máy chủ gửi (`chain_min_signature_hash_bits`), bỏ qua chữ ký tự ký của gốc và các chữ ký EdDSA khi tính số bit băm.

### Vì sao quan trọng

Chữ ký lúc bắt tay giúp xác thực máy chủ, còn chữ ký của CA giúp xác minh chứng chỉ. Đối chiếu hai loại bằng chứng riêng giúp phát hiện trường hợp một bên dùng thuật toán ngoài danh mục, hoặc một chứng chỉ trong chuỗi dùng hàm băm dưới ngưỡng NIST.

### Câu hỏi có thể gặp

- **Khóa RSA trong chứng chỉ có cho biết thuật toán ký lúc bắt tay không?** Độ dài khóa và thuật toán ký là hai phép kiểm riêng. Đọc kết quả `signature_scheme` để biết thuật toán ký lúc bắt tay.

## 6. Phần mở rộng bảo mật

### Chủ đề này là gì

TLS có các phần mở rộng để bổ sung cách bảo vệ hoặc báo cho bên kia biết tính năng được dùng. Ví dụ, EMS ràng buộc khóa phiên với toàn bộ cuộc bắt tay, còn ALPN chọn giao thức ứng dụng như HTTP/2.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-ETM-CBC` | Phiên dùng CBC có Encrypt-then-MAC | NIST | Bắt buộc | 3.4.2.7, tr. 26 |
| `BSI-CBC-ETM` | Phiên dùng CBC có Encrypt-then-MAC | BSI | Khuyến nghị | 3.3.1.1 (ghi chú) và 3.3.4.5, tr. 8, 11 |
| `NIST-EMS` | Phiên dùng Extended Master Secret | NIST | Bắt buộc | 3.4.1.3, tr. 23 |
| `BSI-EMS` | Phiên TLS 1.2 dùng Extended Master Secret | BSI | Khuyến nghị | 3.3.4.7, tr. 11 |
| `NIST-RENEG-INFO` | Máy chủ báo hỗ trợ đàm phán lại an toàn | NIST | Bắt buộc | 3.4.1.1, tr. 22 |
| `BSI-RENEG-INFO` | Máy chủ báo hỗ trợ đàm phán lại an toàn | BSI | Khuyến nghị | 3.3.4.1, tr. 10 |
| `BSI-CLIENT-RENEG` | Từ chối đàm phán lại do máy khách khởi tạo | BSI | Khuyến nghị | 3.3.4.1, tr. 10 |
| `NIST-NO-EARLY-DATA` | Không chấp nhận dữ liệu 0-RTT khi nối lại phiên | NIST | Khuyến nghị | 3.6, tr. 32 |
| `BSI-NO-EARLY-DATA` | Không chấp nhận dữ liệu 0-RTT | BSI | Khuyến nghị | 3.4.1, tr. 12 |
| `project.alpn_observed` | Giao thức ứng dụng được đàm phán qua ALPN | Đồ án | — | `observations` |

### Đo thế nào

`openssl s_client` đọc các dấu hiệu máy chủ đã chọn Encrypt-then-MAC (`encrypt_then_mac`), EMS (`extended_master_secret`) và đàm phán lại an toàn (`secure_renegotiation`). Với Encrypt-then-MAC, bộ đánh giá xét các bộ mã CBC thuộc phạm vi quy tắc. Khi đã thấy máy chủ hỗ trợ TLS 1.2, OpenSSL thử một yêu cầu đàm phán lại từ máy khách và đọc kết quả (`client_renegotiation_accepted`); quy tắc `BSI-CLIENT-RENEG` được đánh giá từ phép thử TLS 1.2 độc lập này kể cả khi phiên chính đàm phán TLS 1.3 (và trả `Không áp dụng` nếu máy chủ không hỗ trợ TLS 1.2). Với các phần mở rộng đo bằng `ClientHello` tự dựng là `heartbeat` (`BSI-HEARTBEAT`, Chủ đề 7) và `raw_public_key_accepted` (`NIST-NO-RAW-PUBLIC-KEY`, Chủ đề 4), phép thử hiện chỉ đo trên TLS 1.2 nên các phiên TLS 1.3 giữ trạng thái `Chưa đủ dữ liệu` (`unknown`). Với `NIST-NO-EARLY-DATA` và `BSI-NO-EARLY-DATA`, khi máy chủ hỗ trợ TLS 1.3, `openssl s_client` lưu vé phiên rồi nối lại phiên trên cùng IP (`-sess_out`/`-sess_in -early_data`, chỉ gửi `HEAD`) để ghi `early_data_accepted`; chỉ kết luận chấp nhận hay từ chối dữ liệu sớm khi phiên thực sự được nối lại (`Reused`), ngược lại giữ `unknown`. Nếu phiên đã nối lại mà OpenSSL báo không gửi dữ liệu sớm, công cụ đọc giới hạn `Max Early Data` ghi trong vé phiên: bằng 0 nghĩa là máy chủ không mời 0-RTT, nên ghi là không chấp nhận. Lớp `ssl` ghi giao thức ứng dụng được chọn (`alpn`).

### Vì sao quan trọng

Với CBC, Encrypt-then-MAC kiểm toàn vẹn trước khi giải mã, giúp tránh kiểu rò rỉ qua thời gian xử lý như Lucky13. EMS gắn khóa phiên với cuộc bắt tay đã tạo ra nó. Đàm phán lại an toàn bảo vệ bước đàm phán lại, và BSI còn khuyến nghị từ chối yêu cầu do máy khách khởi tạo.

### Câu hỏi có thể gặp

- **Báo hỗ trợ đàm phán lại an toàn có cho biết máy chủ nhận yêu cầu từ máy khách không?** Cần xem kết quả thử riêng `client_renegotiation_accepted`. Dấu hiệu hỗ trợ chỉ cho biết máy chủ báo có cơ chế bảo vệ.

## 7. Điểm yếu cũ

### Chủ đề này là gì

Chủ đề này gom các phiên bản, bộ mã và tính năng đời cũ có khuyến nghị hạn chế hoặc tắt. Phép đo tìm dấu hiệu máy chủ còn chọn chúng khi máy khách chào.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `NIST-NO-SSL` | Không chấp nhận SSL 2.0 và 3.0 | NIST | Bắt buộc | 3.1, tr. 8 |
| `BSI-NO-SSL` | Không chấp nhận SSL 2.0 và 3.0 | BSI | Khuyến nghị | 3.2, tr. 6 |
| `NIST-NO-3DES` | Không chấp nhận bộ mã 3DES | NIST | Bắt buộc | 3.3.1.1, tr. 15 |
| `NIST-COMPRESSION` | Phiên TLS không dùng nén | NIST | Bắt buộc | 3.7, tr. 32 |
| `BSI-COMPRESSION-CONDITIONAL` | Phiên TLS 1.2 không dùng nén | BSI | Khuyến nghị | 3.3.4.3, tr. 10 |
| `BSI-HEARTBEAT` | Máy chủ không đàm phán tiện ích Heartbeat | BSI | Khuyến nghị | 3.3.4.6 và 3.4.5.1, tr. 11, 14 |

### Đo thế nào

ClientHello tự dựng thử SSL 2.0 và 3.0 (`accepts_ssl`), và thử nhóm 3DES cũng như NULL/anon ở cả TLS 1.2, 1.1 và 1.0 (`accepts_3des`, `accepts_null_or_anon`); kết luận "không nhận" chỉ được đưa ra khi mọi phiên bản cũ mà máy chủ còn nhận đều đã được thử. Máy chủ đóng kết nối ngay (chưa gửi byte nào) khi nhận lời chào SSL được tính là không hỗ trợ SSL, nhưng chỉ khi cùng địa chỉ đó vẫn bắt tay TLS bình thường; sslyze và testssl.sh cũng xử lý như vậy. Tương tự, một phiên bản cũ (TLS 1.0/1.1) mà máy chủ trả `handshake_failure` hoặc đóng kết nối, thay vì cảnh báo chuẩn `protocol_version`, chỉ được ghi là "không hỗ trợ" khi hai phép thử độc lập cùng bị từ chối (bắt tay OpenSSL và ClientHello tự dựng ở đúng phiên bản đó) trong khi TLS 1.2 trên cùng IP vẫn hoạt động. Khi máy chủ dùng khóa DH quá ngắn hoặc chữ ký cũ mà OpenSSL của máy quét mặc định từ chối, các phép quan sát thử lại một lần với mức bảo mật phía máy khách hạ xuống 0 (cùng danh sách bộ mã) để vẫn ghi được cấu hình yếu đó; riêng bước xác minh chứng chỉ không hạ mức. Với TLS 1.2, máy quét đọc phương thức nén được chọn (`compression_method`) và xem máy chủ có chọn Heartbeat (`heartbeat`; các phiên TLS 1.3 giữ `Chưa đủ dữ liệu` vì phép thử chỉ đo trên TLS 1.2). Quy tắc nén của BSI còn cần bằng chứng về khả năng ngăn chèn bản rõ (`plaintext_injection_prevented`), trường mà phép quét hiện tại chưa thu thập.

### Vì sao quan trọng

SSL 2.0 và 3.0 đã bị phá và cần tắt. Nén TLS có thể làm độ dài bản mã tiết lộ thông tin về dữ liệu bí mật, như trong CRIME. Heartbleed là lỗi trong cách OpenSSL từng cài đặt Heartbeat, nên báo có đàm phán tiện ích này chỉ là bằng chứng về cấu hình.

### Câu hỏi có thể gặp

- **Thấy Heartbeat thì có kết luận máy chủ mắc Heartbleed không?** Phép đo chỉ cho biết máy chủ có đàm phán Heartbeat hay không.

## 8. HSTS

### Chủ đề này là gì

HSTS là chỉ dẫn trong phản hồi HTTPS yêu cầu trình duyệt dùng HTTPS cho tên miền trong thời hạn đã nêu. Máy chủ gửi chỉ dẫn này bằng header `Strict-Transport-Security`.

### Đo gì

| Mã quy tắc | Tên tiếng Việt | Chuẩn | Mức | Mục/trang nguồn |
|---|---|---|---|---|
| `rfc6797.hsts` | HSTS trên phản hồi HTTPS quan sát được | RFC 6797 | — | 6.1 và 8.1 |

### Đo thế nào

Lớp `ssl` mở kết nối HTTPS riêng, lấy phản hồi HTTP/1.1 của đường dẫn `/` trên cùng IP và ghi các header HSTS vào `http.hsts`. Máy quét dừng ở phản hồi đầu tiên dù có chuyển hướng. Bộ đánh giá cần kết quả xác minh chứng chỉ thành công. Thiếu header, `max-age=0` hoặc gửi từ 2 header HSTS trở lên (RFC 6797 mục 7.1 chỉ cho gửi một header) cho kết quả không đạt. Header sai cú pháp RFC 6797 mục 6.1 (ví dụ `max-age` không phải số) cũng không đạt, vì trình duyệt bỏ qua header đó (mục 8.1). Một header có `max-age` dương, vượt qua các kiểm tra cú pháp của bộ đánh giá, cho kết quả đạt.

### Vì sao quan trọng

Khi đã ghi nhớ HSTS, trình duyệt tự nâng yêu cầu HTTP lên HTTPS. Điều đó giảm nguy cơ kết nối bị giữ ở HTTP, nơi dữ liệu có thể bị đọc hoặc sửa trên đường truyền.

### Câu hỏi có thể gặp

- **Kết quả HSTS có áp dụng cho mọi trang của tên miền không?** Bằng chứng chỉ đến từ phản hồi quan sát được ở đường dẫn `/` trên endpoint đã đo.

## Tổng hợp

| Chủ đề | Số quy tắc | Số ngoài phạm vi đo |
|---|---:|---:|
| Phiên bản giao thức | 8 | 2 |
| Bộ mã | 7 | 0 |
| Trao đổi khóa và đường cong | 5 | 1 |
| Chứng chỉ | 14 | 0 |
| Thuật toán chữ ký | 4 | 0 |
| Phần mở rộng bảo mật | 10 | 0 |
| Điểm yếu cũ | 6 | 0 |
| HSTS | 1 | 0 |
| **Tổng** | **55** | **3** |
