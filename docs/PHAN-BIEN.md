# Sổ tay phản biện

Tài liệu ôn tập để bảo vệ đồ án. Không cần học thuộc từng bộ mã: hãy nắm cách đọc tên bộ mã,
năm nguyên tắc, cách hệ thống ra kết luận, và các giới hạn. Khi gặp câu hỏi chi tiết, trả lời
bằng quy trình và chỉ vào bằng chứng trên giao diện.

Số liệu trong tài liệu lấy từ bộ quy tắc `standards/nist-2019.json` (29 quy tắc) và
`standards/bsi-2026.json` (24 quy tắc), phiên bản `1.1.0-draft`, cùng 3 quy tắc bổ sung
(`RULESET_VERSION = "nist-2019@1.2.0-draft+bsi-2026@1.1.0-draft+project-9"`).
Giao diện trình bày 56 quy tắc theo 8 chủ đề. Mỗi chủ đề có một mục riêng trong tài liệu
[Tám chủ đề đánh giá TLS](CHU-DE.md).

## 1. Hệ thống làm gì, trong một đoạn

Người dùng nhập tên miền hoặc dán URL HTTP(S). Hệ thống lấy phần tên miền từ URL để quét.
Worker kết nối tới máy chủ HTTPS, thực hiện nhiều lần bắt tay TLS có chủ đích và ghi lại
dữ liệu thô. Dữ liệu được chuẩn hóa thành các trường (ví dụ phiên bản TLS,
bộ mã, độ dài khóa). Rule engine so mỗi trường với yêu cầu trong NIST SP 800-52r2 và BSI
TR-02102-2, cho ra một trong năm trạng thái kèm bằng chứng và nguồn (mục, trang). Giao diện và
báo cáo trình bày kết quả, khuyến nghị sửa và các giới hạn.

## 2. Thuật ngữ cần biết

| Thuật ngữ | Giải thích ngắn |
|---|---|
| TLS | Giao thức bảo mật kết nối giữa trình duyệt và máy chủ; HTTPS là HTTP chạy trên TLS. |
| SSL | Tên các phiên bản cũ trước TLS (SSL 2.0, 3.0). Đã bị phá, phải tắt. |
| Bắt tay (handshake) | Bước đầu kết nối: hai bên chọn phiên bản, bộ mã, trao đổi khóa và kiểm chứng chỉ. |
| ClientHello / ServerHello | Gói chào của máy khách (liệt kê những gì nó hỗ trợ) và câu trả lời của máy chủ (chọn một). |
| Bộ mã (cipher suite) | Tổ hợp thuật toán dùng cho một kết nối: trao đổi khóa, xác thực, mã hóa, băm. |
| Trao đổi khóa | Cách hai bên tạo ra khóa bí mật chung, ví dụ ECDHE. |
| Forward secrecy (PFS) | Lộ khóa riêng của máy chủ sau này vẫn không giải mã được dữ liệu cũ. Có khi dùng ECDHE/DHE. |
| AEAD (GCM, ChaCha20-Poly1305) | Chế độ mã hóa kiêm kiểm toàn vẹn trong một bước. Được ưu tiên. |
| CBC | Chế độ mã hóa khối kiểu cũ; từng bị tấn công (ví dụ Lucky13), nên cần Encrypt-then-MAC. |
| Nhóm / đường cong (group) | Tham số toán học cho trao đổi khóa, ví dụ P-256, P-384, X25519. |
| Chứng chỉ X.509 | "Giấy tờ" chứng minh máy chủ là thật, do CA ký. |
| CA | Tổ chức cấp chứng chỉ, được trình duyệt tin cậy. |
| Chuỗi chứng chỉ | Chứng chỉ máy chủ ← chứng chỉ trung gian ← chứng chỉ gốc của CA. |
| SAN | Trường liệt kê các tên miền mà chứng chỉ dùng được. |
| EKU | Trường nói chứng chỉ dùng cho mục đích gì; máy chủ web cần "serverAuth". |
| OCSP / OCSP stapling | Cách kiểm chứng chỉ có bị thu hồi không; stapling là máy chủ gửi sẵn câu trả lời OCSP. |
| SCT (Certificate Transparency) | Bằng chứng chứng chỉ đã được ghi vào nhật ký công khai. |
| Thuật toán ký (signature scheme) | Cách ký số, ví dụ ECDSA với SHA-256, RSA-PSS. |
| EMS (Extended Master Secret) | Tiện ích ràng buộc khóa phiên với toàn bộ cuộc bắt tay (RFC 7627). |
| Renegotiation an toàn | Đàm phán lại giữa chừng có bảo vệ (RFC 5746); đàm phán lại do máy khách khởi tạo nên từ chối. |
| TLS_FALLBACK_SCSV | Tín hiệu chống ép hạ phiên bản TLS (RFC 7507). |
| HSTS | Header bắt trình duyệt luôn dùng HTTPS cho tên miền (RFC 6797). |

## 3. Cách đọc tên một bộ mã

`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (TLS 1.2):

| Phần | Nghĩa | Ở ví dụ |
|---|---|---|
| Trao đổi khóa | Tạo khóa bí mật chung | ECDHE (có forward secrecy) |
| Xác thực | Chứng minh máy chủ | RSA (khóa trong chứng chỉ) |
| Mã hóa | Mã hóa dữ liệu | AES 128 bit, chế độ GCM (AEAD) |
| Băm | Dùng trong dẫn xuất khóa và băm cuộc bắt tay | SHA-256 (toàn vẹn dữ liệu do GCM đảm nhận) |

TLS 1.3 chỉ ghi phần mã hóa và băm, ví dụ `TLS_AES_128_GCM_SHA256`, vì trao đổi khóa được
đàm phán riêng qua "nhóm". Bắt tay đầy đủ của TLS 1.3 luôn có forward secrecy (ngoại lệ: nối lại
phiên ở chế độ `psk_ke`).

Mẹo nhận diện nhanh bộ mã yếu: có `NULL`, `anon`, `EXPORT`, `RC4`, `3DES`/`DES`, `MD5`; hoặc
trao đổi khóa `RSA` thuần (`TLS_RSA_WITH_...`, không có forward secrecy).

## 4. Năm nguyên tắc

1. **Phiên bản:** TLS 1.2 trở lên. NIST yêu cầu máy chủ hỗ trợ TLS 1.3 (`NIST-TLS13-SUPPORTED`,
   mục 3.1, tr. 8). SSL 2.0/3.0 phải tắt (`NIST-NO-SSL`, `BSI-NO-SSL`). BSI khuyến nghị không
   dùng TLS 1.0/1.1 (`BSI-NO-TLS10`, `BSI-NO-TLS11`, mục 3.2, tr. 6).
2. **Forward secrecy:** trao đổi khóa ECDHE/DHE. Bộ mã chuyển khóa RSA chỉ còn trong danh mục
   riêng của NIST (`NIST-RSA-KEX-D1`, mục D.1).
3. **Bộ mã nằm trong danh mục của chuẩn:** hệ thống không tự đánh giá "mạnh/yếu", mà kiểm mã
   IANA của bộ mã có thuộc danh sách trong chuẩn không (`NIST-CIPHER12-GENERAL-LIST` mục
   3.3.1.1, tr. 16–19; `BSI-CIPHER12-LIST` bảng 3–4, tr. 7–8). 3DES, NULL, ẩn danh bị loại
   (`NIST-NO-3DES`, `NIST-NO-NULL-ANON`).
4. **Chứng chỉ đúng chuẩn:** X.509 v3, có SAN, có EKU serverAuth, có OCSP trong AIA, thời hạn
   tối đa 3 năm; hàm băm chữ ký trong chuỗi tối thiểu 224 bit (`NIST-CERT-CHAIN-HASH`). Khi
   xác thực chuỗi, máy khách dựa vào chứng chỉ gốc đã tin cậy và bỏ qua chữ ký của chính gốc đó.
   Vì vậy, công cụ bỏ qua chữ ký tự ký của gốc do máy chủ gửi, kể cả khi chữ ký dùng SHA-1.
5. **Độ dài khóa:** RSA tối thiểu 2048 bit theo NIST (`NIST-RSA-MINIMUM`), 3000 bit theo BSI
   (`BSI-RSA-MINIMUM`, bảng 14); ECDSA tối thiểu 250 bit theo BSI (`BSI-ECDSA-MINIMUM`); chứng chỉ
   ECDSA dùng P-256 hoặc P-384 (`NIST-CERT-ECDSA-CURVE`); bộ mã EC phải chấp nhận ít nhất một nhóm
   P-256/P-384 (`NIST-EC-P256-P384`).

### Ví dụ trên giao diện (chế độ demo)

- **Không đạt bắt buộc:** `NIST-CERT-AIA-OCSP`, giá trị quan sát "Không" (chứng chỉ không có địa
  chỉ OCSP). Nguồn: SP 800-52r2 mục 3.2, tr. 9. Khuyến nghị: yêu cầu CA cấp lại chứng chỉ có URL
  OCSP. Xem câu 26 để giải thích trường hợp Let's Encrypt.
- **Không đạt khuyến nghị:** `BSI-NO-TLS10`, máy chủ còn chấp nhận TLS 1.0.
- **Chưa đủ dữ liệu:** `BSI-NO-TLS11`, lượt demo thiếu kết quả thử TLS 1.1.
- **Ngoài phạm vi đo:** `NIST-GOVONLY-NO-TLS10`, chỉ áp dụng cho máy chủ phục vụ riêng cơ quan chính phủ Mỹ nên quét từ bên ngoài không xác định được.

## 5. Năm trạng thái và cách tính điểm

| Trạng thái | Nghĩa |
|---|---|
| Đạt | Có bằng chứng đáp ứng quy tắc. |
| Không đạt | Có bằng chứng không đáp ứng. |
| Chưa đủ dữ liệu (unknown) | Không đo được hoặc phép đo lỗi. **Không bao giờ được tính là không đạt.** |
| Không áp dụng | Quy tắc không liên quan phiên này (ví dụ quy tắc CBC khi phiên dùng GCM) hoặc được ghi là "Ngoài phạm vi đo". |
| Ngoài danh mục | Giá trị không nằm trong danh sách của chuẩn; không đồng nghĩa không an toàn. |

Kết luận theo từng chuẩn (`engine/evaluate_standards.py`): có quy tắc bắt buộc không đạt → "Không
đạt yêu cầu bắt buộc"; bắt buộc còn thiếu dữ liệu → "Chưa kết luận được"; chỉ khuyến nghị không
đạt → "Có khuyến nghị chưa đạt" (`TRANSITIONAL`, hiển thị màu hổ phách trên giao diện và báo cáo HTML); ...

Ba quy tắc **Ngoài phạm vi đo** được lưu với trạng thái `not_applicable` và lý do
`out_of_scope`. Chúng được loại khỏi điểm rủi ro và kết luận của từng chuẩn NIST/BSI.
**Độ đầy đủ** là tỷ lệ quy tắc đã xác định được trạng thái trong 52 quy tắc còn lại.
Trong số 52 quy tắc đó, hệ thống tính cả "Không áp dụng" và "Ngoài danh mục" là đã xác định.

Điểm rủi ro dùng mô hình riêng của đồ án (`project-weighted-v6`). Mỗi **mã nhóm yêu cầu** không đạt bị phạt một lần:
30 điểm nếu chứng chỉ không xác minh được, 20 điểm cho yêu cầu bắt buộc của NIST,
15 điểm nếu thiếu HSTS, và 10 điểm cho khuyến nghị (NIST/BSI); quy tắc ALPN có trọng số 0. Chỉ các
quy tắc cùng mã nhóm mới không bị phạt trùng (ví dụ EMS, ETM, renegotiation, nén ở NIST và
BSI). Quy tắc khác mã vẫn tính riêng: còn bật SSL bị phạt ở cả nhóm NIST (20) và nhóm BSI (10).
Điểm cộng dồn **không có trần 100** và được quy đổi thành 6 mức rủi ro trên giao diện và báo cáo HTML:
`0` Rất thấp · `1–19` Thấp · `20–39` Trung bình · `40–59` Trung bình cao · `60–79` Cao · `≥80` Rất cao.

## 6. Câu hỏi hay gặp và gợi ý trả lời

1. **Vì sao chọn NIST SP 800-52r2 và BSI TR-02102-2?**
   NIST là hướng dẫn cấu hình TLS cho cơ quan Mỹ, được trích dẫn rộng rãi; BSI là hướng dẫn của
   Đức, cập nhật thường xuyên (bản 2026-01). Hai chuẩn bổ sung nhau: NIST có nhiều yêu cầu bắt
   buộc, BSI chặt hơn về độ dài khóa và danh mục thuật toán.
2. **Vì sao "chưa đủ dữ liệu" không bị tính là lỗi?**
   Vì không có bằng chứng. Coi thiếu dữ liệu là lỗi sẽ đánh oan máy chủ; coi là đạt sẽ che lỗi.
   Hệ thống giữ trung lập và báo riêng "độ đầy đủ" để người đọc biết kết luận dựa trên bao nhiêu
   dữ liệu. Khi cùng IP trả cảnh báo từ chối phiên bản TLS cũ, công cụ ghi nhận phiên bản đó
   không được hỗ trợ. Nếu lượt quét chỉ lấy được một phần dữ liệu, thông báo liệt kê các bước
   còn thiếu, ví dụ bước đọc header HTTP.
3. **Làm sao biết kết quả đúng?**
   Có ba lớp: test tự động (**451 ca kiểm thử đạt** ngày 05/12/2026 trên cả SQLite tạm (Windows) và PostgreSQL trong Docker Linux), thử trên máy
   chủ OpenSSL cấu hình sẵn ở 127.0.0.1 (biết trước đáp án, ví dụ bật/tắt renegotiation phía máy
   khách và nối lại phiên TLS 1.3), và đối chiếu với SSL Labs trên 38 tên miền .vn ghép được (trong 40 tên miền gửi đi): 17 dữ kiện mỗi tên miền, 578/579
   phép đủ dữ liệu trùng khớp (99,83%, còn 67 ô chưa đối chiếu được). Chi tiết ở `docs/VALIDATION.md`.
4. **Hệ thống đo bằng gì?**
   Bốn lớp: thư viện `ssl` của Python cho bắt tay chính; `cryptography` đọc chứng chỉ;
   `openssl s_client` lấy thông tin phiên (nhóm khóa, EMS, ETM, OCSP stapling, renegotiation) và
   thử nối lại phiên TLS 1.3 (`-sess_out`/`-sess_in -early_data`, chỉ gửi `HEAD`) để đo dữ liệu 0-RTT và chế độ PSK;
   và ClientHello tự dựng để thử những thứ thư viện thường không cho làm (SSL 2/3, 3DES, nén,
   heartbeat, SCSV). Mọi phép đo phụ đều dùng lại đúng IP của lần bắt tay đầu (chỉ tra DNS một lần mỗi lượt quét) với SNI/Host là tên miền.
5. **Vì sao không dùng sslyze/testssl.sh?**
   sslyze dùng giấy phép AGPL-3.0: tích hợp nó như một thư viện vào sản phẩm chạy dịch vụ mạng
   thì phải công bố mã nguồn theo AGPL. testssl.sh (GPL-2.0) là script bash, khó gắn từng giá trị
   với quy tắc và bằng chứng. Hai công cụ này vẫn hữu ích để đối chiếu chéo. Tự làm giúp kiểm
   soát quy tắc "không có bằng chứng thì unknown" và gắn từng giá trị với nguồn. Chi tiết khảo sát các công cụ bổ sung xem tại `docs/CONG-CU-BO-SUNG.md`.
6. **Một lần đo phản ánh gì?**
   Một endpoint (một IP, một cổng) tại một thời điểm. Tên miền dùng CDN hoặc nhiều máy chủ có thể
   trả kết quả khác ở IP khác. Hệ thống chỉ tra DNS một lần ở lần bắt tay đầu, dùng lại đúng IP đó (giữ SNI/Host là tên miền) cho mọi phép đo phụ, và không suy ra cho cả tên miền.
7. **Vì sao có ba quy tắc "Ngoài phạm vi đo"?**
   `BSI-STATIC-FALLBACK` cần biết máy chủ có thể dùng PFS hay không; `NIST-GOVONLY-NO-TLS10` và
   `NIST-GOVONLY-NO-TLS11` cần biết máy chủ có chỉ phục vụ cơ quan chính phủ Mỹ hay không — các
   điều kiện quản trị không quan sát được từ bên ngoài. Trước đây còn 3 quy tắc 0-RTT/PSK
   (`NIST-NO-EARLY-DATA`, `BSI-NO-EARLY-DATA`, `BSI-PSK-MODE`), nhưng nay đã được đo bằng phép thử
   nối lại phiên TLS 1.3 (chỉ kết luận chấp nhận/từ chối 0-RTT hoặc chế độ PSK khi phiên thực sự
   nối lại, ngược lại giữ `unknown`).
8. **TLS 1.0 còn bật có phải lỗi theo NIST không?**
   Theo NIST, máy chủ chỉ phục vụ cơ quan chính phủ Mỹ không được hỗ trợ TLS 1.0; máy chủ phục vụ
   người dân có thể còn hỗ trợ để tương thích. Công cụ không biết đối tượng phục vụ nên để
   quy tắc này ở trạng thái "Ngoài phạm vi đo". BSI thì khuyến nghị không dùng TLS 1.0 với mọi
   máy chủ.
9. **Forward secrecy là gì, vì sao quan trọng?**
   Xem mục 2. Nếu kẻ tấn công ghi lại lưu lượng hôm nay và sau này lấy được khóa riêng của máy
   chủ, không có forward secrecy thì giải mã được toàn bộ lưu lượng cũ.
10. **Vì sao CBC cần Encrypt-then-MAC?**
    TLS cũ tính MAC rồi mới mã hóa; với CBC, cách này để lộ thông tin qua thời gian xử lý (tấn công
    Lucky13). Encrypt-then-MAC (RFC 7366) kiểm toàn vẹn trước khi giải mã.
11. **Nén TLS có hại gì?**
    Nén làm độ dài bản mã phụ thuộc nội dung, cho phép đoán dữ liệu bí mật như cookie (tấn công
    CRIME). NIST bắt buộc không nén; BSI khuyến nghị không nén trong TLS 1.2 khi không bảo đảm
    ngăn được chèn bản rõ.
12. **Heartbeat liên quan gì?**
    Lỗi Heartbleed (2014) nằm ở phần cài đặt tiện ích Heartbeat của OpenSSL. BSI khuyến nghị
    không đàm phán tiện ích này.
13. **TLS_FALLBACK_SCSV chống gì?**
    Chống kẻ tấn công ép trình duyệt thử lại với phiên bản TLS thấp hơn. Công cụ gửi ClientHello
    TLS 1.1 kèm tín hiệu; máy chủ đúng chuẩn trả cảnh báo `inappropriate_fallback`. Phép đo chỉ
    có nghĩa khi máy chủ hỗ trợ TLS 1.2 trở lên; quy tắc NIST chỉ áp dụng khi máy chủ còn bật
    TLS dưới 1.2 và chưa hỗ trợ TLS 1.3, ngược lại là "không áp dụng".
14. **OCSP stapling để làm gì?**
    Trình duyệt biết chứng chỉ chưa bị thu hồi mà không phải tự hỏi CA (nhanh hơn, riêng tư hơn).
15. **Điểm rủi ro tính thế nào, có phải của NIST không?**
    Không. Đó là mô hình của đồ án (mục 5): phạt theo nhóm yêu cầu, bắt buộc nặng hơn khuyến nghị.
    Luôn đọc kèm "độ đầy đủ".
16. **Có quét được hàng nghìn tên miền không?**
    Kiến trúc có hàng đợi và worker riêng, chạy được nhiều worker. Trong lượt quét live 40 tên miền
    kiểm chứng ngày 05/12/2026 với 1 worker, tổng thời gian là 145 giây (trung vị 2,3 giây/tên miền;
    2 máy chủ chặn phép thử phiên bản cũ chiếm 54 giây do chờ timeout). Trên PostgreSQL với máy quét giả
    (0,5 giây/job, 200 job), benchmark 1/2/4/8 worker đạt 1,91 / 3,74 / 7,35 / 13,70 job/s và không có kết quả trùng.
    Ngày 05/12/2026 đã quét thật 6.599 tên miền baseline với 4 worker, mất khoảng
    1 giờ 50 phút (trung vị 2,5 giây/tên miền). Quét diện rộng cần xin phép và giới hạn tốc độ.
17. **Quét có hợp pháp/an toàn không?**
    Chỉ thực hiện bắt tay TLS như một trình duyệt, không khai thác lỗ hổng, không gửi dữ liệu tấn
    công. Công cụ chặn địa chỉ nội bộ (chống SSRF). Giao diện nhắc chỉ quét tên miền có quyền.
18. **Kết quả khác SSL Labs thì giải thích sao?**
    SSL Labs có thể đo IP khác, thời điểm khác, và chấm theo thang riêng (A–F) chứ không theo
    NIST/BSI. So sánh nên dựa trên các sự kiện đo được (phiên bản, bộ mã, chứng chỉ), không so
    điểm. Một khác biệt có thật: SSL Labs liệt kê toàn bộ bộ mã máy chủ hỗ trợ, còn máy quét này
    đánh giá bộ mã của phiên đã đàm phán và chỉ thử riêng vài nhóm yếu (3DES, NULL/anon, EC). Bộ
    mã yếu khác (ví dụ RC4) mà máy chủ không chọn mặc định có thể bị bỏ sót. Ví dụ thật trong lần
    đối chiếu: site-a.example.vn bị Cloudflare chặn SSL Labs (trả 403, không có HSTS), còn công cụ này nhận
    trang bình thường có HSTS. Đó là khác biệt do trang trả lời khác nhau, không phải đo sai.

19. **Đóng góp của em là gì?**
    Bộ quy tắc NIST/BSI có nguồn đến mục và trang; cách xử lý "không có bằng chứng thì chưa kết
    luận"; máy quét nhiều lớp; giao diện và báo cáo tiếng Việt kèm khuyến nghị sửa; bộ test.
20. **Em có dùng AI không?**
    Có. Trả lời trung thực theo phụ lục khai báo `docs/KHAI-BAO-AI.md`: công cụ nào, dùng vào việc gì, em
    quyết định và kiểm chứng kết quả ra sao. Xem thêm mục 6b.
21. **Vì sao X25519 hoặc ChaCha20 lại "không đạt"/"ngoài danh mục"?**
    Vì chúng không có trong danh mục của bản chuẩn được dùng (cả NIST 2019 lẫn BSI 2026 đều không
    liệt kê ChaCha20-Poly1305 cho TLS 1.3; BSI không liệt kê X25519 và các nhóm lai như
    X25519MLKEM768). Đây là kết luận về phạm vi danh mục, không phải lỗ hổng: hai thuật
    toán này được xem là an toàn.
22. **Vì sao BSI không bao giờ ra "Không đạt yêu cầu bắt buộc"?**
    Trong bộ quy tắc, cả 24 quy tắc BSI đều là khuyến nghị; tài liệu BSI viết dạng khuyến nghị.
23. **Vì sao không quét theo IP?**
    Một IP có thể phục vụ nhiều website (virtual hosting). Công cụ kết nối đến IP nhưng gửi tên
    miền trong SNI để máy chủ chọn chứng chỉ và trong header HTTP `Host` để chọn đúng website.
    Trong lần thử được ghi lại ở IP `203.0.113.10`, máy chủ trả chứng chỉ của `www.site-b.example.vn`
    khi thiếu SNI. Phản hồi HTTP là 404 khi thiếu `Host` đúng và 200 khi dùng `truong.example.vn`.
24. **Vì sao nhiều trang .vn không đạt `BSI-CERT-SIG13`?**
    Với TLS 1.3, BSI chỉ khuyến nghị dùng chữ ký `rsa_pkcs1_*` trên chứng chỉ máy chủ đến hết năm
    2025 (mục 3.4.3, Bảng 12). Kiểu chữ ký này vẫn thường gặp trên chứng chỉ do CA cấp trong mẫu
    quét .vn. Sau mốc đó, công cụ báo "Không đạt" ở mức khuyến nghị. Quy tắc này xét chữ ký do CA
    đặt trên chứng chỉ máy chủ.
25. **Vì sao khóa RSA 2048 bit đạt NIST nhưng không đạt `BSI-RSA-MINIMUM`?**
    BSI khuyến nghị khóa RSA từ 3000 bit (mục 3.6.1, Bảng 14). NIST chấp nhận mức 2048 bit ở
    quy tắc độ dài khóa (mục 3.2.1, Bảng 3-1). Một chứng chỉ RSA 2048 bit vì vậy đạt ngưỡng
    NIST và thấp hơn ngưỡng BSI.
26. **Vì sao chứng chỉ Let's Encrypt có thể không đạt `NIST-CERT-AIA-OCSP`?**
    NIST SP 800-52r2 (2019), mục 3.2, tr. 9, yêu cầu chứng chỉ máy chủ có URL OCSP trong AIA.
    Let's Encrypt bỏ URL OCSP khỏi chứng chỉ mới ngày 07/05/2025 và tắt máy chủ trả lời OCSP
    ngày 06/08/2025. Công cụ vẫn báo không đạt yêu cầu này khi chứng chỉ thiếu URL. Kết quả phản ánh
    chênh lệch giữa văn bản NIST 2019 và cách CA vận hành hiện nay, đồng thời phép đo chỉ xác định
    được sự có mặt của URL. [Thông báo của Let's Encrypt](https://letsencrypt.org/2024/12/05/ending-ocsp/).
27. **Vì sao bộ mã RSA thuộc Phụ lục D.1 không bị tính là vi phạm bắt buộc?**
    Trong NIST SP 800-52r2, `NIST-CIPHER12-GENERAL-LIST` (mục 3.3.1.1) là danh mục dùng chung bắt buộc,
    còn các bộ mã chuyển khóa RSA thuộc Phụ lục D.1 (tr. 51) được phép dùng có điều kiện khi cần thiết
    (*MAY use only D.1 list when needed*) ở mức khuyến nghị (`NIST-RSA-KEX-D1`). Vì vậy trong
    `standards/evaluate.py`, khi gặp bộ mã nằm trong danh mục D.1, hệ thống trả `not_applicable`
    (lý do `covered_by_appendix_D.1`) cho `NIST-CIPHER12-GENERAL-LIST` và đánh giá qua `NIST-RSA-KEX-D1`
    để tránh quy kết sai thành `NON_COMPLIANT`.
28. **Vì sao chọn trọng số phạt 30 / 20 / 15 / 10 và vì sao không giới hạn trần 100?**
    Trong `rules/engine.py` (`project-weighted-v6`), trọng số được đặt theo mức tác động quan sát:
    chứng chỉ không xác minh được (`project.certificate_trust`) = 30, yêu cầu bắt buộc NIST (`criterion`) = 20,
    thiếu HSTS (`rfc6797.hsts`) = 15, khuyến nghị (NIST/BSI) = 10, và ALPN = 0; mỗi nhóm nguyên nhân
    (`risk_group`) chỉ cộng tối đa một lần. Không đặt trần 100 để tránh tình trạng hai tên miền cùng chạm
    100 nhưng một tên miền lỗi nặng hơn nhiều vẫn bị xếp ngang nhau; thay vào đó giao diện và báo cáo HTML
    quy đổi thành 6 mức rủi ro (`0` Rất thấp đến `≥80` Rất cao) kèm giải thích rõ mô hình không có trần 100.
29. **So sánh kết quả Live mới với Baseline `05/04/2026` có hợp lệ không?**
    Chỉ dùng để tham khảo, không phải đối chiếu ngang hàng hoàn toàn. Tập baseline (`legacy/data/tls_dict.json`
    gồm 6.599 bản ghi) thu thập bằng pipeline cũ thiếu nhiều trường đo chi tiết (như các phép thử handshake phụ,
    xác minh chứng chỉ đầy đủ, 0-RTT/PSK), nên nhiều quy tắc mang trạng thái `unknown` và điểm rủi ro
    baseline thường thấp vì thiếu dữ liệu chứ không hẳn vì an toàn hơn. Hệ thống hiển thị ghi chú cảnh báo rõ
    điều này ngay trên trang `Thống kê` và dòng phân vị ở `Kết quả & báo cáo`.
30. **Vì sao chọn NIST SP 800-52r2 và BSI TR-02102-2 thay vì TCVN hay Mozilla?**
    NIST SP 800-52r2 và BSI TR-02102-2 là hai tài liệu kỹ thuật công khai có bảng mã IANA, ngưỡng độ dài khóa
    và mốc thời hạn cụ thể tới từng mục và trang để đối chiếu tự động và truy vết bằng chứng. TCVN hiện không
    có bảng đặc tả chi tiết từng bộ mã và phần mở rộng TLS 1.2/1.3 tương đương; còn hướng dẫn của Mozilla rất
    hữu ích cho vận hành nhưng không tách thành bộ quy tắc bắt buộc/khuyến nghị theo chuẩn có trích dẫn từng
    trang. Kiến trúc bộ quy tắc JSON cho phép nạp thêm bộ quy tắc khác khi cần.
31. **Bộ quy tắc `1.1.0-draft` được trích xuất có hỗ trợ AI thì làm sao kiểm chứng độ tin cậy?**
    Các tệp `standards/nist-2019.json` và `standards/bsi-2026.json` ghi rõ quy trình kiểm soát: trích xuất độc
    lập 4 lượt đối soát theo câu trích mục/trang trong PDF gốc; từng quy tắc mang trường `section`, `page_label`,
    `claim_scope` và `review_status: "source_checked"`; khi nạp quy tắc, `standards/evaluate.py::load_pack`
    bắt buộc kiểm tra mã băm SHA-256 của hai tệp PDF gốc; logic đánh giá được kiểm thử bởi 451 ca `pytest` và
    đối chiếu thực tế với SSL Labs (99,83% trùng khớp). Dù vậy, bộ quy tắc vẫn giữ nhãn `1.1.0-draft` vì chưa
    có chuyên gia mật mã độc lập rà soát.
32. **Quét nhiều tên miền có vấn đề đạo đức/pháp lý hoặc gây quá tải cho máy chủ đích không?**
    Máy quét chỉ thực hiện các bắt tay TLS tiêu chuẩn và một yêu cầu `GET /` không theo redirect — tương tự
    trình duyệt thông thường, không khai thác lỗ hổng. Để tránh gây tải, bản thử mặc định chạy 1 worker tuần tự
    (trung vị 2,3 giây/tên miền), giao diện giới hạn tối đa 20 tác vụ mỗi lần bấm `Quét ngay`, mọi phép đo có
    timeout cứng và chặn dải IP nội bộ. Mọi yêu cầu HTTP mang User-Agent `TLS-VN-Research/0.2` để quản trị viên
    nhận ra đây là công cụ nghiên cứu; công cụ không đọc nội dung trang và che cookie, header xác thực. Nếu quét
    quy mô lớn (ví dụ hàng nghìn tên miền) cần xin phép đơn vị vận hành và bổ sung cơ chế giới hạn tốc độ.
    Về công bố: cấu hình TLS là thông tin công khai, ai kết nối cũng thấy, nhưng em vẫn trình bày số liệu tổng
    hợp, chỉ nêu tên miền cụ thể khi minh họa phương pháp hoặc kiểm chứng (kèm thời điểm đo), không công bố danh
    sách đầy đủ các tên miền có cấu hình yếu. Dữ liệu chi tiết nằm trong cơ sở dữ liệu nội bộ, chỉ cung cấp cho giảng viên
    hướng dẫn và hội đồng khi được yêu cầu; kho mã công khai không kèm dữ liệu theo từng tên miền.
33. **Vì sao dùng hàng đợi PostgreSQL + khóa lạc quan thay vì Redis/Celery, và xử lý job treo thế nào?**
    Dùng bảng `scan_jobs` trong PostgreSQL giúp kiến trúc gọn hơn (không phải thêm Redis/RabbitMQ) và giữ lịch sử
    chuyển trạng thái (`scan_job_events`) trong cùng transaction. Trong `backend/worker.py`, `process_one()` giành
    tác vụ bằng cột `revision` (khóa lạc quan, `StaleDataError` chặn worker đến sau — benchmark 8 worker ghi
    nhận 27 lần giành thất bại nhưng 0 kết quả trùng). Kết quả `ScanResult` được lưu xong trước khi gọi `evaluate()`
    nên nếu lỗi ở bước đánh giá (`evaluation_error`) vẫn giữ được dữ liệu đo thô. Khi worker chết giữa chừng,
    hàm `reap_expired(sessions, lease)` ở đầu mỗi chu kỳ sẽ thu hồi các tác vụ `running` quá hạn `job_lease_seconds`
    (mặc định 180 giây, tối thiểu 150 giây) về `failed` với mã `worker_interrupted` thay vì để treo hoặc tự chạy lặp.
34. **Bản thân công cụ có biện pháp bảo mật gì và giới hạn bảo mật nào?**
    Trong mã nguồn hiện có các lớp bảo vệ đã kiểm chứng:
    - Chống SSRF và DNS rebinding (`scanner/native.py`, `backend/schemas.py`): `normalize_domain` loại IP, `localhost` và cổng khác 80/443; `resolve_public` tra DNS một lần có timeout, `public_ip` chặn toàn bộ IP private/loopback/link-local/IPv4-mapped IPv6; `pinned_tcp` và `_wrap_tls` kiểm tra lại `getpeername()`; schema API dùng `extra="forbid"`.
    - Chống command injection và tràn bộ nhớ (`scanner/openssl_probe.py`): gọi `subprocess.Popen(..., shell=False)` với giới hạn đầu ra `MAX_OUTPUT_BYTES` (256 KB) và timeout.
    - Bảo vệ dữ liệu nhạy cảm & báo cáo: `scanner/native.py` che giá trị `Set-Cookie`, `Cookie`, `Authorization`, `Proxy-Authorization` thành `"[redacted]"` trước khi lưu; `reports/export.py` dùng `html.escape` chống XSS và `safe_csv` chống CSV formula injection.
    - Cô lập triển khai (`Dockerfile`, `compose.yaml`, `backend/main.py`): container chạy bằng tài khoản không đặc quyền `appuser` (UID 10001), cổng chỉ mở trên `127.0.0.1`, PostgreSQL không mở ra host, lỗi `SQLAlchemyError` chỉ trả HTTP 503 chung.
    - Giới hạn hiện tại: bản thử chưa có đăng nhập/phân quyền và rate limiting nên chỉ chạy cục bộ trên `localhost`.
35. **Hệ thống có gì mới so với SSL Labs?**
    (1) Chạy tại chỗ (on-premise bằng Docker), phù hợp kiểm tra nội bộ trước khi công khai mà không gửi tên miền
    ra máy chủ bên thứ ba; (2) Đối chiếu và trích dẫn trực tiếp tới mục, trang của NIST SP 800-52r2 và BSI TR-02102-2
    thay vì thang A–F đóng; (3) Xử lý minh bạch trạng thái `unknown`, `coverage`, tách `Ngoài danh mục` và
    `Ngoài phạm vi đo`; (4) Giao diện 5 trang (gồm trang `Thuật ngữ`) và báo cáo tiếng Việt theo 8 chủ đề;
    (5) Sinh sẵn đoạn cấu hình sửa lỗi Nginx/Apache hoặc ghi chú cấp lại chứng chỉ cho từng quy tắc (`reports/remediation.py`)
    trực tiếp trên dashboard, HTML và CSV. Ngược lại, SSL Labs liệt kê đầy đủ toàn bộ bộ mã hơn.
36. **Trong đối chiếu với SSL Labs, vì sao có 67 ô "chưa đối chiếu được"?**
    Theo `docs/VALIDATION.md`, trên 38 tên miền ghép được (578 trùng khớp, 1 khác biệt, 67 chưa đối chiếu được —
    gồm 56 ô ở nhóm trùng IP và 11 ô ở nhóm khác IP), phần lớn ô chưa đối chiếu được rơi vào **renegotiation an toàn**
    và **fallback SCSV**: SSL Labs không báo hai trường này khi máy chủ chỉ dùng TLS 1.3 hoặc chỉ bật một phiên bản TLS,
    đồng thời một số máy chủ ngắt kết nối thay vì trả cảnh báo nên công cụ này ghi nhận `unknown`.
37. **Hướng ưu tiên phát triển tiếp theo sau đồ án là gì?**
    (1) Mở rộng bộ quét để liệt kê đầy đủ bộ mã, nhóm trao đổi khóa và thuật toán chữ ký; (2) Bổ sung xác thực,
    phân quyền và giới hạn tốc độ API để triển khai ngoài `localhost`; (3) Hỗ trợ quét đa IP trên cùng tên miền
    (phát hiện lệch cấu hình CDN) và benchmark với tải mạng thật; (4) Tích hợp chọn lọc công cụ bổ sung đã khảo sát
    trong `docs/CONG-CU-BO-SUNG.md` (như kiểm tra thu hồi chứng chỉ OCSP/CRL, CAA/DNSSEC/DANE) và mời chuyên gia
    mật mã rà soát bộ quy tắc.

38. **Làm sao em biết mẫu cấu hình Nginx/Apache mà công cụ đề xuất thật sự sửa được lỗi?**
    Em đã thử trên máy chủ thật (`scripts/lab_server.py`, kết quả trong `docs/VALIDATION.md`): Apache 2.4.58 của
    XAMPP và Nginx 1.30.8, mỗi máy chạy một cấu hình cũ và một cấu hình theo đúng mẫu, rồi quét cả hai bằng chính
    công cụ. Phòng thử tự cấp CA riêng, chứng chỉ có địa chỉ OCSP và chạy máy chủ OCSP cục bộ, nên cả độ tin cậy
    chứng chỉ, HSTS và OCSP stapling đều được đo thật. Kết quả: điểm rủi ro Apache 65 → 0, Nginx 85 → 0, không còn
    quy tắc nào không đạt. Giới hạn: thử trên Windows với chứng chỉ ECDSA; công cụ chỉ chấm bộ mã của phiên được
    chọn nên chưa chứng minh mọi bộ mã cũ đã bị tắt.
38b. **"Đối chiếu với testssl.sh thấy máy chủ nhận IDEA, sao công cụ không bắt?"**
    IDEA có khối 64 bit, nên về lý thuyết chịu cùng loại rủi ro với Sweet32 như 3DES. Tuy vậy, NIST SP 800-52r2
    và BSI TR-02102-2 không có điều khoản riêng cho IDEA. Cả hai chỉ liệt kê các bộ mã **được phép** dùng, còn bộ mã
    nào không có trong danh sách thì mặc nhiên không được phép. 3DES và NULL có quy tắc riêng vì bộ quy tắc trích ra
    từ tiêu chuẩn có quy tắc cấm riêng cho chúng. Nếu tạo quy tắc IDEA, em sẽ có một quy tắc không gắn với điều
    khoản nào, trái với nguyên tắc "mỗi kết luận gắn với điều khoản" của đồ án. Em tự phát hiện điểm này khi đối
    chiếu 53 tên miền với testssl.sh 3.2.5: 3 tên miền nhận `IDEA-CBC-SHA` (testssl gộp chung nhóm "3DES_IDEA").
    Em đã ghi nó là giới hạn trong `docs/VALIDATION.md`. Hướng phát triển là cho quy tắc danh mục bộ mã TLS 1.2 xét
    cả những bộ mã máy chủ nhận được, không chỉ bộ mã đã đàm phán.
38c. **"Đề cương và sơ đồ kiến trúc ghi zgrab2 + httpx, sao lõi quét lại viết bằng Python?"**
    Em không bỏ sơ đồ mà tách nó thành hai nhánh. Nhánh Bash (zgrab2, httpx, openssl) vẫn còn trong
    `legacy/scripts/` và đã sinh ra dữ liệu baseline 05/04/2026. Ô "Adapter Ingestion" trong sơ đồ chính là
    `backend/import_legacy.py`, dùng để nhập dữ liệu đó vào CSDL. Riêng phần quét live, em đổi sang Python + OpenSSL
    vì đo thực tế cho thấy nhánh Bash không đủ dữ liệu để chấm theo NIST/BSI:
    - **Số liệu:** trên cùng 6.599 tên miền, dữ liệu baseline từ nhánh Bash chỉ kết luận được trung bình **3,5 quy
      tắc** mỗi tên miền. Lượt quét live bằng lõi Python kết luận được trung bình **31,6 quy tắc** (đếm trên các ô
      đạt/không đạt).
    - **Lý do kỹ thuật:** mỗi tên miền chỉ có vài kết nối với cấu hình mặc định của công cụ: zgrab2 bắt tay một lần,
      một công cụ riêng (tls_checker) đo ALPN, httpx đọc HTTP header. Nhánh Bash không thử riêng từng phiên bản hay bộ mã yếu (3DES, NULL, SSLv3), và không đo 0-RTT,
      đàm phán lại hay EMS. Các quy tắc NIST/BSI lại cần đúng những phép thử đó.
    - **Gắn bằng chứng vào một IP:** zgrab2 và httpx tự phân giải DNS riêng, nên với CDN hai công cụ có thể đo hai
      máy chủ khác nhau rồi gộp lại. Lõi Python khóa một IP cho mọi phép đo của cùng một lượt quét.
    - **Phân biệt "từ chối" với "lỗi mạng":** lõi Python đọc mã cảnh báo TLS, nên tách được "máy chủ từ chối
      TLS 1.0" (không đạt hoặc đạt) với "hết thời gian chờ" (chưa đủ dữ liệu). Đây là nguyên tắc chấm của đồ án.
    - **Phần "đa luồng" vẫn giữ:** quét song song bằng nhiều worker. 4 worker quét 6.599 tên miền mất khoảng 1 giờ
      50 phút.
    - **Đã kiểm chứng:** kết quả lõi Python trùng 99,8% với SSL Labs và 100% với testssl.sh ở các quan sát đối chiếu
      được.

    Điểm thay đổi này cũng được ghi trong bảng "Điểm khác so với đề cương" của `docs/THIET-KE.md`.

## 6b. Khi hội đồng nói "đồ án này do AI làm"

Nguyên tắc trả lời: **khai báo trung thực, rồi chứng minh bằng hiểu biết và bằng chứng**. Đừng chối việc dùng AI:
hội đồng hỏi sâu vài câu là biết, và chối sẽ làm mất uy tín cả phần em thật sự làm. Phần khai báo nằm ở
`docs/KHAI-BAO-AI.md` (câu 20), sinh viên ký xác nhận và đưa vào phụ lục quyển đồ án.

39. **"Đồ án này AI làm hết, em làm được gì?"**
    Trả lời mẫu: "Em có dùng trợ lý AI (Claude Code, Codex, Gemini) để viết mã, rà soát và kiểm chứng chéo, và
    em đã khai báo trong phụ lục. AI là công cụ, giống trình biên dịch hay thư viện. Phần quyết định và chịu
    trách nhiệm là của em." Sau đó nêu cụ thể những việc **chỉ người làm đồ án mới quyết được**:
    - Chọn bài toán (an toàn TLS của tên miền `.vn`) và phạm vi; chọn hai tiêu chuẩn NIST SP 800-52r2 và
      BSI TR-02102-2 (câu 30).
    - Quyết định nguyên tắc cốt lõi "không có bằng chứng thì *chưa đủ dữ liệu*, không đoán là đạt/không đạt".
    - Duyệt từng quy tắc với văn bản gốc (mục, trang); quyết định 3 quy tắc *ngoài phạm vi đo*.
    - Thiết kế cách kiểm chứng: đối chiếu SSL Labs, phòng thử Apache/Nginx (câu 38), quét lại toàn bộ 6.599 tên
      miền rồi so với baseline và với openssl.
    - Đọc kết quả và phát hiện lỗi: ví dụ máy quét bỏ sót 3DES ở TLS 1.1, máy chủ đóng kết nối SSL bị ghi "chưa
      đủ dữ liệu", lỗi DNS hiện thông báo thô (đều tìm ra khi đối chứng lượt quét lớn).
    - Quyết định đánh đổi: giữ Streamlit, không thêm phụ thuộc, không gọi dịch vụ bên thứ ba khi chưa đồng ý.
    Mẹo: nói bằng **ví dụ cụ thể của chính đồ án**, không nói chung chung.

40. **"Chứng minh em hiểu đi."**
    Đề nghị hội đồng **chọn bất kỳ quy tắc nào** để em giải thích tại chỗ: quy tắc kiểm gì, đo bằng phép thử nào,
    vì sao có quy tắc đó (tấn công nào, xem `docs/RUI-RO-TAN-CONG.md`), khi nào ra "chưa đủ dữ liệu". Hoặc làm
    demo trực tiếp: quét một tên miền, mở chi tiết một quy tắc, chỉ bằng chứng (phép đo, IP, phiên bản đã mời).
    Những phần **phải tự giải thích trôi chảy** (luyện trước):
    1. Một lượt quét chạy thế nào: API → hàng đợi → worker → máy quét → đánh giá → giao diện (`docs/DOCKER.md`).
    2. Vì sao thử từng phiên bản TLS riêng (1.3 → 1.0, SSL) thay vì để máy chủ tự chọn.
    3. Ba trạng thái đạt / không đạt / chưa đủ dữ liệu, và vì sao không gộp "chưa đủ dữ liệu" vào "không đạt".
    4. Cách tính điểm rủi ro và trọng số (câu 28).
    5. Ba tấn công tiêu biểu: POODLE (hạ cấp), Sweet32 (3DES), Heartbleed (Heartbeat).
    6. Giới hạn của công cụ (mục 8).

41. **"Có bằng chứng gì cho thấy em làm thật?"**
    - Lịch sử commit Git theo từng bước (`git log`): đồ án phát triển dần qua nhiều bước, có sửa lỗi sau khi đối
      chứng, không phải sinh ra một lần.
    - Bộ test tự động chạy trên SQLite và PostgreSQL; số liệu kiểm chứng trong `docs/VALIDATION.md`.
    - Dữ liệu đo thật: lượt quét 6.599 tên miền, đối chiếu SSL Labs, phòng thử Apache/Nginx.
    - Nhật ký quyết định: các tài liệu `docs/` ghi lý do của từng lựa chọn.
    Nếu trường cho phép, có thể nộp kèm nhật ký làm việc với trợ lý AI như một phần khai báo.

42. **"AI viết thì có sai không, em kiểm soát thế nào?"**
    Có sai, và đồ án có quy trình bắt lỗi: (1) mỗi quy tắc đối soát câu trích với PDF gốc, kiểm mã băm PDF khi
    nạp (câu 31); (2) test tự động cho từng quy tắc; (3) đối chiếu với công cụ độc lập (SSL Labs, openssl);
    (4) review chéo nhiều mô hình nhưng kết luận dựa trên mã và ca thử, không dựa vào số phiếu; (5) nguồn tài
    liệu về tấn công được kiểm lại tác giả, năm, CVE, hội nghị. Ví dụ thật: lần kiểm chứng tài liệu rủi ro phát
    hiện số liệu Sweet32 bị ghi nhầm (785 GB là ước tính, thử nghiệm thật dùng 610 GB) và đã sửa.

43. **"Đồ án này cần thiết gì, làm ra để làm gì?"**
    - **Vấn đề thật:** quét 6.599 tên miền `.vn` ngày 05/12/2026: 33,1% còn nhận TLS 1.0, 34,9% còn nhận TLS 1.1,
      72,0% không đạt HSTS, 13,1% còn nhận 3DES, 66 tên miền còn nhận SSLv2/v3 (số liệu ở `docs/VALIDATION.md`).
      Các trang này phục vụ người dùng Việt Nam, kể cả cơ quan nhà nước và giáo dục.
    - **Thiếu công cụ phù hợp:** SSL Labs cho điểm chữ (A, B…) theo tiêu chí riêng, không đối chiếu từng điều của
      NIST/BSI, giới hạn số lượt quét và gửi dữ liệu ra bên thứ ba. testssl.sh/sslyze cho dữ liệu thô, không kết
      luận theo tiêu chuẩn.
    - **Giá trị của đồ án:** mỗi kết luận gắn với điều khoản cụ thể (mục, trang) và bằng chứng đo được; trung
      thực về "chưa đủ dữ liệu"; báo cáo tiếng Việt kèm cách sửa cho Nginx/Apache đã thử thật; quét hàng loạt
      để thống kê cả hệ sinh thái `.vn`; tự triển khai được (Docker), không phụ thuộc dịch vụ ngoài.
    - **Ai dùng được:** quản trị viên tự kiểm máy chủ; đơn vị quản lý muốn thống kê mức tuân thủ; giảng dạy
      (mỗi quy tắc có giải thích tấn công tương ứng).

## 7. Kịch bản demo 5 phút

> *Đây là **phiên bản rút gọn 5 phút** dùng khi hội đồng giới hạn thời gian; kịch bản đầy đủ 7 phút nằm tại Phần 2 của [SLIDES.md](SLIDES.md).*

1. **(30 giây) Mở giao diện** (`docker compose up -d --no-build`, mở http://127.0.0.1:8501). Giới thiệu
   thanh điều hướng 5 trang (gồm trang `Thuật ngữ`), banner chỉ nằm ở `Tổng quan`, thanh chế độ `DEMO (dữ liệu mô phỏng)` / `LIVE (đo trực tiếp)` và câu "Không phải chứng nhận tuân thủ".
2. **(1 phút) Nhập tên miền hoặc dán URL để tạo tác vụ** ở trang "Quét tên miền".
3. **(2 phút) Trang "Kết quả & báo cáo" (và lướt trang "Thống kê"):**
   - Đọc 4 chỉ số (điểm rủi ro kèm huy hiệu `Mức rủi ro quan sát`, chú giải thang đo không trần 100 và dòng tham chiếu phân vị so với baseline `05/04/2026`, độ đầy đủ, số không đạt, số chưa đủ dữ liệu).
   - Hai thẻ NIST và BSI: kết luận (`Có khuyến nghị chưa đạt` màu hổ phách) và số lượng; mở nhanh khối **`Cần xử lý trước`** và chọn một quy tắc ở **`Xem cách sửa cho quy tắc`** để chỉ đoạn cấu hình Nginx/Apache.
   - Trong "Kết quả theo chủ đề", mở "Chứng chỉ". Ở ô "Xem chi tiết quy tắc trong chủ đề",
     chọn `NIST-CERT-AIA-OCSP` và chỉ giá trị quan sát, nguồn (mục 3.2, tr. 9), khuyến nghị tiếng Việt.
   - Mở "Phiên bản giao thức", xem lý do `BSI-NO-TLS11` chưa đủ dữ liệu và chỉ mục
     "Ngoài phạm vi đo". Mở nhanh trang "Thống kê" để chỉ biểu đồ phân bố và bảng `Live vs Baseline 05/04/2026`.
4. **(1 phút) Tải báo cáo HTML**, mở và lướt: tóm tắt (có `Mức rủi ro`), mục `Cần xử lý` (kèm đoạn cấu hình Nginx/Apache hoặc lưu ý cấp lại chứng chỉ), phụ lục. In ra PDF nếu cần.
5. **(30 giây) Tải CSV tổng hợp** (hoặc CSV chi tiết có thêm cột `nginx`, `apache`), nói đây là dữ liệu để so sánh nhiều tên miền với SSL Labs.

Chuẩn bị sẵn: một lượt demo đã chạy xong, phòng khi mạng hoặc Docker chậm.

## 8. Giới hạn cần nói thật

- Đánh giá một tập con quy tắc có thể đo từ bên ngoài, không chứng nhận tuân thủ đầy đủ.
- Mỗi lượt quét chỉ đánh giá một IP cho mỗi tên miền, tại một thời điểm. Tên miền dùng CDN
  hoặc nhiều máy chủ có thể cho kết quả khác ở IP khác.
- Tác vụ hết thời gian chờ sẽ không tự chạy lại. Muốn đo lại, tạo tác vụ mới.
- Bản thử dùng cục bộ, chưa có đăng nhập hay giới hạn tốc độ gửi yêu cầu.
- Lượt quét cũ giữ kết quả đánh giá đã lưu và không tự được chấm lại khi bộ quy tắc thay đổi.
- Không kiểm tra thu hồi chứng chỉ (OCSP/CRL) trực tiếp, chỉ kiểm chứng chỉ có địa chỉ OCSP và
  máy chủ có gửi kèm phản hồi không.
- Bộ quy tắc ở trạng thái "draft" 1.1.0: trích xuất độc lập bằng 4 lượt AI, đối soát theo câu
  trích mục/trang trong tài liệu gốc; chưa có chuyên gia rà soát độc lập.
- Chỉ đánh giá bộ mã của phiên đã đàm phán và vài nhóm yếu, không liệt kê toàn bộ bộ mã.
- Quy tắc OCSP chỉ kiểm URL OCSP trong chứng chỉ, không xét CRL.
- Điểm rủi ro là mô hình của đồ án.
