# Rủi ro và tấn công đã biết: vì sao các quy tắc NIST/BSI tồn tại

Tài liệu này trả lời câu hỏi hội đồng hay hỏi nhất sau phần kết quả: **"Máy chủ không đạt quy tắc này thì bị gì?"**
Phần 1 là bản tóm tắt để trình bày. Phần 2–4 là tư liệu chi tiết, mỗi tấn công có tác giả, năm, cơ chế, điều kiện,
hậu quả, quy tắc phát hiện và nguồn gốc. Nội dung ngắn của từng quy tắc cũng hiện trên giao diện (mục *"Nếu không đạt
thì có rủi ro gì?"* trong chi tiết quy tắc), lấy từ `reports/risks.py`.

---

## 1. Tóm tắt để trình bày (khoảng 2 phút)

**Ba câu chốt**

1. Mỗi quy tắc trong NIST SP 800-52r2 và BSI TR-02102-2 là **bài học từ một tấn công đã công bố**: SSL 3.0 bị loại
   vì POODLE, 3DES bị loại vì Sweet32, nén bị tắt vì CRIME, Extended Master Secret ra đời vì Triple Handshake.
2. Phần lớn các tấn công đó đi theo một kịch bản chung: **kẻ đứng giữa ép hai bên dùng thứ yếu nhất mà cả hai còn hỗ
   trợ** (tấn công hạ cấp). Vì vậy chỉ "hỗ trợ TLS 1.3" là chưa đủ, máy chủ còn phải **tắt** phiên bản và bộ mã cũ.
   Công cụ của em thử riêng từng phiên bản (TLS 1.3 → 1.0, SSL) và từng nhóm bộ mã yếu để kiểm đúng điều này.
3. Quy tắc **không đạt nghĩa là máy chủ lệch khỏi tiêu chuẩn, tức điều kiện cho tấn công tồn tại**, không có nghĩa máy chủ đã bị tấn công. Nhiều tấn công
   còn cần kẻ đứng giữa, lưu lượng lớn hoặc một lỗi cài đặt; công cụ không thử khai thác.

**Dòng thời gian nên chiếu (một slide)**

| Năm | Tấn công | Thứ bị phá | Quy tắc tương ứng trong công cụ |
|---|---|---|---|
| 2008 | Chứng chỉ CA giả bằng va chạm MD5 | Hàm băm trong chữ ký chứng chỉ | `NIST-CERT-CHAIN-HASH` |
| 2009 | SSL stripping | Không có HSTS | `rfc6797.hsts` |
| 2009 | Renegotiation (CVE-2009-3555) | Đàm phán lại không an toàn | `NIST-RENEG-INFO`, `BSI-RENEG-INFO` |
| 2011 | BEAST | CBC trong TLS 1.0 | `BSI-NO-TLS10` |
| 2011 | DigiNotar | CA bị xâm nhập, cấp chứng chỉ giả cho Google | `NIST-SCT` |
| 2012 | CRIME | Nén TLS | `NIST-COMPRESSION` |
| 2013 | Lucky13 | CBC kiểu MAC-then-Encrypt | `NIST-ETM-CBC`, `BSI-CBC-ETM` |
| 2013 | Thiên lệch RC4 | Bộ mã RC4 | danh mục bộ mã |
| 2014 | Heartbleed | Lỗi cài đặt Heartbeat (OpenSSL) | `BSI-HEARTBEAT` |
| 2014 | Triple Handshake | Thiếu Extended Master Secret | `NIST-EMS`, `BSI-EMS` |
| 2014 | POODLE | SSL 3.0 và hạ cấp phiên bản | `NIST-NO-SSL`, `NIST-FALLBACK-SCSV` |
| 2015 | FREAK, Logjam | Bộ mã "export" và nhóm DH yếu | danh mục bộ mã, nhóm khóa |
| 2016 | DROWN | SSL 2.0 | `NIST-NO-SSL`, `BSI-NO-SSL` |
| 2016 | Sweet32 | Khối 64 bit (3DES) | `NIST-NO-3DES` |
| 2016 | SLOTH | MD5/SHA-1 trong bắt tay | `BSI-SIG12-LIST`, `BSI-NO-TLS10`, `BSI-NO-TLS11` |
| 2017 | SHAttered | SHA-1 | `NIST-CERT-CHAIN-HASH` |
| 2018 | ROBOT | Trao đổi khóa RSA | danh mục bộ mã (`NIST-RSA-KEX-D1`) |
| 2018 | TLS 1.3 (RFC 8446) | Bỏ hẳn RSA, CBC, nén, đàm phán lại; chống hạ cấp | `NIST-TLS13-SUPPORTED` |

**Câu nói mẫu**

> "Mỗi quy tắc em kiểm đều gắn với một tấn công thật. Ví dụ, nếu máy chủ còn nhận 3DES thì điều kiện cho tấn công
> Sweet32 năm 2016 vẫn còn; nếu còn nhận SSL 2.0 thì DROWN có thể dùng nó để giải mã cả phiên TLS hiện đại dùng chung
> khóa RSA. Công cụ chỉ ra điều kiện đó kèm bằng chứng của từng phép đo, chứ không khai thác máy chủ."

---

## 2. Nhóm tấn công và cơ chế

Có thể xếp các tấn công vào 7 nhóm. Cách xếp này giúp trả lời câu hỏi "tại sao lại cần nhiều quy tắc như vậy".

| Nhóm | Ý tưởng chung | Tấn công tiêu biểu | Phòng thủ (quy tắc) |
|---|---|---|---|
| A. Hạ cấp (downgrade) | Kẻ đứng giữa ép hai bên dùng phiên bản/bộ mã yếu nhất cả hai còn hỗ trợ | POODLE, FREAK, Logjam, DROWN | Tắt SSL/TLS cũ, bộ mã yếu; `TLS_FALLBACK_SCSV`; TLS 1.3 |
| B. Giao thức cũ đã bị phá | Thiết kế phiên bản cũ có lỗi không vá được | BEAST, POODLE, SLOTH | `NIST-NO-SSL`, `BSI-NO-TLS10/11` |
| C. Bộ mã yếu | Thuật toán mã hóa hoặc kích thước khối/khóa không đủ | Sweet32, thiên lệch RC4, NULL/anon | `NIST-NO-3DES`, `NIST-NO-NULL-ANON`, danh mục bộ mã |
| D. Kênh kề và padding oracle | Đo thời gian hoặc thông báo lỗi để đoán bản rõ | Lucky13, POODLE, ROBOT | Encrypt-then-MAC, AEAD (GCM), bỏ RSA trao đổi khóa |
| E. Rò rỉ qua độ dài | Nén làm độ dài bản mã phụ thuộc nội dung bí mật | CRIME (TLS), BREACH (HTTP) | `NIST-COMPRESSION` |
| F. Ghép phiên / đàm phán lại | Nối hai phiên khác nhau thành một | Renegotiation 2009, Triple Handshake | `NIST-RENEG-INFO`, `NIST-EMS`, `BSI-CLIENT-RENEG` |
| G. Chứng chỉ và tầng HTTP | Lừa máy khách tin máy chủ giả hoặc không dùng HTTPS | SSL stripping, DigiNotar, va chạm MD5/SHA-1 | HSTS, SCT, hàm băm mạnh, xác minh chứng chỉ |

---

## 3. Chi tiết từng tấn công

Mỗi mục có cùng cấu trúc: **ai/khi nào → cơ chế → điều kiện → hậu quả → quy tắc phát hiện → cách sửa → nguồn**.

### 3.1 SSL stripping (2009) — nhóm G
- **Tác giả:** Moxie Marlinspike, Black Hat DC 2009.
- **Cơ chế:** người dùng gõ `nganhang.example.vn`; trình duyệt mở `http://` trước. Kẻ đứng giữa (Wi-Fi công cộng) giữ kết nối với
  nạn nhân ở HTTP, còn tự nói chuyện với máy chủ bằng HTTPS, nên đọc và sửa được mọi thứ, kể cả mật khẩu.
- **Điều kiện:** máy chủ không gửi HSTS (hoặc chưa nằm trong danh sách preload).
- **Quy tắc:** `rfc6797.hsts`. **Sửa:** `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- **Nguồn:** [Kranch, Bonneau, NDSS 2015](https://doi.org/10.14722/ndss.2015.23162) (đo thực tế triển khai HSTS);
  [Marlinspike, Black Hat DC 2009](https://www.blackhat.com/presentations/bh-dc-09/Marlinspike/BlackHat-DC-09-Marlinspike-Defeating-SSL.pdf);
  [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797).

### 3.2 Tấn công đàm phán lại (CVE-2009-3555) — nhóm F
- **Tác giả:** Marsh Ray, Steve Dispensa (2009).
- **Cơ chế:** kẻ đứng giữa mở phiên với máy chủ, gửi trước một yêu cầu của mình, rồi "nối" bắt tay của nạn nhân vào như
  một lần đàm phán lại. Máy chủ hiểu yêu cầu của kẻ tấn công là của nạn nhân (đã có chứng chỉ máy khách/cookie).
- **Quy tắc:** `NIST-RENEG-INFO`, `BSI-RENEG-INFO` (tiện ích RFC 5746); `BSI-CLIENT-RENEG` (máy khách tự khởi tạo đàm
  phán lại còn là kênh tấn công từ chối dịch vụ vì mỗi lần bắt tay tốn CPU máy chủ).
- **Nguồn:** [RFC 5746](https://www.rfc-editor.org/rfc/rfc5746); [RFC 7457 mục 2.10](https://www.rfc-editor.org/rfc/rfc7457).

### 3.3 BEAST (2011) — nhóm B
- **Tác giả:** Thai Duong, Juliano Rizzo (CVE-2011-3389).
- **Cơ chế:** trong TLS 1.0, vector khởi tạo (IV) của bản ghi CBC là khối mã cuối của bản ghi trước, nên đoán trước được.
  Kẻ tấn công chèn JavaScript, kiểm tra từng byte đoán của cookie.
- **Điều kiện:** TLS 1.0 + bộ mã CBC. TLS 1.1 đã sửa bằng IV ngẫu nhiên.
- **Quy tắc:** `BSI-NO-TLS10`. **Nguồn:** [RFC 7457 mục 2.3](https://www.rfc-editor.org/rfc/rfc7457);
  [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) (IETF chính thức loại TLS 1.0/1.1 năm 2021).

### 3.4 CRIME (2012) và BREACH (2013) — nhóm E
- **Tác giả:** CRIME: Rizzo, Duong (CVE-2012-4929). BREACH: Gluck, Harris, Prado, Black Hat USA 2013.
- **Cơ chế:** nén thay chuỗi lặp bằng tham chiếu ngắn hơn. Kẻ tấn công chèn `Cookie: session=a`, `…=b`, … vào yêu cầu;
  đoán nào trùng cookie thật thì bản mã ngắn đi một chút. Lặp lại để đoán toàn bộ cookie.
- **Quy tắc:** `NIST-COMPRESSION` (CRIME, nén ở tầng TLS). BREACH nằm ở nén HTTP (gzip) nên **ngoài phạm vi đo**.
- **Nguồn:** [RFC 7457 mục 2.6](https://www.rfc-editor.org/rfc/rfc7457).

### 3.5 Lucky13 (2013) — nhóm D
- **Tác giả:** Nadhem AlFardan, Kenneth Paterson, IEEE S&P 2013 (CVE-2013-0169).
- **Cơ chế:** TLS (đến 1.2) và DTLS với CBC làm "MAC rồi mới mã hóa": máy chủ phải giải mã, gỡ đệm rồi mới kiểm MAC. Thời gian xử lý
  chênh vài trăm chu kỳ xung nhịp (dưới một micro giây) tùy đệm đúng/sai; đo đủ nhiều lần thì khôi phục được bản rõ.
- **Quy tắc:** `NIST-ETM-CBC`, `BSI-CBC-ETM` (Encrypt-then-MAC kiểm MAC trước nên không còn oracle). Tốt nhất là dùng
  AEAD (AES-GCM, ChaCha20-Poly1305) và bỏ hẳn CBC.
- **Nguồn:** [Lucky Thirteen](https://doi.org/10.1109/SP.2013.42); [RFC 7366](https://www.rfc-editor.org/rfc/rfc7366).

### 3.6 Thiên lệch RC4 (2013) — nhóm C
- **Tác giả:** AlFardan, Bernstein, Paterson, Poettering, Schuldt, USENIX Security 2013.
- **Cơ chế:** các byte đầu của dòng khóa RC4 không ngẫu nhiên đều. Khi cùng một cookie được mã hóa rất nhiều lần, thống kê
  bản mã cho ra bản rõ.
- **Quy tắc:** RC4 không có trong danh mục bộ mã của NIST lẫn BSI (`*-CIPHER12-*`). RFC 7465 cấm RC4 trong TLS.
- **Nguồn:** [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465); [RFC 7457 mục 2.5](https://www.rfc-editor.org/rfc/rfc7457).

### 3.7 Heartbleed (2014) — lỗi cài đặt
- **Phát hiện:** Neel Mehta (Google) và Codenomicon, tháng 4/2014 (CVE-2014-0160).
- **Cơ chế:** OpenSSL 1.0.1–1.0.1f không kiểm độ dài trong gói Heartbeat; kẻ tấn công xin "trả lại 64 KB" và nhận về bộ
  nhớ máy chủ, có thể chứa khóa riêng, mật khẩu, cookie.
- **Quy tắc:** `BSI-HEARTBEAT` chỉ kiểm máy chủ **có bật** Heartbeat, không kiểm lỗi Heartbleed (công cụ không gửi gói
  khai thác). Tắt tính năng không dùng là giảm bề mặt tấn công.
- **Nguồn:** [Durumeric và cộng sự, The Matter of Heartbleed, ACM IMC 2014](https://doi.org/10.1145/2663716.2663755); [heartbleed.com](https://heartbleed.com/).

### 3.8 Triple Handshake (2014) — nhóm F
- **Tác giả:** Bhargavan, Delignat-Lavaud, Fournet, Pironti, Strub, IEEE S&P 2014 (RFC 7457 mục 2.11 gắn tấn công với CVE-2014-1295, mã lỗi của Apple Secure Transport).
- **Cơ chế:** khóa chính trong TLS đến 1.2 không gắn với toàn bộ bắt tay, nên kẻ đứng giữa tạo được hai phiên (nạn nhân↔kẻ tấn
  công, kẻ tấn công↔máy chủ) có **cùng khóa chính**. Kết hợp nối lại phiên và đàm phán lại để mạo danh máy khách.
- **Quy tắc:** `NIST-EMS`, `BSI-EMS` (Extended Master Secret băm toàn bộ bắt tay vào khóa chính).
- **Nguồn:** [IEEE S&P 2014](https://doi.org/10.1109/SP.2014.14); [RFC 7627](https://www.rfc-editor.org/rfc/rfc7627).

### 3.9 POODLE (2014) — nhóm A + B + D
- **Tác giả:** Bodo Möller, Thai Duong, Krzysztof Kotowicz (Google), CVE-2014-3566.
- **Cơ chế, hai bước:** (1) *hạ cấp*: trình duyệt thời đó khi kết nối lỗi thì tự thử lại bằng phiên bản thấp hơn; kẻ
  đứng giữa cố ý làm lỗi cho tới khi xuống SSL 3.0. (2) *padding oracle*: đệm CBC của SSL 3.0 không cố định và không được MAC bảo vệ, trung
  bình 256 yêu cầu là đoán được một byte cookie.
- **Quy tắc:** `NIST-NO-SSL`, `BSI-NO-SSL` (tắt SSL 3.0) và `NIST-FALLBACK-SCSV` (máy chủ từ chối lần thử lại có cờ
  `TLS_FALLBACK_SCSV`, chặn bước hạ cấp).
- **Nguồn:** [This POODLE Bites](https://openssl-library.org/files/ssl-poodle.pdf); [RFC 7568](https://www.rfc-editor.org/rfc/rfc7568);
  [RFC 7507](https://www.rfc-editor.org/rfc/rfc7507).

### 3.10 FREAK và Logjam (2015) — nhóm A + C
- **FREAK:** Beurdouche và cộng sự, IEEE S&P 2015 (CVE-2015-0204). Lỗi máy khách chấp nhận khóa RSA "export" 512 bit dù
  không xin; máy chủ còn bật bộ mã export thì kẻ đứng giữa phân tích được khóa 512 bit trong vài giờ.
- **Logjam:** Adrian và cộng sự, ACM CCS 2015 (CVE-2015-4000). Hạ cấp xuống Diffie-Hellman export 512 bit; còn chỉ ra
  nhóm DH 1024 bit dùng chung nằm trong khả năng tính toán trước của cơ quan cấp quốc gia.
- **Quy tắc:** bộ mã export không có trong danh mục; nhóm khóa phải thuộc danh mục (`BSI-GROUP12/13-LIST`,
  `NIST-EC-P256-P384`); độ dài khóa (`*-RSA-MINIMUM`, `BSI-ECDSA-MINIMUM`).
- **Nguồn:** [Logjam, ACM CCS 2015](https://doi.org/10.1145/2810103.2813707); [FREAK, IEEE S&P 2015](https://doi.org/10.1109/SP.2015.39); [RFC 7457](https://www.rfc-editor.org/rfc/rfc7457).

### 3.11 DROWN (2016) — nhóm A
- **Tác giả:** Aviram và cộng sự, USENIX Security 2016 (CVE-2016-0800).
- **Cơ chế:** dùng một máy chủ **còn nhận SSL 2.0** làm "oracle" để giải mã phiên TLS hiện đại đã ghi lại, nếu chính máy chủ đó, hoặc một máy chủ khác **dùng chung khóa RSA**, còn nhận SSL 2.0 (ví dụ cùng chứng chỉ cho web và mail). Lúc công bố, nhóm tác giả ước tính khoảng một phần ba
  máy chủ HTTPS bị ảnh hưởng.
- **Quy tắc:** `NIST-NO-SSL`, `BSI-NO-SSL`. Lưu ý: công cụ chỉ đo cổng 443 của tên miền; DROWN còn đi qua máy chủ khác
  dùng chung khóa, nằm ngoài phạm vi đo.
- **Nguồn:** [DROWN, USENIX Security 2016](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/aviram).

### 3.12 Sweet32 (2016) — nhóm C
- **Tác giả:** Karthikeyan Bhargavan, Gaëtan Leurent, ACM CCS 2016 (CVE-2016-2183).
- **Cơ chế:** 3DES (và Blowfish) có khối 64 bit. Theo nghịch lý ngày sinh, sau khoảng 2³² khối (~32 GB) bắt đầu có va chạm
  khối mã, lộ XOR của hai khối rõ. Tác giả ước tính tấn công cần khoảng 785 GB; trong thử nghiệm thực tế, họ khôi phục cookie từ 610 GB lưu lượng HTTPS thu trong 30,5 giờ trên một kết nối dài.
- **Quy tắc:** `NIST-NO-3DES` (công cụ thử ở TLS 1.2, 1.1 và 1.0, vì có máy chủ chỉ giữ 3DES cho phiên bản cũ).
- **Nguồn:** [Sweet32, ACM CCS 2016](https://doi.org/10.1145/2976749.2978423).

### 3.13 SLOTH (2016) — nhóm B
- **Tác giả:** Bhargavan, Leurent, NDSS 2016 (CVE-2015-7575).
- **Cơ chế:** bắt tay dùng hàm băm yếu: MD5 (còn được cho phép trong TLS 1.2) hoặc ghép MD5‖SHA-1 (chữ ký RSA trong TLS 1.0/1.1). Va chạm bản ghi bắt tay (transcript collision) cho phép mạo danh thực tế với RSA-MD5 trong TLS 1.2; với TLS 1.1, tác giả chỉ ra tấn công hạ cấp "gần thực tế".
- **Quy tắc:** `BSI-NO-TLS10`, `BSI-NO-TLS11`, danh mục chữ ký `BSI-SIG12-LIST`.
- **Nguồn:** [SLOTH, NDSS 2016](https://doi.org/10.14722/ndss.2016.23418).

### 3.14 Va chạm hàm băm trong chứng chỉ: MD5 (2008), SHA-1 (2017) — nhóm G
- **MD5:** Sotirov, Stevens, Appelbaum, Lenstra, Molnar, Osvik, de Weger (2008) tạo được **chứng chỉ CA giả** được trình
  duyệt tin, nhờ va chạm MD5. Mã độc Flame (2012) dùng kỹ thuật tương tự để giả chữ ký Microsoft.
- **SHA-1 (SHAttered):** Stevens, Bursztein, Karpman, Albertini, Markov, CRYPTO 2017: va chạm SHA-1 đầy đủ đầu tiên.
- **Quy tắc:** `NIST-CERT-CHAIN-HASH` (hàm băm ≥ 224 bit), danh mục chữ ký BSI.
- **Nguồn:** [Rogue CA](https://marc-stevens.nl/research/hashclash/rogue-ca/); [SHAttered, CRYPTO 2017](https://doi.org/10.1007/978-3-319-63688-7_19).

### 3.15 DigiNotar (2011) và Certificate Transparency — nhóm G
- **Sự việc:** CA Hà Lan DigiNotar bị xâm nhập, cấp chứng chỉ giả cho `*.google.com`, dùng để nghe lén người dùng ở Iran.
  CA bị loại khỏi mọi trình duyệt và phá sản.
- **Bài học:** cần một **nhật ký công khai** mọi chứng chỉ được cấp, để chủ tên miền phát hiện chứng chỉ lạ (Certificate
  Transparency). SCT là "biên nhận" chứng chỉ đã được ghi nhật ký.
- **Quy tắc:** `NIST-SCT`. **Nguồn:** [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962); [Fox-IT, Black Tulip (2012), báo cáo điều tra cho Bộ Nội vụ Hà Lan](https://zoek.officielebekendmakingen.nl/blg-191225.pdf).

### 3.16 ROBOT (2017–2018) — nhóm D
- **Tác giả:** Hanno Böck, Juraj Somorovsky, Craig Young, USENIX Security 2018. Tấn công Bleichenbacher (1998) **vẫn còn
  sống** sau 19 năm; trong số trang bị ảnh hưởng lúc công bố có Facebook và PayPal.
- **Cơ chế:** trao đổi khóa RSA (không có PFS) + máy chủ trả lỗi khác nhau tùy đệm PKCS#1 v1.5 → kẻ tấn công giải mã
  hoặc ký thay máy chủ.
- **Quy tắc:** danh mục bộ mã ưu tiên ECDHE (có PFS); `NIST-RSA-KEX-D1` kiểm khi phiên dùng RSA trao đổi khóa. Công cụ
  **không** gửi gói thử oracle, nên chỉ chỉ ra điều kiện (RSA trao đổi khóa), không kết luận có lỗi ROBOT.
- **Nguồn:** [USENIX Security 2018](https://www.usenix.org/conference/usenixsecurity18/presentation/bock).

### 3.17 Phát lại 0-RTT (TLS 1.3) — nhóm F
- **Cơ chế:** dữ liệu 0-RTT gửi ngay gói đầu khi nối lại phiên, TLS không bảo đảm chống phát lại giữa các kết nối (máy chủ phải tự cài cơ chế ở RFC 8446 mục 8); kẻ nghe lén gửi lại y nguyên,
  máy chủ có thể thực hiện một yêu cầu hai lần.
- **Quy tắc:** `NIST-NO-EARLY-DATA`, `BSI-NO-EARLY-DATA`. **Nguồn:** [Fischlin, Günther, IEEE EuroS&P 2017](https://doi.org/10.1109/EuroSP.2017.18); [RFC 8446 mục 8](https://www.rfc-editor.org/rfc/rfc8446.html#section-8).

### 3.18 TLS 1.3 — câu trả lời tổng hợp (2018)
- RFC 8446 bỏ hẳn: trao đổi khóa RSA (ROBOT), CBC (Lucky13, POODLE), nén (CRIME), đàm phán lại (2009), bộ mã export
  (FREAK/Logjam), MD5 và SHA-1 trong chữ ký bắt tay (SLOTH); thêm "DOWNGRD" trong ServerHello để máy khách phát hiện bị ép hạ cấp.
- **Nhưng** dấu DOWNGRD chỉ giúp khi cả hai bên hỗ trợ TLS 1.3 và phiên dùng trao đổi khóa tạm thời (không bảo vệ khi dùng RSA tĩnh), và không cứu được máy khách cũ chưa có TLS 1.3. Vì vậy cả NIST lẫn BSI vừa yêu cầu **bật** TLS 1.3 vừa yêu cầu **tắt** SSL/TLS cũ và bộ mã yếu.
- **Nguồn:** [RFC 8446 mục 4.1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3).

---

## 4. Giới hạn cần nói rõ với hội đồng

| Câu hỏi có thể gặp | Trả lời |
|---|---|
| Quy tắc không đạt thì máy chủ có bị hack không? | Không chắc. Quy tắc cho biết **điều kiện** tồn tại. Ví dụ Sweet32 cần hàng trăm GB trên một kết nối; DROWN cần khóa RSA dùng chung. Mức rủi ro thực tế phụ thuộc bối cảnh. |
| Công cụ có thử khai thác không? | Không. Công cụ chỉ bắt tay và đọc lựa chọn của máy chủ (thụ động về mặt khai thác). Heartbleed, ROBOT, BREACH đều không được thử. |
| Tại sao vẫn cần tắt TLS 1.0 khi đã có TLS 1.3? | Vì tấn công hạ cấp: kẻ đứng giữa ép xuống phiên bản yếu nhất mà máy chủ còn mở. |
| Let's Encrypt không có OCSP thì "không đạt" có oan không? | Quy tắc NIST 2019 yêu cầu OCSP; Let's Encrypt bỏ OCSP năm 2025, Google Trust Services bỏ dần trong 2025–2026, cả hai chuyển sang CRL và chứng chỉ ngắn hạn. Không đạt quy tắc này không có nghĩa thiếu cơ chế thu hồi; xem PHAN-BIEN câu 26. |
| Nguồn nào đáng tin nhất để dẫn? | RFC 7457 (tổng hợp tấn công TLS của IETF), RFC 9325 (BCP 195, khuyến nghị dùng TLS an toàn) và bài báo gốc của từng tấn công ở mục 3. |

## 5. Tài liệu tổng hợp nên đọc trước buổi bảo vệ

- [RFC 7457 – Summarizing Known Attacks on TLS and DTLS](https://www.rfc-editor.org/rfc/rfc7457): một tài liệu duy nhất
  điểm qua gần hết các tấn công ở trên.
- [RFC 9325 – Recommendations for Secure Use of TLS and DTLS (BCP 195)](https://www.rfc-editor.org/rfc/rfc9325): danh
  sách "nên/không nên" hiện hành, khớp với tinh thần NIST/BSI.
- [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) và [RFC 7568](https://www.rfc-editor.org/rfc/rfc7568): văn bản IETF
  chính thức loại TLS 1.0/1.1 và SSL 3.0.

Bảng ánh xạ đầy đủ từng quy tắc → rủi ro → nguồn: xem phụ lục bên dưới (sinh từ `reports/risks.py`).

## 6. Mức tin cậy của nguồn và tài liệu tham khảo

Trong an toàn thông tin, kết quả nghiên cứu quan trọng thường công bố ở **hội nghị** chứ không ở tạp chí. Thang
Q1–Q4 (Scimago SJR) chỉ xếp hạng tạp chí; hội nghị được xếp theo bảng **CORE** (A* là nhóm cao nhất, khoảng 7% hội
nghị). Bốn hội nghị IEEE S&P, USENIX Security, ACM CCS, NDSS (thường gọi là "Big Four" của ngành bảo mật) và CRYPTO
đều hạng A*. Hạng dưới đây là CORE2023 (tra trên portal.core.edu.au), không phải hạng ở năm công bố. Hạng SJR của tạp
chí chưa được kiểm trực tiếp, nên tài liệu này không ghi "Q1/Q2" cho nguồn nào.

**Bậc tin cậy dùng trong tài liệu:** (1) bài bình duyệt ở hội nghị CORE A*/A hoặc tạp chí; (2) tiêu chuẩn IETF (RFC)
và hồ sơ CVE của MITRE; (3) báo cáo chính thức do cơ quan nhà nước đặt hàng; (4) bản tin/thuyết trình của người phát
hiện (chỉ dùng khi không có bài bình duyệt, ví dụ POODLE, BEAST, CRIME, khi đó luôn đi kèm RFC).

| Tấn công | Bài gốc / nguồn chính | Nơi công bố | Hạng CORE2023 | DOI hoặc URL ổn định |
|---|---|---|---|---|
| Lucky13 | AlFardan, Paterson | IEEE S&P 2013 | A* | [10.1109/SP.2013.42](https://doi.org/10.1109/SP.2013.42) |
| RC4 | AlFardan, Bernstein, Paterson, Poettering, Schuldt | USENIX Security 2013 | A* | [usenix.org](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/alFardan) |
| Triple Handshake | Bhargavan và cộng sự | IEEE S&P 2014 | A* | [10.1109/SP.2014.14](https://doi.org/10.1109/SP.2014.14) |
| Heartbleed (đo đạc) | Durumeric và cộng sự | ACM IMC 2014 | A | [10.1145/2663716.2663755](https://doi.org/10.1145/2663716.2663755) |
| FREAK | Beurdouche và cộng sự | IEEE S&P 2015 | A* | [10.1109/SP.2015.39](https://doi.org/10.1109/SP.2015.39) |
| Logjam | Adrian và cộng sự | ACM CCS 2015 | A* | [10.1145/2810103.2813707](https://doi.org/10.1145/2810103.2813707) |
| HSTS / SSL stripping (đo đạc) | Kranch, Bonneau | NDSS 2015 | A* | [10.14722/ndss.2015.23162](https://doi.org/10.14722/ndss.2015.23162) |
| DROWN | Aviram và cộng sự | USENIX Security 2016 | A* | [usenix.org](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/aviram) |
| Sweet32 | Bhargavan, Leurent | ACM CCS 2016 | A* | [10.1145/2976749.2978423](https://doi.org/10.1145/2976749.2978423) |
| SLOTH | Bhargavan, Leurent | NDSS 2016 | A* | [10.14722/ndss.2016.23418](https://doi.org/10.14722/ndss.2016.23418) |
| 0-RTT replay | Fischlin, Günther | IEEE EuroS&P 2017 | A | [10.1109/EuroSP.2017.18](https://doi.org/10.1109/EuroSP.2017.18) |
| SHA-1 (SHAttered) | Stevens, Bursztein, Karpman, Albertini, Markov | CRYPTO 2017 | A* | [10.1007/978-3-319-63688-7_19](https://doi.org/10.1007/978-3-319-63688-7_19) |
| ROBOT | Böck, Somorovsky, Young | USENIX Security 2018 | A* | [usenix.org](https://www.usenix.org/conference/usenixsecurity18/presentation/bock) |
| Truncated HMAC | Paterson, Ristenpart, Shrimpton | ASIACRYPT 2011 | A | [10.1007/978-3-642-25385-0_20](https://doi.org/10.1007/978-3-642-25385-0_20) |
| RSA-768 | Kleinjung và cộng sự | CRYPTO 2010 | A* | [10.1007/978-3-642-14623-7_18](https://doi.org/10.1007/978-3-642-14623-7_18) |
| DigiNotar | Fox-IT, *Black Tulip* (đặt hàng bởi Bộ Nội vụ Hà Lan) | Báo cáo chính thức 2012 | — | [officielebekendmakingen.nl](https://zoek.officielebekendmakingen.nl/blg-191225.pdf) |
| POODLE, BEAST, CRIME | Möller–Duong–Kotowicz; Duong–Rizzo | Bản tin Google 2014; Ekoparty 2011/2012 | không bình duyệt | đi kèm [RFC 7457](https://www.rfc-editor.org/rfc/rfc7457) mục 2.3, 2.4, 2.6 và [RFC 7568](https://www.rfc-editor.org/rfc/rfc7568) |

**Bài tổng quan nên dẫn trong chương cơ sở lý thuyết:**
- Clark, van Oorschot, *SoK: SSL and HTTPS: Revisiting Past Challenges and Evaluating Certificate Trust Model
  Enhancements*, IEEE S&P 2013 (A*), [10.1109/SP.2013.41](https://doi.org/10.1109/SP.2013.41).
- Kotzias và cộng sự, *Coming of Age: A Longitudinal Study of TLS Deployment*, ACM IMC 2018 (A),
  [10.1145/3278532.3278568](https://doi.org/10.1145/3278532.3278568): nghiên cứu đo đạc dài hạn, gần với đồ án nhất.
- Durumeric và cộng sự, *Analysis of the HTTPS Certificate Ecosystem*, ACM IMC 2013 (A),
  [10.1145/2504730.2504755](https://doi.org/10.1145/2504730.2504755).
- Holz và cộng sự, *Tracking the Deployment of TLS 1.3 on the Web*, ACM SIGCOMM CCR 2020,
  [10.1145/3411740.3411742](https://doi.org/10.1145/3411740.3411742) (tạp chí; chưa kiểm hạng SJR).

Nếu hội đồng yêu cầu cụ thể "bài tạp chí Q1", cần tự tra hạng trên scimagojr.com trước khi ghi; các bản đăng lại trên
*Communications of the ACM* của FREAK ([10.1145/3023357](https://doi.org/10.1145/3023357)) và Logjam
([10.1145/3292035](https://doi.org/10.1145/3292035)) là lựa chọn tạp chí.

---

## Phụ lục: bảng ánh xạ quy tắc → rủi ro (sinh tự động)

| Quy tắc | Tấn công / điểm yếu | Nếu không đạt thì sao | Nguồn |
|---|---|---|---|
| `NIST-NO-SSL`, `BSI-NO-SSL` | DROWN (2016), POODLE (2014) | SSL 2.0/3.0 đã bị phá. Với DROWN, kẻ tấn công lợi dụng máy chủ còn nhận SSL 2.0 để giải mã cả phiên TLS dùng cùng khóa RSA. Với POODLE, kẻ đứng giữa ép trình duyệt xuống SSL 3.0 rồi đoán dần cookie qua lỗi đệm CBC. | [Aviram và cộng sự, DROWN: Breaking TLS using SSLv2, USENIX Security 2016](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/aviram)<br>[Möller, Duong, Kotowicz, This POODLE Bites (Google, 2014)](https://openssl-library.org/files/ssl-poodle.pdf)<br>[RFC 7568 – Deprecating SSL 3.0](https://www.rfc-editor.org/rfc/rfc7568) |
| `BSI-NO-TLS10`, `BSI-NO-TLS11`, `NIST-GOVONLY-NO-TLS10`, `NIST-GOVONLY-NO-TLS11`, `BSI-VERSION-SESSION` | BEAST (2011), SLOTH (2016) | TLS 1.0 dùng IV đoán trước được cho CBC (BEAST giải mã được cookie). TLS 1.0/1.1 còn bắt buộc dùng MD5 và SHA-1 trong bắt tay, hai hàm băm đã có va chạm (SLOTH chỉ ra hệ quả cho bắt tay TLS). Hai phiên bản này đã bị IETF chính thức loại bỏ năm 2021. | [RFC 8996 – Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)<br>[Bhargavan, Leurent, Transcript Collision Attacks (SLOTH), NDSS 2016](https://www.ndss-symposium.org/wp-content/uploads/2017/09/transcript-collision-attacks-breaking-authentication-tls-ike-ssh.pdf)<br>[RFC 7457 – Summarizing Known Attacks on TLS and DTLS (2015)](https://www.rfc-editor.org/rfc/rfc7457) |
| `NIST-TLS13-SUPPORTED`, `BSI-TLS13-SUPPORTED` | Không có tấn công riêng; thiếu lớp phòng thủ | TLS 1.3 bỏ hẳn RSA trao đổi khóa, CBC, nén và đàm phán lại, đồng thời có cơ chế chống hạ phiên bản trong ServerHello. Không hỗ trợ TLS 1.3 thì máy chủ phải dựa vào cấu hình TLS 1.2 cẩn thận. | [RFC 8446 – TLS 1.3, mục 4.1.3 (chống hạ cấp)](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3) |
| `NIST-NO-3DES` | Sweet32 (2016) | 3DES có khối 64 bit. Sau khoảng vài trăm GB dữ liệu trên một kết nối dài (ví dụ JavaScript gửi liên tục), va chạm khối giúp kẻ nghe lén khôi phục cookie phiên. | [Bhargavan, Leurent, On the Practical (In-)Security of 64-bit Block Ciphers, ACM CCS 2016](https://doi.org/10.1145/2976749.2978423) |
| `NIST-NO-NULL-ANON` | Đọc trộm / kẻ đứng giữa trực tiếp | Bộ mã NULL không mã hóa: dữ liệu đi dạng rõ. Bộ mã ẩn danh (anon) không xác thực máy chủ: kẻ đứng giữa tự đóng vai máy chủ mà không cần chứng chỉ. | [RFC 9325 (BCP 195) – Recommendations for Secure Use of TLS (2022)](https://www.rfc-editor.org/rfc/rfc9325) |
| `NIST-CIPHER12-GENERAL-LIST`, `NIST-CIPHER13-LIST`, `BSI-CIPHER12-LIST`, `BSI-CIPHER13-LIST` | Bộ mã ngoài danh mục (RC4, export, RSA trao đổi khóa…) | Quy tắc kiểm bộ mã đã đàm phán có nằm trong danh mục của tiêu chuẩn không. Bộ mã ngoài danh mục thường là loại cũ đã có tấn công: RC4 (thiên lệch thống kê, RFC 7465 cấm), bộ mã export (FREAK/Logjam), trao đổi khóa RSA (không có bí mật chuyển tiếp). Lưu ý danh mục TLS 1.2 vẫn cho phép một số bộ CBC. | [RFC 9325 (BCP 195) – Recommendations for Secure Use of TLS (2022)](https://www.rfc-editor.org/rfc/rfc9325)<br>[RFC 7465 – Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465) |
| `NIST-RSA-KEX-D1`, `BSI-STATIC-FALLBACK` | ROBOT (2018), mất bí mật chuyển tiếp (PFS) | Trao đổi khóa RSA hoặc (EC)DH tĩnh không có bí mật chuyển tiếp: lộ khóa riêng của máy chủ là giải mã được mọi phiên đã ghi lại. Trao đổi khóa RSA còn là điều kiện cho ROBOT (lỗi đệm RSA kiểu Bleichenbacher); công cụ chỉ chỉ ra điều kiện, không thử oracle. | [Böck, Somorovsky, Young, Return Of Bleichenbacher's Oracle Threat, USENIX Security 2018](https://www.usenix.org/conference/usenixsecurity18/presentation/bock)<br>[RFC 9325 (BCP 195) – Recommendations for Secure Use of TLS (2022)](https://www.rfc-editor.org/rfc/rfc9325) |
| `NIST-ETM-CBC`, `BSI-CBC-ETM` | Lucky13 (2013), POODLE-TLS | CBC kiểu MAC-then-Encrypt phải giải mã trước rồi mới kiểm toàn vẹn; chênh lệch thời gian xử lý đệm cho phép khôi phục dần bản rõ. Encrypt-then-MAC kiểm tra trước nên chặn được. | [AlFardan, Paterson, Lucky Thirteen: Breaking the TLS and DTLS Record Protocols, IEEE S&P 2013](https://doi.org/10.1109/SP.2013.42)<br>[RFC 7366 – Encrypt-then-MAC](https://www.rfc-editor.org/rfc/rfc7366) |
| `NIST-EMS`, `BSI-EMS` | Triple Handshake (2014) | Không có Extended Master Secret, kẻ đứng giữa có thể tạo hai phiên khác nhau có cùng khóa chính, rồi lợi dụng nối lại phiên/đàm phán lại để mạo danh máy khách. | [Bhargavan và cộng sự, Triple Handshakes and Cookie Cutters, IEEE S&P 2014](https://doi.org/10.1109/SP.2014.14)<br>[RFC 7627 – Extended Master Secret](https://www.rfc-editor.org/rfc/rfc7627) |
| `NIST-RENEG-INFO`, `BSI-RENEG-INFO` | Renegotiation attack (CVE-2009-3555) | Đàm phán lại không an toàn cho phép kẻ đứng giữa chèn yêu cầu của mình vào đầu phiên của nạn nhân. Tiện ích RFC 5746 gắn lần đàm phán lại với phiên đang có nên chặn được. | [RFC 5746 – TLS Renegotiation Indication Extension](https://www.rfc-editor.org/rfc/rfc5746)<br>[RFC 7457 – Summarizing Known Attacks on TLS and DTLS (2015)](https://www.rfc-editor.org/rfc/rfc7457) |
| `BSI-CLIENT-RENEG` | Từ chối dịch vụ bằng đàm phán lại | Cho phép máy khách tự khởi tạo đàm phán lại thì một máy khách có thể yêu cầu bắt tay lặp đi lặp lại trên cùng kết nối, buộc máy chủ tốn CPU cho phép tính khóa công khai mỗi lần. | [RFC 7457 – Summarizing Known Attacks on TLS and DTLS (2015)](https://www.rfc-editor.org/rfc/rfc7457)<br>[RFC 5746 – TLS Renegotiation Indication Extension](https://www.rfc-editor.org/rfc/rfc5746) |
| `NIST-FALLBACK-SCSV` | Tấn công hạ cấp phiên bản (downgrade dance, dùng trong POODLE) | Trình duyệt cũ tự thử lại bằng phiên bản thấp hơn khi kết nối lỗi. Kẻ đứng giữa cố ý làm lỗi kết nối để ép xuống phiên bản yếu. TLS_FALLBACK_SCSV giúp máy chủ nhận ra và từ chối. | [RFC 7507 – TLS Fallback SCSV](https://www.rfc-editor.org/rfc/rfc7507) |
| `NIST-COMPRESSION`, `BSI-COMPRESSION-CONDITIONAL` | CRIME (2012) | Nén trước khi mã hóa làm độ dài bản mã phụ thuộc nội dung. Kẻ tấn công chèn chuỗi đoán vào yêu cầu và quan sát độ dài để đoán dần cookie. | [RFC 7457 – Summarizing Known Attacks on TLS and DTLS (2015)](https://www.rfc-editor.org/rfc/rfc7457) |
| `BSI-HEARTBEAT` | Heartbleed (CVE-2014-0160) | Lỗi cài đặt Heartbeat trong OpenSSL cũ cho phép đọc 64 KB bộ nhớ máy chủ mỗi lần (có thể chứa khóa riêng, mật khẩu). Tắt tiện ích không dùng tới để giảm bề mặt tấn công. | [Durumeric và cộng sự, The Matter of Heartbleed, ACM IMC 2014](https://doi.org/10.1145/2663716.2663755)<br>[Heartbleed Bug (Codenomicon, 2014)](https://heartbleed.com/) |
| `BSI-TRUNCATED-HMAC` | Tag size does matter (2011) | HMAC rút gọn còn 80 bit làm giảm độ an toàn của mã xác thực; MAC ngắn kết hợp đệm độ dài thay đổi cho phép tấn công phân biệt bản rõ (Paterson, Ristenpart, Shrimpton 2011). | [Paterson, Ristenpart, Shrimpton, Tag Size Does Matter: Attacks and Proofs for the TLS Record Protocol, ASIACRYPT 2011](https://doi.org/10.1007/978-3-642-25385-0_20) |
| `NIST-NO-EARLY-DATA`, `BSI-NO-EARLY-DATA` | Phát lại dữ liệu 0-RTT (replay) | TLS không bảo đảm chống phát lại dữ liệu 0-RTT giữa các kết nối (máy chủ phải tự cài cơ chế chống): kẻ nghe lén gửi lại đúng gói đó, máy chủ có thể thực hiện yêu cầu hai lần (ví dụ một lệnh chuyển tiền). | [Fischlin, Günther, Replay Attacks on Zero Round-Trip Time, IEEE EuroS&P 2017](https://doi.org/10.1109/EuroSP.2017.18)<br>[RFC 8446 – TLS 1.3, mục 8 (0-RTT and Anti-Replay)](https://www.rfc-editor.org/rfc/rfc8446.html#section-8) |
| `BSI-PSK-MODE` | Mất bí mật chuyển tiếp khi nối lại phiên | Chế độ psk_ke chỉ dùng khóa từ vé phiên. Lộ khóa mã vé phiên (session ticket key) là giải mã được mọi phiên nối lại đã ghi lại; psk_dhe_ke có thêm trao đổi khóa tạm thời nên tránh được. | [RFC 8446 – TLS 1.3, mục 2.2 (nối lại phiên và PSK)](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2) |
| `NIST-RSA-MINIMUM`, `BSI-RSA-MINIMUM`, `BSI-ECDSA-MINIMUM`, `NIST-CERT-ECDSA-CURVE` | Phân tích thừa số khóa chứng chỉ (RSA-768 bị phá năm 2009) | Khóa chứng chỉ quá ngắn có thể bị tính ngược ra khóa riêng với đủ tài nguyên; khi đó kẻ tấn công mạo danh được máy chủ và giải mã các phiên trao đổi khóa RSA. RSA-768 đã bị phân tích thừa số năm 2009. | [Kleinjung và cộng sự, Factorization of a 768-bit RSA modulus, CRYPTO 2010](https://doi.org/10.1007/978-3-642-14623-7_18)<br>[NIST SP 800-57 Part 1 Rev. 5 – độ mạnh khóa](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) |
| `NIST-EC-P256-P384`, `BSI-GROUP12-LIST`, `BSI-GROUP13-LIST` | Nhóm trao đổi khóa yếu / Logjam (2015) | Quy tắc kiểm nhóm (đường cong hoặc nhóm Diffie-Hellman) dùng để trao đổi khóa có thuộc danh mục không. Nhóm yếu làm khóa phiên có thể bị tính ra: Logjam phá được Diffie-Hellman 512 bit trong thực tế và cho thấy nhóm 1024 bit dùng chung nằm trong khả năng tính toán của cơ quan cấp quốc gia. | [Adrian và cộng sự, Imperfect Forward Secrecy (Logjam), ACM CCS 2015](https://doi.org/10.1145/2810103.2813707)<br>[RFC 9325 (BCP 195) – Recommendations for Secure Use of TLS (2022)](https://www.rfc-editor.org/rfc/rfc9325) |
| `BSI-SIG12-LIST`, `BSI-SIG13-CERTVERIFY` | SLOTH (2016): chữ ký bắt tay dùng hàm băm yếu | Chữ ký máy chủ trong bắt tay dùng MD5 hoặc SHA-1 cho phép tấn công va chạm bản ghi bắt tay để mạo danh. Danh mục BSI chỉ giữ các lược đồ chữ ký còn an toàn, có hạn dùng cho từng lược đồ. | [Bhargavan, Leurent, Transcript Collision Attacks (SLOTH), NDSS 2016](https://doi.org/10.14722/ndss.2016.23418) |
| `NIST-CERT-CHAIN-HASH`, `BSI-CERT-SIG13` | Va chạm SHA-1 (SHAttered 2017), chứng chỉ CA giả bằng MD5 (2008) | Chữ ký chứng chỉ dùng hàm băm yếu cho phép tạo chứng chỉ giả có cùng chữ ký; năm 2008 nhóm nghiên cứu đã tạo được chứng chỉ CA giả nhờ va chạm MD5. BSI-CERT-SIG13 còn theo lộ trình: chữ ký RSA PKCS#1 v1.5 chỉ được khuyến nghị đến hết 2025, sau đó nên dùng RSA-PSS hoặc ECDSA. | [Stevens và cộng sự, The first collision for full SHA-1, CRYPTO 2017](https://doi.org/10.1007/978-3-319-63688-7_19)<br>[Sotirov, Stevens và cộng sự, MD5 considered harmful today (2008)](https://marc-stevens.nl/research/hashclash/rogue-ca/) |
| `project.certificate_trust`, `NIST-CERT-SAN`, `NIST-CERT-EKU-SERVERAUTH`, `NIST-CERT-NO-ANY-EKU`, `NIST-CERT-VERSION` | Kẻ đứng giữa (MITM) với chứng chỉ giả | Chứng chỉ không xác minh được, hoặc sai hồ sơ X.509 (tên, mục đích, phiên bản), khiến trình duyệt cảnh báo hoặc từ chối; người dùng quen bấm bỏ qua cảnh báo thì kẻ đứng giữa dùng chứng chỉ tự ký cũng qua được. | [RFC 5280 – X.509 Certificate Profile](https://www.rfc-editor.org/rfc/rfc5280)<br>[RFC 6125 – kiểm tra tên máy chủ trong chứng chỉ](https://www.rfc-editor.org/rfc/rfc6125) |
| `NIST-CERT-VALIDITY-3Y` | Khóa bị lộ dùng được lâu | Chứng chỉ thời hạn dài kéo dài khoảng thời gian một khóa riêng đã lộ vẫn được tin, nhất là khi kiểm tra thu hồi không chắc chắn. | [RFC 5280 – X.509 Certificate Profile](https://www.rfc-editor.org/rfc/rfc5280) |
| `NIST-CERT-AIA-OCSP`, `NIST-OCSP-STAPLING` | Dùng tiếp chứng chỉ đã bị thu hồi | Không có cách kiểm trạng thái thu hồi thì chứng chỉ có khóa bị lộ vẫn được chấp nhận đến khi hết hạn. Lưu ý: Let's Encrypt bỏ OCSP năm 2025, Google Trust Services bỏ dần trong 2025–2026, chuyển sang danh sách thu hồi (CRL) và chứng chỉ ngắn hạn, nên không đạt quy tắc NIST 2019 này không có nghĩa là thiếu cơ chế thu hồi. | [RFC 6960 – OCSP](https://www.rfc-editor.org/rfc/rfc6960)<br>[Let's Encrypt: Ending OCSP Support in 2025](https://letsencrypt.org/2024/12/05/ending-ocsp/) |
| `NIST-SCT` | Chứng chỉ cấp sai không bị phát hiện (vụ DigiNotar 2011) | Không có SCT, chứng chỉ không được ghi vào nhật ký Certificate Transparency công khai, nên chứng chỉ bị cấp sai hoặc cấp trái phép cho tên miền khó bị chủ sở hữu phát hiện. | [RFC 6962 – Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962)<br>[Fox-IT, Black Tulip: báo cáo điều tra vụ DigiNotar cho Bộ Nội vụ Hà Lan (2012)](https://zoek.officielebekendmakingen.nl/blg-191225.pdf) |
| `rfc6797.hsts` | SSL stripping (2009) | Không có HSTS (và tên miền không nằm trong danh sách preload của trình duyệt), lần đầu người dùng gõ tên miền trình duyệt đi qua HTTP. Kẻ đứng giữa (ví dụ Wi-Fi công cộng) giữ kết nối ở HTTP và đọc/sửa toàn bộ nội dung, kể cả mật khẩu. | [Kranch, Bonneau, Upgrading HTTPS in Mid-Air: An Empirical Study of Strict Transport Security and Key Pinning, NDSS 2015](https://doi.org/10.14722/ndss.2015.23162)<br>[Marlinspike, New Tricks for Defeating SSL in Practice, Black Hat DC 2009](https://www.blackhat.com/presentations/bh-dc-09/Marlinspike/BlackHat-DC-09-Marlinspike-Defeating-SSL.pdf)<br>[RFC 6797 – HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797) |

Không gắn tấn công riêng: `NIST-NO-RAW-PUBLIC-KEY`, `project.alpn_observed` (quy tắc quan sát hoặc tương thích).
