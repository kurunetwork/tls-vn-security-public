# Bảng tự kiểm luật với văn bản gốc

Dành cho tác giả tự kiểm khi chưa có người duyệt độc lập. Kiểm 16 luật quan trọng và 1
nguyên tắc chung, trong tổng số 52 luật của bản nháp 1.1.0.

## Cách làm

1. Mở hai file PDF gốc (đã ghim hash trong [README](README.md)):
   - NIST SP 800-52 Rev.2: `tls-vn-assessment/standards/sources/nist-sp800-52r2.pdf`
   - BSI TR-02102-2 (2026-01): `tls-vn-assessment/standards/sources/bsi-tr02102-2.pdf`
2. Với mỗi mục bên dưới, bấm **Ctrl+F** trong PDF và dán vài chữ của "Câu gốc" để tìm.
   Số trang ghi ở đây là số **in trên trang giấy**, có thể lệch vài trang so với số trang
   trình đọc PDF hiển thị.
3. Đọc câu gốc **và vài câu xung quanh**, rồi trả lời 3 câu hỏi:
   - **Câu gốc có đúng nguyên văn không?**
   - **Mức có đúng không?** (shall = bắt buộc, should = nên, may = được phép,
     recommended = khuyến nghị)
   - **Luật nói có đúng ý tài liệu không?** (cột "Luật nói gì")
4. Đánh dấu `[x]` vào một ô: Đúng / Sai / Chưa chắc. Ghi chú nếu thấy lạ.
5. Cuối cùng điền bảng tổng hợp và copy câu mẫu vào báo cáo.

Không cần hiểu hết thuật ngữ. Chỉ cần kiểm xem **chữ trong tài liệu khớp với điều luật nói**.

---

## Phần A. NIST SP 800-52 Rev.2

### A1. `NIST-NO-SSL`: không được dùng SSL
- **Luật nói gì:** máy chủ nào cũng không được cho kết nối bằng SSL 2.0 hoặc SSL 3.0. Mức: bắt buộc.
- **Tìm ở:** mục 3.1, trang 8
- **Câu gốc:** "These servers shall not allow the use of SSL 2.0 or SSL 3.0."
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A2. `NIST-GOVONLY-NO-TLS10`: TLS 1.0 chỉ cấm với máy chủ nội bộ chính phủ
- **Luật nói gì:** máy chủ chỉ phục vụ chính phủ không được dùng TLS 1.0. Máy chủ phục vụ
  người dân hoặc doanh nghiệp thì vẫn được bật TLS 1.0/1.1 khi cần, nên luật không chấm.
- **Tìm ở:** mục 3.1, trang 8 (hai câu)
- **Câu gốc 1:** "These servers should not be configured to use TLS 1.1 and shall not use TLS 1.0, SSL 3.0, or SSL 2.0."
- **Câu gốc 2:** "these versions may be configured when necessary to enable interaction with citizens and businesses."
- Kiểm thêm: câu 1 có nằm trong đoạn nói về "government-only applications" không?
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A3. `NIST-TLS13-SUPPORTED`: phải hỗ trợ TLS 1.3
- **Luật nói gì:** từ ngày 01/01/2024, máy chủ bắt buộc hỗ trợ TLS 1.3.
- **Tìm ở:** mục 3.1, trang 8
- **Câu gốc:** "Agencies shall support TLS 1.3 by January 1, 2024."
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A4. `NIST-CIPHER12-GENERAL-LIST`: bộ mã ngoài danh sách thì không được dùng
- **Luật nói gì:** chỉ các bộ mã có tên trong mục 3.3.1 (và Phụ lục C, D) mới được dùng.
  Bộ mã khác thì báo "không đạt". Mức: bắt buộc.
- **Tìm ở:** mục 3.3.1, trang 15
- **Câu gốc:** "Cipher suites that do not appear in this section, Appendix C, or Appendix D shall not be used."
- Kiểm thêm: tìm `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` và `0xC0, 0x2F` trong danh sách
  mục 3.3.1.1. Chúng có đi cùng nhau không? (Luật ghi mã này là 0xC02F.)
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A5. `NIST-NO-3DES`: không dùng 3DES
- **Luật nói gì:** bộ mã dùng 3DES không còn được phép.
- **Tìm ở:** mục 3.3.1.1, trang 15
- **Câu gốc:** "Cipher suites that use the Triple Data Encryption Aglorithm (TDEA, also written as 3DES) are no longer allowed"
  (chữ "Aglorithm" sai chính tả ngay trong bản gốc)
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A6. `NIST-RSA-MINIMUM`: khóa RSA nên từ 2048 bit
- **Luật nói gì:** khóa RSA của chứng thư nên dài ít nhất 2048 bit. Mức: **nên có**, vì
  cả Bảng 3-1 là hồ sơ ở mức "should" (đã chọn 03/12/2026).
- **Tìm ở:** mục 3.2.1, trang 10 (câu dẫn) và Bảng 3-1, trang 11
- **Câu gốc 1 (trang 10):** "this certificate profile should be used for the server certificate."
- **Câu gốc 2 (Bảng 3-1):** "2048-bit RSA key modulus or other approved lengths"
- Kiểm thêm: câu 1 có phải là câu giới thiệu Bảng 3-1 không?
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A7. `NIST-CERT-CHAIN-HASH`: chuỗi chứng thư không dùng SHA-1
- **Luật nói gì:** mọi chứng thư trong chuỗi phải ký bằng hàm băm SHA-224 hoặc mạnh hơn
  (tức không được dùng SHA-1). Mức: bắt buộc.
- **Tìm ở:** mục 3.3.3, trang 21
- **Câu gốc:** "certificates in their certification paths shall be signed using key pairs that offer at least 112 bits of security and SHA-224 or a stronger hashing algorithm."
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A8. `NIST-EMS`: hỗ trợ Extended Master Secret
- **Luật nói gì:** máy chủ phải hỗ trợ phần mở rộng Extended Master Secret.
- **Tìm ở:** mục 3.4.1.3, trang 23
- **Câu gốc:** "The server shall support the use of this extension."
- Kiểm thêm: tiêu đề mục 3.4.1.3 có phải là "Extended Master Secret" không?
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### A9. `NIST-COMPRESSION`: tắt nén
- **Luật nói gì:** chỉ bật kiểu "null" (không nén), mọi kiểu nén khác phải tắt.
  Áp dụng cho TLS 1.0 đến 1.2.
- **Tìm ở:** mục 3.7, trang 32
- **Câu gốc:** "the null compression method shall be enabled, and all other compression methods shall be disabled."
- Kiểm thêm: mục 3.7 có chỗ nào nói chỉ áp dụng cho TLS 1.2 không? (Nếu không có thì
  áp dụng cho cả 1.0 đến 1.2 là đúng.)
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

---

## Phần B. BSI TR-02102-2 (2026-01)

### B0. Nguyên tắc chung: không có trong danh sách khác với không an toàn
- **Bộ luật làm gì:** giá trị không có trong bảng BSI (ví dụ X25519) được báo "không có
  trong danh sách khuyến nghị", không báo "không đạt" (đã chọn 03/12/2026).
- **Tìm ở:** mục 1, trang 4
- **Câu gốc:** "mechanisms which are not listed are not necessarily considered by the BSI to be insecure."
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B1. `BSI-NO-SSL`: không khuyến nghị SSL
- **Luật nói gì:** SSL v2 và v3 không được khuyến nghị.
- **Tìm ở:** mục 3.2, trang 6
- **Câu gốc:** "SSL v2 ([SSLv2]) and SSL v3 ([SSLv3]) are not recommended"
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B2. `BSI-NO-TLS10`, `BSI-NO-TLS11`: không khuyến nghị TLS 1.0/1.1
- **Luật nói gì:** TLS 1.0 và 1.1 không được khuyến nghị.
- **Tìm ở:** mục 3.2, trang 6
- **Câu gốc:** "TLS 1.0 and TLS 1.1 are not recommended"
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B3. `BSI-VERSION-SESSION`: hạn dùng TLS 1.2 và 1.3
- **Luật nói gì:** TLS 1.2 được khuyến nghị tới hết năm 2031; TLS 1.3 tới "2032+"
  (tức sau 2032 chưa có ý kiến).
- **Tìm ở:** mục 3.2, Bảng 2, trang 6
- **Câu gốc (Bảng 2):** "TLS 1.3 [RFC 8446] 2032+ TLS 1.2 [RFC 5246] 2031"
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B4. `BSI-GROUP12-LIST`: nhóm khóa cho TLS 1.2
- **Luật nói gì:** chỉ các nhóm trong Bảng 6 được khuyến nghị, ví dụ brainpoolP256r1
  (mã 26) tới 2031.
- **Tìm ở:** mục 3.3.2, Bảng 6, trang 9
- **Câu gốc:** "The use of the following Diffie-Hellman groups is recommended:"
- Kiểm thêm: (1) Bảng 6 có dòng "brainpoolP256r1 26 … 2031" không? (2) Bảng 6 có x25519
  không? Nếu không có thì luật báo "không có trong danh sách" là đúng với B0.
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B5. `BSI-SIG12-LIST`: thuật toán chữ ký TLS 1.2 và hạn dùng
- **Luật nói gì:** chữ ký RSA kiểu cũ (pkcs1) chỉ khuyến nghị tới 2025 nên năm 2026 là
  hết hạn; DSA tới 2029; ECDSA tới 2031.
- **Tìm ở:** mục 3.3.3, Bảng 7, trang 10
- **Câu gốc (Bảng 7):** "rsa 1 [RFC 5246] 2025 dsa 2 [RFC 5246] 2029 ecdsa 3 [RFC 5246] 2031"
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B6. `BSI-RSA-MINIMUM`: khóa RSA từ 3000 bit
- **Luật nói gì:** BSI khuyến nghị khóa RSA dài ít nhất 3000 bit, chặt hơn NIST (2048).
- **Tìm ở:** mục 3.6.1, Bảng 14, trang 15
- **Câu gốc:** "It is recommended to use at least the following key lengths:" và dòng
  "RSA 3000 Bit" trong Bảng 14
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

### B7. `BSI-HEARTBEAT`: không dùng Heartbeat
- **Luật nói gì:** không nên bật phần mở rộng Heartbeat (liên quan lỗi Heartbleed năm 2014).
- **Tìm ở:** mục 3.3.4.6, trang 11
- **Câu gốc:** "It is recommended not to use the Heartbeat extension."
- [ ] Đúng  [ ] Sai  [ ] Chưa chắc. Ghi chú:

---

## Bảng tổng hợp (điền sau khi kiểm)

| Phần | Số mục | Đúng | Sai | Chưa chắc |
|---|---|---|---|---|
| A. NIST | 9 | | | |
| B. BSI | 8 | | | |
| **Tổng** | **17** | | | |

Mục "Sai" hoặc "Chưa chắc": ghi mã luật và lý do vào phần Ghi chú. Sau đó báo lại để sửa
bản nháp.

## Câu mẫu cho báo cáo

> Bộ luật được 4 mô hình AI trích xuất độc lập từ văn bản gốc rồi đối chiếu với nhau.
> Tác giả tự kiểm 16 luật (trên tổng 52) và 1 nguyên tắc chung với văn bản gốc: … đúng,
> … sai, … chưa chắc. Bộ luật chưa được chuyên gia độc lập duyệt; đây là một giới hạn
> của nghiên cứu.
