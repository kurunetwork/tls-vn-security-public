# Nghiên cứu NIST SP 800-52r2 và BSI TR-02102-2 để xây luật

Thư mục này chứa báo cáo nghiên cứu, ma trận yêu cầu và **bản nháp rule pack mới**.
Hai repo đọc chung tại đường dẫn `docs/research/` (bản gốc nằm trên máy tác giả):

- `tls-vn-security` (repo này): ghi ở đây, trên nhánh `research/nist-bsi-rules`.
- `tls-vn-assessment` (bản chính ổ G): chỉ đọc thư mục này. Rule pack thật ở
  `standards/` của repo đó do phiên phụ trách repo đó sửa, sau khi người dùng duyệt.

## Nguồn gốc đã ghim

| Tài liệu | Bản | File | SHA-256 |
|---|---|---|---|
| NIST SP 800-52 Rev.2 | 08/2019 | `tls-vn-assessment/standards/sources/nist-sp800-52r2.pdf` | `f9a4dbb9cc6ac6778bb9f4e6be9272c2f14d113f3ad241a295684ac6bd71f257` |
| BSI TR-02102-2 | 2026-01 (27/01/2026) | `tls-vn-assessment/standards/sources/bsi-tr02102-2.pdf` | `a7f55c3403d45719287415d2698bf51e629aafe841e2e9867e8afe8749d238e5` |

Hash khác thì phải ghi lại bản mới và đối chiếu lại toàn bộ trích dẫn.

## Xử lý ba rủi ro đã nêu ở Checkpoint 1

1. **Đọc vòng (xác nhận lại luật cũ do AI dựng).**
   - Mỗi bên trích yêu cầu **độc lập từ PDF**, không được xem 16 luật cũ hay bản của
     bên khác: Claude, Codex, Antigravity, OpenCode.
   - So các bản trích với nhau trước, sau đó mới so với luật cũ.
   - Khác biệt chỉ được chốt bằng trích dẫn mục/trang, không theo số phiếu.
2. **Gán sai phạm vi áp dụng.**
   - NIST SP 800-52r2 là hướng dẫn cho hệ thống chính phủ liên bang Mỹ.
   - BSI TR-02102-2 là khuyến nghị kỹ thuật của Đức.
   - Với tên miền `.vn`, báo cáo chỉ dùng cách nói "đạt / không đạt / chưa xác định
     **theo tiêu chí** [mã luật, phiên bản pack]". Không dùng "vi phạm", "không tuân thủ
     NIST/BSI" hay huy hiệu "Đạt NIST/BSI".
   - Mỗi luật ghi mức gốc (SHALL / SHOULD / recommended / hạn dùng) và nhóm đối tượng
     mà tài liệu nhắm tới.
3. **Nhiều người cùng ghi.**
   - Mỗi repo chỉ có một người ghi: thư mục này do phiên `tls-vn-security` ghi; rule
     pack trong `tls-vn-assessment` do phiên phụ trách repo đó ghi.
   - Các agent đối soát (Codex, Antigravity, OpenCode) chạy **chỉ đọc** và trả kết quả
     về. Bản trích của các agent được lưu nguyên văn vào `extractions/`.
   - Bản nháp rule pack là file mới trong `rulepack-draft/`, không ghi đè file cũ.

## Cấu trúc dự kiến

```text
docs/research/
  README.md              quy ước này
  extractions/           bản trích độc lập của từng agent (nguyên văn)
  requirements-matrix.md ma trận yêu cầu đã chốt sau đối soát
  rule-audit.md          đối chiếu với 16 luật cũ và 3 luật backend v0.2
  report.md              báo cáo nghiên cứu (phương pháp, kết quả, giới hạn)
  rulepack-draft/        rule pack đề xuất, kèm fixture
```

Ghi chú công bố: các kết quả trong thư mục này do AI hỗ trợ trích xuất và đối chiếu,
chưa được chuyên gia duyệt độc lập. Phần cần người duyệt được đánh dấu `[CẦN DUYỆT]`.
