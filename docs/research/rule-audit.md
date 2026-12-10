# Đối chiếu luật hiện có với ma trận yêu cầu

Bản 0.1, 03/12/2026. So với [requirements-matrix.md](requirements-matrix.md) (M01–M53).
Chỉ đọc, không sửa file nào trong `tls-vn-assessment`.

Đối tượng:

- `tls-vn-assessment` (ổ G, commit 78d0629): `standards/nist-2019.json` 1.0.0 (5 luật),
  `standards/bsi-2026.json` 1.0.1 (11 luật), `standards/evaluate.py`, 113 fixture.
- `tls-vn-security` nhánh `feature/backend-data-api` (02e001b): `rules/engine.py`
  (6 luật, `RULESET_VERSION = "prototype-2026.10-v1"`).

## 1. Từng luật

Mọi mã IANA, hạn dùng và ngưỡng trong 16 luật cũ đã được so từng dòng với bảng gốc;
không thấy sai giá trị.

| Luật | Đối chiếu | Đúng nguồn | Vấn đề |
|---|---|---|---|
| NIST-CIPHER12-GENERAL-LIST | M07, M15 (§3.3.1.1.1–5) | có, 56 bộ mã khớp | `requirement_level: criterion` không ghi mức gốc MAY/SHALL NOT; không có App. D nên TLS_RSA_* bị `fail` dù App. D cho phép có điều kiện (claim_scope đã ghi "Appendix C/D assessed separately", nhưng chưa có luật D) |
| NIST-CIPHER13-LIST | M15 | có (1301, 1302, 1304, 1305) | như trên về mức |
| NIST-COMPRESSION | M49 | có | chỉ `tls_versions: ["1.2"]`; NIST §3.7 áp dụng cả TLS 1.0/1.1 |
| NIST-CERT-VERSION | M30 | có | — |
| NIST-RSA-MINIMUM (2048) | M31 | có | lấy từ Bảng 3-1 là hồ sơ mức SHOULD nhưng gắn `criterion` như SHALL; §3.2.1 SHALL chỉ là "≥ 112 bit" |
| BSI-VERSION-SESSION | M05 | có | phiên TLS 1.0/1.1 nhận `fail / not_in_cited_table`; nội dung đúng (BSI "not recommended") nhưng lý do nên là "not_recommended" thay vì "không có trong bảng" |
| BSI-CIPHER12-LIST | M11, M12 | có, 36 bộ mã, hạn 2031/2029/2026 đúng | bộ mã ngoài bảng (vd. ChaCha20, SHA-1 CBC) nhận `fail`; xem mục 2.1 |
| BSI-CBC-ETM | M13 | có, 16 bộ CBC của Bảng 3–4 | — |
| BSI-STATIC-FALLBACK | M12 | có | trường `pfs_unavailable` là ngữ cảnh vận hành, máy quét không có; luôn `unknown` — đúng thiết kế |
| BSI-CIPHER13-LIST | M16 | có | 0x1303 nhận `fail` (xem 2.1) |
| BSI-GROUP12-LIST | M19 | có | x25519 nhận `fail` (xem 2.1) |
| BSI-GROUP13-LIST | M20 | có, ffdhe tới 2031 đúng | như trên |
| BSI-RSA-MINIMUM (3000) | M34 | có | — |
| BSI-EMS | M38 | có | — |
| BSI-TRUNCATED-HMAC | M43 | có | — |
| BSI-COMPRESSION-CONDITIONAL | M49 | có | — |
| backend `nist.tls13` | M01–M03 | trích §3.1 đúng | không phân biệt government-only / citizen-facing; mức gốc không ghi |
| backend `bsi.disable_tlsv1`, `bsi.disable_tlsv1_1` | M05 | nội dung đúng | ghi nguồn BSI **"2025-01"**, trong khi bản ghim là **2026-01**; cần đổi |
| backend `project.certificate_trust` | M33 | là chính sách dự án | nên dẫn thêm NIST §3.2.3 và BSI §3.5 |
| backend `rfc6797.hsts` | ngoài NIST/BSI | RFC 6797 | không thuộc hai tài liệu này; giữ là luật dự án |
| backend `project.alpn_observed` | ngoài NIST/BSI | thông tin | — |

## 2. Vấn đề chung của bộ đánh giá

### 2.1 Luật dạng bảng gán `fail` cho mọi giá trị ngoài bảng

`evaluate.py` dòng 88–89 trả `fail / not_in_cited_table`. Với BSI, §1 (p4) nói cơ chế
không liệt kê "are not necessarily considered by the BSI to be insecure". Vì vậy:

- x25519, ChaCha20-Poly1305 (0x1303), ed25519 sẽ bị báo `fail` theo BSI dù BSI không cấm.
- Đề xuất: tách hai lý do. Giá trị có trong bảng nhưng hết hạn → `fail /
  recommendation_expired` (giữ). Giá trị không có trong bảng → trạng thái riêng, ví dụ
  `not_listed`, hiển thị "không thuộc danh sách khuyến nghị của [mã luật, phiên bản pack]".
  Đã duyệt 03/12/2026 (người dùng): dùng `not_listed`; xem `rulepack-draft/evaluate_draft.py`.
- Với NIST, §3.3.1 p15 nói rõ bộ mã ngoài danh sách "shall not be used", nên `fail` cho
  bộ mã TLS 1.2/1.3 ngoài bảng là đúng nguồn. Không áp dụng tương tự cho nhóm khóa vì NIST
  không có bảng nhóm khóa khép kín.

### 2.2 Mức ràng buộc gốc và đối tượng chưa được ghi

Hai pack chỉ có `requirement_level: criterion` (NIST) và `recommendation` (BSI). Rủi ro 2
trong [README](README.md) yêu cầu ghi mức gốc và đối tượng. Đề xuất thêm hai trường
`source_level` (vd. "SHALL", "SHOULD (profile)", "recommended until 2029") và `audience`
(vd. "government-only", "citizen or business-facing", "all").

### 2.3 Chỉ đánh giá phiên đã đàm phán

Pack hiện chỉ xét một phiên quan sát (`attempt_aggregation: each_completed_session`).
Các yêu cầu dạng "không được chấp nhận X" (M01, M02, M05 với SSL/TLS 1.0, M08 3DES,
M06 NULL) cần kết quả dò từng phiên bản/bộ mã riêng. Bộ quét trong
`tls-vn-assessment` cần ghi kết quả dò này; pack cần toán tử mới (vd. `not_accepted`)
hoặc mỗi lần dò là một phiên quan sát riêng.

## 3. Yêu cầu chưa có luật

Ưu tiên theo khả năng quan sát và mức ràng buộc. "Trường cần có" là trường quan sát
mà bộ quét phải xuất ra; pack nháp sẽ dùng đúng các tên này.

| Ưu tiên | Ma trận | Luật đề xuất | Trường cần có |
|---|---|---|---|
| 1 | M01, M02, M05 | phiên bản không chấp nhận: SSL 2.0/3.0 (NIST SHALL NOT, BSI not recommended); TLS 1.0/1.1 (theo đối tượng) | kết quả dò `accepted_versions` |
| 1 | M03 | hỗ trợ TLS 1.3 (NIST SHALL từ 2024-01-01; BSI SHOULD ưu tiên) | `accepted_versions` |
| 1 | M06, M08 | không chấp nhận NULL/anon, 3DES | `accepted_cipher_ids` |
| 1 | M25, M26, M27 | thuật toán chữ ký TLS 1.2 (Bảng 7/8), CertificateVerify TLS 1.3 (Bảng 11), chữ ký chứng thư (Bảng 12, rsa_pkcs1 hết 2025) | `signature_scheme`, `certificate_signature_algorithm` |
| 1 | M30, M31 | khóa ≥ 112 bit; EKU serverAuth; SAN; hiệu lực ≤ 3 năm; AIA OCSP | trường chứng thư |
| 1 | M44 | heartbeat không bật | `heartbeat` |
| 1 | M36 | RFC 5746 (renegotiation_info); từ chối renegotiation do client khởi tạo | `secure_renegotiation`, `client_renegotiation_accepted` |
| 2 | M38 (NIST) | EMS theo NIST (BSI đã có) | `extended_master_secret` |
| 2 | M13 (NIST) | ETM khi CBC theo NIST (BSI đã có) | `encrypt_then_mac` |
| 2 | M39 | OCSP stapling khi CA có OCSP | `ocsp_stapled`, `aia_ocsp_present` |
| 2 | M41 | Fallback SCSV khi hỗ trợ TLS < 1.2 mà không có TLS 1.3 | `fallback_scsv_rejected` |
| 2 | M50, M51 | 0-RTT không nhận; psk_ke chỉ tới 2026 | `early_data_accepted`, `psk_ke_only_resumption` |
| 2 | M18, M29 | P-256/P-384 khi có EC; chứng thư ECDSA dùng P-256/P-384 | `group_id`, `certificate_curve` |
| 2 | M09 | TLS_RSA_* chỉ trong danh sách D.1 | `cipher_id` |
| 3 | M45, M46, M42 | SCT; raw public keys; ec_point_formats | trường tương ứng |
| 3 | M10, M23 | thứ tự ưu tiên (thông tin, không chấm điểm) | thứ tự bộ mã máy chủ chọn |
| — | M48, M53, mục J | không dựng luật quét (mâu thuẫn nội tại hoặc không quan sát được) | — |
