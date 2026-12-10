# Ma trận yêu cầu NIST SP 800-52r2 và BSI TR-02102-2 (2026-01)

Bản 0.1, 03/12/2026. Do AI hỗ trợ trích và đối soát, chưa có chuyên gia duyệt độc lập.

## Cách lập

- Nguồn: hai bản PDF/TXT đã ghim SHA-256 trong [README](README.md).
- Bốn bản trích độc lập theo cùng [prompt](extractions/PROMPT.md), không bên nào xem bản
  của bên khác hay rule pack cũ:

  | Agent | Model | Bản ghi | File |
  |---|---|---|---|
  | Claude | Opus 5.5 | 111 | `extractions/claude.jsonl` |
  | Codex | yêu cầu `gpt-6.2-astra` (bridge không in tên model đã chạy) | 184 | `extractions/codex.raw.md` |
  | Antigravity | gemini-4-neon-high | 162 | `extractions/antigravity.raw.md` |
  | OpenCode | deepseek-v4.1-flash-free#high | 117 | `extractions/opencode.raw.md` |

  Codex lần 1 không đọc được ổ G (xem `extractions/codex.attempt1-failed.md`), lần 2
  chạy trên bản sao cục bộ có hash khớp.
- `compare.py` gom bản ghi theo (tài liệu, mục) → `extractions/comparison.md`.
- Cột **Đồng thuận** = số agent có trích mục đó. Mục chỉ 1–2 agent trích được Claude đối
  chiếu lại với văn bản gốc trước khi đưa vào. Khác biệt được chốt bằng câu trích, không
  theo số phiếu.
- Mức ràng buộc giữ nguyên chữ của văn bản. Không có trường hợp nào 4 bên ghi mức khác
  nhau về thực chất (SHALL vs SHOULD) cho cùng một câu.

Quy ước cột **Quan sát**: `có` = máy quét ngoài quyết được; `một phần` = quan sát được
một phần hoặc cần điều kiện ngữ cảnh; `không` = cần quyền quản trị hoặc tài liệu nội bộ.

## Hai lưu ý phạm vi phải đi kèm mọi luật

1. NIST SP 800-52r2 viết cho cơ quan liên bang Mỹ và phân hai nhóm máy chủ:
   *government-only* và *citizen or business-facing* (§3.1, p8). §1.2.1 (p3) cho phép
   lệch khỏi hướng dẫn nếu cơ quan đánh giá và chấp nhận rủi ro (Codex, Antigravity,
   OpenCode cùng trích; Claude bỏ sót).
2. BSI §1 (p4): cơ chế không có trong danh sách "are not necessarily considered by the
   BSI to be insecure". Không có tên trong bảng BSI **không** có nghĩa là BSI cấm.
   Luật dạng bảng phải nói "không thuộc danh sách khuyến nghị", không nói "không an toàn".

## A. Phiên bản giao thức

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M01 | NIST 3.1 p8 | TLS 1.2 SHALL; TLS 1.3 SHOULD; TLS 1.1 SHOULD NOT; TLS 1.0, SSL 3.0, SSL 2.0 SHALL NOT | government-only | — | có | kết quả bắt tay khi chỉ chào từng phiên bản | 4/4 |
| M02 | NIST 3.1 p8 | TLS 1.2 SHALL; TLS 1.3 SHOULD; TLS 1.0/1.1 "generally discouraged", MAY khi cần; SSL 2.0/3.0 SHALL NOT | citizen or business-facing | — | có (một phần cho "khi cần") | như M01 | 4/4 |
| M03 | NIST 3.1 p8 | "Agencies shall support TLS 1.3 by January 1, 2024" | mọi máy chủ của cơ quan | từ 2024-01-01 | có | bắt tay chỉ TLS 1.3 | 4/4 |
| M04 | NIST 3.1 p9 | máy chủ đàm phán phiên bản sai SHALL NOT be used | mọi máy chủ | — | một phần | phản hồi khi ClientHello chào phiên bản cao hơn | 4/4 |
| M05 | BSI 3.2 Bảng 2 p6 | TLS 1.3 dùng tới 2032+; TLS 1.2 tới 2031; TLS 1.3 SHOULD ưu tiên; TLS 1.0/1.1 và SSL v2/v3 not recommended | mọi đối tượng | 1.3: 2032+; 1.2: 2031 | có | phiên bản hỗ trợ và phiên bản được chọn | 4/4 |

## B. Bộ mã TLS 1.2 trở xuống

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M06 | NIST 2.1 p4 | client và server "must be configured for data confidentiality and integrity services" (không NULL) | mọi máy chủ | — | có | chấp nhận bộ mã NULL/anon | 1/4, Claude xác minh lại dòng 525–526 bản TXT |
| M07 | NIST 3.3.1 p15 | chỉ dùng bộ mã toàn thuật toán NIST-approved (SHALL); bộ mã ngoài §3.3.1, App. C, App. D SHALL NOT | mọi máy chủ | — | có | liệt kê đầy đủ bộ mã chấp nhận theo phiên bản | 4/4 |
| M08 | NIST 3.3.1.1 p15 | 3DES "no longer allowed" | mọi máy chủ | — | có | chấp nhận bộ mã 3DES | 4/4 |
| M09 | NIST App. D p51, D.1 p51 | RSA key transport không khuyến nghị; nếu bắt buộc thì chỉ 10 bộ mã ở D.1 (MAY) | máy chủ cần RSA key transport | không ghi hạn (chuyển SP 800-131A) | một phần | chấp nhận TLS_RSA_WITH_* | 4/4 |
| M10 | NIST 3.3.1.1 p16 | ưu tiên ephemeral hơn static; GCM/CCM hơn CBC; CCM hơn CCM_8 (hướng dẫn, "does not have to be strictly followed") | máy chủ hỗ trợ tập con | — | một phần | bộ mã máy chủ chọn khi client chào nhiều loại | 4/4 |
| M11 | BSI 3.3.1.1 Bảng 3 p7–8 | bộ mã PFS recommended: ECDHE 10 bộ tới 2031; DHE 10 bộ tới 2029 | TLS 1.2 | 2031 / 2029 | có | bộ mã chấp nhận so với Bảng 3 | 4/4 |
| M12 | BSI 3.3.1.2 Bảng 4 p8 | static (EC)DH "can also be used" chỉ khi không dùng được PFS | TLS 1.2 | 2026 | một phần ("không dùng được" là ngữ cảnh) | chấp nhận TLS_ECDH_* / TLS_DH_* | 4/4 |
| M13 | BSI 3.3.1.1 p8, 3.3.4.5 p11; NIST 3.4.2.7 p26 | CBC chỉ khuyến nghị kèm Encrypt-then-MAC (BSI recommended); máy chủ đàm phán CBC SHALL hỗ trợ ETM (NIST) | có dùng CBC | — | có | encrypt_then_mac trong ServerHello khi chọn bộ mã CBC | 4/4 |
| M14 | BSI 3.3.1.1 chú thích 2 p7 | PFS "generally recommended" khi bảo vệ dữ liệu cá nhân hoặc nhạy cảm | TLS bảo vệ dữ liệu cá nhân | — | có | mọi bộ mã chấp nhận đều (EC)DHE | 3/4 |

## C. Bộ mã TLS 1.3

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M15 | NIST 3.3.1.2 p19 | MAY: 0x1301, 0x1302, 0x1304, 0x1305 | TLS 1.3 | — | có | bộ mã TLS 1.3 chấp nhận | 4/4 |
| M16 | BSI 3.4.4 Bảng 13 p14 | recommended: 0x1301, 0x1302, 0x1304 | TLS 1.3 | 2032+ | có | như M15 | 4/4 |

Khác biệt cần ghi rõ trong luật: 0x1305 (CCM_8) có ở NIST, không có ở BSI; 0x1303
(ChaCha20-Poly1305) không có ở cả hai. Theo lưu ý phạm vi 2, 0x1303 chỉ là "ngoài danh
sách", không phải "bị cấm".

## D. Nhóm trao đổi khóa và khóa tạm

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M17 | NIST 3.3.1 p15, 3.3.3 p21 | khóa tạm ≥ 112 bit an toàn (SHALL) | mọi máy chủ | — | có | nhóm/kích thước số nguyên tố DH được chọn | 4/4 |
| M18 | NIST 3.4.2.2 p24 | có bộ mã EC thì SHALL hỗ trợ ít nhất P-256 hoặc P-384 | máy chủ có bộ mã EC | — | có | bắt tay chỉ chào secp256r1, chỉ chào secp384r1 | 4/4 |
| M19 | BSI 3.3.2 Bảng 6 p9 | TLS 1.2: secp256r1/384r1/521r1, brainpoolP256r1/384r1/512r1 tới 2031; ffdhe3072/4096 tới 2029 | TLS 1.2 | 2031 / 2029 | có | nhóm được chọn | 4/4 |
| M20 | BSI 3.4.2 Bảng 10 p12 | TLS 1.3: secp256r1/384r1/521r1, brainpool*tls13 (31–33), ffdhe3072/4096 tới 2031 | TLS 1.3 | 2031 | có | nhóm trong key_share / HRR | 4/4 |
| M21 | BSI 3.1.3 p6, 3.4.2 p12 | chỉ dùng trao đổi khóa cổ điển được khuyến nghị tới hết 2031; nhóm lai ML-KEM sẽ khuyến nghị khi có RFC | mọi đối tượng | 2031 | có | nhóm cổ điển hay lai | 4/4 |
| M22 | BSI 3.6.1 Bảng 14 p15 | ECDH ≥ 250 bit; DH ≥ 3000 bit (từ 2023) | khóa DH tĩnh và tạm | 2032+ | có | kích thước nhóm | 3/4 |
| M23 | BSI 3.6.2 p15 | chỉ dùng named curve; khuyến nghị brainpool, secp "can also be used" nếu brainpool không có | mọi dùng EC | — | một phần | đường cong được chọn; "không có" là ngữ cảnh | 3/4 (đã duyệt 03/12/2026: chỉ thông tin) |
| M24 | BSI 4.2 p16 | khóa tạm chỉ dùng cho một kết nối | vận hành | — | một phần | so giá trị công khai key_share/ServerKeyExchange qua nhiều kết nối | 3/4 |

x25519/x448 không có trong Bảng 6 và Bảng 10 của BSI, và NIST không nêu tên. Theo lưu ý
phạm vi 2, gặp x25519 chỉ ghi "ngoài danh sách", không ghi "không đạt".

## E. Thuật toán chữ ký

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M25 | BSI 3.3.3 Bảng 7, 8 p10 | TLS 1.2: rsa (PKCS#1 v1.5) tới 2025, dsa tới 2029, ecdsa tới 2031; băm sha256/384/512 tới 2031 | TLS 1.2 | xem cột | có | thuật toán chữ ký trong ServerKeyExchange | 4/4 |
| M26 | BSI 3.4.3 Bảng 11 p13 | CertificateVerify TLS 1.3: rsa_pss_rsae_*, rsa_pss_pss_*, ecdsa_secp*, ecdsa_brainpool*tls13 | TLS 1.3 | 2032+ | có | scheme trong CertificateVerify | 4/4 |
| M27 | BSI 3.4.3 Bảng 12 p13–14 | chữ ký trong chứng thư: rsa_pkcs1_* tới 2025; PSS và ECDSA tới 2032+ | TLS 1.3 | 2025 / 2032+ | có | signatureAlgorithm của chứng thư | 4/4 |
| M28 | NIST 3.4.1.4 p23, 3.4.2.13 p27 | SHALL xử lý signature_algorithms; signature_algorithms_cert SHALL (TLS 1.3), SHOULD (TLS 1.2) | TLS 1.2/1.3 | — | một phần | máy chủ tôn trọng danh sách scheme của client | 4/4 |

Mâu thuẫn ngày đã ghi nhận: BSI §3.3 (p7) giới hạn mọi cơ chế TLS 1.2 tới 2031, trong khi
ghi chú Bảng 7 chuyển RSA-PSS trong TLS 1.2 sang Bảng 11/12 (2032+). Với TLS 1.2 lấy 2031.
Ngày 2025 của `rsa` và `rsa_pkcs1_*` đã qua tại thời điểm bản 2026-01 phát hành.

## F. Chứng thư máy chủ

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M29 | NIST 3.2 p9 | SHALL có chứng thư RSA hoặc ECDSA; ECDSA SHOULD dùng P-256 hoặc P-384 | mọi máy chủ | — | có | thuật toán và đường cong khóa leaf | 4/4 |
| M30 | NIST 3.2.1 p10, 3.3.3 p21 | X.509 v3; khóa và chữ ký ≥ 112 bit (SHALL); chứng thư trong chuỗi ký bằng khóa ≥ 112 bit và SHA-224 trở lên (SHALL) | mọi máy chủ | — | có (một phần cho gốc) | phiên bản, khóa, chữ ký từng chứng thư trong chuỗi | 4/4 |
| M31 | NIST 3.2.1 Bảng 3-1 p11–12 | hồ sơ SHOULD: hiệu lực ≤ 3 năm; RSA 2048; EC P-256/384 điểm không nén; keyUsage digitalSignature (critical); EKU serverAuth Required, anyExtendedKeyUsage Prohibited; SAN Required; AIA caIssuers và OCSP Required | không có hồ sơ riêng của cơ quan | — | có | các trường leaf | 4/4 |
| M32 | NIST 3.2 p9 | CA phát hành phải công bố OCSP (SHALL); nguồn thu hồi SHALL nằm trong chứng thư | mọi máy chủ | — | có / một phần | AIA OCSP, CRL DP | 4/4 |
| M33 | NIST 3.2.3 p13; BSI 3.5 p14 | CA tin cậy công khai SHOULD khi client không do cơ quan quản lý; trên web "at least an authentication of the server is generally necessary" | máy chủ công khai | — | có | kiểm chuỗi với kho tin cậy công khai | 3/4 |
| M34 | BSI 3.6.1 Bảng 14 p15 | khóa ký: RSA ≥ 3000 bit (từ 2023), ECDSA ≥ 250 bit, DSA ≥ 3000 bit tới 2029 | chứng thư và trao đổi khóa | 2032+ | có | kích thước khóa leaf | 4/4 |
| M35 | NIST 3.2.1 p10 | nếu hỗ trợ dưới TLS 1.2, chứng thư SHOULD ký bằng thuật toán cùng loại khóa | hỗ trợ TLS ≤ 1.1 | — | có | loại khóa so với thuật toán ký | 4/4 |

Bảng 3-1 ghi "Required" bên trong một hồ sơ chỉ ở mức SHOULD (§3.2.1 p10). Đã duyệt
03/12/2026: luật ghi mức "SHOULD (hồ sơ)" và nêu chữ "Required" trong ghi chú.
RSA 2048 đạt NIST (Bảng 3-1) nhưng dưới mức tối thiểu 3000 bit của BSI từ 2023.

## G. Phần mở rộng

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M36 | NIST 3.4.1.1 p22; BSI 3.3.4.1 p10 | renegotiation theo RFC 5746 (NIST SHALL, BSI recommended); renegotiation do client khởi tạo SHOULD bị từ chối (BSI) | TLS ≤ 1.2 | — | có | renegotiation_info; kết quả thử renegotiation do client khởi tạo | 4/4 |
| M37 | NIST 3.4.1.2 p22 | SHALL xử lý SNI | mọi máy chủ | — | một phần | bắt tay có SNI, chứng thư khớp tên | 4/4 |
| M38 | NIST 3.4.1.3 p23; BSI 3.3.4.7 p11 | Extended Master Secret (NIST SHALL, BSI recommended) | TLS ≤ 1.2 | — | có | extended_master_secret trong ServerHello | 4/4 |
| M39 | NIST 3.4.1.5 p23 | CA hỗ trợ OCSP thì máy chủ SHALL gửi trạng thái chứng thư (OCSP stapling) | client gửi status_request | — | có | có phản hồi OCSP đính kèm | 4/4 |
| M40 | NIST 3.4.2.5 p25 | status_request_v2 SHOULD nếu máy chủ có khả năng | như trên | — | một phần | phản hồi status_request_v2 | 4/4 |
| M41 | NIST 3.4.2.1 p24 | hỗ trợ TLS < 1.2 và không hỗ trợ TLS 1.3 thì SHALL hỗ trợ Fallback SCSV | điều kiện | — | có | alert inappropriate_fallback | 4/4 |
| M42 | NIST 3.4.2.4 p25 | bộ mã EC (TLS ≤ 1.2) SHALL gửi ec_point_formats | điều kiện | — | có | ec_point_formats trong ServerHello | 4/4 |
| M43 | NIST 3.4.2.8 p26; BSI 3.3.4.2 p10 | truncated_hmac: NIST MAY (SHALL NOT kèm padding biến thiên); BSI SHOULD NOT | TLS ≤ 1.2, CBC | — | có | truncated_hmac trong ServerHello | 4/4 |
| M44 | BSI 3.3.4.6 p11, 3.4.5.1 p14; NIST 3.4 p21–22 | Heartbeat not recommended (BSI); NIST: phần mở rộng không cần SHOULD NOT bật, Heartbleed là ví dụ | mọi máy chủ | — | có | heartbeat trong ServerHello/EncryptedExtensions | 4/4 |
| M45 | NIST 3.4.2.15 p28 | chứng thư từ CA công khai không có SCT nhúng thì SHOULD hỗ trợ phần mở rộng SCT | điều kiện | — | có | SCT nhúng hoặc signed_certificate_timestamp | 4/4 |
| M46 | NIST 3.4.3 p28, 3.4.3.3 p29 | Raw Public Keys SHALL NOT; Client Certificate URL SHOULD NOT | mọi máy chủ | — | một phần | chấp nhận server_certificate_type RawPublicKey | 4/4 |
| M47 | NIST 3.4.2.3 p25, 3.4.2.11 p27 | TLS 1.3 SHALL hỗ trợ key_share, supported_versions | TLS 1.3 | — | có (ngầm trong bắt tay 1.3) | bắt tay TLS 1.3 thành công | 4/4 |
| M48 | NIST 3.4.2 mục 12 p24 và 3.4.2.12 p27 | Cookie: danh sách ghi "shall", tiểu mục ghi "may" | TLS 1.3 | — | một phần | cookie trong HelloRetryRequest | 4/4, mâu thuẫn nội tại, không dựng luật |

## H. Nén, nối lại phiên, 0-RTT

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Đối tượng | Hạn | Quan sát | Bằng chứng cần ghi | Đồng thuận |
|---|---|---|---|---|---|---|---|
| M49 | NIST 3.7 p32; BSI 3.3.4.3 p10 | NIST: null compression SHALL, mọi phương thức khác SHALL bị tắt; BSI: không nén nếu không bảo đảm được việc chống chèn plaintext | TLS ≤ 1.2 | — | có | phương thức nén chọn khi client chào DEFLATE + null | 4/4 |
| M50 | NIST 3.6 p32, 3.4.3.2 p28; BSI 3.4.1 p12 | 0-RTT SHOULD NOT được chấp nhận (NIST); gửi/nhận 0-RTT not recommended (BSI); nếu bật thì SHALL chống phát lại | TLS 1.3 | — | một phần | max_early_data_size trong NewSessionTicket; early data được nhận | 4/4 |
| M51 | BSI 3.4.1 Bảng 9 p12; NIST 3.4.2.10 p26 | psk_ke tới 2026, chỉ cho ứng dụng đặc biệt; psk_dhe_ke tới 2032+; NIST: có PSK thì SHALL hỗ trợ psk_key_exchange_modes | TLS 1.3 có nối lại phiên | 2026 / 2032+ | một phần | nối lại phiên khi client chỉ chào psk_ke | 4/4 |
| M52 | NIST 3.6 p31 | nếu cho nối lại phiên, khuyến nghị thay khóa thường xuyên và thời hạn ngắn | máy chủ cho nối lại phiên | — | một phần | ticket_lifetime_hint | 4/4 |

## I. Lỗi cài đặt quan sát được một phần

| ID | Tài liệu, mục, trang | Yêu cầu (mức gốc) | Quan sát | Đồng thuận |
|---|---|---|---|---|
| M53 | NIST 3.3.2 p20 | CBC: báo lỗi padding bằng bad_record_mac, tính MAC dù padding sai, giải mã padding đúng (SHALL); giải mã thời gian hằng (SHOULD) | một phần (POODLE-TLS); thời gian: không | 4/4 |

## J. Không quan sát được từ bên ngoài (ghi để báo cáo, không dựng luật quét)

NIST §1.2.1 (lệch có chấp nhận rủi ro), §2.7 (bộ sinh số ngẫu nhiên ≥ 112 bit), §3.3.3
(mô-đun FIPS 140, RBG), §3.5 (xác thực client), §3.8 (vá lỗi, hệ điều hành an toàn),
App. F (quyết định giữ TLS 1.0/1.1); BSI §4.1 (lưu khóa), §4.3 (bộ sinh số ngẫu nhiên),
§3.6 và §3.5 dẫn sang TR-02102-1 và TR-02103 (không có trong bộ nguồn).

## Khác biệt giữa các bản trích và cách chốt

| Điểm | Khác biệt | Chốt |
|---|---|---|
| NIST §2.1 | chỉ Antigravity trích | Claude đối chiếu TXT dòng 525–526, đưa vào M06 |
| NIST §1.2.1 | Claude bỏ sót, 3 bên còn lại trích | đưa vào lưu ý phạm vi 1 |
| Trang của NIST §3.4, §3.4.1.3; BSI §3.3 | lệch 1 trang | tiêu đề và câu yêu cầu nằm ở hai trang liền nhau; mỗi bên trích một câu khác. Không phải lỗi |
| NIST §3.4.1, §3.4.2 | OpenCode trích danh sách tổng, các bên khác trích tiểu mục | cùng yêu cầu, gộp |
| NIST §3.4.2.12 Cookie | cả 4 bên ghi nhận "shall" ở danh sách và "may" ở tiểu mục | mâu thuẫn trong văn bản, không dựng luật |
| BSI §3.6.2 vs Bảng 6/10 | 3 bên ghi nhận brainpool được ưu tiên ở §3.6.2 nhưng bảng ghi ngang nhau | đã duyệt 03/12/2026: chỉ thông tin, không chấm điểm |
| BSI §1 "not necessarily considered … insecure" | Codex, Antigravity nêu | áp dụng cho mọi luật dạng bảng (lưu ý phạm vi 2) |
| Phạm vi §3.5, App. C, PSK | Claude bỏ theo prompt; Codex, Antigravity trích | ngoài phạm vi quét máy chủ công khai |
