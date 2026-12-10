# Rule pack nháp 1.1.0

File mới, **không thay** `standards/nist-2019.json` (1.0.0) và `standards/bsi-2026.json`
(1.0.1) của `tls-vn-assessment`. Đưa vào repo đó là việc của phiên phụ trách repo đó,
sau khi người dùng duyệt.

| File | Nội dung |
|---|---|
| `build_draft.py` | sinh hai pack nháp từ pack cũ (chỉ đọc) cộng luật mới |
| `nist-2019.draft-1.1.0.json` | 5 luật cũ + 23 luật mới |
| `bsi-2026.draft-1.1.0.json` | 11 luật cũ + 13 luật mới |
| `evaluate_draft.py` | bản tham chiếu cho thay đổi `evaluate.py` theo quyết định 1 (bọc `evaluate()` gốc) |
| `test_draft.py` | chạy bằng `evaluate()` gốc của `tls-vn-assessment` qua `evaluate_draft.py` |

```powershell
python docs/research/rulepack-draft/build_draft.py
```

Từ commit `b7962ec` (nhánh `integrate/rulepack-1.1.0` của `tls-vn-assessment`), `standards/` đã là
bản nháp, nên test cần bản 1.0.x làm mốc so. Lấy mốc từ commit `e9922bc` rồi truyền đường dẫn:

```powershell
git -C "G:\My Drive\tls-vn-assessment" archive e9922bc standards -o "$env:TEMP\baseline.tar"; tar -xf "$env:TEMP\baseline.tar" -C $env:TEMP
```

```powershell
python docs/research/rulepack-draft/test_draft.py "$env:TEMP\standards"
```

## Quyết định của người dùng (03/12/2026)

1. Giá trị ngoài bảng BSI: trạng thái `not_listed` ("không có trong danh sách khuyến nghị"),
   không phải `fail`. Áp dụng cho mọi luật bảng BSI có trường `unlisted_result`; riêng
   `BSI-VERSION-SESSION` giữ `fail` vì §3.2 nêu đích danh TLS 1.0/1.1 là not recommended.
   NIST giữ `fail` vì §3.3.1 nói bộ mã ngoài danh sách "shall not be used".
2. Mục "Required" trong NIST Bảng 3-1: coi là nên có (`requirement_level: recommendation`);
   đổi `NIST-RSA-MINIMUM` từ `criterion` sang `recommendation`.
3. BSI ưu tiên brainpool (§3.6.2): chỉ ghi thông tin, không dựng luật chấm điểm.

## Thay đổi so với pack cũ

- Mỗi luật có thêm `source_level` (mức gốc, giữ chữ của văn bản), `audience` và `matrix`
  (mã M.. trong [requirements-matrix.md](../requirements-matrix.md)). Logic 16 luật cũ
  không đổi; test kiểm điều này.
- Sửa một luật: `NIST-COMPRESSION` áp dụng cho TLS 1.0–1.2 (NIST §3.7 không giới hạn ở 1.2).
- Luật mới theo ưu tiên 1–2 của [rule-audit.md](../rule-audit.md): SSL/TLS 1.0/1.1,
  TLS 1.3, NULL/anon, 3DES, RSA key transport (App. D.1), ETM, EMS, RFC 5746,
  renegotiation do client khởi tạo, OCSP stapling, Fallback SCSV, P-256/P-384, 0-RTT,
  Raw Public Key, chứng thư (đường cong, băm trong chuỗi, AIA OCSP, EKU, SAN, hiệu lực,
  SCT), chữ ký BSI Bảng 7/8, 11, 12, ECDSA ≥ 250 bit, Heartbeat, chế độ PSK.
- NIST TLS 1.0/1.1 chỉ chấm cho `audience = government-only`. Với `citizen-or-business`
  trả `not_applicable`; thiếu `audience` trả `unknown`.

## Kết quả test (03/12/2026)

`test_draft.py`: 113 fixture cũ cho kết quả như cũ, trừ 5 ca BSI ngoài bảng nay là `not_listed` (quyết định 1); mỗi luật mới có ca pass, fail, thiếu
bằng chứng, và khác ngữ cảnh nếu luật có điều kiện; 20 ca viết tay cho ngày hết hạn (rsa_pkcs1 2025, dsa 2029,
TLS 1.2 cắt ở 2031, psk_ke 2026, chân trời 2032+). Đạt. Đã thử làm hỏng một hạn dùng để
chắc test bắt được lỗi.

## Chưa làm, cần biết trước khi dùng

- Bộ quét chưa xuất phần lớn trường mới (`accepts_ssl`, `accepts_tls10`,
  `signature_scheme`, `heartbeat`, `ocsp_stapled`, `audience`...). Khi thiếu trường,
  luật trả `unknown / evidence_missing`, không trả `fail`.
- `evaluate.py` gốc chưa biết trạng thái `not_listed`: chạy pack nháp bằng nó thì giá trị
  ngoài bảng BSI vẫn ra `fail`. Phiên phụ trách `tls-vn-assessment` cần đưa logic của
  `evaluate_draft.py` vào `evaluate.py` (và giao diện, điểm số) khi tích hợp.
- `audience` là ngữ cảnh do người vận hành khai báo cho từng tên miền; máy quét không tự
  suy ra được.
- `review_status` vẫn là `source_checked` để chạy được với evaluator; mức duyệt thật ghi
  trong `review_method`: bốn bản trích AI, chưa có người duyệt độc lập. `[CẦN DUYỆT]`
- Không dựng luật cho: BSI ưu tiên brainpool (§3.6.2, quyết định 3: chỉ thông tin), NIST cookie (§3.4.2.12, mâu thuẫn
  nội tại), các yêu cầu không quan sát được (mục J của ma trận).
