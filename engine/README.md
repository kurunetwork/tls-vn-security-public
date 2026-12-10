# Python engine (Phần 2 của sơ đồ)

Bash thu thập dữ liệu và ghi `runs/<run_id>/normalized.jsonl`. Python chỉ đọc file đó, không quét mạng.

```bash
python engine/evaluate_standards.py runs/<run_id>   # -> assessments.jsonl
python engine/generate_report.py   runs/<run_id>    # -> results.csv, statistics.json
python -m unittest tests.test_engine tests.test_rulepacks
```

## Hợp đồng `normalized.jsonl` (schema `normalized/1`)

Mỗi dòng là một phiên quan sát trên một endpoint `(domain, ip, port, sni)`. Không gộp `www` với tên miền gốc.

| Trường | Bắt buộc | Ý nghĩa |
|---|---|---|
| `schema_version` | có | `"normalized/1"` |
| `run_id`, `observation_id`, `domain`, `ip`, `sni` | có | chuỗi; `observation_id` không trùng trong run |
| `port` | có | số nguyên |
| `observed_at` | nên có | ISO-8601 có múi giờ; thiếu → mọi rule `unknown` |
| `evidence_refs` | nên có | danh sách đường dẫn tới raw; thiếu → mọi rule `unknown` |
| `handshake_success` | nên có | `true` chỉ khi handshake hoàn tất |
| `tls_version`, `cipher_id`, `group_id`, `key_exchange`, `authentication`, `certificate_key_algorithm`, `certificate_key_bits`, `certificate_version`, `compression_method`, `encrypt_then_mac`, `extended_master_secret`, `truncated_hmac` | tuỳ | trường mà rule pack trong `standards/` đọc; không đo được thì bỏ trống, không ghi `false` |
| `alpn_status`, `alpn` | tuỳ | `selected` / `none` / `unknown`, khớp output bước 4 |
| `hsts_status`, `hsts_max_age` | tuỳ | `enabled` / `disabled` (max-age=0) / `absent` / `unknown` |
| `legacy_tls` | tuỳ | `{"1.0": ..., "1.1": ...}`, giá trị `supported_observed` / `rejected_under_probe_profile` / `unknown` |
| `cdn_hint` | tuỳ | dấu hiệu CDN kèm nguồn; không suy ra origin |

Dòng hỏng, trùng `observation_id` hoặc thiếu trường định danh làm lệnh dừng với mã 2 và số dòng lỗi.

## Kết quả

- `assessments.jsonl`: mỗi dòng gồm một observation × một pack, có kết quả từng rule, `pack_sha256` và summary theo DESIGN_SPEC 8.2.
- `results.csv`: mỗi dòng gồm một observation × một pack.
- `statistics.json`: mỗi chỉ tiêu có `N_yes/N_no/N_unknown/N_eligible`. TLS 1.0/1.1 chỉ đếm theo trạng thái, không tính "tỷ lệ đã tắt". Mức tuân thủ tổng hợp theo tên miền, lấy endpoint xấu nhất (DESIGN_SPEC 8.3).

`not_listed` (luật bảng BSI, giá trị ngoài bảng) chỉ là thông tin "không có trong danh sách khuyến nghị": không tính vào mẫu số, không hạ mức tổng (BSI §1 p4; người dùng duyệt 03/12/2026). CSV có cột `n_not_listed`.

Khác đặc tả một điểm: pack chỉ có khuyến nghị (BSI) mà không có rule nào `pass` thì ghi `INDETERMINATE`, không ghi `CORE_PASS_RECOMMENDATIONS_UNKNOWN`.

Chưa làm: bước Bash `04_merge` xuất định dạng này, thử TLS 1.0/1.1 ở bước 02, và manifest/checksum của run (DESIGN_SPEC 9).
