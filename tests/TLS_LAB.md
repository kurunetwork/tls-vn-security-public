# Lab TLS localhost

Chạy `python tests/tls_lab.py` với Python có sẵn package `cryptography`. Ví dụ:

```powershell
python tests/tls_lab.py
```

Script chỉ bind/kết nối 127.0.0.1, tạo CA và leaf tạm, không cài CA vào trust store hệ điều hành; private key tạm được dọn khi thoát. Mỗi ca dùng client context mới. Không thay scanner Bash hoặc cài dependency.

24 ca chạy thật: TLS 1.2 và 1.3, mỗi phiên bản gồm valid, wrong_hostname, untrusted, expired, wrong_eku, intermediate_valid, intermediate_missing, bad_signature, crl_clean, crl_revoked, crl_missing, crl_expired. Có assertion kết quả handshake, đúng mã lỗi xác minh, ALPN và không reuse session. Lỗi ngoài certificate verification không được coi như ca từ chối thành công: script dừng lỗi. Các mã lỗi được nghiệm thu trên OpenSSL runtime ghi trong report; engine khác có thể cần đối chiếu lại.

Report `standards/lab-results.json` chứa phiên bản runtime, endpoint, ID nội bộ, thời điểm, hostname, hash trust bundle, kết quả và mã lỗi. Session thành công lưu DER leaf (hex) và SHA-256 cùng cipher/ALPN lấy từ chính socket. Chain cấu hình lab và trust bundle/CRL được lưu PEM để truy vết, được đặt tên riêng để không nhầm với chain thu được từ mạng. Report chỉ chứa chứng chỉ/CRL lab công khai, không chứa private key. Chạy lại sẽ thay report lần trước.

## Ranh giới kiểm chứng

- Xác minh leaf → CA, leaf → intermediate → CA, thiếu intermediate, hostname SAN, thời hạn, serverAuth EKU và chữ ký leaf sai đã chạy qua TLS stack. Chưa kiểm mọi thuật toán/tham số NIST/BSI.
- CRL được cấp trực tiếp vào trust bundle của lab, chỉ bật VERIFY_CRL_CHECK_LEAF. Đã phân biệt CRL sạch, revoked, thiếu và hết hạn. Không tải CRL/OCSP từ mạng, không kiểm thu hồi toàn chain và không kiểm OCSP stapling; CRL sạch không chứng minh mọi cơ chế revocation đều đạt.
- `compression_api` là giá trị API Python trả về, chưa được chuyển thành IANA compression_method để đánh giá pack. EtM/EMS/truncated_hmac giữ null; không suy false từ thiếu API.
- Đây là thử nghiệm SSL engine Python/OpenSSL, không nghiệm thu zgrab2/tls_checker hoặc adapter sản xuất. Chưa có wire transcript hoặc mapping đầy đủ sang observation của evaluator.
- Appendix C/D và FIPS không được đánh giá. CA lab, cipher được chọn và thành công handshake không chứng minh module đã được FIPS validation hoặc ngoại lệ vận hành hợp lệ.
- Không có certificate failure nào bị gán là endpoint không hỗ trợ TLS: đây chỉ là kết quả xác minh chứng chỉ của ca lab.

## Các phần đã thử kiểm tra nhưng chưa nghiệm thu

- Không tìm thấy zgrab2/tls_checker trong PATH hoặc các vị trí user thông dụng đã kiểm tra. Không khẳng định chúng vắng mặt ở mọi container/máy khác. Chưa có engine/version và output thật để nghiệm thu mapping adapter; lab Python không thay được bước này.
- Tìm thấy OpenSSL tại `C:/Program Files/Git/usr/bin/openssl.exe`, nhưng lệnh version bị allowlist LeanCTX từ chối; Docker cũng đã bị từ chối. Không chạy lại bằng wrapper hay thay cấu hình quyền. Chưa kiểm provider/module FIPS của executable đó.
- EtM/EMS/truncated_hmac vẫn null: chưa có evidence thương lượng từ engine đã nghiệm thu. Không biến null thành false, không coi cipher LIST pass là đủ điều kiện EtM/PFS.
- Appendix C/D: chưa có context PSK/RSA transport và hồ sơ vận hành của hệ thống đích để xét ngoại lệ; không lấy cấu hình lab tự tạo làm xác nhận ngoại lệ cho domain thật.
- FIPS: chưa có hồ sơ module/version, validation certificate, operating environment và chế độ triển khai của hệ thống đích. Không có kết luận FIPS pass/fail từ lab này. Kể cả một provider được bật cũng chưa đủ chứng minh toàn bộ deployment phù hợp.
