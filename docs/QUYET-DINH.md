# Nhật ký quyết định

Mỗi mục ghi ngày, việc đã làm và lý do. Mục cũ không sửa đè; khi đổi ý thì thêm mục mới và ghi mục nào bị thay.

## 11/12/2026: công khai công cụ

- **Giấy phép Apache-2.0** (commit 5532bee). Mọi thư viện Python đang dùng đều có giấy phép thoáng (MIT, BSD, Apache), riêng psycopg là LGPL-3.0 nhưng chỉ được import như thư viện. So với MIT, Apache-2.0 có thêm điều khoản bằng sáng chế và phần miễn trách ghi rõ ràng hơn, đồng thời trùng giấy phép với ZGrab2 và Streamlit.
- **Không phát hành lại PDF BSI.** Trong file chỉ ghi "© BSI 2026", không có quyền phát hành lại. Lệnh `python -m standards.fetch_sources` tải PDF từ trang gốc và kiểm SHA-256; Docker build và CI tự chạy lệnh này.
- **Công khai qua repo mới `tls-vn-security-public`, gồm một commit dùng email ẩn của GitHub.** Không bật public cho repo cũ, vì lịch sử repo cũ chứa email cá nhân và dữ liệu quét theo từng tên miền.
- **Bản công khai bỏ họ tên, trường, giảng viên và tên miền thật** (người dùng quyết định). Tên miền ví dụ đổi thành `*.example.vn`.
- **Repo tiền thân `tls-vn-assessment`:** bỏ email khỏi README, thêm dẫn sang repo mới, rồi archive. Không viết lại lịch sử, vì đã có 1 fork giữ bản cũ nên viết lại cũng không xóa được dữ liệu.
- **Ghi chế độ quét vào job** (#2). Trước đây, job tạo ở chế độ demo có thể bị quét thật nếu người dùng đổi sang live trong lúc job còn chờ.
- **Giới hạn hàng chờ 1.000 job và `API_TOKEN` tùy chọn** (#3). Repo đã public nên người khác có thể mở cổng API ra mạng. Token chỉ bảo vệ API; giao diện không có đăng nhập, điều này đã ghi rõ trong README.
- **Bỏ các bản trích thô của AI khỏi bản công khai** (#4). Cộng lại, các bản này chứa khoảng 117 đoạn trích BSI.

## 11/12/2026: rà soát toàn dự án và chọn tính năng (tranh luận 3 lượt)

Người tham gia: một agent rà soát nội bộ của Claude, Antigravity (Gemini) và Codex (GPT). Lead là Claude, người chốt. Lượt 1 mỗi bên làm độc lập, lượt 2 phản biện chéo, lượt 3 Lead chốt. Lead chốt theo bằng chứng trong code và trên CSDL thật, không theo số bên đồng ý. Ticket: #7 đến #15 trên repo public.

Số liệu Lead kiểm trên CSDL thật trước khi chốt: 6.602 tên miền, 21.365 kết quả, 74.177 evaluation. 13.203 kết quả có từ 2 evaluation trở lên. Không có phiên chính nào bắt tay bằng TLS 1.0/1.1. Không có job đang chờ.

### Sửa ngay
- **#7 Đánh giá trùng dòng, CSV bị cắt, crash trùng key.** Đây là lỗi duy nhất đang xảy ra trên dữ liệu thật: 13.203 kết quả hiện nhiều dòng với kết luận khác nhau, và CSV tổng hợp cắt im lặng ở 10.000 dòng. Antigravity tìm thêm lỗi trùng `key` của Streamlit khi có 2 evaluation (đã kiểm: `FindingRead` không có `evaluation_id`). Giữ lịch sử evaluation để truy vết, chỉ đổi mặc định sang bản mới nhất.
- **#8 Tìm tên miền phía server.** Cả ba bên cùng phát hiện. Với 6.602 tên miền, ô tìm hiện chỉ tìm trong 100 dòng nên có thể báo "không có" dù dữ liệu tồn tại. Đây cũng là rủi ro lớn nhất khi hội đồng yêu cầu mở một tên miền cụ thể.
- **#9 Thống kê chọn lượt đo theo thời điểm đo, loại lượt lỗi; phân vị đối chiếu đúng evaluation đang xem.** Agent rà soát và Codex cùng nêu. Nếu không sửa, một lượt timeout mới sẽ che lượt đo tốt trước đó, và nhập baseline sau sẽ đổi số liệu.
- **#10 Chỉ worker được đặt running/completed.** Codex và agent rà soát đều có ca thử cho thấy kết quả quét bị mất. Antigravity cho rằng chưa cấp bách vì dashboard không gọi endpoint này. Lead vẫn sửa vì repo đã public và API mặc định không có token.
- **#11 Bắt tay thành công là bằng chứng hỗ trợ phiên bản.** Dữ liệu thật có 0 bản ghi bị ảnh hưởng, nhưng sửa chỉ mất vài dòng và làm engine nhất quán với cách đã xử lý TLS 1.3. Không đổi RULESET_VERSION vì không kết luận nào thay đổi.

### Tính năng thêm
- **#12 Thống kê theo đuôi tên miền và CA P-256 trên trang Thống kê.** Phát hiện riêng của dữ liệu .vn (.gov.vn còn nhận TLS 1.0/1.1) đang chỉ nằm trong tài liệu và file SQL. Codex lưu ý SQL cũ gộp .com.vn vào nhóm khác, nên cần tách ra.
- **#13 Thẻ chứng chỉ.** Dữ liệu đã lưu đủ nhưng chưa hiển thị. Đây là nhu cầu vận hành thực tế (hạn gia hạn). Số ngày còn lại tính tại thời điểm đo và có ghi nhãn, để tránh báo nhầm "hết hạn" với lượt đo cũ.
- **#14 So sánh trước/sau và nút Quét lại.** Antigravity và Codex cùng đề xuất. Tính năng này thể hiện đủ vòng đánh giá → sửa → kiểm lại. Cần cảnh báo khi hai lượt khác chế độ hoặc khác IP (CDN).
- **#15 Rủi ro tấn công có nguồn trong báo cáo HTML.** Nội dung đã có trong `reports/risks.py`, chỉ cần nối vào báo cáo. Báo cáo in ra sẽ đủ chuỗi: bằng chứng → mục chuẩn → tấn công → cách sửa.

### Không làm hoặc hoãn
- **L4 khóa cổng về 443:** bác. Cổng khác là có chủ đích, để dùng cho lab và staging; chỉ có câu thông báo lỗi viết chưa khớp.
- **L10 hai quy tắc TLS 1.3 luôn unknown:** không phải lỗi. Đây là giới hạn đã ghi trong tài liệu: Heartbeat/RPK của TLS 1.3 nằm trong phần đã mã hóa.
- **L6 job cũ thiếu chế độ quét, L8 mốc NIST 2024:** đúng về lý thuyết nhưng không ảnh hưởng dữ liệu hiện có (không có job chờ, dữ liệu đều từ năm 2026).
- **F4 cấu hình sửa gộp, F7 ghi chú ngữ cảnh, F8 danh mục quy tắc:** phần lớn đã có (mẫu sửa theo từng quy tắc, giải thích OCSP/P-256/not_listed, bảng quy tắc trong mỗi kết quả).
- **F9 kiểm chứng báo cáo JSON ngoại tuyến, F10 ma trận chuyển phiên bản TLS:** có giá trị nhưng xếp sau. F10 cần đếm trước số cặp đo được ở cả hai tập.
- **F11 thêm quy tắc NIST hỗ trợ TLS 1.2:** hoãn. Đổi bộ quy tắc buộc phải chấm lại 21.365 kết quả và làm lệch con số 55 quy tắc đã chốt trong tài liệu.
- **F12 danh sách tên miền được phép quét live:** hoãn. Cần người vận hành xác định phạm vi; README đã có mục "Sử dụng đúng mục đích".

## 11/12/2026: cách viết báo cáo thuyết minh

- **Loại báo cáo, định dạng, khổ trình bày** (người dùng quyết định): thuyết minh đồ án đầy đủ theo quy định Khoa; viết trên Markdown theo chương rồi dựng `.docx`; chưa có mẫu Khoa nên dùng khổ mặc định, có mẫu thì thay.
- **Phân vai rà chéo:** Claude là người cầm bút duy nhất; Gemini chỉ rà văn, Codex chỉ tranh luận nội dung và chỉ phần còn thiếu, cả hai chạy read-only; subagent nội bộ dò số liệu (ghi "tự review"). Văn humanize sau khi nội dung đã chốt để không làm rơi số liệu.
- Chi tiết và lý do từng lựa chọn (L1–L14): [docs/bao-cao/spec.md](bao-cao/spec.md).

## 11/12/2026 (bổ sung): làm nốt các mục đã hoãn (#16 đến #22)

Thay cho phần "Không làm hoặc hoãn" ở mục trước. Người dùng yêu cầu thêm luôn các đề xuất mà không cần hỏi lại, nên các mục trước đó hoãn giờ được làm. Hai lượt Codex chạy song song trên hai tập file tách biệt (lõi và giao diện), Lead gộp, sửa chỗ nối và chạy test (519 đạt).

- **#16 Quy tắc NIST hỗ trợ TLS 1.2 (F11) và mốc TLS 1.3 từ 01/01/2024 (L8).** Trước khi làm đã đo trên dữ liệu live: chỉ 20 tên miền không hỗ trợ TLS 1.2, 19 tên miền thiếu dữ liệu. Bộ quy tắc NIST lên 1.2.0-draft, và toàn bộ dữ liệu được chấm lại bằng `backend.reevaluate`. Bản chấm cũ vẫn được giữ, dashboard mặc định hiện bản mới nhất. Lượt đo trước 2024 sẽ nhận `not_applicable` cho quy tắc TLS 1.3; dữ liệu hiện có không có lượt nào như vậy.
- **#17 Job thiếu chế độ quét bị từ chối (L6); thông báo cổng (L4).** Hàng chờ rỗng nên không job thật nào bị ảnh hưởng. Codex đã đổi sang chặn mọi cổng trong URL, kể cả :443; Lead khôi phục để vẫn nhận :80 và :443 như trước, vì người dùng hay dán URL đầy đủ. Chỉ câu thông báo cho cổng khác được viết lại.
- **#18 Danh mục quy tắc (F8):** API `GET /api/v1/rules` và tab "Bộ quy tắc" trên trang Thuật ngữ. Số quy tắc được đếm động, thay cho số 55 viết cứng.
- **#19 Kiểm chứng báo cáo ngoại tuyến (F9):** `python -m engine.verify_report report.json` chấm lại từ dữ liệu trong báo cáo. Mã thoát 0 là khớp, 1 là lệch, 2 là khác bộ quy tắc. Hội đồng có thể tự tái lập kết luận mà không cần CSDL.
- **#20 Ma trận chuyển phiên bản TLS baseline → live (F10):** chỉ đếm những tên miền có phiên bản đo được ở cả hai tập, kèm ghi chú rằng hai tập khác công cụ và thời điểm đo.
- **#21 Cấu hình sửa gộp (F4) và ghi chú ngữ cảnh (F7).** Không thêm ghi chú pháp lý dựa trên đuôi .gov.vn, theo phản biện của Codex: chỉ dựa vào đuôi tên miền thì chưa đủ căn cứ để biết thông tư nào áp dụng. Cấu hình gộp chỉ là gợi ý, phải kiểm trên staging.
- **#22 Giới hạn đo Heartbeat/RPK với TLS 1.3 (L10):** không phải lỗi chấm, nay đã ghi lý do vào `standards/ADAPTER_EVIDENCE.md`.
- **Phát hiện thêm khi gộp:** `AppTest` của Streamlit thay `sys.modules["__main__"]`, làm hỏng các tiến trình worker con trong test benchmark khi chạy sau test giao diện. Đã sửa một lần trong `tests/conftest.py`.
- **Vẫn hoãn F12** (danh sách tên miền được phép quét live), vì cần người vận hành xác định phạm vi được phép.
- **Cần người dùng cập nhật:** báo cáo đồ án (`docs/bao-cao/`, `docs/CHU-DE.md`, `docs/PHAN-BIEN.md`) vẫn ghi "55 quy tắc" cùng số liệu chấm theo bộ quy tắc cũ. Lead không tự sửa văn bản báo cáo; số liệu mới lấy từ trang Thống kê sau khi chấm lại.

## 11/12/2026 (bổ sung 2): F12 và kiểm cấu hình gộp

- **F12, danh sách tên miền được phép quét live:** đã làm, thay cho ghi "vẫn hoãn" ở mục trên. Biến `LIVE_ALLOWED_DOMAINS` nhận danh sách phân tách bằng dấu phẩy; mỗi mục cho phép chính nó và các tên miền con. Để trống thì không giới hạn, nên không ép người vận hành chọn phạm vi ngay. Khi danh sách có giá trị, API trả 403 lúc tạo job live cho tên miền ngoài danh sách. Worker kiểm lại lúc quét, vì danh sách có thể đổi trong lúc job chờ; job bị chặn lúc này nhận mã `live_not_allowed`. Chế độ demo không bị ảnh hưởng.
- **Cấu hình Apache gộp đã thử trên Apache 2.4.58 thật (XAMPP).** Lấy các quy tắc không đạt của một tên miền thật (15 quy tắc), sinh cấu hình gộp, chạy `httpd -t` cho kết quả Syntax OK. Chạy máy chủ tạm ở 127.0.0.1:18443 với chứng chỉ tự ký: TLS 1.0/1.1 bị từ chối (alert protocol version), TLS 1.2/1.3 bắt tay được, có Extended Master Secret và HSTS. Cấu hình Nginx chưa thử, vì máy không có nginx.
- **Số quy tắc:** mỗi lần chấm có 56 quy tắc (29 NIST, gồm 19 bắt buộc và 10 khuyến nghị; 24 BSI; 3 của đồ án). Tab "Bộ quy tắc" hiện 54 mục, vì chỉ liệt kê quy tắc trích từ chuẩn (NIST, BSI, RFC 6797); hai quy tắc riêng của đồ án (tin cậy chứng chỉ, ALPN) không nằm trong danh mục đó. Đã cập nhật CHU-DE, PHAN-BIEN, THIET-KE, SLIDES. Báo cáo trong `docs/bao-cao/` do phiên viết báo cáo phụ trách.
- **Rà F12 bằng Codex (11/12/2026):** tìm ra 2 lỗi, Lead đã thử lại và xác nhận. (1) Mục viết bằng Unicode (IDN) không khớp với tên miền API lưu ở dạng punycode, nên bị chặn nhầm. (2) Biến chỉ chứa dấu phẩy hoặc khoảng trắng, như ", ,", lại mở toàn bộ phạm vi quét. Đã sửa: từng mục được chuẩn hóa bằng `normalize_domain` như API; biến đã đặt nhưng không có mục hợp lệ nào thì chặn tất cả.
- **Chưa thử cấu hình Nginx gộp:** lệnh chạy image `nginx:alpine` bị chặn quyền trong phiên này. Muốn thử thì người dùng tự chạy, hoặc cho phép lệnh đó.
- **Kiểm Nginx thay thế (11/12/2026):** vì không chạy được nginx thật, đã thêm test tĩnh `test_merged_nginx_config_uses_only_valid_server_directives`. Test cho mọi quy tắc cùng không đạt, rồi kiểm từng dòng: là chỉ thị hợp lệ trong khối server, kết thúc bằng một dấu chấm phẩy, và chỉ thị đơn trị không lặp. Các cờ OpenSSL trong `ssl_conf_command` cũng đi qua `SSL_CONF_cmd` như `SSLOpenSSLConfCmd`, và Apache đã nhận chúng khi chạy thật. Phần chưa kiểm được: nginx thật nạp cấu hình (`nginx -t`).
- **Đã kiểm Nginx thật (11/12/2026, người dùng cho phép chạy `nginx:alpine`):** cấu hình gộp từ 15 quy tắc không đạt của một tên miền thật được `nginx -t` chấp nhận. Chạy máy chủ tạm ở 127.0.0.1:18444 với chứng chỉ tự ký: TLS 1.0/1.1 bị từ chối (alert protocol version), TLS 1.2/1.3 bắt tay được, có Extended Master Secret và HSTS. Bản gộp khi mọi quy tắc cùng không đạt cũng qua `nginx -t`, sau khi điền đường dẫn mẫu `/path/to/ca-chain.pem` bằng một tệp có thật; chỗ này người vận hành phải tự điền. Cảnh báo `ssl_stapling ignored` là đúng, vì chứng chỉ tự ký không có URL OCSP.
