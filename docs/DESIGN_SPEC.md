# Đặc tả triển khai TLS VN Assessment

> Từ 03/12/2026 hai repo đã gộp vào `tls-vn-security`. Phần ghi `tls-vn-assessment` bên dưới nay là `standards/`, `engine/` và `legacy/` của repo này.

Phiên bản: 1.6 — ngày 29/10/2026.

Tài liệu này thay thế các bản thiết kế được dán trong cuộc trao đổi. Đây là đặc tả đích, không phải xác nhận các tính năng đã được triển khai. Việc tạo tài liệu không đồng nghĩa cho phép chạy quét mạng, sửa dữ liệu lịch sử hoặc triển khai toàn bộ hệ thống ngay.

## 1. Mục tiêu và ranh giới

Đo đạc thực nghiệm TLS/HTTPS trên một tập mẫu tên miền `.vn`, lưu bằng chứng, đối chiếu một tập tiêu chí có nguồn xác định và công bố giới hạn kết luận.

- `tls-vn-assessment`: DNS, lập endpoint, probe, lưu raw, chuẩn hóa và replay. Không chứa logic chấm điểm tiêu chuẩn trong collector.
- `tls-vn-security`: ingestion, lưu trữ, đánh giá rule, quản lý job và dashboard. Dùng chung collector qua gói có phiên bản hoặc adapter CLI; không duy trì hai scanner khác logic.
- MVP sản xuất: TCP 443; TLS 1.2/1.3; probe TLS 1.0/1.1; cipher theo profile; chứng chỉ; ALPN; header HTTPS đầu tiên.
- Probe thông thường phải dùng full handshake mới: không tái sử dụng session/ticket, không cấu hình external PSK hoặc 0-RTT. Ghi profile và kiểm chứng khả năng engine; không suy authentication/PFS từ tên cipher TLS 1.3. Nếu không xác định được chế độ handshake, evidence phụ thuộc chế độ đó giữ unknown. Nhận ticket sau handshake không đồng nghĩa đã dùng resumption.
- Ngoài MVP: QUIC, STARTTLS, origin discovery, session resumption, client authentication, kiểm tra thu hồi trực tiếp và mô phỏng đầy đủ trạng thái trình duyệt.
- Cổng khác và IP loopback chỉ dành cho lab hoặc phạm vi được cấu hình rõ. Không tự biến ngoại lệ lab thành mặc định production.
- Không đưa điểm chữ A+/A/B/F vào MVP. Không nhận là tương đương SSL Labs.

## 2. Bốn lớp dữ liệu độc lập

1. **Observation**: sự kiện đo thực tế, profile đã gửi, phản hồi, lỗi và thời gian.
2. **Capability finding**: có hỗ trợ đã quan sát; bị từ chối dưới profile; hoặc chưa xác định.
3. **Rule evaluation**: đánh giá có điều kiện theo tiêu chí đã được kiểm chứng nguồn.
4. **Summary**: tổng hợp theo bộ rule và phạm vi bằng chứng được công bố.

Không dùng trường lớp sau thay thế dữ liệu lớp trước. Kết quả đánh giá phải truy ngược về observation cụ thể.

## 3. Mô hình probe và trạng thái

### 3.1. Observation

`probe_outcome` nhận một trong:

- `handshake_success`: hoàn thành handshake; lưu phiên bản thực tế được chọn.
- `server_alert`: nhận alert từ phía kết nối; lưu mã, tầng phát sinh và dữ liệu đối soát.
- `transport_error`: timeout/reset/EOF hoặc lỗi mạng khác.
- `client_error`: thư viện/công cụ không hỗ trợ, cấu hình sai, không có cipher phù hợp ở client.
- `not_attempted`: chưa chạy, bị hủy hoặc bị giới hạn ngân sách.

DNS thất bại thuộc record lập lịch/phân giải của domain, không tạo endpoint IP giả. Timeout HTTP không xóa bằng chứng handshake đã thu thành công.

Capability finding:

- `supported_observed`: handshake thành công đúng phiên bản/tham số cần khảo sát.
- `rejected_under_probe_profile`: bị từ chối dưới profile cụ thể.
- `unknown`: không đủ bằng chứng hoặc lỗi đo.

Các giá trị này không phải enum của rule evaluation. Không đổi `rejected_under_probe_profile` thành khẳng định server đã tắt giao thức trên mọi cấu hình.

`protocol_version` là bằng chứng từ chối phiên bản dưới profile quan sát, mạnh hơn lỗi chung nhưng không tự chứng minh cấu hình trên mọi đường mạng và thời điểm. `handshake_failure` không cô lập được nguyên nhân. Lưu cả profile, alert và giới hạn kết luận. Xem [RFC 5246, mục 7.2.2](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.2.2).

### 3.2. Rule evaluation

`status = pass | fail | unknown | not_applicable`.

- `pass`: bằng chứng đủ cho đúng phát biểu và đúng phạm vi rule.
- `fail`: có bằng chứng trái với yêu cầu đang áp dụng.
- `unknown`: thiếu evidence, nguồn chưa được xác minh, hoặc chưa xác định điều kiện áp dụng.
- `not_applicable`: đã xác định rule không áp dụng; không dùng để che dữ liệu thiếu.

Lưu riêng `severity`, `requirement_level`, `reason_code`, `claim_scope`, `applicability`, `evidence_refs`, `rule_version` và `source_refs`.

Lỗi một probe không làm toàn bộ endpoint thành unknown. Ví dụ TLS 1.0 thành công vẫn là evidence xác nhận hỗ trợ dù probe HTTP timeout.

### 3.3. Nhiều attempt và retry

- Một phép đo logic có `logical_measurement_id`, endpoint và profile hash cố định; gồm attempt đầu và các retry được phép. Hai phép đo độc lập cùng endpoint/profile có ID khác nhau. Mỗi attempt có `attempt_id`, `attempt_index` cấp trước khi chạy, liên kết logical_measurement_id và timestamps riêng. Observation đã ghi không bị ghi đè; thay profile tạo phép đo logic mới.
- Với cùng endpoint/profile trong một run: có ít nhất một handshake đúng tham số thành công → `supported_observed`. Nếu không thành công nhưng có server alert → `rejected_under_probe_profile`; nếu không có cả hai → `unknown`. Luôn giữ số attempt lỗi/chưa chạy và evidence từng attempt; nhãn tổng hợp không chứng minh tính ổn định hoặc việc tắt giao thức.
- Retry tuần tự trong một phép đo logic. Với HTTP, thu đủ header cuối theo mục 5.2 là observation hoàn chỉnh; dừng retry rồi mới đánh giá rule trên response và TLS session đó. Observation hoàn chỉnh vẫn có thể cho rule unknown, ví dụ thiếu bằng chứng trust. Không retry để biến unknown hoặc fail của rule thành pass.
- Mặc định cho phép tối đa một retry, chỉ với timeout/reset/EOF trước khi phép thu thập hoàn tất, còn budget và chưa bị hủy. Danh sách reason được retry phải được lưu trong cấu hình hiệu lực. Không retry `server_alert`, `client_error`, `not_attempted`, lỗi parse/giới hạn dữ liệu hoặc response đã hoàn tất. Attempt không chạy do budget/hủy phải được ghi lý do, không xếp hàng retry.
- Có observation HTTP hoàn chỉnh hợp lệ trong chuỗi retry → đánh giá phép đo logic bằng observation đó; các lỗi transport trước đó chỉ đóng góp thống kê lỗi attempt, không ép kết quả logic về unknown. Không có observation hoàn chỉnh → rule HTTP/HSTS unknown. Finding TLS/chứng chỉ đã thu vẫn được giữ độc lập.
- Không dùng “attempt cuối thắng”. Nếu dữ liệu chứa nhiều response hoàn chỉnh trong cùng phép đo logic, báo `retry_sequence_invalid`, giữ mọi evidence và không âm thầm chọn response thuận lợi; dữ liệu không đạt hợp đồng schema/chuỗi thực thi để ingestion chính thức.
- Tổng hợp rule HTTP/HSTS trên các phép đo logic độc lập đã lên lịch: có fail → fail; không fail nhưng có unknown → unknown; còn lại có pass → pass; tất cả NA → NA; không có phép đo → unknown. Đây là chính sách bảo thủ cho phát biểu “mọi response được đánh giá trong cửa sổ đo đều đạt”, không phải kết luận về mọi kết nối của server. Báo kèm số logical pass/fail/unknown/NA và số attempt lỗi riêng.
- Predicate tồn tại hỗ trợ dùng quy tắc handshake phía trên: success thắng alert ở cùng endpoint/profile, nhưng giữ cả hai evidence. Không dùng thứ tự fail/unknown/pass của HTTP cho capability. Rule khác phải khai báo cách tổng hợp trước khi kích hoạt. Đổi thứ tự xử lý cùng tập observation không đổi kết quả; thêm evidence mới có thể đổi kết quả.

## 4. Endpoint và DNS

- Endpoint đo: `(normalized_domain, numeric_ip, port, sni)` trong một run và vantage point xác định. Không gộp apex với `www`.
- Chuẩn hóa IDNA, chữ thường và dấu chấm cuối; giữ input gốc và phiên bản thư viện chuẩn hóa.
- Lưu kết quả A/AAAA, lỗi, TTL nếu có, thời gian DNS và cách chọn IP. Nếu giới hạn số IP, ghi rõ IP không được chọn.
- Mặc định đo tất cả A/AAAA hợp lệ trong snapshot DNS sau lọc và loại trùng; sắp IPv4 trước IPv6, rồi theo giá trị số địa chỉ trong mỗi họ. Không dùng thứ tự trả về DNS hoặc Happy Eyeballs để chọn một IP thắng. IP chưa đo do deadline/budget vẫn nằm trong coverage với lý do not_attempted; không cần cờ “sample all” trong MVP.
- IPv6-only đo AAAA bình thường; dual-stack đo từng endpoint IPv4/IPv6 độc lập. Doctor ghi khả năng IPv6 của môi trường. Nếu đã xác nhận môi trường không có IPv6, ghi `unknown` với reason `vantage_ipv6_unavailable`, không quy lỗi cho server. Timeout IPv6 đơn lẻ không đủ chứng minh môi trường thiếu IPv6. IPv4 thành công không thay thế kết quả IPv6 chưa đo.
- Mỗi lần kết nối dùng numeric IP đã chọn, SNI là hostname; không để HTTP client tự phân giải lại.
- Chặn IP không được phép theo chính sách public-address có phiên bản, gồm IPv4/IPv6, loopback, private, link-local, multicast, unspecified và các dải đặc biệt. Không chỉ lọc RFC 1918. Kiểm tra cả IPv4-mapped IPv6.
- Lab dùng allowlist endpoint cục bộ rõ ràng; mặc định production không cho phép bypass.
- Giới hạn DNS và tổng thời gian job riêng; phân biệt timeout với phản hồi DNS âm.
- Cùng IP không bảo đảm cùng máy vật lý do anycast/load balancing. Mọi kết luận gắn với vị trí đo và cửa sổ thời gian.

## 5. Bộ probe

### 5.1. TLS và cipher

- Probe độc lập, ép `min_version == max_version` lần lượt TLS 1.3, 1.2, 1.1 và 1.0.
- Profile ghi chính xác cipher suites, groups, signature algorithms, extensions, SNI, ALPN, client/tool build và giới hạn bảo mật của client.
- Doctor kiểm tra khả năng thực tế của client cho TLS cũ/cipher cũ; thiếu khả năng client không được biến thành server không hỗ trợ.
- Cipher probe theo từng phiên bản, từng nhóm hoặc từng suite tùy ngân sách. Tách CBC, 3DES, RC4; CBC không tự động đồng nghĩa vi phạm mọi tiêu chuẩn.
- Kết quả một cipher mạnh chỉ đánh giá phiên đó. Báo cáo tập suites đã thử và phần không đo được, không nhận đã liệt kê toàn bộ cấu hình.
- Tách `certificate_public_key` khỏi `key_exchange`. Với TLS 1.2, lưu loại trao đổi, curve hoặc tham số DH và kích thước. Với TLS 1.3, lưu selected group/KeyShare, HelloRetryRequest nếu có.
- Không miễn đánh giá nhóm trao đổi khóa chỉ vì phiên dùng TLS 1.3. Không suy ra PFS chỉ từ tên cipher TLS 1.3.
- Lưu compression và secure-renegotiation evidence theo phiên bản/profile. Không mặc định thất bại nếu không parse được.

Tham chiếu kỹ thuật: [RFC 8446, mục 4.2.8 và 4.2.9](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8).

### 5.2. HTTP và ALPN

**HTTP header collection**:

- Đây là probe HTTP/1.1 có kiểm soát, không mô phỏng client trình duyệt mặc định. Header/HSTS thu được chỉ đại diện request, TLS session và profile này; không suy rộng sang HTTP/2 hoặc mọi cách kết nối.
- TCP tới IP ghim, SNI hostname; lưu `alpn_offered = ["http/1.1"]` và `alpn_selected` đọc từ API sau handshake của chính kết nối này. Giá trị null biểu thị không thương lượng ALPN, khác với chưa đo được.
- Chỉ gửi request khi handshake thành công và selected ALPN là `http/1.1` hoặc null. Trường hợp null lưu `http11_without_alpn=true`. Nếu server chọn protocol không được chào, dừng và ghi lỗi giao thức; không gửi request HTTP/1.1.
- Request cố định: `GET / HTTP/1.1\r\nHost: <hostname>\r\nConnection: close\r\n\r\n`. Không body, Cookie, User-Agent hay Accept-Encoding; không để thư viện tự thêm header. Nếu đổi request, tạo profile version mới. Host có port khi dùng cổng lab khác mặc định.
- Cổng 443 gửi `Host: hostname` không kèm port; cổng lab khác gửi `Host: hostname:port`.
- Lưu chính xác request bytes đã gửi, profile ID/hash và `tls_session_id` (ID nội bộ của observation/kết nối, không phải trường Session ID của giao thức TLS) tham chiếu phiên bản TLS, cipher, certificate chain, selected ALPN và thời điểm của cùng kết nối. Không dùng TLS session từ probe khác để đánh giá trust cho phản hồi này.
- Không follow redirect. Lưu status line, raw header bytes và danh sách header có thứ tự, giữ các dòng trùng tên; không gộp chúng thành dictionary làm mất evidence.
- Lưu riêng các phản hồi 1xx rồi tiếp tục đọc đến phản hồi cuối đầu tiên (status 200–599) của request. Không dùng 1xx đánh giá HSTS. Riêng 101 là chuyển giao thức: request này không yêu cầu Upgrade, nên dừng với `unexpected_upgrade`, không chờ phản hồi cuối trên giao thức đã chuyển.
- Mặc định giới hạn tổng status-line/header bytes, gồm các block 1xx, là 65536 byte; tối đa 16 block 1xx; thời gian đọc header tối đa 5 giây tính từ lúc gửi xong request và không vượt deadline job. Đây là tham số vận hành có thể cấu hình, phải lưu giá trị thực trong manifest/profile.
- Dừng khi nhận đủ header của phản hồi cuối (`\r\n\r\n`); không chủ động đọc body/trailer. Nếu một lần đọc đã nhận kèm body, chỉ tách phần header và bỏ phần body thừa, không coi đó là lỗi.
- Lưu `final_response_started_at` (lúc nhận byte đầu của phản hồi cuối), `headers_completed_at` và `stop_reason`: `headers_complete`, `read_timeout`, `eof`, `connection_reset`, `header_limit`, `informational_limit`, `parse_error` hoặc `unexpected_upgrade`. Lưu thêm phase và số byte đã nhận để phân biệt không có phản hồi với header dở dang. Khi chưa xác định được phản hồi cuối, timestamp tương ứng là null.
- Evidence thiếu/truncated vẫn được giữ, nhưng không suy ra header vắng mặt. Chỉ đánh giá HSTS khi đã thu đủ header của phản hồi cuối; lỗi/reset sau thời điểm hoàn tất không làm mất kết quả đã thu.

Cú pháp và xử lý phản hồi: [RFC 9112, mục 2.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.1), [RFC 9110, mục 15.2 và 15.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2).

**ALPN capability**:

- Probe chỉ chào `h2` để kiểm tra khả năng thương lượng h2 dưới profile.
- Probe tùy chọn chào `[h2, http/1.1]` chỉ mô tả lựa chọn trong profile, không chứng minh thứ tự ưu tiên toàn cục của server.
- Đọc selected ALPN sau handshake qua API thư viện. Trong TLS 1.3, phản hồi ALPN ở EncryptedExtensions; không chỉ tìm trong ServerHello.
- Chọn `h2` chỉ chứng minh thương lượng ALPN thành công, chưa kiểm tra hoạt động HTTP/2. Đóng kết nối có kiểm soát; không chủ động dùng RST làm mặc định.

Nguồn: [RFC 7301, mục 3](https://www.rfc-editor.org/rfc/rfc7301.html#section-3), [RFC 8446, mục 4.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2).

### 5.3. Chứng chỉ và trust

- Cho phép thu evidence dù chứng chỉ lỗi. Không dùng kết nối thu evidence không xác thực làm bằng chứng trust hợp lệ.
- Lưu chain server thực sự gửi dưới DER, không gọi đó là chain đã được xây dựng thành công.
- Trust validation offline dùng chain, snapshot trust store, thời điểm observation và phiên bản validator. Không tự tải AIA/OCSP/CRL khi replay.
- Lưu riêng parse, hostname, thời hạn, path validation, public key và signature findings. Trường chưa biết giữ unknown.
- Tránh quy tắc chỉ so số bit ECC hoặc chỉ đọc tên hash: cần xét algorithm, curve/OID và tham số chữ ký. Thuật toán chưa có trong rule pack không tự pass.
- Chứng chỉ có thể khác giữa các profile. Gắn cert với từng session; không lấy cert của phiên này gán cho mọi phiên khác.
- Snapshot Mozilla là mô hình trust được chọn của nghiên cứu, không đại diện mọi trình duyệt. Không kiểm tra thu hồi phải được ghi rõ.

## 6. HSTS: quan sát, khả năng chấp nhận và chính sách riêng

Các trường tách biệt:

- `header_observation_status`: collected / unavailable; collected chỉ khi đã nhận và parse đủ header của phản hồi cuối theo mục 5.2. Header dở dang được giữ trong raw cùng stop_reason nhưng có trạng thái unavailable.
- `hsts_header_present`: true/false khi header_observation_status là collected; null khi unavailable. Không dùng header của 1xx hoặc đoạn phản hồi bị cắt để đánh giá chính sách.
- `raw_values`, `parse_status`, `max_age`, `include_subdomains`.
- `preload_token_present`: chỉ quan sát token, không chứng minh có tên trong preload list.
- `https_validation_status`: valid / invalid / unknown theo mô hình trust đã công bố.
- `header_processing_eligibility`: eligible / ineligible / unknown theo parser và kết quả xác thực.
- `policy_hsts_1y`: rule riêng của đề tài.

Ngưỡng một năm không phải yêu cầu RFC. Không gọi kết quả này là trạng thái HSTS có hiệu lực của trình duyệt: chưa mô phỏng cache, preload hay kế thừa domain cha. Parser phải xử lý header trùng, directive lỗi và max-age=0 theo [RFC 6797, mục 6.1, 7.1 và 8.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1).

`POLICY-HSTS-1Y` đánh giá phản hồi cuối đầu tiên đã thu đầy đủ dưới profile HTTP/1.1 của mục 5.2, không đi theo redirect:

Áp dụng theo thứ tự:

1. Header observation unavailable → unknown, kể cả khi đã xác nhận chứng chỉ lỗi. Finding chứng chỉ vẫn được báo cáo riêng.
2. Header đã thu đầy đủ: thiếu STS, STS được chọn sai cú pháp, max-age dưới ngưỡng hoặc HTTPS invalid → fail.
3. Không có điều kiện fail ở bước 2 nhưng HTTPS validation unknown → unknown.
4. Header hợp lệ, max-age ít nhất 31536000 và HTTPS valid → pass.

Khi có nhiều dòng STS, chỉ parse dòng đầu theo thứ tự nhận; không gộp, lấy max hoặc bỏ qua dòng đầu lỗi để dùng dòng sau. Tên directive không phân biệt hoa thường; directive lặp trong cùng giá trị làm header không hợp lệ. Directive không nhận biết nhưng đúng cú pháp được bỏ qua. Các fixture bắt buộc dưới đây giả định HTTPS valid và HTTP header đầy đủ; ` / ` biểu thị hai dòng STS riêng:

| Giá trị STS đầu vào | Kết quả parser | POLICY-HSTS-1Y |
| --- | --- | --- |
| `max-age=31536000` | hợp lệ, 31536000 | pass |
| `max-age="31536000"` | hợp lệ, 31536000 | pass |
| `max-age=0 / max-age=31536000` | chỉ dùng dòng đầu, 0 | fail |
| `max-age=bad / max-age=31536000` | dòng đầu lỗi; không fallback | fail |
| `max-age=31536000; max-age=0` | directive trùng, lỗi | fail |
| `max-age=-1` | lỗi | fail |
| `max-age=31536000; extension-example=token` | bỏ qua directive lạ hợp lệ | pass |
| Không có STS | absent | fail |

Fixture bổ sung: chứng chỉ hết hạn + HTTP timeout → HSTS unknown, finding thời hạn chứng chỉ fail; header hoàn tất + chứng chỉ hết hạn → policy HSTS fail. Nguồn xử lý STS: RFC 6797 mục 6.1 và 8.1 đã dẫn ở trên.

Giữ riêng từng finding để phân biệt thiếu HSTS với lỗi chứng chỉ. max-age là khoảng thời gian tương đối; không dùng observed_at để so với ngưỡng một năm.

## 7. Đối chiếu tiêu chuẩn: rule pack có kiểm soát

### 7.1. Nguồn và phạm vi NIST

Nguồn cố định: [NIST SP 800-52 Rev.2, tháng 08/2019](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf).

- Phiên bản giao thức: mục 3.1; có điều kiện và ngoại lệ tương thích.
- Chứng chỉ: mục 3.2/3.2.1, Bảng 3-1.
- Cipher: mục 3.3.1.1 cho TLS cũ và 3.3.1.2 cho TLS 1.3.
- RSA key transport chuyển tiếp: Phụ lục D.
- Không đồng nhất cipher phù hợp với chứng nhận module FIPS; mục 3.3.3 vượt ngoài bằng chứng handshake.

Đây là đối chiếu tự nguyện một tập tiêu chí; không khẳng định tên miền Việt Nam thuộc phạm vi bắt buộc của Chính phủ Mỹ.

### 7.2. Danh mục rule dự kiến

**Hiện trạng:** đã có [rule packs NIST 1.0.0 / BSI 1.0.1 và evaluator offline](../standards/README.md): 5 tiêu chí NIST edition 2019 và 11 tiêu chí BSI edition 2026-01, kèm PDF/hash và fixture thực thi. Đây là tập tiêu chí phiên quan sát, không phải toàn bộ danh mục bên dưới hoặc chứng nhận tuân thủ toàn endpoint. LIST pass chỉ xác nhận thành viên bảng; LIST fail không tự chuyển thành NON_COMPLIANT nếu tiêu chuẩn còn ngoại lệ ngoài scope. Phần coverage chưa triển khai được liệt kê trong README của pack, không được tự coi là pass/NA. Không nạp rule → NOT_ASSESSED; rule chưa kiểm chứng → unknown. Chỉ tổng hợp khi profile bắt buộc/khuyến nghị và scope đã được xác định.

| Rule | Đối tượng bằng chứng | Điều kiện đưa vào đánh giá |
| --- | --- | --- |
| NIST-PROTO-13 | Khả năng phiên bản theo profile | Có predicate phiên bản, thời điểm và phạm vi đã review |
| NIST-PROTO-12 | Khả năng phiên bản và metadata tương thích | Không tự giả định lý do áp dụng ngoại lệ |
| NIST-LEGACY | Hỗ trợ legacy đã quan sát | Xác định mức yêu cầu và điều kiện; có thể chuyển thành project policy nghiêm hơn |
| NIST-CIPHER-SESSION | Cipher của từng session | Allowlist ID số theo phiên bản và điều kiện đã review |
| NIST-KEYEX-SESSION | Tham số trao đổi của từng session | Có bảng group/algorithm/strength được kiểm chứng, gồm TLS 1.3 |
| NIST-CERT-PUBLICKEY | Public key của cert | Bảng thuật toán, curve và ngưỡng đã review |
| NIST-CERT-SIGNATURE | Chữ ký chứng chỉ | Xét cả thuật toán và tham số; không chỉ tên hash |

Bảng trên là danh mục công việc, không phải rule pack đã xác nhận. Không tự lấp các predicate còn thiếu bằng phỏng đoán. Rule chưa được review trả unknown với `rule_definition_unverified`, và không được âm thầm loại khỏi độ bao phủ.

**Applicability NIST §3.1 — hợp đồng cho các rule endpoint dự kiến:**

- Metadata bắt buộc: `application_scope` (`government_only`, `citizen_business_facing` hoặc unknown), thời điểm observation, profile đối chiếu và evidence xác nhận nhu cầu tương thích. Không suy loại ứng dụng hoặc nghĩa vụ áp dụng NIST từ đuôi tên miền.
- Từ 01/01/2024, hỗ trợ TLS 1.3 là yêu cầu cho cả hai loại ứng dụng trong phạm vi tài liệu. Quan sát TLS 1.2 không chứng minh TLS 1.3 không được hỗ trợ; probe không kết luận được giữ unknown.
- TLS 1.2 có thể được tắt trên server hỗ trợ TLS 1.3 khi đã xác nhận không cần TLS 1.2 để tương thích. Với `NIST-PROTO-12`, ngoại lệ có evidence hợp lệ làm yêu cầu hỗ trợ TLS 1.2 không áp dụng; không biến thành pass hỗ trợ TLS 1.2. Nếu không quan sát TLS 1.2 và chưa xác định ngoại lệ, giữ unknown, không tự fail hoặc NA. Đây không phải miễn trừ TLS 1.3.
- Government-only: TLS 1.0/SSL 2.0/SSL 3.0 là SHALL NOT; TLS 1.1 là SHOULD NOT, không tự nâng thành cùng mức bắt buộc.
- Citizen/business-facing: TLS 1.0/1.1 bị khuyến cáo tránh nhưng có thể cho phép khi cần tương thích, theo §3.1 và Appendix F; SSL 2.0/3.0 vẫn bị cấm. Context tương thích thiếu → unknown cho kết luận ngoại lệ; không xóa observation legacy đã thành công.
- Appendix C/D là ngoại lệ cipher/PSK/RSA transport, tách khỏi ngoại lệ protocol ở §3.1/Appendix F. Không dùng LIST fail để kết luận ngoại lệ không hợp lệ.
- Fixture nghiệm thu khi triển khai endpoint rules phải gồm hai loại ứng dụng, mốc 2024, TLS 1.3 có/không/chưa rõ, nhu cầu tương thích true/false/unknown, ngoại lệ có/thiếu evidence và TLS 1.1 SHOULD NOT khác TLS 1.0 SHALL NOT. Các rule này chưa nằm trong 16 rule session hiện có.

Rule record phải có: source URL, edition, section, page label nếu cần, document hash, trích ý ngắn, requirement level, applicability predicate, claim scope, evidence requirements, pass/fail/unknown/NA predicates, reviewer record và phiên bản.

Không kết luận endpoint tuân thủ cấu hình từ một session hợp lệ. Ngoại lệ vận hành không quan sát được phải có metadata do người vận hành cung cấp hoặc giữ applicability unknown. SHA-256 của tệp chỉ kiểm tra toàn vẹn, không chứng nhận cách diễn giải.

**Điều kiện nghiệm thu rule pack (áp dụng cả NIST và BSI):** chốt danh sách rule và edition; mỗi rule có nguồn đã review, điều kiện áp dụng, evidence bắt buộc, predicate bao phủ mọi input hợp lệ, cách tổng hợp attempt và fixture có expected status/reason. Các nhánh pass/fail/unknown/NA phải có fixture khi có thể xảy ra; nhánh không áp dụng phải giải thích. Chạy toàn bộ fixture trước kích hoạt và lưu phiên bản pack/hash trong assessment. Rule chưa hoàn thiện vẫn được công bố trong coverage với unknown; không nghiệm thu chức năng đối chiếu chỉ vì engine chạy được. Collector được nghiệm thu độc lập.

### 7.3. BSI

Đã tải và kiểm tra bản BSI TR-02102-2 edition 2026-01; snapshot và SHA-256 nằm trong standards/. Tập 11 tiêu chí phiên đã được định nghĩa và kiểm tra offline; xem standards/README.md để biết giới hạn. Các rule ngoài tập này vẫn chờ triển khai/review. Không dùng các tên mục chung chung thay tham chiếu thực.

- Lưu trạng thái nguồn: unverified / retrieved / reviewed.
- Tài liệu đã tải chưa đồng nghĩa rule đã review.
- Rule dự thảo trả unknown, reason `source_document_unverified` hoặc `rule_definition_unverified`.
- Không lưu sẵn danh sách curve hoặc các câu “BSI bắt buộc” như dữ kiện đã kiểm chứng.
- Không bắt buộc máy chạy engine phải truy cập Internet hoặc giữ PDF tại mỗi lần đánh giá; dùng rule pack đã review cùng provenance và hash.

Lỗi truy cập nguồn của một công cụ tại một thời điểm không chứng minh tài liệu không thể truy cập ở mọi nơi.

### 7.4. Chính sách đề tài

- POLICY-HSTS-1Y: theo mục 6.
- POLICY-ALPN-H2: thương lượng h2 được quan sát dưới profile; không gọi là kiểm chứng hoạt động HTTP/2.
- POLICY-LEGACY-ACCEPTANCE: fail khi quan sát handshake TLS 1.0/1.1 thành công; không có thành công chỉ là không quan sát thấy trong tập probe, không tự pass yêu cầu “đã tắt”.

Chính sách nghiêm hơn tiêu chuẩn phải ghi rõ là lựa chọn của đề tài.

## 8. Tổng hợp: không đánh đồng thiếu bằng chứng với an toàn

### 8.1. Phạm vi

Tách ba cột NIST, BSI và Project Policy. Tách summary session khỏi capability. Một session đạt không thay thế đánh giá toàn bộ endpoint.

Capability report luôn có `supported_observed`, `rejected_under_probe_profile`, `unknown`, số probe và coverage. Có thể báo cáo tỷ lệ “không quan sát thấy hỗ trợ legacy”, không đổi tên thành “đã loại bỏ legacy”.

### 8.2. Thuật toán cho một bộ rule, một claim scope

Đánh giá từ trên xuống và dừng ở nhánh đầu tiên khớp:

1. Không có rule trong scope, hoặc mọi rule đã xác định là NA → NOT_ASSESSED.
2. Có fail của rule bắt buộc đang áp dụng → NON_COMPLIANT.
3. Còn unknown bắt buộc hoặc applicability chưa xác định → INDETERMINATE. Không loại rule chưa rõ applicability khỏi tập xét ở bước 1.
4. Đủ evidence bắt buộc, có fail khuyến nghị → TRANSITIONAL; vẫn báo số unknown khuyến nghị nếu có.
5. Không có fail nhưng còn unknown khuyến nghị → CORE_PASS_RECOMMENDATIONS_UNKNOWN.
6. Tập rule áp dụng không rỗng và mọi rule trong tập đều pass → COMPLIANT.

Fixture nghiệm thu: tập rỗng → NOT_ASSESSED; tất cả NA → NOT_ASSESSED; một rule bắt buộc unknown → INDETERMINATE; applicability chưa rõ → INDETERMINATE; bắt buộc fail cùng unknown khác → NON_COMPLIANT; bắt buộc pass + khuyến nghị fail → TRANSITIONAL; bắt buộc pass + khuyến nghị unknown → CORE_PASS_RECOMMENDATIONS_UNKNOWN; tập áp dụng không rỗng toàn pass → COMPLIANT.

NA không tính vào mẫu số rule. Rule bắt buộc chưa kiểm chứng nguồn vẫn làm kết quả thiếu độ bao phủ, không tự biến thành NA.

COMPLIANT chỉ có nghĩa “đạt các tiêu chí được kiểm tra trong scope X, rule pack Y”. Nếu legacy absence là yêu cầu bắt buộc nhưng chưa chứng minh được, INDETERMINATE là kết quả đúng; không nới logic để tạo pass.

**Hợp đồng hiển thị và xuất báo cáo (bắt buộc trước tích hợp UI/API):**

- Mỗi kết quả/summary phải đi kèm `pack_id`, `pack_version`, pack hash, source edition/hash, `claim_scope`, profile ID, observation/run ID và thời điểm. Giữ nguyên dữ liệu provenance khi xuất JSON/CSV/PDF.
- Coverage công bố danh sách rule đã đánh giá, rule chưa triển khai, số pass/fail/unknown/NA; scope endpoint đã chọn và probe đã hoàn thành khi có tổng hợp. Không tính phần chưa triển khai như pass/NA; không báo phần trăm tuân thủ toàn tiêu chuẩn dựa vào 16 rule hiện có.
- UI phải hiển thị tên pack, phiên bản và phạm vi cạnh trạng thái, kèm coverage và phần chưa đánh giá trong cùng khối kết quả; không giấu toàn bộ giới hạn trong tooltip hoặc trang trợ giúp. Nhãn đề xuất: “Đạt các tiêu chí đã đánh giá — [pack/version], [scope]”. Không dùng nhãn đơn độc “Đạt NIST/BSI”.
- Thiếu metadata cần thiết thì không hiển thị huy hiệu COMPLIANT. Giữ kết quả từng rule, nêu thiếu metadata; không đổi giá trị rule để làm đẹp summary.
- Evaluator hiện chỉ xuất kết quả từng session với scope/version và coverage giới hạn, chưa thực thi hợp đồng báo cáo tổng hợp này. Nghiệm thu UI/API sau này phải có trường hợp thiếu metadata, LIST pass nhưng EtM unknown, và tập rule chưa triển khai.

### 8.3. Domain nhiều endpoint

- Endpoint set là tập đã chọn tại thời điểm DNS, không đại diện mọi PoP toàn cầu.
- Có fail bắt buộc xác nhận ở một endpoint: domain NON_COMPLIANT trong scope đó.
- Không fail nhưng thiếu endpoint bắt buộc, DNS lỗi hoặc probe cần thiết chưa hoàn thành: INDETERMINATE.
- Tổng hợp các endpoint còn lại bằng cùng thứ tự ưu tiên ở trên.
- Nếu chỉ chọn một phần IP, ghi `coverage_scope=sampled_endpoints`; không gọi là toàn bộ domain.
- Không coi domain không có endpoint đo được là tập rỗng đạt chuẩn.

## 9. Raw, schema và replay

Mọi run mới ở `runs/<run_id>/`; không ghi đè dữ liệu lịch sử. Collector và evaluator có artifact riêng:

```text
manifest.json
input.txt
dns.jsonl
schedule.jsonl
raw/
normalized.jsonl
results.csv
statistics.json
assessments/<assessment_id>/
```

Manifest lưu: run ID, thời gian UTC, vantage point, input hash, code commit và dirty-state fingerprint, tool/build/library versions, OS/runtime, timeout/retry/concurrency/rate limits, profile hashes, schema/parser/serializer versions, trust snapshot và enrichment snapshot hashes, danh mục artifact và checksum.

**Nén raw artifacts:** MVP hỗ trợ gzip bằng thư viện chuẩn, không thêm zstd. Sau khi đóng tệp raw, nén sang tệp tạm rồi kiểm tra giải nén khôi phục đúng nội dung trước khi thay bằng artifact `.gz`; chỉ xóa bản raw chưa nén sau khi kiểm tra thành công. Nếu nén/kiểm tra thất bại, giữ bản gốc và không chốt run completed. Không nén lại hoặc thay đổi artifact của run đã completed.

Replay đọc tuần tự raw chưa nén và raw gzip, gồm `.jsonl`/`.jsonl.gz`, không cần giải nén toàn bộ ra ổ đĩa. Giữ `normalized.jsonl` không nén trong MVP. Manifest ghi đường dẫn, kiểu nén (`none`/`gzip`), kích thước và SHA-256 của bytes tệp thực tế được lưu. Kiểm tra toàn vẹn nén và schema trước khi dùng; gzip lỗi hoặc bị cắt không được bỏ qua âm thầm.

Không hash manifest chứa chính hash của nó theo vòng lặp. Tạo artifact index trước khi chốt manifest. Raw phải chứa metadata cần tái lập, không chỉ stdout/stderr: timestamps, attempt order, kết quả DNS, profile, chain, response headers và lỗi có cấu trúc.

**Vòng đời run:** `running | completed | failed | cancelled`. Tạo manifest running trước khi ghi observation. Chỉ chuyển completed sau khi mọi đầu vào/probe đã lên lịch có kết quả hoặc lý do không chạy, artifact đã đóng, schema được kiểm tra và checksum đã chốt. Completed nghĩa là pipeline hoàn tất, không có nghĩa mọi phép đo thành công.

Ghi manifest cuối qua tệp tạm cùng thư mục rồi thay thế nguyên tử; manifest completed là dấu hoàn tất duy nhất. Ingestion chỉ nhận run completed có checksum/schema hợp lệ; nhập lại cùng artifact phải idempotent. Run failed/cancelled chỉ dùng kiểm tra dữ liệu một phần và không nhập vào báo cáo chính. Crash có thể để lại running: không tự coi là completed, không tự ghi đè hoặc tiếp tục run đó; MVP tạo run ID mới khi chạy lại. Chế độ xem raw một phần phải ghi rõ incomplete, không dùng mẫu số như một run hoàn tất.

Fixture nghiệm thu: ngắt khi đang ghi JSONL hoặc trước khi chốt manifest → ingestion từ chối; artifact bị sửa sau completed → checksum thất bại; một probe timeout được ghi đầy đủ vẫn cho phép pipeline completed, với finding unknown. Hoàn tất manifest rồi nhập lặp không nhân đôi observation.

Schema đích phải được thiết kế trước collector chính và có version. Không giả định schema trong archive tương thích. Duy trì adapter và fixture migration nếu cần.

Schema phải liên kết từng attempt với logical_measurement_id, attempt_id và attempt_index theo mục 3.3; kiểm tra endpoint/profile nhất quán và chuỗi retry hợp lệ. Raw giữ toàn bộ attempts; normalized giữ liên kết evidence, kết quả phép đo logic và bộ đếm attempt lỗi. Không coi retry là mẫu nghiên cứu độc lập.

Replay chuẩn hóa chỉ dùng raw và metadata đã lưu; không mạng, không DNS, không AIA, không ASN/GeoIP online. Thời gian dùng cho xác minh chứng chỉ là observed_at của session. Giữ thứ tự record/probe ổn định, encoding UTF-8, LF, JSON key ordering, CSV quoting/null/float formats xác định.

Cam kết giống từng byte áp dụng cho nội dung không nén của artifact được replay với cùng raw, snapshot và phiên bản code/runtime đã khóa. Không yêu cầu bytes của hai tệp gzip được tạo lại phải giống nhau; checksum manifest vẫn kiểm tra bytes của chính tệp đã lưu. Thay parser, rule hoặc trust snapshot tạo phiên bản kết quả mới; không gọi là replay byte-identical. Tách replay collector khỏi reassessment tiêu chuẩn.

Nghiệm thu nén: cùng raw ở dạng thường và gzip phải tạo normalized.jsonl giống từng byte; gzip hỏng phải báo lỗi; lỗi nén không làm mất bản gốc hoặc tạo run completed. Đo dung lượng và thời gian trên pilot, không mặc định nén luôn tăng tốc toàn pipeline.

## 10. Thống kê và hạ tầng

- Không hardcode 6456 hoặc số mẫu lịch sử làm kích thước run mới. Lấy từ input đã chuẩn hóa và manifest.
- Mỗi chỉ tiêu, mỗi đơn vị phân tích có bộ đếm riêng: `N_eligible = N_yes + N_no + N_unknown`.
- N_no cần predicate xác nhận âm phù hợp với claim. Từ chối dưới profile là âm đối với claim “handshake thành công dưới profile này”, không tự là âm cho “server hỗ trợ giao thức”.
- Báo cáo `N_yes/N_eligible`, `N_yes/(N_yes+N_no)` khi mẫu số khác 0, và `N_unknown/N_eligible`. Tách NA và đối tượng ngoài phạm vi.
- Khi không có N_no đáng tin cậy cho capability, báo cáo supported/rejected/unknown trực tiếp, không tạo tỷ lệ “đã tắt”.
- Với chỉ tiêu nhị phân thật sự và unknown, có thể báo cáo khoảng tỷ lệ mô tả từ N_yes/N_eligible đến (N_yes+N_unknown)/N_eligible. Đây không phải confidence interval.
- MVP mặc định chỉ báo tỷ lệ mô tả và coverage của tập mẫu, không xuất CI. Chỉ thêm Wilson hoặc CI khác khi phương pháp lấy mẫu/mô hình suy luận, đơn vị phân tích, population mục tiêu và giả định được ghi rõ, kiểm chứng. CI không chữa selection bias hoặc missing-not-at-random; domain nhiều endpoint, retry và chung CDN không mặc định là quan sát độc lập. Không dùng CI của mẫu Tranco để tự tuyên bố đại diện toàn bộ `.vn`.
- Nêu population, sampling frame, ngày/list ID, tiêu chí lọc, số trùng bị loại, cửa sổ quét và vantage point. Không suy rộng mẫu Tranco thành toàn bộ `.vn`.
- Phân biệt edge_provider, observed_ip_asn, geo_country_estimate. Lưu nguồn/ngày/hash cơ sở dữ liệu và mức chắc chắn. Header là hint có thể giả mạo; thiếu hint không chứng minh không dùng CDN. Vị trí IP không chứng minh vị trí origin.

## 11. Kiểm chuẩn và vận hành

Fixture raw kiểm tra parser, rule và replay. TLS server cục bộ kiểm tra collector thực tế; hai lớp không thay thế nhau.

Ma trận tối thiểu:

- TLS 1.3-only và TLS 1.2-only; legacy nếu client/server lab hỗ trợ.
- Server có nhiều certificate/SNI và chứng chỉ hết hạn/sai tên/chain thiếu.
- Client thiếu cipher hoặc phiên bản; server alert khác nhau; timeout, reset và HTTP timeout sau TLS thành công.
- HSTS thiếu, hợp lệ ngắn/dài, max-age=0, trùng/lỗi cú pháp; HTTPS trust unknown/invalid.
- HTTP header probe: request bytes cố định, selected ALPN null/h1/bất hợp lệ, 103 rồi 200, 101 ngoài dự kiến, header bị chia qua nhiều lần đọc, vượt giới hạn và reset trước/sau khi hoàn tất header; không suy ra thiếu HSTS từ dữ liệu dở dang.
- ALPN h2-only, h1-only, không ALPN; IPv4/IPv6 và nhiều IP.
- Domain không phân giải được; rule NA; rule chưa review; tập rule rỗng; nhiều endpoint fail/unknown khác nhau.
- Replay không phát sinh mạng, lặp lại cho artifact bytes giống nhau trong môi trường khóa; thay thời gian máy không đổi kết quả.
- Retry: timeout → response đầy đủ đạt policy → logical pass, attempt lỗi = 1; timeout → response đầy đủ fail → logical fail; response đầy đủ nhưng trust unknown → logical unknown và không retry; tất cả chưa chạy → unknown, không retry. Đổi thứ tự xử lý evidence không đổi kết quả; success + alert vẫn supported_observed; nhiều response hoàn chỉnh trong cùng logical measurement phải bị phát hiện là chuỗi không hợp lệ.
- Coverage: IPv6-only với/không có khả năng IPv6 tại vantage point; dual-stack một họ chưa đo; DNS trả các IP theo thứ tự khác nhau; hết budget không làm IP chưa đo biến mất khỏi mẫu số.

BadSSL là đối soát phụ, không phải ground truth bất biến. Ghi endpoint/cổng/thời điểm thực tế, không giả định cấu hình ngoài mạng luôn giữ nguyên.

Đặt concurrency, rate limit toàn cục và mỗi domain/IP, retries hữu hạn, tổng budget, backoff và hủy job. Công bố phương pháp đo và đầu mối liên hệ nếu triển khai nghiên cứu diện rộng. On-demand dùng job bất đồng bộ; không cam kết hoàn tất toàn bộ trong 2–3 giây.

Trước live run, ghi phạm vi được người phụ trách phê duyệt, danh sách loại trừ và kênh tiếp nhận opt-out. Kiểm tra danh sách loại trừ trước mỗi kết nối, kể cả retry; yêu cầu opt-out mới ngăn các kết nối tiếp theo. Ghi lý do không đo để giữ coverage. Dừng job khi người vận hành yêu cầu, có phản ánh sự cố liên quan hoặc phát hiện kết nối ra ngoài phạm vi. Rate limit được chọn qua pilot và lưu trong manifest. Đầu mối liên hệ được công bố ở trang mô tả nghiên cứu; nếu thêm User-Agent/contact vào request, phải tạo profile version và fixture mới. Các biện pháp này không thay thế việc xác định điều kiện pháp lý cho phạm vi triển khai thực tế.

**Cấu hình vận hành:** MVP dùng một file JSON được chọn qua `--config <path>`; chưa cần ENV override. Thứ tự áp dụng: mặc định đã công bố → giá trị trong file. File gồm timeout DNS/connect/TLS/HTTP, deadline tổng job, concurrency, rate limit toàn cục và mỗi domain/IP, giới hạn retry/backoff, cùng giới hạn header bytes và số block 1xx ở mục 5.2. Các giá trị 5 giây, 65536 byte, 16 block và tối đa một retry là mặc định có thể thay qua config, không rải hằng số trong các probe.

Kiểm tra config trước khi tạo run hoặc kết nối mạng: từ chối khóa lạ, sai kiểu, giá trị không hữu hạn; concurrency/header limits phải là số nguyên dương, retry là số nguyên không âm, timeout/deadline/rate limit phải dương và backoff không âm. Truyền một cấu hình đã hợp nhất cho mọi worker/probe; không đọc lại file giữa run. Timeout từng bước bị chặn bởi thời gian còn lại của deadline tổng. Lưu toàn bộ cấu hình hiệu lực sau khi áp dụng mặc định trong manifest; replay dùng snapshot này, không dùng config hiện tại.

Nghiệm thu config: đổi HTTP timeout qua file phải tác động đến probe và được ghi đúng vào manifest; config lỗi bị từ chối trước khi đo; deadline tổng vẫn kết thúc job dù timeout riêng lớn hơn; sửa file config sau khi run bắt đầu không đổi run đó hoặc kết quả replay.

## 12. Kế hoạch triển khai và tiêu chí nghiệm thu

1. **Inventory/doctor**: đọc mã, dữ liệu và archive hiện hữu; ghi phần tái sử dụng. Doctor phân biệt ProjectDiscovery httpx với thư viện Python cùng tên và kiểm tra tính năng client thực tế. Chỉ sửa lỗi có bằng chứng.
   Doctor cũng ghi khả năng IPv6 và việc TLS engine có expose stapled OCSP response hay không. Chưa yêu cầu thay engine hoặc triển khai OCSP trong MVP. Nếu không thu được do engine, biểu diễn `status=unknown`, `reason=not_measured_due_to_client_capability`, không ghi absent. Chỉ chốt bổ sung thu staple sau khi kiểm chứng khả năng engine; nếu thêm, profile phải ghi status_request và lưu raw response, không đồng nhất có staple với chứng chỉ chưa bị thu hồi.
2. **Schema/profile contracts**: schema observation, domain error, endpoint và profile; fixture đủ pass/fail/unknown/NA; versioning rõ.
3. **DNS/IP pinning**: kiểm chứng đích TCP, SNI, Host trong lab; bộ lọc production và allowlist lab riêng.
4. **Collector**: probe độc lập, thời gian và lỗi có cấu trúc, giới hạn tài nguyên; không suy luận compliance.
5. **Normalizer/replay**: raw đủ tự chứa, artifact index và replay offline xác định.
6. **Rule pack**: đạt điều kiện nghiệm thu ở mục 7.2 trước kích hoạt; BSI chưa xác minh tiếp tục hiển thị chưa đánh giá.
7. **Aggregator/statistics**: kiểm tra bảng quyết định và các trường hợp thiếu dữ liệu; báo cáo mẫu số theo từng chỉ tiêu.
8. **Ingestion/jobs/UI**: kiểm tra completed/checksum/schema và chuỗi retry theo mục 9, idempotency theo run/logical_measurement_id/attempt_id, dữ liệu có provenance; worker gọi collector dùng chung.
9. **Pilot**: chỉ chạy live trong phạm vi người dùng chỉ định; đánh giá lỗi đo trước batch lớn. Không tuyên bố runtime Docker đã đạt nếu chưa chạy kiểm chứng.

Phần collector không cần chờ rule BSI hoàn thiện. Chấm điểm tiêu chuẩn chưa đủ nguồn không được ngăn thu thập evidence trung lập.

## 13. Master prompt dùng cho phiên triển khai sau

```text
Làm việc theo DESIGN_SPEC.md phiên bản 1.5 trong tls-vn-assessment.
Trước tiên đọc AGENTS.md có hiệu lực, git status, README và mã hiện hữu.
Inventory để tái sử dụng, không mặc định xây lại hoặc sửa các lỗi chưa xác nhận.
Chỉ triển khai task tôi chỉ định; nếu chưa chỉ định, dừng sau inventory và đề xuất điểm bắt đầu.
Không ghi đè data/ hoặc run lịch sử. Không chạy live scan khi chưa có phạm vi được chỉ định.
Collector giữ observation độc lập với compliance; không suy ra server disabled từ lỗi chung.
Tuân thủ IP pinning, SNI/Host, profile chính xác, provenance và replay offline.
Không tự tạo tham chiếu NIST/BSI. Rule chưa review giữ unknown, có reason rõ.
Triển khai từng phần có kiểm thử đúng rủi ro; kiểm thử collector qua lab và parser/rule qua fixtures.
Báo cáo phần đã sửa, kiểm tra đã chạy, giới hạn chưa xác minh và bước tiếp theo.
Không nhận đạt toàn bộ tiêu chuẩn, tương đương SSL Labs hoặc đại diện toàn bộ tên miền .vn.
```

## 14. Ghi chú về workspace tại thời điểm soạn

Đã thấy `runs/archive-check/history/inventory.json` và `runs/archive-check/schemas/endpoint-1.0.schema.json` khi liệt kê tệp. Chưa đọc nội dung hai tệp trong lần soạn này, nên không coi đó là bằng chứng đã xác nhận nguồn BSI hoặc schema phù hợp.

README có số mẫu và tỷ lệ lịch sử; tài liệu này không tái xác minh các số đó. Không dùng chúng làm kết quả mới hoặc cơ sở khẳng định đã loại bỏ TLS cũ.

## 15. Kiểm chứng evidence adapter trước tích hợp

Xem [standards/ADAPTER_EVIDENCE.md](../standards/ADAPTER_EVIDENCE.md) cho kiểm tra mã nguồn/dữ liệu ngày 29/10/2026. Chưa nghiệm thu collector live cho các field EtM, EMS, truncated_hmac, compression. Thiếu field phải giữ unknown; dữ liệu dictionary theo domain không được tự coi là observation session đủ provenance.
