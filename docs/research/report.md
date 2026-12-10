# Báo cáo nghiên cứu: xây luật đánh giá TLS máy chủ từ NIST SP 800-52r2 và BSI TR-02102-2

Bản 0.1, 03/12/2026. Hình thức: scoping review (người dùng chọn 03/12/2026). ARS không có
chế độ riêng cho scoping review, nên quy trình và bảng kiểm PRISMA-ScR do tác giả giữ.

## 1. Câu hỏi

Hai tài liệu NIST SP 800-52 Rev.2 (08/2019) và BSI TR-02102-2 (2026-01) đặt ra những yêu
cầu nào cho cấu hình máy chủ TLS và chứng thư máy chủ, yêu cầu nào một máy quét bên
ngoài quyết định được, và bộ luật hiện có của dự án phủ được bao nhiêu?

## 2. Phương pháp

1. Ghim nguồn bằng SHA-256 ([README](README.md)).
2. Trích độc lập, mù (không xem bản khác, không xem luật cũ, không dùng trí nhớ) bởi 4
   agent theo cùng [prompt](extractions/PROMPT.md); đầu ra JSONL có mục, trang, câu trích
   ≤ 30 từ, mức ràng buộc, đối tượng, hạn, khả năng quan sát.
3. Gom theo mục (`compare.py`), đối chiếu khác biệt bằng câu trích trong văn bản gốc.
4. Lập [ma trận yêu cầu](requirements-matrix.md) (M01–M53).
5. So với 16 luật cũ và 6 luật backend v0.2 ([rule-audit](rule-audit.md)).
6. Dựng [rule pack nháp 1.1.0](rulepack-draft/README.md) và kiểm bằng evaluator gốc.

## 3. Kết quả chính

- Độ đồng thuận giữa 4 bản trích cao: phần lớn mục được 3–4 agent trích, không có bất
  đồng thực chất về mức SHALL/SHOULD cho cùng một câu.
- Đối soát tìm được hai yêu cầu mà bản của Claude bỏ sót: NIST §2.1 (bảo mật và toàn vẹn,
  tức không NULL) và §1.2.1 (cho phép lệch khi chấp nhận rủi ro).
- Giá trị trong 16 luật cũ (mã IANA, hạn, ngưỡng) đúng nguồn. Vấn đề nằm ở cách diễn giải:
  chưa ghi mức gốc và đối tượng; luật bảng BSI báo `fail` cho cơ chế không liệt kê, trái
  với BSI §1; chỉ xét phiên đã đàm phán nên không kiểm được "không chấp nhận X".
- Backend v0.2 còn ghi BSI bản 2025-01.
- 36 luật mới được đề xuất; 113 fixture cũ cho kết quả không đổi, trừ các ca BSI ngoài bảng.
- Người dùng duyệt ba điểm (03/12/2026): giá trị ngoài bảng BSI là `not_listed`; Bảng 3-1
  của NIST là mức nên có; brainpool chỉ là thông tin.

## 4. Giới hạn

- Mọi bước do AI thực hiện; chưa có chuyên gia duyệt độc lập. Phần cần duyệt đánh dấu
  `[CẦN DUYỆT]`.
- Không xác minh được model Codex thực sự đã chạy (bridge không in tên model).
- TR-02102-1, TR-02103, SP 800-57, SP 800-131A không có trong bộ nguồn, nên các ngưỡng
  dẫn sang đó (vd. quy đổi 112 bit sang kích thước khóa EC) không được dựng thành luật.
- NIST nhắm cơ quan liên bang Mỹ, BSI là khuyến nghị của Đức; với tên miền `.vn` kết quả
  chỉ được nói là "đạt / không đạt / chưa xác định theo tiêu chí [mã luật, phiên bản pack]".

## 5. Việc tiếp theo của scoping review

Chưa làm: tìm và sàng lọc tài liệu thứ cấp (nghiên cứu đo cấu hình TLS diện rộng, công cụ
đánh giá, hướng dẫn quốc gia khác) để đặt bộ luật trong bối cảnh. Cần chốt trước: cơ sở dữ
liệu tìm kiếm, chuỗi tìm, tiêu chí chọn, và ghi lại theo PRISMA-ScR.
