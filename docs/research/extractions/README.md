# Bản trích xuất quy tắc

Thư mục này trong bản gốc chứa bốn bản trích xuất độc lập của Claude, Codex, Antigravity và
OpenCode, mỗi mục kèm câu trích nguyên văn từ NIST SP 800-52r2 và BSI TR-02102-2.

Bản công khai chỉ giữ [prompt](PROMPT.md) và [bảng so sánh](comparison.md). Gộp lại, các bản thô
chứa hơn một trăm đoạn trích tài liệu BSI, mà tài liệu này không có giấy phép phát hành lại.
Muốn kiểm chứng, đọc PDF gốc (tải bằng `python -m standards.fetch_sources`) và đối chiếu số mục,
số trang ghi trong `standards/*.json`. Bản thô có thể xin tác giả qua Issue.
