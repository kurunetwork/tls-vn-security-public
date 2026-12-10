"""Bản tham chiếu cho thay đổi đề xuất của evaluate.py (quyết định 1, 03/12/2026).

Gọi evaluate() gốc rồi đổi đúng một kết quả: với luật có `unlisted_result`, giá trị
không có trong bảng nhận trạng thái `not_listed` ("không có trong danh sách khuyến
nghị") thay cho `fail`. Lý do `not_in_cited_table` giữ nguyên. Các trường hợp khác,
kể cả giá trị có trong bảng mà hết hạn (`recommendation_expired`), không đổi.
"""


def evaluate_draft(ref_evaluate, pack, rule_id, observation):
    got = ref_evaluate(pack, rule_id, observation)
    rule = next(r for r in pack["rules"] if r["id"] == rule_id)
    if rule.get("unlisted_result") and got["status"] == "fail" and got["reason"] == "not_in_cited_table":
        got = {**got, "status": rule["unlisted_result"]}
    return got
