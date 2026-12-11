import json
from pathlib import Path

import pytest

from dashboard.labels import (
    GLOSSARY,
    RULE_ADVICE,
    RULE_LABELS,
    STANDARD_LABELS,
    SUMMARY_STATUS_LABELS,
    SUMMARY_STATUS_MEANINGS,
)
from dashboard.view import (
    MISSING,
    assessment_ip,
    baseline_date_text,
    baseline_percentile_caption,
    certificate_summary,
    collect_import_targets,
    diff_evaluations,
    filter_glossary,
    finding_row,
    format_conditions,
    format_evidence_value,
    format_int,
    format_local_date,
    format_local_time,
    format_probe,
    format_risk_score,
    format_rule_source,
    format_value,
    group_findings,
    job_event_row,
    job_list_row,
    job_selector_label,
    job_status_label,
    job_status_text,
    overview_row,
    parse_scan_lines,
    priority_action_rows,
    recent_job_row,
    risk_level_info,
    risk_level_label,
    saved_domain_row,
    session_summary,
    sorted_findings,
    source_reference,
    standard_label,
)


@pytest.mark.parametrize(("observed", "days", "status"), [
    ("2026-01-01T07:00:00+07:00", "31", "Còn hạn"),
    ("2026-01-02T00:00:00Z", "30", "Còn ≤30 ngày"),
    ("2026-01-01T23:59:59Z", "31", "Còn hạn"),
    ("2026-02-01T00:00:00Z", "0", "Đã hết hạn"),
    ("2026-02-02T00:00:00Z", "-1", "Đã hết hạn"),
    (None, MISSING, MISSING),
])
def test_certificate_summary_uses_time_of_observation(observed, days, status):
    summary = certificate_summary({
        "certificate": {"issuer": r"CN=Issuer,O=CA\, Inc.", "subject": "CN=site.vn,O=Site",
                        "not_after": "2026-02-01T00:00:00Z"},
        "observation_fields": {"certificate_key_algorithm": "ECDSA", "certificate_key_bits": 256,
                               "certificate_curve": "secp256r1"},
    }, observed)
    assert summary["CA"] == "CA, Inc."
    assert summary["Chủ thể / CN"] == "site.vn"
    assert summary["Khóa công khai"] == "ECDSA · 256 bit · secp256r1"
    assert summary["Hết hạn"] != MISSING
    assert summary["Số ngày còn lại tại lúc đo"] == days
    assert summary["Trạng thái tại lúc đo"] == status


def test_certificate_summary_preserves_observed_legacy_ca_and_missing_fields():
    assert set(certificate_summary({}, None).values()) == {MISSING}
    assert certificate_summary({"certificate": {"issuer": "CN=Example CA"}}, None)["CA"] == "Example CA"
    assert certificate_summary({"certificate": {"issuer": "Legacy CA"}}, None)["CA"] == "Legacy CA"
    summary = certificate_summary({"certificate": {"issuer": "N/A", "not_after": "bad date"}}, "2026-01-02T00:00:00Z")
    assert set(summary.values()) == {MISSING}


def test_diff_evaluations_groups_transitions_and_warns_about_comparability():
    transitions = {
        "a": ("fail", "pass"), "b": ("fail", "not_applicable"), "c": ("pass", "fail"),
        "d": ("unknown", "pass"), "e": ("unknown", "fail"),
        "f": ("pass", "unknown"), "g": ("fail", "unknown"),
        "unchanged": ("fail", "fail"), "removed": ("fail", None), "added": (None, "fail"),
    }

    def findings(index):
        return [{"rule_id": rule, "status": statuses[index]}
                for rule, statuses in reversed(transitions.items()) if statuses[index] is not None]

    before = {"findings": findings(0), "mode": "baseline", "endpoint": {"ip": "192.0.2.1"},
              "risk_score": 10, "ruleset_version": "v1"}
    after = {"findings": findings(1), "mode": "live", "endpoint": {"ip": "192.0.2.2"},
             "risk_score": 0, "ruleset_version": "v2"}
    assert diff_evaluations(before, after) == {
        "groups": {"fixed": ["a", "b"], "regressed": ["c"], "newly_measured": ["d", "e"],
                   "no_longer_measured": ["f", "g"]},
        "risk_score_delta": -10,
        "warnings": ["mode", "ip", "ruleset_version"],
    }
    assert diff_evaluations(after, after)["warnings"] == []
    assert diff_evaluations(after, {**after, "risk_score": None})["risk_score_delta"] is None


def test_every_rule_has_a_short_label():
    standards = Path(__file__).resolve().parents[1] / "standards"
    expected = {"project.certificate_trust", "rfc6797.hsts", "project.alpn_observed"}
    for pack in ("nist-2019", "bsi-2026"):
        data = json.loads((standards / f"{pack}.json").read_text(encoding="utf-8"))
        expected.update(rule["id"] for rule in data["rules"])
    assert set(RULE_LABELS) == expected
    assert all(label.strip() and len(label) <= 60 for label in RULE_LABELS.values())


def test_standard_labels_describe_the_observed_requirements():
    status = "CORE_PASS_RECOMMENDATIONS_UNKNOWN"
    assert SUMMARY_STATUS_LABELS[status] == "Còn khuyến nghị thiếu dữ liệu"
    assert SUMMARY_STATUS_MEANINGS[status] == (
        "Không có quy tắc nào không đạt (các yêu cầu bắt buộc áp dụng, nếu có, đều đạt), "
        "nhưng còn khuyến nghị thiếu dữ liệu."
    )
    assert RULE_LABELS["BSI-COMPRESSION-CONDITIONAL"] == "Phiên TLS 1.2 không dùng nén"


def test_sort_findings_by_action_priority():
    findings = [
        {"rule_id": "a", "status": "not_applicable"},
        {"rule_id": "b", "status": "pass"},
        {"rule_id": "c", "status": "unknown"},
        {"rule_id": "d", "status": "fail", "rule_source": {"requirement_level": "recommendation"}},
        {"rule_id": "e", "status": "fail", "rule_source": {"requirement_level": "criterion"}},
        {"rule_id": "f", "status": "fail"},
        {"rule_id": "g", "status": "not_listed"},
    ]
    assert [item["rule_id"] for item in sorted_findings(findings)] == ["e", "d", "f", "c", "b", "g", "a"]


def test_group_findings_by_standard_ignores_pack_version():
    nist = {"rule_id": "NIST-NO-SSL", "rule_source": {"pack": "nist-2019@1.0.0"}}
    bsi = {"rule_id": "BSI-NO-SSL", "rule_source": {"pack": "bsi-2026@1.0.0"}}
    nist_other_version = {"rule_id": "NIST-NO-3DES", "rule_source": {"pack": "nist-2019@1.1.0"}}
    hsts = {"rule_id": "rfc6797.hsts", "rule_source": {"document": "RFC 6797"}}
    assert group_findings([nist, bsi, nist_other_version, hsts]) == {
        "nist-2019": [nist, nist_other_version], "bsi-2026": [bsi], "project": [hsts],
    }


@pytest.mark.parametrize(("rule_id", "source", "standard"), [
    ("bsi.disable_tlsv1", None, "bsi-2026"),
    ("nist.tls13", {}, "nist-2019"),
    ("historic.tls13", {"document": "NIST SP 800-52"}, "nist-2019"),
    ("historic.disable_tlsv1", {"pack": None, "document": "BSI TR-02102-2"}, "bsi-2026"),
])
def test_legacy_findings_use_standard_and_rule_id(rule_id, source, standard):
    finding = {"rule_id": rule_id, "rule_source": source, "status": "pass"}
    assert group_findings([finding]) == {standard: [finding]}
    row = finding_row(finding)
    assert row["Tiêu chuẩn"] == STANDARD_LABELS[standard]
    assert row["Quy tắc"] == rule_id


def test_overview_row_uses_summary_labels_and_preserves_zero_risk():
    row = overview_row({
        "domain": "example.vn",
        "mode": "baseline",
        "observed_at": "2026-12-04T09:10:11+07:00",
        "risk_score": 0,
        "coverage": {"ratio": 0.623, "standards": {
            "nist-2019": {"status": "NON_COMPLIANT"},
            "bsi-2026": {"status": "INDETERMINATE"},
        }},
    })
    assert row == {
        "Tên miền": "example.vn",
        "Chế độ": "Baseline (dữ liệu lịch sử)",
        "Thời điểm đo": "04/12/2026 09:10:11",
        "Điểm rủi ro": 0,
        "Mức rủi ro": "Rất thấp",
        "Độ đầy đủ": "62%",
        "NIST SP 800-52r2": "Không đạt yêu cầu bắt buộc",
        "BSI TR-02102-2": "Chưa kết luận được",
    }
    assert overview_row({"domain": "example.vn", "coverage": {"ratio": 0}})["Độ đầy đủ"] == "0%"
    assert overview_row({"domain": "example.vn", "risk_score": 155.0})["Mức rủi ro"] == "Rất cao"
    none_row = overview_row({"domain": "example.vn", "risk_score": None})
    assert none_row["Điểm rủi ro"] is None
    assert none_row["Mức rủi ro"] == "Chưa có điểm"


@pytest.mark.parametrize(("score", "expected_label", "expected_tone"), [
    (None, "Chưa có điểm", "not_applicable"),
    (float("nan"), "Chưa có điểm", "not_applicable"),
    (0, "Rất thấp", "pass"),
    (1, "Thấp", "pass"),
    (19, "Thấp", "pass"),
    (20, "Trung bình", "unknown"),
    (39, "Trung bình", "unknown"),
    (40, "Trung bình cao", "unknown"),
    (59, "Trung bình cao", "unknown"),
    (60, "Cao", "fail"),
    (79, "Cao", "fail"),
    (80, "Rất cao", "fail"),
    (155.0, "Rất cao", "fail"),
])
def test_risk_level_bins_and_formatting(score, expected_label, expected_tone):
    assert risk_level_info(score) == (expected_label, expected_tone)
    assert risk_level_label(score) == expected_label


def test_vietnamese_number_and_risk_score_formatting():
    assert format_int(0) == "0"
    assert format_int(6602) == "6.602"
    assert format_int(212535) == "212.535"
    assert format_int(None) == "Chưa có dữ liệu"
    assert format_risk_score(None) == "—"
    assert format_risk_score(float("nan")) == "—"
    assert format_risk_score(0) == "0"
    assert format_risk_score(50.0) == "50"
    assert format_risk_score(155.0) == "155"
    assert format_risk_score(39.5) == "39,5"


def test_overview_row_defaults_null_mode_and_status():
    row = overview_row({"domain": "example.vn", "mode": None, "coverage": {"standards": {
        "nist-2019": {"status": None}, "bsi-2026": None,
    }}})
    assert row["Chế độ"] == "LIVE (đo trực tiếp)"
    assert row[STANDARD_LABELS["nist-2019"]] == "Chưa đánh giá được"
    assert row[STANDARD_LABELS["bsi-2026"]] == "Chưa đánh giá được"


@pytest.mark.parametrize(("value", "expected"), [
    (None, "Chưa có dữ liệu"),
    (True, "Có"),
    (False, "Không"),
    ([], "[]"),
    ([1, True, None], "[1, Có, Chưa có dữ liệu]"),
])
def test_format_value(value, expected):
    assert format_value(value) == expected


def test_finding_row_keeps_source_and_unknown_reason():
    row = finding_row({
        "rule_id": "NIST-NO-SSL", "status": "unknown",
        "rule_source": {"pack": "nist-2019@1", "section": "3.1", "page": "8", "requirement_level": "criterion"},
        "evidence": [{"value": None, "reason": "evidence_missing"}],
    })
    assert row == {
        "Tiêu chuẩn": STANDARD_LABELS["nist-2019"],
        "Quy tắc": RULE_LABELS["NIST-NO-SSL"],
        "Mã quy tắc": "NIST-NO-SSL",
        "Mức yêu cầu": "Bắt buộc",
        "Trạng thái": "Chưa đủ dữ liệu",
        "Giá trị quan sát": "Chưa có dữ liệu",
        "Nguồn": "mục 3.1, tr. 8",
        "Lý do": "Chưa có bằng chứng cần thiết.",
    }


def test_finding_row_has_same_columns_for_all_statuses():
    finding = {"rule_id": "project.certificate_trust", "evidence": [{"reason": "evidence_missing"}]}
    rows = [finding_row({**finding, "status": status}) for status in ("unknown", "pass", "fail", "not_applicable")]
    assert all(list(row) == list(rows[0]) for row in rows)
    assert [row["Lý do"] for row in rows] == ["Chưa có bằng chứng cần thiết."] * 4

    no_reason = {"rule_id": "project.certificate_trust", "evidence": [{"value": True}]}
    assert [finding_row({**no_reason, "status": status})["Lý do"] for status in ("unknown", "pass", "fail")] == [
        "Lý do không được ghi trong báo cáo.",
        "—",
        "—",
    ]


@pytest.mark.parametrize(("http", "expected"), [
    (None, "Chưa có dữ liệu"),
    ({"status": 200}, "Chưa có dữ liệu"),
    ({"status": 200, "hsts": None}, "Chưa có dữ liệu"),
    ({"status": 200, "hsts": []}, "Không có header HSTS"),
    ({"status": 200, "hsts": ["max-age=3600"]}, "max-age=3600"),
    ({"hsts": ["max-age=3600; includeSubDomains", "max-age=0"]}, "max-age=3600; includeSubDomains · max-age=0"),
])
def test_http_evidence_displays_hsts_headers(http, expected):
    evidence = {"path": "normalized.http", "value": http}
    finding = {"rule_id": "rfc6797.hsts", "status": "unknown", "evidence": [evidence]}
    assert format_evidence_value(evidence) == expected
    assert finding_row(finding)["Giá trị quan sát"] == expected
    assert evidence["value"] is http


def test_session_summary_uses_endpoint_and_falls_back_to_finish_time():
    session = session_summary(
        {"negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
         "certificate_verified": False},
        {"ip": "2001:db8::1", "port": 443},
        "2026-12-04T09:10:11Z",
    )
    assert session == {
        "Điểm đo": "[2001:db8::1]:443",
        "Cổng": "443",
        "Thời điểm đo": "04/12/2026 16:10:11",
        "Phiên bản TLS": "TLSv1.3",
        "Bộ mã": "TLS_AES_128_GCM_SHA256",
        "Chứng chỉ": "Xác minh không thành công",
    }


def test_every_rule_has_one_topic():
    import json
    from pathlib import Path
    from dashboard.labels import OUT_OF_SCOPE, RULE_LABELS, RULE_TOPIC, TOPICS

    pack_ids = {rule["id"] for name in ("nist-2019", "bsi-2026")
                for rule in json.loads(Path(f"standards/{name}.json").read_text(encoding="utf-8"))["rules"]}
    assert pack_ids | {"project.certificate_trust", "rfc6797.hsts", "project.alpn_observed"} == set(RULE_TOPIC)
    assert set(RULE_TOPIC) == set(RULE_LABELS)
    assert set(RULE_TOPIC.values()) == set(TOPICS)
    assert set(OUT_OF_SCOPE) <= set(RULE_TOPIC)


def test_topic_rows_keep_out_of_scope_apart():
    from dashboard.view import topic_rows

    findings = [
        {"rule_id": "BSI-NO-TLS10", "status": "pass"},
        {"rule_id": "NIST-GOVONLY-NO-TLS10", "status": "fail"},
        {"rule_id": "NIST-NO-3DES", "status": "fail"},
        {"rule_id": "BSI-STATIC-FALLBACK", "status": "unknown"},
    ]
    rows = {row["key"]: row for row in topic_rows(findings)}
    assert rows["versions"]["status"] == "pass"
    assert rows["versions"]["counts"]["fail"] == 0
    assert [f["rule_id"] for f in rows["versions"]["out_of_scope"]] == ["NIST-GOVONLY-NO-TLS10"]
    assert rows["legacy"]["status"] == "fail"
    assert rows["key_exchange"]["status"] == "not_applicable"
    assert "hsts" not in rows


def test_topic_helpers_sort_and_format_badges():
    from collections import Counter
    from dashboard.view import status_badge_text, topic_counts_summary, topic_label, topic_rows

    findings = [
        {"rule_id": "BSI-NO-TLS10", "status": "pass"},
        {"rule_id": "BSI-NO-3DES", "status": "pass"},  # falls back to extensions topic
        {"rule_id": "NIST-EMS", "status": "unknown"},
        {"rule_id": "BSI-EMS", "status": "pass"},
        {"rule_id": "NIST-NO-3DES", "status": "fail"},
        {"rule_id": "NIST-NO-SSL", "status": "pass"},
    ]
    rows = topic_rows(findings)
    assert [row["status"] for row in rows] == ["fail", "unknown", "pass"]
    assert [f["rule_id"] for f in rows[0]["findings"]] == ["NIST-NO-3DES", "NIST-NO-SSL"]
    assert topic_label({"rule_id": "rfc6797.hsts"}) == "HSTS"
    assert topic_label({"rule_id": "unknown.rule"}) == "Phần mở rộng bảo mật"
    assert topic_counts_summary(Counter({"fail": 2, "pass": 5})) == "2 không đạt · 5 đạt"
    assert topic_counts_summary(Counter({"pass": 1}), out_of_scope_count=2) == "1 đạt · 2 ngoài phạm vi"
    assert status_badge_text("fail") == "✕ Không đạt"
    assert status_badge_text("unknown") == "▲ Chưa đủ dữ liệu"
    assert status_badge_text("pass") == "✓ Đạt"
    assert status_badge_text("not_applicable") == "○ Không áp dụng"
    assert status_badge_text("out_of_scope") == "◇ Ngoài phạm vi đo"


def test_parse_scan_lines_combines_text_and_utf8_upload():
    lines = parse_scan_lines("  portal.example.vn \n\n https://truong.example.vn/ ", b"\xef\xbb\xbfexample.org\n \n")
    assert lines == ["portal.example.vn", "https://truong.example.vn/", "example.org"]
    with pytest.raises(UnicodeDecodeError):
        parse_scan_lines("", b"\xff\xfe")


def test_collect_import_targets_deduplicates_created_and_duplicates():
    targets = collect_import_targets({
        "created": [{"id": "id-1", "name": "portal.example.vn"}],
        "duplicates": ["portal.example.vn", "truong.example.vn", {"id": "id-3", "name": "other.vn"}, "truong.example.vn"],
        "rejected": [{"index": 0, "value": "bad", "reason": "Tên miền không hợp lệ"}],
    })
    assert targets == [
        ("portal.example.vn", "id-1"),
        ("truong.example.vn", None),
        ("other.vn", "id-3"),
    ]


def test_job_and_domain_display_helpers_omit_uuids():
    assert format_local_time(None) == "Chưa có dữ liệu"
    assert format_local_time("bad-ts") == "bad-ts"
    assert format_local_date(None) == "Chưa có dữ liệu"

    completed = {
        "id": "11111111-1111-1111-1111-111111111111",
        "domain_name": "portal.example.vn",
        "status": "completed",
        "created_at": "2026-12-04T00:00:00Z",
        "started_at": "2026-12-04T00:01:00Z",
        "error": None,
    }
    failed = {
        "id": "22222222-2222-2222-2222-222222222222",
        "domain_name": "loi.vn",
        "status": "failed",
        "created_at": "2026-12-04T00:00:00Z",
        "started_at": None,
        "error": {"code": "timeout", "message": "Kết nối hết thời gian"},
    }
    assert job_status_label("queued") == "○ Đang chờ"
    assert job_status_label("running") == "↻ Đang quét"
    assert job_status_text(completed) == "✓ Hoàn thành"
    assert job_status_text(failed) == "✕ Lỗi — Kết nối hết thời gian"

    selector = job_selector_label(completed, 1)
    assert "portal.example.vn" in selector
    assert "✓ Hoàn thành" in selector
    assert "11111111" not in selector

    row = recent_job_row(failed)
    assert list(row) == ["Tên miền", "Trạng thái", "Bắt đầu lúc"]
    assert row["Tên miền"] == "loi.vn"
    assert row["Trạng thái"] == "✕ Lỗi — Kết nối hết thời gian"

    dom_row = saved_domain_row({"id": "33333333-3333-3333-3333-333333333333", "name": "portal.example.vn", "source": "dashboard", "created_at": "2026-12-04T00:00:00Z"})
    assert list(dom_row) == ["Tên miền", "Nguồn", "Ngày thêm"]
    assert dom_row["Tên miền"] == "portal.example.vn"
    assert dom_row["Nguồn"] == "Bảng điều khiển"
    assert "id" not in dom_row


def test_identical_jobs_have_distinct_labels_and_show_actual_start():
    job = {"id": "11111111-1111-1111-1111-111111111111", "domain_name": "example.vn",
           "status": "queued", "created_at": "2026-12-04T00:00:00Z", "started_at": None}
    other = {**job, "id": "11111111-1111-1111-1111-111111111112"}
    assert job_selector_label(job, 1) != job_selector_label(other, 2)
    assert recent_job_row(job)["Bắt đầu lúc"] == "Chưa bắt đầu"
    assert recent_job_row({**job, "status": "running", "started_at": "2026-12-04T00:02:00Z"})[
        "Bắt đầu lúc"] == format_local_time("2026-12-04T00:02:00Z")


def test_priority_action_rows_and_aia_ocsp_note():
    findings = [
        {"rule_id": "BSI-NO-TLS10", "status": "fail", "evidence": [{"value": True}],
         "rule_source": {"document": "BSI TR-02102-2", "section": "3.2", "requirement_level": "recommendation"}},
        {"rule_id": "NIST-NO-3DES", "status": "fail", "evidence": [{"value": True}],
         "rule_source": {"document": "NIST SP 800-52r2", "section": "3.3.1.1", "requirement_level": "criterion"}},
        {"rule_id": "NIST-GOVONLY-NO-TLS10", "status": "fail", "evidence": [{"value": True}],
         "rule_source": {"document": "NIST SP 800-52r2", "section": "3.1", "requirement_level": "criterion"}},
        {"rule_id": "BSI-NO-TLS11", "status": "pass", "evidence": [{"value": False}],
         "rule_source": {"document": "BSI TR-02102-2", "section": "3.2", "requirement_level": "recommendation"}},
    ]
    rows = priority_action_rows(findings)
    assert [row["Ưu tiên"] for row in rows] == ["Bắt buộc", "Khuyến nghị"]
    assert rows[0]["Quy tắc"] == f"{RULE_LABELS['NIST-NO-3DES']} (NIST-NO-3DES)"
    assert rows[0]["Giá trị quan sát"] == "Có"
    assert rows[0]["Khuyến nghị"] == RULE_ADVICE["NIST-NO-3DES"]
    assert rows[0]["Nguồn"] == "NIST SP 800-52r2 · mục 3.3.1.1"
    assert "Let's Encrypt" in RULE_ADVICE["NIST-CERT-AIA-OCSP"]
    assert "05/2025" in RULE_ADVICE["NIST-CERT-AIA-OCSP"]
    assert "https://letsencrypt.org/2024/12/05/ending-ocsp/" in RULE_ADVICE["NIST-CERT-AIA-OCSP"]


def test_job_list_and_event_rows_omit_raw_dicts_and_uuids():
    job = {
        "id": "11111111-1111-4111-8111-111111111111",
        "domain_name": "example.vn",
        "status": "failed",
        "created_at": "2026-12-04T00:00:00Z",
        "started_at": "2026-12-04T00:01:00Z",
        "finished_at": "2026-12-04T00:02:00Z",
        "error": {"code": "timeout", "message": "Hết thời gian"},
    }
    row = job_list_row(job)
    assert list(row) == ["Tên miền", "Trạng thái", "Tạo lúc", "Bắt đầu lúc", "Hoàn thành lúc"]
    assert row["Tên miền"] == "example.vn"
    assert row["Trạng thái"] == "✕ Lỗi — Hết thời gian"
    assert row["Tạo lúc"] == "04/12/2026 07:00:00"

    event_row = job_event_row({
        "id": "22222222-2222-4222-8222-222222222222",
        "status": "failed",
        "occurred_at": "2026-12-04T00:02:00Z",
        "error": {"code": "timeout", "message": "Hết thời gian"},
    }, domain_name="example.vn")
    assert event_row == {
        "Tên miền": "example.vn",
        "Trạng thái": "✕ Lỗi",
        "Thời điểm": "04/12/2026 07:02:00",
        "Ghi chú": "Hết thời gian",
    }


def test_baseline_date_text_uses_observed_to_with_fallback():
    assert baseline_date_text({"observed_to": "2026-04-04T17:00:00+00:00"}) == "05/04/2026"
    assert baseline_date_text({"observed_to": "2026-05-10T17:00:00+00:00"}) == "11/05/2026"
    assert baseline_date_text({"observed_to": None}) == "05/04/2026"
    assert baseline_date_text(None) == "05/04/2026"


def test_glossary_contains_required_terms_and_filters_case_and_diacritic_insensitively():
    required_queries = (
        "TLS", "HTTPS", "SSL", "NIST", "BSI", "Endpoint", "Origin", "SNI", "Baseline",
        "Điểm rủi ro", "Trung vị", "Độ đầy đủ", "Bộ mã", "NULL", "anon", "3DES", "CBC",
        "PFS", "RSA", "ECDSA", "P-256", "P-384", "Chứng chỉ", "CA", "Chuỗi", "SAN", "EKU",
        "OCSP", "Stapling", "AIA", "SCT", "RawPublicKey", "Chữ ký", "RSA-PSS", "EMS",
        "Encrypt-then-MAC", "Renegotiation", "TLS_FALLBACK_SCSV", "0-RTT", "PSK",
        "Nén", "Heartbeat", "ALPN", "HSTS", "max-age", "includeSubDomains",
        "Chưa đủ dữ liệu", "Không áp dụng", "Ngoài danh mục", "Ngoài phạm vi đo",
    )
    for query in required_queries:
        assert filter_glossary(GLOSSARY, query), f"Missing glossary match for {query}"
    assert len(filter_glossary(GLOSSARY, "")) == len(GLOSSARY)
    assert filter_glossary(GLOSSARY, "trung vi") == filter_glossary(GLOSSARY, "Trung vị")


def test_optional_assessment_ip_column():
    rows = [
        {"domain": "Alpha.vn", "ip": "203.0.113.1"},
        {"domain": "beta.vn", "endpoint": {"ip": "2001:db8::2"}},
        {"domain": "gamma.vn"},
    ]
    assert assessment_ip(rows[0]) == "203.0.113.1"
    assert assessment_ip(rows[1]) == "2001:db8::2"
    assert assessment_ip(rows[2]) is None

    no_ip_row = overview_row(rows[0])
    assert "Điểm đo (IP)" not in no_ip_row
    with_ip = [overview_row(item, include_ip=True) for item in rows]
    assert list(with_ip[0])[:3] == ["Tên miền", "Điểm đo (IP)", "Chế độ"]
    assert [row["Điểm đo (IP)"] for row in with_ip] == ["203.0.113.1", "2001:db8::2", "—"]


def test_baseline_percentile_caption_handles_comparable_and_legacy_responses():
    non_comparable = {
        "comparable": False,
        "measured": 0,
        "reason": "Độ phủ quy tắc của tập baseline thấp hơn kết quả Live.",
    }
    assert baseline_percentile_caption(non_comparable, "05/04/2026") == (
        "Độ phủ quy tắc của tập baseline thấp hơn kết quả Live."
    )
    assert baseline_percentile_caption({"comparable": False, "measured": 10}, "05/04/2026") is None

    comparable = {"comparable": True, "measured": 100, "lower": 0.42}
    caption = baseline_percentile_caption(comparable, "15/04/2026")
    assert caption.startswith("So với Baseline (dữ liệu lịch sử) .vn (15/04/2026): điểm rủi ro này cao hơn 42% số tên miền.")
    assert "chỉ dùng để tham khảo" in caption

    legacy = {"measured": 4, "lower": 0.75}
    assert baseline_percentile_caption(legacy, "05/04/2026").startswith(
        "So với Baseline (dữ liệu lịch sử) .vn (05/04/2026): điểm rủi ro này cao hơn 75% số tên miền."
    )
    assert baseline_percentile_caption({"measured": 0, "lower": 0.0}, "05/04/2026") is None


def test_probe_conditions_rule_source_and_project_standard_labels():
    assert format_probe(None) is None
    assert format_probe({}) is None
    assert format_probe({"kind": "handshake", "ip": "203.0.113.10", "tls_version": "1.3", "index": 0}) == (
        "Phép đo: Bắt tay TLS chính, IP 203.0.113.10, phiên bản TLS 1.3, mục #0"
    )
    assert format_probe({"kind": "version:TLSv1.2", "ip": "1.1.1.1", "offered_version": "TLSv1.2", "negotiated_version": "TLSv1.2"}) == (
        "Phép đo: Thử phiên bản TLS 1.2, IP 1.1.1.1, phiên bản TLS 1.2"
    )
    assert format_probe({"kind": "hello:sslv3", "offered_version": "SSLv3", "negotiated_version": "TLSv1.2", "index": 2}) == (
        "Phép đo: Thử ClientHello (sslv3), phiên bản chào SSL 3.0 / đàm phán TLS 1.2, mục #2"
    )

    assert format_conditions(None) is None
    assert format_conditions({}) is None
    assert format_conditions([]) is None
    assert format_conditions({"tls_version": "1.3", "http.certificate_verified": True}) == (
        "Điều kiện áp dụng: Phiên bản TLS = TLS 1.3; Chứng chỉ kết nối HTTPS đã xác minh = Có"
    )
    assert format_conditions("Chỉ áp dụng cho TLS 1.2") == "Điều kiện áp dụng: Chỉ áp dụng cho TLS 1.2"

    source = {
        "document": "SP 800-52 Rev.2 (2019-08)",
        "section": "3.2.1",
        "page": "10",
        "version": "1.1.0",
        "date": "2019-08",
    }
    assert source_reference(source) == "mục 3.2.1, tr. 10"
    assert format_rule_source(source) == "SP 800-52 Rev.2 (2019-08) · mục 3.2.1, tr. 10 · phiên bản 1.1.0 · 2019-08"
    assert format_rule_source({"document": "RFC 6797", "section": "6.1, 8.1", "version": "2012"}) == (
        "RFC 6797 · mục 6.1, 8.1 · phiên bản 2012"
    )

    hsts = {"rule_id": "rfc6797.hsts", "status": "fail", "rule_source": {"document": "RFC 6797"}}
    cert = {"rule_id": "project.certificate_trust", "status": "pass", "rule_source": {"document": "TLS VN prototype policy"}}
    alpn = {"rule_id": "project.alpn_observed", "status": "pass", "rule_source": {"document": "TLS VN prototype policy"}}
    assert standard_label(hsts) == "RFC 6797"
    assert standard_label(cert) == "Quy tắc đồ án"
    assert standard_label(alpn) == "Quy tắc đồ án"
    assert finding_row(hsts)["Tiêu chuẩn"] == "RFC 6797"
    assert finding_row(cert)["Tiêu chuẩn"] == "Quy tắc đồ án"
    assert finding_row(alpn)["Tiêu chuẩn"] == "Quy tắc đồ án"


def test_update_page_rule_ids_exist():
    from dashboard.updates import LEGACY_RISKS
    from standards.evaluate import load_pack

    known = {rule["id"] for name in ("nist-2019", "bsi-2026") for rule in load_pack(name)["rules"]}
    known |= {"rfc6797.hsts"}
    cited = {rule.strip() for *_, rules, _ in LEGACY_RISKS for rule in rules.split(",")}
    assert cited <= known, cited - known
