import csv
import html
import io
import json
from datetime import timedelta
from uuid import UUID

import pytest

from dashboard.labels import OUT_OF_SCOPE, OUT_OF_SCOPE_LABEL, RULE_ADVICE
from reports.export import csv_report, html_report, safe_csv
from reports.remediation import RULE_SNIPPETS, snippet_for
from standards.evaluate import load_pack


@pytest.fixture
def report():
    source = {"document": "BSI TR-02102-2", "pack": "bsi-2026@1", "section": "3.2", "page": "6",
              "url": "https://example.vn/standard?a=1&b=2", "requirement_level": "recommendation"}
    failed = {"rule_id": "BSI-NO-TLS10", "status": "fail", "severity": "medium", "rule_source": source,
              "evidence": [{"value": True, "reason": "criterion_not_met"}], "recommendation": "Xem mục 3.2"}
    unknown = {"rule_id": "old.rule", "status": "unknown", "severity": "info",
               "evidence": [{"reason": "evidence_missing"}]}
    return {
        "domain": {"name": "example.vn"}, "job": {"id": "job-id", "status": "completed"},
        "limitations": ["Chỉ đánh giá một điểm đo."],
        "results": [{
            "id": "result-id", "status": "partial", "parameters": {"mode": "baseline"},
            "finished_at": "2026-12-04T00:00:00Z", "tool_name": "test scanner", "tool_version": "1.0",
            "endpoint": {"ip": "2001:db8::1", "port": 443},
            "normalized": {"negotiated_version": "TLSv1.2"},
            "evaluations": [{"ruleset_version": "test-rules", "findings": [unknown, failed],
                             "coverage": {"ratio": 0.5, "standards": {"bsi-2026": {"status": "TRANSITIONAL"}}},
                             "risk_score": 10}],
        }],
    }


def test_exports_escape_untrusted_content():
    assert safe_csv("=HYPERLINK(1)").startswith("'")
    assert safe_csv(" @SUM(1)").startswith("'")
    report = {"domain": {"name": "<script>alert(1)</script>"}, "job": {"id": "test", "status": "completed"},
              "results": [], "limitations": ["<img src=x onerror=alert(1)>"]}
    output = html_report(report)
    assert "<script>" not in output and "<img src=x" not in output
    assert "&lt;script&gt;" in output


def test_html_sections_and_advice(report):
    output = html_report(report)
    sections = ("Tóm tắt", "Cần xử lý", "Kết quả theo chủ đề", "Phụ lục")
    positions = [output.index(f"<h3>{section}</h3>") for section in sections]
    assert positions == sorted(positions)
    for value in (
        RULE_ADVICE["BSI-NO-TLS10"], "Chưa có bằng chứng cần thiết.", "Không đạt", "TLSv1.2",
        "Trạng thái này không được tính là không đạt.", "50%", "Chỉ đánh giá một điểm đo.",
        "Thông tin phiên", "Phương pháp", "BASELINE", "job-id", "test scanner 1.0",
        "<h2>Điểm đo [2001:db8::1]:443</h2>", "<dt>Mã kết quả</dt><dd>result-id</dd>",
        "test-rules", "mục 3.2, tr. 6", 'href="https://example.vn/standard?a=1&amp;b=2"',
        "<details><summary>Dữ liệu thô (JSON)</summary>", "size: A4", "details { display: none; }",
        '<dl class="kpis">', '<div class="standards">', '<article class="card failed">',
        '<span class="badge warning"><span class="badge-icon" aria-hidden="true">⚠</span> Có khuyến nghị chưa đạt</span>',
        "Phiên bản giao thức", "print-color-adjust: exact",
    ):
        assert value in output


def test_html_certificate_summary_uses_observation_time_and_escapes_fields(report):
    report["results"][0]["normalized"].update({
        "observed_at": "2026-12-01T00:00:00Z",
        "certificate": {"issuer": r"CN=CA\<tag\>", "subject": r"CN=site\<tag\>",
                        "not_after": "2026-12-31T00:00:00Z"},
        "observation_fields": {"certificate_key_algorithm": "<tag>", "certificate_key_bits": 2048},
    })
    output = html_report(report)
    assert "<h3>Chứng chỉ máy chủ</h3>" in output
    assert "<dt>CA</dt><dd>CA&lt;tag&gt;</dd>" in output
    assert "<dt>Chủ thể / CN</dt><dd>site&lt;tag&gt;</dd>" in output
    assert "<dt>Khóa công khai</dt><dd>&lt;tag&gt; · 2048 bit</dd>" in output
    assert "<dt>Số ngày còn lại tại lúc đo</dt><dd>30</dd>" in output
    assert "<dt>Trạng thái tại lúc đo</dt><dd>Còn ≤30 ngày</dd>" in output
    assert "<tag>" not in output


def test_html_known_risk_is_for_failed_rules_and_escapes_sources(report, monkeypatch):
    from reports import risks

    output = html_report(report)
    assert risks.risk_for("BSI-NO-TLS10")["attack"] in output
    monkeypatch.setitem(risks._BY_RULE, "BSI-NO-TLS10", {
        "attack": "<attack>",
        "risk": "<description>",
        "sources": [
            ("<source>", 'https://example.vn/?a="quoted"&b=2'),
            ("Nguồn lỗi", "javascript:alert(1)"),
            ("Nguồn lỗi", "//example.vn/"),
        ],
    })
    evaluation = report["results"][0]["evaluations"][0]
    evaluation["findings"].append({"rule_id": "missing.risk", "status": "fail"})
    output = html_report(report)
    assert output.count("<h5>Rủi ro đã biết</h5>") == 1
    assert "&lt;attack&gt;" in output and "&lt;description&gt;" in output
    assert 'href="https://example.vn/?a=&quot;quoted&quot;&amp;b=2">&lt;source&gt;</a>' in output
    assert 'href="javascript:' not in output and 'href="//' not in output
    evaluation["findings"][1]["status"] = "pass"
    assert "Rủi ro đã biết" not in html_report(report)


def test_html_topics_out_of_scope_and_escaping(report):
    report["results"][0]["evaluations"][0]["findings"] = [
        {"rule_id": "BSI-NO-TLS10", "status": "pass", "evidence": [{"value": "<script>alert(1)</script>"}]},
        {"rule_id": "NIST-GOVONLY-NO-TLS10", "status": "fail", "evidence": [{"value": "<img src=x>"}]},
        {"rule_id": "NIST-NO-3DES", "status": "fail", "evidence": [{"value": True}]},
    ]
    output = html_report(report).split("<details>", 1)[0]
    assert "<script>" not in output and "<img src=x>" not in output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output
    assert "Điểm yếu cũ" in output and "Phiên bản giao thức" in output
    # Fail topic ("Điểm yếu cũ") is ordered before pass topic ("Phiên bản giao thức").
    topics_part = output.split("<h3>Kết quả theo chủ đề</h3>", 1)[1].split('<div class="appendix">', 1)[0]
    assert topics_part.index("Điểm yếu cũ") < topics_part.index("Phiên bản giao thức")
    # Out-of-scope fail does not appear in "Cần xử lý" and does not mark "Phiên bản giao thức" as failed.
    urgent_part = output.split("<h3>Cần xử lý</h3>", 1)[1].split("<h3>Kết quả theo chủ đề</h3>", 1)[0]
    assert "NIST-NO-3DES" in urgent_part
    assert "NIST-GOVONLY-NO-TLS10" not in urgent_part
    versions_block = topics_part.split("Phiên bản giao thức", 1)[1]
    assert '<span class="badge pass"><span class="badge-icon" aria-hidden="true">✓</span> Đạt</span>' in versions_block
    assert '<span class="badge out_of_scope">' in versions_block and OUT_OF_SCOPE_LABEL in versions_block
    assert OUT_OF_SCOPE["NIST-GOVONLY-NO-TLS10"] in versions_block


def test_html_standard_counts_reclassify_old_out_of_scope_findings(report):
    evaluation = report["results"][0]["evaluations"][0]
    evaluation["findings"].append({"rule_id": "BSI-STATIC-FALLBACK", "status": "unknown",
                                   "rule_source": {"pack": "bsi-2026@1"}})
    evaluation["coverage"]["standards"]["bsi-2026"]["counts"] = {"fail": 1, "unknown": 1}
    output = html_report(report)
    card = output.split("<h4>BSI TR-02102-2</h4>", 1)[1].split("</div>", 1)[0]
    assert "Ngoài phạm vi đo 1" in card
    assert "Chưa đủ dữ liệu 0" in card
    assert "<dt>Số quy tắc chưa đủ dữ liệu</dt><dd>1</dd>" in output


def test_html_escapes_fields_and_blocks_unsafe_links(report):
    finding = report["results"][0]["evaluations"][0]["findings"][1]
    finding["rule_source"].update(document="<script>", url='javascript:alert("unsafe")')
    finding["evidence"][0]["value"] = "<img src=x>"
    output = html_report(report)
    assert 'href="javascript:' not in output
    assert "<script>" not in output and "<img src=x>" not in output
    assert "&lt;script&gt;" in output and "&lt;img src=x&gt;" in output


@pytest.mark.parametrize(("error", "message"), [
    ({"message": "Hết thời gian chờ <TLS>", "code": "timeout"}, "Hết thời gian chờ &lt;TLS&gt;"),
    ({"code": "timeout"}, "timeout"),
])
def test_html_failed_result_without_evaluations_and_multiple_results(report, error, message):
    legacy = report["results"][0]
    report["results"].insert(0, {"id": "timeout-id", "status": "timeout",
                                 "error": error, "evaluations": []})
    old_evaluation = legacy["evaluations"][0]
    del old_evaluation["coverage"]["standards"]
    output = html_report(report).split("<details>", 1)[0]
    assert output.count('<section class="result">') == 2
    assert f"<p>{message}</p>" in output and "Chưa có đánh giá quy tắc" in output
    assert "<h2>Điểm đo Chưa có dữ liệu</h2>" in output
    assert "<dt>Mã kết quả</dt><dd>timeout-id</dd>" in output
    assert "&quot;code&quot;" not in output
    assert "old.rule" in output and "test-rules" in output


def test_csv_report_preserves_columns_and_adds_vietnamese_metadata(report):
    report["domain"]["name"] = "=formula"
    output = csv_report(report)
    assert output.startswith("\ufeff")
    rows = list(csv.reader(io.StringIO(output[1:])))
    assert rows[0] == (
        "domain job_id result_id mode observed_at tool_version observation_status observation_error "
        "ruleset risk_score coverage rule status severity evidence rule_source recommendation "
        "label_vi status_vi standard requirement_level observed_value reason advice_vi topic_vi nginx apache probe"
    ).split()
    assert rows[1][0] == rows[2][0] == "'=formula"
    assert rows[1][-6:] == ["Chưa có bằng chứng cần thiết.", "", "Phần mở rộng bảo mật", "", "", "[]"]
    assert rows[2][17:-3] == [
        "Không chấp nhận TLS 1.0", "Không đạt", "bsi-2026", "recommendation",
        "Có", "Giá trị quan sát không đáp ứng quy tắc.", RULE_ADVICE["BSI-NO-TLS10"],
        "Phiên bản giao thức",
    ]
    snippet = snippet_for("BSI-NO-TLS10")
    assert rows[2][-3:] == [snippet["nginx"], snippet["apache"], "[]"]


def test_report_probe_conditions_and_source_metadata(report):
    finding = report["results"][0]["evaluations"][0]["findings"][1]
    evidence = finding["evidence"][0]
    probe = {"kind": "hello:<probe>", "raw_key": "hello_probes", "index": 2}
    evidence.update(probe=probe, conditions={"cipher_id": 49172, "key_exchange": "<script>"})
    finding["rule_source"].update(version="2026-01", date="2026-01-27")
    output = html_report(report).split("<details>", 1)[0]
    assert "hello:&lt;probe&gt;" in output and "key_exchange = &lt;script&gt;" in output
    assert "<script>" not in output and "cipher_id = 49172" in output
    assert "mục 3.2, tr. 6 · phiên bản 2026-01 · 2026-01-27" in output
    rows = list(csv.DictReader(csv_report(report).lstrip("\ufeff").splitlines()))
    assert json.loads(rows[1]["probe"]) == [probe]


@pytest.mark.parametrize(("status", "evidence", "expected"), [
    ("pass", [], ""),
    ("fail", [{"value": False}], ""),
    ("not_applicable", [{"reason": None}], ""),
    ("unknown", [], "Lý do không được ghi trong báo cáo."),
    ("unknown", [{}, {"reason": "evidence_missing"}, {"reason": "evidence_missing"}],
     "Chưa có bằng chứng cần thiết."),
])
def test_report_reason_fallback(report, status, evidence, expected):
    finding = {"rule_id": "test.rule", "status": status, "evidence": evidence}
    report["results"][0]["evaluations"][0]["findings"] = [finding]
    row, = csv.DictReader(csv_report(report).lstrip("\ufeff").splitlines())
    assert row["reason"] == expected
    output = html_report(report).split("<details>", 1)[0]
    assert f"<td>{expected or '—'}</td>" in output
    if status == "fail":
        assert "<dt>Lý do</dt><dd>—</dd>" in output
    if expected != "Lý do không được ghi trong báo cáo.":
        assert "Lý do không được ghi trong báo cáo." not in output


def test_all_rules_have_advice():
    rules = {rule["id"] for pack in ("nist-2019", "bsi-2026") for rule in load_pack(pack)["rules"]}
    rules.update(("project.certificate_trust", "rfc6797.hsts", "project.alpn_observed"))
    assert all(RULE_ADVICE.get(rule_id, "").strip() for rule_id in rules)


def test_remediation_ids_belong_to_engine():
    from rules.engine import evaluate

    rule_ids = {finding["rule_id"] for finding in evaluate({}, "fixture")["findings"]}
    assert set(RULE_SNIPPETS) <= rule_ids
    assert snippet_for("legacy.unknown") is None
    for snippet in RULE_SNIPPETS.values():
        assert set(snippet) == {"nginx", "apache", "note"} and snippet["note"]


def test_each_failed_rule_shows_escaped_remediation_in_its_card(report, monkeypatch):
    monkeypatch.setitem(RULE_SNIPPETS, "rfc6797.hsts", {
        "nginx": 'add_header X-Test "<tag>&";',
        "apache": '<IfModule mod_headers.c>\nHeader always set X-Test "&"\n</IfModule>',
        "note": "<script>test</script>",
    })
    rules = {rule: config for rule, config in RULE_SNIPPETS.items() if rule not in OUT_OF_SCOPE}
    report["results"][0]["evaluations"][0]["findings"] = [
        {"rule_id": rule, "status": "fail"} for rule in rules
    ]
    output = html_report(report).split("<h3>Cần xử lý</h3>", 1)[1].split("<h3>Kết quả theo chủ đề</h3>", 1)[0]
    cards = output.split('<article class="card failed">')[1:]
    assert len(cards) == len(rules)
    for rule, config in rules.items():
        card, = [card for card in cards if f"<dt>Mã quy tắc</dt><dd>{rule}</dd>" in card]
        for snippet in (config["nginx"], config["apache"]):
            if snippet:
                assert f"<pre>{html.escape(snippet)}</pre>" in card
        assert html.escape(config["note"]) in card
    assert "<script>" not in output and "<IfModule" not in output and "<tag>" not in output


@pytest.mark.parametrize(("score", "formatted", "level"), [
    (None, "—", "Chưa có điểm"), (0, "0", "Rất thấp"), (1, "1", "Thấp"), (19, "19", "Thấp"),
    (20, "20", "Trung bình"), (39.5, "39,5", "Trung bình"), (40, "40", "Trung bình cao"),
    (50.0, "50", "Trung bình cao"), (59, "59", "Trung bình cao"), (60, "60", "Cao"),
    (79, "79", "Cao"), (80, "80", "Rất cao"), (1155.0, "1.155", "Rất cao"),
])
def test_html_risk_score_and_level(report, score, formatted, level):
    report["results"][0]["evaluations"][0]["risk_score"] = score
    output = html_report(report)
    assert f"<dt>Điểm rủi ro quan sát</dt><dd>{formatted}</dd>" in output
    assert f"<dt>Mức rủi ro</dt><dd>{level}</dd>" in output


def test_assessments_export(client, monkeypatch):
    from backend import main
    from backend.models import Evaluation, Finding, ScanResult, now

    domain = client.post("/api/v1/domains", json={"name": "example.vn"}).json()
    job = client.post("/api/v1/scan-jobs", json={"domain_id": domain["id"]}).json()
    with client.app.state.sessions() as db:
        observed_at = now()
        result = ScanResult(
            job_id=job["id"], endpoint={"ip": "127.0.0.1", "port": 443},
            status="success", tool_name="fixture", tool_version="1", parameters={"mode": "demo"},
            started_at=observed_at, finished_at=observed_at, raw={},
            normalized={"negotiated_version": "TLSv1.2", "negotiated_cipher": "=cipher"},
        )
        db.add(result)
        db.flush()
        result_id = result.id
        for index in range(101):
            evaluation = Evaluation(
                id=str(UUID(int=index + 1)), result_id=result.id, ruleset_version=f"fixture-{index}",
                risk_score={99: 500, 100: 145}.get(index, index),
                created_at=observed_at + timedelta(seconds=min(index, 99)),
                coverage={"ratio": 0.5, "standards": {"nist-2019": {"status": "NON_COMPLIANT"}}},
            )
            db.add(evaluation)
        db.flush()
        for rule_id, status in (("rule-z", "fail"), ("rule-a", "fail"), ("rule-b", "unknown"),
                                ("NIST-GOVONLY-NO-TLS10", "unknown"), ("BSI-STATIC-FALLBACK", "fail")):
            db.add(Finding(evaluation_id=evaluation.id, rule_id=rule_id, status=status,
                           severity="high", evidence=[], rule_source={}, recommendation=""))
        db.add(Finding(evaluation_id=str(UUID(int=100)), rule_id="old-only", status="fail",
                       severity="high", evidence=[], rule_source={}, recommendation=""))
        db.commit()

    path = "/api/v1/assessments/export?format=csv"
    response = client.get(path)
    assert response.status_code == 200
    assert response.content.startswith(b"\xef\xbb\xbf")
    assert "attachment" in response.headers["content-disposition"]
    reader = csv.DictReader(response.content.decode("utf-8-sig").splitlines())
    assert reader.fieldnames == (
        "domain job_id result_id mode observed_at tls_version cipher ip nist_status bsi_status "
        "risk_score coverage_ratio fail_count unknown_count fail_rules ruleset_version"
    ).split()
    rows = list(reader)
    assert [row["ruleset_version"] for row in rows] == ["fixture-100"]
    history = list(csv.DictReader(client.get(path + "&all_versions=true").content.decode("utf-8-sig").splitlines()))
    assert len(history) == 101
    assert [row["ruleset_version"] for row in history] == [f"fixture-{index}" for index in reversed(range(101))]
    filtered = list(csv.DictReader(client.get(path + "&mode=demo&min_risk=101")
                                   .content.decode("utf-8-sig").splitlines()))
    assert len(filtered) == 1
    assert filtered[0] == {
        "domain": "example.vn", "job_id": job["id"], "result_id": result_id, "mode": "demo",
        "observed_at": observed_at.isoformat(), "tls_version": "TLSv1.2", "cipher": "'=cipher",
        "ip": "127.0.0.1", "nist_status": "NON_COMPLIANT", "bsi_status": "", "risk_score": "145.0",
        "coverage_ratio": "0.5", "fail_count": "2", "unknown_count": "1", "fail_rules": "rule-a rule-z",
        "ruleset_version": "fixture-100",
    }
    list_path = "/api/v1/assessments"
    assert client.get(list_path).json()[0]["ruleset_version"] == "fixture-100"
    assert client.get(list_path, params={"limit": 1, "offset": 1}).json() == []
    assert client.get(list_path, params={"all_versions": True, "limit": 1, "offset": 1}).json()[0][
        "ruleset_version"] == "fixture-99"
    assessment, = client.get(list_path + "?min_risk=101").json()
    assert assessment["risk_score"] == 145
    assert client.get(list_path + "?min_risk=146").json() == []
    assert client.get(list_path + "?min_risk=-1").status_code == 422
    assert client.get(path + "&min_risk=-1").status_code == 422
    assert len(client.get(path + "&mode=live").text.splitlines()) == 1

    for params, expected in (
        ({"q": " EXAMPLE ", "failed_rule": "rule-a"}, ["fixture-100"]),
        ({"q": "example", "failed_rule": "rule-b"}, []),
        ({"q": "missing", "failed_rule": "rule-a"}, []),
        ({"failed_rule": "old-only"}, []),
        ({"failed_rule": "old-only", "all_versions": True}, ["fixture-99"]),
        ({"q": "%"}, []),
        ({"q": "exam_le"}, []),
        ({"q": "example\\"}, []),
    ):
        assert [row["ruleset_version"] for row in client.get(list_path, params=params).json()] == expected
        exported = client.get("/api/v1/assessments/export", params=params)
        assert [row["ruleset_version"] for row in csv.DictReader(exported.content.decode("utf-8-sig").splitlines())] == expected

    details, = client.get(f"/api/v1/scan-jobs/{job['id']}/results").json()
    assert [row["ruleset_version"] for row in details["evaluations"]] == [
        f"fixture-{index}" for index in reversed(range(101))
    ]
    monkeypatch.setattr(main, "ASSESSMENT_EXPORT_LIMIT", 1)
    assert "x-truncated" not in client.get(path).headers
    truncated = client.get(path + "&all_versions=true")
    assert truncated.headers["x-truncated"] == "true"
    kept, note = csv.DictReader(truncated.content.decode("utf-8-sig").splitlines())
    assert kept["ruleset_version"] == "fixture-100"
    assert "Ghi chú" in note["domain"] and not note["result_id"]


def test_html_shows_latest_assessment_before_collapsed_history(report):
    evaluations = report["results"][0]["evaluations"]
    evaluations.append({"ruleset_version": "previous-rules", "risk_score": 80,
                        "findings": [{"rule_id": "legacy-finding", "status": "fail"}]})
    output = html_report(report)
    latest, history = output.split("<details><summary>Lần chấm trước (bộ quy tắc cũ)</summary>", 1)
    history = history.split("</details>", 1)[0]
    assert "<h3>Bộ quy tắc test-rules</h3>" in latest and "<h3>Kết quả theo chủ đề</h3>" in latest
    assert "<h3>Bộ quy tắc previous-rules</h3>" in history and "legacy-finding" in history


def test_html_p256_ca_advisory_only_when_flagged(report):
    assert "Khuyến nghị ngoài chuẩn" not in html_report(report)
    report["results"][0]["normalized"]["observation_fields"] = {"chain_ca_p256": True}
    assert "Khuyến nghị ngoài chuẩn (chính sách trình duyệt)" in html_report(report)
