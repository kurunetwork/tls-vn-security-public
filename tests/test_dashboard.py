from collections import Counter
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import streamlit as st
from streamlit.testing.v1 import AppTest

from backend.database import make_engine, make_session_factory
from backend.worker import process_one
from dashboard.labels import OUT_OF_SCOPE, OUT_OF_SCOPE_LABEL, RISK_LEVEL_LEGEND, TOPICS
from scanner import demo

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)


def go_to(app, page_name):
    app.session_state["pending_page"] = page_name
    return app.run()


def test_dashboard_demo_flow(client, database_url, monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    downloads = Counter()
    batch_requests = []
    baseline_count = 4

    def request(method, url, **kwargs):
        parsed = urlsplit(url)
        if parsed.path == "/api/v1/statistics/percentile":
            assert kwargs["params"]["mode"] == "baseline"
            assert isinstance(kwargs["params"]["risk_score"], (int, float))
            return httpx.Response(200, json={"lower": 0.75, "measured": baseline_count},
                                  request=httpx.Request(method, url))
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        return client.request(method, path, **{key: value for key, value in kwargs.items() if key != "timeout"})

    def download(url, **kwargs):
        parsed = urlsplit(url)
        if parsed.path.endswith("/assessments/export"):
            batch_requests.append((parsed.query, kwargs["timeout"]))
            if len(batch_requests) == 1:
                return httpx.Response(503, request=httpx.Request("GET", url))
            return request("GET", url, **kwargs)
        key = parsed.query or parsed.path
        downloads[key] += 1
        return request("GET", url, **kwargs)

    monkeypatch.setattr(httpx, "request", request)
    monkeypatch.setattr(httpx, "get", download)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    assert not app.exception
    next(button for button in app.button if button.label == "Tạo một lượt demo").click().run()
    assert not app.exception
    engine = make_engine(database_url)
    assert process_one(make_session_factory(engine), "demo", lambda host, config, mode: demo.scan(host, config))
    go_to(app, "Quét tên miền")
    assert not app.exception
    adv_exp = next(exp for exp in app.expander if exp.label == "Tùy chọn nâng cao")
    assert not adv_exp.proto.expanded
    saved_exp = next(exp for exp in app.expander if exp.label == "Tên miền đã lưu")
    assert not saved_exp.proto.expanded
    assert list(saved_exp.dataframe[0].value.columns) == ["Tên miền", "Nguồn", "Ngày thêm"]

    go_to(app, "Kết quả & báo cáo")
    assert not app.exception and len(app.metric) == 4
    baseline_line = "So với Baseline (dữ liệu lịch sử) .vn (05/04/2026): điểm rủi ro này cao hơn 75% số tên miền"
    assert any(item.value.startswith(baseline_line) and "chỉ dùng để tham khảo" in item.value for item in app.caption)
    assert any(item.value == RISK_LEVEL_LEGEND for item in app.caption)
    assert any("Không hiểu thuật ngữ? Xem trang Thuật ngữ" in link.label for link in app.page_link)
    risk_slider = next(item for item in app.slider if item.label == "Điểm rủi ro quan sát tối thiểu")
    assert risk_slider.max == 300
    filter_exp = next(exp for exp in app.expander if exp.label == "Lọc và danh sách tác vụ")
    assert not filter_exp.proto.expanded
    assert list(filter_exp.dataframe[0].value.columns) == [
        "Tên miền", "Trạng thái", "Tạo lúc", "Bắt đầu lúc", "Hoàn thành lúc",
    ]
    assert not UUID_RE.search(filter_exp.dataframe[0].value.to_string())
    history_exp = next(exp for exp in app.expander if exp.label == "Lịch sử tác vụ")
    assert list(history_exp.dataframe[0].value.columns) == ["Tên miền", "Trạng thái", "Thời điểm", "Ghi chú"]
    assert not UUID_RE.search(history_exp.dataframe[0].value.to_string())
    assert any("DEMO (dữ liệu mô phỏng): dữ liệu tổng hợp" in item.value for item in app.info)
    job_selector = next(item for item in app.selectbox if item.label == "Chọn lượt quét")
    assert "example.vn" in job_selector.options[0]
    assert "Hoàn thành" in job_selector.options[0]
    assert any(metric.label == "Độ đầy đủ" for metric in app.metric)
    overview = app.dataframe[0].value.iloc[0]
    assert overview["Tên miền"] == "example.vn"
    assert overview["NIST SP 800-52r2"] == "Không đạt yêu cầu bắt buộc"
    assert overview["BSI TR-02102-2"] == "Có khuyến nghị chưa đạt"
    priority_exp = next(exp for exp in app.expander if exp.label.startswith("Cần xử lý trước ("))
    assert priority_exp.proto.expanded
    by_rule, combined = priority_exp.tabs
    assert by_rule.label == "Theo từng quy tắc"
    assert combined.label == "Cấu hình gộp cho tên miền này"
    assert any("openssl s_client -connect example.vn:443 -servername example.vn" in block.value
               for block in combined.code)
    priority_df = priority_exp.dataframe[0].value
    assert list(priority_df.columns) == ["Ưu tiên", "Quy tắc", "Giá trị quan sát", "Khuyến nghị", "Nguồn"]
    fix_selector = next(item for item in app.selectbox if item.label == "Xem cách sửa cho quy tắc")
    assert fix_selector.options
    from reports.remediation import snippet_for
    shown = snippet_for(fix_selector.value)
    assert [block.value for block in by_rule.code] == [shown[key] for key in ("nginx", "apache") if shown[key]]
    assert any(heading.value == "Kết quả theo chủ đề" for heading in app.subheader)
    topic_labels = [label for label, _ in TOPICS.values()]
    topic_expanders = [exp for exp in app.expander if any(label in exp.label for label in topic_labels)]
    assert 1 <= len(topic_expanders) <= 8
    assert topic_expanders[0].proto.expanded
    assert all(not exp.proto.expanded for exp in topic_expanders[1:])
    status_tokens = ("✕ Không đạt", "▲ Chưa đủ dữ liệu", "✓ Đạt", "○ Không áp dụng")
    assert all(any(token in exp.label for token in status_tokens) for exp in topic_expanders)
    ranks = [next(idx for idx, token in enumerate(status_tokens) if token in exp.label) for exp in topic_expanders]
    assert ranks == sorted(ranks)
    all_rules_exp = next(exp for exp in app.expander if exp.label.startswith("Tất cả quy tắc"))
    all_table = all_rules_exp.dataframe[0].value
    assert {"NIST SP 800-52r2", "BSI TR-02102-2"} <= set(all_table["Tiêu chuẩn"])
    assert "Chủ đề" in all_table.columns
    assert all_table["Lý do"].notna().all()
    expected_reports = {"format=html": 1, "format=csv": 1}
    assert downloads == expected_reports
    assert {item.proto.label for item in app.get("download_button")} == {"Tải JSON", "Tải HTML", "Tải CSV"}
    selector = next(item for item in app.selectbox if item.label == "Xem bằng chứng theo quy tắc")
    selector.set_value("NIST-CERT-AIA-OCSP").run()
    assert not app.exception
    assert any(item.value == "observation.certificate_aia_ocsp_present" for item in app.caption)
    assert downloads == expected_reports

    app.session_state["config-templates"] = True
    selector.set_value("rfc6797.hsts").run()
    assert not app.exception
    assert any(item.value == "Không có header HSTS" for item in app.text)
    assert all(item.value != "Lý do không được ghi trong báo cáo." for item in app.markdown)
    assert any("môi trường thử nghiệm (staging)" in item.value for item in app.markdown)
    expected_downloads = {
        **expected_reports, "/api/v1/templates/nginx": 1, "/api/v1/templates/apache": 1,
    }
    assert downloads == expected_downloads
    app.run()
    assert not app.exception
    assert downloads == expected_downloads
    assert not batch_requests

    next(button for button in app.button if button.label == "Chuẩn bị CSV tổng hợp").click().run()
    assert not app.exception
    assert batch_requests == [("format=csv", 60)]
    assert any(item.value == "Chưa tải được CSV tổng hợp." for item in app.caption)
    assert "batch_csv" not in app.session_state
    app.run()
    assert batch_requests == [("format=csv", 60)]

    next(button for button in app.button if button.label == "Chuẩn bị CSV tổng hợp").click().run()
    app.run()
    assert not app.exception
    assert batch_requests == [("format=csv", 60)] * 2
    assert "Tải CSV tổng hợp" in {item.proto.label for item in app.get("download_button")}

    mode_filter = next(item for item in app.selectbox if item.label == "Nguồn dữ liệu")
    mode_filter.set_value("demo").run()
    assert len(batch_requests) == 2
    assert "Tải CSV tổng hợp" not in {item.proto.label for item in app.get("download_button")}
    next(button for button in app.button if button.label == "Chuẩn bị CSV tổng hợp").click().run()
    assert batch_requests[-1] == ("format=csv&mode=demo", 60)
    assert "Tải CSV tổng hợp" in {item.proto.label for item in app.get("download_button")}

    next(button for button in app.sidebar.button if button.label == "Làm mới dữ liệu").click().run()
    assert not app.exception
    assert len(batch_requests) == 3
    assert "batch_csv" not in app.session_state
    assert "Tải CSV tổng hợp" not in {item.proto.label for item in app.get("download_button")}
    baseline_count = 0
    app.run()
    assert not app.exception
    assert not any(item.value.startswith("So với Baseline (dữ liệu lịch sử) .vn") for item in app.caption)
    original_job = app.session_state["selected_job_id"]
    assert not any(exp.label == "So sánh hai lượt đo" for exp in app.expander)
    next(button for button in app.button if button.label == "Quét lại tên miền này").click().run()
    assert not app.exception and app.session_state["selected_job_id"] == original_job
    assert app.session_state["nav_page"] == "Kết quả & báo cáo"
    assert any(message.value == "Đã đưa lượt quét lại vào hàng chờ." for message in app.success)
    assert process_one(make_session_factory(engine), "demo", lambda host, config, mode: demo.scan(host, config))
    jobs = client.get("/api/v1/scan-jobs", params={"status": "completed"}).json()
    new_job, = [job["id"] for job in jobs if job["id"] != original_job]
    app.run()
    comparison = next(exp for exp in app.expander if exp.label == "So sánh hai lượt đo")
    target = next(item for item in comparison.selectbox if item.label == "Lượt so sánh")
    target.set_value(new_job).run()
    comparison = next(exp for exp in app.expander if exp.label == "So sánh hai lượt đo")
    base = next(item for item in comparison.selectbox if item.label == "Lượt gốc")
    base.set_value(original_job).run()
    assert not app.exception
    assert any(item.value == "Chênh lệch điểm rủi ro so với lượt gốc · 0" for item in app.text)
    engine.dispose()


def test_dashboard_statistics_page(monkeypatch):
    requested_modes = []
    indicator = {"count": 1, "measured": 2, "share": 0.5}
    histogram = dict.fromkeys(("0", "1-19", "20-39", "40-59", "60-79", "80+", "null"), 0)
    histogram["20-39"] = 3
    distribution = {
        "domains": 3,
        "tls_version": {"TLSv1.3": indicator},
        "tls13_supported": indicator,
        "hsts": indicator,
        "tls10_accepted": indicator,
        "by_suffix": {".gov.vn": {
            "domains": 3, "legacy_tls_accepted": indicator, "tls13_supported": indicator,
            "hsts": indicator, "chain_ca_p256": {"count": 0, "measured": 0, "share": 0},
        }},
        "standards": {"nist-2019": {"INDETERMINATE": 3}, "bsi-2026": {"TRANSITIONAL": 3}},
        "risk_score": {"median": 20, "histogram": histogram},
        "top_failing_rules": [{"rule_id": "rfc6797.hsts", **indicator}],
    }
    baseline_note = "Baseline lấy từ bộ thu thập lịch sử với ít trường đo hơn."

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        payload = {"scan_mode": "live"}
        if path == "/api/v1/summary":
            payload = {"domains": 0, "jobs": {}, "results": 0, "findings": {}}
        elif path == "/api/v1/statistics":
            mode = kwargs["params"]["mode"]
            requested_modes.append(mode)
            payload = distribution if mode == "live" else {
                **distribution, "domains": 9, "baseline_note": baseline_note,
                "observed_to": "2026-05-10T17:00:00+00:00",
                "hsts": {"count": 0, "measured": 0, "share": 0},
            }
        return httpx.Response(200, json=payload, request=httpx.Request(method, url))

    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    assert app.session_state["nav_page"] == "Tổng quan"
    assert any(item.label == "Vì sao làm công cụ này mà không dùng SSL Labs?" for item in app.expander)
    assert any("578/579" in item.value for item in app.caption)
    assert [info.get("page_name") for info in app._registered_pages.values()] == [
        "Tổng quan", "Quét tên miền", "Thống kê", "Kết quả & báo cáo", "Thuật ngữ", "Cập nhật",
    ]
    go_to(app, "Thống kê")
    assert not app.exception
    assert requested_modes == ["live", "baseline"]
    assert [(metric.label, metric.value) for metric in app.metric] == [
        ("Số tên miền", "3"), ("Hỗ trợ TLS 1.3", "50%"), ("Đạt quy tắc HSTS", "50%"), ("Điểm rủi ro trung vị", "20"),
    ]
    charts = app.get("vega_lite_chart")
    assert len(charts) == 5
    for chart in charts:
        spec = json.loads(chart.proto.spec)
        assert [layer["mark"]["type"] for layer in spec["layer"]] == ["bar", "text"]
        assert spec["layer"][0]["mark"]["color"] == "#1E3A8A"
    suffix_table, modes_table = [table.value for table in app.table]
    assert suffix_table.iloc[0]["Hậu tố"] == ".gov.vn"
    assert suffix_table.iloc[0]["HSTS hợp lệ"] == "50% (1/2)"
    assert "0/0" in suffix_table.iloc[0]["Có CA P-256 trong chuỗi gửi"]
    assert any(item.value.startswith("Mẫu không ngẫu nhiên.") for item in app.caption)
    assert list(modes_table.columns) == [
        "Chỉ số", "LIVE (đo trực tiếp)", "Baseline (dữ liệu lịch sử) · 11/05/2026",
    ]
    assert list(modes_table["Chỉ số"]) == ["Hỗ trợ TLS 1.3", "Đạt quy tắc HSTS", "Chấp nhận TLS 1.0"]

    next(radio for radio in app.radio if radio.label == "Bộ dữ liệu thống kê").set_value("baseline").run()
    assert not app.exception
    assert app.metric[0].value == "9"
    assert any(item.value == baseline_note for item in app.caption)


def test_dashboard_old_out_of_scope_findings_are_counted_separately(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    report_payload = {
        "domain": {"id": "dom-1", "name": "example.vn"},
        "job": {"id": "job-12345678", "status": "completed", "created_at": "2026-12-04T00:00:00Z", "error": None},
        "events": [],
        "results": [{
            "id": "res-1",
            "status": "success",
            "parameters": {"mode": "live"},
            "endpoint": {"ip": "127.0.0.1", "port": 443},
            "finished_at": "2026-12-04T00:00:00Z",
            "normalized": {"negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                           "certificate_verified": True},
            "raw": {},
            "error": None,
            "evaluations": [{
                "id": "eval-1",
                "ruleset_version": "test-rules",
                "risk_score": 0,
                "coverage": {"ratio": 1.0, "standards": {"nist-2019": {"counts": {"fail": 1, "unknown": 1}}}},
                "findings": [
                    {"rule_id": "BSI-NO-TLS10", "status": "pass", "evidence": []},
                    {"rule_id": "NIST-GOVONLY-NO-TLS10", "status": "fail", "evidence": [],
                     "rule_source": {"pack": "nist-2019@1"}},
                    {"rule_id": "NIST-GOVONLY-NO-TLS11", "status": "unknown", "evidence": [],
                     "rule_source": {"pack": "nist-2019@1"}},
                ],
            }],
        }],
    }
    routes = {
        "/api/v1/settings": {"scan_mode": "live"},
        "/api/v1/assessments": [],
        "/api/v1/scan-jobs": [report_payload["job"]],
        "/api/v1/scan-jobs/job-12345678/report": report_payload,
    }

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        return httpx.Response(200, json=routes.get(path, []), request=httpx.Request(method, url))

    monkeypatch.setattr(httpx, "request", request)
    monkeypatch.setattr(httpx, "get", lambda url, **kwargs: httpx.Response(200, content=b"ok", request=httpx.Request("GET", url)))
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    go_to(app, "Kết quả & báo cáo")
    assert not app.exception
    assert any("Không ghi nhận quy tắc không đạt trong phạm vi đo." in item.value for item in app.success)
    assert not any(exp.label.startswith("Cần xử lý trước") for exp in app.expander)
    versions_exp = next(exp for exp in app.expander if "Phiên bản giao thức" in exp.label)
    assert not versions_exp.proto.expanded
    assert "✓ Đạt" in versions_exp.label
    assert "Không đạt" not in versions_exp.label
    assert "1 đạt · 2 ngoài phạm vi" in versions_exp.label
    assert any(OUT_OF_SCOPE_LABEL in item.value for item in versions_exp.markdown)
    assert any(item.value == OUT_OF_SCOPE["NIST-GOVONLY-NO-TLS10"] for item in versions_exp.markdown)
    assert any("Kết quả đo được (không tính vào đánh giá): Không đạt" in item.value for item in versions_exp.caption)
    assert next(metric for metric in app.metric if metric.label == "Chưa đủ dữ liệu").value == "0"
    counts = next(item.value for item in app.markdown if "Ngoài phạm vi đo 2" in item.value)
    assert "Chưa đủ dữ liệu 0" in counts and "Không đạt 0" in counts


def test_dashboard_scan_flow_two_domains_and_rejected(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    dom_uuid_1 = "11111111-1111-4111-8111-111111111111"
    dom_uuid_2 = "22222222-2222-4222-8222-222222222222"
    job_uuid_1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    job_uuid_2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    posted_jobs = []
    jobs_store = []

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        req = httpx.Request(method, url)
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if path == "/api/v1/summary":
            return httpx.Response(200, json={"domains": 1, "jobs": {}, "results": 0, "findings": {}}, request=req)
        if path == "/api/v1/domains/import":
            return httpx.Response(200, json={
                "created": [{"id": dom_uuid_1, "name": "portal.example.vn", "source": "dashboard", "created_at": "2026-12-04T00:00:00Z"}],
                "duplicates": ["truong.example.vn"],
                "rejected": [{"index": 2, "value": "bad input", "reason": "Tên miền không hợp lệ"}],
            }, request=req)
        if path == "/api/v1/domains":
            return httpx.Response(200, json=[
                {"id": dom_uuid_2, "name": "truong.example.vn", "source": "dashboard", "created_at": "2026-12-04T00:00:00Z"},
            ], request=req)
        if path == "/api/v1/scan-jobs" and method == "POST":
            payload = kwargs.get("json") or {}
            posted_jobs.append(payload)
            idx = len(posted_jobs)
            job_id = job_uuid_1 if idx == 1 else job_uuid_2
            domain_name = "portal.example.vn" if payload["domain_id"] == dom_uuid_1 else "truong.example.vn"
            job = {
                "id": job_id,
                "domain_id": payload["domain_id"],
                "domain_name": domain_name,
                "status": "queued",
                "config": payload.get("config", {"port": 443, "timeout_seconds": 30}),
                "error": None,
                "created_at": "2026-12-04T00:00:00Z",
                "started_at": None,
                "finished_at": None,
                "revision": 1,
            }
            jobs_store.insert(0, job)
            return httpx.Response(201, json=job, request=req)
        if path == "/api/v1/scan-jobs" and method == "GET":
            return httpx.Response(200, json=jobs_store, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    go_to(app, "Quét tên miền")
    assert not app.exception

    adv_exp = next(exp for exp in app.expander if exp.label == "Tùy chọn nâng cao")
    assert not adv_exp.proto.expanded

    area = next(item for item in app.text_area if item.label == "Tên miền hoặc đường dẫn website")
    area.set_value("portal.example.vn\nhttps://truong.example.vn/\nbad input")
    next(btn for btn in app.button if btn.label == "Quét ngay").click().run()
    assert not app.exception

    assert posted_jobs == [
        {"domain_id": dom_uuid_1, "config": {"port": 443, "timeout_seconds": 30}},
        {"domain_id": dom_uuid_2, "config": {"port": 443, "timeout_seconds": 30}},
    ]
    success_text = "\n".join(item.value for item in app.success)
    assert "portal.example.vn — Đã đưa vào hàng chờ" in success_text
    assert "truong.example.vn — Đã đưa vào hàng chờ" in success_text
    assert not UUID_RE.search(success_text)

    warning_text = "\n".join(item.value for item in app.warning)
    assert "bad input" in warning_text
    assert "Tên miền không hợp lệ" in warning_text
    assert not UUID_RE.search(warning_text)


def test_dashboard_scan_continues_after_20_domains(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    posted_jobs = []
    domains = []

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        req = httpx.Request(method, url)
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if path == "/api/v1/summary":
            return httpx.Response(200, json={"domains": 0, "jobs": {}, "results": 0, "findings": {}}, request=req)
        if path == "/api/v1/domains/import":
            names = (kwargs.get("json") or {}).get("domains") or []
            if domains:
                return httpx.Response(200, json={"created": [], "duplicates": names, "rejected": []}, request=req)
            domains.extend(
                {"id": f"00000000-0000-4000-8000-{i:012d}", "name": name, "source": "dashboard", "created_at": "2026-12-04T00:00:00Z"}
                for i, name in enumerate(names, start=1)
            )
            return httpx.Response(200, json={"created": domains, "duplicates": [], "rejected": []}, request=req)
        if path == "/api/v1/domains":
            return httpx.Response(200, json=domains, request=req)
        if path == "/api/v1/scan-jobs" and method == "POST":
            payload = kwargs.get("json") or {}
            posted_jobs.append(payload)
            return httpx.Response(201, json={
                "id": f"10000000-0000-4000-8000-{len(posted_jobs):012d}",
                "domain_id": payload["domain_id"],
                "domain_name": f"site{len(posted_jobs)}.vn",
                "status": "queued",
                "config": payload["config"],
                "error": None,
                "created_at": "2026-12-04T00:00:00Z",
                "started_at": None,
                "finished_at": None,
                "revision": 1,
            }, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    go_to(app, "Quét tên miền")
    area = next(item for item in app.text_area if item.label == "Tên miền hoặc đường dẫn website")
    area.set_value("\n".join(f"site{i}.vn" for i in range(1, 26)))
    next(btn for btn in app.button if btn.label == "Quét ngay").click().run()
    assert not app.exception
    assert len(posted_jobs) == 20
    warning_text = "\n".join(item.value for item in app.warning)
    assert "20" in warning_text and "Còn 5 tên miền" in warning_text
    next(btn for btn in app.button if btn.label == "Quét ngay").click().run()
    assert not app.exception
    assert [job["domain_id"] for job in posted_jobs] == [f"00000000-0000-4000-8000-{i:012d}" for i in range(1, 26)]
    assert not app.warning


def test_dashboard_recent_jobs_open_result_and_selector(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    job_id_new = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    job_id_old = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    scan_job_queries = []
    jobs_list = [
        {
            "id": job_id_new,
            "domain_id": "11111111-1111-4111-8111-111111111111",
            "domain_name": "portal.example.vn",
            "status": "completed",
            "config": {"port": 443, "timeout_seconds": 30},
            "error": None,
            "created_at": "2026-12-04T02:00:00Z",
            "started_at": "2026-12-04T02:00:05Z",
            "finished_at": "2026-12-04T02:00:20Z",
            "revision": 3,
        },
        {
            "id": job_id_old,
            "domain_id": "22222222-2222-4222-8222-222222222222",
            "domain_name": "failed.vn",
            "status": "failed",
            "config": {"port": 443, "timeout_seconds": 30},
            "error": {"code": "timeout", "message": "Kết nối hết thời gian"},
            "created_at": "2026-12-04T01:00:00Z",
            "started_at": "2026-12-04T01:00:05Z",
            "finished_at": "2026-12-04T01:00:35Z",
            "revision": 3,
        },
    ]
    older_completed = {**jobs_list[0], "id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
                       "started_at": "2026-12-04T02:00:04Z"}
    jobs_list.insert(1, older_completed)
    report_payload = {
        "domain": {"id": "11111111-1111-4111-8111-111111111111", "name": "portal.example.vn"},
        "job": jobs_list[0],
        "events": [],
        "results": [],
    }

    def request(method, url, **kwargs):
        parsed = urlsplit(url)
        req = httpx.Request(method, url)
        if parsed.path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if parsed.path == "/api/v1/summary":
            return httpx.Response(200, json={"domains": 2, "jobs": {"completed": 1, "failed": 1}, "results": 0, "findings": {}}, request=req)
        if parsed.path == "/api/v1/scan-jobs":
            scan_job_queries.append((parsed.query, kwargs.get("params")))
            params = kwargs.get("params") or {}
            rows = jobs_list
            if params.get("domain_id"):
                rows = [job for job in rows if job["domain_id"] == params["domain_id"]]
            if params.get("status"):
                rows = [job for job in rows if job["status"] == params["status"]]
            return httpx.Response(200, json=rows, request=req)
        if parsed.path == f"/api/v1/scan-jobs/{job_id_new}/report":
            return httpx.Response(200, json=report_payload, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)
    monkeypatch.setattr(httpx, "get", lambda url, **kwargs: httpx.Response(200, content=b"ok", request=httpx.Request("GET", url)))
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()

    # Check Overview 3-step guide and button navigation to Quét tên miền
    overview_md = "\n".join(item.value for item in app.markdown)
    assert "Nhập tên miền" in overview_md and "Bấm Quét" in overview_md and "Xem kết quả" in overview_md
    next(btn for btn in app.button if btn.label == "Bắt đầu quét tên miền").click().run()
    assert not app.exception
    assert app.session_state["nav_page"] == "Quét tên miền"

    # Verify recent jobs show Vietnamese statuses + error message, and newest_first=True was queried
    assert any((params or {}).get("newest_first") is True for _, params in scan_job_queries)
    scan_md = "\n".join(item.value for item in app.markdown)
    scan_cap = "\n".join(item.value for item in app.caption)
    assert "✓ Hoàn thành" in scan_md
    assert "✕ Lỗi" in scan_md
    assert "Kết nối hết thời gian" in scan_cap

    # Click "Xem kết quả" for portal.example.vn and verify navigation + preselection + selector label
    app.button(key=f"open-result-{job_id_new}").click().run()
    assert not app.exception
    assert app.session_state["nav_page"] == "Kết quả & báo cáo"
    assert app.session_state["selected_job_id"] == job_id_new

    filter_exp = next(exp for exp in app.expander if exp.label == "Lọc và danh sách tác vụ")
    assert not filter_exp.proto.expanded

    selector = next(item for item in app.selectbox if item.label == "Chọn lượt quét")
    assert selector.value == job_id_new
    assert "portal.example.vn" in selector.options[0]
    assert "Hoàn thành" in selector.options[0]
    assert job_id_new not in selector.options[0]
    assert any(sub.value == "portal.example.vn" for sub in app.subheader)

    # Leave the results page so Streamlit clears the selector widget and reopen the same old job twice.
    for _ in range(2):
        go_to(app, "Quét tên miền")
        app.button(key=f"open-result-{older_completed['id']}").click().run()
        assert not app.exception
        assert app.selectbox(key="results_job_selector").value == older_completed["id"]


def test_dashboard_polling_survives_failed_recent_jobs_fetch(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    recent_status = 503
    jobs = [{"id": "job-1", "status": "queued", "domain_name": "example.vn"}]
    refresh_intervals = []
    fragment = st.fragment

    def track_fragment(*args, run_every=None, **kwargs):
        refresh_intervals.append(run_every)
        return fragment(*args, run_every=run_every, **kwargs)

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        if path == "/api/v1/scan-jobs":
            return httpx.Response(recent_status, json=jobs, request=httpx.Request(method, url))
        payload = {"scan_mode": "live"} if path.endswith("/settings") else []
        return httpx.Response(200, json=payload, request=httpx.Request(method, url))

    monkeypatch.setattr(st, "fragment", track_fragment)
    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    go_to(app, "Quét tên miền")
    assert not app.exception and app.error and refresh_intervals[-1] == 5

    recent_status = 200
    app.run()
    assert not app.exception and not app.error and refresh_intervals[-1] == 5

    recent_status = 503
    app.run()
    assert not app.exception and app.error and refresh_intervals[-1] == 5

    recent_status = 200
    jobs.clear()
    app.run()
    assert not app.exception and not app.error and refresh_intervals[-1] is None


def test_dashboard_polish_layout_formatting_and_risk_levels(monkeypatch):
    import tomllib
    import pyarrow as pa

    config = tomllib.loads(Path(".streamlit/config.toml").read_text(encoding="utf-8"))
    assert config["client"]["toolbarMode"] == "minimal"
    assert config["theme"]["baseFontSize"] >= 15

    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    assessments = [
        {
            "domain": "highrisk.vn",
            "mode": "live",
            "observed_at": "2026-12-04T19:47:58Z",
            "risk_score": 155.0,
            "coverage": {
                "ratio": 1.0,
                "standards": {
                    "nist-2019": {"status": "NON_COMPLIANT"},
                    "bsi-2026": {"status": "TRANSITIONAL"},
                },
            },
        },
        {
            "domain": "missingscore.vn",
            "mode": "live",
            "observed_at": "2026-12-04T19:47:58Z",
            "risk_score": None,
            "coverage": {
                "ratio": 0.0,
                "standards": {
                    "nist-2019": {"status": "INDETERMINATE"},
                    "bsi-2026": {"status": "INDETERMINATE"},
                },
            },
        },
    ]

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        req = httpx.Request(method, url)
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if path == "/api/v1/summary":
            return httpx.Response(200, json={
                "domains": 6602,
                "jobs": {"queued": 2, "running": 3, "completed": 6748, "failed": 5},
                "results": 6753,
                "findings": {"fail": 632, "unknown": 212535},
            }, request=req)
        if path == "/api/v1/assessments":
            return httpx.Response(200, json=assessments, request=req)
        if path == "/api/v1/statistics":
            return httpx.Response(200, json={
                "domains": 0, "tls_version": {},
                "tls13_supported": {"count": 0, "measured": 0, "share": 0},
                "hsts": {"count": 0, "measured": 0, "share": 0},
                "tls10_accepted": {"count": 0, "measured": 0, "share": 0},
                "standards": {"nist-2019": {}, "bsi-2026": {}},
                "risk_score": {"median": None, "histogram": dict.fromkeys(("0", "1-19", "20-39", "40-59", "60-79", "80+", "null"), 0)},
                "top_failing_rules": [],
            }, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    assert not app.exception

    # Overview: hero present, formatted numbers, Vietnamese finding text
    overview_md = "\n".join(item.value for item in app.markdown)
    assert '<div class="hero">' in overview_md
    assert '<div class="mode-bar mode-live">' in overview_md
    assert "6.753 quan sát · 632 kết quả không đạt · 212.535 chưa đủ dữ liệu" in overview_md
    assert "finding fail" not in overview_md and "finding unknown" not in overview_md
    assert [(m.label, m.value) for m in app.metric] == [
        ("Tên miền", "6.602"),
        ("Đang xử lý", "5"),
        ("Hoàn thành", "6.748"),
        ("Tác vụ lỗi", "5"),
    ]

    # Non-overview pages: no hero, compact page header + compact safety bar
    for target in ("Quét tên miền", "Thống kê", "Kết quả & báo cáo"):
        go_to(app, target)
        assert not app.exception
        page_md = "\n".join(item.value for item in app.markdown)
        assert '<div class="hero">' not in page_md
        assert '<div class="page-header">' in page_md
        assert '<div class="mode-bar mode-live">' in page_md

    # Results table: risk level column, missing score rendered as "—", NIST/BSI columns present
    df_el = app.dataframe[0]
    df_val = df_el.value
    assert list(df_val.columns) == [
        "Tên miền", "Chế độ", "Thời điểm đo", "Điểm rủi ro", "Mức rủi ro",
        "Độ đầy đủ", "NIST SP 800-52r2", "BSI TR-02102-2",
    ]
    assert list(df_val["Mức rủi ro"]) == ["Rất cao", "Chưa có điểm"]
    assert df_el.proto.placeholder == "—"
    display_df = pa.ipc.open_stream(df_el.proto.arrow_data.styler.display_values).read_all().to_pandas()
    assert list(display_df["Điểm rủi ro"]) == ["155", "—"]


def test_dashboard_transitional_warning_tone_baseline_notice_and_glossary(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    assessments = [{
        "domain": "mixed.vn",
        "mode": "baseline",
        "observed_at": "2026-04-04T17:00:00Z",
        "risk_score": 10.0,
        "coverage": {
            "ratio": 1.0,
            "standards": {
                "nist-2019": {"status": "NON_COMPLIANT"},
                "bsi-2026": {"status": "TRANSITIONAL"},
            },
        },
    }]
    report_payload = {
        "domain": {"id": "dom-1", "name": "mixed.vn"},
        "job": {"id": "job-1", "domain_name": "mixed.vn", "status": "completed", "created_at": "2026-04-04T17:00:00Z", "error": None},
        "events": [],
        "results": [{
            "id": "res-1",
            "status": "success",
            "parameters": {"mode": "baseline"},
            "endpoint": {"ip": "127.0.0.1", "port": 443},
            "finished_at": "2026-04-04T17:00:00Z",
            "normalized": {"negotiated_version": "TLSv1.2", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                           "certificate_verified": True},
            "raw": {},
            "error": None,
            "evaluations": [{
                "id": "eval-1",
                "ruleset_version": "test-rules",
                "risk_score": 10.0,
                "coverage": assessments[0]["coverage"],
                "findings": [
                    {"rule_id": "BSI-NO-TLS10", "status": "fail", "evidence": [{"value": True, "reason": "criterion_not_met"}],
                     "rule_source": {"document": "BSI TR-02102-2", "pack": "bsi-2026@1", "section": "3.2", "requirement_level": "recommendation"}},
                ],
            }],
        }],
    }

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        req = httpx.Request(method, url)
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if path == "/api/v1/assessments":
            return httpx.Response(200, json=assessments, request=req)
        if path == "/api/v1/scan-jobs":
            return httpx.Response(200, json=[report_payload["job"]], request=req)
        if path == "/api/v1/scan-jobs/job-1/report":
            return httpx.Response(200, json=report_payload, request=req)
        if path == "/api/v1/statistics/percentile":
            return httpx.Response(200, json={"lower": 0.5, "measured": 10}, request=req)
        if path == "/api/v1/statistics":
            return httpx.Response(200, json={"observed_to": "2026-04-14T17:00:00+00:00"}, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)
    monkeypatch.setattr(httpx, "get", lambda url, **kwargs: httpx.Response(200, content=b"ok", request=httpx.Request("GET", url)))
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()

    go_to(app, "Kết quả & báo cáo")
    assert not app.exception
    md_text = "\n".join(item.value for item in app.markdown)
    assert ":red-badge[✕ Không đạt yêu cầu bắt buộc]" in md_text
    assert ":orange-badge[▲ Có khuyến nghị chưa đạt]" in md_text
    assert ":red-badge[✕ Có khuyến nghị chưa đạt]" not in md_text
    assert any("Baseline (dữ liệu lịch sử): dữ liệu thu thập trước đó" in item.value for item in app.info)
    assert any("So với Baseline (dữ liệu lịch sử) .vn (15/04/2026):" in item.value for item in app.caption)

    styler_css = app.dataframe[0].proto.arrow_data.styler.styles
    assert "#FEE2E2" in styler_css
    assert "#FEF3C7" in styler_css

    go_to(app, "Thuật ngữ")
    assert not app.exception
    glossary_md = "\n".join(item.value for item in app.markdown)
    assert "Đạt" in glossary_md and "Không đạt" in glossary_md and "Chưa đủ dữ liệu" in glossary_md
    assert "NIST SP 800-52r2" in glossary_md and "BSI TR-02102-2" in glossary_md
    assert any(item.value == RISK_LEVEL_LEGEND for item in app.markdown)
    assert not app.dataframe
    assert any("Hiển thị 35/35 thuật ngữ." == item.value for item in app.caption)

    search_input = next(item for item in app.text_input if item.label == "Tìm thuật ngữ")
    search_input.set_value("trung vi").run()
    assert not app.exception
    assert any("Hiển thị 1/35 thuật ngữ." == item.value for item in app.caption)
    assert any(item.value.startswith("**Trung vị (Median)**") for item in app.markdown)

    go_to(app, "Cập nhật")
    assert not app.exception
    updates_md = "\n".join(item.value for item in app.markdown)
    assert "POODLE" in updates_md and "Thông tư 39/2017/TT-BTTTT" in updates_md
    assert not app.dataframe


def test_dashboard_second_ui_round_results_percentile_probe_and_sources(monkeypatch):
    monkeypatch.setenv("API_URL", "http://127.0.0.1")
    assessments = [
        {
            "domain": "alpha.vn",
            "ip": "203.0.113.10",
            "mode": "live",
            "observed_at": "2026-12-05T03:00:00Z",
            "risk_score": 50.0,
            "coverage": {
                "ratio": 0.96,
                "standards": {
                    "nist-2019": {"status": "NON_COMPLIANT"},
                    "bsi-2026": {"status": "TRANSITIONAL"},
                },
            },
        },
        {
            "domain": "beta.vn",
            "ip": "203.0.113.20",
            "mode": "live",
            "observed_at": "2026-12-05T02:00:00Z",
            "risk_score": 15.0,
            "coverage": {
                "ratio": 0.96,
                "standards": {
                    "nist-2019": {"status": "COMPLIANT"},
                    "bsi-2026": {"status": "COMPLIANT"},
                },
            },
        },
    ]
    report_payload = {
        "domain": {"id": "dom-1", "name": "alpha.vn"},
        "job": {
            "id": "job-round2",
            "domain_name": "alpha.vn",
            "status": "completed",
            "created_at": "2026-12-05T03:00:00Z",
            "error": None,
        },
        "events": [],
        "results": [{
            "id": "res-round2",
            "status": "success",
            "parameters": {"mode": "live"},
            "endpoint": {"ip": "203.0.113.10", "port": 443},
            "finished_at": "2026-12-05T03:00:00Z",
            "normalized": {
                "negotiated_version": "TLSv1.3",
                "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                "certificate_verified": True,
            },
            "raw": {},
            "error": None,
            "evaluations": [{
                "id": "eval-round2",
                "ruleset_version": "test-rules",
                "risk_score": 50.0,
                "coverage": assessments[0]["coverage"],
                "findings": [
                    {
                        "rule_id": "NIST-CERT-VERSION",
                        "status": "pass",
                        "evidence": [{
                            "path": "observation.certificate_version",
                            "value": 3,
                            "reason": "criterion_met",
                            "probe": {"kind": "handshake", "ip": "203.0.113.10", "tls_version": "1.3", "index": 0},
                            "conditions": {"tls_version": "1.3"},
                        }],
                        "rule_source": {
                            "document": "SP 800-52 Rev.2",
                            "pack": "nist-2019@1.1.0-draft",
                            "section": "3.2.1",
                            "page": "10",
                            "version": "Rev.2",
                            "date": "2019-08",
                            "requirement_level": "criterion",
                        },
                    },
                    {
                        "rule_id": "rfc6797.hsts",
                        "status": "fail",
                        "evidence": [{"path": "normalized.http", "value": {"hsts": []}, "reason": "criterion_not_met"}],
                        "rule_source": {
                            "document": "RFC 6797",
                            "version": "2012",
                            "section": "6.1, 8.1",
                        },
                    },
                    {
                        "rule_id": "project.certificate_trust",
                        "status": "pass",
                        "evidence": [{"path": "normalized.certificate_verified", "value": True, "reason": "criterion_met"}],
                        "rule_source": {
                            "document": "TLS VN prototype policy",
                            "version": "2",
                            "section": "P.1",
                            "title": "Xác minh độ tin cậy của chứng chỉ TLS",
                        },
                    },
                    {
                        "rule_id": "NIST-GOVONLY-NO-TLS10",
                        "status": "not_applicable",
                        "evidence": [{"value": None, "reason": "out_of_scope", "observed_status": "fail"}],
                        "rule_source": {"pack": "nist-2019@1"},
                    },
                ],
            }],
        }],
    }
    non_comparable_reason = "Độ phủ quy tắc của tập baseline thấp hơn kết quả Live ở các nhóm: hsts."
    evaluations = report_payload["results"][0]["evaluations"]
    evaluations.append({**evaluations[0], "id": "eval-previous", "ruleset_version": "old-rules", "risk_score": 80})
    assessment_filters = []
    export_filters = []
    percentile_ids = []

    def request(method, url, **kwargs):
        path = urlsplit(url).path
        req = httpx.Request(method, url)
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "live"}, request=req)
        if path == "/api/v1/assessments":
            params = kwargs["params"]
            assessment_filters.append(params)
            rows = [row for row in assessments if params.get("q", "").casefold() in row["domain"]]
            return httpx.Response(200, json=rows, request=req)
        if path == "/api/v1/scan-jobs":
            return httpx.Response(200, json=[report_payload["job"]], request=req)
        if path == "/api/v1/scan-jobs/job-round2/report":
            return httpx.Response(200, json=report_payload, request=req)
        if path == "/api/v1/statistics/percentile":
            assert kwargs["params"]["result_id"] == "res-round2"
            percentile_ids.append(kwargs["params"]["evaluation_id"])
            return httpx.Response(200, json={
                "comparable": False,
                "measured": 0,
                "reason": non_comparable_reason,
            }, request=req)
        return httpx.Response(200, json=[], request=req)

    monkeypatch.setattr(httpx, "request", request)

    def download(url, **kwargs):
        parsed = urlsplit(url)
        if parsed.path == "/api/v1/assessments/export":
            export_filters.append(parse_qs(parsed.query))
        return httpx.Response(200, content=b"ok", request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", download)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()

    go_to(app, "Kết quả & báo cáo")
    assert not app.exception
    assert percentile_ids == ["eval-round2", "eval-previous"]
    history = next(exp for exp in app.expander if exp.label == "Lần chấm trước (bộ quy tắc cũ)")
    assert not history.proto.expanded
    assert app.metric[0].value == "50" and history.metric[0].value == "80"
    assert [box.key for box in app.selectbox if box.label == "Xem cách sửa cho quy tắc"] == [
        "fix-eval-round2", "fix-eval-previous",
    ]

    # Assessments table includes Điểm đo (IP) when API rows provide ip, and filters by Tìm theo tên miền
    table_df = app.dataframe[0].value
    assert list(table_df.columns) == [
        "Tên miền", "Điểm đo (IP)", "Chế độ", "Thời điểm đo", "Điểm rủi ro", "Mức rủi ro",
        "Độ đầy đủ", "NIST SP 800-52r2", "BSI TR-02102-2",
    ]
    assert list(table_df["Tên miền"]) == ["alpha.vn", "beta.vn"]
    assert list(table_df["Điểm đo (IP)"]) == ["203.0.113.10", "203.0.113.20"]

    domain_filter = next(item for item in app.text_input if item.label == "Tìm theo tên miền")
    domain_filter.set_value("BETA").run()
    assert not app.exception
    assert list(app.dataframe[0].value["Tên miền"]) == ["beta.vn"]
    assert assessment_filters[-1] == {"q": "BETA", "limit": 100}
    rule_filter = next(item for item in app.selectbox if item.label == "Quy tắc không đạt")
    rule_filter.set_value("rfc6797.hsts").run()
    assert assessment_filters[-1] == {"q": "BETA", "failed_rule": "rfc6797.hsts", "limit": 100}
    next(button for button in app.button if button.label == "Chuẩn bị CSV tổng hợp").click().run()
    assert export_filters == [{"format": ["csv"], "q": ["BETA"], "failed_rule": ["rfc6797.hsts"]}]

    domain_filter.set_value("khongtontai").run()
    assert not app.exception
    assert any(item.value == "Chưa có đánh giá phù hợp với bộ lọc." for item in app.caption)
    domain_filter.set_value("").run()

    # Percentile comparability: comparable=False shows reason caption instead of percentile line
    assert any(item.value == non_comparable_reason for item in app.caption)
    assert not any(item.value.startswith("So với Baseline") for item in app.caption)

    # Out-of-scope purple consistency in standard cards, topic OOS box, and all-rules table
    md_text = "\n".join(item.value for item in app.markdown)
    assert ":violet-badge[◇ Ngoài phạm vi đo" in md_text
    all_rules_exp = next(exp for exp in app.expander if exp.label.startswith("Tất cả quy tắc"))
    all_table = all_rules_exp.dataframe[0].value
    assert set(all_table.loc[all_table["Mã quy tắc"] == "rfc6797.hsts", "Tiêu chuẩn"]) == {"RFC 6797"}
    assert set(all_table.loc[all_table["Mã quy tắc"] == "project.certificate_trust", "Tiêu chuẩn"]) == {"Quy tắc đồ án"}
    assert "#E0E7FF" in all_rules_exp.dataframe[0].proto.arrow_data.styler.styles

    # Rule detail view: probe, conditions, rule_source version/date, and RFC 6797 vs Quy tắc đồ án labels
    selector = next(item for item in app.selectbox if item.label == "Xem bằng chứng theo quy tắc")
    selector.set_value("NIST-CERT-VERSION").run()
    assert not app.exception
    assert any("Phép đo: Bắt tay TLS chính, IP 203.0.113.10, phiên bản TLS 1.3, mục #0" in item.value for item in app.caption)
    assert any("Điều kiện áp dụng: Phiên bản TLS = TLS 1.3" in item.value for item in app.caption)
    assert any("SP 800-52 Rev.2 · mục 3.2.1, tr. 10 · phiên bản Rev.2 · 2019-08" in item.value for item in app.markdown)

    selector.set_value("rfc6797.hsts").run()
    assert not app.exception
    assert any("rfc6797.hsts · RFC 6797" in item.value for item in app.caption)
    assert not any(item.value.startswith("Phép đo:") for item in app.caption)
    assert not any(item.value.startswith("Điều kiện áp dụng:") for item in app.caption)
    assert any("RFC 6797 · mục 6.1, 8.1 · phiên bản 2012" in item.value for item in app.markdown)

    selector.set_value("project.certificate_trust").run()
    assert not app.exception
    assert any("project.certificate_trust · Quy tắc đồ án" in item.value for item in app.caption)
