from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from backend.models import Domain
from dashboard.labels import FINDING_STATUS_MEANINGS, RULE_LABELS
from dashboard.view import contextual_notes, filter_rule_catalog, rule_catalog_row, version_transition_rows
from reports.remediation import build_remediation_plan
from test_statistics import add_observation


RULES = [
    {"id": "NIST-CERT-AIA-OCSP", "standard": "nist-2019", "section": "3.2", "page": "9, 12",
     "requirement_level": "criterion", "risk_group": "certificate", "risk_weight": 20,
     "out_of_scope": False, "url": "https://example.test/nist"},
    {"id": "BSI-CERT-SIG13", "standard": "bsi-2026", "section": "3.6", "page": 15,
     "requirement_level": "recommendation", "risk_group": "certificate", "risk_weight": 10,
     "out_of_scope": False, "effective_from": "2026-01-01", "url": "https://example.test/bsi"},
    {"id": "rfc6797.hsts", "standard": "rfc6797", "section": "6.1", "page": None,
     "requirement_level": "criterion", "risk_group": "hsts", "risk_weight": 15,
     "out_of_scope": False, "url": "https://example.test/rfc"},
]


def failed(rule_id, level="criterion", **source):
    return {"rule_id": rule_id, "status": "fail", "rule_source": {"requirement_level": level, **source}}


def test_filter_rule_catalog():
    assert filter_rule_catalog(RULES) == RULES
    assert filter_rule_catalog(RULES, query="  Chung CHI  ") == RULES[:2]
    assert filter_rule_catalog(RULES, "bsi-2026", "chung chi") == RULES[1:2]
    assert filter_rule_catalog(RULES, "nist-2019", "hsts") == []
    assert filter_rule_catalog(RULES, query="RFC 6797") == RULES[2:]
    assert rule_catalog_row(RULES[0]) == {
        "Mã quy tắc": "NIST-CERT-AIA-OCSP",
        "Tên quy tắc": RULE_LABELS["NIST-CERT-AIA-OCSP"],
        "Tiêu chuẩn": "NIST SP 800-52r2",
        "Mục / trang": "mục 3.2, tr. 9, 12",
        "Mức yêu cầu": "Bắt buộc",
        "Nhóm rủi ro": "certificate",
        "Trọng số": 20,
        "Ngoài phạm vi": "Không",
    }


@pytest.mark.parametrize("status, payload", [(200, RULES), (200, None), (503, {"detail": "unavailable"})])
def test_glossary_rules_tab(monkeypatch, status, payload):
    def request(method, url, **kwargs):
        path = urlsplit(url).path
        if path == "/api/v1/rules":
            assert method == "GET"
            return httpx.Response(status, json=payload) if payload is not None else httpx.Response(status, content="null")
        if path == "/api/v1/settings":
            return httpx.Response(200, json={"scan_mode": "demo"})
        return httpx.Response(200, json=[])

    monkeypatch.setattr(httpx, "request", request)
    app = AppTest.from_file(str(Path("dashboard/app.py").resolve()), default_timeout=30).run()
    app.session_state["pending_page"] = "Thuật ngữ"
    app.run()
    assert not app.exception
    if payload == RULES:
        assert app.tabs[1].label == "Bộ quy tắc (3)"
        assert list(app.dataframe[0].value["Mã quy tắc"]) == [rule["id"] for rule in RULES]
        assert any("Nếu không đạt thì có rủi ro gì?" in element.value for element in app.markdown)
        next(field for field in app.text_input if field.label == "Tìm quy tắc").set_value("hsts").run()
        assert not app.exception
        assert app.tabs[1].label == "Bộ quy tắc (3)"
        assert list(app.dataframe[0].value["Mã quy tắc"]) == ["rfc6797.hsts"]
        assert any("Strict-Transport-Security" in block.value for block in app.code)
    else:
        assert not app.error
        assert any(caption.value == "Chưa tải được danh mục quy tắc" for caption in app.caption)


def test_version_transition_uses_latest_valid_pair_per_domain(client):
    with client.app.state.sessions() as db:
        def observations(name, *rows):
            domain = Domain(name=name, source="fixture")
            db.add(domain)
            db.flush()
            for mode, day, version, status in rows:
                add_observation(db, domain.id, mode=mode, day=day, score=0, status=status,
                                normalized={"negotiated_version": version} if version else {})

        observations("changed.vn",
                     ("baseline", 1, "TLSv1", "success"), ("baseline", 2, "TLSv1.2", "success"),
                     ("baseline", 3, "TLSv1.1", "error"), ("live", 4, "TLSv1.2", "success"),
                     (None, 5, "TLSv1.3", "partial"), ("live", 6, "TLSv1.1", "timeout"),
                     ("demo", 7, "TLSv1", "success"))
        observations("also-changed.vn", ("baseline", 2, "TLSv1.2", "success"), ("live", 5, "TLSv1.3", "success"))
        observations("same.vn", ("baseline", 2, "TLSv1.3", "success"), ("live", 5, "TLSv1.3", "success"))
        observations("older-only.vn", ("baseline", 2, "TLSv1.2", "success"),
                     ("live", 4, "TLSv1.3", "success"), ("live", 5, None, "partial"))
        observations("live-only.vn", ("live", 5, "TLSv1.3", "success"))
        observations("baseline-only.vn", ("baseline", 2, "TLSv1.2", "success"))
        db.commit()

    expected = {"pairs": 3, "matrix": {"TLSv1.2": {"TLSv1.3": 2}, "TLSv1.3": {"TLSv1.3": 1}}}
    for mode in ("live", "baseline"):
        response = client.get("/api/v1/statistics", params={"mode": mode})
        assert response.status_code == 200
        assert response.json()["version_transition"] == expected


def test_version_transition_rows_fill_empty_cells():
    assert version_transition_rows({"TLSv1.2": {"TLSv1.3": 2}, "TLSv1.3": {"TLSv1.2": 1}}) == [
        {"Baseline": "TLS 1.2", "Live · TLS 1.2": 0, "Live · TLS 1.3": 2},
        {"Baseline": "TLS 1.3", "Live · TLS 1.2": 1, "Live · TLS 1.3": 0},
    ]
    assert version_transition_rows({}) == []


def test_remediation_plan_merges_configs_options_and_certificate_actions():
    findings = [
        failed("NIST-NO-SSL"), failed("BSI-NO-SSL"),
        failed("NIST-NO-3DES"), failed("NIST-ETM-CBC"), failed("BSI-CBC-ETM"),
        failed("NIST-CIPHER13-LIST"), failed("NIST-COMPRESSION"),
        failed("NIST-EMS"), failed("BSI-EMS"), failed("BSI-CLIENT-RENEG"),
        failed("NIST-CERT-AIA-OCSP"), failed("NIST-RSA-MINIMUM"), failed("BSI-RSA-MINIMUM"),
        failed("NIST-OCSP-STAPLING", out_of_scope=True),
        {"rule_id": "rfc6797.hsts", "status": "pass"},
    ]
    plan = build_remediation_plan(" HTTPS://TênMiền.vn.:443/path?q=test ", findings)
    nginx = plan["nginx"]
    apache = plan["apache"]
    assert nginx.count("ssl_protocols ") == nginx.count("ssl_ciphers ") == 1
    assert apache.count("SSLProtocol ") == apache.count("SSLCipherSuite SSL ") == 1
    assert "SSLCipherSuite TLSv1.3 " in apache
    assert "ssl_conf_command Ciphersuites " in nginx
    assert [line for line in nginx.splitlines() if line.startswith("ssl_conf_command Options")] == [
        "ssl_conf_command Options EncryptThenMac,-Compression,ExtendedMasterSecret,NoRenegotiation;",
    ]
    assert [line for line in apache.splitlines() if line.startswith("SSLOpenSSLConfCmd Options")] == [
        "SSLOpenSSLConfCmd Options EncryptThenMac,ExtendedMasterSecret,NoRenegotiation",
    ]
    assert "ssl_stapling" not in nginx and "Strict-Transport-Security" not in nginx
    assert len(plan["certificate_actions"]) == 2
    assert any("OCSP" in action for action in plan["certificate_actions"])
    assert not any("cấp lại chứng chỉ" in note for note in plan["notes"])
    host = "tênmiền.vn".encode("idna").decode("ascii")
    assert plan["commands"] == [
        "nginx -t", "apachectl configtest",
        f"openssl s_client -connect {host}:443 -servername {host}", f"curl -sI https://{host}",
    ]


def test_remediation_plan_excludes_scoped_and_non_failing_rules_and_invalid_host():
    plan = build_remediation_plan("bad.vn; id", [
        failed("NIST-GOVONLY-NO-TLS10"),
        {**failed("rfc6797.hsts"), "out_of_scope": True},
        {"rule_id": "NIST-TLS13-SUPPORTED", "status": "unknown"},
    ])
    assert plan == {"nginx": "", "apache": "", "certificate_actions": [], "notes": [], "commands": []}


@pytest.mark.parametrize("issuer, ca", [
    ("CN=R10,O=Let's Encrypt,C=US", "Let's Encrypt"),
    ("CN=WR3,O=Google Trust Services,C=US", "Google Trust Services"),
    ("GTS CA 1P5", "Google Trust Services"),
    ("Let's Encrypt", "Let's Encrypt"),
])
def test_contextual_ocsp_note_for_known_ca(issuer, ca):
    findings = [
        failed("NIST-CERT-AIA-OCSP"),
        failed("NIST-CERT-SAN", "recommendation"),
        failed("BSI-NO-SSL"),
        failed("NIST-GOVONLY-NO-TLS10"),
    ]
    normalized = {"certificate": {"issuer": issuer}}
    note, = contextual_notes(findings, normalized)
    assert ca in note and "đã bỏ OCSP" in note and "duy nhất" in note
    findings.append(failed("NIST-RSA-MINIMUM"))
    note, = contextual_notes(findings, normalized)
    assert "Còn quy tắc bắt buộc khác của NIST không đạt." in note


def test_contextual_notes_not_listed_and_ocsp_without_matching_ca():
    findings = [failed("NIST-CERT-AIA-OCSP"), {"rule_id": "BSI-GROUP13-LIST", "status": "not_listed"}]
    assert contextual_notes(findings, {"certificate": {"issuer": "CN=Another CA,O=Example Corp"}}) == [
        FINDING_STATUS_MEANINGS["not_listed"],
    ]
    assert contextual_notes(findings[:1], {}) == []
    assert contextual_notes([{"rule_id": "NIST-CERT-AIA-OCSP", "status": "pass"}],
                            {"certificate": {"issuer": "Let's Encrypt"}}) == []


def test_merged_nginx_config_uses_only_valid_server_directives():
    # Static stand-in for `nginx -t`: every rule failing at once, then check names, syntax and single-valued directives.
    from dashboard.labels import RULE_LABELS
    plan = build_remediation_plan("example.vn", [{"rule_id": rule, "status": "fail"} for rule in RULE_LABELS])
    allowed = {"ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_conf_command", "ssl_ecdh_curve",
               "ssl_session_tickets", "ssl_stapling", "ssl_stapling_verify", "ssl_trusted_certificate",
               "ssl_certificate", "ssl_certificate_key", "ssl_early_data", "add_header", "resolver", "http2"}
    lines = [line.strip() for line in plan["nginx"].splitlines() if line.strip() and not line.strip().startswith("#")]
    assert lines
    for line in lines:
        assert line.endswith(";") and line.count(";") == 1, line
        assert line.split()[0] in allowed, line
    names = [line.split()[0] for line in lines]
    for single in allowed - {"ssl_conf_command", "add_header", "ssl_certificate", "ssl_certificate_key"}:
        assert names.count(single) <= 1, single
    commands = [line.split()[1] for line in lines if line.startswith("ssl_conf_command ")]
    assert len(commands) == len(set(commands))
