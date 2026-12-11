import csv
import html
import io
import json
import math
from collections import Counter
from urllib.parse import urlsplit

from backend.statistics import risk_bin
from dashboard.labels import (
    P256_CA_ADVISORY,
    FINDING_STATUS_LABELS,
    FINDING_STATUS_MEANINGS,
    OUT_OF_SCOPE,
    OUT_OF_SCOPE_LABEL,
    RULE_ADVICE,
    STANDARD_LABELS,
    SUMMARY_STATUS_MEANINGS,
)
from dashboard.view import (
    JOB_STATUS_LABELS,
    MISSING,
    observed_status,
    STATUS_ICONS,
    certificate_summary,
    coverage_percent,
    evidence_reason,
    finding_label,
    finding_row,
    format_evidence_value,
    format_int,
    format_value,
    group_findings,
    is_out_of_scope,
    mode_label,
    observed_time,
    session_summary,
    sorted_findings,
    source_reference,
    standard_counts,
    standard_key,
    summary_label,
    topic_counts_summary,
    topic_label,
    topic_rows,
)
from reports.remediation import snippet_for
from reports.risks import risk_for

REPORT_COLUMNS = (
    "domain", "job_id", "result_id", "mode", "observed_at", "tool_version", "observation_status",
    "observation_error", "ruleset", "risk_score", "coverage", "rule", "status", "severity",
    "evidence", "rule_source", "recommendation", "label_vi", "status_vi", "standard",
    "requirement_level", "observed_value", "reason", "advice_vi", "topic_vi", "nginx", "apache", "probe",
)
ASSESSMENT_COLUMNS = (
    "domain", "job_id", "result_id", "mode", "observed_at", "tls_version", "cipher", "ip",
    "nist_status", "bsi_status", "risk_score", "coverage_ratio", "fail_count", "unknown_count",
    "fail_rules", "ruleset_version",
)
SUMMARY_BADGE_STATUS = {
    "NON_COMPLIANT": "fail",
    "TRANSITIONAL": "warning",
    "INDETERMINATE": "unknown",
    "CORE_PASS_RECOMMENDATIONS_UNKNOWN": "unknown",
    "COMPLIANT": "pass",
}
RISK_LEVEL_LABELS = {
    "0": "Rất thấp", "1-19": "Thấp", "20-39": "Trung bình",
    "40-59": "Trung bình cao", "60-79": "Cao", "80+": "Rất cao", "null": "Chưa có điểm",
}
REPORT_EVIDENCE_REASONS = {
    "covered_by_appendix_D.1": "Bộ mã thuộc Phụ lục D.1 và được đối chiếu theo quy tắc NIST-RSA-KEX-D1.",
    "measured_only_on_tls12": "Phép thử hiện tại chỉ đo trên TLS 1.2, chưa có bằng chứng cho TLS 1.3.",
    "tls12_renegotiation_not_measured": "Chưa có kết quả thử đàm phán lại trên TLS 1.2.",
    "tls12_not_supported": "Điểm đo không hỗ trợ TLS 1.2. TLS 1.3 không có đàm phán lại.",
    "criterion_met_any_context": "Chưa rõ quy tắc có áp dụng hay không, nhưng giá trị quan sát đáp ứng quy tắc trong mọi trường hợp.",
    "https_headers_trust_unproven": "Chưa chứng minh được độ tin cậy của chứng chỉ trên kết nối lấy header HTTPS.",
    "hsts_duplicate_header": "Máy chủ gửi nhiều header HSTS, vi phạm RFC 6797 mục 7.1. Trình duyệt chỉ dùng header đầu tiên.",
    "hsts_invalid_syntax": "Header HSTS sai cú pháp RFC 6797 mục 6.1, nên trình duyệt bỏ qua header này (mục 8.1).",
}


RESULT_STATUS_LABELS = {"success": "Đầy đủ", "partial": "Thiếu một phần dữ liệu",
                        "timeout": "Hết thời gian chờ", "error": "Lỗi"}

def safe_csv(value):
    text = str(value) if value is not None else ""
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def _csv(columns, rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(map(safe_csv, columns))
    writer.writerows(map(safe_csv, row) for row in rows)
    return "\ufeff" + output.getvalue()


def _values(finding):
    return " · ".join(format_evidence_value(item) for item in finding.get("evidence") or []) or MISSING


def _probe_details(finding):
    items = finding.get("evidence") or []
    kinds = dict.fromkeys(item["probe"]["kind"] for item in items if item.get("probe"))
    conditions = dict.fromkeys(
        f"{key} = {format_value(value)}" for item in items for key, value in (item.get("conditions") or {}).items())
    return " · ".join((*kinds, *conditions)) or MISSING


def _reasons(finding):
    reasons = dict.fromkeys(
        REPORT_EVIDENCE_REASONS.get(item["reason"], evidence_reason(item))
        for item in (finding.get("evidence") or []) if item.get("reason")
    )
    if not reasons and finding["status"] == "unknown":
        return evidence_reason({})
    return " · ".join(reasons)


def _advice(finding):
    return RULE_ADVICE.get(finding["rule_id"], "") if finding["status"] == "fail" else ""


def _remediation(finding):
    return (snippet_for(finding["rule_id"]) or {}) if finding["status"] == "fail" else {}


def csv_report(report):
    def rows():
        for result in report["results"]:
            for evaluation in result.get("evaluations") or []:
                for finding in evaluation.get("findings") or []:
                    status = finding["status"]
                    snippet = _remediation(finding)
                    yield (
                        report["domain"]["name"], report["job"]["id"], result["id"],
                        (result.get("parameters") or {}).get("mode") or "live", result.get("finished_at"),
                        result.get("tool_version"), result.get("status"),
                        json.dumps(result.get("error"), ensure_ascii=False), evaluation.get("ruleset_version"),
                        evaluation.get("risk_score"), (evaluation.get("coverage") or {}).get("ratio"),
                        finding["rule_id"], status, finding.get("severity"),
                        json.dumps(finding.get("evidence"), ensure_ascii=False),
                        json.dumps(finding.get("rule_source"), ensure_ascii=False), finding.get("recommendation"),
                        finding_label(finding), FINDING_STATUS_LABELS.get(status, status),
                        "RFC 6797" if finding["rule_id"] == "rfc6797.hsts" else standard_key(finding),
                        (finding.get("rule_source") or {}).get("requirement_level"),
                        _values(finding), _reasons(finding), _advice(finding), topic_label(finding),
                        snippet.get("nginx"), snippet.get("apache"),
                        json.dumps([item["probe"] for item in (finding.get("evidence") or []) if item.get("probe")],
                                   ensure_ascii=False),
                    )

    return _csv(REPORT_COLUMNS, rows())


def csv_assessments(assessments, findings_by_evaluation, *, truncated=False):
    def rows():
        for evaluation, result, domain in assessments:
            coverage = evaluation.coverage or {}
            standards = coverage.get("standards") or {}
            normalized = result.normalized or {}
            findings = [(rule_id, status) for rule_id, status in findings_by_evaluation.get(evaluation.id, [])
                        if rule_id not in OUT_OF_SCOPE]
            failed = [rule_id for rule_id, status in findings if status == "fail"]
            yield (
                domain, result.job_id, result.id, (result.parameters or {}).get("mode") or "live",
                normalized.get("observed_at") or result.finished_at.isoformat(),
                normalized.get("negotiated_version"), normalized.get("negotiated_cipher"),
                (result.endpoint or {}).get("ip"), (standards.get("nist-2019") or {}).get("status"),
                (standards.get("bsi-2026") or {}).get("status"), evaluation.risk_score,
                coverage.get("ratio"), len(failed), sum(status == "unknown" for _, status in findings),
                " ".join(failed), evaluation.ruleset_version,
            )

        if truncated:
            note = f"Ghi chú: CSV chỉ chứa {format_int(len(assessments))} đánh giá đầu tiên."
            yield (note,) + ("",) * (len(ASSESSMENT_COLUMNS) - 1)

    return _csv(ASSESSMENT_COLUMNS, rows())


def _escape(value):
    return html.escape(str(value))


def _fields(items):
    return "<dl>" + "".join(f"<dt>{_escape(key)}</dt><dd>{_escape(value)}</dd>" for key, value in items) + "</dl>"


def _badge(status, label):
    tone = status if status in ("fail", "warning", "unknown", "pass", "out_of_scope") else "neutral"
    icon = "⚠" if status == "warning" else STATUS_ICONS.get(status, "○")
    return f'<span class="badge {tone}"><span class="badge-icon" aria-hidden="true">{icon}</span> {_escape(label)}</span>'


def _http_reference(title, url):
    reference = _escape(title)
    if isinstance(url, str) and url.lower().startswith(("http://", "https://")):
        try:
            if urlsplit(url).hostname:
                return f'<a href="{_escape(url)}">{reference}</a>'
        except ValueError:
            pass
    return reference


def _source(finding):
    source = finding.get("rule_source") or {}
    parts = (source.get("document"), source.get("title"), source_reference(source),
             f'phiên bản {source["version"]}' if source.get("version") else None, source.get("date"))
    return _http_reference(" · ".join(str(part) for part in parts if part) or MISSING, source.get("url"))


def _known_risk(finding):
    risk = risk_for(finding["rule_id"]) if finding["status"] == "fail" else None
    if not risk:
        return ""
    sources = "".join(f"<li>{_http_reference(title, url)}</li>" for title, url in risk["sources"])
    return (f'<h5>Rủi ro đã biết</h5><p><strong>{_escape(risk["attack"])}</strong></p>'
            f'<p>{_escape(risk["risk"])}</p><ul>{sources}</ul>')


def _report_summary(evaluation, findings, counts):
    coverage = evaluation.get("coverage") or {}
    standards = coverage.get("standards") or {}
    groups = group_findings(findings)
    score = evaluation.get("risk_score")
    score = float(score) if score is not None else None
    if score is None or math.isnan(score):
        score, score_text = None, "—"
    elif score.is_integer():
        score_text = f"{int(score):,}".replace(",", ".")
    else:
        score_text = f"{score:.1f}".replace(".", ",")
    metrics = (
        ("Điểm rủi ro quan sát", score_text),
        ("Mức rủi ro", RISK_LEVEL_LABELS[risk_bin(score)]),
        ("Độ đầy đủ", coverage_percent(coverage)),
        ("Số quy tắc cần xử lý", counts["fail"]),
        ("Số quy tắc chưa đủ dữ liệu", counts["unknown"]),
    )
    kpis = "".join(f'<div class="card"><dt>{label}</dt><dd>{_escape(value)}</dd></div>' for label, value in metrics)
    risk_model = _escape(format_value(evaluation.get("risk_model_version")))
    cards = []
    for standard in ("nist-2019", "bsi-2026"):
        summary = standards.get(standard) or {}
        count = standard_counts(summary, groups.get(standard, []))
        status = summary.get("status") or "NOT_ASSESSED"
        meaning = SUMMARY_STATUS_MEANINGS.get(status, "")
        badge = _badge(SUMMARY_BADGE_STATUS.get(status), summary_label(summary))
        labels = {**FINDING_STATUS_LABELS, "out_of_scope": OUT_OF_SCOPE_LABEL}
        breakdown = " · ".join(f"{label} {count.get(status, 0)}" for status, label in labels.items())
        cards.append(
            f'<div class="card"><h4>{STANDARD_LABELS[standard]}</h4>{badge}'
            f'<p>{_escape(meaning)}</p><p>{_escape(breakdown)}</p></div>'
        )
    return (
        f'<h3>Tóm tắt</h3><dl class="kpis">{kpis}</dl><div class="standards">{"".join(cards)}</div>'
        f'<p>Phiên bản mô hình rủi ro · {risk_model}</p>'
        '<p>Điểm rủi ro dựa trên mức phạt quan sát được theo mô hình của đồ án.</p>'
        '<p>Độ đầy đủ là tỷ lệ quy tắc có trạng thái xác định trong tập quy tắc được đánh giá.</p>'
        f'<p>{FINDING_STATUS_MEANINGS["unknown"]}</p>'
    )


def _finding_details(finding):
    row = finding_row(finding)
    advice = _advice(finding) or finding.get("recommendation") or MISSING
    fields = _fields((
        ("Mã quy tắc", row["Mã quy tắc"]),
        ("Tiêu chuẩn", "RFC 6797" if finding["rule_id"] == "rfc6797.hsts" else row["Tiêu chuẩn"]),
        ("Mức yêu cầu", row["Mức yêu cầu"]),
        ("Giá trị quan sát", _values(finding)),
        ("Probe và điều kiện", _probe_details(finding)),
        ("Lý do", _reasons(finding) or "—"),
        ("Khuyến nghị", advice),
    ))
    snippet = _remediation(finding)
    config = "".join(
        f'<p><strong>{label}</strong></p><pre>{_escape(snippet[key])}</pre>'
        for key, label in (("nginx", "Nginx"), ("apache", "Apache")) if snippet.get(key)
    )
    note = f'<p>{_escape(snippet["note"])}</p>' if snippet.get("note") else ""
    return (
        f'<article class="card failed"><h4>{_escape(row["Quy tắc"])}</h4>'
        f'{_badge(finding["status"], row["Trạng thái"])}{fields}'
        f'{_known_risk(finding)}{config}{note}<p><strong>Nguồn quy tắc</strong> {_source(finding)}</p></article>'
    )


def _findings_table(findings):
    columns = ("Quy tắc", "Tiêu chuẩn", "Mức yêu cầu", "Trạng thái", "Giá trị quan sát", "Lý do", "Probe và điều kiện")
    rows = []
    for finding in findings:
        row = finding_row(finding)
        status_cell = _badge(finding["status"], row["Trạng thái"])
        if is_out_of_scope(finding):
            status_cell = _badge("out_of_scope", OUT_OF_SCOPE_LABEL)
        values = (
            f'{_escape(row["Quy tắc"])}<br><small>{_escape(row["Mã quy tắc"])}</small>',
            _escape("RFC 6797" if finding["rule_id"] == "rfc6797.hsts" else row["Tiêu chuẩn"]),
            _escape(row["Mức yêu cầu"]), status_cell,
            _escape(_values(finding)), _escape(_reasons(finding) or "—"), _escape(_probe_details(finding)), _source(finding),
        )
        cells = "".join(f"<td>{value}</td>" for value in values)
        rows.append(f"<tr>{cells}</tr>")
    headers = "".join(f'<th scope="col">{column}</th>' for column in (*columns, "Nguồn"))
    return f'<table><thead><tr>{headers}</tr></thead><tbody>{"".join(rows)}</tbody></table>'


def _topic_section(findings):
    topics = topic_rows(findings)
    if not topics:
        return "<p>Chưa có kết quả đối chiếu quy tắc.</p>"
    blocks = []
    for topic in topics:
        status = topic["status"]
        tone = status if status in ("fail", "unknown", "pass") else "neutral"
        counts_text = topic_counts_summary(topic["counts"], len(topic["out_of_scope"]))
        status_label = FINDING_STATUS_LABELS.get(status, status)
        in_scope = [finding for finding in topic["findings"] if not is_out_of_scope(finding)]
        table_html = (
            f'<div class="table-wrap">{_findings_table(in_scope)}</div>'
            if in_scope
            else '<p class="muted">Không có quy tắc thuộc phạm vi đo trực tiếp trong chủ đề này.</p>'
        )
        oos_html = ""
        if topic["out_of_scope"]:
            items = []
            for oos in topic["out_of_scope"]:
                raw_status = observed_status(oos)
                raw_label = FINDING_STATUS_LABELS.get(raw_status, raw_status)
                items.append(
                    f'<li><strong>{_escape(finding_label(oos))}</strong> '
                    f'<code>{_escape(oos["rule_id"])}</code> — '
                    f'{_escape(OUT_OF_SCOPE[oos["rule_id"]])} '
                    f'<span class="muted">(Kết quả đo được, không tính vào đánh giá: '
                    f'{_escape(raw_label)})</span> '
                    f'<small>{_escape(_probe_details(oos))} · {_source(oos)}</small>{_known_risk(oos)}</li>'
                )
            oos_html = (
                f'<div class="oos-box">'
                f'<div class="oos-header">{_badge("out_of_scope", OUT_OF_SCOPE_LABEL)} '
                f'<span>Không tính vào trạng thái hoặc số lỗi của chủ đề</span></div>'
                f'<ul>{"".join(items)}</ul></div>'
            )
        blocks.append(
            f'<section class="card topic-block topic-{tone}">'
            f'<div class="topic-header"><h4>{_escape(topic["label"])}</h4>'
            f'<div class="topic-meta">{_badge(status, status_label)}'
            f'<span class="topic-counts">{_escape(counts_text)}</span></div></div>'
            f'<p class="topic-desc">{_escape(topic["description"])}</p>'
            f'{table_html}{oos_html}</section>'
        )
    return "".join(blocks)


def _evaluation_report(evaluation):
    findings = sorted_findings(evaluation.get("findings") or [])
    counts = Counter(finding["status"] for finding in findings if not is_out_of_scope(finding))
    failed = "".join(
        _finding_details(finding)
        for finding in findings
        if finding["status"] == "fail" and not is_out_of_scope(finding)
    )
    appendix_table = (
        f'<div class="table-wrap">{_findings_table(findings)}</div>'
        if findings
        else "<p>Chưa có kết quả đối chiếu quy tắc.</p>"
    )
    return (
        f'{_report_summary(evaluation, findings, counts)}'
        f'<h3>Cần xử lý</h3>{failed or "<p>Không ghi nhận quy tắc không đạt.</p>"}'
        f'<h3>Kết quả theo chủ đề</h3>{_topic_section(findings)}'
        '<div class="appendix"><h3>Phụ lục</h3><h4>Bảng đối chiếu toàn bộ quy tắc</h4>'
        f'{appendix_table}</div>'
    )


def _result_report(result):
    normalized = result.get("normalized") or {}
    session = session_summary(normalized, result.get("endpoint") or {}, result.get("finished_at"))
    certificate = certificate_summary(normalized, normalized.get("observed_at") or result.get("finished_at"))
    address = session["Điểm đo"]
    if address == MISSING and session["Cổng"] != MISSING:
        address = f'Chưa có địa chỉ IP · Cổng {session["Cổng"]}'
    mode = (result.get("parameters") or {}).get("mode") or "live"
    evaluations = result.get("evaluations") or []
    versions = ", ".join(dict.fromkeys(format_value(item.get("ruleset_version")) for item in evaluations))
    tool = " ".join(str(part) for part in (result.get("tool_name"), result.get("tool_version")) if part)
    fields = _fields((
        ("Mã kết quả", format_value(result.get("id"))),
        ("Chế độ", mode_label(mode)),
        ("Thời điểm đo", session["Thời điểm đo"]),
        ("Điểm đo", address),
        ("Công cụ và phiên bản", tool or MISSING),
        ("Phiên bản bộ quy tắc", versions or MISSING),
        ("Trạng thái quan sát", RESULT_STATUS_LABELS.get(result.get("status"), format_value(result.get("status")))),
    ))
    body = []
    for index, evaluation in enumerate(evaluations):
        if index == 1:
            body.append("<details><summary>Lần chấm trước (bộ quy tắc cũ)</summary>")
        if len(evaluations) > 1:
            body.append(f'<h3>Bộ quy tắc {_escape(format_value(evaluation.get("ruleset_version")))}</h3>')
        body.append(_evaluation_report(evaluation))
    if len(evaluations) > 1:
        body.append("</details>")
    if not body:
        body.append("<h3>Tóm tắt</h3><p>Chưa có đánh giá quy tắc cho kết quả này.</p><h3>Phụ lục</h3>")
    error = result.get("error")
    error_text = (error.get("message") or error.get("code")) if isinstance(error, dict) else error
    return (
        f'<section class="result"><h2>Điểm đo {_escape(address)}</h2>'
        + (f'<p class="banner">{_escape(mode.upper())} · {_escape(mode_label(mode))}</p>' if mode != "live" else "")
        + fields + (f'<p>{_escape(error_text)}</p>' if error_text else "")
        + (f'<p class="banner">{_escape(P256_CA_ADVISORY)}</p>'
           if (normalized.get("observation_fields") or {}).get("chain_ca_p256") is True else "")
        + f'<h3>Chứng chỉ máy chủ</h3>{_fields(certificate.items())}'
        + "".join(body) + f'<h4>Thông tin phiên</h4>{_fields(session.items())}</section>'
    )


_STYLE = """
@page { size: A4; margin: 15mm; }
body {
    font: 15.5px/1.5 "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    max-width: 1120px;
    margin: 24px auto;
    padding: 0 16px;
    color: #0F172A;
    background: #F8FAFC;
    overflow-wrap: anywhere;
    -webkit-font-smoothing: antialiased;
}
h1, h2, h3, h4 { color: #0F172A; text-wrap: balance; margin-top: 24px; margin-bottom: 8px; }
h1 { color: #1E3A8A; font-size: 1.75rem; margin-top: 0; }
h2, h3 { border-bottom: 1px solid #E2E8F0; padding-bottom: 6px; color: #1E3A8A; }
a { color: #1E3A8A; }
a:focus-visible, summary:focus-visible { outline: 2px solid #1E3A8A; outline-offset: 2px; }
.banner { color: #92400E; background: #FEF3C7; border: 1px solid #FDE68A; border-radius: 8px; font-weight: 600; padding: 8px 12px; }
dl { display: grid; grid-template-columns: minmax(8rem, 12rem) 1fr; gap: 4px 12px; }
dt { font-weight: 600; color: #475569; }
dd { margin: 0; }
.kpis, .standards { display: grid; gap: 12px; margin: 0 0 16px; }
.kpis { grid-template-columns: repeat(auto-fit, minmax(min(100%, 10rem), 1fr)); }
.standards { grid-template-columns: repeat(auto-fit, minmax(min(100%, 18rem), 1fr)); }
.card { min-width: 0; border: 1px solid #E2E8F0; border-radius: 10px; padding: 16px; background: #FFFFFF; }
.card h4 { margin: 0 0 8px; color: #0F172A; }
.card p:last-child { margin-bottom: 0; }
.kpis dd { color: #1E3A8A; font-size: 1.4em; font-weight: 700; font-variant-numeric: tabular-nums; }
.failed { border-left: 4px solid #B91C1C; margin-bottom: 12px; }
.topic-block { margin-bottom: 16px; }
.topic-block.topic-fail { border-left: 4px solid #B91C1C; }
.topic-block.topic-unknown { border-left: 4px solid #D97706; }
.topic-block.topic-pass { border-left: 4px solid #166534; }
.topic-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px; margin-bottom: 8px; }
.topic-header h4 { margin: 0; font-size: 1.05rem; }
.topic-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.topic-counts { color: #475569; font-size: 0.9em; font-variant-numeric: tabular-nums; }
.topic-desc { color: #475569; margin: 0 0 12px; text-wrap: pretty; }
.muted { color: #475569; font-size: 0.9em; }
.oos-box { margin-top: 12px; padding: 12px 16px; border: 1px solid #C7D2FE; border-radius: 8px; background: #EEF2FF; }
.oos-header { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 0.9em; color: #3730A3; }
.oos-box ul { margin: 0; padding-left: 20px; }
.oos-box li { margin-bottom: 4px; }
.oos-note { color: #3730A3; font-weight: 600; }
.badge { display: inline-flex; align-items: center; gap: 4px; border-radius: 6px; padding: 2px 8px; font-weight: 600; font-size: 0.85em; border: 1px solid transparent; }
.badge-icon { font-size: 0.9em; line-height: 1; }
.badge.fail { color: #B91C1C; background: #FEE2E2; border-color: #FECACA; }
.badge.unknown, .badge.warning { color: #92400E; background: #FEF3C7; border-color: #FDE68A; }
.badge.pass { color: #166534; background: #DCFCE7; border-color: #BBF7D0; }
.badge.neutral { color: #475569; background: #F1F5F9; border-color: #E2E8F0; }
.badge.out_of_scope { color: #3730A3; background: #E0E7FF; border-color: #C7D2FE; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.88em; background: #FFFFFF; font-variant-numeric: tabular-nums; }
td, th { border: 1px solid #E2E8F0; padding: 8px; text-align: left; vertical-align: top; }
th { background: #F1F5F9; color: #0F172A; font-weight: 600; }
tbody tr:nth-child(even) { background: #F8FAFC; }
pre { white-space: pre-wrap; }
@media print {
    body { margin: 0; padding: 0; background: #FFFFFF; font-size: 10pt; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .kpis { grid-template-columns: repeat(5, minmax(0, 1fr)); }
    .standards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .result + .result, .appendix { break-before: page; }
    h1, h2, h3, h4, dt, .topic-header { break-after: avoid; }
    .card.failed, .kpis .card, .standards .card, .oos-box, tr { break-inside: avoid; }
    thead { display: table-header-group; }
    details { display: none; }
}
"""


def html_report(report):
    job = report["job"]
    domain = _escape(report["domain"]["name"])
    fields = _fields((
        ("Mã tác vụ", job["id"]),
        ("Trạng thái tác vụ", JOB_STATUS_LABELS.get(job.get("status"), format_value(job.get("status")))),
        ("Thời điểm tác vụ", observed_time(job.get("finished_at") or job.get("created_at"))),
    ))
    error = job.get("error")
    job_error = f'<p>{_escape(format_value(error))}</p>' if error else ""
    results = "".join(_result_report(result) for result in report["results"])
    limitations = "".join(f"<li>{_escape(item)}</li>" for item in report.get("limitations") or [])
    raw = _escape(json.dumps(report, ensure_ascii=False, indent=2))
    return f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo TLS/HTTPS · {domain}</title>
<style>{_STYLE}</style>
</head>
<body>
<header><h1>Báo cáo TLS/HTTPS · {domain}</h1>{fields}{job_error}</header>
{results or "<h2>Tóm tắt</h2><p>Lượt quét này chưa có kết quả quan sát.</p><h2>Phụ lục</h2>"}
<h3>Giới hạn</h3><ul>{limitations}</ul>
<h3>Phương pháp</h3>
<p>Chế độ LIVE thu thập thông tin bắt tay TLS, chứng chỉ máy chủ và phản hồi HTTPS tại điểm đo ghi trong báo cáo.
Các phép thử bổ sung cung cấp bằng chứng nếu bộ quét ghi nhận được kết quả phù hợp. DEMO dùng dữ liệu tổng hợp.
BASELINE dùng bằng chứng nhập từ lần đo lịch sử.</p>
<p>Bộ đánh giá đối chiếu bằng chứng đã lưu với tập con quy tắc NIST SP 800-52r2 và BSI TR-02102-2,
cùng các quy tắc của đồ án. Phạm vi kết luận giới hạn ở quy tắc áp dụng và phiên hoặc điểm đo có bằng chứng.</p>
<details><summary>Dữ liệu thô (JSON)</summary><pre>{raw}</pre></details>
</body>
</html>"""
