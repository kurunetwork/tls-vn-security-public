import json
import os
from inspect import signature
from urllib.parse import urlencode

import httpx
import pandas as pd
import streamlit as st

from dashboard import updates
from dashboard.statistics import show_statistics
from reports.remediation import build_remediation_plan, snippet_for
from reports.risks import risk_for
from dashboard.labels import (
    EVALUATION_DIFF_LABELS,
    EVALUATION_DIFF_WARNINGS,
    FINDING_STATUS_LABELS,
    FINDING_STATUS_MEANINGS,
    GLOSSARY,
    OUT_OF_SCOPE,
    OUT_OF_SCOPE_LABEL,
    RISK_LEVEL_LEGEND,
    RULE_LABELS,
    RULE_ADVICE,
    P256_CA_ADVISORY,
    STANDARD_COLUMN_HELP,
    STANDARD_LABELS,
    SUMMARY_STATUS_LABELS,
    SUMMARY_STATUS_MEANINGS,
)
from dashboard.view import (
    JOB_STATUS_LABELS,
    MAX_SCAN_JOBS_PER_CLICK,
    MISSING,
    MISSING_SHORT,
    STATUS_ICONS,
    assessment_ip,
    baseline_date_text,
    baseline_percentile_caption,
    certificate_summary,
    collect_import_targets,
    contextual_notes,
    coverage_percent,
    diff_evaluations,
    evidence_reason,
    filter_glossary,
    filter_rule_catalog,
    finding_label,
    finding_row,
    format_conditions,
    format_evidence_value,
    format_int,
    format_probe,
    format_risk_score,
    format_rule_source,
    group_findings,
    is_out_of_scope,
    job_error_message,
    job_event_row,
    job_list_row,
    job_selector_label,
    job_status_label,
    mode_label,
    observed_status,
    overview_row,
    parse_scan_lines,
    priority_action_rows,
    recent_job_row,
    risk_level_info,
    rule_catalog_row,
    saved_domain_row,
    session_summary,
    sorted_findings,
    standard_counts,
    status_badge_text,
    summary_label,
    topic_counts_summary,
    topic_label,
    topic_rows,
)

st.set_page_config(
    page_title="TLS VN · Đánh giá HTTPS",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)
API = os.environ.get("API_URL", "http://127.0.0.1:8000").rstrip("/")
API_TOKEN = os.environ.get("API_TOKEN")
API_HEADERS = {"Authorization": f"Bearer {API_TOKEN}"} if API_TOKEN else {}
PAGE_OVERVIEW = "Tổng quan"
PAGE_SCAN = "Quét tên miền"
PAGE_STATISTICS = "Thống kê"
PAGE_RESULTS = "Kết quả & báo cáo"
PAGE_GLOSSARY = "Thuật ngữ"
PAGE_UPDATES = "Cập nhật"
PAGES = [PAGE_OVERVIEW, PAGE_SCAN, PAGE_STATISTICS, PAGE_RESULTS, PAGE_GLOSSARY, PAGE_UPDATES]
STATUS_COLORS = {
    "pass": "green",
    "fail": "red",
    "warning": "orange",
    "unknown": "orange",
    "not_applicable": "gray",
    "not_listed": "gray",
    "out_of_scope": "violet",
}
JOB_STATUS_COLORS = {
    "queued": "gray",
    "running": "blue",
    "completed": "green",
    "failed": "red",
}
SUMMARY_STATUS_TONE = {
    "NON_COMPLIANT": "fail",
    "TRANSITIONAL": "warning",
    "INDETERMINATE": "unknown",
    "CORE_PASS_RECOMMENDATIONS_UNKNOWN": "unknown",
    "COMPLIANT": "pass",
    "NOT_ASSESSED": "not_applicable",
}
CELL_TONE_STYLES = {
    "pass": "color: #166534; background-color: #DCFCE7; font-weight: 600;",
    "fail": "color: #991B1B; background-color: #FEE2E2; font-weight: 600;",
    "warning": "color: #92400E; background-color: #FEF3C7; font-weight: 600;",
    "unknown": "color: #92400E; background-color: #FEF3C7; font-weight: 600;",
    "not_applicable": "color: #475569; background-color: #F1F5F9;",
    "not_listed": "color: #475569; background-color: #F1F5F9;",
    "out_of_scope": "color: #3730A3; background-color: #E0E7FF; font-weight: 600;",
}
PRIORITY_LABEL_TO_TONE = {"Bắt buộc": "fail", "Khuyến nghị": "warning"}
SUMMARY_LABEL_TO_TONE = {
    SUMMARY_STATUS_LABELS[key]: tone for key, tone in SUMMARY_STATUS_TONE.items() if key in SUMMARY_STATUS_LABELS
}
FINDING_LABEL_TO_TONE = {
    **{label: status for status, label in FINDING_STATUS_LABELS.items()},
    OUT_OF_SCOPE_LABEL: "out_of_scope",
}
RISK_LABEL_TO_TONE = {
    "Rất thấp": "pass",
    "Thấp": "pass",
    "Trung bình": "unknown",
    "Trung bình cao": "unknown",
    "Cao": "fail",
    "Rất cao": "fail",
    "Chưa có điểm": "not_applicable",
}


def style_tone_cell(value, mapping):
    return CELL_TONE_STYLES.get(mapping.get(value, ""), "")


def style_assessments_table(assessments):
    include_ip = any(assessment_ip(item) for item in assessments)
    df = pd.DataFrame([overview_row(item, include_ip=include_ip) for item in assessments])
    df["Điểm rủi ro"] = pd.to_numeric(df["Điểm rủi ro"], errors="coerce")
    return (
        df.style
        .format(
            {"Điểm rủi ro": lambda value: format_risk_score(None if pd.isna(value) else value)},
            na_rep=MISSING_SHORT,
        )
        .map(lambda value: style_tone_cell(value, RISK_LABEL_TO_TONE), subset=["Mức rủi ro"])
        .map(
            lambda value: style_tone_cell(value, SUMMARY_LABEL_TO_TONE),
            subset=[STANDARD_LABELS["nist-2019"], STANDARD_LABELS["bsi-2026"]],
        )
    )


def style_findings_table(rows):
    df = pd.DataFrame(rows)
    return df.style.map(lambda value: style_tone_cell(value, FINDING_LABEL_TO_TONE), subset=["Trạng thái"])


def style_priority_table(rows):
    df = pd.DataFrame(rows)
    return df.style.map(lambda value: style_tone_cell(value, PRIORITY_LABEL_TO_TONE), subset=["Ưu tiên"])


def status_badge_md(status, text=None):
    color = STATUS_COLORS.get(status, "gray")
    return f":{color}-badge[{text or status_badge_text(status)}]"


def job_status_badge_md(status):
    color = JOB_STATUS_COLORS.get(status, "gray")
    return f":{color}-badge[{job_status_label(status)}]"


def navigate_to(target_page, job_id=None):
    st.session_state["pending_page"] = target_page
    if job_id is not None:
        st.session_state["selected_job_id"] = job_id
        st.session_state.pop("_applied_job_id", None)
    st.rerun(scope="app")


def show_step_guide():
    steps = (
        ("Bước 1", "Nhập tên miền", "Gõ tên miền hoặc dán đường dẫn website, mỗi dòng một địa chỉ."),
        ("Bước 2", "Bấm Quét", "Bấm Quét ngay để đưa các tên miền hợp lệ vào hàng chờ kiểm tra."),
        ("Bước 3", "Xem kết quả", "Mở Kết quả & báo cáo để xem đánh giá theo 8 chủ đề và tải báo cáo."),
    )
    columns = st.columns(3)
    for column, (badge, title, description) in zip(columns, steps):
        with column, st.container(border=True):
            st.markdown(f":blue-badge[{badge}] **{title}**")
            st.caption(description)


def resolve_domain_ids(names_needed):
    remaining = set(names_needed)
    resolved = {}
    offset = 0
    while remaining:
        page_items = api("GET", "/domains", params={"limit": 100, "offset": offset})
        if not page_items:
            break
        for item in page_items:
            name = item.get("name")
            if name in remaining:
                resolved[name] = item["id"]
                remaining.discard(name)
        if len(page_items) < 100:
            break
        offset += 100
    return resolved


def api(method, path, *, quiet=False, **kwargs):
    try:
        response = httpx.request(method, API + "/api/v1" + path, timeout=15, headers=API_HEADERS, **kwargs)
        if response.is_error:
            if not quiet:
                st.error(f"Yêu cầu chưa thành công ({response.status_code}): {response.text[:700]}")
            return None
        return response.json()
    except httpx.HTTPError:
        if not quiet:
            st.error("Chưa kết nối được API. Kiểm tra dịch vụ backend và thử làm mới.")
        return None
    except ValueError:
        if not quiet:
            st.error("Phản hồi API không đọc được.")
        return None


def fetch_download(path, timeout=15):
    try:
        response = httpx.get(API + "/api/v1" + path, timeout=timeout, headers=API_HEADERS)
        response.raise_for_status()
        return response.content
    except httpx.HTTPError:
        return None


download = st.cache_data(ttl=60, show_spinner=False)(fetch_download)


def show_standard_cards(coverage, findings):
    standards = coverage.get("standards") or {}
    groups = group_findings(findings)
    columns = st.columns(2)
    for column, standard in zip(columns, ("nist-2019", "bsi-2026")):
        summary = standards.get(standard) or {}
        counts = standard_counts(summary, groups.get(standard, []))
        summary_status = summary.get("status") or "NOT_ASSESSED"
        tone = SUMMARY_STATUS_TONE.get(summary_status, "not_applicable")
        meaning = SUMMARY_STATUS_MEANINGS.get(summary_status)
        with column, st.container(border=True):
            st.markdown(f"**{STANDARD_LABELS[standard]}**")
            st.markdown(status_badge_md(tone, f"{STATUS_ICONS[tone]} {summary_label(summary)}"))
            if meaning:
                st.caption(meaning)
            st.markdown(" ".join(
                status_badge_md(status, f"{STATUS_ICONS[status]} {label} {counts.get(status, 0)}")
                for status, label in {**FINDING_STATUS_LABELS, "out_of_scope": OUT_OF_SCOPE_LABEL}.items()
            ))


def show_finding(finding):
    row = finding_row(finding)
    status = finding["status"]
    source = finding.get("rule_source") or {}
    st.markdown(f'**{row["Quy tắc"]}**')
    st.caption(f'{row["Mã quy tắc"]} · {row["Tiêu chuẩn"]} · {row["Mức yêu cầu"]}')
    if is_out_of_scope(finding):
        observed = observed_status(finding)
        raw_label = FINDING_STATUS_LABELS.get(observed, observed)
        st.markdown(status_badge_md("out_of_scope"))
        st.write(OUT_OF_SCOPE[finding["rule_id"]])
        st.caption(f"Kết quả đo được (không tính vào đánh giá): {raw_label}")
    else:
        st.markdown(status_badge_md(status))
        st.write(FINDING_STATUS_MEANINGS.get(status, "Trạng thái theo báo cáo đã lưu."))

    st.markdown("**Bằng chứng quan sát**")
    for evidence in finding.get("evidence") or [{}]:
        if evidence.get("path"):
            st.caption(evidence["path"])
        st.text(format_evidence_value(evidence))
        probe_text = format_probe(evidence.get("probe"))
        if probe_text:
            st.caption(probe_text)
        conditions_text = format_conditions(evidence.get("conditions"))
        if conditions_text:
            st.caption(conditions_text)
        if evidence.get("reason") or status == "unknown":
            st.write(evidence_reason(evidence))

    st.markdown("**Nguồn quy tắc**")
    st.write(format_rule_source(source))
    if source.get("scope"):
        st.caption(source["scope"])
    url = source.get("url") or ""
    if url.startswith(("https://", "http://")):
        st.link_button("Mở tài liệu nguồn", url)
    st.markdown("**Khuyến nghị**")
    # Same Vietnamese advice as the HTML/CSV report; the engine text (source scope) is the fallback.
    st.write(RULE_ADVICE.get(finding.get("rule_id")) or finding.get("recommendation") or MISSING)
    show_rule_risk(finding.get("rule_id"))


def show_rule_risk(rule_id):
    risk = risk_for(rule_id)
    if risk:
        st.markdown("**Nếu không đạt thì có rủi ro gì?**")
        st.write(f"{risk['attack']}: {risk['risk']}")
        st.caption("Nguồn: " + " · ".join(f"[{title}]({url})" for title, url in risk["sources"]))


def show_server_configs(config):
    for column, server, label in zip(st.columns(2), ("nginx", "apache"), ("Nginx", "Apache")):
        with column:
            st.markdown(f"**{label}**")
            if config.get(server):
                st.code(config[server], language=server)
            else:
                st.caption("Chưa có đoạn cấu hình cho máy chủ này.")


def show_rule_snippet(snippet):
    if snippet["note"]:
        st.caption(snippet["note"])
    show_server_configs(snippet)


def show_fix_snippets(findings, evaluation_id, domain):
    choices = [item["rule_id"] for item in findings
               if item["status"] == "fail" and not is_out_of_scope(item) and snippet_for(item["rule_id"])]
    if not choices:
        return
    by_rule, combined = st.tabs(["Theo từng quy tắc", "Cấu hình gộp cho tên miền này"])
    with by_rule:
        rule_id = st.selectbox(
            "Xem cách sửa cho quy tắc",
            choices,
            format_func=lambda key: f"{RULE_LABELS.get(key, key)} · {key}",
            key=f"fix-{evaluation_id}",
        )
        show_rule_snippet(snippet_for(rule_id))
        st.caption("Kiểm tra cú pháp trên staging trước khi áp dụng.")
    with combined:
        plan = build_remediation_plan(domain, findings)
        st.caption("Bản gợi ý. Kiểm tra phạm vi từng chỉ thị, đường dẫn và cú pháp trên staging trước khi áp dụng.")
        if plan["nginx"] or plan["apache"]:
            show_server_configs(plan)
        for note in plan["notes"]:
            st.write(note)
        if plan["certificate_actions"]:
            st.markdown("**Việc cần làm với CA/chứng chỉ**")
            for action in plan["certificate_actions"]:
                st.write(action)
        if plan["commands"]:
            st.markdown("**Tự kiểm sau khi sửa**")
            st.caption("Chọn lệnh kiểm tra cú pháp cho máy chủ đang dùng.")
            st.code("\n".join(plan["commands"]), language="bash")


def show_evaluation(evaluation, baseline_date=None, result_id=None, historical=False, domain=None):
    def section(label, expanded=False):
        if historical:
            container = st.container(border=True)
            container.markdown(label)
            return container
        return st.expander(label, expanded=expanded)

    coverage = evaluation.get("coverage") or {}
    findings = sorted_findings(evaluation["findings"])
    measured = [finding for finding in findings if not is_out_of_scope(finding)]
    score = evaluation.get("risk_score")
    columns = st.columns(4)
    columns[0].metric(
        "Điểm rủi ro quan sát",
        format_risk_score(score, missing=MISSING_SHORT),
        help="Tổng điểm rủi ro quan sát theo quy tắc không đạt; điểm có thể vượt 100.",
    )
    columns[1].metric("Độ đầy đủ", coverage_percent(coverage), help="Tỷ lệ quy tắc đã xác định được trạng thái.")
    columns[2].metric("Không đạt", sum(finding["status"] == "fail" for finding in measured))
    columns[3].metric("Chưa đủ dữ liệu", sum(finding["status"] == "unknown" for finding in measured))
    if score is not None:
        level_label, level_tone = risk_level_info(score)
        st.markdown(f"Mức rủi ro quan sát: {status_badge_md(level_tone, f'{STATUS_ICONS[level_tone]} {level_label}')}")
        st.caption(RISK_LEVEL_LEGEND)
        percentile_params = {"mode": "baseline", "risk_score": score, "evaluation_id": evaluation["id"]}
        if result_id:
            percentile_params["result_id"] = result_id
        comparison = api("GET", "/statistics/percentile", params=percentile_params)
        if comparison:
            if comparison.get("comparable") is not False and comparison.get("measured") and baseline_date is None:
                baseline_stats = api("GET", "/statistics", params={"mode": "baseline"})
                baseline_date = baseline_date_text(baseline_stats)
            caption = baseline_percentile_caption(comparison, baseline_date)
            if caption:
                st.caption(caption)
    show_standard_cards(coverage, findings)

    action_rows = priority_action_rows(findings)
    pass_count = sum(finding["status"] == "pass" for finding in measured)
    unknown_count = sum(finding["status"] == "unknown" for finding in measured)
    if action_rows:
        mandatory_count = sum(1 for row in action_rows if row["Ưu tiên"] == "Bắt buộc")
        rec_count = len(action_rows) - mandatory_count
        st.markdown(
            f"Tóm tắt nhanh: Ghi nhận **{len(action_rows)} quy tắc không đạt** "
            f"({mandatory_count} bắt buộc, {rec_count} khuyến nghị), {pass_count} đạt và "
            f"{unknown_count} chưa đủ dữ liệu trong phạm vi đo."
        )
        with section(f"Cần xử lý trước ({len(action_rows)} quy tắc không đạt)", expanded=True):
            st.dataframe(style_priority_table(action_rows), hide_index=True, width="stretch")
            show_fix_snippets(findings, evaluation["id"], domain)
    else:
        st.markdown(
            f"Tóm tắt nhanh: {pass_count} quy tắc đạt, 0 không đạt và "
            f"{unknown_count} chưa đủ dữ liệu trong phạm vi đo."
        )
        st.success("Không ghi nhận quy tắc không đạt trong phạm vi đo.")

    st.subheader("Kết quả theo chủ đề")
    st.caption(
        f"Nhóm {len(findings)} quy tắc theo 8 chủ đề bảo mật, ưu tiên mục có quy tắc không đạt lên đầu. "
        + FINDING_STATUS_MEANINGS["unknown"]
    )
    topics = topic_rows(findings)
    if not topics:
        st.caption("Chưa có quy tắc được đánh giá.")
    first_fail_topic_key = next((topic["key"] for topic in topics if topic["status"] == "fail"), None)
    for topic in topics:
        counts_text = topic_counts_summary(topic["counts"], len(topic["out_of_scope"]))
        title = f"{status_badge_md(topic['status'])} **{topic['label']}**"
        if counts_text:
            title += f" — {counts_text}"
        with section(title, expanded=(topic["key"] == first_fail_topic_key)):
            st.caption(topic["description"])
            in_scope = [finding for finding in topic["findings"] if not is_out_of_scope(finding)]
            if in_scope:
                st.dataframe(
                    style_findings_table([finding_row(finding) for finding in in_scope]),
                    hide_index=True,
                    width="stretch",
                )
                topic_options = {finding["rule_id"]: finding for finding in in_scope}
                selected_rule = st.selectbox(
                    "Xem chi tiết quy tắc trong chủ đề",
                    topic_options,
                    index=None,
                    placeholder="Chọn một quy tắc để xem bằng chứng và khuyến nghị",
                    format_func=lambda key, opts=topic_options: f"{finding_label(opts[key])} · {key}",
                    key=f'topic-finding-{evaluation["id"]}-{topic["key"]}',
                )
                if selected_rule is not None:
                    show_finding(topic_options[selected_rule])
            else:
                st.caption("Không có quy tắc thuộc phạm vi đo trực tiếp trong chủ đề này.")

            if topic["out_of_scope"]:
                with st.container(border=True):
                    st.markdown(f"{status_badge_md('out_of_scope')} **{OUT_OF_SCOPE_LABEL}**")
                    st.caption(
                        "Các quy tắc này không thể quyết định từ một lượt quét bên ngoài "
                        "và không tính vào trạng thái chủ đề."
                    )
                    for oos in topic["out_of_scope"]:
                        raw_status = observed_status(oos)
                        raw_label = FINDING_STATUS_LABELS.get(raw_status, raw_status)
                        st.markdown(f"**{finding_label(oos)}** (`{oos['rule_id']}`)")
                        st.write(OUT_OF_SCOPE[oos["rule_id"]])
                        st.caption(f"Kết quả đo được (không tính vào đánh giá): {raw_label}")

    with section(f"Tất cả quy tắc ({len(findings)})"):
        if findings:
            all_rows = []
            for finding in findings:
                row = finding_row(finding)
                row["Chủ đề"] = topic_label(finding)
                if is_out_of_scope(finding):
                    row["Trạng thái"] = OUT_OF_SCOPE_LABEL
                    row["Lý do"] = OUT_OF_SCOPE[finding["rule_id"]]
                all_rows.append(row)
            st.dataframe(style_findings_table(all_rows), hide_index=True, width="stretch")
        else:
            st.caption("Không có quy tắc trong mục này.")

    if findings:
        options = {finding["rule_id"]: finding for finding in findings}
        rule_id = st.selectbox(
            "Xem bằng chứng theo quy tắc", options, index=None, placeholder="Chọn một quy tắc",
            format_func=lambda key: f"{finding_label(options[key])} · {key}",
            key=f'finding-{evaluation["id"]}',
        )
        if rule_id is not None:
            show_finding(options[rule_id])
    with st.expander("JSON đánh giá"):
        st.json(evaluation, expanded=False)


st.markdown("""<style>
html, body, .stApp {
    font-family: "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background-color: #F8FAFC;
    color: #0F172A;
    font-size: 16px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
}
.stMainBlockContainer {
    max-width: 1440px;
    padding-top: 1.5rem;
    padding-left: 1.5rem;
    padding-right: 1.5rem;
    padding-bottom: 2.5rem;
}
h1, h2, h3, h4 {
    color: #0F172A;
    letter-spacing: -0.01em;
    text-wrap: balance;
}
h2 {
    font-size: 1.375rem;
    margin-top: 1.5rem;
    margin-bottom: 0.5rem;
}
h3 {
    font-size: 1.125rem;
    margin-top: 1.25rem;
    margin-bottom: 0.5rem;
}
[data-testid="stCaptionContainer"] p {
    color: #475569;
    font-size: 0.9rem;
    text-wrap: pretty;
}
[data-testid="stMetric"] {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 16px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}
[data-testid="stMetricLabel"] p {
    white-space: normal;
    overflow-wrap: break-word;
    color: #334155;
    font-weight: 500;
}
[data-testid="stMetricValue"] {
    color: #1E3A8A;
    font-variant-numeric: tabular-nums;
}
[data-testid="stVerticalBlockBorderWrapper"] {
    background: #FFFFFF;
    border-color: #E2E8F0;
    border-radius: 10px;
}
[data-testid="stExpander"] {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    margin-bottom: 8px;
    transition-property: border-color, background-color;
    transition-duration: 150ms;
    transition-timing-function: ease-out;
}
[data-testid="stExpander"]:hover {
    border-color: #CBD5E1;
}
[data-testid="stExpander"] summary {
    min-height: 44px;
    padding: 10px 16px;
}
button[kind="primary"] {
    background: #1E3A8A;
    border-color: #1E3A8A;
    color: #FFFFFF;
    border-radius: 8px;
    transition-property: background-color, border-color;
    transition-duration: 150ms;
    transition-timing-function: ease-out;
}
button[kind="primary"]:hover {
    background: #172554;
    border-color: #172554;
    color: #FFFFFF;
}
button:focus-visible, summary:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
    outline: 2px solid #1E3A8A;
    outline-offset: 2px;
}
@media (prefers-reduced-motion: reduce) {
    [data-testid="stExpander"], button[kind="primary"] {
        transition: none;
    }
}
.hero {
    background: #1E3A8A;
    color: #FFFFFF;
    padding: 20px 28px;
    border-radius: 12px;
    border: 1px solid #1E3A8A;
    margin-bottom: 14px;
}
.hero .hero-eyebrow {
    color: #DBEAFE;
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    margin: 0 0 6px 0;
}
.hero h1 {
    color: #FFFFFF;
    margin: 0 0 6px 0;
    font-size: 1.65rem;
    line-height: 1.25;
}
.hero .hero-sub {
    color: #E0E7FF;
    margin: 0;
    font-size: 0.95rem;
}
.page-header {
    margin: 0 0 12px 0;
    padding-bottom: 10px;
    border-bottom: 1px solid #E2E8F0;
}
.page-header h1 {
    margin: 0 0 4px 0;
    font-size: 1.5rem;
    line-height: 1.25;
    color: #0F172A;
}
.page-header p {
    margin: 0;
    color: #475569;
    font-size: 0.95rem;
}
.mode-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 14px;
    border-radius: 8px;
    font-size: 0.85rem;
    line-height: 1.4;
    margin-bottom: 16px;
    color: #0F172A;
}
.mode-bar.mode-live {
    background: #EFF6FF;
    border: 1px solid #BFDBFE;
}
.mode-bar.mode-demo {
    background: #FFFBEB;
    border: 1px solid #FDE68A;
}
.mode-pill {
    display: inline-block;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    padding: 2px 8px;
    border-radius: 999px;
    color: #FFFFFF;
    background: #1E3A8A;
}
.mode-bar.mode-demo .mode-pill {
    background: #92400E;
}
.evidence-summary {
    font-size: 1rem;
    font-weight: 500;
    color: #0F172A;
    margin: 0 0 4px 0;
    font-variant-numeric: tabular-nums;
}
</style>""", unsafe_allow_html=True)


def apply_reading_width():
    st.markdown("<style>.stMainBlockContainer { max-width: 1060px; }</style>", unsafe_allow_html=True)


def show_hero():
    st.markdown(
        '<div class="hero">'
        '<p class="hero-eyebrow">TLS VN SECURITY · ĐÁNH GIÁ TUÂN THỦ TLS/HTTPS</p>'
        '<h1>Hiểu rõ cấu hình HTTPS của bạn</h1>'
        '<p class="hero-sub">Thu thập bằng chứng · Đối chiếu NIST SP 800-52r2 &amp; BSI TR-02102-2 · Theo dõi kết quả theo 8 chủ đề</p>'
        '</div>',
        unsafe_allow_html=True,
    )


def show_page_header(title, subtitle):
    st.markdown(
        f'<div class="page-header"><h1>{title}</h1><p>{subtitle}</p></div>',
        unsafe_allow_html=True,
    )


def show_mode_notice(mode):
    if mode == "demo":
        pill, css_class = mode_label("demo"), "mode-demo"
        text = "Dữ liệu tổng hợp để thử luồng, không kết nối tên miền thực · Không phải chứng nhận tuân thủ."
    else:
        pill, css_class = mode_label("live"), "mode-live"
        text = "Chỉ quét tên miền được phép · Đo 1 endpoint/IP, thiếu bằng chứng giữ là chưa đủ dữ liệu · Không phải chứng nhận tuân thủ."
    st.markdown(
        f'<div class="mode-bar {css_class}"><span class="mode-pill">{pill}</span><span>{text}</span></div>',
        unsafe_allow_html=True,
    )


settings = api("GET", "/settings")
if settings is None:
    st.stop()
mode = settings["scan_mode"]


def render_overview():
    apply_reading_width()
    show_hero()
    show_mode_notice(mode)
    summary = api("GET", "/summary")
    if summary:
        columns = st.columns(4)
        columns[0].metric("Tên miền", format_int(summary["domains"]))
        columns[1].metric(
            "Đang xử lý",
            format_int(summary["jobs"].get("queued", 0) + summary["jobs"].get("running", 0)),
            help="Số lượt quét đang chờ trong hàng đợi hoặc đang chạy.",
        )
        columns[2].metric("Hoàn thành", format_int(summary["jobs"].get("completed", 0)))
        columns[3].metric("Tác vụ lỗi", format_int(summary["jobs"].get("failed", 0)))
        st.subheader("Bằng chứng đã lưu")
        with st.container(border=True):
            st.markdown(
                f'<p class="evidence-summary">'
                f'{format_int(summary["results"])} quan sát · '
                f'{format_int(summary["findings"].get("fail", 0))} kết quả không đạt · '
                f'{format_int(summary["findings"].get("unknown", 0))} chưa đủ dữ liệu'
                f'</p>',
                unsafe_allow_html=True,
            )
            st.caption("Thống kê gồm mọi lần chạy, kể cả demo và dữ liệu lịch sử; không phải tỷ lệ tuân thủ tên miền.")
    with st.expander("Vì sao làm công cụ này mà không dùng SSL Labs?"):
        for title, text in updates.WHY_NOT_SSLLABS:
            st.markdown(f"**{title}**  \n{text}")
        st.caption(updates.SSLLABS_STRENGTHS)
    st.subheader("Bắt đầu nhanh")
    show_step_guide()
    if mode == "demo":
        go_col, demo_col, _ = st.columns([1, 1, 2])
        if go_col.button("Bắt đầu quét tên miền", type="primary", width="stretch"):
            navigate_to(PAGE_SCAN)
        if demo_col.button("Tạo một lượt demo", width="stretch"):
            imported = api("POST", "/domains/import", json={"domains": ["example.vn"], "source": "demo"})
            if imported is not None:
                created_domains = imported.get("created") or []
                domain_id = created_domains[0]["id"] if created_domains else resolve_domain_ids({"example.vn"}).get("example.vn")
                if domain_id:
                    created = api("POST", "/scan-jobs", json={"domain_id": domain_id})
                    if created:
                        st.session_state["watch_recent_jobs"] = True
                        st.success("Đã tạo lượt demo cho example.vn. Mở Kết quả & báo cáo sau vài giây để xem.")
    elif st.button("Bắt đầu quét tên miền", type="primary"):
        navigate_to(PAGE_SCAN)


def render_scan():
    apply_reading_width()
    show_page_header("Quét tên miền", "Nhập danh sách tên miền để đưa vào hàng chờ kiểm tra cấu hình TLS/HTTPS.")
    show_mode_notice(mode)
    show_step_guide()
    with st.container(border=True):
        raw_input = st.text_area(
            "Tên miền hoặc đường dẫn website",
            placeholder="portal.example.vn\nhttps://truong.example.vn/",
            height=120,
            key="scan_domains_input",
        )
        if mode == "demo":
            st.caption(f"Nhập mỗi dòng một tên miền hoặc dán URL http(s). Đang ở chế độ {mode_label('demo')}.")
        else:
            st.caption(
                f"Có thể dán URL http(s) — hệ thống tự giữ phần tên miền. "
                f"Chỉ quét tên miền bạn có quyền kiểm tra (chế độ {mode_label('live')})."
            )
        scan_clicked = st.button("Quét ngay", type="primary")
        feedback_area = st.container()

    with st.expander("Tùy chọn nâng cao", expanded=False):
        port = st.number_input("Cổng HTTPS", min_value=1, max_value=65535, value=443, key="scan_port")
        st.caption("Cổng kết nối TLS mặc định là 443; chỉ đổi nếu máy chủ thử nghiệm chạy trên cổng khác.")
        timeout = st.slider("Thời gian đo tối đa (giây)", min_value=10, max_value=120, value=30, key="scan_timeout")
        st.caption("Giới hạn thời gian chờ cho mỗi lượt quét trước khi dừng để tránh chờ quá lâu.")
        uploaded = st.file_uploader("Tải danh sách từ tệp TXT", type=["txt"], key="scan_txt_upload")
        st.caption("Tệp văn bản mã hóa UTF-8, mỗi dòng một tên miền hoặc đường dẫn website.")

    if scan_clicked:
        feedback = {}
        try:
            lines = parse_scan_lines(raw_input, uploaded.getvalue() if uploaded else None)
        except UnicodeDecodeError:
            feedback["error"] = "Tệp TXT cần dùng mã hóa UTF-8."
            lines = None
        if lines is not None and not lines:
            feedback["warning"] = "Hãy nhập ít nhất một tên miền hoặc chọn tệp TXT trước khi quét."
        elif lines:
            result = api("POST", "/domains/import", json={"domains": lines[:1000], "source": "dashboard"})
            if result is not None:
                targets = collect_import_targets(result)
                batch_key = (frozenset(name for name, _ in targets), port, timeout)
                previous_key, queued = st.session_state.get("scan_batch_progress", (None, set()))
                queued = queued.copy() if previous_key == batch_key else set()
                remaining = [(name, dom_id) for name, dom_id in targets if name not in queued]
                to_scan = remaining[:MAX_SCAN_JOBS_PER_CLICK]
                missing_ids = {name for name, dom_id in to_scan if not dom_id}
                resolved_ids = resolve_domain_ids(missing_ids) if missing_ids else {}
                queued_names, failed_names = [], []
                for name, dom_id in to_scan:
                    domain_id = dom_id or resolved_ids.get(name)
                    if not domain_id:
                        failed_names.append(name)
                        continue
                    created_job = api(
                        "POST",
                        "/scan-jobs",
                        json={"domain_id": domain_id, "config": {"port": int(port), "timeout_seconds": int(timeout)}},
                    )
                    if created_job:
                        queued_names.append(name)
                        queued.add(name)
                    else:
                        failed_names.append(name)
                if queued_names:
                    st.session_state["watch_recent_jobs"] = True
                remaining_count = len(targets) - len(queued)
                if remaining_count:
                    st.session_state["scan_batch_progress"] = (batch_key, queued)
                else:
                    st.session_state.pop("scan_batch_progress", None)
                feedback = {
                    "queued": queued_names,
                    "rejected": result.get("rejected") or [],
                    "remaining_count": remaining_count,
                    "truncated_input_count": max(0, len(lines) - 1000),
                    "failed": failed_names,
                }
        st.session_state["last_scan_feedback"] = feedback

    saved_feedback = st.session_state.get("last_scan_feedback")
    if saved_feedback:
        with feedback_area:
            if saved_feedback.get("error"):
                st.error(saved_feedback["error"])
            if saved_feedback.get("warning"):
                st.warning(saved_feedback["warning"])
            if saved_feedback.get("queued"):
                lines_md = "\n".join(f"- {name} — Đã đưa vào hàng chờ" for name in saved_feedback["queued"])
                st.success(f"Đã tạo {len(saved_feedback['queued'])} lượt quét:\n{lines_md}")
            if saved_feedback.get("remaining_count"):
                st.warning(
                    f"Mỗi lần bấm Quét chỉ tạo tối đa {MAX_SCAN_JOBS_PER_CLICK} lượt quét. "
                    f"Còn {saved_feedback['remaining_count']} tên miền chưa được đưa vào hàng chờ. Bấm Quét ngay để tiếp tục."
                )
            if saved_feedback.get("truncated_input_count"):
                st.warning(
                    f"Danh sách vượt 1.000 dòng nên chỉ xử lý 1.000 dòng đầu "
                    f"(bỏ qua {saved_feedback['truncated_input_count']} dòng)."
                )
            if saved_feedback.get("rejected"):
                rejected_md = "\n".join(
                    f"- `{item.get('value', '')}` — {item.get('reason', 'Không hợp lệ')}"
                    for item in saved_feedback["rejected"]
                )
                st.warning(f"Các dòng chưa hợp lệ:\n{rejected_md}")
            if saved_feedback.get("failed"):
                failed_md = "\n".join(f"- **{name}**" for name in saved_feedback["failed"])
                st.error(f"Chưa tạo được lượt quét cho:\n{failed_md}")

    poll_seconds = 5 if st.session_state.get("watch_recent_jobs") else None

    @st.fragment(run_every=poll_seconds)
    def show_recent_jobs():
        head_col, btn_col = st.columns([4, 1])
        head_col.subheader("Lượt quét gần đây")
        btn_col.button("Cập nhật", key="refresh-recent-jobs", width="stretch")
        jobs = api("GET", "/scan-jobs", params={"newest_first": True, "limit": 20})
        should_watch = jobs is None or any(job.get("status") in ("queued", "running") for job in jobs)
        st.session_state["watch_recent_jobs"] = should_watch
        if should_watch != (poll_seconds is not None):
            st.rerun(scope="app")
        if jobs is None:
            return
        if should_watch:
            st.caption("Đang có lượt quét chờ hoặc đang chạy — danh sách tự động cập nhật mỗi 5 giây.")
        if not jobs:
            st.caption("Chưa có lượt quét nào. Nhập tên miền ở trên và bấm Quét ngay.")
            return
        with st.container(border=True):
            h_domain, h_status, h_time, h_action = st.columns([3, 3.5, 2.5, 2])
            h_domain.markdown("**Tên miền**")
            h_status.markdown("**Trạng thái**")
            h_time.markdown("**Bắt đầu lúc**")
            h_action.markdown("**Thao tác**")
            for job in jobs:
                row = recent_job_row(job)
                c_domain, c_status, c_time, c_action = st.columns([3, 3.5, 2.5, 2])
                c_domain.markdown(f'**{row["Tên miền"]}**')
                c_status.markdown(job_status_badge_md(job.get("status")))
                error_msg = job_error_message(job) if job.get("status") == "failed" else None
                if error_msg:
                    c_status.caption(error_msg)
                c_time.write(row["Bắt đầu lúc"])
                if job.get("status") == "completed":
                    if c_action.button("Xem kết quả", key=f'open-result-{job["id"]}', width="stretch"):
                        navigate_to(PAGE_RESULTS, job_id=job["id"])
                else:
                    c_action.caption("—")

    show_recent_jobs()

    with st.expander("Tên miền đã lưu", expanded=False):
        saved_domains = api("GET", "/domains", params={"limit": 100}) or []
        if saved_domains:
            st.dataframe([saved_domain_row(item) for item in saved_domains], hide_index=True, width="stretch")
        else:
            st.caption("Chưa có tên miền nào được lưu.")


def render_statistics():
    show_page_header("Thống kê", "Tổng hợp tỷ lệ hỗ trợ giao thức, phân bố điểm rủi ro và đối chiếu chuẩn NIST/BSI.")
    show_mode_notice(mode)
    show_statistics(api)


def comparison_evaluation(job_id, report, label, key):
    results = report["results"] if job_id == report["job"]["id"] else api("GET", f"/scan-jobs/{job_id}/results")
    if results is None:
        return None
    evaluated = {result["id"]: result for result in results if result.get("evaluations")}
    if not evaluated:
        st.caption(f"{label} chưa có đánh giá quy tắc.")
        return None
    result_id = next(iter(evaluated))
    if len(evaluated) > 1:
        labels = {}
        for item, result in evaluated.items():
            session = session_summary(result["normalized"], result["endpoint"], result["finished_at"])
            labels[item] = f'{session["Điểm đo"]} · {session["Thời điểm đo"]} · {item[:8]}'
        result_id = st.selectbox(
            f"Điểm đo · {label}", list(evaluated), key=key, format_func=labels.__getitem__,
        )
    result = evaluated[result_id]
    return {
        **result["evaluations"][0],
        "mode": (result.get("parameters") or {}).get("mode"),
        "endpoint": result.get("endpoint"),
    }


def show_comparison(report):
    jobs = {}
    domain_id = report["domain"]["id"]
    offset = 0
    while True:
        page = api("GET", "/scan-jobs", params={
            "domain_id": domain_id, "status": "completed", "newest_first": True, "limit": 100, "offset": offset,
        })
        if page is None:
            return
        jobs.update((job["id"], job) for job in page)
        if len(page) < 100:
            break
        offset += len(page)
    if len(jobs) < 2:
        return

    current = report["job"]["id"]
    options = list(jobs)
    labels = {job_id: job_selector_label(job, index)
              for index, (job_id, job) in enumerate(jobs.items(), start=1)}
    with st.expander("So sánh hai lượt đo"):
        after_id = st.selectbox(
            "Lượt so sánh", options, index=options.index(current) if current in jobs else 0,
            format_func=labels.__getitem__, key=f"compare_after_{current}",
        )
        before_id = st.selectbox(
            "Lượt gốc", [job_id for job_id in options if job_id != after_id], index=None,
            format_func=labels.__getitem__, key=f"compare_before_{current}_{after_id}",
            placeholder="Chọn lượt gốc",
        )
        if before_id is None:
            return
        before = comparison_evaluation(before_id, report, "Lượt gốc", f"compare_base_endpoint_{before_id}")
        after = comparison_evaluation(after_id, report, "Lượt so sánh", f"compare_endpoint_{after_id}")
        if before is None or after is None:
            return
        diff = diff_evaluations(before, after)
        for warning in diff["warnings"]:
            st.warning(EVALUATION_DIFF_WARNINGS[warning])
        delta = diff["risk_score_delta"]
        delta_text = ("+" if delta is not None and delta > 0 else "") + format_risk_score(delta, missing=MISSING)
        st.text(f"Chênh lệch điểm rủi ro so với lượt gốc · {delta_text}")
        if not any(diff["groups"].values()):
            st.caption("Chưa ghi nhận thay đổi thuộc bốn nhóm so sánh.")
        for group, rules in diff["groups"].items():
            if rules:
                st.markdown(f"**{EVALUATION_DIFF_LABELS[group]} ({len(rules)})**")
                st.text("\n".join(f"{RULE_LABELS[rule]} · {rule}" if rule in RULE_LABELS else rule
                                  for rule in rules))


def render_results():
    show_page_header("Kết quả & báo cáo", "Tra cứu đánh giá theo endpoint, xem chi tiết 8 chủ đề và tải báo cáo HTML/CSV/JSON.")
    show_mode_notice(mode)
    st.page_link(NAV_PAGES[PAGE_GLOSSARY], label="Không hiểu thuật ngữ? Xem trang Thuật ngữ", icon=":material/menu_book:")
    st.subheader("Tra cứu đánh giá")
    domain_col, risk_col, mode_col = st.columns([1.4, 1.6, 1])
    domain_query = domain_col.text_input(
        "Tìm theo tên miền",
        placeholder="Ví dụ: portal.example.vn",
        key="assessments_domain_filter",
    ).strip()
    risk = risk_col.slider("Điểm rủi ro quan sát tối thiểu", 0, 300, 0)
    data_mode = mode_col.selectbox("Nguồn dữ liệu", ["Tất cả", "demo", "live", "baseline"], format_func=mode_label)
    failed_rule = st.selectbox(
        "Quy tắc không đạt", [None, *sorted(RULE_LABELS)],
        format_func=lambda rule: "Tất cả" if rule is None else f"{RULE_LABELS[rule]} · {rule}",
    )
    filters = {}
    if risk > 0:
        filters["min_risk"] = risk
    if data_mode != "Tất cả":
        filters["mode"] = data_mode
    if domain_query:
        filters["q"] = domain_query
    if failed_rule is not None:
        filters["failed_rule"] = failed_rule
    assessments = api("GET", "/assessments", params={**filters, "limit": 100}) or []
    if assessments:
        picked = st.dataframe(
            style_assessments_table(assessments),
            hide_index=True,
            width="stretch",
            placeholder=MISSING_SHORT,
            on_select="rerun",
            selection_mode="single-row",
            key=f"assessments_table-{urlencode(filters)}",
            column_config={
                "Điểm rủi ro": st.column_config.NumberColumn(
                    help="Tổng điểm rủi ro theo quy tắc không đạt; có thể vượt 100.",
                ),
                "Mức rủi ro": st.column_config.TextColumn(help=RISK_LEVEL_LEGEND),
                **{STANDARD_LABELS[key]: st.column_config.TextColumn(help=STANDARD_COLUMN_HELP[key])
                   for key in ("nist-2019", "bsi-2026")},
            },
        )
        st.caption("Bấm vào một dòng để xem chi tiết từng quy tắc NIST/BSI của lượt quét đó ở phần Chi tiết lượt quét bên dưới.")
        with st.expander("Cách đọc cột NIST SP 800-52r2 và BSI TR-02102-2"):
            for key in ("nist-2019", "bsi-2026"):
                st.markdown(f"- **{STANDARD_LABELS[key]}:** {STANDARD_COLUMN_HELP[key]}")
            st.markdown("**Ý nghĩa từng nhãn trong hai cột này:**")
            for status, label in SUMMARY_STATUS_LABELS.items():
                st.markdown(f"- **{label}:** {SUMMARY_STATUS_MEANINGS[status]}")
            st.caption("Bắt buộc là câu \"shall/must\" trong văn bản; khuyến nghị là \"should/recommended\". "
                       "Nhãn chỉ nói về các quy tắc đo được từ bên ngoài, không phải chứng nhận tuân thủ.")
        rows = picked.selection.rows
        job_id = assessments[rows[0]].get("job_id") if rows and rows[0] < len(assessments) else None
        # Apply a row pick once, so the job selector below still works afterwards.
        if job_id and job_id != st.session_state.get("_table_pick"):
            st.session_state["_table_pick"] = job_id
            st.session_state["selected_job_id"] = job_id
            st.session_state.pop("_applied_job_id", None)
        export_query = urlencode({"format": "csv", **filters})
        if st.button("Chuẩn bị CSV tổng hợp"):
            st.session_state.pop("batch_csv", None)
            content = fetch_download(f"/assessments/export?{export_query}", timeout=60)
            if content is None:
                st.caption("Chưa tải được CSV tổng hợp.")
            else:
                st.session_state["batch_csv"] = (export_query, content)
        prepared = st.session_state.get("batch_csv")
        if prepared and prepared[0] == export_query:
            st.download_button("Tải CSV tổng hợp", prepared[1], file_name="tls-assessments.csv", mime="text/csv")
    else:
        st.caption("Chưa có đánh giá phù hợp với bộ lọc.")
    st.caption("Mỗi dòng là một đánh giá endpoint, không phải kết luận tổng hợp cho toàn tên miền.")

    st.subheader("Chi tiết lượt quét")
    with st.expander("Lọc và danh sách tác vụ", expanded=False):
        status = st.selectbox(
            "Lọc trạng thái",
            ["Tất cả", "queued", "running", "completed", "failed"],
            format_func=lambda s: "Tất cả" if s == "Tất cả" else JOB_STATUS_LABELS.get(s, s),
        )
        offset = st.number_input("Bỏ qua số tác vụ đầu", min_value=0, step=100, value=0)
        params = {"limit": 100, "offset": offset, "newest_first": True}
        if status != "Tất cả":
            params["status"] = status
        jobs = api("GET", "/scan-jobs", params=params) or []
        if jobs:
            st.dataframe([job_list_row(job) for job in jobs], hide_index=True, width="stretch")
        else:
            st.caption("Không có tác vụ phù hợp với bộ lọc.")

    jobs_by_id = {job["id"]: job for job in jobs}
    wanted_id = st.session_state.get("selected_job_id")
    if wanted_id and wanted_id != st.session_state.get("_applied_job_id"):
        if wanted_id not in jobs_by_id:
            fetched = api("GET", f"/scan-jobs/{wanted_id}")
            if fetched:
                jobs_by_id = {fetched["id"]: fetched, **jobs_by_id}
        if wanted_id in jobs_by_id:
            st.session_state["results_job_selector"] = wanted_id
        st.session_state["_applied_job_id"] = wanted_id

    if not jobs_by_id:
        st.info("Chưa có lượt quét nào trong bộ lọc này. Hãy sang mục Quét tên miền để bắt đầu.")
    else:
        job_ids = list(jobs_by_id)
        option_labels = {job_id: job_selector_label(job, number)
                         for number, (job_id, job) in enumerate(jobs_by_id.items(), start=1)}
        if st.session_state.get("results_job_selector") not in jobs_by_id:
            st.session_state["results_job_selector"] = job_ids[0]
        chosen_id = st.selectbox(
            "Chọn lượt quét",
            job_ids,
            format_func=option_labels.__getitem__,
            key="results_job_selector",
        )
        st.session_state["selected_job_id"] = chosen_id
        st.session_state["_applied_job_id"] = chosen_id
        selected = jobs_by_id[chosen_id]
        report = api("GET", f'/scan-jobs/{selected["id"]}/report')
        if report:
            domain = report["domain"]["name"]
            st.subheader(domain)
            if st.button("Quét lại tên miền này"):
                created = api("POST", "/scan-jobs", json={
                    "domain_id": report["domain"]["id"], "config": selected.get("config") or {},
                })
                if created is not None:
                    st.success("Đã đưa lượt quét lại vào hàng chờ.")
            show_comparison(report)
            if selected["error"]:
                st.error(selected["error"]["message"])
            with st.expander("Lịch sử tác vụ"):
                events = report.get("events") or []
                if events:
                    st.dataframe(
                        [job_event_row(event, report["domain"]["name"]) for event in events],
                        hide_index=True,
                        width="stretch",
                    )
                else:
                    st.caption("Chưa có lịch sử trạng thái cho tác vụ này.")
            if not report["results"]:
                st.caption("Lượt quét này chưa có kết quả quan sát.")
            for result in report["results"]:
                result_mode = (result.get("parameters") or {}).get("mode") or "live"
                normalized = result["normalized"] or {}
                session = session_summary(normalized, result["endpoint"] or {}, result["finished_at"])
                address = session["Điểm đo"]
                if address == MISSING and session["Cổng"] != MISSING:
                    address = f'Chưa có địa chỉ IP · Cổng {session["Cổng"]}'
                st.markdown(f'**{address} · {mode_label(result_mode)}**')
                st.caption(f'Thời điểm đo · {session["Thời điểm đo"]}')
                st.write(f'{session["Phiên bản TLS"]} · Bộ mã {session["Bộ mã"]} · Chứng chỉ {session["Chứng chỉ"].lower()}')
                certificate = certificate_summary(normalized, normalized.get("observed_at") or result["finished_at"])
                with st.container(border=True):
                    st.markdown("**Chứng chỉ máy chủ**")
                    for label, value in certificate.items():
                        st.text(f"{label} · {value}")
                if result_mode == "demo":
                    st.info(
                        f"{mode_label('demo')}: dữ liệu tổng hợp để thử luồng, "
                        "không kết nối tên miền thực và không phải phép đo trực tiếp mới."
                    )
                elif result_mode == "baseline":
                    st.info(
                        f"{mode_label('baseline')}: dữ liệu thu thập trước đó bằng công cụ cũ với ít trường đo hơn, "
                        "không phải phép đo trực tiếp mới."
                    )
                elif result_mode != "live":
                    st.info(f"{mode_label(result_mode)}: không phải phép đo trực tiếp mới.")
                if result["error"]:
                    st.info(result["error"]["message"])
                if (normalized.get("observation_fields") or {}).get("chain_ca_p256") is True:
                    st.warning(P256_CA_ADVISORY)
                evaluations = result["evaluations"]
                if evaluations:
                    notes = contextual_notes(evaluations[0]["findings"], normalized)
                    if notes:
                        with st.container(border=True):
                            st.markdown("**Ghi chú ngữ cảnh (tham khảo, không tính điểm)**")
                            for note in notes:
                                st.write(note)
                    show_evaluation(evaluations[0], result_id=result.get("id"), domain=domain)
                    if len(evaluations) > 1:
                        with st.expander("Lần chấm trước (bộ quy tắc cũ)"):
                            for evaluation in evaluations[1:]:
                                st.markdown(f'**Bộ quy tắc {evaluation["ruleset_version"]}**')
                                show_evaluation(evaluation, result_id=result.get("id"), historical=True, domain=domain)
                else:
                    st.caption("Chưa có đánh giá quy tắc cho kết quả này.")
                with st.expander("Dữ liệu chuẩn hóa (JSON)"):
                    st.json({"endpoint": result["endpoint"], "normalized": result["normalized"]}, expanded=False)
                with st.expander("Dữ liệu thô (JSON)"):
                    st.json(result["raw"], expanded=False)
            st.subheader("Tải báo cáo")
            json_column, html_column, csv_column = st.columns(3)
            filename = f'tls-{selected["id"]}'
            report_path = f'/scan-jobs/{selected["id"]}/report'
            json_column.download_button(
                "Tải JSON", json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
                file_name=f"{filename}.json", mime="application/json",
            )
            download_failed = False
            for column, extension, mime in ((html_column, "html", "text/html"), (csv_column, "csv", "text/csv")):
                content = download(f"{report_path}?format={extension}")
                if content is None:
                    download_failed = True
                else:
                    column.download_button(f"Tải {extension.upper()}", content, file_name=f"{filename}.{extension}", mime=mime)
            st.caption("Mở báo cáo HTML trong trình duyệt và dùng In → Lưu PDF nếu cần.")
            tracks_expander = "on_change" in signature(st.expander).parameters
            expander_options = {"on_change": "rerun", "key": "config-templates"} if tracks_expander else {}
            templates = st.expander("Mẫu cấu hình tham khảo", **expander_options)
            with templates:
                show_templates = templates.open if tracks_expander else st.checkbox("Hiện mẫu cấu hình")
                if show_templates:
                    st.write(
                        "Cần đổi hostname/chứng chỉ, kiểm tra phiên bản máy chủ và thử trên "
                        "môi trường thử nghiệm (staging) trước khi áp dụng."
                    )
                    for server in ("nginx", "apache"):
                        content = download(f"/templates/{server}")
                        if content is None:
                            download_failed = True
                        else:
                            st.download_button(f"Mẫu {server}", content, file_name=f"{server}-example.conf")
            if download_failed:
                st.error("Chưa tải được một hoặc nhiều tệp.")


def render_glossary():
    apply_reading_width()
    show_page_header(
        "Thuật ngữ",
        "Hướng dẫn đọc nhanh kết quả đánh giá và giải thích các khái niệm TLS/HTTPS thường gặp.",
    )
    show_mode_notice(mode)
    rules = api("GET", "/rules", quiet=True)
    available = isinstance(rules, list)
    glossary, catalog = st.tabs(["Tra cứu thuật ngữ", f"Bộ quy tắc ({len(rules)})" if available else "Bộ quy tắc"])
    with glossary:
        show_glossary_content()
    with catalog:
        if available:
            show_rule_catalog(rules)
        else:
            st.caption("Chưa tải được danh mục quy tắc")


def show_glossary_content():
    with st.container(border=True):
        st.subheader("Đọc kết quả trong 30 giây")
        st.markdown("**5 trạng thái quy tắc:**")
        for status in ("pass", "fail", "unknown", "not_applicable", "not_listed"):
            st.markdown(f"- {status_badge_md(status)} — {FINDING_STATUS_MEANINGS[status]}")
        st.markdown(
            f"- {status_badge_md('out_of_scope')} — Quy tắc phụ thuộc ngữ cảnh nội bộ không đo được từ bên ngoài; "
            "tách riêng khỏi điểm rủi ro và độ đầy đủ."
        )
        st.markdown("**Mức rủi ro quan sát:**")
        st.write(RISK_LEVEL_LEGEND)
        st.markdown("**NIST SP 800-52r2 vs BSI TR-02102-2:**")
        st.markdown(
            "- **NIST SP 800-52r2:** hướng dẫn cấu hình TLS của Hoa Kỳ (2019), tách rõ yêu cầu bắt buộc và khuyến nghị."
        )
        st.markdown(
            "- **BSI TR-02102-2:** hướng dẫn kỹ thuật mật mã của Đức (2026), "
            "tập trung khuyến nghị thuật toán, nhóm khóa và thời hạn sử dụng."
        )

    st.subheader("Tra cứu thuật ngữ")
    query = st.text_input(
        "Tìm thuật ngữ",
        placeholder="Ví dụ: HSTS, OCSP, TLS 1.3, trung vị, PFS...",
        key="glossary_search",
    )
    rows = filter_glossary(GLOSSARY, query)
    st.caption(f"Hiển thị {len(rows)}/{len(GLOSSARY)} thuật ngữ.")
    if not rows:
        st.info("Không tìm thấy thuật ngữ phù hợp. Thử từ khóa ngắn hơn hoặc bỏ dấu.")
    for group in dict.fromkeys(row["Nhóm"] for row in rows):
        st.markdown(f"#### {group}")
        for row in rows:
            if row["Nhóm"] == group:
                st.markdown(f'**{row["Thuật ngữ"]}**  \n{row["Giải thích ngắn"]}')


def show_rule_catalog(rules):
    standards = sorted({rule["standard"] for rule in rules})
    standard = st.selectbox(
        "Lọc theo chuẩn", [None, *standards],
        format_func=lambda key: STANDARD_LABELS.get(key, key) if key else "Tất cả",
    )
    query = st.text_input("Tìm quy tắc", placeholder="Ví dụ: chung chi, OCSP, BSI")
    filtered = filter_rule_catalog(rules, standard, query)
    if not filtered:
        st.caption("Không tìm thấy quy tắc phù hợp.")
        return
    st.dataframe([rule_catalog_row(rule) for rule in filtered], hide_index=True, width="stretch")
    by_id = {rule["id"]: rule for rule in filtered}
    rule_id = st.selectbox(
        "Xem chi tiết quy tắc", list(by_id),
        format_func=lambda key: f"{RULE_LABELS.get(key, key)} · {key}",
    )
    rule = by_id[rule_id]
    if rule.get("effective_from"):
        st.caption(f'Có hiệu lực từ {rule["effective_from"]}')
    url = rule.get("url") or ""
    if url.startswith(("https://", "http://")):
        st.link_button("Mở tài liệu nguồn", url)
    if advice := RULE_ADVICE.get(rule_id):
        st.markdown("**Khuyến nghị**")
        st.write(advice)
    show_rule_risk(rule_id)
    if snippet := snippet_for(rule_id):
        st.markdown("**Đoạn cấu hình và hướng dẫn sửa**")
        show_rule_snippet(snippet)


def render_updates():
    apply_reading_width()
    show_page_header(
        "Cập nhật",
        "Tin mới về chuẩn và chính sách, văn bản tham khảo và rủi ro của cấu hình cũ. Không dùng để chấm điểm.",
    )
    st.caption(f"Cập nhật thủ công ngày {updates.UPDATED}. Mục ghi \"chưa đối chiếu bản gốc\" cần kiểm tra lại trước khi trích dẫn.")
    st.subheader("Tin mới")
    for item in updates.NEWS:
        with st.container(border=True):
            st.markdown(f'**{item["title"]}**')
            st.caption(item["date"])
            st.write(item["text"])
            checked = "đã đối chiếu bản gốc" if item["primary_read"] else "chưa đối chiếu bản gốc"
            st.caption(f'Nguồn: [{item["source"]}]({item["url"]}) · {checked}')
    st.subheader("Rủi ro khi giữ cấu hình cũ")
    st.write(
        "Mỗi mục là một cấu hình cũ và tấn công đã được công bố nhắm vào nó. Công cụ chỉ đo cấu hình, "
        "không thử tấn công: một website còn bật cấu hình này có rủi ro đã biết, không có nghĩa đã bị khai thác."
    )
    for config, attack, how, rules, measured in updates.LEGACY_RISKS:
        st.markdown(f"**{config}: {attack}**  \n{how}")
        st.caption(f"Quy tắc phát hiện: {rules}" + (f" · Trong dữ liệu đo: {measured}" if measured else ""))
    st.subheader("Văn bản tham khảo ngoài NIST và BSI")
    st.write("Các văn bản này không dùng để chấm điểm; chỉ để đối chiếu và giải thích bối cảnh.")
    for name, says, relation in updates.REFERENCES:
        st.markdown(f"**{name}**  \n{says}  \n*Liên quan đến đồ án:* {relation}")


NAV_PAGES = {
    PAGE_OVERVIEW: st.Page(render_overview, title=PAGE_OVERVIEW, icon=":material/dashboard:", default=True),
    PAGE_SCAN: st.Page(render_scan, title=PAGE_SCAN, icon=":material/travel_explore:", url_path="scan"),
    PAGE_STATISTICS: st.Page(render_statistics, title=PAGE_STATISTICS, icon=":material/bar_chart:", url_path="statistics"),
    PAGE_RESULTS: st.Page(render_results, title=PAGE_RESULTS, icon=":material/description:", url_path="results"),
    PAGE_GLOSSARY: st.Page(render_glossary, title=PAGE_GLOSSARY, icon=":material/menu_book:", url_path="glossary"),
    PAGE_UPDATES: st.Page(render_updates, title=PAGE_UPDATES, icon=":material/newspaper:", url_path="updates"),
}

current_page = st.navigation({"Chức năng": list(NAV_PAGES.values())})
pending = st.session_state.pop("pending_page", None)
if pending in NAV_PAGES and NAV_PAGES[pending] != current_page:
    st.switch_page(NAV_PAGES[pending])
st.session_state["nav_page"] = current_page.title

with st.sidebar:
    st.header("Không gian làm việc")
    if st.button("Làm mới dữ liệu", width="stretch"):
        st.session_state.pop("batch_csv", None)
        download.clear()
    st.divider()
    st.caption(f"Chế độ: {mode_label(mode)} · Prototype 0.2")
    st.caption("Tác vụ được worker xử lý riêng. Có thể làm mới trang để xem tiến độ.")

current_page.run()
