"""Prepare assessment data for display without depending on Streamlit."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import math
import os
import unicodedata
from zoneinfo import ZoneInfo

from cryptography import x509
from cryptography.x509.oid import NameOID

from dashboard.labels import (
    CERTIFICATE_EXPIRY_LABELS,
    CONDITION_LABELS,
    CONDITION_VALUE_LABELS,
    EVIDENCE_REASONS,
    EVALUATION_DIFF_LABELS,
    FINDING_STATUS_LABELS,
    FINDING_STATUS_MEANINGS,
    MODE_LABELS,
    OUT_OF_SCOPE,
    OUT_OF_SCOPE_LABEL,
    PROBE_KIND_LABELS,
    RULE_ADVICE,
    RULE_TOPIC,
    TOPICS,
    RULE_LABELS,
    STANDARD_LABELS,
    SUMMARY_STATUS_LABELS,
)

MISSING = "Chưa có dữ liệu"
MISSING_SHORT = "—"
DEFAULT_BASELINE_DATE = "05/04/2026"
# Containers run in UTC; users read Vietnam time.
DISPLAY_TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Asia/Ho_Chi_Minh"))
LEVEL_LABELS = {"criterion": "Bắt buộc", "recommendation": "Khuyến nghị"}
FAIL_ORDER = {"criterion": 0, "recommendation": 1}
STATUS_ORDER = {"fail": 2, "unknown": 3, "pass": 4, "not_listed": 5, "not_applicable": 6}
TOPIC_STATUS_ORDER = {"fail": 0, "unknown": 1, "pass": 2, "not_applicable": 3}
STATUS_ICONS = {
    "fail": "✕",
    "warning": "▲",
    "unknown": "▲",
    "pass": "✓",
    "not_applicable": "○",
    "not_listed": "○",
    "out_of_scope": "◇",
}
COUNT_LABELS = (
    ("fail", "không đạt"),
    ("unknown", "chưa đủ dữ liệu"),
    ("pass", "đạt"),
    ("not_listed", "ngoài danh mục"),
    ("not_applicable", "không áp dụng"),
)
MAX_SCAN_JOBS_PER_CLICK = 20
JOB_STATUS_LABELS = {
    "queued": "Đang chờ",
    "running": "Đang quét",
    "completed": "Hoàn thành",
    "failed": "Lỗi",
}
JOB_STATUS_ICONS = {
    "queued": "○",
    "running": "↻",
    "completed": "✓",
    "failed": "✕",
}
DOMAIN_SOURCE_LABELS = {
    "dashboard": "Bảng điều khiển",
    "manual": "Nhập thủ công",
    "import": "Nhập danh sách",
    "demo": "Demo",
}


def format_value(value, limit=None):
    if value is None:
        text = MISSING
    elif isinstance(value, bool):
        text = "Có" if value else "Không"
    elif isinstance(value, list):
        text = "[" + ", ".join(format_value(item) for item in value) + "]"
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False)
    else:
        text = str(value)
    return text if limit is None or len(text) <= limit else text[:limit - 1] + "…"


def format_evidence_value(evidence, limit=None):
    value = evidence.get("value")
    if isinstance(value, dict) and ("hsts" in value or evidence.get("path") == "normalized.http"):
        headers = value.get("hsts")
        if isinstance(headers, list):
            value = " · ".join(format_value(header) for header in headers) if headers else "Không có header HSTS"
        else:
            value = headers
    return format_value(value, limit)


def source_reference(source):
    parts = []
    if source.get("section"):
        parts.append(f'mục {source["section"]}')
    if source.get("page"):
        parts.append(f'tr. {source["page"]}')
    return ", ".join(parts)


def format_rule_source(source):
    """Format rule source document, title, section/page, version and date."""
    source = source or {}
    version = source.get("version") or source.get("document_version")
    date = source.get("date") or source.get("published_date") or source.get("edition_date")
    parts = [
        source.get("document"),
        source.get("title"),
        source_reference(source),
        f"phiên bản {version}" if version else None,
        str(date) if date and str(date) != str(version) else None,
    ]
    return " · ".join(str(part) for part in parts if part) or MISSING


_TLS_VERSION_DISPLAY = {
    "TLSv1": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
    "TLSv1.2": "TLS 1.2",
    "TLSv1.3": "TLS 1.3",
    "1.0": "TLS 1.0",
    "1.1": "TLS 1.1",
    "1.2": "TLS 1.2",
    "1.3": "TLS 1.3",
    "SSLv2": "SSL 2.0",
    "SSLv3": "SSL 3.0",
}


def _format_tls_version(value):
    return _TLS_VERSION_DISPLAY.get(value, str(value))


def version_transition_rows(matrix):
    """Format a sparse matrix with Baseline rows and Live columns."""
    destinations = sorted({version for counts in matrix.values() for version in counts})
    return [
        {"Baseline": _format_tls_version(version), **{
            f"Live · {_format_tls_version(destination)}": counts.get(destination, 0)
            for destination in destinations
        }}
        for version, counts in sorted(matrix.items())
    ]


def format_probe(probe):
    """Format an evidence probe object in Vietnamese, or return None when absent."""
    if not isinstance(probe, dict) or not probe:
        return None
    parts = []
    if kind := probe.get("kind"):
        kind_str = str(kind)
        if kind_str.startswith("version:"):
            parts.append(f"Thử phiên bản {_format_tls_version(kind_str.split(':', 1)[1])}")
        elif kind_str.startswith("hello:"):
            parts.append(f"Thử ClientHello ({kind_str.split(':', 1)[1]})")
        else:
            parts.append(PROBE_KIND_LABELS.get(kind_str, kind_str))
    if probe.get("ip"):
        parts.append(f"IP {probe['ip']}")
    tls_ver = probe.get("tls_version")
    neg_ver = probe.get("negotiated_version")
    off_ver = probe.get("offered_version")
    if tls_ver:
        parts.append(f"phiên bản {_format_tls_version(tls_ver)}")
    elif neg_ver and off_ver and _format_tls_version(neg_ver) != _format_tls_version(off_ver):
        parts.append(f"phiên bản chào {_format_tls_version(off_ver)} / đàm phán {_format_tls_version(neg_ver)}")
    elif neg_ver:
        parts.append(f"phiên bản {_format_tls_version(neg_ver)}")
    elif off_ver:
        parts.append(f"phiên bản chào {_format_tls_version(off_ver)}")
    if probe.get("index") is not None:
        parts.append(f"mục #{probe['index']}")
    return f"Phép đo: {', '.join(parts)}" if parts else None


def format_conditions(conditions):
    """Format finding applicability conditions in Vietnamese, or return None when empty."""
    if not conditions:
        return None
    if isinstance(conditions, str):
        stripped = conditions.strip()
        return f"Điều kiện áp dụng: {stripped}" if stripped else None
    if isinstance(conditions, dict):
        items = []
        for key, value in conditions.items():
            label = CONDITION_LABELS.get(key, str(key))
            if key == "tls_version" and value is not None:
                val_text = _format_tls_version(value)
            elif isinstance(value, str) and value in CONDITION_VALUE_LABELS:
                val_text = CONDITION_VALUE_LABELS[value]
            else:
                val_text = format_value(value)
            items.append(f"{label} = {val_text}")
        return "Điều kiện áp dụng: " + "; ".join(items) if items else None
    if isinstance(conditions, list):
        items = []
        for item in conditions:
            if isinstance(item, dict):
                for key, value in item.items():
                    label = CONDITION_LABELS.get(key, str(key))
                    val_text = (
                        _format_tls_version(value)
                        if key == "tls_version" and value is not None
                        else (CONDITION_VALUE_LABELS[value] if isinstance(value, str) and value in CONDITION_VALUE_LABELS else format_value(value))
                    )
                    items.append(f"{label} = {val_text}")
            elif isinstance(item, str) and item.strip():
                items.append(CONDITION_VALUE_LABELS.get(item, item))
            elif item is not None:
                items.append(format_value(item))
        return "Điều kiện áp dụng: " + "; ".join(items) if items else None
    return None


def evidence_reason(evidence):
    reason = evidence.get("reason")
    return EVIDENCE_REASONS.get(reason, reason) if reason else "Lý do không được ghi trong báo cáo."


def standard_key(finding):
    source = finding.get("rule_source") or {}
    if pack := source.get("pack"):
        return pack.split("@", 1)[0]
    document = (source.get("document") or "").upper()
    rule_id = finding["rule_id"].lower()
    if document.startswith("BSI TR-02102-2") or rule_id.startswith(("bsi.", "bsi-")):
        return "bsi-2026"
    if document.startswith("NIST SP 800-52") or rule_id.startswith(("nist.", "nist-")):
        return "nist-2019"
    return "project"


def standard_label(finding):
    if finding.get("rule_id") == "rfc6797.hsts":
        return "RFC 6797"
    key = standard_key(finding)
    return STANDARD_LABELS.get(key, key)


def sorted_findings(findings):
    def priority(finding):
        status = finding["status"]
        level = (finding.get("rule_source") or {}).get("requirement_level")
        if status == "fail":
            return FAIL_ORDER.get(level, STATUS_ORDER["fail"])
        return STATUS_ORDER.get(status, 7)

    return sorted(findings, key=lambda finding: (priority(finding), finding["rule_id"]))


def group_findings(findings):
    groups = {}
    for finding in findings:
        groups.setdefault(standard_key(finding), []).append(finding)
    return groups


def finding_label(finding):
    return RULE_LABELS.get(finding["rule_id"], finding["rule_id"])


def finding_reasons(finding):
    """Return deduplicated Vietnamese evidence reasons for any status, falling back when unknown."""
    reasons = dict.fromkeys(
        evidence_reason(item) for item in (finding.get("evidence") or []) if item.get("reason")
    )
    if not reasons and finding["status"] == "unknown":
        return evidence_reason({})
    return " · ".join(reasons)


def finding_row(finding):
    source = finding.get("rule_source") or {}
    evidence = finding.get("evidence") or []
    values = " · ".join(format_evidence_value(item, limit=100) for item in evidence)
    status = finding["status"]
    return {
        "Tiêu chuẩn": standard_label(finding),
        "Quy tắc": finding_label(finding),
        "Mã quy tắc": finding["rule_id"],
        "Mức yêu cầu": LEVEL_LABELS.get(source.get("requirement_level"), "—"),
        "Trạng thái": FINDING_STATUS_LABELS.get(status, status),
        "Giá trị quan sát": format_value(values or None, limit=100),
        "Nguồn": source_reference(source) or source.get("document") or "—",
        "Lý do": finding_reasons(finding) or "—",
    }


def priority_label(finding):
    """Classify a failing rule as Bắt buộc or Khuyến nghị using requirement_level then severity."""
    level = (finding.get("rule_source") or {}).get("requirement_level")
    if level in LEVEL_LABELS:
        return LEVEL_LABELS[level]
    return "Bắt buộc" if finding.get("severity") == "high" else "Khuyến nghị"


def priority_action_row(finding):
    """Format an in-scope failing rule for the priority remediation table."""
    source = finding.get("rule_source") or {}
    evidence = finding.get("evidence") or []
    values = " · ".join(format_evidence_value(item, limit=100) for item in evidence)
    source_parts = [part for part in (source.get("document"), source_reference(source)) if part]
    return {
        "Ưu tiên": priority_label(finding),
        "Quy tắc": f"{finding_label(finding)} ({finding['rule_id']})",
        "Giá trị quan sát": format_value(values or None, limit=100),
        "Khuyến nghị": RULE_ADVICE.get(finding["rule_id"]) or finding.get("recommendation") or MISSING,
        "Nguồn": " · ".join(source_parts) or "—",
    }


def priority_action_rows(findings):
    """Return ordered priority rows for all in-scope failing rules."""
    failing = [item for item in sorted_findings(findings) if item["status"] == "fail" and not is_out_of_scope(item)]
    failing.sort(key=lambda item: (0 if priority_label(item) == "Bắt buộc" else 1, item["rule_id"]))
    return [priority_action_row(item) for item in failing]


def standard_counts(summary, findings):
    if findings:
        return Counter("out_of_scope" if is_out_of_scope(finding) else finding["status"] for finding in findings)
    return summary.get("counts") or {}


def summary_label(summary):
    status = summary.get("status") or "NOT_ASSESSED"
    return SUMMARY_STATUS_LABELS.get(status, status)


def coverage_percent(coverage):
    ratio = coverage.get("ratio")
    return f"{ratio:.0%}" if ratio is not None else MISSING


def observed_time(value):
    if not value:
        return MISSING
    try:
        return _parse_local_datetime(value).strftime("%d/%m/%Y %H:%M:%S")
    except (TypeError, ValueError):
        return str(value).replace("T", " ", 1)


def mode_label(mode):
    return MODE_LABELS.get(mode, mode)


def format_int(value):
    """Format an integer with Vietnamese dot thousands separators."""
    if value is None:
        return MISSING
    return f"{int(value):,}".replace(",", ".")


def format_risk_score(score, missing=MISSING_SHORT):
    """Format an observed risk score, returning a compact placeholder when absent."""
    if score is None or (isinstance(score, float) and math.isnan(score)):
        return missing
    numeric = float(score)
    if numeric.is_integer():
        return format_int(int(numeric))
    return f"{numeric:.1f}".replace(".", ",")


def risk_level_info(score):
    """Map an observed risk score to (label, tone) matching statistics histogram bins."""
    if score is None or (isinstance(score, float) and math.isnan(score)):
        return ("Chưa có điểm", "not_applicable")
    numeric = float(score)
    if numeric <= 0:
        return ("Rất thấp", "pass")
    if numeric < 20:
        return ("Thấp", "pass")
    if numeric < 40:
        return ("Trung bình", "unknown")
    if numeric < 60:
        return ("Trung bình cao", "unknown")
    if numeric < 80:
        return ("Cao", "fail")
    return ("Rất cao", "fail")


def risk_level_label(score):
    """Return the readable Vietnamese risk level label for an observed risk score."""
    return risk_level_info(score)[0]


def assessment_ip(assessment):
    """Extract endpoint IP from an assessment item if available."""
    ip = assessment.get("ip") or assessment.get("endpoint_ip")
    if not ip and isinstance(assessment.get("endpoint"), dict):
        ip = assessment["endpoint"].get("ip")
    return str(ip) if ip else None


def overview_row(assessment, include_ip=False):
    coverage = assessment.get("coverage") or {}
    standards = coverage.get("standards") or {}
    score = assessment.get("risk_score")
    row = {"Tên miền": assessment["domain"]}
    if include_ip:
        row["Điểm đo (IP)"] = assessment_ip(assessment) or MISSING_SHORT
    row.update({
        "Chế độ": mode_label(assessment.get("mode") or "live"),
        "Thời điểm đo": observed_time(assessment.get("observed_at")),
        "Điểm rủi ro": score,
        "Mức rủi ro": risk_level_label(score),
        "Độ đầy đủ": coverage_percent(coverage),
        STANDARD_LABELS["nist-2019"]: summary_label(standards.get("nist-2019") or {}),
        STANDARD_LABELS["bsi-2026"]: summary_label(standards.get("bsi-2026") or {}),
    })
    return row


def session_summary(normalized, endpoint, finished_at):
    ip, port = endpoint.get("ip"), endpoint.get("port")
    host = f"[{ip}]" if ip and ":" in ip and port is not None else ip
    address = f"{host}:{port}" if host and port is not None else host
    verified = normalized.get("certificate_verified")
    certificate = {True: "Đã xác minh", False: "Xác minh không thành công"}
    return {
        "Điểm đo": address or MISSING,
        "Cổng": format_value(port),
        "Thời điểm đo": observed_time(normalized.get("observed_at") or finished_at),
        "Phiên bản TLS": format_value(normalized.get("negotiated_version")),
        "Bộ mã": format_value(normalized.get("negotiated_cipher")),
        "Chứng chỉ": certificate.get(verified, MISSING),
    }


def _certificate_names(value):
    if not isinstance(value, str) or not value.strip() or value.strip().lower() == "n/a":
        return {}
    if "=" not in value:
        # The historical importer stores the issuer common name directly.
        return {NameOID.COMMON_NAME: value.strip()}
    try:
        name = x509.Name.from_rfc4514_string(value)
    except ValueError:
        return {}
    return {attribute.oid: attribute.value for attribute in reversed(list(name))}


def contextual_notes(findings, normalized):
    """Explain observed results without changing their status or score."""
    notes = []
    ocsp_rule = "NIST-CERT-AIA-OCSP"
    failing = [finding for finding in findings if finding["status"] == "fail" and not is_out_of_scope(finding)]
    if any(finding["rule_id"] == ocsp_rule for finding in failing):
        issuer = _certificate_names(((normalized or {}).get("certificate") or {}).get("issuer"))
        issuer_names = {
            issuer.get(oid, "").strip().casefold().replace("’", "'")
            for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME)
        }
        ca = None
        if "let's encrypt" in issuer_names:
            ca = "Let's Encrypt"
        elif issuer_names & {"google trust services", "google trust services llc"} or any(
            name.startswith("gts ca ") for name in issuer_names
        ):
            ca = "Google Trust Services"
        if ca:
            other_failures = any(
                finding["rule_id"] != ocsp_rule and standard_key(finding) == "nist-2019"
                and priority_label(finding) == "Bắt buộc"
                for finding in failing
            )
            status = ("Còn quy tắc bắt buộc khác của NIST không đạt." if other_failures
                      else "Đây là quy tắc bắt buộc duy nhất của NIST không đạt trong lượt đánh giá này.")
            notes.append(f"{ca} đã bỏ OCSP và chuyển sang danh sách thu hồi chứng chỉ (CRL). {status}")
    if any(finding["status"] == "not_listed" for finding in findings):
        notes.append(FINDING_STATUS_MEANINGS["not_listed"])
    return notes


def certificate_summary(normalized, observed_at):
    """Describe the leaf certificate using its recorded observation time."""
    certificate = normalized.get("certificate") or {}
    issuer = _certificate_names(certificate.get("issuer"))
    subject = _certificate_names(certificate.get("subject"))
    fields = normalized.get("observation_fields") or {}
    bits = fields.get("certificate_key_bits")
    key = " · ".join(str(value) for value in (
        fields.get("certificate_key_algorithm"), f"{bits} bit" if bits is not None else None,
        fields.get("certificate_curve"),
    ) if value)
    status = days = expiry_text = MISSING
    try:
        expiry = _parse_local_datetime(certificate.get("not_after"))
        if expiry:
            expiry_text = observed_time(expiry)
        observed = _parse_local_datetime(observed_at)
        if expiry and observed and expiry.tzinfo and observed.tzinfo:
            remaining = expiry.astimezone(timezone.utc) - observed.astimezone(timezone.utc)
            days = format_int(math.ceil(remaining / timedelta(days=1)))
            expiry_status = "valid"
            if remaining <= timedelta(0):
                expiry_status = "expired"
            elif remaining <= timedelta(days=30):
                expiry_status = "expiring"
            status = CERTIFICATE_EXPIRY_LABELS[expiry_status]
    except (ValueError, OverflowError):
        pass
    return {
        "CA": issuer.get(NameOID.ORGANIZATION_NAME) or issuer.get(NameOID.COMMON_NAME) or MISSING,
        "Chủ thể / CN": subject.get(NameOID.COMMON_NAME) or (certificate["subject"] if subject else MISSING),
        "Khóa công khai": key or MISSING,
        "Hết hạn": expiry_text,
        "Số ngày còn lại tại lúc đo": days,
        "Trạng thái tại lúc đo": status,
    }


def diff_evaluations(before, after):
    """Compare two latest evaluations with mode and endpoint from their results."""
    transitions = {
        ("fail", "pass"): "fixed",
        ("fail", "not_applicable"): "fixed",
        ("pass", "fail"): "regressed",
        ("unknown", "pass"): "newly_measured",
        ("unknown", "fail"): "newly_measured",
        ("pass", "unknown"): "no_longer_measured",
        ("fail", "unknown"): "no_longer_measured",
    }
    old = {finding["rule_id"]: finding["status"] for finding in before.get("findings") or []}
    new = {finding["rule_id"]: finding["status"] for finding in after.get("findings") or []}
    groups = {group: [] for group in EVALUATION_DIFF_LABELS}
    for rule in sorted(old.keys() & new.keys()):
        group = transitions.get((old[rule], new[rule]))
        if group:
            groups[group].append(rule)

    warnings = []
    if (before.get("mode") or "live") != (after.get("mode") or "live"):
        warnings.append("mode")
    old_ip, new_ip = assessment_ip(before), assessment_ip(after)
    if old_ip and new_ip and old_ip != new_ip:
        warnings.append("ip")
    if before.get("ruleset_version") != after.get("ruleset_version"):
        warnings.append("ruleset_version")
    old_score, new_score = before.get("risk_score"), after.get("risk_score")
    return {
        "groups": groups,
        "risk_score_delta": new_score - old_score if old_score is not None and new_score is not None else None,
        "warnings": warnings,
    }


def finding_topic(finding):
    return RULE_TOPIC.get(finding["rule_id"], "extensions")


def topic_label(finding):
    return TOPICS[finding_topic(finding)][0]


def observed_status(finding):
    """What the scan saw for an out-of-scope rule; the finding itself is not_applicable."""
    evidence = (finding.get("evidence") or [{}])[0]
    return evidence.get("observed_status") or finding["status"]


def is_out_of_scope(finding):
    return finding["rule_id"] in OUT_OF_SCOPE


def status_badge_text(status):
    if status == "out_of_scope":
        return f"{STATUS_ICONS['out_of_scope']} {OUT_OF_SCOPE_LABEL}"
    return f"{STATUS_ICONS.get(status, '○')} {FINDING_STATUS_LABELS.get(status, status)}"


def topic_counts_summary(counts, out_of_scope_count=0):
    parts = [f"{counts[key]} {label}" for key, label in COUNT_LABELS if counts.get(key)]
    if out_of_scope_count:
        parts.append(f"{out_of_scope_count} ngoài phạm vi")
    return " · ".join(parts)


def topic_rows(findings):
    """One row per topic; out-of-scope rules are counted apart, never as failures."""
    rows = {key: {"key": key, "label": label, "description": description, "findings": [],
                  "counts": Counter(), "out_of_scope": []}
            for key, (label, description) in TOPICS.items()}
    for finding in findings:
        row = rows[finding_topic(finding)]
        row["findings"].append(finding)
        if is_out_of_scope(finding):
            row["out_of_scope"].append(finding)
        else:
            row["counts"][finding["status"]] += 1
    for row in rows.values():
        row["findings"] = sorted_findings(row["findings"])
        row["out_of_scope"] = sorted_findings(row["out_of_scope"])
        counts = row["counts"]
        row["status"] = next((status for status in ("fail", "unknown", "pass") if counts[status]),
                             "not_applicable")
    non_empty = [row for row in rows.values() if row["findings"]]
    return sorted(non_empty, key=lambda row: TOPIC_STATUS_ORDER.get(row["status"], 4))


def _parse_local_datetime(value):
    if not value:
        return None
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(DISPLAY_TZ)
    return dt


def format_local_time(value):
    """Format an ISO timestamp in local readable DD/MM/YYYY HH:MM:SS format."""
    if not value:
        return MISSING
    try:
        dt = _parse_local_datetime(value)
    except ValueError:
        return observed_time(value)
    return dt.strftime("%d/%m/%Y %H:%M:%S")


def format_local_date(value):
    """Format an ISO timestamp in local readable DD/MM/YYYY format."""
    if not value:
        return MISSING
    try:
        dt = _parse_local_datetime(value)
    except ValueError:
        return observed_time(value)
    return dt.strftime("%d/%m/%Y")


def baseline_date_text(stats, fallback=DEFAULT_BASELINE_DATE):
    """Extract the baseline observation date (DD/MM/YYYY in VN timezone) from API statistics."""
    if isinstance(stats, dict):
        observed_to = stats.get("observed_to")
        if observed_to:
            formatted = format_local_date(observed_to)
            if formatted and formatted != MISSING:
                return formatted
    return fallback


def baseline_percentile_caption(comparison, baseline_date=None):
    """Format the baseline percentile line, or return the non-comparable reason when comparable is False."""
    if not isinstance(comparison, dict):
        return None
    if comparison.get("comparable") is False:
        reason = comparison.get("reason")
        return str(reason) if reason else None
    if not comparison.get("measured"):
        return None
    higher_than = f'{comparison["lower"]:.1%}'.replace(".", ",").replace(",0%", "%")
    date_text = baseline_date or DEFAULT_BASELINE_DATE
    return (
        f"So với {mode_label('baseline')} .vn ({date_text}): điểm rủi ro này cao hơn {higher_than} số tên miền. "
        "Lưu ý: dữ liệu baseline do công cụ cũ thu thập, chỉ đo được chưa tới một nửa số quy tắc, "
        "nên điểm baseline thường thấp vì thiếu dữ liệu chứ không hẳn vì an toàn hơn; "
        "chỉ dùng để tham khảo."
    )


def parse_scan_lines(text="", uploaded_bytes=None):
    """Combine text-area lines and optional UTF-8 TXT upload into non-empty lines."""
    lines = []
    if text:
        lines.extend(line.strip() for line in text.splitlines() if line.strip())
    if uploaded_bytes is not None:
        decoded = uploaded_bytes.decode("utf-8-sig")
        lines.extend(line.strip() for line in decoded.splitlines() if line.strip())
    return lines


def collect_import_targets(import_result):
    """Extract ordered, deduplicated (domain_name, domain_id_or_none) targets from import response."""
    targets = []
    seen = set()
    for item in import_result.get("created") or []:
        name = item.get("name")
        if name and name not in seen:
            seen.add(name)
            targets.append((name, item.get("id")))
    for item in import_result.get("duplicates") or []:
        if isinstance(item, dict):
            name, dom_id = item.get("name"), item.get("id")
        else:
            name, dom_id = item, None
        if name and name not in seen:
            seen.add(name)
            targets.append((name, dom_id))
    return targets


def job_domain_name(job):
    """Return a human-friendly domain name for a job without falling back to UUIDs."""
    return job.get("domain_name") or (job.get("domain") or {}).get("name") or "Tên miền chưa rõ"


def job_status_label(status):
    """Format job status with icon and Vietnamese text."""
    return f"{JOB_STATUS_ICONS.get(status, '○')} {JOB_STATUS_LABELS.get(status, status or MISSING)}"


def job_error_message(job, limit=140):
    """Return a shortened error message for a failed job or event, if present."""
    error = job.get("error")
    if isinstance(error, dict):
        message = error.get("message") or error.get("code")
    else:
        message = error
    return format_value(message, limit=limit) if message else None


def job_status_text(job):
    """Format job status label and append the error message when failed."""
    base = job_status_label(job.get("status"))
    msg = job_error_message(job) if job.get("status") == "failed" else None
    return f"{base} — {msg}" if msg else base


def job_selector_label(job, number):
    """Format a job option with its position to distinguish otherwise identical rows."""
    when = format_local_time(job.get("started_at") or job.get("created_at"))
    return f"{job_domain_name(job)} · {when} · {job_status_label(job.get('status'))} · #{number}"


def recent_job_row(job):
    """Format a scan job into beginner-friendly display columns without UUIDs."""
    started_at = job.get("started_at")
    return {
        "Tên miền": job_domain_name(job),
        "Trạng thái": job_status_text(job),
        "Bắt đầu lúc": format_local_time(started_at) if started_at else "Chưa bắt đầu",
    }


def job_list_row(job):
    """Format a scan job row for the Vietnamese jobs management table without UUIDs."""
    started_at = job.get("started_at")
    finished_at = job.get("finished_at")
    return {
        "Tên miền": job_domain_name(job),
        "Trạng thái": job_status_text(job),
        "Tạo lúc": format_local_time(job.get("created_at")),
        "Bắt đầu lúc": format_local_time(started_at) if started_at else "Chưa bắt đầu",
        "Hoàn thành lúc": format_local_time(finished_at) if finished_at else MISSING_SHORT,
    }


def job_event_row(event, domain_name=None):
    """Format a job status history event in Vietnamese without raw dicts or UUIDs."""
    return {
        "Tên miền": domain_name or MISSING,
        "Trạng thái": job_status_label(event.get("status")),
        "Thời điểm": format_local_time(event.get("occurred_at")),
        "Ghi chú": job_error_message(event) or MISSING_SHORT,
    }


def _fold_search(text):
    """Normalize text for diacritic- and case-insensitive Vietnamese search."""
    folded = unicodedata.normalize("NFKD", str(text or ""))
    stripped = "".join(ch for ch in folded if unicodedata.category(ch) != "Mn")
    return stripped.replace("đ", "d").replace("Đ", "D").casefold()


def filter_glossary(entries, query=""):
    """Filter glossary entries by case- and diacritic-insensitive substring match."""
    needle = _fold_search((query or "").strip())
    if not needle:
        return list(entries)
    return [
        entry for entry in entries
        if any(needle in _fold_search(value) for value in entry.values())
    ]


def rule_catalog_row(rule):
    standard = rule.get("standard")
    level = rule.get("requirement_level")
    return {
        "Mã quy tắc": rule["id"],
        "Tên quy tắc": RULE_LABELS.get(rule["id"], rule["id"]),
        "Tiêu chuẩn": STANDARD_LABELS.get(standard, standard or MISSING_SHORT),
        "Mục / trang": source_reference(rule) or MISSING_SHORT,
        "Mức yêu cầu": LEVEL_LABELS.get(level, level or MISSING_SHORT),
        "Nhóm rủi ro": rule.get("risk_group") or MISSING_SHORT,
        "Trọng số": rule.get("risk_weight"),
        "Ngoài phạm vi": format_value(bool(rule.get("out_of_scope"))),
    }


def filter_rule_catalog(rules, standard=None, query=""):
    """Filter catalog entries by standard and displayed text."""
    needle = _fold_search((query or "").strip())
    return [
        rule for rule in rules
        if (standard is None or rule.get("standard") == standard)
        and (not needle or any(needle in _fold_search(value) for value in rule_catalog_row(rule).values()))
    ]


def saved_domain_row(domain):
    """Format a saved domain for display without exposing internal IDs."""
    source = domain.get("source") or ""
    return {
        "Tên miền": domain.get("name") or MISSING,
        "Nguồn": DOMAIN_SOURCE_LABELS.get(source, source or MISSING),
        "Ngày thêm": format_local_date(domain.get("created_at")),
    }
