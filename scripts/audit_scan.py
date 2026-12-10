"""Cross-check a large live scan: failure taxonomy, live vs baseline, internal invariants.

Reads the database directly (DATABASE_URL), only results of jobs created at or after --since.
Prints a Markdown report. Every invariant violation is a potential scanner or rule bug and is
listed with a few example domains so it can be investigated.

    python scripts/audit_scan.py --since 2026-12-05T04:20:00Z > report.md
"""

import argparse
import collections
import datetime
import os
import re
import sys
from pathlib import Path

from sqlalchemy import create_engine, text

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

LATEST = """
select distinct on (d.name) d.name, r.id, r.status, r.error, r.normalized, r.endpoint, e.risk_score, e.coverage, e.id
from scan_jobs j join domains d on d.id = j.domain_id
join scan_results r on r.job_id = j.id
left join evaluations e on e.result_id = r.id
where j.created_at >= :since and r.tool_name <> 'legacy-import'
order by d.name, r.finished_at desc
"""
BASELINE = """
select d.name, r.normalized from scan_results r join scan_jobs j on j.id = r.job_id
join domains d on d.id = j.domain_id where r.tool_name = 'legacy-import'
"""
FINDINGS = "select evaluation_id, rule_id, status, evidence from findings where evaluation_id = any(:ids)"
VERSION_ORDER = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")


def error_kind(error):
    if not error:
        return "không có"
    message = str(error.get("message", ""))
    if "getaddrinfo" in message or error.get("code") == "dns_error":
        return "DNS không phân giải được"
    if "timed out" in message or error.get("code") == "timeout":
        return "hết thời gian chờ"
    if "refused" in message.lower():
        return "từ chối kết nối"
    if "public" in message:
        return "địa chỉ không public (bị chặn)"
    if "reset" in message.lower():
        return "kết nối bị ngắt"
    return re.sub(r"[0-9a-f]{8,}|\d+\.\d+\.\d+\.\d+", "*", message)[:90]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--since", required=True)
    args = parser.parse_args()
    engine = create_engine(os.environ["DATABASE_URL"])
    with engine.connect() as db:
        rows = db.execute(text(LATEST), {"since": args.since}).all()
        baseline = dict(db.execute(text(BASELINE)).all())
        eval_ids = [row[8] for row in rows if row[8]]
        findings = collections.defaultdict(dict)
        evidence = collections.defaultdict(dict)
        for i in range(0, len(eval_ids), 500):
            for eid, rule, status, ev in db.execute(text(FINDINGS), {"ids": eval_ids[i:i + 500]}):
                findings[eid][rule] = status
                evidence[eid][rule] = ev

    out = [f"# Đối chứng lượt quét live (từ {args.since})", ""]
    status = collections.Counter(row[2] for row in rows)
    out += [f"Tên miền có kết quả: {len(rows)} · trạng thái: {dict(status)}", ""]
    kinds = collections.Counter(error_kind(row[3]) for row in rows if row[2] in ("error", "timeout"))
    out += ["## Lỗi quét", "", "| Loại | Số tên miền |", "|---|---|"]
    out += [f"| {kind} | {count} |" for kind, count in kinds.most_common(15)] + [""]

    # Live vs baseline
    agree = collections.Counter()
    diffs = collections.defaultdict(list)
    for name, _, st, _, norm, *_ in rows:
        base = baseline.get(name)
        if not base or st not in ("success", "partial"):
            continue
        for field in ("negotiated_version", "alpn"):
            b, l = base.get(field), norm.get(field)
            if b is None or l is None:
                agree[(field, "thiếu dữ liệu")] += 1
            elif b == l:
                agree[(field, "khớp")] += 1
            else:
                agree[(field, "khác")] += 1
                diffs[(field, b, l)].append(name)
    out += ["## So với baseline 05/04/2026 (cùng tên miền)", "", "| Trường | Khớp | Khác | Thiếu dữ liệu |", "|---|---|---|---|"]
    for field in ("negotiated_version", "alpn"):
        out.append(f"| {field} | {agree[(field, 'khớp')]} | {agree[(field, 'khác')]} | {agree[(field, 'thiếu dữ liệu')]} |")
    out += ["", "Thay đổi phổ biến nhất (baseline → live):", ""]
    for (field, b, l), names in sorted(diffs.items(), key=lambda kv: -len(kv[1]))[:8]:
        out.append(f"- {field}: {b} → {l}: {len(names)} (ví dụ {', '.join(names[:3])})")
    out.append("")

    # Internal invariants
    now = datetime.datetime.now(datetime.timezone.utc)
    issues = collections.defaultdict(list)
    no_probe = collections.Counter()
    for name, rid, st, err, norm, endpoint, risk, coverage, eid in rows:
        if st not in ("success", "partial"):
            continue
        versions = norm.get("supported_versions") or {}
        neg = norm.get("negotiated_version")
        f = findings.get(eid, {})
        if neg and versions.get(neg) is False:
            issues["Phiên bản đã đàm phán nhưng ghi là không hỗ trợ"].append(name)
        if neg == "TLSv1.3" and f.get("NIST-TLS13-SUPPORTED") == "fail":
            issues["Phiên TLS 1.3 mà NIST-TLS13-SUPPORTED không đạt"].append(name)
        if versions.get("TLSv1") is True and f.get("BSI-NO-TLS10") not in (None, "fail"):
            issues["Nhận TLS 1.0 mà BSI-NO-TLS10 không phải 'không đạt'"].append(name)
        if versions.get("TLSv1") is False and f.get("BSI-NO-TLS10") == "fail":
            issues["Từ chối TLS 1.0 mà BSI-NO-TLS10 'không đạt'"].append(name)
        cert = norm.get("certificate") or {}
        try:
            expired = cert.get("not_after") and datetime.datetime.fromisoformat(cert["not_after"]) < now
        except ValueError:
            expired = False
        if norm.get("certificate_verified") is True and expired:
            issues["Chứng chỉ hết hạn mà vẫn ghi xác minh thành công"].append(name)
        if f.get("rfc6797.hsts") in ("pass", "fail") and norm.get("certificate_verified") is not True:
            issues["HSTS được chấm khi chứng chỉ chưa xác minh"].append(name)
        fails = [r for r, s in f.items() if s == "fail"]
        if eid and risk and not fails:
            issues["Điểm rủi ro > 0 nhưng không có quy tắc không đạt"].append(name)
        if eid and fails and not risk:
            issues["Có quy tắc không đạt nhưng điểm rủi ro 0"].append(name)
        if eid and coverage and coverage.get("known") != sum(
                s in ("pass", "fail", "not_applicable", "not_listed") for r, s in f.items()
                if r not in ("BSI-STATIC-FALLBACK", "NIST-GOVONLY-NO-TLS10", "NIST-GOVONLY-NO-TLS11")):
            issues["Độ đầy đủ lệch với số quy tắc kết luận được"].append(name)
        if not eid:
            issues["Có kết quả quét nhưng không có lượt đánh giá"].append(name)
        ip = (endpoint or {}).get("ip")
        if ip and (ip.startswith(("10.", "127.", "192.168.", "169.254.")) or re.match(r"172\.(1[6-9]|2\d|3[01])\.", ip)):
            issues["Điểm đo là IP nội bộ"].append(name)
        for rule, ev in evidence.get(eid, {}).items():
            if f.get(rule) in ("pass", "fail") and ev and ev[0].get("probe") is None and not rule.startswith(("project.", "rfc6797")):
                no_probe[rule] += 1
    out += ["## Kiểm tra mâu thuẫn nội bộ", ""]
    if not issues:
        out.append("Không phát hiện mâu thuẫn nào.")
    for title, names in sorted(issues.items(), key=lambda kv: -len(kv[1])):
        out.append(f"- **{title}**: {len(names)} (ví dụ {', '.join(names[:5])})")
    if no_probe:
        out.append("- **Kết luận đạt/không đạt nhưng thiếu liên kết phép đo**: "
                   + ", ".join(f"{rule} {count}" for rule, count in no_probe.most_common(10)))
    out.append("")

    # Rule distribution: rules that are never decided hint at a probe that never works.
    dist = collections.defaultdict(collections.Counter)
    for eid in eval_ids:
        for rule, st in findings.get(eid, {}).items():
            dist[rule][st] += 1
    out += ["## Phân bố theo quy tắc", "", "| Quy tắc | Đạt | Không đạt | Chưa đủ dữ liệu | Không áp dụng | Ngoài danh mục |",
            "|---|---|---|---|---|---|"]
    for rule in sorted(dist):
        c = dist[rule]
        out.append(f"| {rule} | {c['pass']} | {c['fail']} | {c['unknown']} | {c['not_applicable']} | {c['not_listed']} |")
    print("\n".join(out))


if __name__ == "__main__":
    main()
