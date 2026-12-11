from collections import Counter

from sqlalchemy import func, null, select
from sqlalchemy.orm import aliased

from backend.models import Domain, Evaluation, Finding, ScanJob, ScanResult
from rules.engine import KNOWN, OUT_OF_SCOPE_RULES

RISK_BINS = ("0", "1-19", "20-39", "40-59", "60-79", "80+", "null")
SUFFIXES = (".gov.vn", ".edu.vn", ".com.vn", "khác")
SUFFIX_INDICATORS = ("legacy_tls_accepted", "tls13_supported", "hsts", "chain_ca_p256")


def risk_bin(score):
    if score is None:
        return "null"
    index = 0 if score == 0 else min(int(score // 20) + 1, 5)
    return RISK_BINS[index]


def latest_evaluations(mode):
    ranked = (
        select(Evaluation.id, Evaluation.result_id, Evaluation.risk_score, ScanJob.domain_id,
               func.row_number().over(
                   partition_by=ScanJob.domain_id,
                   order_by=(ScanResult.finished_at.desc(), Evaluation.created_at.desc(), Evaluation.id.desc()),
               ).label("position"))
        .join(ScanResult, ScanResult.id == Evaluation.result_id)
        .join(ScanJob, ScanJob.id == ScanResult.job_id)
        .where(func.coalesce(ScanResult.parameters["mode"].as_string(), "live") == mode,
               ScanResult.status.not_in(("error", "timeout")))
        .subquery()
    )
    return select(ranked.c.id, ranked.c.result_id, ranked.c.risk_score, ranked.c.domain_id).where(
        ranked.c.position == 1
    ).cte()


def version_transition(db, baseline, live):
    baseline_result = aliased(ScanResult)
    live_result = aliased(ScanResult)
    before = baseline_result.normalized["negotiated_version"].as_string()
    after = live_result.normalized["negotiated_version"].as_string()
    counts = (
        select(before, after, func.count())
        .select_from(baseline)
        .join(live, live.c.domain_id == baseline.c.domain_id)
        .join(baseline_result, baseline_result.id == baseline.c.result_id)
        .join(live_result, live_result.id == live.c.result_id)
        .where(before.is_not(None), after.is_not(None), before != "", after != "")
        .group_by(before, after)
    )
    pairs = 0
    matrix = {}
    for baseline_version, live_version, count in db.execute(counts):
        matrix.setdefault(baseline_version, {})[live_version] = count
        pairs += count
    return {"pairs": pairs, "matrix": matrix}


def proportion(count, measured):
    return {"count": count, "measured": measured, "share": count / measured if measured else 0.0}


def suffix_group(domain):
    if not domain.endswith(".vn"):
        return None
    return next((suffix for suffix in SUFFIXES[:-1] if domain.endswith(suffix)), "khác")


def legacy_tls_accepted(tls10, tls11):
    # Match scripts/suffix_stats.sql: include only domains with both versions measured.
    if tls10 is None or tls11 is None:
        return None
    return tls10 or tls11


def quantile(sorted_values, fraction):
    if not sorted_values:
        return None
    position = (len(sorted_values) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    return sorted_values[lower] + (position - lower) * (sorted_values[upper] - sorted_values[lower])


def statistics_payload(db, mode):
    latest = latest_evaluations(mode)
    normalized = ScanResult.normalized
    coverage = Evaluation.coverage
    hsts_finding = aliased(Finding)
    observations = (
        select(latest.c.risk_score, ScanResult.finished_at,
               normalized["negotiated_version"].as_string(),
               normalized[("supported_versions", "TLSv1.3")].as_boolean(),
               normalized[("supported_versions", "TLSv1")].as_boolean(),
               coverage["ratio"].as_float(),
               coverage[("standards", "nist-2019", "status")].as_string(),
               coverage[("standards", "bsi-2026", "status")].as_string(),
               Domain.name, normalized[("supported_versions", "TLSv1.1")].as_boolean(),
               hsts_finding.status, normalized[("observation_fields", "chain_ca_p256")].as_boolean(),
               null(), null(), null())
        .join(ScanResult, ScanResult.id == latest.c.result_id)
        .join(Evaluation, Evaluation.id == latest.c.id)
        .join(ScanJob, ScanJob.id == ScanResult.job_id)
        .join(Domain, Domain.id == ScanJob.domain_id)
        .outerjoin(hsts_finding, (hsts_finding.evaluation_id == latest.c.id)
                   & (hsts_finding.rule_id == "rfc6797.hsts"))
    )
    finding_totals = (
        select(*[null() for _ in range(12)], Finding.rule_id, Finding.status, func.count())
        .join(latest, latest.c.id == Finding.evaluation_id)
        .group_by(Finding.rule_id, Finding.status)
    )

    findings = {}
    versions = Counter()
    tls13 = Counter()
    tls10 = Counter()
    nist = Counter()
    bsi = Counter()
    suffix_domains = Counter()
    suffix_indicators = {suffix: {key: Counter() for key in SUFFIX_INDICATORS} for suffix in SUFFIXES}
    hsts_statuses = {"pass": True, "fail": False}
    scores, coverages, dates = [], [], []
    # Both branches use the same snapshot and the same set of latest evaluations.
    for (score, date, version, supports13, accepts10, ratio, nist_status, bsi_status,
         domain, accepts11, hsts_status, chain_ca_p256, rule, status, count) in db.execute(
            observations.union_all(finding_totals)
    ):
        if rule is not None:
            findings.setdefault(rule, {})[status] = count
            continue
        if version:
            versions[version] += 1
        supports13 = True if version == "TLSv1.3" else supports13
        accepts10 = True if version == "TLSv1" else accepts10
        tls13[supports13] += 1
        tls10[accepts10] += 1
        suffix = suffix_group(domain)
        if suffix is not None:
            suffix_domains[suffix] += 1
            indicators = suffix_indicators[suffix]
            accepts11 = True if version == "TLSv1.1" else accepts11
            indicators["legacy_tls_accepted"][legacy_tls_accepted(accepts10, accepts11)] += 1
            indicators["tls13_supported"][supports13] += 1
            indicators["hsts"][hsts_statuses.get(hsts_status)] += 1
            indicators["chain_ca_p256"][chain_ca_p256] += 1
        nist[nist_status or "NOT_ASSESSED"] += 1
        bsi[bsi_status or "NOT_ASSESSED"] += 1
        dates.append(date)
        if score is not None:
            scores.append(score)
        if ratio is not None:
            coverages.append(ratio)

    measured = {
        rule: sum(counts.get(status, 0) for status in ("pass", "fail", "not_listed"))
        for rule, counts in findings.items()
    }
    failures = sorted(
        ((rule, counts["fail"]) for rule, counts in findings.items() if counts.get("fail")),
        key=lambda item: (-item[1], item[0]),
    )
    hsts = findings.get("rfc6797.hsts", {})
    hsts_pass = hsts.get("pass", 0)
    scores.sort()
    percentiles = {f"p{p}": quantile(scores, p / 100) for p in (25, 50, 75, 90)}
    histogram = dict.fromkeys(RISK_BINS, 0)
    histogram["null"] = len(dates) - len(scores)
    for score in scores:
        histogram[risk_bin(score)] += 1

    return {
        "mode": mode,
        "domains": len(dates),
        "observed_from": min(dates, default=None),
        "observed_to": max(dates, default=None),
        "tls_version": {version: proportion(count, versions.total()) for version, count in sorted(versions.items())},
        "version_transition": version_transition(
            db, latest if mode == "baseline" else latest_evaluations("baseline"),
            latest if mode == "live" else latest_evaluations("live"),
        ),
        "tls13_supported": proportion(tls13[True], tls13[True] + tls13[False]),
        "tls10_accepted": proportion(tls10[True], tls10[True] + tls10[False]),
        "hsts": proportion(hsts_pass, hsts_pass + hsts.get("fail", 0)),
        "by_suffix": {
            suffix: {"domains": suffix_domains[suffix], **{
                key: proportion(counts[True], counts[True] + counts[False])
                for key, counts in indicators.items()
            }}
            for suffix, indicators in suffix_indicators.items()
        },
        "standards": {"nist-2019": nist, "bsi-2026": bsi},
        "risk_score": {"histogram": histogram, "median": percentiles["p50"], "percentiles": percentiles},
        "top_failing_rules": [{"rule_id": rule, **proportion(count, measured[rule])} for rule, count in failures[:10]],
        "rule_measured_counts": measured,
        "coverage_median": quantile(sorted(coverages), 0.5),
        "baseline_note": (
            "Baseline lấy từ bộ thu thập lịch sử với ít trường đo hơn, "
            "nên nhiều quy tắc chưa đủ dữ liệu."
        ) if mode == "baseline" else None,
    }


def score_observations(db, evaluations):
    """Collect coverage of score-bearing rules for each non-null total."""
    rows = db.execute(
        select(Evaluation.id, Evaluation.risk_score, Evaluation.risk_model_version,
               Finding.rule_id, Finding.status, Finding.rule_source["risk_group"].as_string(),
               Finding.rule_source["risk_weight"].as_integer())
        .join(evaluations, evaluations.c.id == Evaluation.id)
        .outerjoin(Finding, Finding.evaluation_id == Evaluation.id)
        .where(Evaluation.risk_score.is_not(None))
    )
    observations = {}
    for evaluation_id, score, model, rule, status, group, weight in rows:
        _, _, groups = observations.setdefault(evaluation_id, (score, model, {}))
        if status in KNOWN and rule not in OUT_OF_SCOPE_RULES and weight != 0:
            groups.setdefault(group or rule, set()).add(rule)
    return list(observations.values())


def risk_percentile(db, mode, score, result_id=None, evaluation_id=None):
    dataset = score_observations(db, latest_evaluations(mode))
    reference = latest_evaluations("live")
    if result_id is not None or evaluation_id is not None:
        reference = (
            select(Evaluation.id, Evaluation.risk_score).join(ScanResult)
            .where(func.coalesce(ScanResult.parameters["mode"].as_string(), "live") == "live",
                   ScanResult.status.not_in(("error", "timeout")))
        )
        if result_id is not None:
            reference = reference.where(Evaluation.result_id == result_id)
        if evaluation_id is not None:
            reference = reference.where(Evaluation.id == evaluation_id)
        else:
            reference = reference.order_by(Evaluation.created_at.desc(), Evaluation.id.desc()).limit(1)
        reference = reference.cte()
    # Legacy clients only send a score. Require compatible coverage for every live match.
    reference = select(reference.c.id).where(reference.c.risk_score == score).cte()
    live = score_observations(db, reference)
    dataset_groups = Counter(group for _, _, groups in dataset for group in groups)
    live_groups = Counter(group for _, _, groups in live for group in groups)
    required = {}
    for _, _, groups in live:
        for group, rules in groups.items():
            required.setdefault(group, set()).update(rules)
    lower_coverage = sorted(group for group, rules in required.items()
                            if any(not rules.issubset(groups.get(group, ())) for _, _, groups in dataset))

    reason = None
    if not dataset:
        reason = "Tập đối chiếu chưa có điểm rủi ro."
    elif not live or any(not groups for _, _, groups in live):
        reason = "Chưa xác định được độ phủ nhóm quy tắc của kết quả Live tại điểm này."
    elif lower_coverage:
        reason = f"Độ phủ quy tắc của tập {mode} thấp hơn kết quả Live ở các nhóm: {', '.join(lower_coverage)}."
    elif any(groups != live[0][2] for _, _, groups in dataset + live):
        reason = f"Tập {mode} và kết quả Live có độ phủ nhóm quy tắc khác nhau."
    elif any(model != live[0][1] or model is None for _, model, _ in dataset + live):
        reason = f"Chưa xác nhận được tập {mode} và kết quả Live dùng cùng phiên bản mô hình rủi ro."

    scores = [value for value, _, _ in dataset] if reason is None else []
    measured = len(scores)
    return {
        "mode": mode, "risk_score": score, "measured": measured,
        "lower": sum(value < score for value in scores) / measured if measured else 0.0,
        "equal": sum(value == score for value in scores) / measured if measured else 0.0,
        "higher": sum(value > score for value in scores) / measured if measured else 0.0,
        "comparable": reason is None, "reason": reason,
        "coverage": {"dataset_scored": len(dataset), "live_scored": len(live),
                     "dataset_groups": dict(sorted(dataset_groups.items())),
                     "live_groups": dict(sorted(live_groups.items())),
                     "lower_coverage_groups": lower_coverage},
    }
