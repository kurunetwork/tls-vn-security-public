import re
from datetime import datetime

from engine.evaluate_standards import summarize
from standards.evaluate import evaluate as evaluate_rule, load_pack

PACKS = {name: load_pack(name) for name in ("nist-2019", "bsi-2026")}
RULESET_VERSION = "+".join(f"{p['id']}@{p['version']}" for p in PACKS.values()) + "+project-9"
# Project policy, not NIST/BSI: one penalty per requirement group (matrix code), mandatory weighs more.
RISK_MODEL_VERSION = "project-weighted-v6"
PACK_WEIGHT = {"criterion": 20, "recommendation": 10}
VERSIONS = {"TLSv1.3": "1.3", "TLSv1.2": "1.2", "TLSv1.1": "1.1", "TLSv1": "1.0"}
VERSION_FIELDS = {"TLSv1.3": "tls13_supported", "TLSv1.2": "tls12_supported",
                  "TLSv1.1": "accepts_tls11", "TLSv1": "accepts_tls10"}
KNOWN = {"pass", "fail", "not_applicable", "not_listed"}
RFC = {"document": "RFC 6797", "version": "2012", "date": "2012-11", "section": "6.1, 7.1, 8.1",
       "url": "https://www.rfc-editor.org/rfc/rfc6797.html", "scope": "HSTS trên response HTTPS quan sát được"}
HSTS_RULE = {"id": "rfc6797.hsts", "standard": "rfc6797", "section": RFC["section"], "page": None,
             "requirement_level": "criterion", "risk_group": "hsts", "risk_weight": 15,
             "out_of_scope": False, "url": RFC["url"]}
PROJECT = {"document": "Quy tắc đồ án", "version": "3",
           "scope": "Chính sách minh họa của đồ án, không phải yêu cầu NIST/BSI"}


TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
# RFC 6797 §6.1 / RFC 2616 §2.2: LWS is space or tab; qdtext excludes controls; quoted-pair escapes one char.
STS_DIRECTIVE = re.compile(
    rf'[ \t]*(?:({TOKEN})[ \t]*(?:=[ \t]*("(?:[^"\\\x00-\x08\x0a-\x1f\x7f]|\\[\x00-\x7f])*"|{TOKEN}))?)?[ \t]*(;|$)')


def sts_directives(header):
    """Parse one STS header per RFC 6797 §6.1; None means the header is syntactically invalid."""
    directives, position = {}, 0
    while True:
        match = STS_DIRECTIVE.match(header, position)
        if match is None:
            return None
        name, value, end = match.groups()
        if name:
            if name.lower() in directives:  # §6.1: every directive appears only once.
                return None
            directives[name.lower()] = (re.sub(r"\\(.)", r"\1", value[1:-1], flags=re.S)
                                        if value and value.startswith('"') else value)
        if not end:
            return directives
        position = match.end()


def hsts_status(http, trusted):
    return hsts_verdict(http, trusted)[0]


def hsts_verdict(http, trusted):
    if http is None or trusted is not True:
        return "unknown", None
    headers = http.get("hsts")
    if headers is None:
        return "unknown", None
    if not headers:
        return "fail", None
    # RFC 6797 §7.1: an HSTS Host MUST send only one STS header; browsers then use the first (§8.1).
    if len(headers) > 1:
        return "fail", "hsts_duplicate_header"
    # §8.1: a UA ignores a header that breaks the §6.1 grammar, so the host has no working HSTS.
    directives = sts_directives(headers[0])
    age = (directives or {}).get("max-age")
    if (directives is None or age is None or not re.fullmatch(r"[0-9]+", age)
            or ("includesubdomains" in directives and directives["includesubdomains"] is not None)):
        return "fail", "hsts_invalid_syntax"
    return ("pass", None) if int(age) > 0 else ("fail", None)


def version_sources(normalized, negotiated, versions):
    """Cite the main handshake when it supplies the evidence for version support."""
    sources = normalized.get("observation_sources")
    if negotiated not in VERSION_FIELDS or not isinstance(sources, dict):
        return sources
    if negotiated != "TLSv1.3" and versions.get(negotiated) is True:
        return sources
    handshake = sources.get("tls_version") or sources.get("handshake_success")
    sources = {**sources, VERSION_FIELDS[negotiated]: handshake}
    if negotiated in {"TLSv1", "TLSv1.1"}:
        sources["accepts_tls_below_12"] = handshake
    return sources


def tri(value, expected=True):
    return "unknown" if value is None else ("pass" if value == expected else "fail")


def observation(normalized, result_id, observed_at):
    """Map the scanner's normalized output to rule-pack fields; anything not measured stays absent (unknown)."""
    versions = normalized.get("supported_versions") or {}
    if not isinstance(versions, dict):
        versions = {}
    negotiated = normalized.get("negotiated_version")
    sources = version_sources(normalized, negotiated, versions)
    # A completed handshake proves support; existing stored results are unaffected, so the ruleset version stays the same.
    if negotiated in VERSIONS:
        versions = {**versions, negotiated: True}
    below = [versions.get("TLSv1"), versions.get("TLSv1.1")]
    obs = {"observed_at": observed_at.isoformat() if isinstance(observed_at, datetime) else observed_at,
           "handshake_success": negotiated in VERSIONS,
           "tls_version": VERSIONS.get(negotiated),
           "observation_sources": sources,
           "evidence_refs": [f"scan_result:{result_id}"],
           "accepts_tls10": versions.get("TLSv1"), "accepts_tls11": versions.get("TLSv1.1"),
           "tls12_supported": versions.get("TLSv1.2"),
           "tls13_supported": versions.get("TLSv1.3"),
           "accepts_tls_below_12": True if True in below else (False if below == [False, False] else None),
           "cipher_id": normalized.get("negotiated_cipher_id"), "key_exchange": normalized.get("key_exchange")}
    # Extra probe fields (scanner/native.py::extended_fields) never override the core session fields.
    extra = normalized.get("observation_fields") or {}
    # Core keys come only from the core session, even when the core value is unknown.
    return {**{k: v for k, v in extra.items() if v is not None and k not in obs},
            **{k: v for k, v in obs.items() if v is not None}}


# A one-off external scan cannot decide these: they need a
# no-PFS condition, or knowing the server serves only US government clients. They never count as
# pass/fail, in coverage or in the risk score; the observed status is kept for transparency.
OUT_OF_SCOPE_RULES = frozenset({
    "BSI-STATIC-FALLBACK",
    "NIST-GOVONLY-NO-TLS10", "NIST-GOVONLY-NO-TLS11",
})


def pack_rule_metadata(pack, rule):
    level = rule["requirement_level"]
    return {"section": rule["section"], "page": rule["page_label"], "requirement_level": level,
            "risk_group": rule.get("matrix", rule["id"]).split(",")[0],
            "risk_weight": PACK_WEIGHT.get(level, 20), "url": pack["source"]["url"]}


def rule_catalog():
    """List the standard and RFC rules, including those outside the measurement scope."""
    catalog = []
    for pack in PACKS.values():
        for rule in pack["rules"]:
            entry = {"id": rule["id"], "standard": pack["id"], **pack_rule_metadata(pack, rule),
                     "out_of_scope": rule["id"] in OUT_OF_SCOPE_RULES}
            if "effective_from" in rule:
                entry["effective_from"] = rule["effective_from"]
            catalog.append(entry)
    return [*catalog, HSTS_RULE.copy()]


def out_of_scope(result):
    return {**result, "status": "not_applicable",
            "evidence": {**result["evidence"], "reason": "out_of_scope", "observed_status": result["status"]},
            "reason": "out_of_scope", "observed_status": result["status"]}


def pack_findings(obs, result_id):
    findings, summaries = [], {}
    for pack in PACKS.values():
        results = [out_of_scope(evaluate_rule(pack, rule["id"], obs)) if rule["id"] in OUT_OF_SCOPE_RULES
                   else evaluate_rule(pack, rule["id"], obs) for rule in pack["rules"]]
        summaries[pack["id"]] = summarize(pack, results)
        for rule, result in zip(pack["rules"], results):
            level = rule["requirement_level"]
            evidence = result["evidence"]
            findings.append({
                "rule_id": rule["id"], "status": result["status"],
                "severity": "high" if level == "criterion" else "medium",
                "evidence": [{**evidence, "result_id": result_id, "path": f"observation.{evidence['field']}"}],
                "rule_source": {"document": pack["edition"], "pack": f"{pack['id']}@{pack['version']}",
                                "date": "2019-08" if pack["id"] == "nist-2019" else pack["applicable_from"],
                                **pack_rule_metadata(pack, rule), "scope": rule["claim_scope"],
                                "source_level": rule.get("source_level")},
                "recommendation": f"Xem {pack['edition']} mục {rule['section']}, trang {rule['page_label']}: {rule['claim_scope']}"})
    return findings, summaries


def evaluate(normalized, result_id, observed_at=None):
    findings, summaries = pack_findings(observation(normalized, result_id, observed_at), result_id)
    sources = normalized.get("observation_sources") or {}

    def add(rule_id, status, severity, path, value, source, recommendation, risk_group, weight,
            *, conditions=None, reason=None):
        findings.append({"rule_id": rule_id, "status": status, "severity": severity,
                         "evidence": [{"result_id": result_id, "path": f"normalized.{path}", "field": path,
                                       "value": value, "probe": sources.get(path), "conditions": conditions or {},
                                       "reason": reason or {"pass": "criterion_met", "fail": "criterion_not_met",
                                                            "unknown": "evidence_missing"}[status]}],
                         "rule_source": {**source, "risk_group": risk_group, "risk_weight": weight},
                         "recommendation": recommendation})

    verified = normalized.get("certificate_verified")
    add("project.certificate_trust", tri(verified), "high", "certificate_verified", verified,
        {**PROJECT, "section": "P.1", "title": "Xác minh độ tin cậy của chứng chỉ TLS"},
        "Kiểm tra chuỗi CA, hostname và thời hạn; phép đo này không kiểm tra thu hồi OCSP/CRL.", "certificate", 30)
    http = normalized.get("http")
    http_verified = (http or {}).get("certificate_verified")
    hsts, hsts_reason = hsts_verdict(http, http_verified)
    add(HSTS_RULE["id"], hsts, "medium", "http", http, RFC,
        "Sau khi HTTPS ổn định, bật HSTS với max-age phù hợp và chỉ gửi một header HSTS. "
        "Chỉ thêm includeSubDomains sau rà soát.", HSTS_RULE["risk_group"], HSTS_RULE["risk_weight"],
        conditions={"http.certificate_verified": http_verified},
        reason="https_headers_trust_unproven" if http is not None and http_verified is not True
        else hsts_reason)
    alpn = normalized.get("alpn")
    add("project.alpn_observed", "pass" if alpn else "unknown", "info", "alpn", alpn,
        {**PROJECT, "section": "P.2", "title": "Giao thức ứng dụng thương lượng qua ALPN"},
        "Xác minh cấu hình ALPN nếu cần HTTP/2; không có ALPN không tự động là lỗi TLS.", "informational", 0)
    # One penalty per cause, even when multiple rules describe the same issue.
    groups = {}
    for finding in findings:
        groups.setdefault(finding["rule_source"]["risk_group"], []).append(finding)
    score = sum(max(item["rule_source"]["risk_weight"] for item in items if item["status"] == "fail")
                for items in groups.values() if any(item["status"] == "fail" for item in items))
    measured = [item for item in findings if item["rule_id"] not in OUT_OF_SCOPE_RULES
                and item["evidence"][0]["reason"] != "before_effective_date"]
    known = sum(item["status"] in KNOWN for item in measured)
    coverage = {"known": known, "total": len(measured), "ratio": round(known / len(measured), 3),
                "unknown": len(measured) - known, "out_of_scope": len(OUT_OF_SCOPE_RULES),
                "full_compliance": "not_assessed", "standards": summaries,
                "risk_interpretation": "Observed penalties only; unknown may conceal additional risk"}
    return {"ruleset_version": RULESET_VERSION, "risk_model_version": RISK_MODEL_VERSION,
            "risk_score": float(score) if known else None, "coverage": coverage, "findings": findings}
