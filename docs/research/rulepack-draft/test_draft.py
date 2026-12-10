"""Kiểm tra pack nháp bằng evaluate() gốc của tls-vn-assessment (chỉ import, không sửa).

Chạy: python docs/research/rulepack-draft/test_draft.py [đường_dẫn_standards]
"""
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
STANDARDS = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(r"G:\My Drive\tls-vn-assessment\standards")
DAY = "2026-12-03T00:00:00Z"

spec = importlib.util.spec_from_file_location("evaluate_ref", STANDARDS / "evaluate.py")
ref = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ref)
sys.path.insert(0, str(HERE))
from evaluate_draft import evaluate_draft  # noqa: E402

packs = {n: json.loads((HERE / f"{n}.draft-1.1.0.json").read_text(encoding="utf-8")) for n in ("nist-2019", "bsi-2026")}
old = {n: json.loads((STANDARDS / f"{n}.json").read_text(encoding="utf-8")) for n in packs}
old_ids = {n: {r["id"] for r in p["rules"]} for n, p in old.items()}
failures = []


def check(pack, rule_id, obs, expected, label):
    got = evaluate_draft(ref.evaluate, pack, rule_id, obs)
    if [got["status"], got["reason"]] != list(expected):
        failures.append(f"{label}: expected {expected}, got {[got['status'], got['reason']]}")


# 1. Hồi quy: mọi fixture cũ cho ra cùng kết quả trên pack nháp, trừ thay đổi có chủ đích của
#    quyết định 1: giá trị ngoài bảng BSI (luật có unlisted_result) thành not_listed.
for case in json.loads((STANDARDS / "fixtures.json").read_text(encoding="utf-8")):
    expected = list(case["expected"])
    rule = next(r for r in packs[case["pack"]]["rules"] if r["id"] == case["rule"])
    if rule.get("unlisted_result") and expected == ["fail", "not_in_cited_table"]:
        expected = ["not_listed", "not_in_cited_table"]
    check(packs[case["pack"]], case["rule"], case["observation"], expected, "old:" + case["name"])

# 2. Luật cũ không đổi ngoài các trường chú thích, tls_versions của NIST-COMPRESSION và
#    requirement_level của NIST-RSA-MINIMUM (quyết định 2).
for name, pack in packs.items():
    for r in pack["rules"]:
        if r["id"] in old_ids[name]:
            o = next(x for x in old[name]["rules"] if x["id"] == r["id"])
            stripped = {k: v for k, v in r.items()
                        if k not in ("source_level", "audience", "matrix", "unlisted_result")}
            if r["id"] == "NIST-COMPRESSION":
                stripped["tls_versions"] = o["tls_versions"]
            if r["id"] == "NIST-RSA-MINIMUM":
                if r["requirement_level"] != "recommendation":
                    failures.append("NIST-RSA-MINIMUM should be recommendation")
                stripped["requirement_level"] = o["requirement_level"]
            if stripped != o:
                failures.append(f"changed old rule {r['id']}")


def base(rule):
    version = "1.2" if "1.2" in rule["tls_versions"] else rule["tls_versions"][0]
    obs = {"observed_at": DAY, "handshake_success": True, "tls_version": version, "evidence_refs": ["fixture:draft"]}
    for field, allowed in rule.get("applies_when", {}).items():
        obs[field] = allowed[0]
    return obs


def other(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return 65000
    return "not-listed"


# 3. Luật mới: pass, fail, thiếu bằng chứng, khác ngữ cảnh.
for name, pack in packs.items():
    for r in pack["rules"]:
        if r["id"] in old_ids[name]:
            continue
        for key in ("source_level", "audience", "matrix", "section", "page_label"):
            if not r.get(key):
                failures.append(f"{r['id']}: missing {key}")
        obs = base(r)
        if r["op"] == "equals":
            good, bad = r["expected"], other(r["expected"])
        elif r["op"] == "minimum":
            good, bad = r["minimum"], r["minimum"] - 1
        else:
            live = [e for e in r["entries"] if e.get("until", "9999") >= DAY[:10]]
            good, bad = live[0]["value"], other(live[0]["value"])
        if r["field"] in obs:  # trường vừa là điều kiện vừa là giá trị
            continue
        check(pack, r["id"], {**obs, r["field"]: good}, ["pass", "criterion_met"], f"{r['id']} pass")
        bad_reason = "not_in_cited_table" if r["op"] == "table" else "criterion_not_met"
        check(pack, r["id"], {**obs, r["field"]: bad}, [r.get("unlisted_result", "fail"), bad_reason], f"{r['id']} fail")
        check(pack, r["id"], obs, ["unknown", "evidence_missing"], f"{r['id']} missing")
        for field, allowed in r.get("applies_when", {}).items():
            if field in ("cipher_id",):
                ctx = 65000
            elif isinstance(allowed[0], bool):
                ctx = not allowed[0]
            elif field == "certificate_key_algorithm":
                ctx = "RSA"
            elif field == "key_exchange":
                ctx = "ECDHE"
            else:
                ctx = "citizen-or-business"
            check(pack, r["id"], {**obs, field: ctx, r["field"]: good}, ["not_applicable", "different_context"],
                  f"{r['id']} context {field}")

# 4. Ca ngày tháng và nguồn cụ thể, viết tay.
N, B = packs["nist-2019"], packs["bsi-2026"]
o12 = {"observed_at": DAY, "handshake_success": True, "tls_version": "1.2", "evidence_refs": ["fixture:hand"]}
o13 = {**o12, "tls_version": "1.3"}
check(B, "BSI-SIG12-LIST", {**o12, "signature_scheme": 0x0401}, ["fail", "recommendation_expired"], "BSI rsa_pkcs1 TLS1.2 expired 2025")
check(B, "BSI-SIG12-LIST", {**o12, "signature_scheme": 0x0402}, ["pass", "criterion_met"], "BSI dsa until 2029")
check(B, "BSI-SIG12-LIST", {**o12, "observed_at": "2030-01-01T00:00:00Z", "signature_scheme": 0x0402},
      ["fail", "recommendation_expired"], "BSI dsa after 2029")
check(B, "BSI-SIG12-LIST", {**o12, "signature_scheme": 0x0804}, ["pass", "criterion_met"], "BSI RSA-PSS in TLS1.2")
check(B, "BSI-SIG12-LIST", {**o12, "observed_at": "2032-01-01T00:00:00Z", "signature_scheme": 0x0804},
      ["fail", "recommendation_expired"], "BSI TLS1.2 capped at 2031")
check(B, "BSI-SIG13-CERTVERIFY", {**o13, "signature_scheme": 0x0401}, ["not_listed", "not_in_cited_table"], "BSI Table 11 no pkcs1")
check(B, "BSI-GROUP12-LIST", {**o12, "key_exchange": "ECDHE", "group_id": 29}, ["not_listed", "not_in_cited_table"], "BSI x25519 not listed, not fail")
check(B, "BSI-CIPHER13-LIST", {**o13, "cipher_id": 0x1303}, ["not_listed", "not_in_cited_table"], "BSI ChaCha20 not listed")
check(B, "BSI-VERSION-SESSION", {**o12, "tls_version": "1.0"}, ["fail", "not_in_cited_table"], "BSI TLS 1.0 still fail")
for r in B["rules"]:
    if r["op"] == "table" and r["id"] != "BSI-VERSION-SESSION" and r.get("unlisted_result") != "not_listed":
        failures.append(f"{r['id']}: missing unlisted_result")
for r in N["rules"]:
    if "unlisted_result" in r:
        failures.append(f"{r['id']}: NIST §3.3.1 SHALL NOT, must stay fail")
    if "Table 3-1" in r["section"] and r["requirement_level"] != "recommendation":
        failures.append(f"{r['id']}: Table 3-1 must be recommendation")
check(B, "BSI-CERT-SIG13", {**o13, "certificate_signature_scheme": 0x0401}, ["fail", "recommendation_expired"], "BSI Table 12 pkcs1 expired")
check(B, "BSI-CERT-SIG13", {**o13, "observed_at": "2033-06-01T00:00:00Z", "certificate_signature_scheme": 0x0804},
      ["unknown", "edition_horizon_exceeded"], "BSI 2032+ horizon")
check(B, "BSI-PSK-MODE", {**o13, "resumption_psk_mode": 0}, ["pass", "criterion_met"], "BSI psk_ke valid in 2026")
check(B, "BSI-PSK-MODE", {**o13, "observed_at": "2027-01-01T00:00:00Z", "resumption_psk_mode": 0},
      ["fail", "recommendation_expired"], "BSI psk_ke after 2026")
check(B, "BSI-ECDSA-MINIMUM", {**o12, "certificate_key_algorithm": "ECDSA", "certificate_key_bits": 256},
      ["pass", "criterion_met"], "BSI P-256 >= 250")
check(N, "NIST-COMPRESSION", {**o12, "tls_version": "1.0", "compression_method": 1},
      ["fail", "criterion_not_met"], "NIST compression now covers TLS 1.0")
check(N, "NIST-RSA-KEX-D1", {**o12, "key_exchange": "RSA", "cipher_id": 0x009C}, ["pass", "criterion_met"], "NIST D.1 GCM")
check(N, "NIST-RSA-KEX-D1", {**o12, "key_exchange": "RSA", "cipher_id": 0x000A}, ["fail", "not_in_cited_table"], "NIST D.1 3DES")
check(N, "NIST-ETM-CBC", {**o12, "cipher_id": 0xC027, "encrypt_then_mac": False}, ["fail", "criterion_not_met"], "NIST ETM CBC")
check(N, "NIST-ETM-CBC", {**o12, "cipher_id": 0xC02F, "encrypt_then_mac": False}, ["not_applicable", "different_context"], "NIST ETM GCM")
check(N, "NIST-ETM-CBC", {**o12, "cipher_id": 0x002F, "encrypt_then_mac": True}, ["pass", "criterion_met"], "NIST ETM D.1 CBC")
check(N, "NIST-GOVONLY-NO-TLS10", {**o12, "audience": "citizen-or-business", "accepts_tls10": True},
      ["not_applicable", "different_context"], "NIST TLS1.0 public audience not judged")
check(N, "NIST-GOVONLY-NO-TLS10", {**o12, "accepts_tls10": True}, ["unknown", "applicability_unknown"], "NIST audience unknown")
check(N, "NIST-CERT-CHAIN-HASH", {**o12, "chain_min_signature_hash_bits": 160}, ["fail", "criterion_not_met"], "NIST SHA-1 chain")

if failures:
    print("\n".join(failures))
    sys.exit(f"{len(failures)} failure(s)")
print("ok")
