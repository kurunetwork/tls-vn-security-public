import pytest

from rules.engine import evaluate

OBSERVED_AT = "2026-12-04T00:00:00Z"


def findings(version, fields=None, **normalized):
    result = evaluate(
        {"negotiated_version": version, "observation_fields": fields or {}, **normalized},
        "fixture", OBSERVED_AT,
    )
    return {finding["rule_id"]: finding for finding in result["findings"]}


@pytest.mark.parametrize(("cipher", "key_exchange", "general", "reason", "d1"), [
    (47, "RSA", "not_applicable", "covered_by_appendix_D.1", "pass"),
    (52392, "ECDHE", "fail", "not_in_cited_table", "not_applicable"),
    (49199, "ECDHE", "pass", "criterion_met", "not_applicable"),
    # Unknown key exchange: suite 47 is in Appendix D.1, so the D.1 rule holds either way.
    (47, None, "not_applicable", "covered_by_appendix_D.1", "pass"),
])
def test_nist_tls12_general_cipher_and_d1(cipher, key_exchange, general, reason, d1):
    result = findings("TLSv1.2", negotiated_cipher_id=cipher, key_exchange=key_exchange)
    general_finding = result["NIST-CIPHER12-GENERAL-LIST"]
    assert general_finding["status"] == general
    assert general_finding["evidence"][0]["reason"] == reason
    assert result["NIST-RSA-KEX-D1"]["status"] == d1


@pytest.mark.parametrize(("rule", "field"), [
    ("BSI-HEARTBEAT", "heartbeat"),
    ("NIST-NO-RAW-PUBLIC-KEY", "raw_public_key_accepted"),
])
@pytest.mark.parametrize(("accepted", "status"), [(False, "pass"), (True, "fail")])
def test_tls12_hello_cannot_decide_tls13_extension(rule, field, accepted, status):
    assert findings("TLSv1.2", {field: accepted})[rule]["status"] == status
    tls13 = findings("TLSv1.3", {field: accepted})[rule]
    assert tls13["status"] == "unknown"
    assert tls13["evidence"][0]["reason"] == "measured_only_on_tls12"
    assert tls13["evidence"][0]["value"] is None

    fields = {field: not accepted, "probe_fields_by_tls_version": {"1.3": {field: accepted}}}
    scoped = findings("TLSv1.3", fields)[rule]
    assert scoped["status"] == status
    assert scoped["evidence"][0]["value"] is accepted
    assert scoped["evidence"][0]["path"] == f"observation.probe_fields_by_tls_version.1.3.{field}"


@pytest.mark.parametrize(("version", "supports12", "accepted", "status"), [
    ("TLSv1.3", True, False, "pass"),
    ("TLSv1.3", True, True, "fail"),
    ("TLSv1.3", True, None, "unknown"),
    ("TLSv1.3", None, None, "unknown"),
    ("TLSv1.3", False, None, "not_applicable"),
    ("TLSv1.2", True, False, "pass"),
    ("TLSv1.2", True, True, "fail"),
    ("TLSv1.2", True, None, "unknown"),
])
def test_bsi_client_renegotiation_uses_tls12_probe(version, supports12, accepted, status):
    result = findings(version, {"client_renegotiation_accepted": accepted},
                      supported_versions={"TLSv1.2": supports12})
    assert result["BSI-CLIENT-RENEG"]["status"] == status
