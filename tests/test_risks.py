from dashboard.labels import RULE_LABELS
from reports.risks import NO_ATTACK, RISKS, markdown, risk_for


def test_every_rule_has_a_risk_or_is_marked_observation_only():
    assert [rule for rule in RULE_LABELS if not risk_for(rule) and rule not in NO_ATTACK] == []
    assert all(rule in RULE_LABELS for entry in RISKS for rule in entry["rules"])


def test_every_risk_cites_an_https_source():
    for entry in RISKS:
        assert entry["sources"] and all(url.startswith("https://") for _, url in entry["sources"]), entry["attack"]
    assert "Sweet32" in markdown()
