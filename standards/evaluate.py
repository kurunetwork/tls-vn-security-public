"""Offline reference evaluator for bounded, session-level rule packs. No network I/O."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONTEXT_VALUES = {
    'certificate_key_algorithm': ('RSA', 'ECDSA', 'ECDH', 'DSA', 'DH', 'Ed25519', 'Ed448'),
    'authentication': ('certificate', 'psk', 'anonymous'),
    'key_exchange': ('ECDHE', 'DHE', 'ECDH', 'DH', 'RSA', 'PSK'),
}


def load_pack(name):
    if name not in ('nist-2019', 'bsi-2026'):
        raise ValueError('Unknown pack')
    pack = json.loads((BASE / (name + '.json')).read_text(encoding='utf-8'))
    source = BASE / pack['source']['file']
    if not source.exists():
        raise ValueError(f'Missing {source.name}: run python -m standards.fetch_sources')
    if hashlib.sha256(source.read_bytes()).hexdigest() != pack['source']['sha256']:
        raise ValueError('Source checksum mismatch')
    return pack


def evaluate(pack, rule_id, observation):
    rule = next((r for r in pack['rules'] if r['id'] == rule_id), None)
    if rule is None:
        raise ValueError('Unknown rule')

    version = observation.get('tls_version')
    field = rule['field']
    scoped = version == '1.3' and rule_id in ('BSI-HEARTBEAT', 'NIST-NO-RAW-PUBLIC-KEY')
    observed_field = f'probe_fields_by_tls_version.1.3.{field}' if scoped else field
    value = ((observation.get('probe_fields_by_tls_version') or {}).get('1.3', {}).get(field)
             if scoped else observation.get(field))
    sources = observation.get('observation_sources') or {}
    context_fields = ('tls_version', *rule.get('applies_when', {}))
    if rule_id == 'BSI-CLIENT-RENEG' and version == '1.3':
        context_fields += ('tls12_supported',)
    if rule_id in ('NIST-NO-3DES', 'NIST-NO-NULL-ANON'):
        context_fields += ('accepts_tls10', 'accepts_tls11', 'tls12_supported')

    def result(status, reason):
        probe = sources.get(observed_field)
        if reason == 'measured_only_on_tls12':
            probe = sources.get(field)
        if reason == 'tls12_not_supported':
            probe = sources.get('tls12_supported')
        return dict(rule_id=rule_id, pack_id=pack['id'], pack_version=pack['version'],
                    status=status, reason=reason, claim_scope=rule['claim_scope'],
                    source_section=rule['section'], evidence_refs=observation.get('evidence_refs', []),
                    evidence={"field": observed_field, "value": value, "reason": reason, "probe": probe,
                              "conditions": {key: observation.get(key) for key in context_fields}})

    if rule['review_status'] != 'source_checked':
        return result('unknown', 'rule_definition_unverified')
    if not isinstance(observation.get('evidence_refs'), list) or not observation['evidence_refs'] or not all(
            isinstance(x, str) and x.strip() for x in observation['evidence_refs']):
        return result('unknown', 'evidence_missing')
    try:
        when = datetime.fromisoformat(observation['observed_at'].replace('Z', '+00:00'))
        if when.tzinfo is None:
            raise ValueError('Timezone required')
        day = when.astimezone(timezone.utc).date().isoformat()
    except (KeyError, ValueError, TypeError, AttributeError):
        return result('unknown', 'observed_at_invalid')
    if day < pack['applicable_from']:
        return result('unknown', 'before_edition')
    if 'effective_from' in rule and day < rule['effective_from']:
        return result('not_applicable', 'before_effective_date')
    if observation.get('handshake_success') is not True:
        return result('unknown', 'session_not_observed')
    if version not in ('1.0', '1.1', '1.2', '1.3'):
        return result('unknown', 'tls_version_missing_or_invalid')
    if rule_id == 'BSI-CLIENT-RENEG' and version == '1.3':
        # This is an endpoint check against the independent TLS 1.2 probe (BSI §3.3.4.1).
        if observation.get('client_renegotiation_accepted') is None:
            if observation.get('tls12_supported') is False:
                return result('not_applicable', 'tls12_not_supported')
            return result('unknown', 'tls12_renegotiation_not_measured')
    # The native weak-suite probe measures lower versions independently of the main session.
    elif version not in rule['tls_versions'] and not (rule_id == 'NIST-NO-3DES' and field in sources):
        return result('not_applicable', 'different_tls_version')
    pending = False
    for field, allowed in rule.get('applies_when', {}).items():
        condition = observation.get(field)
        if condition is None:
            pending = True  # A met criterion holds whether or not the rule applies.
            continue
        if type(condition) is not type(allowed[0]):
            return result('unknown', 'applicability_invalid')
        if field in ('cipher_id', 'group_id') and not 0 <= condition <= 65535:
            return result('unknown', 'applicability_invalid')
        if field in CONTEXT_VALUES and condition not in CONTEXT_VALUES[field]:
            return result('unknown', 'applicability_invalid')
        if condition not in allowed:
            return result('not_applicable', 'different_context')
    verdict = judge(rule, rule_id, pack, value, scoped, day, result)
    if pending:
        return (result('pass', 'criterion_met_any_context') if verdict['status'] == 'pass'
                else result('unknown', 'applicability_unknown'))
    return verdict


def judge(rule, rule_id, pack, value, scoped, day, result):
    if scoped and value is None:
        # Unscoped values in existing scans come from ClientHellos capped at TLS 1.2.
        return result('unknown', 'measured_only_on_tls12')
    kind = rule['value_type']
    if value is None:
        return result('unknown', 'evidence_missing')
    if ((kind == 'integer' and (type(value) is not int or value < 0)) or
            (kind == 'boolean' and type(value) is not bool) or
            (kind == 'string' and (not isinstance(value, str) or not value))):
        return result('unknown', 'evidence_invalid')
    if 'max_value' in rule and value > rule['max_value']:
        return result('unknown', 'evidence_invalid')
    if day > rule.get('until', '9999-12-31'):
        return result('unknown' if rule.get('open_horizon') else 'fail',
                      'edition_horizon_exceeded' if rule.get('open_horizon') else 'recommendation_expired')
    if rule['op'] == 'minimum':
        ok = value >= rule['minimum']
    elif rule['op'] == 'equals':
        ok = value == rule['expected']
    elif rule['op'] == 'table':
        row = next((r for r in rule['entries'] if r['value'] == value), None)
        if row is None:
            if rule_id == 'NIST-CIPHER12-GENERAL-LIST' and any(
                entry['value'] == value for alternate in pack['rules']
                if alternate['id'] == 'NIST-RSA-KEX-D1' for entry in alternate['entries']
            ):
                return result('not_applicable', 'covered_by_appendix_D.1')
            # BSI §1: a value outside the cited table is "not listed", not a fail, when the rule says so.
            return result(rule.get('unlisted_result', 'fail'), 'not_in_cited_table')
        if day > row.get('until', '9999-12-31'):
            return result('unknown' if row.get('open_horizon') else 'fail',
                          'edition_horizon_exceeded' if row.get('open_horizon') else 'recommendation_expired')
        ok = True
    else:
        raise ValueError('Unsupported predicate')
    return result('pass' if ok else 'fail', 'criterion_met' if ok else 'criterion_not_met')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pack', choices=['nist-2019', 'bsi-2026'])
    parser.add_argument('observation', type=Path)
    args = parser.parse_args()
    pack = load_pack(args.pack)
    observation = json.loads(args.observation.read_text(encoding='utf-8'))
    if not isinstance(observation, dict):
        raise ValueError('Observation must be an object')
    print(json.dumps({'pack': pack['id'], 'coverage': 'selected_session_criteria_only',
                      'results': [evaluate(pack, r['id'], observation) for r in pack['rules']]},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
