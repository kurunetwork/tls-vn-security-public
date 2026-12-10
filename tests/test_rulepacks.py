import copy
import json
import unittest
from pathlib import Path

from standards.evaluate import evaluate, load_pack

ROOT = Path(__file__).resolve().parents[1]


class RulePackTests(unittest.TestCase):
    def test_reviewed_fixtures(self):
        cases = json.loads((ROOT / 'standards/fixtures.json').read_text(encoding='utf-8'))
        packs = {name: load_pack(name) for name in ('nist-2019', 'bsi-2026')}  # hash each PDF once
        for case in cases:
            with self.subTest(case=case['name']):
                result = evaluate(packs[case['pack']], case['rule'], case['observation'])
                self.assertEqual((result['status'], result['reason']), tuple(case['expected']))

    def test_missing_evidence_never_passes(self):
        for name in ('nist-2019', 'bsi-2026'):
            pack = load_pack(name)
            for rule in pack['rules']:
                self.assertEqual(evaluate(pack, rule['id'], {})['status'], 'unknown')

    def test_unreviewed_rule_never_passes(self):
        pack = copy.deepcopy(load_pack('nist-2019'))
        pack['rules'][0]['review_status'] = 'draft'
        self.assertEqual(evaluate(pack, pack['rules'][0]['id'], {})['reason'], 'rule_definition_unverified')

    def test_every_rule_has_fixtures_for_pass_fail_unknown(self):
        cases = json.loads((ROOT / 'standards/fixtures.json').read_text(encoding='utf-8'))
        for name in ('nist-2019', 'bsi-2026'):
            for rule in load_pack(name)['rules']:
                states = {c['expected'][0] for c in cases if c['pack'] == name and c['rule'] == rule['id']}
                negative = rule.get('unlisted_result', 'fail')
                self.assertTrue({'pass', negative, 'unknown'} <= states, rule['id'])

    def test_source_hashes(self):
        import hashlib
        for name in ('nist-2019', 'bsi-2026'):
            pack = load_pack(name)
            path = ROOT / 'standards' / pack['source']['file']
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), pack['source']['sha256'])

    def test_unknown_algorithm_is_not_silently_not_applicable(self):
        pack = load_pack('nist-2019')
        data = dict(observed_at='2026-10-29T00:00:00Z', handshake_success=True,
                    tls_version='1.2', evidence_refs=['fixture:bad-algorithm'],
                    certificate_key_algorithm='typo', certificate_key_bits=4096)
        self.assertEqual(evaluate(pack, 'NIST-RSA-MINIMUM', data)['status'], 'unknown')

    def test_tables_have_unique_numeric_ids_and_expected_counts(self):
        n = {r['id']: r for r in load_pack('nist-2019')['rules']}
        b = {r['id']: r for r in load_pack('bsi-2026')['rules']}
        self.assertEqual(len(n['NIST-CIPHER12-GENERAL-LIST']['entries']), 56)
        self.assertEqual(len(b['BSI-CIPHER12-LIST']['entries']), 36)
        for rule in list(n.values()) + list(b.values()):
            if rule['op'] == 'table':
                values = [row['value'] for row in rule['entries']]
                self.assertEqual(len(values), len(set(values)))


if __name__ == '__main__':
    unittest.main()


def test_fetch_sources_downloads_missing_file_and_rejects_other_bytes(tmp_path, monkeypatch):
    import hashlib, io, json as _json
    import pytest
    from standards import fetch_sources
    good = b'pinned edition'
    (tmp_path / 'p.json').write_text(_json.dumps({'source': {
        'url': 'https://example.invalid/p.pdf', 'file': 'sources/p.pdf',
        'sha256': hashlib.sha256(good).hexdigest()}}), encoding='utf-8')
    monkeypatch.setattr(fetch_sources, 'BASE', tmp_path)
    assert fetch_sources.fetch('p', opener=lambda url, timeout: io.BytesIO(good)).read_bytes() == good
    (tmp_path / 'sources/p.pdf').unlink()
    with pytest.raises(ValueError, match='SHA-256'):
        fetch_sources.fetch('p', opener=lambda url, timeout: io.BytesIO(b'newer edition'))
    assert not (tmp_path / 'sources/p.pdf').exists()
