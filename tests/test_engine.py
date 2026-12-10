import csv
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from engine import evaluate_standards as ev
from engine import generate_report as rep

FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'run-sample'
PACK = {'rules': [{'id': 'M1', 'requirement_level': 'criterion'}, {'id': 'M2', 'requirement_level': 'criterion'},
                  {'id': 'R1', 'requirement_level': 'recommendation'},
                  {'id': 'R2', 'requirement_level': 'recommendation'}]}


def results(**status):
    return [{'rule_id': k, 'status': v} for k, v in status.items()]


class SummaryTests(unittest.TestCase):
    """DESIGN_SPEC 8.2 acceptance fixtures."""

    def check(self, expected, **status):
        self.assertEqual(ev.summarize(PACK, results(**status))['status'], expected)

    def test_spec_cases(self):
        self.check('NOT_ASSESSED')
        self.check('NOT_ASSESSED', M1='not_applicable', R1='not_applicable')
        self.check('INDETERMINATE', M1='unknown', M2='pass')
        self.check('NON_COMPLIANT', M1='fail', M2='unknown', R1='unknown')
        self.check('TRANSITIONAL', M1='pass', R1='fail')
        self.check('CORE_PASS_RECOMMENDATIONS_UNKNOWN', M1='pass', R1='unknown')
        self.check('COMPLIANT', M1='pass', M2='not_applicable', R1='pass')

    def test_not_listed_never_lowers_the_summary(self):
        self.check('COMPLIANT', M1='pass', M2='pass', R1='not_listed')
        self.check('TRANSITIONAL', M1='pass', R1='fail', R2='not_listed')
        counts = ev.summarize(PACK, results(M1='pass', R1='not_listed'))['counts']
        self.assertEqual(counts['not_listed'], 1)

    def test_bsi_x25519_not_listed_keeps_summary(self):
        from standards.evaluate import evaluate, load_pack
        pack = load_pack('bsi-2026')
        obs = {'observed_at': '2026-12-03T00:00:00Z', 'handshake_success': True, 'tls_version': '1.2',
               'evidence_refs': ['fixture:x25519'], 'key_exchange': 'ECDHE', 'group_id': 29}
        group = evaluate(pack, 'BSI-GROUP12-LIST', obs)
        self.assertEqual(group['status'], 'not_listed')
        passed = {**group, 'rule_id': 'BSI-VERSION-SESSION', 'status': 'pass'}
        self.assertEqual(ev.summarize(pack, [passed, group])['status'], 'COMPLIANT')

    def test_nothing_observed_is_not_a_core_pass(self):
        self.check('INDETERMINATE', R1='unknown')


class InputTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.lines = (FIXTURE / 'normalized.jsonl').read_text(encoding='utf-8').splitlines()

    def write(self, lines):
        (self.dir / 'normalized.jsonl').write_text('\n'.join(lines) + '\n', encoding='utf-8')
        return self.dir / 'normalized.jsonl'

    def test_rejects_bad_line_with_line_number(self):
        with self.assertRaisesRegex(ev.InputError, ':2: invalid JSON'):
            ev.read_normalized(self.write([self.lines[0], '{broken']))

    def test_rejects_duplicate_observation(self):
        with self.assertRaisesRegex(ev.InputError, 'duplicate observation_id'):
            ev.read_normalized(self.write([self.lines[0], self.lines[0]]))

    def test_rejects_missing_identity(self):
        record = json.loads(self.lines[0])
        del record['sni']
        with self.assertRaisesRegex(ev.InputError, 'sni missing'):
            ev.read_normalized(self.write([json.dumps(record)]))

    def test_report_refuses_incomplete_assessments(self):
        self.write(self.lines)
        (self.dir / 'assessments.jsonl').write_text('', encoding='utf-8')
        self.assertEqual(rep.main([str(self.dir)]), 2)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        shutil.copy(FIXTURE / 'normalized.jsonl', self.dir)

    def run_engine(self):
        self.assertEqual(ev.main([str(self.dir)]), 0)
        self.assertEqual(rep.main([str(self.dir)]), 0)
        return {name: (self.dir / name).read_bytes()
                for name in ('assessments.jsonl', 'results.csv', 'statistics.json')}

    def test_end_to_end(self):
        first = self.run_engine()
        self.assertEqual(first, self.run_engine(), 'replay must be byte-identical')
        stats = json.loads(first['statistics.json'])
        self.assertEqual(stats['N_domains'], 3)  # www.a.vn is not merged into a.vn
        # Failed handshake is unknown, never "no TLS 1.3".
        self.assertEqual((stats['indicators']['tls13_negotiated']['N_yes'],
                          stats['indicators']['tls13_negotiated']['N_no'],
                          stats['indicators']['tls13_negotiated']['N_unknown']), (2, 1, 1))
        self.assertEqual(stats['legacy_tls']['1.0'],
                         {'supported_observed': 1, 'rejected_under_probe_profile': 2, 'unknown': 1})
        # a.vn: one endpoint NON_COMPLIANT (RC4) outweighs the compliant one.
        self.assertEqual(stats['compliance']['nist-2019']['status_counts']['NON_COMPLIANT'], 1)
        # b.vn (no handshake) and www.a.vn: 1.1.0 criteria read fields the scanner does not emit yet.
        self.assertEqual(stats['compliance']['nist-2019']['status_counts']['INDETERMINATE'], 2)
        rows = list(csv.DictReader(first['results.csv'].decode('utf-8').splitlines()))
        self.assertEqual(len(rows), 8)
        b = next(r for r in rows if r['domain'] == 'b.vn' and r['pack_id'] == 'nist-2019')
        self.assertEqual((b['handshake_success'], b['summary_status'], b['tls_version']),
                         ('false', 'INDETERMINATE', ''))


if __name__ == '__main__':
    unittest.main()


def test_engine_csv_neutralises_formula_strings():
    from engine.generate_report import _safe
    assert _safe("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _safe(" @x") == "' @x"
    assert _safe("h2") == "h2" and _safe(-1) == -1
