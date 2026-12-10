"""Build RUN_DIR/results.csv and RUN_DIR/statistics.json from normalized.jsonl + assessments.jsonl.

Every indicator reports its own denominator (DESIGN_SPEC 10): N_eligible = N_yes + N_no + N_unknown.
Unknown is never folded into "no", and legacy TLS is reported as supported/rejected/unknown counts,
never as a "disabled" rate. Offline only.
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from engine.evaluate_standards import PACKS, InputError, read_normalized  # noqa: E402

# DESIGN_SPEC 8.3: worst endpoint status decides the domain, in this order.
DOMAIN_PRIORITY = ('NON_COMPLIANT', 'INDETERMINATE', 'TRANSITIONAL',
                   'CORE_PASS_RECOMMENDATIONS_UNKNOWN', 'COMPLIANT', 'NOT_ASSESSED')
LEGACY_STATES = ('supported_observed', 'rejected_under_probe_profile', 'unknown')
CSV_FIELDS = ['run_id', 'domain', 'ip', 'port', 'sni', 'observation_id', 'observed_at',
              'handshake_success', 'tls_version', 'cipher_id', 'alpn_status', 'alpn', 'hsts_status',
              'legacy_tls_1_0', 'legacy_tls_1_1', 'cdn_hint', 'pack_id', 'pack_version', 'summary_status',
              'n_pass', 'n_fail', 'n_not_listed', 'n_unknown', 'n_not_applicable']


def read_assessments(path, records):
    by_id = {r['observation_id']: r for r in records}
    rows, pairs = [], set()
    with Path(path).open(encoding='utf-8') as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f'{path}:{number}: invalid JSON ({exc.msg})') from None
            record = by_id.get(row.get('observation_id'))
            if record is None or record['run_id'] != row.get('run_id'):
                raise InputError(f'{path}:{number}: assessment does not match any observation in this run')
            pairs.add((row['observation_id'], row.get('pack_id')))
            rows.append(row)
    missing = {(o, p) for o in by_id for p in PACKS} - pairs
    if missing:
        raise InputError(f'{path}: {len(missing)} observation/pack assessments missing; rerun evaluate_standards')
    return rows


def indicator(values):
    """values: iterable of True / False / None (unknown)."""
    c = Counter(values)
    yes, no, unknown = c[True], c[False], c[None]
    eligible = yes + no + unknown
    share = (lambda n, d: round(n / d, 6) if d else None)
    return dict(N_yes=yes, N_no=no, N_unknown=unknown, N_eligible=eligible,
                yes_of_eligible=share(yes, eligible), yes_of_known=share(yes, yes + no),
                unknown_of_eligible=share(unknown, eligible),
                # Descriptive bounds if every unknown were no / yes; not a confidence interval.
                descriptive_range=[share(yes, eligible), share(yes + unknown, eligible)])


def tls13(r):
    if r.get('handshake_success') is not True or r.get('tls_version') is None:
        return None
    return r['tls_version'] == '1.3'


def alpn_h2(r):
    status = r.get('alpn_status')
    if status == 'selected':
        return r.get('alpn') == 'h2'
    return False if status == 'none' else None


def hsts(r):
    status = r.get('hsts_status')
    if status == 'enabled':
        return True
    return False if status in ('disabled', 'absent') else None


def legacy(r, version):
    state = (r.get('legacy_tls') or {}).get(version)
    return state if state in LEGACY_STATES else 'unknown'


def domain_status(statuses):
    # A domain with endpoints but nothing measurable stays INDETERMINATE, never an empty pass.
    present = set(statuses)
    return next(s for s in DOMAIN_PRIORITY if s in present)


def statistics(records, assessments):
    per_domain = defaultdict(lambda: defaultdict(list))
    for a in assessments:
        per_domain[a['pack_id']][a['domain']].append(a['summary']['status'])
    compliance = {}
    for pack in PACKS:
        domains = {d: domain_status(s) for d, s in per_domain[pack].items()}
        compliance[pack] = dict(unit='domain', N_domains=len(domains),
                                status_counts={s: sum(v == s for v in domains.values()) for s in DOMAIN_PRIORITY},
                                scope='selected_session_criteria_only; not full-standard compliance')
    return dict(
        unit='endpoint observation (domain, ip, port, sni); www and apex counted separately',
        N_observations=len(records),
        N_domains=len({r['domain'] for r in records}),
        N_endpoints=len({(r['domain'], r['ip'], r['port'], r['sni']) for r in records}),
        handshake={'N_success': sum(r.get('handshake_success') is True for r in records),
                   'N_not_observed': sum(r.get('handshake_success') is not True for r in records)},
        indicators=dict(
            tls13_negotiated=indicator(tls13(r) for r in records),
            alpn_h2_selected=indicator(alpn_h2(r) for r in records),
            hsts_enabled=indicator(hsts(r) for r in records)),
        legacy_tls={v: {s: sum(legacy(r, v) == s for r in records) for s in LEGACY_STATES}
                    for v in ('1.0', '1.1')},
        compliance=compliance,
        notes=['handshake.N_not_observed is a measurement outcome (timeout, alert, tool error), not a server property.',
               'tls13_negotiated is the version chosen in one session, not the set of versions the server supports.',
               'No confidence intervals: the Tranco-derived sample is not a probability sample of .vn.'])


def csv_rows(records, assessments):
    by_id = {r['observation_id']: r for r in records}
    for a in sorted(assessments, key=lambda a: (a['domain'], a['ip'], a['port'], a['sni'],
                                               a['observation_id'], a['pack_id'])):
        r = by_id[a['observation_id']]
        counts = a['summary']['counts']
        yield dict(run_id=r['run_id'], domain=r['domain'], ip=r['ip'], port=r['port'], sni=r['sni'],
                   observation_id=r['observation_id'], observed_at=r.get('observed_at'),
                   handshake_success=r.get('handshake_success'), tls_version=r.get('tls_version'),
                   cipher_id=r.get('cipher_id'), alpn_status=r.get('alpn_status', 'unknown'), alpn=r.get('alpn'),
                   hsts_status=r.get('hsts_status', 'unknown'), legacy_tls_1_0=legacy(r, '1.0'),
                   legacy_tls_1_1=legacy(r, '1.1'), cdn_hint=r.get('cdn_hint'), pack_id=a['pack_id'],
                   pack_version=a['pack_version'], summary_status=a['summary']['status'],
                   n_pass=counts['pass'], n_fail=counts['fail'], n_not_listed=counts['not_listed'],
                   n_unknown=counts['unknown'],
                   n_not_applicable=counts['not_applicable'])


def _safe(value):
    # Spreadsheet formula injection: same rule as reports.export.safe_csv, for scanner-supplied strings.
    return "'" + value if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@')) else value


def write_outputs(run_dir, records, assessments):
    csv_path, stats_path = run_dir / 'results.csv', run_dir / 'statistics.json'
    with csv_path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, lineterminator='\n')
        writer.writeheader()
        for row in csv_rows(records, assessments):
            writer.writerow({k: '' if v is None else str(v).lower() if isinstance(v, bool) else _safe(v)
                             for k, v in row.items()})
    stats = statistics(records, assessments)
    stats_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
                          encoding='utf-8', newline='\n')
    return csv_path, stats_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('run_dir', type=Path, help='run directory with normalized.jsonl and assessments.jsonl')
    args = parser.parse_args(argv)
    try:
        records = read_normalized(args.run_dir / 'normalized.jsonl')
        assessments = read_assessments(args.run_dir / 'assessments.jsonl', records)
    except (OSError, InputError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    for path in write_outputs(args.run_dir, records, assessments):
        print(path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
