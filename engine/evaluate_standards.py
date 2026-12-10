"""Evaluate every observation in RUN_DIR/normalized.jsonl against the NIST and BSI rule packs.

Writes RUN_DIR/assessments.jsonl: one line per (observation, pack) with per-rule results and a
summary per DESIGN_SPEC 8.2. Offline only: reads files, no network or DNS.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from standards.evaluate import evaluate, load_pack  # noqa: E402

SCHEMA = 'normalized/1'
PACKS = ('nist-2019', 'bsi-2026')
IDENTITY = {'run_id': str, 'observation_id': str, 'domain': str, 'ip': str, 'port': int, 'sni': str}
# Mandatory vs advisory per pack field requirement_level; anything else is treated as mandatory.
ADVISORY = {'recommendation'}
# not_listed (BSI §1 p4: unlisted is not necessarily insecure): shown as information, never lowers the summary.
STATUSES = ('pass', 'fail', 'not_listed', 'unknown', 'not_applicable')


class InputError(ValueError):
    pass


def read_normalized(path):
    """Strictly parse normalized.jsonl; a bad line stops the run instead of being skipped silently."""
    records, seen = [], set()
    with Path(path).open(encoding='utf-8') as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f'{path}:{number}: invalid JSON ({exc.msg})') from None
            if not isinstance(record, dict):
                raise InputError(f'{path}:{number}: record must be an object')
            if record.get('schema_version') != SCHEMA:
                raise InputError(f'{path}:{number}: schema_version must be {SCHEMA!r}')
            for field, kind in IDENTITY.items():
                value = record.get(field)
                if type(value) is not kind or (kind is str and not value.strip()):
                    raise InputError(f'{path}:{number}: {field} missing or not {kind.__name__}')
            if record['observation_id'] in seen:
                raise InputError(f'{path}:{number}: duplicate observation_id {record["observation_id"]}')
            seen.add(record['observation_id'])
            records.append(record)
    return records


def summarize(pack, results):
    """DESIGN_SPEC 8.2: first matching branch wins; NA is excluded from the denominator."""
    level = {r['id']: r.get('requirement_level') for r in pack['rules']}
    applied = [r for r in results if r['status'] not in ('not_applicable', 'not_listed')]
    mandatory = [r for r in applied if level[r['rule_id']] not in ADVISORY]
    advisory = [r for r in applied if level[r['rule_id']] in ADVISORY]
    counts = {s: sum(r['status'] == s for r in results) for s in STATUSES}
    if not applied:
        status = 'NOT_ASSESSED'
    elif any(r['status'] == 'fail' for r in mandatory):
        status = 'NON_COMPLIANT'
    elif any(r['status'] == 'unknown' for r in mandatory):
        status = 'INDETERMINATE'
    elif any(r['status'] == 'fail' for r in advisory):
        status = 'TRANSITIONAL'
    elif not any(r['status'] == 'pass' for r in applied):
        # Nothing observed (e.g. failed handshake in an advisory-only pack): a "core pass" would be vacuous.
        status = 'INDETERMINATE'
    elif any(r['status'] == 'unknown' for r in advisory):
        status = 'CORE_PASS_RECOMMENDATIONS_UNKNOWN'
    else:
        status = 'COMPLIANT'
    return dict(status=status, counts=counts, rules_evaluated=len(results),
                scope='selected_session_criteria_only')


def pack_hash(name):
    return hashlib.sha256((ROOT / 'standards' / f'{name}.json').read_bytes()).hexdigest()


def assess(records):
    packs = {name: load_pack(name) for name in PACKS}
    hashes = {name: pack_hash(name) for name in PACKS}
    out = []
    for record in sorted(records, key=lambda r: (r['domain'], r['ip'], r['port'], r['sni'], r['observation_id'])):
        for name, pack in packs.items():
            results = [evaluate(pack, rule['id'], record) for rule in pack['rules']]
            out.append(dict(run_id=record['run_id'], observation_id=record['observation_id'],
                            domain=record['domain'], ip=record['ip'], port=record['port'], sni=record['sni'],
                            observed_at=record.get('observed_at'), pack_id=pack['id'],
                            pack_version=pack['version'], pack_sha256=hashes[name],
                            source_sha256=pack['source']['sha256'], summary=summarize(pack, results),
                            results=results))
    return out


def write_jsonl(path, rows):
    # Stable bytes for replay: sorted keys, UTF-8, LF; temp file then atomic replace.
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    with tmp.open('w', encoding='utf-8', newline='\n') as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')
    tmp.replace(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('run_dir', type=Path, help='run directory containing normalized.jsonl')
    args = parser.parse_args(argv)
    try:
        records = read_normalized(args.run_dir / 'normalized.jsonl')
    except (OSError, InputError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    rows = assess(records)
    write_jsonl(args.run_dir / 'assessments.jsonl', rows)
    print(f'{len(records)} observations x {len(PACKS)} packs -> {args.run_dir / "assessments.jsonl"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
