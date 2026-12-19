"""Tier A receipt: one status per registries/compatibility_tiers.tsv row.

usage: tier_a_receipt.py REGISTRY RUN_ALL_RECEIPT FG_BINARY ORACLE_INSTALL_RECEIPT

A row's status is the status its owning suite recorded for the row's
acceptance ID in that suite's own NDJSON log. A row with no such assertion is
`not_run`, never `pass`. Writes the receipt JSON to stdout. Exit 0 when every
row passed, 3 when rows are unsupported (the pinned oracle was unavailable)
and none failed, 1 otherwise.
"""
import hashlib
import json
import pathlib
import subprocess
import sys

registry, run_receipt, fg_binary, oracle_receipt = map(pathlib.Path, sys.argv[1:5])


def digest(path):
    try:
        h = hashlib.sha256()
        with path.open('rb') as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def git(*args):
    return subprocess.run(['git', *args], check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def read_log(path, expected_digest=None):
    try:
        data = path.read_bytes()
        if not data.endswith(b'\n'):
            return []
        if expected_digest is not None and expected_digest != 'sha256:' + hashlib.sha256(data).hexdigest():
            return []
        records = [json.loads(line) for line in data.splitlines()]
        return records if all(isinstance(record, dict) for record in records) else []
    except (OSError, ValueError):
        return []


revision = git('rev-parse', 'HEAD')
fg_digest = digest(fg_binary)
pin_digest = digest(oracle_receipt)
lines = [line for line in registry.read_text().splitlines() if line and not line.startswith('#')]
header = lines[0].split('\t')
rows = [dict(zip(header, line.split('\t'))) for line in lines[1:]]

# A passing row can precede an interruption, cleanup failure or failed
# aggregate. Keep the individual non-pass observations, but only credit a
# pass from one complete runner invocation and the bytes it actually graded.
records = read_log(run_receipt)
scripts = records[1:-1]
logs = {record['script']: record for record in scripts
        if record.get('kind') == 'suite_script' and isinstance(record.get('script'), str)}
complete = (
    len(records) >= 3 and records[0].get('kind') == 'suite_begin'
    and records[-1].get('kind') == 'suite_terminal' and records[0].get('run_id')
    and len(logs) == len(scripts) and set(logs) == {row['owning_suite'] for row in rows}
    and all(record.get('schema') == 'frankengit.e2e.suite.v1'
            and isinstance(record.get('env'), dict) and record['env'].get('revision') == revision
            and record.get('run_id') == records[0]['run_id'] and record.get('seq') == seq
            for seq, record in enumerate(records, 1))
)

assertions = {}
for script, result in logs.items():
    log_path = result.get('log_path')
    if not complete or not isinstance(log_path, str) or not result.get('log_digest'):
        continue
    child = read_log(pathlib.Path(log_path), result['log_digest'])
    if not child or child[-1].get('kind') != 'terminal':
        continue
    credited = (
        records[-1].get('status') == 'pass'
        and fg_digest and pin_digest and isinstance(child[-1].get('fields'), dict)
        and child[-1]['fields'].get('fg_digest') == fg_digest
        and isinstance(records[-1].get('passed'), list) and isinstance(result.get('passed_ids'), list)
        and result.get('script_id') in records[-1].get('passed', [])
        and result.get('disposition') == result.get('first_attempt_disposition') == 'ok'
        and result.get('attempts_run') == 1 and result.get('exit_code') == 0
    )
    for record in child:
        if record.get('kind') == 'assert' and isinstance(record.get('acceptance_id'), str):
            key = (script, record['acceptance_id'])
            outcome = record.get('result')
            if not isinstance(outcome, dict) or not isinstance(outcome.get('status'), str):
                assertions[key] = ('error', 'malformed row assertion', record.get('run_id'))
                continue
            status = outcome['status']
            detail = outcome.get('detail') or ''
            if key in assertions:
                status, detail = 'error', 'duplicate row assertion'
            elif status == 'pass' and (not credited or key[1] not in result.get('passed_ids', [])):
                status, detail = 'error', 'runner did not confirm this row on the first attempt'
            assertions[key] = (status, detail, record.get('run_id'))

receipt_rows, counts = [], {}
for row in rows:
    status, detail, run_id = assertions.get((row['owning_suite'], row['id']), ('not_run', 'the owning suite recorded no assertion for this row', None))
    counts[status] = counts.get(status, 0) + 1
    receipt_rows.append({**{key: row[key] for key in ('id', 'gcm_surfaces', 'service', 'transport', 'protocol',
                                                      'object_format', 'operation', 'oracle_pin', 'owning_suite')},
                         'status': status, 'detail': detail, 'run_id': run_id})


if counts.get('pass', 0) == len(rows) and rows:
    verdict, code = 'pass', 0
elif set(counts) <= {'pass', 'unsupported'} and counts.get('unsupported'):
    verdict, code = 'unsupported', 3
else:
    verdict, code = 'fail', 1
json.dump({
    'schema': 'frankengit.tier-a-receipt.v1',
    'revision': revision,
    'dirty': bool(git('status', '--porcelain', '--untracked-files=no')),
    'registry_sha256': digest(registry),
    'fg_sha256': fg_digest,
    'oracle_install_receipt_sha256': pin_digest,
    'verdict': verdict,
    'counts': counts,
    'rows': receipt_rows,
}, sys.stdout, indent=1, sort_keys=True)
sys.stdout.write('\n')
sys.exit(code)
