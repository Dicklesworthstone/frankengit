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
    except (OSError, ValueError, RecursionError):
        return []


revision = git('rev-parse', 'HEAD')
fg_digest = digest(fg_binary)
pin_digest = digest(oracle_receipt)
lines = [line for line in registry.read_text().splitlines() if line and not line.startswith('#')]
header = lines[0].split('\t')
rows = [dict(zip(header, line.split('\t'))) for line in lines[1:]]


def owning_logs(records, owners):
    """Bind explicit suite names or extract owners from a validated release campaign."""
    if not records:
        return {}
    profile = records[0].get('suite_profile')
    if profile == '':
        # The standalone Tier A lane runs exactly the registered scripts.
        expected = {name: name for name in owners}
    elif profile == 'single-node':
        # Discovery records absolute paths for the whole profile. Validate the
        # entire campaign before selecting Tier A, including non-owner logs.
        root = pathlib.Path(__file__).resolve().parents[3]
        e2e = root / 'scripts/e2e'
        manifest = e2e / 'manifests/single-node.tsv'
        if (records[0].get('suite_dir') != str(e2e / 'suites')
                or records[0].get('manifest_path') != str(manifest)):
            return {}
        sys.path.insert(0, str(root / 'scripts'))
        try:
            from single_node_campaign import CampaignError, validate_receipt
            from verify_release_single_node import ProfileValidationError, parse_manifest
        finally:
            sys.path.pop(0)
        try:
            checked = validate_receipt(run_receipt, root, parse_manifest(manifest), profile, fg_digest)
        except (CampaignError, ProfileValidationError, OSError, ValueError,
                TypeError, KeyError, AttributeError, RecursionError) as error:
            print(f'Tier A campaign validation failed: {error}', file=sys.stderr)
            return {}
        # The validator read the envelope independently. Bind this extraction
        # to those exact bytes even if a campaign directory changes mid-read.
        if read_log(run_receipt, 'sha256:' + checked) != records:
            return {}
        expected = {str(root / name): name for name in owners}
    else:
        return {}
    found = {}
    for record in records[1:-1]:
        script = record.get('script')
        if record.get('kind') != 'suite_script' or not isinstance(script, str):
            return {}
        if script in expected:
            owner = expected[script]
            if owner in found:
                return {}
            found[owner] = record
        elif not profile:
            return {}
    return found if set(found) == owners else {}


# A passing row can precede an interruption, cleanup failure or failed
# aggregate. Keep the individual non-pass observations, but only credit a
# pass from one complete runner invocation and the bytes it actually graded.
records = read_log(run_receipt)
logs = owning_logs(records, {row['owning_suite'] for row in rows})
complete = (
    len(records) >= 3 and records[0].get('kind') == 'suite_begin'
    and records[-1].get('kind') == 'suite_terminal' and records[0].get('run_id')
    and bool(logs)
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
