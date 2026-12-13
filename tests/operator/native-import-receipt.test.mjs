// Literal native receipt contracts, independent of the fake process adapter.
// Source: bundle.rs::finish_import and transaction_outcome.rs (including
// append_principal_provenance and append_policy_provenance).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readNativeImportReceipt, readNativeOutcomeReceipt } from '../../scripts/lib/native-import-receipt.mjs';
import { importJson } from '../../scripts/lib/native-import-process.mjs';
const digest = { algorithm: 1, hex: 'a'.repeat(64) };
const intent = { tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32), principal_id: '3'.repeat(32),
  object_format: 'sha256', key_digest: digest, content: { declared_refs: 1 } };
const scope = { schema_version: 1, tenant_id: intent.tenant_id, repository_id: intent.repository_id,
  principal_id: intent.principal_id, object_format: intent.object_format };
const transaction = { tx_id: 'tx:original', seal_id: 'seal:original', canonical_request_digest: digest, request_schema: 'native-schema' };
function outcome(state = 'key_not_observed') {
  return { type: 'transaction_outcome', ...scope, key_digest: digest, selector: 'transaction', command_index: null,
    state, terminal: false, transaction: state === 'undecided' ? transaction : null, decision: null,
    read_only: true, request_reexecuted: false, absence_proves_non_commit: false, session_completeness_established: false,
    node_closed: true, cleanup_error: null };
}
function imported() {
  return { type: 'git_bundle_import', ...scope, outcome: 'committed', command_committed: true, atomic: true,
    tx_id: 'tx:original', decision_sequence: 1, repository_commit_id: 'rcr:original', refusal_code: null,
    refusal_record_id: null, delivery_acknowledged: null, reference_count: 1, node_closed: true,
    cleanup_error: null, includes_forge_metadata: false };
}
const processResult = (v, code) => ({ stdout: Buffer.from(JSON.stringify(v)), stderr: Buffer.alloc(0), code });
for (const state of ['key_not_observed', 'seal_not_observed', 'undecided']) test(`${state} is a nonterminal observation, not a fabricated transaction`, () => {
  const read = readNativeOutcomeReceipt(processResult(outcome(state), 4), intent);
  assert.equal(read.outcome, 'unknown_pending'); assert.equal(read.terminal, null);
  assert.equal(read.transaction_id, state === 'undecided' ? transaction.tx_id : null);
});
test('native recovery accepts a committed key-bound seal and decision', () => {
  const v = { ...outcome(), state: 'committed', terminal: true, transaction,
    decision: { kind: 'committed', decision_sequence: 7, repository_commit_id: 'rcr:original' } };
  const read = readNativeOutcomeReceipt(processResult(v, 0), intent);
  assert.equal(read.outcome, 'committed'); assert.equal(read.terminal.decision_sequence, '7');
  assert.equal(read.transaction_id, 'tx:original');
});
test('native recovery accepts canonical refusal without pretending the key is pending', () => {
  const v = { ...outcome(), state: 'refused', terminal: true, transaction,
    decision: { kind: 'refused', decision_sequence: 8, code: 'TargetRefMoved', code_point: 1, refusal_record_id: 'refusal:original' } };
  assert.equal(readNativeOutcomeReceipt(processResult(v, 3), intent).outcome, 'refused');
  assert.throws(() => readNativeOutcomeReceipt(processResult(v, 0), intent));
});
const snapshot = 'frankengit/policy-snapshot/v1/v1.0/alg:2/' + 'b'.repeat(64);
const policyCommit = { ...outcome(), state: 'committed', terminal: true, transaction,
  decision: { kind: 'committed', decision_sequence: 7, repository_commit_id: 'rcr:original' } };
const recorded = { state: 'recorded', profile: 'evaluated_ref_v1_1', policy_decision_root: { ...digest, algorithm: 2 },
  snapshot_id: null, reference_snapshot_ids: [snapshot], evaluated_at_unix_seconds: null,
  decision: null, replay_verified: null };
function withPolicy(receipt, policy_provenance, policy_provenance_error = null) {
  const principal_provenance = receipt.terminal
    ? { state: 'recorded', principal_id: intent.principal_id, authentication: 'operator_assertion', agent_provenance: null }
    : { state: 'not_terminal' };
  return { ...receipt, principal_provenance, provenance_error: null, policy_provenance,
    policy_provenance_error, policy_replay_error: null };
}
test('current fg outcome preserves absent, pending and refused observations without a committed RCR', () => {
  const refused = { ...outcome(), state: 'refused', terminal: true, transaction,
    decision: { kind: 'refused', decision_sequence: 8, code: 'TargetRefMoved', code_point: 1, refusal_record_id: 'refusal:original' } };
  for (const v of [outcome(), outcome('seal_not_observed'), outcome('undecided'), refused]) {
    const read = value => readNativeOutcomeReceipt(processResult(value, v.terminal ? 3 : 4), intent);
    assert.deepEqual(read(withPolicy(v, { state: 'not_committed' })), read(v));
    assert.throws(() => read(withPolicy(v, recorded)));
  }
});
test('original policy metadata preserves the committed decision even when its separate lookup failed', () => {
  const read = value => readNativeOutcomeReceipt(processResult(value, 0), intent);
  const expected = read(policyCommit);
  for (const view of [recorded, { ...recorded, profile: 'legacy_v1_0', reference_snapshot_ids: [] },
    { ...recorded, profile: 'reference_facts_v1', snapshot_id: snapshot, decision: 'allow' },
    { ...recorded, profile: 'reference_time_window_v1', snapshot_id: snapshot, decision: 'allow', evaluated_at_unix_seconds: 0 }]) {
    assert.deepEqual(read(withPolicy(policyCommit, view)), expected);
  }
  const unavailable = withPolicy(policyCommit, { state: 'unavailable' }, 'original_policy_evidence_unavailable');
  assert.deepEqual(read(unavailable), expected);
  const cleanup = { ...unavailable, node_closed: false, cleanup_error: 'close interrupted' };
  assert.equal(readNativeOutcomeReceipt(processResult(cleanup, 2), intent).outcome, 'committed');
  assert.throws(() => read(cleanup), { code: 'native_import_receipt_cleanup' });
  assert.throws(() => readNativeOutcomeReceipt(processResult(unavailable, 3), intent), { code: 'native_import_receipt_exit' });
});
test('a native lookup without a policy frame rejects partial or contradictory provenance and replay claims', () => {
  const v = withPolicy(policyCommit, recorded);
  const read = value => readNativeOutcomeReceipt(processResult(value, 0), intent);
  for (const key of ['policy_provenance', 'policy_provenance_error', 'policy_replay_error', 'principal_provenance', 'provenance_error']) {
    assert.throws(() => read({ ...v, [key]: undefined }), { code: 'native_import_receipt_binding' });
  }
  for (const patch of [{ state: 'not_committed' }, { state: 'unavailable' }, { ...recorded, extra: 1 },
    { ...recorded, replay_verified: true }, { ...recorded, replay_verified: false }, { ...recorded, profile: 'unknown' },
    { ...recorded, policy_decision_root: digest }, { ...recorded, policy_decision_root: { algorithm: 2, hex: 'ab' } },
    { ...recorded, profile: 'reference_actor_id_v1', snapshot_id: snapshot, decision: 'deny' },
    { ...recorded, snapshot_id: snapshot },
    { ...recorded, decision: 'allow' }, { ...recorded, reference_snapshot_ids: ['bad'] },
    { ...recorded, profile: 'legacy_v1_0' }, { ...recorded, evaluated_at_unix_seconds: 1 },
    { ...recorded, profile: 'reference_time_window_v1', snapshot_id: snapshot, decision: 'allow' }]) {
    assert.throws(() => read({ ...v, policy_provenance: patch }), { code: 'native_import_receipt_policy' });
  }
  for (const patch of [{ policy_replay_error: 'policy_snapshot_mismatch' }, { policy_provenance_error: 'error' },
    { principal_provenance: { ...v.principal_provenance, principal_id: '9'.repeat(32) } },
    { key_digest: { ...digest, hex: 'f'.repeat(64) } }, { repository_id: '3'.repeat(32) }, { request_reexecuted: true }]) {
    assert.throws(() => read({ ...v, ...patch }));
  }
});
test('native CLI principal evidence preserves the existing import observation schema', () => {
  const committed = { ...outcome(), state: 'committed', terminal: true, transaction,
    decision: { kind: 'committed', decision_sequence: 7, repository_commit_id: 'rcr:original' } };
  const expected = readNativeOutcomeReceipt(processResult(committed, 0), intent);
  for (const authentication of ['operator_assertion', 'http_token', 'ssh_deploy_key', null]) {
    const principal_provenance = { state: authentication === null ? 'legacy_unknown' : 'recorded',
      principal_id: intent.principal_id, authentication, agent_provenance: null };
    assert.deepEqual(readNativeOutcomeReceipt(processResult({ ...committed, principal_provenance, provenance_error: null }, 0), intent), expected);
  }
  for (const provenance_error of ['original_principal_evidence_unavailable', 'response_limit']) {
    assert.deepEqual(readNativeOutcomeReceipt(processResult({ ...committed, principal_provenance: { state: 'unavailable' }, provenance_error }, 0), intent), expected);
  }
  assert.deepEqual(readNativeOutcomeReceipt(processResult({ ...outcome(), principal_provenance: { state: 'not_terminal' }, provenance_error: null }, 4), intent),
    readNativeOutcomeReceipt(processResult(outcome(), 4), intent));
});
test('native CLI principal evidence cannot bypass principal, key, cleanup or closed-shape checks', () => {
  const v = { ...outcome(), state: 'committed', terminal: true, transaction,
    decision: { kind: 'committed', decision_sequence: 7, repository_commit_id: 'rcr:original' },
    principal_provenance: { state: 'recorded', principal_id: intent.principal_id, authentication: 'operator_assertion', agent_provenance: null },
    provenance_error: null };
  assert.equal(readNativeOutcomeReceipt(processResult(v, 0), intent).outcome, 'committed');
  for (const mutate of [r => { delete r.provenance_error; }, r => { r.extra = true; },
    r => { r.principal_provenance.principal_id = '9'.repeat(32); },
    r => { r.principal_provenance.authentication = 'human'; },
    r => { r.principal_provenance.agent_provenance = {}; },
    r => { r.key_digest.hex = '9'.repeat(64); }, r => { r.node_closed = false; }]) {
    const bad = structuredClone(v); mutate(bad); assert.throws(() => readNativeOutcomeReceipt(processResult(bad, 0), intent));
  }
});
test('native CLI retained-agent witness validation preserves full-width u64 times', () => {
  const v = { ...outcome(), state: 'committed', terminal: true, transaction,
    decision: { kind: 'committed', decision_sequence: 7, repository_commit_id: 'rcr:original' },
    principal_provenance: { state: 'recorded', principal_id: intent.principal_id, authentication: 'agent_credential',
      agent_provenance: { agent: intent.principal_id, sponsor: '4'.repeat(32), sponsor_kind: 'human',
        credential_id: '5'.repeat(64), grant_root: { algorithm: 2, hex: '6'.repeat(64) }, run_commitment: '7'.repeat(64),
        authenticated_at: 18446744073709551315n, expires_at: 18446744073709551615n } }, provenance_error: null };
  const result = () => ({ stdout: Buffer.from(JSON.stringify(v, (_key, value) =>
    typeof value === 'bigint' ? JSON.rawJSON(String(value)) : value)), stderr: Buffer.alloc(0), code: 0 });
  assert.equal(readNativeOutcomeReceipt(result(), intent).outcome, 'committed');
  v.principal_provenance.agent_provenance.expires_at = v.principal_provenance.agent_provenance.authenticated_at;
  assert.throws(() => readNativeOutcomeReceipt(result(), intent), { code: 'native_import_receipt_provenance' });
});
for (const patch of [{ read_only: false }, { request_reexecuted: true }, { absence_proves_non_commit: true },
  { key_digest: { algorithm: 1, hex: 'f'.repeat(64) } }, { principal_id: '9'.repeat(32) },
  { selector: 'receive_command', command_index: 0 }, { state: 'committed' }, { transaction },
  { node_closed: false }, { extra: 'field' }]) test(`recovery rejects contradictory binding ${JSON.stringify(patch)}`, () => {
  assert.throws(() => readNativeOutcomeReceipt(processResult({ ...outcome(), ...patch }, 4), intent));
});
test('import requires the actual flat git_bundle_import receipt and exit code', () => {
  assert.equal(readNativeImportReceipt(processResult(imported(), 0), intent).outcome, 'committed');
  for (const patch of [{ type: 'bundle_import_outcome' }, { atomic: false }, { command_committed: false },
    { includes_forge_metadata: true }, { reference_count: 2 }, { delivery_acknowledged: true }]) {
    assert.throws(() => readNativeImportReceipt(processResult({ ...imported(), ...patch }, 0), intent));
  }
});
test('full-cap import receipts must bind every declared reference exactly', () => {
  for (const count of [65, 1024, 4096]) {
    const saved = { ...intent, content: { declared_refs: count } };
    const receipt = { ...imported(), reference_count: count };
    assert.equal(readNativeImportReceipt(processResult(receipt, 0), saved).outcome, 'committed');
    for (const wrong of [count - 1, count + 1]) {
      assert.throws(() => readNativeImportReceipt(processResult({ ...receipt, reference_count: wrong }, 0), saved),
        { code: 'native_import_receipt_binding' });
    }
  }
});
test('JSON decoder preserves u64 tokens and rejects duplicates, precision loss and excessive nesting', () => {
  assert.equal(importJson(Buffer.from('{"sequence":18446744073709551615}')).sequence, 18446744073709551615n);
  for (const raw of ['{"x":1,"x":2}', '{"x":18446744073709551616}', '{"x":1e0}', '{"x":1}{}',
    '{"x":' + '['.repeat(40) + '0' + ']'.repeat(40) + '}']) assert.throws(() => importJson(Buffer.from(raw)));
});
