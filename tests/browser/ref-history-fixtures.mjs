import { webcrypto } from 'node:crypto';
import { BranchClient } from '../../crates/fgit-node/src/smart_http/server/browser/branches.mjs';
import { hex, utf8 } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-core.mjs';

export const token = 'a'.repeat(64);
export const href = 'https://example.invalid/repo.git/ui/branches/';
export const head = `alg:1:${'d'.repeat(64)}`;
export const ref = 'refs/heads/deleted-topic';
export const refHex = name => hex(utf8.encode(name));
export const oid = (algorithm, digit) => digit.repeat(algorithm === 'sha1' ? 40 : 64);
export const nativeId = (domain, digest) => `frankengit/${domain}/v1.0/alg:1/${digest}`;
export const scope = algorithm => ({ schema_version: 1, tenant_id: '1'.repeat(32), repository_id: '2'.repeat(32),
  repository_incarnation: '3'.repeat(32), object_format: algorithm });
export function change(decision, sequence, old, next) {
  const digest = BigInt(decision).toString(16).padStart(64, '0');
  return { decision_sequence: String(decision), repository_sequence: String(sequence),
    repository_commit_id: nativeId('rcr/v1', digest), tx_id: nativeId('ref-txn/v2', digest), old, new: next };
}
export const changes = (algorithm = 'sha1') => [change('12', '10', oid(algorithm, 'b'), null),
  change('9', '8', oid(algorithm, 'a'), oid(algorithm, 'b')), change('3', '2', null, oid(algorithm, 'a'))];
export function page(algorithm = 'sha1', extra = {}) {
  return { ...scope(algorithm), type: 'reference_history_page', source_head: nativeId('authority-head/v1', 'd'.repeat(64)),
    snapshot_token: head, source_generation: '12', reference_hex: refHex(ref), entries: changes(algorithm),
    next_before_decision: null, history_complete: true, read_only: true, ...extra };
}
export const json = (value, status = 200, headers = {}) => new Response(JSON.stringify(value), {
  status, headers: { 'Content-Type': 'application/json', ...headers },
});
export function rig(algorithm = 'sha1', options = {}) {
  const calls = [], responses = [];
  const client = new BranchClient({ href, cryptoImpl: webcrypto, ...options, fetchImpl: async (url, settings) => {
    calls.push({ url: url.href, ...settings });
    const response = responses.shift();
    if (response instanceof Error) throw response;
    if (typeof response === 'function') return response(url, settings);
    return response ?? json(page(algorithm));
  } });
  return { client, calls, responses };
}
