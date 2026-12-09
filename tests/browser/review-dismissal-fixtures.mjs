// Independent native-schema HTTP responses and real WebCrypto; not a Rust node.
import { ProtectionClient } from '../../crates/fgit-node/src/smart_http/server/browser/pulls-actions.mjs';
import { TOKEN, ADMIN, REVIEWER, OTHER, HREF, snapshot, recovered, response, webcrypto } from './protection-fixtures.mjs';
export { TOKEN, ADMIN, REVIEWER, OTHER, HREF, snapshot, recovered, response, webcrypto };
export { ROTATED, deferred } from './protection-fixtures.mjs';
export const MAX = '18446744073709551615', NUMBER = '9007199254740997', VERSION = '9007199254740999';
const COUNTERS = new Set(['number', 'version', 'pull_request_version', 'policy_epoch', 'review_expected_version',
  'dismissal_policy_epoch', 'decision_sequence']);
export const wire = value => JSON.stringify(value, (key, value) =>
  COUNTERS.has(key) && typeof value === 'string' ? JSON.rawJSON(value) : value);
export const nativeResponse = (value, status = 200) => new Response(wire(value), { status, headers: { 'Content-Type': 'application/json' } });
export function review(format = 'sha1', { sourceOnly = false, byteOnly = true, reviewer = REVIEWER } = {}) {
  const source = Buffer.concat([Buffer.from('refs/heads/topic'), ...(byteOnly ? [Buffer.from([255])] : [])]);
  const width = format === 'sha1' ? 40 : 64;
  return { reviewer, actor: reviewer, dismissal_policy_epoch: null, version: VERSION,
    subject: { number: NUMBER, pull_request_version: '9007199254740998', policy_epoch: '1',
      source_ref: byteOnly ? null : source.toString(), source_ref_hex: source.toString('hex'),
      target_ref: 'refs/heads/main', target_ref_hex: Buffer.from('refs/heads/main').toString('hex'),
      source_tip: 'a'.repeat(width), target_tip: 'b'.repeat(width) },
    candidate: sourceOnly ? null : { merge_base: 'd'.repeat(width), candidate_commit: 'e'.repeat(width) },
    decision: 'approve', reason: 'The old review', freshness: 'pull_request_changed', reviewer_is_opener: false };
}
export function page(state, number = NUMBER, after = null, limit = 20) {
  const p = state.policy, remaining = state.reviews.filter(row => after === null || row.reviewer > after), rows = remaining.slice(0, limit);
  return { type: 'review_page', schema_version: 1, tenant_id: p.tenant_id, repository_id: p.repository_id,
    repository_incarnation: p.repository_incarnation, object_format: p.object_format,
    number, found: true, source_head: 'opaque-original-review-head', snapshot_token: p.source_head,
    pull_request_version: '9007199254741000', policy_epoch: p.policy_epoch, after, limit,
    next_after: remaining.length > limit ? rows.at(-1).reviewer : null, merge_authorized: false, reviews: structuredClone(rows) };
}
export function terminal(pending, outcome = 'committed', patch = {}) {
  const i = pending.intent, s = i.source.scope;
  return { type: 'review_dismissal_publication', schema_version: 1, tenant_id: s.tenant, repository_id: s.repository,
    repository_incarnation: s.incarnation, object_format: s.format, principal_id: i.principal, action: 'dismiss',
    reviewer: i.review.reviewer, dismissal_policy_epoch: i.expectedPolicyEpoch, reason: i.reason,
    review_expected_version: i.review.version, subject: structuredClone(i.review.subject),
    merge_base: i.review.candidate?.merge_base ?? null, candidate_commit: i.review.candidate?.candidate_commit ?? null,
    required_reviewers: null, tx_id: 'fixture-tx', outcome, decision_sequence: MAX,
    repository_commit_id: outcome === 'committed' ? 'fixture-rcr' : null,
    refusal_record_id: outcome === 'refused' ? 'fixture-refusal' : null, refusal_code: outcome === 'refused' ? 'EvidenceStale' : null,
    refusal_code_point: outcome === 'refused' ? 1 : null, delivery_acknowledged: null, ...patch };
}
export function harness({ format = 'sha1', sourceOnly = false, byteOnly = true, respond = () => null, ...options } = {}) {
  const state = { policy: snapshot(format), reviews: [review(format, { sourceOnly, byteOnly }), review(format, { reviewer: OTHER })] };
  const calls = []; let client;
  client = new ProtectionClient({ href: HREF, cryptoImpl: webcrypto, dismissalOnly: true, ...options,
    fetchImpl: async (url, request) => {
      const call = { url, ...request }; calls.push(call);
      const reply = await respond(call, client, state);
      if (reply !== null && reply !== undefined) return reply;
      if (url.pathname.endsWith('/protection')) return response(state.policy);
      if (url.pathname.endsWith('/reviews')) return nativeResponse(page(state, url.pathname.split('/').at(-2),
        url.searchParams.get('after'), Number(url.searchParams.get('limit'))));
      if (url.pathname.endsWith('/outcomes')) return nativeResponse(recovered(client.pending));
      if (url.pathname.endsWith('/reviews/dismiss')) return nativeResponse(terminal(client.pending));
      throw new Error('Unexpected fixture request');
    } });
  const ready = async () => { await client.connect(TOKEN, ADMIN); await client.load(); return client.loadReviews(NUMBER); };
  const stage = (reason = 'Administrative supersession') => client.stageDismissal(REVIEWER, VERSION, client.observed.epoch, reason);
  return { state, client, calls, ready, stage };
}
