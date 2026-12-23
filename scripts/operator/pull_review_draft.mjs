// Convert a complete retained read into input for remote_pull.mjs prepare.
// This does not select a review decision, generate a candidate or authorize a merge.
import { validateReviewCapture, reviewFields, reviewPrincipal, reviewText, reviewU64,
  reviewOid, failReview } from './pull_review_snapshot.mjs';
const U64 = 18446744073709551615n;
const LIFECYCLE = ['update', 'close', 'reopen', 'fast-forward'];
function writableVersion(value, minimum = 0n) {
  reviewU64(value, minimum); if (BigInt(value) === U64) failReview('review_version_exhausted'); return value;
}
function nativeInput(value, format) { return reviewOid(value, format).slice(format.length + 1); }
export function draftReferenceName(subject, side) {
  const name = `${side}_ref`, text = subject[name];
  // Keep every previously supported text form stable. Native-valid C1 names,
  // like non-UTF-8 names, need exact bytes rather than the one-line text form.
  return text === null || /[\u0080-\u009f]/u.test(text) ? `${name}_hex` : name;
}
function selectedCandidate(value, format) {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${format === 'sha1' ? 40 : 64}}$`).test(value) || /^0+$/.test(value)) failReview('invalid_review_candidate');
  return value;
}
export function draftPullReview(input, choice) {
  const capture = validateReviewCapture(input), action = choice?.action;
  if (LIFECYCLE.includes(action)) return draftLifecycle(capture, choice);
  if (!['approve', 'request-changes', 'withdraw', 'merge'].includes(action)) failReview('explicit_review_action_required');
  const merge = action === 'merge', withdraw = action === 'withdraw';
  const required = ['action', 'principal_id', ...(withdraw ? [] : ['merge_base', 'candidate_commit']),
    ...(merge ? ['method'] : ['reason'])];
  reviewFields(choice, [...required, ...(merge ? ['required_reviewers'] : ['method'])], required);
  const principal = reviewPrincipal(choice.principal_id), { selection, pull } = capture;
  if (!pull.found) failReview('review_pull_missing');
  const row = capture.review_pages.flatMap(page => page.reviews).find(row => row.reviewer === principal);
  let subject, candidate;
  if (withdraw) {
    // Withdrawal retains the previously recorded subject, even if tips, PR
    // version or policy have since changed. Never withdraw an invented vote.
    if (!row || row.candidate === null || row.decision === 'withdraw') failReview('no_candidate_review_to_withdraw');
    subject = row.subject; candidate = row.candidate;
  } else {
    if (pull.pull_request.state !== 'open' || pull.pull_request.data === null) failReview('review_requires_open_metadata');
    subject = { ...pull.pull_request.data, pull_request_version: pull.pull_request.version,
      policy_epoch: capture.review_pages[0].policy_epoch };
    candidate = { merge_base: `${selection.scope.object_format}:${selectedCandidate(choice.merge_base, selection.scope.object_format)}`,
      candidate_commit: `${selection.scope.object_format}:${selectedCandidate(choice.candidate_commit, selection.scope.object_format)}` };
  }
  const fields = { pull_request_version: writableVersion(subject.pull_request_version, 1n),
    policy_epoch: subject.policy_epoch };
  for (const side of ['source', 'target']) {
    const name = draftReferenceName(subject, side);
    fields[name] = subject[name];
  }
  for (const side of ['source', 'target']) fields[`${side}_tip`] = nativeInput(subject[`${side}_tip`], selection.scope.object_format);
  for (const name of ['merge_base', 'candidate_commit']) fields[name] = nativeInput(candidate[name], selection.scope.object_format);
  if (merge) {
    if (!['merge-commit', 'squash', 'rebase'].includes(choice.method)) failReview('explicit_review_merge_method_required');
    const rawReviewers = choice.required_reviewers === undefined ? [] : choice.required_reviewers;
    if (!Array.isArray(rawReviewers) || rawReviewers.length > 32) failReview('invalid_reviewers');
    const reviewers = Array.from(rawReviewers, reviewPrincipal).sort();
    if (new Set(reviewers).size !== reviewers.length || reviewers.includes(principal)) failReview('invalid_reviewers');
    fields.required_reviewers = reviewers; fields.method = choice.method;
    // The explicit set is not inferred from displayed approvals. Eligibility,
    // independence, candidate validity and current protection remain native.
  } else {
    fields.expected_version = writableVersion(row?.version ?? '0', withdraw ? 1n : 0n);
    fields.reason = reviewText(choice.reason, 4096);
    if (!fields.reason.trim()) failReview('empty_review_reason');
    // Review rows retain the exact candidate, but no historical method. Use
    // only the caller's explicit rebase choice, including during withdrawal.
    if (Object.hasOwn(choice, 'method')) {
      if (choice.method !== 'rebase') failReview('explicit_rebase_review_method_required');
      fields.method = 'rebase';
    }
  }
  return { endpoint: selection.endpoint, scope: { tenant_id: selection.scope.tenant_id,
    repository_id: selection.scope.repository_id, repository_incarnation: selection.scope.repository_incarnation,
    principal_id: principal, object_format: selection.scope.object_format }, number: selection.number, action, fields };
}

// Complete metadata is required even for native close/reopen commands. Copy it
// from one validated snapshot; never refresh tips or silently replace text.
function draftLifecycle(capture, choice) {
  const { action } = choice, update = action === 'update', ff = action === 'fast-forward';
  reviewFields(choice, ['action', 'principal_id', ...(update ? ['title', 'body'] : [])], ['action', 'principal_id']);
  const principal = reviewPrincipal(choice.principal_id), { selection, pull } = capture;
  if (!pull.found) failReview('review_pull_missing');
  const row = pull.pull_request;
  if (row.data === null || row.state !== (action === 'reopen' ? 'closed' : 'open')) failReview('pull_draft_state_conflict');
  if (update && !['title', 'body'].some(key => Object.hasOwn(choice, key))) failReview('pull_draft_edit_required');
  const fields = { [ff ? 'pull_request_version' : 'expected_version']: writableVersion(row.version, 1n) };
  for (const side of ['source', 'target']) {
    const name = draftReferenceName(row.data, side);
    fields[name] = row.data[name];
  }
  for (const side of ['source', 'target']) fields[`${side}_tip`] = nativeInput(row.data[`${side}_tip`], selection.scope.object_format);
  if (ff) {
    // This is only the intended fast-forward command. The native engine checks
    // actual ancestry, current refs, permissions and protection during admission.
    if (fields.source_tip === fields.target_tip) failReview('pull_draft_already_up_to_date');
  } else {
    fields.title = update && Object.hasOwn(choice, 'title') ? reviewText(choice.title, 256, true) : row.data.title;
    fields.body = update && Object.hasOwn(choice, 'body') ? reviewText(choice.body, 65536) : row.data.body;
  }
  return { endpoint: selection.endpoint, scope: { ...selection.scope, principal_id: principal },
    number: selection.number, action, fields };
}
