// Native self-only issue, discussion and pull request inboxes. Preferences are sealed commands, never local
// unread flags. The shared client retains exact request keys after ambiguity.
import { IssueClient, natural, snapshotToken } from './issues.mjs';
const fail = message => { throw new Error(message); };
const object = value => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('Invalid notification object.');
  return value;
};
const id = (value, field) => {
  if (typeof value !== 'string' || !/^[0-9a-f]{32}$/.test(value)) fail('Invalid ' + field + '.');
  return value;
};
const optionalVersion = (value, field, maximum) => value === null ? null : natural(value, field, 1, maximum);
const reasons = ['author', 'participant', 'assignee', 'subscribed'];

export function notificationMutationRequest(number, version, action, fields = {}, binding = null) {
  natural(number, 'thread number', 1);
  natural(version, 'preference version', 0, Number.MAX_SAFE_INTEGER - 1);
  object(fields);
  if (!['subscribe', 'mute', 'automatic', 'read', 'unread'].includes(action)) fail('Unsupported notification action.');
  const keys = Object.keys(fields);
  if (action === 'read' ? keys.length !== 1 || keys[0] !== 'read_through' : keys.length !== 0) fail('Unknown or inapplicable notification field.');
  const checked = action === 'read' ? { read_through: natural(fields.read_through, 'read-through version', 1) } : {};
  object(binding);
  const form = new URLSearchParams({ expected_version: String(version),
    expected_principal: id(binding.principal, 'expected principal'), expected_incarnation: id(binding.incarnation, 'expected incarnation') });
  if (action === 'read') form.set('read_through', String(checked.read_through));
  return { number, expected_version: version, action, fields: checked, body: form.toString() };
}
const checkedKind = kind => {
  if (!['issue', 'discussion', 'pull_request'].includes(kind)) fail('Unsupported notification target kind.');
  return kind;
};
export const notificationVersionField = kind => ({ issue: 'issue_version', discussion: 'discussion_version', pull_request: 'activity_version' })[checkedKind(kind)];
export const notificationReplyType = (kind, suffix) => `${checkedKind(kind) === 'issue' ? 'notification' : kind + '_notification'}_${suffix}`;
function identity(reply, previous, kind) {
  object(reply);
  if (checkedKind(kind) === 'issue' ? reply.target_kind !== undefined : reply.target_kind !== kind) fail('Notification target kind changed.');
  if (reply.schema_version !== 1) fail('Unsupported notification response version.');
  const binding = { tenant: id(reply.tenant_id, 'tenant'), repository: id(reply.repository_id, 'repository'),
    principal: id(reply.principal_id, 'principal'), incarnation: id(reply.repository_incarnation, 'incarnation') };
  if (previous && Object.keys(binding).some(key => previous[key] !== binding[key])) fail('Notification repository or recipient changed. Reconnect explicitly.');
  notificationSourcePositions(reply.source_positions);
  return binding;
}
export function notificationSourcePositions(value) {
  const positions = object(value);
  natural(positions.authority_head_generation, 'authority head generation', 1);
  if (positions.complete !== true || ['forge_position_root', 'outbox_root'].some(key =>
    typeof positions[key] !== 'string' || !positions[key].length || positions[key].length > 256 || /\s/.test(positions[key]))) fail('Incomplete notification source positions.');
  const { authority_head_generation, forge_position_root, outbox_root, complete } = positions;
  return { authority_head_generation, forge_position_root, outbox_root, complete };
}
// Only follow a server-issued next_after with this check. An arbitrary offset
// can be past the end, but issuing a cursor requires a matching lookahead.
export function checkNotificationContinuation(positions, reply) {
  const current = reply.source_positions;
  if (positions.authority_head_generation !== current.authority_head_generation ||
      positions.forge_position_root !== current.forge_position_root || positions.outbox_root !== current.outbox_root) {
    throw Object.assign(new Error('Inbox source positions changed. Reload explicitly.'), { code: 'inbox_read_source_positions_changed' });
  }
  if (!reply.threads.length) {
    throw Object.assign(new Error('Expected another matching thread. Reload explicitly.'), { code: 'inbox_read_continuation_empty' });
  }
}
export function notificationState(row, kind = 'issue') {
  object(row);
  natural(row.number, 'thread number', 1);
  const version = natural(row[notificationVersionField(kind)], 'thread version', 1);
  if (['issue_version', 'discussion_version', 'activity_version', 'pull_request_version'].some(field => field !== notificationVersionField(kind) && Object.hasOwn(row, field))) fail('Mixed notification target kinds.');
  // Match Rust str::trim on the native title. JS trim also strips U+FEFF.
  if (typeof row.title !== 'string' || !/\P{White_Space}/u.test(row.title) || new TextEncoder().encode(row.title).length > 256 ||
      /[\u0000-\u001f\u007f-\u009f\uD800-\uDFFF]/u.test(row.title)) fail('Invalid notification title.');
  if (!(kind === 'pull_request' ? ['open', 'closed', 'merged'] : ['open', 'closed']).includes(row.state) || !['automatic', 'subscribed', 'muted'].includes(row.mode)) fail('Invalid notification state.');
  optionalVersion(row.preference_version, 'preference version', Number.MAX_SAFE_INTEGER);
  optionalVersion(row.read_through, 'read-through version', version);
  optionalVersion(row.latest_other_version, 'latest other-actor version', version);
  if (row.preference_version === null && (row.mode !== 'automatic' || row.read_through !== null)) fail('Implicit preferences were changed.');
  if (row.unread !== ((row.latest_other_version ?? 0) > (row.read_through ?? 0))) fail('Unread status disagrees with canonical versions.');
  if (!Array.isArray(row.reasons) || row.reasons.length > reasons.length ||
      row.reasons.some((reason, index) => !reasons.includes(reason) || (index && reasons.indexOf(row.reasons[index - 1]) >= reasons.indexOf(reason))) ||
      row.reasons.includes('subscribed') !== (row.mode === 'subscribed')) fail('Invalid notification reasons.');
  if (kind !== 'issue' && row.reasons.includes('assignee')) fail('Only issue notifications have assignees.');
  return row;
}
export function notificationPage(reply, { after = 0, limit = 20, head = null, binding = null, unreadOnly = false, includeMuted = false, kind = 'issue' } = {}) {
  const observed = identity(reply, binding, kind), snapshot = snapshotToken(reply.snapshot_token);
  if (head !== null && head !== snapshot) fail('Notification snapshot moved. Reload explicitly.');
  if (reply.type !== notificationReplyType(kind, 'page') || reply.after !== after || reply.limit !== limit ||
      reply.unread_only !== unreadOnly || reply.include_muted !== includeMuted || !Array.isArray(reply.threads) || reply.threads.length > limit) fail('Invalid notification page.');
  let previous = after;
  for (const row of reply.threads) {
    notificationState(row, kind);
    if (row.number <= previous || (!includeMuted && row.mode === 'muted') || (unreadOnly && !row.unread) ||
        (!row.reasons.length && row.mode !== 'muted')) fail('Unordered or nonmatching notification thread.');
    previous = row.number;
  }
  if (reply.next_after !== null && (reply.threads.length !== limit || reply.next_after !== previous)) fail('Invalid notification continuation.');
  return { reply, binding: observed, head: snapshot };
}
export function notificationThread(reply, number, { head = null, binding = null, kind = 'issue' } = {}) {
  const observed = identity(reply, binding, kind), snapshot = snapshotToken(reply.snapshot_token);
  if (head !== null && head !== snapshot) fail('Notification snapshot moved. Reload explicitly.');
  if (reply.type !== notificationReplyType(kind, 'thread') || typeof reply.found !== 'boolean') fail('Invalid notification thread response.');
  if (reply.found) {
    notificationState(reply.thread, kind);
    if (reply.thread.number !== number) fail('Notification target number changed.');
  } else if (reply.thread !== null) fail('Missing notification target has state.');
  return { reply, binding: observed, head: snapshot };
}
const profile = Object.freeze({ kind: 'notification', mutationRequest: notificationMutationRequest, page: notificationPage, history: notificationThread });
export class NotificationClient extends IssueClient {
  constructor(options) { super(options, profile); }
  get targetKind() { return 'issue'; }
}
const discussionProfile = Object.freeze({
  kind: 'discussion_notification', mutationRequest: notificationMutationRequest,
  page: (reply, options) => notificationPage(reply, { ...options, kind: 'discussion' }),
  history: (reply, number, options) => notificationThread(reply, number, { ...options, kind: 'discussion' }),
});
export class DiscussionNotificationClient extends IssueClient {
  constructor(options) { super(options, discussionProfile); }
  get targetKind() { return 'discussion'; }
}

const pullRequestProfile = Object.freeze({
  kind: 'pull_request_notification', mutationRequest: notificationMutationRequest,
  page: (reply, options) => notificationPage(reply, { ...options, kind: 'pull_request' }),
  history: (reply, number, options) => notificationThread(reply, number, { ...options, kind: 'pull_request' }),
});
export class PullRequestNotificationClient extends IssueClient {
  constructor(options) { super(options, pullRequestProfile); }
  get targetKind() { return 'pull_request'; }
}
