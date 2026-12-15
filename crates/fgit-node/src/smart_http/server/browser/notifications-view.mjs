import { NotificationClient, DiscussionNotificationClient, PullRequestNotificationClient, notificationState,
  notificationVersionField, notificationReplyType, notificationSourcePositions, checkNotificationContinuation } from './notifications.mjs';
import { decimal, MAX_RECEIPT_BYTES } from './issues.mjs';

// Capture the observed thread/preference versions, never a later refreshed one.
export function threadAction(row, action, kind = 'issue') {
  notificationState(row, kind);
  if (!['read', 'unread', 'subscribe', 'mute', 'automatic'].includes(action)) throw new Error('Unknown inbox action.');
  return [row.number, row.preference_version ?? 0, action, action === 'read' ? { read_through: row[notificationVersionField(kind)] } : {}];
}
// Match fgit_projection::inbox::MAX_INBOX_ROWS. Keep cursors and checks for
// one list only. Never redisplay previously fetched rows from history.
const MAX_INBOX_ROWS = 16_384;
async function checkedPageEntry(reply, kind, list, index) {
  if (reply.type !== notificationReplyType(kind, 'page')) throw new Error('Invalid notification page.');
  const previous = list?.pages[index - 1];
  if (previous) checkNotificationContinuation(list.positions, reply);
  const total = (previous?.total ?? 0) + reply.threads.length;
  if (total > MAX_INBOX_ROWS || (total === MAX_INBOX_ROWS && reply.next_after !== null)) {
    throw Object.assign(new Error('Inbox source limit exceeded.'), { code: 'inbox_read_source_limit' });
  }
  const version = notificationVersionField(kind);
  const rows = reply.threads.map(row => [row.number, row[version], row.title, row.state,
    row.preference_version, row.mode, row.read_through, row.latest_other_version, row.unread, row.reasons]);
  const bytes = new TextEncoder().encode(JSON.stringify([notificationSourcePositions(reply.source_positions),
    reply.after, reply.next_after, rows]));
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const prior = list?.pages[index];
  if (prior && digest.some((byte, i) => byte !== prior.digest[i])) {
    throw Object.assign(new Error('Previously viewed inbox page changed. Reload explicitly.'), { code: 'inbox_read_page_changed' });
  }
  return { total, next: reply.next_after, digest };
}

export class NotificationInboxController {
  #client; #epoch = 0; #page = null; #list = null; #detail = false;
  constructor(client) { this.#client = client; }
  get page() { return this.#page; }
  get pageNumber() { return this.#list && !this.#detail ? this.#list.index + 1 : null; }
  get canGoBack() { return Boolean(this.#list && (this.#detail || this.#list.index > 0)); }
  cancel() { this.#epoch += 1; this.#client.cancelReads(); }
  disconnect() { this.cancel(); this.#client.disconnect(); this.#page = null; this.#list = null; this.#detail = false; }
  async load(options = this.#list?.filters ?? { unreadOnly: false, includeMuted: false }, continuation = false) {
    if (!continuation) return this.#read(null, { unreadOnly: options.unreadOnly, includeMuted: options.includeMuted });
    if (!this.pageNumber || this.#list.pages[this.#list.index].next === null) throw new Error('No inbox continuation.');
    return this.#read(null, this.#list.filters, this.#list.index + 1);
  }
  async back() {
    if (!this.canGoBack) throw new Error('No earlier inbox page.');
    return this.#read(null, this.#list.filters, this.#detail ? this.#list.index : this.#list.index - 1);
  }
  show(number) { return this.#read(number, null); }
  async #read(number, filters, index = null) {
    this.cancel(); const epoch = this.#epoch;
    const list = index === null ? null : this.#list;
    const target = index ?? 0;
    const after = list?.pages[target - 1]?.next ?? 0;
    let page, entry;
    try {
      page = await this.#client.read(number, filters
        ? { ...filters, after, head: list?.head ?? null } : undefined);
      if (epoch !== this.#epoch) return null;
      if (filters) entry = await checkedPageEntry(page.reply, this.#client.targetKind ?? 'issue', list, target);
    } catch (error) {
      if (epoch !== this.#epoch) return null;
      throw error;
    }
    if (epoch !== this.#epoch) return null;
    if (filters) {
      if (list && Object.keys(list.binding).some(key => list.binding[key] !== page.binding[key])) {
        this.disconnect();
        throw Object.assign(new Error('Inbox recipient or repository changed. Reconnect explicitly.'), { code: 'inbox_read_identity_changed' });
      }
      // Publish only after both asynchronous operations finish for this epoch.
      const pages = list?.pages ?? [];
      pages[target] = entry;
      this.#list = { head: page.head, binding: { ...page.binding }, filters,
        positions: notificationSourcePositions(page.reply.source_positions), pages, index: target };
    }
    this.#detail = !filters;
    this.#page = page;
    return page;
  }
  async change(row, action) {
    if (this.#client.pending) throw new Error('Resolve the original preference request first.');
    await this.#client.stage(...threadAction(row, action, this.#client.targetKind));
    return this.#client.send();
  }
}
export function mountNotificationInbox({ document, href, client = null }) {
  const path = new URL(href).pathname;
  client ??= new (path.endsWith('/ui/pull-notifications/') ? PullRequestNotificationClient
    : path.endsWith('/ui/discussion-notifications/') ? DiscussionNotificationClient : NotificationClient)({ href });
  const kind = client.targetKind ?? 'issue', noun = kind === 'pull_request' ? 'pull request' : kind;
  const label = noun[0].toUpperCase() + noun.slice(1);
  const pageType = notificationReplyType(kind, 'page');
  const threadType = notificationReplyType(kind, 'thread');
  const versionField = notificationVersionField(kind);
  const versionLabel = kind === 'pull_request' ? 'activity version' : noun + ' version';
  let session = 0;
  const controller = new NotificationInboxController(client);
  const get = id => document.getElementById(id);
  const status = text => { get('inbox-status').textContent = text; };
  const element = (tag, text) => { const node = document.createElement(tag); node.textContent = text; return node; };
  const pending = () => {
    const request = client.pending;
    get('inbox-pending').hidden = !request;
    get('inbox-pending-summary').textContent = !request ? '' : !client.connected
      ? 'Disconnected. An unresolved preference request is retained. Reconnect the original credential to inspect it.'
      : label + ' #' + request.number + ': ' + request.action + '\nExpected preference version ' +
        request.expected_version + '\n' + (request.sent ? 'Possibly sent; retain the original request.' : 'Prepared but not sent.');
    get('inbox-discard').disabled = !request || Boolean(request.sent || request.exported || client.busy);
    get('inbox-retry').disabled = get('inbox-recover').disabled = !client.connected || !request || client.busy;
    get('inbox-save').disabled = !request;
    get('inbox-restore').disabled = !client.connected || Boolean(request || client.busy);
    for (const button of get('inbox-content').querySelectorAll('button')) button.disabled = !client.connected || Boolean(request || client.busy);
  };
  const disconnect = () => {
    session += 1;
    controller.disconnect();
    for (const id of ['inbox-token', 'inbox-number', 'inbox-restore']) get(id).value = '';
    get('inbox-content').replaceChildren(); get('inbox-paging').replaceChildren(); get('inbox-snapshot').textContent = '';
    pending();
  };
  const run = async operation => {
    const current = session;
    try { await operation(); }
    catch (error) {
      if (current !== session) return;
      if (!client.connected) disconnect();
      status(error.outcomeUnknown ? 'Outcome unknown: ' + error.message + ' Check the outcome or retry the original request.' : error.message);
    }
    finally {
      // Refresh can catch an error after a known commitment. Still clear the
      // expired recipient view, without overwriting that terminal observation.
      // An old read must never cancel a newer credential digest in progress.
      if (current === session && !client.connected) disconnect();
      pending();
    }
  };
  const terminal = value => status((value.outcome === 'committed' ? 'Preference saved' : 'Preference refused') + (value.refusal ? ': ' + value.refusal : '') + '.');
  const showTerminal = async value => {
    if (value.outcome === 'committed') {
      try { draw(await controller.load()); }
      catch (error) { status('Preference saved. Inbox refresh failed: ' + error.message); return; }
    }
    terminal(value);
  };
  const draw = page => {
    if (!page) return;
    const content = get('inbox-content'), paging = get('inbox-paging');
    content.replaceChildren(); paging.replaceChildren();
    const rows = page.reply.type === pageType ? page.reply.threads : page.reply.found ? [page.reply.thread] : [];
    const context = [];
    if (controller.pageNumber) {
      context.push('Page ' + controller.pageNumber);
      if (page.reply.unread_only) context.push('Unread only');
      if (page.reply.include_muted) context.push('Including muted');
    }
    context.push('Recipient ' + page.binding.principal, 'snapshot ' + page.head);
    get('inbox-snapshot').textContent = context.join(' · ');
    if (!rows.length) content.append(element('p', page.reply.type === threadType ? label + ' not found.' : 'No ' + noun + 's match this inbox view.'));
    for (const row of rows) {
      const article = element('article', '');
      article.append(element('h2', (row.unread ? 'Unread · ' : '') + '#' + row.number + ' ' + row.title));
      article.append(element('p', row.state + ' · ' + row.mode + ' · ' + (row.reasons.length ? row.reasons.join(', ') : 'No automatic participation') + ' · ' + versionLabel + ' ' + row[versionField]));
      const actions = element('div', ''); actions.className = 'issue-actions';
      for (const [action, label] of [['read', 'Mark read'], ['unread', 'Mark unread'], ['subscribe', 'Subscribe'], ['mute', 'Mute'], ['automatic', 'Automatic participation']]) {
        const button = element('button', label); button.type = 'button';
        button.addEventListener('click', () => run(async () => { await showTerminal(await controller.change(row, action)); }));
        actions.append(button);
      }
      article.append(actions); content.append(article);
    }
    const navigation = (label, read) => {
      const button = element('button', label); button.type = 'button';
      button.addEventListener('click', () => run(async () => {
        const result = await read();
        if (!result) return;
        draw(result);
        const snapshot = get('inbox-snapshot');
        snapshot.tabIndex = -1; snapshot.focus();
      }));
      paging.append(button);
    };
    if (controller.canGoBack) navigation(page.reply.type === threadType ? 'Back to inbox' : 'Previous page', () => controller.back());
    if (page.reply.type === pageType && page.reply.next_after !== null) {
      navigation('Next page', () => controller.load(undefined, true));
    }
    status(rows.length + ' ' + noun + (rows.length === 1 ? '' : 's') + ' shown.'); pending();
  };
  get('inbox-connect').addEventListener('submit', event => {
    event.preventDefault();
    const token = get('inbox-token').value; get('inbox-token').value = '';
    disconnect();
    return run(async () => {
      await client.connect(token); draw(await controller.load({ unreadOnly: get('inbox-unread').checked, includeMuted: get('inbox-muted').checked }));
    });
  });
  get('inbox-disconnect').addEventListener('click', () => {
    disconnect(); status('Disconnected.');
  });
  get('inbox-filters').addEventListener('submit', event => { event.preventDefault(); return run(async () => {
    draw(await controller.load({ unreadOnly: get('inbox-unread').checked, includeMuted: get('inbox-muted').checked }));
  }); });
  get('inbox-show').addEventListener('submit', event => { event.preventDefault(); return run(async () => {
    draw(await controller.show(decimal(get('inbox-number').value, noun + ' number', 1)));
  }); });
  get('inbox-cancel').addEventListener('click', () => { controller.cancel(); status('Read cancelled.'); });
  get('inbox-retry').addEventListener('click', () => run(async () => showTerminal(await client.send())));
  get('inbox-recover').addEventListener('click', () => run(async () => {
    const outcome = await client.recover();
    if (outcome.terminal) await showTerminal(outcome); else status('No terminal outcome observed. Keep the original request for recovery or retry.');
  }));
  get('inbox-discard').addEventListener('click', () => run(async () => { client.discardUnsent(); status('Unsent preparation discarded.'); }));
  get('inbox-save').addEventListener('click', () => run(async () => {
    const blob = new Blob([client.exportReceipt()], { type: 'application/json' }), url = URL.createObjectURL(blob);
    const link = document.createElement('a'); link.href = url; link.download = kind === 'issue' ? 'frankengit-notification-retry.json' : `frankengit-${kind.replaceAll('_', '-')}-notification-retry.json`; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }));
  get('inbox-restore').addEventListener('change', () => run(async () => {
    const current = session;
    const file = get('inbox-restore').files?.[0]; get('inbox-restore').value = '';
    if (!file) return;
    if (file.size > MAX_RECEIPT_BYTES) throw new Error('Recovery receipt is too large.');
    const bytes = await file.arrayBuffer();
    if (current !== session) return;
    if (bytes.byteLength > MAX_RECEIPT_BYTES) throw new Error('Recovery receipt is too large.');
    await client.restoreReceipt(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
    if (current === session) status('Original request restored; no change sent.');
  }));
  document.defaultView?.addEventListener('pagehide', disconnect);
  document.defaultView?.addEventListener('beforeunload', event => {
    if (client.pending) { event.preventDefault(); event.returnValue = ''; }
  });
  pending();
  return { client, controller, disconnect };
}
if (typeof document !== 'undefined') mountNotificationInbox({ document, href: globalThis.location.href });
