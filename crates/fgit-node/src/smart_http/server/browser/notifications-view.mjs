import { NotificationClient, DiscussionNotificationClient, PullRequestNotificationClient, notificationState,
  notificationVersionField, notificationReplyType, notificationSourcePositions, checkNotificationContinuation } from './notifications.mjs';
import { decimal, MAX_RECEIPT_BYTES } from './issues.mjs';

// Capture the observed thread/preference versions, never a later refreshed one.
export function threadAction(row, action, kind = 'issue') {
  notificationState(row, kind);
  if (!['read', 'unread', 'subscribe', 'mute', 'automatic'].includes(action)) throw new Error('Unknown inbox action.');
  return [row.number, row.preference_version ?? 0, action, action === 'read' ? { read_through: row[notificationVersionField(kind)] } : {}];
}
export class NotificationInboxController {
  #client; #epoch = 0; #page = null; #next = null; #options = { unreadOnly: false, includeMuted: false };
  constructor(client) { this.#client = client; }
  get page() { return this.#page; }
  cancel() { this.#epoch += 1; this.#client.cancelReads(); }
  disconnect() { this.cancel(); this.#client.disconnect(); this.#page = null; this.#next = null; }
  async load(options = this.#options, continuation = false) {
    const cursor = continuation ? this.#next : null;
    if (continuation && !cursor) throw new Error('No inbox continuation.');
    const selected = continuation ? this.#options : { unreadOnly: options.unreadOnly, includeMuted: options.includeMuted };
    return this.#read(null, selected, cursor);
  }
  show(number) { return this.#read(number, null, null); }
  async #read(number, filters, cursor) {
    this.cancel(); const epoch = this.#epoch;
    let page;
    try {
      page = await this.#client.read(number, filters
        ? { ...filters, after: cursor?.after ?? 0, head: cursor?.head ?? null } : undefined);
    } catch (error) {
      if (epoch !== this.#epoch) return null;
      throw error;
    }
    if (epoch !== this.#epoch) return null;
    if (cursor) checkNotificationContinuation(cursor.positions, page.reply);
    const type = notificationReplyType(this.#client.targetKind ?? 'issue', 'page');
    this.#next = filters && page.reply.type === type && page.reply.next_after !== null
      ? { head: page.head, after: page.reply.next_after, positions: notificationSourcePositions(page.reply.source_positions) }
      : null;
    if (filters) this.#options = filters;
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
    get('inbox-snapshot').textContent = 'Recipient ' + page.binding.principal + ' · snapshot ' + page.head;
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
    if (page.reply.type === pageType && page.reply.next_after !== null) {
      const more = element('button', 'Next page'); more.type = 'button';
      more.addEventListener('click', () => run(async () => { draw(await controller.load(undefined, true)); })); paging.append(more);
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
  get('inbox-filters').addEventListener('submit', event => { event.preventDefault(); void run(async () => {
    draw(await controller.load({ unreadOnly: get('inbox-unread').checked, includeMuted: get('inbox-muted').checked }));
  }); });
  get('inbox-show').addEventListener('submit', event => { event.preventDefault(); void run(async () => {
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
