// Queue collaboration over the native client. Forms never grant authority;
// only explicit sends publish, and uncertain requests retain their identity.
import { QueueClient, CANDIDATE_RECEIPT_LIMIT } from './queues.mjs';
import { decimal, integer, hex, unhex, utf8, oid } from './pulls-core.mjs';
import { DEFAULT_MERGE_PROFILE, replayProfile } from './pulls-candidate.mjs';
import { isQueueCandidate } from './queues-protocol.mjs';

export function displayText(value) {
  return String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu,
    character => `\\u{${character.codePointAt(0).toString(16)}}`);
}
function refText(row, field) {
  return row[field] === null ? `Native reference bytes: ${row[`${field}_hex`]}` : displayText(row[field]);
}
const IDS = ['connection', 'token', 'recovery-only', 'original-principal', 'connect', 'disconnect', 'connection-mode', 'status', 'snapshot',
  'list-form', 'page-limit', 'refresh', 'cancel-read', 'queue-list', 'paging', 'show-form', 'show-number', 'show-load', 'selected',
  'queue-change', 'queue-number', 'queue-version', 'target-kind', 'target-ref', 'queue-action', 'pr-fields', 'pull-number', 'load-pull',
  'pull-observation', 'pull-version', 'source-kind', 'source-ref', 'source-tip', 'target-tip', 'priority-field', 'priority',
  'dequeue-fields', 'dequeue-number', 'dequeue-reason', 'reorder-fields', 'queue-order', 'landing-fields', 'policy-epoch', 'prepare',
  'candidate-fields', 'candidate-author', 'candidate-committer', 'candidate-timestamp', 'candidate-message-kind', 'candidate-message', 'candidate-profile',
  'candidate-merge-fields', 'candidate-rebase-fields', 'candidate-upstream', 'candidate-empty', 'candidate-rebase-profile',
  'candidate-import', 'candidate-import-fields', 'candidate-import-file', 'candidate-import-submit',
  'prefix-count', 'prefix-fields', 'prefix-section', 'prefix-report', 'prefix-download', 'prefix-report-download', 'candidate-prepare', 'candidate-section', 'candidate-report', 'candidate-bundle-download', 'candidate-inspection-download', 'candidate-review-download',
  'pending-section', 'pending', 'receipt-download', 'confirm', 'send', 'recover', 'discard', 'receipt-import', 'receipt-import-file', 'receipt-import-submit'];
const DRAFTS = ['queue-number', 'queue-version', 'target-ref', 'pull-number', 'pull-version', 'source-ref', 'source-tip', 'target-tip',
  'dequeue-number', 'dequeue-reason', 'queue-order', 'policy-epoch', 'show-number', 'candidate-author', 'candidate-committer', 'candidate-timestamp', 'candidate-message', 'candidate-upstream', 'prefix-count'];
const CHOICES = ['target-kind', 'source-kind', 'candidate-message-kind', 'candidate-profile', 'candidate-empty', 'candidate-rebase-profile'];
const isLanding = action => action === 'land' || isQueueCandidate(action);
const candidateMethod = action => action === 'land-rebase' ? 'rebase' : action === 'land-squash' ? 'squash' : 'merge-commit';

function downloader(doc) {
  const window = doc.defaultView, urls = new Set();
  window.addEventListener('pagehide', () => { for (const url of urls) window.URL.revokeObjectURL(url); urls.clear(); });
  const download = (name, contents, type = 'application/json') => {
    const url = window.URL.createObjectURL(new Blob([contents], { type })); urls.add(url);
    const link = doc.createElement('a'); link.href = url; link.download = name;
    doc.body.append(link); link.click(); link.remove();
    window.setTimeout(() => { window.URL.revokeObjectURL(url); urls.delete(url); }, 30_000);
  };
  download.revoke = () => { for (const url of urls) window.URL.revokeObjectURL(url); urls.clear(); };
  return download;
}
async function fileText(input, label = 'recovery receipt') {
  const files = input.files, file = files?.[0]; input.value = '';
  if (files?.length !== 1 || !file || file.size > CANDIDATE_RECEIPT_LIMIT) throw new Error(`Choose one ${label} no larger than 24 MiB.`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length > CANDIDATE_RECEIPT_LIMIT || bytes.length !== file.size) throw new Error(`${label[0].toUpperCase()}${label.slice(1)} size changed while reading.`);
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function mountQueues(doc, { href = doc.defaultView.location.href, fetchImpl = globalThis.fetch,
  cryptoImpl = globalThis.crypto, downloadImpl = null } = {}) {
  const nodes = Object.fromEntries(IDS.map(id => {
    const node = doc.getElementById(id); if (!node) throw new Error(`Missing queue UI element: ${id}`); return [id, node];
  }));
  const client = new QueueClient({ href, fetchImpl, cryptoImpl }), download = downloadImpl ?? downloader(doc);
  nodes['page-limit'].value ||= '20';
  function resetDraft() {
    for (const id of DRAFTS) nodes[id].value = '';
    nodes['queue-action'].value = 'enqueue'; nodes.priority.value = '0';
    nodes['target-kind'].value = 'text'; nodes['source-kind'].value = 'text';
    nodes['candidate-message-kind'].value = 'text'; nodes['candidate-profile'].value = DEFAULT_MERGE_PROFILE;
    nodes['candidate-empty'].value = 'stop'; nodes['candidate-rebase-profile'].value = replayProfile();
    nodes['receipt-import-file'].value = ''; nodes['candidate-import-file'].value = ''; nodes.confirm.checked = false;
  }
  resetDraft();
  let prefix = null;
  let generation = 0, operation = null, selected = null, page = null;
  const dynamic = new Set();
  const text = (tag, value = '') => { const node = doc.createElement(tag); node.textContent = displayText(value); return node; };
  const status = message => { nodes.status.textContent = displayText(message); };
  const number = (id, minimum = 0) => decimal(nodes[id].value, id, minimum);
  const reference = side => ({ [nodes[`${side}-kind`].value === 'hex' ? `${side}_ref_hex` : `${side}_ref`]: nodes[`${side}-ref`].value });
  const refHex = side => nodes[`${side}-kind`].value === 'hex'
    ? hex(unhex(nodes[`${side}-ref`].value, 1024)) : hex(utf8.encode(nodes[`${side}-ref`].value));
  function fillRef(side, row) {
    nodes[`${side}-kind`].value = row[`${side}_ref`] === null ? 'hex' : 'text';
    nodes[`${side}-ref`].value = row[`${side}_ref`] ?? row[`${side}_ref_hex`];
  }
  function fillQueue(queue) {
    nodes['queue-number'].value = String(queue.number); nodes['queue-version'].value = String(queue.version); fillRef('target', queue);
  }
  function button(parent, label, handler) {
    const node = text('button', label); node.type = 'button';
    node.addEventListener('click', event => { event.preventDefault(); void handler(); });
    parent.append(node); dynamic.add(node); return node;
  }
  function controls() {
    const busy = operation !== null || client.busy, ordinary = client.connected && !client.recoveryOnly;
    const pending = client.pending, action = nodes['queue-action'].value;
    nodes['recovery-only'].disabled = busy;
    nodes['original-principal'].disabled = busy || !nodes['recovery-only'].checked;
    nodes['original-principal'].required = nodes['recovery-only'].checked;
    nodes['connection-mode'].textContent = !client.connected ? 'Disconnected. No credential is active.' : client.recoveryOnly
      ? 'RECOVERY ONLY: only original-request outcome lookup and receipt custody are available. Reconnect explicitly for ordinary work.'
      : 'Ordinary connection. Changing the recovery checkbox takes effect only when Connect is submitted.';
    for (const id of ['refresh', 'page-limit', 'show-load', 'show-number', 'queue-action']) nodes[id].disabled = !ordinary || busy;
    nodes['cancel-read'].disabled = operation !== 'read';
    for (const node of dynamic) node.disabled = !ordinary || busy;
    nodes['pr-fields'].hidden = action !== 'enqueue' && !isLanding(action);
    nodes['pr-fields'].disabled = nodes['pr-fields'].hidden || !ordinary || busy;
    nodes['dequeue-fields'].hidden = action !== 'dequeue'; nodes['dequeue-fields'].disabled = action !== 'dequeue' || !ordinary || busy;
    nodes['reorder-fields'].hidden = action !== 'reorder'; nodes['reorder-fields'].disabled = action !== 'reorder' || !ordinary || busy;
    const preparingPrefix = action === 'prepare-prefix';
    nodes['landing-fields'].hidden = !isLanding(action) && !preparingPrefix && action !== 'refresh';
    nodes['landing-fields'].disabled = nodes['landing-fields'].hidden || !ordinary || busy;
    nodes['prefix-fields'].hidden = !preparingPrefix;
    nodes['prefix-fields'].disabled = !preparingPrefix || !ordinary || busy;
    nodes['candidate-fields'].hidden = !isQueueCandidate(action) && !preparingPrefix; nodes['candidate-fields'].disabled = nodes['candidate-fields'].hidden || !ordinary || busy;
    const rebasing = action === 'land-rebase';
    nodes['candidate-rebase-fields'].hidden = !rebasing; nodes['candidate-rebase-fields'].disabled = !rebasing || !ordinary || busy;
    nodes['candidate-merge-fields'].hidden = rebasing; nodes['candidate-merge-fields'].disabled = rebasing || !ordinary || busy;
    nodes['candidate-import-fields'].hidden = !isQueueCandidate(action);
    nodes['candidate-import-fields'].disabled = !isQueueCandidate(action) || !ordinary || busy || Boolean(pending) || !selected?.row;
    nodes['priority-field'].hidden = action !== 'enqueue'; nodes.priority.disabled = action !== 'enqueue';
    nodes['load-pull'].disabled = !ordinary || busy;
    nodes['candidate-prepare'].disabled = !ordinary || busy || Boolean(pending) || (!isQueueCandidate(action) && !preparingPrefix) || !selected?.row;
    nodes['candidate-prepare'].textContent = preparingPrefix ? 'Prepare ordered prefix' : 'Prepare and inspect complete candidate';
    nodes.prepare.hidden = preparingPrefix;
    nodes['prefix-download'].disabled = !ordinary || busy || !prefix?.bundle;
    nodes['prefix-report-download'].disabled = !ordinary || busy || !prefix;
    nodes.prepare.disabled = preparingPrefix || (action === 'refresh' && (!selected?.row?.entries.length || selected.row.active_batch !== null)) || !ordinary || busy || Boolean(pending) || !client.binding || (isQueueCandidate(action) && !client.candidateReady);
    nodes.prepare.textContent = action === 'refresh' ? 'Read target and prepare PR refresh' : isQueueCandidate(action) ? 'Stage this inspected candidate landing — do not send' : 'Prepare exact request — do not send';
    for (const id of ['candidate-bundle-download', 'candidate-inspection-download', 'candidate-review-download']) nodes[id].disabled = !ordinary || busy || !client.candidateReady;
    nodes['pending-section'].hidden = !pending;
    nodes.pending.textContent = pending ? [
      `Queue #${pending.number} · ${pending.action} · ${pending.state}`,
      `Idempotency-Key: ${pending.key}`,
      pending.observedTx ? `Observed transaction: ${pending.observedTx}` : 'No transaction outcome established.',
      client.connected ? JSON.stringify(pending.fields, null, 2) : 'Reconnect to inspect this private prepared request.',
    ].map(displayText).join('\n') : '';
    nodes['receipt-download'].disabled = !pending || busy;
    nodes.confirm.disabled = !ordinary || !pending || busy;
    nodes.send.disabled = !ordinary || !pending || busy || !nodes.confirm.checked;
    nodes.send.textContent = pending?.state === 'staged' ? 'Send prepared request' : 'Retry identical request';
    nodes.recover.disabled = !client.connected || !pending || busy;
    nodes.discard.disabled = !ordinary || !pending || busy || pending.sent || pending.exported || pending.state !== 'staged';
    nodes['receipt-import-file'].disabled = !client.connected || Boolean(pending) || busy;
    nodes['receipt-import-submit'].disabled = !client.connected || Boolean(pending) || busy;
  }
  function clearViews() {
    selected = null; page = null; dynamic.clear();
    for (const id of ['queue-list', 'paging', 'selected', 'snapshot', 'pull-observation']) nodes[id].replaceChildren();
    clearCandidate();
  }
  function clearCandidate() {
    prefix?.bundle?.fill(0); prefix = null;
    nodes['prefix-report'].replaceChildren(); nodes['prefix-section'].hidden = true;
    client.invalidateCandidate(); nodes['candidate-report'].replaceChildren(); nodes['candidate-section'].hidden = true;
  }
  function disconnect() {
    generation += 1; operation = null; client.disconnect(); clearViews();
    download.revoke?.();
    resetDraft(); nodes.token.value = '';
    status('Disconnected. Any unresolved prepared request is retained for recovery.'); controls();
  }
  async function run(kind, work) {
    if (operation !== null && !(kind === 'read' && operation === 'read')) { status('Finish the current operation first.'); return; }
    if (kind === 'read') clearCandidate();
    const current = ++generation; operation = kind; controls();
    const guard = () => { if (current !== generation) throw new Error('Operation superseded.'); };
    try { await work(guard); }
    catch (error) {
      if (current === generation) {
        if (!client.connected) { clearViews(); resetDraft(); }
        status(error.outcomeUnknown ? `Outcome remains unknown: ${error.message} The original request is retained. Look up its outcome or explicitly retry identical bytes.` : error.message);
      }
    } finally {
      if (current === generation) operation = null;
      // A cancelled candidate may clear the client's busy latch only after its
      // read/hash settles. Refresh from current state without clearing a newer
      // operation or replacing its status with the obsolete result.
      controls();
    }
  }
  function drawBinding(result) {
    nodes.snapshot.textContent = displayText(`Repository ${result.binding.repository} · ${result.binding.format}\nIncarnation ${result.binding.incarnation}\nSnapshot ${result.head}`);
  }
  function drawList(result) {
    page = result; nodes['queue-list'].replaceChildren(); nodes.paging.replaceChildren(); drawBinding(result);
    if (!result.reply.queues.length) nodes['queue-list'].append(text('p', 'No queues on this snapshot page.'));
    for (const queue of result.reply.queues) {
      const article = text('article');
      button(article, `Queue #${queue.number} · ${refText(queue, 'target_ref')}`, () => show(queue.number, result.head));
      article.append(text('p', `Version ${queue.version} · ${queue.entries.length} entries · head ${queue.order.length ? `PR #${queue.order[0]}` : '(empty)'}`));
      nodes['queue-list'].append(article);
    }
    if (result.reply.next_after !== null) button(nodes.paging, 'Next queue page', () => loadList({
      after: result.reply.next_after, limit: result.reply.limit, head: result.head,
    }));
    status('Queue page loaded. Continuations retain this exact snapshot.');
  }
  function loadList(options = null) {
    return run('read', async guard => {
      clearViews(); status('Reading queues…');
      const result = await client.list(options ?? { limit: number('page-limit', 1) }); guard(); drawList(result);
    });
  }
  function drawQueue(result) {
    const queue = result.reply.queue;
    selected = { number: result.reply.number, version: result.reply.version, row: queue, head: result.head };
    nodes.selected.replaceChildren(); drawBinding(result);
    nodes['show-number'].value = String(result.reply.number); nodes['queue-number'].value = String(result.reply.number);
    nodes['queue-version'].value = String(result.reply.version); nodes['pull-observation'].replaceChildren();
    nodes['policy-epoch'].value = '';
    if (!queue) {
      nodes['target-ref'].value = ''; nodes['queue-order'].value = '';
      nodes.selected.append(text('p', `Queue #${result.reply.number} was not found at this snapshot. Enqueue with version 0 to propose its creation.`));
      return;
    }
    fillRef('target', queue); nodes['queue-order'].value = queue.order.join('\n');
    nodes.selected.append(text('h2', `Queue #${queue.number} · ${refText(queue, 'target_ref')}`),
      text('p', `Version ${queue.version} · ${queue.entries.length} entries · ${queue.active_batch === null ? 'No active batch' : `Active batch ${queue.active_batch}`}`),
      text('pre', `Target reference bytes: ${queue.target_ref_hex}\nRecorded order: ${queue.order.join(', ') || '(empty)'}`));
    if (!queue.order.length) nodes.selected.append(text('p', 'The queue is empty.'));
    const entries = new Map(queue.entries.map(entry => [entry.pull_request, entry]));
    for (const [index, pull] of queue.order.entries()) {
      const entry = entries.get(pull), article = text('article');
      article.append(text('h3', `${index + 1}. PR #${pull}${index === 0 ? ' · queue head' : ''}`),
        text('pre', `Source: ${refText(entry, 'source_ref')}\nSource bytes: ${entry.source_ref_hex}\nRecorded head: ${entry.head_tip}\nPriority ${entry.priority} · enqueued at queue version ${entry.enqueued_version}\nEnqueued by ${entry.enqueued_by}`));
      button(article, `Prepare removal of PR #${pull}`, () => {
        fillQueue(queue);
        nodes['queue-action'].value = 'dequeue'; nodes['dequeue-number'].value = String(pull); nodes['dequeue-reason'].value = ''; controls();
        status('Choose an explicit removal reason, then prepare the request. Nothing sent.');
      });
      if (index === 0) button(article, `Refresh target for PR #${pull}`, () => {
        fillQueue(queue); nodes['queue-action'].value = 'refresh'; configureAction();
      });
      if (index === 0) button(article, `Prepare fast-forward landing of PR #${pull}`, () => {
        fillQueue(queue);
        nodes['queue-action'].value = 'land'; configureAction();
      });
      if (index === 0) button(article, `Prepare merge candidate for PR #${pull}`, () => {
        fillQueue(queue); nodes['queue-action'].value = 'land-candidate'; configureAction();
      });
      if (index === 0) button(article, `Prepare squash candidate for PR #${pull}`, () => {
        fillQueue(queue); nodes['queue-action'].value = 'land-squash'; configureAction();
      });
      if (index === 0) button(article, `Prepare rebase series for PR #${pull}`, () => {
        fillQueue(queue); nodes['queue-action'].value = 'land-rebase'; configureAction();
      });
      nodes.selected.append(article);
    }
    if (isLanding(nodes['queue-action'].value)) configureAction();
  }
  function show(queue, head = null) {
    return run('read', async guard => {
      clearViews();
      status('Reading one queue snapshot…'); const result = await client.show(queue, head); guard(); drawQueue(result);
      status('Queue loaded. Its recorded head and order do not establish merge permission.');
    });
  }
  function requireSelection() {
    if (!selected?.row || number('queue-number', 1) !== selected.number || number('queue-version', 1) !== selected.version ||
        refHex('target') !== selected.row.target_ref_hex) throw new Error('Load the exact queue and retain its number, version, and target before reordering or landing.');
    return selected;
  }
  function configureAction() {
    clearCandidate();
    nodes['pull-observation'].replaceChildren();
    if (nodes['queue-action'].value === 'refresh') {
      nodes['policy-epoch'].value = '';
      status('Enter the expected policy epoch. Preparation reads the head PR and target branch at the selected snapshot.');
    }
    if (isLanding(nodes['queue-action'].value) && selected?.row) {
      const entry = selected.row.entries.find(entry => entry.pull_request === selected.row.order[0]);
      nodes['pull-number'].value = entry ? String(entry.pull_request) : '';
      nodes['pull-version'].value = ''; nodes['target-tip'].value = ''; nodes['policy-epoch'].value = '';
      if (entry) { fillRef('source', entry); nodes['source-tip'].value = entry.head_tip; }
      status(entry ? 'Exact queue head selected. Load or enter its PR version and target tip, then enter the expected policy epoch.' : 'This queue has no head to land.');
    }
    controls();
  }
  async function loadPull() {
    return run('read', async guard => {
      const action = nodes['queue-action'].value;
      if (action !== 'enqueue' && !isLanding(action)) throw new Error('PR coordinates apply only to enqueue or landing.');
      const selection = isLanding(action) ? requireSelection() : selected && number('queue-number', 1) === selected.number && number('queue-version') === selected.version ? selected : null;
      const pull = number('pull-number', 1);
      if (isLanding(action) && selection.row.order[0] !== pull) throw new Error('Only the selected queue head can be landed.');
      const selectionInput = () => JSON.stringify(['queue-action', 'queue-number', 'queue-version', 'target-kind', 'target-ref', 'pull-number'].map(id => nodes[id].value));
      const originalInput = selectionInput();
      const result = await client.pull(pull, selection?.head ?? null); guard();
      if (selectionInput() !== originalInput) throw new Error('Queue or PR selection changed during the read. Load its coordinates again explicitly.');
      const row = result.reply.pull_request;
      if (!row || row.state !== 'open' || !row.data) throw new Error('An open PR with recorded coordinates is required.');
      if (selection?.row && row.data.target_ref_hex !== selection.row.target_ref_hex) throw new Error('The PR targets a different branch than this queue.');
      if (isLanding(action)) {
        const entry = selection.row.entries.find(entry => entry.pull_request === pull);
        if (entry.source_ref_hex !== row.data.source_ref_hex || oid(entry.head_tip, result.binding.format) !== oid(row.data.source_tip, result.binding.format)) {
          throw new Error('The PR coordinates differ from the queued head. Reload and explicitly update queue membership.');
        }
      }
      nodes['pull-version'].value = String(row.version); fillRef('source', row.data); fillRef('target', row.data);
      nodes['source-tip'].value = row.data.source_tip; nodes['target-tip'].value = row.data.target_tip;
      nodes['pull-observation'].textContent = displayText(`PR #${row.number} · version ${row.version} · ${row.data.title}\nRecorded at snapshot ${result.head}. Later edits to these form fields are manual input.`);
      status('Exact PR coordinates loaded. No queue change or landing was prepared or sent.');
    });
  }
  function stageFields(action) {
    const fields = { expected_version: number('queue-version', action === 'enqueue' ? 0 : 1), ...reference('target') };
    if (action === 'enqueue' || isLanding(action)) {
      Object.assign(fields, { pull_request: number('pull-number', 1), expected_pull_request_version: number('pull-version', 1),
        ...reference('source'), expected_source_tip: nodes['source-tip'].value, expected_target_tip: nodes['target-tip'].value });
      if (action === 'enqueue') fields.priority = integer(number('priority'), 'priority', 0, 0xffffffff);
      else {
        const selection = requireSelection(), entry = selection.row.entries.find(entry => entry.pull_request === selection.row.order[0]);
        if (!entry || fields.pull_request !== entry.pull_request || refHex('source') !== entry.source_ref_hex ||
            oid(fields.expected_source_tip, client.binding.format) !== oid(entry.head_tip, client.binding.format)) throw new Error('Landing must retain the selected queue head, source reference, and source commit.');
        fields.expected_policy_epoch = number('policy-epoch', 1);
      }
    } else if (action === 'dequeue') {
      fields.pull_request = number('dequeue-number', 1); fields.reason = nodes['dequeue-reason'].value;
      if (!fields.reason) throw new Error('Choose an explicit dequeue reason.');
    } else if (action === 'reorder') {
      const selection = requireSelection();
      fields.entry = nodes['queue-order'].value === '' ? [] : nodes['queue-order'].value.split('\n').map(value => decimal(value, 'queue order PR', 1));
      if (fields.entry.length !== selection.row.order.length || new Set(fields.entry).size !== fields.entry.length ||
          fields.entry.some(number => !selection.row.order.includes(number))) throw new Error('The order must include every selected queue member exactly once.');
    } else throw new Error('Choose a supported queue action.');
    return fields;
  }
  function nativeBytes(encoded) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(unhex(encoded)); }
    catch { return `Native bytes (hex): ${encoded}`; }
  }
  function drawCandidate(result) {
    const target = nodes['candidate-report']; target.replaceChildren(); nodes['candidate-section'].hidden = false;
    drawBinding(result);
    if (result.metadata) {
      target.append(text('p', 'Merge profile: ' + (result.metadata.merge_profile ?? result.metadata.profile)));
    }
    if (result.metadata?.recursive_base) {
      const receipt = result.metadata.recursive_base;
      target.append(text('h3', 'Recursive merge preparation'),
        text('pre', `Real best bases (${receipt.bases.length}):\n${receipt.bases.join('\n')}\nEffective base tree: ${receipt.tree}`));
    }
    if (!result.candidate) {
      const stopped = result.metadata, rebasing = stopped.method === 'rebase';
      target.append(text('h3', stopped.conflicts.some(c => c.attribute_message) ? 'Automatic preparation stopped'
        : stopped.state === 'conflicted' ? 'Conflicts stop candidate preparation'
        : stopped.state === 'became_empty' ? 'Rebase stopped at an empty commit' : 'Already up to date — no candidate'));
      if (rebasing) {
        target.append(text('pre', `Stopped source commit: ${stopped.stopped_commit}\nUpstream boundary: ${stopped.merge_base}\nEmpty policy: ${stopped.empty_policy}`),
          text('p', `${stopped.step_count} provisional steps completed. No complete series or publishable bundle exists.`));
        for (const step of stopped.steps) target.append(text('pre', `${step.kind}: ${step.original} → ${step.rewritten}\nTree: ${step.tree}`));
      }
      for (const conflict of result.metadata.conflicts) target.append(text('pre',
        `${conflict.attribute_message ?? (conflict.kind + ': ' + nativeBytes(conflict.path_hex))}\nPath bytes: ${conflict.path_hex}\n${JSON.stringify({ base: conflict.base, ours: conflict.ours, theirs: conflict.theirs }, null, 2)}`));
      status(stopped.state === 'became_empty'
        ? 'Rebase stopped without a complete candidate. Choose an explicit empty-commit policy and prepare again; no transaction or publication occurred.'
        : rebasing ? 'Rebase stopped without a complete candidate. Resolve it on the Pull requests page and import the completed artifact for this exact subject, or update the source and reload the queue.'
        : 'Preparation stopped without a candidate, transaction or publication. Resolve source changes explicitly, then reload the queue and PR coordinates.');
      return;
    }
    const candidate = result.candidate, report = candidate.inspection;
    if (candidate.method === 'rebase') {
      target.append(text('h3', `Queue #${candidate.number} · PR #${candidate.pull_request} · inspected rebase series (${report.commit_count} commits)`),
        text('pre', `Candidate ${candidate.fields.expected_commit}\nUpstream boundary ${candidate.fields.merge_base}\nQueue version ${candidate.fields.expected_version} · PR version ${candidate.fields.expected_pull_request_version} · policy epoch ${candidate.fields.expected_policy_epoch}\nSource reference bytes: ${candidate.fields.source_ref_hex}\nSource tip: ${candidate.fields.expected_source_tip}\nTarget reference bytes: ${candidate.fields.target_ref_hex}\nTarget tip: ${candidate.fields.expected_target_tip}\nBundle ${candidate.bundle_bytes} bytes · SHA-256 ${candidate.sha256}\nQueue snapshot ${candidate.queue_snapshot}\n${result.metadata ? `PR preparation snapshot ${result.head}` : 'Imported artifact; no preparation receipt was supplied.'}\nInspection snapshot ${report.snapshot_token}`),
        text('p', 'Every rewritten commit and intermediate change is inspected in order, including temporary paths absent from the final tree. Native inspection verifies this exact linear series; it does not claim replay equivalence or authorize landing.'));
      if (result.metadata) {
        target.append(text('p', `Empty-commit policy: ${result.metadata.empty_policy}. ${result.metadata.step_count} source steps.`));
        for (const step of result.metadata.steps) target.append(text('pre', `${step.kind}: ${step.original} → ${step.rewritten}`));
      }
      let remaining = 512 * 1024, clipped = false;
      for (const [index, step] of report.commits.entries()) {
        const article = text('article');
        article.append(text('h3', `Commit ${index + 1} of ${report.commit_count}: ${step.commit}`),
          text('pre', `Parent: ${step.parent}\nTree: ${step.tree}`),
          text('p', 'Author, committer and message from the verified native commit bytes:'));
        const count = Math.min(step.commit_hex.length / 2, remaining); remaining -= count;
        article.append(text('pre', nativeBytes(step.commit_hex.slice(0, count * 2))));
        if (count * 2 !== step.commit_hex.length) {
          clipped = true; article.append(text('p', 'Commit text preview clipped. Download the complete inspection for its exact author and message bytes.'));
        }
        drawComparison(article, step.comparison); target.append(article);
      }
      target.append(text('h3', 'Original source compared with the final rebased candidate'));
      drawComparison(target, report.source_comparison);
      if (clipped) target.append(text('p', 'DISPLAY CLIPPED: commit text previews share a 512 KiB limit. Every commit, parent and changed path remains identified; the complete inspection download retains all native bytes.'));
      status('Complete queue-head rebase series inspected. Save it for independent review, then stage and explicitly send the exact landing. The source branch is preserved.');
      return;
    }
    target.append(text('h3', `Queue #${candidate.number} · PR #${candidate.pull_request} · inspected ${candidate.method === 'squash' ? 'squash' : 'merge'} commit`),
      text('pre', `Candidate ${candidate.fields.expected_commit}\nMerge base ${candidate.fields.merge_base}\nOrdered parents: ${report.parents.join(', ')}\nBundle ${candidate.bundle_bytes} bytes · SHA-256 ${candidate.sha256}\nQueue snapshot ${candidate.queue_snapshot}\n${result.metadata ? `Preparation snapshot ${result.head}` : 'Imported artifact; no preparation receipt was supplied.'}\nInspection snapshot ${report.snapshot_token}`),
      text('p', 'Every changed path from the complete native inspection appears below. The candidate remains read-only until you stage and explicitly send its landing.'),
      text('pre', nativeBytes(report.candidate_commit_body_hex)));
    drawComparison(target, report.comparison);
    status('Queue-head candidate prepared and completely inspected. Save it for independent review if required, then stage the exact landing. No branch has moved.');
  }
  function drawComparison(target, comparison) {
    if (!comparison.entries.length) target.append(text('p', 'No changed paths in this comparison. The exact commit identities and parent chain remain explicit.'));
    for (const entry of comparison.entries) {
      const article = text('article'), content = entry.content;
      article.append(text('h3', `${entry.kind}: ${nativeBytes(entry.path_hex)}`),
        text('pre', `Path bytes: ${entry.path_hex}\nBefore: ${JSON.stringify(entry.before)}\nAfter: ${JSON.stringify(entry.after)}`));
      if (content.type === 'text') {
        article.append(text('p', `${content.algorithm}: +${content.additions} / −${content.deletions}; ${content.hunks.length} complete hunks.`));
        const hunks = content.hunks.map((hunk, index) => `Hunk ${index + 1}\nBefore lines ${hunk.old.line_start} +${hunk.old.line_count}; bytes ${hunk.old.byte_start}..${hunk.old.byte_end}\n${nativeBytes(hunk.before_hex)}\nAfter lines ${hunk.new.line_start} +${hunk.new.line_count}; bytes ${hunk.new.byte_start}..${hunk.new.byte_end}\n${nativeBytes(hunk.after_hex)}`);
        article.append(text('pre', hunks.join('\n\n')));
      } else if (content.type === 'binary') article.append(text('p', `Binary content: ${content.before_bytes} → ${content.after_bytes} bytes. Object bodies are excluded from the native report.`));
      else article.append(text('p', `${content.type}: exact object identities and modes are shown; no text body was read.`));
      target.append(article);
    }
  }
  function terminal(result, action) {
    if (!result.terminal) { status(`Outcome remains unknown (${result.state}). Keep the exact original request for recovery or an identical retry.`); return; }
    clearViews(); nodes['queue-version'].value = ''; nodes.confirm.checked = false;
    status(`Canonical ${result.outcome} · ${action} · transaction ${result.tx}${result.refusal ? ` · ${result.refusal}` : ''}. ` +
      (result.outcome === 'committed' && isLanding(action) ? 'The original queue-head landing committed its target update and PR merge together. '
        : action === 'refresh' ? (result.outcome === 'committed' ? 'The head PR now records the new target. Reload before collecting evidence for its new version. ' : 'The target refresh was refused. ')
        : isLanding(action) ? 'This landing was refused. ' : 'Queue management does not land a PR. ') +
      'Reload to observe current state. Delivery acknowledgement is not implied.');
  }
  function on(id, event, handler) {
    nodes[id].addEventListener(event, event => { event.preventDefault(); void handler(); });
  }
  on('connection', 'submit', async () => {
    const token = nodes.token.value, recoveryOnly = nodes['recovery-only'].checked, originalPrincipal = nodes['original-principal'].value;
    disconnect();
    await run('connect', async guard => {
      await client.connect(token, recoveryOnly ? { recoveryOnly, originalPrincipal } : {}); guard();
      if (client.recoveryOnly) { status('Recovery-only connection established. Restore the original receipt and look up its outcome; no ordinary reads or sends are available.'); return; }
      const result = await client.list({ limit: number('page-limit', 1) }); guard(); drawList(result);
    });
  });
  on('disconnect', 'click', disconnect);
  nodes['recovery-only'].addEventListener('change', controls);
  on('list-form', 'submit', () => loadList());
  on('show-form', 'submit', () => run('read', async guard => {
    clearViews();
    const result = await client.show(number('show-number', 1)); guard(); drawQueue(result); status('Queue loaded at the displayed snapshot.');
  }));
  on('cancel-read', 'click', () => {
    if (operation !== 'read') return;
    generation += 1; operation = null; client.cancelReads(); status('Read cancelled. Prepared request custody is unchanged.'); controls();
  });
  on('queue-action', 'change', configureAction);
  for (const id of [...DRAFTS, ...CHOICES]) {
    for (const event of ['input', 'change']) nodes[id].addEventListener(event, () => { clearCandidate(); controls(); });
  }
  on('load-pull', 'click', loadPull);
  on('candidate-prepare', 'click', () => run('read', async guard => {
    const action = nodes['queue-action'].value;
    const draft = () => JSON.stringify([...DRAFTS, 'queue-action', ...CHOICES].map(id => nodes[id].value));
    const original = draft(), metadata = action === 'land-rebase'
      ? { method: 'rebase', upstream: nodes['candidate-upstream'].value, committer: nodes['candidate-committer'].value,
        timestamp: number('candidate-timestamp'), empty: nodes['candidate-empty'].value,
        merge_profile: nodes['candidate-rebase-profile'].value }
      : { author: nodes['candidate-author'].value, committer: nodes['candidate-committer'].value,
        timestamp: number('candidate-timestamp', 1), profile: nodes['candidate-profile'].value, method: candidateMethod(action),
        [nodes['candidate-message-kind'].value === 'hex' ? 'message_hex' : 'message']: nodes['candidate-message'].value };
    if (action === 'prepare-prefix') {
      const selection = requireSelection(), count = number('prefix-count', 1);
      status('Reading the selected PRs and preparing their ordered merges…');
      const result = await client.preparePrefix(selection.number, selection.version, selection.head, count, number('policy-epoch', 1), metadata);
      guard();
      if (draft() !== original) throw new Error('Queue prefix draft changed during preparation.');
      prefix = result; drawBinding(result);
      const report = nodes['prefix-report'], { projected_steps: steps, original_subjects: subjects, stop } = result.metadata;
      report.append(text('p', 'Merge profile: ' + result.metadata.profile));
      for (const [index, step] of steps.entries()) report.append(text('pre',
        `PR #${subjects[index].pull_request} · ${step.commit}\nParents: ${step.projected_target_tip}, ${step.source_tip}\nTree: ${step.tree}`));
      if (stop) {
        report.append(text('h3', `Stopped at PR #${stop.pull_request}: ${stop.conflicts.some(c => c.attribute_message) ? 'check attribute rules' : stop.reason}`));
        for (const conflict of stop.conflicts) report.append(text('pre', conflict.attribute_message ?? `${conflict.kind}: ${nativeBytes(conflict.path_hex)}`));
      } else report.append(text('p', `Bundle ${result.metadata.bundle.bytes} bytes · SHA-256 ${result.metadata.bundle.sha256}`));
      nodes['prefix-section'].hidden = false;
      status(stop ? 'Prefix stopped. Download the report for the completed steps and stop details.' : 'Queue prefix prepared. The bundle is available for local testing.');
      return;
    }
    if (!isQueueCandidate(action)) throw new Error('Choose queue-head merge, squash or rebase candidate preparation explicitly.');
    const fields = stageFields(action);
    status(`Constructing the selected queue-head ${candidateMethod(action)}, then inspecting its complete native bundle…`);
    const result = await client.prepareCandidate(number('queue-number', 1), fields, metadata); guard();
    if (draft() !== original) { clearCandidate(); throw new Error('Draft changed during preparation. Prepare and inspect the new coordinates explicitly.'); }
    drawCandidate(result);
  }));
  on('candidate-import', 'submit', () => run('read', async guard => {
    const action = nodes['queue-action'].value;
    if (!isQueueCandidate(action)) throw new Error('Select the exact queue-head landing method before importing a candidate.');
    const fields = stageFields(action), queue = number('queue-number', 1);
    const draft = () => JSON.stringify([...DRAFTS, 'queue-action', ...CHOICES].map(id => nodes[id].value)), original = draft();
    const serialized = await fileText(nodes['candidate-import-file'], 'candidate artifact'); guard();
    if (draft() !== original) throw new Error('Queue selection changed while reading the candidate file. Import again explicitly.');
    status('Checking the imported subject and complete native candidate bundle…');
    const result = await client.importCandidate(queue, fields, serialized, candidateMethod(action)); guard();
    if (draft() !== original) { clearCandidate(); throw new Error('Queue selection changed during inspection. Import again explicitly.'); }
    drawCandidate(result);
  }));
  on('prefix-download', 'click', () => run('export', async () => {
    if (!prefix?.bundle) throw new Error('Prepare a complete queue prefix first.');
    download('frankengit-queue-prefix.bundle', prefix.bundle.slice(), 'application/x-git-bundle');
  }));
  on('prefix-report-download', 'click', () => run('export', async () => {
    if (!prefix) throw new Error('Prepare the queue prefix first.');
    download('frankengit-queue-prefix.json', JSON.stringify(prefix.metadata, null, 2));
  }));
  on('queue-change', 'submit', () => run(nodes['queue-action'].value === 'refresh' ? 'read' : 'stage', async guard => {
    const action = nodes['queue-action'].value;
    if (action === 'refresh') {
      const selection = requireSelection();
      await client.stageHeadRefresh(selection.number, selection.version, selection.head, number('policy-epoch', 1));
      guard(); nodes.confirm.checked = false;
      status('PR target refresh prepared. Review the recorded and live target commits and save the private receipt before sending.');
      return;
    }
    const fields = stageFields(action);
    if (isQueueCandidate(action)) await client.stageCandidate(number('queue-number', 1), fields, candidateMethod(action));
    else await client.stage(number('queue-number', 1), action, fields);
    guard(); nodes.confirm.checked = false;
    status(isLanding(action) ? 'Exact queue-head landing prepared. Save and review the receipt, then send explicitly. No branch has moved.'
      : 'Exact queue change prepared locally. Save and review the receipt, then send explicitly. Nothing sent.');
  }));
  on('candidate-bundle-download', 'click', () => run('export', async () => {
    download('frankengit-queue-candidate.bundle', client.exportCandidateBundle(), 'application/x-git-bundle');
    status('Exact inspected candidate bundle saved. Preserve its complete inspection and original queue guards.');
  }));
  on('candidate-inspection-download', 'click', () => run('export', async () => {
    const candidate = client.candidate; if (!candidate) throw new Error('Prepare and inspect a candidate first.');
    download('frankengit-queue-candidate-inspection.json', JSON.stringify({ queue: candidate.number, queue_snapshot: candidate.queue_snapshot,
      method: candidate.method, landing_guards: candidate.fields, preparation: candidate.metadata, inspection: candidate.inspection }, null, 2));
    status('Complete inspection and original queue landing guards saved, with the preparation receipt when available. Binary object bodies remain excluded from the report.');
  }));
  on('candidate-review-download', 'click', () => run('export', async () => {
    download('frankengit-queue-review-candidate.json', client.exportReviewCandidate());
    status('Exact candidate exported for independent native reinspection and review on the Pull requests page. This records no vote.');
  }));
  nodes.confirm.addEventListener('change', controls);
  on('send', 'click', () => run('send', async guard => {
    if (!nodes.confirm.checked) throw new Error('Explicitly confirm the exact prepared request before sending.');
    nodes.confirm.checked = false; const action = client.pending?.action;
    const result = await client.send(); guard(); terminal(result, action);
  }));
  on('recover', 'click', () => run('recover', async guard => {
    const action = client.pending?.action, result = await client.recover(); guard(); terminal(result, action);
  }));
  on('discard', 'click', () => run('discard', async () => {
    client.discardUnsent(); nodes.confirm.checked = false; status('Never-exported, never-dispatched preparation discarded.');
  }));
  on('receipt-download', 'click', () => run('export', async () => {
    download('frankengit-queue-recovery.json', client.exportReceipt());
    status('Private recovery receipt saved without a token. Preserve its original request and key until the canonical outcome is known.');
  }));
  on('receipt-import', 'submit', () => run('import', async guard => {
    const serialized = await fileText(nodes['receipt-import-file']); guard();
    await client.restoreReceipt(serialized); guard(); nodes.confirm.checked = false;
    status(client.recoveryOnly ? 'Original queue request restored, not sent. This recovery-only connection permits outcome lookup; reconnect with the original credential before an identical retry.'
      : 'Original queue request restored, not sent. Look up its canonical outcome or explicitly retry with the original credential.');
  }));
  doc.defaultView.addEventListener('pagehide', disconnect);
  doc.defaultView.addEventListener('beforeunload', event => {
    if (client.pending) { event.preventDefault(); event.returnValue = ''; }
  });
  controls();
  return { client, disconnect, show, loadList, get selected() { return selected && structuredClone(selected); }, get page() { return page && structuredClone(page); } };
}
if (typeof document !== 'undefined') mountQueues(document);
