// A separate administrator connection: review selection never borrows a vote token.
import { ProtectionClient, PROTECTION_RECEIPT_LIMIT } from './pulls-actions.mjs';
import { fail } from './pulls-core.mjs';

const visible = value => String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,
  character => `\\u{${character.codePointAt(0).toString(16)}}`);
function describeReview(row) {
  const s = row.subject;
  return `Reviewer: ${row.reviewer}\nReview version: ${row.version}\nDecision: ${row.decision}; freshness: ${row.freshness}\n` +
    `Old PR version: ${s.pull_request_version}; old policy epoch: ${s.policy_epoch}\n` +
    `Source: ${s.source_ref ?? '(byte-only reference)'}\nSource reference bytes: ${s.source_ref_hex}\nSource commit: ${s.source_tip}\n` +
    `Target: ${s.target_ref ?? '(byte-only reference)'}\nTarget reference bytes: ${s.target_ref_hex}\nTarget commit: ${s.target_tip}\n` +
    (row.candidate ? `Candidate: ${row.candidate.candidate_commit}\nMerge base: ${row.candidate.merge_base}\n` : 'Source-only review; no candidate binding.\n') +
    `Original reason:\n${row.reason}`;
}
export function mountReviewDismissal(doc, { href = doc.defaultView.location.href, fetchImpl = globalThis.fetch,
  cryptoImpl = globalThis.crypto, downloadImpl = null } = {}) {
  const parent = doc.getElementById('pr-collaboration');
  if (!parent || doc.getElementById('dismissal-panel')) fail('Review dismissal needs one PR shell.');
  const client = new ProtectionClient({ href, fetchImpl, cryptoImpl, dismissalOnly: true });
  const nodes = {}, rowButtons = [];
  const add = (parent, tag, text = '') => { const node = doc.createElement(tag); node.textContent = visible(text); parent.append(node); return node; };
  const named = (parent, tag, name, label = '') => { const node = add(parent, tag, label); node.id = `dismissal-${name}`; nodes[name] = node; return node; };
  const field = (parent, name, label, tag = 'input') => {
    const input = named(add(parent, 'label', label), tag, name); input.autocomplete = 'off'; input.spellcheck = false;
    if (tag === 'input') input.type = 'text'; return input;
  };
  const button = (parent, name, label) => { const node = named(parent, 'button', name, label); node.type = 'button'; return node; };
  const panel = named(parent, 'details', 'panel'); add(panel, 'summary', 'Dismiss a review — administrator');
  add(panel, 'p', 'Select an existing approval or change request to dismiss. The original reviewer, version, branches and candidate stay fixed. Dismissal removes approval credit and changes no Git references.');
  add(panel, 'p', 'Use an independent bearer token with protection-read, reviews-read and protection-write. Add outcomes-read to reconcile a lost response. The deployment must enable PR and protection administration APIs; the node rechecks current administrator authority.');
  const connection = named(panel, 'form', 'connection'); connection.autocomplete = 'off';
  const token = field(connection, 'token', 'Administrator bearer token'); token.type = 'password'; token.maxLength = 64;
  const person = field(connection, 'principal', 'Intended administrator principal ID'); person.maxLength = 32;
  const recoveryOnly = field(connection, 'recovery-only', 'Recover an original request with a rotated credential'); recoveryOnly.type = 'checkbox';
  button(connection, 'connect', 'Connect administrator credential').type = 'submit';
  button(panel, 'disconnect', 'Disconnect and clear private views');
  const statusNode = named(panel, 'p', 'status'); statusNode.setAttribute('role', 'status'); statusNode.setAttribute('aria-live', 'polite');
  button(panel, 'load', 'Load current administrator policy'); named(panel, 'pre', 'snapshot');
  const selection = named(panel, 'form', 'selection');
  const number = field(selection, 'number', 'Pull request number'); number.inputMode = 'numeric'; number.maxLength = 20; number.required = true;
  button(selection, 'reviews-load', 'Load reviews at this policy snapshot').type = 'submit';
  named(panel, 'div', 'reviews'); button(panel, 'next', 'Next review page at this snapshot'); named(panel, 'pre', 'selected');
  const draft = named(panel, 'form', 'draft');
  const reason = field(draft, 'reason', 'Reason for dismissing this review', 'textarea'); reason.rows = 4; reason.maxLength = 16 * 1024; reason.required = true;
  button(draft, 'prepare', 'Prepare dismissal preview').type = 'submit';
  named(panel, 'pre', 'pending');
  const confirm = field(panel, 'confirm', 'I reviewed this saved dismissal and authorize sending or retrying these exact bytes'); confirm.type = 'checkbox';
  button(panel, 'send', 'Send/Retry saved dismissal'); button(panel, 'recover', 'Look up original outcome');
  button(panel, 'export', 'Download dismissal recovery receipt'); button(panel, 'discard', 'Discard never-sent, never-exported draft');
  const importing = named(panel, 'form', 'import');
  const file = field(importing, 'file', 'Original dismissal recovery receipt'); file.type = 'file'; file.accept = 'application/json';
  button(importing, 'restore', 'Import original receipt without sending').type = 'submit';
  add(panel, 'p', 'The receipt contains private review and policy data, but no bearer token. Retain it after an interrupted request. A disconnect or missing outcome does not prove non-commit.');
  const download = downloadImpl ?? ((name, text) => {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const anchor = doc.createElement('a'); anchor.href = url; anchor.download = name;
    try { anchor.click(); } finally { URL.revokeObjectURL(url); }
  });
  let operation = false, generation = 0, connectedPrincipal = null, selected = null;
  const status = value => { statusNode.textContent = visible(value); };
  function clearSelection() { selected = null; nodes.selected.textContent = ''; reason.value = ''; confirm.checked = false; }
  function clearViews() {
    clearSelection(); nodes.reviews.replaceChildren(); rowButtons.length = 0; nodes.snapshot.textContent = ''; number.value = ''; file.value = '';
  }
  function pendingView(pending) {
    nodes.pending.textContent = pending ? visible(`SAVED DISMISSAL — later edits cannot change this request\n` +
      `PR #${pending.intent.number}; administrator: ${pending.intent.principal}\n` +
      `Origin: ${pending.intent.origin}\nRoute: ${pending.intent.route}\n` +
      `Tenant: ${pending.intent.source.scope.tenant}\nRepository: ${pending.intent.source.scope.repository}\nIncarnation: ${pending.intent.source.scope.incarnation}\n` +
      `Current authorization policy epoch: ${pending.intent.expectedPolicyEpoch}\nPolicy snapshot: ${pending.intent.source.head}\n` +
      `${describeReview(pending.intent.review)}\nDismissal reason:\n${pending.intent.reason}\n` +
      `Original key: ${pending.intent.key}\nDispatch attempted: ${pending.sent}; receipt exported: ${pending.exported}`)
      : 'No prepared dismissal.';
  }
  function controls() {
    const pending = client.pending, busy = operation || client.busy, ordinary = client.connected && !client.recoveryOnly;
    const admin = ordinary && Boolean(client.observed?.policy?.administrators.includes(connectedPrincipal));
    const editable = admin && !pending && !busy;
    for (const input of [token, person, recoveryOnly, nodes.connect]) input.disabled = busy;
    nodes.load.disabled = !ordinary || Boolean(pending) || busy;
    number.disabled = nodes['reviews-load'].disabled = !editable;
    nodes.next.disabled = !editable || !client.reviewPage?.nextAfter;
    for (const control of rowButtons) control.button.disabled = !editable || !control.active;
    reason.disabled = !editable || !selected; nodes.prepare.disabled = !editable || !selected || !reason.value.length;
    confirm.disabled = !ordinary || !pending || busy; if (!ordinary || !pending) confirm.checked = false;
    nodes.send.disabled = !ordinary || !pending || busy || !confirm.checked;
    nodes.recover.disabled = !client.connected || !pending || busy;
    nodes.export.disabled = !pending || busy;
    nodes.discard.disabled = !ordinary || !pending || busy || pending.sent || pending.exported;
    file.disabled = nodes.restore.disabled = !client.connected || Boolean(pending) || busy;
    pendingView(pending);
  }
  async function run(work) {
    if (operation || client.busy) { status('An administrator operation is still settling. The saved dismissal remains unchanged.'); return; }
    const id = ++generation; operation = true; controls();
    const guard = () => { if (id !== generation) fail('Dismissal view superseded.'); };
    try { await work(guard); }
    catch (error) {
      if (id === generation) {
        if (!client.connected) clearViews();
        status(`${error.message || 'Dismissal unavailable.'}${error.outcomeUnknown || client.pending?.sent
          ? ' Outcome remains unknown. Retain the original receipt and key.' : ''}`);
      }
    } finally { if (id === generation) operation = false; controls(); }
  }
  function disconnect() {
    generation++; operation = false; client.disconnect(); connectedPrincipal = null; token.value = ''; person.value = '';
    clearViews(); controls(); status(client.pending ? 'Disconnected. The original dismissal remains available for receipt export; no rollback is inferred.'
      : 'Disconnected. Administrator credential and private views cleared.');
  }
  function settle(result) {
    confirm.checked = false;
    if (result.terminal) {
      clearViews(); status(`Canonical ${result.outcome}: transaction ${result.tx}, sequence ${result.sequence}. ` +
        (result.rcr ? `Record ${result.rcr}. ` : `Refusal ${result.refusal}. `) +
        'Reload policy and reviews explicitly before another dismissal. External delivery acknowledgement is not established.');
    } else status(`Outcome unknown (${result.state}). No dismissal was reexecuted; retain the original request and key.`);
  }
  function renderReviews(page) {
    nodes.reviews.replaceChildren(); rowButtons.length = 0;
    add(nodes.reviews, 'p', `PR #${page.number}; current PR version ${page.pullRequestVersion}; snapshot ${page.head}.`);
    if (!page.reviews.length) add(nodes.reviews, 'p', 'No reviews on this page. No review version is inferred.');
    for (const row of page.reviews) {
      const section = add(nodes.reviews, 'section'); add(section, 'h4', `${row.reviewer} · version ${row.version} · ${row.decision}`);
      add(section, 'pre', describeReview(row));
      if (row.decision === 'dismiss') add(section, 'p', `Already dismissed by ${row.actor} at policy epoch ${row.dismissal_policy_epoch}.`);
      const choose = add(section, 'button', 'Choose this review'); choose.type = 'button';
      const active = ['approve', 'request-changes'].includes(row.decision) && row.version !== '18446744073709551615';
      rowButtons.push({ button: choose, active });
      choose.addEventListener('click', event => {
        event.preventDefault();
        const currentPage = client.reviewPage;
        if (operation || client.busy || client.pending || !client.connected || client.recoveryOnly || !active ||
            currentPage?.head !== page.head || currentPage.number !== page.number || currentPage.after !== page.after ||
            !currentPage.reviews.some(current => current.reviewer === row.reviewer && current.version === row.version)) return;
        selected = structuredClone(row); reason.value = ''; confirm.checked = false;
        nodes.selected.textContent = visible(`SELECTED REVIEW\n${describeReview(selected)}\n` +
          `Dismissal uses observed current policy epoch ${client.observed.epoch}.`);
        status('Review selected. Enter the dismissal reason and prepare a preview.'); controls();
      });
    }
  }
  const on = (name, event, handler) => nodes[name].addEventListener(event, ev => { ev.preventDefault(); return handler(); });
  on('connection', 'submit', () => {
    const credential = token.value, intended = person.value, recovering = recoveryOnly.checked; token.value = '';
    return run(async guard => {
      clearViews(); connectedPrincipal = null; await client.connect(credential, intended, { recoveryOnly: recovering }); guard();
      connectedPrincipal = intended; status(recovering ? 'Connected for original-outcome recovery only. Import the retained receipt; no review or policy is loaded.'
        : 'Connected locally. Load current administrator policy to begin; the server independently authenticates the selected principal.');
    });
  });
  on('disconnect', 'click', disconnect);
  on('load', 'click', () => run(async guard => {
    if (client.pending) fail('Resolve the saved dismissal before loading another snapshot.');
    clearViews(); const source = await client.load(); guard();
    nodes.snapshot.textContent = visible(`Policy snapshot: ${source.head}\nPolicy version: ${source.version}\n` +
      `Current authorization epoch: ${source.epoch}\nAdministrators:\n${source.policy?.administrators.join('\n') ?? '(no policy installed)'}`);
    status(!source.policy ? 'No policy is installed. Administrator dismissal is unavailable until trusted-local policy installation.'
      : !source.policy.administrators.includes(connectedPrincipal) ? 'The selected principal is not an administrator in this observed policy.'
      : 'Administrator membership observed. Enter a PR number to load its reviews at this exact snapshot.');
  }));
  const loadReviews = after => run(async guard => {
    if (client.pending) fail('Resolve the saved dismissal before loading another review page.');
    const wanted = after === null ? number.value : client.reviewPage?.number;
    clearSelection(); nodes.reviews.replaceChildren(); rowButtons.length = 0;
    const page = await client.loadReviews(wanted, { after }); guard(); renderReviews(page);
    status('Reviews loaded at the administrator policy snapshot. Choose an active decision explicitly.');
  });
  on('selection', 'submit', () => loadReviews(null));
  on('next', 'click', () => {
    const next = client.reviewPage?.nextAfter;
    if (next !== null && next !== undefined) return loadReviews(next);
  });
  on('reason', 'input', () => { confirm.checked = false; controls(); });
  on('draft', 'submit', () => run(async guard => {
    if (!selected || !client.observed) fail('Choose a review from the pinned page first.');
    const row = structuredClone(selected), epoch = client.observed.epoch, explanation = reason.value;
    await client.stageDismissal(row.reviewer, row.version, epoch, explanation); guard(); confirm.checked = false;
    status('Exact dismissal prepared locally. Review the saved preview, save its receipt, then confirm Send/Retry.');
  }));
  on('confirm', 'change', controls);
  on('send', 'click', () => run(async guard => {
    if (!confirm.checked || !client.connected || client.recoveryOnly || !client.pending) fail('Confirm the saved dismissal with an ordinary administrator connection.');
    confirm.checked = false; const result = await client.send(); guard(); settle(result);
  }));
  on('recover', 'click', () => run(async guard => { const result = await client.recover(); guard(); settle(result); }));
  on('discard', 'click', () => run(async () => { client.discardUnsent(); confirm.checked = false; status('Never-sent, never-exported draft discarded.'); }));
  on('export', 'click', () => run(async () => {
    download('frankengit-review-dismissal-recovery.json', client.exportReceipt()); status('Original dismissal receipt downloaded without a bearer token.');
  }));
  on('import', 'submit', () => run(async guard => {
    const selectedFile = file.files?.[0];
    if (!selectedFile || file.files.length !== 1 || selectedFile.size > PROTECTION_RECEIPT_LIMIT) fail('Choose one dismissal receipt no larger than 2 MiB.');
    const bytes = new Uint8Array(await selectedFile.arrayBuffer()); guard();
    if (bytes.length > PROTECTION_RECEIPT_LIMIT || bytes.length !== selectedFile.size) fail('Invalid dismissal receipt size.');
    await client.restoreReceipt(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)); guard(); clearViews();
    status(client.recoveryOnly ? 'Original dismissal restored for outcome lookup only. Nothing was resent.'
      : 'Original dismissal restored. Confirm to retry its exact bytes or look up its outcome.');
  }));
  doc.defaultView.addEventListener('beforeunload', event => {
    if (client.pending || client.busy || operation) { event.preventDefault(); event.returnValue = ''; }
  });
  doc.defaultView.addEventListener('pagehide', disconnect);
  status('Connect independently to dismiss a review. No policy, review or mutation runs automatically.'); controls();
  return { client, disconnect };
}
