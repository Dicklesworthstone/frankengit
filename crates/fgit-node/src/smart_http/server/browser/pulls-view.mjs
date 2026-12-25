// Human PR workflow over the native client. Every source string is inert data;
// preparing, inspecting and displaying approvals never submits a mutation.
import { PullClient } from './pulls.mjs';
import { markdownBody } from './markdown.mjs';
import { decimal, oid, unhex, fail, showReply, subjectReferences, pullLabels, pullLabelState } from './pulls-core.mjs';
import { RECEIPT_LIMIT, fastForwardCommand, ProtectionClient, protectionPolicy, protectionChanges } from './pulls-actions.mjs';
import { candidateMethod, DEFAULT_MERGE_PROFILE, replayProfile } from './pulls-candidate.mjs';
import { ResolutionEditor } from './pulls-resolution-view.mjs';
import { appendChecksPanel } from './pulls-checks.mjs';
import { appendCheckEvidenceAccess } from './pulls-check-evidence.mjs';
import { sourceCommentHunk, SOURCE_COMMENT_LIMITS } from './pulls-comments.mjs';
import { mountReviewDismissal } from './pulls-dismissal-view.mjs';

export const DISPLAY_BYTES = 512 * 1024;
const DISPLAY_HUNKS = 256;
export function displayText(value) {
  return String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,
    c => `\\u${c.codePointAt(0).toString(16).padStart(4, '0')}`);
}
export function displayBytes(value) {
  const bytes = unhex(value);
  try { return displayText(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)); }
  catch { return Array.from(bytes, byte => byte >= 32 && byte <= 126 && byte !== 92 ? String.fromCharCode(byte)
    : byte === 10 ? '\n' : `\\x${byte.toString(16).padStart(2, '0')}`).join(''); }
}
function element(doc, tag, value = '') {
  const el = doc.createElement(tag); el.textContent = displayText(value); return el;
}
function item(doc, parent, tag, value) { const el = element(doc, tag, value); parent.append(el); return el; }
function nativeRef(data, name) { return data[name] === null ? `byte ref: ${data[`${name}_hex`]}` : data[name]; }
function identity(entry) { return entry === null ? '(absent)' : `${entry.mode.toString(8)} ${entry.oid}`; }
function labelsFromLines(value) {
  return pullLabels(value === '' ? [] : value.split(/\r?\n/u).filter(line => line.length));
}
function labelNames(labels) { return labels.length ? labels.map(label => JSON.stringify(label)).join(', ') : '(none)'; }

export function renderCommentAnchor(doc, parent, anchor, status = null) {
  item(doc, parent, 'p', `Source comment · ${anchor.side === 'before' ? 'Before' : 'After'} · ${displayBytes(anchor.path_hex)} · ` +
    `lines ${anchor.line_start + 1}–${anchor.line_start + anchor.line_count}`);
  if (status !== null) item(doc, parent, 'p', status === 'exact'
    ? 'Exact at this conversation snapshot: the recorded PR coordinates still match.'
    : 'Outdated: the PR coordinates changed. This comment remains attached to its original source; it has not been moved to new lines.');
  item(doc, parent, 'pre', `PR version ${anchor.pull_request_version} · ${anchor.comparison === 'merge_base' ? 'merge-base' : 'direct'} comparison\n` +
    `Source ${anchor.source_tip}\nTarget ${anchor.target_tip}\nCompared base ${anchor.compared_base}\n` +
    `Blob ${anchor.blob} · mode ${anchor.mode}\nBytes ${anchor.byte_start}–${anchor.byte_end} (end exclusive)\nPath bytes ${anchor.path_hex}`);
}

// The validated full report is retained for download; rendering has a separate
// ceiling. Clipping never changes the comparison receipt or omits a path label.
export function renderInspection(doc, parent, report) {
  if (report.type === 'pull_request_rebase_inspection') return renderRebaseInspection(doc, parent, report);
  parent.replaceChildren();
  item(doc, parent, 'h3', `Inspected candidate ${report.candidate_commit}`);
  item(doc, parent, 'pre', `PR #${report.subject.pull_request} · version ${report.subject.pull_request_version} · policy ${report.subject.policy_epoch}\n` +
    `Source: ${nativeRef(report.subject, 'source_ref')}\nSource reference bytes: ${report.subject.source_ref_hex}\nSource tip: ${report.subject.source_tip}\n` +
    `Target: ${nativeRef(report.subject, 'target_ref')}\nTarget reference bytes: ${report.subject.target_ref_hex}\nTarget tip: ${report.subject.target_tip}\n` +
    `Base: ${report.merge_base}\nNative parents: ${report.parents.join(', ')}\n` +
    `Bundle: ${report.bundle.bytes} bytes · SHA-256 ${report.bundle.sha256}\nSnapshot: ${report.snapshot_token}`);
  item(doc, parent, 'p', 'Read-only inspection. No objects staged, review recorded, or merge authorized. Binary bodies are not included.');
  return renderComparison(doc, parent, report.comparison, 'inspection');
}
export function renderRebaseInspection(doc, parent, report) {
  parent.replaceChildren();
  item(doc, parent, 'h3', `Inspected rebased series ${report.candidate_commit}`);
  item(doc, parent, 'pre', `PR #${report.subject.pull_request} · version ${report.subject.pull_request_version} · policy ${report.subject.policy_epoch}\n` +
    `Source: ${nativeRef(report.subject, 'source_ref')} · ${report.subject.source_tip}\nSource reference bytes: ${report.subject.source_ref_hex}\n` +
    `Target: ${nativeRef(report.subject, 'target_ref')} · ${report.subject.target_tip}\nTarget reference bytes: ${report.subject.target_ref_hex}\n` +
    `Upstream: ${report.merge_base}\n${report.commits.length} rewritten commits\n` +
    `Bundle: ${report.bundle.bytes} bytes · SHA-256 ${report.bundle.sha256}\nSnapshot: ${report.snapshot_token}`);
  item(doc, parent, 'p', 'Every rewritten commit is inspected in order, including temporary changes absent from the final tree. Landing advances only the target; the source branch stays unchanged.');
  const budget = { remaining: DISPLAY_BYTES, shownHunks: 0 }; let clipped = false;
  for (const [index, step] of report.commits.entries()) {
    const section = element(doc, 'section'); parent.append(section);
    item(doc, section, 'h3', `Commit ${index + 1} of ${report.commits.length}: ${step.commit}`);
    item(doc, section, 'pre', `Parent: ${step.parent}\nTree: ${step.tree}`);
    const count = Math.min(step.commit_hex.length / 2, budget.remaining); budget.remaining -= count;
    item(doc, section, 'pre', displayBytes(step.commit_hex.slice(0, count * 2)));
    if (count * 2 !== step.commit_hex.length) { clipped = true; item(doc, section, 'p', 'Commit body clipped. Download the full inspection JSON.'); }
    clipped = renderComparison(doc, section, step.comparison, 'inspection', null, budget).clipped || clipped;
  }
  item(doc, parent, 'h3', 'Original source compared with the final rebased candidate');
  clipped = renderComparison(doc, parent, report.source_comparison, 'inspection', null, budget).clipped || clipped;
  item(doc, parent, 'p', 'Read-only inspection. No objects staged, approval recorded, or merge authorized. Binary bodies are not included.');
  if (clipped) item(doc, parent, 'p', 'DISPLAY CLIPPED: download the complete series inspection before completing review. Every commit and changed path is still identified above.');
  return { clipped, shownHunks: budget.shownHunks, commentButtons: [] };
}
export function renderPullDiff(doc, parent, result, { onComment = null } = {}) {
  const report = result.reply;
  parent.replaceChildren();
  item(doc, parent, 'h3', `PR #${report.pull_request.number} changes · ${report.mode}`);
  item(doc, parent, 'pre', `PR version ${report.pull_request.version} · snapshot ${report.snapshot_token}\n` +
    `Recorded target: ${report.requested_before}\nRecorded source: ${report.requested_after}\n` +
    `Compared base: ${report.compared_before}\nBefore tree: ${report.before_tree}\nAfter tree: ${report.after_tree}`);
  item(doc, parent, 'p', report.mode === 'merge-base'
    ? 'Changes from the native merge base to the recorded PR source. This is not the result of merging into the target.'
    : 'Direct tree comparison from the recorded target to the recorded source, including target-only divergence.');
  item(doc, parent, 'p', 'Read-only, snapshot-bound source evidence. No candidate, approval, transaction or publication is created. Object identities are server-reported, not independently proven by these hunks.');
  return renderComparison(doc, parent, result.comparison, 'diff', onComment ? { result, onComment } : null);
}
function renderComparison(doc, parent, comparison, kind, comments = null, budget = null) {
  let remaining = budget?.remaining ?? DISPLAY_BYTES, shownHunks = budget?.shownHunks ?? 0, clipped = false;
  const commentButtons = [];
  if (!comparison.entries.length) item(doc, parent, 'p', kind === 'inspection'
    ? 'No changed paths in this exact candidate comparison. The commit identity is still significant.'
    : 'No changed paths in this complete selected comparison. This does not establish mergeability or approval.');
  for (const [entryIndex, entry] of comparison.entries.entries()) {
    const section = element(doc, 'section'); parent.append(section);
    if (entry.kind === 'renamed') {
      item(doc, section, 'h4', `renamed (${entry.similarity_percent}%): ${displayBytes(entry.previous_path_hex)} → ${displayBytes(entry.path_hex)}`);
      item(doc, section, 'pre', `Previous path bytes: ${entry.previous_path_hex}\nPath bytes: ${entry.path_hex}\nSimilarity: ${entry.similarity_percent}%\nBefore: ${identity(entry.before)}\nAfter: ${identity(entry.after)}`);
    } else {
      item(doc, section, 'h4', `${entry.kind}: ${displayBytes(entry.path_hex)}`);
      item(doc, section, 'pre', `Path bytes: ${entry.path_hex}\nBefore: ${identity(entry.before)}\nAfter: ${identity(entry.after)}`);
    }
    const content = entry.content;
    if (content.type !== 'text') {
      item(doc, section, 'p', content.type === 'binary' ? `Binary change: ${content.before_bytes} → ${content.after_bytes} bytes; bodies omitted.`
        : content.type === 'object_only' ? 'Object-only change; content was not read. This is not an empty text diff.'
          : 'Content identity unchanged; inspect the path, mode and object identities above.');
      continue;
    }
    item(doc, section, 'p', `${content.algorithm}: +${content.additions} / −${content.deletions}; ${content.hunks.length} hunks.`);
    for (const [hunkIndex, hunk] of content.hunks.entries()) {
      if (shownHunks >= DISPLAY_HUNKS || remaining === 0) { clipped = true; break; }
      shownHunks += 1;
      item(doc, section, 'h5', `Old bytes ${hunk.old.byte_start}–${hunk.old.byte_end}; new bytes ${hunk.new.byte_start}–${hunk.new.byte_end}`);
      for (const [label, bytes] of [['Before', hunk.before_hex], ['After', hunk.after_hex]]) {
        const count = Math.min(bytes.length / 2, remaining); remaining -= count;
        item(doc, section, 'p', label);
        item(doc, section, 'pre', displayBytes(bytes.slice(0, count * 2)) || '(empty byte span)');
        if (count * 2 !== bytes.length) { clipped = true; item(doc, section, 'p', 'This byte span is clipped in the display.'); }
        if (comments && count && count * 2 === bytes.length) {
          let source;
          try { source = sourceCommentHunk(comments.result, entryIndex, hunkIndex, label.toLowerCase()); }
          catch { continue; }
          const { first, last } = source;
          if (first === last && count > SOURCE_COMMENT_LIMITS.spanBytes) continue;
          const whole = last - first + 1 <= SOURCE_COMMENT_LIMITS.lines && count <= SOURCE_COMMENT_LIMITS.spanBytes;
          const rangeLabel = element(doc, 'label', `${label} line or range (${first}–${last}) `);
          const range = element(doc, 'input');
          range.type = 'text'; range.maxLength = 32;
          range.value = whole ? (first === last ? String(first) : `${first}-${last}`) : '';
          rangeLabel.append(range);
          const control = element(doc, 'button', whole ? `Comment on ${label} lines ${first}–${last}` : `Comment on ${label} lines`);
          const error = element(doc, 'span');
          error.setAttribute('role', 'status');
          range.addEventListener('input', () => { error.textContent = ''; control.textContent = `Comment on ${label} lines`; });
          control.type = 'button'; control.addEventListener('click', event => {
            event.preventDefault();
            const match = /^([1-9][0-9]*)(?:-([1-9][0-9]*))?$/.exec(range.value.trim());
            try {
              if (!match) fail('Enter a line number or an inclusive range, such as 4-6.');
              const selection = source.select(Number(match[1]), Number(match[2] ?? match[1]));
              error.textContent = ''; comments.onComment(selection);
            } catch (cause) { error.textContent = cause.message; }
          });
          section.append(rangeLabel, control, error); commentButtons.push(control);
        }
      }
    }
  }
  if (clipped) item(doc, parent, 'p', `DISPLAY CLIPPED: not every hunk or byte is shown. Download the full ${kind} JSON before completing review. All changed path labels remain above.`);
  if (budget) { budget.remaining = remaining; budget.shownHunks = shownHunks; }
  return { clipped, shownHunks, commentButtons };
}
// The selected show() observation, not the editable metadata/candidate forms,
// supplies every fast-forward coordinate. This is a proposal, not proof that
// the source descends from the target or that current protection permits it.
export function fastForwardProposal(observed, scope) {
  if (!scope || !observed || observed.head === null || observed.head === undefined) fail('Load a repository-bound PR snapshot first.');
  const selected = showReply(observed.reply, observed.reply?.number, { head: observed.head, scope });
  const row = selected.reply.pull_request;
  if (!row || row.state !== 'open' || !row.data) fail('Fast-forward requires an open PR with recorded metadata.');
  return { number: row.number, fields: fastForwardCommand({ object_format: selected.binding.format,
    pull_request_version: row.version, ...subjectReferences(row.data),
    source_tip: row.data.source_tip, target_tip: row.data.target_tip }) };
}

function downloader(doc) {
  const view = doc.defaultView, urls = new Set();
  view.addEventListener('pagehide', () => { for (const url of urls) view.URL.revokeObjectURL(url); urls.clear(); });
  return (name, contents, type = 'application/json') => {
    const url = view.URL.createObjectURL(new Blob([contents], { type })); urls.add(url);
    const link = doc.createElement('a'); link.href = url; link.download = name; doc.body.append(link); link.click(); link.remove();
    view.setTimeout(() => { view.URL.revokeObjectURL(url); urls.delete(url); }, 30_000);
  };
}
async function fileText(input) {
  const file = input.files?.[0], count = input.files?.length; input.value = '';
  if (!file || count !== 1 || file.size > RECEIPT_LIMIT) fail('Choose one receipt no larger than 24 MiB.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes.length > RECEIPT_LIMIT || bytes.length !== file.size) fail('Invalid receipt size.');
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}
const SEARCH_IDS = ['search-query', 'search-state', 'search-opened-by', 'search-case-sensitive',
  'search-source-ref', 'search-source-encoding', 'search-target-ref', 'search-target-encoding', 'search-limit', 'search-max-scan', 'search-submit', 'search-clear'];
const IDS = ['connection', 'token', 'recovery-only', 'original-principal', 'connection-mode', 'disconnect', 'status', 'refresh', 'pr-list', 'list-paging', 'select-pr', 'select-number', 'select-load', 'pr-search', ...SEARCH_IDS,
  'label-filter', 'label-filter-values', 'label-filter-apply',
  'comments-load', 'comments-limit', 'conversation', 'comment-paging', 'comment-form', 'comment-version', 'comment-location', 'comment-general', 'comment-body', 'comment-stage',
  'selected', 'snapshot', 'reviews-load', 'reviews', 'review-paging', 'metadata', 'pr-number', 'metadata-action', 'expected-version',
  'object-format', 'source-ref', 'source-ref-encoding', 'target-ref', 'target-ref-encoding', 'source-tip', 'target-tip', 'title', 'body', 'metadata-stage', 'new-pr',
  'prepare', 'candidate-method', 'candidate-profile', 'rebase-fields', 'rebase-upstream', 'rebase-empty', 'rebase-merge-profile', 'policy-epoch', 'author', 'committer', 'timestamp', 'message', 'prepare-candidate', 'candidate', 'candidate-download',
  'candidate-import', 'candidate-import-file', 'candidate-import-submit', 'inspection-download', 'resolution', 'resolution-paths', 'resolve-candidate', 'review', 'review-action', 'review-version', 'reason', 'review-stage',
  'merge', 'merge-heading', 'merge-method-guidance', 'merge-policy-status', 'merge-reviewer-fields', 'required-reviewers', 'merge-stage', 'pending', 'confirm', 'send', 'recover', 'discard', 'receipt-download', 'receipt-import', 'receipt-import-file', 'receipt-import-submit'];

export function mountPulls(doc, { href = doc.defaultView.location.href, fetchImpl = globalThis.fetch,
  cryptoImpl = globalThis.crypto, downloadImpl = null } = {}) {
  const nodes = Object.fromEntries(IDS.map(id => { const el = doc.getElementById(id); if (!el) fail(`Missing UI element: ${id}`); return [id, el]; }));
  const client = new PullClient({ href, fetchImpl, cryptoImpl }), download = downloadImpl ?? downloader(doc);
  function resetCandidateOptions() {
    nodes['candidate-method'].value = 'merge-commit';
    nodes['candidate-profile'].value = DEFAULT_MERGE_PROFILE;
    nodes['rebase-upstream'].value = '';
    nodes['rebase-empty'].value = 'stop';
    nodes['rebase-merge-profile'].value = replayProfile();
  }
  resetCandidateOptions();
  function resetMetadataEncodings() {
    nodes['source-ref-encoding'].value = 'text'; nodes['target-ref-encoding'].value = 'text';
  }
  resetMetadataEncodings();
  function resetSearch() {
    for (const id of ['search-query', 'search-opened-by', 'search-source-ref', 'search-target-ref']) nodes[id].value = '';
    nodes['search-state'].value = 'all'; nodes['search-case-sensitive'].checked = false;
    nodes['search-source-encoding'].value = 'text'; nodes['search-target-encoding'].value = 'text';
    nodes['search-limit'].value = '20'; nodes['search-max-scan'].value = '200';
  }
  resetSearch();
  const resolution = new ResolutionEditor(doc, nodes['resolution-paths'], displayBytes);
  let operation = null, generation = 0, selected = null, listPage = null, reviewPage = null, fastForward = null, conversation = null;
  let inlineSelection = null, inlineButtons = [];
  let labelsPanel = null;
  let closeChecks = null;
  function clearChecks() { closeChecks?.(); closeChecks = null; }
  const number = (id, min = 0) => decimal(nodes[id].value, id, min);
  const status = message => { nodes.status.textContent = displayText(message); };
  const button = (parent, label, handler) => { const el = element(doc, 'button', label); el.type = 'button';
    el.addEventListener('click', event => { event.preventDefault(); handler(); }); parent.append(el); return el; };
  const on = (id, event, handler) => nodes[id].addEventListener(event, ev => { ev.preventDefault(); handler(); });
  function renderPreparation(result, resolved = false) {
    nodes.candidate.replaceChildren(); resolution.clear();
    const metadata = result.metadata, rebasing = metadata.method === 'rebase';
    const renderRecursiveBase = () => {
      if (!metadata.recursive_base) return;
      item(doc, nodes.candidate, 'h4', 'Recursive merge preparation');
      item(doc, nodes.candidate, 'pre', `Real best bases (${metadata.recursive_base.bases.length}):\n${metadata.recursive_base.bases.join('\n')}\nEffective base tree: ${metadata.recursive_base.tree}`);
    };
    item(doc, nodes.candidate, 'p', 'Merge profile: ' + (metadata.merge_profile ?? metadata.profile));
    if (result.inspection) {
      // Inspection replaces its container. Keep the preparation profile alongside it.
      const rendered = renderInspection(doc, item(doc, nodes.candidate, 'div'), result.inspection);
      renderRecursiveBase();
      status((resolved ? 'Resolved candidate constructed and inspected. No vote or publication exists.'
        : 'Candidate prepared and inspected, without publication.') +
        (rendered.clipped ? ' Display clipped: download the full report before reviewing.' : ''));
      return;
    }
    const blocked = metadata.conflicts.some(c => c.attribute_message);
    item(doc, nodes.candidate, 'h3', blocked ? 'Automatic preparation stopped' : 'Preparation: ' + metadata.state);
    renderRecursiveBase();
    if (rebasing) item(doc, nodes.candidate, 'pre', 'Stopped at original commit ' + metadata.stopped_commit + '. No candidate bundle was produced.');
    for (const conflict of metadata.conflicts) item(doc, nodes.candidate, 'pre',
      (conflict.attribute_message ?? (displayBytes(conflict.path_hex) + ' · ' + conflict.kind)) + '\nPath bytes: ' + conflict.path_hex);
    if (metadata.state === 'conflicted' && client.conflict) {
      resolution.show(metadata);
      status(blocked ? 'Check the attribute rules or select each path explicitly before review.' : rebasing
        ? (resolved ? 'Earlier resolutions are retained. ' : '') +
          'Choose every conflict for this original commit. The complete series will be reconstructed and inspected before review or publication becomes available.'
        : 'Choose every conflict explicitly below. Resolution constructs and inspects a new ' +
          (metadata.method === 'squash' ? 'squash' : 'merge') + ' candidate; it does not record approval or publish.');
    } else if (rebasing) {
      status(metadata.state === 'became_empty'
        ? 'Rebase stopped at a newly empty commit. Choose stop, drop or keep explicitly and prepare again. No approval or publication was produced.'
        : 'Rebase stopped without a publishable candidate. Reload the selection before preparing again.');
    } else if (metadata.state === 'conflicted') {
      status('This profile produced conflicts. Revise the source or explicitly prepare with another profile; direct-path resolution is unavailable for these conflict coordinates.');
    } else status('Already up to date. No candidate, transaction or approval was produced.');
  }
  function controls() {
    const busy = Boolean(operation) || client.busy, recovering = client.recoveryOnly,
      connected = client.connected && !recovering, pending = client.pending, candidate = client.candidate;
    nodes['recovery-only'].disabled = busy;
    nodes['original-principal'].disabled = busy || !nodes['recovery-only'].checked;
    nodes['original-principal'].required = nodes['recovery-only'].checked;
    nodes['connection-mode'].textContent = !client.connected ? 'Disconnected. No credential is active.' : recovering
      ? 'RECOVERY ONLY: the selected original principal must match the authenticated outcome response. No PR reads or mutation sends are permitted. Reconnect explicitly for ordinary work.'
      : 'Ordinary connection. Changing the recovery selection takes effect only when Connect is submitted.';
    for (const id of ['refresh', 'new-pr', 'select-number', 'select-load', 'candidate-import-file', 'candidate-import-submit', 'label-filter-values', 'label-filter-apply', ...SEARCH_IDS]) nodes[id].disabled = !connected || busy;
    nodes.refresh.textContent = listPage?.query ? 'Refresh current search' : 'Refresh PR list';
    nodes['metadata-stage'].disabled = !connected || busy || Boolean(pending);
    for (const side of ['source', 'target']) nodes[`${side}-ref-encoding`].disabled = !connected || busy || Boolean(pending);
    nodes['prepare-candidate'].disabled = !connected || busy || !selected?.row?.data || selected.row.state !== 'open';
    const preparingRebase = nodes['candidate-method'].value === 'rebase';
    nodes['rebase-fields'].hidden = !preparingRebase;
    nodes['rebase-upstream'].required = preparingRebase;
    nodes['rebase-upstream'].disabled = nodes['rebase-empty'].disabled = nodes['rebase-merge-profile'].disabled = !preparingRebase || busy;
    nodes['candidate-profile'].disabled = preparingRebase || busy;
    for (const id of ['author', 'message']) { nodes[id].required = !preparingRebase; nodes[id].disabled = preparingRebase || busy; }
    nodes['reviews-load'].disabled = !connected || busy || !selected;
    nodes['comments-load'].disabled = !connected || busy || !selected;
    nodes['comments-limit'].disabled = !connected || busy || !selected;
    const canComment = connected && selected && conversation?.reply.found && conversation.reply.number === selected.row.number;
    const sourceCurrent = !inlineSelection || (inlineSelection.row === selected?.row && inlineSelection.head === selected?.head && !selected?.stale && !inlineSelection.stale);
    nodes['comment-stage'].disabled = !canComment || !sourceCurrent || busy || Boolean(pending);
    nodes['comment-body'].disabled = !canComment || busy;
    nodes['comment-general'].disabled = !connected || busy || Boolean(pending) || !inlineSelection;
    if (labelsPanel) {
      const current = connected && selected?.row === labelsPanel.row && !selected.stale && !labelsPanel.stale;
      labelsPanel.load.disabled = !current || busy || !labelsPanel.row.data;
      const editable = current && labelsPanel.observed?.reply.found;
      labelsPanel.input.disabled = labelsPanel.clear.disabled = !editable || busy || Boolean(pending);
      labelsPanel.stage.disabled = !editable || busy || Boolean(pending);
      labelsPanel.addInput.disabled = labelsPanel.addStage.disabled = !current || !labelsPanel.row.data || busy || Boolean(pending);
    }
    for (const control of inlineButtons) control.disabled = !connected || busy || Boolean(pending) || !selected || Boolean(selected.stale);
    nodes['comment-location'].replaceChildren();
    if (inlineSelection) {
      renderCommentAnchor(doc, nodes['comment-location'], inlineSelection.anchor);
      item(doc, nodes['comment-location'], 'pre', displayBytes(inlineSelection.excerpt_hex));
      if (!sourceCurrent) item(doc, nodes['comment-location'], 'p', 'This source selection is stale. Reload the PR and compare again, or explicitly choose a general comment.');
    } else item(doc, nodes['comment-location'], 'p', 'General conversation comment. To discuss specific source, compare the PR and choose a Before or After block.');
    if (fastForward) fastForward.button.disabled = !connected || busy || Boolean(pending) ||
      !fastForward.available || selected?.row !== fastForward.row || Boolean(selected?.stale);
    const resolving = Boolean(client.conflict);
    nodes.resolution.hidden = !resolving;
    nodes['resolve-candidate'].disabled = !connected || busy || !resolving;
    resolution.setDisabled(!connected || busy || !resolving);
    for (const id of ['review-stage', 'merge-stage']) nodes[id].disabled = !candidate || busy || Boolean(pending);
    const method = candidateMethod(candidate), inspectedFastForward = method === 'fast-forward-only', squash = method === 'squash', rebase = method === 'rebase';
    nodes['merge-heading'].textContent = inspectedFastForward ? 'Fast-forward inspected source' : rebase ? 'Reviewed rebase' : squash ? 'Reviewed squash' : 'Reviewed merge';
    nodes['merge-stage'].textContent = inspectedFastForward ? 'Prepare fast-forward — do not send' : rebase ? 'Prepare rebase merge — do not send' : squash ? 'Prepare squash — do not send' : 'Prepare merge — do not send';
    nodes['merge-reviewer-fields'].hidden = inspectedFastForward;
    nodes['required-reviewers'].disabled = inspectedFastForward || !candidate || busy || Boolean(pending);
    nodes['required-reviewers'].required = false;
    const mergePolicy = selected?.reply?.merge_review_policy ?? null;
    nodes['merge-policy-status'].textContent = !selected ? 'Load a PR to see whether canonical branch protection requires review for its target branch.'
      : !mergePolicy ? 'Branch review policy was not reported on this snapshot. Canonical branch protection is still enforced at publication; optional extra reviewers may be entered below.'
      : !mergePolicy.review_required
        ? `Unprotected target branch at policy epoch ${mergePolicy.policy_epoch}: ${mergePolicy.note}. No reviewer is required unless you enter optional extra reviewers below; the node rechecks canonical policy at publication.`
        : `Protected target branch at policy epoch ${mergePolicy.policy_epoch}: ${mergePolicy.note}. Leave the extra reviewer field empty to enforce branch policy alone, or list additional reviewers to require more review. Submitter/opener approvals never count.`;
    nodes['merge-method-guidance'].textContent = inspectedFastForward
      ? 'Publish the exact inspected source tip with the native fast-forward method. Current branch protection determines required approvals. The request preserves the inspected PR version and both branch tips; it sends no candidate bundle or caller-selected reviewer list.'
      : rebase ? 'Publish the complete inspected series on the target while preserving the source branch. Canonical branch protection (required checks, reviews, and path rules across every rewritten commit) applies at publication; optional extra reviewers may be listed below.'
      : squash ? 'Publish the inspected squash with the target as its only parent. Canonical branch protection governs required review at publication; optional extra reviewers may be listed below.'
        : 'Publish the inspected two-parent candidate. Canonical branch protection governs required review at publication; optional extra reviewers may be listed below.';
    for (const id of ['candidate-download', 'inspection-download']) nodes[id].disabled = !candidate || busy;
    nodes.confirm.disabled = !connected || busy || !pending;
    if (recovering) nodes.confirm.checked = false;
    nodes.send.disabled = !connected || busy || !pending || !nodes.confirm.checked;
    nodes.recover.disabled = !client.connected || busy || !pending;
    nodes.discard.disabled = recovering || busy || !pending || pending.sent || pending.exported;
    nodes['receipt-download'].disabled = busy || !pending;
    nodes['receipt-import-file'].disabled = !client.connected || busy || Boolean(pending);
    nodes['receipt-import-submit'].disabled = nodes['receipt-import-file'].disabled;
    nodes.pending.textContent = pending ? displayText(`Prepared ${pending.action} for PR #${pending.number}\n` +
      `Key: ${pending.key}\n${pending.body_bytes} body bytes; ${pending.bundle_bytes} bundle bytes\n` +
      `Dispatch attempted: ${pending.sent}; recovery copy exported: ${pending.exported}\n` +
      `Repository: ${pending.scope.repository}; incarnation: ${pending.scope.incarnation}\n` +
      `${JSON.stringify(pending.fields, null, 2)}\n` +
      (recovering ? 'RECOVERY ONLY: check this original key or export the unchanged receipt. This credential cannot send or retry the command. An absent outcome is not proof of failure.'
        : 'Only Send/Retry dispatches these exact bytes. Edits elsewhere do not change this request. An absent outcome is not proof of failure.'))
      : recovering ? 'No retained request. Import its original recovery receipt; do not construct a replacement command.' : 'No prepared mutation.';
  }
  function clearViews() {
    clearChecks();
    clearComments();
    inlineButtons = [];
    selected = null; listPage = null; reviewPage = null; fastForward = null; labelsPanel = null; resolution.clear();
    resetSearch();
    resetMetadataEncodings();
    for (const id of ['selected', 'snapshot', 'pr-list', 'list-paging', 'reviews', 'review-paging', 'candidate']) nodes[id].replaceChildren();
    for (const id of ['select-number', 'pr-number', 'expected-version', 'source-ref', 'target-ref', 'source-tip', 'target-tip', 'title', 'body',
      'policy-epoch', 'author', 'committer', 'timestamp', 'message', 'review-version', 'reason', 'required-reviewers', 'label-filter-values']) nodes[id].value = '';
    resetCandidateOptions();
    nodes.confirm.checked = false;
  }
  function disconnect() {
    generation += 1; operation = null; client.disconnect(); nodes.token.value = ''; clearViews(); controls();
    status(client.pending ? 'Disconnected. Original request retained in memory; save its recovery receipt before leaving. Disconnect does not prove non-commit.' : 'Disconnected. Credentials and repository views cleared.');
  }
  function invalidateCandidate() {
    client.invalidateCandidate(); nodes.candidate.replaceChildren(); resolution.clear();
    if (operation?.kind === 'candidate') { generation += 1; operation = null; client.cancelReads(); status('Candidate inputs changed; earlier work was not selected.'); }
    controls();
  }
  async function run(kind, action) {
    if (client.recoveryOnly && !['connect', 'recover', 'restore', 'export'].includes(kind)) {
      status('Recovery-only connection cannot read, prepare, discard or resend mutations. Keep the original request; only outcome lookup is permitted.'); controls(); return;
    }
    if (operation || client.busy) { status('An operation is still settling. Its exact request has not been replaced.'); return; }
    const id = ++generation; operation = { id, kind }; controls();
    const guard = () => { if (generation !== id) fail('Operation superseded.'); };
    try { await action(guard); }
    catch (error) {
      if (generation === id) {
        if (!client.connected) { clearViews(); nodes.token.value = ''; }
        const uncertainty = client.pending?.sent || error.outcomeUnknown;
        status(`${error.message || 'Operation unavailable.'}${uncertainty
          ? client.recoveryOnly ? ' Outcome remains unknown. Keep the original receipt and use only its outcome lookup; do not resend with a replacement credential.'
            : ' Outcome remains unknown unless a terminal decision was already shown. Keep the original request and recover or retry it unchanged.' : ''}`);
      }
    } finally { if (generation === id) { operation = null; controls(); } }
  }
  function renderList(result) {
    listPage = result; nodes['pr-list'].replaceChildren(); nodes['list-paging'].replaceChildren();
    item(doc, nodes['pr-list'], 'p', `Snapshot: ${result.head}`);
    const labels = result.reply.labels ?? [];
    if (labels.length) item(doc, nodes['pr-list'], 'p', `Required labels: ${labelNames(labels)}`);
    if (result.query) {
      const filters = [`state ${result.query.state}`];
      if (result.query.query !== null) filters.push(`literal ${JSON.stringify(result.query.query)} (${result.query.case_sensitive ? 'exact case' : 'ASCII case ignored'})`);
      if (result.query.opened_by !== null) filters.push(`opener ${result.query.opened_by}`);
      for (const name of ['source', 'target']) if (result.query[`${name}_ref_hex`] !== null) filters.push(`${name} branch ${displayBytes(result.query[`${name}_ref_hex`])}`);
      item(doc, nodes['pr-list'], 'p', `Applied filters: ${displayText(filters.join('; '))}`);
      item(doc, nodes['pr-list'], 'p', `${result.reply.count} matches; ${result.reply.scanned} PRs examined on this page. ${result.reply.complete
        ? 'Search complete for the remaining snapshot range.' : result.reply.stop_reason === 'scan_limit'
        ? 'Scan limit reached. More PRs remain at this snapshot.' : 'Result limit reached. More PRs remain at this snapshot.'}`);
    }
    if (!result.reply.pull_requests.length) item(doc, nodes['pr-list'], 'p', result.query
      ? result.reply.complete ? 'No matching PRs in the remaining snapshot range.' : 'No matches on this page. Continue searching the same snapshot.'
      : 'No PRs on this visible page.');
    for (const row of result.reply.pull_requests) button(nodes['pr-list'], `#${row.number} · ${row.state} · ${row.data?.title ?? '(merge-only record)'}` +
      (Array.isArray(row.labels) ? ` · labels: ${labelNames(row.labels)}` : ''), () => loadPr(row.number, result.head));
    if (result.reply.next_after !== null) {
      if (result.query) button(nodes['list-paging'], 'Continue PR search', () => loadSearch(result.query,
        { after: result.reply.next_after, head: result.head, limit: result.reply.limit, maxScan: result.reply.max_scan }));
      else button(nodes['list-paging'], 'Next PR page', () => loadList(result.reply.next_after, result.head, labels));
    }
  }
  function loadList(after = 0, head = null, labels = null) {
    return run('read', async guard => {
      const wanted = labels === null ? labelsFromLines(nodes['label-filter-values'].value) : pullLabels(labels);
      client.cancelReads(); listPage = null; nodes['pr-list'].replaceChildren(); nodes['list-paging'].replaceChildren();
      const result = await client.list({ after, head, labels: wanted }); guard(); renderList(result);
      status('PR page loaded at one snapshot. Opening a row retains that snapshot.');
    });
  }
  function searchFields() {
    const query = { state: nodes['search-state'].value, case_sensitive: nodes['search-case-sensitive'].checked };
    if (nodes['search-query'].value !== '') query.query = nodes['search-query'].value;
    if (nodes['search-opened-by'].value !== '') query.opened_by = nodes['search-opened-by'].value;
    for (const side of ['source', 'target']) {
      const encoding = nodes[`search-${side}-encoding`].value;
      if (!['text', 'hex'].includes(encoding)) fail('Choose a valid branch search encoding.');
      if (nodes[`search-${side}-ref`].value !== '') query[`${side}_ref${encoding === 'hex' ? '_hex' : ''}`] = nodes[`search-${side}-ref`].value;
    }
    return query;
  }
  function loadSearch(query = null, options = null) {
    return run('read', async guard => {
      const filters = query ?? searchFields(), parameters = options ?? {
        limit: number('search-limit', 1), maxScan: number('search-max-scan', 1) };
      client.cancelReads(); listPage = null; nodes['pr-list'].replaceChildren(); nodes['list-paging'].replaceChildren();
      const result = await client.search(filters, parameters); guard(); renderList(result);
      status(result.reply.complete ? 'PR search complete at this snapshot. Opening a result retains that snapshot.'
        : 'PR search page loaded. Continue to examine more PRs at the same snapshot with these applied filters.');
    });
  }
  function fieldsFromRow(row, format) {
    const data = row.data;
    if (!data) fail('This record has no editable metadata.');
    return { expected_version: row.version, object_format: format, ...subjectReferences(data),
      source_tip: oid(data.source_tip, format), target_tip: oid(data.target_tip, format), title: data.title, body: data.body };
  }
  const metadataIds = { expected_version: 'expected-version', object_format: 'object-format', source_ref: 'source-ref', target_ref: 'target-ref',
    source_tip: 'source-tip', target_tip: 'target-tip', title: 'title', body: 'body' };
  function clearProposal() {
    clearComments();
    resetMetadataEncodings();
    for (const id of ['pr-number', 'expected-version', 'source-ref', 'target-ref', 'source-tip', 'target-tip', 'title', 'body']) nodes[id].value = '';
  }
  function clearComments(keepDraft = false) {
    conversation = null; nodes.conversation.replaceChildren(); nodes['comment-paging'].replaceChildren();
    nodes['comment-version'].value = '';
    if (!keepDraft) { nodes['comment-body'].value = ''; inlineSelection = null; }
  }
  function renderSelected(result) {
    clearChecks(); clearProposal(); fastForward = null; labelsPanel = null; inlineButtons = [];
    const row = result.reply.pull_request; nodes.selected.replaceChildren(); nodes['reviews'].replaceChildren(); nodes['review-paging'].replaceChildren(); reviewPage = null;
    nodes.snapshot.textContent = `Selected snapshot: ${result.head}`;
    if (!row) { selected = null; item(doc, nodes.selected, 'p', 'This PR was not found or is not disclosed.'); return; }
    selected = { row, head: result.head, format: result.binding.format, reply: result.reply };
    item(doc, nodes.selected, 'h2', `#${row.number} · ${row.state} · ${row.data?.title ?? '(merge-only record)'}`);
    item(doc, nodes.selected, 'p', `PR version ${row.version}. Opener: ${row.opened_by ?? '(not recorded)'}`);
    const labelSection = element(doc, 'section'); labelSection.id = 'pr-labels';
    item(doc, labelSection, 'h3', 'Labels');
    const initialLabels = pullLabelState(row, { optional: true });
    const labelStatus = item(doc, labelSection, 'p', initialLabels
      ? `Labels at this snapshot: ${labelNames(initialLabels.labels)} · labels version ${initialLabels.version}`
      : 'This PR response does not include labels. Load labels to check whether this server supports them.');
    labelStatus.id = 'pr-labels-status';
    item(doc, labelSection, 'p', 'Labels organize open, closed, and merged PRs. Label changes preserve PR metadata, branch tips, and existing approvals.');
    const panel = { row, observed: null, stale: false };
    panel.load = button(labelSection, 'Load labels at this snapshot', () => run('read', async guard => {
      if (labelsPanel !== panel || selected?.row !== row || selected.stale || panel.stale) fail('Reload and select the intended PR before loading labels.');
      panel.observed = null; panel.input.value = ''; panel.clear.checked = false;
      labelStatus.textContent = 'Loading selected PR labels…';
      try {
        const loaded = await client.labels(row.number, result); guard();
        if (labelsPanel !== panel || selected?.row !== row) fail('The selected PR changed.');
        panel.observed = loaded;
        if (!loaded.reply.found) {
          labelStatus.textContent = 'PR labels are unavailable or not disclosed.';
          status('No editable labels were inferred.'); return;
        }
        panel.input.value = loaded.reply.labels.join('\n');
        labelStatus.textContent = displayText(`PR #${row.number} · labels version ${loaded.reply.labels_version} · metadata version ${loaded.reply.pull_request_version}\n` +
          `Labels: ${labelNames(loaded.reply.labels)}\nLast label editor: ${loaded.reply.labels_actor ?? '(no published labels)'}`);
        status('Labels loaded at the selected PR snapshot. Edit the full set, then prepare it for explicit confirmation.');
      } catch (error) {
        guard();
        if (error.status === 409) panel.stale = true;
        labelStatus.textContent = displayText(`Labels unavailable: ${error.message || 'read failed'}. Reload the PR explicitly before trying a fresh observation.`);
        throw error;
      }
    }));
    panel.load.id = 'pr-labels-load';
    const addForm = element(doc, 'form'); addForm.id = 'pr-labels-add-form';
    item(doc, addForm, 'h4', 'Add labels');
    item(doc, addForm, 'p', 'Add 1 through 32 distinct labels while preserving other labels, including independent additions. Each label may use at most 64 UTF-8 bytes. Adding labels does not require loading a labels version.');
    const addLabel = item(doc, addForm, 'label', 'Labels to add, one per line');
    panel.addInput = element(doc, 'textarea'); panel.addInput.id = 'pr-labels-add-values'; panel.addInput.rows = 4;
    panel.addInput.maxLength = 2079; panel.addInput.spellcheck = false; addLabel.append(panel.addInput);
    panel.addStage = item(doc, addForm, 'button', 'Prepare add labels — do not send'); panel.addStage.id = 'pr-labels-add-stage'; panel.addStage.type = 'submit';
    addForm.addEventListener('submit', event => {
      event.preventDefault();
      void run('stage', async guard => {
        if (labelsPanel !== panel || selected?.row !== row || selected.stale || panel.stale || !row.data) fail('Reload and select the intended native PR before adding labels.');
        await client.stageAddLabels(row.number, labelsFromLines(panel.addInput.value)); guard(); nodes.confirm.checked = false;
        status(`Label additions prepared for PR #${row.number}. Other labels will be preserved. Nothing sent. Review the requested additions below, then explicitly confirm Send/Retry.`);
      });
    });
    labelSection.append(addForm);
    const labelsForm = element(doc, 'form'); labelsForm.id = 'pr-labels-form';
    item(doc, labelsForm, 'h4', 'Replace all labels');
    item(doc, labelsForm, 'p', 'Load this selected snapshot before replacing the complete set. A concurrent label change refuses the saved version. Omitted labels will be removed.');
    const inputLabel = item(doc, labelsForm, 'label', 'Replacement labels, one per line');
    panel.input = element(doc, 'textarea'); panel.input.id = 'pr-labels-values'; panel.input.rows = 4; panel.input.maxLength = 2079; panel.input.spellcheck = false;
    inputLabel.append(panel.input);
    const clearLabel = item(doc, labelsForm, 'label', 'Clear all labels (requires an empty replacement)');
    panel.clear = element(doc, 'input'); panel.clear.id = 'pr-labels-clear'; panel.clear.type = 'checkbox'; clearLabel.append(panel.clear);
    panel.stage = item(doc, labelsForm, 'button', 'Prepare labels — do not send'); panel.stage.id = 'pr-labels-stage'; panel.stage.type = 'submit';
    labelsForm.addEventListener('submit', event => {
      event.preventDefault();
      void run('stage', async guard => {
        if (labelsPanel !== panel || selected?.row !== row || selected.stale || panel.stale || !panel.observed?.reply.found) fail('Load the selected PR labels before preparing a replacement.');
        const wanted = labelsFromLines(panel.input.value);
        if (wanted.length ? panel.clear.checked : !panel.clear.checked) fail('To clear all labels, leave the replacement empty and explicitly select Clear all labels.');
        await client.stageLabels(row.number, panel.observed, wanted); guard(); nodes.confirm.checked = false;
        status(`Labels replacement prepared for PR #${row.number} at labels version ${panel.observed.reply.labels_version}. Nothing sent. Review the exact set below, then explicitly confirm Send/Retry.`);
      });
    });
    labelSection.append(labelsForm); nodes.selected.append(labelSection); labelsPanel = panel;
    const mergePanel = element(doc, 'section'); mergePanel.id = 'fast-forward-panel';
    item(doc, mergePanel, 'h3', 'Fast-forward merge');
    item(doc, mergePanel, 'p', 'Publish the recorded source tip and mark this PR merged together, without creating a new commit. The node must verify ancestry, the exact PR version and both live branch tips, and current branch protection. No force or alternative merge method is attempted.');
    let unavailable = null;
    try { fastForwardProposal(result, client.binding); }
    catch (error) { unavailable = error.message; }
    const mergeReason = item(doc, mergePanel, 'p', unavailable ??
      'Preparing only saves an exact request locally. Review it below, save a recovery copy, then explicitly confirm and Send/Retry. No candidate, reviewer list or policy assertion is supplied.');
    const mergeButton = button(mergePanel, 'Prepare fast-forward merge', () => run('stage', async guard => {
      if (selected?.row !== row || selected.stale) fail('Reload and select the intended PR before preparing this merge.');
      const proposal = fastForwardProposal(result, client.binding);
      await client.stageMetadata(proposal.number, 'fast-forward', proposal.fields); guard();
      invalidateCandidate(); nodes.confirm.checked = false;
      status('Fast-forward request prepared from the selected PR version and recorded branch tips, not the editable forms. Nothing sent. Inspect the saved request and explicitly confirm Send/Retry; divergence or protection will refuse without a fallback.');
    }));
    mergeButton.id = 'fast-forward-stage'; mergeButton.disabled = true;
    fastForward = { row, button: mergeButton, reason: mergeReason, available: unavailable === null };
    nodes.selected.append(mergePanel);
    const current = () => client.connected && selected?.row === row && !selected.stale;
    closeChecks = appendChecksPanel(doc, nodes.selected, { client, observed: result, run, current, status, displayText,
      evidence: panel => appendCheckEvidenceAccess(doc, panel, { observed: result, run, current, status, displayText, displayBytes,
        download, clientOptions: { href, fetchImpl, cryptoImpl } }) });
    if (row.data) {
      item(doc, nodes.selected, 'pre', `${nativeRef(row.data, 'source_ref')} → ${nativeRef(row.data, 'target_ref')}\nSource ${row.data.source_tip}\nTarget ${row.data.target_tip}`);
      const diffPanel = element(doc, 'section'), diffOutput = element(doc, 'div');
      item(doc, diffPanel, 'h3', 'Compare recorded PR changes');
      item(doc, diffPanel, 'p', 'Inspect changed paths without preparing a merge candidate. Both Git-read and PR-read grants are required. Reads keep this exact snapshot and both recorded tips; a stale snapshot must be reloaded explicitly.');
      item(doc, diffPanel, 'p', 'Enter a line number or an inclusive range on the Before or After side to attach a source comment. Select up to 128 complete lines and 64 KiB from a fully displayed text block.');
      let lastDiff = null;
      const compareButtons = [];
      const exportDiff = button(diffPanel, 'Download full diff JSON', () => run('export', async () => {
        if (!client.connected || selected?.row !== row || !lastDiff) fail('Load a comparison for the selected PR first.');
        downloadText(`frankengit-pr-${row.number}-diff.json`, JSON.stringify(lastDiff.reply, null, 2));
        status('Full diff report exported without credentials. This report is not a candidate or an approval.');
      }));
      exportDiff.disabled = true;
      for (const mode of ['merge-base', 'direct']) compareButtons.push(button(diffPanel, `Compare ${mode} — read only`, () => run('read', async guard => {
        if (selected?.row !== row) fail('The selected PR changed.');
        lastDiff = null; inlineButtons = []; exportDiff.disabled = true; diffOutput.replaceChildren();
        for (const control of compareButtons) control.disabled = true;
        try {
          const diff = await client.diff(row.number, result, mode); guard();
          if (selected?.row !== row) fail('The selected PR changed.');
          const rendered = renderPullDiff(doc, diffOutput, diff, { onComment: selection => run('stage', async () => {
            if (selected?.row !== row || selected.stale || lastDiff !== diff || client.pending) fail('Keep the prepared request or select source from the current PR comparison.');
            inlineSelection = { ...selection, row }; nodes.confirm.checked = false;
            nodes['comment-body'].focus();
            status(conversation?.reply.found ? 'Source lines selected. Write your comment, then prepare and review its exact source location before sending.'
              : 'Source lines selected. Load the conversation next, write your comment, then prepare it for review.');
          }) });
          inlineButtons = rendered.commentButtons;
          lastDiff = diff; exportDiff.disabled = false;
          status(`PR ${mode} comparison loaded without preparing a candidate.${rendered.clipped ? ' Display clipped: download the full diff JSON.' : ''}`);
        } catch (error) {
          if (error.status === 409 && inlineSelection?.row === row) inlineSelection.stale = true;
          throw error;
        } finally { for (const control of compareButtons) control.disabled = !client.connected; }
      })));
      diffPanel.append(diffOutput); nodes.selected.append(diffPanel);
      const renderGeneration = generation;
      nodes.selected.append(markdownBody(doc, row.data.body, row.data.body_rendered, {
        cryptoImpl, current: () => client.connected && generation === renderGeneration && selected?.row === row,
      }).element);
      const fields = fieldsFromRow(row, result.binding.format);
      for (const [name, value] of Object.entries(fields)) {
        const field = name.endsWith('_ref_hex') ? name.slice(0, -4) : name;
        nodes[metadataIds[field]].value = String(value);
      }
      for (const side of ['source', 'target']) nodes[`${side}-ref-encoding`].value = Object.hasOwn(fields, `${side}_ref_hex`) ? 'hex' : 'text';
      nodes['pr-number'].value = String(row.number); nodes['metadata-action'].value = 'update';
    }
    if (row.merge) item(doc, nodes.selected, 'pre', `Merged commit: ${row.merge.merge_commit}\nOriginal target: ${row.merge.target_tip_before}`);
  }
  function loadPr(number, head = null) {
    return run('read', async guard => {
      clearChecks(); client.cancelReads(); invalidateCandidate(); clearProposal(); selected = null; nodes.selected.replaceChildren(); nodes.snapshot.replaceChildren();
      nodes['reviews'].replaceChildren(); nodes['review-paging'].replaceChildren();
      const result = await client.show(number, head, { render: true }); guard(); renderSelected(result);
      status(result.reply.found ? 'PR loaded. Preparing a candidate uses these observed tips, not edits in the metadata proposal form.' : 'PR not found or not disclosed.');
    });
  }
  function loadReviews(after = null, head = null) {
    return run('read', async guard => {
      if (!selected) fail('Select a PR first.'); const number = selected.row.number;
      client.cancelReads(); nodes.reviews.replaceChildren(); nodes['review-paging'].replaceChildren();
      const result = await client.reviews(number, { after, head: head ?? selected.head }); guard(); reviewPage = result;
      item(doc, nodes.reviews, 'p', `Review snapshot: ${result.head ?? '(not available)'}. These observations do not grant merge permission.`);
      if (!result.reply.found) item(doc, nodes.reviews, 'p', 'Reviews not found or not disclosed.');
      else {
        item(doc, nodes.reviews, 'p', `PR version ${result.reply.pull_request_version}; observed policy epoch ${result.reply.policy_epoch}. Enter the intended policy epoch explicitly below.`);
        if (!result.reply.reviews.length) item(doc, nodes.reviews, 'p', 'No review rows on this page. This does not establish the version of a reviewer outside the page.');
        for (const row of result.reply.reviews) {
          const section = element(doc, 'section'); nodes.reviews.append(section);
          item(doc, section, 'h3', `${row.reviewer} · version ${row.version} · ${row.decision}`);
          item(doc, section, 'p', `Freshness: ${row.freshness}; opener: ${row.reviewer_is_opener ?? 'unknown'}`);
          if (row.decision === 'dismiss') item(doc, section, 'p', `Dismissed by administrator ${row.actor} at policy epoch ${row.dismissal_policy_epoch}.`);
          item(doc, section, 'pre', `PR v${row.subject.pull_request_version}; policy ${row.subject.policy_epoch}\n` +
            `Source ${row.subject.source_tip}\nTarget ${row.subject.target_tip}\nCandidate ${row.candidate?.candidate_commit ?? '(no candidate binding)'}`);
          item(doc, section, 'pre', row.reason);
        }
      }
      if (result.reply.next_after !== null) button(nodes['review-paging'], 'Next review page', () => loadReviews(result.reply.next_after, result.head));
      status('Reviews displayed as evidence only. Required reviewers are never selected automatically.');
    });
  }
  function downloadText(name, text) { download(name, text); }
  function loadComments(after = 0, head = null, pageLimit = null) {
    return run('read', async guard => {
      if (!selected) fail('Select a PR first.');
      const limit = pageLimit ?? decimal(nodes['comments-limit'].value, 'comments per page', 1);
      if (![1, 5, 20].includes(limit)) fail('Choose 1, 5, or 20 comments per page.');
      const number = selected.row.number, row = selected.row;
      client.cancelReads(); clearComments(true);
      item(doc, nodes.conversation, 'p', 'Loading conversation…');
      try {
        const result = await client.comments(number, { after, head, limit, render: true }); guard();
        if (selected?.row !== row) fail('The selected PR changed.');
        conversation = result; nodes.conversation.replaceChildren();
        if (!result.reply.found) {
          item(doc, nodes.conversation, 'p', 'Conversation unavailable: this PR is absent or not disclosed.');
          status('No conversation result was inferred.'); return;
        }
        nodes['comment-version'].value = String(result.reply.discussion_version);
        item(doc, nodes.conversation, 'p', `Conversation version ${result.reply.discussion_version} · snapshot ${result.head}`);
        if (!result.reply.comments.length) item(doc, nodes.conversation, 'p', after === 0 ? 'No comments at this snapshot.' : 'No further comments at this snapshot.');
        const renderGeneration = generation;
        for (const comment of result.reply.comments) {
          const section = element(doc, 'section'); nodes.conversation.append(section);
          item(doc, section, 'h3', `Comment ${comment.version} · ${comment.actor}`);
          if (comment.anchor) {
            renderCommentAnchor(doc, section, comment.anchor, comment.anchor_status);
            const excerpt = element(doc, 'div');
            button(section, 'Show original source lines', () => run('read', async guard => {
              if (conversation !== result || selected?.row !== row) fail('Reload this conversation to view its source.');
              excerpt.replaceChildren();
              const bytes = await client.commentSource(number, result, comment.version); guard();
              if (conversation !== result || selected?.row !== row) fail('The selected conversation changed.');
              item(doc, excerpt, 'pre', displayBytes(bytes));
              status('Original source lines verified against the Git blob recorded on this comment.');
            }));
            section.append(excerpt);
          }
          section.append(markdownBody(doc, comment.body, comment.body_rendered, {
            cryptoImpl, current: () => client.connected && generation === renderGeneration && conversation === result && selected?.row === row,
          }).element);
        }
        if (result.reply.next_after !== null) button(nodes['comment-paging'], 'Next comments page', () => loadComments(result.reply.next_after, result.head, limit));
        item(doc, nodes.conversation, 'p', result.reply.complete ? 'All comments after this cursor are shown.' : 'More comments remain at this snapshot.');
        status('Conversation loaded. Independent comments can be appended while preserving PR metadata and any exact source anchor.');
      } catch (error) {
        guard(); clearComments(true);
        item(doc, nodes.conversation, 'p', `Conversation unavailable: ${error.message || 'read failed'}. Reload explicitly before preparing a comment.`);
        throw error;
      }
    });
  }
  function renderTerminal(result) {
    if (client.recoveryOnly) {
      nodes.confirm.checked = false;
      if (result.terminal) {
        clearComments(); resolution.clear(); nodes.candidate.replaceChildren();
        status(`Canonical ${result.outcome}: transaction ${result.tx}${result.rcr ? `, record ${result.rcr}` : `, refusal ${result.refusal}`}. ` +
          'Recovered using the original key without reexecuting the command. External delivery acknowledgement is not established. Recovery-only mode remains active; reconnect explicitly before reading or preparing new work.');
      } else status(`Outcome unknown (${result.state}). No request was reexecuted. Absence never proves non-commit. Keep the original receipt and check its outcome again; this credential cannot resend it.`);
      return;
    }
    if (['comment', 'append-comment'].includes(result.action)) {
      nodes.confirm.checked = false;
      if (result.terminal) {
        clearComments(result.outcome !== 'committed');
        status(`Canonical ${result.outcome}: transaction ${result.tx}${result.rcr ? `, record ${result.rcr}` : `, refusal ${result.refusal}`}. Load the latest conversation to observe the result. PR metadata and existing approvals are unchanged; external delivery is not established.`);
      } else status(`Comment outcome unknown (${result.state}). Keep the original request and recover or retry it unchanged.`);
      return;
    }
    if (['set-labels', 'add-labels'].includes(result.action)) {
      nodes.confirm.checked = false;
      if (result.terminal) {
        if (labelsPanel?.row.number === result.number) { labelsPanel.observed = null; labelsPanel.stale = true; }
        status(`Canonical ${result.outcome}: transaction ${result.tx}${result.rcr ? `, record ${result.rcr}` : `, refusal ${result.refusal}`}. ` +
          (result.action === 'add-labels' ? 'This receipt records the requested additions. ' : '') +
          'Reload the PR to observe its current labels before editing again. PR metadata, branch tips and existing approvals are unchanged; external delivery is not established.');
      } else status(`Labels outcome unknown (${result.state}). Keep the original request and recover or retry it unchanged.`);
      return;
    }
    nodes.confirm.checked = false; nodes.candidate.replaceChildren();
    if (result.terminal) {
      resolution.clear();
      clearChecks();
      if (selected) selected.stale = true;
      if (fastForward) fastForward.reason.textContent = 'A terminal decision was observed. Reload the PR explicitly before preparing another merge from current coordinates.';
    }
    status(result.terminal ? `Canonical ${result.outcome}: transaction ${result.tx}${result.rcr ? `, record ${result.rcr}` : `, refusal ${result.refusal}`}. ` +
      (result.reviewPolicyNote ? `Policy: ${result.reviewPolicyNote}. ` : '') +
      'External delivery acknowledgement is not established. Reload PR state explicitly.'
      : `Outcome unknown (${result.state}). No request was reexecuted. Absence never proves non-commit; keep and reuse the original request.`);
  }
  on('connection', 'submit', () => {
    const token = nodes.token.value; nodes.token.value = '';
    if (operation || client.busy) { status('Settle the current operation or disconnect before changing credentials.'); return; }
    const options = nodes['recovery-only'].checked
      ? { recoveryOnly: true, originalPrincipal: nodes['original-principal'].value } : {};
    clearViews();
    void run('connect', async guard => {
      await client.connect(token, options); guard();
      if (client.recoveryOnly) {
        status('Connected locally for outcome recovery only. The server will authenticate the selected principal on lookup. Import the original receipt or check the retained request; nothing has been sent.');
        return;
      }
      status('Connected locally. Loading the PR API requires its independent read grant. Recovery receipts can also be restored.');
      try { const result = await client.list(); guard(); renderList(result); }
      catch (error) { guard(); if (!client.connected) throw error; status(`Credential retained for recovery. PR listing was not available: ${error.message}`); }
    });
  });
  nodes['recovery-only'].addEventListener('change', controls);
  on('disconnect', 'click', disconnect);
  on('label-filter', 'submit', () => loadList());
  on('pr-search', 'submit', () => loadSearch());
  on('search-clear', 'click', () => { resetSearch(); nodes['label-filter-values'].value = ''; loadList(0, null, []); });
  on('refresh', 'click', () => listPage?.query
    ? loadSearch(listPage.query, { limit: listPage.reply.limit, maxScan: listPage.reply.max_scan }) : loadList());
  on('select-pr', 'submit', () => run('read', async guard => {
    const requested = number('select-number', 1); clearChecks(); client.cancelReads(); invalidateCandidate(); clearProposal(); selected = null;
    nodes.selected.replaceChildren(); nodes.snapshot.replaceChildren(); nodes.reviews.replaceChildren(); nodes['review-paging'].replaceChildren();
    const result = await client.show(requested, null, { render: true }); guard(); renderSelected(result); status('Selected an explicitly refreshed PR snapshot.');
  }));
  on('reviews-load', 'click', () => loadReviews());
  on('comments-load', 'click', () => loadComments());
  on('comment-general', 'click', () => {
    if (operation || client.busy || client.pending || !client.connected || client.recoveryOnly) return;
    inlineSelection = null; nodes.confirm.checked = false; controls();
    status('General conversation comment selected. Your draft body is preserved; no source anchor will be submitted.');
  });
  on('comment-form', 'submit', () => run('stage', async guard => {
    if (!selected || !conversation?.reply.found || conversation.reply.number !== selected.row.number) fail('Load the selected PR conversation first.');
    if (inlineSelection && (inlineSelection.row !== selected.row || inlineSelection.head !== selected.head || selected.stale || inlineSelection.stale)) fail('Reload the PR and select current source lines, or explicitly choose a general comment.');
    await client.stageAppendComment(selected.row.number, nodes['comment-body'].value, inlineSelection?.anchor); guard();
    nodes.confirm.checked = false;
    status(inlineSelection ? 'Source comment prepared locally. Review the exact path, side, lines, blob, PR version and comment body below, then send it explicitly.'
      : 'Comment prepared locally. Review its exact body below, then send it explicitly. Other comments can arrive without invalidating this request.');
  }));
  on('new-pr', 'click', () => {
    if (operation || !client.connected || client.recoveryOnly) return;
    clearChecks();
    clearComments();
    invalidateCandidate(); selected = null; labelsPanel = null; nodes.selected.replaceChildren(); nodes.snapshot.replaceChildren(); nodes.reviews.replaceChildren(); nodes['review-paging'].replaceChildren();
    for (const id of ['pr-number', 'source-ref', 'target-ref', 'source-tip', 'target-tip', 'title', 'body']) nodes[id].value = '';
    resetMetadataEncodings();
    nodes['expected-version'].value = '0'; nodes['object-format'].value = client.binding?.format ?? 'sha1'; nodes['metadata-action'].value = 'open';
    status('New PR proposal. Choose an explicit unused number and both exact tips; nothing has been submitted.'); controls();
  });
  on('metadata', 'submit', () => run('stage', async guard => {
    const fields = Object.fromEntries(Object.entries(metadataIds).map(([name, id]) => {
      if (name === 'source_ref' || name === 'target_ref') {
        const encoding = nodes[`${id}-encoding`].value;
        if (!['text', 'hex'].includes(encoding)) fail('Choose branch name text or exact lowercase hex bytes.');
        return [encoding === 'hex' ? `${name}_hex` : name, nodes[id].value];
      }
      return [name, name === 'expected_version' ? number(id) : nodes[id].value];
    }));
    await client.stageMetadata(number('pr-number', 1), nodes['metadata-action'].value, fields); guard(); nodes.confirm.checked = false;
    status('Metadata request prepared locally. Review the exact saved request, then explicitly send it.');
  }));
  on('prepare', 'submit', () => run('candidate', async guard => {
    if (!selected?.row?.data || selected.row.state !== 'open') fail('Select an open PR first.');
    const data = selected.row.data;
    const fields = { object_format: selected.format, pull_request_version: selected.row.version, policy_epoch: number('policy-epoch', 1),
      ...subjectReferences(data), source_tip: data.source_tip, target_tip: data.target_tip };
    nodes.candidate.replaceChildren(); resolution.clear();
    const rebasing = nodes['candidate-method'].value === 'rebase';
    const result = rebasing
      ? await client.prepareRebaseAndInspect(selected.row.number, fields, { upstream: nodes['rebase-upstream'].value,
        committer: nodes.committer.value, timestamp: number('timestamp'), empty: nodes['rebase-empty'].value,
        merge_profile: nodes['rebase-merge-profile'].value })
      : await client.prepareAndInspect(selected.row.number, fields,
        { author: nodes.author.value, committer: nodes.committer.value, timestamp: number('timestamp'), message: nodes.message.value },
        nodes['candidate-method'].value, nodes['candidate-profile'].value); guard();
    renderPreparation(result);
  }));
  on('resolution', 'submit', () => run('candidate', async guard => {
    const choices = await resolution.collect(guard); guard();
    const result = await client.resolveAndInspect(choices); guard();
    renderPreparation(result, true);
  }));
  for (const id of ['metadata', 'prepare']) nodes[id].addEventListener('input', invalidateCandidate);
  on('candidate-method', 'change', invalidateCandidate);
  on('candidate-profile', 'change', invalidateCandidate);
  on('rebase-empty', 'change', invalidateCandidate);
  on('rebase-merge-profile', 'change', invalidateCandidate);
  on('candidate-download', 'click', () => run('export', async () => { downloadText('frankengit-candidate.json', client.exportCandidate()); status('Candidate receipt exported without credentials. Its bytes must be inspected before another reviewer can act.'); }));
  on('inspection-download', 'click', () => run('export', async () => {
    const candidate = client.candidate; if (!candidate) fail('No inspected candidate.');
    const report = candidate.preparation ? { preparation: candidate.preparation, inspection: candidate.inspection } : candidate.inspection;
    downloadText('frankengit-candidate-inspection.json', JSON.stringify(report, null, 2)); status('Full inspection report exported. Binary object bodies remain excluded by the native report.');
  }));
  on('candidate-import', 'submit', () => run('candidate', async guard => {
    client.invalidateCandidate(); nodes.candidate.replaceChildren(); resolution.clear(); const serialized = await fileText(nodes['candidate-import-file']); guard();
    const result = await client.importCandidate(serialized); guard(); renderInspection(doc, nodes.candidate, result.reply);
    status('Imported candidate passed native reinspection. Review and merge remain separate explicit commands.');
  }));
  on('review', 'submit', () => run('stage', async guard => {
    await client.stageReview(nodes['review-action'].value, number('review-version'), nodes.reason.value); guard(); nodes.confirm.checked = false;
    status('Exact-candidate review prepared locally. The authenticated credential determines the reviewer, not this form.');
  }));
  on('merge', 'submit', () => run('stage', async guard => {
    if (candidateMethod(client.candidate) === 'fast-forward-only') {
      await client.stageInspectedFastForward(); guard(); nodes.confirm.checked = false;
      status('Fast-forward request prepared for the exact inspected source tip. Nothing sent. The node rechecks ancestry, both branch tips, the PR version and current branch protection before publication.');
    } else {
      const method = candidateMethod(client.candidate), reviewers = nodes['required-reviewers'].value.split(/[\s,]+/u).filter(Boolean);
      await client.stageMerge(reviewers); guard(); nodes.confirm.checked = false;
      const scopeNote = reviewers.length ? `with ${reviewers.length} additional caller-required reviewer(s)` : 'governed by canonical branch protection';
      status(`${method === 'rebase' ? 'Rebase merge' : method === 'squash' ? 'Squash' : 'Merge'} request prepared locally (${scopeNote}). The node will recheck current authority and all gates at publication.`);
    }
  }));
  nodes.confirm.addEventListener('change', controls);
  on('send', 'click', () => run('send', async guard => {
    if (!nodes.confirm.checked) fail('Explicitly confirm the saved request before sending.');
    nodes.confirm.checked = false; const result = await client.send(); guard(); renderTerminal(result);
  }));
  on('recover', 'click', () => run('recover', async guard => { const result = await client.recover(); guard(); renderTerminal(result); }));
  on('discard', 'click', () => run('discard', async () => { client.discardUnsent(); nodes.confirm.checked = false; status('Never-exported, never-dispatched draft discarded.'); }));
  on('receipt-download', 'click', () => run('export', async () => {
    downloadText('frankengit-pr-recovery.json', client.exportReceipt());
    status(client.recoveryOnly
      ? 'Original recovery receipt exported without either token. It retains the original command, key and credential fingerprint. Keep it private; this page remains lookup-only, and the copy may still be submitted elsewhere with the original credential.'
      : 'Recovery receipt exported without the token. It contains private command and candidate data. Keep the original credential; this copy may be submitted elsewhere.');
  }));
  on('receipt-import', 'submit', () => run('restore', async guard => {
    const serialized = await fileText(nodes['receipt-import-file']); guard(); await client.restoreReceipt(serialized); guard(); nodes.confirm.checked = false;
    status(client.recoveryOnly
      ? 'Original request restored for outcome lookup only. Its key, fingerprint and bytes are unchanged. No mutation was sent; this credential cannot resend the command.'
      : 'Exact request restored. Check its original outcome or explicitly retry the same bytes; no mutation has been sent by importing it.');
  }));
  doc.defaultView.addEventListener('beforeunload', event => {
    if (client.pending || client.busy) { event.preventDefault(); event.returnValue = ''; }
  });
  doc.defaultView.addEventListener('pagehide', disconnect);
  status('Connect with a repository token. Credentials remain only in page memory.'); controls();
  return { client, disconnect, loadPr, loadList, loadSearch, loadReviews, loadComments };
}

// Review-protection administration has its own connection and native client.
// A PR-read/review token is never borrowed, and a displayed policy is evidence,
// not permission to publish. Only an explicitly confirmed saved intent is sent.
export function mountProtection(doc, { href = doc.defaultView.location.href, fetchImpl = globalThis.fetch,
  cryptoImpl = globalThis.crypto, downloadImpl = null } = {}) {
  const parent = doc.getElementById('pr-collaboration');
  if (!parent || doc.getElementById('protection-panel')) fail('Protection needs one PR shell and may only be mounted once.');
  const client = new ProtectionClient({ href, fetchImpl, cryptoImpl }), download = downloadImpl ?? downloader(doc);
  const panel = element(doc, 'details'); panel.id = 'protection-panel';
  item(doc, panel, 'summary', 'Repository review and CI protection — administrator');
  item(doc, panel, 'p', 'Inspect the complete native policy, then propose a complete replacement. Omitted branches lose protection; omitted administrators lose policy administration. The node checks current authority. First installation is trusted-local only.');
  const nodes = {}, rows = [];
  let operation = false, generation = 0, rowNumber = 0, preview = null;
  const named = (parent, tag, name, label = '') => {
    const el = item(doc, parent, tag, label); el.id = `protection-${name}`; nodes[name] = el; return el;
  };
  const field = (parent, name, label, tag = 'input') => {
    const wrapper = item(doc, parent, 'label', label), input = named(wrapper, tag, name);
    if (tag === 'input') input.type = 'text';
    input.autocomplete = 'off'; input.spellcheck = false; return input;
  };
  const button = (parent, name, label) => { const el = named(parent, 'button', name, label); el.type = 'button'; return el; };
  const connection = named(panel, 'form', 'connection'); connection.autocomplete = 'off';
  const token = field(connection, 'token', 'Independent protection bearer token'); token.type = 'password'; token.maxLength = 64;
  const person = field(connection, 'principal', 'Intended authenticated principal ID (independently known)'); person.maxLength = 32;
  const recoveryOnly = field(connection, 'recovery-only', 'Recovery only, including a rotated credential'); recoveryOnly.type = 'checkbox';
  button(connection, 'connect', 'Connect protection credential').type = 'submit';
  button(panel, 'disconnect', 'Disconnect protection credential');
  named(panel, 'p', 'mode');
  const statusNode = named(panel, 'p', 'status'); statusNode.setAttribute('role', 'status'); statusNode.setAttribute('aria-live', 'polite');
  button(panel, 'load', 'Load complete protection policy — read only');
  named(panel, 'pre', 'snapshot');
  const editor = named(panel, 'form', 'editor');
  item(doc, editor, 'h3', 'Complete replacement');
  const administrators = field(editor, 'administrators', 'All policy administrators, one principal ID per line', 'textarea');
  administrators.maxLength = 32 * 33; administrators.rows = 4;
  named(editor, 'div', 'branches');
  button(editor, 'add-branch', 'Add protected branch');
  const clear = field(editor, 'clear', 'Explicitly remove ALL branch protection and the repository ref policy (requires no branch rules)'); clear.type = 'checkbox';
  button(editor, 'preview', 'Preview all changes — do not prepare or send').type = 'submit';
  named(panel, 'pre', 'changes');
  button(panel, 'stage', 'Prepare this exact preview — do not send');
  named(panel, 'pre', 'pending');
  const confirm = field(panel, 'confirm', 'I have reviewed the saved complete replacement and authorize this exact Send/Retry'); confirm.type = 'checkbox';
  button(panel, 'send', 'Send/Retry original protection request');
  button(panel, 'recover', 'Look up original protection outcome — do not resend');
  button(panel, 'discard', 'Discard never-sent, never-exported draft');
  button(panel, 'export', 'Download original protection recovery receipt');
  item(doc, panel, 'p', 'Recovery receipts contain private policy data, but no bearer token. Save one before leaving after preparing a request. A timeout, disconnect or absent outcome never proves non-commit.');
  parent.append(panel);
  const status = message => { statusNode.textContent = displayText(message); };
  const pendingView = () => {
    const pending = client.pending;
    if (!pending) { nodes.pending.textContent = 'No prepared protection request.'; return; }
    const intent = pending.intent;
    nodes.pending.textContent = displayText(`SAVED COMPLETE REPLACEMENT — edits cannot change this request\n` +
      `Origin: ${intent.origin}\nRoute: ${intent.route}\nPrincipal: ${intent.principal}\nKey: ${intent.key}\n` +
      `Tenant: ${intent.source.scope.tenant}\nRepository: ${intent.source.scope.repository}\nIncarnation: ${intent.source.scope.incarnation}\n` +
      `Source head: ${intent.source.head}\nExpected version: ${intent.source.version}\nExpected epoch: ${intent.source.epoch}\n` +
      `Dispatch attempted: ${pending.sent}; receipt exported: ${pending.exported}; clear all: ${intent.clear}\n` +
      `Changes:\n${JSON.stringify(protectionChanges(intent.source.policy, intent.replacement), null, 2)}\n` +
      `Complete replacement:\n${JSON.stringify(intent.replacement, null, 2)}`);
  };
  function controls() {
    const busy = operation || client.busy, pending = client.pending;
    const ordinary = client.connected && !client.recoveryOnly;
    const editable = ordinary && !busy && !pending && Boolean(client.observed?.policy);
    for (const input of [token, person, recoveryOnly, nodes.connect]) input.disabled = busy;
    nodes.mode.textContent = !client.connected ? 'Disconnected. No protection credential is active.' : client.recoveryOnly
      ? 'RECOVERY ONLY. Only the retained original outcome may be read; no policy read, replacement preparation or resend is allowed.'
      : 'Ordinary protection connection. Connecting locally does not establish an authenticated role or grant.';
    nodes.load.disabled = !ordinary || busy || Boolean(pending);
    for (const input of [administrators, clear, nodes['add-branch'], nodes.preview]) input.disabled = !editable;
    for (const row of rows) {
      for (const input of [row.reference, row.reviewers, row.approvals, row.requireQueue, row.remove, row.addCheck]) input.disabled = !editable;
      row.addCheck.disabled ||= row.checks.length + row.candidateChecks.length >= 32;
      for (const check of row.checks) for (const input of [...Object.values(check.fields), check.remove]) input.disabled = !editable;
    }
    nodes['add-branch'].disabled ||= rows.length >= 64;
    nodes.stage.disabled = !editable || !preview;
    confirm.disabled = !ordinary || busy || !pending;
    if (!ordinary || !pending) confirm.checked = false;
    nodes.send.disabled = !ordinary || busy || !pending || !confirm.checked;
    nodes.recover.disabled = !client.connected || busy || !pending;
    nodes.discard.disabled = !ordinary || busy || !pending || pending.sent || pending.exported;
    nodes.export.disabled = busy || !pending;
    pendingView();
  }
  function clearEditor() {
    preview = null; rows.length = 0; nodes.branches.replaceChildren(); administrators.value = '';
    clear.checked = false; confirm.checked = false; nodes.changes.textContent = ''; nodes.snapshot.textContent = '';
  }
  function changed() {
    preview = null; nodes.changes.textContent = 'Inputs changed. Preview the complete replacement again.';
    confirm.checked = false; controls();
  }
  function addRow(data = { reference_hex: '', required_reviewers: [] }) {
    if (rows.length >= 64) fail('At most 64 branch rules can be edited.');
    const group = element(doc, 'fieldset'); nodes.branches.append(group);
    item(doc, group, 'legend', `Protected branch ${++rowNumber}`);
    const refLabel = item(doc, group, 'label', 'Exact branch bytes, lowercase hexadecimal (including refs/heads/)');
    const reference = item(doc, refLabel, 'input'); reference.type = 'text'; reference.maxLength = 2048;
    reference.autocomplete = 'off'; reference.spellcheck = false; reference.value = data.reference_hex;
    const readable = item(doc, group, 'pre', data.reference_hex ? `Display only: ${displayBytes(data.reference_hex)}` : 'Enter exact branch bytes.');
    const reviewersLabel = item(doc, group, 'label', 'Eligible reviewer IDs for this branch, one per line');
    const reviewers = item(doc, reviewersLabel, 'textarea'); reviewers.rows = 3; reviewers.maxLength = 32 * 33;
    reviewers.spellcheck = false; reviewers.value = data.required_reviewers.join('\n');
    const approvalsLabel = item(doc, group, 'label', 'Approvals needed — leave blank to require all listed reviewers');
    const approvals = item(doc, approvalsLabel, 'input'); approvals.type = 'number';
    approvals.min = '0'; approvals.max = '32'; approvals.step = '1'; approvals.autocomplete = 'off';
    approvals.value = Object.hasOwn(data, 'required_approvals') ? String(data.required_approvals) : '';
    const quorum = item(doc, group, 'p');
    const describeQuorum = () => {
      const count = reviewers.value.split(/[\r\n,]+/u).filter(value => value !== '').length;
      const needed = approvals.value === '' ? count : approvals.value;
      quorum.textContent = `${needed} of ${count} listed reviewers must approve the exact candidate. The PR opener and merge submitter cannot contribute votes. Other reviewers do not veto a satisfied quorum.`;
    };
    describeQuorum();
    const queueLabel = item(doc, group, 'label', 'Require an authenticated canonical merge queue landing targeting this branch');
    const requireQueue = item(doc, queueLabel, 'input'); requireQueue.type = 'checkbox';
    requireQueue.setAttribute('data-require-merge-queue', 'true'); requireQueue.checked = data.require_merge_queue === true;
    item(doc, group, 'p', 'When a merge queue is required, direct ref writes and ordinary PR merges cannot update this branch. Every review and workflow check requirement still applies.');
    const remove = item(doc, group, 'button', 'Remove this branch rule'); remove.type = 'button';
    item(doc, group, 'h4', 'Required workflow checks');
    item(doc, group, 'p', 'Every listed check must succeed for the exact candidate commit. Choose the source branch, publisher, workflow graph and job to require. Review requirements continue to apply alongside these checks.');
    const checks = item(doc, group, 'div');
    const addCheck = item(doc, group, 'button', 'Add required workflow check'); addCheck.type = 'button';
    const candidateChecks = structuredClone(data.required_candidate_checks ?? []);
    const pathReviews = structuredClone(data.path_reviews ?? []);
    const allowedMergeMethods = data.allowed_merge_methods ? structuredClone(data.allowed_merge_methods) : null;
    const approvalSurvival = data.approval_survival ?? null;
    if (pathReviews.length) {
      item(doc, group, 'h4', 'Required path reviews');
      item(doc, group, 'p', 'These additional path quorums are retained while editing this branch. Use the protection administration page, CLI or API to change them. Removing this branch removes its path requirements; inspect the complete replacement preview.');
      item(doc, group, 'pre', displayText(JSON.stringify(pathReviews, null, 2)));
    }
    if (candidateChecks.length) {
      item(doc, group, 'h4', 'Required unpublished candidate checks');
      item(doc, group, 'p', 'These exact requirements are retained while editing this branch. Use the protection CLI or API to change the selectors. Removing this branch rule removes its candidate requirements; inspect the complete replacement preview.');
      item(doc, group, 'pre', displayText(JSON.stringify(candidateChecks, null, 2)));
    }
    if (allowedMergeMethods) {
      item(doc, group, 'p', `Allowed merge methods: ${allowedMergeMethods.join(', ')}. Retained while editing this branch; use the protection CLI or API to change them.`);
    }
    if (approvalSurvival) {
      item(doc, group, 'p', `Approval survival rule: ${approvalSurvival}. Retained while editing this branch; use the protection CLI or API to change it.`);
    }
    const row = { reference, reviewers, approvals, requireQueue, remove, checks: [], candidateChecks, pathReviews, allowedMergeMethods, approvalSurvival, addCheck }; rows.push(row);
    let checkNumber = 0;
    function appendCheck(selected = { source_ref_hex: '', publisher: '', graph_root: '', job: '' }) {
      if (row.checks.length + row.candidateChecks.length >= 32) fail('At most 32 ordinary and candidate workflow checks combined can be required per branch.');
      const holder = item(doc, checks, 'div'); holder.setAttribute('data-required-check-row', 'true');
      item(doc, holder, 'h5', `Required check ${++checkNumber}`);
      const fields = {};
      for (const [name, label, maximum] of [
        ['source_ref_hex', 'Exact CI source branch bytes, lowercase hexadecimal (including refs/heads/)', 2048],
        ['publisher', 'Trusted check publisher principal ID', 32],
        ['graph_root', 'Exact workflow graph hash, 64 lowercase hexadecimal characters', 64],
        ['job', 'Exact job name, including any spaces or Unicode (at most 1024 UTF-8 bytes)', 1024],
      ]) {
        const labelNode = item(doc, holder, 'label', label), input = item(doc, labelNode, 'input');
        input.type = 'text'; input.autocomplete = 'off'; input.spellcheck = false; input.maxLength = maximum;
        input.setAttribute('data-required-check-field', name); input.value = selected[name];
        input.addEventListener('input', changed); fields[name] = input;
      }
      const removeCheck = item(doc, holder, 'button', 'Remove this required check'); removeCheck.type = 'button';
      const check = { fields, remove: removeCheck }; row.checks.push(check);
      removeCheck.addEventListener('click', event => {
        event.preventDefault();
        if (operation || client.busy || !rows.includes(row) || !row.checks.includes(check)) return;
        try { requireDraftAccess(); row.checks.splice(row.checks.indexOf(check), 1); holder.remove(); changed(); }
        catch (error) { status(error.message); }
      });
    }
    for (const check of data.required_checks ?? []) appendCheck(check);
    addCheck.addEventListener('click', event => {
      event.preventDefault();
      if (operation || client.busy || !rows.includes(row)) return;
      try { requireDraftAccess(); appendCheck(); changed(); }
      catch (error) { status(error.message); }
    });
    reference.addEventListener('input', () => {
      readable.textContent = 'Edited exact branch bytes; inspect the complete replacement in the preview.'; changed();
    });
    reviewers.addEventListener('input', () => { describeQuorum(); changed(); });
    approvals.addEventListener('input', () => { describeQuorum(); changed(); });
    requireQueue.addEventListener('change', changed);
    remove.addEventListener('click', event => {
      event.preventDefault();
      if (operation || client.busy || client.pending || !client.connected || client.recoveryOnly || !client.observed?.policy) return;
      if (!rows.includes(row)) return;
      rows.splice(rows.indexOf(row), 1); group.remove(); changed();
    });
  }
  const people = input => {
    if (input.value.length > 32 * 33) fail('A principal list exceeds its editing limit.');
    // Newline and comma separate IDs; principal validation never trims or
    // repairs a malformed ID. The wire policy validator remains authoritative.
    return input.value.split(/[\r\n,]+/u).filter(value => value !== '');
  };
  function approvalCount(value) {
    if (!/^(0|[1-9][0-9]?)$/.test(value)) fail('Use a whole approval count, or leave it blank for all reviewers.');
    return Number(value);
  }
  function draft() {
    if (rows.some(row => row.approvals.validity?.badInput)) fail('Use a whole approval count, or leave it blank for all reviewers.');
    if (rows.some(row => row.reference.value.length > 2048)) fail('A branch byte string exceeds its editing limit.');
    return { replacement: protectionPolicy({ administrators: people(administrators),
      branches: rows.map(row => ({ reference_hex: row.reference.value, required_reviewers: people(row.reviewers),
        ...(row.checks.length ? { required_checks: row.checks.map(check => Object.fromEntries(
          Object.entries(check.fields).map(([name, input]) => [name, input.value]))) } : {}),
        ...(row.candidateChecks.length ? { required_candidate_checks: structuredClone(row.candidateChecks) } : {}),
        ...(row.pathReviews.length ? { path_reviews: structuredClone(row.pathReviews) } : {}),
        ...(row.approvals.value !== '' ? { required_approvals: approvalCount(row.approvals.value) } : {}),
        ...(row.requireQueue.checked ? { require_merge_queue: true } : {}),
        ...(row.allowedMergeMethods ? { allowed_merge_methods: structuredClone(row.allowedMergeMethods) } : {}),
        ...(row.approvalSurvival && (people(row.reviewers).length > 0 || row.pathReviews.length > 0) ? { approval_survival: row.approvalSurvival } : {}) })),
      ...(!clear.checked && client.observed?.policy?.ref_policy ? { ref_policy: client.observed.policy.ref_policy } : {}) }), clear: clear.checked };
  }
  function requireDraftAccess() {
    if (!client.connected || client.recoveryOnly || client.pending || !client.observed?.policy) fail('Load an installed policy with an ordinary protection connection and no pending request.');
  }
  async function run(action) {
    if (operation || client.busy) { status('A protection operation is still settling. The original request is not replaced.'); return; }
    const id = ++generation; operation = true; controls();
    const guard = () => { if (id !== generation) fail('Protection view superseded.'); };
    try { await action(guard); }
    catch (error) {
      if (id === generation) {
        if (!client.connected) clearEditor();
        status(`${error.message || 'Protection operation unavailable.'}${client.pending?.sent || error.outcomeUnknown
          ? ' Outcome remains unknown. Keep the original receipt and key; absence or disconnect does not prove non-commit.' : ''}`);
      }
    } finally {
      if (id === generation) operation = false;
      controls();
    }
  }
  function disconnect() {
    generation++; operation = false; client.disconnect(); token.value = ''; person.value = ''; clearEditor(); controls();
    status(client.pending ? 'Disconnected. The original request remains in memory. Export its receipt before leaving; no rollback is inferred.'
      : 'Disconnected. Protection credentials and policy views cleared.');
  }
  function terminal(result) {
    confirm.checked = false;
    if (result.terminal) {
      clearEditor();
      status(`Canonical ${result.outcome}: transaction ${result.tx}, sequence ${result.sequence}, ` +
        (result.rcr ? `record ${result.rcr}. ` : `refusal ${result.refusal}. `) +
        'External delivery acknowledgement is not established. Reload the complete policy explicitly before preparing another replacement.');
    } else status(`Outcome unknown (${result.state}). No command was reexecuted. Keep the original request; absence does not prove non-commit.`);
  }
  const on = (name, event, handler) => nodes[name].addEventListener(event, ev => { ev.preventDefault(); return handler(); });
  on('connection', 'submit', () => {
    const credential = token.value, principal = person.value, mode = recoveryOnly.checked; token.value = '';
    return run(async guard => {
      clearEditor(); await client.connect(credential, principal, { recoveryOnly: mode }); guard();
      status(mode ? 'Connected locally for original-outcome recovery only. The server must authenticate the independently entered principal.'
        : 'Connected locally. Load the complete native protection policy explicitly; no request has been sent.');
    });
  });
  on('disconnect', 'click', disconnect);
  on('load', 'click', () => run(async guard => {
    if (!client.connected || client.recoveryOnly || client.pending) fail('Ordinary access with no pending request is required to reload protection.');
    clearEditor(); const source = await client.load(); guard();
    nodes.snapshot.textContent = displayText(`Tenant: ${source.scope.tenant}\nRepository: ${source.scope.repository}\nIncarnation: ${source.scope.incarnation}\n` +
      `Object format: ${source.scope.format}\nSource head: ${source.head}\nPolicy version: ${source.version}\nPolicy epoch: ${source.epoch}\n` +
      `Complete policy:\n${JSON.stringify(source.policy, null, 2)}`);
    if (!source.policy) { status('No policy is installed. Remote bootstrap is forbidden; first installation is trusted-local only.'); return; }
    if (source.policy.ref_policy) nodes.snapshot.textContent += displayText(`\nEnforced repository ref policy: ${source.policy.ref_policy.snapshot_id}\nThis editor preserves its exact snapshot unless clear-all is selected.`);
    administrators.value = source.policy.administrators.join('\n');
    for (const row of source.policy.branches) addRow(row);
    status(source.policy.branches.length || source.policy.ref_policy ? 'Complete installed policy loaded. Editing and previewing do not publish.'
      : 'Installed policy has no protected branches. Administrators still exist; this is not an uninstalled policy.');
  }));
  administrators.addEventListener('input', changed); clear.addEventListener('change', changed);
  on('add-branch', 'click', () => {
    if (operation || client.busy) return;
    try { requireDraftAccess(); addRow(); changed(); } catch (error) { status(error.message); }
  });
  on('editor', 'submit', () => run(async () => {
    requireDraftAccess(); preview = null; nodes.changes.textContent = '';
    const proposed = draft();
    if (proposed.clear !== (proposed.replacement.branches.length === 0 && !proposed.replacement.ref_policy)) fail('An empty protection policy needs explicit clear-all confirmation; clear-all cannot accompany branch rules or a ref policy.');
    const source = client.observed;
    preview = { ...proposed, source };
    nodes.changes.textContent = displayText(`PREVIEW ONLY — no request prepared or sent\nExpected version: ${source.version}\nExpected epoch: ${source.epoch}\n` +
      `Clear ALL branch protection and ref policy: ${proposed.clear}\n` +
      `All changes:\n${JSON.stringify(protectionChanges(source.policy, proposed.replacement), null, 2)}\n` +
      `Complete replacement:\n${JSON.stringify(proposed.replacement, null, 2)}`);
    status('Review every administrator, branch, reviewer and required-check addition and removal. Omitted entries are deleted, not preserved. Prepare explicitly to save this exact preview.');
  }));
  on('stage', 'click', () => run(async guard => {
    requireDraftAccess();
    if (!preview || JSON.stringify(draft()) !== JSON.stringify({ replacement: preview.replacement, clear: preview.clear }) ||
        JSON.stringify(client.observed) !== JSON.stringify(preview.source)) fail('Inputs or the source policy changed. Preview again before preparing.');
    await client.stage(preview.replacement, preview.clear); guard(); preview = null; confirm.checked = false;
    status('Exact protection replacement prepared locally, not sent. Inspect the saved request, save its receipt, then explicitly confirm Send/Retry.');
  }));
  confirm.addEventListener('change', controls);
  on('send', 'click', () => run(async guard => {
    if (!client.connected || client.recoveryOnly || !client.pending || !confirm.checked) fail('Explicitly confirm the original request using an ordinary protection connection.');
    confirm.checked = false; const result = await client.send(); guard(); terminal(result);
  }));
  on('recover', 'click', () => run(async guard => { const result = await client.recover(); guard(); terminal(result); }));
  on('discard', 'click', () => run(async () => {
    if (!client.connected || client.recoveryOnly) fail('Discard requires an ordinary protection connection.');
    client.discardUnsent(); changed(); status('Never-dispatched, never-exported draft discarded. Preview the complete replacement again before preparing.');
  }));
  on('export', 'click', () => run(async () => {
    download('frankengit-protection-recovery.json', client.exportReceipt());
    status('Original recovery receipt exported without the bearer token. Keep it private and retain the original credential; the command may be submitted elsewhere.');
  }));
  doc.defaultView.addEventListener('beforeunload', event => {
    if (client.pending || client.busy || operation) { event.preventDefault(); event.returnValue = ''; }
  });
  doc.defaultView.addEventListener('pagehide', disconnect);
  status('Connect independently for protection administration. No protection request runs automatically.'); controls();
  return { client, disconnect };
}

if (typeof document !== 'undefined' && document.getElementById('pr-collaboration')) {
  mountPulls(document);
  mountProtection(document);
  mountReviewDismissal(document);
}
