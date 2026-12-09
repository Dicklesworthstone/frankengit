import { supportsCommitPatch } from './history-changes.mjs';
import { HistoryClient, HISTORICAL_FILE_LIMIT } from './history.mjs';
import { bytePath, messageQuery, HISTORY_LIMITS } from './history-data.mjs';
import { decimal, oid, text, utf8, hex, unhex } from './pulls-core.mjs';
const LINE_PAGE = 200, PREVIEW_BYTES = 65536;
const COMPARE_PAGE = 25, COMPARE_HUNKS = 128, COMPARE_BYTES = 512 * 1024;
const visible = value => String(value).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu,
  char => `\\u{${char.codePointAt(0).toString(16)}}`);
export function bytePreview(encoded, maximum = PREVIEW_BYTES) {
  const bytes = unhex(encoded), prefix = bytes.subarray(0, maximum);
  let value;
  try { value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(prefix); }
  catch { value = `Raw hex bytes:\n${hex(prefix)}`; }
  return visible(value) + (prefix.length < bytes.length ? `\n[Preview clipped at ${prefix.length} of ${bytes.length} bytes; download the validated response for this range.]` : '');
}
function pathLabel(path) { return path === null ? '/' : `${bytePreview(path, 4096)} [hex:${path}]`; }
function components(path) {
  if (path === null) return [];
  const bytes = unhex(path); let at = 0; const parts = [];
  for (let i = 0; i <= bytes.length; i++) if (i === bytes.length || bytes[i] === 47) { parts.push(hex(bytes.subarray(at, i))); at = i + 1; }
  return parts;
}
export function mountHistory(doc, options = {}) {
  const client = options.client ?? new HistoryClient({ href: options.href ?? globalThis.location.href, fetchImpl: options.fetchImpl, cryptoImpl: options.cryptoImpl });
  const get = id => { const node = doc.getElementById(id); if (!node) throw new Error(`Missing history control ${id}`); return node; };
  const ids = ['connect', 'token', 'ref', 'format', 'mode', 'open', 'disconnect', 'snapshot', 'query', 'path', 'path-kind', 'message', 'message-kind', 'limit', 'scan-limit',
    'log', 'first', 'end', 'blame', 'status', 'cancel', 'download', 'breadcrumbs', 'content', 'paging',
    'compare', 'before-ref', 'before-tip', 'compare-mode', 'compare-paths', 'compare-path-kind', 'compare-run'];
  const ui = Object.fromEntries(ids.map(id => [id, get(`history-${id}`)]));
  let revision = 0, raw = null, compared = null;
  const downloadUrls = new Set();
  const node = (tag, value) => { const n = doc.createElement(tag); if (value !== undefined) n.textContent = visible(value); return n; };
  function button(label, action) {
    const n = node('button', label), current = revision; n.type = 'button';
    n.addEventListener('click', () => { if (current === revision) return action(); }); return n;
  }
  function clear() { raw = null; for (const id of ['content', 'paging', 'breadcrumbs']) ui[id].replaceChildren(); ui.download.disabled = true; }
  function sync() {
    const selected = client.selection;
    ui.snapshot.textContent = selected ? `Reference: ${visible(selected.ref)}\nFormat: ${selected.object_format}\nRepository: ${selected.scope.repository}\nIncarnation: ${selected.scope.incarnation}\nAuthority snapshot: ${selected.head}\nCurrent ref tip: ${selected.tip}` : '';
    for (const id of ['log', 'blame', 'compare-run']) ui[id].disabled = !selected;
    ui.open.disabled = !client.connected;
  }
  function forgetInputs() { for (const id of ['token', 'ref', 'path', 'message', 'end', 'before-ref', 'before-tip', 'compare-paths']) ui[id].value = ''; ui.first.value = '0'; }
  function disconnect() { compared = null; revision++; for (const url of downloadUrls) URL.revokeObjectURL(url); downloadUrls.clear(); client.disconnect(); clear(); forgetInputs(); sync(); ui.status.textContent = 'Disconnected. Token and displayed repository data cleared.'; }
  function cancel() { compared = null; revision++; client.cancel(); clear(); sync(); ui.status.textContent = 'Read cancelled; no repository mutation was attempted.'; }
  async function run(work, render, keepBlame = false) {
    const current = ++revision; if (!keepBlame) client.cancel(); clear(); sync(); ui.status.textContent = 'Reading and checking one pinned repository snapshot…';
    try {
      const result = await work(); if (revision !== current) return;
      render(result); raw = result.raw; ui.download.disabled = false; sync();
    } catch (error) {
      if (revision !== current) return;
      client.cancel(); clear(); if (!client.connected) forgetInputs(); sync(); ui.status.textContent = error.message;
      // The complete graph is bounded; a long history can exceed it while the first-parent view still pages. Say so; never switch views silently.
      if (error.status === 413 && ui.mode.value === 'all') ui.status.textContent += ' To page through recent commits, choose the recent first-parent chain under History view and open the reference again.';
    }
  }
  function path(root = false) {
    if (root && ui.path.value === '') return null;
    if (!['text', 'hex'].includes(ui['path-kind'].value)) throw new Error('Choose a path encoding.');
    return bytePath(ui['path-kind'].value === 'hex' ? ui.path.value : hex(utf8.encode(text(ui.path.value, 4096, 'repository path'))));
  }
  function message() {
    if (ui.message.value === '') return null;
    if (!['text', 'hex'].includes(ui['message-kind'].value)) throw new Error('Choose a message encoding.');
    return messageQuery(ui['message-kind'].value === 'hex' ? ui.message.value : hex(utf8.encode(text(ui.message.value, HISTORY_LIMITS.messageQuery, 'commit message query'))));
  }
  function commitView(commit) {
    const section = node('article'); section.className = 'commit'; section.append(node('h3', commit.id), node('pre', bytePreview(commit.message_hex, 4096)));
    const details = node('details'); details.append(node('summary', 'Exact commit body — identities are untrusted claims'), node('pre', bytePreview(commit.body_hex, 8192)));
    section.append(details, button('Browse this commit tree', () => historical('tree', commit.id)));
    let parentNumber;
    if (commit.parents.length > 1) {
      const label = node('label', `Compare against parent (1–${commit.parents.length}, stored Git order)`);
      parentNumber = node('input'); parentNumber.type = 'number'; parentNumber.value = '1'; parentNumber.min = '1'; parentNumber.max = String(commit.parents.length);
      label.append(parentNumber); section.append(label);
    }
    section.append(button('Show changed paths', () => run(() => {
      const index = parentNumber ? decimal(parentNumber.value, 'parent number', 1) - 1 : 0;
      if (parentNumber && index >= commit.parents.length) throw new Error('Choose a recorded parent.');
      return client.commitChanges(commit.id, commit.parents[index] ?? null);
    }, renderCommitChanges)));
    return section;
  }
  function renderCommitChanges(result, offset = 0) {
    clear(); raw = result.raw; ui.download.disabled = false;
    const report = result.raw, end = Math.min(offset + COMPARE_PAGE, report.changes.length);
    ui.content.append(node('h2', 'Changed paths in commit'), node('p', `Commit: ${report.commit}`),
      node('p', report.parent === null ? 'Root commit compared with an empty tree.' : `Compared with parent: ${report.parent}`));
    if (report.parent !== null && !report.parent_header_checked) {
      ui.content.append(node('p', 'The historical source service supplied the parent root at this snapshot. Its commit header was outside the displayed history page.'));
    }
    const table = node('table'), heading = node('tr');
    for (const title of ['Path', 'Change', 'Before', 'After', 'Diff']) heading.append(node('th', title));
    table.append(heading);
    for (const row of report.changes.slice(offset, end)) {
      const tr = node('tr');
      const how = !row.before ? 'Added' : !row.after ? 'Deleted' : row.before.kind !== row.after.kind ? 'Kind or mode changed' : 'Modified';
      tr.append(node('td', pathLabel(row.path_hex)), node('td', how));
      for (const side of ['before', 'after']) {
        const entry = row[side], cell = node('td');
        if (entry) {
          cell.append(node('span', `${entry.kind} ${entry.object_id}`));
          if (entry.kind !== 'gitlink') {
            cell.append(button(`Open ${side}`, () => changedSource(result, row, side)));
          }
        }
        tr.append(cell);
      }
      const diff = node('td');
      if (supportsCommitPatch(row)) diff.append(button('Show unified diff', () => changedPatch(result, row, offset)));
      tr.append(diff); table.append(tr);
    }
    ui.content.append(table);
    if (!report.changes.length) ui.content.append(node('p', 'No changed paths.'));
    if (offset > 0) ui.paging.append(button('Previous changed paths', () => renderCommitChanges(result, Math.max(0, offset - COMPARE_PAGE))));
    if (end < report.changes.length) ui.paging.append(button('Next changed paths', () => renderCommitChanges(result, end)));
    ui.status.textContent = `${report.changes.length} changed paths. Expanded directory listings matched their Git tree IDs.`;
  }
  async function changedPatch(result, row, offset) {
    const report = result.raw, current = revision + 1;
    await run(() => client.commitPatch(report.commit, report.parent, row.path_hex), patch => {
      const { bytes, raw } = patch;
      ui.content.append(node('h2', `Unified diff: ${pathLabel(raw.path_hex)}`),
        node('p', `Parent: ${raw.parent ?? '(empty tree)'}. Commit: ${raw.commit}.`));
      if (raw.parent !== null && !raw.parent_header_checked) ui.content.append(node('p', 'The historical service supplied the parent root at this snapshot.'));
      ui.content.append(node('pre', new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes.subarray(0, PREVIEW_BYTES))));
      if (bytes.length > PREVIEW_BYTES) ui.content.append(node('p', `Showing the first ${PREVIEW_BYTES} of ${bytes.length} patch bytes.`));
      ui.content.append(button('Download exact patch', () => downloadBytes(`frankengit-${raw.commit}.patch`, bytes)));
      ui.status.textContent = `${raw.hunks} hunks. Complete file bytes checked against their Git blob IDs.`;
    });
    if (current === revision && client.selection) ui.breadcrumbs.append(button('Back to changed paths', () => renderCommitChanges(result, offset)));
  }
  function changedSource(result, row, side, options = {}) {
    const report = result.raw, entry = row[side], commit = side === 'before' ? report.parent : report.commit;
    const root = side === 'before' ? report.parent_tree : report.root_tree;
    return run(() => client.historical(entry.kind === 'directory' ? 'tree' : 'blob', commit, row.path_hex, options), page => {
      const algorithm = report.selection.object_format;
      if (oid(page.source.root_tree, algorithm) !== root || oid(page.source.object_id, algorithm) !== entry.object_id ||
          (page.query.kind === 'blob' && page.source.kind !== entry.kind)) throw new Error('Opened source differs from the changed path.');
      renderSource(page, next => changedSource(result, row, side, next));
      ui.breadcrumbs.append(button('Back to changed paths', () => renderCommitChanges(result)));
    });
  }
  function renderLog(result) {
    if (result.first_parent && result.message_contains_hex !== undefined) {
      ui.content.append(node('h2', 'Recent commit message matches'),
        node('pre', bytePreview(result.message_contains_hex, HISTORY_LIMITS.messageQuery)),
        node('p', `Examined ${result.scannedCommits} commits starting at first-parent offset ${result.after}. Found ${result.commits.length} matches on this page.`));
      for (const commit of result.commits) ui.content.append(commitView(commit));
      const applied = { first_parent: true, message_contains_hex: result.message_contains_hex, limit: result.limit, scan_limit: result.scan_limit };
      if (result.after > 0) ui.paging.append(button('Restart message search', () => log(applied)));
      if (result.nextCursor !== null) ui.paging.append(button('Search older commits', () => log({ ...applied, cursor: result.nextCursor })));
      const stops = { root_reached: 'Reached the first-parent root.', commit_limit: 'Reached the 4,096-commit limit. Older commits remain unsearched.',
        match_limit: 'Reached the match limit for this page.', scan_limit: 'Reached the scan window. Older commits remain to search.' };
      ui.status.textContent = stops[result.stopReason];
      return;
    }
    if (result.first_parent && result.path_hex !== undefined) {
      ui.content.append(node('h2', `Recent first-parent file/directory history: ${pathLabel(result.path_hex)}`),
        node('p', `${result.commits.length} matching commits from evaluated chain positions ${result.after}–${result.after + result.scannedCommits} (zero-based, end exclusive). Exact entries are compared with the first parent. Native commit IDs checked; author identities are not authenticated.`),
        node('p', `${result.visitedCommits} commits and ${result.visitedParentEdges} parent headers visited; ${result.metadataBytes} native metadata bytes, ${result.treeEntries} tree entries, and ${result.cachedBytes} bytes retained for path comparisons. Visited work includes the skipped prefix and any comparison lookahead.`),
        node('p', result.rootReached ? 'The first-parent root was evaluated; this is the last page for the selected path.' : 'Older positions remain unevaluated. A parent loaded for comparison does not mean the root was reached; no total history count is claimed.'));
      for (const commit of result.commits) ui.content.append(commitView(commit));
      if (!result.commits.length) ui.content.append(node('p', 'No matching commits remain for this exact path in the pinned first-parent chain.'));
      const applied = { first_parent: true, path_hex: result.path_hex, limit: result.limit };
      if (result.after > 0) ui.paging.append(button('Restart first-parent path pages', () => log(applied)));
      if (result.nextCursor !== null) ui.paging.append(button('Next first-parent path page', () => log({ ...applied, cursor: result.nextCursor })));
      ui.status.textContent = 'First-parent path page checked. Continuations retain the exact path, snapshot, reference, tip and page size; traversal limits include skipped and comparison work.';
      return;
    }
    if (result.first_parent) {
      ui.content.append(node('h2', 'Recent first-parent history'),
        node('p', `Showing ${result.after}–${result.after + result.commits.length} on the stored first-parent chain (zero-based, end exclusive). Native commit IDs checked; author identities are not authenticated.`),
        node('p', `${result.visitedCommits} commits and ${result.visitedParentEdges} parent headers visited; ${result.metadataBytes} native metadata bytes. Side-parent history is omitted. ${result.rootReached ? 'The first-parent root was reached.' : 'Older ancestry remains unread; no total history count is claimed.'}`));
      for (const commit of result.commits) ui.content.append(commitView(commit));
      if (!result.commits.length) ui.content.append(node('p', 'The pinned first-parent chain ends at this offset.'));
      if (result.after > 0) ui.paging.append(button('Restart first-parent pages', () => log({ first_parent: true, limit: result.limit })));
      if (result.nextCursor !== null) ui.paging.append(button('Next first-parent page', () => log({ first_parent: true, limit: result.limit, cursor: result.nextCursor })));
      ui.status.textContent = 'First-parent page checked. Continuations retain the exact snapshot, reference and tip; prefix and page share the traversal budget.';
      return;
    }
    const query = result.message_contains_hex ?? null, searching = query !== null;
    ui.content.append(node('h2', searching ? 'Commit message search' : result.path_hex === null ? 'Commit ancestry' : `Exact path history: ${pathLabel(result.path_hex)}`),
      node('p', `${result.total} ${searching ? 'matching-message' : result.path_hex === null ? 'reachable' : 'matching-path'} commits; showing ${result.after}–${result.after + result.commits.length} (zero-based, end exclusive). Native commit IDs checked; author identities are not authenticated.`));
    if (searching) ui.content.append(node('p', 'Literal, case-sensitive message bytes:'), node('pre', bytePreview(query, HISTORY_LIMITS.messageQuery)));
    for (const commit of result.commits) ui.content.append(commitView(commit));
    if (!result.commits.length) ui.content.append(node('p', 'No matching commits on this complete snapshot page.'));
    const applied = { path_hex: result.path_hex, message_contains_hex: query, limit: result.limit };
    if (result.after > 0) ui.paging.append(button('Previous history page', () => log({ ...applied, after: Math.max(0, result.after - result.limit) })));
    if (result.next !== null) ui.paging.append(button('Next history page', () => log({ ...applied, after: result.next })));
    ui.status.textContent = searching ? 'Message matches and native commit IDs checked. Continuations retain the applied query, snapshot, and current ref tip.'
      : 'History page checked. Continuations retain its exact path filter, snapshot, and current ref tip.';
  }
  function renderBlame(result, offset = 0) {
    clear(); raw = result.raw; ui.download.disabled = false;
    ui.content.append(node('h2', `Line provenance: ${pathLabel(result.query.path_hex)}`),
      node('p', `Native range [${result.query.first}, ${result.raw.end_line}) of ${result.total} lines. ${result.fullBlobVerified ? 'Complete-file blob identity checked.' : 'Partial range: no complete-file blob hash claim.'} Same path, all parents; identities are unauthenticated.`),
      node('p', `${result.raw.graph_commits} commits visited. ${result.traversal === 'line-frontier-v1' ? 'Traversal followed the selected lines; unrelated ancestry was not scanned.' : 'Traversal loaded the complete reachable commit graph.'}`));
    const end = Math.min(offset + LINE_PAGE, result.lines.length), table = node('table'), header = node('tr');
    header.append(node('th', 'Line (zero-based)'), node('th', 'Exact content'), node('th', 'Origin commit / line')); table.append(header);
    const origins = new Map(result.origins.map(value => [value.id, value]));
    for (let i = offset; i < end; i++) {
      const line = result.lines[i], row = node('tr'), content = node('td'), origin = node('td');
      content.append(node('pre', bytePreview(line.content_hex)));
      origin.append(button(`Verify origin ${line.origin_commit.slice(0, 12)}:${line.origin_line}`, () => run(() => client.origin(i), renderSource, true)),
        node('pre', bytePreview(origins.get(line.origin_commit).message_hex, 512)));
      row.append(node('td', line.line), content, origin); table.append(row);
    }
    ui.content.append(table);
    if (!result.lines.length) ui.content.append(node('p', 'The requested complete line range is empty.'));
    if (offset > 0) ui.paging.append(button('Previous blame rows', () => renderBlame(result, Math.max(0, offset - LINE_PAGE))));
    if (end < result.lines.length) ui.paging.append(button('Next blame rows', () => renderBlame(result, end)));
    ui.status.textContent = `Displaying ${offset}–${end} of ${result.lines.length} validated attribution rows. Origin buttons re-read historical bytes through the same authorized ref.`;
  }
  function renderSource(result, openRange = null) {
    const { query, source } = result;
    ui.content.append(node('h2', `Historical source: ${pathLabel(query.path_hex)}`), node('p', `Historical commit: ${query.commit}`),
      node('p', `Object: ${source.object_id}. Authorized reference: ${result.selection.ref} @ ${result.selection.tip}.`));
    if (result.comparisonSide) {
      const retained = compared;
      ui.breadcrumbs.append(button('Back to reference comparison', () => { if (retained) renderComparison(retained); }));
      ui.content.append(node('p', `Compared ${result.comparisonSide} side. Authorized reference: ${result.selection.ref}. ` +
        `${result.fullBlobVerified ? 'Complete blob bytes match the compared object ID.' : 'Partial file range; no complete-blob verification claim.'}`),
        button('Download complete verified file bytes', () => downloadCompared(result.comparisonSide, query.path_hex)));
    } else {
      ui.breadcrumbs.append(button('Commit root', () => historical('tree', query.commit)));
      const parts = components(query.path_hex); let parent = null;
      for (let i = 0; i < parts.length - (query.kind === 'blob' ? 1 : 0); i++) {
        parent = parent === null ? parts[i] : `${parent}2f${parts[i]}`;
        const fixed = parent; ui.breadcrumbs.append(button(bytePreview(parts[i], 4096), () => historical('tree', query.commit, fixed)));
      }
    }
    if (query.kind === 'tree') {
      const table = node('table');
      for (const entry of source.entries) {
        const path = query.path_hex === null ? entry.name_hex : `${query.path_hex}2f${entry.name_hex}`, row = node('tr'), name = node('td');
        if (entry.kind === 'gitlink') name.append(node('span', `${pathLabel(entry.name_hex)} — gitlink not followed`));
        else name.append(button(pathLabel(entry.name_hex), () => historical(entry.kind === 'directory' ? 'tree' : 'blob', query.commit, path)));
        row.append(name, node('td', entry.kind), node('td', entry.object_id)); table.append(row);
      }
      ui.content.append(table);
      if (!source.entries.length) ui.content.append(node('p', 'No directory entries on this snapshot page.'));
      if (source.next_after_hex !== null) ui.paging.append(button('Next directory page', () => openRange ? openRange({ after: source.next_after_hex, limit: query.limit }) : historical('tree', query.commit, query.path_hex, { after: source.next_after_hex, limit: query.limit })));
    } else {
      ui.content.append(node('p', `Bytes [${source.offset}, ${source.offset + source.returned_bytes}) of ${source.total_bytes}. ${source.kind === 'symlink' ? 'Symlink payload only; never followed.' : 'Native file range.'}`),
        node('pre', bytePreview(source.content_hex)));
      if (result.originBytesVerified) ui.content.append(node('p', `Historical origin bytes reproduce the attributed line ${result.attribution.line} exactly.`),
        button('Open origin file from beginning', () => historical('blob', query.commit, query.path_hex)));
      if (!result.comparisonSide) {
        const download = button('Download complete historical file — verify blob', () => downloadHistorical(query.commit, query.path_hex,
          { object_id: source.object_id, root_tree: source.root_tree, kind: source.kind, total_bytes: source.total_bytes }));
        download.disabled = source.total_bytes > HISTORICAL_FILE_LIMIT;
        ui.content.append(download, node('p', 'Complete historical downloads are limited to 8 MiB. All ranges share one deadline and must hash to this object before bytes are offered.'));
      }
      if (source.next_offset !== null) ui.paging.append(button('Next file range', () => result.comparisonSide
        ? comparisonFile(result.comparisonSide, query.path_hex, { offset: source.next_offset, limit: query.limit })
        : openRange ? openRange({ offset: source.next_offset, limit: query.limit }) : historical('blob', query.commit, query.path_hex, { offset: source.next_offset, limit: query.limit })));
      if (result.comparisonSide && query.offset > 0) ui.paging.append(button('Previous file range', () => comparisonFile(result.comparisonSide, query.path_hex, { offset: Math.max(0, query.offset - query.limit), limit: query.limit })));
    }
    ui.status.textContent = result.originBytesVerified ? 'Exact attributed origin bytes checked at the historical commit.' : 'Historical source checked without changing the selected ref snapshot.';
  }
  function comparisonPaths() {
    const kind = ui['compare-path-kind'].value;
    if (!['text', 'hex'].includes(kind)) throw new Error('Choose the comparison prefix encoding.');
    // Keep spaces in names. Editor line separators are not repository bytes;
    // names containing CR/LF are entered as raw hex, one encoded name per line.
    const value = text(ui['compare-paths'].value, 65536, 'comparison prefixes');
    const rows = value.split(/\r?\n/).filter(line => line !== '');
    if (rows.length > 64) throw new Error('Choose at most 64 comparison prefixes.');
    return rows.map(line => bytePath(kind === 'hex' ? line : hex(utf8.encode(text(line, 4096, 'path prefix')))));
  }
  function renderComparison(result, offset = 0) {
    clear(); raw = result.raw; compared = result; ui.download.disabled = false;
    const end = Math.min(offset + COMPARE_PAGE, result.entries.length);
    ui.content.append(node('h2', `Reference comparison · ${result.query.mode}`),
      node('pre', `Before: ${result.query.before_ref} @ ${result.before}\nAfter: ${result.selection.ref} @ ${result.after}\nCompared base: ${result.base}\nSnapshot: ${result.selection.head}`),
      node('p', result.query.mode === 'merge-base'
        ? 'Changes from the native merge base to the after tip. This is not a merge result or a mergeability test.'
        : 'Direct tree comparison between the two recorded tips, including before-side divergence.'),
      node('p', result.query.path_prefixes_hex.length ? `Filtered to ${result.query.path_prefixes_hex.length} explicit path prefixes; not all repository changes.` : 'All changed paths in this bounded comparison are retained.'),
      node('p', `Showing changed paths ${offset}–${end} of ${result.entries.length} (zero-based, end exclusive). Pagination is local; no new snapshot is fetched.`),
      node('p', 'Diff and graph identities are server-reported observations, not independent ancestry proofs or approval. Opening a complete file checks its native blob hash. Download validated response retains every path and hunk.'));
    if (!result.entries.length) ui.content.append(node('p', 'No changed paths in this complete selected comparison. This does not grant merge permission.'));
    let remaining = COMPARE_BYTES, shown = 0, clipped = false;
    for (const entry of result.entries.slice(offset, end)) {
      const section = node('article'); ui.content.append(section);
      section.append(node('h3', `${entry.kind}: ${bytePreview(entry.path_hex, 1024)}`), node('pre', `Path bytes: ${entry.path_hex}`));
      for (const side of ['before', 'after']) {
        const identity = entry[side];
        section.append(node('p', `${side}: ${identity ? `${identity.mode} ${identity.object_id}` : '(absent)'}`));
        if (identity && ['100644', '100755', '120000'].includes(identity.mode)) {
          section.append(button(`Open ${side} file`, () => comparisonFile(side, entry.path_hex)),
            button(`Download ${side} verified bytes`, () => downloadCompared(side, entry.path_hex)));
        } else if (identity) section.append(node('p', 'Directory or gitlink identity only; not followed.'));
      }
      const content = entry.content;
      if (content.kind !== 'text') {
        section.append(node('p', content.kind === 'binary' ? `Binary payload: ${content.before_bytes} → ${content.after_bytes} bytes. Bodies are not part of this diff.`
          : content.kind === 'identical' ? 'Blob identity unchanged; inspect mode and type above.' : 'Object-only change. This is not an empty text diff.'));
        continue;
      }
      section.append(node('p', `${content.algorithm}: +${content.additions} / −${content.deletions}; ${content.hunks.length} hunks.`));
      for (const hunk of content.hunks) {
        if (remaining === 0 || shown === COMPARE_HUNKS) { clipped = true; break; }
        shown++;
        section.append(node('h4', `Old bytes [${hunk.old.byte_start}, ${hunk.old.byte_end}); new bytes [${hunk.new.byte_start}, ${hunk.new.byte_end})`));
        for (const [label, bytes] of [['Before', hunk.before_hex], ['After', hunk.after_hex]]) {
          const count = Math.min(remaining, PREVIEW_BYTES, bytes.length / 2); remaining -= count;
          clipped ||= count < bytes.length / 2;
          section.append(node('p', label), node('pre', bytePreview(bytes, count) || '(empty byte span)'));
        }
      }
    }
    if (offset > 0) ui.paging.append(button('Previous changed paths', () => renderComparison(result, Math.max(0, offset - COMPARE_PAGE))));
    if (end < result.entries.length) ui.paging.append(button('Next changed paths', () => renderComparison(result, end)));
    if (clipped) ui.content.append(node('p', 'DISPLAY CLIPPED: download the validated response for all hunks and bytes. Every path on this page is still labelled.'));
    ui.status.textContent = `Comparison checked at the retained snapshot. ${clipped ? 'Hunk display clipped; the saved response is complete.' : 'The displayed page does not change either ref.'}`;
  }
  function downloadBytes(name, bytes) {
    if (options.downloadFile) { options.downloadFile(name, bytes.slice()); return; }
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' })); downloadUrls.add(url);
    const link = doc.createElement('a'); link.href = url; link.download = name; doc.body.append(link);
    try { link.click(); } finally { link.remove(); setTimeout(() => { URL.revokeObjectURL(url); downloadUrls.delete(url); }, 1000); }
  }
  const downloadHistorical = (commit, path, expected) => run(() => client.downloadHistorical(commit, path, expected), result => {
    if (result.fullBlobVerified !== true) throw new Error('No verified complete historical file was produced.');
    ui.content.append(node('h2', `Verified historical file: ${pathLabel(result.query.path_hex)}`),
      node('p', `Commit: ${result.query.commit}. Blob: ${result.object_id}. ${result.total_bytes} bytes acquired in ${result.pages} bounded range reads.`),
      node('p', 'The complete payload matches its native Git blob ID. No path-chain, author authentication, or current branch freshness claim.'));
    ui.breadcrumbs.append(button('Back to historical file', () => historical('blob', result.query.commit, result.query.path_hex)));
    downloadBytes(`frankengit-history-${result.object_id}.bin`, result.bytes);
    ui.status.textContent = 'Complete historical file hash-checked and downloaded as inert bytes.';
  });
  const comparisonFile = (side, path, options = {}) => run(() => client.comparisonFile(side, path, options), renderSource);
  const downloadCompared = (side, path) => run(() => client.comparisonFile(side, path, { offset: 0, limit: HISTORY_LIMITS.blob }), result => {
    if (!result.fullBlobVerified) throw new Error('Complete compared file unavailable; no partial download was produced.');
    renderSource(result);
    // Neither source names nor executable/symlink modes become local filesystem instructions.
    downloadBytes(`frankengit-${side}-${result.comparisonEntry[side].object_id}.bin`, unhex(result.source.content_hex, HISTORY_LIMITS.blob));
    ui.status.textContent = 'Complete file bytes checked against the compared native blob ID and downloaded as inert bytes. No path-chain or author-authentication claim.';
  });
  const compare = () => { compared = null; return run(() => client.compare(ui['before-ref'].value, {
    mode: ui['compare-mode'].value, expected_before: ui['before-tip'].value === '' ? null : ui['before-tip'].value,
    path_prefixes_hex: comparisonPaths(),
  }), renderComparison); };
  const log = options => run(() => client.log(options), renderLog);
  const historical = (kind, commit, path = null, options = {}) => run(() => client.historical(kind, commit, path, options), renderSource);
  function modeOptions() {
    if (ui.mode.value === 'first-parent') return { first_parent: true };
    if (ui.mode.value !== 'all') throw new Error('Choose a history view.');
    return {};
  }
  function recentOptions() {
    const selectedPath = path(true), selectedMessage = message();
    if (selectedMessage !== null && selectedPath !== null) throw new Error('Clear the message search or the path filter.');
    const options = { first_parent: true, limit: decimal(ui.limit.value, 'history page size', 1) };
    if (selectedPath !== null) options.path_hex = selectedPath;
    if (selectedMessage !== null) {
      options.message_contains_hex = selectedMessage;
      options.scan_limit = decimal(ui['scan-limit'].value, 'first-parent scan window', 1);
    }
    return options;
  }
  const open = () => { compared = null; return run(() => {
    const mode = modeOptions();
    if (!mode.first_parent) return client.open(ui.ref.value, ui.format.value, mode);
    return client.open(ui.ref.value, ui.format.value, recentOptions());
  }, renderLog); };
  ui.connect.addEventListener('submit', event => {
    event.preventDefault(); const token = ui.token.value; ui.token.value = '';
    try { client.connect(token); return open(); } catch (error) { disconnect(); ui.status.textContent = error.message; }
  });
  ui.open.addEventListener('click', open);
  ui.compare.addEventListener('submit', event => { event.preventDefault(); return compare(); });
  ui.disconnect.addEventListener('click', disconnect); ui.cancel.addEventListener('click', cancel);
  ui.query.addEventListener('submit', event => {
    event.preventDefault(); return run(() => {
      if (modeOptions().first_parent) return client.log(recentOptions());
      return client.log({ path_hex: path(true), message_contains_hex: message(), limit: decimal(ui.limit.value, 'history page size', 1) });
    }, renderLog);
  });
  ui.blame.addEventListener('click', () => run(() => {
    if (message() !== null) throw new Error('Clear the message search before blaming a file.');
    return client.blame(path(), { first: decimal(ui.first.value, 'first line'),
      end: ui.end.value === '' ? null : decimal(ui.end.value, 'end line') });
  }, renderBlame));
  ui.download.addEventListener('click', () => {
    if (!raw) return;
    const encoded = JSON.stringify(raw);
    if (options.download) options.download(encoded);
    else {
      const url = URL.createObjectURL(new Blob([encoded], { type: 'application/json' })), link = doc.createElement('a');
      link.href = url; link.download = 'frankengit-history.json'; doc.body.append(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  });
  (options.events ?? globalThis).addEventListener?.('pagehide', disconnect);
  sync(); return { client, open, log, historical, compare, comparisonFile, cancel, disconnect };
}
if (typeof document !== 'undefined') mountHistory(document);
