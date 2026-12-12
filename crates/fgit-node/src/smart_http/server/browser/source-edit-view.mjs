// Static browser shell over the native source client. Repository bytes enter
// text nodes only; credentials and drafts never enter URL or persistent storage.
import { SourceEditClient, DRAFT_LIMIT } from './source-edit.mjs';
import { utf8, hex, unhex, decimal, text } from './pulls-core.mjs';
import { FILE_LIMIT, PATCH_LIMIT, INPUT_LIMIT, EDIT_LIMIT, sourcePath, fileBytes, fullFilePatch, renameEdits } from './source-edit-patch.mjs';
import { RECEIPT_LIMIT } from './pulls-actions.mjs';
import { uploadLfsPointer } from './source-edit-lfs.mjs';
export function editorBytes(value, original, dirty, endings) {
  if (original !== null && original !== undefined) {
    fileBytes(original, true);
    if (!dirty) return original.slice();
    if (editableText(original) === null) throw new Error('Binary/non-text files require exact hex edits or a replacement upload.');
  }
  if (typeof value !== 'string' || !['lf', 'crlf'].includes(endings)) throw new Error('Choose LF or CRLF explicitly for edited text.');
  text(value, FILE_LIMIT, 'edited text');
  const normalized = value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  // The editor's chosen newline conversion is deliberate. Upload a replacement
  // file instead when mixed/bare-CR line endings must remain byte-for-byte exact.
  return fileBytes(utf8.encode(endings === 'crlf' ? normalized.replace(/\n/g, '\r\n') : normalized));
}
export async function chosenBytes(file, maximum, stillCurrent = () => true) {
  if (!file || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > maximum) throw new Error('Selected file exceeds this operation’s byte limit.');
  if (!stillCurrent()) throw new Error('File selection changed.');
  const buffer = await file.arrayBuffer();
  if (!stillCurrent()) throw new Error('File selection changed while reading.');
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength !== file.size || buffer.byteLength > maximum) throw new Error('Selected file bytes changed or exceeded the limit.');
  return new Uint8Array(buffer);
}
export const HEX_TEXT_LIMIT = FILE_LIMIT * 3;
export function hexEditorBytes(value) {
  if (typeof value !== 'string' || value.length > HEX_TEXT_LIMIT || /[^0-9a-fA-F \t\r\n]/.test(value)) throw new Error('Enter bounded hexadecimal byte pairs, without prefixes or comments.');
  const digits = value.replace(/[ \t\r\n]/g, '').toLowerCase();
  return fileBytes(unhex(digits, FILE_LIMIT), true);
}
export function formatHexBytes(bytes) {
  fileBytes(bytes, true); const lines = [];
  for (let i = 0; i < bytes.length; i += 16) lines.push(Array.from(bytes.subarray(i, i + 16), byte => byte.toString(16).padStart(2, '0')).join(' '));
  return lines.join('\n');
}
export function editableText(bytes) {
  if (bytes.some(byte => byte < 32 && ![9, 10, 13].includes(byte))) return null;
  const value = decoded(bytes);
  return value !== null && !/[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(value) ? value : null;
}
function decoded(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { return null; }
}
function label(path) {
  const bytes = unhex(path, 4096), value = decoded(bytes);
  return value === null ? `bytes:${path}` : `${JSON.stringify(value).replace(/[\u202a-\u202e\u2066-\u2069]/gu, c => `\\u${c.charCodeAt(0).toString(16)}`)} [${path}]`;
}
function contentLabel(bytes) { return editableText(bytes) ?? `Binary/non-text bytes (hex):\n${hex(bytes)}`; }
export function mountSourceEditor(doc, options = {}) {
  const client = options.client ?? new SourceEditClient({ href: options.href ?? globalThis.location.href });
  const byId = id => { const element = doc.getElementById(id); if (!element) throw new Error(`Missing source editor control ${id}`); return element; };
  const controls = Object.fromEntries(['token','connect','disconnect','recovery-only','original-principal','connection-mode','branch','format','select-base','base','path','path-kind','load-file',
    'change-kind','rename-options','rename-path','rename-path-kind','file-mode','file-text','file-hex','content-mode','text-editor','hex-editor','file-info','save-file','line-endings','replacement','queue-file','edits','clear-edits','author','committer','timestamp','message',
    'lfs-file','lfs-token','lfs-resumable','lfs-upload','lfs-cancel','lfs-progress','lfs-progress-status','batch-files','directory-files','import-prefix','import-prefix-kind','import-mode','import-files','import-directory','cancel-import','import-report',
    'prepare-edits','patch','prepare-patch','save-draft','draft-file','restore-draft','refresh-merge-text','preview-draft-refresh','preview-saved-refresh','refresh-preview','adopt-draft-refresh','discard-draft-refresh',
    'candidate','stage','confirm-send','send','recover','discard','save-receipt','restore-file','restore-receipt','pending','status'].map(id => [id, byId(id)]));
  let edits = new Map(), renames = new Map(), loaded = null, replacement = null, replacementFile = null, revision = 0, textDirty = false, busy = false, importing = false, viewMode = 'text';
  let refresh = null, refreshSource = null, refreshChoices = new Map(), refreshWidgets = new Map();
  let refreshing = false, refreshCancelled = false, cancelResolutionRead = null;
  let lfsUpload = null, lfsProgress = null;
  const urls = options.urls ?? globalThis.URL, timers = options.timers ?? globalThis, downloads = new Map();
  function releaseDownloads() {
    for (const [url, timer] of downloads) { timers.clearTimeout(timer); urls.revokeObjectURL(url); }
    downloads.clear();
  }
  function download(value, media, name) {
    const url = urls.createObjectURL(new Blob([value], { type: media }));
    try {
      const link = element('a'); link.href = url; link.download = name; link.click();
      const timer = timers.setTimeout(() => { urls.revokeObjectURL(url); downloads.delete(url); }, 30_000);
      timer?.unref?.(); downloads.set(url, timer);
    } catch (error) { urls.revokeObjectURL(url); throw error; }
  }
  controls['content-mode'].value = viewMode;
  const element = (tag, text) => { const node = doc.createElement(tag); if (text !== undefined) node.textContent = text; return node; };
  const status = message => { controls.status.textContent = message; };
  const path = () => {
    const value = controls['path-kind'].value === 'hex' ? controls.path.value : hex(utf8.encode(text(controls.path.value, 4096, 'path')));
    sourcePath(value); return value;
  };
  const destinationPath = () => {
    const encoding = controls['rename-path-kind'].value;
    if (!['utf8', 'hex'].includes(encoding)) throw new Error('Choose an explicit destination path encoding.');
    const value = encoding === 'hex' ? controls['rename-path'].value
      : hex(utf8.encode(text(controls['rename-path'].value, 4096, 'destination path')));
    sourcePath(value); return value;
  };
  function renamePair(key) {
    for (const [source, destination] of renames) if (key === source || key === destination) return [source, destination];
    return null;
  }
  function removeQueued(key) {
    const pair = renamePair(key);
    if (pair) { edits.delete(pair[0]); edits.delete(pair[1]); renames.delete(pair[0]); }
    else edits.delete(key);
  }
  function clearDraft() {
    clearRefreshView();
    lfsUpload?.abort(); lfsProgress = null; controls['lfs-token'].value = ''; controls['lfs-file'].value = '';
    edits.clear(); renames.clear(); controls['rename-path'].value = ''; loaded = null; replacement = null; replacementFile = null; textDirty = false; viewMode = 'text';
    controls['content-mode'].value = viewMode; controls['file-hex'].value = ''; controls['file-info'].textContent = 'No file bytes loaded.'; releaseDownloads();
    controls['file-text'].value = ''; controls.replacement.value = ''; controls.patch.value = '';
    controls['batch-files'].value = ''; controls['directory-files'].value = ''; controls['import-prefix'].value = '';
    controls['import-prefix-kind'].value = 'utf8'; controls['import-mode'].value = 'preserve'; controls['import-report'].replaceChildren();
    controls.candidate.replaceChildren(); controls.edits.replaceChildren(); controls.base.textContent = '';
  }
  function changed() {
    if (client.recoveryOnly) return;
    if (lfsUpload && lfsProgress) lfsProgress = { ...lfsProgress, stopped: true };
    lfsUpload?.abort();
    revision += 1; client.invalidateCandidate(); clearRefreshView(); controls.candidate.replaceChildren(); controls['import-report'].replaceChildren(); controls['confirm-send'].checked = false; render();
  }
  function clearRefreshView() {
    refresh = null; refreshSource = null; refreshChoices.clear(); refreshWidgets.clear(); controls['refresh-preview'].replaceChildren();
  }
  function matchingBase() {
    const selected = client.selection;
    return !selected || (controls.branch.value === selected.fields.ref && controls.format.value === selected.fields.object_format);
  }
  function editableBase() {
    if (client.pending) throw new Error('Resolve the original publication before editing. Keep its receipt and check the outcome.');
    if (!client.connected || client.recoveryOnly || !client.selection || !matchingBase()) {
      throw new Error('Select a branch base matching the displayed branch and format before editing. Save the retained draft before replacing its base.');
    }
  }
  function renderLfsProgress() {
    const bar = controls['lfs-progress'], report = controls['lfs-progress-status'];
    bar.hidden = !lfsProgress;
    if (!lfsProgress) { report.textContent = ''; return; }
    const { phase, oid, size, offset, resumedBytes, transfer, stopped } = lfsProgress;
    bar.max = Math.max(1, size); bar.value = size === 0 && phase === 'complete' ? 1 : offset;
    const phases = { hashing: 'Reading and hashing the selected file.', negotiating: 'Negotiating this exact payload with the repository.',
      'checking-offset': 'Reading the server’s durable upload offset.', uploading: transfer === 'tus' ? 'Uploading resumable chunks.' : 'Uploading the complete payload.',
      verifying: 'Checking the stored payload’s SHA-256 and length.', complete: 'Payload verified. Queue the pointer and publish it explicitly.' };
    const measured = ['uploading', 'verifying', 'complete'].includes(phase);
    const count = measured ? `${offset} of ${size} bytes acknowledged${transfer === 'tus' ? `; ${resumedBytes} bytes reused from server custody` : ''}.`
      : `${size} bytes selected; no offset confirmed in this attempt.`;
    report.textContent = `${stopped ? 'Upload stopped.' : phases[phase]} ${count}${oid ? ` SHA-256 ${oid}.` : ''}${stopped
      ? ' The server may have retained additional bytes. An explicit resumable retry rehashes the file and checks its current durable offset.' : ''}`;
  }
  function render() {
    const pending = client.pending, candidate = client.candidate, recovering = client.recoveryOnly, connected = client.connected && !recovering;
    const editing = connected && matchingBase();
    controls.token.disabled = busy; controls['recovery-only'].disabled = busy;
    controls['original-principal'].disabled = busy || !controls['recovery-only'].checked;
    controls['original-principal'].required = controls['recovery-only'].checked;
    controls['connection-mode'].textContent = !client.connected ? 'Disconnected. No credential is active.' : recovering
      ? 'RECOVERY ONLY: only the original outcome may be checked. Reconnect explicitly before reading, editing or sending another request.'
      : 'Ordinary connection. Connection choices take effect only on Connect.';
    for (const id of ['branch','format']) controls[id].disabled = busy || !connected || !!pending;
    for (const id of ['path','path-kind','change-kind','rename-path','rename-path-kind','file-mode','file-text','file-hex','content-mode','line-endings','replacement','author','committer','timestamp','message','patch']) controls[id].disabled = busy || !editing || !!pending;
    controls['rename-options'].hidden = controls['change-kind'].value !== 'rename';
    for (const id of ['rename-path', 'rename-path-kind']) controls[id].disabled ||= controls['change-kind'].value !== 'rename';
    controls['text-editor'].hidden = viewMode !== 'text'; controls['hex-editor'].hidden = viewMode !== 'hex';
    controls['file-text'].disabled ||= viewMode !== 'text'; controls['file-hex'].disabled ||= viewMode !== 'hex';
    controls['line-endings'].disabled ||= viewMode !== 'text';
    controls['save-file'].disabled = busy || !connected || !!pending || !client.selection;
    controls.connect.disabled = busy; controls['select-base'].disabled = busy || !connected || !!pending;
    for (const id of ['load-file','queue-file','clear-edits','prepare-edits','prepare-patch']) controls[id].disabled = busy || !editing || !!pending || !client.selection;
    for (const id of ['prepare-edits','prepare-patch']) controls[id].disabled ||= !!refresh;
    for (const id of ['batch-files','directory-files','import-prefix','import-prefix-kind','import-mode','import-files','import-directory']) controls[id].disabled = busy || !editing || !!pending || !client.selection;
    controls['cancel-import'].disabled = !importing || !connected || !!pending;
    const canUpload = editing && !pending && client.selection && ['create', 'modify'].includes(controls['change-kind'].value);
    for (const id of ['lfs-token','lfs-file','lfs-resumable','lfs-upload']) controls[id].disabled = busy || !canUpload;
    controls['lfs-cancel'].disabled = !lfsUpload;
    controls['lfs-upload'].textContent = controls['lfs-resumable'].checked ? 'Upload / resume and use verified pointer' : 'Upload payload and use verified pointer';
    renderLfsProgress();
    controls.stage.disabled = busy || !editing || !!pending || !candidate || !!refresh;
    controls['save-draft'].disabled = busy || !connected || !!pending || !client.selection;
    for (const id of ['draft-file','restore-draft']) controls[id].disabled = busy || !connected || !!pending;
    controls['refresh-merge-text'].disabled = busy || !connected || !!pending;
    controls['preview-draft-refresh'].disabled = busy || !connected || !!pending || !client.selection;
    controls['preview-saved-refresh'].disabled = busy || !connected || !!pending;
    controls['adopt-draft-refresh'].disabled = busy || !connected || !!pending || !refresh || refreshChoices.size !== refresh.conflicts;
    controls['discard-draft-refresh'].disabled = !connected || !!pending || (refreshing ? refreshCancelled : !cancelResolutionRead && (busy || !refresh));
    controls['discard-draft-refresh'].textContent = refreshing ? 'Cancel refresh read' : cancelResolutionRead ? 'Cancel resolution read' : 'Discard refresh preview';
    for (const fieldset of refreshWidgets.values()) fieldset.disabled = busy || !connected || !!pending;
    controls.send.disabled = busy || !connected || !pending;
    controls.recover.disabled = busy || !client.connected || !pending;
    controls.discard.disabled = recovering || busy || !pending || pending.sent || pending.exported;
    controls['confirm-send'].disabled = busy || !connected || !pending;
    if (recovering) controls['confirm-send'].checked = false;
    controls['save-receipt'].disabled = busy || !pending;
    controls['restore-file'].disabled = busy || !client.connected || !!pending;
    controls['restore-receipt'].disabled = busy || !client.connected || !!pending;
    controls.pending.textContent = pending ? JSON.stringify(pending, null, 2) : 'No outstanding publication.';
    controls.edits.replaceChildren();
    for (const [key, edit] of edits) {
      const pair = renamePair(key);
      if (pair && key !== pair[0]) continue;
      const after = pair ? edits.get(pair[1]).after : edit.after;
      const action = pair ? `Rename ${label(pair[0])} → ${label(pair[1])} (two paths)`
        : `${edit.before === null ? 'Create' : edit.after === null ? 'Delete' : 'Edit'} ${label(key)}`;
      const row = element('li'), remove = element('button', 'Remove'); remove.type = 'button'; remove.disabled = recovering || busy || !!pending;
      row.append(element('span', `${action}; ${edit.before?.bytes.length ?? 0} → ${after?.bytes.length ?? 0} bytes${editableText(after?.bytes ?? edit.before.bytes) === null ? ' (binary/raw)' : ''}; modes ${edit.before?.mode.toString(8) ?? 'absent'} → ${after?.mode.toString(8) ?? 'absent'} `), remove);
      remove.addEventListener('click', () => { if (client.recoveryOnly || busy || client.pending) return; removeQueued(key); changed(); });
      controls.edits.append(row);
    }
  }
  async function perform(work, recoveryAllowed = false) {
    if (client.recoveryOnly && !recoveryAllowed) {
      status('Recovery-only connection cannot read, prepare, discard or resend mutations. Keep the original request and use outcome lookup.'); render(); return;
    }
    if (busy) return; busy = true; render();
    try { await work(); }
    catch (error) { status(`${error.outcomeUnknown ? 'Outcome unknown; keep the original request and use recovery. ' : ''}${error.message}`); }
    finally { busy = false; if (!client.connected) clearDraft(); render(); }
  }
  function inspectView(candidate) {
    controls.candidate.replaceChildren();
    const summary = element('pre', JSON.stringify({ branch: candidate.fields.ref, parent: candidate.fields.expected_commit,
      candidate: candidate.fields.candidate_commit, bundle_sha256: candidate.sha256, bundle_bytes: candidate.bundleBytes,
      publication_authorized: false }, null, 2));
    controls.candidate.append(summary);
    for (const entry of candidate.inspection.comparison.entries) {
      const section = element('section'); section.append(element('h3', `${entry.kind}: ${label(entry.path_hex)}`));
      section.append(element('p', `Before ${entry.before?.oid ?? 'absent'} (${entry.before?.mode?.toString(8) ?? 'absent'}); after ${entry.after?.oid ?? 'absent'} (${entry.after?.mode?.toString(8) ?? 'absent'})`));
      if (entry.content.type === 'text') {
        for (const hunk of entry.content.hunks) {
          section.append(element('h4', `Old lines ${hunk.old.line_start}+${hunk.old.line_count}`), element('pre', contentLabel(unhex(hunk.before_hex))));
          section.append(element('h4', `New lines ${hunk.new.line_start}+${hunk.new.line_count}`), element('pre', contentLabel(unhex(hunk.after_hex))));
        }
      } else section.append(element('p', `${entry.content.type}: ${entry.content.type === 'binary' ? 'binary contents are not included' : 'no text content was read for this entry'}.`));
      controls.candidate.append(section);
    }
  }
  function refreshImage(title, image) {
    const section = element('details');
    section.append(element('summary', image === null ? `${title}: absent`
      : `${title}: ${image.bytes.length} bytes; mode ${image.mode.toString(8)}`));
    if (image !== null) {
      const value = editableText(image.bytes);
      if (value !== null) section.append(element('pre', value));
      const raw = element('details'); raw.append(element('summary', 'Exact bytes (hex)'), element('pre', formatHexBytes(image.bytes)));
      section.append(raw);
    }
    return section;
  }
  function selectOptions(node, choices) {
    for (const [value, caption] of choices) {
      const option = element('option', caption); option.value = value; node.append(option);
    }
    node.value = '';
  }
  function conflictControls(proposal, unit) {
    const fieldset = element('fieldset'), select = element('select'), fields = element('div');
    const labelNode = element('label', 'Conflict result '); labelNode.append(select);
    fieldset.append(element('legend', 'Resolve ' + label(unit.key)), labelNode, fields);
    const options = [['', 'Choose a result'], ['local', 'Keep my draft'], ['selected', 'Use current branch']];
    if (unit.kind === 'file') options.push(['text', 'Write resolved text'], ['upload', 'Upload resolved file bytes']);
    selectOptions(select, options);
    refreshWidgets.set(unit.key, fieldset);
    const current = () => client.connected && !client.recoveryOnly && !client.pending &&
      refresh?.id === proposal.id && refreshWidgets.get(unit.key) === fieldset;
    let version = 0;
    select.addEventListener('change', () => {
      if (busy || !current()) return;
      version++; fields.replaceChildren(); refreshChoices.delete(unit.key);
      const type = select.value;
      if (type === 'local' || type === 'selected') refreshChoices.set(unit.key, { key: unit.key, choice: type });
      else if (unit.kind === 'file' && ['text', 'upload'].includes(type)) manualFile(type);
      else select.value = '';
      render();
    });
    function manualFile(type) {
      const generation = version, active = () => current() && generation === version && select.value === type;
      const field = (caption, tag) => {
        const labelNode = element('label', caption + ' '), node = element(tag);
        labelNode.append(node); fields.append(labelNode); return node;
      };
      const mode = field('Resolved file mode', 'select');
      selectOptions(mode, [['', 'Choose mode'], ['100644', 'Regular file'], ['100755', 'Executable file']]);
      const input = field(type === 'text' ? 'Resolved UTF-8 text' : 'Resolved file (up to 256 KiB)', type === 'text' ? 'textarea' : 'input');
      let endings;
      if (type === 'text') {
        const local = unit.paths[0].local;
        input.maxLength = FILE_LIMIT; input.value = local ? editableText(local.bytes) ?? '' : '';
        endings = field('Resolved text line endings', 'select');
        selectOptions(endings, [['', 'Choose line endings'], ['lf', 'LF'], ['crlf', 'CRLF']]);
      } else input.type = 'file';
      const review = element('button', 'Review resolved file'), result = element('div');
      review.type = 'button'; fields.append(review, result);
      function invalidate() {
        if (!active()) return;
        refreshChoices.delete(unit.key); result.replaceChildren(); render();
      }
      mode.addEventListener('change', invalidate); endings?.addEventListener('change', invalidate);
      input.addEventListener(type === 'text' ? 'input' : 'change', invalidate);
      review.addEventListener('click', () => perform(async () => {
        if (!active()) return;
        invalidate();
        const rawMode = mode.value;
        if (!['100644', '100755'].includes(rawMode)) throw new Error('Choose the resolved file mode.');
        let available = INPUT_LIMIT;
        for (const choice of refreshChoices.values()) available -= choice.bytes?.length ?? 0;
        let bytes;
        if (type === 'text') bytes = editorBytes(input.value, null, true, endings.value);
        else {
          const file = input.files?.[0]; let cancelled = false;
          cancelResolutionRead = () => { cancelled = true; cancelResolutionRead = null; render(); };
          render();
          try {
            bytes = await chosenBytes(file, Math.min(FILE_LIMIT, available),
              () => !cancelled && active() && mode.value === rawMode && input.files?.[0] === file);
          } catch (error) {
            if (cancelled) throw new Error('Resolution read cancelled. Choose a file to review again.');
            throw error;
          } finally { cancelResolutionRead = null; }
        }
        if (bytes.length > available) throw new Error('Manual resolutions exceed the combined byte budget.');
        const image = { mode: Number.parseInt(rawMode, 8), bytes };
        result.append(refreshImage('Reviewed file result', image));
        refreshChoices.set(unit.key, { key: unit.key, choice: 'file', ...image });
        status('Resolved file ready. Inspect its bytes and mode before adopting the refresh.');
      }));
    }
    return fieldset;
  }
  function showRefresh(proposal, source) {
    clearRefreshView(); refresh = proposal; refreshSource = source;
    const panel = controls['refresh-preview'];
    panel.append(element('h3', 'Review this draft against the current branch tip'));
    panel.append(element('pre', JSON.stringify({ branch: proposal.from.fields.ref,
      saved_commit: proposal.from.fields.expected_commit, saved_tree: proposal.from.tree,
      current_commit: proposal.selection.fields.expected_commit, current_tree: proposal.selection.tree,
      object_format: proposal.selection.fields.object_format, conflicts: proposal.conflicts,
      merge_text: proposal.mergeText, scanned_pages: proposal.scannedPages, source_bytes: proposal.sourceBytes }, null, 2)));
    panel.append(element('p', 'Saved original images describe the editable draft; they are not a historical authorization record. Current file bytes and absence were freshly checked at the displayed branch tip. Your active draft remains unchanged until you adopt this review.'));
    if (proposal.mergeWitness) {
      const witness = element('details'); witness.append(element('summary', 'Bounded text merge details'), element('pre', JSON.stringify(proposal.mergeWitness, null, 2))); panel.append(witness);
    }
    for (const unit of proposal.entries) {
      const section = element('section');
      section.append(element('h4', `${unit.kind === 'rename' ? 'Rename' : 'File'} ${label(unit.key)} — ${unit.status}`));
      if (unit.reason !== null) section.append(element('p', unit.reason));
      for (const path of unit.paths) {
        const detail = element('details'); detail.append(element('summary', label(path.path_hex)),
          refreshImage('Saved original', path.before), refreshImage('Your draft', path.local), refreshImage('Current branch', path.selected));
        section.append(detail);
      }
      if (unit.status === 'conflict') {
        section.append(element('p', unit.kind === 'rename'
          ? 'Choose one result for the complete move. Keeping your draft applies both endpoints; using the current branch keeps both current paths.'
          : 'Choose an existing result, write resolved text, or upload exact file bytes. Review a replacement before adopting it.'));
        section.append(conflictControls(proposal, unit));
      } else {
        for (const result of unit.results ?? []) section.append(refreshImage(`Reviewed result ${label(result.path_hex)}`, result.image));
      }
      panel.append(section);
    }
  }
  function installDraft(restored) {
    clearDraft();
    edits = new Map(restored.edits.map(edit => [edit.path_hex, edit]));
    renames = new Map(restored.renames.map(move => [move.source_hex, move.destination_hex]));
    for (const [id, value] of Object.entries(restored.metadata)) controls[id].value = value;
    controls.branch.value = restored.selection.fields.ref; controls.format.value = restored.selection.fields.object_format;
    controls.path.value = ''; controls['path-kind'].value = 'utf8'; controls['change-kind'].value = 'modify';
    controls['rename-path-kind'].value = 'utf8'; controls['file-mode'].value = '100644';
    controls['draft-file'].value = ''; controls.base.textContent = JSON.stringify(restored.selection, null, 2);
    changed();
  }
  function draftBytes() {
    if (replacementFile && replacement === null) throw new Error('The selected replacement has not completed validation; choose it again or edit explicitly.');
    if (replacement !== null) return replacement.slice();
    if (!textDirty && loaded) return loaded.before.bytes.slice();
    return viewMode === 'hex' ? hexEditorBytes(controls['file-hex'].value)
      : editorBytes(controls['file-text'].value, null, true, controls['line-endings'].value);
  }
  function fileIntent() {
    const selectedPath = path(), kind = controls['change-kind'].value;
    if (!['create','modify','delete','rename'].includes(kind)) throw new Error('Choose an explicit file action.');
    if (kind !== 'create' && (!loaded || loaded.path_hex !== selectedPath)) throw new Error('Load the complete existing file at this base first.');
    const before = kind === 'create' ? null : loaded.before;
    let after = null;
    if (kind !== 'delete') {
      if (!['100644', '100755'].includes(controls['file-mode'].value)) throw new Error('Choose a supported regular-file mode.');
      after = { bytes: draftBytes(), mode: Number.parseInt(controls['file-mode'].value, 8) };
    }
    const destination = kind === 'rename' ? destinationPath() : null;
    const effects = kind === 'rename' ? renameEdits(selectedPath, destination, before, after, { allowBinary: true })
      : [{ path_hex: selectedPath, before, after }];
    return { selectedPath, kind, before, after, destination, effects };
  }
  const sameImage = (a, b) => a === null || b === null ? a === b
    : !!a && !!b && a.mode === b.mode && a.bytes.length === b.bytes.length && a.bytes.every((byte, i) => byte === b.bytes[i]);
  function unqueuedFileWork() {
    const kind = controls['change-kind'].value;
    const hasIntent = textDirty || replacement !== null || replacementFile || (kind === 'create' && controls.path.value !== '') ||
      (loaded && (kind !== 'modify' || controls['file-mode'].value !== loaded.before.mode.toString(8))) ||
      (kind === 'rename' && controls['rename-path'].value !== '');
    if (!hasIntent) return false;
    try {
      const intent = fileIntent();
      // A view switch or an edit reverted to the original bytes adds no work.
      if (intent.kind === 'modify' && sameImage(intent.before, intent.after)) return false;
      if (intent.kind === 'rename' && renames.get(intent.selectedPath) !== intent.destination) return true;
      if (intent.kind !== 'rename' && renamePair(intent.selectedPath)) return true;
      return intent.effects.some(effect => {
        const queued = edits.get(effect.path_hex);
        return !queued || !sameImage(queued.before, effect.before) || !sameImage(queued.after, effect.after);
      });
    } catch { return true; }
  }
  const unappliedFiles = () => ['patch','batch-files','directory-files','lfs-file'].some(id => controls[id].files?.length);
  const sourceWork = () => edits.size > 0 || unqueuedFileWork() || unappliedFiles();
  const draftMetadata = () => Object.fromEntries(['author','committer','timestamp','message'].map(id => [id, controls[id].value]));
  function replaceDraft(action, replaceMetadata = false) {
    if (!sourceWork() && !(replaceMetadata && Object.values(draftMetadata()).some(value => value !== ''))) return true;
    const message = `${action} will replace your current editable draft. Save its queued changes first, and queue or download any unqueued file bytes. Continue and discard the current draft?`;
    if ((options.confirmDiscard ?? globalThis.confirm)?.(message) === true) return true;
    status('Current draft kept. Save or finish your work before explicitly replacing it.'); return false;
  }
  function encodeQueuedDraft() {
    if (!client.connected || client.recoveryOnly || client.pending || !client.selection) throw new Error('Connect for ordinary work at a selected base before saving or refreshing an editable draft. Keep the original-request receipt for any outstanding publication.');
    if (unqueuedFileWork()) throw new Error('Queue this file first. The current file action, bytes or mode are not fully represented in the queued draft. Nothing was omitted.');
    if (unappliedFiles()) throw new Error('Import or clear selected files and queue any LFS pointer first. An uploaded patch must use candidate publication and its original-request receipt; editable drafts contain queued file effects.');
    return client.exportDraft({ edits: [...edits.values()],
      renames: [...renames].map(([source_hex, destination_hex]) => ({ source_hex, destination_hex })), metadata: draftMetadata() });
  }
  function showBytes(bytes, requested = null) {
    const value = editableText(bytes);
    if (requested === 'text' && value === null) throw new Error('These bytes cannot be edited as safe UTF-8 text. Keep hex view or upload a replacement.');
    viewMode = requested ?? (value === null ? 'hex' : 'text'); controls['content-mode'].value = viewMode;
    controls['file-text'].value = value ?? ''; controls['file-hex'].value = formatHexBytes(bytes);
    controls['line-endings'].value = value?.includes('\r\n') ? 'crlf' : 'lf';
    controls['file-info'].textContent = `${bytes.length} exact bytes; ${value === null ? 'binary/non-text data' : 'UTF-8 text'}. No content is executed.`;
  }
  function uploadBudget(file) {
    if (!file || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > FILE_LIMIT) throw new Error('Selected file exceeds this operation’s byte limit.');
    // A user may select bytes before entering a path. Until it is valid,
    // reserve against every queued edit instead of guessing an override.
    let selected = null; try { selected = path(); } catch {}
    const kind = controls['change-kind'].value;
    if (!['create', 'modify', 'delete', 'rename'].includes(kind)) throw new Error('Choose an explicit file action.');
    let destination = null; if (kind === 'rename') { try { destination = destinationPath(); } catch {} }
    if (renamePair(selected) || (kind === 'rename' && (edits.has(selected) || edits.has(destination)))) {
      throw new Error('Remove queued edits touching either rename endpoint first.');
    }
    let size = file.size + (kind !== 'create' && loaded?.path_hex === selected ? loaded.before.bytes.length : 0);
    for (const [key, edit] of edits) if (kind === 'rename' || key !== selected) size += (edit.before?.bytes.length ?? 0) + (edit.after?.bytes.length ?? 0);
    const paths = edits.size + (kind === 'rename' ? 2 : edits.has(selected) ? 0 : 1);
    if (size > PATCH_LIMIT || paths > EDIT_LIMIT) throw new Error('Replacement exceeds the combined draft byte or path budget.');
  }
  const metadata = () => ({ author: controls.author.value, committer: controls.committer.value,
    timestamp: decimal(controls.timestamp.value, 'explicit timestamp'), message: controls.message.value });
  controls.connect.addEventListener('click', () => perform(async () => {
    if (!replaceDraft('Reconnecting')) return;
    const connection = controls['recovery-only'].checked ? { recoveryOnly: true, originalPrincipal: controls['original-principal'].value } : {};
    const token = controls.token.value; controls.token.value = ''; revision += 1; clearDraft();
    await client.connect(token, connection); status(client.recoveryOnly
      ? 'Connected for outcome lookup only. Restore the original receipt or check the retained request. The server must authenticate the selected original principal.'
      : 'Connected. Select a branch base or restore an original request.');
  }, true));
  controls['recovery-only'].addEventListener('change', render);
  function disconnect() {
    revision += 1; client.disconnect(); controls.token.value = ''; controls['confirm-send'].checked = false; clearDraft(); render();
    status(client.pending ? 'Disconnected. The outstanding original request is retained; save its recovery receipt.' : 'Disconnected; source bytes and credentials cleared.');
  }
  controls.disconnect.addEventListener('click', disconnect);
  controls['select-base'].addEventListener('click', () => perform(async () => {
    if (!client.connected || client.pending || !replaceDraft('Selecting a branch base')) return;
    revision += 1; clearDraft(); const selected = await client.select(controls.branch.value, controls.format.value);
    controls.base.textContent = JSON.stringify(selected, null, 2); status('Immutable base selected. Every queued edit will use this exact parent.');
  }));
  for (const id of ['path','path-kind','change-kind']) controls[id].addEventListener('input', () => {
    if (client.recoveryOnly) return;
    controls['lfs-file'].value = ''; controls['lfs-token'].value = ''; lfsProgress = null;
    loaded = null; replacement = null; replacementFile = null; controls.replacement.value = ''; controls['file-text'].value = ''; controls['file-hex'].value = ''; controls['file-info'].textContent = 'No file bytes loaded.'; textDirty = false; changed();
  });
  for (const id of ['file-text','file-hex','line-endings']) controls[id].addEventListener('input', () => {
    if (client.recoveryOnly || client.pending || busy || (id === 'file-hex' ? viewMode !== 'hex' : viewMode !== 'text')) return;
    textDirty = true; replacement = null; replacementFile = null; controls.replacement.value = '';
    controls['file-info'].textContent = 'Edited draft; queue or download to validate its complete bytes.'; changed();
  });
  controls['content-mode'].addEventListener('change', () => {
    const requested = controls['content-mode'].value;
    if (client.recoveryOnly || busy || client.pending || !client.connected) { controls['content-mode'].value = viewMode; return; }
    try {
      if (!['text', 'hex'].includes(requested)) throw new Error('Choose text or exact hex view.');
      const bytes = draftBytes(); showBytes(bytes, requested);
      replacement = bytes; replacementFile = null; controls.replacement.value = ''; textDirty = false; changed();
      status('View changed without converting any bytes. Only explicit text edits apply the selected line endings.');
    } catch (error) { controls['content-mode'].value = viewMode; status(error.message); render(); }
  });
  for (const id of ['rename-path','rename-path-kind','file-mode','author','committer','timestamp','message']) controls[id].addEventListener('input', changed);
  for (const id of ['branch','format']) controls[id].addEventListener('input', () => {
    if (client.recoveryOnly || busy || client.pending) return;
    if (client.selection && sourceWork()) {
      changed(); status(matchingBase() ? 'The retained draft still uses this exact selected base.'
        : 'Your draft is retained at its original base. Save it, or select the new branch base and explicitly confirm replacing it.');
      return;
    }
    client.clearSelection(); clearDraft(); changed(); status('Select the new branch and format explicitly before editing.');
  });
  controls['load-file'].addEventListener('click', () => perform(async () => {
    editableBase();
    const selectedPath = path(), started = ++revision; client.invalidateCandidate(); loaded = null; replacement = null; replacementFile = null;
    clearRefreshView();
    controls.replacement.value = ''; controls['file-text'].value = ''; controls['file-hex'].value = '';
    controls['file-info'].textContent = 'Loading the complete native blob.';
    const file = await client.loadFile(selectedPath); if (started !== revision) throw new Error('Source selection changed while loading.');
    loaded = file; textDirty = false; showBytes(file.before.bytes); controls['file-mode'].value = file.before.mode.toString(8);
    status(viewMode === 'hex' ? 'Exact binary/non-text file loaded and native identity verified. Edit hex, upload a replacement, delete, or change its mode.'
      : 'Complete native-identity-verified file loaded. Unedited bytes retain their exact newline form.');
  }));
  controls.replacement.addEventListener('change', () => {
    if (client.recoveryOnly || client.pending || !client.connected) { status('Connect for ordinary work and resolve any original publication before replacing file bytes.'); return; }
    // Invalidate even when an earlier read is still busy. A failed or superseded
    // selection must never fall back to the previous successful replacement.
    replacement = null; replacementFile = controls.replacement.files?.[0] ?? null; changed();
    const file = replacementFile, started = revision;
    if (!file) { status('Replacement selection cleared. The explicit editor or original bytes will be used.'); return; }
    return perform(async () => {
      uploadBudget(file);
      const bytes = fileBytes(await chosenBytes(file, FILE_LIMIT, () => started === revision && client.connected && controls.replacement.files?.[0] === file), true);
      replacement = bytes; textDirty = false; showBytes(bytes);
      status(`Exact replacement loaded: ${replacement.length} bytes. Queue the edit explicitly.`);
    });
  });
  controls['lfs-cancel'].addEventListener('click', () => lfsUpload?.abort());
  for (const id of ['lfs-file', 'lfs-resumable']) controls[id].addEventListener('change', () => {
    lfsUpload?.abort(); lfsProgress = null;
    if (!client.recoveryOnly && !client.pending) changed(); else renderLfsProgress();
  });
  controls['lfs-upload'].addEventListener('click', () => perform(async () => {
    editableBase();
    const token = controls['lfs-token'].value; controls['lfs-token'].value = '';
    const selected = path(), kind = controls['change-kind'].value, file = controls['lfs-file'].files?.[0];
    const transfer = controls['lfs-resumable'].checked ? 'tus' : 'basic';
    if (!client.connected || !client.selection || client.pending || !['modify','create'].includes(kind)) throw new Error('Select an editable branch base and a create or edit action first.');
    if (kind === 'modify' && loaded?.path_hex !== selected) throw new Error('Load the existing file at this base first.');
    const started = revision, controller = new AbortController();
    lfsUpload = controller; lfsProgress = null; render(); status('Uploading payload and checking its stored SHA-256 and size.');
    try {
      const pointer = await uploadLfsPointer({ href: options.href ?? globalThis.location.href, file, token, transfer,
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(120_000)]),
        fetchImpl: options.fetchImpl, cryptoImpl: options.cryptoImpl,
        checkpoint() {
          if (revision !== started || !client.connected || client.pending || !client.selection || file !== controls['lfs-file'].files?.[0] ||
              transfer !== (controls['lfs-resumable'].checked ? 'tus' : 'basic')) throw new Error('Source or LFS file selection changed.');
        },
        onProgress(progress) { lfsProgress = { ...progress, transfer }; renderLfsProgress(); },
        checkPointer: bytes => uploadBudget({ size: bytes.length }) });
      replacement = pointer; replacementFile = null; textDirty = false;
      controls.replacement.value = ''; controls['lfs-file'].value = ''; showBytes(pointer, 'text');
      lfsUpload = null;
      changed(); status('LFS payload verified. Review the pointer and queue this edit to include it in the commit.');
    } catch (error) {
      if (lfsProgress && revision === started) { lfsProgress = { ...lfsProgress, stopped: true }; renderLfsProgress(); }
      if (revision === started && client.connected) status(`LFS pointer was not applied. ${controller.signal.aborted ? 'Upload cancelled.' : error.message} Retry the same file to verify its custody.`);
    } finally { lfsUpload = null; }
  }));
  controls['save-file'].addEventListener('click', () => {
    try {
      if (client.recoveryOnly || busy || !client.connected || client.pending || !client.selection) throw new Error('Select an editable base before downloading a draft.');
      const bytes = draftBytes();
      if (options.saveFile) options.saveFile(bytes.slice());
      else download(bytes, 'application/octet-stream', 'frankengit-file.bin');
      status(`Downloaded ${bytes.length} exact draft bytes. No repository request was sent.`);
    } catch (error) { status(error.message); }
  });
  controls['queue-file'].addEventListener('click', () => perform(async () => {
    editableBase();
    const { selectedPath, kind, destination, effects } = fileIntent();
    if (renamePair(selectedPath)) throw new Error('Remove the queued rename before changing either endpoint.');
    const next = new Map(edits), nextRenames = new Map(renames);
    if (kind === 'rename') {
      if (edits.has(selectedPath) || edits.has(destination)) throw new Error('Remove queued edits touching either rename endpoint first.');
      nextRenames.set(selectedPath, destination);
    }
    for (const effect of effects) next.set(effect.path_hex, effect);
    // Validate every effect before changing either the queue or the move groups.
    // One rename consumes two path slots and cannot be partly removed/replaced.
    fullFilePatch([...next.values()], { allowBinary: true }); if (next.size > EDIT_LIMIT) throw new Error('Too many edited paths.');
    edits = next; renames = nextRenames; changed(); status(`${edits.size} exact file effect(s) queued. Nothing has been submitted.`);
  }));
  controls['clear-edits'].addEventListener('click', () => { if (!client.recoveryOnly && !busy && !client.pending) { edits.clear(); renames.clear(); changed(); } });
  for (const id of ['batch-files','directory-files','import-prefix','import-prefix-kind','import-mode']) {
    controls[id].addEventListener(id.endsWith('-files') ? 'change' : 'input', () => {
      if (client.recoveryOnly || client.pending || !client.connected) return;
      changed();
    });
  }
  async function importSelection(directory) {
    editableBase();
    changed();
    const control = controls[directory ? 'directory-files' : 'batch-files'], started = revision;
    const list = control.files, count = list?.length;
    // Bound the FileList before copying it. The client captures and validates
    // every descriptor and retained edit before its first asynchronous read.
    if (!Number.isSafeInteger(count) || count < 1 || count + edits.size > EDIT_LIMIT) throw new Error('Choose files within the remaining 64-path queue limit.');
    const selected = Array.from({ length: count }, (_, i) => list[i]);
    const encoding = controls['import-prefix-kind'].value;
    if (!['utf8', 'hex'].includes(encoding)) throw new Error('Choose text or exact hexadecimal destination bytes.');
    const prefixHex = encoding === 'hex' ? controls['import-prefix'].value
      : hex(utf8.encode(text(controls['import-prefix'].value, 4096, 'import destination')));
    const mode = controls['import-mode'].value;
    if (prefixHex !== '') sourcePath(prefixHex);
    if (!['preserve','100644','100755'].includes(mode)) throw new Error('Choose an explicit imported-file mode policy.');
    const check = () => {
      if (started !== revision || !client.connected || client.pending || control.files?.length !== selected.length ||
          selected.some((file, i) => control.files[i] !== file)) throw new Error('Import cancelled or file selection changed; the existing queue and file draft are unchanged.');
    };
    importing = true; render();
    status('Checking selected paths and original files before reading the local import. Existing drafts remain unchanged until the complete import succeeds.');
    try {
      const result = await client.importFiles(selected, { directory, prefixHex, mode }, [...edits.values()]); check();
      // importFiles returns a validated complete overlay, including copies of
      // retained edits. Never adopt a successful prefix or infer deletions.
      // Existing rename groups keep both endpoints and their removal semantics.
      edits = new Map(result.edits.map(edit => [edit.path_hex, edit])); control.value = ''; changed();
      const summary = `${result.created} created, ${result.updated} updated, ${result.unchanged.length} unchanged; ${edits.size} total queued paths. No unselected files were removed. Nothing published.`;
      controls['import-report'].append(element('p', summary));
      if (result.unchanged.length) {
        const details = element('details'), paths = element('ul');
        details.append(element('summary', `Unchanged files (${result.unchanged.length})`));
        for (const path of result.unchanged) paths.append(element('li', label(path)));
        details.append(paths); controls['import-report'].append(details);
      }
      status(`${summary} Review the queue, then prepare and inspect the native candidate.`);
    } finally { importing = false; }
  }
  controls['import-files'].addEventListener('click', () => perform(() => importSelection(false)));
  controls['import-directory'].addEventListener('click', () => perform(() => importSelection(true)));
  controls['cancel-import'].addEventListener('click', () => {
    if (!importing || client.recoveryOnly || client.pending || !client.connected) return;
    changed(); status('Cancelling import. Existing queued edits and the current file draft are preserved; no publication was sent.');
  });
  controls['prepare-edits'].addEventListener('click', () => perform(async () => {
    editableBase();
    if (refresh) throw new Error('Adopt or discard the displayed refresh review before preparing a native candidate.');
    const prepared = await client.prepareEdits([...edits.values()], metadata()); inspectView(prepared);
    status('Native preparation and inspection completed. Inspect every changed path before preparing publication.');
  }));
  controls.patch.addEventListener('change', changed);
  controls['prepare-patch'].addEventListener('click', () => perform(async () => {
    editableBase();
    if (refresh) throw new Error('Adopt or discard the displayed refresh review before preparing a native candidate.');
    changed(); const started = revision, commit = metadata();
    const bytes = await chosenBytes(controls.patch.files?.[0], PATCH_LIMIT, () => started === revision && client.connected);
    const prepared = await client.preparePatch(bytes, commit); inspectView(prepared);
    status('Uploaded patch was prepared and inspected natively. Review its complete candidate before publication.');
  }));
  controls['save-draft'].addEventListener('click', () => {
    try {
      if (busy) throw new Error('Wait for the active source operation before saving an editable draft.');
      const value = encodeQueuedDraft();
      if (options.saveDraft) options.saveDraft(value);
      else download(value, 'application/json', 'frankengit-source-draft.json');
      status(`Editable draft saved: ${edits.size} queued paths and unfinished commit metadata at the exact selected base. The file contains repository bytes and no token. Nothing was prepared or published.`);
    } catch (error) { status(error.message); }
  });
  controls['restore-draft'].addEventListener('click', () => perform(async () => {
    if (!client.connected || client.pending) throw new Error('Connect for ordinary work and resolve any outstanding publication before restoring an editable draft.');
    const file = controls['draft-file'].files?.[0];
    if (!file) throw new Error('Choose a saved editable draft.');
    if (!replaceDraft('Restoring a saved draft', true)) return;
    const started = ++revision;
    const bytes = await chosenBytes(file, DRAFT_LIMIT, () => started === revision && client.connected && controls['draft-file'].files?.[0] === file);
    const encoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    status('Checking the saved branch base and every original file before replacing the current draft.');
    const restored = await client.restoreDraft(encoded);
    if (started !== revision || !client.connected) throw new Error('Draft restoration cancelled; no late source bytes were restored.');
    installDraft(restored);
    status(`Editable draft restored: ${edits.size} queued paths at the verified saved base. Review the queue and metadata, then prepare and inspect a fresh native candidate. Nothing was published.`);
  }));
  for (const id of ['draft-file','refresh-merge-text']) controls[id].addEventListener('change', () => {
    if (client.connected && !client.recoveryOnly && !client.pending) changed();
  });
  async function previewRefresh(saved) {
    if (!client.connected || client.recoveryOnly || client.pending) throw new Error('Connect for ordinary work and resolve any outstanding publication before reviewing a draft refresh.');
    refreshing = true; refreshCancelled = false; render();
    try {
      let encoded;
      const mergeText = controls['refresh-merge-text'].checked, started = ++revision;
      if (refresh) { client.discardDraftRefresh(refresh.id); clearRefreshView(); }
      if (saved) {
        const file = controls['draft-file'].files?.[0];
        const bytes = await chosenBytes(file, DRAFT_LIMIT, () => started === revision && client.connected && controls['draft-file'].files?.[0] === file);
        encoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      } else encoded = encodeQueuedDraft();
      status('Reading the current tip of the saved branch and checking every affected file. Your active draft is unchanged.');
      const proposal = await client.previewDraftRefresh(encoded, { mergeText });
      if (started !== revision || !client.connected) throw new Error('Draft refresh cancelled; the active draft was not replaced.');
      showRefresh(proposal, saved ? 'saved' : 'current');
      status(proposal.conflicts ? `Refresh review ready with ${proposal.conflicts} conflict(s). Choose one result for each, then adopt the reviewed draft explicitly.`
        : 'Refresh review ready. Inspect the old and current bases and every result, then adopt the reviewed draft explicitly. Nothing was published.');
    } catch (error) {
      if (refreshCancelled) throw new Error('Refresh cancelled. Your original draft and selected base were not replaced.');
      throw error;
    } finally { refreshing = false; refreshCancelled = false; }
  }
  controls['preview-draft-refresh'].addEventListener('click', () => perform(() => previewRefresh(false)));
  controls['preview-saved-refresh'].addEventListener('click', () => perform(() => previewRefresh(true)));
  controls['adopt-draft-refresh'].addEventListener('click', () => perform(async () => {
    if (!client.connected || client.pending || !refresh) throw new Error('Review a current draft refresh before adopting it.');
    if (refreshChoices.size !== refresh.conflicts) throw new Error('Choose an explicit result for every conflict before adopting the refreshed draft.');
    if (refreshSource === 'saved' && !replaceDraft('Adopting this saved draft refresh', true)) return;
    const restored = client.acceptDraftRefresh(refresh.id, [...refreshChoices.values()]);
    installDraft(restored);
    status(`Reviewed refresh adopted: ${edits.size} changed paths queued at the displayed current branch base. Review the metadata, then prepare and inspect a fresh native candidate. Nothing was published.`);
  }));
  controls['discard-draft-refresh'].addEventListener('click', () => {
    if (cancelResolutionRead) { cancelResolutionRead(); status('Cancelling resolution read. Waiting for the file read to finish.'); return; }
    if (refreshing && client.connected && !client.recoveryOnly && !client.pending && !refreshCancelled) {
      refreshCancelled = true; changed();
      status('Cancelling refresh. Your original draft is retained; waiting for the active read to finish.'); render(); return;
    }
    return perform(async () => {
      if (!client.connected || client.pending || !refresh) return;
      client.discardDraftRefresh(refresh.id); clearRefreshView(); status('Refresh review discarded. Your original draft and selected base are unchanged.');
    });
  });
  controls.stage.addEventListener('click', () => perform(async () => {
    editableBase();
    if (refresh) throw new Error('Adopt or discard the displayed refresh review before preparing a publication request.');
    await client.stageApply(); controls['confirm-send'].checked = false;
    status('Publication prepared locally. Verify its branch, parent, candidate, and key, then separately confirm Send.');
  }));
  controls.send.addEventListener('click', () => perform(async () => {
    if (!controls['confirm-send'].checked) throw new Error('Confirm the displayed exact request before sending or retrying.');
    controls['confirm-send'].checked = false;
    const result = await client.send(); clearDraft(); status(`Canonical ${result.outcome}: ${result.tx}. Delivery acknowledgement is not asserted. Select a fresh base explicitly for further work.`);
  }));
  controls.recover.addEventListener('click', () => perform(async () => {
    const result = await client.recover(); if (result.terminal) clearDraft();
    status(result.terminal ? `Recovered canonical ${result.outcome}: ${result.tx}.${client.recoveryOnly ? ' Recovery-only mode remains active; reconnect explicitly for ordinary work.' : ''}` : `Still unresolved: ${result.state}. Absence does not prove non-commit. Keep the original request.`);
  }, true));
  controls.discard.addEventListener('click', () => { try { client.discardUnsent(); status('Unsent, unexported local request discarded.'); render(); } catch (error) { status(error.message); } });
  controls['save-receipt'].addEventListener('click', () => {
    try {
      const value = client.exportReceipt();
      if (options.saveReceipt) options.saveReceipt(value);
      else download(value, 'application/json', 'frankengit-source-retry.json');
      status('Token-free original-request receipt saved. It contains candidate bytes; treat it as repository data.'); render();
    } catch (error) { status(error.message); }
  });
  controls['restore-receipt'].addEventListener('click', () => perform(async () => {
    if (!replaceDraft('Restoring an original-request receipt', true)) return;
    const started = ++revision; const bytes = await chosenBytes(controls['restore-file'].files?.[0], RECEIPT_LIMIT, () => started === revision && client.connected);
    const encoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    await client.restoreReceipt(encoded); clearDraft(); controls['confirm-send'].checked = false;
    status(client.recoveryOnly ? 'Original request restored without sending. Only its original outcome may be checked with this credential.'
      : 'Original request restored, not executed. Query its outcome or explicitly confirm an unchanged retry.');
  }, true));
  (options.events ?? globalThis).addEventListener?.('pagehide', disconnect);
  (options.events ?? globalThis).addEventListener?.('beforeunload', event => {
    if (client.pending || sourceWork() || importing) { event.preventDefault(); event.returnValue = ''; }
  });
  render(); return { client, disconnect, get queued() { return [...edits.values()].map(edit => structuredClone(edit)); } };
}
if (typeof document !== 'undefined') mountSourceEditor(document);
