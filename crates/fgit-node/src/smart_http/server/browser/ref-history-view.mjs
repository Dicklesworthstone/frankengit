// Render exact names and identities as inert text. Old object IDs are evidence
// of a reference change, never links that imply current read or restore access.
import { decimal } from './pulls-core.mjs';
import { sourceReference } from './source-reference.mjs';
const display = value => JSON.stringify(value).replace(/[\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
  c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

export function mountRefHistory(doc, { client, perform, busy = () => false }) {
  const ids = ['history-ref', 'history-encoding', 'history-format', 'history-limit', 'history-load', 'history-more',
    'history-snapshot', 'history-state', 'history-entries'];
  const el = Object.fromEntries(ids.map(id => {
    const value = doc.getElementById(id); if (!value) throw new Error(`Missing reference history control: ${id}`); return [id, value];
  }));
  const node = (tag, text) => { const result = doc.createElement(tag); if (text !== undefined) result.textContent = text; return result; };
  const load = () => perform(async report => {
    if (!['text', 'hex'].includes(el['history-encoding'].value)) throw new Error('Choose reference text or exact hexadecimal bytes.');
    const input = { [el['history-encoding'].value === 'hex' ? 'ref_hex' : 'ref']: el['history-ref'].value,
      limit: decimal(el['history-limit'].value, 'reference history page size', 1) };
    if (el['history-format'].value) input.object_format = el['history-format'].value;
    await client.readHistory(input);
    report('Loaded reference safety history at its own pinned snapshot. No reference was changed.');
  });
  function render() {
    const page = client.historyPage, disabled = busy() || !client.connected || !!client.pending;
    for (const id of ['history-ref', 'history-encoding', 'history-format', 'history-limit', 'history-load']) el[id].disabled = disabled;
    el['history-more'].disabled = disabled || !page || client.historyStale || page.next_before_decision === null;
    el['history-ref'].maxLength = el['history-encoding'].value === 'hex' ? 2048 : 1024;
    el['history-ref'].placeholder = el['history-encoding'].value === 'hex' ? '726566732f68656164732f…' : 'refs/heads/deleted-topic';
    el['history-entries'].replaceChildren();
    if (!page) {
      el['history-snapshot'].textContent = 'No selected reference history snapshot.';
      el['history-state'].textContent = '';
      return;
    }
    const reference = sourceReference(`hex:${page.reference_hex}`);
    el['history-snapshot'].textContent = `${reference.text === null ? 'Byte-only reference' : `Reference ${display(reference.text)}`}\nExact bytes ${page.reference_hex}\n` +
      `Snapshot ${page.snapshot_token}\nSource head ${page.source_head}\nSource generation ${page.source_generation}\n` +
      `Tenant ${page.tenant_id}\nRepository ${page.repository_id}\nRepository incarnation ${page.repository_incarnation}\nObject format ${page.object_format}`;
    el['history-state'].textContent = client.historyStale ? 'This snapshot changed. Load fresh history to continue; the displayed page remains an older observation.' :
      !page.entries.length ? 'No visible changes were returned. A hidden name and a name with no recorded changes are not distinguished.' :
      `${page.entries.length} reference changes in this page. ${page.history_complete ? 'End of visible native history at this snapshot.' : 'Older history may remain; the next page can be empty.'}`;
    for (const row of page.entries) {
      const item = node('li');
      const action = row.new === null ? 'Deleted' : row.old === null ? 'Created' : 'Updated';
      item.append(node('strong', `${action} — decision ${row.decision_sequence}; repository sequence ${row.repository_sequence}`));
      item.append(node('pre', `Old tip ${row.old ?? '(absent)'}\nNew tip ${row.new ?? '(absent)'}\n` +
        `Repository commit ${row.repository_commit_id}\nTransaction ${row.tx_id}`));
      el['history-entries'].append(item);
    }
  }
  function clear() {
    el['history-ref'].value = '';
    el['history-encoding'].value = 'text';
    el['history-format'].value = '';
    render();
  }
  function openReference(row) {
    const reference = sourceReference(`hex:${row.ref_hex}`);
    el['history-encoding'].value = reference.text === null ? 'hex' : 'text';
    el['history-ref'].value = reference.text ?? reference.hex;
    el['history-format'].value = client.page?.object_format ?? '';
    render(); return load();
  }
  el['history-load'].addEventListener('click', load);
  el['history-more'].addEventListener('click', () => perform(async report => {
    await client.readHistory({ next: true }); report('Loaded older reference changes at the same pinned snapshot.');
  }));
  el['history-encoding'].addEventListener('change', render);
  render(); return { render, clear, openReference };
}
