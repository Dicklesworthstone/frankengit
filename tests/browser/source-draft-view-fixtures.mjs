// Shared DOM and local-file doubles for the production source editor. Reads use
// independently hashed object fixtures; these are not native/browser evidence.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SourceEditClient } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit.mjs';
import { mountSourceEditor } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-view.mjs';
import { fixture, entry, upload, bytes, hex, pathHex, crypto, token, href } from './source-import-fixtures.mjs';

export const html = readFileSync(new URL('../../crates/fgit-node/src/smart_http/server/browser/source-edit.html', import.meta.url), 'utf8');
export class Element {
  children = []; listeners = new Map(); disabled = false; checked = false; files = []; ownText = ''; current = '';
  constructor(tag, file = false) { this.tagName = tag.toUpperCase(); this.file = file; }
  set value(value) { this.current = String(value); if (this.file && value === '') this.files = []; }
  get value() { return this.current; }
  set textContent(value) { this.ownText = String(value); this.children = []; }
  get textContent() { return this.ownText + this.children.map(child => child.textContent ?? String(child)).join(''); }
  addEventListener(kind, fn) { this.listeners.set(kind, [...(this.listeners.get(kind) ?? []), fn]); }
  replaceChildren(...children) { this.children = children; this.ownText = ''; }
  append(...children) { this.children.push(...children); }
  click() { this.clicked = true; }
  async fire(kind = 'click', synthetic = false) {
    if (kind === 'click' && this.disabled && !synthetic) return;
    for (const fn of this.listeners.get(kind) ?? []) await fn({ preventDefault() {}, target: this });
  }
}
function documentFixture(algorithm) {
  const nodes = new Map([...html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)]
    .map(m => [m[2], new Element(m[1], m[0].includes('type="file"'))]));
  for (const [id, value] of Object.entries({ branch: 'refs/heads/main', format: algorithm,
    'path-kind': 'hex', 'change-kind': 'modify', 'file-mode': '100644', 'line-endings': 'lf', 'rename-path-kind': 'hex' })) nodes.get(id).value = value;
  return { getElementById: id => nodes.get(id), createElement: tag => new Element(tag) };
}
export async function setup({ algorithm = 'sha1', entries = [entry()], source, select = true, options = {} } = {}) {
  const f = source ?? fixture(entries, algorithm), client = new SourceEditClient({ href, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  const doc = documentFixture(algorithm), saved = [], confirmation = { allow: false, messages: [] };
  const events = { callbacks: new Map(), addEventListener(name, fn) { this.callbacks.set(name, fn); } };
  const app = mountSourceEditor(doc, { client, events, saveDraft: value => saved.push(value),
    confirmDiscard: message => { confirmation.messages.push(message); return confirmation.allow; }, ...options });
  const el = id => doc.getElementById(id);
  el('token').value = token; await el('connect').fire(); if (select) await el('select-base').fire();
  f.calls.length = 0;
  return { f, client, doc, app, el, events, saved, confirmation };
}
export async function current(s, { path = pathHex('file.txt'), kind = 'modify', content, mode, destination, load = kind !== 'create' } = {}) {
  s.el('change-kind').value = kind; await s.el('change-kind').fire('input');
  s.el('path-kind').value = 'hex'; s.el('path').value = path; await s.el('path').fire('input');
  if (destination) s.el('rename-path').value = destination;
  if (load) await s.el('load-file').fire();
  if (content !== undefined) {
    s.el('content-mode').value = 'hex'; await s.el('content-mode').fire('change');
    s.el('file-hex').value = hex(typeof content === 'string' ? bytes(content) : content); await s.el('file-hex').fire('input');
  }
  if (mode !== undefined) { s.el('file-mode').value = mode.toString(8); await s.el('file-mode').fire('input'); }
}
export async function queued(s, intent) { await current(s, intent); await s.el('queue-file').fire(); assert(s.app.queued.length, s.el('status').textContent); }
export function chooseDraft(s, value) {
  const file = typeof value === 'string' ? upload('draft.json', value) : value;
  s.el('draft-file').files = [file]; return file;
}
export const writes = s => s.f.calls.filter(c => !['source/tree', 'source/blob'].includes(c.endpoint));
export function descendants(node, tag) {
  return node.children.flatMap(child => child instanceof Element ? [...(child.tagName === tag.toUpperCase() ? [child] : []), ...descendants(child, tag)] : []);
}
