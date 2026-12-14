// Site-assist DOM contract tests. Runs the actual injected script; no browser,
// credential service, or native fg authentication is simulated by this suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const script = readFileSync(new URL('../../web/static/forge/assist.js', import.meta.url), 'utf8');
const css = readFileSync(new URL('../../web/static/forge/assist.css', import.meta.url), 'utf8');

class Element {
  children = []; events = []; value = ''; disabled = false; className = ''; textContent = '';
  classes = new Set(); options = new Set(); clicks = 0; submissions = 0;
  constructor(tag) { this.tagName = tag.toUpperCase(); }
  append(...children) { this.children.push(...children); }
  prepend(...children) { this.children.unshift(...children); }
  classList = { add: value => this.classes.add(value) };
  dispatchEvent(event) { this.events.push(event.type); }
  click() { this.clicks++; }
  checkValidity() { return true; }
  requestSubmit() { this.submissions++; }
  closest(selector) { return selector === 'label' ? this.label : this.form ?? this; }
  querySelector(selector) {
    const option = selector.match(/^option\[value="(.+)"\]$/)?.[1];
    return this.options.has(option) ? {} : null;
  }
  querySelectorAll(selector) { return selector === 'button' ? this.children.filter(child => child.tagName === 'BUTTON') : []; }
}

function run(pathname = '/forge/frankengit.git/ui/', readyState = 'complete') {
  const body = new Element('body'), form = new Element('form'), token = new Element('input');
  const label = new Element('label'), load = new Element('button'), connect = new Element('button');
  token.id = 'token'; token.label = label; token.form = form;
  connect.textContent = 'Connect'; form.append(connect); load.disabled = true;
  const history = new Element('select'); history.value = 'all-parents'; history.options.add('first-parent');
  const search = new Element('select'); search.value = 'literal'; search.options.add('indexed-content');
  const nodes = new Map([['token', token], ['load', load], ['history-mode', history], ['mode', search]]);
  const timers = [], events = new Map();
  let observers = 0, requests = 0;
  class Observer {
    constructor() { observers++; }
    observe() {}
    disconnect() {}
  }
  const document = {
    body, readyState,
    createElement: tag => new Element(tag),
    getElementById: id => nodes.get(id) ?? null,
    querySelectorAll: selector => selector === 'input[type="password"]' ? [token] : [],
    querySelector: selector => selector === 'label[for="token"]' ? label : null,
  };
  const context = {
    document, location: { pathname },
    Event: class { constructor(type) { this.type = type; } },
    CSS: { escape: value => value },
    MutationObserver: Observer,
    setTimeout: callback => { timers.push(callback); return timers.length; },
    addEventListener: (name, callback) => events.set(name, callback),
    fetch: () => { requests++; throw new Error('assist must not issue network requests'); },
  };
  return {
    body, token, label, form, load, connect, history, search,
    start: () => vm.runInNewContext(script, context, { timeout: 1000 }),
    settle() {
      events.get('load')?.();
      while (timers.length) timers.shift()();
    },
    effects: () => ({ observers, requests, submissions: form.submissions, clicks: connect.clicks + load.clicks }),
  };
}

for (const readyState of ['loading', 'complete']) {
  for (const suffix of ['', 'branches/', 'tags/', 'history/', 'search/', 'source/']) {
    test(`assist leaves credentials visible and never connects automatically (${readyState}, ${suffix || 'home'})`, () => {
      const f = run(`/forge/frankengit.git/ui/${suffix}`, readyState);
      f.start(); f.settle();
      assert.equal(f.token.value, '');
      assert.deepEqual(f.token.events, []);
      assert.equal(f.token.classes.size, 0); assert.equal(f.label.classes.size, 0);
      assert.deepEqual(f.effects(), { observers: 0, requests: 0, submissions: 0, clicks: 0 });
      const note = f.body.children[0].children.find(child => child.tagName === 'SPAN');
      assert.match(note.textContent, /scoped token you enter/);
      assert.doesNotMatch(note.textContent, /supplied for you|read-only|anything that writes is refused/);
    });
  }
}

test('assist preserves a caller-provided credential without dispatching it', () => {
  const f = run(); f.token.value = `fg_pat_${'1'.repeat(64)}`;
  f.start(); f.settle();
  assert.equal(f.token.value, `fg_pat_${'1'.repeat(64)}`);
  assert.deepEqual(f.token.events, []);
  assert.deepEqual(f.effects(), { observers: 0, requests: 0, submissions: 0, clicks: 0 });
});

test('public navigation is bound to the current slug without querying a repository', () => {
  const f = run('/forge/second-project.git/ui/issues/'); f.start(); f.settle();
  const links = f.body.children[0].children.filter(child => child.tagName === 'A');
  assert.equal(links[0].href, '/forge/');
  assert.equal(links[1].href, '/forge/second-project/');
  assert.equal(links[1].textContent, 'Public repository pages');
  assert.equal(f.effects().requests, 0);
});

for (const pathname of ['/forge/../other/ui/', '/forge/%22injected.git/ui/', '/unrelated/frankengit.git/ui/']) {
  test(`unrecognized paths do not become public-repository links (${pathname})`, () => {
    const f = run(pathname); f.start(); f.settle();
    const links = f.body.children[0].children.filter(child => child.tagName === 'A');
    assert.equal(links.length, 1);
    assert.equal(links[0].href, '/forge/');
  });
}

test('bounded history and indexed-search defaults still apply only to their own views', () => {
  const history = run('/forge/frankengit.git/ui/history/'); history.start(); history.settle();
  assert.equal(history.history.value, 'first-parent'); assert.deepEqual(history.history.events, ['change']);
  assert.equal(history.search.value, 'literal'); assert.deepEqual(history.search.events, []);
  const search = run('/forge/frankengit.git/ui/search/'); search.start(); search.settle();
  assert.equal(search.search.value, 'indexed-content'); assert.deepEqual(search.search.events, ['change']);
  assert.equal(search.history.value, 'all-parents'); assert.deepEqual(search.history.events, []);
});

test('the site stylesheet no longer hides credentials or replaces mobile instructions with a false permission claim', () => {
  assert.doesNotMatch(css, /\.fg-filled/);
  assert.doesNotMatch(css, /Live forge, read-only|display\s*:\s*none/);
  assert.match(css, /\.fg-site-note/);
});
