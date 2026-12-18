// Offline Chromium with the actual finder markup and script. The selected
// file index is a controlled response. Worker reads have their own suite.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { page, VIEWER_JS } from '../../web/src/viewer/shell.ts';

async function exercise(paths) {
  const requests = [];
  window.fetch = async url => {
    requests.push(url);
    return Response.json(paths, { headers: { 'x-frankengit-source': 'selected' } });
  };
  const dialog = document.querySelector('.finder');
  const input = dialog.querySelector('input');
  const names = () => [...dialog.querySelectorAll('.filename')].map(n => n.textContent);
  const selected = () => dialog.querySelector('[aria-selected=true]')?.getAttribute('href');
  const query = text => {
    input.value = text;
    input.dispatchEvent(new Event('input'));
    return selected();
  };
  const key = name => input.dispatchEvent(new KeyboardEvent('keydown', { key: name, bubbles: true }));
  document.querySelector('[data-finder]').click();
  // Wait for the actual list to arrive before interacting with it.
  if (!names().length) await new Promise(resolve => {
    const observer = new MutationObserver(() => {
      if (names().length) { observer.disconnect(); resolve(); }
    });
    observer.observe(dialog.querySelector('ol'), { childList: true });
  });
  const exact = query('example.ts');
  const rows = names();
  const next = dialog.querySelector('[data-next]');
  if (next) {
    next.focus();
    next.click();
    rows.push(...names());
    next.focus();
    next.click();
    rows.push(...names());
  }
  const retainedFocus = document.activeElement === input;
  const last = next?.disabled;
  const spaced = query('a b.md');
  query('example.ts');
  key('PageDown');
  const second = selected();
  key('ArrowUp');
  const previous = selected();
  key('ArrowDown');
  const again = selected();
  query('bad-%FF');
  const distinct = [...dialog.querySelectorAll('ol a')].map(a => a.getAttribute('href'));
  const result = {
    requests, exact, rows, last, retainedFocus, spaced, second, previous, again, distinct,
    literal: query('notes:42'), hash: query('code#L21'), nested: query('notes:42:3'),
    diagnostic: query('source log.py:16:8'),
    line: query('source log.py:4251'), range: query('source log.py#L41-L43'),
    unicode: query('🍀'), rendered: names(), absent: query('missing'), empty: names(),
  };
  return result;
}

test('Go to file retains exact paths, follows every page and keeps line fragments on the selected source',
  { timeout: 30_000 }, async t => {
    const chromium = process.env.FG_TEST_CHROMIUM ||
      (existsSync('/opt/google/chrome/chrome') ? '/opt/google/chrome/chrome' : 'chromium');
    const exec = promisify(execFile);
    try {
      const { stdout } = await exec(chromium, ['--version'], { timeout: 5000 });
      t.diagnostic(stdout.trim());
    } catch (error) {
      if (process.env.FG_TEST_CHROMIUM || error.code !== 'ENOENT') throw error;
      t.skip('install Chromium or set FG_TEST_CHROMIUM to run the real-browser lane');
      return;
    }
    const variants = Array.from({ length: 128 }, (_, k) =>
      [...'example'].map((c, i) => k & (1 << i) ? c : c.toUpperCase()).join('') + '.ts');
    const paths = [...variants, 'ab.md', 'a b.md', 'notes', 'notes:42', 'code', 'code#L21', 'source log.py',
      '🍀<b>&.txt', 'bad-%FF', { label: 'bad-%FF', hex: '6261642dff' }];
    const markup = page({
      chrome: { slug: 'demo', owner: 'fixture', name: 'demo', branch: 'main', counts: {}, tip: 'a'.repeat(40),
        description: '', generatedAt: '2026-01-01T00:00:00Z', source: 'selected' },
      title: 'Files', tab: 'code', fragment: '',
    });
    // Use an opaque origin with no external assets. Only the shipped body,
    // the shipped script and this test driver take part.
    const body = markup.slice(markup.indexOf('<body>'), markup.indexOf('</body>'));
    const doc = `<!doctype html><meta charset="utf-8">${body}<script>${VIEWER_JS}</script>
      <script>(${exercise})(${JSON.stringify(paths)}).then(result => {
        document.body.textContent = encodeURIComponent(JSON.stringify(result));
      });</script>`;
    const profile = await mkdtemp(join(tmpdir(), 'fg-finder-'));
    t.after(() => rm(profile, { recursive: true, force: true }));
    const { stdout } = await exec(chromium, [
      '--headless', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--disable-background-networking',
      '--disable-extensions', '--no-first-run', `--user-data-dir=${profile}`, '--virtual-time-budget=2000',
      '--dump-dom', 'data:text/html;base64,' + Buffer.from(doc).toString('base64'),
    ], { timeout: 20_000 });
    const encoded = stdout.match(/<body>(%7B[^<]+)<\/body>/)?.[1];
    assert.ok(encoded, 'Chromium did not complete the file selection exercise');
    const r = JSON.parse(decodeURIComponent(encoded));
    const url = name => '/forge/demo/blob/main/' + encodeURIComponent(name) + '?fg_source=selected';
    assert.deepEqual(r.requests, ['/forge/demo/_files.json?fg_source=selected']);
    assert.equal(r.exact, url('example.ts'));
    assert.equal(r.spaced, url('a b.md'));
    assert.deepEqual(r.rows, ['example.ts', ...variants.slice(0, -1)]);
    assert.equal(r.last, true);
    assert.equal(r.retainedFocus, true);
    assert.equal(r.second, url(r.rows[60]));
    assert.equal(r.previous, url(r.rows[59]));
    assert.equal(r.again, r.second);
    assert.deepEqual(r.distinct, [url('bad-%FF'), '/forge/demo/blob-hex/main/6261642dff?fg_source=selected']);
    assert.equal(r.literal, url('notes:42'));
    assert.equal(r.hash, url('code#L21'));
    assert.equal(r.nested, url('notes:42') + '#L3');
    assert.equal(r.diagnostic, url('source log.py') + '#L16');
    assert.equal(r.line, url('source log.py') + '#L4251');
    assert.equal(r.range, url('source log.py') + '#L41-L43');
    assert.equal(r.unicode, url('🍀<b>&.txt'));
    assert.deepEqual(r.rendered, ['🍀<b>&.txt']);
    assert.equal(r.absent, undefined);
    assert.deepEqual(r.empty, []);
  });
