// Independent byte expectations for the production browser draft merger.
// These tests do not execute Git, native admission, publication, or a browser.
// Conflicts preserve the caller's original images; a merged draft grants no authority.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createSourceTextMerger, FILE_LIMIT } from '../../crates/fgit-node/src/smart_http/server/browser/source-edit-patch.mjs';

const encode = value => typeof value === 'string' ? new TextEncoder().encode(value) : new Uint8Array(value);
function merged(result, expected) {
  assert.equal(result.status, 'merged');
  assert.equal(result.reason, null);
  assert(result.bytes instanceof Uint8Array);
  assert.deepEqual(result.bytes, encode(expected));
  return result.bytes;
}
function conflict(result, reason) {
  assert.equal(result.status, 'conflict');
  assert.equal(result.reason, reason);
  assert.equal(Object.hasOwn(result, 'bytes'), false, 'a conflict cannot expose a partial merged prefix');
}
function reconcile(before, local, selected) {
  return createSourceTextMerger().merge(encode(before), encode(local), encode(selected));
}
function symmetric(before, local, selected, expected) {
  merged(reconcile(before, local, selected), expected);
  merged(reconcile(before, selected, local), expected);
}

test('unchanged sides, identical complete edits, empty creation and complete deletion converge exactly', () => {
  for (const [before, local, selected, expected] of [
    ['a\nb\n', 'a\nb\n', 'a\nb\n', 'a\nb\n'],
    ['a\nb\n', 'a\nb\n', 'A\nb\n', 'A\nb\n'],
    ['a\nb\n', 'A\nb\n', 'A\nb\n', 'A\nb\n'],
    ['', '', '', ''],
    ['', '', 'created\n', 'created\n'],
    ['', 'created\n', 'created\n', 'created\n'],
    ['remove\nall\n', '', 'remove\nall\n', ''],
    ['remove\nall\n', '', '', ''],
  ]) symmetric(before, local, selected, expected);
});

test('disjoint line replacements retain both changes and every untouched byte', () => {
  symmetric('first\nmiddle-a\nmiddle-b\nlast\n', 'LOCAL\nmiddle-a\nmiddle-b\nlast\n',
    'first\nmiddle-a\nmiddle-b\nSELECTED\n', 'LOCAL\nmiddle-a\nmiddle-b\nSELECTED\n');
});

test('insertions at separated start and end boundaries keep their natural positions', () => {
  symmetric('a\nb\n', 'LOCAL\na\nb\n', 'a\nb\nSELECTED\n', 'LOCAL\na\nb\nSELECTED\n');
});

test('disjoint deletions remove exactly the selected old lines', () => {
  symmetric('a\nb\nc\nd\ne\n', 'a\nc\nd\ne\n', 'a\nb\nc\ne\n', 'a\nc\ne\n');
});

test('independent insertions deletions and replacements compose in original line coordinates', () => {
  symmetric('one\ntwo\nthree\nfour\nfive\nsix\nseven\n',
    'ONE\ntwo\nthree\nfive\nsix\nseven\n',
    'one\ntwo\nTHREE\nfour\nfive\nsix\nSELECTED\nseven\n',
    'ONE\ntwo\nTHREE\nfive\nsix\nSELECTED\nseven\n');
});

test('identical overlapping replacement is emitted once alongside an independent change', () => {
  symmetric('a\nb\nc\nd\ne\n', 'a\nBOTH\nc\nd\ne\n',
    'a\nBOTH\nc\nd\nOTHER\n', 'a\nBOTH\nc\nd\nOTHER\n');
});

test('identical insertion and identical deletion converge without duplication', () => {
  symmetric('a\nb\nc\n', 'a\nBOTH\nb\nc\n', 'a\nBOTH\nb\nc\n', 'a\nBOTH\nb\nc\n');
  symmetric('a\nb\nc\nd\ne\n', 'a\nc\nd\ne\n', 'a\nc\nd\nOTHER\n', 'a\nc\nd\nOTHER\n');
});

test('adjacent replacements of distinct old lines are compatible', () => {
  symmetric('a\nb\nc\n', 'A\nb\nc\n', 'a\nB\nc\n', 'A\nB\nc\n');
});

test('different insertions at one boundary refuse without choosing an ordering', () => {
  for (const [before, local, selected] of [
    ['a\nb\n', 'a\nLOCAL\nb\n', 'a\nSELECTED\nb\n'],
    ['', 'LOCAL\n', 'SELECTED\n'],
    ['a\n', 'a\nLOCAL\n', 'a\nSELECTED\n'],
  ]) {
    conflict(reconcile(before, local, selected), 'overlapping_changes');
    conflict(reconcile(before, selected, local), 'overlapping_changes');
  }
});

test('insertion at either edge of a concurrently replaced line remains ambiguous', () => {
  for (const inserted of ['a\nINSERT\nb\nc\n', 'a\nb\nINSERT\nc\n']) {
    conflict(reconcile('a\nb\nc\n', inserted, 'a\nREPLACE\nc\n'), 'overlapping_changes');
    conflict(reconcile('a\nb\nc\n', 'a\nREPLACE\nc\n', inserted), 'overlapping_changes');
  }
});

test('overlapping replacement deletion and whole-file removal refuse without partial output', () => {
  for (const [before, local, selected] of [
    ['a\nb\nc\n', 'a\nLOCAL\nc\n', 'a\nSELECTED\nc\n'],
    ['a\nb\nc\n', 'a\nc\n', 'a\nSELECTED\nc\n'],
    ['a\nb\nc\n', '', 'a\nSELECTED\nc\n'],
    ['a\nb\nc\nd\n', 'a\nd\n', 'a\nb\nSELECTED\nd\n'],
  ]) {
    conflict(reconcile(before, local, selected), 'overlapping_changes');
    conflict(reconcile(before, selected, local), 'overlapping_changes');
  }
});

test('BOM CRLF Unicode and a missing final newline remain exact byte identities', () => {
  symmetric('\uFEFFα\r\ncafé\r\nmiddle\r\n尾',
    '\uFEFFΑ\r\ncafé\r\nmiddle\r\n尾',
    '\uFEFFα\r\ncafé\r\nmiddle\r\n尾改',
    '\uFEFFΑ\r\ncafé\r\nmiddle\r\n尾改');
  symmetric('café\nanchor\nlast\n', 'cafe\u0301\nanchor\nlast\n',
    'café\nanchor\n終🙂\n', 'cafe\u0301\nanchor\n終🙂\n');
});

test('line-ending-only and final-newline changes remain explicit local effects', () => {
  symmetric('a\r\nb\r\nc\r\n', 'a\nb\r\nc\r\n',
    'a\r\nb\r\nc', 'a\nb\r\nc');
});

test('NUL and invalid UTF-8 refuse in every image before producing merged bytes', () => {
  const invalid = [
    [0], [0x61, 0, 0x62], [0x80], [0xc3, 0x28], [0xc0, 0xaf],
    [0xe2, 0x82], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80],
  ];
  for (const bytes of invalid) for (let side = 0; side < 3; side++) {
    const images = [encode('valid\n'), encode('valid\n'), encode('valid\n')];
    images[side] = encode(bytes);
    conflict(createSourceTextMerger().merge(...images), 'not_text');
  }
});

test('non-editable control and directional bytes refuse on every side without partial output', () => {
  const codepoints = [0x01, 0x07, 0x08, 0x0b, 0x0c, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f,
    0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069];
  for (const codepoint of codepoints) for (let side = 0; side < 3; side++) {
    const images = [encode('ordinary\n'), encode('ordinary\n'), encode('ordinary\n')];
    images[side] = encode('literal-' + String.fromCodePoint(codepoint) + '-data\n');
    conflict(createSourceTextMerger().merge(...images), 'not_text');
  }
});

test('permitted TAB LF CR and BOM bytes still merge without normalization', () => {
  symmetric('\uFEFFheader\tvalue\r\nanchor\nlast\r\n',
    '\uFEFFheader\tLOCAL\r\nanchor\nlast\r\n',
    '\uFEFFheader\tvalue\r\nanchor\nSELECTED\tlast\r\n',
    '\uFEFFheader\tLOCAL\r\nanchor\nSELECTED\tlast\r\n');
});

test('invalid image containers and shared-memory images are refused', () => {
  for (const value of [null, undefined, 'text', [97], new DataView(new ArrayBuffer(1))]) {
    assert.throws(() => createSourceTextMerger().merge(value, encode('a'), encode('a')));
  }
  const shared = new Uint8Array(new SharedArrayBuffer(2));
  shared.set(encode('a\n'));
  for (let side = 0; side < 3; side++) {
    const images = [encode('a\n'), encode('a\n'), encode('a\n')];
    images[side] = shared;
    assert.throws(() => createSourceTextMerger().merge(...images), /owned ordinary bytes/);
  }
});

test('every input obeys the file ceiling while an exact-boundary result is permitted', () => {
  const atLimit = new Uint8Array(FILE_LIMIT).fill(97), changed = atLimit.slice();
  changed[changed.length - 1] = 98;
  merged(createSourceTextMerger().merge(atLimit, changed, atLimit), changed);
  for (let side = 0; side < 3; side++) {
    const images = [encode('a\n'), encode('a\n'), encode('a\n')];
    images[side] = new Uint8Array(FILE_LIMIT + 1).fill(97);
    assert.throws(() => createSourceTextMerger().merge(...images), /256 KiB/);
  }
});

test('disjoint valid inputs cannot create an oversized merged output', () => {
  const before = 'a\nanchor\nz\n';
  const local = 'L'.repeat(FILE_LIMIT / 2) + '\n' + before;
  const selected = before + 'S'.repeat(FILE_LIMIT / 2) + '\n';
  assert(encode(local).length <= FILE_LIMIT && encode(selected).length <= FILE_LIMIT);
  conflict(reconcile(before, local, selected), 'output_limit');
});

test('inputs are immutable and merged output has independent byte custody', () => {
  const images = ['a\nb\nc\n', 'A\nb\nc\n', 'a\nb\nC\n'].map(encode);
  const originals = images.map(value => value.slice());
  const result = merged(createSourceTextMerger().merge(...images), 'A\nb\nC\n');
  images.forEach((value, i) => assert.deepEqual(value, originals[i]));
  result.fill(120);
  images.forEach((value, i) => assert.deepEqual(value, originals[i]));
  const next = merged(createSourceTextMerger().merge(...images), 'A\nb\nC\n');
  images.forEach(value => value.fill(121));
  assert.deepEqual(next, encode('A\nb\nC\n'));
});

test('line allowance is shared across files and refuses before another file is retained', () => {
  const merger = createSourceTextMerger(), large = encode('a\n'.repeat(20_000)), small = encode('b\n'.repeat(2_000));
  merged(merger.merge(large, large, large), large);
  const charged = merger.witness();
  assert.equal(charged.lines_used, 60_000);
  assert.equal(charged.line_limit, 65_536);
  conflict(merger.merge(small, small, small), 'line_limit');
  assert.deepEqual(merger.witness(), charged, 'rejected additional line inventory must not consume or reset prior work');
  merged(createSourceTextMerger().merge(small, small, small), small);
});

test('comparison byte allowance persists across failed files and exhausted work cannot revive', () => {
  const merger = createSourceTextMerger();
  const images = ['a', 'b', 'c'].map(letter => encode((letter.repeat(1023) + '\n').repeat(80)));
  let exhausted = false, conflicts = 0, previous = merger.witness();
  for (let attempt = 0; attempt < 64; attempt++) {
    const result = merger.merge(...images), current = merger.witness();
    assert(current.remaining_cells <= previous.remaining_cells && current.remaining_bytes <= previous.remaining_bytes);
    if (result.reason === 'work_limit') { conflict(result, 'work_limit'); exhausted = true; break; }
    conflict(result, 'overlapping_changes'); conflicts++;
    previous = current;
  }
  assert(exhausted && conflicts > 0, 'one shared byte allowance must bound all attempted files');
  const final = merger.witness();
  assert.equal(final.remaining_bytes, 0);
  assert(final.remaining_cells > 0 && final.lines_used < final.line_limit);
  conflict(merger.merge(encode('ok\n'), encode('ok\n'), encode('ok\n')), 'work_limit');
  conflict(createSourceTextMerger().merge(...images), 'overlapping_changes');
});

test('comparison cell allowance is independent of byte and line allowances across files', () => {
  const merger = createSourceTextMerger(), images = ['a\n', 'b\n', 'c\n'].map(line => encode(line.repeat(80)));
  let exhausted = false, conflicts = 0;
  for (let attempt = 0; attempt < 64; attempt++) {
    const result = merger.merge(...images);
    if (result.reason === 'work_limit') { conflict(result, 'work_limit'); exhausted = true; break; }
    conflict(result, 'overlapping_changes'); conflicts++;
  }
  assert(exhausted && conflicts > 0, 'small lines still exhaust the shared comparison-cell allowance');
  const witness = merger.witness();
  assert.equal(witness.remaining_cells, 0);
  assert(witness.remaining_bytes > 0 && witness.lines_used < witness.line_limit);
  conflict(merger.merge(encode('ok\n'), encode('ok\n'), encode('ok\n')), 'work_limit');
  conflict(createSourceTextMerger().merge(...images), 'overlapping_changes');
});

test('editing a returned work witness cannot reset the private allowance', () => {
  const merger = createSourceTextMerger(), before = merger.witness();
  const bytes = encode('one\ntwo\n');
  merged(merger.merge(bytes, bytes, bytes), bytes);
  const charged = merger.witness(), copy = merger.witness();
  assert(charged.remaining_cells < before.remaining_cells && charged.remaining_bytes < before.remaining_bytes);
  copy.remaining_cells = Number.MAX_SAFE_INTEGER;
  copy.remaining_bytes = Number.MAX_SAFE_INTEGER;
  copy.lines_used = 0;
  assert.deepEqual(merger.witness(), charged);
});

test('300 seeded disjoint replacement cases equal independently composed complete bytes', () => {
  let state = 0x6d2b79f5;
  const next = () => (state = (Math.imul(state, 1664525) + 1013904223) >>> 0);
  for (let sample = 0; sample < 300; sample++) {
    const count = 8 + next() % 32;
    const base = Array.from({ length: count }, (_, i) => `base-${sample}-${i}-λ🙂${i === count - 1 && sample % 3 === 0 ? '' : sample % 2 ? '\r\n' : '\n'}`);
    const local = base.slice(), selected = base.slice(), expected = base.slice();
    for (let line = 0; line < count; line++) {
      const owner = line === 0 ? 1 : line === count - 1 ? 2 : next() % 3;
      if (!owner) continue;
      const value = `${owner === 1 ? 'local' : 'selected'}-${sample}-${line}-${next().toString(16)}${base[line].endsWith('\r\n') ? '\r\n' : base[line].endsWith('\n') ? '\n' : ''}`;
      (owner === 1 ? local : selected)[line] = value;
      expected[line] = value;
    }
    symmetric(base.join(''), local.join(''), selected.join(''), expected.join(''));
  }
});
