// Wire-schema validation only; the Rust module tests own actual index building.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validate } from '../../scripts/operator/source_context.mjs';
import { symbolInput, nativeSymbols } from './source_context_symbols_fixtures.mjs';
import { withRevalidatedSources } from './source_context_revalidated_fixtures.mjs';

function corpus(response, declarations) {
  const r = response.retrieval, s = r.symbols.result;
  s.indexed_files = Math.ceil(declarations / 20_000);
  s.indexed_declarations = declarations;
  s.indexed_source_bytes = 4 * 1024 * 1024;
  for (const channel of [r.content, r.path]) {
    channel.indexed_documents = s.indexed_files + s.unsupported_language_files;
    channel.indexed_source_bytes = s.indexed_source_bytes + 1024;
  }
  return response;
}
for (const format of ['sha1', 'sha256']) for (const current of [false, true]) {
  test(`${format}: ${current ? 'current-native' : 'strict'} context accepts a larger persisted symbol corpus`, () => {
    const q = symbolInput(format, current ? { index_source: 'current-native-v1' } : {});
    for (const declarations of [20_001, 131_072]) {
      let response = corpus(nativeSymbols(q), declarations);
      if (current) response = withRevalidatedSources(response);
      const checked = validate(response, q);
      assert.equal(checked.symbols.state, 'available');
      assert.equal(checked.symbols.complete, true);
      assert.equal(checked.returned_files, 3);
      assert.equal(checked.authority_verified, false);
    }
  });
}

test('context refuses excess aggregate declarations and impossible per-file counts', () => {
  for (const change of [
    s => { s.indexed_declarations = 131_073; },
    s => { s.indexed_files = 1; s.indexed_declarations = 20_001; },
    s => { s.indexed_declarations = Number.MAX_SAFE_INTEGER; },
    s => { s.indexed_source_bytes = 256 * 1024 * 1024 + 1; },
    s => { s.max_work = 256 * 1024 * 1024; },
  ]) {
    const q = symbolInput(), response = corpus(nativeSymbols(q), 131_072);
    change(response.retrieval.symbols.result);
    assert.throws(() => validate(response, q));
  }
});

test('the symbol corpus is bounded by the 256 MiB index ceiling, not the 64 MiB excerpt allowance', () => {
  // frankengit-xohj: 2808b727c raised the index source ceiling to 256 MiB; the
  // 64 MiB context_max_source_bytes bounds excerpts, not the indexed corpus.
  const MIB = 1024 * 1024;
  const outcome = (symbolBytes, lexicalBytes) => {
    const q = symbolInput(), response = corpus(nativeSymbols(q), 131_072), r = response.retrieval;
    r.symbols.result.indexed_source_bytes = symbolBytes;
    for (const channel of [r.content, r.path]) channel.indexed_source_bytes = lexicalBytes;
    try { validate(response, q); return 'ok'; } catch (error) { return error.code ?? error.message; }
  };
  // Each channel exactly at the ceiling is accepted. The corpora are checked
  // separately: the symbol corpus can exceed the lexical one, since a Rust
  // file omitted lexically (segment_bytes) can still be symbol-indexed.
  for (const [symbolBytes, lexicalBytes] of [[64 * MIB + 1, 64 * MIB + 1025], [200 * MIB, 200 * MIB + 1024],
    [256 * MIB - 1024, 256 * MIB], [256 * MIB, 4 * MIB]]) assert.equal(outcome(symbolBytes, lexicalBytes), 'ok', `${symbolBytes}/${lexicalBytes}`);
  assert.equal(outcome(256 * MIB + 1, 256 * MIB), 'invalid_context_counter');
  assert.equal(outcome(4 * MIB, 256 * MIB + 1), 'invalid_context_counter');
});
