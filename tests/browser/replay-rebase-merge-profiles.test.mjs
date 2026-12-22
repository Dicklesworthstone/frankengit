// Real browser clients with explicit HTTP doubles. These tests do not execute
// the native Rust rename planner or validate synthetic fixture pack closures.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ReplayClient } from '../../crates/fgit-node/src/smart_http/server/browser/replay.mjs';
import { RebaseClient } from '../../crates/fgit-node/src/smart_http/server/browser/rebase.mjs';
import { replayCommand } from '../../crates/fgit-node/src/smart_http/server/browser/replay-protocol.mjs';
import { prepareCommand } from '../../crates/fgit-node/src/smart_http/server/browser/rebase-data.mjs';
import { fixture as replayFixture, href as replayHref, upload, crypto, token } from './replay-fixtures.mjs';
import { fixture as rebaseFixture, href as rebaseHref } from './rebase-session-fixtures.mjs';

async function replay(algorithm) {
  const f = await replayFixture(algorithm);
  const c = new ReplayClient({ href: replayHref, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  await c.connect(token); await c.select('refs/heads/main', 'refs/heads/topic', algorithm);
  return { f, c };
}
async function rebase(algorithm) {
  const f = await rebaseFixture(algorithm);
  const c = new RebaseClient({ href: rebaseHref, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
  await c.connect(token); await c.select(f.command.source_ref, f.command.onto_ref, algorithm);
  return { f, c };
}
function echoReplay(f) {
  const echo = (r, call) => {
    const profile = upload(call).fields.get('merge_profile');
    if (profile !== null) r.merge_profile = profile;
  };
  f.config.prepare = echo; f.config.resolve = echo;
}
function echoRebase(f) {
  f.config.prepare = (r, decoded) => {
    const profile = decoded.command.get('merge_profile');
    if (profile !== null) r.merge_profile = profile;
  };
}

for (const algorithm of ['sha1', 'sha256']) {
  for (const direction of ['cherry-pick', 'revert']) {
    for (const profile of ['builtin-attributes-v1', 'path-merge-v1', 'exact-renames-v1']) {
      test(algorithm + ' ' + direction + ': ' + profile + ' survives preparation and resolution without entering publication fields', async () => {
        const { f, c } = await replay(algorithm); echoReplay(f);
        const input = { ...f.input(), merge_profile: profile };
        await c.prepare(direction, input);
        assert.equal(c.candidate.metadata.merge_profile, profile);
        assert.equal(upload(f.calls.find(x => x.path.endsWith('/prepare'))).fields.get('merge_profile'), profile);
        assert.equal(upload(f.calls.find(x => x.path === 'source/inspect')).fields.has('merge_profile'), false);
        f.config.state = 'conflicted'; await c.prepare(direction, input);
        assert.equal(c.report.merge_profile, profile);
        await c.resolve([{ path_hex: f.path, choice: 'theirs' }]);
        assert.equal(c.report.state, 'resolved'); assert.equal(c.report.merge_profile, profile);
        assert.equal(upload(f.calls.find(x => x.path.endsWith('/resolve'))).fields.get('merge_profile'), profile);
        await c.stageApply();
        assert.equal(Object.hasOwn(c.pending.fields, 'merge_profile'), false);
        assert.equal(c.pending.sent, false);
        assert(!f.calls.some(x => x.path === 'source/apply'));
        c.disconnect();
      });
    }
    test(algorithm + ' ' + direction + ': changed, missing and unsolicited merge profile echoes refuse every outcome', async () => {
      for (const state of ['clean', 'conflicted', 'no_change']) {
        for (const [requested, received] of [
          ['exact-renames-v1', undefined], ['exact-renames-v1', 'path-merge-v1'],
          ['path-merge-v1', 'exact-renames-v1'], [undefined, 'exact-renames-v1'],
          [undefined, 'path-merge-v1'], ['exact-renames-v1', 'unknown'],
        ]) {
          const { f, c } = await replay(algorithm); f.config.state = state;
          f.config.prepare = r => { if (received === undefined) delete r.merge_profile; else r.merge_profile = received; };
          await assert.rejects(c.prepare(direction, { ...f.input(), ...(requested === undefined ? {} : { merge_profile: requested }) }));
          assert.equal(c.candidate, null); assert.equal(c.report, null);
          assert(!f.calls.some(x => x.path === 'source/inspect' || x.path === 'source/apply'));
          c.disconnect();
        }
      }
    });
    test(algorithm + ' ' + direction + ': resolution cannot switch the chosen profile', async () => {
      const { f, c } = await replay(algorithm); echoReplay(f); f.config.state = 'conflicted';
      await c.prepare(direction, { ...f.input(), merge_profile: 'exact-renames-v1' });
      f.config.resolve = r => { r.merge_profile = 'path-merge-v1'; };
      await assert.rejects(c.resolve([{ path_hex: f.path, choice: 'theirs' }]));
      assert.equal(c.candidate, null); assert.equal(c.pending, null);
      assert(!f.calls.some(x => x.path === 'source/inspect' || x.path === 'source/apply'));
      c.disconnect();
    });
  }
  for (const profile of ['builtin-attributes-v1', 'path-merge-v1', 'exact-renames-v1']) {
    test(algorithm + ' rebase: ' + profile + ' survives saved resolutions, resume, empty continuation and inspection', async () => {
      const { f, c } = await rebase(algorithm); echoRebase(f);
      f.config.sequence = [f.stopped(0)];
      await c.prepare({ ...f.input, merge_profile: profile });
      const draft = await c.exportDraft([{ path_hex: f.conflict(0).path_hex, choice: 'theirs' }]);
      const saved = JSON.parse(JSON.parse(draft).payload);
      assert.equal(saved.input.merge_profile, profile);
      const next = new RebaseClient({ href: rebaseHref, cryptoImpl: crypto, fetchImpl: f.fetchImpl });
      await next.connect(token);
      const before = f.calls.length; await next.restoreDraft(draft);
      assert.equal(f.calls.length, before); assert.equal(next.state.command.merge_profile, profile);
      f.config.sequence = [f.stopped(1, 'became_empty')]; await next.resumeDraft();
      assert.equal(next.report.merge_profile, profile); assert.equal(next.report.state, 'became_empty');
      await next.continueEmpty('keep');
      assert(next.candidate); assert.equal(next.candidate.metadata.merge_profile, profile);
      assert.equal(next.state.command.merge_profile, profile);
      const resolutions = f.calls.filter(x => x.endpoint === 'source/rebase/resolve');
      assert.equal(resolutions.length, 2);
      for (const call of resolutions) {
        assert.equal(call.command.get('merge_profile'), profile);
        assert.equal(call.command.getAll('resolution').length, 1);
      }
      const inspection = f.calls.find(x => x.endpoint === 'source/rebase/inspect');
      assert.equal(inspection.command.has('merge_profile'), false);
      await next.stage();
      assert.equal(Object.hasOwn(next.pending.fields, 'merge_profile'), false);
      assert.equal(next.pending.sent, false);
      assert(!f.calls.some(x => x.endpoint.endsWith('/apply')));
      c.disconnect(); next.disconnect();
    });
  }
  test(algorithm + ' rebase: every stopped or complete outcome must echo the exact selected profile', async () => {
    for (const state of ['clean', 'conflicted', 'became_empty']) {
      for (const [requested, received] of [
        ['exact-renames-v1', undefined], ['exact-renames-v1', 'path-merge-v1'],
        ['path-merge-v1', 'exact-renames-v1'], [undefined, 'exact-renames-v1'],
        [undefined, 'path-merge-v1'], ['exact-renames-v1', 'unknown'],
      ]) {
        const { f, c } = await rebase(algorithm);
        if (state !== 'clean') f.config.sequence = [f.stopped(0, state)];
        f.config.prepare = r => { if (received === undefined) delete r.merge_profile; else r.merge_profile = received; };
        await assert.rejects(c.prepare({ ...f.input, ...(requested === undefined ? {} : { merge_profile: requested }) }));
        assert.equal(c.candidate, null); assert.equal(c.report, null);
        assert(!f.calls.some(x => x.endpoint.endsWith('/inspect') || x.endpoint.endsWith('/apply')));
        c.disconnect();
      }
    }
  });
  test(algorithm + ': omitted profiles pin built-in attributes in requests and drafts, unsupported choices refuse locally', async () => {
    const a = await replay(algorithm), b = await rebase(algorithm);
    assert.equal(replayCommand('cherry-pick', a.c.selection.fields, a.f.input()).merge_profile, 'builtin-attributes-v1');
    assert.equal(prepareCommand(b.c.selection, b.f.input).merge_profile, 'builtin-attributes-v1');
    await b.c.prepare(b.f.input);
    const draft = JSON.parse(JSON.parse(await b.c.exportDraft()).payload);
    assert.equal(draft.input.merge_profile, 'builtin-attributes-v1');
    const replayCalls = a.f.calls.length, rebaseCalls = b.f.calls.length;
    for (const merge_profile of [null, '', false, {}, [], 1, 'path-v1', 'linear-v1', 'guess-renames-v1']) {
      await assert.rejects(a.c.prepare('cherry-pick', { ...a.f.input(), merge_profile }));
      await assert.rejects(b.c.prepare({ ...b.f.input, merge_profile }));
    }
    assert.equal(a.f.calls.length, replayCalls); assert.equal(b.f.calls.length, rebaseCalls);
    a.c.disconnect(); b.c.disconnect();
  });
}
