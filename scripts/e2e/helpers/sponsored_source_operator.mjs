// Exercise the real library against a live node. Exhaust only the reply
// budget, after sending the request. The CLI must recover by the original key.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dispatchSourceApply, inspectSourceApply } from '../../operator/source_edit_publish.mjs';

const [journal, pin, file] = process.argv.slice(2);
const token = (await readFile(file, 'utf8')).replace(/\r?\n$/, '');
const staged = await inspectSourceApply(journal, pin);
assert.equal(staged.state, 'not_dispatched');
await assert.rejects(dispatchSourceApply(journal, pin, token, { maxWireBytes: 1 }), error => {
  assert.equal(error.code, 'source_edit_framing');
  assert.equal(error.retained_request.key, staged.key);
  return true;
});
const pending = await inspectSourceApply(journal, pin);
assert.equal(pending.state, 'outcome_unknown');
assert.equal(pending.submission_retried, false);
process.stdout.write(JSON.stringify(pending) + '\n');
