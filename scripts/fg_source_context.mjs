#!/usr/bin/env node
// Remote source context for scripts/agents. No repository execution.
import { pathToFileURL } from 'node:url';
import { sep } from 'node:path';
import { continueCapture } from './operator/source_context_continue.mjs';
import { acquire, endpoint, parse, query, fail } from './operator/source_context.mjs';
import { absolute, absentBundle, readPrivate, publishBundle, inspectBundle } from './operator/source_context_export.mjs';
import { MAX_CREDENTIAL_TOKEN_BYTES, isCredentialToken } from './operator/credential_token.mjs';

const USAGE = `usage: node scripts/fg_source_context.mjs capture
  --endpoint <https-repository-endpoint> --query-file <absolute-private-json>
  --token-file <absolute-private-token> --output <absolute-new-bundle-directory>
  [--ca-file <absolute-private-pem>] [--timeout-ms <1..300000>] [--require-complete] [--progressive]

       node scripts/fg_source_context.mjs continue
  --bundle <absolute-private-prior-bundle> --expected-sha256 <retained-manifest-sha256>
  --followup-file <absolute-private-json> --token-file <absolute-private-token>
  --output <absolute-new-bundle-directory>
  [--ca-file <absolute-private-pem>] [--timeout-ms <1..300000>] [--require-complete] [--progressive]

       node scripts/fg_source_context.mjs inspect
  --bundle <absolute-private-bundle-directory> --expected-sha256 <retained-manifest-sha256>
  [--preview-tokens <1..1048576>]

One native content/path query, with optional explicit symbols, supplies excerpts
under the original scope, source pins, independent index checkpoints and budgets.
Use context-weighted-rrf-q16-v1 for document fusion or context-celf-v1 for
token-bounded coverage. Only the latter accepts limits.celf_token_budget
and limits.refine_budget_ms. Its receipt reports any native ranking fallback.
No automatic retry, workflow execution or remote write is allowed.
--progressive selects ranked context and emits a bounded Initial hit preview
then Refined or RefinementFailed as JSON lines. Only Refined can publish a bundle.
Tokens are read from 0600 files in private 0700 directories, never argv or output.
Outputs are capture.json (byte-exact hex excerpts), context.txt (quoted untrusted
source), and a last-written manifest.json. Keep its printed hash independently.
Continue inherits the verified endpoint, scope, exact source and observed index
floors. Its follow-up requires terms and may only narrow path/budget restrictions.
It does not refresh a moved source or merge queries. Keep both printed receipts.
Inspect uses no credential, network or native executable. For a context-celf-v1
bundle, --preview-tokens compares file choices at another path feature budget.
The original file cap, excerpts, coverage and exit status stay unchanged.
Never erase an existing or incomplete bundle to make a retry succeed.
See docs/REMOTE_SOURCE_CONTEXT.md.
Exit 0: complete context; 3: explicit partial coverage (or --require-complete refused);
2: input/read/export failure; 4: bundle committed locally but stdout failed.`;
function options(args) {
  if (args.length > 17 || args.some(v => typeof v !== 'string' || Buffer.byteLength(v) > 4096) ||
      !['capture', 'continue', 'inspect'].includes(args[0])) fail('invalid_context_cli_arguments');
  const allowed = args[0] === 'capture' ? ['--endpoint', '--query-file', '--token-file', '--output', '--ca-file', '--timeout-ms', '--require-complete', '--progressive']
    : args[0] === 'continue' ? ['--bundle', '--expected-sha256', '--followup-file', '--token-file', '--output', '--ca-file', '--timeout-ms', '--require-complete', '--progressive']
    : ['--bundle', '--expected-sha256', '--preview-tokens'];
  const fields = new Map();
  for (let i = 1; i < args.length;) {
    const flag = args[i++];
    if (!allowed.includes(flag) || fields.has(flag)) fail('invalid_context_cli_option');
    const value = flag === '--require-complete' || flag === '--progressive' ? true : args[i++];
    if (value === undefined || value === '' || typeof value === 'string' && value.startsWith('--')) fail('missing_context_cli_value');
    fields.set(flag, value);
  }
  const required = args[0] === 'capture' ? ['--endpoint', '--query-file', '--token-file', '--output']
    : args[0] === 'continue' ? ['--bundle', '--expected-sha256', '--followup-file', '--token-file', '--output'] : ['--bundle', '--expected-sha256'];
  for (const name of required) {
    if (!fields.has(name)) fail('missing_context_cli_option');
  }
  return { operation: args[0], fields };
}
async function emit(stream, value) {
  const bytes = Buffer.from(`${JSON.stringify(value)}\n`);
  if (bytes.length > 65536) fail('context_cli_output_limit');
  await new Promise((resolve, reject) => {
    let done = false;
    const finish = error => { if (done) return; done = true; clearTimeout(timer); if (!error) stream.removeListener('error', onError); error ? reject(error) : resolve(); };
    const onError = error => finish(error), timer = setTimeout(() => {
      const error = new Error('context_cli_output_timeout'); stream.destroy(error); finish(error);
    }, 10000);
    stream.once('error', onError);
    try { stream.write(bytes, error => finish(error)); } catch (error) { finish(error); }
  });
}
export async function main(args, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const stop = new AbortController(), abort = () => stop.abort(new Error('context_stop_requested'));
  process.on('SIGTERM', abort); process.on('SIGINT', abort);
  let result, progressive = false;
  try {
    if (args.length === 1 && args[0] === '--help') { await emit(stdout, { usage: USAGE }); return 0; }
    const { operation, fields } = options(args);
    if (operation === 'inspect') {
      const tokens = fields.get('--preview-tokens');
      if (tokens !== undefined && (!/^[1-9][0-9]{0,6}$/.test(tokens) || Number(tokens) > 1048576)) {
        fail('invalid_context_preview_tokens');
      }
      result = await inspectBundle(fields.get('--bundle'), fields.get('--expected-sha256'),
        { signal: stop.signal, previewTokens: tokens === undefined ? undefined : Number(tokens) });
    } else {
      const output = absolute(fields.get('--output')), continuing = operation === 'continue';
      const bundle = continuing ? absolute(fields.get('--bundle')) : null;
      if (bundle && (output === bundle || output.startsWith(bundle + sep))) fail('context_output_inside_prior_bundle');
      await absentBundle(output);
      const address = continuing ? null : endpoint(fields.get('--endpoint'));
      const input = parse(await readPrivate(fields.get(continuing ? '--followup-file' : '--query-file'), 256 * 1024));
      const q = continuing ? input : query(input);
      const tokenBytes = await readPrivate(fields.get('--token-file'), MAX_CREDENTIAL_TOKEN_BYTES + 2);
      let token;
      try {
        token = tokenBytes.toString('ascii').replace(/\r?\n$/, '');
        if (tokenBytes.some(b => b > 127) || !isCredentialToken(token)) fail('invalid_source_read_token_file');
      } finally { tokenBytes.fill(0); }
      const ca = fields.has('--ca-file') ? await readPrivate(fields.get('--ca-file'), 256 * 1024) : undefined;
      const timeoutText = fields.get('--timeout-ms') ?? '30000';
      if (!/^[1-9][0-9]{0,5}$/.test(timeoutText) || Number(timeoutText) > 300000) fail('invalid_context_cli_timeout');
      const options = { timeoutMs: Number(timeoutText), ca, signal: stop.signal };
      progressive = fields.has('--progressive');
      if (progressive) options.onInitial = preview => {
        // Bound stdout even for maximum-length paths. The final packet
        // may select different files from the same weighted candidates.
        const hits = preview.hits.slice(0, 4);
        return emit(stdout, { ...preview, hits, omitted_preview_files: preview.candidate_files - hits.length });
      };
      const acquired = continuing
        ? await continueCapture(bundle, fields.get('--expected-sha256'), token, q, options)
        : { capture: await acquire(address, token, q, options) };
      const { capture, continued_from } = acquired;
      if (fields.has('--require-complete') && !capture.summary.complete) {
        await emit(stdout, { type: 'source_context_incomplete', exported: false, complete: false, ...(progressive ? { phase: 'Refined' } : {}),
          returned_files: capture.summary.returned_files, omitted_files: capture.summary.omitted_files,
          source: capture.summary.source, source_material_untrusted: true,
          ...(continued_from ? { continued_from } : {}) }); return 3;
      }
      result = await publishBundle(output, capture, { signal: stop.signal });
      if (continued_from) result = { ...result, continued_from };
      if (progressive) result = { ...result, phase: 'Refined' };
    }
    await emit(stdout, result); return result.complete ? 0 : 3;
  } catch (error) {
    if (progressive && error.code === 'context_refinement_failed' && error.refinement_code) {
      try {
        await emit(stdout, { type: 'source_context_refusal', phase: 'RefinementFailed',
          code: error.refinement_code, exported: false, acquisition_retried: false });
        return 2;
      } catch (writeError) { error = writeError; }
    }
    // Only publication can leave a new export behind after a broken pipe.
    const published = result?.type === 'source_context_export';
    try { await emit(stderr, { type: 'source_context_error', code: error.code ?? 'context_operation_failed', status: error.status ?? null,
      message: error.message, repository_mutated: false, acquisition_retried: false,
      ...(error.context_bundle ? { incomplete_or_unconfirmed_bundle: error.context_bundle } : {}),
      ...(published ? { retained_export: result } : {}) }); } catch { /* Preserve the original files and failure. */ }
    return published ? 4 : 2;
  } finally { process.removeListener('SIGTERM', abort); process.removeListener('SIGINT', abort); }
}
// main awaits request closure, bundle custody and bounded output. A blocked
// inherited descriptor can otherwise outlive the output deadline.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)));
