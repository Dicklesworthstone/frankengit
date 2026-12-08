// Native-shaped HTTP doubles; not a live node or a second ancestry authorizer.
// Native object hashes are independently computed with Node's crypto library.
import { createHash, webcrypto } from 'node:crypto';
export const crypto = webcrypto, token = 'c'.repeat(64), href = 'https://forge.example/team/repo.git/ui/history/';
export const bytes = text => new TextEncoder().encode(text);
export const hex = value => Buffer.from(value).toString('hex');
export const hash = (kind, value, algorithm = 'sha1') => createHash(algorithm).update(`${kind} ${value.length}\0`).update(value).digest('hex');
export const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
export function commit(tree, parents, message, algorithm) {
  const body = Buffer.concat([bytes(`tree ${tree}\n${parents.map(p => `parent ${p}\n`).join('')}author Untrusted <u@example.invalid> 1 +0000\ncommitter Untrusted <u@example.invalid> 1 +0000\n\n`), bytes(message)]);
  return { object_id: hash('commit', body, algorithm), tree, parents, body_hex: hex(body) };
}
export function fixture(algorithm = 'sha1', path = '66696c65') {
  const old = bytes('one\r\ntwo'), current = bytes('ONE\r\ntwo'), oldBlob = hash('blob', old, algorithm), blob = hash('blob', current, algorithm);
  const treeOf = id => hash('tree', Buffer.concat([bytes('100644 '), Buffer.from(path, 'hex'), Buffer.from([0]), Buffer.from(id, 'hex')]), algorithm);
  const base = commit(treeOf(oldBlob), [], 'root\n', algorithm), tip = commit(treeOf(blob), [base.object_id], 'change\n', algorithm);
  const records = [tip, base], head = `alg:1:${'b'.repeat(64)}`, ref = 'refs/heads/main';
  const scope = { tenant: '1'.repeat(32), repository: '2'.repeat(32), incarnation: '3'.repeat(32), format: algorithm };
  const common = { schema_version: 1, tenant_id: scope.tenant, repository_id: scope.repository, repository_incarnation: scope.incarnation,
    object_format: algorithm, source_head: 'authority-head', snapshot_token: head, ref_hex: hex(bytes(ref)), source_commit: tip.object_id,
    read_only: true, transaction_created: false, published: false };
  const calls = [], config = { mutate: null, respond: null, pathMatches: null };
  function log(form) {
    if (form.get('first_parent') === 'true') {
      const after = Number(form.get('cursor')?.split('/').at(-1) ?? 0), limit = Number(form.get('limit') ?? 20);
      if (form.has('message_contains_hex')) {
        const needleHex = form.get('message_contains_hex'), needle = Buffer.from(needleHex, 'hex');
        const scan = Number(form.get('scan_limit') ?? 256), matches = [];
        let end = after;
        while (end < records.length && end < 4096 && end - after < scan && matches.length < limit) {
          const row = records[end++], body = Buffer.from(row.body_hex, 'hex');
          if (body.subarray(body.indexOf('\n\n') + 2).includes(needle)) matches.push(row);
        }
        const root = end === records.length, visited = records.slice(0, end);
        const reason = root ? 'root_reached' : end === 4096 ? 'commit_limit' : matches.length === limit ? 'match_limit' : 'scan_limit';
        const digest = createHash('sha256').update(needle).digest('hex');
        return { ...common, type: 'source_first_parent_message_log', profile: 'first-parent-message-prefix-v1',
          scope: 'first_parent_matching_message', ordering: 'stored-first-parent-v1', message_selection: 'byte-exact-contains-v1',
          message_contains_hex: needleHex, author_identity_verified: false, page_complete: true, after, limit, scan_limit: scan,
          root_reached: root, stop_reason: reason, scanned_commits: end - after, visited_commits: end,
          visited_parent_edges: visited.reduce((n, row) => n + row.parents.length, 0),
          metadata_bytes: visited.reduce((n, row) => n + row.body_hex.length / 2, 0),
          next_cursor: root || end === 4096 ? null : `fgfpm1/${digest}/fgfp1/${head}/${common.ref_hex}/${algorithm}/${common.source_commit}/${end}`,
          commits: matches };
      }
      if (form.has('path_hex')) {
        const selectedPath = form.get('path_hex'), matches = []; let end = after;
        while (end < records.length && matches.length < limit) {
          const row = records[end], parent = records[end + 1];
          if (selectedPath === path && (config.pathMatches === null ? !parent || row.tree !== parent.tree : config.pathMatches.has(row.object_id))) matches.push(row);
          end++;
        }
        const root = end === records.length, visited = records.slice(0, end + Number(!root));
        const trees = new Set(visited.map(row => row.tree)).size;
        return { ...common, type: 'source_first_parent_path_log', profile: 'first-parent-path-prefix-v1', ordering: 'stored-first-parent-v1',
          path_hex: selectedPath, path_selection: 'changed-against-first-parent-v1', history_simplified: false, renames_followed: false,
          author_identity_verified: false, page_complete: true, after, limit, root_reached: root, scanned_commits: end - after,
          visited_commits: visited.length, visited_parent_edges: visited.reduce((count, row) => count + row.parents.length, 0),
          metadata_bytes: visited.reduce((count, row) => count + row.body_hex.length / 2, 0), tree_entries: trees, cached_bytes: trees * 64,
          next_cursor: root ? null : `fgfpp1/${head}/${common.ref_hex}/${algorithm}/${common.source_commit}/${selectedPath}/${end}`, commits: matches };
      }
      const end = Math.min(after + limit, records.length), visited = records.slice(0, end), root = end === records.length;
      return { ...common, type: 'source_first_parent_log', profile: 'first-parent-prefix-v1', ordering: 'stored-first-parent-v1',
        author_identity_verified: false, page_complete: true, after, limit, root_reached: root, visited_commits: end,
        visited_parent_edges: visited.reduce((count, row) => count + row.parents.length, 0),
        metadata_bytes: visited.reduce((count, row) => count + row.body_hex.length / 2, 0),
        next_cursor: root ? null : `fgfp1/${head}/${hex(bytes(ref))}/${algorithm}/${tip.object_id}/${end}`,
        commits: records.slice(after, end) };
    }
    const selected = form.has('path_hex'), queryPath = form.get('path_hex'), needle = form.get('message_contains_hex');
    let all = selected && queryPath !== path ? [] : records;
    if (needle !== null) all = all.filter(row => {
      const body = Buffer.from(row.body_hex, 'hex'), split = body.indexOf(Buffer.from('\n\n'));
      return split >= 0 && body.subarray(split + 2).indexOf(Buffer.from(needle, 'hex')) >= 0;
    });
    const after = Number(form.get('after') ?? 0), limit = Number(form.get('limit') ?? 20), end = Math.min(after + limit, all.length);
    return { ...common, type: selected ? 'source_path_log' : 'source_log', author_identity_verified: false,
      ...(selected ? { path_hex: queryPath, path_selection: 'changed-against-any-parent-v1', total_commits_scope: 'matching-path', history_simplified: false, renames_followed: false } : {}),
      ...(needle === null ? {} : { message_contains_hex: needle, message_selection: 'byte-exact-contains-v1', total_commits_scope: 'matching-message', history_simplified: false }),
      ordering: 'child-before-parent-native-id-v1', page_complete: true, after, limit, total_commits: all.length,
      next_after: end < all.length ? end : null, commits: all.slice(after, end) };
  }
  function blame(form) {
    const first = Number(form.get('line_start') ?? 0), end = Number(form.get('line_end') ?? 2), spans = [0, 5, 8];
    const lines = [
      { line: 0, byte_start: 0, byte_end: 5, origin_commit: tip.object_id, origin_blob: blob, origin_line: 0, origin_byte_start: 0, origin_byte_end: 5 },
      { line: 1, byte_start: 5, byte_end: 8, origin_commit: base.object_id, origin_blob: oldBlob, origin_line: 1, origin_byte_start: 5, origin_byte_end: 8 },
    ].slice(first, end);
    const ids = new Set(lines.map(line => line.origin_commit));
    return { ...common, type: 'source_blame', author_identity_verified: false, profile: 'exact-lines-all-parents-v1', traversal: 'line-frontier-v1', scope: 'same_path',
      range_complete: true, line_origin: 0, tree: tip.tree, blob, path_hex: path, total_lines: 2, first_line: first, end_line: end,
      content_byte_start: spans[first], content_hex: hex(current.subarray(spans[first], spans[end])), graph_commits: 2,
      comparisons: 1, max_diff_work: 1000000, algorithms: ['Myers'],
      origins: records.filter(row => ids.has(row.object_id)).sort((a, b) => a.object_id < b.object_id ? -1 : 1), lines };
  }
  function historical(form, kind) {
    const at = form.get('at_commit'), isBase = at === base.object_id, body = isBase ? old : current, commit = isBase ? base : tip;
    const source = { ...common, source_commit: at, source_rcr: 'rcr-selected', root_tree: commit.tree, path_hex: form.get('path_hex') };
    if (kind === 'tree') Object.assign(source, { type: 'source_tree', object_id: commit.tree, after_hex: form.get('after_hex'), limit: Number(form.get('limit')),
      next_after_hex: null, entries: form.has('after_hex') ? [] : [{ name_hex: path, object_id: isBase ? oldBlob : blob, kind: 'file' }] });
    else {
      const offset = Number(form.get('offset')), limit = Number(form.get('limit')), content = body.subarray(offset, offset + limit), end = offset + content.length;
      Object.assign(source, { type: 'source_blob', object_id: isBase ? oldBlob : blob, kind: 'file', total_bytes: body.length,
        offset, returned_bytes: content.length, next_offset: end < body.length ? end : null, content_hex: hex(content), symlink_followed: false });
    }
    return { type: 'historical_source', schema_version: 1, selection: 'visible-ref-ancestor-v1', source_ref_tip: tip.object_id, at_commit: at,
      read_only: true, transaction_created: false, published: false, source };
  }
  const fetchImpl = async (url, options) => {
    const endpoint = new URL(url).pathname.split('/api/v1/source/')[1], form = new URLSearchParams(options.body);
    const call = { endpoint, url: String(url), form, options }; calls.push(call);
    if (config.respond) return config.respond(call);
    let value;
    if (endpoint === 'log') value = log(form);
    else if (endpoint === 'blame') value = blame(form);
    else if (['historical-tree', 'historical-blob'].includes(endpoint)) value = historical(form, endpoint.slice(11));
    else throw new Error(`Unexpected fixture endpoint ${endpoint}`);
    value = structuredClone(value); await config.mutate?.(value, call); return json(value);
  };
  return { algorithm, path, old, current, oldBlob, blob, base, tip, records, head, ref, scope, common, calls, config, log, blame, historical, fetchImpl };
}
export function deferred() { let resolve; const promise = new Promise(done => { resolve = done; }); return { resolve, promise }; }
