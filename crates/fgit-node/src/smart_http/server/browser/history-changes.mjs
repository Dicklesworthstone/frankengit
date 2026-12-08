// Compare two commits reachable through the same pinned ref. Only changed
// directory pairs are expanded. Blobs, symlinks and gitlinks are leaves.
import { buildPatch, EDIT_LIMITS, exactText, MULTI_HUNK_PATCH_PROFILE } from './source-patch.mjs';
import { unhex, oid, fail } from './pulls-core.mjs';
import { bytePath } from './history-data.mjs';
import { PATH_PROOF_LIMITS, verifyDirectory } from './source-tree.mjs';

const PAGE = 100, MAX_CHANGES = 512, MAX_PATH_BYTES = 2 * 1024 * 1024;

export async function commitChangeReport(selection, commit, parentId, parentTree, read, crypto, check) {
  const algorithm = selection.object_format, changes = [];
  let pages = 0, visited = 0, treeBytes = 0, pathBytes = 0;

  async function page(id, path, after) {
    check();
    if (++pages > PATH_PROOF_LIMITS.maxPages) fail('Commit comparison exceeded its directory page budget.');
    const result = await read({ kind: 'tree', commit: id, path_hex: path, after, limit: PAGE });
    check();
    return result.source;
  }
  async function directory(id, root, path, tree, first) {
    if (!tree) return new Map();
    const rows = [];
    let current = first ?? await page(id, path, null);
    for (;;) {
      if (oid(current.root_tree, algorithm) !== root || oid(current.object_id, algorithm) !== tree) fail('Historical directory changed during commit comparison.');
      for (const row of current.entries) {
        treeBytes += row.name_hex.length / 2 + 8 + tree.length / 2;
        if (++visited > PATH_PROOF_LIMITS.maxEntries || treeBytes > PATH_PROOF_LIMITS.maxBytes) fail('Commit comparison exceeded its tree entry or byte budget.');
        rows.push(row);
      }
      if (current.next_after_hex === null) break;
      current = await page(id, path, current.next_after_hex);
    }
    await verifyDirectory(rows, algorithm, tree, crypto, check);
    return new Map(rows.map(row => [row.name_hex, { kind: row.kind, object_id: oid(row.object_id, algorithm) }]));
  }

  const afterPage = await page(commit.id, null, null);
  if (oid(afterPage.root_tree, algorithm) !== commit.tree) fail('Historical root differs from the checked commit header.');
  const beforePage = parentId === null ? null : await page(parentId, null, null);
  const beforeRoot = beforePage ? oid(beforePage.root_tree, algorithm) : null;
  if (parentTree !== null && parentTree !== beforeRoot) fail('Historical root differs from the checked parent header.');

  async function walk(path, before, after, firstBefore = null, firstAfter = null) {
    if (before === after) return;
    const left = await directory(parentId, beforeRoot, path, before, firstBefore);
    const right = await directory(commit.id, commit.tree, path, after, firstAfter);
    for (const name of new Set([...left.keys(), ...right.keys()])) {
      check();
      const a = left.get(name) ?? null, b = right.get(name) ?? null;
      if (a && b && a.object_id === b.object_id && a.kind === b.kind) continue;
      const child = bytePath(path === null ? name : path + '2f' + name);
      if (a?.kind !== 'directory' || b?.kind !== 'directory') {
        pathBytes += child.length / 2;
        if (changes.length >= MAX_CHANGES || pathBytes > MAX_PATH_BYTES) fail('Commit comparison exceeded its changed-path budget.');
        changes.push({ path_hex: child, before: a, after: b });
      }
      if (a?.kind === 'directory' || b?.kind === 'directory') {
        await walk(child, a?.kind === 'directory' ? a.object_id : null, b?.kind === 'directory' ? b.object_id : null);
      }
    }
  }
  await walk(null, beforeRoot, commit.tree, beforePage, afterPage);
  changes.sort((a, b) => a.path_hex < b.path_hex ? -1 : a.path_hex > b.path_hex ? 1 : 0);
  return { type: 'browser_commit_changed_paths', schema_version: 1, read_only: true, selection,
    commit: commit.id, parent: parentId, root_tree: commit.tree, parent_tree: beforeRoot,
    parent_header_checked: parentTree !== null, complete: true, changes };
}

const REGULAR_MODES = new Map([['file', 0o100644], ['executable', 0o100755]]);
export function supportsCommitPatch(row) {
  return [row.before, row.after].every(side => side === null || REGULAR_MODES.has(side.kind));
}

export async function createCommitPatch(report, row, read, crypto, signal, check) {
  if (!supportsCommitPatch(row)) fail('Unified diff requires regular or executable files on each present side.');
  const algorithm = report.selection.object_format;
  async function file(entry, commit, root) {
    if (entry === null) return null;
    const { source } = await read({ kind: 'blob', commit, path_hex: row.path_hex, offset: 0, limit: EDIT_LIMITS.fileBytes });
    check();
    if (oid(source.root_tree, algorithm) !== root || source.kind !== entry.kind || oid(source.object_id, algorithm) !== entry.object_id) {
      fail('Historical blob differs from the checked changed-path entry.');
    }
    if (source.next_offset !== null || source.returned_bytes !== source.total_bytes) fail('Unified diff requires complete files of at most 1 MiB per side.');
    const bytes = unhex(source.content_hex, EDIT_LIMITS.fileBytes);
    exactText(bytes);
    return { mode: REGULAR_MODES.get(entry.kind), bytes };
  }
  const before = await file(row.before, report.parent, report.parent_tree);
  const after = await file(row.after, report.commit, report.root_tree);
  const patch = await buildPatch([{ path_hex: row.path_hex, before, after }], algorithm, { crypto, signal, patchProfile: MULTI_HUNK_PATCH_PROFILE });
  check();
  const [identity] = patch.paths;
  if (identity.path_hex !== row.path_hex || identity.old_blob !== (row.before?.object_id ?? null) || identity.new_blob !== (row.after?.object_id ?? null) ||
      identity.old_mode !== (before?.mode ?? null) || identity.new_mode !== (after?.mode ?? null)) fail('Patch identities differ from the checked change.');
  const raw = { type: 'browser_historical_file_patch', schema_version: 1, profile: MULTI_HUNK_PATCH_PROFILE, read_only: true,
    selection: report.selection, commit: report.commit, parent: report.parent, root_tree: report.root_tree, parent_tree: report.parent_tree,
    parent_header_checked: report.parent_header_checked, ...identity, patch_bytes: patch.bytes.length };
  return { raw, bytes: patch.bytes };
}
