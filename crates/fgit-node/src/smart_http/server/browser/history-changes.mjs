// Compare two commits reachable through the same pinned ref. Only changed
// directory pairs are expanded. Blobs, symlinks and gitlinks are leaves.
import { oid, fail } from './pulls-core.mjs';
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
