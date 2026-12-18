#!/usr/bin/env bun
/**
 * Generates the static pages of one repository directly from a FrankenGit forge (`fg serve-http`)
 * and uploads them to Workers KV, where worker.js serves them under /forge/<slug>/.
 *
 *   bun src/viewer/generate.ts --config <repo.json> [--local <dir>] [--no-mirror-fallback]
 *
 * The config (kept outside the repository; it names a credential file) is:
 *   { "slug", "owner", "name", "description", "upstream"?, "forge": "http://127.0.0.1:8092/<id>.git",
 *     "tokenFile": "<read-only token file>", "state": "<state dir>",
 *     "namespaceId": "<KV namespace>", "repositoryId"?, "cloneUrl"?, "liveUi"? }
 *
 * The credential is used only to verify current public visibility, before any output and before
 * each publication batch. Source reads are anonymous so a privacy change cannot be bypassed by
 * the generator's credential. The native Forge Source API is required; missing endpoints never
 * fall back to a Git mirror. File and commit pages are reused when their rendering inputs
 * still match. Nothing is deleted: a page whose source disappeared is reported, not
 * removed.
 */
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import {
  advertisedRefs,
  type Commit,
  commitDiffs,
  commitRange,
  type Forge,
  forgeLastChanges,
  ForgePageError,
  issues as forgeIssues,
  pullDiff,
  pulls as forgePulls,
  readBlobs,
  refStartsWith,
  resolveForgeRefs,
  type SourceRef,
  type TreeEntry,
  verifyTree,
  wholeTree,
} from "./forge";
import { chromeKey, filesKey, idsKey, navigationSource, pageKey, rawKey, repositoryScope } from "./keys";
import { hasBytePath, pathHex, pathLabel, pathPage } from "./paths";
import {
  blob,
  COMMITS_PER_PAGE,
  commitList,
  commitPage,
  type Fragment,
  home,
  ISSUES_PER_PAGE,
  issuePage,
  isBinary,
  type ListItem,
  MAX_INLINE_TEXT,
  pageSources,
  provenance,
  pullCommentCount,
  pullImport,
  pullPage,
  recordList,
  refList,
  type Repo,
  tree as treePage,
} from "./pages";
import type { Chrome } from "./shell";
import { generationRepository, publicPageStore } from "./publication";
import { pageMetadata } from "./store";
import { PublicRepositoryPermitError, requirePublicRepository } from "../visibility";

/** Re-render cached sources whose page metadata could exceed KV limits or split a surrogate pair. */
const RENDER_VERSION = 8;
/** Blobs up to this size get a raw copy (KV values may be 25 MiB). */
const RAW_MAX = 10 * 1024 * 1024;

interface Config {
  slug: string;
  owner: string;
  name: string;
  description: string;
  upstream?: string;
  forge: string;
  /** Required for an alias route that does not end in /<repository id>.git. */
  repositoryId?: string;
  tokenFile: string;
  /** Legacy optional field ignored by the native Forge Source API generator. */
  mirror?: string;
  state: string;
  namespaceId: string;
  cloneUrl?: string;
  liveUi?: string;
  /**
   * The principal that ran a GitHub import into this forge. Only records it wrote may carry the
   * import's attribution block (author login, dates, source URL); in any other record the block is
   * ordinary text. Without it, no record's block is believed.
   */
  importer?: string;
}

const args = process.argv.slice(2);
const flag = (name: string) => {
  const i = args.indexOf(name);
  if (i < 0) return undefined;
  const value = args[i + 1];
  if (!value || value.startsWith("--")) {
    console.error(`missing value for ${name}`);
    console.error("usage: bun src/viewer/generate.ts --config <repo.json> [--local <dir>] [--no-mirror-fallback]");
    process.exit(2);
  }
  return value;
};
const configPath = flag("--config");
if (!configPath) {
  console.error("usage: bun src/viewer/generate.ts --config <repo.json> [--local <dir>] [--no-mirror-fallback]");
  process.exit(2);
}
const cfg: Config = JSON.parse(readFileSync(configPath, "utf8"));
const local = flag("--local");
const started = Date.now();
const step = (what: string) => console.log(`[${((Date.now() - started) / 1000).toFixed(1).padStart(6)}s] ${what}`);

function readVisibilityToken(tokenFile: string): string {
  try {
    const info = statSync(tokenFile);
    if (!info.isFile() || info.size > 8192) return "";
    return readFileSync(tokenFile, "utf8").trim();
  } catch {
    return "";
  }
}

try {
const requestCounts = new Map<string, number>();
let totalRequests = 0;
let quotaRetries = 0;
let transportResets = 0;
const repository = generationRepository(cfg.forge, cfg.repositoryId);
const scope = repositoryScope(cfg.slug, repository.repositoryId);
const forge: Forge = {
  url: repository.origin + repository.route,
  token: "",
  onRequest(path, outcome, retried) {
    totalRequests++;
    const bucket = path.replace(/^\/api\/v1\/(issues|pulls)\/\d+(\/comments|\/diff)?$/, "/api/v1/$1/:n$2");
    requestCounts.set(bucket, (requestCounts.get(bucket) ?? 0) + 1);
    if (outcome === "reset") transportResets++;
    else if (retried) quotaRetries++;
  },
};
const store = await publicPageStore(
  repository,
  () => readVisibilityToken(cfg.tokenFile),
  cfg.state,
  local ? { kind: "dir", dir: resolve(local) } : { kind: "kv", namespaceId: cfg.namespaceId, cwd: resolve(import.meta.dir, "../..") },
  RENDER_VERSION,
);
store.beginPages(scope);
const generatedAt = new Date().toISOString();
const base = `/forge/${cfg.slug}`;

async function putPage(page: string, f: Fragment, source?: string) {
  const metadata = pageMetadata(f.title, f.tab, f.description);
  await store.put({ key: await pageKey(scope, page), value: Bun.gzipSync(f.html, { level: 9 }), metadata, source });
}

/* ---------------------------------------------------------------- read everything */

step(`reading the ref advertisement from ${cfg.forge.replace(/\/[0-9a-f]{32}\.git$/, "/<repository>.git")}`);
const ad = await advertisedRefs(forge);
const { format } = ad;
// An unborn HEAD has no tree. Never substitute a different advertised branch,
// and never retry a failed tree read as an empty repository.
const advertisedDefault = ad.head ?? (ad.refs.has("HEAD") ? "refs/heads/main" : undefined);
const advertisedTip = advertisedDefault && ad.refs.get(advertisedDefault);
const treeData = advertisedDefault && advertisedTip
  ? await wholeTree(forge, { ref: advertisedDefault, format, expectedRefTip: advertisedTip, pathMode: "lossless" })
  : undefined;

let entries: TreeEntry[];
let chrome: Chrome;
{
  const { refs, selection, defaultRef } = await resolveForgeRefs(forge, ad, treeData?.selection, repository.repositoryId);
  const snapshotHead = selection.snapshot_token;
  const branch = defaultRef.slice("refs/heads/".length);
  const tipRef = refs.find(r => r.name === defaultRef);
  if (!!treeData !== !!tipRef) throw new ForgePageError("mismatched default ref");
  step(`${refs.length} refs (${format}); ${branch} ${tipRef ? "at " + tipRef.commit : "has no commits"}`);
  const commits = new Map<string, Commit>();
  const commitAnchor = new Map<string, { ref: SourceRef; tip: string }>();
  const order: string[] = [];
  let last = new Map<string, string>();

  entries = treeData?.entries ?? [];
  const byPath = new Map(entries.map((e) => [e.path, e]));
  if (byPath.size !== entries.length) throw new ForgePageError("duplicate tree path");
  const children = new Map<string, TreeEntry[]>([["", []]]);
  for (const e of entries) if (e.type === "tree") children.set(e.path, []);
  for (const e of entries) {
    const slash = e.path.lastIndexOf("/");
    const siblings = children.get(slash < 0 ? "" : e.path.slice(0, slash));
    if (!siblings) throw new ForgePageError("missing tree parent");
    siblings.push(e);
  }
  const kindRank = (e: TreeEntry) => (e.type === "tree" ? 0 : e.type === "commit" ? 1 : 2);
  // Stable grouping preserves native component byte order within each kind.
  for (const list of children.values()) list.sort((a, b) => kindRank(a) - kindRank(b));

  if (treeData && tipRef) {
    step(`${entries.length} tree entries at the tip (snapshot ${snapshotHead.slice(0, 20)}…)`);
    const defaultRange = await commitRange(forge, {
      ref: defaultRef,
      selection,
      format,
      expectedHead: snapshotHead,
      expectedRefTip: tipRef.commit,
    });
    const root = defaultRange.commits[0]?.tree;
    if (!root || treeData.rootTree !== root) throw new ForgePageError("mismatched tip tree");
    verifyTree(format, root, byPath, children);
    for (const c of defaultRange.commits) {
      commits.set(c.oid, c);
      commitAnchor.set(c.oid, { ref: defaultRef, tip: tipRef.commit });
      order.push(c.oid);
    }
    last = await forgeLastChanges(forge, {
      ref: defaultRef,
      format,
      expectedHead: snapshotHead,
      expectedRefTip: tipRef.commit,
      maxCommits: 128,
      maxTreeEntries: 500_000,
      limit: 5000,
      firstParents: order,
      selection,
      stopWhenResolved: byPath,
      onProgress: ({ windows, commitsScanned, resolved, remainingTipPaths, windowCommits }) => {
        if (windows % 25 === 0) {
          step(
            `last-changes: ${windows} windows, ${commitsScanned} commits scanned, ${resolved} paths resolved (${remainingTipPaths ?? 0} tip paths remaining, window=${windowCommits})`,
          );
        }
      },
    });
    if (!last.has("")) last.set("", tipRef.commit);
    step(`last change found for ${last.size} paths`);
  }
  async function extendHistory(ref: SourceRef, tip: string, startCommit?: string) {
    const range = await commitRange(forge, {
      ref,
      selection,
      format,
      expectedHead: snapshotHead,
      expectedRefTip: tip,
      startCommit,
      stopWhenKnown: commits,
    });
    for (const c of range.commits) {
      commits.set(c.oid, c);
      commitAnchor.set(c.oid, { ref, tip });
    }
  }
  for (const r of refs) {
    if (r.annotated || commits.has(r.commit)) continue;
    await extendHistory(r.name, r.commit);
  }
  // Map iteration visits appended commits too, so nested merges need no recursion.
  // Each first-parent walk already covered parent zero. Follow the other edges in
  // Git order using the same visible ref and tip that supplied the merge.
  for (const c of commits.values()) {
    for (let i = 1; i < c.parents.length; i++) {
      const parent = c.parents[i]!;
      if (commits.has(parent)) continue;
      const anchor = commitAnchor.get(c.oid)!;
      await extendHistory(anchor.ref, anchor.tip, parent);
    }
  }
  step(`${commits.size} commits fetched from advertised refs; ${order.length} first-parent commits on ${branch}`);

  const [issueData, pullData] = await Promise.all([
    forgeIssues(forge, snapshotHead, selection),
    forgePulls(forge, snapshotHead, selection),
  ]);
  step(`${issueData.issues.length} issues, ${pullData.pulls.length} pull requests`);

  const numbers = new Map<number, "issues" | "pulls">();
  for (const h of issueData.issues) numbers.set(h.issue.number, "issues");
  // Each listing is strictly increasing, but the two namespaces can overlap.
  // A bare #number has no unique destination in that case.
  for (const { pull } of pullData.pulls) {
    if (numbers.has(pull.number)) numbers.delete(pull.number);
    else numbers.set(pull.number, "pulls");
  }

  const raw = new Set(entries.filter((e) => e.type === "blob" && e.size >= 0 && e.size <= RAW_MAX).map((e) => e.oid));
  const branches = refs.filter((r) => refStartsWith(r.name, "refs/heads/")).length;
  const tags = refs.filter((r) => refStartsWith(r.name, "refs/tags/")).length;

  const repo: Repo = {
    slug: cfg.slug,
    base,
    owner: cfg.owner,
    name: cfg.name,
    description: cfg.description,
    upstream: cfg.upstream,
    branch,
    tip: tipRef ? commits.get(tipRef.commit)! : null,
    entries: byPath,
    children,
    last,
    commits,
    ids: [...commits.keys()].sort(),
    importer: cfg.importer,
    numbers,
    raw,
    counts: { commits: order.length, branches, tags },
  };

  const sources = pageSources(repo);
  const issueCounts = { open: issueData.issues.filter((h) => h.issue.state === "open").length, closed: 0 };
  issueCounts.closed = issueData.issues.length - issueCounts.open;
  const pullCounts = { open: pullData.pulls.filter((h) => h.pull.state === "open").length, closed: 0 };
  pullCounts.closed = pullData.pulls.length - pullCounts.open;

  chrome = {
    repository,
    slug: cfg.slug,
    owner: cfg.owner,
    name: cfg.name,
    description: cfg.description,
    upstream: cfg.upstream,
    branch,
    tip: tipRef?.commit ?? null,
    objectFormat: format,
    counts: {
      commits: order.length,
      branches,
      tags,
      issuesOpen: issueCounts.open,
      issuesClosed: issueCounts.closed,
      pullsOpen: pullCounts.open,
      pullsClosed: pullCounts.closed,
      files: entries.filter((e) => e.type === "blob").length,
    },
    generatedAt,
    snapshot: snapshotHead,
    cloneUrl: cfg.cloneUrl,
    liveUi: cfg.liveUi,
  };

  /* ---------------------------------------------------------------- files */

  const decodeText = (bytes: Uint8Array) => new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  const prefetchedBlobs = new Map<string, Uint8Array | null>();

  const readmeFor = (dir: string) => {
    const kids = (children.get(dir) ?? []).filter(
      (e) =>
        e.type === "blob" &&
        e.size >= 0 &&
        e.size <= MAX_INLINE_TEXT &&
        /^readme(\.(md|markdown|mdown|txt|rst))?$/i.test(e.path.slice(dir ? dir.length + 1 : 0)),
    );
    return kids.find((e) => /\.(md|markdown|mdown)$/i.test(e.path)) ?? kids[0];
  };

  {
    const rootReadme = readmeFor("");
    const dirReadmes: { dir: TreeEntry; readme: TreeEntry | undefined }[] = [];
    const uniqueReadmeEntries = new Map<string, TreeEntry>();
    if (rootReadme) uniqueReadmeEntries.set(rootReadme.path, rootReadme);
    for (const e of entries) {
      if (e.type !== "tree") continue;
      const r = readmeFor(e.path);
      dirReadmes.push({ dir: e, readme: r });
      if (r) uniqueReadmeEntries.set(r.path, r);
    }

    if (tipRef && uniqueReadmeEntries.size > 0) {
      const fetched = await readBlobs(forge, {
        ref: defaultRef,
        selection,
        paths: [...uniqueReadmeEntries.keys()],
        expectedEntries: byPath,
        format,
        expectedHead: snapshotHead,
        expectedCommit: tipRef.commit,
        maxTotalBytes: 6 * 1024 * 1024,
        maxBlobBytes: RAW_MAX,
      });
      for (const [p, bytes] of fetched) prefetchedBlobs.set(p, bytes);
    }

    const readmePayload = (r: TreeEntry | undefined) => {
      if (!r) return undefined;
      const bytes = prefetchedBlobs.get(r.path);
      return bytes ? { entry: r, text: decodeText(bytes) } : undefined;
    };

    await putPage("", home(repo, { readme: readmePayload(rootReadme), issues: issueCounts, pulls: pullCounts, generatedAt }));
    for (const { dir, readme } of dirReadmes) {
      await putPage(pathPage("tree", dir.path), treePage(repo, dir.path, readmePayload(readme)));
    }
    step(`home and ${dirReadmes.length} directories`);
  }

  if (tipRef) {
    let pages = 0;
    let raws = 0;
    interface PendingBlob {
      entry: TreeEntry;
      source: string;
      needPage: boolean;
      needRaw: boolean;
    }
    const pending: PendingBlob[] = [];
    for (const e of entries) {
      if (e.type !== "blob") continue;
      const source = sources.blob(e);
      const key = await pageKey(scope, pathPage("blob", e.path));
      const needPage = !store.current(key, source);
      const needRaw = raw.has(e.oid) && !store.current(rawKey(scope, e.oid), "raw");
      if (!needPage && !needRaw) continue;
      // Blobs exceeding both RAW_MAX (10 MiB) and MAX_INLINE_TEXT (1.5 MiB) never publish a raw
      // copy or inline text and may exceed source/blob's per-object read ceiling.
      const skipBlobFetch = !needRaw && e.size > RAW_MAX && e.size > MAX_INLINE_TEXT;
      if (skipBlobFetch) {
        if (needPage) {
          await putPage(pathPage("blob", e.path), blob(repo, e, null), source);
          pages++;
        }
        continue;
      }
      pending.push({ entry: e, source, needPage, needRaw });
    }

    const writeBlobItem = async (item: PendingBlob, data: Uint8Array | null) => {
      if (item.needRaw && data !== null) {
        await store.put({ key: rawKey(scope, item.entry.oid), value: data, metadata: { b: isBinary(data) ? 1 : 0 }, source: "raw" });
        raws++;
      }
      if (item.needPage) {
        await putPage(pathPage("blob", item.entry.path), blob(repo, item.entry, data), item.source);
        pages++;
        if (pages % 2000 === 0) step(`files: ${pages} pages, ${raws} raw so far`);
      }
    };

    {
      const BATCH_MAX_PATHS = 256;
      const BATCH_TARGET_BYTES = 4 * 1024 * 1024;
      let idx = 0;
      while (idx < pending.length) {
        const batch: PendingBlob[] = [];
        const toFetch: string[] = [];
        let batchBytes = 0;
        while (idx < pending.length && batch.length < BATCH_MAX_PATHS) {
          const item = pending[idx]!;
          const est = Math.max(0, item.entry.size);
          if (toFetch.length > 0 && batchBytes + est > BATCH_TARGET_BYTES) break;
          batch.push(item);
          if (!prefetchedBlobs.has(item.entry.path)) {
            toFetch.push(item.entry.path);
            batchBytes += est;
          }
          idx++;
        }
        const fetched =
          toFetch.length > 0
            ? await readBlobs(forge, {
                ref: defaultRef,
                selection,
                paths: toFetch,
                expectedEntries: byPath,
                format,
                expectedHead: snapshotHead,
                expectedCommit: tipRef.commit,
                maxTotalBytes: 6 * 1024 * 1024,
                maxBlobBytes: RAW_MAX,
              })
            : new Map<string, Uint8Array | null>();
        for (const item of batch) {
          const data = prefetchedBlobs.has(item.entry.path)
            ? prefetchedBlobs.get(item.entry.path)!
            : (fetched.get(item.entry.path) ?? null);
          await writeBlobItem(item, data);
        }
      }
    }
    step(`files: ${pages} pages and ${raws} raw copies rendered (others unchanged)`);
  }

  await store.put({
    key: filesKey(scope),
    value: Bun.gzipSync(JSON.stringify(entries.filter((e) => e.type === "blob").map(({ path }) =>
      hasBytePath(path) ? { label: pathLabel(path), hex: pathHex(path) } : path))),
  });

  /* ---------------------------------------------------------------- history */

  const source = await navigationSource(scope, chrome);

  // Abbreviated commit URLs (/commit/1a2b3c4) resolve through the ids sharing their first two hex
  // digits: 256 small lists rather than one key per commit.
  {
    const buckets = new Map<string, string[]>();
    for (const id of repo.ids) {
      const key = id.slice(0, 2);
      const list = buckets.get(key);
      if (list) list.push(id);
      else buckets.set(key, [id]);
    }
    for (const [prefix, ids] of buckets) await store.put({ key: idsKey(scope, prefix), value: new TextEncoder().encode(JSON.stringify(ids)) });
    step(`${buckets.size} abbreviated-id lists`);
  }

  {
    const pages = Math.max(1, Math.ceil(order.length / COMMITS_PER_PAGE));
    for (let p = 1; p <= pages; p++) {
      const list = order.slice((p - 1) * COMMITS_PER_PAGE, p * COMMITS_PER_PAGE).map((oid) => commits.get(oid)!);
      await putPage(`commits/${p}`, commitList(repo, list, p, pages, source));
    }
    step(`${pages} commit list pages`);
  }

  {
    const todo: string[] = [];
    for (const [oid, commit] of commits) {
      if (!store.current(await pageKey(scope, `commit/${oid}`), sources.commit(commit))) todo.push(oid);
    }
    step(`${todo.length} commit pages to render (${commits.size - todo.length} unchanged)`);
    let n = 0;
    let oversized = 0;
    {
      const COMMIT_BATCH = 128;
      let idx = 0;
      while (idx < todo.length) {
        const firstOid = todo[idx]!;
        const anchor = commitAnchor.get(firstOid);
        if (!anchor) throw new ForgePageError("missing commit ref");
        const group: string[] = [firstOid];
        idx++;
        while (idx < todo.length && group.length < COMMIT_BATCH) {
          const nextOid = todo[idx]!;
          const nextAnchor = commitAnchor.get(nextOid);
          if (nextAnchor?.ref !== anchor.ref || nextAnchor.tip !== anchor.tip) break;
          group.push(nextOid);
          idx++;
        }
        const batch = await commitDiffs(forge, {
          ref: anchor.ref,
          selection,
          commits: group,
          history: commits,
          format,
          expectedHead: snapshotHead,
          expectedRefTip: anchor.tip,
        });
        for (const item of batch) {
          if (item.listedOnly) oversized++;
          const commit = commits.get(item.oid)!;
          await putPage(`commit/${commit.oid}`, commitPage(repo, commit, item.files), sources.commit(commit));
          if (++n % 1000 === 0) step(`commit pages: ${n}/${todo.length}`);
        }
      }
    }
    step(`${n} commit pages rendered${oversized ? `, ${oversized} exceeding bounded diff limits` : ""}`);
  }

  {
    const all = refs;
    await putPage("branches", refList(repo, all, "branches"));
    await putPage("tags", refList(repo, all, "tags"));
  }

  /* ---------------------------------------------------------------- issues and pull requests */

  async function lists(kind: "issues" | "pulls", items: ListItem[], counts: { open: number; closed: number }) {
    for (const state of ["open", "closed"] as const) {
      const subset = items.filter((i) => (state === "open" ? i.state === "open" : i.state !== "open")).sort((a, b) => b.number - a.number);
      const pages = Math.max(1, Math.ceil(subset.length / ISSUES_PER_PAGE));
      for (let p = 1; p <= pages; p++) await putPage(`${kind}/${state}/${p}`, recordList(repo, kind, subset, state, p, counts, source));
    }
  }

  await lists(
    "issues",
    issueData.issues.map((h) => {
      const open = h.events.find((e) => e.action.name === "open");
      return {
        number: h.issue.number,
        title: h.issue.title,
        state: h.issue.state,
        labels: h.issue.labels,
        comments: h.issue.comments,
        principal: open?.actor ?? h.issue.opened_by,
        prov: open ? provenance(repo, open.actor, open.action.body) : provenance(repo, h.issue.opened_by, h.issue.body),
      };
    }),
    issueCounts,
  );
  for (const h of issueData.issues) await putPage(`issues/${h.issue.number}`, issuePage(repo, h));
  step(`${issueData.issues.length} issue pages`);

  await lists(
    "pulls",
    pullData.pulls.map((h) => ({
      number: h.pull.number,
      title: h.pull.data?.title ?? `Merge receipt #${h.pull.number}`,
      mergeOnly: h.pull.merge_only,
      state: h.pull.state,
      labels: h.pull.labels,
      comments: pullCommentCount(repo, h),
      principal: h.pull.opened_by,
      prov: pullImport(repo, h)?.prov,
    })),
    pullCounts,
  );
  for (const h of pullData.pulls) {
    const comparison = h.pull.data ? await pullDiff(forge, h.pull, pullData.selection, commits, h.comments) : undefined;
    await putPage(`pulls/${h.pull.number}`, pullPage(repo, h, comparison));
  }
  step(`${pullData.pulls.length} pull request pages`);
}

// Publish the frame/provenance last, after every content batch and a fresh visibility decision.
chrome.pageIndex = await store.sealPages();
await store.flush();
await requirePublicRepository(repository, readVisibilityToken(cfg.tokenFile), { stage: "final_frame" });
await store.put({ key: chromeKey(cfg.slug), value: new TextEncoder().encode(JSON.stringify(chrome)) });
await store.close();

const pagePrefix = `p:${scope}:`;
const stale = store.keys().filter(k => k.startsWith(pagePrefix) && /^(tree|blob)(-hex)?\//.test(k.slice(pagePrefix.length)));
const live = new Set(await Promise.all(entries.map((e) => pageKey(scope, pathPage(e.type === "tree" ? "tree" : "blob", e.path)))));
const gone = stale.filter((k) => !live.has(k));
const breakdown = [...requestCounts.entries()]
  .sort((a, b) => b[1] - a[1])
  .map(([k, v]) => `${k}=${v}`)
  .join(", ");
step(`forge requests: ${totalRequests} total (${breakdown}; quota_retries=${quotaRetries}, transport_resets=${transportResets})`);
step(`done: ${store.written.length} keys written, ${store.unchanged} unchanged, ${store.skipped} skipped as current${gone.length ? `; ${gone.length} pages are for paths no longer at the tip and were left in place` : ""}`);
} catch (error) {
  if (error instanceof PublicRepositoryPermitError) {
    console.error(error.message);
    process.exit(1);
  }
  throw error;
}
