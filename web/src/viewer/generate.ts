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
 * fall back to a Git mirror. File, commit and discussion pages are reused when their
 * rendering inputs still match. Old payloads remain available to their original frames.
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
  issueInventory,
  MAX_BATCH_BLOBS,
  MAX_BATCH_COMMIT_DIFFS,
  type Milestone,
  milestoneCatalog,
  pullDiff,
  pullInventory,
  readBlobs,
  refStartsWith,
  resolveForgeRefs,
  type SourceRef,
  type TreeEntry,
  verifyTree,
  wholeTree,
} from "./forge";
import {
  chromeKey, directoryPage, discussionPage, filesKey, GENERATOR_FRAME_LAYOUT, idsKey, milestonePage, pageKey, rawKey,
  refPage, repositoryScope,
} from "./keys";
import { hasBytePath, pathHex, pathLabel, pathPage } from "./paths";
import {
  blob,
  COMMITS_PER_PAGE,
  commitList,
  commitPage,
  containingPages,
  directoryPages,
  type Fragment,
  home,
  ISSUES_PER_PAGE,
  issuePages,
  isBinary,
  type ListItem,
  MAX_INLINE_TEXT,
  milestoneList,
  type MilestoneListItem,
  pageSources,
  provenance,
  pullCommentCount,
  pullImport,
  pullPages,
  pullRecords,
  readmeOf,
  type ReadmePreview,
  readmeText,
  recordList,
  refList,
  type Repo,
  THREAD_ROWS,
  tree as treePage,
} from "./pages";
import type { Chrome } from "./shell";
import {
  checkWorkerFrameLayout,
  generationRepository,
  normalizePublicSiteOrigin,
  PublicationCompatibilityError,
  PublicationReadbackError,
  publishedPageReadbackTarget,
  publicPageStore,
  verifyPublishedPageReadback,
} from "./publication";
import { pageMetadata } from "./store";
import { PublicRepositoryPermitError, requirePublicRepository } from "../visibility";

/** Regenerate cached fragments that still contain unbound history links. */
const RENDER_VERSION = 9;
/** Blobs up to this size get a raw copy (KV values may be 25 MiB). */
const RAW_MAX = 10 * 1024 * 1024;
const BATCH_TARGET_BYTES = 4 * 1024 * 1024;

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
  /** Public Worker origin checked before upload (`/_status`) and read back after publication. */
  publicOrigin?: string;
  /**
   * The principal that ran a GitHub import into this forge. Only records it wrote may carry the
   * import's attribution block (author login, dates, source URL); in any other record the block is
   * ordinary text. Without it, no record's block is believed.
   */
  importer?: string;
}

function usage(message: string): never {
  console.error(message);
  console.error("usage: bun src/viewer/generate.ts --config <repo.json> [--local <dir>] [--public-origin <origin>] [--no-mirror-fallback]");
  process.exit(2);
}

// Omitting --local selects a real upload. Never ignore a misspelled preview option.
function parseArgs(args: string[]) {
  let configPath: string | undefined;
  let local: string | undefined;
  let publicOrigin: string | undefined;
  const seen = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const name = args[i]!;
    if (seen.has(name)) usage(`duplicate option ${name}`);
    seen.add(name);
    if (name === "--no-mirror-fallback") continue;
    if (name !== "--config" && name !== "--local" && name !== "--public-origin") usage(`unexpected argument at position ${i + 1}`);
    const value = args[++i];
    if (!value || value.startsWith("--")) usage(`missing value for ${name}`);
    if (name === "--config") configPath = value;
    else if (name === "--local") local = value;
    else publicOrigin = value;
  }
  if (!configPath) usage("missing --config");
  return { configPath, local, publicOrigin };
}

const { configPath, local, publicOrigin: cliPublicOrigin } = parseArgs(process.argv.slice(2));
const cfg: Config = JSON.parse(readFileSync(configPath, "utf8"));
const started = Date.now();
const step = (what: string) => console.log(`[${((Date.now() - started) / 1000).toFixed(1).padStart(6)}s] ${what}`);

function resolvePublicOrigin(): string | undefined {
  const explicit = cliPublicOrigin ?? cfg.publicOrigin;
  if (explicit) return normalizePublicSiteOrigin(explicit);
  if (local) return undefined;
  if (cfg.liveUi) return normalizePublicSiteOrigin(new URL(cfg.liveUi).origin);
  if (cfg.cloneUrl) return normalizePublicSiteOrigin(new URL(cfg.cloneUrl).origin);
  return "https://frankengit.com";
}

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
const verifyOrigin = resolvePublicOrigin();
if (verifyOrigin) {
  const layouts = await checkWorkerFrameLayout(verifyOrigin, GENERATOR_FRAME_LAYOUT);
  step(`verified Worker at ${verifyOrigin} supports frame layout ${GENERATOR_FRAME_LAYOUT} (advertised: ${layouts.join(", ")})`);
}
const forge: Forge = {
  url: repository.origin + repository.route,
  token: "",
  onRequest(path, outcome, retried) {
    totalRequests++;
    const bucket = path.replace(/^\/api\/v1\/(issues|pulls|milestones)\/\d+(\/comments|\/diff)?$/, "/api/v1/$1/:n$2");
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

async function renderIfChanged(page: string, source: string, render: () => Fragment) {
  // Every page must still be selected into this frame, including on a hit.
  if (store.current(await pageKey(scope, page), source)) return false;
  await putPage(page, render(), source);
  return true;
}

// Lists display the import's attribution but never need the imported body.
function listAttribution(prov: ListItem["prov"]) {
  return prov && { login: prov.login, createdAt: prov.createdAt };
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

let chrome: Chrome;
{
  const { refs, selection, defaultRef } = await resolveForgeRefs(forge, ad, treeData?.selection, repository.repositoryId);
  const snapshotHead = selection.snapshot_token;
  const branch = defaultRef.slice("refs/heads/".length);
  const tipRef = refs.find(r => r.name === defaultRef);
  if (!!treeData !== !!tipRef) throw new ForgePageError("mismatched default ref");
  step(`${refs.length} refs (${format}); ${branch} ${tipRef ? "at " + tipRef.oid : "has no commits"}`);
  const commits = new Map<string, Commit>();
  const commitAnchor = new Map<string, { ref: SourceRef; tip: string }>();
  const order: string[] = [];
  let last = new Map<string, string>();

  const entries = treeData?.entries ?? [];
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
      expectedRefTip: tipRef.oid,
    });
    const root = defaultRange.commits[0]?.tree;
    if (!root || treeData.rootTree !== root) throw new ForgePageError("mismatched tip tree");
    verifyTree(format, root, byPath, children);
    for (const c of defaultRange.commits) {
      commits.set(c.oid, c);
      commitAnchor.set(c.oid, { ref: defaultRef, tip: tipRef.oid });
      order.push(c.oid);
    }
    last = await forgeLastChanges(forge, {
      ref: defaultRef,
      format,
      expectedHead: snapshotHead,
      expectedRefTip: tipRef.oid,
      maxCommits: 128,
      maxTreeEntries: 500_000,
      limit: 5000,
      firstParents: defaultRange.commits,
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
    if (!last.has("")) last.set("", tipRef.oid);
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
    // History requires a direct commit. A verified peel is only a display target.
    if (r.tag && (r.tag.depth !== 0 || r.tag.kind !== "commit")) continue;
    if (!commits.has(r.oid)) await extendHistory(r.name, r.oid);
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
    issueInventory(forge, snapshotHead, selection),
    pullInventory(forge, snapshotHead, selection),
  ]);
  step(`${issueData.issues.length} issues, ${pullData.pulls.length} pull requests`);

  const numbers = new Map<number, "issues" | "pulls">();
  // Explicit references name a kind, so retain both destinations for a
  // shared number. A merge-only receipt is not a native PR target.
  const issueTargets = new Set<string>();
  for (const issue of issueData.issues) {
    numbers.set(issue.number, "issues");
    issueTargets.add(`issues/${issue.number}`);
  }
  // Each listing is strictly increasing, but the two namespaces can overlap.
  // A bare #number has no unique destination in that case.
  for (const pull of pullData.pulls) {
    if (!pull.merge_only) issueTargets.add(`pulls/${pull.number}`);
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
    tip: tipRef ? commits.get(tipRef.oid)! : null,
    entries: byPath,
    children,
    containingPages: containingPages(children),
    last,
    commits,
    ids: [...commits.keys()].sort(),
    importer: cfg.importer,
    numbers,
    raw,
    counts: { commits: order.length, branches, tags },
  };

  const sources = pageSources(repo);
  const threadCounts = { issues: { rendered: 0, unchanged: 0 }, pulls: { rendered: 0, unchanged: 0 } };
  const issueCounts = { open: issueData.issues.filter((row) => row.state === "open").length, closed: 0 };
  issueCounts.closed = issueData.issues.length - issueCounts.open;
  const pullCounts = { open: pullData.pulls.filter((row) => row.state === "open").length, closed: 0 };
  pullCounts.closed = pullData.pulls.length - pullCounts.open;

  chrome = {
    repository,
    slug: cfg.slug,
    owner: cfg.owner,
    name: cfg.name,
    description: cfg.description,
    upstream: cfg.upstream,
    branch,
    tip: tipRef?.oid ?? null,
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

  const milestoneCount = await writeIssues();
  step(`${milestoneCount} milestones`);

  /* ---------------------------------------------------------------- files */

  // A directory needs its README even when the file page is already current.
  // Keep only the destinations here. Render them as the verified bytes arrive.
  type Directory = { path: string; source?: string };
  const documents = new Map<string, Directory>();
  const writeDirectory = async (dir: Directory, readme?: ReadmePreview) => {
    if (dir.path === "") {
      await putPage("", home(repo, { readme, issues: issueCounts, milestones: milestoneCount, pulls: pullCounts, generatedAt }));
    } else {
      await putPage(pathPage("tree", dir.path), treePage(repo, dir.path, readme), dir.source);
    }
  };

  for (const path of children.keys()) {
    const readme = readmeOf(repo, path);
    const pages = directoryPages(repo, path);
    const first = path ? pathPage("tree", path) : "";
    // Only the home page itself always needs fresh publication data.
    const source = path !== "" || pages > 1 ? sources.directory(byPath.get(path), readme) : undefined;
    // A reusable first page says nothing about a missing continuation.
    // Select or rebuild every page before deferring the README blob read.
    if (source) {
      for (let n = 2; n <= pages; n++) {
        const key = directoryPage(first, n);
        if (store.current(await pageKey(scope, key), source)) continue;
        await putPage(key, treePage(repo, path, undefined, n), source);
      }
      // Home includes the publication time and live discussion counts.
      if (path && store.current(await pageKey(scope, first), source)) continue;
    }
    if (!readme) {
      await writeDirectory({ path, source });
      continue;
    }
    documents.set(readme.path, { path, source });
  }

  if (tipRef) {
    let pages = 0;
    let raws = 0;
    type Use = { entry: TreeEntry; pageSource?: string; directory?: Directory };
    type PendingBlob = { entry: TreeEntry; needRaw: boolean; uses: Use[] };
    const pending = new Map<string, PendingBlob>();
    const uncheckedRaw = new Set(raw);
    for (const entry of entries) {
      if (entry.type !== "blob") continue;
      const source = sources.blob(entry);
      const page = pathPage("blob", entry.path);
      const needPage = !store.current(await pageKey(scope, page), source);
      // No payload is published above both limits. These objects can also
      // exceed the native source reader's per-object ceiling.
      if (entry.size > RAW_MAX && entry.size > MAX_INLINE_TEXT) {
        if (needPage) {
          await putPage(page, blob(repo, entry, null), source);
          pages++;
        }
        continue;
      }
      const needRaw = uncheckedRaw.delete(entry.oid) && !store.current(rawKey(scope, entry.oid), "raw");
      const directory = documents.get(entry.path);
      if (!needPage && !needRaw && !directory) continue;

      // verifyTree checked all paths, modes, IDs and size agreement. Use one
      // visible path from this tip for the read, retaining each rendering context.
      let item = pending.get(entry.oid);
      if (!item) {
        item = { entry, needRaw, uses: [] };
        pending.set(entry.oid, item);
      }
      if (needPage || directory) item.uses.push({ entry, pageSource: needPage ? source : undefined, directory });
    }

    const writeBatch = async (batch: PendingBlob[]) => {
      const fetched = await readBlobs(forge, {
        ref: defaultRef,
        selection,
        paths: batch.map(item => item.entry.path),
        expectedEntries: byPath,
        format,
        expectedHead: snapshotHead,
        expectedCommit: tipRef.oid,
        maxTotalBytes: BATCH_TARGET_BYTES,
        maxBlobBytes: RAW_MAX,
      });
      for (const item of batch) {
        const data = fetched.get(item.entry.path);
        if (!data) throw new ForgePageError("missing selected blob");
        if (item.needRaw) {
          await store.put({ key: rawKey(scope, item.entry.oid), value: data, metadata: { b: isBinary(data) ? 1 : 0 }, source: "raw" });
          raws++;
        }
        let text: string | null | undefined;
        for (const { entry, pageSource, directory } of item.uses) {
          if (directory) {
            if (text === undefined) text = readmeText(data);
            await writeDirectory(directory, { entry, text });
          }
          if (pageSource) {
            await putPage(pathPage("blob", entry.path), blob(repo, entry, data), pageSource);
            pages++;
            if (pages % 2000 === 0) step(`files: ${pages} pages, ${raws} raw so far`);
          }
        }
      }
    };

    // Bound decoded source data across all files, including directory READMEs.
    // A single larger eligible object occupies a batch by itself.
    let batch: PendingBlob[] = [];
    let batchBytes = 0;
    for (const item of pending.values()) {
      if (batch.length && (batch.length >= MAX_BATCH_BLOBS || batchBytes + item.entry.size > BATCH_TARGET_BYTES)) {
        await writeBatch(batch);
        batch = [];
        batchBytes = 0;
      }
      batch.push(item);
      batchBytes += item.entry.size;
    }
    if (batch.length) await writeBatch(batch);
    step(`files: ${pages} pages and ${raws} raw copies rendered (others unchanged)`);
  }
  step(`home and ${children.size - 1} directories`);

  const finderKey = filesKey(scope);
  const finderSource = sources.files();
  if (!store.current(finderKey, finderSource)) {
    const paths = entries.filter((e) => e.type === "blob").map(({ path }) =>
      hasBytePath(path) ? { label: pathLabel(path), hex: pathHex(path) } : path);
    await store.put({ key: finderKey, source: finderSource, value: Bun.gzipSync(JSON.stringify(paths)) });
  }

  /* ---------------------------------------------------------------- history */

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
      const ids = order.slice((p - 1) * COMMITS_PER_PAGE, p * COMMITS_PER_PAGE);
      await renderIfChanged(`commits/${p}`, sources.history(ids),
        () => commitList(repo, ids.map(oid => commits.get(oid)!), p, pages));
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
      let idx = 0;
      while (idx < todo.length) {
        const firstOid = todo[idx]!;
        const anchor = commitAnchor.get(firstOid);
        if (!anchor) throw new ForgePageError("missing commit ref");
        const group: string[] = [firstOid];
        idx++;
        while (idx < todo.length && group.length < MAX_BATCH_COMMIT_DIFFS) {
          const nextOid = todo[idx]!;
          const nextAnchor = commitAnchor.get(nextOid);
          if (nextAnchor?.ref !== anchor.ref || nextAnchor.tip !== anchor.tip) break;
          group.push(nextOid);
          idx++;
        }
        await commitDiffs(forge, {
          ref: anchor.ref,
          selection,
          commits: group,
          history: commits,
          format,
          expectedHead: snapshotHead,
          expectedRefTip: anchor.tip,
        }, async batch => {
          for (const item of batch) {
            if (item.listedOnly) oversized++;
            const commit = commits.get(item.oid)!;
            await putPage(`commit/${commit.oid}`, commitPage(repo, commit, item.files), sources.commit(commit));
            if (++n % 1000 === 0) step(`commit pages: ${n}/${todo.length}`);
          }
        });
      }
    }
    step(`${n} commit pages rendered${oversized ? `, ${oversized} exceeding bounded diff limits` : ""}`);
  }

  let refPages = 0;
  for (const kind of ["branches", "tags"] as const) {
    const list = refList(repo, refs, kind);
    for (let p = 1; p <= list.pages; p++) {
      if (await renderIfChanged(refPage(kind, p), list.source(p), () => list.render(p))) refPages++;
    }
  }
  step(`${refPages} ref pages rendered`);

  /* ---------------------------------------------------------------- issues and pull requests */

  async function lists(kind: "issues" | "pulls", items: ListItem[], counts: { open: number; closed: number }, milestone?: Milestone) {
    for (const state of ["open", "closed"] as const) {
      const subset = items.filter((i) => (state === "open" ? i.state === "open" : i.state !== "open")).sort((a, b) => b.number - a.number);
      const pages = Math.max(1, Math.ceil(subset.length / ISSUES_PER_PAGE));
      for (let p = 1; p <= pages; p++) {
        const path = milestone ? milestonePage(milestone.number, state, p) : `${kind}/${state}/${p}`;
        await renderIfChanged(path, sources.records(subset, p, counts, milestone),
          () => recordList(repo, kind, subset, state, p, counts, milestone));
      }
    }
  }

  async function writeThread(kind: "issues" | "pulls", number: number, source: string, rows: number,
    prepare: () => { pages: number; render(page: number): Fragment }) {
    // For a short discussion we know the complete key set without building
    // a timeline, sorting authors or rendering any shared page chrome.
    let thread: ReturnType<typeof prepare> | undefined;
    const plan = () => thread ??= prepare();
    const pages = rows <= THREAD_ROWS ? 1 : plan().pages;
    // A current first page does not establish that every continuation is intact.
    for (let page = 1; page <= pages; page++) {
      const rendered = await renderIfChanged(discussionPage(kind, number, page), source, () => plan().render(page));
      threadCounts[kind][rendered ? "rendered" : "unchanged"]++;
    }
  }

  async function writeIssues() {
    const groups = new Map<number, ListItem[]>();
    const issueItems: ListItem[] = [];
    // Every number is already known. Stage each checked discussion before
    // reading the next one. A later failure still prevents frame publication.
    for await (const h of issueData.histories) {
      const issue = h.issue;
      const open = h.events[0]!;
      const item: ListItem = {
        number: issue.number, title: issue.title, state: issue.state, labels: issue.labels,
        comments: issue.comments, principal: open.actor, prov: listAttribution(provenance(repo, open.actor, open.action.body)),
        milestone: issue.milestone === null ? undefined : issueData.milestones.get(issue.milestone),
      };
      if (item.milestone) {
        const members = groups.get(item.milestone.number) ?? [];
        members.push(item);
        groups.set(item.milestone.number, members);
      }
      issueItems.push(item);
      const source = sources.issue(h, issueTargets, issueData.milestones);
      await writeThread("issues", issue.number, source, h.events.length,
        () => issuePages(repo, h, issueTargets, issueData.milestones));
    }

    // Stage both member filters before reading the next batch. Only the list
    // fields of never-assigned milestones need to outlive a batch.
    const plans: Record<"open" | "closed", MilestoneListItem[]> = { open: [], closed: [] };
    await milestoneCatalog(forge, selection, issueData.milestones, async batch => {
      for (const m of batch) {
        const { number, title, state, due_at, open_issues, closed_issues } = m;
        plans[state].push({ number, title, state, due_at, open_issues, closed_issues });
        await lists("issues", groups.get(number) ?? [], { open: open_issues, closed: closed_issues }, m);
      }
    });

    // Native pages are strictly ascending by number across both states.
    const totals = { open: plans.open.length, closed: plans.closed.length };
    for (const state of ["open", "closed"] as const) {
      const subset = plans[state].reverse();
      const pages = Math.max(1, Math.ceil(subset.length / ISSUES_PER_PAGE));
      for (let p = 1; p <= pages; p++) {
        await renderIfChanged(milestonePage(null, state, p), sources.milestones(subset, p, totals),
          () => milestoneList(repo, subset, state, p, totals));
      }
    }

    await lists("issues", issueItems, issueCounts);
    step(`${threadCounts.issues.rendered} issue pages rendered (${threadCounts.issues.unchanged} unchanged)`);
    return totals.open + totals.closed;
  }

  const pullItems: ListItem[] = [];
  for await (const h of pullData.histories) {
    // Reassemble imported records once per PR. Keep only the list item
    // after rendering so decoded multipart replies can be released.
    const seen = pullRecords(repo, h);
    pullItems.push({
      number: h.pull.number,
      title: h.pull.data?.title ?? `Merge receipt #${h.pull.number}`,
      mergeOnly: h.pull.merge_only,
      state: h.pull.state,
      labels: h.pull.labels,
      comments: pullCommentCount(repo, h, seen),
      principal: h.pull.opened_by,
      prov: listAttribution(pullImport(repo, h, seen)?.prov),
    });
    // A previously unavailable comparison can become readable at the same PR version.
    const comparison = h.pull.data ? await pullDiff(forge, h.pull, pullData.selection, commits, h.comments) : undefined;
    await writeThread("pulls", h.pull.number, sources.pull(h, comparison), h.comments.length,
      () => pullPages(repo, h, comparison, seen));
  }
  await lists("pulls", pullItems, pullCounts);
  step(`${threadCounts.pulls.rendered} pull request pages rendered (${threadCounts.pulls.unchanged} unchanged)`);
}

// Publish the frame/provenance last, after every content batch and a fresh visibility decision.
const unselected = store.unselectedPageCount();
chrome.pageIndex = await store.sealPages();
await store.flush();
await requirePublicRepository(repository, readVisibilityToken(cfg.tokenFile), { stage: "final_frame" });
await store.put({ key: chromeKey(cfg.slug), value: new TextEncoder().encode(JSON.stringify(chrome)) });
await store.close();

if (verifyOrigin) {
  const target = await publishedPageReadbackTarget(cfg.slug, chrome, scope);
  await verifyPublishedPageReadback(verifyOrigin, target);
  step(`verified public readback of ${verifyOrigin}${target.path}`);
}

const breakdown = [...requestCounts.entries()]
  .sort((a, b) => b[1] - a[1])
  .map(([k, v]) => `${k}=${v}`)
  .join(", ");
step(`forge requests: ${totalRequests} total (${breakdown}; quota_retries=${quotaRetries}, transport_resets=${transportResets})`);
step(`done: ${store.written.length} keys written, ${store.unchanged} unchanged, ${store.skipped} skipped as current, ${unselected} saved outside this frame`);
} catch (error) {
  if (
    error instanceof PublicRepositoryPermitError
    || error instanceof PublicationCompatibilityError
    || error instanceof PublicationReadbackError
  ) {
    console.error(error.message);
    process.exit(1);
  }
  throw error;
}
