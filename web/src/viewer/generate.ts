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
 *     "namespaceId": "<KV namespace>", "cloneUrl"?, "liveUi"? }
 *
 * No bare Git mirror or stock `git` subprocess is needed or invoked against any forge with the
 * native Forge Source API (`POST /api/v1/source/{whole-tree,blobs,last-changes,commit-range,commit-diff,commit-diffs}`).
 * If a legacy live forge returns HTTP 404 on `/api/v1/source/whole-tree` AND the config explicitly
 * provides `mirror` AND `--no-mirror-fallback` is not passed, emits a loud non-silent warning and
 * delegates to `./legacy-mirror.ts` until that forge is redeployed (frankengit-br5r). Commit pages
 * and raw blobs are immutable and rendered once; other pages are re-rendered and re-uploaded only
 * when their bytes change. Nothing is deleted: a page whose source disappeared is reported, not
 * removed.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  advertisedRefs,
  type Commit,
  commitDiffs,
  commitRange,
  detectObjectFormat,
  type Forge,
  ForgeHttpError,
  forgeLastChanges,
  issues as forgeIssues,
  pullDiff,
  pulls as forgePulls,
  readBlobs,
  type Ref,
  resolveForgeRefs,
  type TreeEntry,
  wholeTree,
} from "./forge";
import { chromeKey, filesKey, idsKey, pageKey, rawKey } from "./keys";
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
  provenance,
  pullCommentCount,
  pullImport,
  pullPage,
  recordList,
  refList,
  type Repo,
  tree as treePage,
} from "./pages";
import type { FileDiff } from "./render";
import type { Chrome } from "./shell";
import { Store } from "./store";

/** Bump when a renderer change should re-render pages whose inputs did not change. */
const RENDER_VERSION = 5;
/** Blobs up to this size get a raw copy (KV values may be 25 MiB). */
const RAW_MAX = 10 * 1024 * 1024;

interface Config {
  slug: string;
  owner: string;
  name: string;
  description: string;
  upstream?: string;
  forge: string;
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
const noMirrorFallback = args.includes("--no-mirror-fallback");
const started = Date.now();
const step = (what: string) => console.log(`[${((Date.now() - started) / 1000).toFixed(1).padStart(6)}s] ${what}`);

const requestCounts = new Map<string, number>();
let totalRequests = 0;
let quotaRetries = 0;
let transportResets = 0;
const forge: Forge = {
  url: cfg.forge,
  token: readFileSync(cfg.tokenFile, "utf8").trim(),
  onRequest(path, outcome, retried) {
    totalRequests++;
    const bucket = path.replace(/^\/api\/v1\/(issues|pulls)\/\d+(\/comments|\/diff)?$/, "/api/v1/$1/:n$2");
    requestCounts.set(bucket, (requestCounts.get(bucket) ?? 0) + 1);
    if (outcome === "reset") transportResets++;
    else if (retried) quotaRetries++;
  },
};
const store = new Store(
  cfg.state,
  local ? { kind: "dir", dir: resolve(local) } : { kind: "kv", namespaceId: cfg.namespaceId, cwd: resolve(import.meta.dir, "../..") },
  RENDER_VERSION,
);
const generatedAt = new Date().toISOString();
const base = `/forge/${cfg.slug}`;

async function putPage(page: string, f: Fragment, source?: string) {
  const metadata: Record<string, string> = { t: f.title.slice(0, 300), b: f.tab };
  if (f.description) metadata.d = f.description.slice(0, 300);
  await store.put({ key: await pageKey(cfg.slug, page), value: Bun.gzipSync(f.html, { level: 9 }), metadata, source });
}

/* ---------------------------------------------------------------- read everything */

step(`reading the ref advertisement from ${cfg.forge.replace(/\/[0-9a-f]{32}\.git$/, "/<repository>.git")}`);
const ad = await advertisedRefs(forge);
const format = detectObjectFormat(ad.refs);
const branch = (ad.head ?? "refs/heads/main").replace(/^refs\/heads\//, "");
const tipRefName = `refs/heads/${branch}`;
const advertisedTip = ad.refs.get(tipRefName);
if (!advertisedTip) throw new Error(`the forge advertises no ${tipRefName}`);

let legacyBundle: Awaited<ReturnType<typeof import("./legacy-mirror").loadLegacyMirror>> | undefined;

let treeData: Awaited<ReturnType<typeof wholeTree>> | undefined;
try {
  treeData = await wholeTree(forge, { ref: tipRefName, format, expectedRefTip: advertisedTip });
} catch (err) {
  if (err instanceof ForgeHttpError && err.status === 404) {
    if (noMirrorFallback || !cfg.mirror) {
      throw new Error(
        `forge returned 404 on /api/v1/source/whole-tree (predates frankengit-sbmj) and ${
          noMirrorFallback ? "--no-mirror-fallback was requested" : "no legacy mirror is configured"
        }`,
      );
    }
    const notice = `COMPATIBILITY FALLBACK (frankengit-br5r): forge returned 404 on /api/v1/source/whole-tree (predates frankengit-sbmj); using explicitly configured legacy mirror until fg is redeployed. Pass --no-mirror-fallback to refuse.`;
    console.error(notice);
    step(notice);
    const { loadLegacyMirror } = await import("./legacy-mirror");
    legacyBundle = await loadLegacyMirror(cfg.mirror, ad, branch, step);
  } else {
    throw err;
  }
}

let entries: TreeEntry[];
let chrome: Chrome;
try {
  let snapshotHead: string | null = null;
  let refs: Ref[];
  let tipRef: Ref;
  let commits: Map<string, Commit>;
  const commitAnchor = new Map<string, { ref: string; tip: string }>();
  let order: string[];
  let last: Map<string, string>;

  if (treeData) {
    snapshotHead = treeData.snapshotToken;
    entries = treeData.entries;
    refs = await resolveForgeRefs(forge, ad, format, snapshotHead);
    tipRef = refs.find((r) => r.name === tipRefName)!;
    step(`${refs.length} refs (${format}); ${branch} at ${tipRef.commit}`);
  } else {
    refs = legacyBundle!.refs;
    tipRef = legacyBundle!.tipRef;
    entries = legacyBundle!.entries;
  }

  const byPath = new Map(entries.map((e) => [e.path, e]));
  const children = new Map<string, TreeEntry[]>([["", []]]);
  for (const e of entries) if (e.type === "tree") children.set(e.path, []);
  for (const e of entries) {
    const slash = e.path.lastIndexOf("/");
    children.get(slash < 0 ? "" : e.path.slice(0, slash))!.push(e);
  }
  const kindRank = (e: TreeEntry) => (e.type === "tree" ? 0 : e.type === "commit" ? 1 : 2);
  for (const list of children.values()) list.sort((a, b) => kindRank(a) - kindRank(b) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  if (treeData) {
    step(`${entries.length} tree entries at the tip (snapshot ${snapshotHead!.slice(0, 20)}…)`);
    commits = new Map<string, Commit>();
    const defaultRange = await commitRange(forge, {
      ref: tipRef.name,
      format,
      expectedHead: snapshotHead!,
      expectedRefTip: tipRef.commit,
    });
    order = [];
    for (const c of defaultRange.commits) {
      commits.set(c.oid, c);
      commitAnchor.set(c.oid, { ref: tipRef.name, tip: tipRef.commit });
      order.push(c.oid);
    }
    for (const r of refs) {
      if (r.name === tipRef.name || r.annotated || commits.has(r.commit)) continue;
      const branchRange = await commitRange(forge, {
        ref: r.name,
        format,
        expectedHead: snapshotHead!,
        expectedRefTip: r.commit,
        stopWhenKnown: commits,
      });
      for (const c of branchRange.commits) {
        if (!commits.has(c.oid)) {
          commits.set(c.oid, c);
          commitAnchor.set(c.oid, { ref: r.name, tip: r.commit });
        }
      }
    }
    step(`${commits.size} commits fetched from advertised refs; ${order.length} first-parent commits on ${branch}`);

    last = await forgeLastChanges(forge, {
      ref: tipRef.name,
      format,
      expectedHead: snapshotHead!,
      expectedRefTip: tipRef.commit,
      maxCommits: 128,
      maxTreeEntries: 500_000,
      limit: 5000,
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
  } else {
    commits = legacyBundle!.commits;
    order = legacyBundle!.order;
    last = legacyBundle!.last;
  }

  const [issueData, pullData] = await Promise.all([forgeIssues(forge), forgePulls(forge)]);
  step(`${issueData.issues.length} issues, ${pullData.pulls.length} pull requests`);

  const numbers = new Map<number, "issues" | "pulls">();
  for (const h of issueData.issues) numbers.set(h.issue.number, "issues");
  for (const h of pullData.pulls) numbers.set(h.pull.number, "pulls");

  const raw = new Set(entries.filter((e) => e.type === "blob" && e.size >= 0 && e.size <= RAW_MAX).map((e) => e.oid));
  const branches = refs.filter((r) => r.name.startsWith("refs/heads/")).length;
  const tags = refs.filter((r) => r.name.startsWith("refs/tags/")).length;

  const repo: Repo = {
    slug: cfg.slug,
    base,
    owner: cfg.owner,
    name: cfg.name,
    description: cfg.description,
    upstream: cfg.upstream,
    branch,
    tip: commits.get(tipRef.commit)!,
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

  const issueCounts = { open: issueData.issues.filter((h) => h.issue.state === "open").length, closed: 0 };
  issueCounts.closed = issueData.issues.length - issueCounts.open;
  const pullCounts = { open: pullData.pulls.filter((h) => h.pull.state === "open").length, closed: 0 };
  pullCounts.closed = pullData.pulls.length - pullCounts.open;

  chrome = {
    slug: cfg.slug,
    owner: cfg.owner,
    name: cfg.name,
    description: cfg.description,
    upstream: cfg.upstream,
    branch,
    tip: tipRef.commit,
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
    snapshot: issueData.snapshot ?? snapshotHead,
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

    if (legacyBundle) {
      for (const r of uniqueReadmeEntries.values()) {
        prefetchedBlobs.set(r.path, await legacyBundle.readBlob(r));
      }
    } else if (uniqueReadmeEntries.size > 0) {
      const fetched = await readBlobs(forge, {
        ref: tipRef.name,
        paths: [...uniqueReadmeEntries.keys()],
        format,
        expectedHead: snapshotHead!,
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

    await putPage("", home(repo, { readme: readmePayload(rootReadme), issues: issueCounts, pulls: pullCounts, generatedAt, forgeTip: tipRef.commit }));
    for (const { dir, readme } of dirReadmes) {
      await putPage(`tree/${dir.path}`, treePage(repo, dir.path, readmePayload(readme)));
    }
    step(`home and ${dirReadmes.length} directories`);
  }

  {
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
      const source = `${RENDER_VERSION}:${e.oid}:${last.get(e.path) ?? ""}:${branch}:${raw.has(e.oid)}:${commits.get(last.get(e.path) ?? "")?.subject ?? ""}`;
      const key = await pageKey(cfg.slug, `blob/${e.path}`);
      const needPage = !store.current(key, source);
      const needRaw = raw.has(e.oid) && !store.current(rawKey(cfg.slug, e.oid), "raw");
      if (!needPage && !needRaw) continue;
      // Blobs exceeding both RAW_MAX (10 MiB) and MAX_INLINE_TEXT (1.5 MiB) never publish a raw
      // copy or inline text and may exceed source/blob's per-object read ceiling.
      const skipBlobFetch = !needRaw && e.size > RAW_MAX && e.size > MAX_INLINE_TEXT;
      if (skipBlobFetch) {
        if (needPage) {
          await putPage(`blob/${e.path}`, blob(repo, e, null), source);
          pages++;
        }
        continue;
      }
      pending.push({ entry: e, source, needPage, needRaw });
    }

    const writeBlobItem = async (item: PendingBlob, data: Uint8Array | null) => {
      if (item.needRaw && data !== null) {
        await store.put({ key: rawKey(cfg.slug, item.entry.oid), value: data, metadata: { b: isBinary(data) ? 1 : 0 }, source: "raw" });
        raws++;
      }
      if (item.needPage) {
        await putPage(`blob/${item.entry.path}`, blob(repo, item.entry, data), item.source);
        pages++;
        if (pages % 2000 === 0) step(`files: ${pages} pages, ${raws} raw so far`);
      }
    };

    if (legacyBundle) {
      for (const item of pending) {
        const cached = prefetchedBlobs.get(item.entry.path);
        const data = cached !== undefined ? cached : await legacyBundle.readBlob(item.entry);
        await writeBlobItem(item, data);
      }
    } else {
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
                ref: tipRef.name,
                paths: toFetch,
                format,
                expectedHead: snapshotHead!,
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
    key: filesKey(cfg.slug),
    value: Bun.gzipSync(JSON.stringify(entries.filter((e) => e.type === "blob").map((e) => e.path))),
  });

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
    for (const [prefix, ids] of buckets) await store.put({ key: idsKey(cfg.slug, prefix), value: new TextEncoder().encode(JSON.stringify(ids)) });
    step(`${buckets.size} abbreviated-id lists`);
  }

  {
    const pages = Math.max(1, Math.ceil(order.length / COMMITS_PER_PAGE));
    for (let p = 1; p <= pages; p++) {
      const list = order.slice((p - 1) * COMMITS_PER_PAGE, p * COMMITS_PER_PAGE).map((oid) => commits.get(oid)!);
      await putPage(`commits/${p}`, commitList(repo, list, p, pages));
    }
    step(`${pages} commit list pages`);
  }

  {
    const todo: string[] = [];
    for (const oid of commits.keys()) {
      const source = `${RENDER_VERSION}:commit`;
      if (!store.current(await pageKey(cfg.slug, `commit/${oid}`), source)) todo.push(oid);
    }
    step(`${todo.length} commit pages to render (${commits.size - todo.length} unchanged)`);
    let n = 0;
    let oversized = 0;
    if (legacyBundle) {
      const res = await legacyBundle.readCommitDiffs(todo, async (commit, files) => {
        await putPage(`commit/${commit.oid}`, commitPage(repo, commit, files), `${RENDER_VERSION}:commit`);
        if (++n % 1000 === 0) step(`commit pages: ${n}/${todo.length}`);
      });
      oversized = res.oversized;
    } else {
      const COMMIT_BATCH = 128;
      let idx = 0;
      while (idx < todo.length) {
        const firstOid = todo[idx]!;
        const anchor = commitAnchor.get(firstOid) ?? { ref: tipRef.name, tip: tipRef.commit };
        const group: string[] = [firstOid];
        idx++;
        while (idx < todo.length && group.length < COMMIT_BATCH) {
          const nextOid = todo[idx]!;
          const nextAnchor = commitAnchor.get(nextOid) ?? { ref: tipRef.name, tip: tipRef.commit };
          if (nextAnchor.ref !== anchor.ref || nextAnchor.tip !== anchor.tip) break;
          group.push(nextOid);
          idx++;
        }
        const batch = await commitDiffs(forge, {
          ref: anchor.ref,
          commits: group,
          format,
          expectedHead: snapshotHead!,
          expectedRefTip: anchor.tip,
        });
        for (const item of batch) {
          if (item.listedOnly) oversized++;
          const commit = commits.get(item.oid)!;
          await putPage(`commit/${commit.oid}`, commitPage(repo, commit, item.files), `${RENDER_VERSION}:commit`);
          if (++n % 1000 === 0) step(`commit pages: ${n}/${todo.length}`);
        }
      }
    }
    step(`${n} commit pages rendered${oversized ? `, ${oversized} exceeding bounded diff limits listed by path only` : ""}`);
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
      for (let p = 1; p <= pages; p++) await putPage(`${kind}/${state}/${p}`, recordList(repo, kind, subset, state, p, counts));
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
      title: h.pull.data?.title ?? `Pull request ${h.pull.number}`,
      state: h.pull.state,
      labels: h.pull.labels,
      comments: pullCommentCount(repo, h),
      principal: h.pull.opened_by,
      prov: pullImport(repo, h)?.prov,
    })),
    pullCounts,
  );
  const defaultBranchCommits = new Set(order);
  for (const h of pullData.pulls) {
    const d = h.pull.data;
    let prCommits: Commit[] = [];
    let files: FileDiff[] | undefined;
    if (d) {
      if (legacyBundle) {
        const prData = await legacyBundle.readPullCommitsAndDiff(h, commits);
        prCommits = prData.prCommits;
        files = prData.files;
      } else {
        const stopSet = new Set<string>([d.target_tip]);
        if (d.target_ref === tipRef.name) for (const oid of defaultBranchCommits) stopSet.add(oid);
        if (d.source_ref && ad.refs.get(d.source_ref) === d.source_tip) {
          const range = await commitRange(forge, {
            ref: d.source_ref,
            format,
            expectedHead: snapshotHead!,
            expectedRefTip: d.source_tip,
            stopWhenKnown: stopSet,
            maxTotal: 250,
          }).catch(() => undefined);
          if (range) {
            prCommits = [...range.commits].reverse();
            for (const c of range.commits) if (!commits.has(c.oid)) commits.set(c.oid, c);
          }
        } else {
          const chain: Commit[] = [];
          const seen = new Set<string>();
          let cur: string | undefined = d.source_tip;
          while (cur && !stopSet.has(cur) && chain.length < 250 && !seen.has(cur)) {
            seen.add(cur);
            const c = commits.get(cur);
            if (!c) break;
            chain.push(c);
            cur = c.parents[0];
          }
          prCommits = chain.reverse();
        }
        files = await pullDiff(forge, { number: h.pull.number, format, expectedHead: snapshotHead! });
      }
    }
    await putPage(`pulls/${h.pull.number}`, pullPage(repo, h, prCommits, files));
  }
  step(`${pullData.pulls.length} pull request pages`);
} finally {
  legacyBundle?.close();
}

await store.put({ key: chromeKey(cfg.slug), value: new TextEncoder().encode(JSON.stringify(chrome)) });
await store.close();

const stale = store.keys().filter((k) => k.startsWith(`p:${cfg.slug}:tree/`) || k.startsWith(`p:${cfg.slug}:blob/`));
const live = new Set(await Promise.all(entries.map((e) => pageKey(cfg.slug, `${e.type === "tree" ? "tree" : "blob"}/${e.path}`))));
const gone = stale.filter((k) => !live.has(k));
const breakdown = [...requestCounts.entries()]
  .sort((a, b) => b[1] - a[1])
  .map(([k, v]) => `${k}=${v}`)
  .join(", ");
step(`forge requests: ${totalRequests} total (${breakdown}; quota_retries=${quotaRetries}, transport_resets=${transportResets})`);
step(`done: ${store.written.length} keys written, ${store.unchanged} unchanged, ${store.skipped} skipped as current${gone.length ? `; ${gone.length} pages are for paths no longer at the tip and were left in place` : ""}`);
