#!/usr/bin/env bun
/**
 * Generates the static pages of one repository on a FrankenGit forge and uploads them to Workers
 * KV, where worker.js serves them under /forge/<slug>/.
 *
 *   bun src/viewer/generate.ts --config <repo.json> [--local <dir>]
 *
 * The config (kept outside the repository; it names a credential file) is:
 *   { "slug", "owner", "name", "description", "upstream"?, "forge": "http://127.0.0.1:8092/<id>.git",
 *     "tokenFile": "<read-only token file>", "mirror": "<bare mirror>", "state": "<state dir>",
 *     "namespaceId": "<KV namespace>", "cloneUrl"?, "liveUi"? }
 *
 * What is rendered: the refs the forge advertises, read from the mirror, which must hold every
 * advertised tip (object ids name exact bytes, so its copy is the forge's); the tree and files at
 * the default branch; the default branch's commit list; every commit reachable from an advertised
 * ref, with its diff; and the forge's issues and pull requests from its API. Commit pages and raw
 * blobs are immutable and rendered once; other pages are re-rendered and re-uploaded only when
 * their bytes change. Nothing is deleted: a page whose source disappeared is reported, not removed.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { advertisedRefs, type Forge, issues as forgeIssues, pulls as forgePulls } from "./forge";
import { boundedText, changedPaths, type Commit, Git, lastChanges, log, Objects, resolveRefs, type TreeEntry, tree as readTree } from "./git";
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
  provenance,
  pullPage,
  recordList,
  refList,
  type Repo,
  tree as treePage,
} from "./pages";
import { type FileDiff, parsePatch } from "./render";
import type { Chrome } from "./shell";
import { Store } from "./store";

/** Bump when a renderer change should re-render pages whose inputs did not change. */
const RENDER_VERSION = 4;
/** Blobs up to this size get a raw copy (KV values may be 25 MiB). */
const RAW_MAX = 10 * 1024 * 1024;
/** A commit or pull request patch read beyond this is listed by path only (strings are capped near 2 GiB). */
const MAX_PATCH_BYTES = 64 * 1024 * 1024;

interface Config {
  slug: string;
  owner: string;
  name: string;
  description: string;
  upstream?: string;
  forge: string;
  tokenFile: string;
  mirror: string;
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
  return i >= 0 ? args[i + 1] : undefined;
};
const configPath = flag("--config");
if (!configPath) {
  console.error("usage: bun src/viewer/generate.ts --config <repo.json> [--local <dir>]");
  process.exit(2);
}
const cfg: Config = JSON.parse(readFileSync(configPath, "utf8"));
const local = flag("--local");
const started = Date.now();
const step = (what: string) => console.log(`[${((Date.now() - started) / 1000).toFixed(1).padStart(6)}s] ${what}`);

const forge: Forge = { url: cfg.forge, token: readFileSync(cfg.tokenFile, "utf8").trim() };
// Files over 1 MiB are diffed as binary: their changes are listed, not drawn.
const git = new Git(cfg.mirror, ["core.bigFileThreshold=1m", "diff.renameLimit=1000"]);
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
const branch = (ad.head ?? "refs/heads/main").replace(/^refs\/heads\//, "");
const refs = await resolveRefs(git, ad.refs);
const tipRef = refs.find((r) => r.name === `refs/heads/${branch}`);
if (!tipRef) throw new Error(`the forge advertises no refs/heads/${branch}`);
step(`${refs.length} refs; ${branch} at ${tipRef.commit}`);

const entries = await readTree(git, tipRef.commit);
const byPath = new Map(entries.map((e) => [e.path, e]));
const children = new Map<string, TreeEntry[]>([["", []]]);
for (const e of entries) if (e.type === "tree") children.set(e.path, []);
for (const e of entries) {
  const slash = e.path.lastIndexOf("/");
  children.get(slash < 0 ? "" : e.path.slice(0, slash))!.push(e);
}
const kindRank = (e: TreeEntry) => (e.type === "tree" ? 0 : e.type === "commit" ? 1 : 2);
for (const list of children.values()) list.sort((a, b) => kindRank(a) - kindRank(b) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
step(`${entries.length} tree entries at the tip`);

const commits = new Map<string, Commit>();
for await (const { commit } of log(git, [...new Set(refs.map((r) => r.commit))])) commits.set(commit.oid, commit);
const order = (await git.text(["rev-list", tipRef.commit])).trim().split("\n");
step(`${commits.size} commits reachable from the advertised refs; ${order.length} on ${branch}`);

const last = await lastChanges(git, tipRef.commit);
step(`last change found for ${last.size} paths`);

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

const chrome: Chrome = {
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
  snapshot: issueData.snapshot,
  cloneUrl: cfg.cloneUrl,
  liveUi: cfg.liveUi,
};

/* ---------------------------------------------------------------- files */

const objects = new Objects(git);
const readText = async (e: TreeEntry) => {
  const o = await objects.read(e.oid);
  return o ? new TextDecoder("utf-8", { fatal: false }).decode(o.data) : "";
};

const readmeFor = (dir: string) => {
  const kids = (children.get(dir) ?? []).filter((e) => e.type === "blob" && /^readme(\.(md|markdown|mdown|txt|rst))?$/i.test(e.path.slice(dir ? dir.length + 1 : 0)));
  return kids.find((e) => /\.(md|markdown|mdown)$/i.test(e.path)) ?? kids[0];
};

{
  const readme = readmeFor("");
  await putPage("", home(repo, { readme: readme && { entry: readme, text: await readText(readme) }, issues: issueCounts, pulls: pullCounts, generatedAt, forgeTip: tipRef.commit }));
  let n = 0;
  for (const e of entries) {
    if (e.type !== "tree") continue;
    const r = readmeFor(e.path);
    await putPage(`tree/${e.path}`, treePage(repo, e.path, r && { entry: r, text: await readText(r) }));
    n++;
  }
  step(`home and ${n} directories`);
}

{
  let pages = 0;
  let raws = 0;
  for (const e of entries) {
    if (e.type !== "blob") continue;
    const source = `${RENDER_VERSION}:${e.oid}:${last.get(e.path) ?? ""}:${branch}:${raw.has(e.oid)}:${commits.get(last.get(e.path) ?? "")?.subject ?? ""}`;
    const key = await pageKey(cfg.slug, `blob/${e.path}`);
    const needPage = !store.current(key, source);
    const needRaw = raw.has(e.oid) && !store.current(rawKey(cfg.slug, e.oid), "raw");
    if (!needPage && !needRaw) continue;
    const o = await objects.read(e.oid);
    if (!o) throw new Error(`the mirror lacks blob ${e.oid} (${e.path})`);
    if (needRaw) {
      await store.put({ key: rawKey(cfg.slug, e.oid), value: o.data, metadata: { b: isBinary(o.data) ? 1 : 0 }, source: "raw" });
      raws++;
    }
    if (needPage) {
      await putPage(`blob/${e.path}`, blob(repo, e, o.data), source);
      pages++;
    }
    if ((pages + raws) % 2000 === 0) step(`files: ${pages} pages, ${raws} raw so far`);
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

/** The changed paths of a patch too large to read (`to` against `from`), each marked not drawn. */
async function listedOnly(to: string, from: string | undefined): Promise<FileDiff[]> {
  const why = `This patch is over ${MAX_PATCH_BYTES / 1048576} MiB, so its lines are not drawn.`;
  return (await changedPaths(git, to, from)).map(({ status, path }) => ({
    oldPath: path,
    newPath: path,
    status: status === "A" ? "added" : status === "D" ? "deleted" : status === "T" ? "mode" : "modified",
    binary: false,
    additions: 0,
    deletions: 0,
    hunks: [],
    omitted: 0,
    notDrawn: why,
  }));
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
  // --diff-merges=first-parent: a merge's page shows what it brought into its first parent.
  for await (const { commit, patch, truncated } of log(git, todo, ["--no-walk=unsorted", "-p", "--diff-merges=first-parent", "--root"], MAX_PATCH_BYTES)) {
    const files = truncated ? await listedOnly(commit.oid, commit.parents[0]) : parsePatch(patch);
    if (truncated) oversized++;
    await putPage(`commit/${commit.oid}`, commitPage(repo, commit, files), `${RENDER_VERSION}:commit`);
    if (++n % 1000 === 0) step(`commit pages: ${n}/${todo.length}`);
  }
  step(`${n} commit pages rendered${oversized ? `, ${oversized} with a patch over ${MAX_PATCH_BYTES / 1048576} MiB listed by path only` : ""}`);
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
    comments: h.comments.length,
    principal: h.pull.opened_by,
    prov: h.pull.data ? provenance(repo, h.pull.opened_by, h.pull.data.body) : undefined,
  })),
  pullCounts,
);
for (const h of pullData.pulls) {
  const d = h.pull.data;
  let prCommits: Commit[] = [];
  let files;
  if (d && (await objects.read(d.source_tip)) && (await objects.read(d.target_tip))) {
    const range = (await git.text(["rev-list", "--reverse", "-n", "250", `${d.target_tip}..${d.source_tip}`])).trim();
    const oids = range ? range.split("\n") : [];
    for await (const { commit } of log(git, oids, ["--no-walk=unsorted"])) prCommits.push(commit);
    const mergeBase = (await git.text(["merge-base", d.target_tip, d.source_tip]).catch(() => "")).trim();
    if (mergeBase) {
      const { text, truncated } = await boundedText(git, ["diff", "--no-color", "--no-ext-diff", "--no-textconv", mergeBase, d.source_tip, "--"], MAX_PATCH_BYTES);
      // A cut patch would end mid-file: such a pull request lists its changed paths instead.
      files = truncated ? await listedOnly(d.source_tip, mergeBase) : parsePatch(text);
    }
  }
  await putPage(`pulls/${h.pull.number}`, pullPage(repo, h, prCommits, files));
}
step(`${pullData.pulls.length} pull request pages`);

objects.close();
await store.put({ key: chromeKey(cfg.slug), value: new TextEncoder().encode(JSON.stringify(chrome)) });
await store.close();

const stale = store.keys().filter((k) => k.startsWith(`p:${cfg.slug}:tree/`) || k.startsWith(`p:${cfg.slug}:blob/`));
const live = new Set(await Promise.all(entries.map((e) => pageKey(cfg.slug, `${e.type === "tree" ? "tree" : "blob"}/${e.path}`))));
const gone = stale.filter((k) => !live.has(k));
step(`done: ${store.written.length} keys written, ${store.unchanged} unchanged, ${store.skipped} skipped as current${gone.length ? `; ${gone.length} pages are for paths no longer at the tip and were left in place` : ""}`);
