// The generated page fragments: the repository home, trees and files at the default branch, the
// commit list, every commit with its diff, branches, tags, issues and pull requests. Each returns
// the HTML that goes inside the shared frame (shell.ts), with the title and tab it belongs to.
import { createHash } from "node:crypto";
import type { Commit, Person, TreeEntry } from "./git";
import { hasBytePath, pathHex, pathKey, pathLabel, pathUrl } from "./paths";
import {
  githubLink, type Imported, imported, type IssueHistory, type IssueReference, type Milestone, type Observation, observations,
  type ForgeRef, type PullComment, type PullDiff, type PullHistory, refStartsWith,
} from "./forge";
import {
  bytes,
  codeLines,
  date,
  dayKey,
  dayLabel,
  escape,
  type FileDiff,
  grouped,
  languageName,
  type LinkContext,
  markdown,
  plural,
} from "./render";
import { ICON, selectionHref, type Tab } from "./shell";

export interface Fragment {
  title: string;
  tab: Tab;
  html: string;
  description?: string;
}

/** What every page of one repository can refer to. */
export interface Repo {
  slug: string;
  /** /forge/<slug> */
  base: string;
  owner: string;
  name: string;
  description: string;
  upstream?: string;
  branch: string;
  /** A named default branch can be unborn while other branches have history. */
  tip: Commit | null;
  /** Every path at the tip (trees included). */
  entries: Map<string, TreeEntry>;
  /** Directory ("" for the root) -> its direct children, directories first. */
  children: Map<string, TreeEntry[]>;
  /** Only entries beyond the first page need a page number for the return link. */
  containingPages: Map<string, number>;
  /** Path -> the newest commit that changed it ("" for the root). */
  last: Map<string, string>;
  /** Metadata of every commit a page names. */
  commits: Map<string, Commit>;
  /** The ids of `commits`, sorted, to resolve abbreviated ids. */
  ids: string[];
  /** The principal that ran the GitHub import; see provenance(). */
  importer?: string;
  /** Numbers that identify exactly one visible issue or pull request. */
  numbers: Map<number, "issues" | "pulls">;
  /** Blob ids with a published raw copy. */
  raw: Set<string>;
  counts: { commits: number; branches: number; tags: number };
}

/* ---------------------------------------------------------------- small parts */

const fnv = (s: string) => {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
};

function initials(name: string) {
  const words = name.replace(/[^\p{L}\p{N}\s]/gu, " ").trim().split(/\s+/).filter(Boolean);
  if (!words.length) return "?";
  const first = [...words[0]!][0] ?? "?";
  const second = words.length > 1 ? ([...words[words.length - 1]!][0] ?? "") : ([...words[0]!][1] ?? "");
  return (first + second).toUpperCase();
}

export function avatar(name: string, size = "") {
  const hue = fnv(name.toLowerCase()) % 360;
  return `<span class="avatar${size}" style="--h:hsl(${hue} 62% 70%)" aria-hidden="true">${escape(initials(name))}</span>`;
}

function labelPill(label: string) {
  const hue = fnv(label.toLowerCase()) % 360;
  // An RGB triple for the pill's tint, from the hue at fixed saturation and lightness.
  const [r, g, b] = hsl(hue, 0.7, 0.66);
  return `<span class="label" style="--lc:${r} ${g} ${b}">${escape(label)}</span>`;
}

function hsl(h: number, s: number, l: number): [number, number, number] {
  const k = (n: number) => (n + h / 30) % 12;
  const a = s * Math.min(l, 1 - l);
  const f = (n: number) => l - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return [Math.round(f(0) * 255), Math.round(f(8) * 255), Math.round(f(4) * 255)];
}

const short = (oid: string) => oid.slice(0, 7);
const commitHref = (r: Repo, oid: string) => selectionHref(`${r.base}/commit/${oid}`);
const shaLink = (r: Repo, oid: string) => `<a class="sha" ${commitHref(r, oid)}>${short(oid)}</a>`;
const commitReference = (r: Repo, id: string) => r.commits.has(id) ? shaLink(r, id) : `<code>${escape(id)}</code>`;
const copyButton = (text: string, label: string) =>
  `<button type="button" class="btn small" data-copy="${escape(text)}" aria-label="${escape(label)}">${ICON.copy}</button>`;

/** The one commit whose id starts with `prefix`, when exactly one does. */
export function resolveCommit(r: Repo, prefix: string): string | undefined {
  let lo = 0;
  let hi = r.ids.length;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (r.ids[mid]! < prefix) lo = mid + 1;
    else hi = mid;
  }
  const hit = r.ids[lo];
  if (!hit?.startsWith(prefix) || r.ids[lo + 1]?.startsWith(prefix)) return undefined;
  return hit;
}

// An abbreviated commit id in prose: 7 to 64 hex digits with at least one letter, so that plain
// numbers (byte counts, dates) are never taken for ids.
const HEX_WORD = /\b(?=[0-9]*[a-f])[0-9a-f]{7,64}\b/g;

/** Links the commit ids that resolve to one commit in already-escaped text. */
function linkIds(r: Repo, escaped: string) {
  return escaped.replace(HEX_WORD, (word) => {
    const id = resolveCommit(r, word);
    return id ? `<a class="cid" ${commitHref(r, id)}>${word}</a>` : word;
  });
}

/**
 * Links #123 in a commit subject to the issue or pull request of that number, when one exists.
 * With `href` the rest of the subject links there (lists); without it, commit ids in the subject
 * link to their commits (the commit page).
 */
function subjectHtml(r: Repo, subject: string, href?: string) {
  const parts = subject.split(/(#[1-9]\d{0,15}\b)/);
  return parts
    .map((part) => {
      const m = part.match(/^#([1-9]\d{0,15})$/);
      const kind = m && r.numbers.get(Number(m[1]));
      if (kind) return `<a ${selectionHref(`${r.base}/${kind}/${m![1]}`)}>${escape(part)}</a>`;
      if (!part) return "";
      if (!href) return linkIds(r, escape(part));
      return `<a ${selectionHref(href)}>${escape(part)}</a>`;
    })
    .join("");
}

// One commit can supply every row of a directory or ref list, as well as
// the header on every file. Leave oversized fields on the commit page.
const SUMMARY_LIMIT = 512;
const LONG_SUBJECT = "View long commit subject";

function linkedSubject(r: Repo, c: Commit, url: string) {
  return c.subject.length <= SUMMARY_LIMIT ? subjectHtml(r, c.subject, url)
    : `<a ${selectionHref(url)}>${LONG_SUBJECT}</a>`;
}

function plainSubject(c: Commit) {
  return c.subject.length <= SUMMARY_LIMIT ? escape(c.subject) : LONG_SUBJECT;
}

/** A commit message body as HTML: escaped, with its commit ids and #numbers linked. */
function messageHtml(r: Repo, body: string) {
  return linkIds(r, escape(body)).replace(/(?<![&\w])#([1-9]\d{0,15})\b/g, (whole, n: string) => {
    const kind = r.numbers.get(Number(n));
    return kind ? `<a ${selectionHref(`${r.base}/${kind}/${n}`)}>${whole}</a>` : whole;
  });
}

const MARKDOWN = /\.(md|markdown|mdown)$/i;
const isSymlink = (entry: TreeEntry) => entry.mode === "120000";

function lastChange(r: Repo, path: string) {
  if (!r.tip) throw new Error("Cannot render file history without a default tip");
  return r.commits.get(r.last.get(path) ?? r.tip.oid) ?? r.tip;
}

const digest = (...fields: unknown[]) => createHash("sha256").update(JSON.stringify(fields)).digest("hex");

/** The key names the page (including any filter and page number).
 * Include the inputs that can change the fragment behind that key. */
export function pageSources(r: Repo) {
  // A sibling outside a cached subtree can move any ancestor onto another
  // page. Keep legacy cache keys when every breadcrumb still uses page one.
  function breadcrumbPages(path: string) {
    const pages: [number, number][] = [];
    if (r.containingPages.size) {
      for (let at = path; at; at = parentDir(at)) {
        const n = r.containingPages.get(at);
        if (n) pages.push([at.length, n]);
      }
    }
    return pages;
  }
  // Markdown resolves relative paths and images against the tip, and #numbers against the forge.
  const images = createHash("sha256");
  for (const oid of r.raw) images.update(oid);
  const markdownLinks = digest("record-links-v5", r.tip?.oid, [...r.numbers], images.digest("hex"));
  // Only the last change to a live path can link back from a commit diff.
  // Group once in native tree order so a push elsewhere leaves the commit
  // reusable without downloading its diff to discover the link targets.
  const byCommit = new Map<string, TreeEntry[]>();
  for (const entry of r.entries.values()) {
    if (entry.type !== "blob") continue;
    const id = r.last.get(entry.path);
    if (!id) continue;
    const files = byCommit.get(id);
    if (files) files.push(entry);
    else byCommit.set(id, [entry]);
  }
  // Migrate just the cached fragments that used to repeat oversized text.
  // Directory rows have a subject but no author. Ordinary IDs stay byte-identical.
  const summaryId = (c: Commit) => c.subject.length > SUMMARY_LIMIT || c.author.name.length > SUMMARY_LIMIT
    ? `summary-v1:${c.oid}` : c.oid;
  const subjectLinks = (c: Commit) => c.subject.length <= SUMMARY_LIMIT && c.subject.includes("#")
    ? subjectHtml(r, c.subject, `${r.base}/commit/${c.oid}`) : null;
  const plan = (m: MilestoneListItem) => [m.number, m.title, m.state, m.due_at, m.open_issues, m.closed_issues];
  // Hash one validated record at a time. A long thread can span many native
  // replies. Its version alone cannot establish the links or attribution.
  const discussion = (kind: string, record: unknown) => createHash("sha256")
    .update(JSON.stringify([kind, r.base, r.branch, r.importer, markdownLinks, record]));
  return {
    issue(h: IssueHistory, targets: ReadonlySet<string>, milestones: ReadonlyMap<number, Milestone>) {
      const hash = discussion(threadLayout("issue", h.events.length), h.issue);
      const current = h.issue.milestone === null ? undefined : milestones.get(h.issue.milestone);
      if (current) hash.update(JSON.stringify(plan(current)));
      for (const event of h.events) {
        const a = event.action;
        // Removed references and earlier assignments still appear in the timeline.
        const link = a.name === "set-milestone" ? milestones.has(a.milestone!) :
          a.name === "add-cross-reference" || a.name === "remove-cross-reference"
            ? issueReference(r, targets, a.target_kind!, a.target_id!) : null;
        hash.update(JSON.stringify([event, h.excerpts?.get(event.version), link]));
      }
      return hash.digest("hex");
    },
    pull(h: PullHistory, comparison: PullDiff | undefined) {
      const { data, merge } = h.pull;
      const hash = discussion(threadLayout("pull", h.comments.length), h.pull);
      const diff = comparison && "base" in comparison ? comparison : undefined;
      const ids = merge ? [merge.source_tip, merge.target_tip_before, merge.base_tip, merge.merge_commit] : [];
      if (data) ids.push(data.source_tip, data.target_tip);
      if (diff) ids.push(diff.base);
      hash.update(JSON.stringify(ids.map(id => r.commits.has(id))));
      for (const comment of h.comments) {
        hash.update(JSON.stringify([comment, diff?.fileByComment?.get(comment.version)]));
      }
      if (diff && data) {
        const range = pullCommits(r, data.source_tip, diff.base);
        hash.update(JSON.stringify([diff.base, range.complete, range.commits.map(summaryId)]));
        for (const file of diff.files) hash.update(JSON.stringify([file, diffFileHref(file, { repo: r })]));
      } else if (comparison && "omitted" in comparison) {
        hash.update(JSON.stringify(comparison.omitted));
      }
      return hash.digest("hex");
    },
    history(ids: string[]) {
      // Verified Git IDs commit to the subjects, author dates and parents.
      return digest("history-v1", COMMITS_PER_PAGE, r.branch, r.tip !== null, r.counts.commits, ids.map(id => {
        const c = r.commits.get(id);
        return c ? summaryId(c) : id;
      }));
    },
    milestones(items: MilestoneListItem[], page: number, counts: ListCounts) {
      return digest("plans-v1", ISSUES_PER_PAGE, counts, items.length, listRows(items, page).map(plan));
    },
    records(items: ListItem[], page: number, counts: ListCounts, milestone?: Milestone) {
      // Do not copy a discussion body or a shared milestone description
      // into the digest once per row. Only the first member page shows it.
      const heading = milestone && [plan(milestone), page === 1 ? milestone.body : null];
      const rows = listRows(items, page).map(i => [
        i.number, i.title, i.state, i.mergeOnly, i.labels, i.comments, i.principal,
        i.prov && [i.prov.login, i.prov.createdAt],
        !milestone && i.milestone ? [i.milestone.number, i.milestone.title] : null,
      ]);
      return digest("records-v1", ISSUES_PER_PAGE, counts, items.length, heading, rows);
    },
    files() {
      // The verified root fixes the set of blob paths. The whole-tree
      // reader enforces their component byte order before we get here.
      return digest("file-finder-v1", r.tip?.tree);
    },
    directory(dir: TreeEntry | undefined, readme?: TreeEntry) {
      // The tree commits to the child names, modes and IDs. The last-change
      // window supplies the history displayed on the directory and each row.
      const path = dir?.path ?? "";
      const last = lastChange(r, path);
      // Only multi-page listings need a new layout. All pages share the
      // tree and last-change inputs, while each has its own storage key.
      const layout = directoryPages(r, path) > 1 ? `directory-paged-v1-${FILES_PER_PAGE}`
        : readme && readme.size > INLINE_LINES ? "directory-v3" : "directory-v2";
      const rows = r.children.get(path)?.map(e => {
        const id = r.last.get(e.path);
        const c = id && r.commits.get(id);
        return c && c.subject.length > SUMMARY_LIMIT ? summaryId(c) : id;
      });
      return digest(layout, r.name, r.branch, dir?.oid ?? r.tip?.tree, readme?.path, readme?.size,
        readme && MARKDOWN.test(readme.path) ? markdownLinks : subjectLinks(last),
        summaryId(last), rows, ...breadcrumbPages(path));
    },
    blob(entry: TreeEntry) {
      const last = lastChange(r, entry.path);
      return digest(
        entry.size > INLINE_LINES ? "source-windows-v1" : "source-breadcrumbs-v1",
        entry.oid, entry.size, r.name, r.branch, r.raw.has(entry.oid), summaryId(last),
        subjectLinks(last),
        // The same bytes can be a file or a link. A match can appear or disappear
        // in a later tree without changing the link or its last-change commit.
        isSymlink(entry) ? ["symlink-v1", r.tip?.tree] : MARKDOWN.test(pathLabel(entry.path)) ? markdownLinks : null,
        ...breadcrumbPages(entry.path),
      );
    },
    commit(c: Commit) {
      // Reuse the renderer's own resolution of potentially ambiguous abbreviated IDs.
      const files = byCommit.get(c.oid);
      const hash = createHash("sha256").update(JSON.stringify(["native-diff-v4", subjectHtml(r, c.subject),
        messageHtml(r, c.body), c.parents.map(id => r.commits.has(id)), files ? r.branch : null]));
      // A single import can account for the entire live tree.
      if (files) for (const { path, mode, oid } of files) hash.update(JSON.stringify([path, mode, oid]));
      return hash.digest("hex");
    },
  };
}

function linkContext(r: Repo, dir: string): LinkContext {
  return {
    base: r.base,
    branch: r.branch,
    dir,
    lookup: (path) => {
      const e = r.entries.get(path);
      return e ? { oid: e.oid, type: isSymlink(e) ? "symlink" : e.type } : undefined;
    },
    numbers: (n) => r.numbers.get(n),
    hasRaw: (oid) => r.raw.has(oid),
  };
}

const treeUrl = (r: Repo, path: string) => pathUrl(r, "tree", path);
const blobUrl = (r: Repo, path: string) => pathUrl(r, "blob", path);
export const rawUrl = (r: Repo, oid: string, path: string) =>
  `${r.base}/raw/${oid}/${encodeURIComponent(pathLabel(path.slice(path.lastIndexOf("/") + 1)))}`;

function componentHtml(key: string) {
  const badge = hasBytePath(key) ? '<span class="badge">bytes</span> ' : "";
  return badge + escape(pathLabel(key));
}

function pathHtml(key: string) {
  return hasBytePath(key) ? key.split("/").map(componentHtml).join("/") : escape(key);
}

/** The newest commit touching `path`, as the bar above a file list or file. */
function lastCommitBar(r: Repo, path: string, extra = "") {
  const c = lastChange(r, path);
  const by = c.author.name.length <= SUMMARY_LIMIT ? `${avatar(c.author.name)}<span class="who">${escape(c.author.name)}</span>`
    : `<span class="who">Long author name omitted</span>`;
  return `<div class="boxhead"><div class="headline">${by}<span class="msg">${linkedSubject(r, c, `${r.base}/commit/${c.oid}`)}</span></div><div class="right"><span class="meta">${shaLink(r, c.oid)} · ${date(c.committer.time)}</span>${extra}</div></div>`;
}

function crumbs(r: Repo, path: string, isFile: boolean) {
  const parts = path ? path.split("/") : [];
  let at = "";
  const out = [`<a ${selectionHref(parentUrl(r, parts[0] ?? ""))}>${escape(r.name)}</a>`];
  parts.forEach((part, i) => {
    at = at ? `${at}/${part}` : part;
    const lastPart = i === parts.length - 1;
    out.push(`<span class="sep">/</span>`);
    out.push(lastPart ? `<b>${componentHtml(part)}</b>` : `<a ${selectionHref(parentUrl(r, at + "/" + parts[i + 1]))}>${componentHtml(part)}</a>`);
  });
  const copy = hasBytePath(path)
    ? `<button type="button" class="btn small" data-copy="${pathHex(path)}" aria-label="Copy path as hex">${ICON.copy} Copy path as hex</button>`
    : `<button type="button" class="btn small" data-copy="${escape(path)}" aria-label="Copy path">${ICON.copy}</button>`;
  return `<h1 class="path"><span class="branchsel">${ICON.branch}${escape(r.branch)}</span>${out.join("")}${isFile ? copy : ""}</h1>`;
}

const parentDir = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf("/")));

const FILES_PER_PAGE = 250;

export function containingPages(children: Repo["children"]) {
  const pages = new Map<string, number>();
  for (const entries of children.values()) {
    for (let i = FILES_PER_PAGE; i < entries.length; i++) {
      pages.set(entries[i]!.path, Math.floor(i / FILES_PER_PAGE) + 1);
    }
  }
  return pages;
}

function parentUrl(r: Repo, path: string) {
  const page = r.containingPages.get(path);
  return treeUrl(r, parentDir(path)) + (page ? "?page=" + page : "");
}

export function directoryPages(r: Repo, dir: string) {
  return Math.max(1, Math.ceil((r.children.get(dir)?.length ?? 0) / FILES_PER_PAGE));
}

function fileTable(r: Repo, dir: string, page = 1) {
  const rows: string[] = [];
  if (dir) {
    // Fixed layout uses the first row. Keep its cells aligned even when the
    // commit column is hidden on narrow screens.
    rows.push(`<tr class="up"><td class="n"><a ${selectionHref(parentUrl(r, dir))} aria-label="Parent directory">${ICON.dir}<span>..</span></a></td><td class="m"></td><td class="t"></td></tr>`);
  }
  const start = (page - 1) * FILES_PER_PAGE;
  for (const e of r.children.get(dir)?.slice(start, start + FILES_PER_PAGE) ?? []) {
    const name = componentHtml(e.path.slice(dir ? dir.length + 1 : 0));
    const oid = r.last.get(e.path);
    const c = oid ? r.commits.get(oid) : undefined;
    let link: string;
    if (e.type === "tree") link = `<a ${selectionHref(treeUrl(r, e.path))}>${ICON.dir.replace("<svg", '<svg class="d"')}<span>${name}</span></a>`;
    else if (e.type === "commit") link = `<span class="sub-mod" title="Submodule at ${e.oid}">${ICON.submodule.replace("<svg", '<svg class="d"')}<span>${name} @ ${short(e.oid)}</span></span>`;
    else if (isSymlink(e)) link = `<a ${selectionHref(blobUrl(r, e.path))}>${ICON.link}<span>${name}</span><span class="badge">symlink</span></a>`;
    else link = `<a ${selectionHref(blobUrl(r, e.path))}>${ICON.file.replace("<svg", '<svg class="f"')}<span>${name}</span></a>`;
    const subject = c ? plainSubject(c) : "";
    const title = c && c.subject.length <= SUMMARY_LIMIT ? ` title="${subject}"` : "";
    const msg = c ? `<a ${commitHref(r, c.oid)}${title}>${subject}</a>` : "";
    rows.push(`<tr><td class="n">${link}</td><td class="m">${msg}</td><td class="t">${c ? date(c.committer.time) : ""}</td></tr>`);
  }
  const nav = pager(treeUrl(r, dir), page, directoryPages(r, dir), undefined, ["Previous", "Next"]);
  return `${nav}<table class="files" aria-label="Files in ${escape(pathLabel(dir) || r.name)}"><tbody>${rows.join("")}</tbody></table>`;
}

const README = /^readme(\.(md|markdown|mdown|txt|rst))?$/i;
export function readmeOf(r: Repo, dir: string) {
  const kids = (r.children.get(dir) ?? []).filter((e) =>
    e.type === "blob" && !isSymlink(e) && e.size >= 0 && e.size <= MAX_INLINE_TEXT &&
    README.test(e.path.slice(dir ? dir.length + 1 : 0)));
  return kids.find((e) => MARKDOWN.test(e.path)) ?? kids[0];
}

/** Match the file view before decoding. Empty text is a valid preview. */
export function readmeText(data: Uint8Array): string | null {
  return isBinary(data) ? null : new TextDecoder().decode(data);
}

export type ReadmePreview = { entry: TreeEntry; text: string | null };

/** The README (or any Markdown) document as a box. */
export function documentBox(r: Repo, entry: TreeEntry, text: string | null, heading: string) {
  const dir = parentDir(entry.path);
  const body = text === null
    ? `<p class="note">Binary file, ${bytes(entry.size)}. Open the file to download it.</p>`
    : manyLines(text)
      ? `<p class="note">This document has over ${grouped(INLINE_LINES)} lines. <a ${selectionHref(blobUrl(r, entry.path))}>Open the file</a> to read it in sections.</p>`
      : MARKDOWN.test(entry.path)
        ? `<div class="md">${markdown(text, linkContext(r, dir))}</div>`
        : `<div class="md"><pre>${escape(text)}</pre></div>`;
  return `<section class="box readme" aria-label="${escape(heading)}"><div class="boxhead">${ICON.book}<a ${selectionHref(blobUrl(r, entry.path))} class="who">${escape(heading)}</a></div>${body}</section>`;
}

/* ---------------------------------------------------------------- languages */

const LANGS: Record<string, [string, string]> = {
  rs: ["Rust", "#dea584"], ts: ["TypeScript", "#3178c6"], tsx: ["TypeScript", "#3178c6"], mts: ["TypeScript", "#3178c6"], js: ["JavaScript", "#f1e05a"],
  mjs: ["JavaScript", "#f1e05a"], cjs: ["JavaScript", "#f1e05a"], jsx: ["JavaScript", "#f1e05a"], py: ["Python", "#3572A5"], sh: ["Shell", "#89e051"],
  bash: ["Shell", "#89e051"], go: ["Go", "#00ADD8"], c: ["C", "#8a8f98"], h: ["C", "#8a8f98"], cc: ["C++", "#f34b7d"], cpp: ["C++", "#f34b7d"],
  hpp: ["C++", "#f34b7d"], html: ["HTML", "#e34c26"], css: ["CSS", "#663399"], scss: ["SCSS", "#c6538c"], lean: ["Lean", "#4c7bd9"], java: ["Java", "#b07219"],
  kt: ["Kotlin", "#A97BFF"], swift: ["Swift", "#F05138"], rb: ["Ruby", "#701516"], php: ["PHP", "#4F5D95"], cs: ["C#", "#178600"], lua: ["Lua", "#5b7bd6"],
  zig: ["Zig", "#ec915c"], nix: ["Nix", "#7e7eff"], hs: ["Haskell", "#5e5086"], ml: ["OCaml", "#ef7a08"], ex: ["Elixir", "#6e4a7e"], sql: ["SQL", "#e38c00"],
  wgsl: ["WGSL", "#1a5e9a"], glsl: ["GLSL", "#5686a5"], tla: ["TLA+", "#4b0079"], v: ["Coq", "#d0b68c"], dart: ["Dart", "#00B4AB"], scala: ["Scala", "#c22d40"],
  ps1: ["PowerShell", "#3d6ec2"], mk: ["Makefile", "#427819"], dockerfile: ["Dockerfile", "#384d54"], wat: ["WebAssembly", "#7a5ef0"], proto: ["Protocol Buffer", "#5a8dd6"],
};

export function languages(entries: Iterable<TreeEntry>) {
  const totals = new Map<string, [number, string]>();
  let all = 0;
  for (const e of entries) {
    if (e.type !== "blob" || isSymlink(e) || e.size <= 0) continue;
    const name = pathLabel(e.path.slice(e.path.lastIndexOf("/") + 1));
    const ext = name === "Makefile" ? "mk" : name === "Dockerfile" ? "dockerfile" : name.includes(".") ? name.slice(name.lastIndexOf(".") + 1).toLowerCase() : "";
    const lang = Object.hasOwn(LANGS, ext) ? LANGS[ext] : undefined;
    if (!lang) continue;
    const prev = totals.get(lang[0]) ?? [0, lang[1]];
    prev[0] += e.size;
    totals.set(lang[0], prev);
    all += e.size;
  }
  const sorted = [...totals.entries()].sort((a, b) => b[1][0] - a[1][0] || a[0].localeCompare(b[0]));
  const out: { name: string; color: string; share: number }[] = [];
  let other = 0;
  for (const [name, [n, color]] of sorted) {
    const share = all ? n / all : 0;
    if (out.length < 6 && share >= 0.005) out.push({ name, color, share });
    else other += share;
  }
  if (other > 0.0005) out.push({ name: "Other", color: "#5b6576", share: other });
  return out;
}

function languageSection(langs: ReturnType<typeof languages>) {
  if (!langs.length) return "";
  const pct = (s: number) => (s * 100 >= 10 ? (s * 100).toFixed(0) : (s * 100).toFixed(1));
  return `<section><h2>Languages</h2><div class="langbar" role="img" aria-label="${escape(langs.map((l) => `${l.name} ${pct(l.share)}%`).join(", "))}">${langs
    .map((l) => `<span style="flex:${l.share.toFixed(4)};background:${l.color}"></span>`)
    .join("")}</div><ul class="langs">${langs.map((l) => `<li><i style="background:${l.color}"></i><b>${escape(l.name)}</b> ${pct(l.share)}%</li>`).join("")}</ul></section>`;
}

/* ---------------------------------------------------------------- code pages */

export interface HomeExtras {
  readme?: ReadmePreview;
  issues: { open: number; closed: number };
  milestones: number;
  pulls: { open: number; closed: number };
  generatedAt: string;
}

export function home(r: Repo, x: HomeExtras): Fragment {
  const langs = languages(r.entries.values());
  const files = [...r.entries.values()].filter((e) => e.type === "blob").length;
  const toolbar = `<div class="toolbar"><span class="branchsel">${ICON.branch}${escape(r.branch)}</span><a class="stat" ${selectionHref(`${r.base}/branches/`)}>${ICON.branch}<b>${grouped(r.counts.branches)}</b> ${r.counts.branches === 1 ? "branch" : "branches"}</a><a class="stat" ${selectionHref(`${r.base}/tags/`)}>${ICON.tag}<b>${grouped(r.counts.tags)}</b> ${r.counts.tags === 1 ? "tag" : "tags"}</a><span class="grow"></span><a class="stat" ${selectionHref(r.base + "/commits/")}>${ICON.history}<b>${grouped(r.counts.commits)}</b> commits</a></div>`;
  const list = r.tip
    ? `<div class="box">${lastCommitBar(r, "")}${fileTable(r, "")}</div>`
    : `<div class="box"><p class="note">The default branch <code>${escape(r.branch)}</code> has no commits yet. Files will appear here after its first commit.</p></div>`;
  const readme = x.readme ? documentBox(r, x.readme.entry, x.readme.text, x.readme.entry.path) : "";
  // The description already stands under the repository name, so About lists facts only.
  const about = `<section class="about"><h2>About</h2><ul class="facts">
${r.upstream ? `<li>${ICON.link}<a href="${escape(r.upstream)}" rel="nofollow noopener">${escape(r.upstream.replace(/^https:\/\//, ""))}</a></li>` : ""}
<li>${ICON.history}<a ${selectionHref(r.base + "/commits/")}><b>${grouped(r.counts.commits)}</b> commits on ${escape(r.branch)}</a></li>
${r.tip ? `<li>${ICON.file}<span><b>${grouped(files)}</b> files at the tip</span></li>` : ""}
<li>${ICON.issue}<a ${selectionHref(r.base + "/issues/")}><b>${grouped(x.issues.open)}</b> open, <b>${grouped(x.issues.closed)}</b> closed issues</a></li>
<li>${ICON.milestone}<a ${selectionHref(r.base + "/milestones/")}><b>${grouped(x.milestones)}</b> ${x.milestones === 1 ? "milestone" : "milestones"}</a></li>
<li>${ICON.pull}<a ${selectionHref(r.base + "/pulls/")}><b>${grouped(x.pulls.open)}</b> open, <b>${grouped(x.pulls.closed)}</b> closed pull requests</a></li>
</ul></section>`;
  const tip = r.tip ? ` ${escape(r.branch)} is <a ${commitHref(r, r.tip.oid)}><code>${short(r.tip.oid)}</code></a>.` : "";
  const prov = `<section><h2>Where this comes from</h2><p class="prov">These pages are generated directly from FrankenGit's <code>fg serve-http</code> native source and forge APIs at ${date(Date.parse(x.generatedAt) / 1000, false)}, with no Git mirror.${tip} Issues and pull requests come from the forge's own API.</p></section>`;
  return {
    title: r.description ? `${r.owner}/${r.name}: ${r.description}` : `${r.owner}/${r.name}`,
    tab: "code",
    html: `<div class="cols"><div class="stack">${toolbar}${list}${readme}</div><aside>${about}${languageSection(langs)}${prov}</aside></div>`,
  };
}

export function tree(r: Repo, dir: string, readme?: ReadmePreview, page = 1): Fragment {
  return {
    title: `${pathLabel(dir) || r.name} at ${r.branch}${page > 1 ? `, page ${page}` : ""}`,
    tab: "code",
    html: `${crumbs(r, dir, false)}<div class="stack"><div class="box">${lastCommitBar(r, dir)}${fileTable(r, dir, page)}</div>${page === 1 && readme ? documentBox(r, readme.entry, readme.text, readme.entry.path.slice(dir.length + 1)) : ""}</div>`,
  };
}

/** Full previews and individual lines both respect the inline byte limit. */
export const MAX_INLINE_TEXT = 1_500_000;
const INLINE_LINES = 4000;
const WINDOW_LINES = 500;
const WINDOW_BYTES = 128 * 1024;

function manyLines(text: string) {
  let next = 0;
  for (let i = 0; i < INLINE_LINES; i++) {
    next = text.indexOf("\n", next) + 1;
    if (!next) return false;
  }
  return next < text.length;
}

// Each pair points at the beginning of a complete line in the raw blob.
// Include an exclusive sentinel. Never count a trailing LF as a new row.
function codeWindows(data: Uint8Array) {
  const windows: [number, number][] = [[1, 0]];
  let first = 1, offset = 0, line = 1;
  for (let at = 0; at < data.length; line++) {
    const end = data.indexOf(10, at) + 1 || data.length;
    if (line > first && (line - first >= WINDOW_LINES || end - offset > WINDOW_BYTES)) {
      windows.push([line, at]);
      first = line;
      offset = at;
    }
    at = end;
  }
  windows.push([line, data.length]);
  return windows;
}

function codeTable(lines: string[]) {
  return `<div class="codewrap"><table class="code"><tbody>${lines
    .map((l, i) => `<tr id="L${i + 1}"><td class="ln"><a href="#L${i + 1}" data-n="${i + 1}">${i + 1}</a></td><td class="lc">${l || " "}</td></tr>`)
    .join("")}</tbody></table></div>`;
}

function windowedCode(data: Uint8Array, raw: string) {
  const windows = codeWindows(data);
  const [next, end] = windows[1]!;
  const count = windows.at(-1)![0] - 1;
  const lines = end > MAX_INLINE_TEXT ? ["Line too long to display. Open Raw to read it."]
    : codeLines(new TextDecoder().decode(data.subarray(0, end)).replaceAll("\r\n", "\n"), "", false);
  const html = `<div data-windows="${JSON.stringify(windows)}" data-raw="${escape(raw)}" data-limit="${MAX_INLINE_TEXT}">
    <div class="code-nav" role="group" aria-label="Browse lines">
      <button class="btn small" type="button" data-prev disabled>Previous</button>
      <span class="meta" data-range>Lines 1–${grouped(next - 1)} of ${grouped(count)}</span>
      <button class="btn small" type="button" data-next disabled>Next</button>
      <label>Line <input required type="number" min="1" max="${count}" inputmode="numeric" data-line></label>
      <button class="btn small" type="button" data-go>Go</button>
      <span role="status" data-notice></span></div>
    <noscript><p class="note">Open Raw to read the entire file.</p></noscript>${codeTable(lines)}</div>`;
  return { count, html };
}
const IMAGE = /\.(png|jpe?g|gif|webp|ico|bmp|avif|svg)$/i;

export function isBinary(data: Uint8Array) {
  const n = Math.min(data.length, 8000);
  for (let i = 0; i < n; i++) if (data[i] === 0) return true;
  return false;
}

/** Cross-reference an entry already in this verified tree. Never ask the forge
 * or the host to follow a link, and never interpret its bytes as a URL. */
function matchingEntry(r: Repo, path: string, target: string): string {
  if (!target || target.startsWith("/") || target.includes("\\") || /^[a-z][a-z0-9+.-]*:/i.test(target)) return "";
  let dir = parentDir(path);
  const parts = target.split("/");
  for (const [i, part] of parts.entries()) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (!dir) return "";
      dir = parentDir(dir);
      continue;
    }
    const key = dir ? dir + "/" + part : part;
    const entry = r.entries.get(key);
    // Check each prefix before reducing any later "..". Even a trailing
    // slash requires a real directory, and a second link is never a match.
    if (!entry || isSymlink(entry) || entry.type === "commit") return "";
    if (entry.type === "blob") {
      return i === parts.length - 1 ? `<a ${selectionHref(blobUrl(r, key))}>View matching file</a>` : "";
    }
    dir = key;
  }
  return `<a ${selectionHref(treeUrl(r, dir))}>View matching directory</a>`;
}

function symlinkBody(r: Repo, path: string, data: Uint8Array | null) {
  if (data === null || data.length > 4096) return '<p class="note">Link target too large to display.</p>';
  if (!data.length) return '<p class="note">Empty link target.</p>';
  const raw = Buffer.from(data);
  const text = raw.toString("utf8");
  // HTML or the clipboard can silently alter control characters. Preserve
  // those and non-UTF-8 targets as exact hex, distinct from literal escapes.
  const controls = /[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(text);
  const hex = controls || !Buffer.from(text).equals(raw);
  const value = hex ? raw.toString("hex") : text;
  const match = controls ? "" : matchingEntry(r, path, pathKey(raw));
  return `<div class="symlink"><span class="meta">Target${hex ? " (hex)" : ""}</span><code>${escape(value)}</code>${copyButton(value, hex ? "Copy target as hex" : "Copy target")}${match}</div>`;
}

export function blob(r: Repo, entry: TreeEntry, data: Uint8Array | null): Fragment {
  const path = entry.path;
  const name = pathLabel(path.slice(path.lastIndexOf("/") + 1));
  // Raw content is shared by OID. The suggested name determines its media type.
  const download = isSymlink(entry) ? name + ".symlink" : name;
  const raw = r.raw.has(entry.oid) ? rawUrl(r, entry.oid, download) : undefined;
  const actions = raw ? `<a class="btn small" href="${raw}">Raw</a><a class="btn small" href="${raw}" download="${escape(download)}">Download</a>` : "";
  const size = data ? data.length : Math.max(0, entry.size);
  let meta = bytes(size);
  let body: string;
  let toggle = "";
  if (isSymlink(entry)) {
    meta = `Symbolic link · ${bytes(size)}`;
    body = symlinkBody(r, path, data);
  } else if (IMAGE.test(name) && raw) {
    body = `<div class="raw-img"><img src="${raw}" alt="${escape(name)}" decoding="async"></div>`;
  } else if (data !== null && isBinary(data)) {
    body = `<p class="note">Binary file, ${bytes(size)}. ${raw ? `<a href="${raw}" download="${escape(name)}">Download it</a>.` : "It is not shown."}</p>`;
  } else if (data === null || (!raw && data.length > MAX_INLINE_TEXT)) {
    body = `<p class="note">This file is ${bytes(size)}, too large to show here. ${raw ? `<a href="${raw}">View it raw</a>.` : ""}</p>`;
  } else {
    const oversized = data.length > MAX_INLINE_TEXT;
    const text = oversized ? "" : new TextDecoder().decode(data);
    if (raw && (oversized || manyLines(text))) {
      const preview = windowedCode(data, raw);
      meta = `${plural(preview.count, "line")} · ${bytes(data.length)} · Plain text`;
      body = preview.html;
    } else {
      const lines = codeLines(text, name);
      const count = text === "" ? 0 : lines.length;
      const lang = languageName(name);
      meta = `${plural(count, "line")} · ${bytes(data.length)}${lang ? ` · ${escape(lang)}` : ""}`;
      const table = codeTable(lines);
      if (MARKDOWN.test(name)) {
        const dir = parentDir(path);
        toggle = `<div class="seg" role="tablist"><a href="#preview" data-view="preview" aria-current="true">Preview</a><a href="#code" data-view="code">Code</a></div>`;
        body = `<div data-pane="preview"><div class="md">${markdown(text, linkContext(r, dir))}</div></div><div data-pane="code" hidden>${table}</div>`;
      } else body = count ? table : `<p class="note">This file is empty.</p>`;
    }
  }
  return {
    title: `${pathLabel(path)} at ${r.branch}`,
    tab: "code",
    html: `${crumbs(r, path, true)}<div class="stack"><div class="box">${lastCommitBar(r, path)}</div><div class="box"><div class="boxhead blobhead">${toggle}<span class="fname">${escape(name)}</span><span class="meta">${meta}</span><div class="right">${actions}</div></div>${body}</div></div>`,
  };
}

/* ---------------------------------------------------------------- history */

export const COMMITS_PER_PAGE = 50;

function pager(base: string, page: number, pages: number, state?: "open" | "closed",
  [previous, following]: ["Newer", "Older"] | ["Previous", "Next"] = ["Newer", "Older"]) {
  if (pages <= 1) return "";
  const href = (p: number) => {
    const query = new URLSearchParams();
    if (state === "closed") query.set("state", state);
    if (p > 1) query.set("page", String(p));
    // A stored list can belong to several frames. Bind its continuations
    // alongside the row links when the Worker serves the selected frame.
    return selectionHref(base + (query.size ? "?" + query : ""));
  };
  const prev = page > 1 ? `<a class="btn" ${href(page - 1)} rel="prev">${previous}</a>` : `<span class="btn" aria-disabled="true">${previous}</span>`;
  const next = page < pages ? `<a class="btn" ${href(page + 1)} rel="next">${following}</a>` : `<span class="btn" aria-disabled="true">${following}</span>`;
  return `<nav class="pager" aria-label="Pages">${prev}<span>Page ${grouped(page)} of ${grouped(pages)}</span>${next}</nav>`;
}

function personLine(p: Person, verb: string) {
  return `${avatar(p.name, " sm")}<span class="who">${escape(p.name)}</span> ${verb} ${date(p.time)}`;
}

function authorSummary(c: Commit) {
  return c.author.name.length <= SUMMARY_LIMIT ? personLine(c.author, "committed")
    : `Long author name omitted · ${date(c.author.time)}`;
}

export function commitList(r: Repo, list: Commit[], page: number, pages: number): Fragment {
  const days: [string, Commit[]][] = [];
  for (const c of list) {
    const key = dayKey(c.committer.time);
    const last = days[days.length - 1];
    if (last && last[0] === key) last[1].push(c);
    else days.push([key, [c]]);
  }
  const html = days
    .map(
      ([key, cs]) =>
        `<section class="day"><h3>${ICON.commit}Commits on ${dayLabel(key)}</h3><ul class="rows box">${cs
          .map(
            (c) =>
              `<li><div class="main"><a class="title" ${commitHref(r, c.oid)}>${plainSubject(c) || "<i>(no message)</i>"}</a><div class="sub">${authorSummary(c)}${c.parents.length > 1 ? ` · <span class="badge">merge</span>` : ""}</div></div><div class="side">${shaLink(r, c.oid)}${copyButton(c.oid, "Copy full commit id")}</div></li>`,
          )
          .join("")}</ul></section>`,
    )
    .join("");
  const head = `<div class="toolbar"><span class="branchsel">${ICON.branch}${escape(r.branch)}</span><span class="stat"><b>${grouped(r.counts.commits)}</b> commits, newest first</span></div>`;
  return {
    title: page > 1 ? `Commits on ${r.branch}, page ${page}` : `Commits on ${r.branch}`,
    tab: "commits",
    html: head + (r.tip ? html + pager(`${r.base}/commits/`, page, pages)
      : `<p class="note">The default branch has no commits yet.</p>`),
  };
}

/* ---------------------------------------------------------------- one commit */

/** Diffs beyond these are listed but not drawn. */
const MAX_DRAWN_FILES = 300;

// Colons cannot occur in Markdown heading slugs. Both sides of a context
// line can have a comment, so the target belongs to its line-number cell.
const reviewId = (file: number, side: string, line: number) => `review:${file}:${side}:${line}`;

function diffTable(f: FileDiff, file: number, targets?: ReadonlySet<string>) {
  const cell = (side: "before" | "after", n: number) => {
    const id = targets?.size ? reviewId(file, side, n) : "";
    return `<td class="${side === "before" ? "o" : "w"}"${id && targets?.has(id) ? ` id="${id}"` : ""}>${n}</td>`;
  };
  const rows: string[] = [];
  for (const h of f.hunks) {
    rows.push(`<tr class="h"><td class="o"></td><td class="w"></td><td class="c" colspan="2">${escape(h.header)}</td></tr>`);
    let o = h.oldStart;
    let w = h.newStart;
    for (const l of h.lines) {
      const text = escape(l.text) || " ";
      if (l.t === "+") rows.push(`<tr class="a"><td class="o"></td>${cell("after", w++)}<td class="s">+</td><td class="c">${text}</td></tr>`);
      else if (l.t === "-") rows.push(`<tr class="d">${cell("before", o++)}<td class="w"></td><td class="s">-</td><td class="c">${text}</td></tr>`);
      else if (l.t === "\\") rows.push(`<tr class="e"><td class="o"></td><td class="w"></td><td class="s"></td><td class="c">${escape(l.text)}</td></tr>`);
      else rows.push(`<tr>${cell("before", o++)}${cell("after", w++)}<td class="s"></td><td class="c">${text}</td></tr>`);
    }
  }
  if (f.omitted) rows.push(`<tr class="e"><td class="o"></td><td class="w"></td><td class="s"></td><td class="c">${plural(f.omitted, "more changed line")} not shown</td></tr>`);
  return rows.length ? `<div class="codewrap"><table class="dtab"><tbody>${rows.join("")}</tbody></table></div>` : "";
}

function submoduleRow(id: string, added: boolean) {
  const side = added ? "new" : "old";
  return `<div class="gitlink ${side}"><span class="${added ? "plus" : "minus"}">${added ? "+" : "−"}</span><span>Submodule commit <code>${escape(id)}</code></span>${copyButton(id, `Copy ${side} submodule commit id`)}</div>`;
}

function diffBlocks(a: number, d: number) {
  const total = a + d;
  if (!total) return "";
  const greens = Math.round((a / total) * 5);
  return `<span class="blocks" aria-hidden="true">${"<i class=a></i>".repeat(greens)}${"<i class=d></i>".repeat(5 - greens)}</span>`;
}

const STATUS: Record<FileDiff["status"], string> = { added: "added", deleted: "deleted", modified: "", renamed: "renamed", copied: "copied", mode: "mode" };

/** Changed files a page lists by name; past this the list ends with a count. */
const MAX_LISTED_FILES = 3000;

interface DiffContext {
  repo: Repo;
  /** Commit pages are cached. Pull comparisons use the recorded result directly. */
  commit?: string;
}

// A path alone can point at different bytes or a symlink in the displayed tree.
// Pull comparisons are read on every run. Cached commits must also obey the
// last-change condition used by pageSources.
function diffFileHref(file: FileDiff, context?: DiffContext) {
  if (!context || !file.newBlob) return "";
  const r = context.repo;
  if (context.commit !== undefined && r.last.get(file.newPath) !== context.commit) return "";
  const entry = r.entries.get(file.newPath);
  if (entry?.type !== "blob" || entry.oid !== file.newBlob || entry.mode !== file.newMode) return "";
  return ` ${selectionHref(blobUrl(r, file.newPath))} title="View matching file on ${escape(r.branch)}"`;
}

export function diffSection(files: FileDiff[], note = "", targets?: ReadonlySet<string>, context?: DiffContext) {
  const adds = files.reduce((n, f) => n + f.additions, 0);
  const dels = files.reduce((n, f) => n + f.deletions, 0);
  // A patch that was not read (too large) has paths but no counts or hunks: the page lists the
  // paths under one note instead of drawing a section per file.
  const unread = files.find((f) => f.notDrawn)?.notDrawn;
  const counts = (f: FileDiff) => (unread ? "" : `<span class="plus">+${grouped(f.additions)}</span><span class="minus">−${grouped(f.deletions)}</span>`);
  const pathOf = (f: FileDiff) => (f.status === "deleted" ? f.oldPath : f.newPath);
  const listed = files.slice(0, MAX_LISTED_FILES);
  const unlisted = files.length - listed.length;
  const toc = files.length > 1 || (unread && files.length)
    ? `<details class="filetoc box"${files.length <= 30 || unread ? " open" : ""}><summary class="boxhead">${plural(files.length, "changed file")}</summary><ul>${listed
        .map((f, i) => {
          const mark = f.status === "added" ? '<span class="plus">+</span>' : f.status === "deleted" ? '<span class="minus">−</span>' : "<span>·</span>";
          // Prefer the patch. If only the path is listed, offer an exact file match.
          const href = !unread && i < MAX_DRAWN_FILES ? ` href="#diff-${i}"` : diffFileHref(f, context);
          return `<li><a${href}>${mark}<span>${pathHtml(pathOf(f))}</span>${counts(f)}</a></li>`;
        })
        .join("")}${unlisted ? `<li class="more">and ${plural(unlisted, "more file")}</li>` : ""}</ul></details>`
    : "";
  if (unread) {
    const stats = `<p class="stats">${note}<b>${plural(files.length, "changed file")}</b>.</p>`;
    return `${stats}<div class="box"><p class="note">${escape(unread)} The changed files are listed below.</p></div>${toc}`;
  }
  const blocks = files
    .slice(0, MAX_DRAWN_FILES)
    .map((f, i) => {
      const path = pathOf(f);
      const href = diffFileHref(f, context);
      const result = href ? `<a${href}>${pathHtml(path)}</a>` : pathHtml(path);
      const label = f.status === "renamed" || f.status === "copied" ? `${pathHtml(f.oldPath)} → ${result}` : result;
      const copy = hasBytePath(path) ? copyButton(pathHex(path), "Copy path as hex") : "";
      const badge = STATUS[f.status] ? `<span class="badge ${f.status}">${STATUS[f.status]}</span>` : "";
      const mode = f.oldMode && f.newMode && f.oldMode !== f.newMode ? `<span class="badge">${f.oldMode} → ${f.newMode}</span>` : "";
      let body = diffTable(f, i, targets);
      if (f.binary) body += `<p class="note">Binary, or larger than 1 MiB: the change is not drawn.</p>`;
      if (f.oldGitlink) body = submoduleRow(f.oldGitlink, false) + body;
      if (f.newGitlink) body += submoduleRow(f.newGitlink, true);
      if (!body) body = `<p class="note">${f.status === "renamed" ? "File renamed without changes." : mode || f.status === "mode" ? "Mode changed." : "Empty file."}</p>`;
      return `<section class="box diff" id="diff-${i}"><div class="diffhead">${badge}<span class="p">${label}</span>${copy}${mode}${counts(f)}${diffBlocks(f.additions, f.deletions)}</div>${body}</section>`;
    })
    .join("");
  const rest = files.length > MAX_DRAWN_FILES ? `<div class="box"><p class="note">The other ${plural(files.length - MAX_DRAWN_FILES, "changed file")} ${files.length - MAX_DRAWN_FILES === 1 ? "is" : "are"} listed above but not drawn: a page draws at most ${MAX_DRAWN_FILES}.</p></div>` : "";
  const stats = `<p class="stats">${note}Showing <b>${plural(files.length, "changed file")}</b> with <span class="plus">${plural(adds, "addition")}</span> and <span class="minus">${plural(dels, "deletion")}</span>.</p>`;
  return stats + toc + blocks + rest;
}

/** Message lines beyond which a commit page folds the message. */
const MESSAGE_FOLD_LINES = 16;

export function commitPage(r: Repo, c: Commit, files: FileDiff[] | null): Fragment {
  // A long message is folded to its first lines; the checkbox unfolds it without script.
  const lines = c.body ? c.body.split("\n").length : 0;
  const message = c.body ? messageHtml(r, c.body) : "";
  const body = !c.body
    ? ""
    : lines > MESSAGE_FOLD_LINES
      ? `<div class="cbody"><input type="checkbox" id="cbody-more" class="sr"><pre>${message}</pre><label for="cbody-more" class="btn small"><span class="more">Show all ${grouped(lines)} lines</span><span class="less">Show less</span></label></div>`
      : `<pre>${message}</pre>`;
  const authorLine = personLine(c.author, "authored");
  const committer = c.committer.name !== c.author.name || c.committer.email !== c.author.email ? ` · <span class="who">${escape(c.committer.name)}</span> committed ${date(c.committer.time)}` : "";
  const parents = c.parents.length
    ? `<span>${c.parents.length === 1 ? "parent" : `${c.parents.length} parents`} ${c.parents.map((p) => commitReference(r, p)).join(" ")}</span>`
    : `<span>root commit</span>`;
  const note = c.parents.length > 1 ? "Merge commit: the changes below are against its first parent. " : "";
  const changes = files === null ? `<p class="note">${note}This commit has too many changed paths to list.</p>`
    : diffSection(files, note, undefined, { repo: r, commit: c.oid });
  return {
    title: `${c.subject || "(no message)"} · ${short(c.oid)}`,
    tab: "commits",
    description: `Commit ${c.oid} by ${c.author.name}`,
    html: `<article><div class="box"><div class="commit-hero"><h1>${subjectHtml(r, c.subject) || "<i>(no message)</i>"}</h1>${body}</div><div class="commit-meta"><span class="byline">${authorLine}${committer}</span><span class="right">${parents}<span>commit <code class="sha">${c.oid}</code></span>${copyButton(c.oid, "Copy full commit id")}</span></div></div>${changes}</article>`,
  };
}

/* ---------------------------------------------------------------- refs */

// Index only requested targets. Git tags identify objects, so never pick one
// filename arbitrarily when several paths share the same object.
function tagLocations(r: Repo, refs: ForgeRef[]) {
  const paths = new Map<string, TreeEntry | null>();
  for (const { tag } of refs) {
    if (tag && tag.kind !== "commit") paths.set(tag.target, null);
  }
  if (paths.size) {
    for (const entry of r.entries.values()) {
      const previous = paths.get(entry.oid);
      if (previous === undefined) continue;
      if (previous) paths.delete(entry.oid); // Further matches cannot restore uniqueness.
      else paths.set(entry.oid, entry);
    }
  }
  return (tag: ForgeRef["tag"]) => {
    if (!tag || tag.kind === "commit") return;
    if (tag.kind === "tree" && tag.target === r.tip?.tree) return treeUrl(r, "");
    const entry = paths.get(tag.target);
    if (entry?.type === tag.kind) return pathUrl(r, tag.kind, entry.path);
  };
}

function tagDetails(oid: string, tag: NonNullable<ForgeRef["tag"]>) {
  const id = (label: string, value: string) =>
    `<div class="sub tag-id"><span>${label}</span><code>${escape(value)}</code>${copyButton(value, `Copy ${label} ID`)}</div>`;
  const target = id(tag.kind, tag.target);
  if (!tag.depth) return target;
  const depth = tag.depth === 1 ? "1 annotation" : `${tag.depth} annotations`;
  const preview = tag.subject === null ? "<i>Message preview unavailable</i>" : escape(tag.subject);
  return `<div class="sub"><span class="badge">${depth}</span><bdi>${preview}</bdi></div>${id("tag", oid)}${target}`;
}

const REFS_PER_PAGE = 100;

/** Sort the verified inventory and resolve unique tag paths once for the entire list. */
export function refList(r: Repo, refs: ForgeRef[], kind: "branches" | "tags") {
  const isBranch = kind === "branches";
  const prefix = isBranch ? "refs/heads/" : "refs/tags/";
  const defaultRef = isBranch ? prefix + r.branch : undefined;
  const location = isBranch ? undefined : tagLocations(r, refs);
  const ordered = refs
    .filter((x) => refStartsWith(x.name, prefix))
    .map(ref => {
      const c = ref.tag && ref.tag.kind !== "commit" ? undefined : r.commits.get(ref.tag?.target ?? ref.oid);
      return { ref, c, isDefault: ref.name === defaultRef };
    })
    .sort((a, b) => {
      if (a.isDefault !== b.isDefault) return a.isDefault ? -1 : 1;
      // Stable ties preserve the inventory's Git byte order across locales.
      if (!a.c || !b.c) return a.c ? -1 : b.c ? 1 : 0;
      return b.c.committer.time - a.c.committer.time;
    });
  const n = ordered.length;
  const pages = Math.max(1, Math.ceil(n / REFS_PER_PAGE));
  const subset = (page: number) => ordered.slice((page - 1) * REFS_PER_PAGE, page * REFS_PER_PAGE);
  const target = (ref: ForgeRef, c?: Commit) => c ? `${r.base}/commit/${c.oid}` : location?.(ref.tag);
  function source(page: number) {
    // Verified commit IDs bind the displayed subject and committer. The
    // destination of a #number or a tagged path can still change independently.
    return digest("ref-list-v1", r.base, kind, REFS_PER_PAGE, page, n,
      subset(page).map(({ ref, c, isDefault }) => {
        const url = target(ref, c);
        const links = c && c.subject.length <= SUMMARY_LIMIT && c.subject.includes("#")
          ? subjectHtml(r, c.subject, url) : null;
        return [ref, isDefault, url, links];
      }));
  }
  function render(page: number): Fragment {
    const rows = subset(page).map(({ ref, c, isDefault }) => {
      const name = typeof ref.name === "string" ? escape(ref.name.slice(prefix.length))
        : `<span class="badge">ref hex</span> ${escape(ref.name.hex)}`;
      const dflt = isDefault ? ' <span class="default">default</span>' : "";
      const url = target(ref, c);
      let sub = "";
      if (c && url) {
        const subject = linkedSubject(r, c, url);
        const by = c.committer.name.length <= SUMMARY_LIMIT ? personLine(c.committer, "")
          : `Long committer name omitted · ${date(c.committer.time)}`;
        sub = `<div class="sub">${subject} · ${by}</div>`;
      }
      const label = `${isBranch ? ICON.branch : ICON.tag} ${name}`;
      const title = url ? `<a class="title" ${selectionHref(url)}>${label}</a>` : `<span class="title">${label}</span>`;
      const details = ref.tag ? tagDetails(ref.oid, ref.tag) : "";
      let side = "";
      if (isBranch) {
        const id = c && url ? shaLink(r, c.oid) : `<code>${escape(ref.oid)}</code>`;
        side = `<div class="side">${id}</div>`;
      }
      return `<li class="refrow"><div class="main">${title}${dflt}${details}${sub}</div>${side}</li>`;
    });
    const label = n === 1 ? (isBranch ? "branch" : "tag") : kind;
    const warning = !isBranch && n ? '<span class="meta">Tag signatures are not verified.</span>' : "";
    const header = `<div class="toolbar"><span class="stat"><b>${grouped(n)}</b> ${label}</span>${warning}</div>`;
    const body = n ? `<ul class="rows box">${rows.join("")}</ul>` : `<div class="box"><p class="note">No ${kind}.</p></div>`;
    const nav = pager(`${r.base}/${kind}/`, page, pages, undefined, ["Previous", "Next"]);
    return { title: isBranch ? "Branches" : "Tags", tab: kind, html: header + body + nav };
  }
  return { pages, source, render };
}

/* ---------------------------------------------------------------- issues and pull requests */

export const ISSUES_PER_PAGE = 50;
export const THREAD_ROWS = 50;
// Keep single-page cache hits. A previous, unsplit long thread must be
// rendered again even though its first page still has the original key.
const threadLayout = (kind: string, rows: number) =>
  rows > THREAD_ROWS ? `${kind}-paged-v1-${THREAD_ROWS}` : `${kind}-v1`;
type ListCounts = { open: number; closed: number };

function listRows<T>(items: T[], page: number): T[] {
  return items.slice((page - 1) * ISSUES_PER_PAGE, page * ISSUES_PER_PAGE);
}

/**
 * The GitHub import's attribution block of a record, when the record is the import's own: the
 * importing principal wrote it. Anyone else's copy of such a block is ordinary text, so no one can
 * appear under another login's name or date by pasting one.
 */
export function provenance(r: Repo, actor: string | null | undefined, body: unknown): Imported | undefined {
  if (!r.importer || actor !== r.importer || typeof body !== "string") return undefined;
  return imported(body);
}

/** Who opened a record, for display: the imported GitHub login, or the forge principal. */
function opener(principal: string | null, prov: Pick<Imported, "login"> | undefined, width = 8) {
  if (prov?.login) return { name: prov.login, html: `<span class="who">${escape(prov.login)}</span>` };
  if (prov) return { name: "unknown", html: `<span class="who">unknown GitHub user</span>` };
  const p = principal ? `principal ${principal.slice(0, width)}` : "unknown";
  return { name: p, html: `<span class="who" title="${escape(principal ?? "")}">${escape(p)}</span>` };
}

const isoSeconds = (iso: string | undefined) => {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  return Number.isFinite(ms) ? ms / 1000 : undefined;
};

const text = (v: unknown) => (typeof v === "string" && v ? v : undefined);
const field = (o: unknown, key: string) => (o !== null && typeof o === "object" ? text((o as Record<string, unknown>)[key]) : undefined);
const branchName = (ref: string | null | undefined) => (ref ?? "").replace(/^refs\/heads\//, "");

/**
 * The import's records among a pull request's comments (forge.ts observations()). Only a pull
 * request the importing principal opened has any: on anyone else's, every comment is ordinary.
 */
export const pullRecords = (r: Repo, h: PullHistory) => observations(h.comments, r.importer && h.pull.opened_by === r.importer ? r.importer : undefined);

/** An imported pull request's GitHub side, from the import's own record of the pull request. */
export interface PullImport {
  prov: Imported;
  authorId?: string;
  mergedAt?: string;
  /** The GitHub branch it was to merge into, and the branch ("owner:name") it came from. */
  base?: string;
  head?: string;
  merged: boolean;
}

export function pullImport(r: Repo, h: PullHistory, seen = pullRecords(r, h)): PullImport | undefined {
  const meta = seen.find((o) => o?.kind === "pull-metadata")?.record;
  if (!meta || !githubLink(meta.html_url)) return undefined;
  return {
    prov: { url: meta.html_url, login: field(meta.user, "login"), createdAt: text(meta.created_at), closedAt: text(meta.closed_at), body: text(meta.body) ?? "" },
    authorId: field(meta.user, "id"),
    mergedAt: text(meta.merged_at),
    base: field(meta.base, "ref"),
    head: field(meta.head, "label") ?? field(meta.head, "ref"),
    merged: meta.merged === true,
  };
}

/** How many comments a pull request's page shows: the import's record of the pull request itself is not one. */
export function pullCommentCount(r: Repo, h: PullHistory, seen = pullRecords(r, h)): number {
  let count = 0;
  for (const record of seen) if (record !== null && record?.kind !== "pull-metadata") count++;
  return count;
}

function importedTime(o: Observation) {
  return isoSeconds(text(o.kind === "review" ? o.record.submitted_at : o.record.created_at));
}

/** One imported discussion comment, review or inline review comment, under its GitHub author. */
function importedPost(r: Repo, o: Observation, authorId: string | undefined, when: number | undefined) {
  const x = o.record;
  const name = field(x.user, "login");
  const by = name ? { name, html: `<span class="who">${escape(name)}</span>` } : { name: "unknown", html: `<span class="who">unknown GitHub user</span>` };
  const url = githubLink(x.html_url) ? x.html_url : undefined;
  const badge = name && authorId && field(x.user, "id") === authorId ? ` <span class="badge">author</span>` : "";
  const body = text(x.body) ?? "";
  if (o.kind === "review") {
    const state = text(x.state)?.toLowerCase().replace(/_/g, " ");
    const what = `reviewed on GitHub${state ? `: ${escape(state)}` : ""}`;
    if (body.trim()) return post(r, by, when, body, url, `${badge} <span class="badge">${what}</span>`);
    const source = url ? ` · <a class="imported" href="${escape(url)}" rel="nofollow noopener">imported from GitHub</a>` : "";
    return eventLine(ICON.comment, "", `${by.html} ${what}${when ? ` ${date(when)}` : ""}${source}`);
  }
  const path = o.kind === "inline-review-comment" ? text(x.path) : undefined;
  return post(r, by, when, body, url, `${badge}${path ? ` <span class="meta">on <code>${escape(path)}</code></span>` : ""}`);
}

function stateIcon(kind: "issues" | "pulls", state: string) {
  if (kind === "issues") return state === "open" ? `<span class="st-open">${ICON.issue}</span>` : `<span class="st-closed">${ICON.issueClosed}</span>`;
  if (state === "merged") return `<span class="st-merged">${ICON.merged}</span>`;
  return state === "open" ? `<span class="st-open">${ICON.pull}</span>` : `<span class="st-declined">${ICON.pullClosed}</span>`;
}

export interface ListItem {
  number: number;
  title: string;
  mergeOnly?: boolean;
  state: string;
  labels: string[];
  comments: number;
  principal: string | null;
  prov?: Pick<Imported, "login" | "createdAt">;
  milestone?: Milestone;
}

export type MilestoneListItem = Pick<Milestone, "number" | "title" | "state" | "due_at" | "open_issues" | "closed_issues">;

function milestoneLink(r: Repo, m: MilestoneListItem) {
  return `<a class="milestone-link" ${selectionHref(`${r.base}/milestones/${m.number}`)}>#${m.number} ${escape(m.title)}</a>`;
}

function milestoneProgress(m: MilestoneListItem) {
  const total = m.open_issues + m.closed_issues;
  const status = m.state === "closed" ? "Milestone closed" : "Milestone open";
  const label = total ? `${grouped(m.closed_issues)} of ${plural(total, "issue")} closed` : "No issues assigned";
  const meter = total ? `<progress aria-label="Issues closed" max="${total}" value="${m.closed_issues}"></progress>` : "";
  return `<div class="milestone-progress">${status}${m.due_at === null ? "" : ` · Due ${date(m.due_at, false)}`}${meter}<span>${label}</span></div>`;
}

function stateLinks(path: string, state: "open" | "closed", counts: ListCounts,
  kind: "issues" | "pulls" | "milestones") {
  const open = kind === "milestones" ? ICON.milestone : stateIcon(kind, "open");
  const closed = kind === "pulls" ? ICON.merged : ICON.issueClosed;
  return `<div class="seg"><a ${selectionHref(path)}${state === "open" ? ' aria-current="page"' : ""}>${open}${grouped(counts.open)} Open</a><a ${selectionHref(path + "?state=closed")}${state === "closed" ? ' aria-current="page"' : ""}>${closed}${grouped(counts.closed)} Closed</a></div>`;
}

export function milestoneList(r: Repo, items: MilestoneListItem[], state: "open" | "closed", page: number,
  counts: ListCounts): Fragment {
  const path = r.base + "/milestones/";
  const pages = Math.max(1, Math.ceil(items.length / ISSUES_PER_PAGE));
  const rows = listRows(items, page).map(m =>
    `<li><div class="main">${milestoneLink(r, m)}${milestoneProgress(m)}</div></li>`).join("");
  const heading = `<div class="ihead milestone"><a ${selectionHref(r.base + "/issues/")}>All issues</a><h1>Milestones</h1></div>`;
  const list = rows ? `<ul class="rows box plans">${rows}</ul>`
    : `<div class="box"><p class="note">No ${state} milestones.</p></div>`;
  return {
    title: `${state === "open" ? "Open" : "Closed"} milestones${page > 1 ? `, page ${page}` : ""}`,
    tab: "issues",
    html: `${heading}<div class="toolbar">${stateLinks(path, state, counts, "milestones")}</div>${list}${pager(path, page, pages, state, ["Previous", "Next"])}`,
  };
}

export function recordList(r: Repo, kind: "issues" | "pulls", items: ListItem[], state: "open" | "closed", page: number,
  counts: ListCounts, milestone?: Milestone): Fragment {
  const pages = Math.max(1, Math.ceil(items.length / ISSUES_PER_PAGE));
  const shown = listRows(items, page);
  const noun = kind === "issues" ? "issue" : "pull request";
  const path = milestone ? `${r.base}/milestones/${milestone.number}` : `${r.base}/${kind}/`;
  const index = r.base + "/milestones/" + (milestone?.state === "closed" ? "?state=closed" : "");
  const plans = kind === "issues" ? `<a class="btn" ${selectionHref(index)}>${ICON.milestone}Milestones</a>` : "";
  const heading = milestone ? `<div class="ihead milestone"><a ${selectionHref(r.base + "/issues/")}>All issues</a>
    <h1>${escape(milestone.title)} <span>Milestone #${milestone.number}</span></h1>${milestoneProgress(milestone)}
    ${page === 1 && milestone.body ? `<div class="milestone-body">${escape(milestone.body)}</div>` : ""}</div>` : "";
  const rows = shown
    .map((it) => {
      const who = opener(it.principal, it.prov);
      const when = isoSeconds(it.prov?.createdAt);
      const labels = it.labels.map(labelPill).join(" ");
      const comments = it.comments ? `<span class="side meta" title="${plural(it.comments, "comment")}">${ICON.comment}${grouped(it.comments)}</span>` : "";
      const attribution = it.mergeOnly ? "Merged without a pull request" :
        `#${it.number} opened${when ? ` ${date(when)}` : ""} by ${who.html}${it.prov ? ` · <span class="imported">imported from GitHub</span>` : ""}`;
      const group = it.milestone && !milestone ? ` · Milestone ${milestoneLink(r, it.milestone)}` : "";
      return `<li>${stateIcon(kind, it.state)}<div class="main"><a class="title" ${selectionHref(`${r.base}/${kind}/${it.number}`)}>${escape(it.title)}</a> ${labels}<div class="sub">${attribution}${group}</div></div>${comments}</li>`;
    })
    .join("");
  const empty = `<div class="box"><p class="note">${state === "open" ? `No open ${noun}s.` : `No closed ${noun}s.`}${kind === "pulls" && !counts.open && !counts.closed ? " This repository has no pull requests on the forge yet." : ""}</p></div>`;
  const title = milestone ? `${milestone.title} · Milestone #${milestone.number} · ${state === "closed" ? "Closed" : "Open"} issues`
    : `${kind === "issues" ? "Issues" : "Pull requests"}${state === "closed" ? " (closed)" : ""}`;
  return {
    title: title + (page > 1 ? `, page ${page}` : ""),
    tab: kind,
    html: `${heading}<div class="toolbar">${stateLinks(path, state, counts, kind)}${plans}</div>${shown.length ? `<ul class="rows box">${rows}</ul>` : empty}${pager(path, page, pages, state)}`,
  };
}

function postBody(r: Repo, body: string) {
  return body.trim() ? markdown(body, linkContext(r, "")) : `<p class="meta"><i>No description provided.</i></p>`;
}

function post(r: Repo, who: { name: string; html: string }, when: number | undefined, body: string, url: string | undefined, tag = "", location = "") {
  const source = url ? ` · <a class="imported" href="${escape(url)}" rel="nofollow noopener">imported from GitHub</a>` : "";
  return `<div class="post">${avatar(who.name)}<div class="box"><div class="boxhead">${who.html}${tag}<span class="meta">${when ? `commented ${date(when)}` : ""}${source}</span></div>${location}<div class="md">${postBody(r, body)}</div></div></div>`;
}

function eventLine(icon: string, cls: string, html: string) {
  return `<div class="event"><span class="dot ${cls}">${icon}</span><span>${html}</span></div>`;
}

// Link only to a page selected for this run. Never resolve a typed target
// through the bare #number lookup or turn the note into Markdown.
function issueReference(r: Repo, targets: ReadonlySet<string> | undefined, kind: IssueReference["target_kind"], id: string) {
  if (kind === "commit") {
    return r.commits.has(id)
      ? `<a ${commitHref(r, id)}>Commit <code>${short(id)}</code></a>`
      : `Commit <code>${escape(id)}</code>`;
  }
  if (kind === "discussion") return `Discussion #${escape(id)}`;
  const page = `${kind === "issue" ? "issues" : "pulls"}/${id}`;
  const label = `${kind === "issue" ? "Issue" : "Pull request"} #${escape(id)}`;
  return targets?.has(page) ? `<a ${selectionHref(`${r.base}/${page}`)}>${label}</a>` : label;
}

export function issuePages(r: Repo, h: IssueHistory, targets?: ReadonlySet<string>, milestones?: ReadonlyMap<number, Milestone>) {
  const is = h.issue;
  const width = principalWidth(h.events, is.opened_by);
  const actor = (id: string, prov?: Imported) => opener(id, prov, width);
  const openEvent = h.events.find((e) => e.action.name === "open");
  const openProv = openEvent ? provenance(r, openEvent.actor, openEvent.action.body) : provenance(r, is.opened_by, is.body);
  const who = actor(openEvent?.actor ?? is.opened_by, openProv);
  const openedAt = isoSeconds(openProv?.createdAt);
  // Only the opening event can attribute the original import. A replacement
  // description belongs to its editor, even if it contains an attribution block.
  const edit = h.events.findLast(e => e.action.name === "edit" && e.action.body !== undefined);
  // The importer emits one close for an already closed source issue. Later
  // reopen/close cycles belong to the native history.
  const originalClose = h.events.find(e => e.action.name === "close");
  const visibleDescription = edit ?? (openProv ? undefined : openEvent);
  const quotable = new Map<number, boolean>();
  const state = is.state === "open" ? `<span class="state open">${ICON.issue}Open</span>` : `<span class="state closed">${ICON.issueClosed}Closed</span>`;
  const related = is.cross_references.map(edge =>
    `<p>${issueReference(r, targets, edge.target_kind, edge.target_id)}${edge.note ? `<br>${escape(edge.note)}` : ""}</p>`).join("");
  const milestone = is.milestone === null ? undefined : milestones?.get(is.milestone);
  const plan = milestone ? `<p>${milestoneLink(r, milestone)}</p>${milestoneProgress(milestone)}` : is.milestone ? `<p>#${is.milestone}</p>` : "";
  const side = `<aside><section><h2>Labels</h2>${is.labels.length ? is.labels.map(labelPill).join(" ") : `<p class="meta">None</p>`}</section><section><h2>Assignees</h2>${is.assignees.length ? is.assignees.map((x) => `<p>${escape(x)}</p>`).join("") : `<p class="meta">None</p>`}</section>
    ${plan ? `<section><h2>Milestone</h2>${plan}</section>` : ""}
    ${related ? `<section><h2>Cross-references</h2>${related}</section>` : ""}<section><h2>On the forge</h2><p class="prov">Forge record version ${is.version}${is.locked ? ", locked" : ""}. ${openProv ? `Imported from <a href="${escape(openProv.url)}" rel="nofollow noopener">GitHub</a>; author names and dates here are the import's attribution text, not forge accounts.` : ""}</p></section></aside>`;
  const pages = Math.max(1, Math.ceil(h.events.length / THREAD_ROWS));
  function render(page: number): Fragment {
    const start = (page - 1) * THREAD_ROWS;
    const timeline: string[] = [];
    for (const e of h.events.slice(start, start + THREAD_ROWS)) {
      const a = e.action;
      if (a.name === "open") {
        timeline.push(edit
          ? post(r, actor(edit.actor), undefined, is.body, undefined, ` <span class="badge">edited description</span>`)
          : post(r, who, openedAt, openProv?.body ?? is.body, openProv?.url, ` <span class="badge">author</span>`));
      } else if (a.name === "comment" || a.name === "comment-anchored") {
        const prov = provenance(r, e.actor, a.body);
        quotable.set(e.version, !prov);
        const by = actor(e.actor, prov);
        const sameAuthor = e.actor === is.opened_by &&
          ((!openProv && !prov) || (openProv?.login && openProv.login === prov?.login));
        const author = sameAuthor ? ` <span class="badge">author</span>` : "";
        let location = "";
        if (a.name === "comment-anchored") {
          const anchor = a.anchor!;
          const excerpt = h.excerpts?.get(e.version);
          const target = h.events[anchor.target_version - 1]!;
          const description = target.action.name === "open" || target.action.name === "edit";
          // A reply can quote an earlier page. Only quote a currently visible
          // native body, never the import envelope or a replaced description.
          if (!quotable.has(target.version)) {
            quotable.set(target.version, description ? target === visibleDescription
              : !provenance(r, target.actor, target.action.body));
          }
          const quote = excerpt && quotable.get(target.version)
            ? `<code>${escape(excerpt.text)}</code>${excerpt.truncated ? "…" : ""}`
            : description && edit ? "Previous description" : "Imported text";
          location = `<div class="review-location">Reply on version ${target.version} · bytes [${anchor.byte_start}, ${anchor.byte_end})<br>${quote}
            <details><summary>Recorded anchor</summary>Anchor ID <code>${escape(anchor.anchor_id)}</code><br>Parse profile SHA-256 <code>${escape(anchor.parse_profile_sha256)}</code></details></div>`;
        }
        timeline.push(post(r, by, isoSeconds(prov?.createdAt), prov?.body ?? a.body!, prov?.url, author, location));
      } else if (a.name === "close") {
        const when = e === originalClose && e.actor === is.opened_by ? isoSeconds(openProv?.closedAt) : undefined;
        const reason = openProv?.stateReason === "not_planned" ? " as not planned" : openProv?.stateReason === "completed" ? " as completed" : "";
        timeline.push(eventLine(ICON.issueClosed, "closed", `<b>Closed</b>${when !== undefined ? `${reason} ${date(when)}` : ""}`));
      } else if (a.name === "reopen") {
        timeline.push(eventLine(ICON.issue, "open", `<b>Reopened</b>`));
      } else if (a.name === "set-milestone") {
        const number = a.milestone!;
        const target = milestones?.has(number)
          ? `<a ${selectionHref(`${r.base}/milestones/${number}`)}>#${number}</a>` : `#${number}`;
        timeline.push(eventLine(ICON.history, "", `${actor(e.actor).html} set milestone ${target} at version ${a.expected_milestone_version}`));
      } else if (a.name === "assign" || a.name === "unassign") {
        const ids = a.assignees!.map(id => `<code>${escape(id)}</code>`).join(", ");
        timeline.push(eventLine(ICON.history, "", `${actor(e.actor).html} ${a.name === "assign" ? "assigned" : "unassigned"} ${ids}`));
      } else if (a.name === "add-cross-reference" || a.name === "remove-cross-reference") {
        const add = a.name === "add-cross-reference";
        const target = issueReference(r, targets, a.target_kind!, a.target_id!);
        const note = add && a.note ? ` — ${escape(a.note)}` : "";
        timeline.push(eventLine(ICON.history, "", `${actor(e.actor).html} ${add ? "linked" : "unlinked"} ${target}${note}`));
      } else {
        const changes = [];
        if (a.name === "edit" && a.body !== undefined) changes.push(a.body ? "updated description" : "cleared description");
        if (a.name === "edit" && a.title !== undefined) changes.push(`renamed to ${escape(a.title)}`);
        if ((a.name === "edit" || a.name === "add-labels") && a.labels) changes.push(a.labels.length ? a.labels.map(labelPill).join(" ") : "cleared labels");
        const action = a.name === "clear-milestone" ? "cleared the milestone"
          : a.name === "add-labels" ? "added labels"
          : a.name === "lock" ? "locked the discussion"
          : a.name === "unlock" ? "unlocked the discussion" : "";
        const summary = a.name === "edit" ? changes.join(" · ") : [action, ...changes].join(" ");
        timeline.push(eventLine(ICON.history, "", `${actor(e.actor).html} ${summary}`));
      }
    }
    const nav = pager(`${r.base}/issues/${is.number}`, page, pages, undefined, ["Previous", "Next"]);
    return {
      title: `${is.title} · Issue #${is.number}${page === 1 ? "" : `, page ${page}`}`,
      tab: "issues",
      description: `Issue #${is.number}: ${is.title}`,
      html: `<div class="ihead"><h1>${escape(is.title)} <span>#${is.number}</span></h1><div class="sub">${state}<span>${who.html} opened this issue${openedAt !== undefined ? ` ${date(openedAt)}` : ""} · ${plural(is.comments, "comment")}</span></div></div><div class="cols"><div class="timeline">${timeline.join("")}${nav}</div>${side}</div>`,
    };
  }
  return { pages, render };
}

const comparisonOmission = {
  no_common_ancestor: "The recorded branches have no common ancestor.",
  multiple_merge_bases: "The recorded branches have multiple merge bases.",
  resource_limit: "The comparison exceeded the forge’s review limit.",
  repository_unavailable: "The recorded comparison is unavailable from the forge.",
};

// Use the same first-parent history that supplied the published commit pages.
// The current default branch may already include this PR, or be unrelated to it.
function pullCommits(r: Repo, source: string, base: string) {
  const newest: Commit[] = [];
  let next: string | undefined = source;
  while (next && next !== base && newest.length < 250) {
    const commit = r.commits.get(next);
    if (!commit) break;
    newest.push(commit);
    next = commit.parents[0];
  }
  return { commits: newest.reverse(), complete: next === base };
}

function reviewTarget(c: PullComment, comparison: PullDiff | undefined) {
  const file = comparison && "base" in comparison ? comparison.fileByComment?.get(c.version) : undefined;
  if (c.anchor && file !== undefined && file < MAX_DRAWN_FILES) return reviewId(file, c.anchor.side, c.anchor.line_start + 1);
}

function reviewLocation(c: PullComment, id: string | undefined, first: string) {
  const a = c.anchor;
  if (!a) return "";
  const name = pathHtml(pathKey(Buffer.from(a.path_hex, "hex")));
  const lines = `L${a.line_start + 1}${a.line_count > 1 ? "–L" + (a.line_start + a.line_count) : ""}`;
  const label = `<code><bdi>${name}</bdi> ${lines}</code>`;
  const href = id && (first ? selectionHref(`${first}#${id}`) : `href="#${id}"`);
  return `<div class="review-location"><span class="badge">${c.anchor_status === "exact" ? "Exact" : "Outdated"}</span>
    ${a.side === "before" ? "Before" : "After"} · ${href ? `<a ${href}>${label}</a>` : label}
    <details><summary>Original source · PR version ${a.pull_request_version}</summary>
    <div>Blob <code>${a.blob}</code> · mode ${a.mode} · bytes [${a.byte_start}, ${a.byte_end})</div>
    <div>${a.comparison === "direct" ? "Direct comparison" : "Merge base"} · <code>${a.compared_base}</code></div>
    <div>Source <code>${a.source_tip}</code> · ref hex <code>${a.source_ref_hex}</code></div>
    <div>Target <code>${a.target_tip}</code> · ref hex <code>${a.target_ref_hex}</code></div>
    <div>Path <code>hex ${a.path_hex}</code></div></details></div>`;
}

// Adjacent distinct IDs in lexical order give the longest shared prefix.
function principalWidth(events: readonly { actor: string }[], ...principals: (string | null)[]) {
  const actors = new Set(principals);
  for (const event of events) actors.add(event.actor);
  const ids = [...actors].filter((id): id is string => id !== null).sort();
  let width = 8;
  for (let i = 1; i < ids.length; i++) {
    while (width < 32 && ids[i]!.slice(0, width) === ids[i - 1]!.slice(0, width)) width++;
  }
  return width;
}

export function pullPages(r: Repo, h: PullHistory, comparison: PullDiff | undefined, seen = pullRecords(r, h)) {
  const p = h.pull;
  const ref = (name: string | null, hex: string) => `<code>${escape(name === null ? `hex ${hex}` : branchName(name))}</code>`;
  const oid = (id: string) => commitReference(r, id);
  if (p.merge_only && p.merge) {
    const m = p.merge;
    const title = `Merge receipt #${p.number}`;
    const receipt: Fragment = {
      title, tab: "pulls",
      html: `<div class="ihead"><h1>${title}</h1><div class="sub"><span class="state merged">${ICON.merged}Merged</span>
        <span>${ref(m.source_ref, m.source_ref_hex)} into ${ref(m.target_ref, m.target_ref_hex)} as ${oid(m.merge_commit)}</span></div></div>
        <p class="note">The forge recorded this merge without a pull request.</p>
        <ul class="rows box"><li>Source tip ${oid(m.source_tip)}</li><li>Previous target ${oid(m.target_tip_before)}</li><li>Merge base ${oid(m.base_tip)}</li></ul>`,
    };
    return { pages: 1, render: () => receipt };
  }
  const d = p.data;
  const range = d && comparison && "base" in comparison ? pullCommits(r, d.source_tip, comparison.base) : undefined;
  const commits = range?.commits ?? [];
  const imp = pullImport(r, h, seen);
  const prov = imp?.prov;
  const width = principalWidth(h.comments, p.opened_by, p.last_metadata_actor, p.labels_actor);
  const who = opener(p.opened_by, prov, width);
  const actor = (id: string | null) => prov && id && id === r.importer
    ? `<span class="who" title="${escape(id)}">importing account</span>`
    : opener(id, undefined, width).html;
  const title = d?.title ?? `Pull request ${p.number}`;
  const targets = new Set<string>();
  // Sort only the imported slots, before pagination. A native reply
  // between imports stays in place even when the imports change pages.
  type Row = { comment: PullComment; imported?: Observation; when?: number; parts: number; target?: string };
  const entries: Row[] = [];
  const slots: number[] = [];
  for (let i = 0; i < h.comments.length; i++) {
    const comment = h.comments[i]!;
    const imported = seen[i];
    if (imported === null || imported?.kind === "pull-metadata") continue;
    if (imported) {
      let parts = 1;
      while (seen[i + parts] === null) parts++;
      slots.push(entries.length);
      entries.push({ comment, imported, parts, when: importedTime(imported) });
    } else {
      // The patch is on page one. Give it targets for later replies too.
      const target = reviewTarget(comment, comparison);
      if (target) targets.add(target);
      entries.push({ comment, target, parts: 1 });
    }
  }
  const byTime = slots.map(i => entries[i]!).sort((a, b) =>
    (a.when ?? Number.MAX_SAFE_INTEGER) - (b.when ?? Number.MAX_SAFE_INTEGER));
  for (const [k, slot] of slots.entries()) entries[slot] = byTime[k]!;

  // Charge all native parts to the same page. The import profile limits
  // one reassembled observation to at most 33 parts.
  const starts = [0];
  let used = 0;
  for (const [i, row] of entries.entries()) {
    if (used && used + row.parts > THREAD_ROWS) {
      starts.push(i);
      used = 0;
    }
    used += row.parts;
  }
  const pages = starts.length;
  const first = `${r.base}/pulls/${p.number}`;
  const state = p.state === "open" ? `<span class="state open">${ICON.pull}Open</span>` : p.state === "merged" ? `<span class="state merged">${ICON.merged}Merged</span>` : `<span class="state declined">${ICON.pullClosed}Closed</span>`;
  const refs = d ? `${ref(d.target_ref, d.target_ref_hex)} ← ${ref(d.source_ref, d.source_ref_hex)}` : "";
  const branches = imp?.base && imp.head ? `<p class="prov">Originally into <code>${escape(imp.base)}</code> from <code>${escape(imp.head)}</code>.</p>` : "";
  const opened = isoSeconds(prov?.createdAt);
  const closed = isoSeconds(imp?.merged ? imp.mergedAt : prov?.closedAt);
  const outcome = imp?.merged ? "Merged" : closed !== undefined ? "Closed" : "";
  const original = prov ? `<section><h2>GitHub snapshot</h2>
    <p class="prov"><a href="${escape(prov.url)}" rel="nofollow noopener">Imported from GitHub</a>${opened !== undefined ? ` · Opened ${date(opened)}` : ""}${outcome ? ` · ${outcome}` : ""}${closed !== undefined ? ` ${date(closed)}` : ""}</p>
    ${branches}<p class="prov">Names and dates in the import are historical attribution.</p></section>` : "";
  const labels = p.labels.length ? p.labels.map(labelPill).join(" ") : `<p class="meta">${p.labels_version ? "Cleared" : "No labels set"}</p>`;
  const side = `<aside><section><h2>Labels</h2>${labels}
    ${p.labels_actor ? `<p class="prov">Label version ${p.labels_version} by ${actor(p.labels_actor)}</p>` : ""}</section>
    <section><h2>On the forge</h2><p class="prov">Forge record version ${p.version}. Discussion version ${h.comments.at(-1)?.version ?? 0}.</p>
    <p class="prov">Last metadata action by ${actor(p.last_metadata_actor)}</p></section>${original}</aside>`;

  function render(page: number): Fragment {
    const start = starts[page - 1];
    if (start === undefined) throw new RangeError("Missing pull discussion page");
    const timeline: string[] = [];
    // A close or retarget need not identify the writer of the description.
    if (page === 1) {
      timeline.push(`<div class="post"><span class="avatar" aria-hidden="true">${ICON.pull}</span><div class="box">
    <div class="boxhead"><b>Current description</b></div><div class="md">${postBody(r, d?.body ?? "")}</div></div></div>`);
    } else {
      timeline.push(`<a class="btn" ${selectionHref(first)}>View description and changes</a>`);
    }
    for (const row of entries.slice(start, starts[page])) {
      if (row.imported) {
        timeline.push(importedPost(r, row.imported, imp?.authorId, row.when));
      } else {
        const c = row.comment;
        const location = reviewLocation(c, row.target, page === 1 ? "" : first);
        timeline.push(post(r, opener(c.actor, undefined, width), undefined, c.body, undefined, "", location));
      }
    }
    if (page === pages) {
      if (p.merge) timeline.push(eventLine(ICON.merged, "closed", `<b>Merged</b> as ${oid(p.merge.merge_commit)}`));
      else if (p.state === "closed") timeline.push(eventLine(ICON.pullClosed, "", "<b>Closed</b>"));
    }
    const nav = pager(first, page, pages, undefined, ["Previous", "Next"]);
    const partial = range && !range.complete;
    const commitRows = page === 1 && commits.length
      ? `<section><h2 class="h2">${partial ? "Source history" : plural(commits.length, "commit")}</h2><ul class="rows box">${commits
          .map((c) => `<li><div class="main"><a class="title" ${commitHref(r, c.oid)}>${plainSubject(c)}</a><div class="sub">${authorSummary(c)}</div></div><div class="side">${shaLink(r, c.oid)}</div></li>`)
          .join("")}</ul></section>`
      : "";
    let filesHtml = "";
    if (page === 1 && d && comparison) {
      const tips = `Recorded target ${oid(d.target_tip)} · Recorded source ${oid(d.source_tip)}`;
      const detail = "omitted" in comparison
        ? `<p class="note">${comparisonOmission[comparison.omitted]}</p>`
        : `<p class="meta">Merge base ${oid(comparison.base)} → source ${oid(d.source_tip)}</p>${diffSection(comparison.files, "", targets, { repo: r })}`;
      const note = partial ? `<p class="note">The available first-parent history stops before reaching the merge base. This view includes up to 250 source commits.</p>` : "";
      filesHtml = `${note}<section><h2 class="h2">Files changed</h2><p class="meta">${tips}</p>${detail}</section>`;
    }
    return {
      title: `${title} · Pull request #${p.number}${page === 1 ? "" : `, page ${page}`}`,
      tab: "pulls",
      description: `Pull request #${p.number}: ${title}`,
      html: `<div class="ihead"><h1>${escape(title)} <span>#${p.number}</span></h1><div class="sub">${state}<span>Opened by ${who.html}${prov ? " on GitHub" : ""}</span><span>${refs}</span></div></div><div class="cols"><div class="stack"><div class="timeline">${timeline.join("")}${nav}</div>${commitRows}${filesHtml}</div>${side}</div>`,
    };
  }
  return { pages, render };
}
