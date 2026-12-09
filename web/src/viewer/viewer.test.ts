// Unit tests for the generated-page viewer: record splitting with its size bound, abbreviated-id
// resolution and linking, import provenance (issue blocks and the pull import's records), and the
// bounded diff section. Run: bun test src/viewer
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { observations, type PullComment, type PullHistory } from "./forge";
import { type Commit, splitOn } from "./git";
import { commitPage, diffSection, provenance, pullCommentCount, pullImport, pullPage, type Repo, resolveCommit } from "./pages";
import type { FileDiff } from "./render";

const bytes = (s: string) => new TextEncoder().encode(s);
async function* chunks(parts: string[]) {
  for (const p of parts) yield bytes(p);
}
async function split(parts: string[], sep: string, limit?: number) {
  const out: [string, boolean][] = [];
  for await (const r of splitOn(chunks(parts), bytes(sep), limit)) out.push([r.toString("utf8"), r.truncated === true]);
  return out;
}

describe("splitOn", () => {
  test("finds a separator split across chunks", async () => {
    expect(await split(["aa<SEP>bb<S", "EP>cc"], "<SEP>")).toEqual([["aa", false], ["bb", false], ["cc", false]]);
  });
  test("yields a leading empty record and no trailing one", async () => {
    expect(await split(["<SEP>x<SEP>"], "<SEP>")).toEqual([["", false], ["x", false]]);
  });
  test("keeps a partial separator at the end as data", async () => {
    expect(await split(["xyz<SE"], "<SEP>")).toEqual([["xyz<SE", false]]);
  });
  test("cuts a record over the limit to the limit and marks it", async () => {
    expect(await split(["abcdefgh<SEP>ij"], "<SEP>", 4)).toEqual([["abcd", true], ["ij", false]]);
    expect(await split(["ab", "cd", "ef<S", "EP>gh"], "<SEP>", 3)).toEqual([["abc", true], ["gh", false]]);
  });
  test("a record exactly at the limit is whole", async () => {
    expect(await split(["abc<SEP>"], "<SEP>", 3)).toEqual([["abc", false]]);
  });
  test("a truncated final record without a separator is still yielded", async () => {
    expect(await split(["abcdef"], "<SEP>", 2)).toEqual([["ab", true]]);
  });
  test("splits on a single byte", async () => {
    expect(await split(["a\0b\0", "c"], "\0")).toEqual([["a", false], ["b", false], ["c", false]]);
  });
});

const who = { name: "Ada", email: "ada@example.com", time: 1_700_000_000, tz: "+0000" };
const commit = (oid: string, body = ""): Commit => ({ oid, tree: "t".repeat(40), parents: [], author: who, committer: who, subject: "subject", body });

function repo(ids: string[], importer?: string): Repo {
  const commits = new Map(ids.map((id) => [id, commit(id)]));
  return {
    slug: "demo",
    base: "/forge/demo",
    owner: "o",
    name: "demo",
    description: "",
    branch: "main",
    tip: commit(ids[0]!),
    entries: new Map(),
    children: new Map(),
    last: new Map(),
    commits,
    ids: [...ids].sort(),
    importer,
    numbers: new Map([[7, "issues"]]),
    raw: new Set(),
    counts: { commits: ids.length, branches: 1, tags: 0 },
  };
}

const A = "abc1234" + "0".repeat(33);
const B = "abc1299" + "0".repeat(33);
const C = "def5678" + "1".repeat(33);

describe("resolveCommit", () => {
  const r = repo([A, B, C]);
  test("a unique prefix resolves", () => {
    expect(resolveCommit(r, "abc12340")).toBe(A);
    expect(resolveCommit(r, "def5")).toBe(C);
    expect(resolveCommit(r, C)).toBe(C);
  });
  test("an ambiguous or unknown prefix does not", () => {
    expect(resolveCommit(r, "abc12")).toBeUndefined();
    expect(resolveCommit(r, "fff")).toBeUndefined();
  });
});

describe("commit message links", () => {
  const r = repo([A, B, C]);
  test("ids that resolve to one commit and known issue numbers become links", () => {
    const html = commitPage(r, commit(C, "Reverts abc12340 and def5678; fixes #7, not #8 or 1234567."), []).html;
    expect(html).toContain(`<a class="cid" href="/forge/demo/commit/${A}">abc12340</a>`);
    expect(html).toContain(`href="/forge/demo/commit/${C}">def5678</a>`);
    expect(html).toContain(`href="/forge/demo/issues/7"`);
    expect(html).not.toContain(`/issues/8"`);
    // All digits: a number, not an id.
    expect(html).not.toContain(">1234567</a>");
  });
  test("message text is escaped", () => {
    const html = commitPage(r, commit(C, "<script>alert(1)</script> & more"), []).html;
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("&lt;script&gt;");
  });
});

describe("provenance", () => {
  const block = (url: string) => `Imported GitHub snapshot: ${url}\nnote\n\n~~~json\n{"source_author":{"login":"octo"},"created_at":"2026-01-02T03:04:05Z"}\n~~~\nBody text`;
  const url = "https://github.com/o/demo/issues/7";
  test("the importer's own record carries its attribution", () => {
    const p = provenance(repo([A], "importer"), "importer", block(url));
    expect(p?.login).toBe("octo");
    expect(p?.url).toBe(url);
    expect(p?.body).toBe("Body text");
  });
  test("anyone else's copy of the block is ordinary text", () => {
    expect(provenance(repo([A], "importer"), "someone-else", block(url))).toBeUndefined();
    expect(provenance(repo([A]), "importer", block(url))).toBeUndefined();
  });
  test("a source that is not a GitHub issue or pull request URL is refused", () => {
    expect(provenance(repo([A], "importer"), "importer", block("javascript:alert(1)"))).toBeUndefined();
    expect(provenance(repo([A], "importer"), "importer", block("https://evil.example/o/demo/issues/7"))).toBeUndefined();
  });
});

// The pull request import's encoding of one GitHub record as comments, as
// scripts/lib/github-pull-import-plan.mjs writes it (parts() and observation()).
const LEAD = "Historical attribution only; not native approval, authority or audit history.";
function recordComments(kind: string, record: Record<string, unknown>, actor = "importer"): PullComment[] {
  const json = JSON.stringify(record);
  const bytes = Buffer.from(json);
  const parts: string[] = [];
  for (let at = 0; at < bytes.length; ) {
    let end = Math.min(at + 32 * 1024, bytes.length);
    while (end < bytes.length && (bytes[end]! & 0xc0) === 0x80) end--;
    parts.push(bytes.subarray(at, end).toString("utf8"));
    at = end;
  }
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return parts.map((payload, i) => {
    const header = { schema: "frankengit-imported-github-observation-v1", capture_sha256: "0".repeat(64), repository: { id: "1", full_name: "o/demo" }, source_number: 9, kind, source_id: String(record.id), encoding: "utf8-json-fragment", sha256, part: i + 1, parts: parts.length };
    return { version: i, actor, body: `Imported GitHub ${kind}. ${LEAD}\n${JSON.stringify(header)}\n\n${payload}` };
  });
}

const META = {
  id: "900",
  number: 9,
  html_url: "https://github.com/o/demo/pull/9",
  user: { id: "1", login: "octo" },
  created_at: "2026-03-04T05:06:07Z",
  closed_at: "2026-03-05T05:06:07Z",
  merged: false,
  base: { ref: "main", sha: A },
  head: { label: "octo:fix/thing", ref: "fix/thing", sha: B },
};
const remark = (id: string, login: string, created: string, body: string) => ({ id, html_url: `https://github.com/o/demo/pull/9#issuecomment-${id}`, user: { id: "2", login }, created_at: created, body });

function pull(comments: PullComment[], openedBy = "importer"): PullHistory {
  return {
    pull: {
      number: 9,
      version: comments.length + 2,
      state: "closed",
      data: { source_ref: "refs/heads/import/github/pr-9/head", target_ref: "refs/heads/import/github/pr-9/base", source_tip: B, target_tip: A, title: "Fix the thing", body: "Original description" },
      opened_by: openedBy,
      merge: null,
      labels: [],
    },
    comments: comments.map((c, i) => ({ ...c, version: i })),
  };
}

describe("imported pull request records", () => {
  test("a whole record by the importer is read, and its later parts are taken", () => {
    // Over 32 KiB of multi-byte text, so parts end at a character boundary.
    const long = remark("5", "reviewer", "2026-03-04T06:00:00Z", "é".repeat(40_000));
    const comments = [...recordComments("pull-metadata", META), ...recordComments("discussion-comment", long)];
    expect(comments.length).toBe(4);
    const seen = observations(comments, "importer");
    expect(seen[0]).toEqual({ kind: "pull-metadata", record: META });
    expect(seen[1]).toEqual({ kind: "discussion-comment", record: long });
    expect(seen.slice(2)).toEqual([null, null]);
  });
  test("someone else's copy, an altered part, a missing part and an unknown kind stay ordinary comments", () => {
    expect(observations(recordComments("pull-metadata", META, "someone-else"), "importer")).toEqual([undefined]);
    expect(observations(recordComments("pull-metadata", META), undefined)).toEqual([undefined]);
    const altered = recordComments("pull-metadata", META);
    altered[0]!.body = altered[0]!.body.replace('"octo"', '"admin"');
    expect(observations(altered, "importer")).toEqual([undefined]);
    const split = recordComments("discussion-comment", remark("5", "reviewer", "2026-03-04T06:00:00Z", "x".repeat(70_000)));
    expect(split.length).toBe(3);
    expect(observations([split[0]!, split[2]!], "importer")).toEqual([undefined, undefined]);
    expect(observations(split.slice(0, 2), "importer")).toEqual([undefined, undefined]);
    expect(observations(recordComments("issue-event", META), "importer")).toEqual([undefined]);
  });
  test("the viewer reads what the importer writes", () => {
    const source = readFileSync(resolve(import.meta.dir, "../../../scripts/lib/github-pull-import-plan.mjs"), "utf8");
    expect(source).toContain("const body=`Imported GitHub ${kind}. " + LEAD + "\\n${JSON.stringify(header)}\\n\\n${payload}`;");
    expect(source).toContain("schema:'frankengit-imported-github-observation-v1'");
    expect(source).toContain("encoding:'utf8-json-fragment'");
    expect(source).toContain("Math.min(at+32*1024,bytes.length)");
  });
});

describe("pullPage", () => {
  const r = repo([A, B], "importer");
  const comments = [
    ...recordComments("pull-metadata", META),
    ...recordComments("discussion-comment", remark("6", "reviewer", "2026-03-04T08:00:00Z", "Second remark")),
    ...recordComments("discussion-comment", remark("5", "octo", "2026-03-04T07:00:00Z", "First remark")),
    ...recordComments("review", { id: "7", html_url: "https://github.com/o/demo/pull/9#pullrequestreview-7", user: { login: "maintainer" }, state: "CHANGES_REQUESTED", submitted_at: "2026-03-04T07:30:00Z", body: "" }),
    { version: 0, actor: "forge-user", body: "A note written on the forge after the import" },
  ];
  test("an imported pull request shows its GitHub authors, branches and comments in order, and no import JSON", () => {
    const html = pullPage(r, pull(comments), [], undefined).html;
    expect(html).toContain(`<span class="who">octo</span> wants to merge into <code>main</code> from <code>octo:fix/thing</code>`);
    expect(html).not.toContain("principal importe");
    expect(html).not.toContain("frankengit-imported-github-observation-v1");
    const order = ["Original description", "First remark", "reviewed on GitHub: changes requested", "Second remark", "A note written on the forge"].map((s) => html.indexOf(s));
    expect(order.every((at) => at >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(html).toContain(`href="https://github.com/o/demo/pull/9#issuecomment-5"`);
    expect(html).toContain("the forge branch <code>import/github/pr-9/head</code>, based on <code>import/github/pr-9/base</code>");
    expect(pullCommentCount(r, pull(comments))).toBe(4);
    expect(pullImport(r, pull(comments))?.prov).toMatchObject({ login: "octo", createdAt: META.created_at, closedAt: META.closed_at, body: "Original description" });
  });
  test("on a pull request someone else opened, the importer's records are not attribution", () => {
    const h = pull(comments, "someone-else");
    expect(pullImport(r, h)).toBeUndefined();
    expect(pullCommentCount(r, h)).toBe(comments.length);
    const html = pullPage(r, h, [], undefined).html;
    expect(html).toContain("principal someone-");
    expect(html).not.toContain("wants to merge into <code>main</code>");
  });
});

const file = (path: string, over: Partial<FileDiff> = {}): FileDiff => ({
  oldPath: path,
  newPath: path,
  status: "modified",
  binary: false,
  additions: 1,
  deletions: 0,
  hunks: [],
  omitted: 0,
  ...over,
});

describe("diffSection", () => {
  test("draws at most 300 files, links only those, and lists the rest", () => {
    const files = Array.from({ length: 305 }, (_, i) => file(`f${i}.txt`));
    const html = diffSection(files);
    expect(html.match(/class="box diff"/g)?.length).toBe(300);
    expect(html.match(/<li><a href="#diff-/g)?.length).toBe(300);
    expect(html.match(/<li><a>/g)?.length).toBe(5);
    expect(html).toContain("The other 5 changed files are listed above but not drawn");
  });
  test("a patch that was not read is one note and the list, without counts", () => {
    const why = "This patch is over 64 MiB, so its lines are not drawn.";
    const files = [file("big.jsonl", { additions: 0, notDrawn: why }), file("<b>.txt", { additions: 0, notDrawn: why })];
    const html = diffSection(files);
    expect(html).toContain(why);
    expect(html).not.toContain('class="box diff"');
    expect(html).not.toContain("addition");
    expect(html).toContain("&lt;b&gt;.txt");
    expect(html).toContain("<details class=\"filetoc box\" open>");
  });
});
