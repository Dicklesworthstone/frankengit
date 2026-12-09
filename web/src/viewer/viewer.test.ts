// Unit tests for the generated-page viewer: record splitting with its size bound, abbreviated-id
// resolution and linking, import provenance, and the bounded diff section. Run: bun test src/viewer
import { describe, expect, test } from "bun:test";
import { type Commit, splitOn } from "./git";
import { commitPage, diffSection, provenance, type Repo, resolveCommit } from "./pages";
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
