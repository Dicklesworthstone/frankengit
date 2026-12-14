// Unit tests for the generated-page viewer: record splitting with its size bound, abbreviated-id
// resolution and linking, import provenance (issue blocks and the pull import's records), and the
// bounded diff section. Run: bun test src/viewer
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  advertisedRefs,
  commitDiff,
  commitDiffs,
  commitRange,
  detectObjectFormat,
  type Forge,
  ForgeHttpError,
  forgeLastChanges,
  isRetryableTransportError,
  type NativeReviewEntry,
  observations,
  parseCommitBody,
  type PullComment,
  pullDiff,
  type PullHistory,
  readBlobs,
  reviewEntriesToFileDiffs,
  strToHex,
  wholeTree,
} from "./forge";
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

describe("native Forge Source API viewer client", () => {
  test("parseCommitBody decodes headers, multiline gpgsig, parents, subject and body", () => {
    const raw = new TextEncoder().encode(
      [
        `tree ${"a".repeat(40)}`,
        `parent ${A}`,
        `parent ${B}`,
        "author Ada Lovelace <ada@example.com> 1700000001 +0000",
        "committer Charles Babbage <cb@example.com> 1700000002 -0500",
        "gpgsig -----BEGIN PGP SIGNATURE-----",
        " ",
        " iQIzBAABCAAdFiEEexample",
        " -----END PGP SIGNATURE-----",
        "",
        "Merge branch 'feature'",
        "",
        "Details line 1",
        "Details line 2",
        "",
      ].join("\n"),
    );
    const parsed = parseCommitBody(C, raw);
    expect(parsed.oid).toBe(C);
    expect(parsed.tree).toBe("a".repeat(40));
    expect(parsed.parents).toEqual([A, B]);
    expect(parsed.author).toEqual({ name: "Ada Lovelace", email: "ada@example.com", time: 1700000001, tz: "+0000" });
    expect(parsed.committer).toEqual({ name: "Charles Babbage", email: "cb@example.com", time: 1700000002, tz: "-0500" });
    expect(parsed.subject).toBe("Merge branch 'feature'");
    expect(parsed.body).toBe("Details line 1\nDetails line 2");
  });

  test("reviewEntriesToFileDiffs reconstructs hunks, skips directory entries, and handles binary and object_only", () => {
    const entries: NativeReviewEntry[] = [
      {
        path_hex: strToHex("src"),
        kind: "added",
        before: null,
        after: { object_id: "1".repeat(40), mode: "040000" },
        content: { kind: "object_only" },
      },
      {
        path_hex: strToHex("src/lib.rs"),
        kind: "modified",
        before: { object_id: "2".repeat(40), mode: "100644" },
        after: { object_id: "3".repeat(40), mode: "100644" },
        content: {
          kind: "text",
          additions: 1,
          deletions: 1,
          before_bytes: 18,
          after_bytes: 18,
          hunks: [
            {
              old: { byte_start: 0, byte_end: 18, line_start: 0, line_count: 3 },
              new: { byte_start: 0, byte_end: 18, line_start: 0, line_count: 3 },
              before_hex: strToHex("one\ntwo\nthree\n"),
              after_hex: strToHex("one\nTWO\nthree\n"),
            },
          ],
        },
      },
      {
        path_hex: strToHex("logo.png"),
        kind: "added",
        before: null,
        after: { object_id: "4".repeat(40), mode: "100644" },
        content: { kind: "binary", before_bytes: 0, after_bytes: 512 },
      },
      {
        path_hex: strToHex("huge.txt"),
        kind: "modified",
        before: { object_id: "5".repeat(40), mode: "100644" },
        after: { object_id: "6".repeat(40), mode: "100644" },
        content: { kind: "object_only" },
      },
    ];
    const files = reviewEntriesToFileDiffs(entries, "too large");
    expect(files.map((f) => f.newPath)).toEqual(["src/lib.rs", "logo.png", "huge.txt"]);
    expect(files[0]!.hunks[0]!.header).toBe("@@ -1,3 +1,3 @@");
    expect(files[0]!.hunks[0]!.lines).toEqual([
      { t: " ", text: "one" },
      { t: "-", text: "two" },
      { t: "+", text: "TWO" },
      { t: " ", text: "three" },
    ]);
    expect(files[1]!.binary).toBe(true);
    expect(files[2]!.notDrawn).toBe("too large");
  });

  test("wholeTree, forgeLastChanges, commitRange, and commitDiff 413 fallback paginate cleanly over HTTP", async () => {
    const forge: Forge = { url: "http://forge.test/repo.git", token: "tok" };
    const origFetch = globalThis.fetch;
    const seenCalls: { path: string; body: URLSearchParams }[] = [];
    const commitRaw = (msg: string, parent?: string) =>
      strToHex(
        `tree ${"a".repeat(40)}\n${parent ? `parent ${parent}\n` : ""}author Ada <a@b> 1700000000 +0000\ncommitter Ada <a@b> 1700000000 +0000\n\n${msg}\n`,
      );
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const path = url.slice(forge.url.length);
      const body = new URLSearchParams(String(init?.body ?? ""));
      seenCalls.push({ path, body });
      if (path === "/api/v1/source/whole-tree") {
        if (!body.get("after_path_hex")) {
          return new Response(
            JSON.stringify({
              snapshot_token: "alg:1:" + "0".repeat(64),
              source_ref_tip: C,
              entries: [{ path_hex: strToHex("README.md"), mode: "100644", kind: "file", object_id: A, size: 12 }],
              next_after_path_hex: strToHex("README.md"),
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
            entries: [{ path_hex: strToHex("src"), mode: "040000", kind: "directory", object_id: B, size: null }],
            next_after_path_hex: null,
          }),
          { status: 200 },
        );
      }
      if (path === "/api/v1/source/last-changes") {
        if (!body.get("cursor")) {
          return new Response(
            JSON.stringify({
              entries: [{ path_hex: strToHex("src"), commit_id: C }],
              next_after_path_hex: null,
              next_commit: B,
              next_cursor: "v1:cur1",
              root_reached: false,
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            entries: [
              { path_hex: strToHex("src"), commit_id: A },
              { path_hex: strToHex("README.md"), commit_id: A },
            ],
            next_after_path_hex: null,
            next_commit: null,
            next_cursor: null,
            root_reached: true,
          }),
          { status: 200 },
        );
      }
      if (path === "/api/v1/source/commit-range") {
        if (!body.get("cursor")) {
          return new Response(
            JSON.stringify({
              snapshot_token: "alg:1:" + "0".repeat(64),
              source_ref_tip: C,
              commits: [{ object_id: C, body_hex: commitRaw("second", B) }],
              next_cursor: "v1:cur2",
              root_reached: false,
              stop_reached: false,
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
            commits: [{ object_id: B, body_hex: commitRaw("first") }],
            next_cursor: null,
            root_reached: true,
            stop_reached: false,
          }),
          { status: 200 },
        );
      }
      if (path === "/api/v1/source/commit-diff") {
        if (body.get("paths_only") !== "true") {
          return new Response(JSON.stringify({ error: "diff_total_lines_limit_exceeded" }), { status: 413 });
        }
        return new Response(
          JSON.stringify({
            entries: [
              {
                path_hex: strToHex("big.rs"),
                kind: "modified",
                before: { object_id: A, mode: "100644" },
                after: { object_id: B, mode: "100644" },
                content: { kind: "object_only" },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("unexpected", { status: 500 });
    }) as typeof fetch;
    try {
      const wt = await wholeTree(forge, { ref: "refs/heads/main", format: "sha1" });
      expect(wt.entries.map((e) => [e.path, e.type, e.size])).toEqual([
        ["README.md", "blob", 12],
        ["src", "tree", -1],
      ]);
      const lc = await forgeLastChanges(forge, {
        ref: "refs/heads/main",
        format: "sha1",
        expectedHead: wt.snapshotToken,
        expectedRefTip: C,
      });
      // Newest window wins for `src`, older window supplies `README.md`.
      expect(lc.get("src")).toBe(C);
      expect(lc.get("README.md")).toBe(A);
      const range = await commitRange(forge, { ref: "refs/heads/main", format: "sha1", expectedHead: wt.snapshotToken });
      expect(range.commits.map((c) => [c.oid, c.subject])).toEqual([
        [C, "second"],
        [B, "first"],
      ]);
      const diff = await commitDiff(forge, {
        ref: "refs/heads/main",
        format: "sha1",
        expectedHead: wt.snapshotToken,
        expectedRefTip: C,
        atCommit: C,
      });
      expect(diff.listedOnly).toBe(true);
      expect(diff.files.length).toBe(1);
      expect(diff.files[0]!.newPath).toBe("big.rs");
      expect(diff.files[0]!.notDrawn).toContain("bounded line or byte limit");
      expect(detectObjectFormat(new Map([["refs/heads/main", "a".repeat(64)]]))).toBe("sha256");
      expect(seenCalls.length).toBe(8);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("forgeLastChanges adapts window size on 413, ramps back when sparse, and stops once all tip paths resolve", async () => {
    const forge: Forge = { url: "http://forge.test/repo.git", token: "tok" };
    const origFetch = globalThis.fetch;
    const requestedMaxCommits: number[] = [];
    const requestedMaxTreeEntries: number[] = [];
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      const body = new URLSearchParams(String(init?.body ?? ""));
      const mc = Number(body.get("max_commits"));
      const mte = Number(body.get("max_tree_entries"));
      const cursor = body.get("cursor");
      requestedMaxCommits.push(mc);
      requestedMaxTreeEntries.push(mte);
      // Simulate asupersync-style dense tip: >32 commits exceeds tree-entry budget -> 413.
      if (!cursor && mc > 32) {
        return new Response(JSON.stringify({ error: "tree_entries_limit_exceeded" }), { status: 413 });
      }
      if (!cursor) {
        return new Response(
          JSON.stringify({
            entries: [{ path_hex: strToHex("src/lib.rs"), commit_id: C }],
            next_after_path_hex: null,
            next_commit: B,
            next_cursor: "v1:w2",
            root_reached: false,
            commits_scanned: mc,
            tree_entries_visited: 40_000,
          }),
          { status: 200 },
        );
      }
      if (cursor === "v1:w2") {
        // Sparse older window: triggers ramp-up (32 -> 64) and resolves remaining tip path README.md.
        return new Response(
          JSON.stringify({
            entries: [
              { path_hex: strToHex("src/lib.rs"), commit_id: B },
              { path_hex: strToHex("README.md"), commit_id: B },
            ],
            next_after_path_hex: null,
            next_commit: A,
            next_cursor: "v1:w3",
            root_reached: false,
            commits_scanned: mc,
            tree_entries_visited: 10_000,
          }),
          { status: 200 },
        );
      }
      throw new Error("should have stopped early once all tip paths resolved");
    }) as typeof fetch;
    try {
      const tipPaths = new Set(["src/lib.rs", "README.md"]);
      const resolved = await forgeLastChanges(forge, {
        ref: "refs/heads/main",
        format: "sha1",
        expectedHead: "alg:1:" + "0".repeat(64),
        expectedRefTip: C,
        maxCommits: 128,
        stopWhenResolved: tipPaths,
      });
      // Halved 128 -> 64 -> 32 on 413, ramped 32 -> 64 on sparse window 1, stopped after window 2!
      expect(requestedMaxCommits).toEqual([128, 64, 32, 64]);
      expect(requestedMaxTreeEntries).toEqual([500_000, 500_000, 500_000, 500_000]);
      expect(resolved.get("src/lib.rs")).toBe(C);
      expect(resolved.get("README.md")).toBe(B);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("forgeLastChanges fails closed with ForgeHttpError when even max_commits=1 at max_tree_entries=500000 returns 413", async () => {
    const forge: Forge = { url: "http://forge.test/repo.git", token: "tok" };
    const origFetch = globalThis.fetch;
    const seen: [number, number][] = [];
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      const body = new URLSearchParams(String(init?.body ?? ""));
      seen.push([Number(body.get("max_commits")), Number(body.get("max_tree_entries"))]);
      return new Response(JSON.stringify({ type: "source_error", schema_version: 1, code: "tree_entries_limit_exceeded" }), { status: 413 });
    }) as typeof fetch;
    try {
      let caught: unknown;
      try {
        await forgeLastChanges(forge, {
          ref: "refs/heads/main",
          format: "sha1",
          expectedHead: "alg:1:" + "0".repeat(64),
          expectedRefTip: C,
          maxCommits: 4,
          maxTreeEntries: 200_000,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ForgeHttpError);
      expect((caught as ForgeHttpError).status).toBe(413);
      expect((caught as ForgeHttpError).code).toBe("tree_entries_limit_exceeded");
      expect(seen).toEqual([
        [4, 200_000],
        [2, 200_000],
        [1, 200_000],
        [1, 500_000],
      ]);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("forgeLastChanges at asupersync-style scale: adapts 413 windows, resolves 4,500 tip paths, stops early, and refuses zero-progress", async () => {
    const forge: Forge = { url: "http://forge.test/repo.git", token: "tok" };
    const origFetch = globalThis.fetch;
    const tipPaths = new Set<string>();
    const expectedCommit = new Map<string, string>();
    const windowBuckets: { path: string; commit: string }[][] = [[], [], [], []];
    for (let i = 0; i < 4500; i++) {
      const path = `src/mod_${String(i % 16).padStart(2, "0")}/f_${String(i).padStart(4, "0")}.rs`;
      const bucket = i % 4;
      const cid = (bucket + 1).toString(16).repeat(40);
      tipPaths.add(path);
      expectedCommit.set(path, cid);
      windowBuckets[bucket]!.push({ path, commit: cid });
    }
    // Also inject older duplicate & historical deleted paths in later buckets.
    windowBuckets[1]!.push({ path: "src/mod_00/f_0000.rs", commit: "9".repeat(40) });
    windowBuckets[2]!.push({ path: "deleted/old_file.rs", commit: "8".repeat(40) });

    let sawLimit5000 = false;
    let saw413 = false;
    const progressEvents: number[] = [];
    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      const body = new URLSearchParams(String(init?.body ?? ""));
      const mc = Number(body.get("max_commits"));
      const limit = Number(body.get("limit"));
      if (limit === 5000) sawLimit5000 = true;
      const cursor = body.get("cursor");
      if (mc > 64) {
        saw413 = true;
        return new Response(JSON.stringify({ error: "tree_entries_limit_exceeded" }), { status: 413 });
      }
      const idx = cursor ? Number(cursor.replace("v1:scale:", "")) : 0;
      if (idx >= windowBuckets.length) {
        throw new Error("should have stopped early as soon as all 4,500 tip paths resolved");
      }
      const rows = windowBuckets[idx]!.map((r) => ({ path_hex: strToHex(r.path), commit_id: r.commit }));
      return new Response(
        JSON.stringify({
          entries: rows,
          next_after_path_hex: null,
          next_commit: (idx + 2).toString(16).repeat(40),
          next_cursor: `v1:scale:${idx + 1}`,
          root_reached: false,
          commits_scanned: mc,
          tree_entries_visited: 180_000,
        }),
        { status: 200 },
      );
    }) as typeof fetch;

    try {
      const resolved = await forgeLastChanges(forge, {
        ref: "refs/heads/main",
        format: "sha1",
        expectedHead: "alg:1:" + "0".repeat(64),
        expectedRefTip: C,
        maxCommits: 128,
        stopWhenResolved: tipPaths,
        onProgress: ({ remainingTipPaths }) => progressEvents.push(remainingTipPaths ?? -1),
      });
      expect(saw413).toBe(true);
      expect(sawLimit5000).toBe(true);
      expect(progressEvents).toEqual([3375, 2250, 1125, 0]);
      for (const [p, cid] of expectedCommit) {
        expect(resolved.get(p)).toBe(cid);
      }

      // Defensive zero-progress refusal: repeating the same cursor must fail closed instead of looping.
      globalThis.fetch = (async (_input: string | URL | Request, _init?: RequestInit) =>
        new Response(
          JSON.stringify({
            entries: [],
            next_after_path_hex: null,
            next_commit: B,
            next_cursor: "v1:stuck",
            root_reached: false,
            commits_scanned: 1,
            tree_entries_visited: 10,
          }),
          { status: 200 },
        )) as typeof fetch;
      let stuckErr: unknown;
      try {
        await forgeLastChanges(forge, {
          ref: "refs/heads/main",
          format: "sha1",
          expectedHead: "alg:1:" + "0".repeat(64),
          expectedRefTip: C,
          maxCommits: 64,
        });
      } catch (err) {
        stuckErr = err;
      }
      expect(stuckErr).toBeInstanceOf(Error);
      expect((stuckErr as Error).message).toContain("made no progress");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("generate.ts requires the native Forge Source API and cannot import the legacy mirror", () => {
    const genSource = readFileSync(resolve(import.meta.dir, "./generate.ts"), "utf8");
    expect(genSource).not.toContain('from "./git"');
    expect(genSource).not.toContain("new Git(");
    expect(genSource).not.toContain("Bun.spawn");
    expect(genSource).toContain("wholeTree(");
    expect(genSource).toContain("forgeLastChanges(");
    expect(genSource).toContain("commitRange(");
    expect(genSource).toContain("commitDiffs(");
    expect(genSource).toContain("readBlobs(");
    expect(genSource).toContain("--no-mirror-fallback");
    expect(genSource).not.toContain("COMPATIBILITY FALLBACK");
    expect(genSource).not.toContain('import("./legacy-mirror")');
    expect(genSource).toContain("publicPageStore(");
  });

  test("generate.ts end-to-end: public native generation, anonymous data reads, and closed private or missing-source refusals", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-viewer-gen-"));
    const pkt = (line: string) => `${(line.length + 4).toString(16).padStart(4, "0")}${line}`;
    let mode: "native" | "legacy404" = "native";
    let visibility: "public" | "private" | "unavailable" = "public";
    const repositoryId = "1234567890abcdef1234567890abcdef";
    let dataReads = 0;
    let credentialOnDataRequest = false;
    let sawAdaptiveHalving = false;

    // A valid mirror is a trap: a missing native source API must refuse even when Git could read it.
    const workRepo = join(dir, "work");
    const bareMirror = join(dir, "mirror.git");
    const gitEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: "Ada",
      GIT_AUTHOR_EMAIL: "ada@example.com",
      GIT_COMMITTER_NAME: "Ada",
      GIT_COMMITTER_EMAIL: "ada@example.com",
      GIT_AUTHOR_DATE: "1700000000 +0000",
      GIT_COMMITTER_DATE: "1700000000 +0000",
    };
    const runGit = (cwd: string, argv: string[]) => {
      const res = Bun.spawnSync(["git", ...argv], { cwd, env: gitEnv });
      if (res.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${res.stderr.toString()}`);
      return res.stdout.toString().trim();
    };
    runGit(dir, ["init", "-b", "main", workRepo]);
    writeFileSync(join(workRepo, "README.md"), "# Demo\n");
    runGit(workRepo, ["add", "README.md"]);
    runGit(workRepo, ["commit", "-m", "Initial commit"]);
    const tipOid = runGit(workRepo, ["rev-parse", "HEAD"]);
    const blobOid = runGit(workRepo, ["rev-parse", "HEAD:README.md"]);
    const commitRaw = runGit(workRepo, ["cat-file", "commit", tipOid]) + "\n";
    runGit(dir, ["clone", "--bare", workRepo, bareMirror]);

    const snap = "alg:1:" + "0".repeat(64);
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const u = new URL(req.url);
        const p = u.pathname.replace(/^\/repo\.git/, "");
        if (p === "/api/v1/visibility") {
          if (req.headers.get("authorization") !== "Bearer test-read-token") return new Response("unauthorized probe", { status: 401 });
          if (visibility === "unavailable") return new Response("not found", { status: 404 });
          return Response.json({
            type: "repository_visibility", schema_version: 1, repository_id: repositoryId, route: "/repo.git",
            visibility, version: 1, controlled: true, account_state: "active", deletion_date: null,
          });
        }
        dataReads++;
        if (req.headers.has("authorization")) {
          credentialOnDataRequest = true;
          return new Response("credential used for source data", { status: 500 });
        }
        if (visibility !== "public") return new Response("unauthenticated", { status: 401 });
        if (p === "/info/refs" && u.searchParams.get("service") === "git-upload-pack") {
          const adBody =
            pkt("# service=git-upload-pack\n") +
            "0000" +
            pkt(`${tipOid} HEAD\0symref=HEAD:refs/heads/main\n`) +
            pkt(`${tipOid} refs/heads/main\n`) +
            "0000";
          return new Response(adBody, {
            status: 200,
            headers: { "content-type": "application/x-git-upload-pack-advertisement" },
          });
        }
        if (p === "/api/v1/issues") {
          return Response.json({ snapshot_token: snap, next_after: null, issues: [] });
        }
        if (p === "/api/v1/pulls") {
          return Response.json({ snapshot_token: snap, next_after: null, pull_requests: [] });
        }
        if (mode === "legacy404" && p.startsWith("/api/v1/source/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        const form = new URLSearchParams(await req.text());
        if (p === "/api/v1/source/whole-tree") {
          return Response.json({
            snapshot_token: snap,
            source_ref_tip: tipOid,
            entries: [
              { path_hex: strToHex("README.md"), mode: "100644", kind: "file", object_id: blobOid, size: 7 },
              // Simulate asupersync's 48.6 MiB .beads/issues.jsonl (> RAW_MAX & > 16 MiB source/blob cap).
              { path_hex: strToHex("huge.jsonl"), mode: "100644", kind: "file", object_id: "f".repeat(40), size: 48_666_137 },
            ],
            next_after_path_hex: null,
          });
        }
        if (p === "/api/v1/source/commit-range") {
          return Response.json({
            snapshot_token: snap,
            source_ref_tip: tipOid,
            commits: [{ object_id: tipOid, body_hex: strToHex(commitRaw) }],
            next_cursor: null,
            root_reached: true,
            stop_reached: false,
          });
        }
        if (p === "/api/v1/source/last-changes") {
          const mc = Number(form.get("max_commits"));
          if (mc > 32) {
            sawAdaptiveHalving = true;
            return Response.json({ error: "tree_entries_limit_exceeded" }, { status: 413 });
          }
          return Response.json({
            entries: [{ path_hex: strToHex("README.md"), commit_id: tipOid }],
            next_after_path_hex: null,
            next_commit: null,
            next_cursor: null,
            root_reached: true,
            commits_scanned: 1,
            tree_entries_visited: 1,
          });
        }
        if (p === "/api/v1/source/blob") {
          if (form.get("path_hex") === strToHex("huge.jsonl")) {
            return Response.json({ type: "source_error", schema_version: 1, code: "repository_unavailable" }, { status: 503 });
          }
          return Response.json({ content_hex: strToHex("# Demo\n"), next_offset: null });
        }
        if (p === "/api/v1/source/blobs") {
          const reqPaths = form.getAll("path_hex");
          if (reqPaths.includes(strToHex("huge.jsonl"))) {
            return Response.json({ type: "source_error", schema_version: 1, code: "repository_unavailable" }, { status: 503 });
          }
          return Response.json({
            next_index: null,
            blobs: reqPaths.map((path_hex) => ({
              path_hex,
              status: "ok",
              object_id: blobOid,
              mode: "100644",
              size: 7,
              content_base64: Buffer.from("# Demo\n").toString("base64"),
            })),
          });
        }
        if (p === "/api/v1/source/commit-diff" || p === "/api/v1/source/commit-diffs") {
          const demoEntries = [
            {
              path_hex: strToHex("README.md"),
              kind: "added",
              before: null,
              after: { object_id: blobOid, mode: "100644" },
              content: {
                kind: "text",
                additions: 1,
                deletions: 0,
                before_bytes: 0,
                after_bytes: 7,
                hunks: [
                  {
                    old: { byte_start: 0, byte_end: 0, line_start: 0, line_count: 0 },
                    new: { byte_start: 0, byte_end: 7, line_start: 0, line_count: 1 },
                    before_hex: "",
                    after_hex: strToHex("# Demo\n"),
                  },
                ],
              },
            },
          ];
          if (p === "/api/v1/source/commit-diffs") {
            return Response.json({
              next_index: null,
              commits: form.getAll("commit").map((c) => ({
                commit: c,
                listed_only: false,
                too_many_paths: false,
                entries: demoEntries,
              })),
            });
          }
          return Response.json({ entries: demoEntries });
        }
        return new Response("unexpected " + p, { status: 500 });
      },
    });

    try {
      const tokenFile = join(dir, "token");
      writeFileSync(tokenFile, "test-read-token\n");
      const genScript = resolve(import.meta.dir, "./generate.ts");
      const webRoot = resolve(import.meta.dir, "../..");

      const runGen = async (extraArgs: string[]) => {
        const p = Bun.spawn(["bun", genScript, ...extraArgs], {
          cwd: webRoot,
          stdout: "pipe",
          stderr: "pipe",
        });
        const [stdout, stderr, exitCode] = await Promise.all([
          new Response(p.stdout).text(),
          new Response(p.stderr).text(),
          p.exited,
        ]);
        return { stdout, stderr, exitCode };
      };

      // 1. Modern forge: succeeds 100% natively (even with mirror configured!) and adapts on 413.
      const nativeCfg = join(dir, "native.json");
      const nativeOut = join(dir, "out-native");
      writeFileSync(
        nativeCfg,
        JSON.stringify({
          slug: "demo",
          owner: "o",
          name: "demo",
          description: "demo",
          forge: `http://127.0.0.1:${server.port}/repo.git`,
          repositoryId,
          tokenFile,
          mirror: "/nonexistent/must-not-be-read.git",
          state: join(dir, "state-native"),
          namespaceId: "unused-local",
        }),
      );
      const r1 = await runGen(["--config", nativeCfg, "--local", nativeOut, "--no-mirror-fallback"]);
      expect(r1.exitCode).toBe(0);
      expect(sawAdaptiveHalving).toBe(true);
      expect(r1.stdout).toContain("/api/v1/source/blobs=");
      expect(r1.stdout).toContain("/api/v1/source/commit-diffs=");
      expect(r1.stderr).not.toContain("COMPATIBILITY FALLBACK");
      expect(existsSync(nativeOut)).toBe(true);
      expect(credentialOnDataRequest).toBe(false);
      const chromeName = createHash("sha256").update("c:demo").digest("hex");
      const frame = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
      expect(frame.repository).toEqual({ origin: `http://127.0.0.1:${server.port}`, route: "/repo.git", repositoryId });
      for (const file of readdirSync(nativeOut).filter((name) => name.endsWith(".json"))) {
        const storedKey = JSON.parse(readFileSync(join(nativeOut, file), "utf8")).key as string;
        if (storedKey !== "c:demo") expect(storedKey).toContain(`:demo:${repositoryId}:`);
      }

      // 2. A missing native endpoint refuses, including with the compatibility CLI flag.
      mode = "legacy404";
      const legacyCfg = join(dir, "legacy.json");
      writeFileSync(
        legacyCfg,
        JSON.stringify({
          slug: "demo",
          owner: "o",
          name: "demo",
          description: "demo",
          forge: `http://127.0.0.1:${server.port}/repo.git`,
          repositoryId,
          tokenFile,
          mirror: bareMirror,
          state: join(dir, "state-legacy-refused"),
          namespaceId: "unused-local",
        }),
      );
      const r2 = await runGen(["--config", legacyCfg, "--local", join(dir, "out-refused"), "--no-mirror-fallback"]);
      expect(r2.exitCode).not.toBe(0);
      expect(r2.stderr).toContain("/api/v1/source/whole-tree: 404");
      expect(readdirSync(join(dir, "out-refused"))).toEqual([]);

      // 3. Even a usable explicit mirror cannot turn missing authority into a generated page.
      const legacyOut = join(dir, "out-legacy");
      const r3 = await runGen(["--config", legacyCfg, "--local", legacyOut]);
      expect(r3.exitCode).not.toBe(0);
      expect(r3.stderr).toContain("/api/v1/source/whole-tree: 404");
      expect(r3.stderr).not.toContain("COMPATIBILITY FALLBACK");
      expect(readdirSync(legacyOut)).toEqual([]);

      // 4. Private and missing visibility stop before creating output or reading source data.
      for (const refusal of ["private", "unavailable"] as const) {
        visibility = refusal;
        const readsBefore = dataReads;
        const refusedConfig = join(dir, `${refusal}.json`);
        const refusedOutput = join(dir, `out-${refusal}`);
        const refusedState = join(dir, `state-${refusal}`);
        writeFileSync(refusedConfig, JSON.stringify({
          ...JSON.parse(readFileSync(nativeCfg, "utf8")), state: refusedState, mirror: bareMirror,
        }));
        const refused = await runGen(["--config", refusedConfig, "--local", refusedOutput]);
        expect(refused.exitCode).not.toBe(0);
        expect(refused.stderr).toContain("Refusing generated pages");
        expect(existsSync(refusedOutput)).toBe(false);
        expect(existsSync(refusedState)).toBe(false);
        expect(dataReads).toBe(readsBefore);
      }
      expect(credentialOnDataRequest).toBe(false);
    } finally {
      server.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("idempotent GET and POST reads retry transient transport resets with bounded backoff and fail closed after ceiling", async () => {
    expect(isRetryableTransportError({ code: "ECONNRESET", message: "read ECONNRESET" })).toBe(true);
    expect(isRetryableTransportError(new Error("The socket connection was closed unexpectedly."))).toBe(true);
    expect(isRetryableTransportError(new TypeError("Invalid URL"))).toBe(false);

    // Real loopback TCP server that abruptly closes the socket on attempts 1 & 2,
    // then replies HTTP 200 on attempt 3 for BOTH GET (/info/refs) and POST (/api/v1/source/blobs).
    let getAttempts = 0;
    let postAttempts = 0;
    const pkt = (s: string) => (s.length + 4).toString(16).padStart(4, "0") + s;
    const tipOid = "b".repeat(40);
    const adBody = pkt("# service=git-upload-pack\n") + "0000" + pkt(`${tipOid} refs/heads/main\n`) + "0000";
    const blobsJson = JSON.stringify({
      next_index: null,
      blobs: [
        {
          path_hex: strToHex("a.txt"),
          status: "ok",
          content_base64: Buffer.from("hello-after-reset").toString("base64"),
        },
      ],
    });

    const listener = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(socket, data) {
          const text = Buffer.from(data).toString("utf8");
          if (text.startsWith("GET ")) {
            getAttempts++;
            if (getAttempts <= 2) {
              socket.terminate();
              return;
            }
            socket.write(
              `HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: ${Buffer.byteLength(adBody)}\r\nConnection: close\r\n\r\n${adBody}`,
            );
            socket.end();
          } else if (text.startsWith("POST ")) {
            postAttempts++;
            if (postAttempts <= 2) {
              socket.terminate();
              return;
            }
            socket.write(
              `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(blobsJson)}\r\nConnection: close\r\n\r\n${blobsJson}`,
            );
            socket.end();
          }
        },
      },
    });

    // Always-reset listener to verify bounded failure after MAX_READ_RETRIES (6).
    let alwaysResetAttempts = 0;
    const broken = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(socket) {
          alwaysResetAttempts++;
          socket.terminate();
        },
      },
    });

    try {
      const outcomes: (number | "reset")[] = [];
      const forge: Forge = {
        url: `http://127.0.0.1:${listener.port}/repo.git`,
        token: "tok",
        transportRetryBaseMs: 5,
        onRequest(_path, outcome) {
          outcomes.push(outcome);
        },
      };

      const ad = await advertisedRefs(forge);
      expect(ad.refs.get("refs/heads/main")).toBe(tipOid);
      expect(getAttempts).toBe(3);

      const blobs = await readBlobs(forge, {
        ref: "refs/heads/main",
        paths: ["a.txt"],
        format: "sha1",
        expectedHead: "alg:2:00",
        expectedCommit: tipOid,
      });
      expect(new TextDecoder().decode(blobs.get("a.txt")!)).toBe("hello-after-reset");
      expect(postAttempts).toBe(3);
      expect(outcomes.filter((o) => o === "reset").length).toBe(4);

      const brokenForge: Forge = {
        url: `http://127.0.0.1:${broken.port}/repo.git`,
        token: "tok",
        transportRetryBaseMs: 2,
      };
      await expect(advertisedRefs(brokenForge)).rejects.toThrow();
      expect(alwaysResetAttempts).toBe(7); // initial + 6 bounded retries
    } finally {
      listener.stop(true);
      broken.stop(true);
    }
  });

  test("readBlobs and commitDiffs paginate across >256 paths, budget next_index boundaries, and oversized commits", async () => {
    let blobCalls = 0;
    let diffCalls = 0;
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const u = new URL(req.url);
        const p = u.pathname.replace(/^\/repo\.git/, "");
        const form = new URLSearchParams(await req.text());
        if (p === "/api/v1/source/blobs") {
          blobCalls++;
          const paths = form.getAll("path_hex");
          expect(paths.length).toBeLessThanOrEqual(256);
          // Simulate a server byte-budget split after 100 blobs when >100 requested.
          const take = paths.length > 100 ? 100 : paths.length;
          const next_index = take < paths.length ? take : null;
          return Response.json({
            next_index,
            blobs: paths.slice(0, take).map((path_hex, idx) =>
              path_hex === strToHex("oversized.bin")
                ? { path_hex, status: "too_large", size: 20_000_000 }
                : {
                    path_hex,
                    status: "ok",
                    content_base64: Buffer.from(`content-${idx}-${path_hex}`).toString("base64"),
                  },
            ),
          });
        }
        if (p === "/api/v1/source/commit-diffs") {
          diffCalls++;
          const commits = form.getAll("commit");
          expect(commits.length).toBeLessThanOrEqual(128);
          const take = commits.length > 2 ? 2 : commits.length;
          const next_index = take < commits.length ? take : null;
          return Response.json({
            next_index,
            commits: commits.slice(0, take).map((c) => {
              if (c === "2".repeat(40)) {
                return {
                  commit: c,
                  listed_only: true,
                  too_many_paths: false,
                  entries: [
                    {
                      path_hex: strToHex("big.txt"),
                      kind: "modified",
                      before: { object_id: "a".repeat(40), mode: "100644" },
                      after: { object_id: "b".repeat(40), mode: "100644" },
                      content: { kind: "object_only" },
                    },
                  ],
                };
              }
              if (c === "3".repeat(40)) {
                return { commit: c, listed_only: true, too_many_paths: true, entries: [] };
              }
              return { commit: c, listed_only: false, too_many_paths: false, entries: [] };
            }),
          });
        }
        return new Response("unexpected " + p, { status: 500 });
      },
    });

    try {
      const forge: Forge = { url: `http://127.0.0.1:${server.port}/repo.git`, token: "tok" };
      // 300 paths -> slice 1 (256 -> split 100+100+56 = 3 calls) + slice 2 (44 = 1 call) = 4 calls!
      const paths = Array.from({ length: 299 }, (_, i) => `dir/file-${i}.rs`);
      paths.push("oversized.bin");
      const map = await readBlobs(forge, {
        ref: "refs/heads/main",
        paths,
        format: "sha1",
        expectedHead: "alg:2:00",
        expectedCommit: "1".repeat(40),
      });
      expect(map.size).toBe(300);
      expect(map.get("oversized.bin")).toBeNull();
      expect(new TextDecoder().decode(map.get("dir/file-0.rs")!)).toContain("content-0-");
      expect(blobCalls).toBe(4);

      const diffs = await commitDiffs(forge, {
        ref: "refs/heads/main",
        commits: ["1".repeat(40), "2".repeat(40), "3".repeat(40)],
        format: "sha1",
        expectedHead: "alg:2:00",
        expectedRefTip: "1".repeat(40),
      });
      expect(diffCalls).toBe(2);
      expect(diffs.length).toBe(3);
      expect(diffs[0]!.listedOnly).toBe(false);
      expect(diffs[1]!.listedOnly).toBe(true);
      expect(diffs[1]!.files[0]!.oldPath).toBe("big.txt");
      expect(diffs[1]!.files[0]!.notDrawn).toContain("bounded line or byte limit");
      expect(diffs[2]!.listedOnly).toBe(true);
      expect(diffs[2]!.files[0]!.oldPath).toBe("(too many changed paths to list)");
    } finally {
      server.stop(true);
    }
  });

  test("pullDiff treats 503 repository_unavailable for orphan/fork PR tips as undefined without retrying, while failing on other 503s", async () => {
    let pr3Calls = 0;
    let pr4Calls = 0;
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname;
        if (p.endsWith("/pulls/3/diff")) {
          pr3Calls++;
          return Response.json(
            { type: "pull_request_error", schema_version: 1, code: "repository_unavailable", outcome_unknown: false },
            { status: 503 },
          );
        }
        if (p.endsWith("/pulls/4/diff")) {
          pr4Calls++;
          return Response.json(
            { type: "pull_request_error", schema_version: 1, code: "internal_fault", outcome_unknown: false },
            { status: 503 },
          );
        }
        return new Response("not found", { status: 404 });
      },
    });
    try {
      const observed: [string, number | "reset", boolean | undefined][] = [];
      const forge: Forge = {
        url: `http://127.0.0.1:${server.port}/repo.git`,
        token: "tok",
        onRequest(path, outcome, retried) {
          observed.push([path, outcome, retried]);
        },
      };
      const absent = await pullDiff(forge, { number: 3, format: "sha1", expectedHead: "alg:2:00" });
      expect(absent).toBeUndefined();
      expect(pr3Calls).toBe(1);
      expect(observed[0]).toEqual(["/api/v1/pulls/3/diff", 503, false]);
      await expect(pullDiff(forge, { number: 4, format: "sha1", expectedHead: "alg:2:00" })).rejects.toThrow("503");
      expect(pr4Calls).toBe(1);
      expect(observed[1]).toEqual(["/api/v1/pulls/4/diff", 503, false]);
    } finally {
      server.stop(true);
    }
  });
});
