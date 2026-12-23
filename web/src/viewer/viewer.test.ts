// Unit tests for the generated-page viewer: record splitting with its size bound, abbreviated-id
// resolution and linking, import provenance (issue blocks and the pull import's records), and the
// bounded diff section. Run: bun test src/viewer
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, truncateSync, writeFileSync,
} from "node:fs";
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
  issueInventory,
  isRetryableTransportError,
  type IssueHistory,
  issues,
  milestoneCatalog,
  type Milestone,
  type NativeReviewEntry,
  observations,
  parseCommitBody,
  type PullComment,
  type PullDiff,
  pullDiff,
  pullInventory,
  type PullHistory,
  type PullRecord,
  pulls,
  readBlobs,
  resolveForgeRefs,
  reviewEntriesToFileDiffs,
  strToHex,
  verifyTree,
  wholeTree,
} from "./forge";
import { type Commit, splitOn, type TreeEntry } from "./git";
import { completeKvReceipt } from "./kv";
import {
  chromeKey, filesKey, FRAME_LAYOUT_INDEXED_V1, FRAME_LAYOUT_LEGACY, GENERATOR_FRAME_LAYOUT, idsKey,
  navigationSource, pageKey, rawKey, repositoryScope, SUPPORTED_FRAME_LAYOUTS,
} from "./keys";
import { pathHex, pathKey, pathLabel, pathPage, pathUrl } from "./paths";
import { blob, commitList, commitPage, containingPages, diffSection, home, issuePages, languages, MAX_INLINE_TEXT, pageSources, provenance, pullCommentCount, pullImport, pullPages, pullRecords, readmeOf, readmeText, recordList, refList, type Repo, resolveCommit, tree } from "./pages";
import {
  checkWorkerFrameLayout,
  PublicationCompatibilityError,
  PublicationReadbackError,
  publishedPageReadbackTarget,
  publicPageStore,
  verifyPublishedPageReadback,
} from "./publication";
import {
  createRecoveryCounters,
  probePublishedPage,
  verifyIndistinguishableRefusal,
} from "./recovery_probe";
import { pageMetadata, Store } from "./store";
import { date, type FileDiff, language, languageName, markdown, resolveUrl } from "./render";
import { viewer } from "./route";
import { page as viewerPage } from "./shell";
import {
  checkPublicRepositoryVisibility,
  formatVisibilityRefusal,
  PublicRepositoryPermitError,
  readPublicRepositoryVisibility,
  requirePublicRepository,
  type RepositoryBinding,
  type VisibilityRefusalClass,
} from "../visibility";
import worker from "../../worker.js";

const bytes = (s: string) => new TextEncoder().encode(s);
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
function fixtureOid(kind: "commit" | "tree" | "blob" | "tag", body: Uint8Array, format = "sha1") {
  return createHash(format).update(Buffer.concat([bytes(`${kind} ${body.length}\0`), body])).digest("hex");
}
const fixtureBlob = (path_hex: string, text: string) => ({
  path_hex, status: "ok", mode: "100644", size: Buffer.byteLength(text),
  object_id: fixtureOid("blob", bytes(text)), content_base64: Buffer.from(text).toString("base64"),
});
function dirKv(dir: string) {
  const keyFile = (key: string) => join(dir, hash(key));
  return {
    async get(key: string) {
      const f = keyFile(key);
      return existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : null;
    },
    async getWithMetadata(key: string) {
      const f = keyFile(key);
      if (!existsSync(f)) return { value: null, metadata: null };
      const buf = readFileSync(f);
      return {
        value: buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        metadata: JSON.parse(readFileSync(`${f}.json`, "utf8")).metadata,
      };
    },
  };
}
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
    containingPages: new Map(),
    last: new Map(),
    commits,
    ids: [...ids].sort(),
    importer,
    numbers: new Map([[7, "issues"]]),
    raw: new Set(),
    counts: { commits: ids.length, branches: 1, tags: 0 },
  };
}

const issuePage = (...args: Parameters<typeof issuePages>) => issuePages(...args).render(1);
const pullPage = (...args: Parameters<typeof pullPages>) => pullPages(...args).render(1);

const A = "abc1234" + "0".repeat(33);
const B = "abc1299" + "0".repeat(33);
const C = "def5678" + "1".repeat(33);
const pullScope = {
  schema_version: 1, tenant_id: "a".repeat(32), repository_id: "1234567890abcdef1234567890abcdef",
  repository_incarnation: "b".repeat(32), source_head: "c".repeat(64), object_format: "sha1",
} as const;
// Native issue responses share the source coordinates except for repository_incarnation.
const { repository_incarnation: _incarnation, ...issueScope } = pullScope;
const pullList = { ...pullScope, type: "pull_request_page", labels: [] };
const conversation = { ...pullScope, type: "pull_request_comments", merge_permission: null, transaction_created: false };
const reviewer = "ab".repeat(16);
const issueAuthor = "cd".repeat(16);
const openedIssue = {
  number: 7, version: 1, title: "Newly opened", body: "linked", labels: [], state: "open" as const,
  opened_by: issueAuthor, last_actor: issueAuthor, comments: 0, assignees: [], locked: false, milestone: null, cross_references: [],
};
function milestoneHistory(snapshot_token: string) {
  const fields = { title: "Release <next>", body: "Review <img src=x>", due_at: 0 };
  return {
    ...issueScope, snapshot_token, type: "milestone_history", scope: "repository_milestones", found: true,
    after_version: 0, next_after_version: null, limit: 100,
    milestone: { number: 23, version: 1, state: "open", opened_by: reviewer, last_actor: reviewer,
      ...fields, open_issues: 1, closed_issues: 0 },
    events: [{ version: 1, actor: reviewer, action: { name: "open", ...fields } }],
  };
}
const refRow = (ref: string, object_id: string) => ({ ref, ref_hex: strToHex(ref), object_id });
function browseHeaders(type: string, format: "sha1" | "sha256" = "sha1") {
  const ref = "refs/heads/main";
  return { ...pullScope, object_format: format, type, ref, ref_hex: strToHex(ref),
    read_only: true, transaction_created: false, published: false };
}
function lastHeaders(start_commit: string, repository_id: string = pullScope.repository_id) {
  return { ...browseHeaders("source_last_changes"), repository_id, start_commit };
}
function refReplies(snap: string, tip: string, repositoryId: string, head = "refs/heads/main") {
  const fields = {
    ...pullScope, repository_id: repositoryId, snapshot_token: snap, object_format: tip.length === 40 ? "sha1" : "sha256",
    read_only: true, transaction_created: false, published: false,
  };
  return {
    branch: { ...fields, type: "default_branch", default_reference_hex: strToHex(head), tip, unborn: false },
    page: { ...fields, type: "source_refs", direct_refs_only: true, namespace: "all", cursor_encoding: "hex",
      after: null, limit: 100, next_after: null, refs: [refRow(head, tip)] },
  };
}
function comparison(p: PullHistory["pull"], snapshot_token: string, entries: NativeReviewEntry[] = []) {
  const d = p.data!;
  return {
    ...pullScope, snapshot_token, type: "source_diff", profile: "native-tree-review-v1", mode: "merge-base",
    read_only: true, transaction_created: false, published: false, approval_created: false, complete: true,
    line_origin: 0, context_lines: 3, pull_request: { number: p.number, version: p.version },
    before_ref_hex: d.target_ref_hex, after_ref_hex: d.source_ref_hex,
    requested_before: d.target_tip, requested_after: d.source_tip, compared_before: C,
    before_tree: "d".repeat(40), after_tree: "f".repeat(40), path_prefixes_hex: [], entry_count: entries.length, entries,
  };
}
function reviewAnchor() {
  const { source_ref_hex, target_ref_hex } = pull([]).pull.data!;
  return {
    profile: "frankengit.source-comment.myers-lines.v1", pull_request_version: 2, source_ref_hex, target_ref_hex,
    source_tip: B, target_tip: A, compared_base: C, comparison: "merge_base",
    path_hex: strToHex("src/<review>.rs"), side: "after", blob: fixtureOid("blob", bytes("x\r\né\nz")), mode: "100644",
    byte_start: 3, byte_end: 7, line_start: 1, line_count: 2,
  } as const;
}
const receipt = {
  number: 14, version: 1, state: "merged", data: null, merge_only: true, labels: [],
  labels_version: 0, labels_actor: null,
  opened_by: null, last_metadata_actor: null,
  merge: {
    object_format: "sha1", source_tip: A, target_tip_before: B, base_tip: "d".repeat(40), merge_commit: C,
    source_ref: "refs/heads/feat&fix", source_ref_hex: strToHex("refs/heads/feat&fix"),
    target_ref: "refs/heads/main", target_ref_hex: strToHex("refs/heads/main"),
  },
} satisfies PullRecord;

describe("reference snapshot", () => {
  test("an unborn HEAD needs the native name, format and inventory even when no refs are advertised", async () => {
    const snap = "alg:2:" + "e".repeat(64);
    const name = "refs/heads/début/prochain";
    const id = pullScope.repository_id;
    const pkt = (line: string) => (Buffer.byteLength(line) + 4).toString(16).padStart(4, "0") + line;
    const prefix = pkt("# service=git-upload-pack\n") + "0000";
    let format: "sha1" | "sha256" = "sha256";
    let fault = "";
    let target = name;
    let inventories = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const oid = "b".repeat(format === "sha1" ? 40 : 64);
        if (url.pathname === "/info/refs") {
          const first = "0".repeat(oid.length) + " capabilities^{}\0object-format=" + format;
          const symref = fault === "symref" ? " symref=HEAD:refs/heads/wrong" : "";
          return new Response(prefix + (fault === "missing" ? "" : pkt(first + symref + "\n")) + "0000",
            { headers: { "content-type": "application/x-git-upload-pack-advertisement" } });
        }
        const { branch, page } = refReplies(snap, oid, id, target);
        if (url.pathname === "/api/v1/default-branch" && !url.search) {
          return Response.json({ ...branch, tip: fault === "tip" ? oid : null, unborn: fault !== "absent",
            default_reference_hex: fault === "absent" ? null : fault === "bytes" ? strToHex("refs/heads/") + "ff"
              : fault === "tag" ? strToHex("refs/tags/test") : branch.default_reference_hex,
            ...(fault === "repository" ? { repository_id: "0".repeat(32) } : {}),
            ...(fault === "format" ? { object_format: format === "sha1" ? "sha256" : "sha1" } : {}) });
        }
        const form = new URLSearchParams(await req.text());
        if (url.pathname !== "/api/v1/source/refs" || form.get("expected_head") !== snap || form.get("object_format") !== format) {
          return new Response("unexpected request", { status: 400 });
        }
        inventories++;
        return Response.json({ ...page, refs: fault === "landed" ? page.refs : [], snapshot_token: fault === "moved" ? "other" : snap });
      },
    });
    const forge = { url: server.url.origin, token: "" };
    try {
      for (format of ["sha1", "sha256"] as const) {
        fault = "";
        inventories = 0;
        const ad = await advertisedRefs(forge);
        expect(ad.format).toBe(format);
        expect(ad.refs.size).toBe(0);
        const selected = await resolveForgeRefs(forge, ad, undefined, id);
        expect(selected.defaultRef).toBe(name);
        expect(selected.refs).toEqual([]);
        expect(selected.selection.snapshot_token).toBe(snap);
        expect(inventories).toBe(1);
        expect(() => detectObjectFormat(ad.refs)).toThrow("missing");
        for (const suffix of ["", "a//b", "a/.b", "a.lock/b", "a..b", "a@{b", "a.", "a\nb", "a b", "a\\b", "a[b", "a".repeat(1014)]) {
          target = "refs/heads/" + suffix;
          await expect(resolveForgeRefs(forge, ad, undefined, id)).rejects.toThrow("Invalid forge page");
        }
        target = name;
        expect(inventories).toBe(1);
        for (fault of ["absent", "bytes", "tag", "symref", "tip", "repository", "format", "landed", "moved"]) {
          const input = await advertisedRefs(forge);
          await expect(resolveForgeRefs(forge, input, undefined, id)).rejects.toThrow("Invalid forge page");
        }
        fault = "missing";
        await expect(advertisedRefs(forge)).rejects.toThrow("Invalid forge page");
      }
    } finally {
      server.stop(true);
    }
  });

  test("the advertisement must be complete, unambiguous and losslessly decoded", async () => {
    const pkt = (line: string) => (Buffer.byteLength(line) + 4).toString(16).padStart(4, "0") + line;
    const prefix = pkt("# service=git-upload-pack\n") + "0000";
    const head = pkt(`${A} HEAD\0object-format=sha1 symref=HEAD:refs/heads/é\n`);
    const main = pkt(`${A} refs/heads/é\n`);
    const valid = prefix + head + main + "0000";
    let body = Buffer.from(valid);
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () =>
      new Response(body, { headers: { "content-type": "application/x-git-upload-pack-advertisement" } }) });
    const forge = { url: server.url.origin, token: "" };
    try {
      const ad = await advertisedRefs(forge);
      expect(ad.refs.get(ad.head!)).toBe(A);
      for (const msg of [valid.slice(0, -4), valid + "0", valid + main, "001z" + valid.slice(4),
        prefix + head + main + main + "0000", valid.replace(A, B), valid.replace("sha1", "sha256"),
        prefix + head + main + pkt(`${"a".repeat(64)} refs/heads/b\n`) + "0000"]) {
        body = Buffer.from(msg);
        await expect(advertisedRefs(forge)).rejects.toThrow("Invalid forge page");
      }
      body = Buffer.from(valid);
      body[body.lastIndexOf("é")] = 0xff;
      await expect(advertisedRefs(forge)).rejects.toThrow("Invalid forge page");
    } finally {
      server.stop(true);
    }
  });

  test("byte-only refs stay distinct across inventory cursors, peeled tags and display", async () => {
    const snap = "alg:1:" + "c".repeat(64);
    const id = pullScope.repository_id;
    const { branch, page } = refReplies(snap, A, id);
    const literal = refRow("refs/heads/review-�", A);
    const raw = { ref: null, ref_hex: strToHex("refs/heads/review-") + "ff", object_id: B };
    const body = `object ${C}\ntype commit\ntag imported\n\nNotes\n`;
    const tag = { ref: null, ref_hex: strToHex("refs/tags/v") + "80", object_id: fixtureOid("tag", bytes(body)) };
    const rows = [...Array.from({ length: 97 }, (_, i) => refRow("refs/heads/b" + String(i).padStart(2, "0"), A)),
      page.refs[0]!, literal, raw, tag];
    const pkt = (line: Buffer) => Buffer.concat([Buffer.from((4 + line.length).toString(16).padStart(4, "0")), line]);
    const packet = (oid: string, hex: string, suffix = "") =>
      pkt(Buffer.concat([Buffer.from(oid + " "), Buffer.from(hex, "hex"), Buffer.from(suffix + "\n")]));
    const prefix = Buffer.from("001e# service=git-upload-pack\n0000");
    const head = pkt(Buffer.from(A + " HEAD\0symref=HEAD:refs/heads/main\n"));
    const direct = rows.map(row => packet(row.object_id, row.ref_hex));
    const peel = packet(C, tag.ref_hex, "^{}");
    const adBytes = (...lines: Buffer[]) => Buffer.concat([prefix, ...lines, Buffer.from("0000")]);
    let packets = adBytes(head, ...direct, peel);
    let fault = "";
    const server = Bun.serve({
      port: 0, hostname: "127.0.0.1",
      async fetch(req) {
        const path = new URL(req.url).pathname;
        if (path === "/info/refs") return new Response(packets, { headers: { "content-type": "application/x-git-upload-pack-advertisement" } });
        if (path === "/api/v1/default-branch") return Response.json(branch);
        const form = new URLSearchParams(await req.text());
        if (form.get("expected_head") !== snap) return new Response(null, { status: 400 });
        if (path === "/api/v1/source/refs") {
          const after = form.get("after");
          if (after === raw.ref_hex) return Response.json({ ...page, after, refs: [tag] });
          if (after !== null) return new Response(null, { status: 400 });
          const refs = rows.slice(0, 100);
          if (fault === "lossy") refs[99] = { ...raw, ref: literal.ref };
          if (fault === "hex") refs[99] = { ...raw, ref_hex: raw.ref_hex.slice(0, -2) + "fe" };
          if (fault === "oid") refs[99] = { ...raw, object_id: A };
          if (fault === "null") refs[98] = { ...literal, ref: null };
          if (fault === "encoding") {
            // Lossy JSON decoding would silently turn this byte into the literal U+FFFD ref.
            const json = JSON.stringify({ ...page, refs, next_after: raw.ref_hex });
            return new Response(Buffer.from(json.replace("�", "\xff"), "latin1"));
          }
          return Response.json({ ...page, refs, next_after: fault === "cursor" ? literal.ref_hex : raw.ref_hex });
        }
        if (path !== "/api/v1/source/tags/inspect" || form.get("ref_hex") !== tag.ref_hex ||
            form.get("expected_object") !== tag.object_id) return new Response(null, { status: 400 });
        return Response.json({ ...page, type: "source_tag", ...tag, ref_hex: fault === "tag" ? raw.ref_hex : tag.ref_hex,
          signature_verified: false, tagger_is_authenticated_principal: false,
          peeled_kind: "commit", peeled_object: C, annotation_count: 1, annotations: [{ object_id: tag.object_id,
            signature: "absent", signature_verified: false,
            target: C, target_kind: "commit", body_bytes: Buffer.byteLength(body), body_hex: strToHex(body) }] });
      },
    });
    const forge = { url: server.url.origin, token: "" };
    try {
      const ad = await advertisedRefs(forge);
      const selection = { ...pullScope, snapshot_token: snap };
      const read = () => resolveForgeRefs(forge, ad, selection, id);
      const { refs } = await read();
      expect(refs).toHaveLength(rows.length);
      const r = repo([A, B, C]);
      const branches = refList(r, refs, "branches").render(1).html;
      expect(branches).toContain("review-�");
      expect(branches).toContain(raw.ref_hex);
      expect(branches).toContain("/commit/" + B);
      const tags = refList(r, refs, "tags").render(1).html;
      expect(tags).toContain(tag.ref_hex);
      expect(tags).toContain("/commit/" + C);
      expect(tags).toContain("Notes");
      expect(tags).toContain(tag.object_id);
      for (fault of ["lossy", "hex", "oid", "null", "cursor", "tag", "encoding"]) {
        await expect(read()).rejects.toThrow("Invalid forge page");
      }
      fault = "";
      packets = adBytes(head, ...direct, packet(B, tag.ref_hex, "^{}"));
      await expect(resolveForgeRefs(forge, await advertisedRefs(forge), selection, id)).rejects.toThrow("mismatched advertised tag");
      for (packets of [adBytes(head, ...direct, direct[99]!), adBytes(head, ...direct, peel, peel), adBytes(head, peel),
        adBytes(head, packet(B, raw.ref_hex + strToHex(".lock"))), adBytes(head, packet(B, raw.ref_hex + "aa".repeat(1024))),
        adBytes(packet(A, strToHex("HEAD\0symref=HEAD:") + raw.ref_hex), ...direct)]) {
        await expect(advertisedRefs(forge)).rejects.toThrow("Invalid forge page");
      }
    } finally {
      server.stop(true);
    }
  });

  test("byte-only history and diff reads bind the exact branch or lightweight tag, even at the same commit", async () => {
    const head = "alg:1:" + "c".repeat(64);
    const body = `tree ${C}\n\nCommit from a byte-only ref\n`;
    const tip = fixtureOid("commit", bytes(body));
    const branch = strToHex("refs/heads/test-") + "ff";
    const tag = strToHex("refs/tags/test-") + "ff";
    let fault = "";
    const server = Bun.serve({
      port: 0, hostname: "127.0.0.1",
      async fetch(req) {
        const form = new URLSearchParams(await req.text());
        const hex = form.get("ref_hex");
        if ((hex !== branch && hex !== tag) || form.get("expected_head") !== head || form.get("expected_ref_tip") !== tip) {
          return new Response(null, { status: 400 });
        }
        const diff = new URL(req.url).pathname.endsWith("/commit-diffs");
        const fields = { ...browseHeaders(diff ? "source_commit_diffs" : "source_commit_range"),
          ref: fault === "lossy" ? Buffer.from(hex, "hex").toString() : fault === "missing" ? undefined : null,
          ref_hex: fault === "crossed" ? (hex === branch ? tag : branch) : hex, snapshot_token: head, source_ref_tip: tip };
        return Response.json(diff ? { ...fields, next_index: null, commits: [{ commit: tip, first_parent: null,
          before_tree: null, after_tree: C, paths_only: false, listed_only: false, too_many_paths: false, entries: [] }] }
          : { ...fields, start_commit: tip, stop_commit: null, next_commit: null, next_cursor: null,
            root_reached: true, stop_reached: false, commits: [{ object_id: tip, tree_id: C, parents: [], body_hex: strToHex(body) }] });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      for (const hex of [branch, tag]) {
        fault = "";
        const params = { ref: { hex }, format: "sha1", expectedHead: head, expectedRefTip: tip } as const;
        const range = () => commitRange(forge, params);
        const { commits } = await range();
        expect(commits.map(c => c.oid)).toEqual([tip]);
        const history = new Map(commits.map(c => [c.oid, c]));
        const diffs = () => commitDiffs(forge, { ...params, commits: [tip], history });
        expect((await diffs()).map(c => c.oid)).toEqual([tip]);
        for (fault of ["crossed", "lossy", "missing"]) {
          await expect(range()).rejects.toThrow("mismatched source ref");
          await expect(diffs()).rejects.toThrow("mismatched source ref");
        }
      }
    } finally {
      server.stop(true);
    }
  });

  test("pins every byte-ordered page, retries the same cursor on resource limits and checks tag bodies", async () => {
    const snap = "alg:2:" + "4".repeat(64);
    const tip = "1".repeat(64);
    const head = "refs/heads/trunk";
    const id = pullScope.repository_id;
    const { branch, page } = refReplies(snap, tip, id, head);
    const annotation = (target: string, target_kind: string, message = "Notes\n") => {
      // GitCompatibleImport also accepts reordered headers and no message separator.
      const raw = target_kind === "commit" ? `type commit\ntag imported\nobject ${target}\n`
        : `object ${target}\ntype ${target_kind}\ntag v\ntagger A <a@example.test> 100 +0000\n\n${message}`;
      return { object_id: fixtureOid("tag", bytes(raw), "sha256"), target, target_kind,
        signature: "absent", signature_verified: false,
        body_hex: strToHex(raw), body_bytes: Buffer.byteLength(raw) };
    };
    const peeled = "2".repeat(64);
    const inner = annotation(peeled, "commit");
    const outer = annotation(inner.object_id, "tag");
    const tag = refRow("refs/tags/v", outer.object_id);
    const blob = refRow("refs/tags/artwork", "3".repeat(64));
    const tree = "5".repeat(64);
    const display = annotation(tree, "tree", "<script>雪 & #7</script>\nInner line\n");
    const atLimit = "雪".repeat(85) + "!";
    const boundary = annotation(tree, "tree", atLimit);
    const oversized = annotation(tree, "tree", atLimit + "!");
    const binary = annotation(tree, "tree", "before\0after");
    const invalid = annotation(tree, "tree", "?");
    invalid.body_hex = invalid.body_hex.slice(0, -2) + "ff";
    invalid.object_id = fixtureOid("tag", Buffer.from(invalid.body_hex, "hex"), "sha256");
    const entries = [display, oversized, binary, invalid, boundary, display];
    const trees = entries.map((entry, i) => refRow("refs/tags/tree-" + i, entry.object_id));
    const rows = [...Array.from({ length: 99 }, (_, i) => refRow("refs/heads/b" + String(i).padStart(2, "0"), tip)),
      refRow(head, tip), refRow("refs/heads/é", tip), blob, ...trees, tag];
    const ad = { head, format: "sha256" as const, refs: new Map(rows.map(row => [row.ref, row.object_id])) };
    const requests: [number, string | null][] = [];
    let fault = "";
    const server = Bun.serve({
      port: 0, hostname: "127.0.0.1",
      async fetch(req) {
        const url = new URL(req.url);
        const form = req.method === "GET" ? url.searchParams : new URLSearchParams(await req.text());
        if (req.headers.has("authorization") || form.get("expected_head") !== snap) return new Response(null, { status: 400 });
        if (url.pathname === "/api/v1/default-branch") return Response.json(branch);
        if (form.get("object_format") !== "sha256") return new Response(null, { status: 400 });
        if (url.pathname === "/api/v1/source/refs") {
          const after = form.get("after");
          const limit = Number(form.get("limit"));
          requests.push([limit, after]);
          if (form.get("namespace") !== "all" || form.get("cursor_encoding") !== "hex" || requests.length > 5) {
            return new Response(null, { status: 400 });
          }
          if (after && limit === 100) return Response.json({ code: "resource_limit" }, { status: 413 });
          const refs = rows.filter(row => !after || row.ref_hex > after).slice(0, limit);
          if (after && fault === "order") refs.reverse();
          if (after && fault === "bytes") refs[0] = { ...refs[0]!, ref_hex: "ff" };
          const next = refs.length === limit ? refs.at(-1)!.ref_hex : null;
          return Response.json({ ...page, refs, limit, after: fault === "after" ? null : after,
            next_after: fault === "cursor" ? rows[0]!.ref_hex : next,
            snapshot_token: after && fault === "moved" ? "wrong" : snap });
        }
        if (url.pathname !== "/api/v1/source/tags/inspect") return new Response(null, { status: 404 });
        const name = form.get("ref_hex");
        const object_id = form.get("expected_object");
        if (object_id !== rows.find(row => row.ref_hex === name)?.object_id) return new Response(null, { status: 400 });
        const inspected = { ...pullScope, snapshot_token: snap, object_format: "sha256", type: "source_tag",
          signature_verified: fault === "verified", tagger_is_authenticated_principal: fault === "tagger",
          read_only: true, transaction_created: false, published: false, object_id, ref_hex: name };
        if (name === blob.ref_hex) return Response.json({ ...inspected, annotation_count: 0, annotations: [],
          peeled_kind: "blob", peeled_object: fault === "blob" ? tip : object_id });
        const entry = entries.find(x => x.object_id === object_id);
        if (entry) return Response.json({ ...inspected, annotation_count: 1, annotations: [entry],
          peeled_kind: fault === "kind" ? "commit" : "tree", peeled_object: tree });
        return Response.json({ ...inspected, ref_hex: fault === "name" ? blob.ref_hex : name,
          peeled_kind: "commit", peeled_object: fault === "target" || fault === "edge" ? tip : peeled, annotation_count: 2,
          annotations: [outer, { ...inner, target: fault === "edge" ? tip : peeled,
            signature_verified: fault === "inner", signature: fault === "signature" ? "trusted" : "opaque_unverifiable",
            body_hex: fault === "body" ? inner.body_hex.replace(/..$/, "ff") : inner.body_hex }],
        });
      },
    });
    const selected = { ...pullScope, object_format: ad.format, snapshot_token: snap };
    const resolveRefs = () => resolveForgeRefs({ url: server.url.origin, token: "" }, ad, selected, id);
    try {
      const { refs } = await resolveRefs();
      expect(requests).toEqual([[100, null], [100, rows[99]!.ref_hex], [50, rows[99]!.ref_hex]]);
      expect(refs).toHaveLength(rows.length);
      expect(refs.at(-1)).toEqual({ name: tag.ref, oid: tag.object_id,
        tag: { kind: "commit", target: peeled, depth: 2, subject: "Notes" } });
      const html = refList(repo([tip]), refs, "tags").render(1).html;
      expect(html.match(/class="refrow"/g)).toHaveLength(entries.length + 2);
      expect(html).toContain("artwork");
      expect(html).toContain("blob");
      expect(html).toContain(blob.object_id);
      expect(html).toContain(tree);
      expect(html).toContain("2 annotations");
      expect(html).toContain(outer.object_id);
      expect(html).toContain("&lt;script&gt;雪 &amp; #7&lt;/script&gt;");
      expect(html).not.toContain("Inner line");
      expect(html).not.toContain("/issues/7");
      expect(html).toContain(atLimit);
      expect(html).not.toContain(atLimit + "!");
      expect(html).not.toContain("\ufffd");
      expect(html).not.toContain("\0");
      expect(html.match(/Message preview unavailable/g)).toHaveLength(3);
      expect(html).toContain("tree-5");
      expect(html.indexOf("artwork")).toBeLessThan(html.indexOf("tree-0"));
      expect(html).toContain(peeled);
      expect(html).not.toContain("/commit/" + peeled);
      const linked = refList(repo([peeled, tree, blob.object_id]), refs, "tags").render(1).html;
      expect(linked).toContain("/commit/" + peeled);
      expect(linked).not.toContain("/commit/" + tree);
      expect(linked).not.toContain("/commit/" + blob.object_id);
      const paths = repo([tip]);
      const raw = pathKey(Buffer.of(255));
      paths.entries.set(raw, { path: raw, type: "blob", oid: blob.object_id, size: 5, mode: "100644" });
      paths.entries.set("lib #1", { path: "lib #1", type: "tree", oid: tree, size: -1, mode: "040000" });
      const render = () => refList(paths, refs, "tags").render(1).html;
      expect(render()).toContain('href="/forge/demo/blob-hex/main/ff" data-fg-select');
      expect(render()).toContain('href="/forge/demo/tree/main/lib%20%231/" data-fg-select');
      paths.entries.set("copy", { ...paths.entries.get(raw)!, path: "copy" });
      paths.entries.set("third", { ...paths.entries.get(raw)!, path: "third" });
      paths.entries.set("lib #1", { path: "lib #1", type: "commit", oid: tree, size: -1, mode: "160000" });
      expect(render()).not.toContain("data-fg-select");
      for (fault of ["order", "bytes", "cursor", "after", "moved", "name", "target", "edge", "body",
        "kind", "blob", "verified", "tagger", "inner", "signature"]) {
        requests.length = 0;
        await expect(resolveRefs()).rejects.toThrow("Invalid forge page");
      }
    } finally {
      server.stop(true);
    }
  });
});

test("ref pages keep the default first, byte order on ties and only the links for their own rows", () => {
  const r = repo([A, B, C]);
  r.commits.set(B, { ...commit(B), subject: "Fix #7" });
  r.commits.set(C, { ...commit(C), committer: { ...who, time: who.time + 1 } });
  const ties = Array.from({ length: 98 }, (_, i) => ({ name: "refs/heads/a" + String(i).padStart(2, "0"), oid: A }));
  const hex = strToHex("refs/heads/") + "ff";
  const refs = [...ties, { name: "refs/heads/main", oid: A }, { name: "refs/heads/new", oid: C }, { name: { hex }, oid: B }];
  const build = () => refList(r, refs, "branches");
  const list = build();
  const first = list.render(1).html;
  expect(first).toContain("<b>101</b> branches");
  expect(first.indexOf(" main</a>")).toBeGreaterThan(0);
  expect(first.indexOf(" main</a>")).toBeLessThan(first.indexOf(" new</a>"));
  expect(first.indexOf(" new</a>")).toBeLessThan(first.indexOf(" a00</a>"));
  expect(first).toContain(" a97</a>");
  expect(first).not.toContain(hex);
  const last = list.render(2).html;
  expect(last).toContain(hex);
  expect(last).toContain("/issues/7");
  const keys = [list.source(1), list.source(2)];
  r.numbers.clear();
  expect(build().source(1)).toBe(keys[0]!);
  expect(build().source(2)).not.toBe(keys[1]!);
  expect(build().render(2).html).not.toContain("/issues/7");
  const empty = refList(r, refs, "tags");
  expect(empty.pages).toBe(1);
  expect(empty.render(1).html).toContain("No tags.");
  expect(empty.render(1).html).not.toContain('class="pager"');
});

test("tag pages derive path uniqueness once across page boundaries and invalidate only changed destinations", () => {
  const r = repo([A]);
  const entry = { path: "asset", type: "blob" as const, mode: "100644", size: 3, oid: B };
  let scans = 0;
  r.entries = new class extends Map<string, TreeEntry> {
    override values() { scans++; return super.values(); }
  }();
  r.entries.set("asset", entry);
  const refs = Array.from({ length: 200 }, (_, i) => {
    const oid = i < 100 ? C : B;
    return { name: "refs/tags/v" + String(i).padStart(3, "0"), oid,
      tag: { kind: "blob" as const, target: oid, depth: 0, subject: null } };
  });
  const list = refList(r, refs, "tags");
  expect(list.pages).toBe(2);
  const keys = [list.source(1), list.source(2)];
  expect(list.render(1).html).not.toContain("/blob/main/asset");
  expect(list.render(2).html).toContain("/blob/main/asset");
  expect(list.render(2).html).toContain("Page 2 of 2");
  expect(scans).toBe(1);
  r.entries.set("copy", { ...entry, path: "copy" });
  const changed = refList(r, refs, "tags");
  expect(changed.source(1)).toBe(keys[0]!);
  expect(changed.source(2)).not.toBe(keys[1]!);
  expect(changed.render(2).html).not.toContain("/blob/main/");
  expect(scans).toBe(2);
});

test("large repeated ref summaries retain the full subject and committer on the selected commit", () => {
  const r = repo([A, B]);
  const fit = "🎉".repeat(256);
  const long = fit + "#7";
  r.commits.set(A, { ...commit(A), subject: fit, committer: { ...who, name: fit } });
  const c = { ...commit(B), subject: long, committer: { ...who, name: long } };
  r.commits.set(B, c);
  const list = refList(r, [{ name: "refs/heads/main", oid: A }, { name: "refs/heads/next", oid: B }], "branches");
  const text = list.render(1).html;
  expect(text).toContain(fit);
  expect(text).not.toContain("/issues/7");
  expect(text).not.toContain(long);
  expect(text).toContain(`href="/forge/demo/commit/${B}" data-fg-select>View long commit subject</a>`);
  expect(text).toContain("Long committer name omitted");
  const detail = commitPage(r, c, []);
  expect(detail.html).toContain(long);
  expect(detail.html).toContain("/issues/7");
});

test("a shared last change cannot multiply an oversized subject across a directory", () => {
  const r = repo([A, B, C]);
  const dir = { path: "src", type: "tree", mode: "040000", size: -1, oid: C } as const;
  const files = Array.from({ length: 250 }, (_, i) =>
    ({ path: `src/f${i}`, type: "blob", mode: "100644", size: 1, oid: A } as const));
  r.children.set(dir.path, files);
  for (const file of files) r.last.set(file.path, B);
  const file = files[0]!;
  const comparison = { base: C, files: [] };
  const keys = () => {
    const s = pageSources(r);
    return [s.directory(dir), s.blob(file), s.history([B]), s.pull(pull([]), comparison)];
  };
  const ordinary = { ...commit(B), parents: [C] };
  r.commits.set(B, ordinary);
  const original = keys();
  // Hold IDs fixed to simulate cache inputs from the prior renderer, which
  // only included IDs for these rows. The directory bar still points to A.
  const fit = "🙂".repeat(256);
  r.commits.set(B, { ...ordinary, subject: fit, author: { ...who, name: fit } });
  expect(keys()).toEqual(original);
  expect(tree(r, "src").html).toContain(`title="${fit}">${fit}</a>`);
  expect(blob(r, file, bytes("a")).html).toContain(`class="who">${fit}</span>`);

  const subject = "x".repeat(8192) + " #7";
  const name = fit + "!";
  const long = { ...ordinary, subject, author: { ...who, name } };
  r.commits.set(B, long);
  keys().forEach((key, i) => expect(key).not.toBe(original[i]!));
  const rows = tree(r, "src").html;
  expect(rows.length).toBeLessThan(500_000);
  expect(rows.split(`href="/forge/demo/commit/${B}" data-fg-select>View long commit subject</a>`).length - 1).toBe(files.length);
  r.last.set("src", B);
  const shortKeys = keys();
  for (const html of [tree(r, "src").html, blob(r, file, bytes("a")).html,
    commitList(r, [long], 1, 1).html, pullPage(r, pull([]), comparison).html]) {
    expect(html).toContain("View long commit subject");
    expect(html).toContain("Long author name omitted");
    expect(html).not.toContain(name);
    expect(html).not.toContain("x".repeat(16));
    expect(html).not.toContain("/issues/7");
  }
  const detail = commitPage(r, long, []);
  expect(detail.html).toContain(name);
  expect(detail.html).toContain("x".repeat(8192));
  expect(detail.html).toContain("/issues/7");
  r.numbers.set(7, "pulls");
  expect(keys().slice(0, 3)).toEqual(shortKeys.slice(0, 3));

  // Author alone affects the bar and lists but never a file row.
  r.last.delete("src");
  r.numbers.set(7, "issues");
  r.commits.set(B, { ...ordinary, author: long.author });
  const authorOnly = keys();
  expect(authorOnly[0]).toBe(original[0]);
  for (const i of [1, 2, 3]) expect(authorOnly[i]).not.toBe(original[i]);
});

test("ordinary Git names cannot select inherited highlighting or language entries", () => {
  const names = ["constructor", "src/toString", "__proto__", "file.constructor", "dir/file.__proto__"];
  for (const path of names) {
    expect(language(path)).toBeUndefined();
    expect(languageName(path)).toBeUndefined();
  }
  expect(language("Dockerfile")).toBe("dockerfile");
  expect(language("lib.RS")).toBe("rust");
  const entries = [...names, "lib.RS"].map(path => ({ path, type: "blob" as const, oid: A, size: 10, mode: "100644" }));
  expect(languages(entries)).toEqual([{ name: "Rust", color: "#dea584", share: 1 }]);
});

describe("windowed file previews", () => {
  function render(text: string, path = "doc.txt", mode = "100644") {
    const r = repo([A]);
    const data = bytes(text);
    const entry = { path, mode, type: "blob" as const, oid: B, size: data.length };
    r.raw.add(B);
    return { r, entry, data, html: blob(r, entry, data).html };
  }

  test("LF windows cover the exact bytes and do not turn a terminal newline into another row", () => {
    const part = "雪\r\n\n".repeat(250);
    for (const tail of ["last", "last\n", "\n"]) {
      const { html, data } = render(part.repeat(9) + tail);
      const spans = JSON.parse(html.match(/data-windows="([^"]+)"/)![1]!) as [number, number][];
      const starts = Array.from({ length: 10 }, (_, i): [number, number] => [1 + 500 * i, bytes(part).length * i]);
      expect(spans).toEqual([...starts, [4502, data.length]]);
      expect(html.match(/<tr id="L/g)).toHaveLength(500);
      expect(html).toContain('id="L500"');
      expect(html).not.toContain('id="L501"');
      expect(html).toContain("雪");
      expect(html).toContain(`data-raw="/forge/demo/raw/${B}/doc.txt"`);
      expect(html).toContain("4,501 lines");
    }
  });

  test("byte budget isolates very long lines and permits the next line without splitting a code point", () => {
    const boundary = "a".repeat(128 * 1024 - 1) + "\n";
    const rest = "b\n".repeat(4000);
    const exact = render(boundary + rest);
    expect(exact.html).toContain('data-windows="[[1,0],[2,131072],[502,132072]');
    expect(exact.html).toContain('id="L1"');
    expect(exact.html).not.toContain('id="L2"');
    const together = render(boundary.slice(2) + rest);
    expect(together.html).toContain('data-windows="[[1,0],[3,131072],[503,132072]');
    expect(together.html).toContain('id="L2"');
    const long = "雪".repeat(500_001) + "\n";
    const { html, data } = render("first\n" + long + "end");
    expect(html).toContain(`data-windows="[[1,0],[2,6],[3,${data.length - 3}],[4,${data.length}]]"`);
    expect(html).toContain("first");
    expect(html).not.toContain("雪");
    expect(render(long).html).toContain("Line too long");
    expect(render(long).html).toContain(">Raw</a>");
  });

  test("upgrading reuses small pages and drops old file and directory previews that could need windows", () => {
    const legacy = (...fields: unknown[]) => createHash("sha256").update(JSON.stringify(fields)).digest("hex");
    const dir = { path: "docs", type: "tree", mode: "040000", size: -1, oid: C } as const;
    for (const size of [4000, 4001]) {
      const { r, entry } = render("\n".repeat(size), "docs/README.txt");
      r.children.set(dir.path, [entry]);
      r.last.set(entry.path, A);
      const sources = pageSources(r);
      const file = legacy("source-breadcrumbs-v1", B, size, r.name, r.branch, true, A, null, null);
      const directory = legacy("directory-v2", r.name, r.branch, C, entry.path, size, null, A, [A]);
      expect(sources.blob(entry) === file).toBe(size === 4000);
      expect(sources.directory(dir, entry) === directory).toBe(size === 4000);
    }
  });

  test("dense Markdown and README previews stay bounded while ordinary text and special file types retain their views", () => {
    const many = "<tag>&\n".repeat(5000);
    const { html, r, entry } = render(many, "README.md");
    expect(html).toContain("&lt;tag&gt;&amp;");
    expect(html).not.toContain('data-view="preview"');
    const preview = home(r, { readme: { entry, text: many }, issues: { open: 0, closed: 0 },
      milestones: 0, pulls: { open: 0, closed: 0 }, generatedAt: "2026-01-01T00:00:00Z" }).html;
    expect(preview).not.toContain("&lt;tag&gt;");
    expect(preview).toContain("Open the file");
    expect(render("# Hello\n", "README.md").html).toContain('data-view="preview"');
    expect(render("\n".repeat(4000)).html.match(/<tr id="L/g)).toHaveLength(4000);
    expect(render("\n".repeat(4001)).html.match(/<tr id="L/g)).toHaveLength(500);
    expect(render("\0" + many).html).toContain("Binary file");
    expect(render(many, "picture.png").html).toContain('class="raw-img"');
    expect(render(many, "link", "120000").html).toContain("Symbolic link");
  });
});

describe("Git symlinks in generated pages", () => {
  const file = (path: string, mode = "120000"): TreeEntry => ({ path, type: "blob", mode, oid: C, size: 8 });
  const dir: TreeEntry = { path: "docs", type: "tree", mode: "040000", size: -1, oid: B };

  test("symlink names cannot displace a readable README or contribute language bytes", () => {
    const r = repo([A]);
    const link = file("docs/README.md");
    const text = file("docs/README.txt", "100644");
    const md = file("docs/README.markdown", "100755");
    r.children.set("docs", [link, text, { ...md, size: MAX_INLINE_TEXT + 1 }]);
    expect(readmeOf(r, "docs")).toBe(text);
    expect(tree(r, "docs").html).toContain('class="badge">symlink</span>');
    r.children.set("docs", [link, text, md]);
    expect(readmeOf(r, "docs")).toBe(md);
    r.children.set("", [file("README.md")]);
    expect(readmeOf(r, "")).toBeUndefined();
    expect(languages([file("lib.rs", "100755"), file("fake.ts")])).toEqual([{ name: "Rust", color: "#dea584", share: 1 }]);
  });

  test("symlinks stay data even when an ordinary image has the same blob ID", () => {
    const r = repo([A]);
    const link = file("docs/icon.svg");
    const image = file("docs/real.svg", "100644");
    r.raw.add(C);
    for (const e of [link, image]) r.entries.set(e.path, e);
    const html = blob(r, link, bytes("../a&<b>")).html;
    expect(html).toContain("Symbolic link");
    expect(html).toContain("../a&amp;&lt;b&gt;");
    expect(html).toContain('/icon.svg.symlink"');
    expect(html).not.toContain("<img");
    expect(blob(r, image, bytes("../a&<b>")).html).toContain('<img src="/forge/demo/raw/' + C + '/real.svg"');
    const preview = blob(r, file("docs/guide.md", "100644"), bytes("![skip](icon.svg) [inspect](icon.svg) ![keep](real.svg)")).html;
    expect(preview).not.toContain("/raw/" + C + "/icon.svg");
    expect(preview).toContain("/blob/main/docs/icon.svg");
    expect(preview).toContain("/raw/" + C + "/real.svg");
    const doc = blob(r, file("README.md"), bytes("[go](https://example.invalid)")).html;
    expect(doc).not.toContain('href="https:');
    expect(doc).not.toContain("data-pane");
  });

  test("a symlink offers only a source-bound match in this tree, with literal Git bytes", () => {
    const r = repo([A]);
    const link = file("docs/alias");
    const raw = pathKey(Buffer.of(255));
    const sub: TreeEntry = { ...dir, path: "module", type: "commit", mode: "160000" };
    for (const e of [dir, link, sub, file(raw, "100644"), file("%FF", "100644"), file("bin", "100755")]) r.entries.set(e.path, e);
    const render = (value: Uint8Array) => blob(r, link, value).html;
    const target = (s: string) => render(bytes(s));
    expect(target("../bin")).toContain('href="/forge/demo/blob/main/bin" data-fg-select');
    expect(target("../docs/")).toContain('href="/forge/demo/tree/main/docs/" data-fg-select');
    expect(target("../%FF")).toContain('/blob/main/%25FF" data-fg-select');
    const binary = render(Buffer.of(46, 46, 47, 255));
    expect(binary).toContain('/blob-hex/main/ff" data-fg-select');
    expect(binary).toContain('data-copy="2e2e2fff"');
    for (const path of ["", "/bin", "//bin", "../../bin", "alias", "alias/../../bin", "../module", "../bin/", "../bin/.", "../missing/../bin", "..\\bin", "https://example.invalid", "../\0ff"]) {
      expect(target(path)).not.toContain("View matching");
    }
    expect(target("a\nb")).toContain('data-copy="610a62"');
    expect(target("a".repeat(4097))).not.toContain("a".repeat(100));
    expect(blob(r, link, null).html).toContain("Symbolic link");
  });

  test("symlink cache distinguishes modes and tree movement even with identical link and last change", () => {
    const r = repo([A]);
    const newer = repo([B, A]);
    const link = file("alias");
    newer.last.set(link.path, A);
    const source = pageSources(r).blob(link);
    expect(source).not.toBe(pageSources(r).blob({ ...link, mode: "100644" }));
    expect(source).toBe(pageSources(newer).blob(link));
    newer.tip!.tree = C;
    expect(source).not.toBe(pageSources(newer).blob(link));
  });
});

test("generator refuses ambiguous preview arguments before loading a publication config", async () => {
  const script = resolve(import.meta.dir, "generate.ts");
  const cfg = ["--config", join(tmpdir(), "absent-viewer-config-" + crypto.randomUUID())];
  const run = async (args: string[]) => {
    const p = Bun.spawn(["bun", script, ...args], { stdout: "ignore", stderr: "pipe" });
    return Promise.all([p.exited, new Response(p.stderr).text()]);
  };
  for (const args of [
    [...cfg, "--loca", "out"],
    [...cfg, "--local=out"],
    [...cfg, "--local", "one", "--local", "two"],
    [...cfg, "--local", "--no-mirror-fallback"],
    [...cfg, ...cfg],
    [...cfg, "out"],
  ]) {
    const [code, message] = await run(args);
    expect(code, message).toBe(2);
    expect(message).toContain("usage:");
    expect(message).not.toContain("ENOENT");
  }
  // Both valid modes reach the config read. Neither can publish with this path.
  for (const args of [cfg, ["--local", "out", ...cfg, "--no-mirror-fallback"]]) {
    const [code, message] = await run(args);
    expect(code).not.toBe(0);
    expect(message).toContain("ENOENT");
  }
});

test("binary README previews retain the file link and never render the body as text", () => {
  const r = repo([A]);
  const data = bytes("# binary-marker\n\0tail");
  const counts = { open: 0, closed: 0 };
  const text = readmeText(data);
  expect(text).toBeNull();
  expect(readmeText(bytes(""))).toBe("");
  for (const path of ["README.md", "docs/README.txt", "docs/README.md"]) {
    const entry = { path, type: "blob", mode: "100644", oid: B, size: data.length } as const;
    const preview = (text: string | null) => {
      const readme = { entry, text };
      return path === "README.md"
        ? home(r, { readme, issues: counts, milestones: 0, pulls: counts, generatedAt: "2026-01-01T00:00:00Z" }).html
        : tree(r, "docs", readme).html;
    };
    expect(blob(r, entry, data).html).toContain("Binary file");
    const html = preview(text);
    expect(html).toContain("Binary file");
    expect(html).toContain(pathUrl(r, "blob", path));
    expect(html).not.toContain("binary-marker");
    expect(html).not.toContain("\0");
    const normal = preview(readmeText(bytes("# ordinary-text\n")));
    expect(normal).toContain("ordinary-text");
    expect(normal).not.toContain("Binary file");
    expect(normal).toContain(path.endsWith(".md") ? 'id="ordinary-text"' : "<pre># ordinary-text");
  }
});

test("directory pages preserve tree order, special entries and one README across the boundary", () => {
  const r = repo([A]);
  const dir = { path: "docs", type: "tree", mode: "040000", size: -1, oid: C } as const;
  const readme = { path: "docs/README.txt", type: "blob", mode: "100644", size: 8, oid: B } as const;
  const files = Array.from({ length: 247 }, (_, i) => ({ ...readme, path: "docs/f" + i }));
  const children: TreeEntry[] = [
    { ...dir, path: "docs/child" },
    { ...dir, path: "docs/module", type: "commit", mode: "160000" },
    readme, ...files,
  ];
  r.children.set(dir.path, children);
  const guide = { entry: readme, text: "Overview" };
  const first = () => tree(r, dir.path, guide).html;
  expect(first()).not.toContain('rel="next"');
  const smallKey = pageSources(r).directory(dir, readme);
  children.push({ ...readme, path: "docs/link", mode: "120000" });
  const firstPage = first();
  expect(firstPage.match(/<td class="n">/g)).toHaveLength(251); // Parent and 250 entries.
  expect(firstPage).toContain("Overview");
  expect(firstPage).toContain("Submodule at");
  expect(firstPage).toContain(">f246</span>");
  expect(firstPage).not.toContain(">link</span>");
  expect(firstPage).toContain('href="/forge/demo/tree/main/docs/?page=2" data-fg-select rel="next"');
  const second = tree(r, dir.path, guide, 2).html;
  expect(second.match(/<td class="n">/g)).toHaveLength(2);
  expect(second).toContain("Parent directory");
  expect(second).toContain('href="/forge/demo/tree/main/docs/" data-fg-select rel="prev"');
  expect(second).not.toContain('rel="next"');
  expect(second).toContain(">link</span>");
  expect(second).toContain(">symlink</span>");
  expect(second).not.toContain("Overview");
  expect(second).not.toContain(">f246</span>");
  const key = pageSources(r).directory(dir, readme);
  expect(key).not.toBe(smallKey);
  const legacy = createHash("sha256").update(JSON.stringify([
    "directory-v2", r.name, r.branch, C, readme.path, readme.size, null, A, children.map(() => null),
  ])).digest("hex");
  expect(key).not.toBe(legacy);
  r.last.set("docs/link", A);
  expect(pageSources(r).directory(dir, readme)).not.toBe(key);
});

test("a sibling insertion moves parent links and invalidates descendant breadcrumbs even at identical blob IDs", () => {
  const r = repo([A]);
  const dir = { path: "docs", type: "tree", mode: "040000", size: -1, oid: C } as const;
  const file = { path: "docs/z", type: "blob", mode: "100644", size: 1, oid: B } as const;
  const siblings = Array.from({ length: 249 }, (_, i) => ({ ...dir, path: "d" + i }));
  const root = [...siblings, dir];
  r.children.set("", root);
  r.children.set("docs", [...siblings.map(e => ({ ...e, path: "docs/" + e.path })), file]);
  r.containingPages = containingPages(r.children);
  const initial = pageSources(r);
  const before = initial.blob(file);
  const folder = initial.directory(dir);
  const render = () => blob(r, file, bytes("x")).html;
  expect(render()).not.toContain("?page=");
  root.unshift({ ...dir, path: "a" });
  r.containingPages = containingPages(r.children);
  expect(pageSources(r).directory(dir)).not.toBe(folder);
  const moved = pageSources(r).blob(file);
  expect(moved).not.toBe(before);
  expect(tree(r, "docs").html).toContain('href="/forge/demo/?page=2" data-fg-select aria-label="Parent directory"');
  expect(render()).toContain('href="/forge/demo/?page=2" data-fg-select>demo</a>');
  r.children.get("docs")!.unshift({ ...dir, path: "docs/a" });
  r.containingPages = containingPages(r.children);
  expect(pageSources(r).blob(file)).not.toBe(moved);
  expect(render()).toContain('href="/forge/demo/tree/main/docs/?page=2" data-fg-select>docs</a>');
});

test("the file finder follows the tree even when the commit or discussion selection changes", () => {
  const r = repo([A, B]);
  const key = () => pageSources(r).files();
  r.tip = { ...commit(A), tree: C };
  const original = key();
  r.tip = { ...commit(B), tree: C };
  r.numbers.clear();
  expect(key()).toBe(original);
  r.tip = { ...commit(B), tree: A };
  expect(key()).not.toBe(original);
  r.tip = null;
  expect(key()).not.toBe(original);
});

test("cached directory READMEs depend on the displayed tree, history and link destinations", () => {
  const r = repo([A, B]);
  const dir = { path: "docs", type: "tree", mode: "040000", size: -1, oid: C } as const;
  const readme = { path: "docs/README.md", type: "blob", mode: "100644", size: 8, oid: B } as const;
  r.children.set("docs", [readme]);
  r.last.set("docs", A);
  r.last.set(readme.path, A);
  const key = () => pageSources(r).directory(dir, readme);
  const initial = key();
  expect(key()).toBe(initial);
  r.last.set(readme.path, B);
  expect(key()).not.toBe(initial);
  r.last.set(readme.path, A);
  r.last.set("docs", B);
  expect(key()).not.toBe(initial);
  r.last.set("docs", A);
  r.numbers.set(7, "pulls");
  expect(key()).not.toBe(initial);
  r.numbers.set(7, "issues");
  r.raw.add(B);
  expect(key()).not.toBe(initial);
  r.raw.clear();
  expect(key()).toBe(initial);
  r.tip = commit(B);
  expect(key()).not.toBe(initial);

  // Plain text has no document links. Only the last-change subject can
  // acquire a record link when the forge changes without a new Git tip.
  const plain = { ...readme, path: "docs/README.txt" };
  r.children.set("docs", [plain]);
  r.last.set(plain.path, A);
  const plainKey = () => pageSources(r).directory(dir, plain);
  const original = plainKey();
  r.numbers.delete(7);
  expect(plainKey()).toBe(original);
  r.commits.set(A, { ...commit(A), subject: "See #7" });
  const unlinked = plainKey();
  r.numbers.set(7, "issues");
  expect(plainKey()).not.toBe(unlinked);
});

describe("Document selections", () => {
  const r = repo([A]);
  const ctx = { base: r.base, branch: r.branch, dir: "docs", lookup: () => undefined, numbers: (n: number) => r.numbers.get(n) };

  test("relative Markdown and HTML, byte paths and breadcrumbs select from the displayed tree", () => {
    const content = markdown(
      "[guide](guide.md#intro) [bytes](../%FF#L1) [top](../#home)\n\n" +
      '<a title="read" href="guide.md#intro">Manual</a> [section](#intro) [mail](mailto:a@example.org)\n\n' +
      '<a href="https://example.org/" data-fg-select>External</a> [external](https://example.org/#intro)', ctx);
    expect(content.split('href="/forge/demo/blob/main/docs/guide.md#intro" data-fg-select')).toHaveLength(3);
    expect(content).toContain('href="/forge/demo/blob-hex/main/ff#L1" data-fg-select');
    expect(content).toContain('href="/forge/demo/#home" data-fg-select');
    expect(content).toContain('href="#intro">section</a>');
    expect(content).toContain('href="mailto:a@example.org">mail</a>');
    expect(content.match(/ data-fg-select/g)).toHaveLength(4);
    const crumbs = tree(r, "docs/sub").html;
    expect(crumbs).toContain('href="/forge/demo/" data-fg-select>demo</a>');
    expect(crumbs).toContain('href="/forge/demo/tree/main/docs/" data-fg-select>docs</a>');
  });

  test("an explicit link keeps its entire label and only adjacent prose links the record", () => {
    for (const link of ['[See **#7**](guide.md)', '<a href="guide.md">See <strong>#7</strong></a>']) {
      const content = markdown(link + " and #7", ctx);
      expect(content).toContain('>See <strong>#7</strong></a> and ');
      expect(content.match(/<a /g)).toHaveLength(2);
      expect(content).toContain('href="/forge/demo/issues/7" data-fg-select>#7</a>');
    }
    const linked = { ...commit(A, "Fixes #7"), subject: "Fixes #7" };
    expect(commitPage(r, linked, []).html.split('href="/forge/demo/issues/7" data-fg-select')).toHaveLength(3);
  });
});

function serveList(fragment: string, source: string) {
  return viewerPage({
    chrome: {
      slug: "demo", owner: "o", name: "demo", description: "", branch: "main", tip: A, source,
      generatedAt: "2026-01-01T00:00:00Z",
      counts: { commits: 101, branches: 1, tags: 0, issuesOpen: 0, issuesClosed: 51, pullsOpen: 0, pullsClosed: 0, files: 0 },
    },
    title: "List", tab: "issues", fragment,
  });
}

test("list reuse follows history order, displayed rows, group headings and counts", () => {
  const r = repo([A, B, C]);
  const sources = pageSources(r);
  const history = sources.history([A, B]);
  expect(sources.history([B, A])).not.toBe(history);
  expect(pageSources({ ...r, branch: "other" }).history([A, B])).not.toBe(history);
  expect(pageSources(repo([A, B])).history([A, B])).not.toBe(history);
  expect(pageSources({ ...r, numbers: new Map() }).history([A, B])).toBe(history);

  const group = { ...milestoneHistory("head").milestone, state: "open" as const, open_issues: 51 };
  const counts = { open: 51, closed: 0 };
  const rows = Array.from({ length: 51 }, (_, i) => ({
    number: 51 - i, title: "Topic", state: "open", labels: ["one", "two"], comments: 0, principal: issueAuthor,
    prov: { login: "author", createdAt: "2026-12-01T00:00:00Z", url: "https://example.org", body: "detail" },
    milestone: group,
  }));
  const second = sources.records(rows, 2, counts);
  const last = rows[50]!;
  const edit = (fields: Partial<typeof last>) => sources.records([...rows.slice(0, 50), { ...last, ...fields }], 2, counts);
  expect(edit({ comments: 1 })).not.toBe(second);
  expect(edit({ labels: ["two", "one"] })).not.toBe(second);
  expect(edit({ prov: { ...last.prov, login: "other" } })).not.toBe(second);
  expect(edit({ milestone: { ...group, title: "New name" } })).not.toBe(second);
  expect(edit({ prov: { ...last.prov, body: "new detail" } })).toBe(second);
  expect(sources.records(rows, 2, { ...counts, closed: 1 })).not.toBe(second);
  const renamed = [{ ...rows[0]!, title: "Changed" }, ...rows.slice(1)];
  expect(sources.records(renamed, 2, counts)).toBe(second);
  expect(sources.records(renamed, 1, counts)).not.toBe(sources.records(rows, 1, counts));
  const edited = { ...group, body: "New description" };
  expect(sources.records(rows, 1, counts, edited)).not.toBe(sources.records(rows, 1, counts, group));
  expect(sources.records(rows, 2, counts, edited)).toBe(sources.records(rows, 2, counts, group));
  const plans = sources.milestones([group], 1, counts);
  expect(sources.milestones([{ ...group, due_at: null }], 1, counts)).not.toBe(plans);
  expect(sources.milestones([{ ...group, closed_issues: 2 }], 1, counts)).not.toBe(plans);
});

test("issue reuse follows the timeline, quoted replies, typed targets, Markdown destinations and selected milestone", () => {
  const r = repo([A]);
  const milestone = { ...milestoneHistory("head").milestone, state: "open" as const };
  const plans = new Map([[23, milestone]]);
  const targets = new Set(["pulls/9"]);
  const h: IssueHistory = {
    issue: { ...openedIssue, version: 6, comments: 1, milestone: 23, body: "#7", locked: true },
    events: [
      { version: 1, actor: issueAuthor, action: { name: "open", title: openedIssue.title, body: "#7", labels: [] } },
      { version: 2, actor: reviewer, action: { name: "add-cross-reference", target_kind: "pull_request", target_id: "9", note: "" } },
      { version: 3, actor: reviewer, action: { name: "remove-cross-reference", target_kind: "pull_request", target_id: "9" } },
      { version: 4, actor: issueAuthor, action: { name: "set-milestone", milestone: 23, expected_milestone_version: 1 } },
      { version: 5, actor: reviewer, action: { name: "comment-anchored", body: "reply", anchor: {
        target_version: 1, byte_start: 0, byte_end: 2, anchor_id: "a".repeat(64), parse_profile_sha256: "b".repeat(64),
      } } },
      { version: 6, actor: issueAuthor, action: { name: "lock" } },
    ],
    excerpts: new Map([[5, { text: "#7", truncated: false }]]),
  };
  const source = () => pageSources(r).issue(h, targets, plans);
  const original = source();
  expect(pageSources(r).issue(structuredClone(h), targets, plans)).toBe(original);
  plans.set(23, { ...milestone, body: "Only shown on the plan itself" });
  expect(source()).toBe(original);
  plans.set(23, { ...milestone, closed_issues: 1 });
  expect(source()).not.toBe(original);
  plans.set(23, milestone);
  targets.clear();
  expect(source()).not.toBe(original);
  targets.add("pulls/9");
  r.numbers.delete(7);
  expect(source()).not.toBe(original);
  r.numbers.set(7, "issues");
  expect(source()).toBe(original);
  expect(pageSources({ ...r, importer: reviewer }).issue(h, targets, plans)).not.toBe(original);
  expect(pageSources({ ...r, branch: "other" }).issue(h, targets, plans)).not.toBe(original);
  expect(pageSources(r).issue({ ...h, excerpts: new Map() }, targets, plans)).not.toBe(original);
  h.events[4]!.action.body = "another reply";
  expect(source()).not.toBe(original);
});

test("pull reuse covers reachable tips, labels, comments, review locations and omitted comparisons", () => {
  const r = repo([A, B, C]);
  const h = pull([{ version: 1, actor: reviewer, body: "Please check", anchor: reviewAnchor(), anchor_status: "exact" }]);
  const comparison: PullDiff = { base: C, files: [] };
  const key = () => pageSources(r).pull(h, comparison);
  const original = key();
  expect(pageSources(r).pull(structuredClone(h), structuredClone(comparison))).toBe(original);
  expect(pageSources(repo([A, C])).pull(h, comparison)).not.toBe(original);
  expect(pageSources(r).pull(h, { omitted: "resource_limit" })).not.toBe(original);
  expect(pageSources(r).pull(h, { omitted: "no_common_ancestor" })).not.toBe(pageSources(r).pull(h, { omitted: "repository_unavailable" }));
  const file: FileDiff = { oldPath: "a.txt", newPath: "a.txt", newBlob: B, newMode: "100644",
    status: "added", additions: 1, deletions: 0, hunks: [], omitted: 0, binary: false };
  comparison.files.push(file);
  const unlinked = key();
  expect(unlinked).not.toBe(original);
  r.entries.set(file.newPath, { path: file.newPath, type: "blob", mode: "100644", size: 1, oid: B });
  expect(key()).not.toBe(unlinked);
  comparison.files.pop();
  h.comments[0]!.body = "A different comment";
  expect(key()).not.toBe(original);
  h.comments[0]!.body = "Please check";
  h.pull.labels = ["documentation"];
  expect(key()).not.toBe(original);
  const merge = { pull: receipt, comments: [] };
  expect(pageSources(repo([A])).pull(merge, undefined)).not.toBe(pageSources(repo([A, B])).pull(merge, undefined));
});

test("Older and Newer retain the source and discussion filter, including the return to page one", () => {
  const r = repo([A]);
  const links = (fragment: string, path: string, closed = false) => {
    const base = `/forge/demo/${path}/?${closed ? "state=closed&amp;" : ""}`;
    expect(fragment).not.toContain("fg_source=");
    for (const source of ["a".repeat(64), "b".repeat(64)]) {
      const html = serveList(fragment, source);
      expect(html).not.toContain("data-fg-select");
      expect(html).toContain(`href="${base}fg_source=${source}" rel="prev"`);
      expect(html).toContain(`href="${base}page=3&amp;fg_source=${source}" rel="next"`);
    }
  };
  links(commitList(r, [commit(A)], 2, 3).html, "commits");
  for (const kind of ["issues", "pulls"] as const) {
    for (const state of ["open", "closed"] as const) {
      const items = Array.from({ length: 101 }, (_, i) => ({
        number: 101 - i, title: "Topic", state, labels: [], comments: 0, principal: null,
      }));
      const counts = { open: 0, closed: 0, [state]: items.length };
      links(recordList(r, kind, items, state, 2, counts).html, kind, state === "closed");
    }
  }
});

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
  test("cached pages track changed link targets while unrelated changes stay reusable", () => {
    const collision = repo([A, B, C, "abc12340" + "9".repeat(32)]);
    const linked = commit(C, "Reverts abc12340");
    expect(commitPage(r, linked, []).html).toContain(`href="/forge/demo/commit/${A}"`);
    expect(commitPage(collision, linked, []).html).not.toContain(`href="/forge/demo/commit/${A}"`);
    expect(pageSources(r).commit(linked)).not.toBe(pageSources(collision).commit(linked));
    expect(pageSources(r).commit(commit(C))).toBe(pageSources(collision).commit(commit(C)));
    const newer = repo([B, A, C]);
    const file = { type: "blob", mode: "100644", path: "guide.md", oid: C, size: 27 } as const;
    for (const path of [file.path, "plain.txt"]) newer.last.set(path, A);
    expect(pageSources(r).blob(file)).not.toBe(pageSources(newer).blob(file));
    const plain = { ...file, path: "plain.txt" };
    expect(pageSources(r).blob(plain)).toBe(pageSources(newer).blob(plain));
    newer.name = "Renamed";
    expect(pageSources(r).blob(plain)).not.toBe(pageSources(newer).blob(plain));
  });
  test("a merge parent without a generated page stays visible and gains a link when published", () => {
    const merge = { ...commit(A), parents: [B, C] };
    const partial = repo([A, B]);
    const page = commitPage(partial, merge, []).html;
    expect(page).toContain(`href="/forge/demo/commit/${B}"`);
    expect(page).toContain(`<code>${C}</code>`);
    expect(page).not.toContain(`href="/forge/demo/commit/${C}"`);
    expect(pageSources(partial).commit(merge)).not.toBe(pageSources(r).commit(merge));
    expect(commitPage(r, merge, []).html).toContain(`href="/forge/demo/commit/${C}"`);
  });
  test("ids that resolve to one commit and known issue numbers become links", () => {
    const html = commitPage(r, commit(C, "Reverts abc12340 and def5678; fixes #7, not #8 or 1234567."), []).html;
    expect(html).toContain(`<a class="cid" href="/forge/demo/commit/${A}" data-fg-select>abc12340</a>`);
    expect(html).toContain(`href="/forge/demo/commit/${C}" data-fg-select>def5678</a>`);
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
  test("links preserve exact record numbers in subjects, bodies and Markdown", () => {
    const many = repo([A]);
    const n = Number.MAX_SAFE_INTEGER;
    many.numbers.set(n, "pulls");
    many.numbers.set(1000000000, "issues");
    const subject = `See #${n} and #1000000000, not #07 or #9007199254740992`;
    const ctx = { base: many.base, branch: many.branch, dir: "", lookup: () => undefined, numbers: (v: number) => many.numbers.get(v) };
    const linked = { ...commit(A, subject), subject };
    const page = commitPage(many, linked, []).html;
    for (const path of [`pulls/${n}`, "issues/1000000000"]) {
      const href = `href="/forge/demo/${path}"`;
      expect(page.split(href)).toHaveLength(3);
      expect(markdown(subject, ctx)).toContain(href);
    }
    expect(page + markdown(subject, ctx)).not.toMatch(/(?:issues|pulls)\/(?:07|9007199254740992)"/);
    expect(pageSources(many).commit(linked)).not.toBe(pageSources(r).commit(linked));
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
  test("imported closing metadata belongs only to the original close by the importer", () => {
    const r = repo([A], "importer");
    const body = block(url).replace('{"source_author"', '{"state_reason":"completed","closed_at":"2026-03-05T12:00:00Z","source_author"');
    const issue = { ...openedIssue, opened_by: "importer", last_actor: reviewer, body, version: 4, state: "closed" as const };
    const events = ["open", "close", "reopen", "close"].map((name, i) => ({
      version: i + 1, actor: i < 2 ? "importer" : reviewer, action: i ? { name } : { name, title: issue.title, body },
    }));
    const html = issuePage(r, { issue, events }).html;
    const closures = html.split("<b>Closed</b>");
    expect(closures).toHaveLength(3);
    expect(closures[1]).toContain("as completed");
    expect(closures[1]).toContain("2026-03-05");
    expect(closures[2]).not.toContain("as completed");
    expect(closures[2]).not.toContain("2026-03-05");
    expect(issuePage(r, { issue, events: events.map(e => e.version === 2 ? { ...e, actor: reviewer } : e) }).html)
      .not.toContain("as completed");
  });
  test("the opening record alone supplies attribution, including after a body edit or clear", () => {
    const r = repo([A], "importer");
    const issue = { ...openedIssue, opened_by: "importer", last_actor: "importer", body: block(url) };
    const open = { version: 1, actor: "importer", action: { name: "open", body: issue.body, title: issue.title } };
    const renamed = issuePage(r, {
      issue: { ...issue, title: "Renamed", version: 2, last_actor: "Ada" },
      events: [open, { version: 2, actor: "Ada", action: { name: "edit", title: "Renamed" } }],
    }).html;
    expect(renamed).toContain("Body text");
    expect(renamed).not.toContain("Imported GitHub snapshot:");
    for (const body of [block(url).replace("octo", "impostor").replace("Body text", "Replacement"), ""]) {
      const html = issuePage(r, {
        issue: { ...issue, body, version: 2, last_actor: "Eve" },
        events: [open, { version: 2, actor: "Eve", action: { name: "edit", body } }],
      }).html;
      expect(html).toContain(">octo</span> opened this issue");
      expect(html).toContain("principal Eve");
      expect(html).not.toContain("Body text");
      expect(html).not.toContain(">impostor</span>");
      expect(html).toContain(body ? "Replacement" : "No description provided");
    }
  });
  test("matching display prefixes do not confer the opening author's badge", () => {
    const ada = "a".repeat(32), bob = "a".repeat(8) + "b".repeat(24);
    const html = issuePage(repo([A]), {
      issue: { ...openedIssue, opened_by: ada, last_actor: bob, comments: 2, version: 3 },
      events: [
        { version: 1, actor: ada, action: { name: "open", body: openedIssue.body, title: openedIssue.title } },
        { version: 2, actor: ada, action: { name: "comment", body: "Author reply" } },
        { version: 3, actor: bob, action: { name: "comment", body: "Different author" } },
      ],
    }).html;
    expect(html.match(/badge">author</g)).toHaveLength(2);
    expect(html.slice(html.indexOf("Author reply"))).not.toContain('badge">author<');
    expect(html).toContain(">principal aaaaaaaaa</span>");
    expect(html).toContain(">principal aaaaaaaab</span>");
    expect(html).not.toContain(">principal aaaaaaaa</span>");
  });
  test("issue replies quote a prior page without exposing a replaced body or imported envelope", () => {
    const first = { version: 1, actor: issueAuthor, action: { name: "open", body: "Earlier", title: openedIssue.title } };
    const events: IssueHistory["events"] = [
      first,
      { version: 2, actor: reviewer, action: { name: "comment", body: "Useful <line>" } },
      { version: 3, actor: "importer", action: { name: "comment", body: block(url) } },
      ...Array.from({ length: 46 }, (_, i) => ({
        version: i + 4, actor: reviewer, action: { name: "comment", body: "Reply" },
      })),
      { version: 50, actor: reviewer, action: { name: "edit", body: "Current" } },
    ];
    const excerpts = new Map<number, { text: string; truncated: boolean }>();
    for (const [index, text] of ["Earlier", "Useful <line>", "Imported GitHub"].entries()) {
      const version = index + 51;
      const anchor = { target_version: index + 1, byte_start: 0, byte_end: text.length,
        anchor_id: "f".repeat(64), parse_profile_sha256: "b".repeat(64) };
      events.push({ version, actor: reviewer, action: { name: "comment-anchored", body: "Answer", anchor } });
      excerpts.set(version, { text, truncated: false });
    }
    const issue = { ...openedIssue, body: "Current", version: 53, comments: 51, last_actor: reviewer };
    const thread = issuePages(repo([A], "importer"), { issue, events, excerpts });
    // Rebuilding a damaged page must work without first rendering its predecessor.
    const last = thread.render(2).html;
    expect(last).toContain("Previous description");
    expect(last).toContain("<code>Useful &lt;line&gt;</code>");
    expect(last).toContain("Imported text");
    expect(last).not.toMatch(/Earlier|Imported GitHub/);
    expect(thread.render(1).html).toContain("Current");
    expect(thread.render(2).html).toBe(last);
  });
  test("a source that is not a GitHub issue or pull request URL is refused", () => {
    expect(provenance(repo([A], "importer"), "importer", block("javascript:alert(1)"))).toBeUndefined();
    expect(provenance(repo([A], "importer"), "importer", block("https://evil.example/o/demo/issues/7"))).toBeUndefined();
  });
  test("malformed import metadata cannot interrupt a native discussion", () => {
    const r = repo([A], "importer");
    for (const value of ["null", "[]", "42"]) {
      expect(provenance(r, "importer", block(url).replace(/\{.*\}/, value))).toBeUndefined();
    }
    const body = block(url).replace("2026-01-02T03:04:05Z", "invalid date");
    const html = issuePage(r, {
      issue: { ...openedIssue, opened_by: "importer", last_actor: "importer", body },
      events: [{ version: 1, actor: "importer", action: { name: "open", title: openedIssue.title, body } }],
    }).html;
    expect(html).toContain("Body text");
    expect(html).not.toContain("<time");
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
  body: "Original description",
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
      version: 2,
      state: "closed",
      merge_only: false,
      last_metadata_actor: openedBy,
      data: {
        object_format: "sha1",
        source_ref: "refs/heads/import/github/pr-9/head", target_ref: "refs/heads/import/github/pr-9/base",
        source_ref_hex: strToHex("refs/heads/import/github/pr-9/head"), target_ref_hex: strToHex("refs/heads/import/github/pr-9/base"),
        source_tip: B, target_tip: A, title: "Fix the thing", body: "Original description",
      },
      opened_by: openedBy,
      merge: null,
      labels: [],
      labels_version: 0,
      labels_actor: null,
    },
    comments: comments.map((c, i) => ({ ...c, version: i + 1 })),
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
  test("import attribution requires the same capture, repository, original pull and record across every part", () => {
    const root = recordComments("pull-metadata", META);
    const split = recordComments("discussion-comment", remark("5", "other", META.created_at, "x".repeat(40_000)));
    const rewrite = (c: PullComment, fields: object) => {
      const [lead, header, ...payload] = c.body.split("\n");
      return { ...c, body: [lead, JSON.stringify({ ...JSON.parse(header!), ...fields }), ...payload].join("\n") };
    };
    for (const change of [
      { capture_sha256: "a".repeat(64) }, { repository: { id: "2", full_name: "o/demo" } },
      { repository: { id: "1", full_name: "o/fork" } }, { source_number: 10 },
      { source_id: "6" }, { source_id: 5 }, { source_number: undefined },
    ]) {
      for (const parts of [[split[0]!, rewrite(split[1]!, change)], split.map(c => rewrite(c, change))]) {
        const seen = observations([...root, ...parts], "importer");
        expect(seen).toEqual([{ kind: "pull-metadata", record: META }, undefined, undefined]);
      }
    }
    for (const meta of [{ ...META, number: 10 }, { ...META, html_url: "https://github.com/o/demo/pull/10" },
      { ...META, user: { id: "18446744073709551616", login: "octo" } }]) {
      const items = [...recordComments("pull-metadata", meta), ...split];
      expect(observations(items, "importer")).toEqual([undefined, undefined, undefined]);
    }
    const wrongUrl = recordComments("discussion-comment", { ...remark("5", "other", META.created_at, "text"),
      html_url: "https://github.com/o/demo/pull/99#issuecomment-5" });
    expect(observations([...root, ...wrongUrl], "importer")[1]).toBeUndefined();
    expect(observations([...root, ...root], "importer")[1]).toBeUndefined();
    const oversized = recordComments("pull-metadata", { ...META, body: "雪".repeat(350_000) });
    expect(observations(oversized, "importer").every(o => o === undefined)).toBe(true);
  });
  test("the viewer reconstructs the production importer's remapped PR and multipart discussion", async () => {
    const base = resolve(import.meta.dir, "../../..");
    const { compileGithubPullImport } = await import(resolve(base, "scripts/lib/github-pull-import-plan.mjs"));
    const { GITHUB_PULL_SCHEMA } = await import(resolve(base, "scripts/lib/github-pull-source.mjs"));
    const { SOURCE, rawPull, rawDiscussion, rawReview, rawInline } = await import(resolve(base, "tests/operator/github-pull-fixture.mjs"));
    // REST numeric aliases are decimal strings in a canonical capture.
    const large = { ...rawDiscussion(), body: "雪".repeat(12_000) };
    const capture = JSON.parse(JSON.stringify({
      schema: GITHUB_PULL_SCHEMA, consistency: "two-equal-observations-not-atomic", source: SOURCE,
      pulls: [{ pull: rawPull(), discussion: [large], reviews: [rawReview()], inline: [rawInline()] }],
    }, (key, value) => typeof value === "number" && /(?:^|_)id$/.test(key) ? String(value) : value));
    const { tenant_id, repository_id, repository_incarnation, object_format } = pullScope;
    const plan = compileGithubPullImport(capture, {
      endpoint: "https://destination.test/repo", namespace: "refs/heads/import/github/", number_start: "100",
      scope: { tenant_id, repository_id, repository_incarnation, object_format, principal_id: reviewer },
    });
    const comments: PullComment[] = [];
    for (const step of plan.steps) {
      expect(step.number).toBe("100");
      if (step.action === "comment") comments.push({ actor: reviewer, body: step.fields.body, version: comments.length + 1 });
    }
    expect(comments).toHaveLength(5);
    const seen = observations(comments, reviewer);
    const [source] = capture.pulls;
    expect(seen.map(o => o?.record ?? o)).toEqual([source.pull, source.discussion[0], null, source.reviews[0], source.inline[0]]);
    const h = pull(comments, reviewer);
    h.pull.number = 100;
    const r = repo([A, B], reviewer);
    expect(pullCommentCount(r, h)).toBe(3);
    const html = pullPage(r, h, undefined).html;
    const records = pullRecords(r, h);
    expect(records).toEqual(seen);
    expect(pullCommentCount(r, h, records)).toBe(3);
    expect(pullImport(r, h, records)).toEqual(pullImport(r, h));
    expect(pullPage(r, h, undefined, records).html).toBe(html);
    expect(pullRecords(repo([A, B], issueAuthor), h)).toEqual(comments.map(() => undefined));
    expect(html).toContain("https://github.com/acme/project/pull/9");
    expect(html).toContain("Discussion version 5");
    expect(html).toContain("reviewed on GitHub: approved");
    expect(html).toContain("src/main.rs");
    expect(html.match(/class="badge">author/g)).toHaveLength(3);
    expect(html).not.toContain("frankengit-imported-github-observation-v1");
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
  test("long threads order imports before splitting, keep native slots and never split one observation", () => {
    const r = repo([A, B], "importer");
    const ordinary = (body: string) => ({ version: 1, actor: reviewer, body });
    const multi = recordComments("discussion-comment",
      remark("61", "alice", "2026-03-05T01:00:00Z", "First part " + "雪".repeat(12_000) + " Last part"));
    expect(multi).toHaveLength(2);
    const h = pull([
      ...recordComments("pull-metadata", META),
      ...Array.from({ length: 48 }, (_, i) => ordinary(`Native ${i}`)),
      ...multi,
      ordinary("Between imports"),
      ...recordComments("discussion-comment", remark("62", "bob", "2026-03-04T22:00:00Z", "Earlier import")),
    ]);
    const pages = pullPages(r, h, { omitted: "resource_limit" });
    expect(pages.pages).toBe(2);
    const first = pages.render(1).html;
    const second = pages.render(2).html;
    expect(first.indexOf("Earlier import")).toBeGreaterThan(0);
    expect(first.indexOf("Between imports")).toBeGreaterThan(first.indexOf("Earlier import"));
    expect(first).toContain("exceeded the forge’s review limit");
    expect(first).not.toMatch(/First part|Last part|<b>Closed<\/b>/);
    expect(second).toContain("First part");
    expect(second).toContain("Last part");
    expect(second).toContain("<b>Closed</b>");
    expect(second).not.toMatch(/Current description|Earlier import|Between imports|Files changed|utf8-json-fragment/);
    const edge = pull([h.comments[0]!, ...h.comments.slice(1, 49), ordinary("49th native"), ...multi]);
    const boundary = pullPages(r, edge, undefined);
    expect(boundary.pages).toBe(2);
    expect(boundary.render(1).html).not.toContain("First part");
    expect(boundary.render(2).html).toContain("Last part");
  });
  test("PR commits stop before the recorded merge base even when the target is another branch", () => {
    const fork = repo([A, B, C]);
    fork.commits.set(C, { ...commit(C), subject: "Shared ancestor" });
    fork.commits.set(B, { ...commit(B), subject: "Source change", parents: [C] });
    fork.commits.set(A, { ...commit(A), subject: "Target change", parents: [C] });
    const selected = pull([]);
    const html = pullPage(fork, selected, { base: C, files: [] }).html;
    expect(html).toContain("Source change");
    expect(html).not.toMatch(/Shared ancestor|Target change/);
    fork.commits.delete(B);
    const missing = pullPage(fork, selected, { base: C, files: [] }).html;
    expect(missing).not.toContain(`href="/forge/demo/commit/${B}"`);
    expect(missing).toContain(B);
    expect(missing).toContain("first-parent");
    expect(missing).toContain("0 changed files");
  });

  test("a bounded source history identifies an incomplete range without counting older commits", () => {
    const ids = Array.from({ length: 251 }, (_, n) => (n + 1).toString(16).padStart(40, "0"));
    const history = repo([A, C, ...ids]);
    for (const [i, id] of ids.entries()) {
      history.commits.set(id, { ...commit(id), subject: "History row " + i + ".", parents: [ids[i + 1] ?? C] });
    }
    const selected = pull([]);
    selected.pull.data!.source_tip = ids[0]!;
    const page = pullPage(history, selected, { base: C, files: [] }).html;
    expect(page).toContain("up to 250");
    expect(page).not.toContain("History row 250.");
    expect(page).toContain("History row 249.");
    expect(page.indexOf("History row 249.")).toBeLessThan(page.indexOf("History row 0."));
  });

  const r = repo([A, B], "importer");
  const comments = [
    ...recordComments("pull-metadata", META),
    ...recordComments("discussion-comment", remark("6", "reviewer", "2026-03-04T08:00:00Z", "Second remark")),
    ...recordComments("discussion-comment", remark("5", "octo", "2026-03-04T07:00:00Z", "First remark")),
    ...recordComments("review", { id: "7", html_url: "https://github.com/o/demo/pull/9#pullrequestreview-7", user: { id: "3", login: "maintainer" }, state: "CHANGES_REQUESTED", submitted_at: "2026-03-04T07:30:00Z", body: "" }),
    { version: 0, actor: "forge-user", body: "A note written on the forge after the import" },
  ];
  test("an imported pull request shows its GitHub authors, branches and comments in order, and no import JSON", () => {
    const html = pullPage(r, pull(comments), undefined).html;
    expect(html).toContain(`Opened by <span class="who">octo</span> on GitHub`);
    expect(html.slice(html.indexOf("<h2>GitHub snapshot"))).toContain("Originally into <code>main</code> from <code>octo:fix/thing</code>");
    expect(html).not.toContain("principal importe");
    expect(html).toContain('Last metadata action by <span class="who" title="importer">importing account</span>');
    expect(html).not.toContain("frankengit-imported-github-observation-v1");
    const order = ["Original description", "First remark", "reviewed on GitHub: changes requested", "Second remark", "A note written on the forge"].map((s) => html.indexOf(s));
    expect(order.every((at) => at >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(html).toContain(`href="https://github.com/o/demo/pull/9#issuecomment-5"`);
    expect(html.slice(0, html.indexOf("Current description"))).toContain("<code>import/github/pr-9/base</code> ← <code>import/github/pr-9/head</code>");
    expect(pullCommentCount(r, pull(comments))).toBe(4);
    expect(pullImport(r, pull(comments))?.prov).toMatchObject({ login: "octo", createdAt: META.created_at, closedAt: META.closed_at, body: "Original description" });
  });
  test("PR snapshot separates the opener, current description, last metadata actor and label writer", () => {
    const samePrefix = reviewer.slice(0, 8) + "ee".repeat(12);
    const h = pull([], reviewer);
    Object.assign(h.pull, { last_metadata_actor: samePrefix, labels: [" bug ", "bug", "two  words"],
      labels_version: 7, labels_actor: issueAuthor });
    const page = () => pullPage(r, h, undefined).html;
    const html = page();
    expect(html).toContain(`Opened by <span class="who" title="${reviewer}"`);
    expect(html).toContain("Current description");
    expect(html).not.toContain('class="badge">author');
    expect(html).toContain(`Last metadata action by <span class="who" title="${samePrefix}"`);
    expect(html).toContain(">principal ababababa</span>");
    expect(html).toContain(">principal ababababe</span>");
    expect(html).toContain(`Label version 7 by <span class="who" title="${issueAuthor}"`);
    expect(html).toContain("> bug </");
    expect(html).toContain(">two  words</");
    h.pull.labels = [];
    expect(page()).toContain("Cleared");
    expect(page()).toContain("Label version 7");
    h.pull.labels_version = 0;
    h.pull.labels_actor = null;
    expect(page()).toContain("No labels set");
    expect(page()).not.toContain("Label version");
    const commenter = reviewer.slice(0, -1) + "0";
    h.comments.push({ actor: commenter, body: "Same prefix", version: 1 });
    expect(page()).toContain(`>principal ${commenter}</span>`);
    expect(page()).toContain(`>principal ${reviewer}</span>`);
  });
  test("PR snapshot keeps the original GitHub merge time off the native close event", () => {
    const meta = { ...META, merged: true, merged_at: "2026-03-04T18:00:00Z" };
    const html = pullPage(r, pull(recordComments("pull-metadata", meta)), undefined).html;
    expect(html).toContain("<b>Closed</b></span>");
    expect(html).toContain('Merged <time datetime="2026-03-04T18:00:00.000Z"');
    expect(html).not.toContain("2026-03-05");
  });
  test("PR snapshot keeps the imported opener separate after a remap, edit and retarget", () => {
    const h = pull(comments);
    Object.assign(h.pull, { number: 42, version: 5, last_metadata_actor: reviewer });
    Object.assign(h.pull.data!, { body: "Revised here", target_ref: "refs/heads/stable", target_ref_hex: strToHex("refs/heads/stable") });
    const html = pullPage(r, h, undefined).html;
    expect(html).toContain("#42");
    expect(html).toContain("Opened by <span class=\"who\">octo");
    expect(html).toContain(`href="${META.html_url}"`);
    expect(html).toContain("Revised here");
    expect(html).toContain("Current description");
    expect(html).toContain("<code>stable</code>");
    expect(html).not.toContain('class="badge">author');
    expect(html).not.toContain("wants to merge into <code>main");
    expect(html).not.toContain("<b>Closed</b> <time");
    expect(pullImport(r, h)?.prov.body).toBe("Original description");
    h.pull.data!.body = "";
    const cleared = pullPage(r, h, undefined).html;
    expect(cleared).toContain("No description provided.");
    expect(cleared).not.toContain("Original description");
  });
  test("PR snapshot never reinterprets an issue import as a PR reply and preserves absent GitHub users", () => {
    const body = 'Imported GitHub snapshot: https://github.com/o/demo/issues/5\nnote\n\n~~~json\n{"source_author":{"login":"other"}}\n~~~\nReply';
    const h = pull([...recordComments("pull-metadata", { ...META, user: null }), { version: 2, actor: "importer", body }]);
    const html = pullPage(r, h, undefined).html;
    expect(html).toContain('Opened by <span class="who">unknown GitHub user</span> on GitHub');
    expect(html).toContain("Imported GitHub snapshot");
    expect(html).not.toContain('class="who">other</span>');
    expect(pullCommentCount(r, h)).toBe(1);
  });
  test("on a pull request someone else opened, the importer's records are not attribution", () => {
    const h = pull(comments, "someone-else");
    expect(pullImport(r, h)).toBeUndefined();
    expect(pullCommentCount(r, h)).toBe(comments.length);
    const html = pullPage(r, h, undefined).html;
    expect(html).toContain("principal someone-");
    expect(html).not.toContain("<h2>GitHub snapshot");
    expect(html).not.toContain("Originally into <code>main</code>");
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
  test("changed paths link only to the same bytes and mode at the selected path", () => {
    const r = repo([A, B]);
    const path = pathKey(Buffer.from([0x64, 0x2f, 0xff]));
    const node: TreeEntry = { path, oid: C, mode: "100644", type: "blob", size: 5 };
    const entry: NativeReviewEntry = { path_hex: pathHex(path), kind: "added", before: null,
      after: { mode: node.mode, object_id: C }, content: { kind: "binary", before_bytes: 0, after_bytes: 5 } };
    const files = reviewEntriesToFileDiffs([entry]);
    const changes = () => commitPage(r, commit(B), files).html;
    const review = () => pullPage(r, pull([]), { base: A, files }).html;
    const link = 'href="/forge/demo/blob-hex/main/642fff" data-fg-select';
    const source = (id = B) => pageSources(r).commit(commit(id));
    const original = source();
    r.last.set(path, B);
    r.entries.set("d/%FF", { ...node, path: "d/%FF" });
    expect(changes()).not.toContain("/blob");
    expect(review()).not.toContain("/blob");
    r.entries.set(path, node);
    expect(changes()).toContain(link);
    expect(review()).toContain(link);
    expect(changes()).toContain('data-copy="642fff"');
    const matched = source();
    expect(matched).not.toBe(original);
    for (const wrong of [{ oid: A }, { mode: "100755" }, { type: "commit" as const, mode: "160000" }]) {
      r.entries.set(path, { ...node, ...wrong });
      expect(source()).not.toBe(matched);
      expect(changes()).not.toContain(link);
      expect(review()).not.toContain(link);
    }
    r.entries.set(path, node);
    r.last.set("d/%FF", A);
    expect(source()).toBe(matched);
    r.branch = "v2/stable";
    expect(source()).not.toBe(matched);
    expect(changes()).toContain("/blob-hex/v2%2Fstable/642fff");
    r.branch = "main";
    r.last.set(path, A);
    expect(source()).toBe(original);
    expect(changes()).not.toContain(link);
    expect(review()).toContain(link);
  });

  test("only the result of a change can link from its diff to a file", () => {
    const r = repo([A]);
    const current = { mode: "100644", object_id: B };
    const change = (after: NativeReviewEntry["after"], kind: NativeReviewEntry["kind"]) => {
      const entries = reviewEntriesToFileDiffs([{ path_hex: strToHex("a&b.txt"), kind,
        before: current, after, content: { kind: "object_only" } }], "Paths only");
      return commitPage(r, commit(A), entries).html;
    };
    r.entries.set("a&b.txt", { type: "blob", oid: B, mode: "100644", path: "a&b.txt", size: 5 });
    r.last.set("a&b.txt", A);
    expect(change(null, "deleted")).not.toContain("/blob/");
    expect(change({ mode: "160000", object_id: B }, "type_changed")).not.toContain("/blob/");
    expect(change({ mode: "040000", object_id: B }, "type_changed")).not.toContain("/blob/");
    expect(change({ mode: "100755", object_id: B }, "mode_changed")).not.toContain("/blob/");
    r.entries.get("a&b.txt")!.mode = "100755";
    const listing = change({ mode: "100755", object_id: B }, "mode_changed");
    expect(listing).toContain('href="/forge/demo/blob/main/a%26b.txt" data-fg-select');
    expect(listing).toContain("a&amp;b.txt");
    expect(listing).not.toContain("#diff-");
  });

  test("gitlinks keep their own commit IDs and byte paths cannot impersonate text paths", () => {
    const link = (object_id: string) => ({ object_id, mode: "160000" });
    const changed: NativeReviewEntry = { path_hex: strToHex("vendor"), kind: "modified",
      before: link(A), after: link(B), content: { kind: "object_only" } };
    for (const entry of [changed, { ...changed, before: null, kind: "added" },
      { ...changed, after: null, kind: "deleted" }] as const) {
      const html = diffSection(reviewEntriesToFileDiffs([entry]));
      expect(html).toContain("Submodule");
      expect(html).not.toContain("Empty file");
      expect(html).not.toContain("/commit/");
      expect(html.includes(A)).toBe(!!entry.before);
      expect(html.includes(B)).toBe(!!entry.after);
    }
    const pair = reviewEntriesToFileDiffs(["hex ff", "%FF"].map(path => ({ ...changed, path_hex: strToHex(path) }))
      .concat({ ...changed, path_hex: "ff" }));
    const html = diffSection(pair);
    expect(html.match(/class="badge">bytes</g)?.length).toBe(2);
    expect(html).toContain("hex ff");
    expect(html).toContain("%FF");
    expect(html).toContain('data-copy="ff"');
    expect(html).not.toContain("\0");
    const nested = diffSection(reviewEntriesToFileDiffs(["2546462fff", "ff2f254646"].map(path_hex => ({ ...changed, path_hex }))));
    expect(nested).toContain('%FF/<span class="badge">bytes</span> %FF');
    expect(nested).toContain('<span class="badge">bytes</span> %FF/%FF');
    expect(nested).toContain('data-copy="ff2f254646"');
  });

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

  test("commit history verifies original bytes and compares unambiguous tree and parent IDs in native order", async () => {
    let page: object = {};
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json(page) });
    try {
      for (const format of ["sha1", "sha256"] as const) {
        const tree = "ab".repeat(format === "sha1" ? 20 : 32);
        const parents = [tree.replace("a", "c"), tree.replace("a", "d")];
        const headers = ["tree " + tree.toUpperCase(), ...parents.map(id => "parent " + id.toUpperCase())];
        const snapshot = "alg:2:" + "a".repeat(64);
        const read = (lines: string[], fault = "") => {
          const body = lines.join("\n") + "\ngpgsig signed\n parent opaque\n\nPreserve Case\n";
          const oid = fixtureOid("commit", bytes(body), format);
          page = { ...browseHeaders("source_commit_range", format), snapshot_token: snapshot, source_ref_tip: oid,
            start_commit: oid, stop_commit: parents[0], next_commit: null, next_cursor: null, root_reached: false, stop_reached: true,
            commits: [{ object_id: oid, tree_id: fault === "wire" ? tree.toUpperCase() : tree,
              parents: fault === "order" ? [...parents].reverse() : parents,
              body_hex: strToHex(fault === "normalize" ? body.replace(tree.toUpperCase(), tree) : body) }] };
          return commitRange({ url: server.url.origin, token: "" }, {
            format, ref: "refs/heads/main", expectedHead: snapshot, expectedRefTip: oid, stopCommit: parents[0],
            stopWhenKnown: fault === "order" ? new Set([oid]) : undefined,
          });
        };
        expect((await read(headers)).commits[0]).toMatchObject({ tree, parents, subject: "Preserve Case" });
        for (const fault of ["normalize", "wire", "order"]) {
          await expect(read(headers, fault)).rejects.toThrow("Invalid forge page");
        }
        for (const bad of [["tree " + tree, ...headers], [headers[0]!, " extra", ...headers.slice(1)],
          [...headers, " extra"], [" orphan", ...headers], ["malformed", ...headers]]) {
          await expect(read(bad)).rejects.toThrow("Invalid forge page");
        }
      }
    } finally {
      server.stop(true);
    }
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
          before_bytes: 14,
          after_bytes: 14,
          hunks: [
            {
              old: { byte_start: 0, byte_end: 14, line_start: 0, line_count: 3 },
              new: { byte_start: 0, byte_end: 14, line_start: 0, line_count: 3 },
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

  test("native hunks keep final newlines, invalid UTF-8 and byte spans distinct", () => {
    const lines = (before: string, after: string, fault = "") => {
      const span = (hex: string) => ({
        byte_start: 0, byte_end: hex.length / 2, line_start: 0, line_count: hex ? 1 : 0,
      });
      const old = span(before);
      const next = span(after);
      const hunk = { old, new: next, before_hex: before, after_hex: after };
      const before_bytes = old.byte_end;
      if (fault === "bytes") old.byte_end--;
      if (fault === "lines") next.line_count++;
      if (fault === "offset") old.line_start++;
      const [entry] = reviewEntriesToFileDiffs([{
        path_hex: "61", kind: "modified", before: { object_id: A, mode: "100644" }, after: { object_id: B, mode: "100644" },
        content: { kind: "text", before_bytes, after_bytes: next.byte_end, additions: 1, deletions: 1,
          hunks: fault === "overlap" ? [hunk, hunk] : [hunk] },
      }]);
      return entry!.hunks[0]!.lines.map(line => line.t + line.text);
    };
    const noLF = "\\No newline at end of file";
    expect(lines("610a", "61")).toEqual(["-a", "+a", noLF]);
    expect(lines("61", "610a")).toEqual(["-a", noLF, "+a"]);
    expect(lines("61", "62")).toEqual(["-a", noLF, "+b", noLF]);
    expect(lines("610d0a", "610a")).toEqual(["-a␍", "+a"]);
    expect(lines("ff0a", "fe0a")).toEqual(["-hex ff", "+hex fe"]);
    for (const fault of ["bytes", "lines", "offset", "overlap"]) {
      expect(() => lines("610a", "620a", fault)).toThrow(/hunk/);
    }
  });

  test("wholeTree, forgeLastChanges, commitRange, and commitDiff 413 fallback paginate cleanly over HTTP", async () => {
    const forge: Forge = { url: "http://forge.test/repo.git", token: "tok" };
    const origFetch = globalThis.fetch;
    const seenCalls: { path: string; body: URLSearchParams }[] = [];
    const commitRaw = (msg: string, parent?: string) =>
      strToHex(
        `tree ${"a".repeat(40)}\n${parent ? `parent ${parent}\n` : ""}author Ada <a@b> 1700000000 +0000\ncommitter Ada <a@b> 1700000000 +0000\n\n${msg}\n`,
      );
    const B = fixtureOid("commit", Buffer.from(commitRaw("first"), "hex"));
    const C = fixtureOid("commit", Buffer.from(commitRaw("second", B), "hex"));
    let historyFault = "";
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const path = url.slice(forge.url.length);
      const body = new URLSearchParams(String(init?.body ?? ""));
      seenCalls.push({ path, body });
      if (path === "/api/v1/source/whole-tree") {
        if (!body.get("after_path_hex")) {
          return new Response(
            JSON.stringify({
              ...browseHeaders("source_whole_tree"), commit: C, root_tree: "a".repeat(40),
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
            ...browseHeaders("source_whole_tree"), commit: C, root_tree: "a".repeat(40),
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
              ...lastHeaders(C), commits_scanned: 1, tree_entries_visited: 2,
              snapshot_token: "alg:1:" + "0".repeat(64),
              source_ref_tip: C,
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
            ...lastHeaders(B), commits_scanned: 2, tree_entries_visited: 4,
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
            entries: [
              { path_hex: strToHex("README.md"), commit_id: A },
              { path_hex: strToHex("src"), commit_id: A },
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
              ...browseHeaders("source_commit_range"), start_commit: C, stop_commit: body.get("stop_commit"),
              next_commit: body.get("stop_commit") === B ? null : B,
              snapshot_token: "alg:1:" + "0".repeat(64),
              source_ref_tip: C,
              commits: [{ object_id: C, tree_id: "a".repeat(40), parents: [B], body_hex: commitRaw("second", B) + (historyFault === "hex" ? "a" : "") }],
              next_cursor: historyFault === "truncated" || body.get("stop_commit") === B ? null : "v1:cur2",
              root_reached: historyFault === "truncated",
              stop_reached: body.get("stop_commit") === B,
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            ...browseHeaders("source_commit_range"), start_commit: B, stop_commit: null, next_commit: null,
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
            commits: historyFault === "splice"
              ? [{ object_id: C, tree_id: "a".repeat(40), parents: [B], body_hex: commitRaw("second", B) }]
              : [{ object_id: B, tree_id: "a".repeat(40), parents: [], body_hex: commitRaw("first") }],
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
            commit: C, paths_only: true,
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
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
      expect(diff.files).toHaveLength(1);
      expect(diff.files![0]!.newPath).toBe("big.rs");
      expect(diff.files![0]!.notDrawn).toContain("bounded line or byte limit");
      expect(detectObjectFormat(new Map([["refs/heads/main", "a".repeat(64)]]))).toBe("sha256");
      expect(seenCalls.length).toBe(8);
      const history = { ref: "refs/heads/main", format: "sha1", expectedHead: wt.snapshotToken, expectedRefTip: C } as const;
      for (const boundary of [{ stopCommit: B }, { maxTotal: 1 }, { stopWhenKnown: new Set([B]) }]) {
        expect((await commitRange(forge, { ...history, ...boundary })).commits.map(c => c.oid)).toEqual([C]);
      }
      for (historyFault of ["splice", "hex", "truncated"]) {
        await expect(commitRange(forge, history)).rejects.toThrow(/first-parent|hex|continuation/);
      }
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("a merge walk pins the visible ref across retries and stops at a known parent", async () => {
    const head = "alg:1:" + "a".repeat(64);
    const ref = { hex: strToHex("refs/heads/") + "ff" };
    const row = (parent?: string) => {
      const body = `tree ${A}\n${parent ? "parent " + parent + "\n" : ""}\nsubject\n`;
      return { object_id: fixtureOid("commit", bytes(body)), tree_id: A,
        parents: parent ? [parent] : [], body_hex: strToHex(body) };
    };
    const base = row();
    const middle = row(base.object_id);
    const side = row(middle.object_id);
    const params = { ref, format: "sha1", expectedHead: head, expectedRefTip: C, startCommit: side.object_id, limit: 2 } as const;
    const seen: [string | null, string | null, number][] = [];
    let fault = "";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const start = form.get("start_commit");
      const cursor = form.get("cursor");
      const limit = Number(form.get("limit"));
      seen.push([start, cursor, limit]);
      if (seen.length > 4 || form.get("ref_hex") !== ref.hex || form.get("expected_head") !== head ||
          form.get("expected_ref_tip") !== C || req.headers.has("authorization")) return new Response(null, { status: 400 });
      if (limit > 1 && !fault) return Response.json({ code: "commit_metadata_bytes_limit_exceeded" }, { status: 413 });
      const current = cursor ? middle : side;
      const suffix = fault === "suffix" ? { ...base, body_hex: "00" } : base;
      const terminal = cursor && fault;
      return Response.json({
        ...browseHeaders("source_commit_range"), ref: null, ref_hex: ref.hex,
        source_ref_tip: cursor && fault === "tip" ? B : C, snapshot_token: head,
        start_commit: current.object_id, commits: terminal ? [middle, suffix] : [current],
        stop_commit: null, stop_reached: false, root_reached: !!terminal,
        next_commit: terminal ? null : current.parents[0],
        next_cursor: terminal ? (fault === "cursor" ? "extra" : null) : cursor ? "root" : "middle",
      });
    } });
    const forge = { url: server.url.origin, token: "" };
    try {
      for (const change of [{ startCommit: "0".repeat(40) }, { expectedRefTip: undefined }, { expectedHead: undefined }]) {
        await expect(commitRange(forge, { ...params, ...change })).rejects.toThrow("history start");
      }
      expect(seen).toHaveLength(0);
      const result = await commitRange(forge, { ...params, stopWhenKnown: new Set([base.object_id]) });
      expect(result.commits.map(c => c.oid)).toEqual([side.object_id, middle.object_id]);
      expect(seen).toEqual([[side.object_id, null, 2], [side.object_id, null, 1], [null, "middle", 1]]);
      for (fault of ["tip", "cursor", "suffix"]) {
        seen.length = 0;
        await expect(commitRange(forge, { ...params, stopWhenKnown: new Set([base.object_id]) }))
          .rejects.toThrow(/source ref tip|terminal continuation|Git commit identity/);
      }
    } finally {
      server.stop(true);
    }
  });

  for (const tree of [false, true]) {
    test(`${tree ? "whole-tree" : "commit-range"} recovers after large rows and spaces out rejected growth attempts`, async () => {
      const head = "alg:1:" + "a".repeat(64);
      const rows: { object_id: string; tree_id: string; parents: string[]; body_hex: string }[] = [];
      let tip = "";
      for (let i = 0; i < 130; i++) {
        const body = `tree ${A}\n${tip ? `parent ${tip}\n` : ""}\nstep ${i}\n`;
        const oid = fixtureOid("commit", bytes(body));
        rows.push({ object_id: oid, tree_id: A, parents: tip ? [tip] : [], body_hex: strToHex(body) });
        tip = oid;
      }
      rows.reverse();
      const ids = rows.map(row => row.object_id);
      const paths = rows.map((_, i) => `p${String(i).padStart(3, "0")}`);
      const params = { ref: "refs/heads/main", format: "sha1", expectedHead: head, expectedRefTip: tip, limit: 32 } as const;
      const attempts: [number, number][] = [];
      const budgets = new Set<string | null>();
      let fault = "";
      const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
        const form = new URLSearchParams(await req.text());
        const cursor = form.get(tree ? "after_path_hex" : "cursor");
        budgets.add(form.get("max_metadata_bytes"));
        const start = !cursor ? 0 : tree ? paths.findIndex(path => strToHex(path) === cursor) + 1 : ids.indexOf(cursor);
        const limit = Number(form.get("limit"));
        attempts.push([start, limit]);
        if (attempts.length > 160 || (cursor && start <= 0) || limit < 1 || limit > params.limit ||
            form.get("expected_head") !== head || form.get("expected_ref_tip") !== tip ||
            form.get("ref_hex") !== strToHex(params.ref) || req.headers.has("authorization")) {
          return new Response(null, { status: 400 });
        }
        if (limit > 1 && (!start || fault === "persistent")) {
          return Response.json({ code: tree ? "resource_limit" : "commit_metadata_bytes_limit_exceeded" }, { status: 413 });
        }
        const moved = fault === "moved" && start > 0 && limit > 1;
        const base = { ...browseHeaders(tree ? "source_whole_tree" : "source_commit_range"),
          snapshot_token: moved ? "other" : head, source_ref_tip: tip };
        const end = start + limit;
        if (tree) return Response.json({ ...base, root_tree: A, commit: tip,
          entries: paths.slice(start, end).map(path => ({
            path_hex: strToHex(path), mode: "100644", kind: "file", object_id: B, size: 1,
          })),
          next_after_path_hex: end < paths.length ? strToHex(paths[end - 1]!) : null });
        return Response.json({ ...base, start_commit: ids[start], stop_commit: null, commits: rows.slice(start, end),
          next_commit: ids[end] ?? null, next_cursor: ids[end] ?? null, root_reached: end >= ids.length, stop_reached: false });
      } });
      const forge = { url: server.url.origin, token: "" };
      const read = async () => tree
        ? (await wholeTree(forge, params)).entries.map(e => e.path)
        : (await commitRange(forge, params)).commits.map(c => c.oid);
      try {
        expect(await read()).toEqual(tree ? paths : ids);
        expect(attempts.filter(([at]) => at)).toEqual([
          [1, 2], [3, 4], [7, 8], [15, 16], [31, 32], [63, 32], [95, 32], [127, 32],
        ]);
        expect(attempts.filter(([at]) => !at).map(([, limit]) => limit)).toEqual([32, 16, 4, 1]);
        if (!tree) {
          attempts.length = 0;
          const limited = await commitRange(forge, { ...params, maxTotal: 10 });
          expect(limited.commits.map(c => c.oid)).toEqual(ids.slice(0, 10));
          expect(attempts.every(([at, n]) => at + n <= 10)).toBe(true);
        }
        attempts.length = 0;
        fault = "moved";
        await expect(read()).rejects.toThrow(/snapshot/);
        expect(attempts.at(-1)).toEqual([1, 2]);
        attempts.length = 0;
        fault = "persistent";
        expect(await read()).toEqual(tree ? paths : ids);
        expect(attempts.filter(([at, n]) => at > 0 && n > 1).map(([at]) => at)).toEqual([1, 3, 7, 15, 31, 63, 127]);
        expect([...budgets]).toEqual([tree ? null : String(8 * 1024 * 1024)]);
      } finally {
        server.stop(true);
      }
    });
  }

  test("an invalid walk size cannot manufacture an empty history with no snapshot", async () => {
    const forge = { url: "", token: "" };
    const params = { ref: "refs/heads/main", format: "sha1" } as const;
    for (const n of [0, -1, 0.5, Number.NaN, Infinity]) {
      await expect(wholeTree(forge, { ...params, limit: n })).rejects.toThrow(/invalid browse page size/);
      await expect(commitRange(forge, { ...params, limit: n })).rejects.toThrow(/invalid browse page size/);
      await expect(commitRange(forge, { ...params, maxTotal: n })).rejects.toThrow(/invalid history bound/);
    }
  });

  test("browse pages retry only the refused window and keep the selected tree and first-parent cursor", async () => {
    const head = "alg:1:" + "a".repeat(64);
    const body = (parent?: string) => `tree ${A}\n${parent ? `parent ${parent}\n` : ""}\nexample\n`;
    const parent = fixtureOid("commit", bytes(body()));
    const tip = fixtureOid("commit", bytes(body(parent)));
    const params = { ref: "refs/heads/main", expectedHead: head, expectedRefTip: tip, format: "sha1", limit: 4 } as const;
    const seen: [string | null, number][] = [];
    let fault = "";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const tree = new URL(req.url).pathname.endsWith("/whole-tree");
      const cursor = form.get(tree ? "after_path_hex" : "cursor");
      const limit = Number(form.get("limit"));
      seen.push([cursor, limit]);
      if (seen.length > 5 || form.get("expected_head") !== head || form.get("expected_ref_tip") !== tip ||
          form.get("ref_hex") !== strToHex(params.ref) || req.headers.has("authorization")) return new Response(null, { status: 400 });
      if (fault === "deny") return Response.json({ code: "unauthorized" }, { status: 401 });
      if (fault === "unrelated") return Response.json({ code: "tree_depth_limit_exceeded" }, { status: 413 });
      if (fault === "oversized") return new Response(" ".repeat(16 * 1024 * 1024 + 1));
      if (cursor && (limit > 1 || fault === "single")) {
        const code = !tree && limit === 4 ? "commit_metadata_bytes_limit_exceeded" : "resource_limit";
        return Response.json({ code }, { status: 413 });
      }
      const base = {
        ...browseHeaders(tree ? "source_whole_tree" : "source_commit_range"),
        snapshot_token: cursor && fault === "head" ? "other" : head, source_ref_tip: tip,
        ...(cursor && fault === "incarnation" ? { repository_incarnation: "d".repeat(32) } : {}),
        ...(cursor && fault === "ref" ? { ref: "refs/heads/other" } : {}),
      };
      if (tree) return Response.json({
        ...base, root_tree: A, commit: tip, next_after_path_hex: cursor ? null : fault === "skip" ? "62" : "61",
        entries: [{ path_hex: cursor && fault !== "repeat" ? "62" : "61", mode: "100644", kind: "file", object_id: B, size: 8 }],
      });
      const oid = cursor ? parent : tip;
      const row = { object_id: oid, tree_id: cursor && fault === "tree" ? B : A,
        parents: cursor && fault !== "parents" ? [] : [parent], body_hex: strToHex(body(cursor ? undefined : parent)) };
      return Response.json({
        ...base, start_commit: oid, stop_commit: cursor && fault === "stop" ? B : null, stop_reached: false, root_reached: !!cursor,
        next_commit: cursor ? null : parent, next_cursor: cursor ? null : "older",
        commits: cursor && fault === "over" ? [row, row] : [row],
      });
    } });
    try {
      const forge = { url: server.url.origin, token: "" };
      expect((await wholeTree(forge, params)).entries.map(e => e.path)).toEqual(["a", "b"]);
      expect(seen).toEqual([[null, 4], ["61", 4], ["61", 2], ["61", 1]]);
      seen.length = 0;
      expect((await commitRange(forge, params)).commits.map(c => c.oid)).toEqual([tip, parent]);
      expect(seen).toEqual([[null, 4], ["older", 4], ["older", 2], ["older", 1]]);
      for (fault of ["tree", "parents", "stop"]) {
        seen.length = 0;
        await expect(commitRange(forge, params)).rejects.toThrow("Invalid forge page");
        expect(seen).toEqual([[null, 4], ["older", 4], ["older", 2], ["older", 1]]);
      }
      for (const read of [wholeTree, commitRange]) {
        for (fault of ["incarnation", "ref"]) {
          seen.length = 0;
          await expect(read(forge, params)).rejects.toThrow("Invalid forge page");
          expect(seen.length).toBe(4);
        }
        for (fault of ["head", "deny", "single", "unrelated"]) {
          seen.length = 0;
          await expect(read(forge, params)).rejects.toThrow(fault === "head" ? /snapshot/ : fault === "deny" ? /401/ : /413/);
          expect(seen.length).toBe(fault === "deny" || fault === "unrelated" ? 1 : 4);
        }
      }
      for (fault of ["skip", "repeat"]) {
        seen.length = 0;
        await expect(wholeTree(forge, params)).rejects.toThrow(/continuation|order/);
      }
      seen.length = 0;
      fault = "over";
      await expect(commitRange(forge, params)).rejects.toThrow(/exceeded/);
      seen.length = 0;
      fault = "oversized";
      await expect(wholeTree(forge, params)).rejects.toThrow(/oversized response/);
      expect(seen).toHaveLength(1);
    } finally {
      server.stop(true);
    }
  });

  test("forgeLastChanges keeps distinct history bytes separate even across the early stop boundary", async () => {
    const live = "same-\ufffd.txt";
    const snap = "alg:1:" + "8".repeat(64);
    const requests: (string | null)[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const cursor = form.get("cursor");
      requests.push(cursor);
      if (requests.length > 2 || form.get("expected_head") !== snap || form.get("expected_ref_tip") !== C) {
        return new Response(null, { status: 400 });
      }
      return Response.json({
        ...lastHeaders(cursor ? B : C), source_ref_tip: C, snapshot_token: snap,
        commits_scanned: 1, tree_entries_visited: 2, root_reached: false, next_after_path_hex: null,
        entries: [{ path_hex: cursor ? strToHex(live) : "73616d652d802e747874", commit_id: cursor ? B : C }],
        next_cursor: cursor ? "older" : "second", next_commit: cursor ? A : B,
      });
    } });
    try {
      const last = await forgeLastChanges({ url: server.url.origin, token: "" }, {
        ref: "refs/heads/main", format: "sha1", expectedHead: snap, expectedRefTip: C,
        maxCommits: 1, stopWhenResolved: new Set([live]), firstParents: [C, B, A],
      });
      expect(last.get(live)).toBe(B);
      expect(requests).toEqual([null, "second"]);
    } finally {
      server.stop(true);
    }
  });

  test("forgeLastChanges binds every path page to one window, in component order, through smaller replies", async () => {
    const snap = "alg:1:" + "0".repeat(64);
    const paths = ["a", "a/b", "a.ext", "z"];
    const trace: [string | null, string | null, number][] = [];
    let fault = "";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const cursor = form.get("cursor");
      const after = form.get("after_path_hex");
      const limit = Number(form.get("limit"));
      trace.push([cursor, after, limit]);
      if (trace.length > 8 || form.get("expected_head") !== snap || form.get("expected_ref_tip") !== C) {
        return new Response(null, { status: 400 });
      }
      const header = { ...lastHeaders(cursor ? A : C), snapshot_token: snap, source_ref_tip: C, commits_scanned: cursor ? 1 : 2,
        tree_entries_visited: 9, root_reached: !!cursor, next_cursor: null, next_commit: null, next_after_path_hex: null };
      if (cursor) return Response.json({ ...header, entries: [{ path_hex: strToHex("z"), commit_id: A }] });
      if (!after) return Response.json({ ...header, next_after_path_hex: strToHex(fault === "path-cursor" ? "a" : "a/b"),
        entries: [{ path_hex: strToHex("a"), commit_id: C }, { path_hex: strToHex("a/b"), commit_id: C }] });
      if (limit > 1) return Response.json({ code: "resource_limit" }, { status: 413 });
      const path = fault === "repeat" ? "a/b" : fault === "backward" ? "a" : "a.ext";
      return Response.json({ ...header, start_commit: fault === "start" ? B : C,
        ref_hex: fault === "ref" ? strToHex("refs/heads/elsewhere") : header.ref_hex,
        repository_incarnation: fault === "scope" ? "e".repeat(32) : header.repository_incarnation,
        commits_scanned: fault === "scan" ? 1 : 2, tree_entries_visited: fault === "visits" ? 10 : 9,
        entries: [{ path_hex: fault === "invalid" ? "612f00" : strToHex(path), commit_id: fault === "outside" ? A : B }],
        root_reached: fault === "root", next_commit: fault === "skip" ? B : A,
        next_cursor: fault === "cursor" ? null : "last" });
    } });
    const read = () => forgeLastChanges({ url: server.url.origin, token: "" }, {
      ref: "refs/heads/main", format: "sha1", expectedHead: snap, expectedRefTip: C,
      firstParents: [C, B, A], stopWhenResolved: new Set(paths), limit: 2,
    });
    try {
      expect([...(await read()).entries()]).toEqual([["a", C], ["a/b", C], ["a.ext", B], ["z", A]]);
      expect(trace).toEqual([[null, null, 2], [null, "612f62", 2], [null, "612f62", 1], ["last", null, 1]]);
      for (fault of ["path-cursor", "repeat", "backward", "invalid", "start", "ref", "scope", "scan", "visits",
        "outside", "root", "skip", "cursor"]) {
        trace.length = 0;
        await expect(read()).rejects.toThrow("Invalid forge page");
      }
    } finally {
      server.stop(true);
    }
  });

  test("forgeLastChanges checks the newest live parent across path pages and commit windows", async () => {
    const snap = "alg:1:" + "0".repeat(64);
    const dir = pathKey(Buffer.of(255));
    const child = dir + "/x";
    let parent: string | null = C;
    let file = B;
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const older = form.has("cursor");
      const first = !older && !form.has("after_path_hex") && parent;
      const entries = older ? [{ path_hex: "ff", commit_id: A }, { path_hex: "ff2f78", commit_id: A }] :
        first ? [{ path_hex: "ff", commit_id: parent }] : file ? [{ path_hex: "ff2f78", commit_id: file }] : [];
      return Response.json({
        ...lastHeaders(older ? A : C), snapshot_token: snap, source_ref_tip: C, entries,
        commits_scanned: older ? 1 : 2, tree_entries_visited: 5, root_reached: older,
        next_after_path_hex: first && file ? "ff" : null, next_commit: older || (first && file) ? null : A,
        next_cursor: older || (first && file) ? null : "older",
      });
    } });
    const read = (paths = [dir, child]) => forgeLastChanges({ url: server.url.origin, token: "" }, {
      ref: "refs/heads/main", format: "sha1", expectedHead: snap, expectedRefTip: C,
      firstParents: [C, B, A], stopWhenResolved: new Set(paths), limit: parent && file ? 1 : 2,
    });
    try {
      // A sibling can change more recently than this particular child.
      expect([...(await read())]).toEqual([[dir, C], [child, B]]);
      parent = B;
      expect([...(await read())]).toEqual([[dir, B], [child, B]]);
      file = C;
      await expect(read()).rejects.toThrow("last-change parent");
      parent = null;
      await expect(read()).rejects.toThrow("last-change parent");
      expect([...(await read([child]))]).toEqual([[child, C]]);
      parent = B;
      file = "";
      expect([...(await read())]).toEqual([[dir, B], [child, A]]);
    } finally {
      server.stop(true);
    }
  });

  test("forgeLastChanges regrows path pages independently of sparse commit windows and backs off repeated probes", async () => {
    const snap = "alg:1:" + "0".repeat(64);
    const paths = Array.from({ length: 32 }, (_, i) => "f" + String(i).padStart(2, "0"));
    const trace: [number, number, number][] = [];
    let mode = "recover";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const after = form.get("after_path_hex");
      const offset = after === null ? 0 : paths.findIndex(p => strToHex(p) === after) + 1;
      const count = Number(form.get("limit"));
      const window = Number(form.get("max_commits"));
      const cursor = form.get("cursor");
      trace.push([window, offset, count]);
      if (trace.length > 48 || (after && !offset) || form.get("expected_head") !== snap ||
          form.get("expected_ref_tip") !== C || form.get("ref_hex") !== strToHex("refs/heads/main") ||
          (cursor !== null && cursor !== "older")) return new Response(null, { status: 400 });
      if (!cursor) return Response.json({
        ...lastHeaders(C), snapshot_token: snap, source_ref_tip: C,
        entries: mode === "unchanged" ? [{ path_hex: strToHex("deleted"), commit_id: C }] : [],
        commits_scanned: 1, tree_entries_visited: 0, root_reached: false,
        next_cursor: "older", next_commit: B, next_after_path_hex: null,
      });
      if ((!offset || mode === "persistent") && count > 1) {
        return Response.json({ code: "resource_limit" }, { status: 413 });
      }
      const entries = paths.slice(offset, offset + count).map(p => ({ path_hex: strToHex(p), commit_id: B }));
      return Response.json({
        ...lastHeaders(B), snapshot_token: mode === "moved" && offset && count > 1 ? "moved" : snap,
        source_ref_tip: C, entries, commits_scanned: 1, tree_entries_visited: paths.length, root_reached: true,
        next_cursor: null, next_commit: null, next_after_path_hex: offset + count < paths.length ? entries.at(-1)!.path_hex : null,
      });
    } });
    const read = (limit = 8) => forgeLastChanges({ url: server.url.origin, token: "" }, {
      ref: "refs/heads/main", format: "sha1", expectedHead: snap, expectedRefTip: C, maxCommits: 1,
      firstParents: [{ oid: C, tree: A }, { oid: B, tree: A }], stopWhenResolved: new Set(paths), limit,
    });
    try {
      const reference = [...(await read(1))];
      expect(reference).toEqual(paths.map(p => [p, B]));
      trace.length = 0;
      expect([...(await read())]).toEqual(reference);
      expect(trace).toEqual([[1, 0, 8], [2, 0, 8], [2, 0, 4], [2, 0, 1],
        [2, 1, 2], [2, 3, 4], [2, 7, 8], [2, 15, 8], [2, 23, 8], [2, 31, 8]]);
      trace.length = 0;
      mode = "persistent";
      expect([...(await read())]).toEqual(reference);
      expect(trace.filter(([, , n]) => n === 2).map(([, i]) => i)).toEqual([1, 3, 7, 15, 31]);
      trace.length = 0;
      mode = "moved";
      await expect(read()).rejects.toThrow("Invalid forge page");
      expect(trace.at(-1)).toEqual([2, 1, 2]);
      trace.length = 0;
      // Check the next window's parent before filtering historical rows.
      mode = "unchanged";
      await expect(read()).rejects.toThrow("unchanged tree");
      expect(trace).toEqual([[1, 0, 8]]);
      trace.length = 0;
      for (const bad of [0, -1, 1.5, NaN]) await expect(read(bad)).rejects.toThrow("invalid browse page size");
      expect(trace).toHaveLength(0);
    } finally {
      server.stop(true);
    }
  });

  test("forgeLastChanges discards partial windows and only retries the exhausted budget", async () => {
    const snap = "alg:1:" + "0".repeat(64);
    const trace: [number, number, string | null][] = [];
    let refusal = "";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const form = new URLSearchParams(await req.text());
      const commits = Number(form.get("max_commits"));
      const resolved = Number(form.get("max_resolved_entries"));
      const after = form.get("after_path_hex");
      trace.push([commits, resolved, after]);
      if (trace.length > 4) return new Response(null, { status: 400 });
      if (refusal || after || (commits === 1 && resolved < 250_000)) {
        return Response.json({ code: refusal || "last_changes_entries_limit_exceeded" }, { status: 413 });
      }
      const more = commits === 2;
      return Response.json({
        ...lastHeaders(C), snapshot_token: snap, source_ref_tip: C, commits_scanned: commits,
        tree_entries_visited: 3, root_reached: more, next_commit: more ? null : B, next_cursor: more ? null : "older",
        next_after_path_hex: more ? "61" : null, entries: [{ path_hex: "61", commit_id: more ? B : C }],
      });
    } });
    const read = () => forgeLastChanges({ url: server.url.origin, token: "" }, {
      ref: "refs/heads/main", format: "sha1", expectedHead: snap, expectedRefTip: C,
      firstParents: [C, B], stopWhenResolved: new Set(["a"]), maxCommits: 2, limit: 1,
    });
    try {
      expect((await read()).get("a")).toBe(C);
      expect(trace).toEqual([[2, 100_000, null], [2, 100_000, "61"], [1, 100_000, null], [1, 250_000, null]]);
      for (refusal of ["last_changes_entries_limit_exceeded", "tree_depth_limit_exceeded", "resource_limit"]) {
        trace.length = 0;
        await expect(read()).rejects.toMatchObject({ status: 413, code: refusal });
        expect(trace.length).toBe(refusal === "last_changes_entries_limit_exceeded" ? 3 : 1);
      }
    } finally {
      server.stop(true);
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
            ...lastHeaders(C),
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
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
            ...lastHeaders(B),
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
            entries: [
              { path_hex: strToHex("README.md"), commit_id: B },
              { path_hex: strToHex("src/lib.rs"), commit_id: B },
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
    for (const bucket of windowBuckets) bucket.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);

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
          ...lastHeaders(idx ? (idx + 1).toString(16).repeat(40) : C),
          snapshot_token: "alg:1:" + "0".repeat(64),
          source_ref_tip: C,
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
      globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) =>
        new Response(
          JSON.stringify({
            ...lastHeaders(new URLSearchParams(String(init?.body)).has("cursor") ? B : C),
            snapshot_token: "alg:1:" + "0".repeat(64),
            source_ref_tip: C,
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

  test("issue and pull pages and details stay on the tree head and reject inconsistent continuations", async () => {
    const head = "alg:1:" + "a".repeat(64);
    const selection = { ...pullScope, snapshot_token: head };
    const record = { ...openedIssue, number: 3, version: 101, comments: 100, last_actor: reviewer };
    const seen: URL[] = [];
    let fault = "none";
    const versions = Array.from({ length: 101 }, (_, i) => i + 1);
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        seen.push(url);
        if (seen.length > 8) return new Response("too many requests", { status: 500 });
        const list = url.pathname === "/api/v1/issues" || url.pathname === "/api/v1/pulls";
        const cursor = Number(url.searchParams.get("after") ?? url.searchParams.get("after_version"));
        const snapshot_token = !list && cursor && fault === "moved" ? "other" : head;
        if (list) {
          const limit = Number(url.searchParams.get("limit"));
          if (limit > 50) return Response.json({ code: "resource_limit" }, { status: 413 });
          const native = { ...pull([], reviewer).pull, number: 3, merge_only: false };
          return Response.json({
            snapshot_token: fault === "missing" ? undefined : head,
            after: cursor, limit, next_after: null,
            ...(url.pathname.endsWith("issues") ? { ...issueScope, type: "issue_page", issues: [record] }
              : { ...pullList, pull_requests: [native] }),
          });
        }
        const limit = Number(url.searchParams.get("limit"));
        if (fault === "large-detail" && !cursor && limit > 25) {
          return Response.json({ code: "resource_limit" }, { status: 413 });
        }
        const next = fault === "stalled" ? 100 :
          fault === "truncated" || cursor + limit >= versions.length ? null : cursor + limit;
        const number = fault === "wrong-number" ? 4 : 3;
        const items = versions.slice(cursor, cursor + limit).map(version => ({
          version: cursor && fault === "repeated" ? 100 : version, actor: reviewer, body: "message",
        }));
        const common = { snapshot_token, found: fault !== "absent", limit };
        const after = fault === "cursor" ? 2 : cursor;
        if (fault === "drift" && cursor) items.push({ version: 102, actor: "reader", body: "another head" });
        if (url.pathname.endsWith("comments")) {
          return Response.json({ ...common, ...conversation, number, comments: items.map(c => ({ ...c, actor: reviewer })), next_after: next, after,
            complete: fault === "complete" || next === null, discussion_version: fault === "drift" && cursor ? 102 : 101 });
        }
        const events = items.map(({ version, actor, body }) => version === 1
          ? { version, actor: issueAuthor, action: { name: "open", title: record.title, body: record.body, labels: [] } }
          : { version, actor, action: { name: "comment", body } });
        return Response.json({ ...issueScope, ...common, type: "issue_history", after_version: after, next_after_version: next,
          ...(cursor && fault === "scope" ? { source_head: "other" } : {}),
          issue: { ...record, number, ...(cursor && fault === "changed" ? { labels: ["unexpected"] } : {}) }, events });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      expect((await issues(forge, head, selection)).issues[0]!.events.map(e => e.version)).toEqual(versions);
      expect((await pulls(forge, head)).pulls[0]!.comments.map(e => e.version)).toEqual(versions);
      expect(seen.map(u => u.searchParams.get("expected_head"))).toEqual(Array(8).fill(head));
      expect(seen.map(u => u.searchParams.get("limit"))).toEqual(["100", "50", "100", "100", "100", "50", "100", "100"]);
      fault = "large-detail";
      for (const cursor of ["after_version", "after"]) {
        seen.length = 0;
        const start = cursor === "after_version" ? "0" : null;
        const history = cursor === "after_version" ? (await issues(forge, head, selection)).issues[0]!.events :
          (await pulls(forge, head)).pulls[0]!.comments;
        expect(history.map(event => event.version)).toEqual(versions);
        expect(seen.slice(2).map(({ searchParams: q }) =>
          [q.get("expected_head"), q.get(cursor), q.get("limit")])).toEqual([
          [head, start, "100"], [head, start, "50"], [head, start, "25"],
          // Only 26 versions remain after the second page. Keep the proven limit.
          [head, "25", "50"], [head, "75", "50"],
        ]);
      }
      for (const read of [issues, pulls]) {
        for (fault of ["moved", "absent", "stalled", "missing", "wrong-number", "truncated", "repeated", "cursor"]) {
          seen.length = 0;
          await expect(read(forge, head, selection)).rejects.toThrow(/snapshot|continuation|detail/);
          expect(seen.length).toBeLessThanOrEqual(4);
        }
      }
      for (fault of ["complete", "drift"]) {
        seen.length = 0;
        await expect(pulls(forge, head)).rejects.toThrow(/continuation|detail/);
      }
      for (fault of ["scope", "changed"]) {
        seen.length = 0;
        await expect(issues(forge, head, selection)).rejects.toThrow(/issue/);
        expect(seen).toHaveLength(4);
      }
    } finally {
      server.stop(true);
    }
  });

  test("issue snapshots agree with the displayed description, milestone and ordinary and anchored replies", async () => {
    const snapshot_token = "alg:1:" + "a".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    const shared = { ...issueScope, snapshot_token, limit: 100 };
    const record = { ...openedIssue, version: 5, body: "Now **edited**", milestone: 23, comments: 2, last_actor: reviewer };
    const anchor = { target_version: 1, byte_start: 0, byte_end: 3, anchor_id: "f".repeat(64), parse_profile_sha256: "a".repeat(64) };
    const actions = [
      { name: "open", title: record.title, body: "Stale text", labels: [] },
      { name: "comment", body: "Earlier reply" },
      { name: "edit", body: record.body },
      { name: "set-milestone", milestone: 23, expected_milestone_version: 1 },
      { name: "comment-anchored", body: "Later reply", anchor },
    ];
    const events = actions.map((action, i) => ({ version: i + 1, actor: i ? reviewer : issueAuthor, action }));
    const list = { ...shared, type: "issue_page", after: 0, next_after: null, issues: [record] };
    const detail = { ...shared, type: "issue_history", found: true, issue: record, after_version: 0, next_after_version: null, events };
    let listing: unknown = list;
    let history: unknown = detail;
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      if (new URL(req.url).pathname.endsWith("/milestones/23")) return Response.json(milestoneHistory(snapshot_token));
      return Response.json(new URL(req.url).pathname.endsWith("/issues") ? listing : history);
    } });
    try {
      const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, selection);
      const html = issuePage(repo([A]), (await read()).issues[0]!).html;
      expect(html).toContain("Now <strong>edited</strong>");
      expect(html).not.toContain("Stale text");
      expect(html).toContain("<h2>Milestone</h2><p>#23</p>");
      expect(html).toContain("2 comments");
      expect(html).toContain("version 1");
      expect(html).toContain("bytes [0, 3)");
      expect(html).toContain("Previous description");
      expect(html).not.toContain("<code>Sta</code>");
      expect(html.match(/Earlier reply|Later reply/g)).toEqual(["Earlier reply", "Later reply"]);
      const onComment = async (body: string, change: Partial<typeof anchor>) => {
        const selected = { ...anchor, target_version: 2, ...change };
        history = { ...detail, events: events.map(e => e.version === 2 ? { ...e, action: { ...e.action, body } }
          : e.version === 5 ? { ...e, action: { ...e.action, anchor: selected } } : e) };
        return issuePage(repo([A]), (await read()).issues[0]!).html;
      };
      const linked = await onComment("é😄<b>!", { byte_start: 2, byte_end: 9 });
      expect(linked).toContain("<code>😄&lt;b&gt;</code>");
      expect(linked).toContain(anchor.anchor_id);
      expect(linked).toContain(anchor.parse_profile_sha256);
      const long = await onComment("x".repeat(511) + "😄!", { byte_end: 516 });
      expect(long).toContain("<code>" + "x".repeat(511) + "</code>…");
      expect(long).not.toContain("�");
      for (const change of [{ byte_start: 1 }, { byte_end: 3 }, { byte_end: 11 }, { byte_end: 0 },
        { target_version: 4 }, { anchor_id: "0".repeat(64) }, { parse_profile_sha256: "invalid" }]) {
        await expect(onComment("é😄<b>!", change)).rejects.toThrow(/issue anchor/);
      }
      history = detail;
      for (const mismatch of [{ schema_version: 2 }, { object_format: "sha256" }, { tenant_id: undefined },
        { repository_id: "other" }, { repository_incarnation: "other" }, { source_head: "other" }, { type: "other" }]) {
        listing = { ...list, ...mismatch, issues: [] };
        await expect(read()).rejects.toThrow(/issue selection/);
        listing = list;
        history = { ...detail, ...mismatch };
        await expect(read()).rejects.toThrow(/issue selection/);
        history = detail;
      }
      for (const mismatch of [{ body: "Different" }, { assignees: ["Bob"] }, { last_actor: "Ada" }, { state: "closed" },
        { comments: 1 }, { locked: true }, { milestone: null }, { title: "Different" }]) {
        history = { ...detail, issue: { ...record, ...mismatch } };
        await expect(read()).rejects.toThrow(/issue detail/);
      }
      for (const mismatch of [{ milestone: "23" }, { milestone: 2 ** 53 }, { comments: 1 }, { opened_by: reviewer },
        { body: "Stale text" }, { title: "Foreign title" }, { state: "closed" }, { last_actor: issueAuthor }]) {
        const issue = { ...record, ...mismatch };
        listing = { ...list, issues: [issue] };
        history = { ...detail, issue };
        await expect(read()).rejects.toThrow(/issue/);
      }
      listing = list;
      for (const action of [{ name: "comment" }, { name: "open" }, { name: "comment-anchored", body: "Missing anchor" },
        { name: "comment-anchored", body: "Future anchor", anchor: { ...anchor, target_version: 5 } }]) {
        history = { ...detail, events: [...events.slice(0, -1), { ...events.at(-1), action }] };
        await expect(read()).rejects.toThrow(/issue/);
      }
    } finally {
      server.stop(true);
    }
  });

  test("numbered inventories check the native replay budget per page before fetching histories", async () => {
    const snapshot_token = "alg:1:" + "3".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    let extra = 0, staged = 0;
    const calls: string[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const url = new URL(req.url);
      calls.push(url.pathname);
      if (url.searchParams.get("expected_head") !== snapshot_token) return new Response(null, { status: 400 });
      const page = { snapshot_token, after: 0, limit: 100, next_after: null };
      const rows = (record: object) => [1, 2].map(number => ({
        ...record, number, version: 32_768 + (number === 2 ? extra : 0),
      }));
      switch (url.pathname) {
        case "/api/v1/issues":
          return Response.json({ ...page, ...issueScope, type: "issue_page", issues: rows(openedIssue) });
        case "/api/v1/pulls":
          return Response.json({ ...page, ...pullList, pull_requests: rows(pull([], reviewer).pull) });
        case "/api/v1/milestones":
          return Response.json({ ...page, ...issueScope, type: "milestone_page", scope: "repository_milestones",
            milestones: rows({ ...milestoneHistory(snapshot_token).milestone, open_issues: 0 }) });
        default: return new Response(null, { status: 404 });
      }
    } });
    try {
      const forge = { url: server.url.origin, token: "" };
      const plans = () => milestoneCatalog(forge, selection, new Map(), async rows => { staged += rows.length; });
      expect((await issueInventory(forge, snapshot_token, selection)).issues).toHaveLength(2);
      expect((await pullInventory(forge, snapshot_token, selection)).pulls).toHaveLength(2);
      await plans();
      expect(staged).toBe(2);
      extra = 1;
      await expect(issueInventory(forge, snapshot_token, selection)).rejects.toThrow(/replay/);
      await expect(pullInventory(forge, snapshot_token, selection)).rejects.toThrow(/replay/);
      await expect(plans()).rejects.toThrow(/replay/);
      expect(staged).toBe(2);
      expect(calls).toEqual(Array(2).fill(["/api/v1/issues", "/api/v1/pulls", "/api/v1/milestones"]).flat());
    } finally {
      server.stop(true);
    }
  });

  test("pull comments stop at an impossible replay length before requesting another window", async () => {
    const snapshot_token = "alg:1:" + "5".repeat(64);
    let high = 65_536;
    const cursors: number[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/api/v1/pulls") return Response.json({ ...pullList, snapshot_token,
        after: 0, limit: 100, next_after: null, pull_requests: [pull([], reviewer).pull] });
      const after = Number(url.searchParams.get("after"));
      cursors.push(after);
      // At the supported boundary the first window is valid. The second read must honor revocation.
      if (after) return new Response(null, { status: 403 });
      return Response.json({ ...conversation, snapshot_token, number: 9, found: true, after, limit: 100,
        next_after: 100, complete: false, discussion_version: high,
        comments: Array.from({ length: 100 }, (_, i) => ({ version: i + 1, actor: reviewer, body: "Reply" })) });
    } });
    try {
      const read = () => pulls({ url: server.url.origin, token: "" }, snapshot_token, { ...pullScope, snapshot_token });
      await expect(read()).rejects.toThrow(/403/);
      expect(cursors).toEqual([0, 100]);
      cursors.length = 0;
      high++;
      await expect(read()).rejects.toThrow(/replay/);
      expect(cursors).toEqual([0]);
    } finally {
      server.stop(true);
    }
  });

  test("issue inventory matches known fields independently of JSON order and ignores unused presentation fields", async () => {
    const snapshot_token = "alg:1:" + "a".repeat(64);
    const body = "雪".repeat(21_845) + "!";
    const edge = { target_kind: "issue", target_id: "9", note: "Follow up", added_by: reviewer, added_at_version: 2 } as const;
    const row = { ...openedIssue, body, version: 2, last_actor: reviewer, cross_references: [edge] };
    const reversed = (record: object) => Object.fromEntries(Object.entries(record).reverse());
    let changed: object = {};
    const paths: string[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const path = new URL(req.url).pathname;
      paths.push(path);
      const page = { ...issueScope, snapshot_token, limit: 100 };
      if (path === "/api/v1/issues") return Response.json({ ...page, type: "issue_page", after: 0, next_after: null,
        issues: [{ ...row, body_rendered: "list-only" }] });
      return Response.json({ ...page, type: "issue_history", found: true, after_version: 0, next_after_version: null,
        issue: { ...reversed(row), cross_references: [reversed(edge)], body_rendered: "detail-only", ...changed },
        events: [
          { version: 1, actor: issueAuthor, action: { name: "open", title: row.title, body, labels: [] } },
          { version: 2, actor: reviewer, action: { name: "add-cross-reference", target_kind: "issue", target_id: "9", note: edge.note } },
        ] });
    } });
    try {
      const inventory = () => issueInventory({ url: server.url.origin, token: "" }, snapshot_token, { ...pullScope, snapshot_token });
      const listed = await inventory();
      expect(listed.issues).toEqual([{ number: 7, state: "open" }]);
      expect(paths).toEqual(["/api/v1/issues"]);
      const [history] = await Array.fromAsync(listed.histories);
      expect(history!.issue).toEqual(row);
      expect(paths).toEqual(["/api/v1/issues", "/api/v1/issues/7"]);
      for (changed of [{ body: body.slice(0, -1) + "?" }, { labels: ["a", "a"] }, { title: "Another" },
        { cross_references: [{ ...edge, note: "Changed" }] }, { cross_references: [{ ...edge, added_by: issueAuthor }] }]) {
        await expect((await inventory()).histories.next()).rejects.toThrow(/issue detail/);
      }
    } finally {
      server.stop(true);
    }
  });

  test("legacy issues without a milestone field stay unassigned and need no milestone endpoint", async () => {
    const snapshot_token = "alg:1:" + "b".repeat(64);
    const { milestone: _missing, ...legacy } = openedIssue;
    const shared = { ...issueScope, snapshot_token, limit: 100 };
    const requests: string[] = [];
    let listed = legacy, shown = legacy;
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const path = new URL(req.url).pathname;
      requests.push(path);
      if (path.endsWith("/issues")) return Response.json({ ...shared, type: "issue_page", after: 0, next_after: null, issues: [listed] });
      return Response.json({ ...shared, type: "issue_history", found: true, issue: shown, after_version: 0, next_after_version: null,
        events: [{ version: 1, actor: issueAuthor, action: { name: "open", title: legacy.title, body: legacy.body, labels: [] } }] });
    } });
    try {
      const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, { ...pullScope, snapshot_token });
      expect((await read()).issues[0]!.issue.milestone).toBeNull();
      shown = openedIssue;
      expect((await read()).milestones.size).toBe(0);
      listed = openedIssue;
      shown = legacy;
      expect((await read()).milestones.size).toBe(0);
      expect(requests).toEqual(Array(3).fill(["/api/v1/issues", "/api/v1/issues/7"]).flat());
    } finally {
      server.stop(true);
    }
  });

  test("milestone membership checks the selected open version and reconciles progress across history windows", async () => {
    const snapshot_token = "alg:1:" + "9".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    const initial = milestoneHistory(snapshot_token);
    const milestone = { ...initial.milestone, version: 101, state: "closed" as const, closed_issues: 1, last_actor: issueAuthor,
      title: "Ship", body: "", due_at: null };
    const lifecycle = [
      ...initial.events,
      { version: 2, actor: reviewer, action: { name: "close" } },
      { version: 3, actor: reviewer, action: { name: "reopen" } },
      ...Array.from({ length: 96 }, (_, i) => ({ version: i + 4, actor: reviewer, action: { name: "edit", title: "Ship" } })),
      { version: 100, actor: reviewer, action: { name: "close" } },
      { version: 101, actor: issueAuthor, action: { name: "edit", body: "", due_at: null } },
    ];
    const first = { ...openedIssue, version: 2, milestone: 23 };
    const second = { ...first, number: 8, version: 3, state: "closed" };
    const shared = { ...issueScope, snapshot_token, limit: 100 };
    const requests: string[] = [];
    let version: unknown = 1, fault = "";
    const details: number[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const url = new URL(req.url);
      if (url.searchParams.get("expected_head") !== snapshot_token || req.headers.has("authorization")) return new Response(null, { status: 403 });
      const cleared = fault === "clear";
      const repeated = fault === "repeat";
      const rows = cleared ? [{ ...first, version: 3, milestone: null }] : [repeated ? { ...first, version: 3 } : first, second];
      if (url.pathname === "/api/v1/issues") return Response.json({ ...shared, type: "issue_page", after: 0, next_after: null, issues: rows });
      const issue = rows.find(row => url.pathname === "/api/v1/issues/" + row.number);
      if (issue) details.push(issue.number);
      if (issue) return Response.json({ ...shared, type: "issue_history", found: true, issue, after_version: 0, next_after_version: null,
        events: [
          { version: 1, actor: issueAuthor, action: { name: "open", title: issue.title, body: issue.body, labels: [] } },
          { version: 2, actor: issueAuthor, action: { name: "set-milestone", milestone: 23,
            expected_milestone_version: issue.number === 7 ? version : fault === "late-closed" ? 100 : 99 } },
          ...(issue.version === 3 ? [{ version: 3, actor: issueAuthor, action: repeated && issue.number === 7
            ? { name: "set-milestone", milestone: 23, expected_milestone_version: 3 }
            : { name: cleared ? "clear-milestone" : "close" } }] : []),
        ] });
      if (url.pathname !== "/api/v1/milestones/23") return new Response(null, { status: 404 });
      const after = Number(url.searchParams.get("after_version")), limit = Number(url.searchParams.get("limit"));
      requests.push(after + "/" + limit);
      if (fault === "denied") return new Response(null, { status: 403 });
      if (fault === "limit" && limit === 100) return Response.json({ code: "resource_limit" }, { status: 413 });
      const row = cleared ? { ...milestone, open_issues: 0, closed_issues: 0 } : milestone;
      const events = lifecycle.slice(after, after + limit);
      return Response.json({ ...initial, after_version: after, limit, next_after_version: after + limit < 101 ? after + limit : null,
        milestone: row, events,
        ...(fault === "progress" ? { milestone: { ...row, open_issues: 2 } } : {}),
        ...(fault === "forged" ? { milestone: { ...row, due_at: 0 } } : {}),
        ...(fault === "huge" ? { milestone: { ...row, version: 65_537 } } : {}),
        ...(fault === "actor" ? { milestone: { ...row, last_actor: reviewer } } : {}),
        ...(fault === "invalid-date" && !after ? { events: [{ ...initial.events[0], action: { ...initial.events[0]!.action, due_at: -1 } }, ...events.slice(1)] } : {}),
        ...(fault === "transition" && !after ? { events: [events[0], { ...events[1], action: { name: "reopen" } }, ...events.slice(2)] } : {}),
        ...(after && fault === "changed" ? { milestone: { ...row, title: "different" } } : {}),
        ...(after && fault === "moved" ? { snapshot_token: "other" } : {}),
        ...(after && fault === "scope" ? { scope: "other" } : {}),
        ...(after && fault === "missing" ? { found: false } : {}),
        ...(after && fault === "tenant" ? { tenant_id: "0".repeat(32) } : {}),
        ...(after && fault === "stall" ? { next_after_version: after } : {}),
      });
    } });
    try {
      const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, selection);
      const inventory = () => issueInventory({ url: server.url.origin, token: "" }, snapshot_token, selection);
      const stopped = await inventory();
      expect(stopped.issues.map(row => row.number)).toEqual([7, 8]);
      expect(details).toEqual([]);
      for await (const h of stopped.histories) {
        expect(h.issue.number).toBe(7);
        expect(stopped.milestones.get(23)).toEqual(milestone);
        break;
      }
      expect(details).toEqual([7]);
      expect(requests).toEqual(["0/100", "100/100"]);
      requests.length = 0;
      fault = "late-closed";
      const invalid = await inventory();
      expect((await invalid.histories.next()).value?.issue.number).toBe(7);
      await expect(invalid.histories.next()).rejects.toThrow(/milestone/);
      expect(requests).toEqual(["0/100", "100/100"]);
      fault = "";
      requests.length = 0;
      expect((await read()).milestones.get(23)).toEqual(milestone);
      expect(requests).toEqual(["0/100", "100/100"]);
      requests.length = 0;
      fault = "limit";
      expect((await read()).milestones.get(23)).toEqual(milestone);
      expect(requests).toEqual(["0/100", "0/50", "50/50", "100/50"]);
      fault = "clear";
      expect((await read()).milestones.get(23)?.open_issues).toBe(0);
      version = 2;
      await expect(read()).rejects.toThrow(/milestone/);
      fault = "";
      for (version of [undefined, "1", 0, 2, 100, 102, 2 ** 53]) await expect(read()).rejects.toThrow(/milestone/);
      version = 3;
      expect((await read()).milestones.size).toBe(1);
      fault = "repeat";
      expect((await read()).milestones.get(23)?.open_issues).toBe(1);
      version = 4;
      await expect(read()).rejects.toThrow("invalid issue milestone");
      version = 1;
      for (fault of ["progress", "forged", "huge", "actor", "invalid-date", "transition", "changed", "moved", "scope", "missing", "tenant", "stall", "denied"]) {
        await expect(read()).rejects.toThrow(/milestone|selection|snapshot|continuation|403/);
      }
    } finally {
      server.stop(true);
    }
  });

  test("milestone inventory keeps sparse numbers, checks every cursor and agrees with referenced history", async () => {
    const snapshot_token = "alg:1:" + "3".repeat(64);
    const milestone = { ...milestoneHistory(snapshot_token).milestone, state: "open" as const };
    const referenced = new Map([[23, milestone]]);
    const rows = [milestone, ...Array.from({ length: 100 }, (_, i) => ({
      ...milestone, number: 101 + i * 2, title: "Plan " + i, open_issues: 0,
    }))];
    const calls: string[] = [];
    let fault = "";
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const url = new URL(req.url);
      if (url.pathname !== "/api/v1/milestones" || url.searchParams.get("expected_head") !== snapshot_token ||
          req.headers.has("authorization")) return new Response(null, { status: 400 });
      const after = Number(url.searchParams.get("after"));
      const limit = Number(url.searchParams.get("limit"));
      calls.push(`${after}/${limit}`);
      if (fault === "missing") return new Response(null, { status: 404 });
      if (after && fault === "denied") return new Response(null, { status: 403 });
      if (after && limit === 100) return Response.json({ code: "resource_limit" }, { status: 413 });
      const milestones = rows.filter(row => row.number > after).slice(0, limit);
      const next_after = milestones.length === limit ? milestones.at(-1)!.number : null;
      const last = milestones.at(-1)!;
      const bad: Record<string, object> = {
        title: { title: "界".repeat(86) }, body: { body: "a\0b" }, counts: { closed_issues: 1 },
        actor: { last_actor: issueAuthor }, state: { state: "closed" }, date: { due_at: -1 },
        version: { version: 65537 }, unsafe: { number: 2 ** 53 }, duplicate: { number: after },
      };
      if (after && bad[fault]) milestones[milestones.length - 1] = { ...last, ...bad[fault] };
      if (!after && fault === "mismatch") milestones[0] = { ...milestone, body: "Other plan" };
      if (after && fault === "empty") milestones.length = 0;
      return Response.json({ ...issueScope, type: "milestone_page", scope: "repository_milestones",
        after, limit, next_after, milestones, snapshot_token,
        ...(after && fault === "moved" ? { snapshot_token: "changed" } : {}),
        ...(after && fault === "tenant" ? { tenant_id: "f".repeat(32) } : {}),
        ...(after && fault === "scope" ? { scope: "other" } : {}),
        ...(after && fault === "stall" ? { next_after: after } : {}),
      });
    } });
    try {
      const forge = { url: server.url.origin, token: "" };
      const selected = { ...pullScope, snapshot_token };
      const read = async () => {
        const seen: Milestone[] = [];
        await milestoneCatalog(forge, selected, referenced, async batch => {
          await Bun.sleep(1);
          expect(calls.length).toBe(seen.length ? 3 : 1);
          seen.push(...batch);
        });
        return seen;
      };
      await expect(milestoneCatalog(forge, selected, referenced, async () => {
        throw new Error("staging interrupted");
      })).rejects.toThrow("staging interrupted");
      expect(calls).toEqual(["0/100"]);
      calls.length = 0;
      expect(await read()).toEqual(rows);
      expect(calls).toEqual(["0/100", "297/100", "297/50"]);
      for (fault of ["title", "body", "counts", "actor", "state", "date", "version", "unsafe", "duplicate",
        "empty", "mismatch", "moved", "tenant", "scope", "stall", "denied", "missing"]) {
        calls.length = 0;
        await expect(read()).rejects.toThrow(/milestone|snapshot|coordinates|continuation|403|404/);
      }
      fault = "";
      calls.length = 0;
      // The second page gets a fresh replay budget despite the first 100 rows.
      rows[100]!.version = 65_536;
      expect(await read()).toEqual(rows);
      expect(referenced.size).toBe(1);
    } finally {
      server.stop(true);
    }
  });

  test("milestone pagination retains group, source and closed filter without duplicating issues", () => {
    const group = { ...milestoneHistory("head").milestone, state: "closed" as const, due_at: null, open_issues: 0, closed_issues: 51 };
    const items = Array.from({ length: 51 }, (_, i) => ({
      number: 51 - i, title: "Done", comments: 0, state: "closed", labels: [], principal: issueAuthor, milestone: group,
    }));
    const page = (n: number) => recordList(repo([]), "issues", items, "closed", n, { open: 0, closed: 51 }, group).html;
    expect(serveList(page(1), "pinned")).toContain('href="/forge/demo/milestones/23?state=closed&amp;page=2&amp;fg_source=pinned"');
    expect(serveList(page(2), "pinned")).toContain('href="/forge/demo/milestones/23?state=closed&amp;fg_source=pinned"');
    expect(page(1)).not.toContain('href="/forge/demo/issues/1"');
    expect(page(2)).toContain('href="/forge/demo/issues/1" data-fg-select');
    expect(page(1)).toContain("51 of 51 issues closed");
    expect(page(1)).not.toContain("Due ");
  });

  test("issue metadata replays versioned deltas and keeps typed targets distinct across history pages", async () => {
    const snapshot_token = "alg:1:" + "e".repeat(64);
    const shared = { ...issueScope, snapshot_token, limit: 100 };
    const actor = "a".repeat(32), other = "b".repeat(32);
    const link = (target_kind: string, target_id: string, note = "") => ({ name: "add-cross-reference", target_kind, target_id, note });
    const actions = [
      { name: "open", title: openedIssue.title, body: openedIssue.body, labels: ["old"] },
      { name: "assign", assignees: [actor, other] },
      { name: "assign", assignees: [actor] },
      { name: "lock" }, { name: "close" },
      { name: "edit", labels: [] },
      { name: "add-labels", labels: ["\ue000", "😀"] }, // UTF-8 byte order differs from JS string order.
      { name: "add-labels", labels: ["bug", "😀"] },
      link("commit", A), link("discussion", "42"), link("issue", "10"), link("issue", "2"),
      link("pull_request", "2", '<img src=x> [link](https://example.net)'),
      link("issue", "11", "retired"),
      ...Array.from({ length: 86 }, () => ({ name: "assign", assignees: [other] })),
      { name: "remove-cross-reference", target_kind: "issue", target_id: "11" },
      { name: "unassign", assignees: [actor] }, { name: "reopen" }, { name: "unlock" },
    ];
    const events = actions.map((action, i) => ({ version: i + 1, actor, action }));
    const edge = (target_kind: string, target_id: string, version: number, note = "") =>
      ({ target_kind, target_id, note, added_by: actor, added_at_version: version });
    const links = [edge("pull_request", "2", 13, '<img src=x> [link](https://example.net)'),
      edge("issue", "2", 12), edge("issue", "10", 11), edge("discussion", "42", 10), edge("commit", A, 9)];
    const valid = { ...openedIssue, version: events.length, opened_by: actor, last_actor: actor,
      labels: ["bug", "\ue000", "😀"], assignees: [other], cross_references: links };
    let issue = valid, last = valid;
    let history: unknown[] = events;
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
      const u = new URL(req.url);
      if (u.pathname.endsWith("/issues")) return Response.json({ ...shared, type: "issue_page", issues: [issue], after: 0, next_after: null });
      const after = Number(u.searchParams.get("after_version"));
      return Response.json({ ...shared, type: "issue_history", issue: after ? last : issue, events: history.slice(after, after + 100),
        found: true, after_version: after, next_after_version: after ? null : 100 });
    } });
    const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, { ...pullScope, snapshot_token });
    try {
      const h = (await read()).issues[0]!;
      const thread = issuePages(repo([A]), h, new Set(["issues/2", "pulls/2"]));
      expect(thread.pages).toBe(3);
      const html = thread.render(1).html;
      expect(html).not.toContain("unassigned");
      expect(thread.render(2).html).not.toContain("unassigned");
      const lastPage = thread.render(3).html;
      expect(lastPage.match(/unassigned/g)).toHaveLength(1);
      expect(lastPage).toContain("unlocked the discussion");
      expect(html).toContain(actor);
      expect(html).toContain("&lt;img src=x&gt; [link](https://example.net)");
      expect(html).not.toContain("<img src=x>");
      const side = html.split("<aside>")[1]!;
      expect(side).toContain("Cross-references");
      expect(side).toContain('href="/forge/demo/issues/2" data-fg-select');
      expect(side).toContain('href="/forge/demo/pulls/2" data-fg-select');
      expect(side).toContain('href="/forge/demo/commit/' + A + '" data-fg-select');
      expect(side).toContain("Discussion #42");
      expect(side).toContain("Issue #10");
      expect(side).not.toContain("/issues/10");
      expect(side).not.toContain("retired");
      last = { ...valid, cross_references: [] };
      await expect(read()).rejects.toThrow(/issue detail/);
      for (const mismatch of [{ labels: ["old"] }, { assignees: [actor] }, { cross_references: links.slice(1) },
        { cross_references: [...links].reverse() }, { cross_references: [links[0]!, ...links] },
        ...[{ note: "edited" }, { added_by: other }, { added_at_version: 3 }].map(change =>
          ({ cross_references: [{ ...links[0]!, ...change }, ...links.slice(1)] }))]) {
        issue = last = { ...valid, ...mismatch };
        await expect(read()).rejects.toThrow(/issue/);
      }
      issue = last = valid;
      for (const [version, action] of [
        [2, { name: "assign", assignees: [other, actor] }], [2, { name: "assign", assignees: [actor, actor] }],
        [2, { name: "assign", assignees: ["malformed"] }], [3, { name: "assign", assignees: [] }],
        [3, { name: "lock" }], [3, { name: "future" }], [3, { name: "add-labels", labels: ["x".repeat(65)] }],
        [3, { name: "add-labels", labels: ["a", "a"] }], [3, { name: "add-labels", labels: [] }],
        [7, { name: "add-labels", labels: ["😀", "\ue000"] }], [9, link("commit", A + "0".repeat(24))],
        [14, link("issue", "7")], [14, link("issue", "011")], [14, link("issue", "2")],
        [14, link("issue", "18446744073709551616")], [14, link("unknown", "11")],
        [14, link("issue", "11", "\n")], [14, link("issue", "11", "😀".repeat(65))],
        [101, { name: "remove-cross-reference", target_kind: "discussion", target_id: "11" }],
      ] as const) {
        history = events.map(e => e.version === version ? { ...e, action } : e);
        await expect(read()).rejects.toThrow(/issue/);
      }
      // A later clear or removal must not rescue an impossible intermediate set.
      const ids = (n: number) => Array.from({ length: n }, (_, i) => String(i).padStart(32, "0"));
      history = events.map(e => e.version === 3 ? { ...e, action: { name: "add-labels", labels: ids(32) } } : e);
      await expect(read()).rejects.toThrow(/too many issue labels/);
      history = events.map(e => e.version === 3 ? { ...e, action: { name: "assign", assignees: ids(15) } } : e);
      await expect(read()).rejects.toThrow(/too many issue assignees/);
      history = events.map(e => e.version > 14 && e.version <= 73 ? { ...e, action: link("issue", String(e.version)) } : e);
      await expect(read()).rejects.toThrow(/invalid issue reference addition/);
    } finally {
      server.stop(true);
    }
  });

  test("numbered pages refuse corrupt text and replies over the native 48 MiB limit", async () => {
    const snapshot_token = "alg:1:" + "a".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    const page = { ...issueScope, type: "issue_page", snapshot_token, after: 0, limit: 100, next_after: null, issues: [] };
    const json = JSON.stringify(page);
    const bytes = Buffer.alloc(48 * 1024 * 1024 + 1, " ");
    bytes.write(json);
    let response = bytes.subarray(0, -1);
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(response) });
    try {
      const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, selection);
      expect((await read()).issues).toEqual([]);
      response = bytes;
      await expect(read()).rejects.toThrow("oversized response body");
      response = Buffer.from(JSON.stringify({ ...page, text: "?" }));
      response[response.indexOf("?")] = 0xff;
      await expect(read()).rejects.toThrow("UTF-8");
    } finally {
      server.stop(true);
    }
  });

  test("a smaller reply retries the exact list continuation until one row or an unrelated refusal", async () => {
    const snapshot_token = "alg:1:" + "c".repeat(64);
    const attempts: [number, number][] = [];
    let fault = "";
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        const url = new URL(req.url);
        const after = Number(url.searchParams.get("after"));
        const limit = Number(url.searchParams.get("limit"));
        attempts.push([after, limit]);
        if (attempts.length > 8 || url.searchParams.get("expected_head") !== snapshot_token) return new Response(null, { status: 400 });
        if (after && (limit > 1 || fault === "single")) {
          return Response.json({ code: fault === "other" ? "other_limit" : "resource_limit" }, { status: 413 });
        }
        const isIssue = url.pathname.endsWith("issues");
        const rows = after && fault === "empty" ? [] :
          Array.from({ length: limit }, (_, i) => ({ ...(isIssue ? openedIssue : receipt), number: after + i + 1 }));
        return Response.json({
          ...(isIssue ? { ...issueScope, type: "issue_page" } : pullList), snapshot_token: after && fault === "missing" ? undefined : snapshot_token,
          after, limit, next_after: after ? null : 100, issues: rows, pull_requests: rows,
        });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const result = await pulls(forge, snapshot_token);
      expect(result.pulls.map(row => row.pull.number)).toEqual(Array.from({ length: 101 }, (_, i) => i + 1));
      const windows: [number, number][] = [[0, 100], [100, 100], [100, 50], [100, 25], [100, 12], [100, 6], [100, 3], [100, 1]];
      expect(attempts).toEqual(windows);
      for (const read of [issues, pulls]) {
        for (fault of ["single", "other", "missing", "empty"]) {
          attempts.length = 0;
          const reason = fault === "empty" ? /empty list continuation/ : fault === "missing" ? /snapshot/ : /413/;
          await expect(read(forge, snapshot_token, { ...pullScope, snapshot_token })).rejects.toThrow(reason);
          expect(attempts).toEqual(fault === "other" ? windows.slice(0, 2) : windows);
        }
      }
    } finally {
      server.stop(true);
    }
  });

  test("a small first page recovers without skipping sparse pulls or probing a persistent limit on every page", async () => {
    const snapshot_token = "alg:1:" + "f".repeat(64);
    const rows = Array.from({ length: 228 }, (_, i) => ({ ...receipt, number: 3 * (i + 1) }));
    const attempts: [number, number][] = [];
    let persistent = false;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        const url = new URL(req.url);
        const after = Number(url.searchParams.get("after"));
        const limit = Number(url.searchParams.get("limit"));
        attempts.push([after, limit]);
        if (url.pathname !== "/api/v1/pulls" || url.searchParams.get("expected_head") !== snapshot_token ||
            attempts.length > 250 || limit < 1 || limit > 100) return new Response(null, { status: 400 });
        if (limit > 1 && (!after || persistent)) return Response.json({ code: "resource_limit" }, { status: 413 });
        const pull_requests = rows.filter(row => row.number > after).slice(0, limit);
        const last = pull_requests.at(-1)!.number;
        return Response.json({ ...pullList, snapshot_token, after, limit, pull_requests,
          next_after: last === rows.at(-1)!.number ? null : last });
      },
    });
    try {
      const read = async () => (await pulls({ url: server.url.origin, token: "" }, snapshot_token)).pulls.map(row => row.pull);
      expect(await read()).toEqual(rows);
      expect(attempts.slice(6)).toEqual([
        [0, 1], [3, 2], [9, 4], [21, 8], [45, 16], [93, 32], [189, 64], [381, 100], [681, 100],
      ]);
      attempts.length = 0;
      persistent = true;
      expect(await read()).toEqual(rows);
      expect(attempts.filter(([, limit]) => limit === 1)).toHaveLength(rows.length);
      expect(attempts.filter(([, limit]) => limit === 2).map(([after]) => after)).toEqual([3, 9, 21, 45, 93, 189, 381, 573]);
      expect(attempts.length).toBeLessThanOrEqual(rows.length + 16);
    } finally {
      server.stop(true);
    }
  });

  test("only explicit merge receipts lack conversations, including across a full numeric page", async () => {
    const snapshot_token = "alg:1:" + "a".repeat(64);
    let fault = "";
    const paths: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        const url = new URL(req.url);
        paths.push(url.pathname);
        if (paths.length > 6 || url.searchParams.get("expected_head") !== snapshot_token) return new Response(null, { status: 400 });
        const after = Number(url.searchParams.get("after"));
        const limit = Number(url.searchParams.get("limit"));
        const page = { ...(url.pathname.endsWith("comments") ? conversation : pullList), snapshot_token, after, limit, next_after: null };
        if (url.pathname === "/api/v1/pulls") {
          if (!after) {
            const rows = Array.from({ length: 100 }, (_, n) => ({ ...receipt, number: 2 * (n + 1) }));
            if (fault === "duplicate") rows[4] = rows[3]!;
            return Response.json({ ...page, pull_requests: rows, next_after: fault === "skip" ? 201 : 200 });
          }
          if (after !== 200) return new Response(null, { status: 400 });
          const { source_ref, source_ref_hex, target_ref, target_ref_hex } = receipt.merge;
          const data = { ...pull([]).pull.data!, source_ref, source_ref_hex, target_ref, target_ref_hex, source_tip: A, target_tip: B };
          const merged = { ...receipt, number: 201, opened_by: reviewer, last_metadata_actor: reviewer, version: 2, data, merge_only: false };
          const closed = { ...pull([], reviewer).pull, number: 202, merge_only: false };
          const bytes = { ...receipt.merge, source_ref: null, source_ref_hex: strToHex("refs/heads/") + "ff" };
          const last = { ...receipt, number: 203, merge: bytes };
          if (fault === "splice") merged.data.target_tip = A;
          if (fault === "no-opening") merged.version = 1;
          if (fault === "changed-opener") merged.opened_by = issueAuthor;
          const changes: Record<string, object> = {
            marker: { merge_only: false }, missing: { merge_only: undefined }, opener: { opened_by: "Ada" },
            state: { state: "open" }, absent: { merge: null }, metadata: { data }, invalid: { merge: { ...bytes, merge_commit: "bad" } },
            cross: { merge: { ...bytes, object_format: "sha256" } }, ref: { merge: { ...bytes, target_ref: "spliced" } },
            unsafe: { number: 2 ** 53 }, rewind: { number: 200 },
            cleared: { labels_version: 1, labels_actor: reviewer },
          };
          return Response.json({ ...page, pull_requests: [merged, closed, { ...last, ...changes[fault] }],
            ...(fault === "tenant" ? { tenant_id: "9".repeat(32) } : {}) });
        }
        const number = Number(url.pathname.split("/")[4]);
        if (fault === "hidden" || (number !== 201 && number !== 202)) return new Response(null, { status: 404 });
        const comments = number === 201 ? [{ version: 1, actor: reviewer, body: "After merge" }] : [];
        return Response.json({ ...page, found: true, number, discussion_version: comments.length, complete: true, comments,
          ...(fault === "incarnation" ? { repository_incarnation: "9".repeat(32) } : {}) });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const inventory = await pullInventory(forge, snapshot_token);
      expect(inventory.pulls).toHaveLength(103);
      expect(paths).toEqual(["/api/v1/pulls", "/api/v1/pulls"]);
      const seen: number[] = [];
      for await (const h of inventory.histories) {
        seen.push(h.pull.number);
        if (!h.pull.merge_only) break;
      }
      expect(seen).toEqual(inventory.pulls.slice(0, 101).map(p => p.number));
      expect(paths).toEqual(["/api/v1/pulls", "/api/v1/pulls", "/api/v1/pulls/201/comments"]);
      paths.length = 0;
      const rows = (await pulls(forge, snapshot_token)).pulls;
      expect(rows.length).toBe(103);
      expect(paths).toEqual(["/api/v1/pulls", "/api/v1/pulls", "/api/v1/pulls/201/comments", "/api/v1/pulls/202/comments"]);
      expect(rows[100]!.comments[0]!.body).toBe("After merge");
      expect(rows[101]!.comments).toEqual([]);
      const html = pullPage(repo([A, B]), rows[102]!, undefined).html;
      expect(html).toContain("Merge receipt");
      expect(html).toContain(receipt.merge.merge_commit);
      expect(html).not.toContain(`href="/forge/demo/commit/${C}"`);
      expect(html).toContain(strToHex("refs/heads/") + "ff");
      for (fault of ["duplicate", "skip", "marker", "missing", "opener", "state", "absent", "metadata", "invalid", "cross", "ref",
        "unsafe", "rewind", "splice", "cleared", "no-opening", "changed-opener"]) {
        paths.length = 0;
        await expect(pulls(forge, snapshot_token)).rejects.toThrow("Invalid forge page");
        expect(paths.length).toBeLessThanOrEqual(2);
      }
      for (fault of ["tenant", "incarnation"]) {
        paths.length = 0;
        await expect(pulls(forge, snapshot_token)).rejects.toThrow(/pull.*selection/);
      }
      paths.length = 0;
      fault = "hidden";
      await expect(pulls(forge, snapshot_token)).rejects.toThrow(/201\/comments: 404/);
    } finally {
      server.stop(true);
    }
  });

  test("PR snapshot requires coherent lifecycle and independent label coordinates before reading comments", async () => {
    const snapshot_token = "alg:1:" + "c".repeat(64);
    const window = { snapshot_token, after: 0, limit: 100, next_after: null };
    const first = { ...pull([], reviewer).pull, version: 1, state: "open" as const };
    const labeled = { labels_version: 3, labels_actor: issueAuthor, labels: [" bug ", "bug"] };
    let change = {};
    let details = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        if (new URL(req.url).pathname.endsWith("/pulls")) {
          return Response.json({ ...pullList, ...window, pull_requests: [{ ...first, ...change }] });
        }
        details++;
        return Response.json({ ...conversation, ...window, found: true, number: 9, discussion_version: 0, complete: true, comments: [] });
      },
    });
    try {
      const read = () => pulls({ url: server.url.origin, token: "" }, snapshot_token);
      for (change of [{}, labeled, { ...labeled, labels: [] }, { ...labeled, version: 2, last_metadata_actor: issueAuthor }]) {
        expect((await read()).pulls[0]!.pull).toEqual({ ...first, ...change });
      }
      for (change of [
        { state: "closed" }, { last_metadata_actor: issueAuthor }, { labels_actor: undefined }, { labels_version: undefined },
        { labels_actor: reviewer }, { labels: ["new"] }, { ...labeled, labels_actor: null }, { ...labeled, labels_actor: "who" },
        { ...labeled, labels: ["bug", " bug "] }, { ...labeled, labels: ["x", "x"] },
        ...[-1, 1.5, 2 ** 53, "3", null].map(labels_version => ({ ...labeled, labels_version })),
      ]) await expect(read()).rejects.toThrow(/pull/);
      expect(details).toBe(4);
    } finally {
      server.stop(true);
    }
  });

  test("source comments preserve original bytes and link only to matching lines in the recorded comparison", async () => {
    const snapshot_token = "alg:2:" + "a".repeat(64);
    const anchor = reviewAnchor();
    const row = pull([], reviewer).pull;
    const exact = { version: 1, actor: reviewer, body: "Check this range", anchor, anchor_status: "exact" };
    const original = { ...anchor, pull_request_version: 1, path_hex: "61ff", source_ref_hex: strToHex("refs/heads/") + "ff" };
    const old = { ...exact, version: 2, anchor: original, anchor_status: "outdated", body: "Original path" };
    const plain = { version: 3, actor: "aa".repeat(16), body: "Ordinary reply" };
    const before = { ...anchor, side: "before", blob: fixtureOid("blob", bytes("old\n")), byte_start: 0, byte_end: 4,
      line_start: 0, line_count: 1 };
    const first = { ...exact, anchor: before, version: 4, body: "Check the removed side" };
    const window = { snapshot_token, after: 0, limit: 100, next_after: null };
    const entry = {
      path_hex: anchor.path_hex, kind: "modified", before: { object_id: before.blob, mode: "100644" },
      after: { object_id: anchor.blob, mode: "100644" }, content: {
        kind: "text", before_bytes: 4, after_bytes: 7, additions: 3, deletions: 1,
        hunks: [{ old: { byte_start: 0, byte_end: 4, line_start: 0, line_count: 1 },
          new: { byte_start: 0, byte_end: 7, line_start: 0, line_count: 3 },
          before_hex: strToHex("old\n"), after_hex: strToHex("x\r\né\nz") }],
      },
    } satisfies NativeReviewEntry;
    const tree: NativeReviewEntry = { path_hex: strToHex("src"), kind: "added", before: null,
      after: { object_id: C, mode: "040000" }, content: { kind: "object_only" } };
    const diff = comparison(row, snapshot_token, [tree, entry]);
    let list = {}, detail = {}, comment = {}, change = {};
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(req) {
        const path = new URL(req.url).pathname;
        if (path.endsWith("/diff")) return Response.json({ ...diff, ...change });
        if (path.endsWith("/pulls")) return Response.json({ ...pullList, ...window, pull_requests: [row], ...list });
        return Response.json({ ...conversation, ...window, number: row.number, found: true, complete: true,
          discussion_version: 4, comments: [{ ...exact, ...comment }, old, plain, first], ...detail });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const read = () => pulls(forge, snapshot_token);
      const render = async () => {
        const result = await read();
        const h = result.pulls[0]!;
        const comparison = await pullDiff(forge, h.pull, result.selection, undefined, h.comments);
        const r = repo([A, B, C]);
        r.importer = reviewer;
        return pullPage(r, h, comparison).html;
      };
      const html = await render();
      expect(html).toContain("src/&lt;review&gt;.rs");
      expect(html).not.toContain("<review>");
      for (const value of ["L2–L3", "Outdated", "Exact", "hex 61ff", original.source_ref_hex, "Ordinary reply", anchor.blob, before.blob]) {
        expect(html).toContain(value);
      }
      for (const name of ["review:0:before:1", "review:0:after:2"]) {
        expect(html).toContain(`href="#${name}"`);
        expect(html.split(`id="${name}"`).length).toBe(2);
      }
      expect(html.match(/href="#review:/g)?.length).toBe(2);
      expect(await render()).toBe(html);
      const result = await read();
      const h = result.pulls[0]!;
      const r = repo([A, B, C], reviewer);
      const linked = await pullDiff(forge, h.pull, result.selection, undefined, h.comments);
      const long = pull([...Array.from({ length: 50 }, (_, i) => ({ ...plain, body: `Native ${i}` })), ...h.comments], reviewer);
      const longDiff = await pullDiff(forge, long.pull, result.selection, undefined, long.comments);
      const thread = pullPages(r, long, longDiff);
      const pin = "3".repeat(64);
      const second = serveList(thread.render(2).html, pin);
      const firstPage = thread.render(1).html;
      for (const name of ["review:0:before:1", "review:0:after:2"]) {
        expect(second).toContain(`href="/forge/demo/pulls/9?fg_source=${pin}#${name}"`);
        expect(firstPage.split(`id="${name}"`)).toHaveLength(2);
      }
      expect(second).not.toContain("Files changed");
      expect(firstPage).not.toContain("Check this range");
      const unlinked = await pullDiff(forge, h.pull, result.selection);
      expect(pullPage(r, h, unlinked).html).not.toContain('href="#review:');
      expect(pageSources(r).pull(h, linked)).not.toBe(pageSources(r).pull(h, unlinked));
      const omitted = pullPage(repo([]), result.pulls[0]!, { omitted: "resource_limit" }).html;
      expect(omitted).toContain(anchor.blob);
      expect(omitted).not.toContain('href="#review:');
      // A real import header in the body must not absorb a native source comment.
      comment = { body: recordComments("pull-metadata", META)[0]!.body };
      expect(await render()).toContain('href="#review:0:after:2"');
      comment = {};
      for (list of [{ type: "pull_request_search" }, { labels: ["filtered"] }, { pull_requests: [{ ...row, labels: ["x", "x"] }] },
        { pull_requests: [{ ...row, last_metadata_actor: null }] }, { pull_requests: [{ ...row, opened_by: "actor" }] }]) {
        await expect(read()).rejects.toThrow(/pull/);
      }
      list = {};
      for (detail of [{ type: "issue_history" }, { transaction_created: true }, { merge_permission: true }]) {
        await expect(read()).rejects.toThrow(/pull/);
      }
      detail = {};
      for (comment of [{ anchor: undefined }, { anchor: null }, { anchor_status: undefined }, { anchor_status: "outdated" },
        { actor: null }, { actor: "wrong" }, { body: "  " }, { body: "x".repeat(65537) }, { body: "x\0" }]) {
        await expect(read()).rejects.toThrow(/pull/);
      }
      for (const edit of [
        { profile: "other" }, { pull_request_version: 1 }, { pull_request_version: 2 ** 53 }, { extra: true },
        { source_ref_hex: anchor.target_ref_hex }, { target_ref_hex: strToHex("refs/heads/.bad") },
        { source_tip: C }, { target_tip: "a".repeat(64) }, { compared_base: "0".repeat(40) }, { comparison: "direct" },
        { path_hex: "ff00" }, { path_hex: "FF" }, { path_hex: strToHex("../x") }, { path_hex: "612f".repeat(64) + "61" },
        { side: "both" }, { mode: "040000" }, { blob: "bad" }, { line_count: 0 }, { line_count: 129, byte_end: 256 },
        { byte_start: 0 }, { byte_end: 4 }, { line_start: 0 }, { line_start: 1.5 }, { byte_end: 65540 },
      ]) {
        comment = { anchor: { ...anchor, ...edit } };
        await expect(read()).rejects.toThrow(/pull/);
      }
      for (const edit of [{ blob: C }, { mode: "100755" }, { path_hex: "61" }, { compared_base: A },
        { byte_start: 2 }, { byte_end: 6 }, { line_start: 2 }, { line_count: 1 }]) {
        comment = { anchor: { ...anchor, ...edit } };
        await expect(render()).rejects.toThrow(/pull/);
      }
      comment = {};
      change = { entries: [tree], entry_count: 1 };
      await expect(render()).rejects.toThrow(/pull/);
      const hunk = entry.content.hunks[0]!;
      const withHunk = (after_hex: string, span = hunk.new) => ({
        entries: [tree, { ...entry, content: { ...entry.content, hunks: [{ ...hunk, new: span, after_hex }] } }],
      });
      change = withHunk(strToHex("x\r\né\ny"));
      await expect(render()).rejects.toThrow(/blob/);
      // Even without a comment, the comparison must match both native blob identities.
      const withoutComments = () => pullDiff(forge, row, result.selection);
      await expect(withoutComments()).rejects.toThrow(/blob/);
      change = { entries: [tree, { ...entry, before: { ...entry.before, object_id: C } }] };
      await expect(withoutComments()).rejects.toThrow(/blob/);
      const splitOld = { ...hunk.old, byte_end: 0, line_count: 0 };
      const prefix = { old: splitOld, new: { ...hunk.new, byte_end: 3, line_count: 1 }, before_hex: "", after_hex: "780d0a" };
      const suffix = { ...hunk, new: { ...hunk.new, byte_start: 3, line_start: 1, line_count: 2 }, after_hex: strToHex("é\nz") };
      const pieces = (last: typeof suffix) => ({
        entries: [tree, { ...entry, content: { ...entry.content, hunks: [prefix, last] } }],
      });
      change = pieces(suffix);
      expect(await withoutComments()).toHaveProperty("files");
      change = pieces({ ...suffix, after_hex: strToHex("é\ny") });
      await expect(withoutComments()).rejects.toThrow(/blob/);
      change = pieces({ ...suffix, new: { ...suffix.new, line_start: 2 } });
      await expect(withoutComments()).rejects.toThrow(/hunk/);
      // Unchanged context can be outside a bounded hunk. Keep the original
      // location and never point it at the nearest drawn row.
      change = withHunk(strToHex("x\r\n"), { ...hunk.new, byte_end: 3, line_count: 1 });
      const partial = await render();
      expect(partial).toContain("L2–L3");
      expect(partial).not.toContain('href="#review:0:after:');
      expect(partial).toContain('href="#review:0:before:1"');
      comment = { anchor: { ...anchor, byte_start: 0, line_start: 0, line_count: 3 } };
      const tail = { before_hex: "", after_hex: "7a",
        old: { byte_start: 4, byte_end: 4, line_start: 1, line_count: 0 },
        new: { byte_start: 6, byte_end: 7, line_start: 2, line_count: 1 } };
      const head = { ...hunk, after_hex: "780d0a", new: { ...hunk.new, byte_end: 3, line_count: 1 } };
      change = { entries: [tree, { ...entry, content: { ...entry.content, hunks: [head, tail] } }] };
      const split = await render();
      expect(split).toContain("L1–L3");
      expect(split).not.toContain('href="#review:0:after:');
      comment = {};
      change = { extra: "x".repeat(8 * 1024 * 1024) };
      await expect(render()).rejects.toThrow(/oversized/);
    } finally {
      server.stop(true);
    }
  });

  test("the recorded comparison binds the whole PR selection and distinguishes omissions from empty changes", async () => {
    const selection = { ...pullScope, snapshot_token: "alg:2:" + "a".repeat(64) };
    const h = pull([]);
    const row = h.pull;
    const valid = comparison(row, selection.snapshot_token);
    const r = repo([A, B, C]);
    let reply: object = valid;
    let status = 200;
    let fields: string[][] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        if (new URL(req.url).pathname !== "/api/v1/pulls/9/diff") return new Response(null, { status: 400 });
        fields = [...new URLSearchParams(await req.text())];
        return Response.json(reply, { status });
      },
    });
    try {
      const diff = () => pullDiff({ url: server.url.origin, token: "" }, row, selection);
      const empty = await diff();
      expect(Object.fromEntries(fields)).toEqual({
        expected_head: selection.snapshot_token, mode: "merge-base", object_format: "sha1",
        expected_version: String(row.version), expected_before: A, expected_after: B,
      });
      expect(empty).toEqual({ base: C, files: [] });
      const page = pullPage(r, h, empty).html;
      expect(page).toContain("0 changed files");
      expect(page).toContain("Merge base");
      for (const id of [A, B, C]) expect(page).toContain('href="/forge/demo/commit/' + id + '"');
      const history = new Map([[C, { ...commit(C), tree: valid.before_tree }], [B, { ...commit(B), tree: valid.after_tree }]]);
      const known = () => pullDiff({ url: server.url.origin, token: "" }, row, selection, history);
      expect(await known()).toEqual(empty);
      for (const change of [{ before_tree: A }, { after_tree: C }]) {
        reply = { ...valid, ...change };
        await expect(known()).rejects.toThrow(/pull comparison/);
      }
      for (const change of [
        { type: "source_commit_diff" }, { mode: "direct" }, { complete: false }, { line_origin: 1 },
        { schema_version: 2 }, { source_head: "other" }, { object_format: "sha256" },
        { repository_id: "f".repeat(32) }, { approval_created: true }, { published: true },
        { pull_request: null }, { pull_request: { ...valid.pull_request, version: 1 } },
        { pull_request: { ...valid.pull_request, number: 8 } }, { before_ref_hex: valid.after_ref_hex },
        { after_ref_hex: valid.before_ref_hex }, { requested_before: C }, { requested_after: A },
        { compared_before: "" }, { after_tree: "0".repeat(40) }, { before_tree: A.repeat(2) },
        { path_prefixes_hex: ["61"] }, { entry_count: 1 }, { entries: null },
      ]) {
        reply = { ...valid, ...change };
        await expect(diff()).rejects.toThrow(/pull/);
      }
      const added = { path_hex: "61", kind: "added", before: null, after: { object_id: B, mode: "100644" },
        content: { kind: "binary", before_bytes: 0, after_bytes: 5 } } as const;
      for (const entries of [[added, added], [{ ...added, path_hex: "62" }, added], [{ ...added, path_hex: "2e2e" }],
        [{ ...added, content: { kind: "unknown" } }], [{ ...added, after: null }], [{ ...added, kind: "deleted" }]]) {
        reply = { ...valid, entry_count: entries.length, entries };
        await expect(diff()).rejects.toThrow(/review/);
      }
      for (const [code, http, label] of [
        ["resource_limit", 413, "review limit"], ["no_common_ancestor", 409, "no common ancestor"],
        ["multiple_merge_bases", 409, "multiple merge bases"], ["repository_unavailable", 503, "unavailable"],
      ] as const) {
        status = http;
        reply = { code };
        const skipped = await diff();
        expect(skipped).toEqual({ omitted: code });
        const fragment = pullPage(r, h, skipped).html;
        expect(fragment).toContain(label);
        expect(fragment).not.toMatch(/changed files?|mirror|filetoc/);
      }
      for (const [http, code] of [[409, "pull_request_version_moved"], [409, "source_commit_moved"],
        [413, "upstream_fault"], [404, "not_found"], [503, "no_common_ancestor"]] as const) {
        status = http;
        reply = { code };
        await expect(diff()).rejects.toBeInstanceOf(ForgeHttpError);
      }
    } finally {
      server.stop(true);
    }
  });

  test("source pages reject crossed heads, moved tips and repeated cursors, preserving bounded PR omissions", async () => {
    const head = "alg:1:" + "b".repeat(64);
    const params = { ref: "refs/heads/main", format: "sha1", expectedHead: head, expectedRefTip: A } as const;
    let calls = 0;
    let response: object = {};
    let status = 200;
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        if (++calls > 4) return new Response("too many requests", { status: 500 });
        return Response.json(response, { status });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const page = { ...browseHeaders("source_whole_tree"), snapshot_token: head, source_ref_tip: A,
        commit: A, root_tree: C, entries: [], commits: [] };
      for (const read of [wholeTree, commitRange]) {
        calls = 0;
        response = { ...page, snapshot_token: "other" };
        await expect(read(forge, params)).rejects.toThrow(/snapshot/);
        response = { ...page, source_ref_tip: B };
        await expect(read(forge, params)).rejects.toThrow(/tip/);
        response = { ...page, type: read === wholeTree ? "source_whole_tree" : "source_commit_range",
          start_commit: A, stop_commit: null, next_commit: A, next_cursor: "stuck", next_after_path_hex: "61" };
        await expect(read(forge, params)).rejects.toThrow(/continuation|progress/);
        expect(calls).toBeLessThanOrEqual(4);
      }
      const entry = { path_hex: strToHex("\uFEFFcafé"), mode: "100644", kind: "file", object_id: B, size: 7 };
      const tree = { ...page, commit: A, root_tree: C, entries: [entry], next_after_path_hex: null };
      calls = 0;
      response = tree;
      expect((await wholeTree(forge, params)).entries[0]!.path).toBe("\uFEFFcafé");
      response = { ...tree, commit: B };
      await expect(wholeTree(forge, params)).rejects.toThrow(/tree commit/);
      response = { ...tree, entries: [{ ...entry, path_hex: "ff" }] };
      await expect(wholeTree(forge, params)).rejects.toThrow(/tree path/);
      response = { ...tree, entries: [{ ...entry, kind: "directory" }] };
      await expect(wholeTree(forge, params)).rejects.toThrow(/tree entry/);
      calls = 0;
      const row = { ...pull([]).pull, number: 1 };
      const diff = () => pullDiff(forge, row, { ...pullScope, snapshot_token: head });
      status = 409;
      response = { code: "no_common_ancestor" };
      expect(await diff()).toEqual({ omitted: "no_common_ancestor" });
      response = { code: "source_snapshot_moved" };
      await expect(diff()).rejects.toBeInstanceOf(ForgeHttpError);
      status = 200;
      response = { ...page, snapshot_token: "other" };
      await expect(diff()).rejects.toThrow(/snapshot/);
      response = comparison(row, head);
      expect(await diff()).toEqual({ base: C, files: [] });
    } finally {
      server.stop(true);
    }
  });

  test("nested blob names fit the encoded form and resume exactly after a native byte-budget stop", async () => {
    const head = "alg:1:" + "c".repeat(64);
    const params = { ref: "refs/heads/main", expectedHead: head, expectedCommit: A, format: "sha1" } as const;
    const prefix = ("ü".repeat(96) + "/").repeat(20);
    const paths = Array.from({ length: 41 }, (_, i) => prefix + i);
    const received: string[] = [];
    const sizes: number[] = [];
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
      const raw = await req.text();
      const form = new URLSearchParams(raw);
      const names = form.getAll("path_hex");
      sizes.push(Buffer.byteLength(raw));
      if (sizes.length > 3 || sizes.at(-1)! > 256 * 1024 || form.get("expected_head") !== head ||
          form.get("expected_commit") !== A || !names.length) return new Response(null, { status: 401 });
      const take = sizes.length === 1 ? 5 : names.length;
      const blobs = names.slice(0, take).map(name => fixtureBlob(name, "x"));
      received.push(...names.slice(0, take));
      return Response.json({ ...browseHeaders("source_blobs"), snapshot_token: head, source_ref_tip: A, commit: A, total_bytes: take,
        next_index: take < names.length ? take : null, blobs });
    } });
    try {
      const result = await readBlobs({ url: server.url.origin, token: "" }, { ...params, paths });
      expect(sizes).toHaveLength(3);
      expect(received).toEqual(paths.map(strToHex));
      expect([...result.keys()]).toEqual(paths);
      expect([...result.values()].every(v => v?.length === 1 && v[0] === 120)).toBe(true);
    } finally {
      server.stop(true);
    }
  });

  test("commit comparisons stage only verified replies and await the writer before continuing", async () => {
    const ids = Array.from({ length: 257 }, (_, i) => (i + 1).toString(16).padStart(40, "0"));
    const history = new Map(ids.map((id, i) => [id, { ...commit(id), tree: C, parents: ids.slice(i + 1, i + 2) }]));
    const head = "alg:1:" + "c".repeat(64);
    const params = { ref: "refs/heads/main", expectedRefTip: ids[0]!, expectedHead: head, history, format: "sha1" } as const;
    const requests: string[][] = [];
    const staged: string[] = [];
    let fault = "";
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const form = new URLSearchParams(await req.text());
        const requested = form.getAll("commit");
        requests.push(requested);
        if (form.get("ref_hex") !== strToHex(params.ref) || form.get("expected_head") !== head ||
            form.get("expected_ref_tip") !== ids[0] || form.get("fallback_paths_only") !== "true") {
          return new Response("missing pin", { status: 400 });
        }
        if (fault === "size" && requested.length > 1) return Response.json({ code: "resource_limit" }, { status: 413 });
        const commits = requested.slice(0, 100).map((id, i) => {
          if (fault === "malformed" && i === 99) return null;
          const parent = history.get(id)!.parents[0] ?? null;
          return { commit: id, first_parent: parent, before_tree: parent ? C : null,
            after_tree: fault === "invalid" && i === 99 ? B : C, paths_only: false,
            listed_only: false, too_many_paths: false, entries: [] };
        });
        return Response.json({
          ...browseHeaders("source_commit_diffs"),
          snapshot_token: fault === "moved" && requests.length === 2 ? "changed" : head,
          source_ref_tip: ids[0], commits,
          next_index: requested.length > commits.length ? commits.length : null,
        });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const stage = (commits = ids) => {
        requests.length = staged.length = 0;
        return commitDiffs(forge, { ...params, commits }, async batch => {
          const position = requests.length;
          await Bun.sleep(1);
          expect(requests).toHaveLength(position);
          if (fault === "writer") throw new Error("staging interrupted");
          staged.push(...batch.map(item => item.oid));
        });
      };
      await stage([]);
      expect(requests).toEqual([]);
      await stage();
      expect(requests).toEqual([ids.slice(0, 256), ids.slice(100, 256), ids.slice(200, 256), ids.slice(256)]);
      expect(staged).toEqual(ids);
      expect((await commitDiffs(forge, { ...params, commits: ids })).map(item => item.oid)).toEqual(ids);
      fault = "invalid";
      await expect(stage()).rejects.toThrow("mismatched commit comparison trees");
      expect(staged).toEqual([]);
      expect(requests).toHaveLength(1);
      fault = "malformed";
      await expect(stage()).rejects.toThrow("invalid batch response order or continuation");
      expect(staged).toEqual([]);
      expect(requests).toHaveLength(1);
      fault = "writer";
      await expect(stage()).rejects.toThrow("staging interrupted");
      expect(requests).toHaveLength(1);
      fault = "moved";
      await expect(stage()).rejects.toThrow(/snapshot/);
      expect(staged).toEqual(ids.slice(0, 100));
      expect(requests).toHaveLength(2);
      fault = "size";
      await stage(ids.slice(0, 2));
      expect(staged).toEqual(ids.slice(0, 2));
      expect(requests).toEqual([ids.slice(0, 2), ids.slice(0, 1), ids.slice(1, 2)]);
    } finally {
      server.stop(true);
    }
  });

  test("complete blob checks use native bytes and reject gaps against an empty side", async () => {
    const snapshot_token = "alg:1:" + "c".repeat(64);
    for (const format of ["sha1", "sha256"] as const) {
      const oid = "b".repeat(format === "sha1" ? 40 : 64);
      const tree = "c".repeat(oid.length);
      const empty = { byte_start: 0, byte_end: 0, line_start: 0, line_count: 0 };
      const body = "ff0d0a7a"; // Non-UTF-8, CRLF and an unterminated last line.
      const blob = (hex: string) => ({ object_id: fixtureOid("blob", Buffer.from(hex, "hex"), format), mode: "100644" });
      const text = { kind: "text", before_bytes: 0, after_bytes: 4, additions: 2, deletions: 0 } as const;
      const hunk = { old: empty, new: { ...empty, byte_end: 4, line_count: 2 }, before_hex: "", after_hex: body };
      const added: NativeReviewEntry = { path_hex: "61", kind: "added", before: null, after: blob(body),
        content: { ...text, hunks: [hunk] } };
      let entry = added;
      const server = Bun.serve({
        hostname: "127.0.0.1", port: 0,
        fetch: () => Response.json({
          ...browseHeaders("source_commit_diffs", format), snapshot_token, source_ref_tip: oid, next_index: null,
          commits: [{ commit: oid, first_parent: null, before_tree: null, after_tree: tree, listed_only: false,
            paths_only: false, too_many_paths: false, entries: [entry] }],
        }),
      });
      try {
        const read = () => commitDiffs({ url: server.url.origin, token: "" }, {
          ref: "refs/heads/main", format, commits: [oid], expectedHead: snapshot_token, expectedRefTip: oid,
          history: new Map([[oid, { ...commit(oid), parents: [], tree }]]),
        });
        expect((await read())[0]!.files![0]!.additions).toBe(2);
        entry = { ...added, after: blob("fe0d0a7a") };
        await expect(read()).rejects.toThrow(/blob/);
        entry = { ...added, content: { ...text, hunks: [{
          ...hunk, after_hex: "7a", new: { ...hunk.new, byte_start: 3, line_start: 1, line_count: 1 },
        }] } };
        await expect(read()).rejects.toThrow(/incomplete review blob/);
        entry = { ...added, after: blob(""), content: { ...text, after_bytes: 0, additions: 0, hunks: [] } };
        expect((await read())[0]!.files![0]!.hunks).toEqual([]);
        entry = { ...entry, after: blob(body) };
        await expect(read()).rejects.toThrow(/blob/);
      } finally {
        server.stop(true);
      }
    }
  });

  test("blob and diff batches must cover the requested prefix in order on the selected head", async () => {
    const head = "alg:1:" + "c".repeat(64);
    const params = { ref: "refs/heads/main", format: "sha1", expectedHead: head } as const;
    let fault = "";
    const requests: string[][] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const form = new URLSearchParams(await req.text());
        const paths = form.getAll("path_hex");
        const commits = form.getAll("commit");
        const items = paths.length ? paths : commits;
        requests.push([...items]);
        if (fault.startsWith("size") && items.length > 1) return Response.json({ code: "resource_limit" }, { status: 413 });
        if (fault === "size-over") items.push(paths.length ? "62" : B);
        if (fault === "deny") return Response.json({ code: "unauthorized" }, { status: 401 });
        if (fault === "short") items.pop();
        if (fault === "order") items.reverse();
        return Response.json({
          ...browseHeaders(paths.length ? "source_blobs" : "source_commit_diffs"),
          ...(fault === "size-cross" && (items[0] === "62" || items[0] === B) ? { tenant_id: "e".repeat(32) } : {}),
          snapshot_token: fault === "snapshot" ? "other" : head,
          source_ref_tip: A,
          next_index: fault === "skipped" ? 1 : null,
          ...(paths.length
            ? { commit: A, total_bytes: items.length, blobs: items.map(path => fixtureBlob(path, "x")) }
            : { commits: items.map(commit => ({ commit, listed_only: false, too_many_paths: false, entries: [],
                first_parent: commit === A ? B : null, paths_only: false, after_tree: C,
                before_tree: commit === A ? (fault === "splice" ? A : C) : null })) }),
        });
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const blobs = () => readBlobs(forge, { ...params, expectedCommit: A, paths: ["a", "b"] });
      const history = new Map([[A, { ...commit(A), tree: C, parents: [B] }], [B, { ...commit(B), tree: C }]]);
      const diffs = () => commitDiffs(forge, { ...params, expectedRefTip: A, commits: [A, B], history });
      expect([...(await blobs()).keys()]).toEqual(["a", "b"]);
      expect((await diffs()).map(diff => diff.oid)).toEqual([A, B]);
      for (fault of ["snapshot", "order", "short", "skipped"]) {
        await expect(blobs()).rejects.toThrow(/snapshot|batch/);
        await expect(diffs()).rejects.toThrow(/snapshot|batch/);
      }
      fault = "splice";
      await expect(diffs()).rejects.toThrow(/commit comparison trees/);
      requests.length = 0;
      fault = "size";
      expect([...(await blobs()).keys()]).toEqual(["a", "b"]);
      expect((await diffs()).map(diff => diff.oid)).toEqual([A, B]);
      expect(requests).toEqual([["61", "62"], ["61"], ["62"], [A, B], [A], [B]]);
      requests.length = 0;
      expect((await readBlobs(forge, { ...params, expectedCommit: A, paths: ["a", "b", "c", "d"] })).size).toBe(4);
      expect(requests.map(items => items.length)).toEqual([4, 2, 1, 1, 1, 1]);
      requests.length = 0;
      fault = "size-cross";
      await expect(blobs()).rejects.toThrow("Invalid forge page");
      await expect(diffs()).rejects.toThrow("Invalid forge page");
      expect(requests).toEqual([["61", "62"], ["61"], ["62"], [A, B], [A], [B]]);
      fault = "size-over";
      await expect(blobs()).rejects.toThrow(/batch/);
      await expect(diffs()).rejects.toThrow(/batch/);
      requests.length = 0;
      fault = "deny";
      await expect(blobs()).rejects.toMatchObject({ status: 401 });
      await expect(diffs()).rejects.toMatchObject({ status: 401 });
      expect(requests).toEqual([["61", "62"], [A, B]]);
    } finally {
      server.stop(true);
    }
  });

  test("byte paths preserve Git tree identity, history and blob coordinates across pages", async () => {
    const head = "alg:1:" + "a".repeat(64);
    const params = { ref: "refs/heads/main", format: "sha1", expectedHead: head, expectedRefTip: A } as const;
    const text = "name-�";
    const literal = fixtureBlob(strToHex(text), "literal");
    const raw = fixtureBlob(strToHex("name-") + "ff", "bytes");
    const files = [literal, raw];
    const tree = fixtureOid("tree", Buffer.concat(files.flatMap(file =>
      [bytes("100644 "), Buffer.from(file.path_hex, "hex"), bytes("\0"), Buffer.from(file.object_id, "hex")])));
    const requests: string[][] = [];
    let fault = "";
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const path = new URL(req.url).pathname;
        const form = new URLSearchParams(await req.text());
        const coords = { snapshot_token: head, source_ref_tip: A };
        if (form.get("expected_head") !== head) return new Response(null, { status: 400 });
        if (path.endsWith("/whole-tree")) {
          const after = form.get("after_path_hex");
          if (after !== null && after !== literal.path_hex) return new Response(null, { status: 400 });
          const item = after ? raw : literal;
          return Response.json({ ...browseHeaders("source_whole_tree"), ...coords, commit: A, root_tree: tree,
            entries: [{ ...item, kind: "file", path_hex: after && fault ? fault : item.path_hex }],
            next_after_path_hex: after ? null : literal.path_hex });
        }
        if (path.endsWith("/last-changes")) {
          return Response.json({ ...lastHeaders(A), ...coords, entries: [
            { path_hex: literal.path_hex, commit_id: B }, { path_hex: raw.path_hex, commit_id: A }],
            next_after_path_hex: null, next_commit: null, next_cursor: null, commits_scanned: 2,
            tree_entries_visited: 2, root_reached: true });
        }
        if (!path.endsWith("/blobs")) return new Response(null, { status: 404 });
        const keys = form.getAll("path_hex");
        requests.push(keys);
        const item = keys[0] === raw.path_hex ? raw : literal;
        return Response.json({ ...browseHeaders("source_blobs"), ...coords, commit: A,
          next_index: keys.length === 2 ? 1 : null, blobs: [fault ? literal : item], total_bytes: item.size });
      },
    });
    const forge = { url: server.url.origin, token: "" };
    try {
      const read = () => wholeTree(forge, { ...params, pathMode: "lossless", limit: 1 });
      const { selection, entries } = await read();
      const keys = entries.map(e => e.path);
      expect(keys[0]).toBe(text);
      expect(keys[1]).not.toBe(text);
      const index = new Map(entries.map(e => [e.path, e]));
      const children = new Map([["", entries.toReversed()]]);
      expect(() => verifyTree("sha1", tree, index, children)).not.toThrow();
      expect(() => verifyTree("sha1", tree, index, new Map([["", [entries[0]!, entries[0]!]]]))).toThrow("tree identity");
      const last = await forgeLastChanges(forge, { ...params, selection, stopWhenResolved: index, firstParents: [A, B] });
      expect(keys.map(key => last.get(key))).toEqual([B, A]);
      const blobs = () => readBlobs(forge, { ...params, selection, paths: keys, expectedCommit: A, expectedEntries: index });
      await expect(readBlobs(forge, { ...params, selection, paths: keys, expectedCommit: A })).rejects.toThrow("unbound byte path");
      const data = await blobs();
      expect(keys.map(key => new TextDecoder().decode(data.get(key)!))).toEqual(["literal", "bytes"]);
      expect(requests).toEqual([[literal.path_hex, raw.path_hex], [raw.path_hex]]);
      // A caller reusing its path buffer during the request cannot relabel the reply.
      const mutable = keys.slice();
      const pending = readBlobs(forge, { ...params, selection, paths: mutable, expectedCommit: A, expectedEntries: index });
      mutable.reverse();
      expect(await pending).toEqual(data);
      fault = "swap";
      await expect(blobs()).rejects.toThrow(/batch/);
      for (fault of [literal.path_hex, raw.path_hex + "00", raw.path_hex + "2f2e2e", raw.path_hex + "2f2f61",
        raw.path_hex + "2f", raw.path_hex.toUpperCase(), "ff".repeat(4097)]) {
        await expect(read()).rejects.toThrow(/tree path/);
      }
    } finally {
      server.stop(true);
    }
  });

  test("byte paths keep nested names and Markdown distinct from the literal percent spelling", async () => {
    const dir = pathKey(Buffer.from("6180", "hex"));
    const raw = pathKey(Buffer.from("61802f62ff2e6d64", "hex"));
    const literal = dir + "/b%FF.md";
    const rawHex = "61802f62ff2e6d64";
    const textHex = "61802f622546462e6d64";
    const ctx = { base: "/forge/demo", branch: "docs/v1", dir, lookup: (key: string) =>
      key === dir ? { type: "tree" as const, oid: A } : key === raw ? { type: "blob" as const, oid: B } : undefined };
    expect(pathHex(raw)).toBe(rawHex);
    expect(pathHex(literal)).toBe(textHex);
    expect(pathLabel(raw)).toBe("a%80/b%FF.md");
    expect(pathPage("blob", raw)).toBe("blob-hex/" + rawHex);
    expect(pathPage("blob", rawHex)).toBe("blob/" + rawHex);
    expect(pathUrl(ctx, "blob", "a%80/b%FF.md")).toBe("/forge/demo/blob/docs%2Fv1/a%2580/b%25FF.md");
    expect(resolveUrl("b%FF.md#intro", ctx, false)).toBe("/forge/demo/blob-hex/docs%2Fv1/" + rawHex + "#intro");
    expect(resolveUrl("b%25FF.md", ctx, false)).toBe("/forge/demo/blob-hex/docs%2Fv1/" + textHex);
    expect(resolveUrl("b%FF.md", ctx, true)).toBe("/forge/demo/raw/" + B + "/b%25FF.md");
    expect(resolveUrl("../a%80", ctx, false)).toBe("/forge/demo/tree-hex/docs%2Fv1/6180/");
    for (const bad of ["%0062ff2e6d64", "%00%ff", "%2e%2e/%2e%2e/%ff"]) {
      expect(resolveUrl(bad, ctx, false)).toBeUndefined();
    }
    const long = dir + "/" + "x".repeat(245);
    expect(await pageKey("demo", pathPage("blob", long))).toBe("p:demo:#" + hash("blob-hex/" + pathHex(long)));
  });

  test("tree verification checks nested entries in Git order for both object formats", () => {
    for (const format of ["sha1", "sha256"] as const) {
      const blob = fixtureOid("blob", bytes("value"), format);
      const child = fixtureOid("tree", Buffer.concat([bytes("100755 run\0"), Buffer.from(blob, "hex")]), format);
      // Directory a sorts after a.txt and before a0, irrespective of the display order.
      const root = fixtureOid("tree", Buffer.concat([
        bytes("100644 a.txt\0"), Buffer.from(blob, "hex"),
        bytes("40000 a\0"), Buffer.from(child, "hex"),
        bytes("120000 a0\0"), Buffer.from(blob, "hex"),
      ]), format);
      const dir = { path: "a", type: "tree" as const, mode: "040000", size: -1, oid: child };
      const run = { path: "a/run", type: "blob" as const, mode: "100755", size: 5, oid: blob };
      const file = { ...run, path: "a.txt", mode: "100644" };
      const link = { ...run, path: "a0", mode: "120000" };
      const index = new Map([dir, run, file, link].map(e => [e.path, e]));
      const children = new Map([["", [dir, link, file]], ["a", [run]]]);
      expect(() => verifyTree(format, root, index, children)).not.toThrow();
      expect(children.get("")!.map(e => e.path)).toEqual(["a", "a0", "a.txt"]);
      // The tree hash covers each mode and OID but does not cover the advertised sizes.
      run.size = 6;
      expect(() => verifyTree(format, root, index, children)).toThrow(/blob size/);
      run.size = 5;
      run.mode = "100644";
      expect(() => verifyTree(format, root, index, children)).toThrow(/tree identity/);
      run.mode = "100755";
      children.set("", [dir, link]);
      expect(() => verifyTree(format, root, index, children)).toThrow(/tree identity/);
    }
  });

  test("batch bytes, encoding, counts, coordinates and size omissions must agree", async () => {
    const head = "alg:2:" + "f".repeat(64);
    const tip = "a".repeat(64);
    const first = { ...fixtureBlob("61", "x"), object_id: fixtureOid("blob", bytes("x"), "sha256") };
    const second = { ...first, path_hex: "62" };
    const entry = { type: "blob" as const, mode: first.mode, size: first.size, oid: first.object_id, path: "a" };
    const expectedEntries = new Map([["a", entry], ["b", { ...entry, path: "b" }]]);
    const page = { ...browseHeaders("source_blobs", "sha256"), snapshot_token: head, source_ref_tip: tip,
      commit: tip, next_index: null, total_bytes: 2, blobs: [first, second] };
    let response: object = page;
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => Response.json(response) });
    try {
      const request = (maxTotalBytes = 2) => readBlobs({ url: server.url.origin, token: "" }, {
        format: "sha256", ref: "refs/heads/main", paths: ["a", "b"], expectedHead: head,
        expectedCommit: tip, expectedEntries, maxTotalBytes, maxBlobBytes: 2,
      });
      expect((await request()).size).toBe(2);
      await expect(request(1)).rejects.toThrow(/budget/);
      for (const patch of [
        { content_base64: "eQ==" }, { content_base64: "eB==" }, { content_base64: "eA" },
        { object_id: A }, { mode: "100755" }, { size: 2 }, { status: "too_large" },
      ]) {
        response = { ...page, blobs: [first, { ...second, ...patch }] };
        await expect(request()).rejects.toThrow(/blob/);
      }
      for (const patch of [{ total_bytes: 1 }, { commit: "b".repeat(64) }]) {
        response = { ...page, ...patch };
        await expect(request()).rejects.toThrow(/blob/);
      }
      // The first item may exceed the aggregate budget and an oversized second item costs no payload bytes.
      const oid = fixtureOid("blob", bytes("xx"), "sha256");
      expectedEntries.set("a", { ...entry, oid, size: 2 });
      expectedEntries.set("b", { ...entry, path: "b", oid: fixtureOid("blob", bytes("xxx"), "sha256"), size: 3 });
      response = { ...page, blobs: [
        { ...first, object_id: oid, size: 2, content_base64: "eHg=" },
        { path_hex: "62", mode: "100644", object_id: expectedEntries.get("b")!.oid, size: 3, status: "too_large" },
      ] };
      const result = await request(1);
      expect(new TextDecoder().decode(result.get("a")!)).toBe("xx");
      expect(result.get("b")).toBeNull();
    } finally {
      server.stop(true);
    }
  });

  test("page metadata counts JSON escapes and never splits a Unicode character", () => {
    const ascii = "x".repeat(300);
    expect(pageMetadata(ascii + "!", "code", ascii + "!")).toEqual({ t: ascii, b: "code", d: ascii });
    expect(pageMetadata("x".repeat(299) + "🐙", "code")).toEqual({ t: "x".repeat(299), b: "code" });
    const exact = "x".repeat(298) + "🐙";
    expect(pageMetadata(exact, "code").t).toBe(exact);
    for (const text of ["\u0001".repeat(300), '"\\'.repeat(150), "東京🐙".repeat(80)]) {
      const meta = pageMetadata(text, "issues", text);
      expect(meta.t.length).toBeGreaterThan(0);
      expect(meta.d).toBe(meta.t);
      expect(text.startsWith(meta.t) && meta.t.isWellFormed()).toBe(true);
      expect(Buffer.byteLength(JSON.stringify(meta))).toBeLessThanOrEqual(1024);
      const next = meta.t + Array.from(text.slice(meta.t.length))[0];
      expect(Buffer.byteLength(JSON.stringify({ t: next, b: "issues", d: next }))).toBeGreaterThan(1024);
    }
  });

  test("oversize KV entries fail before selection and permit a corrected write to the same key", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-kv-bounds-"));
    try {
      const store = new Store(root, { kind: "dir", dir: join(root, "preview") }, 1);
      store.beginPages("demo");
      const oversized = new Uint8Array(25 * 1024 * 1024 + 1);
      const entry = { key: "p:demo:home", value: oversized.subarray(0, -1) };
      const title = "x".repeat(1016);
      await expect(store.put({ ...entry, metadata: { t: title + "x" } })).rejects.toThrow("metadata");
      await expect(store.put({ ...entry, value: oversized })).rejects.toThrow("value");
      await store.put({ ...entry, metadata: { t: title } });
      const index = await store.sealPages();
      await store.close();
      expect(store.written).toEqual([entry.key]);
      expect("entries" in index && Object.keys(index.entries)).toEqual([hash(entry.key)]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("incremental preview checks actual bytes and sidecars and recovers after a rejected overwrite", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-preview-"));
    try {
      const target = { kind: "dir", dir: join(root, "preview") } as const;
      const state = join(root, "state");
      const key = "p:demo:home";
      const file = join(target.dir, createHash("sha256").update(key).digest("hex"));
      const entry = { key, value: bytes("original"), metadata: { title: "Home" }, source: "first" };
      const initial = new Store(state, target, 1);
      await initial.put(entry);
      await initial.close();
      expect(new Store(state, target, 1).current(key, entry.source)).toBe(true);
      const interrupted = new Store(state, target, 1, async stage => {
        if (stage === "post_batch_commit") throw new Error("permit revoked");
      });
      await interrupted.put({ ...entry, value: bytes("changed!"), source: "second" });
      await expect(interrupted.close()).rejects.toThrow("permit revoked");
      expect(readFileSync(file, "utf8")).toBe("changed!");
      const restore = async () => {
        const retry = new Store(state, target, 1);
        expect(retry.current(key, entry.source)).toBe(false);
        await retry.put(entry);
        await retry.close();
        expect(retry.written).toEqual([key]);
        expect(readFileSync(file, "utf8")).toBe("original");
        expect(JSON.parse(readFileSync(file + ".json", "utf8"))).toEqual({ key, metadata: entry.metadata });
      };
      await restore();
      rmSync(file);
      await restore();
      rmSync(file + ".json");
      await restore();
      writeFileSync(file + ".json", "{");
      await restore();
      writeFileSync(file + ".json", JSON.stringify({ key, metadata: [] }));
      await restore();
      writeFileSync(file + ".json", JSON.stringify({ key: "different", metadata: entry.metadata }));
      await restore();
      writeFileSync(file + ".json", readFileSync(file + ".json", "utf8") + " ".repeat(8192));
      await restore();
      const same = new Store(state, target, 1);
      await same.put({ key, value: entry.value, metadata: entry.metadata });
      await same.close();
      expect(same.unchanged).toBe(1);
      expect(new Store(state, target, 1).current(key, entry.source)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("preview restart treats a damaged manifest as a cache miss and still requires a fresh permit", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-restart-"));
    try {
      const target = { kind: "dir", dir: join(root, "preview") } as const;
      const path = join(root, "manifest-local.json");
      const entry = { key: "p:demo:home", value: bytes("old"), source: "old" };
      const initial = new Store(root, target, 1);
      await initial.put(entry);
      await initial.close();
      const saved = JSON.parse(readFileSync(path, "utf8"));
      for (const damage of ['{"version":1,', '{"version":1,"entries":[]}', '{"version":0,"entries":{"p:demo:home":null}}']) {
        writeFileSync(path, damage);
        const refused = new Store(root, target, 1, async stage => {
          if (stage === "batch_write") throw new Error("revoked on restart");
        });
        await refused.put({ ...entry, value: bytes("new") });
        await expect(refused.close()).rejects.toThrow("revoked on restart");
        expect(readFileSync(path, "utf8")).toBe(damage);
        expect(readFileSync(join(target.dir, hash(entry.key)), "utf8")).toBe("old");

        const retry = new Store(root, target, 1);
        expect(retry.current(entry.key, entry.source)).toBe(false);
        await retry.put(entry);
        await retry.close();
        expect(JSON.parse(readFileSync(path, "utf8"))).toEqual(saved);
        expect(new Store(root, target, 1).current(entry.key, entry.source)).toBe(true);
      }
      // The other entries in a damaged cache can still avoid a render and a write.
      const broken = { h: [saved.entries[entry.key].h], s: entry.source };
      writeFileSync(path, JSON.stringify({ ...saved, entries: { ...saved.entries, broken, missing: null } }));
      const partial = new Store(root, target, 1);
      expect(partial.keys()).toEqual([entry.key]);
      expect(partial.current(entry.key, entry.source)).toBe(true);
      const namespaceId = "a".repeat(32);
      const remote = { kind: "kv", namespaceId, cwd: root } as const;
      const kvPath = join(root, `manifest-${namespaceId}.json`);
      writeFileSync(kvPath, JSON.stringify({ version: 1, kvReceipt: 1, entries: { ...saved.entries, broken } }));
      const kv = new Store(root, remote, 1);
      expect(kv.current("broken", entry.source)).toBe(false);
      expect(kv.current(entry.key, entry.source)).toBe(true);
      writeFileSync(kvPath, '{"kvReceipt":1,');
      const cold = new Store(root, remote, 1);
      expect(cold.current(entry.key, entry.source)).toBe(false);
      await cold.put(entry);
      expect(cold.unchanged).toBe(0);
      rmSync(kvPath);
      symlinkSync(path, kvPath);
      expect(() => new Store(root, remote, 1)).toThrow("regular file");
      rmSync(path);
      mkdirSync(path);
      expect(() => new Store(root, target, 1)).toThrow(/directory|regular file/i);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("preview replacement leaves prior file links and interrupted staging files intact", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-links-"));
    try {
      const target = { kind: "dir", dir: join(root, "preview") } as const;
      const store = new Store(root, target, 1);
      const entry = { key: "p:demo:home", value: bytes("new page"), source: "new" };
      const frame = { key: chromeKey("demo"), value: bytes("{}") };
      const page = join(target.dir, hash(entry.key));
      const pointer = join(target.dir, hash(frame.key));
      const manifest = join(root, "manifest-local.json");
      const sentinel = join(root, "existing");
      writeFileSync(sentinel, "existing bytes");
      linkSync(sentinel, page);
      symlinkSync(sentinel, page + ".json");
      linkSync(sentinel, pointer + ".next");
      symlinkSync(sentinel, manifest + ".next");
      await store.put(entry);
      await store.flush();
      await store.put(frame);
      await store.close();
      expect(readFileSync(sentinel, "utf8")).toBe("existing bytes");
      for (const path of [pointer, manifest]) expect(readFileSync(path + ".next", "utf8")).toBe("existing bytes");
      expect(readFileSync(pointer, "utf8")).toBe("{}");
      expect(readFileSync(page, "utf8")).toBe("new page");
      expect(new Store(root, target, 1).current(entry.key, entry.source)).toBe(true);
      // Matching bytes through a symlink can change independently of the preview.
      const copy = join(root, "copy");
      writeFileSync(copy, entry.value);
      rmSync(page);
      symlinkSync(copy, page);
      const repair = new Store(root, target, 1);
      expect(repair.current(entry.key, entry.source)).toBe(false);
      await repair.put(entry);
      await repair.close();
      writeFileSync(copy, "different");
      expect(readFileSync(page, "utf8")).toBe("new page");
      expect(new Store(root, target, 1).current(entry.key, entry.source)).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("preview replacement cleans up only its own staging file when rename fails and retries the batch", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-rename-"));
    try {
      const target = { kind: "dir", dir: join(root, "preview") } as const;
      const store = new Store(root, target, 1);
      const entry = { key: "p:demo:home", value: bytes("page"), source: "source" };
      const path = join(target.dir, hash(entry.key));
      mkdirSync(path);
      writeFileSync(path + ".next", "leftover");
      await store.put(entry);
      await expect(store.flush()).rejects.toThrow(/directory|EISDIR/i);
      expect(store.written).toEqual([]);
      expect(existsSync(join(root, "manifest-local.json"))).toBe(false);
      expect(readdirSync(target.dir).filter(name => name.endsWith(".next"))).toEqual([hash(entry.key) + ".next"]);
      expect(readFileSync(path + ".next", "utf8")).toBe("leftover");
      rmSync(path, { recursive: true });
      await store.close();
      expect(store.written).toEqual([entry.key]);
      expect(new Store(root, target, 1).current(entry.key, entry.source)).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("KV drops only uncertain prior digests before invoking the uploader and retains them on pre-write refusal", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-upload-"));
    try {
      // Seed the same manifest format using a completed local publication. No remote credentials or network.
      const local = new Store(root, { kind: "dir", dir: join(root, "preview") }, 1);
      const original = { key: "first", value: bytes("original"), source: "old" };
      await local.put(original);
      await local.put({ ...original, key: "other" });
      await local.close();
      const localManifest = JSON.parse(readFileSync(join(root, "manifest-local.json"), "utf8"));
      const namespaceId = "b".repeat(32);
      const remoteManifest = join(root, `manifest-${namespaceId}.json`);
      writeFileSync(remoteManifest, JSON.stringify(localManifest));
      const target = { kind: "kv", namespaceId, cwd: root } as const;
      expect(() => new Store(root, { ...target, namespaceId: "local" }, 1)).toThrow("namespace");
      expect(() => new Store(root, { ...target, namespaceId: "../other" }, 1)).toThrow("namespace");
      // Earlier uploads could record success even when the provider named failed keys.
      const legacy = new Store(root, target, 1);
      expect(legacy.current(original.key, original.source)).toBe(false);
      await legacy.put(original);
      expect(legacy.unchanged).toBe(0);
      writeFileSync(remoteManifest, JSON.stringify({ ...localManifest, kvReceipt: 1 }));
      const upload = new Store(root, target, 1, async stage => {
        if (stage === "batch_write") throw new Error("revoked before upload");
      });
      const change = { ...original, value: bytes("changed"), source: "new" };
      await upload.put(change);
      await expect(upload.flush()).rejects.toThrow("revoked before upload");
      const allowed = new Store(root, target, 1);
      expect(allowed.current(original.key, original.source)).toBe(true);
      await allowed.put(change);
      // A failed invalidation must still be persisted on a retry of this same Store.
      const blocked = remoteManifest + ".next";
      mkdirSync(blocked);
      await expect(allowed.flush()).rejects.toThrow(/directory|EISDIR/i);
      rmSync(blocked, { recursive: true });
      expect(allowed.current(original.key, original.source)).toBe(true);
      // No pinned wrangler in this private directory. Even a failed launch must be safe to retry.
      await expect(allowed.flush()).rejects.toThrow(/ENOENT|not found/i);
      const restarted = new Store(root, target, 1);
      expect(restarted.current(original.key, original.source)).toBe(false);
      expect(restarted.current(change.key, change.source)).toBe(false);
      expect(restarted.current("other", original.source)).toBe(true);
      await restarted.put(original);
      expect(restarted.unchanged).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("KV bulk receipts require every requested write and no conflicting failures", async () => {
    const accepted = { successful_key_count: 2, unsuccessful_keys: [] };
    const receipt = (result: unknown) => Response.json({ success: true, errors: [], result });
    expect(await completeKvReceipt(receipt(accepted), 2)).toBe(true);
    expect(await completeKvReceipt(receipt({ successful_key_count: 2 }), 2)).toBe(true);
    for (const result of [
      null, {}, { unsuccessful_keys: [] }, { successful_key_count: "2" },
      { successful_key_count: 1 }, { successful_key_count: 3 },
      { successful_key_count: 1, unsuccessful_keys: ["missing"] },
      { ...accepted, unsuccessful_keys: ["missing"] }, { ...accepted, unsuccessful_keys: null },
    ]) expect(await completeKvReceipt(receipt(result), 2)).toBe(false);
    for (const response of [
      Response.json({ success: false, result: accepted }),
      Response.json({ success: true, errors: [{ code: 1 }], result: accepted }),
      Response.json({ success: true, result: accepted }, { status: 503 }),
      new Response("Success!"), new Response(null, { status: 204 }),
      new Response('{"success":true,"result":'),
      new Response(Buffer.concat([Buffer.from('{"note":"'), Buffer.of(255),
        Buffer.from('","success":true,"result":{"successful_key_count":2}}')])),
      new Response(" ".repeat(65536) + JSON.stringify({ success: true, result: accepted })),
    ]) expect(await completeKvReceipt(response, 2)).toBe(false);
    let cancelled = false;
    const oversized = new Response(new ReadableStream({
      pull(controller) { controller.enqueue(new Uint8Array(8192)); },
      cancel() { cancelled = true; },
    }));
    expect(await completeKvReceipt(oversized, 2)).toBe(false);
    expect(cancelled).toBe(true);
  });

  test("KV retries an incomplete HTTP 200 under a new permit before persisting the batch", async () => {
    // Run the real store and pinned Wrangler with a private home and a fixture token.
    // Only the bulk endpoint is substituted. Leave the five-second retry delay intact.
    const root = mkdtempSync(join(tmpdir(), "fg-kv-ack-"));
    try {
      const p = Bun.spawn([process.execPath, "--no-env-file", "-e", `
        import assert from "node:assert/strict";
        import { Store } from "./src/viewer/store";
        import { kvUpload } from "./src/viewer/kv";
        const target = { kind: "kv", cwd: process.cwd(), namespaceId: "b".repeat(32) };
        // A credential loaded after process startup must replace the inherited one.
        process.env.CLOUDFLARE_API_TOKEN = "fixture-only";
        process.env.CLOUDFLARE_API_BASE_URL = "https://unrelated.example.invalid";
        await assert.rejects(kvUpload(target.cwd, target.namespaceId), /Unsupported KV API endpoint/);
        delete process.env.CLOUDFLARE_API_BASE_URL;
        const reopen = () => new Store(process.env.HOME, target, 1);
        const stages = [], bodies = [], currentTokens = [];
        const writer = new Store(process.env.HOME, target, 1, async stage => stages.push(stage));
        const entries = ["first", "second"].map(key => ({ key, value: Buffer.from(key), source: key }));
        globalThis.fetch = async (url, init) => {
          assert.equal(url, "https://api.cloudflare.com/client/v4/accounts/" + "c".repeat(32) +
            "/storage/kv/namespaces/" + target.namespaceId + "/bulk");
          assert.equal(init.method, "PUT");
          assert.equal(init.redirect, "error");
          currentTokens.push(init.headers.authorization === "Bearer fixture-only");
          assert.equal(stages.at(-1), bodies.length ? "batch_retry" : "batch_write");
          assert.deepEqual(writer.written, []);
          for (const e of entries) assert.equal(reopen().current(e.key, e.source), false);
          bodies.push(init.body);
          const failed = bodies.length === 1 ? ["second"] : [];
          return Response.json({ success: true, errors: [], result: {
            successful_key_count: 2 - failed.length, unsuccessful_keys: failed,
          } });
        };
        for (const entry of entries) await writer.put(entry);
        await writer.close();
        assert.deepEqual(currentTokens, [true, true], "both writes must use the current credential");
        assert.equal(bodies.length, 2);
        assert.equal(bodies[0], bodies[1]);
        assert.deepEqual(JSON.parse(bodies[0]).map(e => e.key), ["first", "second"]);
        assert.equal(stages.at(-1), "post_batch_commit");
        assert.deepEqual(writer.written, ["first", "second"]);
        for (const e of entries) assert.equal(reopen().current(e.key, e.source), true);
      `], {
        cwd: join(import.meta.dir, "../.."), stdout: "pipe", stderr: "pipe",
        env: { HOME: root, PATH: process.env.PATH, CLOUDFLARE_API_TOKEN: "retired-credential",
          CLOUDFLARE_ACCOUNT_ID: "c".repeat(32), WRANGLER_SEND_METRICS: "false" },
      });
      const [code, out, err] = await Promise.all([p.exited, new Response(p.stdout).text(), new Response(p.stderr).text()]);
      expect(out + err).not.toContain("fixture-only");
      expect(out + err).not.toContain("retired-credential");
      expect(code, err).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 15_000);

  // Give each sequence its own initial frame, manifest and subprocesses under the normal test deadline.
  test("generate.ts end-to-end: inconsistent source observations preserve the frame through retry",
    () => exerciseGenerator("snapshot"));
  test("generate.ts end-to-end: Git object and history checks preserve the byte-path frame through retry",
    () => exerciseGenerator("objects"));
  test("generate.ts end-to-end: retained merge ancestry gets pages without changing the first-parent list",
    () => exerciseGenerator("merges"));
  test("generate.ts end-to-end: public native generation, anonymous data reads, and closed private or missing-source refusals",
    () => exerciseGenerator("publication"));
  test("generate.ts end-to-end: discussions before the first commit survive a racing push and retry",
    () => exerciseGenerator("unborn"));
  test("generate.ts end-to-end: one source selection across every reader, manifest upgrade and retry",
    () => exerciseGenerator("coordinates"));
  test("generate.ts end-to-end: Unicode commit metadata fits KV without shortening the commit page",
    () => exerciseGenerator("metadata"));
  test("generate.ts end-to-end: cached directory pages survive source movement and repair independently",
    () => exerciseGenerator("directories"));
  test("generate.ts end-to-end: reused discussion details still check the source, retry omissions and repair damaged copies",
    () => exerciseGenerator("details"));
  test("generate.ts end-to-end: branch and tag continuations pin, reuse, repair and retire independently",
    () => exerciseGenerator("refs"));
  test("generate.ts end-to-end: long threads keep pinned, repairable pages across native windows",
    () => exerciseGenerator("threads"));
  async function exerciseGenerator(scenario: "snapshot" | "objects" | "merges" | "publication" | "unborn" | "coordinates" | "metadata" | "directories" | "details" | "refs" | "threads") {
    const dir = mkdtempSync(join(tmpdir(), "fg-viewer-gen-"));
    const pkt = (line: string) => `${(line.length + 4).toString(16).padStart(4, "0")}${line}`;
    let mode: "native" | "legacy404" = "native";
    let visibility: "public" | "private" | "unavailable" = "public";
    const repositoryId = "1234567890abcdef1234567890abcdef";
    let dataReads = 0;
    let credentialOnDataRequest = false;
    let sawAdaptiveHalving = false;
    const listingHeads: (string | null)[] = [];
    let moved = "";
    const issue = {
      ...openedIssue, version: 5, body: "Updated text. See #9", milestone: 23, last_actor: reviewer,
      cross_references: ["9", String(Number.MAX_SAFE_INTEGER)].map((target_id, i) => ({
        target_kind: "pull_request", target_id, added_by: reviewer, added_at_version: 4 + i, note: i ? "receipt only" : "fix",
      })),
    };
    let unborn = scenario === "unborn";
    let archivedTitle = "Archived plan";
    let issueVisible = unborn || scenario === "details" || scenario === "threads";
    let pullLength = 1;
    if (scenario === "threads") {
      issue.comments = 96;
      issue.version += issue.comments;
      pullLength = 101;
    }
    const discussionReads: string[] = [];
    const readme = "See #7\n";
    const blobPaths: string[] = [];
    let fault = "";
    let diffBatches = 0;

    // A valid mirror is a trap: a missing native source API must refuse even when Git could read it.
    const workRepo = join(dir, "work");
    const bareMirror = join(dir, "mirror.git");
    const subject = scenario === "metadata" ? "界".repeat(299) + "🐙 end" : "Initial commit #7";
    const gitEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: scenario === "metadata" ? "名".repeat(280) : "Ada",
      GIT_AUTHOR_EMAIL: "ada@example.com",
      GIT_COMMITTER_NAME: "Ada",
      GIT_COMMITTER_EMAIL: "ada@example.com",
      GIT_AUTHOR_DATE: "1700000000 +0000",
      GIT_COMMITTER_DATE: "1700000000 +0000",
    };
    const runGit = (cwd: string, argv: string[], stdin?: Buffer) => {
      const res = Bun.spawnSync(["git", ...argv], { cwd, env: gitEnv, stdin });
      if (res.exitCode !== 0) throw new Error(`git ${argv.join(" ")}: ${res.stderr.toString()}`);
      return res.stdout.toString().trim();
    };
    runGit(dir, ["init", "-b", "main", workRepo]);
    writeFileSync(join(workRepo, "README.md"), readme);
    // Put the oversized file in the actual Git tree so its commitment is independently checked.
    writeFileSync(join(workRepo, "huge.jsonl"), "");
    truncateSync(join(workRepo, "huge.jsonl"), 48_666_137);
    runGit(workRepo, ["add", "README.md", "huge.jsonl"]);
    // Feed Git the real filename bytes. A string argv would turn FF into U+FFFD.
    const byteName = scenario === "objects" ? "7a2dff2e6d64" : undefined;
    const docPath = strToHex("docs/README.md");
    const doc = "Doc #7\n";
    const extra = scenario === "directories"
      ? Array.from({ length: 250 }, (_, i) => `docs/n${String(i).padStart(3, "0")}`) : [];
    if (byteName || extra.length) {
      mkdirSync(join(workRepo, "docs"));
      writeFileSync(join(workRepo, "docs/README.md"), doc);
      runGit(workRepo, ["add", "docs/README.md"]);
    }
    if (extra.length) {
      const oid = runGit(workRepo, ["rev-parse", ":README.md"]);
      runGit(workRepo, ["update-index", "-z", "--index-info"],
        Buffer.from([...extra, "examples/demo.txt"].map(path => `100644 ${oid}\t${path}\0`).join("")));
    }
    if (byteName) {
      const oid = runGit(workRepo, ["rev-parse", ":README.md"]);
      runGit(workRepo, ["update-index", "-z", "--index-info"], Buffer.concat([
        Buffer.from(`100644 ${oid}\t`), Buffer.from(byteName, "hex"), Buffer.of(0),
      ]));
    }
    runGit(workRepo, ["commit", "-m", subject]);
    const rootOid = runGit(workRepo, ["rev-parse", "HEAD"]);
    const treeOid = runGit(workRepo, ["rev-parse", "HEAD^{tree}"]);
    // No other ref names these commits. The third parent shares history with the second.
    const parents = new Map<string, string[]>();
    const starts: string[] = [];
    function commit(subject: string, ...edges: string[]) {
      const id = runGit(workRepo, ["commit-tree", treeOid, ...edges.flatMap(id => ["-p", id]), "-m", subject]);
      parents.set(id, edges);
      return id;
    }
    function mergeFixture() {
      const inner = commit("Nested feature", rootOid);
      const shared = commit("Shared work", rootOid);
      const side = commit("Integrate feature", shared, inner);
      const other = commit("Other work", shared);
      const tip = commit("Three parents", rootOid, side, other);
      runGit(workRepo, ["update-ref", "refs/heads/main", tip, rootOid]);
      return { tip, inner, shared, side, other };
    }
    const merge = scenario === "merges" ? mergeFixture() : undefined;
    const tipOid = merge?.tip ?? rootOid;
    const blobOid = runGit(workRepo, ["rev-parse", "HEAD:README.md"]);
    const tagRefs = scenario === "publication"
      ? [refRow("refs/tags/docs", blobOid), refRow("refs/tags/source", treeOid), refRow("refs/tags/v1", tipOid)]
      : [];
    const extraHeads: ReturnType<typeof refRow>[] = [];
    if (scenario === "refs") {
      for (let i = 0; i < 100; i++) {
        const suffix = String(i).padStart(2, "0");
        extraHeads.push(refRow("refs/heads/side-" + suffix, tipOid));
        tagRefs.push(refRow("refs/tags/build-" + suffix, tipOid));
      }
      tagRefs.push(refRow("refs/tags/docs", blobOid));
    }
    const docs = byteName || extra.length ? [
      { path_hex: strToHex("docs"), mode: "040000", kind: "directory", object_id: runGit(workRepo, ["rev-parse", "HEAD:docs"]), size: null },
      { path_hex: docPath, mode: "100644", kind: "file", object_id: runGit(workRepo, ["rev-parse", "HEAD:docs/README.md"]), size: 7 },
      ...extra.map(path => ({ path_hex: strToHex(path), mode: "100644", kind: "file", object_id: blobOid, size: 7 })),
      ...(extra.length ? [
        { path_hex: strToHex("examples"), mode: "040000", kind: "directory", object_id: runGit(workRepo, ["rev-parse", "HEAD:examples"]), size: null },
        { path_hex: strToHex("examples/demo.txt"), mode: "100644", kind: "file", object_id: blobOid, size: 7 },
      ] : []),
    ] : [];
    const hugeOid = runGit(workRepo, ["rev-parse", "HEAD:huge.jsonl"]);
    const commitRaw = runGit(workRepo, ["cat-file", "commit", tipOid]) + "\n";
    runGit(dir, ["clone", "--bare", workRepo, bareMirror]);

    const ordinary = { ...pull([], reviewer).pull, state: "open" as const, labels: ["triage"], labels_version: 7, labels_actor: issueAuthor };
    let comparisonForm: URLSearchParams | undefined;
    let snap = "alg:1:" + "0".repeat(64);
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
        const { branch, page } = refReplies(p === moved ? "changed" : snap, tipOid, repositoryId);
        if (p === "/api/v1/default-branch") {
          if (unborn && !u.search) return Response.json({ ...branch, tip: null, unborn: true });
          if (u.searchParams.get("expected_head") !== snap) return new Response("missing pin", { status: 400 });
          if (fault === "oversize") return new Response(JSON.stringify(branch) + " ".repeat(32 * 1024));
          if (fault === "default") branch.default_reference_hex = strToHex("refs/heads/other");
          return Response.json(branch);
        }
        if (p === "/info/refs" && u.searchParams.get("service") === "git-upload-pack") {
          if (unborn) {
            const first = pkt("0".repeat(40) + " capabilities^{}\0object-format=sha1\n");
            return new Response(pkt("# service=git-upload-pack\n") + "0000" + first + "0000",
              { headers: { "content-type": "application/x-git-upload-pack-advertisement" } });
          }
          const adBody =
            pkt("# service=git-upload-pack\n") +
            "0000" +
            pkt(`${tipOid} HEAD\0symref=HEAD:refs/heads/main\n`) +
            pkt(`${tipOid} refs/heads/main\n`) +
            extraHeads.map(row => pkt(`${row.object_id} ${row.ref}\n`)).join("") +
            tagRefs.map(row => pkt(`${row.object_id} ${row.ref}\n`)).join("") +
            (fault === "retired" ? pkt(`${tipOid} refs/heads/retired\n`) : "") +
            "0000";
          return new Response(adBody, {
            status: 200,
            headers: { "content-type": "application/x-git-upload-pack-advertisement" },
          });
        }
        const secondPull = fault === "late-pull" || fault === "two-pulls";
        if (secondPull && p.startsWith("/api/v1/pulls/")) discussionReads.push(p);
        if (p === "/api/v1/issues" || p === "/api/v1/pulls") {
          listingHeads.push(u.searchParams.get("expected_head"));
          if (unborn && p.endsWith("pulls")) {
            return Response.json({ ...pullList, snapshot_token: snap, after: 0, limit: 100, next_after: null, pull_requests: [] });
          }
          const merge = { ...receipt.merge, merge_commit: tipOid };
          if (fault === "empty-pulls" && p.endsWith("pulls")) {
            const after = Number(u.searchParams.get("after"));
            const pull_requests = after ? [] : Array.from({ length: 100 }, (_, i) => ({ ...receipt, number: i + 1, merge }));
            return Response.json({ ...pullList, snapshot_token: snap, after, limit: 100, next_after: after ? null : 100, pull_requests });
          }
          const rows = p.endsWith("issues") ? { type: "issue_page", ...issueScope, issues: issueVisible ? [issue] : [] }
            : { ...pullList, pull_requests: [
              ...(fault === "shared-number" ? [{ ...receipt, number: 7, merge }] : []),
              fault === "label-actor" ? { ...ordinary, labels_actor: null } : ordinary,
              ...(secondPull ? [{ ...ordinary, number: 10 }] : []),
              { ...receipt, number: Number.MAX_SAFE_INTEGER, merge, merge_only: fault !== "receipt" },
            ] };
          return Response.json({ ...pullScope, snapshot_token: p === moved ? "changed" : snap, after: 0, limit: 100, next_after: null, ...rows,
            ...(fault === "repository" && p.endsWith("pulls") ? { repository_id: "f".repeat(32) } : {}),
            ...(fault === "issue-source" && p.endsWith("issues") ? { tenant_id: "f".repeat(32) } : {}) });
        }
        if (p === "/api/v1/pulls/9/comments") {
          if (scenario === "threads") {
            if (u.searchParams.get("expected_head") !== snap) return new Response("missing PR pin", { status: 400 });
            const after = Number(u.searchParams.get("after"));
            const comments = Array.from({ length: Math.min(100, pullLength - after) }, (_, i) => ({
              actor: reviewer, version: after + i + 1, body: `Pull reply ${after + i + 1}.`,
            }));
            const complete = after + comments.length === pullLength;
            return Response.json({ ...conversation, snapshot_token: after && fault === "moved-thread" ? "changed" : snap,
              number: 9, found: true, after, limit: 100, discussion_version: pullLength, comments, complete,
              next_after: complete ? null : after + comments.length });
          }
          const anchor = { ...reviewAnchor(), comparison: "direct", compared_base: A, side: "before", path_hex: strToHex("prior.txt") };
          const comments = [
            { version: 1, actor: reviewer, body: "Original line", anchor, anchor_status: fault === "anchor-status" ? "outdated" : "exact" },
            ...(secondPull ? [{ version: 2, actor: reviewer, body: "New line on first pull" }] : []),
          ];
          return Response.json({ ...conversation, snapshot_token: snap, found: true, number: 9, discussion_version: comments.length,
            complete: true, comments, after: 0, limit: 100, next_after: null });
        }
        if (secondPull && p === "/api/v1/pulls/10/comments") {
          if (u.searchParams.get("expected_head") !== snap) return new Response("missing pin", { status: 400 });
          return Response.json({ ...conversation, snapshot_token: fault === "late-pull" ? "changed" : snap,
            found: true, number: 10, discussion_version: 0, complete: true, comments: [], after: 0, limit: 100, next_after: null });
        }
        if (secondPull && p === "/api/v1/pulls/10/diff") {
          return Response.json(comparison({ ...ordinary, number: 10 }, snap));
        }
        if (p === "/api/v1/pulls/9/diff") {
          comparisonForm = new URLSearchParams(await req.text());
          if (fault === "omit") return Response.json({ code: "resource_limit" }, { status: 413 });
          const entry: NativeReviewEntry = {
            path_hex: strToHex("patch.png"), kind: "added", before: null, after: { mode: "100644", object_id: blobOid },
            content: { kind: "binary", before_bytes: 0, after_bytes: 7 },
          };
          return Response.json(comparison(fault === "crossed" ? { ...ordinary, number: 10 } : ordinary, snap, [entry]));
        }
        if (p === "/api/v1/milestones") {
          if (u.searchParams.get("expected_head") !== snap || u.searchParams.get("limit") !== "100") {
            return new Response("missing milestone list pin", { status: 400 });
          }
          const { milestone } = milestoneHistory(snap);
          const planned = { ...milestone, number: 41, title: "Next <release>", body: "<b>goals</b>", open_issues: 0 };
          const done = { ...planned, number: 83, state: "closed", version: 2, title: archivedTitle };
          const rows = issueVisible && fault !== "unlisted" ? [milestone] : [];
          if (fault === "catalog-title") milestone.title = "Inconsistent title";
          if (scenario === "publication" || scenario === "unborn") rows.push(planned, done);
          if (scenario === "unborn") {
            for (let i = 1; i <= 50; i++) rows.push({ ...done, number: 83 + i, title: "Plan " + i });
          }
          return Response.json({ ...issueScope, type: "milestone_page", scope: "repository_milestones",
            snapshot_token: p === moved ? "changed" : snap, after: 0, limit: 100, next_after: null, milestones: rows });
        }
        if (p === "/api/v1/milestones/23" && issueVisible) {
          if (u.searchParams.get("expected_head") !== snap || u.searchParams.get("after_version") !== "0") {
            return new Response("missing milestone pin", { status: 400 });
          }
          const history = milestoneHistory(snap);
          if (fault === "progress") history.milestone.open_issues++;
          return Response.json(history);
        }
        if (p === "/api/v1/issues/7" && issueVisible) {
          if (u.searchParams.get("expected_head") !== snap) return new Response("missing pin", { status: 400 });
          const after = Number(u.searchParams.get("after_version"));
          return Response.json({
            ...issueScope, type: "issue_history", snapshot_token: snap, found: true,
            after_version: after, limit: 100, next_after_version: issue.version > after + 100 ? after + 100 : null,
            issue: fault === "issue-body" ? { ...issue, body: "Different" } : issue,
            events: [
              { version: 1, actor: issueAuthor, action: { name: "open", title: issue.title, body: "Old text", labels: [] } },
              { version: 2, actor: issueAuthor, action: { name: "edit", body: issue.body } },
              { version: 3, actor: issueAuthor, action: { name: "set-milestone", milestone: 23, expected_milestone_version: 1 } },
              ...issue.cross_references.map(({ target_kind, target_id, added_by, added_at_version, note }) => ({
                version: added_at_version, actor: added_by,
                action: { name: "add-cross-reference", target_kind, target_id, note: fault === "issue-link" ? "changed" : note },
              })),
              ...Array.from({ length: issue.comments }, (_, i) => ({
                version: i + 6, actor: reviewer, action: { name: "comment", body: `Issue reply ${i + 6}.` },
              })),
            ].slice(after, after + 100),
          });
        }
        if (mode === "legacy404" && p.startsWith("/api/v1/source/")) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        const form = new URLSearchParams(await req.text());
        if (p === "/api/v1/source/refs") {
          if (form.get("expected_head") !== snap) return new Response("missing pin", { status: 400 });
          if (unborn && fault !== "landed") page.refs = [];
          if (fault === "landed") page.refs.unshift(refRow("refs/heads/landed", tipOid));
          if (fault === "changed-tip") page.refs[0]!.object_id = A;
          if (fault === "incarnation") page.repository_incarnation = "f".repeat(32);
          page.refs.push(...extraHeads, ...tagRefs);
          if (scenario === "refs") {
            const after = form.get("after");
            const start = after === null ? 0 : page.refs.findIndex(row => row.ref_hex === after) + 1;
            const refs = page.refs.slice(start, start + page.limit);
            return Response.json({ ...page, after, refs,
              next_after: start + refs.length < page.refs.length ? refs.at(-1)!.ref_hex : null });
          }
          return Response.json(page);
        }
        if (p === "/api/v1/source/tags/inspect") {
          const row = tagRefs.find(row => row.ref_hex === form.get("ref_hex"));
          if (!row || form.get("expected_head") !== snap || form.get("expected_object") !== row.object_id) {
            return new Response("unbound tag", { status: 400 });
          }
          return Response.json({ ...page, ...row, type: "source_tag", signature_verified: false,
            tagger_is_authenticated_principal: false, annotation_count: 0, annotations: [], peeled_object: row.object_id,
            peeled_kind: row.object_id === treeOid ? "tree" : row.object_id === blobOid ? "blob" : "commit" });
        }
        if (unborn) return new Response("no tree or history before the first commit", { status: 400 });
        if (p === "/api/v1/source/whole-tree") {
          return Response.json({
            ...browseHeaders("source_whole_tree"), commit: tipOid, root_tree: fault === "no-root" ? undefined : treeOid,
            ...(fault === "tree-incarnation" ? { repository_incarnation: "e".repeat(32) } : {}),
            snapshot_token: snap,
            source_ref_tip: tipOid,
            entries: [
              { path_hex: strToHex("README.md"), mode: "100644", kind: "file", object_id: fault === "tree" ? hugeOid : blobOid, size: 7 },
              ...docs,
              // Simulate asupersync's 48.6 MiB .beads/issues.jsonl (> RAW_MAX & > 16 MiB source/blob cap).
              { path_hex: strToHex("huge.jsonl"), mode: "100644", kind: "file", object_id: hugeOid, size: 48_666_137 },
              ...(byteName ? [{ path_hex: fault === "raw-alias" ? strToHex("z-�.md") : byteName,
                mode: "100644", kind: "file", object_id: blobOid, size: fault === "alias-size" ? 8 : 7 }] : []),
            ],
            next_after_path_hex: null,
          });
        }
        if (p === "/api/v1/source/commit-range") {
          if (scenario === "merges") {
            const start = form.get("start_commit") ?? tipOid;
            if (form.get("expected_ref_tip") !== tipOid || form.get("expected_head") !== snap ||
                form.get("ref_hex") !== strToHex("refs/heads/main") || (start !== rootOid && !parents.has(start))) {
              return new Response(null, { status: 400 });
            }
            starts.push(start);
            const commits = runGit(workRepo, ["rev-list", "--first-parent", start]).split("\n").map(id => ({
              object_id: id, tree_id: treeOid, parents: parents.get(id) ?? [],
              body_hex: strToHex(runGit(workRepo, ["cat-file", "commit", id]) + "\n"),
            }));
            return Response.json({
              ...browseHeaders("source_commit_range"), snapshot_token: snap, source_ref_tip: tipOid,
              start_commit: fault === "wrong-start" && start !== tipOid ? tipOid : start, commits,
              stop_commit: null, next_commit: null, next_cursor: null, root_reached: true, stop_reached: false,
            });
          }
          return Response.json({
            ...browseHeaders("source_commit_range"), start_commit: tipOid, next_commit: null, stop_commit: null,
            ...(fault === "range-ref" ? { ref_hex: strToHex("refs/heads/topic") } : {}),
            ...(fault === "range-tenant" ? { tenant_id: "e".repeat(32) } : {}),
            snapshot_token: snap,
            source_ref_tip: tipOid,
            commits: [{ object_id: tipOid, tree_id: treeOid, parents: [],
              body_hex: strToHex(fault === "commit" ? commitRaw.replace("#7", "#8") : commitRaw) }],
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
            ...lastHeaders(fault === "history-start" ? A : tipOid),
            snapshot_token: snap,
            source_ref_tip: tipOid,
            entries: [
              { path_hex: strToHex("README.md"), commit_id: fault === "history-commit" ? A :
                fault === "unchanged-merge" ? tipOid : rootOid },
              ...docs.map(({ path_hex }) => ({ path_hex, commit_id: rootOid })),
              ...(fault === "history-missing" ? [] : [{ path_hex: strToHex("huge.jsonl"), commit_id: rootOid }]),
              ...(byteName ? [{ path_hex: byteName, commit_id: tipOid }] : []),
            ],
            next_after_path_hex: null,
            next_commit: null,
            next_cursor: null,
            root_reached: true,
            commits_scanned: scenario === "merges" ? 2 : 1,
            tree_entries_visited: 1,
          });
        }
        if (p === "/api/v1/source/blob") {
          if (form.get("path_hex") === strToHex("huge.jsonl")) {
            return Response.json({ type: "source_error", schema_version: 1, code: "repository_unavailable" }, { status: 503 });
          }
          return Response.json({ snapshot_token: snap, content_hex: strToHex(readme), next_offset: null });
        }
        if (p === "/api/v1/source/blobs") {
          const reqPaths = form.getAll("path_hex");
          blobPaths.push(...reqPaths);
          if (reqPaths.includes(strToHex("huge.jsonl"))) {
            return Response.json({ type: "source_error", schema_version: 1, code: "repository_unavailable" }, { status: 503 });
          }
          return Response.json({
            ...browseHeaders("source_blobs"),
            ...(fault === "blob-repository" ? { repository_id: "d".repeat(32) } : {}),
            ...(fault === "blob-write" ? { transaction_created: true } : {}),
            snapshot_token: snap,
            source_ref_tip: tipOid,
            next_index: null,
            commit: tipOid,
            total_bytes: 7 * reqPaths.length,
            blobs: reqPaths.map((path_hex) => ({
              ...fixtureBlob(path_hex, fault === "replacement" ? "See #8\n" : path_hex === docPath ? doc : readme),
              ...(fault === "bytes" ? { content_base64: Buffer.from("See #8\n").toString("base64") } : {}),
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
                    after_hex: strToHex(fault === "diff-bytes" ? "See #8\n" : readme),
                  },
                ],
              },
            },
          ];
          if (byteName) {
            const added = demoEntries[0]!;
            demoEntries.push({
              ...added, path_hex: docPath, after: { ...added.after, object_id: docs[1]!.object_id },
              content: { ...added.content, hunks: [{ ...added.content.hunks[0]!, after_hex: strToHex(doc) }] },
            }, { ...added, path_hex: byteName });
          }
          if (p === "/api/v1/source/commit-diffs") {
            diffBatches++;
            const requested = form.getAll("commit");
            const split = fault === "split" || fault === "split-moved";
            const first = split && requested[0] === tipOid;
            const returned = first ? requested.slice(0, 2) : requested;
            return Response.json({
              ...browseHeaders("source_commit_diffs"),
              ...(fault === "diff-head" ? { source_head: "d".repeat(64) } : {}),
              ...(fault === "diff-type" ? { type: "source_commit_range" } : {}),
              snapshot_token: fault === "split-moved" && !first ? "changed" : snap,
              source_ref_tip: tipOid,
              next_index: returned.length < requested.length ? returned.length : null,
              commits: returned.map((c) => ({
                commit: c,
                first_parent: fault === "parent" ? A : parents.get(c)?.[0] ?? null,
                before_tree: parents.has(c) ? treeOid : null,
                after_tree: fault === "diff-tree" ? B : treeOid, paths_only: false,
                listed_only: false,
                too_many_paths: false,
                entries: parents.has(c) ? [] : demoEntries,
              })),
            });
          }
          return Response.json({ snapshot_token: snap, source_ref_tip: tipOid, entries: demoEntries });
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
      const scope = repositoryScope("demo", repositoryId);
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
      expect(r1.exitCode, r1.stderr).toBe(0);
      const html = (out: string, file: string) => new TextDecoder().decode(Bun.gunzipSync(readFileSync(join(out, file))));
      if (scenario === "details") {
        const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
        const current = () => readFileSync(join(nativeOut, hash(chromeKey("demo"))));
        const payload = (path: string) => {
          const manifest = JSON.parse(readFileSync(join(dir, "state-native", "manifest-local.json"), "utf8"));
          const row = manifest.entries[`p:${scope}:${path}`];
          expect(row.s).toMatch(/^[0-9a-f]{64}$/);
          return hash(row.physical);
        };
        const check = async (issues: number, pulls: number) => {
          const result = await run();
          expect(result.exitCode, result.stderr).toBe(0);
          expect(result.stdout).toContain(`${issues} issue pages rendered`);
          expect(result.stdout).toContain(`${pulls} pull request pages rendered`);
          expect(result.stdout).toContain("/api/v1/issues/:n=1");
          expect(result.stdout).toContain("/api/v1/pulls/:n/comments=1");
          expect(result.stdout).toContain("/api/v1/pulls/:n/diff=1");
        };
        const initial = [payload("issues/7"), payload("pulls/9")];
        snap = "alg:1:" + "5".repeat(64);
        await check(0, 0);
        expect([payload("issues/7"), payload("pulls/9")]).toEqual(initial);
        const before = current();
        for (fault of ["issue-link", "crossed"]) {
          const refused = await run();
          expect(refused.exitCode).not.toBe(0);
          expect(refused.stderr).toContain(fault === "crossed" ? "pull comparison" : "issue history");
          expect(current()).toEqual(before);
        }
        fault = "omit";
        await check(0, 1);
        expect(html(nativeOut, payload("pulls/9"))).toContain("exceeded the forge’s review limit");
        fault = "";
        await check(0, 1);
        expect(payload("pulls/9")).toBe(initial[1]!);
        truncateSync(join(nativeOut, initial[0]!), 1);
        writeFileSync(join(nativeOut, initial[1]! + ".json"), "{}");
        await check(1, 1);
        expect(html(nativeOut, payload("issues/7"))).toContain("Updated text.");
        expect(html(nativeOut, payload("pulls/9"))).toContain("patch.png");
        await check(0, 0);
        // The first PR has a new comment. Moving the head on the second
        // conversation cannot expose that first page through the old frame.
        const stable = current();
        snap = "alg:1:" + "6".repeat(64);
        fault = "late-pull";
        const late = await run();
        expect(late.exitCode).not.toBe(0);
        expect(late.stderr).toContain("snapshot");
        expect(discussionReads).toEqual(["/api/v1/pulls/9/comments", "/api/v1/pulls/9/diff", "/api/v1/pulls/10/comments"]);
        expect(current()).toEqual(stable);
        expect(html(nativeOut, initial[1]!)).toContain("Original line");
        expect(html(nativeOut, initial[1]!)).not.toContain("New line on first pull");
        fault = "two-pulls";
        discussionReads.length = 0;
        const recovered = await run();
        expect(recovered.exitCode, recovered.stderr).toBe(0);
        expect(discussionReads).toEqual(["/api/v1/pulls/9/comments", "/api/v1/pulls/9/diff",
          "/api/v1/pulls/10/comments", "/api/v1/pulls/10/diff"]);
        expect(JSON.parse(current().toString()).snapshot).toBe(snap);
        expect(html(nativeOut, payload("pulls/9"))).toContain("Original line");
        expect(html(nativeOut, payload("pulls/9"))).toContain("New line on first pull");
        expect(html(nativeOut, payload("pulls/10"))).not.toContain("New line on first pull");
        const repeat = await run();
        expect(repeat.exitCode, repeat.stderr).toBe(0);
        expect(repeat.stdout).toContain("0 pull request pages rendered (3 unchanged)");
        expect(credentialOnDataRequest).toBe(false);
        return;
      }
      if (scenario === "refs" || scenario === "directories" || scenario === "threads") {
        const path = "/forge/demo/tree/main/docs/";
        const frame = () => JSON.parse(readFileSync(join(nativeOut, hash(chromeKey("demo"))), "utf8"));
        const read = async (query: string, status = 200, resource = path, method = "GET") => {
          const url = new URL("https://example.invalid" + resource + query);
          const response = await viewer(new Request(url, { method }), {
            FORGE_TOKEN: "test-read-token", FORGE_ORIGIN: frame().repository.origin,
            FORGE_REPOSITORIES: { demo: { route: "/repo.git", repositoryId } }, PAGES: dirKv(nativeOut),
          }, url);
          expect(response?.status).toBe(status);
          return response!.text();
        };
        const initial = await navigationSource(scope, frame());
        const next = "?page=2&fg_source=" + initial;
        if (scenario === "threads") {
          const issues = "/forge/demo/issues/7";
          const pulls = "/forge/demo/pulls/9";
          const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
          for (const [url, kind] of [[issues, "Issue"], [pulls, "Pull"]] as const) {
            const first = await read("", 200, url);
            expect(first).toContain(`href="${url}?page=2&amp;fg_source=${initial}" rel="next"`);
            expect(first).toContain(`${kind} reply 50.`);
            expect(first).not.toContain(`${kind} reply 51.`);
            const second = await read(next, 200, url);
            expect(second).toContain(`href="${url}?fg_source=${initial}" rel="prev"`);
            expect(second).toContain(`${kind} reply 51.`);
            expect(second).toContain(`${kind} reply 100.`);
            expect(second).not.toContain(`${kind} reply 101.`);
            expect(await read(next, 200, url, "HEAD")).toBe("");
            const last = await read("?page=3&fg_source=" + initial, 200, url);
            expect(last).toContain(`${kind} reply 101.`);
            expect(last).not.toContain('rel="next"');
            for (const q of ["?page=4", "?page=0", "?page=2&page=3", "?page=01"]) await read(q, 404, url);
          }
          const warm = await run();
          expect(warm.exitCode, warm.stderr).toBe(0);
          expect(warm.stdout).toContain("0 issue pages rendered (3 unchanged)");
          expect(warm.stdout).toContain("0 pull request pages rendered (4 unchanged)");
          const manifest = JSON.parse(readFileSync(join(dir, "state-native", "manifest-local.json"), "utf8"));
          const file = join(nativeOut, hash(manifest.entries[await pageKey(scope, "pulls/9/2")].physical));
          const saved = readFileSync(file);
          truncateSync(file, 1);
          await read(next, 404, pulls);
          const repaired = await run();
          expect(repaired.exitCode, repaired.stderr).toBe(0);
          expect(repaired.stdout).toContain("1 pull request pages rendered (3 unchanged)");
          expect(readFileSync(file)).toEqual(saved);
          const prior = frame();
          snap = "alg:1:" + "3".repeat(64);
          fault = "moved-thread";
          expect((await run()).exitCode).not.toBe(0);
          expect(frame()).toEqual(prior);
          expect(await read(next, 200, pulls)).toContain("Pull reply 51.");
          fault = "";
          pullLength = 50;
          issue.comments = 45;
          issue.version = 50;
          const shorter = await run();
          expect(shorter.exitCode, shorter.stderr).toBe(0);
          for (const url of [issues, pulls]) {
            expect(await read(next, 409, url)).toContain(`href="${url}">View `);
            expect(await read("", 200, url)).not.toContain('rel="next"');
            await read("?page=2", 404, url);
          }
          expect(readFileSync(file)).toEqual(saved);
          expect(credentialOnDataRequest).toBe(false);
          return;
        }
        if (scenario === "refs") {
          const publish = async (rendered: number, unselected = 0) => {
            const result = await runGen(["--config", nativeCfg, "--local", nativeOut]);
            expect(result.exitCode, result.stderr).toBe(0);
            expect(result.stdout).toContain(`${rendered} ref pages rendered`);
            expect(result.stdout).toContain(`/api/v1/source/tags/inspect=${tagRefs.length}`);
            expect(result.stdout).toContain(`${unselected} saved outside this frame`);
          };
          const branches = "/forge/demo/branches/";
          const tags = "/forge/demo/tags/";
          for (const list of [branches, tags]) {
            const first = await read("", 200, list);
            expect(first.match(/class="refrow"/g)).toHaveLength(100);
            expect(first).toContain(`href="${list}?page=2&amp;fg_source=${initial}" rel="next"`);
            const last = await read(next, 200, list);
            expect(await read(next, 200, list, "HEAD")).toBe("");
            expect(last.match(/class="refrow"/g)).toHaveLength(1);
            expect(last).toContain(`href="${list}?fg_source=${initial}" rel="prev"`);
            expect(last).not.toContain('rel="next"');
            expect(last).toContain(list === tags ? "Tag signatures are not verified." : "side-99");
            const target = list === tags ? "blob/main/README.md" : "commit/" + tipOid;
            expect(last).toContain(`href="/forge/demo/${target}?fg_source=${initial}"`);
            for (const query of ["?page=0", "?page=02", "?page=2&page=1", "?page=3", "?page=1000000"]) {
              expect(await read(query, 404, list)).not.toContain('class="refrow"');
            }
          }
          await publish(0);
          const manifest = JSON.parse(readFileSync(join(dir, "state-native", "manifest-local.json"), "utf8"));
          const file = join(nativeOut, hash(manifest.entries[await pageKey(scope, "branches/2")].physical));
          const original = readFileSync(file);
          truncateSync(file, 1);
          await read(next, 404, branches);
          await publish(1);
          expect(readFileSync(file)).toEqual(original);
          expect(await read(next, 200, branches)).toContain("side-99");
          snap = "alg:1:" + "4".repeat(64);
          extraHeads.pop();
          await publish(1, 1);
          await publish(0, 1);
          expect(readFileSync(file)).toEqual(original);
          const pin = await navigationSource(scope, frame());
          expect(pin).not.toBe(initial);
          expect(await read("", 200, branches)).not.toContain('rel="next"');
          expect(await read("?page=2", 404, branches)).not.toContain("side-99");
          expect(await read("?page=2", 200, tags)).toContain(`href="${tags}?fg_source=${pin}" rel="prev"`);
          for (const kind of ["branches", "tags"]) {
            const stale = await read(next, 409, `/forge/demo/${kind}/`);
            expect(stale).toContain(`href="/forge/demo/${kind}/">View latest ${kind}</a>`);
            expect(stale).not.toContain('class="refrow"');
          }
          expect(credentialOnDataRequest).toBe(false);
          return;
        }
        const first = await read("");
        expect(first).toContain(`href="${path}?page=2&amp;fg_source=${initial}" rel="next"`);
        expect(first).toContain(">n248</span>");
        expect(first).not.toContain(">n249</span>");
        expect(await read(next)).toContain(">n249</span>");
        const opened = await read("?fg_source=" + initial, 200, "/forge/demo/blob/main/docs/n249");
        expect(opened).toContain(`href="${path}?page=2&amp;fg_source=${initial}">docs</a>`);
        const manifest = JSON.parse(readFileSync(join(dir, "state-native", "manifest-local.json"), "utf8"));
        const key = await pageKey(scope, "directory/2/tree/docs");
        const file = join(nativeOut, hash(manifest.entries[key].physical));
        const saved = readFileSync(file);
        const small = manifest.entries[await pageKey(scope, "tree/examples")];
        const index = manifest.entries[filesKey(scope)];
        for (const row of [small, index]) expect(row.s).toMatch(/^[0-9a-f]{64}$/);
        const sidecar = join(nativeOut, hash(small.physical) + ".json");
        const finder = join(nativeOut, hash(index.physical));
        const names = ["README.md", "docs/README.md", ...extra, "examples/demo.txt", "huge.jsonl"];
        const examples = "/forge/demo/tree/main/examples/";
        const files = "/forge/demo/_files.json";
        expect(JSON.parse(await read("", 200, files))).toEqual(names);
        expect(await read("", 200, examples)).toContain(">demo.txt</span>");
        writeFileSync(sidecar, "{}");
        truncateSync(finder, 1);
        truncateSync(file, 1);
        await read("", 404, examples);
        await read("", 404, files);
        expect(await read(next, 404)).not.toContain(">n249</span>");
        blobPaths.length = 0;
        const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
        const repair = await run();
        expect(repair.exitCode, repair.stderr).toBe(0);
        expect(readFileSync(file)).toEqual(saved);
        expect(JSON.parse(await read("", 200, files))).toEqual(names);
        expect(await read("", 200, examples)).toContain(">demo.txt</span>");
        expect(blobPaths).not.toContain(docPath);
        expect(await read(next)).toContain(">n249</span>");
        snap = "alg:1:" + "1".repeat(64);
        const moved = await run();
        expect(moved.exitCode, moved.stderr).toBe(0);
        const pin = await navigationSource(scope, frame());
        expect(pin).not.toBe(initial);
        expect(await read(next, 409)).not.toContain(">n249</span>");
        expect(JSON.parse(await read("?fg_source=" + pin, 200, files))).toEqual(names);
        expect(await read("", 200, examples)).toContain(`href="/forge/demo/blob/main/examples/demo.txt?fg_source=${pin}"`);
        expect(await read("")).toContain(`href="${path}?page=2&amp;fg_source=${pin}" rel="next"`);
        expect(await read("?page=2&fg_source=" + pin)).toContain(`href="${path}?fg_source=${pin}" rel="prev"`);
        expect(blobPaths).not.toContain(docPath);
        // An unchanged directory can gain a link in its last-change bar.
        expect(await read("", 200, examples)).not.toContain("/issues/7?");
        issueVisible = true;
        snap = "alg:1:" + "2".repeat(64);
        const linked = await run();
        expect(linked.exitCode, linked.stderr).toBe(0);
        const updated = await navigationSource(scope, frame());
        expect(await read("", 200, examples)).toContain(`href="/forge/demo/issues/7?fg_source=${updated}"`);
        expect(JSON.parse(await read("?fg_source=" + updated, 200, files))).toEqual(names);
        return;
      }
      if (scenario === "metadata") {
        const frame = JSON.parse(readFileSync(join(nativeOut, hash(chromeKey("demo"))), "utf8"));
        const path = "commit/" + tipOid;
        const id = hash(await pageKey(scope, path));
        const key = `v:${scope}:${id}:${frame.pageIndex.entries[id]}`;
        const pages = dirKv(nativeOut);
        const { metadata } = await pages.getWithMetadata(key);
        expect(Buffer.byteLength(JSON.stringify(metadata))).toBeLessThanOrEqual(1024);
        expect(metadata.b).toBe("commits");
        expect(metadata.t).toMatch(/^界+$/);
        expect(metadata.d).toMatch(new RegExp(`^Commit ${tipOid} by 名+$`));
        const url = new URL("https://example.invalid/forge/demo/" + path);
        const response = await viewer(new Request(url), {
          FORGE_TOKEN: "test-read-token", FORGE_ORIGIN: frame.repository.origin,
          FORGE_REPOSITORIES: { demo: { route: "/repo.git", repositoryId } }, PAGES: pages,
        }, url);
        expect(response?.status).toBe(200);
        const html = await response!.text();
        expect(html).toContain("<title>" + metadata.t + " · ");
        expect(html).toContain(subject);
        expect(html).toContain(gitEnv.GIT_AUTHOR_NAME);

        const manifest = join(dir, "state-native", "manifest-local.json");
        const stored = JSON.parse(readFileSync(manifest, "utf8"));
        const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
        for (const version of [7, 8]) {
          // v7 predates bounded metadata. v8 lacks the history link markers.
          writeFileSync(manifest, JSON.stringify({ ...stored, version }));
          const upgrade = await run();
          expect(upgrade.exitCode, upgrade.stderr).toBe(0);
          expect(upgrade.stdout).toContain("1 commit pages to render (0 unchanged)");
        }
        const repeat = await run();
        expect(repeat.exitCode, repeat.stderr).toBe(0);
        expect(repeat.stdout).toContain("0 commit pages to render (1 unchanged)");
        return;
      }
      if (scenario === "merges") {
        const { inner, shared, side, other } = merge!;
        expect(starts).toEqual([tipOid, side, other, inner]);
        const frame = () => readFileSync(join(nativeOut, hash(chromeKey("demo"))));
        const before = frame();
        const initial = JSON.parse(before.toString());
        expect(initial.counts.commits).toBe(2);
        const read = async (path: string, status = 200) => {
          const url = new URL("https://example.invalid/forge/demo/" + path);
          const response = await viewer(new Request(url), {
            FORGE_TOKEN: "test-read-token", FORGE_ORIGIN: initial.repository.origin,
            FORGE_REPOSITORIES: { demo: { route: "/repo.git", repositoryId } }, PAGES: dirKv(nativeOut),
          }, url);
          expect(response?.status).toBe(status);
          return response!;
        };
        const history = await (await read("commits/")).text();
        const pin = await navigationSource(scope, initial);
        expect(history).toContain(`href="/forge/demo/commit/${tipOid}?fg_source=${pin}"`);
        expect(history).toContain("Three parents");
        expect(history).not.toContain("Shared work");
        for (const [id, edges] of parents) {
          const html = await (await read("commit/" + id)).text();
          for (const edge of edges) expect(html).toContain(`href="/forge/demo/commit/${edge}?fg_source=${pin}"`);
        }
        expect((await read("commit/" + shared.slice(0, 12), 302)).headers.get("location")).toBe(
          "https://example.invalid/forge/demo/commit/" + shared);
        const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
        // The merge and its first parent have identical trees. Both are
        // in the window, but only the root can have introduced README.md.
        const file = "blob/main/README.md?fg_source=" + pin;
        expect(await (await read(file)).text()).toContain(`href="/forge/demo/commit/${rootOid}?fg_source=${pin}"`);
        fault = "unchanged-merge";
        const mislabeled = await run();
        expect(mislabeled.exitCode).not.toBe(0);
        expect(mislabeled.stderr).toContain("unchanged tree");
        expect(frame()).toEqual(before);
        expect(await (await read(file)).text()).toContain(`href="/forge/demo/commit/${rootOid}?fg_source=${pin}"`);
        fault = "wrong-start";
        const refused = await run();
        expect(refused.exitCode).not.toBe(0);
        expect(refused.stderr).toContain("mismatched history bounds");
        expect(frame()).toEqual(before);
        fault = "";
        const retry = await run();
        expect(retry.exitCode).toBe(0);
        expect(retry.stdout).toContain("0 commit pages to render (6 unchanged)");
        // Force a cold writer over an existing publication. The first
        // response is valid, but the next one belongs to a different head.
        const held = frame();
        const cfg = JSON.parse(readFileSync(nativeCfg, "utf8"));
        writeFileSync(nativeCfg, JSON.stringify({ ...cfg, state: join(dir, "state-split") }));
        snap = "alg:1:" + "5".repeat(64);
        fault = "split-moved";
        diffBatches = 0;
        const interrupted = await run();
        expect(interrupted.exitCode).not.toBe(0);
        expect(interrupted.stderr).toContain("mismatched snapshot token");
        expect(diffBatches).toBe(2);
        expect(frame()).toEqual(held);
        expect(await (await read("commit/" + tipOid + "?fg_source=" + pin)).text()).toContain("Three parents");
        fault = "split";
        const recovered = await run();
        expect(recovered.exitCode, recovered.stderr).toBe(0);
        expect(diffBatches).toBe(4);
        expect(JSON.parse(frame().toString()).snapshot).toBe(snap);
        await read("commit/" + tipOid + "?fg_source=" + pin, 409);
        for (const id of [rootOid, ...parents.keys()]) {
          expect(await (await read("commit/" + id)).text()).toContain(`<code class="sha">${id}</code>`);
        }
        const repeated = await run();
        expect(repeated.exitCode, repeated.stderr).toBe(0);
        expect(repeated.stdout).toContain("0 commit pages to render (6 unchanged)");
        expect(diffBatches).toBe(4);
        expect(credentialOnDataRequest).toBe(false);
        return;
      }
      if (scenario === "coordinates") {
        const manifest = join(dir, "state-native", "manifest-local.json");
        const current = () => readFileSync(join(nativeOut, hash(chromeKey("demo"))));
        const previous = current();
        const stored = JSON.parse(readFileSync(manifest, "utf8"));
        // Old digests were recorded without validating the full source selection.
        writeFileSync(manifest, JSON.stringify({ ...stored, version: 6 }));
        const run = () => runGen(["--config", nativeCfg, "--local", nativeOut]);
        expect(diffBatches).toBe(1);
        for (fault of ["tree-incarnation", "no-root", "range-ref", "range-tenant",
          "blob-repository", "blob-write", "diff-head", "diff-type"]) {
          const result = await run();
          expect(result.exitCode, fault).not.toBe(0);
          expect(result.stderr).toContain("Invalid forge page");
          expect(current()).toEqual(previous);
        }
        expect(diffBatches).toBe(3);
        fault = "diff-bytes";
        const altered = await run();
        expect(altered.exitCode).not.toBe(0);
        expect(altered.stderr).toContain("blob");
        expect(current()).toEqual(previous);
        expect(diffBatches).toBe(4);
        fault = "";
        expect((await run()).exitCode).toBe(0);
        expect(diffBatches).toBe(5);
        expect(JSON.parse(current().toString()).snapshot).toBe(snap);
        expect(JSON.parse(readFileSync(manifest, "utf8")).version).toBeGreaterThan(6);
        const unchanged = await run();
        expect(unchanged.exitCode).toBe(0);
        expect(unchanged.stdout).toMatch(/[1-9]\d* skipped as current/);
        expect(diffBatches).toBe(5);
        expect(credentialOnDataRequest).toBe(false);
        return;
      }
      if (scenario === "unborn") {
        const current = () => readFileSync(join(nativeOut, hash(chromeKey("demo"))));
        const bytes = current();
        const initial = JSON.parse(bytes.toString());
        expect(initial).toMatchObject({ branch: "main", tip: null, objectFormat: "sha1", snapshot: snap,
          counts: { branches: 0, commits: 0, files: 0, issuesOpen: 1 } });
        expect(listingHeads).toEqual([snap, snap]);
        const read = async (held: typeof initial, path: string) => {
          const url = new URL("https://example.invalid/forge/demo/" + path);
          const response = await viewer(new Request(url), {
            FORGE_TOKEN: "test-read-token", FORGE_ORIGIN: initial.repository.origin,
            FORGE_REPOSITORIES: { demo: { route: "/repo.git", repositoryId } },
            PAGES: { ...dirKv(nativeOut), async get(key: string) {
              return key === chromeKey("demo") ? held : dirKv(nativeOut).get(key);
            } },
          }, url);
          return { status: response!.status, text: await response!.text() };
        };
        for (const path of ["", "commits/", "branches/", "tags/", "issues/", "issues/7", "pulls/", "milestones/", "milestones/41"]) {
          const result = await read(initial, path);
          expect(result.status).toBe(200);
          expect(result.text).not.toContain("/commit/");
          expect(result.text).toContain("has no commits");
        }
        expect((await read(initial, "issues/7")).text).toContain("Updated text.");
        const pin = await navigationSource(scope, initial);
        // Keep the actual selected addresses. The same two fragments must
        // work behind both frames, even after rebuilding the default branch.
        const catalog = () => {
          const manifest = JSON.parse(readFileSync(join(dir, "state-native", "manifest-local.json"), "utf8"));
          return [1, 2].map(n => {
            const row = manifest.entries[`p:${scope}:milestones/closed/${n}`];
            expect(row.s).toMatch(/^[0-9a-f]{64}$/);
            return row.physical;
          });
        };
        const originalCatalog = catalog();
        expect(new Set(originalCatalog).size).toBe(2);
        const first = await read(initial, `milestones/?state=closed&fg_source=${pin}`);
        const second = await read(initial, `milestones/?state=closed&page=2&fg_source=${pin}`);
        expect(first.status).toBe(200);
        expect(second.status).toBe(200);
        expect(first.text).toContain(`href="/forge/demo/milestones/?state=closed&amp;page=2&amp;fg_source=${pin}" rel="next">Next</a>`);
        expect(second.text).toContain(`href="/forge/demo/milestones/?state=closed&amp;fg_source=${pin}" rel="prev">Previous</a>`);
        const ids = [...(first.text + second.text).matchAll(/class="milestone-link" href="\/forge\/demo\/milestones\/(\d+)\?fg_source=/g)];
        expect(ids.map(m => Number(m[1]))).toEqual(Array.from({ length: 51 }, (_, i) => 133 - i));
        expect((await read(initial, "milestones/?state=closed&page=3")).status).toBe(404);
        expect(await read(initial, "_files.json")).toEqual({ status: 200, text: "[]" });
        for (const invalid of [{ pageIndex: undefined }, { snapshot: null }, { objectFormat: undefined }, { objectFormat: "unknown" }]) {
          expect((await read({ ...initial, ...invalid }, "issues/7")).status).toBe(404);
        }
        for (fault of ["landed", "incarnation"]) {
          expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).not.toBe(0);
          expect(current()).toEqual(bytes);
        }
        fault = "";
        moved = "/api/v1/issues";
        expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).not.toBe(0);
        expect(current()).toEqual(bytes);
        moved = "";
        unborn = false;
        snap = "alg:1:" + "9".repeat(64);
        expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).toBe(0);
        const populated = JSON.parse(current().toString());
        expect(populated.tip).toBe(tipOid);
        expect(populated.snapshot).toBe(snap);
        expect(JSON.parse((await read(populated, "_files.json")).text)).toEqual(["README.md", "huge.jsonl"]);
        expect(await read(initial, "_files.json")).toEqual({ status: 200, text: "[]" });
        expect((await read({ ...populated, objectFormat: "sha256" }, "issues/7")).status).toBe(404);
        expect((await read({ ...populated, objectFormat: undefined }, "issues/7")).status).toBe(200);
        expect((await read(populated, `milestones/?state=closed&page=2&fg_source=${pin}`)).status).toBe(409);
        expect(catalog()).toEqual(originalCatalog);
        const updated = await navigationSource(scope, populated);
        expect(updated).not.toBe(pin);
        const forward = await read(populated, `milestones/?state=closed&fg_source=${updated}`);
        const back = await read(populated, `milestones/?state=closed&page=2&fg_source=${updated}`);
        expect(forward.status).toBe(200);
        expect(back.status).toBe(200);
        expect(forward.text).toContain(`href="/forge/demo/milestones/?state=closed&amp;page=2&amp;fg_source=${updated}" rel="next"`);
        expect(back.text).toContain(`href="/forge/demo/milestones/?state=closed&amp;fg_source=${updated}" rel="prev"`);
        expect((await read(initial, `milestones/?state=closed&fg_source=${pin}`)).text).toEqual(first.text);
        for (const path of ["commit/" + tipOid, "blob/main/README.md", "raw/" + blobOid + "/README.md"]) {
          expect((await read(populated, path)).status).toBe(200);
          expect((await read(initial, path)).status).toBe(404);
        }
        expect((await read(initial, "issues/7")).text).toContain("Updated text.");
        expect((await read(populated, "issues/7")).text).toContain("Updated text.");
        // The last title belongs only to the second catalog page. Neither a
        // constant row count nor a stable branch tip proves it is unchanged.
        archivedTitle = "Revised plan";
        snap = "alg:1:" + "8".repeat(64);
        expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).toBe(0);
        const revised = JSON.parse(current().toString());
        const [same, changed] = catalog();
        expect(same).toBe(originalCatalog[0]);
        expect(changed).not.toBe(originalCatalog[1]);
        const finalPin = await navigationSource(scope, revised);
        expect(finalPin).not.toBe(updated);
        const last = await read(revised, `milestones/?state=closed&page=2&fg_source=${finalPin}`);
        expect(last.status).toBe(200);
        expect(last.text).toContain("#83 Revised plan");
        expect(last.text).not.toContain("#83 Archived plan");
        expect((await read(revised, "milestones/83")).text).toContain("Revised plan");
        expect((await read(populated, `milestones/?state=closed&page=2&fg_source=${updated}`)).text).toEqual(back.text);
        expect(credentialOnDataRequest).toBe(false);
        return;
      }
      expect(sawAdaptiveHalving).toBe(true);
      expect(r1.stdout).toContain("/api/v1/source/blobs=");
      if (byteName) {
        // README.md and the byte-only name point at one Git object. The two
        // pages still have independent entries in the selected frame.
        expect(blobPaths).toEqual([strToHex("README.md"), docPath]);
        expect(r1.stdout).toContain("4 pages and 2 raw");
      }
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

      expect(frame.snapshot).toBe(snap);
      const secondOut = join(dir, "second-output");
      const rerun = await runGen(["--config", nativeCfg, "--local", secondOut]);
      expect(rerun.exitCode).toBe(0);
      const secondFrame = JSON.parse(readFileSync(join(secondOut, chromeName), "utf8"));
      const homeId = hash(await pageKey(scope, ""));
      const address = (current: typeof frame, id: string) => `v:${scope}:${id}:${current.pageIndex.entries[id]}`;
      const homeName = hash(address(frame, homeId));
      const secondHome = hash(address(secondFrame, homeId));
      expect(secondFrame).toEqual({
        ...frame,
        generatedAt: secondFrame.generatedAt,
        pageIndex: { version: 1, entries: { ...frame.pageIndex.entries, [homeId]: secondFrame.pageIndex.entries[homeId] } },
      });
      expect(readdirSync(secondOut).sort()).toEqual(readdirSync(nativeOut).map(name => name.replace(homeName, secondHome)).sort());
      const sidecar = (out: string, file: string) => JSON.parse(readFileSync(join(out, file + ".json"), "utf8"));
      expect(sidecar(secondOut, secondHome)).toEqual({ ...sidecar(nativeOut, homeName), key: address(secondFrame, homeId) });
      const time = (iso: string) => date(Date.parse(iso) / 1000, false);
      expect(html(nativeOut, homeName)).toContain(time(frame.generatedAt));
      expect(html(secondOut, secondHome)).toEqual(html(nativeOut, homeName).replace(time(frame.generatedAt), time(secondFrame.generatedAt)));
      for (const name of readdirSync(nativeOut)) {
        if (name !== chromeName && name !== homeName && name !== homeName + ".json") {
          expect(readFileSync(join(secondOut, name))).toEqual(readFileSync(join(nativeOut, name)));
        }
      }
      expect(listingHeads).toEqual([snap, snap, snap, snap]);
      const original = readFileSync(join(nativeOut, chromeName));
      const selectedPull = html(nativeOut, hash(address(frame, hash(await pageKey(scope, "pulls/9")))));
      expect(selectedPull).toContain("patch.png");
      expect(selectedPull).toContain("prior.txt");
      expect(selectedPull).toContain("Original line");
      expect(selectedPull).toContain("Label version 7");
      expect(selectedPull).toContain(issueAuthor);
      expect(selectedPull).not.toContain('href="#review:');
      const receiptPath = `pulls/${Number.MAX_SAFE_INTEGER}`;
      const receiptHtml = html(nativeOut, hash(address(frame, hash(await pageKey(scope, receiptPath)))));
      const closedHtml = html(nativeOut, hash(address(frame, hash(await pageKey(scope, "pulls/closed/1")))));
      for (const fragment of [receiptHtml, closedHtml]) {
        expect(fragment).toContain("Merge receipt");
        expect(fragment).not.toMatch(/opened by|wants to merge|No description provided|badge">author|Current description|metadata action|Label version/i);
      }
      expect(receiptHtml).toContain("feat&amp;fix");
      expect(receiptHtml).toContain(`href="/forge/demo/commit/${tipOid}"`);
      expect(closedHtml).toContain(`href="/forge/demo/${receiptPath}"`);
      if (byteName) {
        expect(html(nativeOut, homeName)).toContain(`href="/forge/demo/blob-hex/main/${byteName}"`);
        const diff = html(nativeOut, hash(address(frame, hash(await pageKey(scope, "commit/" + tipOid)))));
        expect(diff).toContain(`href="/forge/demo/blob-hex/main/${byteName}" data-fg-select`);
        const file = html(nativeOut, hash(address(frame, hash(await pageKey(scope, "blob-hex/" + byteName)))));
        expect(file).toContain("z-%FF.md");
        expect(file).toContain(`data-copy="${byteName}"`);
        expect(file).toContain('data-pane="preview"');
        expect(file).toContain("See #7");
        expect(file).not.toContain("\0");
      }
      const faults = {
        snapshot: ["landed", "retired", "changed-tip", "default", "incarnation", "oversize", "receipt",
          "crossed", "repository", "issue-source", "anchor-status", "label-actor", "empty-pulls"],
        objects: ["history-missing", "history-start", "history-commit", "bytes", "replacement", "commit", "tree", "raw-alias", "alias-size"],
        publication: [],
      }[scenario];
      for (fault of faults) {
        const refused = await runGen(["--config", nativeCfg, "--local", nativeOut]);
        expect(refused.exitCode, fault).not.toBe(0);
        expect(refused.stderr).toContain("Invalid forge page");
        if (fault === "empty-pulls") expect(refused.stderr).toContain("empty list continuation");
        expect(readFileSync(join(nativeOut, chromeName))).toEqual(original);
      }
      fault = "";
      const reads = scenario === "snapshot" ? ["/api/v1/default-branch", "/api/v1/source/refs"] : ["/api/v1/issues", "/api/v1/pulls"];
      if (tagRefs.length) reads.push("/api/v1/source/tags/inspect");
      if (scenario === "snapshot") reads.push("/api/v1/milestones");
      for (moved of reads) {
        const refused = await runGen(["--config", nativeCfg, "--local", nativeOut]);
        expect(refused.exitCode).not.toBe(0);
        expect(refused.stderr).toContain("snapshot");
        expect(readFileSync(join(nativeOut, chromeName))).toEqual(original);
      }
      moved = "";
      blobPaths.length = 0;
      const restored = await runGen(["--config", nativeCfg, "--local", nativeOut]);
      expect(restored.exitCode).toBe(0);
      expect(restored.stdout).toMatch(/[1-9]\d* skipped as current/);
      expect(comparisonForm?.get("expected_before")).toBe(A);
      expect(comparisonForm?.get("expected_after")).toBe(B);
      expect(comparisonForm?.get("expected_version")).toBe("2");
      expect(comparisonForm?.get("expected_head")).toBe(snap);
      if (scenario === "snapshot") {
        const index = hash(address(frame, hash(await pageKey(scope, "milestones/open/1"))));
        expect(html(nativeOut, index)).toContain("No open milestones.");
        expect(credentialOnDataRequest).toBe(false);
        return;
      }
      if (scenario === "objects") {
        // Home is always fresh. An intact directory needs no second read.
        expect(blobPaths).toEqual([strToHex("README.md")]);
        const listing = hash(address(frame, hash(await pageKey(scope, "tree/docs"))));
        expect(html(nativeOut, listing)).toContain("Doc #7");
        const sidecar = join(nativeOut, listing + ".json");
        const metadata = readFileSync(sidecar);
        writeFileSync(sidecar, "{}");
        blobPaths.length = 0;
        const repaired = await runGen(["--config", nativeCfg, "--local", nativeOut]);
        expect(repaired.exitCode).toBe(0);
        expect(blobPaths).toEqual([strToHex("README.md"), docPath]);
        expect(readFileSync(sidecar)).toEqual(metadata);
        expect(repaired.stdout).toContain("0 pages and 0 raw");
        for (fault of ["parent", "diff-tree"]) {
          const out = join(dir, "bad-" + fault);
          const result = await runGen(["--config", nativeCfg, "--local", out]);
          expect(result.exitCode, fault).not.toBe(0);
          expect(result.stderr).toContain("commit comparison");
          expect(existsSync(join(out, chromeName))).toBe(false);
        }
        expect(credentialOnDataRequest).toBe(false);
        return;
      }

      // A new issue changes rendered links even if every Git object stayed identical.
      const links = async (page: string) => {
        const current = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
        const file = hash(address(current, hash(await pageKey(scope, page))));
        return html(nativeOut, file).split('href="/forge/demo/issues/7"').length - 1;
      };
      expect(await links("blob/README.md")).toBe(0);
      expect(await links("commit/" + tipOid)).toBe(0);
      issueVisible = true;
      snap = "alg:1:" + "1".repeat(64);
      const beforeIssue = readFileSync(join(nativeOut, chromeName));
      for (fault of ["issue-body", "issue-link", "progress", "catalog-title", "unlisted"]) {
        const inconsistent = await runGen(["--config", nativeCfg, "--local", nativeOut]);
        expect(inconsistent.exitCode).not.toBe(0);
        expect(inconsistent.stderr).toContain(fault === "issue-body" ? "issue detail" : fault === "issue-link" ? "issue history" :
          fault === "progress" ? "milestone summary" : "milestone inventory");
        expect(readFileSync(join(nativeOut, chromeName))).toEqual(beforeIssue);
      }
      fault = "";
      const linked = await runGen(["--config", nativeCfg, "--local", nativeOut]);
      expect(linked.exitCode).toBe(0);
      expect(await links("blob/README.md")).toBe(2);
      expect(await links("commit/" + tipOid)).toBe(1);

      // Simulate an edge that still holds the first frame while all the later writes are visible.
      const read = async (held: typeof frame, path: string) => {
        const url = new URL("https://example.invalid/forge/demo/" + path);
        const env = {
          FORGE_TOKEN: "test-read-token",
          FORGE_ORIGIN: frame.repository.origin,
          FORGE_REPOSITORIES: { demo: { route: "/repo.git", repositoryId } },
          PAGES: { ...dirKv(nativeOut), async get(key: string) {
            return key === chromeKey("demo") ? held : dirKv(nativeOut).get(key);
          } },
        };
        const response = await viewer(new Request(url), env, url);
        return { status: response!.status, text: await response!.text() };
      };
      const later = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
      const selected = await navigationSource(scope, frame);
      const updated = await navigationSource(scope, later);
      expect(selected).not.toBe(updated);
      for (const [held, pin] of [[frame, selected], [later, updated]] as const) {
        const home = (await read(held, "")).text;
        const tabs = home.split('<nav class="tabs"')[1]!.split("</nav>")[0]!;
        for (const path of ["", "commits/", "issues/", "pulls/", "branches/", "tags/"]) {
          expect(tabs).toContain(`href="/forge/demo/${path}?fg_source=${pin}"`);
        }
        const heldCommit = "commit/" + tipOid;
        for (const path of ["", "commits/", heldCommit, "blob/main/README.md", receiptPath]) {
          const page = (await read(held, path)).text;
          expect(page).not.toContain("data-fg-select");
          expect(page).not.toContain(`href="/forge/demo/${heldCommit}"`);
          expect(page).toContain(`href="/forge/demo/${heldCommit}?fg_source=${pin}"`);
          expect(page).not.toContain('href="/forge/demo/commits/"');
          expect(page).not.toContain('href="/forge/demo/pulls/"');
        }
        const currentCommit = (await read(held, heldCommit)).text;
        expect(currentCommit).toContain(`href="/forge/demo/blob/main/README.md?fg_source=${pin}"`);
        expect(currentCommit.includes(`href="/forge/demo/issues/7?fg_source=${pin}"`)).toBe(held === later);
        expect(held.counts.tags).toBe(3);
        for (const kind of ["branches", "tags"]) {
          const href = `${kind}/?fg_source=${pin}`;
          expect(home.split(`href="/forge/demo/${href}"`)).toHaveLength(3); // tab and toolbar
          const list = await read(held, href);
          expect(list.status).toBe(200);
          const main = list.text.split('<main id="main">')[1]!.split("</main>")[0]!;
          expect(main).toContain(`href="/forge/demo/commit/${tipOid}?fg_source=${pin}"`);
          expect(main).not.toContain(`/commit/${tipOid}"`);
          if (kind === "tags") {
            expect(main).toContain(`href="/forge/demo/blob/main/README.md?fg_source=${pin}"`);
            expect(main).toContain(`href="/forge/demo/?fg_source=${pin}"`);
            expect(main).toContain(`data-copy="${treeOid}"`);
            expect(main).toContain(`data-copy="${blobOid}"`);
            expect(main).not.toContain("/commit/" + treeOid);
            expect(main).not.toContain("/commit/" + blobOid);
          }
          const stale = await read(held === frame ? later : frame, href + "&extra=discard-me");
          expect(stale.status).toBe(409);
          expect(stale.text).toContain(`href="/forge/demo/${kind}/">View latest ${kind}</a>`);
          expect(stale.text).not.toContain("discard-me");
        }
        const targets = ["blob/main/README.md", receiptPath, "pulls/9", heldCommit, "commits/", "pulls/"];
        if (byteName) targets.push("blob-hex/main/" + byteName);
        const rows = home + (await read(held, "pulls/")).text + (await read(held, "pulls/?state=closed")).text;
        expect(rows).not.toContain("data-fg-select");
        for (const path of targets) {
          const href = path + "?fg_source=" + pin;
          expect(rows).toContain(`href="/forge/demo/${href}"`);
          expect((await read(held, href)).status).toBe(200);
          expect((await read(held === frame ? later : frame, href)).status).toBe(409);
        }
        for (const kind of ["issues", "pulls"]) {
          const list = (await read(held, kind + "/")).text;
          expect(list).toContain(`href="/forge/demo/${kind}/?state=closed&amp;fg_source=${pin}"`);
          expect(list).toContain(`href="/forge/demo/${kind}/?fg_source=${pin}"`);
        }
      }
      expect((await read(later, "issues/")).text).toContain(`href="/forge/demo/issues/7?fg_source=${updated}"`);
      const related = (await read(later, "issues/7")).text.split("<h2>Cross-references</h2>")[1]!.split("</section>")[0]!;
      expect(related).toContain(`href="/forge/demo/pulls/9?fg_source=${updated}"`);
      expect(related).toContain(`Pull request #${Number.MAX_SAFE_INTEGER}`);
      expect(related).not.toContain(`/pulls/${Number.MAX_SAFE_INTEGER}`);
      expect((await read(frame, "issues/7?fg_source=" + updated)).status).toBe(409);
      expect((await read(later, "commit/" + tipOid)).status).toBe(200);
      expect((await read(later, "pulls/9")).text).toContain("patch.png");
      expect(comparisonForm?.get("expected_head")).toBe(snap);
      const merged = await read(later, receiptPath);
      expect(merged.status).toBe(200);
      expect(merged.text).toContain(`Merge receipt #${Number.MAX_SAFE_INTEGER}`);
      const boundReceipt = receiptHtml.replaceAll('" data-fg-select', `?fg_source=${selected}"`);
      expect((await read(frame, receiptPath)).text).toContain(boundReceipt);
      for (const path of ["pulls/09007199254740991", "pulls/9007199254740992", "issues/07"]) {
        expect((await read(later, path)).status).toBe(404);
      }
      const fresh = await read(later, "issues/7");
      expect(fresh.status).toBe(200);
      expect(fresh.text).toContain("Newly opened");
      expect(fresh.text).toContain("Updated text.");
      expect(fresh.text).not.toContain("Old text");
      const milestoneUrl = "milestones/23?fg_source=" + updated;
      const milestoneLink = `href="/forge/demo/${milestoneUrl}"`;
      const catalogUrl = "milestones/?fg_source=" + updated;
      const catalogLink = `href="/forge/demo/${catalogUrl}"`;
      const closedUrl = "milestones/?state=closed&fg_source=" + updated;
      const closedLink = `href="/forge/demo/milestones/?state=closed&amp;fg_source=${updated}"`;
      expect((await read(later, "")).text).toContain(`${catalogLink}><b>3</b> milestones</a>`);
      expect((await read(later, "milestones?state=closed")).status).toBe(308);
      for (const path of ["", "issues/", "issues/?state=closed", milestoneUrl]) {
        expect((await read(later, path)).text).toContain(catalogLink);
      }
      const catalog = await read(later, catalogUrl);
      expect(catalog.status).toBe(200);
      expect(catalog.text).toContain(milestoneLink);
      expect(catalog.text).toContain(closedLink);
      expect(catalog.text).toContain("Next &lt;release&gt;");
      expect(catalog.text).not.toContain("Archived plan");
      expect(catalog.text).toContain("No issues assigned");
      expect(catalog.text).toContain("0 of 1 issue closed");
      expect(catalog.text).not.toContain("goals");
      expect(catalog.text.indexOf("Next &lt;release&gt;")).toBeLessThan(catalog.text.indexOf("#23 Release"));
      expect((await read(later, "milestones/41")).text).toContain("&lt;b&gt;goals&lt;/b&gt;");
      expect((await read(later, "milestones/83")).text).toContain(closedLink);
      const archived = await read(later, closedUrl);
      expect(archived.status).toBe(200);
      expect(archived.text).toContain("Archived plan");
      expect(archived.text).not.toContain("Next &lt;release&gt;");
      const restart = await read(frame, closedUrl + "&page=2&extra=discard-me");
      expect(restart.status).toBe(409);
      expect(restart.text).toContain('href="/forge/demo/milestones/?state=closed">View latest milestones');
      expect(restart.text).toContain('href="/forge/demo/issues/">All issues</a>');
      expect(restart.text).not.toContain("discard-me");
      expect((await read(frame, "milestones/")).text).not.toContain("#23 Release");
      expect((await read(frame, "milestones/41")).status).toBe(200);
      for (const query of ["page=0", "page=2", "page=1&page=2", "state=bad", "state=open&state=closed"]) {
        expect((await read(later, "milestones/?" + query)).status).toBe(404);
      }
      expect(fresh.text).toContain("<h2>Milestone</h2>");
      expect(fresh.text).toContain(milestoneLink);
      expect(fresh.text).toContain("#23 Release &lt;next&gt;");
      expect((await read(later, "issues/")).text).toContain(milestoneLink);
      const planning = await read(later, milestoneUrl);
      expect(planning.status).toBe(200);
      expect(planning.text).toContain("Review &lt;img src=x&gt;");
      expect(planning.text).not.toContain("<img src=x>");
      expect(planning.text).toContain("0 of 1 issue closed");
      expect(planning.text).toContain('datetime="1970-01-01T00:00:00.000Z"');
      expect(planning.text).toContain(`href="/forge/demo/issues/7?fg_source=${updated}"`);
      expect(planning.text).toContain(`href="/forge/demo/milestones/23?state=closed&amp;fg_source=${updated}"`);
      expect((await read(later, "milestones/23?state=closed")).text).toContain("No closed issues.");
      expect((await read(frame, milestoneUrl)).status).toBe(409);
      const stale = await read(frame, `milestones/23?state=closed&page=2&fg_source=${updated}&extra=discard-me`);
      expect(stale.status).toBe(409);
      expect(stale.text).toContain('href="/forge/demo/milestones/23?state=closed"');
      expect(stale.text).not.toContain("discard-me");
      for (const path of ["milestones/023", "milestones/9007199254740992", "milestones/23?page=0",
        "milestones/23?page=2", "milestones/23?page=1&page=2", "milestones/23?state=bogus", "milestones/23?state=open&state=closed", "milestones/23/extra"]) {
        expect((await read(later, path)).status).toBe(404);
      }
      expect(fresh.text).toContain(`href="/forge/demo/pulls/9?fg_source=${updated}"`);
      expect((await read(frame, "pulls/9?fg_source=" + updated)).status).toBe(409);
      expect((await read(frame, "issues/7")).status).toBe(404);
      const earlierList = await read(frame, "issues/");
      expect(earlierList.status).toBe(200);
      expect(earlierList.text).not.toContain("Newly opened");
      expect((await read(later, "issues/")).text).toContain("Newly opened");
      expect((await read(frame, "commit/" + tipOid)).text).not.toMatch(/href="\/forge\/demo\/issues\/7["?]/);

      // The two namespaces can both have a #7. Refresh the cached links without changing Git.
      fault = "shared-number";
      snap = "alg:1:" + "3".repeat(64);
      expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).toBe(0);
      const shared = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
      for (const path of ["blob/main/README.md", "commit/" + tipOid]) {
        const current = await read(shared, path);
        expect(current.status).toBe(200);
        expect(current.text).toContain("#7");
        expect(current.text).not.toMatch(/href="\/forge\/demo\/(issues|pulls)\/7["?]/);
        expect((await read(later, path)).text).toContain(`href="/forge/demo/issues/7?fg_source=${updated}"`);
        expect((await read(shared, "issues/7?fg_source=" + updated)).status).toBe(409);
      }
      expect((await read(shared, "issues/7")).text).toContain("Updated text.");
      expect((await read(shared, "pulls/7")).text).toContain("Merge receipt #7");
      fault = "";
      issueVisible = false;
      snap = "alg:1:" + "2".repeat(64);
      expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).toBe(0);
      const removed = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
      expect((await read(removed, "issues/7")).status).toBe(404);
      expect((await read(removed, "milestones/23")).status).toBe(404);
      expect(await read(later, "issues/7")).toEqual(fresh);

      // A version-5 preview could have internally consistent storage hashes over the wrong Git bytes.
      const prior = new Store(join(dir, "state-native"), { kind: "dir", dir: nativeOut }, 5);
      prior.beginPages(scope);
      await prior.put({ key: rawKey(scope, blobOid), value: bytes("See #8\n"), metadata: { b: 0 }, source: "raw" });
      const priorFrame = { ...removed, pageIndex: await prior.sealPages() };
      await prior.close();
      const rawPath = "raw/" + blobOid + "/README.md";
      expect(await read(priorFrame, rawPath)).toEqual({ status: 200, text: "See #8\n" });
      expect((await runGen(["--config", nativeCfg, "--local", nativeOut])).exitCode).toBe(0);
      const repaired = JSON.parse(readFileSync(join(nativeOut, chromeName), "utf8"));
      expect(await read(repaired, rawPath)).toEqual({ status: 200, text: readme });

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
  }

  test("interrupted issue bodies replay only the same pinned window and share the HTTP retry budget", async () => {
    const snapshot_token = "alg:2:" + "8".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    const requests: string[] = [];
    const outcomes: [number | "reset", boolean | undefined][] = [];
    let scenario = "recover";
    const listener = Bun.listen({
      hostname: "127.0.0.1", port: 0,
      socket: {
        data(socket, data) {
          const first = Buffer.from(data).toString().split("\r\n")[0]!;
          if (!first.startsWith("GET ")) return;
          requests.push(first);
          const n = requests.length;
          const quota = scenario === "mixed" && n % 2 === 1;
          const refusal = scenario === "conflict";
          const status = quota ? "429 Too Many Requests" : refusal ? "409 Conflict" : "200 OK";
          const page = JSON.stringify({
            ...issueScope, type: "issue_page", snapshot_token: scenario === "changed" && n > 1 ? "different" : snapshot_token,
            limit: 100, after: 0, next_after: null, issues: [],
          });
          socket.write(`HTTP/1.1 ${status}\r\nRetry-After: 0\r\nContent-Length: ${page.length}\r\nConnection: close\r\n\r\n`);
          if (quota || (!refusal && n > 1 && scenario !== "mixed")) {
            socket.end(page);
            return;
          }
          // Let fetch resolve before breaking a declared-length response.
          socket.write(page.slice(0, -10));
          setTimeout(() => socket.terminate(), 25);
        },
      },
    });
    const forge: Forge = {
      url: `http://127.0.0.1:${listener.port}`, token: "", transportRetryBaseMs: 1,
      onRequest: (_, result, retry) => outcomes.push([result, retry]),
    };
    const read = () => issues(forge, snapshot_token, selection);
    try {
      expect((await read()).issues).toEqual([]);
      expect(outcomes).toEqual([["reset", true], [200, false]]);
      expect(requests).toEqual(Array(2).fill(`GET /api/v1/issues?expected_head=${encodeURIComponent(snapshot_token)}&limit=100 HTTP/1.1`));
      scenario = "changed";
      requests.length = outcomes.length = 0;
      await expect(read()).rejects.toThrow("snapshot token");
      expect(requests).toHaveLength(2);
      expect(requests[0]).toBe(requests[1]);
      scenario = "conflict";
      requests.length = outcomes.length = 0;
      await expect(read()).rejects.toThrow();
      expect(requests).toHaveLength(1);
      expect(outcomes).toEqual([[409, false]]);
      scenario = "mixed";
      requests.length = outcomes.length = 0;
      await expect(read()).rejects.toThrow("429");
      expect(outcomes).toEqual([[429, true], ["reset", true], [429, true], ["reset", true],
        [429, true], ["reset", true], [429, false]]);
      expect(requests).toHaveLength(7);
      expect(new Set(requests).size).toBe(1);
    } finally {
      listener.stop(true);
    }
  });

  test("native read retries respect zero seconds and surface delays outside the supported window", async () => {
    const snapshot_token = "alg:2:" + "8".repeat(64);
    const selection = { ...pullScope, snapshot_token };
    let delay = "0";
    let attempts = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch() {
        if (++attempts === 1) return Response.json({ code: "busy" }, { status: 503, headers: { "retry-after": delay } });
        return Response.json({ ...issueScope, type: "issue_page", snapshot_token, limit: 100, after: 0, next_after: null, issues: [] });
      },
    });
    const read = () => issues({ url: server.url.origin, token: "" }, snapshot_token, selection);
    try {
      expect((await read()).issues).toEqual([]);
      expect(attempts).toBe(2);
      for (delay of ["-1", "1.5", "181", "9999999999999999999999"]) {
        attempts = 0;
        await expect(read()).rejects.toThrow("503");
        expect(attempts).toBe(1);
      }
    } finally {
      server.stop(true);
    }
  });

  test("single commit and paths-only reads apply the browse reply ceiling and strict UTF-8", async () => {
    const head = "alg:2:" + "8".repeat(64);
    let fallback = false;
    let fault = "none";
    let requests = 0;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        requests++;
        const fields = new URLSearchParams(await req.text());
        if (fallback && !fields.has("paths_only")) return Response.json({ code: "diff_file_lines_limit_exceeded" }, { status: 413 });
        const body = JSON.stringify({ ...browseHeaders("source_commit_diff"), snapshot_token: head, source_ref_tip: C,
          commit: C, paths_only: fallback, entries: [] });
        if (fault === "encoding") {
          return new Response(Buffer.concat([Buffer.from(body.slice(0, -1) + ',"extra":"'), Buffer.of(255), Buffer.from('"}')]));
        }
        const reply = Buffer.alloc(16 * 1024 * 1024 + Number(fault === "oversize"), 32);
        reply.write(body);
        return new Response(reply);
      },
    });
    try {
      const forge = { url: server.url.origin, token: "" };
      const read = () => commitDiff(forge, { ref: "refs/heads/main", format: "sha1", expectedHead: head,
        expectedRefTip: C, atCommit: C });
      for (fallback of [false, true]) {
        for (fault of ["none", "oversize", "encoding"]) {
          requests = 0;
          if (fault === "none") expect(await read()).toEqual({ files: [], listedOnly: fallback });
          else await expect(read()).rejects.toThrow(fault === "encoding" ? "invalid UTF-8" : "oversized response");
          expect(requests).toBe(fallback ? 2 : 1);
        }
      }
    } finally {
      server.stop(true);
    }
  });

  test("idempotent GET and POST reads retry transient transport resets with bounded backoff and fail closed after ceiling", async () => {
    expect(isRetryableTransportError({ code: "ECONNRESET", message: "read ECONNRESET" })).toBe(true);
    expect(isRetryableTransportError(new Error("The socket connection was closed unexpectedly."))).toBe(true);
    expect(isRetryableTransportError(new TypeError("Invalid URL"))).toBe(false);

    // Both methods lose the first two connections before headers and the third mid-body.
    let getAttempts = 0;
    let postAttempts = 0;
    const pkt = (s: string) => (s.length + 4).toString(16).padStart(4, "0") + s;
    const tipOid = "b".repeat(40);
    const adBody = pkt("# service=git-upload-pack\n") + "0000" + pkt(`${tipOid} refs/heads/main\n`) + "0000";
    const blobsJson = JSON.stringify({
      ...browseHeaders("source_blobs"),
      snapshot_token: "alg:2:00",
      source_ref_tip: tipOid,
      next_index: null,
      commit: tipOid,
      total_bytes: 17,
      blobs: [fixtureBlob(strToHex("a.txt"), "hello-after-reset")],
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
            socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: ${Buffer.byteLength(adBody)}\r\nConnection: close\r\n\r\n`);
            if (getAttempts === 3) {
              socket.write(adBody.slice(0, -4));
              setTimeout(() => socket.terminate(), 25);
              return;
            }
            socket.write(adBody);
            socket.end();
          } else if (text.startsWith("POST ")) {
            postAttempts++;
            if (postAttempts <= 2) {
              socket.terminate();
              return;
            }
            socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(blobsJson)}\r\nConnection: close\r\n\r\n`);
            if (postAttempts === 3) {
              socket.write(blobsJson.slice(0, -4));
              setTimeout(() => socket.terminate(), 25);
              return;
            }
            socket.write(blobsJson);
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
      expect(getAttempts).toBe(4);

      const blobs = await readBlobs(forge, {
        ref: "refs/heads/main",
        paths: ["a.txt"],
        format: "sha1",
        expectedHead: "alg:2:00",
        expectedCommit: tipOid,
      });
      expect(new TextDecoder().decode(blobs.get("a.txt")!)).toBe("hello-after-reset");
      expect(postAttempts).toBe(4);
      expect(outcomes).toEqual(["reset", "reset", "reset", 200, "reset", "reset", "reset", 200]);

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
          const blobs = paths.slice(0, take).map((path_hex, idx) =>
            path_hex === strToHex("oversized.bin")
              ? { path_hex, status: "too_large", mode: "100644", object_id: A, size: 20_000_000 }
              : fixtureBlob(path_hex, `content-${idx}-${path_hex}`),
          );
          return Response.json({
            ...browseHeaders("source_blobs"),
            snapshot_token: "alg:2:00",
            source_ref_tip: "1".repeat(40),
            next_index,
            commit: "1".repeat(40),
            total_bytes: blobs.reduce((n, b) => n + (b.status === "ok" ? b.size : 0), 0),
            blobs,
          });
        }
        if (p === "/api/v1/source/commit-diffs") {
          diffCalls++;
          const commits = form.getAll("commit");
          expect(commits.length).toBeLessThanOrEqual(128);
          const take = commits.length > 2 ? 2 : commits.length;
          const next_index = take < commits.length ? take : null;
          return Response.json({
            ...browseHeaders("source_commit_diffs"),
            snapshot_token: "alg:2:00",
            source_ref_tip: "1".repeat(40),
            next_index,
            commits: commits.slice(0, take).map((c) => {
              if (c === "2".repeat(40)) {
                return {
                  commit: c,
                  first_parent: null, before_tree: null, after_tree: C, paths_only: true,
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
                return { commit: c, listed_only: true, too_many_paths: true, entries: [],
                  first_parent: null, before_tree: null, after_tree: null, paths_only: true };
              }
              return { commit: c, listed_only: false, too_many_paths: false, entries: [],
                first_parent: null, before_tree: null, after_tree: C, paths_only: false };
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

      const ids = ["1".repeat(40), "2".repeat(40), "3".repeat(40)];
      const diffs = await commitDiffs(forge, {
        ref: "refs/heads/main",
        commits: ids,
        history: new Map(ids.map(id => [id, { ...commit(id), tree: C }])),
        format: "sha1",
        expectedHead: "alg:2:00",
        expectedRefTip: "1".repeat(40),
      });
      expect(diffCalls).toBe(2);
      expect(diffs.length).toBe(3);
      expect(diffs[0]!.listedOnly).toBe(false);
      expect(diffs[1]!.listedOnly).toBe(true);
      expect(diffs[1]!.files![0]!.oldPath).toBe("big.txt");
      expect(diffs[1]!.files![0]!.notDrawn).toContain("bounded line or byte limit");
      expect(diffs[2]!.listedOnly).toBe(true);
      expect(diffs[2]!.files).toBeNull();
      const omitted = commitPage(repo(ids), commit(ids[2]!), diffs[2]!.files).html;
      expect(omitted).toContain("too many changed paths to list");
      expect(omitted).not.toMatch(/changed files?|filetoc/);
    } finally {
      server.stop(true);
    }
  });

  test("pullDiff identifies unavailable orphan/fork PR tips without retrying, while failing on other 503s", async () => {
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
      const selection = { ...pullScope, snapshot_token: "alg:2:00" };
      const absent = await pullDiff(forge, { ...pull([]).pull, number: 3 }, selection);
      expect(absent).toEqual({ omitted: "repository_unavailable" });
      expect(pr3Calls).toBe(1);
      expect(observed[0]).toEqual(["/api/v1/pulls/3/diff", 503, false]);
      await expect(pullDiff(forge, { ...pull([]).pull, number: 4 }, selection)).rejects.toThrow("503");
      expect(pr4Calls).toBe(1);
      expect(observed[1]).toEqual(["/api/v1/pulls/4/diff", 503, false]);
    } finally {
      server.stop(true);
    }
  });
});

describe("private visibility diagnostics without disclosure change (frankengit-t4u1)", () => {
  const REPO_ID = "abcdef0123456789abcdef0123456789";
  const OTHER_ID = "fedcba9876543210fedcba9876543210";
  const ROUTE = "/secret-org-canary/vault-canary.git";
  const OTHER_ROUTE = "/other-canary/mismatch.git";
  const ORIGIN = "http://127.0.0.1:18092";
  const BINDING: RepositoryBinding = { origin: ORIGIN, route: ROUTE, repositoryId: REPO_ID };
  const TOKEN_OLD = "fg_pat_CANARY_OLD_TOKEN_9911";
  const TOKEN_NEW = "fg_pat_CANARY_NEW_TOKEN_9922";
  const BODY_CANARY = "RAW_BODY_CANARY_SECRET_7733";
  const HEADER_CANARY = "HEADER_LOCATION_CANARY_8844";
  const USER_CANARY = "alice-canary@private.invalid";
  const ALL_CANARIES = [
    TOKEN_OLD,
    TOKEN_NEW,
    BODY_CANARY,
    HEADER_CANARY,
    USER_CANARY,
    REPO_ID,
    OTHER_ID,
    ROUTE,
    OTHER_ROUTE,
    "secret-org-canary",
    "vault-canary",
    "unknown_vis_canary",
    "unknown_acct_canary",
  ];

  const validPayload = (overrides: Record<string, unknown> = {}) => ({
    type: "repository_visibility",
    schema_version: 1,
    repository_id: REPO_ID,
    route: ROUTE,
    visibility: "public",
    version: 7,
    controlled: true,
    account_state: "active",
    deletion_date: null,
    ...overrides,
  });

  function assertRedactedAndBounded(text: string, label: string) {
    expect(text.length, `${label}: diagnostic must stay bounded`).toBeGreaterThan(20);
    expect(text.length, `${label}: diagnostic must stay bounded`).toBeLessThanOrEqual(512);
    expect(text.includes("\n") || text.includes("\r"), `${label}: single-line diagnostic`).toBe(false);
    for (const canary of ALL_CANARIES) {
      expect(text.includes(canary), `${label}: leaked canary ${canary}`).toBe(false);
    }
  }

  test("permits valid public active and read_only owners and strips extra fields", async () => {
    for (const account_state of ["active", "read_only"] as const) {
      const payload = validPayload({ account_state, extra_private_field: USER_CANARY });
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => Response.json(payload)) as unknown as typeof fetch,
      });
      expect(res.permitted).toBe(true);
      if (!res.permitted) throw new Error("expected permitted");
      expect(res.visibility).toEqual({
        type: "repository_visibility",
        schema_version: 1,
        repository_id: REPO_ID,
        route: ROUTE,
        visibility: "public",
        version: 7,
        controlled: true,
        account_state,
        deletion_date: null,
      });
      expect("extra_private_field" in res.visibility).toBe(false);
      const viaRead = await readPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => Response.json(payload)) as unknown as typeof fetch,
      });
      expect(viaRead).toEqual(res.visibility);
    }
  });

  test("classifies every refusal phase and class accurately with zero canary leakage", async () => {
    let fetchCount = 0;
    const forbiddenFetch = (async () => {
      fetchCount++;
      throw new Error("must not call fetch");
    }) as unknown as typeof fetch;

    // 1. Local binding and credential checks fail before any network call.
    const badBinding = await checkPublicRepositoryVisibility(
      { origin: "ftp://bad.invalid", route: ROUTE, repositoryId: REPO_ID },
      TOKEN_OLD,
      { fetch: forbiddenFetch },
    );
    expect(badBinding.permitted).toBe(false);
    if (badBinding.permitted) throw new Error("unreachable");
    expect(badBinding.diagnostic.phase).toBe("local_binding");
    expect(badBinding.diagnostic.reasonClass).toBe("invalid_binding");
    expect(badBinding.diagnostic.httpStatus).toBeUndefined();
    assertRedactedAndBounded(formatVisibilityRefusal(badBinding.diagnostic, "preflight"), "invalid_binding");

    for (const badToken of ["", "   ", `${TOKEN_OLD}\nX-Injected: 1`, `${TOKEN_OLD}\r\n`]) {
      const res = await checkPublicRepositoryVisibility(BINDING, badToken, { fetch: forbiddenFetch });
      expect(res.permitted).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase).toBe("local_binding");
      expect(res.diagnostic.reasonClass).toBe("missing_or_invalid_token");
      assertRedactedAndBounded(formatVisibilityRefusal(res.diagnostic, "preflight"), "bad_token");
    }
    expect(fetchCount).toBe(0);

    // 2. Policy denials (denied or unknown visibility/account states, uncontrolled, deletion scheduled).
    const policyCases: Array<[string, Record<string, unknown>, VisibilityRefusalClass]> = [
      ["private", { visibility: "private" }, "repository_not_public"],
      ["unknown_visibility", { visibility: "unknown_vis_canary" }, "repository_not_public"],
      ["uncontrolled", { controlled: false, visibility: "uncontrolled", account_state: null }, "repository_not_controlled"],
      ["closing", { account_state: "closing", deletion_date: 1_799_999_999 }, "owner_account_not_permitted"],
      ["deleted", { account_state: "deleted", deletion_date: 1_799_999_999 }, "owner_account_not_permitted"],
      ["null_account_state", { account_state: null }, "owner_account_not_permitted"],
      ["unknown_account_state", { account_state: "unknown_acct_canary" }, "owner_account_not_permitted"],
      ["deletion_scheduled", { account_state: "active", deletion_date: 1_799_999_999 }, "deletion_scheduled"],
    ];
    for (const [label, patch, expectedClass] of policyCases) {
      const body = { ...validPayload(patch), owner_email: USER_CANARY, note: BODY_CANARY };
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => Response.json(body)) as unknown as typeof fetch,
      });
      expect(res.permitted, label).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase, label).toBe("policy_denial");
      expect(res.diagnostic.reasonClass, label).toBe(expectedClass);
      assertRedactedAndBounded(formatVisibilityRefusal(res.diagnostic, "preflight"), label);
      assertRedactedAndBounded(JSON.stringify(res.diagnostic), `${label}-json`);
    }

    // 3. Binding mismatch (route or repository ID).
    for (const [label, patch] of [
      ["wrong_repo_id", { repository_id: OTHER_ID }],
      ["wrong_route", { route: OTHER_ROUTE }],
    ] as const) {
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => Response.json(validPayload(patch))) as unknown as typeof fetch,
      });
      expect(res.permitted, label).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase, label).toBe("binding_match");
      expect(res.diagnostic.reasonClass, label).toBe("route_or_repository_mismatch");
      assertRedactedAndBounded(formatVisibilityRefusal(res.diagnostic, "preflight"), label);
    }

    // 4. Schema version skew and malformed metadata.
    const v2 = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: (async () => Response.json(validPayload({ schema_version: 2 }))) as unknown as typeof fetch,
    });
    expect(v2.permitted).toBe(false);
    if (v2.permitted) throw new Error("unreachable");
    expect(v2.diagnostic.phase).toBe("schema_validation");
    expect(v2.diagnostic.reasonClass).toBe("unsupported_schema_version");
    assertRedactedAndBounded(formatVisibilityRefusal(v2.diagnostic, "preflight"), "schema_v2");

    const malformedBodies: unknown[] = [
      null,
      [],
      BODY_CANARY,
      { ...validPayload(), type: "public_repository_catalog" },
      (() => { const p: Record<string, unknown> = validPayload(); delete p.account_state; return p; })(),
      (() => { const p: Record<string, unknown> = validPayload(); delete p.deletion_date; return p; })(),
      validPayload({ version: -1 }),
      validPayload({ version: "1" }),
      validPayload({ controlled: "true" }),
      validPayload({ repository_id: "not-hex" }),
      validPayload({ route: "no-leading-slash" }),
      validPayload({ deletion_date: "2026-12-31" }),
    ];
    for (let i = 0; i < malformedBodies.length; i++) {
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => Response.json(malformedBodies[i])) as unknown as typeof fetch,
      });
      expect(res.permitted, `malformed#${i}`).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase, `malformed#${i}`).toBe("schema_validation");
      expect(res.diagnostic.reasonClass, `malformed#${i}`).toBe("malformed_metadata");
      assertRedactedAndBounded(formatVisibilityRefusal(res.diagnostic, "preflight"), `malformed#${i}`);
    }

    // 5. Response body bounds, missing body, invalid UTF-8 and invalid JSON (with body cancellation).
    let clCancelled = false;
    const clOversized = new Response(new ReadableStream({ cancel() { clCancelled = true; } }), {
      status: 200,
      headers: { "content-length": "8193", "x-secret": HEADER_CANARY },
    });
    const rCl = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: (async () => clOversized) as unknown as typeof fetch,
    });
    expect(rCl.permitted).toBe(false);
    if (rCl.permitted) throw new Error("unreachable");
    expect(rCl.diagnostic.phase).toBe("response_body");
    expect(rCl.diagnostic.reasonClass).toBe("response_too_large");
    expect(clCancelled).toBe(true);
    assertRedactedAndBounded(formatVisibilityRefusal(rCl.diagnostic, "preflight"), "cl_oversized");

    let streamCancelled = false;
    const streamOversized = new Response(
      new ReadableStream({
        pull(controller) {
          controller.enqueue(new Uint8Array(4097));
        },
        cancel() {
          streamCancelled = true;
        },
      }),
      { status: 200 },
    );
    const rStream = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: (async () => streamOversized) as unknown as typeof fetch,
    });
    expect(rStream.permitted).toBe(false);
    if (rStream.permitted) throw new Error("unreachable");
    expect(rStream.diagnostic.phase).toBe("response_body");
    expect(rStream.diagnostic.reasonClass).toBe("response_too_large");
    expect(streamCancelled).toBe(true);
    assertRedactedAndBounded(formatVisibilityRefusal(rStream.diagnostic, "preflight"), "stream_oversized");

    const rNullBody = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: (async () => ({ status: 200, type: "basic", headers: new Headers(), body: null } as unknown as Response)) as unknown as typeof fetch,
    });
    expect(rNullBody.permitted).toBe(false);
    if (rNullBody.permitted) throw new Error("unreachable");
    expect(rNullBody.diagnostic.phase).toBe("response_body");
    expect(rNullBody.diagnostic.reasonClass).toBe("response_body_missing");

    for (const [label, body] of [
      ["empty_200", new Response("", { status: 200 })],
      ["html_200", new Response(`<html>${BODY_CANARY}</html>`, { status: 200 })],
      ["bad_utf8", new Response(new Uint8Array([0xff, 0xfe, 0x80]), { status: 200 })],
    ] as const) {
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => body) as unknown as typeof fetch,
      });
      expect(res.permitted, label).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase, label).toBe("response_body");
      expect(res.diagnostic.reasonClass, label).toBe("response_invalid_utf8_or_json");
      assertRedactedAndBounded(formatVisibilityRefusal(res.diagnostic, "preflight"), label);
    }

    // 6. Non-200 statuses and redirects (all cancel body and never leak Location/body/headers).
    const statusCases: Array<[number, VisibilityRefusalClass, Record<string, string>?]> = [
      [302, "redirect_refused", { location: `https://attacker.invalid/${HEADER_CANARY}?t=${TOKEN_OLD}` }],
      [308, "redirect_refused", { location: `https://attacker.invalid/${HEADER_CANARY}` }],
      [401, "http_unauthorized", { "www-authenticate": `Bearer error="${HEADER_CANARY}"` }],
      [403, "http_forbidden", { "x-secret": HEADER_CANARY }],
      [404, "http_not_found", { "x-secret": HEADER_CANARY }],
      [429, "http_rate_limited", { "retry-after": "30" }],
      [500, "http_server_error", { "x-secret": HEADER_CANARY }],
      [503, "http_server_error", { "x-secret": HEADER_CANARY }],
      [418, "http_unexpected_status", { "x-secret": HEADER_CANARY }],
    ];
    for (const [status, expectedClass, extraHeaders] of statusCases) {
      let bodyCancelled = false;
      const resp = new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(BODY_CANARY));
          },
          cancel() {
            bodyCancelled = true;
          },
        }),
        { status, headers: extraHeaders },
      );
      const res = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
        fetch: (async () => resp) as unknown as typeof fetch,
      });
      expect(res.permitted, `status ${status}`).toBe(false);
      if (res.permitted) throw new Error("unreachable");
      expect(res.diagnostic.phase, `status ${status}`).toBe("http_status");
      expect(res.diagnostic.reasonClass, `status ${status}`).toBe(expectedClass);
      expect(res.diagnostic.httpStatus, `status ${status}`).toBe(status);
      expect(bodyCancelled, `status ${status} body cancelled`).toBe(true);
      const msg = formatVisibilityRefusal(res.diagnostic, "preflight");
      expect(msg).toContain(`status=${status}`);
      assertRedactedAndBounded(msg, `status-${status}`);
    }

    // 7. Deadline, cancellation, and transport errors.
    const preAborted = new AbortController();
    preAborted.abort(new Error(BODY_CANARY));
    const rPreAbort = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: forbiddenFetch,
      signal: preAborted.signal,
    });
    expect(rPreAbort.permitted).toBe(false);
    if (rPreAbort.permitted) throw new Error("unreachable");
    expect(rPreAbort.diagnostic.phase).toBe("transport");
    expect(rPreAbort.diagnostic.reasonClass).toBe("request_aborted");
    expect(fetchCount).toBe(0);
    assertRedactedAndBounded(formatVisibilityRefusal(rPreAbort.diagnostic, "preflight"), "pre_aborted");

    let inflightCancelled = false;
    const inflightAbort = new AbortController();
    const rInflightAbortPromise = checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      signal: inflightAbort.signal,
      timeoutMs: 5000,
      fetch: (async () =>
        new Response(
          new ReadableStream({
            cancel() {
              inflightCancelled = true;
            },
          }),
          { status: 200 },
        )) as unknown as typeof fetch,
    });
    await Bun.sleep(15);
    inflightAbort.abort(new Error(TOKEN_OLD));
    const rInflightAbort = await rInflightAbortPromise;
    expect(rInflightAbort.permitted).toBe(false);
    if (rInflightAbort.permitted) throw new Error("unreachable");
    expect(rInflightAbort.diagnostic.phase).toBe("transport");
    expect(rInflightAbort.diagnostic.reasonClass).toBe("request_aborted");
    expect(inflightCancelled).toBe(true);
    assertRedactedAndBounded(formatVisibilityRefusal(rInflightAbort.diagnostic, "preflight"), "inflight_abort");

    let timedOutCancelled = false;
    const t0 = Date.now();
    const rTimeout = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      timeoutMs: 25,
      fetch: (async () =>
        new Response(
          new ReadableStream({
            cancel() {
              timedOutCancelled = true;
            },
          }),
          { status: 200 },
        )) as unknown as typeof fetch,
    });
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(rTimeout.permitted).toBe(false);
    if (rTimeout.permitted) throw new Error("unreachable");
    expect(rTimeout.diagnostic.phase).toBe("transport");
    expect(rTimeout.diagnostic.reasonClass).toBe("request_timeout");
    expect(timedOutCancelled).toBe(true);
    assertRedactedAndBounded(formatVisibilityRefusal(rTimeout.diagnostic, "preflight"), "timeout");

    const rZeroTimeout = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      timeoutMs: 0,
      fetch: forbiddenFetch,
    });
    expect(rZeroTimeout.permitted).toBe(false);
    if (rZeroTimeout.permitted) throw new Error("unreachable");
    expect(rZeroTimeout.diagnostic.phase).toBe("transport");
    expect(rZeroTimeout.diagnostic.reasonClass).toBe("request_timeout");

    const rNet = await checkPublicRepositoryVisibility(BINDING, TOKEN_OLD, {
      fetch: (async () => {
        throw new Error(`connect ECONNREFUSED ${ORIGIN}${ROUTE} bearer=${TOKEN_OLD} ${BODY_CANARY}`);
      }) as unknown as typeof fetch,
    });
    expect(rNet.permitted).toBe(false);
    if (rNet.permitted) throw new Error("unreachable");
    expect(rNet.diagnostic.phase).toBe("transport");
    expect(rNet.diagnostic.reasonClass).toBe("network_error");
    assertRedactedAndBounded(formatVisibilityRefusal(rNet.diagnostic, "preflight"), "network_error");

    // 8. Credential rotation: old token fails 401 with zero token leak; rotated token succeeds.
    let activeToken = TOKEN_NEW;
    const rotatingFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      const auth = new Headers(init?.headers).get("authorization");
      if (auth !== `Bearer ${activeToken}`) {
        return new Response(`rejected token ${TOKEN_OLD} ${BODY_CANARY}`, { status: 401 });
      }
      return Response.json(validPayload());
    }) as unknown as typeof fetch;

    let caught: unknown;
    try {
      await requirePublicRepository(BINDING, TOKEN_OLD, { fetch: rotatingFetch, stage: "preflight" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(PublicRepositoryPermitError);
    const permitErr = caught as PublicRepositoryPermitError;
    expect(permitErr.stage).toBe("preflight");
    expect(permitErr.diagnostic.phase).toBe("http_status");
    expect(permitErr.diagnostic.reasonClass).toBe("http_unauthorized");
    expect(permitErr.diagnostic.httpStatus).toBe(401);
    assertRedactedAndBounded(permitErr.message, "rotation_old_token");
    assertRedactedAndBounded(JSON.stringify(permitErr), "rotation_old_token_json");

    const rotatedOk = await requirePublicRepository(BINDING, TOKEN_NEW, { fetch: rotatingFetch, stage: "preflight" });
    expect(rotatedOk.visibility).toBe("public");
  });

  test("sharded frames isolate staged changes, authenticate every route and omit retired keys", async () => {
    const root = mkdtempSync(join(tmpdir(), "fg-frame-"));
    const out = join(root, "pages");
    const target = { kind: "dir", dir: out } as const;
    const scope = repositoryScope("demo", REPO_ID);
    const oid = "a".repeat(64);
    const raw = { key: rawKey(scope, oid), value: bytes("original"), metadata: { b: 0 }, source: "raw" };
    const home = { key: await pageKey(scope, ""), value: Bun.gzipSync("<b>First home</b>"), metadata: { t: "Home", b: "code" } };
    const frame = {
      repository: BINDING, slug: "demo", owner: "o", name: "demo", description: "desc", branch: "main",
      tip: oid, generatedAt: "2026-12-14T00:00:00Z",
      counts: { commits: 1, branches: 1, tags: 0, files: 1, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0 },
    };
    const writeFrame = async (store: Store, pageIndex: unknown) => {
      await store.flush();
      await store.put({ key: chromeKey("demo"), value: bytes(JSON.stringify({ ...frame, pageIndex })) });
      await store.close();
    };
    const kv = dirKv(out);
    const read = async (path: string, mediaType?: string) => {
      const url = new URL("https://example.invalid/forge/demo/" + path);
      const response = await viewer(new Request(url), {
        PAGES: kv, FORGE_ORIGIN: ORIGIN, FORGE_TOKEN: TOKEN_OLD,
        FORGE_REPOSITORIES: { demo: { route: ROUTE, repositoryId: REPO_ID } },
      }, url);
      expect(response!.headers.get("cache-control")).toBe("no-store");
      if (mediaType) expect(response!.headers.get("content-type")).toBe(mediaType);
      return { status: response!.status, body: await response!.text(), location: response!.headers.get("location") };
    };
    const rawUrl = "raw/" + oid + "/a.txt";
    const denied = { status: 404, body: "Not found\n", location: null };
    const origFetch = globalThis.fetch;
    let probes = 0;
    let denyAt = 0;
    globalThis.fetch = (async () => Response.json(validPayload({ visibility: ++probes === denyAt ? "private" : "public" }))) as unknown as typeof fetch;
    try {
      const legacy = new Store(root, target, 1);
      await legacy.put({ ...raw, value: bytes("legacy") });
      await legacy.put({ ...home, key: await pageKey(scope, "tags"), value: Bun.gzipSync("Legacy tags") });
      await legacy.put({ ...home, key: await pageKey(scope, "tags/2"), value: Bun.gzipSync("Unselected tags") });
      await legacy.put({ ...home, key: await pageKey(scope, "blob-hex/ff"), value: Bun.gzipSync("unindexed bytes") });
      const retired = await pageKey(scope, "blob/" + "nested/".repeat(80) + "gone");
      expect(retired).toContain(":#");
      await legacy.put({ ...home, key: retired });
      await legacy.put({ ...home, key: await pageKey(repositoryScope("other", REPO_ID), "blob/gone") });
      await writeFrame(legacy, undefined);
      expect((await read(rawUrl)).body).toBe("legacy");
      expect((await read("tags/")).body).toContain("Legacy tags");
      expect((await read("tags/?page=2")).status).toBe(404);
      expect((await read("blob-hex/main/ff")).status).toBe(404);

      const populate = async (store: Store, reverse: boolean) => {
        store.beginPages(scope);
        await store.put({ ...home, key: await pageKey(scope, "tags/2"), value: Bun.gzipSync("Second tag page") });
        if (!store.current(raw.key, raw.source)) await store.put(raw);
        await store.put(raw); // Two paths to the same blob must resolve identically.
        await store.put(reverse ? { ...home, metadata: { b: "code", t: "Home" } } : home);
        await store.put({ key: filesKey(scope), value: Bun.gzipSync('["a.txt"]') });
        await store.put({ key: idsKey(scope, "aa"), value: bytes(JSON.stringify([oid])) });
        await store.put({ ...home, key: await pageKey(scope, "commit/" + oid), value: Bun.gzipSync("<b>Selected commit</b>") });
        await store.put({ ...home, key: await pageKey(scope, "blob-hex/ff"), value: Bun.gzipSync("<b>Byte filename</b>") });
        await store.put({ ...home, key: await pageKey(scope, "tree-hex/80"), value: Bun.gzipSync("<b>Byte directory</b>") });
        await store.put({ ...home, key: await pageKey(scope, "blob/ff"), value: Bun.gzipSync("<b>Literal hex digits</b>") });
        for (let i = 1; i <= 150; i++) {
          await store.put({ ...home, key: await pageKey(scope, "issues/" + (reverse ? 151 - i : i)) });
        }
        // Only the legacy tags page and the long file name are absent.
        expect(store.unselectedPageCount()).toBe(2);
        return store.sealPages();
      };
      const first = new Store(root, target, 1);
      const index = await populate(first, false);
      if (!("shards" in index)) throw new Error("Expected a sharded directory");
      expect(Object.keys(index.shards).length).toBeGreaterThan(1);
      await first.flush();
      expect((await read(rawUrl)).body).toBe("legacy");
      await writeFrame(first, index);
      const initialHome = await read("");
      expect(initialHome.body).toContain("First home");
      const source = initialHome.body.match(/data-source="([a-f0-9]{64})"/)?.[1];
      expect(source).toBeDefined();
      expect((await read("tags/?page=2&fg_source=" + source)).body).toContain("Second tag page");
      denyAt = probes + 2;
      expect(await read("tags/?page=2&fg_source=" + source)).toEqual(denied);
      expect((await read("blob-hex/main/ff?fg_source=" + source)).body).toContain("Byte filename");
      expect((await read("blob/main/ff?fg_source=" + source)).body).toContain("Literal hex digits");
      expect((await read("blob-hex/main/ff?fg_source=" + "0".repeat(64))).status).toBe(409);
      expect(initialHome.body).not.toContain(index.shards[hash(home.key).slice(0, 2)]!);
      expect((await read("issues/150")).body).toContain("First home");
      expect((await read("blob-hex/main/ff")).body).toContain("Byte filename");
      expect((await read("tree-hex/main/80")).location).toBe("https://example.invalid/forge/demo/tree-hex/main/80/");
      expect((await read("tree-hex/main/80/")).body).toContain("Byte directory");
      expect((await read("blob/main/ff")).body).toContain("Literal hex digits");
      for (const invalid of ["blob-hex/main/FF", "blob-hex/main/f", "blob-hex/main/ff/", "blob-hex/main/ff/x",
        "blob-hex/other/ff", "blob/main/%00ff", "tree-hex/main/80//", "blob-hex/main/" + "ff".repeat(4097)]) {
        expect((await read(invalid)).status).toBe(404);
      }
      denyAt = probes + 2;
      expect(await read("blob-hex/main/ff")).toEqual(denied);
      expect((await read("_files.json")).body).toBe('["a.txt"]');
      expect((await read("commit/aaaa")).location).toBe("https://example.invalid/forge/demo/commit/" + oid);
      expect((await read("commit/aaaa?fg_source=" + source)).location).toBe("https://example.invalid/forge/demo/commit/" + oid + "?fg_source=" + source);
      for (const path of ["tree-hex/main/80/", "blob-hex/main/ff", "blob/main/ff"]) {
        const stale = await read(path + "?fg_source=" + "0".repeat(64));
        expect(stale.status).toBe(409);
        expect(stale.body).toContain(`href="/forge/demo/${path}">View latest `);
      }
      for (const width of [39, 40, 41, 63]) {
        const abbreviated = await read("commit/" + oid.slice(0, width));
        expect(abbreviated.status, String(width)).toBe(302);
        expect(abbreviated.location).toBe("https://example.invalid/forge/demo/commit/" + oid);
      }
      const exact = await read("commit/" + oid);
      expect(exact.status).toBe(200);
      expect(exact.body).toContain("Selected commit");
      expect(exact.location).toBeNull();
      for (const suffix of ["constructor", "__proto__"]) {
        expect((await read(`raw/${oid}/test.${suffix}`, "text/plain; charset=utf-8")).body).toBe("original");
      }
      expect((await read(`raw/${oid}/photo.PNG`, "image/png")).body).toBe("original");
      const original = await read(rawUrl);
      expect(original.body).toBe("original");
      denyAt = probes + 2;
      expect(await read(rawUrl)).toEqual(denied);
      expect(await read(rawUrl)).toEqual(original);

      const same = new Store(root, target, 1);
      expect(await populate(same, true)).toEqual(index);
      await writeFrame(same, index);
      expect(same.skipped).toBe(1);
      expect(same.written).toEqual([]);

      // A missing or altered shard, value or metadata cannot fall through to the legacy copy.
      const id = hash(raw.key);
      const shard = index.shards[id.slice(0, 2)]!;
      const shardFile = join(out, hash(`i:${scope}:${shard}`));
      const valid = readFileSync(shardFile, "utf8");
      const file = join(out, hash(`v:${scope}:${id}:${JSON.parse(valid)[id]}`));
      writeFileSync(shardFile, valid + " ");
      expect(await read(rawUrl)).toEqual(denied);
      writeFileSync(shardFile, valid);
      writeFileSync(file, "modified");
      expect(await read(rawUrl)).toEqual(denied);
      writeFileSync(file, raw.value);
      const sidecar = JSON.parse(readFileSync(file + ".json", "utf8"));
      writeFileSync(file + ".json", JSON.stringify({ ...sidecar, metadata: { b: 1 } }));
      expect(await read(rawUrl)).toEqual(denied);
      rmSync(file);
      expect(await read(rawUrl)).toEqual(denied);
      writeFileSync(file, raw.value);
      rmSync(shardFile);
      expect(await read(rawUrl)).toEqual(denied);
      const repair = new Store(root, target, 1);
      expect(await populate(repair, false)).toEqual(index);
      await writeFrame(repair, index);
      expect(repair.written.sort()).toEqual([`i:${scope}:${id.slice(0, 2)}`, raw.key]);
      expect(await read(rawUrl)).toEqual(original);
      const conflicting = new Store(root, target, 1);
      conflicting.beginPages(scope);
      expect(conflicting.current(raw.key, raw.source)).toBe(true);
      await expect(conflicting.put({ ...raw, value: bytes("different") })).rejects.toThrow("Conflicting values");

      const stage = async (store: Store) => {
        store.beginPages(scope);
        await store.put({ ...home, value: Bun.gzipSync("<b>Replacement</b>") });
        // Add the 150 issues, three paths, one commit and second tag page.
        expect(store.unselectedPageCount()).toBe(157);
        return store.sealPages();
      };
      const interrupted = new Store(root, target, 1, async stage => {
        if (stage === "post_batch_commit") throw new Error("permit lost");
      });
      await stage(interrupted);
      await expect(interrupted.flush()).rejects.toThrow("permit lost");
      expect((await read("")).body).toContain("First home");
      expect(await read(rawUrl)).toEqual(original);
      const blockedFrame = join(out, hash(chromeKey("demo")) + ".next");
      mkdirSync(blockedFrame);
      const blocked = new Store(root, target, 1);
      await expect(writeFrame(blocked, await stage(blocked))).rejects.toThrow(/directory|EISDIR/i);
      expect((await read("")).body).toContain("First home");
      expect(await read(rawUrl)).toEqual(original);
      rmSync(blockedFrame, { recursive: true });
      const retry = new Store(root, target, 1);
      await writeFrame(retry, await stage(retry));
      expect((await read("")).body).toContain("Replacement");
      for (const path of [rawUrl, "commit/aaaa", "_files.json", "issues/150", "blob-hex/main/ff", "tree-hex/main/80/"]) {
        const result = await read(path);
        expect(result.status).toBe(404);
        expect(result.body).toContain("<h1 class=\"h2\">Not found</h1>");
      }
      for (const bad of [null, { version: 2, entries: {} }, { version: 1, shards: {}, entries: {} }, { version: 1, entries: { [id]: "x" } }]) {
        await writeFrame(new Store(root, target, 1), bad);
        expect(await read(rawUrl)).toEqual(denied);
      }
    } finally {
      globalThis.fetch = origFetch;
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("anonymous HTTP observations stay byte-identical across missing, private, and all denied classes (no HTTP diagnostics)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-t4u1-anon-"));
    const scope = repositoryScope("demo", REPO_ID);
    const homeKey = await pageKey(scope, "");
    const writeLocal = (key: string, value: Uint8Array, metadata: Record<string, unknown> | null) => {
      const name = createHash("sha256").update(key).digest("hex");
      writeFileSync(join(dir, name), value);
      writeFileSync(join(dir, `${name}.json`), JSON.stringify({ key, metadata }));
    };
    writeLocal(
      chromeKey("demo"),
      new TextEncoder().encode(
        JSON.stringify({
          repository: BINDING,
          slug: "demo",
          owner: "o",
          name: "demo",
          description: "desc",
          branch: "main",
          tip: "a".repeat(40),
          generatedAt: "2026-12-14T00:00:00Z",
          counts: { commits: 1, branches: 1, tags: 0, files: 1, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0 },
        }),
      ),
      null,
    );
    writeLocal(homeKey, Bun.gzipSync("<h1>Permitted Public Page</h1>"), { t: "Code", b: "code" });

    let mode: "public" | "private" | "closing" | "404" | "401" | "503" | "v2" | "mismatch" = "public";
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.pathname === `${ROUTE}/api/v1/visibility`) {
        if (mode === "404") return new Response(`legacy missing ${BODY_CANARY}`, { status: 404 });
        if (mode === "401") return new Response(`bad token ${TOKEN_OLD}`, { status: 401 });
        if (mode === "503") return new Response(`down ${BODY_CANARY}`, { status: 503 });
        if (mode === "v2") return Response.json(validPayload({ schema_version: 2 }));
        if (mode === "mismatch") return Response.json(validPayload({ repository_id: OTHER_ID }));
        if (mode === "closing") return Response.json(validPayload({ account_state: "closing", deletion_date: 1_799_999_999 }));
        return Response.json(validPayload({ visibility: mode === "public" ? "public" : "private" }));
      }
      return new Response("upstream repository bytes", { status: 200 });
    }) as unknown as typeof fetch;

    try {
      const env = {
        ASSETS: { async fetch() { return new Response("static", { status: 200 }); } },
        PAGES: dirKv(dir),
        FORGE_ORIGIN: ORIGIN,
        FORGE_TOKEN: TOKEN_OLD,
        FORGE_REPOSITORIES: { demo: { route: ROUTE, repositoryId: REPO_ID } },
      };
      const snapshot = async (resp: Response) => ({
        status: resp.status,
        headers: [...resp.headers],
        body: await resp.text(),
      });

      // Permitted public twin serves 200 on both generated page and proxy route.
      const pubPage = await worker.fetch(new Request("https://frankengit.com/forge/demo/"), env);
      expect(pubPage.status).toBe(200);
      expect(await pubPage.text()).toContain("Permitted Public Page");
      const pubGit = await worker.fetch(new Request("https://frankengit.com/forge/demo.git/api/v1/source/tree"), env);
      expect(pubGit.status).toBe(200);

      // Baseline absent/unconfigured slug observations.
      const absentPage = await snapshot(await worker.fetch(new Request("https://frankengit.com/forge/absent/"), env));
      const absentGit = await snapshot(await worker.fetch(new Request("https://frankengit.com/forge/absent.git/api/v1/source/tree"), env));
      expect(absentPage.status).toBe(404);
      expect(absentPage.body).toBe("Not found\n");
      expect(absentGit.status).toBe(401);
      expect(absentGit.body).toBe("Repository unavailable.\n");

      // Every non-public / broken / skewed mode MUST be byte-identical to absent, with zero diagnostic leakage.
      for (const m of ["private", "closing", "404", "401", "503", "v2", "mismatch"] as const) {
        mode = m;
        const pageObs = await snapshot(await worker.fetch(new Request("https://frankengit.com/forge/demo/"), env));
        const gitObs = await snapshot(await worker.fetch(new Request("https://frankengit.com/forge/demo.git/api/v1/source/tree"), env));
        const statusObs = await (await worker.fetch(new Request("https://frankengit.com/forge/_status?repository=demo"), env)).json() as Record<string, unknown>;
        expect(pageObs, `page ${m}`).toEqual(absentPage);
        expect(gitObs, `git ${m}`).toEqual(absentGit);
        expect(statusObs.up, `status ${m}`).toBe(false);
        expect("diagnostic" in statusObs || "phase" in statusObs || "reasonClass" in statusObs || "remedy" in statusObs).toBe(false);
        const serialized = JSON.stringify({ pageObs, gitObs, statusObs });
        for (const forbidden of ["phase=", "class=", "remedy:", "stage=", "policy_denial", "http_not_found", "http_unauthorized", ...ALL_CANARIES]) {
          expect(serialized.includes(forbidden), `HTTP response leaked ${forbidden} in mode=${m}`).toBe(false);
        }
      }
    } finally {
      globalThis.fetch = origFetch;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("publicPageStore and actual generator enforce fresh permits across revocation between writes, cleanup, and fresh-permit retry", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-t4u1-store-"));
    const scope = repositoryScope("demo", REPO_ID);
    const homeKey = await pageKey(scope, "");
    const secondKey = await pageKey(scope, "branches");

    let activeToken = TOKEN_OLD;
    let visState: "public" | "private" | "closing" | "404" = "public";
    let revokeOnProbe: number | null = null;
    let probeCount = 0;

    const mockFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      probeCount++;
      if (revokeOnProbe === probeCount) visState = "private";
      const auth = new Headers(init?.headers).get("authorization");
      if (auth !== `Bearer ${activeToken}`) return new Response(`bad ${TOKEN_OLD}`, { status: 401 });
      if (visState === "404") return new Response("missing", { status: 404 });
      if (visState === "closing") return Response.json(validPayload({ account_state: "closing", deletion_date: 1_799_999_999 }));
      return Response.json(validPayload({ visibility: visState }));
    }) as unknown as typeof fetch;

    const origFetch = globalThis.fetch;
    globalThis.fetch = mockFetch;
    try {
      // A. Initial refusal creates neither stateDir nor outputDir.
      const refusedState = join(dir, "refused-state");
      const refusedOut = join(dir, "refused-out");
      visState = "private";
      let initialErr: unknown;
      try {
        await publicPageStore(BINDING, () => activeToken, refusedState, { kind: "dir", dir: refusedOut }, 5, { fetch: mockFetch });
      } catch (err) {
        initialErr = err;
      }
      expect(initialErr).toBeInstanceOf(PublicRepositoryPermitError);
      expect((initialErr as PublicRepositoryPermitError).stage).toBe("preflight");
      expect((initialErr as PublicRepositoryPermitError).diagnostic.reasonClass).toBe("repository_not_public");
      assertRedactedAndBounded((initialErr as PublicRepositoryPermitError).message, "store_preflight");
      expect(existsSync(refusedState)).toBe(false);
      expect(existsSync(refusedOut)).toBe(false);

      // B. Permitted repo publishes first batch + chrome, then gets revoked before second batch.
      visState = "public";
      const stateDir = join(dir, "state");
      const outDir = join(dir, "out");
      let currentClientToken = TOKEN_OLD;
      const store = await publicPageStore(BINDING, () => currentClientToken, stateDir, { kind: "dir", dir: outDir }, 5, { fetch: mockFetch });
      await store.put({ key: homeKey, value: Bun.gzipSync("<h1>First Batch</h1>"), metadata: { t: "Code", b: "code" } });
      await store.put({
        key: chromeKey("demo"),
        value: new TextEncoder().encode(
          JSON.stringify({
            repository: BINDING,
            slug: "demo",
            owner: "o",
            name: "demo",
            description: "desc",
            branch: "main",
            tip: "a".repeat(40),
            generatedAt: "2026-12-14T00:00:00Z",
            counts: { commits: 1, branches: 1, tags: 0, files: 1, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0 },
          }),
        ),
      });
      await store.flush();
      const filesAfterFirst = readdirSync(outDir).sort();
      const manifestAfterFirst = readFileSync(join(stateDir, "manifest-local.json"), "utf8");
      expect(readdirSync(stateDir).some((name) => name.endsWith(".next"))).toBe(false);

      // Live viewer serves the first batch while public.
      const viewerEnv = {
        PAGES: dirKv(outDir),
        FORGE_ORIGIN: ORIGIN,
        FORGE_TOKEN: TOKEN_OLD,
        FORGE_REPOSITORIES: { demo: { route: ROUTE, repositoryId: REPO_ID } },
      };
      const servedPublic = await viewer(new Request("https://frankengit.com/forge/demo/"), viewerEnv, new URL("https://frankengit.com/forge/demo/"));
      expect(servedPublic?.status).toBe(200);
      expect(await servedPublic!.text()).toContain("First Batch");

      // Revoke before second batch write -> refused at stage=batch_write, NO new files, NO manifest update, NO stale page served!
      visState = "private";
      await store.put({ key: secondKey, value: Bun.gzipSync("<h1>Second Batch Blocked</h1>"), metadata: { t: "Branches", b: "code" } });
      let secondErr: unknown;
      try {
        await store.flush();
      } catch (err) {
        secondErr = err;
      }
      expect(secondErr).toBeInstanceOf(PublicRepositoryPermitError);
      expect((secondErr as PublicRepositoryPermitError).stage).toBe("batch_write");
      expect((secondErr as PublicRepositoryPermitError).diagnostic.phase).toBe("policy_denial");
      expect((secondErr as PublicRepositoryPermitError).diagnostic.reasonClass).toBe("repository_not_public");
      assertRedactedAndBounded((secondErr as PublicRepositoryPermitError).message, "store_second_batch");
      expect(readdirSync(outDir).sort()).toEqual(filesAfterFirst);
      expect(readFileSync(join(stateDir, "manifest-local.json"), "utf8")).toBe(manifestAfterFirst);
      expect(readdirSync(stateDir).some((name) => name.endsWith(".next"))).toBe(false);
      expect(store.written).not.toContain(secondKey);

      const servedAfterRevoke = await viewer(new Request("https://frankengit.com/forge/demo/"), viewerEnv, new URL("https://frankengit.com/forge/demo/"));
      expect(servedAfterRevoke?.status).toBe(404);
      expect(await servedAfterRevoke!.text()).toBe("Not found\n");

      // Rotate server credential while restoring visibility -> old client token STILL refused (401)!
      visState = "public";
      activeToken = TOKEN_NEW;
      let rotErr: unknown;
      try {
        await store.flush();
      } catch (err) {
        rotErr = err;
      }
      expect(rotErr).toBeInstanceOf(PublicRepositoryPermitError);
      expect((rotErr as PublicRepositoryPermitError).stage).toBe("batch_write");
      expect((rotErr as PublicRepositoryPermitError).diagnostic.reasonClass).toBe("http_unauthorized");
      expect((rotErr as PublicRepositoryPermitError).diagnostic.httpStatus).toBe(401);
      assertRedactedAndBounded((rotErr as PublicRepositoryPermitError).message, "store_rotation_refusal");
      expect(readdirSync(outDir).sort()).toEqual(filesAfterFirst);

      // Revoke during batch (after write, before post_batch_commit) -> manifest does NOT advance!
      currentClientToken = TOKEN_NEW;
      viewerEnv.FORGE_TOKEN = TOKEN_NEW;
      revokeOnProbe = probeCount + 2; // probe +1 is batch_write (public), probe +2 is post_batch_commit (private!)
      let postErr: unknown;
      try {
        await store.flush();
      } catch (err) {
        postErr = err;
      }
      revokeOnProbe = null;
      expect(postErr).toBeInstanceOf(PublicRepositoryPermitError);
      expect((postErr as PublicRepositoryPermitError).stage).toBe("post_batch_commit");
      expect((postErr as PublicRepositoryPermitError).diagnostic.reasonClass).toBe("repository_not_public");
      expect(readFileSync(join(stateDir, "manifest-local.json"), "utf8")).toBe(manifestAfterFirst);
      expect(store.written).not.toContain(secondKey);
      const servedAfterPostRevoke = await viewer(new Request("https://frankengit.com/forge/demo/"), viewerEnv, new URL("https://frankengit.com/forge/demo/"));
      expect(servedAfterPostRevoke?.status).toBe(404);

      // Restore public visibility with fresh rotated permit -> pending secondKey commits cleanly and serves 200!
      visState = "public";
      await store.close();
      expect(store.written).toContain(secondKey);
      expect(readdirSync(stateDir).some((name) => name.endsWith(".next"))).toBe(false);
      const servedRecovered = await viewer(new Request("https://frankengit.com/forge/demo/branches/"), viewerEnv, new URL("https://frankengit.com/forge/demo/branches/"));
      expect(servedRecovered?.status).toBe(200);
      expect(await servedRecovered!.text()).toContain("Second Batch Blocked");
    } finally {
      globalThis.fetch = origFetch;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("generate.ts subprocess emits bounded redacted diagnostics across preflight, final_frame revocation, and fresh-permit recovery", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-t4u1-gen-"));
    const pkt = (line: string) => `${(line.length + 4).toString(16).padStart(4, "0")}${line}`;
    const snap = "alg:1:" + "0".repeat(64);
    const blobOid = fixtureOid("blob", bytes("# Hello\n"));
    const tree = fixtureOid("tree", Buffer.concat([bytes("100644 README.md\0"), Buffer.from(blobOid, "hex")]));
    const commitRaw = `tree ${tree}\nauthor Ada <ada@example.test> 1700000000 +0000\ncommitter Ada <ada@example.test> 1700000000 +0000\n\nInitial\n`;
    const tipOid = fixtureOid("commit", bytes(commitRaw));

    let visMode: "public" | "private" | "404" | "503" | "v2" = "public";
    let expectedToken = TOKEN_OLD;
    let revokeAtProbe: number | null = null;
    let visProbes = 0;
    let dataReads = 0;

    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const u = new URL(req.url);
        const p = u.pathname.slice(ROUTE.length);
        if (p === "/api/v1/visibility") {
          visProbes++;
          if (revokeAtProbe === visProbes) visMode = "private";
          if (req.headers.get("authorization") !== `Bearer ${expectedToken}`) {
            return new Response(`unauthorized ${TOKEN_OLD} ${BODY_CANARY}`, { status: 401, headers: { "x-secret": HEADER_CANARY } });
          }
          if (visMode === "404") return new Response(`legacy 404 ${BODY_CANARY}`, { status: 404 });
          if (visMode === "503") return new Response(`unavailable ${BODY_CANARY}`, { status: 503 });
          if (visMode === "v2") return Response.json(validPayload({ schema_version: 2, owner_email: USER_CANARY }));
          return Response.json(validPayload({ visibility: visMode, owner_email: USER_CANARY }));
        }
        dataReads++;
        if (req.headers.has("authorization")) return new Response("credential leaked on data read", { status: 500 });
        if (visMode !== "public") return new Response("unauthorized", { status: 401 });
        const { branch, page } = refReplies(snap, tipOid, REPO_ID);
        if (p === "/api/v1/default-branch") return Response.json(branch);
        if (p === "/api/v1/source/refs") return Response.json(page);
        if (p === "/info/refs" && u.searchParams.get("service") === "git-upload-pack") {
          return new Response(
            pkt("# service=git-upload-pack\n") + "0000" + pkt(`${tipOid} HEAD\0symref=HEAD:refs/heads/main\n`) + pkt(`${tipOid} refs/heads/main\n`) + "0000",
            { status: 200, headers: { "content-type": "application/x-git-upload-pack-advertisement" } },
          );
        }
        if (p === "/api/v1/issues") return Response.json({ ...issueScope, type: "issue_page", repository_id: REPO_ID,
          snapshot_token: snap, after: 0, limit: 100, next_after: null, issues: [] });
        if (p === "/api/v1/milestones") return Response.json({ ...issueScope, type: "milestone_page", repository_id: REPO_ID,
          snapshot_token: snap, scope: "repository_milestones", after: 0, limit: 100, next_after: null, milestones: [] });
        if (p === "/api/v1/pulls") return Response.json({ ...pullList, repository_id: REPO_ID, snapshot_token: snap, after: 0, limit: 100, next_after: null, pull_requests: [] });
        const form = new URLSearchParams(await req.text());
        if (p === "/api/v1/source/whole-tree") {
          return Response.json({
            ...browseHeaders("source_whole_tree"), repository_id: REPO_ID, commit: tipOid, root_tree: tree,
            snapshot_token: snap,
            source_ref_tip: tipOid,
            entries: [{ path_hex: strToHex("README.md"), mode: "100644", kind: "file", object_id: blobOid, size: 8 }],
            next_after_path_hex: null,
          });
        }
        if (p === "/api/v1/source/commit-range") {
          return Response.json({
            ...browseHeaders("source_commit_range"), repository_id: REPO_ID,
            start_commit: tipOid, stop_commit: null, next_commit: null,
            snapshot_token: snap,
            source_ref_tip: tipOid,
            commits: [{ object_id: tipOid, tree_id: tree, parents: [], body_hex: strToHex(commitRaw) }],
            next_cursor: null,
            root_reached: true,
            stop_reached: false,
          });
        }
        if (p === "/api/v1/source/last-changes") {
          return Response.json({
            ...lastHeaders(tipOid, REPO_ID),
            snapshot_token: snap,
            source_ref_tip: tipOid,
            entries: [{ path_hex: strToHex("README.md"), commit_id: tipOid }],
            next_after_path_hex: null,
            next_commit: null,
            next_cursor: null,
            root_reached: true,
            commits_scanned: 1,
            tree_entries_visited: 1,
          });
        }
        if (p === "/api/v1/source/blobs") {
          return Response.json({
            ...browseHeaders("source_blobs"), repository_id: REPO_ID,
            snapshot_token: snap,
            source_ref_tip: tipOid,
            next_index: null,
            commit: tipOid,
            total_bytes: 8,
            blobs: form.getAll("path_hex").map((path_hex) => ({
              path_hex,
              status: "ok",
              object_id: blobOid,
              mode: "100644",
              size: 8,
              content_base64: Buffer.from("# Hello\n").toString("base64"),
            })),
          });
        }
        if (p === "/api/v1/source/commit-diffs") {
          return Response.json({
            ...browseHeaders("source_commit_diffs"), repository_id: REPO_ID,
            snapshot_token: snap,
            source_ref_tip: tipOid,
            next_index: null,
            commits: form.getAll("commit").map((c) => ({ commit: c, listed_only: false, too_many_paths: false,
              first_parent: null, before_tree: null, after_tree: tree, paths_only: false, entries: [] })),
          });
        }
        return new Response("unexpected " + p, { status: 500 });
      },
    });

    try {
      const genScript = resolve(import.meta.dir, "./generate.ts");
      const webRoot = resolve(import.meta.dir, "../..");
      const tokenFile = join(dir, "token");
      const runGen = async (cfgPath: string, outDir: string) => {
        const p = Bun.spawn(["bun", genScript, "--config", cfgPath, "--local", outDir], {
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
      const writeCfg = (name: string, stateDir: string, tokPath = tokenFile) => {
        const cfgPath = join(dir, `${name}.json`);
        writeFileSync(
          cfgPath,
          JSON.stringify({
            slug: "demo",
            owner: "o",
            name: "demo",
            description: "demo",
            forge: `http://127.0.0.1:${server.port}${ROUTE}`,
            repositoryId: REPO_ID,
            tokenFile: tokPath,
            state: stateDir,
            namespaceId: "unused-local",
          }),
        );
        return cfgPath;
      };

      // 1. Preflight refusals: missing tokenFile, private, legacy 404, rotated 401, 503, schema v2.
      const preflightCases: Array<{
        name: string;
        setup: () => string;
        expectedPhase: string;
        expectedClass: string;
        expectedStatus?: number;
      }> = [
        {
          name: "missing-token-file",
          setup: () => writeCfg("missing-tok", join(dir, "state-missing-tok"), join(dir, "no-such-token")),
          expectedPhase: "local_binding",
          expectedClass: "missing_or_invalid_token",
        },
        {
          name: "private-stop",
          setup: () => {
            writeFileSync(tokenFile, `${TOKEN_OLD}\n`);
            visMode = "private";
            return writeCfg("private", join(dir, "state-priv"));
          },
          expectedPhase: "policy_denial",
          expectedClass: "repository_not_public",
        },
        {
          name: "legacy-404",
          setup: () => {
            writeFileSync(tokenFile, `${TOKEN_OLD}\n`);
            visMode = "404";
            return writeCfg("404", join(dir, "state-404"));
          },
          expectedPhase: "http_status",
          expectedClass: "http_not_found",
          expectedStatus: 404,
        },
        {
          name: "rotated-401",
          setup: () => {
            writeFileSync(tokenFile, `${TOKEN_OLD}\n`);
            visMode = "public";
            expectedToken = TOKEN_NEW;
            return writeCfg("401", join(dir, "state-401"));
          },
          expectedPhase: "http_status",
          expectedClass: "http_unauthorized",
          expectedStatus: 401,
        },
        {
          name: "server-503",
          setup: () => {
            writeFileSync(tokenFile, `${TOKEN_NEW}\n`);
            visMode = "503";
            return writeCfg("503", join(dir, "state-503"));
          },
          expectedPhase: "http_status",
          expectedClass: "http_server_error",
          expectedStatus: 503,
        },
        {
          name: "schema-v2",
          setup: () => {
            writeFileSync(tokenFile, `${TOKEN_NEW}\n`);
            visMode = "v2";
            return writeCfg("v2", join(dir, "state-v2"));
          },
          expectedPhase: "schema_validation",
          expectedClass: "unsupported_schema_version",
        },
      ];

      for (const tc of preflightCases) {
        const readsBefore = dataReads;
        const cfgPath = tc.setup();
        const outDir = join(dir, `out-${tc.name}`);
        const stateDir = JSON.parse(readFileSync(cfgPath, "utf8")).state as string;
        const res = await runGen(cfgPath, outDir);
        expect(res.exitCode, tc.name).toBe(1);
        expect(res.stdout, tc.name).toBe("");
        const line = res.stderr.trim();
        expect(line, tc.name).toContain(`[stage=preflight phase=${tc.expectedPhase} class=${tc.expectedClass}${tc.expectedStatus ? ` status=${tc.expectedStatus}` : ""}]`);
        expect(line, tc.name).toContain("remedy:");
        assertRedactedAndBounded(line, tc.name);
        expect(existsSync(outDir), `${tc.name} no output dir`).toBe(false);
        expect(existsSync(stateDir), `${tc.name} no state dir`).toBe(false);
        expect(dataReads, `${tc.name} zero source reads`).toBe(readsBefore);
      }

      // 2. Revocation between content flush (probes 1..3) and final_frame (probe 4):
      //    refuses at stage=final_frame, never writes chrome, never serves stale page!
      writeFileSync(tokenFile, `${TOKEN_NEW}\n`);
      expectedToken = TOKEN_NEW;
      visMode = "public";
      visProbes = 0;
      revokeAtProbe = 4;
      const midState = join(dir, "state-mid");
      const midOut = join(dir, "out-mid");
      const midCfg = writeCfg("mid", midState);
      const midRes = await runGen(midCfg, midOut);
      revokeAtProbe = null;
      expect(midRes.exitCode).toBe(1);
      const midLine = midRes.stderr.trim();
      expect(midLine).toContain("[stage=final_frame phase=policy_denial class=repository_not_public]");
      expect(midLine).toContain("remedy:");
      assertRedactedAndBounded(midLine, "final_frame_revoke");
      const chromeFile = join(midOut, createHash("sha256").update(chromeKey("demo")).digest("hex"));
      expect(existsSync(chromeFile)).toBe(false);
      expect(readdirSync(midState).some((f) => f.endsWith(".next"))).toBe(false);

      // Even with content files on disk, live viewer refuses identically to absent!
      const liveViewerEnv = {
        PAGES: dirKv(midOut),
        FORGE_ORIGIN: `http://127.0.0.1:${server.port}`,
        FORGE_TOKEN: TOKEN_NEW,
        FORGE_REPOSITORIES: { demo: { route: ROUTE, repositoryId: REPO_ID } },
      };
      const midServed = await viewer(new Request("https://frankengit.com/forge/demo/"), liveViewerEnv, new URL("https://frankengit.com/forge/demo/"));
      expect(midServed?.status).toBe(404);
      expect(await midServed!.text()).toBe("Not found\n");

      // 3. Retry succeeds ONLY after restoring public visibility with a fresh permit.
      visMode = "public";
      const okRes = await runGen(midCfg, midOut);
      expect(okRes.exitCode).toBe(0);
      expect(existsSync(chromeFile)).toBe(true);
      expect(readdirSync(midState).some((f) => f.endsWith(".next"))).toBe(false);
      const recovered = await viewer(new Request("https://frankengit.com/forge/demo/"), liveViewerEnv, new URL("https://frankengit.com/forge/demo/"));
      expect(recovered?.status).toBe(200);
      expect(await recovered!.text()).toContain("Hello");
    } finally {
      server.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("independent recovery probe, version skew, and observability fault isolation (frankengit-ztev)", () => {
  const ROUTE_DEMO = "/acme/demo.git";
  const ROUTE_OTHER = "/acme/other.git";
  const REPO_DEMO = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const REPO_OTHER = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  const TOKEN_A = "11".repeat(32);
  const TOKEN_B = "22".repeat(32);

  test("rejects stale content hash with fresh timestamp, correct hash on wrong route, and empty 200 body", async () => {
    const counters = createRecoveryCounters();
    const freshDate = new Date().toUTCString();
    const validHtml = '<!doctype html><html lang="en"><a href="/forge/demo/">demo</a><p>rev:commit-new-991</p></html>';
    const staleHtml = '<!doctype html><html lang="en"><a href="/forge/demo/">demo</a><p>rev:commit-old-001</p></html>';
    const otherRouteHtml = '<!doctype html><html lang="en"><a href="/forge/other/">other</a><p>rev:commit-new-991</p></html>';
    const validSha = hash(validHtml);

    // 1. Stale content hash with a brand-new Date header MUST fail with stale_content_hash.
    const staleObs = await probePublishedPage(
      "https://frankengit.com/forge/demo/",
      {
        expectedPath: "/forge/demo/",
        expectedRouteMarker: 'href="/forge/demo/"',
        expectedBodySha256: validSha,
        expectedContentToken: "rev:commit-new-991",
      },
      {
        counters,
        fetch: (async () =>
          new Response(staleHtml, {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", date: freshDate, "cache-control": "no-store" },
          })) as unknown as typeof fetch,
      },
    );
    expect(staleObs.ok).toBe(false);
    expect(staleObs.reason).toBe("stale_content_hash");
    expect(staleObs.status).toBe(200);
    expect(staleObs.ageMs).not.toBeNull();
    expect(staleObs.ageMs!).toBeLessThan(5000);

    // 2a. Correct hash served on the wrong URL path MUST fail with route_mismatch.
    const wrongUrlObs = await probePublishedPage(
      "https://frankengit.com/forge/other/",
      {
        expectedPath: "/forge/demo/",
        expectedRouteMarker: 'href="/forge/demo/"',
        expectedBodySha256: validSha,
      },
      {
        counters,
        fetch: (async () =>
          new Response(validHtml, {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", date: freshDate, "cache-control": "no-store" },
          })) as unknown as typeof fetch,
      },
    );
    expect(wrongUrlObs.ok).toBe(false);
    expect(wrongUrlObs.reason).toBe("route_mismatch");

    // 2b. Crossed-route HTML (wrong route marker) served on the requested path MUST fail with route_mismatch.
    const crossedMarkerObs = await probePublishedPage(
      "https://frankengit.com/forge/demo/",
      {
        expectedPath: "/forge/demo/",
        expectedRouteMarker: 'href="/forge/demo/"',
        expectedContentToken: "rev:commit-new-991",
      },
      {
        counters,
        fetch: (async () =>
          new Response(otherRouteHtml, {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", date: freshDate, "cache-control": "no-store" },
          })) as unknown as typeof fetch,
      },
    );
    expect(crossedMarkerObs.ok).toBe(false);
    expect(crossedMarkerObs.reason).toBe("route_mismatch");

    // 3. Empty body with HTTP 200 MUST fail with empty_body.
    const emptyObs = await probePublishedPage(
      "https://frankengit.com/forge/demo/",
      {
        expectedPath: "/forge/demo/",
        expectedRouteMarker: 'href="/forge/demo/"',
      },
      {
        counters,
        fetch: (async () =>
          new Response("", {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", date: freshDate, "cache-control": "no-store" },
          })) as unknown as typeof fetch,
      },
    );
    expect(emptyObs.ok).toBe(false);
    expect(emptyObs.reason).toBe("empty_body");
    expect(emptyObs.bodyBytes).toBe(0);

    // 4. Matching paired control succeeds.
    const okObs = await probePublishedPage(
      "https://frankengit.com/forge/demo/",
      {
        expectedPath: "/forge/demo/",
        expectedRouteMarker: 'href="/forge/demo/"',
        expectedBodySha256: validSha,
        expectedContentToken: "rev:commit-new-991",
      },
      {
        counters,
        fetch: (async () =>
          new Response(validHtml, {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", date: freshDate, "cache-control": "no-store" },
          })) as unknown as typeof fetch,
      },
    );
    expect(okObs.ok).toBe(true);
    expect(okObs.reason).toBe("ok");
    expect(okObs.bodySha256).toBe(validSha);
    expect(counters.probeAttempts).toBe(5);
    expect(counters.okCount).toBe(1);
    expect(counters.refusals).toBe(4);
    expect(counters.byReason.stale_content_hash).toBe(1);
    expect(counters.byReason.route_mismatch).toBe(2);
    expect(counters.byReason.empty_body).toBe(1);
  });

  test("refuses repeated unsafe redirects before contact and preserves public behavior when observability fails", async () => {
    const counters = createRecoveryCounters();
    let targetHits = 0;
    const redirectTarget = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        targetHits++;
        return new Response("SHOULD NEVER BE CONTACTED", { status: 200 });
      },
    });
    const redirectOrigin = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const path = new URL(req.url).pathname;
        if (path === "/forge/ok/") {
          return new Response('<a href="/forge/ok/">ok</a><p>fresh-rev-77</p>', {
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
          });
        }
        const status = path.includes("301") ? 301 : path.includes("302") ? 302 : path.includes("307") ? 307 : 308;
        return new Response(null, {
          status,
          headers: { location: `http://127.0.0.1:${redirectTarget.port}/steal` },
        });
      },
    });
    try {
      for (const code of [301, 302, 307, 308]) {
        const obs = await probePublishedPage(
          `http://127.0.0.1:${redirectOrigin.port}/forge/redir-${code}/`,
          { expectedPath: `/forge/redir-${code}/` },
          { counters },
        );
        expect(obs.ok, `redirect ${code}`).toBe(false);
        expect(obs.reason, `redirect ${code}`).toBe("unsafe_redirect");
        expect(obs.status, `redirect ${code}`).toBe(code);
      }
      expect(targetHits).toBe(0);
      expect(counters.redirectRefusals).toBe(4);

      // Observability callback throwing MUST NOT alter the public probe result.
      const obsWithBrokenHook = await probePublishedPage(
        `http://127.0.0.1:${redirectOrigin.port}/forge/ok/`,
        {
          expectedPath: "/forge/ok/",
          expectedRouteMarker: 'href="/forge/ok/"',
          expectedContentToken: "fresh-rev-77",
        },
        {
          counters,
          onObservation() {
            throw new Error("simulated metrics sink outage");
          },
        },
      );
      expect(obsWithBrokenHook.ok).toBe(true);
      expect(obsWithBrokenHook.reason).toBe("ok");
      expect(obsWithBrokenHook.status).toBe(200);
      expect(counters.observabilityFailures).toBe(1);
    } finally {
      redirectOrigin.stop(true);
      redirectTarget.stop(true);
    }
  });

  test("version skew (legacy 404/405 server) refuses fallback on both empty cache and previously cached KV, and crossed-route/rotation recovers cleanly through real worker fetches", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fgit-ztev-unit-"));
    const cachedKvDir = join(dir, "kv-cached");
    const emptyKvDir = join(dir, "kv-empty");
    mkdirSync(cachedKvDir, { recursive: true });
    mkdirSync(emptyKvDir, { recursive: true });

    let mode: "public" | "private" | "legacy-404" | "legacy-405" | "crossed-route" | "wrong-repo" = "public";
    let activeToken = TOKEN_A;
    let visibilityProbes = 0;

    const origin = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === `${ROUTE_DEMO}/api/v1/visibility`) {
          visibilityProbes++;
          if (mode === "legacy-404") return new Response("not found\n", { status: 404 });
          if (mode === "legacy-405") return new Response("method not allowed\n", { status: 405 });
          if (req.headers.get("authorization") !== `Bearer ${activeToken}`) {
            return new Response("unauthorized\n", { status: 401 });
          }
          if (mode === "crossed-route") {
            return Response.json({
              type: "repository_visibility",
              schema_version: 1,
              repository_id: REPO_DEMO,
              route: ROUTE_OTHER,
              controlled: true,
              visibility: "public",
              version: 2,
              account_state: "active",
              deletion_date: null,
            });
          }
          if (mode === "wrong-repo") {
            return Response.json({
              type: "repository_visibility",
              schema_version: 1,
              repository_id: REPO_OTHER,
              route: ROUTE_DEMO,
              controlled: true,
              visibility: "public",
              version: 2,
              account_state: "active",
              deletion_date: null,
            });
          }
          return Response.json({
            type: "repository_visibility",
            schema_version: 1,
            repository_id: REPO_DEMO,
            route: ROUTE_DEMO,
            controlled: true,
            visibility: mode === "public" ? "public" : "private",
            version: 2,
            account_state: "active",
            deletion_date: null,
          });
        }
        return new Response("not found\n", { status: 404 });
      },
    });

    try {
      // Seed a real published KV snapshot in cachedKvDir using publicPageStore.
      const binding: RepositoryBinding = {
        origin: `http://127.0.0.1:${origin.port}`,
        route: ROUTE_DEMO,
        repositoryId: REPO_DEMO,
      };
      const store = await publicPageStore(binding, () => activeToken, join(dir, "state"), { kind: "dir", dir: cachedKvDir }, 8);
      const scope = repositoryScope("demo", REPO_DEMO);
      store.beginPages(scope);
      const pageKeyName = await pageKey(scope, "");
      await store.put({
        key: pageKeyName,
        value: Bun.gzipSync(bytes('<section class="overview"><p>CACHED_REV_ALPHA</p></section>')),
        metadata: pageMetadata("demo", "code", "Demo"),
      });
      const pageIndex = await store.sealPages();
      await store.flush();
      await store.put({
        key: chromeKey("demo"),
        value: bytes(
          JSON.stringify({
            repository: binding,
            pageIndex,
            slug: "demo",
            owner: "acme",
            name: "demo",
            description: "Demo",
            branch: "main",
            tip: "1".repeat(40),
            counts: { commits: 1, branches: 1, tags: 0, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0, files: 1 },
            generatedAt: new Date().toISOString(),
          }),
        ),
      });
      await store.close();

      const makeWorkerEnv = (kvDir: string, token: string) => ({
        ASSETS: { fetch: async () => new Response("static-404\n", { status: 404 }) },
        PAGES: dirKv(kvDir),
        FORGE_ORIGIN: `http://127.0.0.1:${origin.port}`,
        FORGE_TOKEN: token,
        FORGE_REPOSITORIES: { demo: { route: ROUTE_DEMO, repositoryId: REPO_DEMO } },
      });

      const fetchEdge = async (kvDir: string, slug: string, token = activeToken) => {
        const res = await worker.fetch(new Request(`https://frankengit.com/forge/${slug}/`), makeWorkerEnv(kvDir, token));
        const body = await res.text();
        return {
          status: res.status,
          body,
          bodySha256: hash(body),
          cacheControl: res.headers.get("cache-control") ?? "",
        };
      };

      // Baseline: public repository serves from cachedKvDir.
      const pubBaseline = await fetchEdge(cachedKvDir, "demo");
      expect(pubBaseline.status).toBe(200);
      expect(pubBaseline.body).toContain("CACHED_REV_ALPHA");

      // Missing repository baseline.
      const missingCached = await fetchEdge(cachedKvDir, "absent");
      const missingEmpty = await fetchEdge(emptyKvDir, "absent");
      expect(missingCached.status).toBe(404);
      expect(missingEmpty.status).toBe(404);

      // Every version-skew, privacy, crossed-route, wrong-repo, and revoked-token state MUST
      // refuse identically to missing on BOTH previously-cached KV and empty KV (zero fallback!).
      const denialMatrix: Array<{ label: string; setup: () => string }> = [
        { label: "legacy-404", setup: () => { mode = "legacy-404"; return activeToken; } },
        { label: "legacy-405", setup: () => { mode = "legacy-405"; return activeToken; } },
        { label: "private", setup: () => { mode = "private"; return activeToken; } },
        { label: "crossed-route", setup: () => { mode = "crossed-route"; return activeToken; } },
        { label: "wrong-repo", setup: () => { mode = "wrong-repo"; return activeToken; } },
        { label: "revoked-token", setup: () => { mode = "public"; activeToken = TOKEN_B; return TOKEN_A; } },
      ];

      for (const tc of denialMatrix) {
        const presentedToken = tc.setup();
        const cachedResp = await fetchEdge(cachedKvDir, "demo", presentedToken);
        const emptyResp = await fetchEdge(emptyKvDir, "demo", presentedToken);
        expect(cachedResp.body, `${tc.label} cached leak`).not.toContain("CACHED_REV_ALPHA");
        expect(emptyResp.body, `${tc.label} empty leak`).not.toContain("CACHED_REV_ALPHA");
        const parity = verifyIndistinguishableRefusal(
          {
            missingCached,
            missingEmpty,
            cached: cachedResp,
            empty: emptyResp,
          },
          404,
        );
        expect(parity, `${tc.label} refusal parity`).toEqual({ ok: true });
      }

      // After credential rotation to TOKEN_B and restoring valid public mode, service recovers cleanly.
      mode = "public";
      activeToken = TOKEN_B;
      const recovered = await fetchEdge(cachedKvDir, "demo", TOKEN_B);
      expect(recovered.status).toBe(200);
      expect(recovered.body).toContain("CACHED_REV_ALPHA");
      expect(recovered.bodySha256).toBe(pubBaseline.bodySha256);
      expect(visibilityProbes).toBeGreaterThanOrEqual(14);
    } finally {
      origin.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Worker frame-layout handshake and post-publish readback (frankengit-site-worker-older-than-pages-07dbk)", () => {
  const REPO_ID = "77".repeat(16);
  const TOKEN = "fg_pat_" + "66".repeat(32);

  test("/forge/_status reports supported frameLayouts and checkWorkerFrameLayout refuses incompatible or legacy Workers", async () => {
    const statusRes = await worker.fetch(
      new Request("https://frankengit.com/forge/_status?repository=absent"),
      {
        ASSETS: { fetch: async () => new Response("asset", { status: 200 }) },
        PAGES: undefined,
      } as never,
    );
    expect(statusRes.status).toBe(200);
    const body = await statusRes.json() as { frameLayouts?: unknown };
    expect(body.frameLayouts).toEqual([...SUPPORTED_FRAME_LAYOUTS]);

    // Permitted twin: real Worker /forge/_status satisfies GENERATOR_FRAME_LAYOUT.
    const layouts = await checkWorkerFrameLayout("https://frankengit.com", GENERATOR_FRAME_LAYOUT, {
      fetch: (async (input: string | URL | Request) =>
        worker.fetch(new Request(input), {
          ASSETS: { fetch: async () => new Response("asset", { status: 200 }) },
        } as never)) as unknown as typeof fetch,
    });
    expect(layouts).toContain(FRAME_LAYOUT_INDEXED_V1);

    // Refused twins: Dec-9 Worker omitting frameLayouts, legacy-only Worker, 503, and malformed JSON.
    const refusedBodies: Array<() => Response> = [
      () => Response.json({ up: true, ms: 5, checked: "2026-12-22T00:00:00Z" }),
      () => Response.json({ up: true, ms: 5, frameLayouts: [FRAME_LAYOUT_LEGACY] }),
      () => new Response("unavailable", { status: 503 }),
      () => new Response("not-json", { status: 200, headers: { "content-type": "application/json" } }),
    ];
    for (const makeResp of refusedBodies) {
      let caught: unknown;
      try {
        await checkWorkerFrameLayout("https://frankengit.com", GENERATOR_FRAME_LAYOUT, {
          fetch: (async () => makeResp()) as unknown as typeof fetch,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(PublicationCompatibilityError);
    }
  });

  test("verifyPublishedPageReadback passes on a real indexed-v1 page and fails on missing, stale, or mismatched pages", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-07dbk-readback-"));
    const kvDir = join(dir, "kv");
    const stateDir = join(dir, "state");
    mkdirSync(kvDir, { recursive: true });
    const tip = "a".repeat(40);
    const generatedAt = "2026-12-23T19:30:00.000Z";
    const scope = repositoryScope("demo", REPO_ID);

    const origin = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === `/${REPO_ID}.git/api/v1/visibility`) {
          return Response.json({
            type: "repository_visibility",
            schema_version: 1,
            repository_id: REPO_ID,
            route: `/${REPO_ID}.git`,
            controlled: true,
            visibility: "public",
            version: 2,
            account_state: "active",
            deletion_date: null,
          });
        }
        return new Response("not found", { status: 404 });
      },
    });

    try {
      const store = new Store(stateDir, { kind: "dir", dir: kvDir }, 9);
      store.beginPages(scope);
      const commitHtml = `<article><h1>Commit ${tip}</h1><p>Verified commit content</p></article>`;
      await store.put({
        key: await pageKey(scope, `commit/${tip}`),
        value: Bun.gzipSync(commitHtml, { level: 9 }),
        metadata: pageMetadata(`Commit ${tip.slice(0, 10)}`, "commits"),
      });
      const pageIndex = await store.sealPages();
      await store.flush();
      const chrome = {
        repository: { origin: origin.url.origin, route: `/${REPO_ID}.git`, repositoryId: REPO_ID },
        pageIndex,
        slug: "demo",
        owner: "org",
        name: "demo",
        description: "demo repo",
        branch: "main",
        tip,
        objectFormat: "sha1" as const,
        counts: { commits: 1, branches: 1, tags: 0, issuesOpen: 0, issuesClosed: 0, pullsOpen: 0, pullsClosed: 0, files: 1 },
        generatedAt,
      };
      await store.put({ key: chromeKey("demo"), value: bytes(JSON.stringify(chrome)) });
      await store.close();

      const env = {
        FORGE_REPOSITORIES: JSON.stringify({
          demo: { origin: origin.url.origin, route: `/${REPO_ID}.git`, repositoryId: REPO_ID, token: TOKEN },
        }),
        PAGES: dirKv(kvDir),
        ASSETS: { fetch: async () => new Response("asset", { status: 200 }) },
      } as never;

      const target = await publishedPageReadbackTarget("demo", chrome, scope);
      expect(target.path).toBe(`/forge/demo/commit/${tip}`);

      // Permitted twin: real Worker serves the newly published indexed-v1 commit page.
      await verifyPublishedPageReadback("https://frankengit.com", target, {
        fetch: (async (input: string | URL | Request) => worker.fetch(new Request(input), env)) as unknown as typeof fetch,
        attempts: 1,
        retryDelayMs: 0,
      });

      // Refused twins: 404 (legacy p: Worker), 409 (source changed), and 200 stale HTML from an older timestamp.
      for (const badResponse of [
        () => new Response("Not found", { status: 404, headers: { "content-type": "text/html" } }),
        () => new Response("Repository changed", { status: 409, headers: { "content-type": "text/html" } }),
        () => new Response(`<html><body>Old Dec 14 page ${tip} fg_source=${target.source}</body></html>`, {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        }),
      ]) {
        let caught: unknown;
        try {
          await verifyPublishedPageReadback("https://frankengit.com", target, {
            fetch: (async () => badResponse()) as unknown as typeof fetch,
            attempts: 1,
            retryDelayMs: 0,
          });
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(PublicationReadbackError);
      }
    } finally {
      origin.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("generate.ts --public-origin refuses legacy Workers before writing any keys and fails on missing readback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fg-07dbk-gen-"));
    const tokenFile = join(dir, "token");
    writeFileSync(tokenFile, TOKEN, { mode: 0o600 });
    const stateDir = join(dir, "state");
    const outDir = join(dir, "out");
    const cfgPath = join(dir, "repo.json");

    // Legacy Worker server returning Dec-9-style /forge/_status without frameLayouts.
    let forgeContacts = 0;
    const fakeForge = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        forgeContacts++;
        return new Response("should not be reached", { status: 500 });
      },
    });
    const legacyWorker = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        if (new URL(req.url).pathname === "/forge/_status") {
          return Response.json({ up: true, ms: 3, checked: "2026-12-23T00:00:00Z" });
        }
        return new Response("Not found", { status: 404 });
      },
    });

    try {
      writeFileSync(
        cfgPath,
        JSON.stringify({
          slug: "demo",
          owner: "org",
          name: "demo",
          description: "demo",
          forge: `${fakeForge.url.origin}/${REPO_ID}.git`,
          tokenFile,
          state: stateDir,
          namespaceId: "ns-demo",
        }),
      );
      const genScript = resolve(import.meta.dir, "generate.ts");
      const proc = Bun.spawn(
        ["bun", genScript, "--config", cfgPath, "--local", outDir, "--public-origin", legacyWorker.url.origin],
        { cwd: resolve(import.meta.dir, "../.."), stdout: "pipe", stderr: "pipe" },
      );
      const [exitCode, stderr] = await Promise.all([
        proc.exited,
        new Response(proc.stderr).text(),
      ]);
      expect(exitCode).toBe(1);
      expect(stderr).toContain("Refusing to publish layout indexed-v1");
      expect(stderr).toContain("frameLayouts");
      expect(existsSync(stateDir)).toBe(false);
      expect(existsSync(outDir)).toBe(false);
      expect(forgeContacts).toBe(0);
    } finally {
      legacyWorker.stop(true);
      fakeForge.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
