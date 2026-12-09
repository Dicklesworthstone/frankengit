// Reads what one `fg serve-http` forge publishes, for the page generator: its advertised refs
// (the Git ref advertisement a clone starts with) and its issues and pull requests (the GET
// routes, which carry no request quota). Every read uses a read-only credential, and every
// page of a listing is pinned to the snapshot token of its first page, so one generation never
// mixes two forge heads.
import { createHash } from "node:crypto";

export interface Forge {
  /** http://127.0.0.1:8092/<repository id>.git */
  url: string;
  token: string;
}

const UA = "frankengit-forge-pages (+https://github.com/Dicklesworthstone/frankengit)";

async function get(forge: Forge, path: string, accept = "application/json"): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch(forge.url + path, {
      headers: { authorization: `Bearer ${forge.token}`, accept, "user-agent": UA },
      signal: AbortSignal.timeout(180_000),
    });
    // A quota refusal names its window; a read that is briefly unavailable says so too.
    if ((r.status === 429 || r.status === 503) && attempt < 6) {
      const wait = Number(r.headers.get("retry-after") ?? "") || (r.status === 429 ? 60 : 10);
      await r.arrayBuffer();
      await Bun.sleep(wait * 1000);
      continue;
    }
    return r;
  }
}

async function json<T>(forge: Forge, path: string): Promise<T> {
  const r = await get(forge, path);
  const body = await r.text();
  if (!r.ok && r.status !== 404) throw new Error(`forge ${path.split("?")[0]}: ${r.status} ${body.slice(0, 300)}`);
  return JSON.parse(body) as T;
}

export interface Advertisement {
  refs: Map<string, string>;
  /** The branch HEAD names, from the symref capability. */
  head?: string;
}

/** The refs the forge advertises to a reader, from its protocol v0 ref advertisement. */
export async function advertisedRefs(forge: Forge): Promise<Advertisement> {
  const r = await get(forge, "/info/refs?service=git-upload-pack", "application/x-git-upload-pack-advertisement");
  const bytes = new Uint8Array(await r.arrayBuffer());
  const type = r.headers.get("content-type") ?? "";
  if (!r.ok || !type.startsWith("application/x-git-upload-pack-advertisement")) {
    throw new Error(`forge ref advertisement: ${r.status} ${new TextDecoder().decode(bytes.slice(0, 200))}`);
  }
  const refs = new Map<string, string>();
  let head: string | undefined;
  let at = 0;
  const text = new TextDecoder();
  while (at + 4 <= bytes.length) {
    const n = parseInt(text.decode(bytes.subarray(at, at + 4)), 16);
    if (!Number.isFinite(n)) throw new Error("malformed pkt-line in the ref advertisement");
    if (n === 0) {
      at += 4;
      continue;
    }
    let line = text.decode(bytes.subarray(at + 4, at + n));
    at += n;
    if (line.startsWith("#")) continue;
    line = line.replace(/\n$/, "");
    const nul = line.indexOf("\0");
    if (nul >= 0) {
      const symref = line.slice(nul + 1).match(/(?:^| )symref=HEAD:(\S+)/);
      if (symref) head = symref[1];
      line = line.slice(0, nul);
    }
    const [oid, name] = line.split(" ");
    if (!oid || !name || name.endsWith("^{}") || name === "capabilities^{}") continue;
    if (/^0+$/.test(oid)) continue;
    refs.set(name, oid);
  }
  return { refs, head };
}

export interface IssueRecord {
  number: number;
  version: number;
  title: string;
  body: string;
  labels: string[];
  state: "open" | "closed";
  opened_by: string;
  comments: number;
  assignees: string[];
  locked: boolean;
  milestone: string | null;
}

export interface IssueEvent {
  version: number;
  actor: string;
  action: { name: string; title?: string; body?: string; labels?: string[]; assignees?: string[]; [k: string]: unknown };
}

export interface IssueHistory {
  issue: IssueRecord;
  events: IssueEvent[];
}

/** Every issue at one forge snapshot, ascending by number, with its full event history. */
export async function issues(forge: Forge): Promise<{ snapshot: string | null; issues: IssueHistory[] }> {
  const all: IssueRecord[] = [];
  let snapshot: string | null = null;
  let after = 0;
  for (;;) {
    const page: { snapshot_token: string; next_after: number | null; issues: IssueRecord[] } = await json(
      forge,
      `/api/v1/issues?limit=100${after ? `&after=${after}&expected_head=${encodeURIComponent(snapshot!)}` : ""}`,
    );
    snapshot ??= page.snapshot_token;
    all.push(...page.issues);
    if (page.next_after === null || page.next_after === undefined) break;
    after = page.next_after;
  }
  const out: IssueHistory[] = [];
  for (const issue of all) {
    const events: IssueEvent[] = [];
    let afterVersion = 0;
    for (;;) {
      const h = await json<{ found: boolean; next_after_version: number | null; events: IssueEvent[]; issue: IssueRecord }>(
        forge,
        `/api/v1/issues/${issue.number}?limit=100&after_version=${afterVersion}&expected_head=${encodeURIComponent(snapshot!)}`,
      );
      if (!h.found) break;
      events.push(...h.events);
      if (h.next_after_version === null || h.next_after_version === undefined) break;
      afterVersion = h.next_after_version;
    }
    out.push({ issue, events });
  }
  return { snapshot, issues: out };
}

export interface PullRecord {
  number: number;
  version: number;
  state: "open" | "closed" | "merged";
  data: {
    source_ref: string | null;
    target_ref: string | null;
    source_tip: string;
    target_tip: string;
    title: string;
    body: string;
  } | null;
  opened_by: string | null;
  merge: null | { source_tip: string; target_tip_before: string; base_tip: string; merge_commit: string; target_ref: string | null };
  labels: string[];
}

export interface PullComment {
  version: number;
  actor: string;
  body: string;
}

export interface PullHistory {
  pull: PullRecord;
  comments: PullComment[];
}

/** Every pull request at one forge snapshot, with its comments. */
export async function pulls(forge: Forge): Promise<{ snapshot: string | null; pulls: PullHistory[] }> {
  const all: PullRecord[] = [];
  let snapshot: string | null = null;
  let after = 0;
  for (;;) {
    const page: { snapshot_token: string; next_after: number | null; pull_requests: PullRecord[] } = await json(
      forge,
      `/api/v1/pulls?limit=100${after ? `&after=${after}&expected_head=${encodeURIComponent(snapshot!)}` : ""}`,
    );
    snapshot ??= page.snapshot_token;
    all.push(...page.pull_requests);
    if (page.next_after === null || page.next_after === undefined) break;
    after = page.next_after;
  }
  const out: PullHistory[] = [];
  for (const pull of all) {
    const comments: PullComment[] = [];
    let afterVersion = 0;
    for (;;) {
      const c = await json<{ found: boolean; next_after: number | null; comments: PullComment[] }>(
        forge,
        `/api/v1/pulls/${pull.number}/comments?limit=100${afterVersion ? `&after=${afterVersion}` : ""}&expected_head=${encodeURIComponent(snapshot!)}`,
      );
      if (!c.found) break;
      comments.push(...c.comments);
      if (c.next_after === null || c.next_after === undefined) break;
      afterVersion = c.next_after;
    }
    out.push({ pull, comments });
  }
  return { snapshot, pulls: out };
}

/**
 * The attribution an imported GitHub record carries in its body: a provenance block written by
 * the migration (scripts/lib/github-issue-source.mjs). It is historical attribution text, not
 * forge authority; pages show it as "imported from GitHub", never as a forge identity.
 */
export interface Imported {
  url: string;
  login?: string;
  createdAt?: string;
  closedAt?: string;
  stateReason?: string;
  body: string;
}

/** A GitHub issue, pull request or comment URL: the only imported text that becomes a link. */
export const githubLink = (s: unknown): s is string =>
  typeof s === "string" && /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/(?:issues|pull)\/\d+(?:#[A-Za-z0-9_-]+)?$/.test(s);

export function imported(body: string): Imported | undefined {
  const m = body.match(/^Imported GitHub snapshot: (\S+)\n[^\n]*\n\n(~{3,})json\n([\s\S]*?)\n\2[ \t]*(?:\n|$)\n?([\s\S]*)$/);
  if (!m || !githubLink(m[1])) return undefined;
  let meta: Record<string, any> = {};
  try {
    meta = JSON.parse(m[3]!);
  } catch {
    return undefined;
  }
  return {
    url: m[1]!,
    login: typeof meta.source_author?.login === "string" ? meta.source_author.login : undefined,
    createdAt: typeof meta.created_at === "string" ? meta.created_at : undefined,
    closedAt: typeof meta.closed_at === "string" ? meta.closed_at : undefined,
    stateReason: typeof meta.state_reason === "string" ? meta.state_reason : undefined,
    body: m[4] ?? "",
  };
}

/**
 * What the GitHub pull request import records about each pull request, as comments on it
 * (scripts/lib/github-pull-import-plan.mjs): the pull request itself, then its discussion
 * comments, reviews and inline review comments. Each GitHub record is its JSON cut into parts of
 * at most 32 KiB, one comment per part, under a header with the part number and the SHA-256 of
 * the whole JSON. Like the issue block this is historical attribution text: a GitHub review is
 * never a forge approval, and no record says anything about forge accounts.
 */
export type ObservationKind = "pull-metadata" | "discussion-comment" | "review" | "inline-review-comment";
const KINDS: ReadonlySet<string> = new Set<ObservationKind>(["pull-metadata", "discussion-comment", "review", "inline-review-comment"]);

export interface Observation {
  kind: ObservationKind;
  record: Record<string, unknown>;
}

const OBSERVATION = /^Imported GitHub ([a-z-]+)\. Historical attribution only; not native approval, authority or audit history\.\n([^\n]*)\n\n/;

interface Part {
  kind: ObservationKind;
  id: string;
  sha256: string;
  part: number;
  parts: number;
  payload: string;
}

function observationPart(body: string): Part | undefined {
  const m = OBSERVATION.exec(body);
  if (!m || !KINDS.has(m[1]!)) return undefined;
  let h: Record<string, unknown>;
  try {
    h = JSON.parse(m[2]!);
  } catch {
    return undefined;
  }
  if (h === null || typeof h !== "object") return undefined;
  const { schema, kind, encoding, part, parts, sha256, source_id } = h;
  if (schema !== "frankengit-imported-github-observation-v1" || kind !== m[1] || encoding !== "utf8-json-fragment") return undefined;
  if (typeof part !== "number" || typeof parts !== "number" || !Number.isSafeInteger(part) || !Number.isSafeInteger(parts) || part < 1 || part > parts) return undefined;
  if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) return undefined;
  return { kind: kind as ObservationKind, id: String(source_id), sha256, part, parts, payload: body.slice(m[0].length) };
}

/**
 * The import's records among one pull request's comments, by comment position: a record at the
 * position of its first part, `null` at each later part, `undefined` at every other comment.
 * Only comments by the importing principal count, and only a whole record whose JSON matches its
 * SHA-256; a lone, partial or altered part stays an ordinary comment.
 */
export function observations(comments: readonly { actor: string; body: string }[], importer: string | undefined): (Observation | null | undefined)[] {
  const out: (Observation | null | undefined)[] = comments.map(() => undefined);
  if (!importer) return out;
  const partAt = (i: number) => (comments[i]!.actor === importer ? observationPart(comments[i]!.body) : undefined);
  for (let i = 0; i < comments.length; i++) {
    const first = partAt(i);
    if (!first || first.part !== 1 || first.parts > comments.length - i) continue;
    const payloads = [first.payload];
    for (let k = 2; k <= first.parts; k++) {
      const p = partAt(i + k - 1);
      if (!p || p.part !== k || p.parts !== first.parts || p.kind !== first.kind || p.id !== first.id || p.sha256 !== first.sha256) break;
      payloads.push(p.payload);
    }
    if (payloads.length !== first.parts) continue;
    const json = payloads.join("");
    if (createHash("sha256").update(json, "utf8").digest("hex") !== first.sha256) continue;
    let record: unknown;
    try {
      record = JSON.parse(json);
    } catch {
      continue;
    }
    if (record === null || typeof record !== "object" || Array.isArray(record)) continue;
    out[i] = { kind: first.kind, record: record as Record<string, unknown> };
    for (let k = 1; k < first.parts; k++) out[i + k] = null;
    i += first.parts - 1;
  }
  return out;
}
