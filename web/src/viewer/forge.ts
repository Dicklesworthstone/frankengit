// Reads what one `fg serve-http` forge publishes, for the page generator: its advertised refs
// (the Git ref advertisement a clone starts with), its native Forge Source API (whole-tree,
// last-changes, commit-range, commit-diff, blob, tag inspection, pull diff), and its issues and
// pull requests. The first tree page selects the snapshot for every subsequent read.
import { createHash } from "node:crypto";
import type { Commit, Person, Ref, TreeEntry } from "./git";
import { componentBytes, hasBytePath, pathHex, pathKey } from "./paths";
import type { DiffLine, FileDiff } from "./render";

export type { Commit, Person, Ref, TreeEntry };

export interface Forge {
  /** http://127.0.0.1:8092/<repository id>.git */
  url: string;
  /** Empty for public-only generation; credentials are reserved for visibility probes there. */
  token: string;
  /** Optional observer for per-endpoint request and retry accounting. */
  onRequest?: (path: string, outcome: number | "reset", retried?: boolean) => void;
  /** Base backoff delay (ms) for transient transport resets; defaults to 250 ms. */
  transportRetryBaseMs?: number;
}

const UA = "frankengit-forge-pages (+https://github.com/Dicklesworthstone/frankengit)";
const MAX_READ_RETRIES = 6;

const RETRYABLE_TRANSPORT_CODES = new Set([
  "ECONNRESET",
  "EPIPE",
  "ECONNABORTED",
  "ETIMEDOUT",
  "ECONNREFUSED",
  "ConnectionRefused",
  "ConnectionReset",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
  "ERR_SOCKET_CLOSED",
]);

/** Returns true iff an exception from `fetch` represents a transient transport reset/disconnect. */
export function isRetryableTransportError(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 4 && cur !== null && cur !== undefined; depth++) {
    if (typeof cur === "object") {
      const rec = cur as { code?: unknown; message?: unknown; cause?: unknown };
      if (typeof rec.code === "string" && RETRYABLE_TRANSPORT_CODES.has(rec.code)) return true;
      if (
        typeof rec.message === "string" &&
        /econnreset|epipe|econnaborted|etimedout|socket connection was closed unexpectedly|unable to connect|connection reset|other side closed|broken pipe/i.test(
          rec.message,
        )
      ) {
        return true;
      }
      cur = rec.cause;
    } else if (typeof cur === "string") {
      return /econnreset|epipe|socket connection was closed unexpectedly|connection reset/i.test(cur);
    } else {
      break;
    }
  }
  return false;
}

function transportBackoffMs(forge: Forge, attempt: number): number {
  const base = forge.transportRetryBaseMs ?? 250;
  return Math.min(10_000, base * 2 ** attempt);
}

interface ReadOptions {
  form?: string;
  retry503?: boolean;
  advertisement?: boolean;
}

const ADVERTISEMENT = "application/x-git-upload-pack-advertisement";
const READ_TIMEOUT_MS = 180_000;

function retryDelay(response: Response, retry503: boolean) {
  if (response.status !== 429 && !(response.status === 503 && retry503)) return;
  const delay = response.headers.get("retry-after");
  if (delay === null) return response.status === 429 ? 60_000 : 10_000;
  // Native replies give seconds. Surface an unsupported or excessive delay
  // instead of overflowing a timer or retrying before the requested window.
  if (!/^[0-9]+$/.test(delay)) return;
  const ms = Number(delay) * 1000;
  if (ms <= READ_TIMEOUT_MS) return ms;
}

// Only idempotent reads use this path, including the source API's form POSTs.
// Reuse the exact URL and encoded body. Each attempt owns its response buffer,
// and a reset after headers consumes the same budget as one during connection.
async function readForge(forge: Forge, path: string, limit: number, options: ReadOptions = {}) {
  const endpoint = path.split("?")[0]!;
  const { form, retry503 = true, advertisement } = options;
  for (let attempt = 0; ; attempt++) {
    let response: Response | undefined;
    let bytes: Buffer;
    try {
      response = await fetch(forge.url + path, {
        method: form === undefined ? "GET" : "POST",
        headers: {
          ...(forge.token ? { authorization: `Bearer ${forge.token}` } : {}),
          accept: advertisement ? ADVERTISEMENT : "application/json",
          ...(form === undefined ? {} : { "content-type": "application/x-www-form-urlencoded" }),
          connection: "close",
          "user-agent": UA,
        },
        body: form,
        signal: AbortSignal.timeout(READ_TIMEOUT_MS),
        redirect: "manual",
      });
      const delay = attempt < MAX_READ_RETRIES ? retryDelay(response, retry503) : undefined;
      if (delay !== undefined) {
        await response.body?.cancel();
        forge.onRequest?.(endpoint, response.status, true);
        await Bun.sleep(delay);
        continue;
      }
      if (advertisement) {
        const type = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
        if (!response.ok || type !== ADVERTISEMENT) {
          await refuseRead(response.body, `forge ref advertisement: ${response.status}`);
        }
      }
      bytes = await boundedBytes(response, limit);
    } catch (error) {
      // A broken error body cannot turn an explicit refusal into a new attempt.
      if ((response && !response.ok) || error instanceof ForgePageError || !isRetryableTransportError(error)) {
        if (response) forge.onRequest?.(endpoint, response.status, false);
        throw error;
      }
      const retry = attempt < MAX_READ_RETRIES;
      forge.onRequest?.(endpoint, "reset", retry);
      if (!retry) throw error;
      await Bun.sleep(transportBackoffMs(forge, attempt));
      continue;
    }
    forge.onRequest?.(endpoint, response.status, false);
    return { response, bytes };
  }
}

export class ForgePageError extends Error {
  constructor(reason: string, options?: ErrorOptions) {
    super(`Invalid forge page: ${reason}`, options);
    this.name = "ForgePageError";
  }
}

// A reset during cleanup must not make a known invalid reply retryable.
async function refuseRead(stream: { cancel(): Promise<void> } | null, reason: string): Promise<never> {
  try {
    await stream?.cancel();
  } catch (cause) {
    throw new ForgePageError(reason, { cause });
  }
  throw new ForgePageError(reason);
}

// A successful HTTP response still has to describe the requested immutable selection.
function snapshotJson<T>(body: string, head?: string, tip?: string): T {
  const page = JSON.parse(body);
  if (typeof page?.snapshot_token !== "string" || !page.snapshot_token || (head !== undefined && page.snapshot_token !== head)) {
    throw new ForgePageError("missing or mismatched snapshot token");
  }
  if (tip !== undefined && page.source_ref_tip !== tip) throw new ForgePageError("mismatched source ref tip");
  return page;
}

// Whole-tree paths use component order. A string comparison of the hex cursors would reject valid pages.
function continuation(next: string | null, seen: Set<string>): string {
  if (typeof next !== "string" || !next || seen.has(next)) throw new ForgePageError("continuation made no progress");
  seen.add(next);
  return next;
}

interface PageWindow {
  after: number;
  limit: number;
  next: number | null;
}

// Native issues and pulls both cap their uncompressed JSON replies at 48 MiB.
const MAX_DISCUSSION_REPLY = 48 * 1024 * 1024;
const MAX_DISCUSSION_ROWS = 100;
// The native event_history collector charges the sum of selected versions
// per read. A single history must fit too, even when returned in windows.
const MAX_REPLAY_EVENTS = 65_536;
const MAX_PAGES_BETWEEN_PROBES = 64;

// One controller per walk. A refusal changes only the row count, never
// the cursor. Count progress only after validating a nonterminal reply.
class PageGrowth {
  private readonly ceiling: number;
  private fullPages = 0;
  private growAfter = 1;
  private probing = false;

  constructor(ceiling: number) {
    if (!Number.isSafeInteger(ceiling) || ceiling < 1) throw new ForgePageError("invalid browse page size");
    this.ceiling = ceiling;
  }

  refused() {
    if (this.probing) this.growAfter = Math.min(MAX_PAGES_BETWEEN_PROBES, this.growAfter * 2);
    this.probing = false;
    this.fullPages = 0;
  }

  next(count: number, canGrow: boolean, remaining = Infinity) {
    if (this.probing) this.growAfter = 1;
    this.fullPages = canGrow ? this.fullPages + 1 : 0;
    const larger = Math.min(this.ceiling, count * 2);
    this.probing = larger > count && this.fullPages >= this.growAfter && remaining >= larger;
    return this.probing ? larger : count;
  }
}

async function numberedPages<T>(
  forge: Forge,
  path: string,
  head: string,
  rows: (page: T, window: PageWindow) => void | Promise<void> | { lastVersion: number },
  cursor: "after" | "after_version" = "after",
) {
  const query = new URLSearchParams({ expected_head: head });
  let limit = MAX_DISCUSSION_ROWS;
  const growth = new PageGrowth(limit);
  let after = 0;
  for (;;) {
    query.set("limit", String(limit));
    if (after || cursor === "after_version") query.set(cursor, String(after));
    const { response: r, body } = await readJsonText(forge, `${path}?${query}`, MAX_DISCUSSION_REPLY);
    if (!r.ok) {
      const error = new ForgeHttpError(path, r.status, body);
      // Retry a bounded JSON reply at the same head and cursor with fewer rows.
      if (r.status === 413 && error.code === "resource_limit" && limit > 1) {
        growth.refused();
        limit = Math.floor(limit / 2);
        continue;
      }
      throw error;
    }
    const page = snapshotJson<T & {
      after?: number; after_version?: number; limit: number; next_after?: number | null; next_after_version?: number | null;
    }>(body, head);
    const next = cursor === "after" ? page.next_after : page.next_after_version;
    if (page[cursor] !== after || page.limit !== limit ||
        next === undefined || (next !== null && (!Number.isSafeInteger(next) || next <= after))) {
      throw new ForgePageError("invalid numeric continuation");
    }
    const history = await rows(page, { after, limit, next });
    if (next === null) return;
    after = next;
    // Only a verified, contiguous history can tell us how many rows remain.
    limit = growth.next(limit, true, history ? history.lastVersion - after : undefined);
  }
}

// Public lists can have gaps (including hidden records). Event versions cannot.
function checkList(rows: readonly { number: number; version: number }[], { after, limit, next }: PageWindow) {
  if (!Array.isArray(rows) || rows.length > limit) throw new ForgePageError("invalid list length");
  // Native lists set next_after only after seeing another matching record.
  if (after && !rows.length) throw new ForgePageError("empty list continuation");
  let last = after;
  let remaining = MAX_REPLAY_EVENTS;
  for (const row of rows) {
    if (!Number.isSafeInteger(row?.number) || row.number <= last || !Number.isSafeInteger(row.version) || row.version < 1) {
      throw new ForgePageError("invalid list coordinates");
    }
    if (row.version > remaining) throw new ForgePageError("list coordinates exceed native replay limit");
    remaining -= row.version;
    last = row.number;
  }
  if (next !== null && (rows.length !== limit || next !== last)) throw new ForgePageError("invalid list continuation");
}

function checkHistory(rows: readonly { version: number }[], high: number, { after, limit, next }: PageWindow) {
  if (!Number.isSafeInteger(high) || high < after || high > MAX_REPLAY_EVENTS) {
    throw new ForgePageError("invalid detail continuation or replay length");
  }
  if (!Array.isArray(rows) ||
      rows.length !== Math.min(high - after, limit) || rows.some((row, i) => row?.version !== after + i + 1) ||
      next !== (high - after > limit ? after + limit : null)) {
    throw new ForgePageError("inconsistent detail continuation");
  }
}

/** Only names without a lossless UTF-8 spelling use the exact Git bytes in hex. */
export type SourceRef = string | { readonly hex: string };
/** One advertised ref. Only the direct object can anchor a native history read. */
export interface ForgeRef {
  name: SourceRef;
  oid: string;
  tag?: {
    kind: "commit" | "tree" | "blob";
    target: string;
    depth: number;
    /** First line of the outer message, empty if absent, null if omitted. */
    subject: string | null;
  };
}
function refHexOf(name: SourceRef) {
  return typeof name === "string" ? strToHex(name) : name.hex;
}
export function refStartsWith(name: SourceRef, prefix: "refs/heads/" | "refs/tags/") {
  return typeof name === "string" ? name.startsWith(prefix) : name.hex.startsWith(strToHex(prefix));
}

export interface Advertisement {
  /** Even an empty native advertisement has a format-specific capabilities row. */
  format: ObjectFormat;
  refs: Map<string, string>;
  peeled?: Map<string, string>;
  /** Keyed by full lowercase ref_hex, separate from all text names. */
  byteRefs?: Map<string, { oid: string; peeled?: string }>;
  /** The branch HEAD names, from the symref capability. */
  head?: string;
}

// Enforce native response ceilings even for chunked replies, before decoding or parsing.
async function boundedBytes(response: Response, limit: number) {
  const reader = response.body?.getReader();
  if (!reader) {
    if (!response.ok) return Buffer.alloc(0);
    throw new ForgePageError("missing response body");
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks, length);
      length += value.byteLength;
      if (length > limit) await refuseRead(reader, "oversized response body");
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
}

// Only the Git wire format can carry arbitrary name bytes. Replacement decoding
// in a JSON response could turn an invalid name into a different, valid ref.
async function readJsonText(forge: Forge, path: string, limit: number, options?: ReadOptions) {
  const { response, bytes } = await readForge(forge, path, limit, options);
  try {
    return { response, body: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    throw new ForgePageError("invalid UTF-8 in JSON response");
  }
}

/** The refs the forge advertises to a reader, from its protocol v0 ref advertisement. */
export async function advertisedRefs(forge: Forge): Promise<Advertisement> {
  const prefix = "001e# service=git-upload-pack\n0000";
  const { bytes } = await readForge(forge, "/info/refs?service=git-upload-pack", prefix.length + 64 * 1024 * 1024, { advertisement: true });
  const refs = new Map<string, string>();
  const peeled = new Map<string, string>();
  const byteRefs = new Map<string, { oid: string; peeled?: string }>();
  let records = 0;
  let head: string | undefined;
  let format: ObjectFormat | undefined;
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const decode = (part: Uint8Array) => {
    try {
      return text.decode(part);
    } catch {
      throw new ForgePageError("non-UTF-8 ref advertisement");
    }
  };
  if (decode(bytes.subarray(0, prefix.length)) !== prefix) throw new ForgePageError("invalid ref service");
  let at = prefix.length;
  for (;;) {
    const header = decode(bytes.subarray(at, at + 4));
    if (!/^[0-9a-fA-F]{4}$/.test(header)) throw new ForgePageError("invalid ref packet length");
    if (header === "0000") {
      if (at + 4 !== bytes.length) throw new ForgePageError("trailing ref packets");
      break;
    }
    const n = parseInt(header, 16);
    if (n < 5 || n > 65_520 || n > bytes.length - at) throw new ForgePageError("invalid ref packet bounds");
    const payload = bytes.subarray(at + 4, at + n);
    const line = payload.at(-1) === 10 ? payload.subarray(0, -1) : payload;
    const first = at === prefix.length;
    at += n;
    const nul = line.indexOf(0);
    if ((nul >= 0 && (!first || line.includes(0, nul + 1))) || line.includes(13) || line.includes(10)) {
      throw new ForgePageError("invalid ref capabilities");
    }
    const caps = nul < 0 ? undefined : decode(line.subarray(nul + 1));
    const row = nul < 0 ? line : line.subarray(0, nul);
    const space = row.indexOf(32);
    if (space < 1 || space === row.length - 1) throw new ForgePageError("invalid ref row");
    const oid = decode(row.subarray(0, space));
    const raw = row.subarray(space + 1);
    if (raw.length > 1024 + 3) throw new ForgePageError("oversized advertised ref");
    const name = utf8Text.decode(raw);
    format ??= detectObjectFormat(oid);
    for (const cap of caps?.split(" ") ?? []) {
      if (cap.startsWith("object-format=") && cap !== "object-format=" + format) throw new ForgePageError("ref format mismatch");
      if (cap.startsWith("symref=HEAD:")) {
        if (head !== undefined || !cap.startsWith("symref=HEAD:refs/heads/")) throw new ForgePageError("invalid ref HEAD");
        head = cap.slice("symref=HEAD:".length);
      }
    }
    if (first && name === "capabilities^{}" && /^(?:0{40}|0{64})$/.test(oid) && at + 4 === bytes.length) continue;
    const isPeel = name.endsWith("^{}");
    const ref = isPeel ? name.slice(0, -3) : name;
    const key = isPeel ? raw.subarray(0, -3) : raw;
    records++;
    if (!validOid(format, oid) || key.length > 1024 || (ref !== "HEAD" && !validRefName(ref)) || records > 1_000_000) {
      throw new ForgePageError("invalid advertised ref");
    }
    // A literal U+FFFD and ill-formed bytes can have the same decoded name.
    if (ref.includes("\ufffd") && !Buffer.from(ref).equals(key)) {
      const hex = key.toString("hex");
      const direct = byteRefs.get(hex);
      if (isPeel) {
        if (!direct || direct.peeled) throw new ForgePageError("invalid or duplicate advertised peel");
        direct.peeled = oid;
      } else {
        if (direct) throw new ForgePageError("duplicate advertised ref");
        byteRefs.set(hex, { oid });
      }
    } else {
      const map = isPeel ? peeled : refs;
      if (map.has(ref) || (isPeel && !refs.has(ref))) throw new ForgePageError("invalid or duplicate advertised ref");
      map.set(ref, oid);
    }
  }
  if (refs.has("HEAD") && refs.get(head ?? "refs/heads/main") !== refs.get("HEAD")) {
    throw new ForgePageError("conflicting ref HEAD");
  }
  if (!format) throw new ForgePageError("missing ref advertisement");
  return { format, refs, head, peeled, byteRefs };
}

function recordText(value: string, limit: number, singleLine = false) {
  return typeof value === "string" && value.length <= limit && Buffer.byteLength(value) <= limit &&
    value.isWellFormed() && !value.includes("\0") && (!singleLine || (/\P{White_Space}/u.test(value) && !/\p{Cc}/u.test(value)));
}

const validPrincipal = (id: string | null) => typeof id === "string" && /^[0-9a-f]{32}$/.test(id);

function validLabels(labels: string[]) {
  return Array.isArray(labels) && labels.length <= 32 && labels.every((label, i) =>
    recordText(label, 64, true) && (!i || Buffer.compare(Buffer.from(labels[i - 1]!), Buffer.from(label)) < 0));
}

function validAssignees(ids: string[]) {
  return Array.isArray(ids) && ids.length <= 16 && ids.every((id, i) => validPrincipal(id) && (!i || ids[i - 1]! < id));
}

// Native CrossReferenceTarget order. Numeric IDs are decimal strings on the wire,
// so keep them exact even when a target is outside the viewer's number range.
const targetKinds = ["pull_request", "issue", "discussion", "commit"] as const;
export interface IssueReference {
  target_kind: typeof targetKinds[number];
  target_id: string;
  note: string;
  added_by: string;
  added_at_version: number;
}

export interface IssueRecord {
  number: number;
  version: number;
  title: string;
  body: string;
  labels: string[];
  state: "open" | "closed";
  opened_by: string;
  last_actor: string;
  comments: number;
  assignees: string[];
  locked: boolean;
  milestone: number | null;
  cross_references: IssueReference[];
}

interface IssueAnchor {
  target_version: number;
  byte_start: number;
  byte_end: number;
  anchor_id: string;
  parse_profile_sha256: string;
}

export interface IssueEvent {
  version: number;
  actor: string;
  action: {
    name: string; title?: string; body?: string; labels?: string[]; assignees?: string[];
    target_kind?: IssueReference["target_kind"]; target_id?: string; note?: string;
    milestone?: number; expected_milestone_version?: number; anchor?: IssueAnchor; [k: string]: unknown;
  };
}

export interface IssueHistory {
  issue: IssueRecord;
  events: IssueEvent[];
  /** Keyed by reply version. Derived locally from the original target event. */
  excerpts?: ReadonlyMap<number, { text: string; truncated: boolean }>;
}

// Native issue v1 omits the incarnation. Compare every coordinate it does return,
// including on an empty listing and on subsequent history windows.
type IssuePage = Omit<SourceSelection, "repository_incarnation"> & { type: string; repository_incarnation?: string };

function checkIssuePage(page: IssuePage, expected: SourceSelection, type: "issue_page" | "issue_history" | "milestone_page" | "milestone_history") {
  if (page.type !== type || page.schema_version !== expected.schema_version ||
      page.tenant_id !== expected.tenant_id || page.repository_id !== expected.repository_id ||
      page.object_format !== expected.object_format || page.source_head !== expected.source_head ||
      page.snapshot_token !== expected.snapshot_token ||
      (page.repository_incarnation !== undefined && page.repository_incarnation !== expected.repository_incarnation)) {
    throw new ForgePageError(type.startsWith("milestone_") ? "inconsistent milestone selection" : "inconsistent issue selection");
  }
}

function targetKey(target: Pick<IssueReference, "target_kind" | "target_id">, issue: number, format: ObjectFormat) {
  const kind = targetKinds.indexOf(target?.target_kind);
  const id = target?.target_id;
  if (kind < 0 || typeof id !== "string" || (target.target_kind === "commit"
      ? !validOid(format, id)
      : !/^[1-9][0-9]{0,19}$/.test(id) || BigInt(id) > 0xffff_ffff_ffff_ffffn ||
        (target.target_kind === "issue" && id === String(issue)))) {
    throw new ForgePageError("invalid issue reference target");
  }
  return kind + ":" + id.padStart(20, "0");
}

function validNote(note: string) {
  return recordText(note, 256) && !/\p{Cc}/u.test(note.replaceAll("\t", ""));
}

function sameReference(a: IssueReference, b: IssueReference | undefined) {
  return a.target_kind === b?.target_kind && a.target_id === b.target_id && a.note === b.note &&
    a.added_by === b.added_by && a.added_at_version === b.added_at_version;
}

// Project both endpoints onto the same fields in native order. Optional
// presentation fields and JSON key order must not affect identity or reuse.
function issueSnapshot(row: IssueRecord, format: ObjectFormat, source: "list" | "detail"): IssueRecord {
  // Historical JSON before milestone support omitted this field (§20.2.4).
  const { number, version, title, body, labels, state, opened_by, last_actor, comments, assignees, locked, milestone = null } = row;
  if (!Number.isSafeInteger(version) || version < 1 || !recordText(title, 256, true) || !recordText(body, 65536) ||
      typeof locked !== "boolean" || !validPrincipal(opened_by) || !validPrincipal(last_actor) ||
      (state !== "open" && state !== "closed") ||
      !Number.isSafeInteger(comments) || comments < 0 || comments >= version ||
      (milestone !== null && (!Number.isSafeInteger(milestone) || milestone <= 0)) ||
      !validLabels(labels) || !validAssignees(assignees) ||
      !Array.isArray(row.cross_references) || row.cross_references.length > 64) {
    throw new ForgePageError(`invalid issue ${source} snapshot`);
  }
  let previous = "";
  const cross_references = row.cross_references.map(edge => {
    const key = targetKey(edge, number, format);
    if (key <= previous || !validNote(edge.note) || !validPrincipal(edge.added_by) ||
        !Number.isSafeInteger(edge.added_at_version) || edge.added_at_version < 2 || edge.added_at_version > version) {
      throw new ForgePageError("invalid issue reference");
    }
    previous = key;
    const { target_kind, target_id, note, added_by, added_at_version } = edge;
    return { target_kind, target_id, note, added_by, added_at_version };
  });
  return { number, version, title, body, labels, state, opened_by, last_actor, comments, assignees, locked, milestone, cross_references };
}

// Retain one local consistency check per issue until its full snapshot
// returns with the history. This is never a substitute for replay.
type ListedIssue = Pick<IssueRecord, "number" | "state"> & { digest: string };
function issueDigest({ body, ...metadata }: IssueRecord) {
  // A complete JSON object ends before the validated UTF-8 body. Avoid
  // building an escaped second copy of a description up to 64 KiB long.
  return createHash("sha256").update(JSON.stringify(metadata)).update(body).digest("hex");
}

// Admission anchors a reply to the body supplied by a particular event. A
// title-only edit has no body, even if the issue still has a description.
// Verify the UTF-8 span here. The forge supplies both document digests.
function issueExcerpt(events: IssueEvent[], version: number, anchor: IssueAnchor | undefined, bodies: Map<number, Buffer>) {
  if (!anchor || !Number.isSafeInteger(anchor.target_version) || anchor.target_version < 1 || anchor.target_version >= version ||
      !validOid("sha256", anchor.anchor_id) || !validOid("sha256", anchor.parse_profile_sha256)) {
    throw new ForgePageError("invalid issue anchor");
  }
  const { target_version: target, byte_start: start, byte_end: end } = anchor;
  let bytes = bodies.get(target);
  if (!bytes) {
    const action = events[target - 1]!.action;
    if (!["open", "edit", "comment", "comment-anchored"].includes(action.name) || action.body === undefined) {
      throw new ForgePageError("missing issue anchor body");
    }
    bytes = Buffer.from(action.body);
    bodies.set(target, bytes);
  }
  const boundary = (offset: number) => offset === bytes.length || (bytes[offset]! & 0xc0) !== 0x80;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start ||
      end > bytes.length || !boundary(start) || !boundary(end)) {
    throw new ForgePageError("invalid issue anchor range");
  }
  // Many replies can select the same long paragraph.
  let cut = Math.min(start + 512, end);
  while (!boundary(cut)) cut--;
  return { text: bytes.toString("utf8", start, cut), truncated: cut < end };
}

// Reconcile the discussion with the selected snapshot before rendering it.
// A title-only edit preserves the description, while an explicit empty body clears it.
function checkIssueHistory(issue: IssueRecord, events: IssueEvent[], format: ObjectFormat) {
  let title: string | undefined;
  let body: string | undefined;
  let labels = new Set<string>();
  const assignees = new Set<string>();
  const references = new Map<string, IssueReference>();
  const bodies = new Map<number, Buffer>();
  const excerpts = new Map<number, { text: string; truncated: boolean }>();
  let comments = 0, closed = false, locked = false;
  let milestone: number | null = null;
  const lastSelected = new Map<number, number>();
  for (const { actor, version, action } of events) {
    if (!validPrincipal(actor) || typeof action?.name !== "string" ||
        (version === 1) !== (action.name === "open") ||
        (action.title !== undefined && !recordText(action.title, 256, true)) ||
        (action.body !== undefined && !recordText(action.body, 65536)) ||
        (action.labels !== undefined && !validLabels(action.labels))) {
      throw new ForgePageError("invalid issue event");
    }
    switch (action.name) {
      case "open":
        if (actor !== issue.opened_by || action.title === undefined || action.body === undefined || !action.labels) {
          throw new ForgePageError("invalid issue opening");
        }
        title = action.title;
        body = action.body;
        labels = new Set(action.labels);
        break;
      case "edit":
        if (action.title === undefined && action.body === undefined && action.labels === undefined) {
          throw new ForgePageError("empty issue edit");
        }
        title = action.title ?? title;
        body = action.body ?? body;
        if (action.labels) labels = new Set(action.labels);
        break;
      case "add-labels":
        if (!action.labels?.length) throw new ForgePageError("missing issue labels");
        for (const label of action.labels) labels.add(label);
        if (labels.size > 32) throw new ForgePageError("too many issue labels");
        break;
      case "assign":
      case "unassign":
        if (!action.assignees?.length || !validAssignees(action.assignees)) throw new ForgePageError("invalid issue assignees");
        for (const id of action.assignees) {
          if (action.name === "assign") assignees.add(id);
          else assignees.delete(id);
        }
        if (assignees.size > 16) throw new ForgePageError("too many issue assignees");
        break;
      case "add-cross-reference":
      case "remove-cross-reference": {
        const { target_kind, target_id, note } = action;
        if (!target_kind || !target_id) throw new ForgePageError("missing issue reference target");
        const key = targetKey({ target_kind, target_id }, issue.number, format);
        if (action.name === "remove-cross-reference") {
          if (!references.delete(key)) throw new ForgePageError("missing issue reference");
        } else {
          if (references.has(key) || references.size >= 64 || note === undefined || !validNote(note)) {
            throw new ForgePageError("invalid issue reference addition");
          }
          references.set(key, { target_kind, target_id, note, added_by: actor, added_at_version: version });
        }
        break;
      }
      case "comment":
      case "comment-anchored": {
        if (locked || !action.body || !/\P{White_Space}/u.test(action.body)) {
          throw new ForgePageError("invalid issue comment");
        }
        if (action.name === "comment-anchored") excerpts.set(version, issueExcerpt(events, version, action.anchor, bodies));
        comments++;
        break;
      }
      case "close":
      case "reopen":
        if (closed === (action.name === "close")) throw new ForgePageError("invalid issue state transition");
        closed = !closed;
        break;
      case "lock":
      case "unlock":
        if (locked === (action.name === "lock")) throw new ForgePageError("invalid issue lock transition");
        locked = !locked;
        break;
      case "set-milestone": {
        const selected = action.expected_milestone_version;
        if (!action.milestone || !Number.isSafeInteger(action.milestone) || action.milestone < 1 ||
            !selected || !Number.isSafeInteger(selected) || selected < 1 || selected < (lastSelected.get(action.milestone) ?? 0)) {
          throw new ForgePageError("invalid issue milestone");
        }
        milestone = action.milestone;
        lastSelected.set(milestone, selected);
        break;
      }
      case "clear-milestone": milestone = null; break;
      default: throw new ForgePageError("unknown issue action");
    }
  }
  if (issue.title !== title || issue.body !== body || issue.comments !== comments ||
      labels.size !== issue.labels.length || issue.labels.some(label => !labels.has(label)) ||
      assignees.size !== issue.assignees.length || issue.assignees.some(id => !assignees.has(id)) ||
      references.size !== issue.cross_references.length ||
      issue.cross_references.some(edge => !sameReference(edge, references.get(targetKey(edge, issue.number, format)))) ||
      issue.last_actor !== events.at(-1)?.actor || closed !== (issue.state === "closed") ||
      issue.locked !== locked || issue.milestone !== milestone) {
    throw new ForgePageError("inconsistent issue history");
  }
  return excerpts;
}

interface Memberships {
  open: number;
  closed: number;
}

export interface Milestone {
  number: number;
  version: number;
  title: string;
  body: string;
  due_at: number | null;
  state: "open" | "closed";
  opened_by: string;
  last_actor: string;
  open_issues: number;
  closed_issues: number;
}

interface MilestoneEvent {
  version: number;
  actor: string;
  action: { name: string; title?: string; body?: string; due_at?: number | null };
}

function validDueDate(value: number | null) {
  return value === null || (Number.isSafeInteger(value) && value >= 0 && value <= 253402300799);
}

function milestoneSummary(row: Milestone, number: number, open: number, closed: number, previous?: Milestone): Milestone {
  if (row?.number !== number || !Number.isSafeInteger(row.version) || row.version < 1 || row.version > MAX_REPLAY_EVENTS ||
      !recordText(row.title, 256, true) || !recordText(row.body, 65536) || !validDueDate(row.due_at) ||
      !validPrincipal(row.opened_by) || !validPrincipal(row.last_actor) || (row.state !== "open" && row.state !== "closed") ||
      (row.version === 1 && (row.state !== "open" || row.last_actor !== row.opened_by)) ||
      row.open_issues !== open || row.closed_issues !== closed) {
    throw new ForgePageError("inconsistent milestone summary");
  }
  const { version, title, body, due_at, state, opened_by, last_actor, open_issues, closed_issues } = row;
  if (previous && (version !== previous.version || title !== previous.title || body !== previous.body ||
      due_at !== previous.due_at || state !== previous.state || opened_by !== previous.opened_by || last_actor !== previous.last_actor)) {
    throw new ForgePageError("inconsistent milestone inventory or history");
  }
  return previous ?? { number, version, title, body, due_at, state, opened_by, last_actor, open_issues, closed_issues };
}

// Only the versions selected by set-milestone have to be open. The milestone
// can subsequently close, even while some of its issues are still open.
async function readMilestone(forge: Forge, expected: SourceSelection, number: number, members: Memberships) {
  let summary: Milestone | undefined;
  let openVersions: Uint8Array | undefined;
  let title: string | undefined, body: string | undefined, due: number | null | undefined;
  let closed = false;
  await numberedPages<IssuePage & { scope: string; found: boolean; milestone: Milestone; events: MilestoneEvent[] }>(
    forge, `/api/v1/milestones/${number}`, expected.snapshot_token, (page, window) => {
      checkIssuePage(page, expected, "milestone_history");
      // Match the native milestone replay ceiling. Count current memberships
      // from this same issue listing, including closed and locked issues.
      if (page.scope !== "repository_milestones" || page.found !== true) {
        throw new ForgePageError("inconsistent milestone summary");
      }
      const row = milestoneSummary(page.milestone, number, members.open, members.closed, summary);
      summary = row;
      checkHistory(page.events, row.version, window);
      // Later issues can select earlier versions of the same plan. Keep one
      // byte per validated version, at most 65,536, without retaining events.
      openVersions ??= new Uint8Array(row.version);
      for (const { version, actor, action } of page.events) {
        if (!validPrincipal(actor) || !action || (version === 1) !== (action.name === "open") ||
            (version === 1 && actor !== row.opened_by) || (version === row.version && actor !== row.last_actor)) {
          throw new ForgePageError("invalid milestone event");
        }
        const fields = action.title !== undefined || action.body !== undefined || action.due_at !== undefined;
        if (action.name === "open" || action.name === "edit") {
          if (!fields || (action.title !== undefined && !recordText(action.title, 256, true)) ||
              (action.body !== undefined && !recordText(action.body, 65536)) ||
              (action.due_at !== undefined && !validDueDate(action.due_at))) {
            throw new ForgePageError("invalid milestone metadata");
          }
          title = action.title ?? title;
          body = action.body ?? body;
          if (action.due_at !== undefined) due = action.due_at;
          if (title === undefined || body === undefined || due === undefined) throw new ForgePageError("incomplete milestone opening");
        } else {
          if (fields || (action.name !== "close" && action.name !== "reopen") || closed === (action.name === "close")) {
            throw new ForgePageError("invalid milestone transition");
          }
          closed = !closed;
        }
        if (!closed) openVersions[version - 1] = 1;
      }
      return { lastVersion: row.version };
    }, "after_version",
  );
  if (!summary || !openVersions || summary.title !== title || summary.body !== body ||
      summary.due_at !== due || summary.state !== (closed ? "closed" : "open")) {
    throw new ForgePageError("inconsistent milestone history or membership");
  }
  return { summary, openVersions };
}

// A list snapshot can itself carry a 64 KiB description. Release each
// private row as we go, in ascending order, without shifting the whole array.
function* consumeInventory<T>(rows: T[]) {
  rows.reverse();
  while (rows.length) yield rows.pop()!;
}

/** Resolve links and membership counts from the complete numbered inventory.
 * Each history brings its verified current and historical milestones with it. */
export async function issueInventory(forge: Forge, snapshot: string, expected: SourceSelection) {
  const all: ListedIssue[] = [];
  const memberships = new Map<number, Memberships>();
  await numberedPages<IssuePage & { issues: IssueRecord[] }>(forge, "/api/v1/issues", snapshot, (page, window) => {
    checkIssuePage(page, expected, "issue_page");
    checkList(page.issues, window);
    for (const item of page.issues) {
      const row = issueSnapshot(item, expected.object_format, "list");
      all.push({ number: row.number, state: row.state, digest: issueDigest(row) });
      if (row.milestone !== null) {
        const counts = memberships.get(row.milestone) ?? { open: 0, closed: 0 };
        counts[row.state]++;
        memberships.set(row.milestone, counts);
      }
    }
  });
  const milestones = new Map<number, Milestone>();
  return {
    issues: all.map(({ number, state }) => ({ number, state })),
    histories: issueHistories(forge, snapshot, expected, all, memberships, milestones),
    milestones,
  };
}

async function* issueHistories(
  forge: Forge, snapshot: string, expected: SourceSelection, all: ListedIssue[],
  memberships: ReadonlyMap<number, Memberships>, milestones: Map<number, Milestone>,
): AsyncGenerator<IssueHistory, void> {
  const openVersions = new Map<number, Uint8Array>();
  for (const listed of consumeInventory(all)) {
    let issue: IssueRecord | undefined;
    const events: IssueEvent[] = [];
    await numberedPages<IssuePage & { found: boolean; events: IssueEvent[]; issue: IssueRecord }>(
      forge, `/api/v1/issues/${listed.number}`, snapshot, (page, window) => {
        checkIssuePage(page, expected, "issue_history");
        if (page.found !== true || page.issue?.number !== listed.number) {
          throw new ForgePageError("missing or mismatched issue detail");
        }
        const row = issueSnapshot(page.issue, expected.object_format, "detail");
        if (issueDigest(row) !== listed.digest) throw new ForgePageError("mismatched issue detail");
        issue ??= row;
        checkHistory(page.events, issue.version, window);
        events.push(...page.events);
        return { lastVersion: issue.version };
      }, "after_version",
    );
    if (!issue) throw new ForgePageError("missing issue detail");
    const excerpts = checkIssueHistory(issue, events, expected.object_format);
    for (const { action } of events) {
      if (action.name !== "set-milestone") continue;
      const number = action.milestone!;
      let versions = openVersions.get(number);
      if (!versions) {
        // The last member can have left this milestone before the selected head.
        const counts = memberships.get(number) ?? { open: 0, closed: 0 };
        const plan = await readMilestone(forge, expected, number, counts);
        milestones.set(number, plan.summary);
        versions = plan.openVersions;
        openVersions.set(number, versions);
      }
      if (!versions[action.expected_milestone_version! - 1]) {
        throw new ForgePageError("inconsistent milestone history or membership");
      }
    }
    yield { issue, events, excerpts };
  }
}

/** Collect all histories for callers that need a materialized discussion. */
export async function issues(forge: Forge, snapshot: string, expected: SourceSelection) {
  const { histories, milestones } = await issueInventory(forge, snapshot, expected);
  return { snapshot, issues: await Array.fromAsync(histories), milestones };
}

/** Issue history identifies every past assignment, but cannot discover plans that
 * have never had members. Their native summary suffices and both counts must be zero. */
export async function milestoneCatalog(
  forge: Forge, expected: SourceSelection, referenced: ReadonlyMap<number, Milestone>,
  stage: (batch: readonly Milestone[]) => Promise<void>,
) {
  let matched = 0;
  await numberedPages<IssuePage & { scope: string; milestones: Milestone[] }>(
    forge, "/api/v1/milestones", expected.snapshot_token, (page, window) => {
      checkIssuePage(page, expected, "milestone_page");
      checkList(page.milestones, window);
      if (page.scope !== "repository_milestones") {
        throw new ForgePageError("invalid milestone inventory");
      }
      const batch = page.milestones.map(row => {
        const prior = referenced.get(row.number);
        if (prior) matched++;
        return milestoneSummary(row, row.number, prior?.open_issues ?? 0, prior?.closed_issues ?? 0, prior);
      });
      return stage(batch);
    },
  );
  // Strict numeric order across all pages means each reference matched at most once.
  if (matched !== referenced.size) throw new ForgePageError("incomplete milestone inventory");
}

export interface PullRecord {
  number: number;
  version: number;
  state: "open" | "closed" | "merged";
  merge_only: boolean;
  last_metadata_actor: string | null;
  data: {
    object_format: ObjectFormat;
    source_ref_hex: string;
    target_ref_hex: string;
    source_ref: string | null;
    target_ref: string | null;
    source_tip: string;
    target_tip: string;
    title: string;
    body: string;
  } | null;
  opened_by: string | null;
  merge: null | {
    object_format: ObjectFormat;
    source_tip: string; target_tip_before: string; base_tip: string; merge_commit: string;
    source_ref: string | null; source_ref_hex: string; target_ref: string | null; target_ref_hex: string;
  };
  labels: string[];
  labels_version: number;
  labels_actor: string | null;
}

interface SourceAnchor {
  profile: "frankengit.source-comment.myers-lines.v1";
  pull_request_version: number;
  source_ref_hex: string;
  target_ref_hex: string;
  source_tip: string;
  target_tip: string;
  compared_base: string;
  comparison: "direct" | "merge_base";
  path_hex: string;
  side: "before" | "after";
  blob: string;
  mode: "100644" | "100755" | "120000";
  byte_start: number;
  byte_end: number;
  line_start: number;
  line_count: number;
}

export interface PullComment {
  version: number;
  actor: string;
  body: string;
  anchor?: SourceAnchor;
  anchor_status?: "exact" | "outdated";
}

export interface PullHistory {
  pull: PullRecord;
  comments: PullComment[];
}

function pullRef(hex: string) {
  if (typeof hex !== "string" || hex.length > 2048 || /[^0-9a-f]/.test(hex) || hex.length % 2) {
    throw new ForgePageError("invalid pull ref bytes");
  }
  const name = hexToStr(hex);
  if (!validBranchRef(name)) throw new ForgePageError("invalid pull ref");
  return strToHex(name) === hex ? name : null;
}

function checkPull(p: PullRecord, format: ObjectFormat) {
  const { data, merge } = p;
  // A native merge adds a terminal event after the last metadata event.
  // The first metadata event is always the opener's, even after a merge.
  const metadataVersion = p.version - (p.state === "merged" ? 1 : 0);
  if (!["open", "closed", "merged"].includes(p.state) || p.merge_only !== (data === null) ||
      (p.merge_only && (p.state !== "merged" || p.opened_by !== null || p.last_metadata_actor !== null)) ||
      (!p.merge_only && (metadataVersion < 1 ||
        (metadataVersion === 1 && (p.state === "closed" || p.last_metadata_actor !== p.opened_by)) ||
        !data || !validOid(format, data.target_tip) || !recordText(data.title, 256, true) ||
        !recordText(data.body, 65536) || !validPrincipal(p.opened_by) || !validPrincipal(p.last_metadata_actor))) ||
      (p.state === "merged" ? !merge : merge !== null)) {
    throw new ForgePageError("inconsistent pull metadata");
  }
  // Labels advance independently, including an explicit clear or a repeated set.
  if (!validLabels(p.labels) || !Number.isSafeInteger(p.labels_version) || p.labels_version < 0 ||
      (p.labels_version === 0 ? p.labels.length !== 0 || p.labels_actor !== null : p.merge_only || !validPrincipal(p.labels_actor))) {
    throw new ForgePageError("inconsistent pull labels");
  }
  for (const row of [data, merge]) {
    if (!row) continue;
    if (row.object_format !== format || !validOid(format, row.source_tip) || row.source_ref_hex === row.target_ref_hex) {
      throw new ForgePageError("invalid pull coordinates");
    }
    for (const key of ["source_ref", "target_ref"] as const) {
      if (row[key] !== pullRef(row[`${key}_hex`])) throw new ForgePageError("mismatched pull ref");
    }
  }
  if (merge && (![merge.target_tip_before, merge.base_tip, merge.merge_commit].every(oid => validOid(format, oid)) ||
      (data && (data.source_tip !== merge.source_tip || data.target_tip !== merge.target_tip_before ||
        data.source_ref_hex !== merge.source_ref_hex || data.target_ref_hex !== merge.target_ref_hex)))) {
    throw new ForgePageError("inconsistent pull merge");
  }
}

// Mirror the native source-comment profile's structural checks. Only native admission
// verifies membership and complete lines in the original pair of Git trees.
function checkPullComment(c: PullComment, pull: PullRecord) {
  if (!validPrincipal(c.actor) || !recordText(c.body, 65536) || !/\P{White_Space}/u.test(c.body)) {
    throw new ForgePageError("invalid pull comment");
  }
  const a = c.anchor;
  if (a === undefined && c.anchor_status === undefined) return;
  const d = pull.data!;
  if (!a || a.profile !== "frankengit.source-comment.myers-lines.v1" || Object.keys(a).length !== 16 ||
      !Number.isSafeInteger(a.pull_request_version) || a.pull_request_version < 1 || a.pull_request_version > pull.version ||
      a.source_ref_hex === a.target_ref_hex || ![a.source_tip, a.target_tip, a.compared_base, a.blob].every(id => validOid(d.object_format, id)) ||
      (a.comparison !== "merge_base" && (a.comparison !== "direct" || a.compared_base !== a.target_tip)) ||
      (a.side !== "before" && a.side !== "after") || !["100644", "100755", "120000"].includes(a.mode) ||
      typeof a.path_hex !== "string" || !a.path_hex || a.path_hex.length > 8192 || a.path_hex.length % 2 || /[^0-9a-f]/.test(a.path_hex)) {
    throw new ForgePageError("invalid pull source anchor");
  }
  pullRef(a.source_ref_hex);
  pullRef(a.target_ref_hex);
  const parts = hexToStr(a.path_hex).split("/");
  const { byte_start: start, byte_end: end, line_start: line, line_count: count } = a;
  if (parts.length > 64 || parts.some(part => !part || part.includes("\0") || part === "." || part === "..") ||
      ![start, end, line, count].every(n => Number.isSafeInteger(n) && n >= 0) ||
      end > 1048576 || end - start > 65536 || count < 1 || count > 128 || count > end - start ||
      line > start || (line === 0) !== (start === 0)) {
    throw new ForgePageError("invalid pull source range");
  }
  const exact = a.pull_request_version === pull.version && a.source_ref_hex === d.source_ref_hex &&
    a.target_ref_hex === d.target_ref_hex && a.source_tip === d.source_tip && a.target_tip === d.target_tip;
  if (c.anchor_status !== (exact ? "exact" : "outdated")) throw new ForgePageError("inconsistent pull anchor status");
}

interface SourceSelection {
  schema_version: number;
  tenant_id: string;
  repository_id: string;
  repository_incarnation: string;
  source_head: string;
  snapshot_token: string;
  object_format: ObjectFormat;
}

// Keep only the coordinates, never the whole first page or a mutable last-page cursor.
function sourceSelection(page: SourceSelection, previous: SourceSelection | undefined, kind: "ref" | "pull"): SourceSelection {
  const { schema_version, tenant_id, repository_id, repository_incarnation, source_head, snapshot_token, object_format } = page;
  const selected = { schema_version, tenant_id, repository_id, repository_incarnation, source_head, snapshot_token, object_format };
  if (schema_version !== 1 || (object_format !== "sha1" && object_format !== "sha256") ||
      [tenant_id, repository_id, repository_incarnation, source_head].some(id => typeof id !== "string" || !id || id.length > 256) ||
      (previous && (Object.keys(selected) as (keyof SourceSelection)[]).some(key => selected[key] !== previous[key]))) {
    throw new ForgePageError(`inconsistent ${kind} selection`);
  }
  return selected;
}

/** Resolve all visible numbers before fetching any pull conversation. */
export async function pullInventory(forge: Forge, snapshot: string, expected?: SourceSelection) {
  const all: PullRecord[] = [];
  let selection: SourceSelection | undefined;
  await numberedPages<SourceSelection & { type: string; labels: string[]; pull_requests: PullRecord[] }>(forge, "/api/v1/pulls", snapshot, (page, window) => {
    selection = sourceSelection(page, selection ?? expected, "pull");
    if (page.type !== "pull_request_page" || !Array.isArray(page.labels) || page.labels.length) {
      throw new ForgePageError("unexpected or filtered pull list");
    }
    checkList(page.pull_requests, window);
    for (const pull of page.pull_requests) checkPull(pull, page.object_format);
    all.push(...page.pull_requests);
  });
  if (!selection) throw new ForgePageError("missing pull selection");
  return {
    selection,
    pulls: all.map(({ number, state, merge_only }) => ({ number, state, merge_only })),
    histories: pullHistories(forge, selection, all),
  };
}

async function* pullHistories(forge: Forge, selection: SourceSelection, all: PullRecord[]): AsyncGenerator<PullHistory, void> {
  for (const pull of consumeInventory(all)) {
    const comments: PullComment[] = [];
    // A merge-only receipt has no native PR and therefore no conversation endpoint.
    if (pull.merge_only) {
      yield { pull, comments };
      continue;
    }
    let version: number | undefined;
    await numberedPages<SourceSelection & {
      type: string; found: boolean; number: number; comments: PullComment[]; discussion_version: number;
      complete: boolean; merge_permission: null; transaction_created: boolean;
    }>(
      forge, `/api/v1/pulls/${pull.number}/comments`, selection.snapshot_token, (page, window) => {
        sourceSelection(page, selection, "pull");
        version ??= page.discussion_version;
        if (page.type !== "pull_request_comments" || page.merge_permission !== null || page.transaction_created !== false ||
            page.found !== true || page.number !== pull.number || page.discussion_version !== version || page.complete !== (window.next === null)) {
          throw new ForgePageError("missing or mismatched pull detail");
        }
        checkHistory(page.comments, version, window);
        for (const comment of page.comments) checkPullComment(comment, pull);
        comments.push(...page.comments);
        return { lastVersion: version };
      },
    );
    yield { pull, comments };
  }
}

export async function pulls(forge: Forge, snapshot: string, expected?: SourceSelection) {
  const { selection, histories } = await pullInventory(forge, snapshot, expected);
  return { snapshot, selection, pulls: await Array.fromAsync(histories) };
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
  if (meta === null || typeof meta !== "object" || Array.isArray(meta)) return undefined;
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

// github-pull-source.mjs caps the whole capture. The planner moves each
// nonfinal cut back by at most three bytes to finish a UTF-8 code point.
const captureBytes = 1024 * 1024;
const partBytes = 32 * 1024;

interface Part {
  kind: ObservationKind;
  capture: string;
  repository: string;
  repositoryId: string;
  number: number;
  id: string;
  sha256: string;
  part: number;
  parts: number;
  payload: string;
}

// github-source-http.mjs emits canonical decimal strings, including IDs
// larger than Number.MAX_SAFE_INTEGER.
function githubId(id: unknown): id is string {
  return typeof id === "string" && /^[1-9][0-9]{0,19}$/.test(id) && BigInt(id) <= 0xffff_ffff_ffff_ffffn;
}

function sameImport(a: Part, b: Part) {
  return a.capture === b.capture && a.repository === b.repository && a.repositoryId === b.repositoryId && a.number === b.number;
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
  const { capture_sha256: capture, repository, source_number: number } = h;
  const payload = body.slice(m[0].length);
  const size = Buffer.byteLength(payload);
  if (parts > Math.ceil(captureBytes / (partBytes - 3)) || !size || size > partBytes || (part < parts && size < partBytes - 3)) return undefined;
  if (typeof capture !== "string" || !/^[0-9a-f]{64}$/.test(capture) || !githubId(source_id) ||
      typeof number !== "number" || !Number.isSafeInteger(number) || number < 1 ||
      !repository || typeof repository !== "object" || !("id" in repository) || !githubId(repository.id) ||
      !("full_name" in repository) || typeof repository.full_name !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/.test(repository.full_name) ||
      /\/\.{1,2}$/.test(repository.full_name)) return undefined;
  return { kind: kind as ObservationKind, capture, repository: repository.full_name, repositoryId: repository.id,
    number, id: source_id, sha256, part, parts, payload };
}

/**
 * The import's records among one pull request's comments, by comment position: a record at the
 * position of its first part, `null` at each later part, `undefined` at every other comment.
 * Only complete records from the importing principal matching the metadata's capture
 * and original PR count. Partial, altered and unrelated parts stay ordinary comments.
 */
export function observations(comments: readonly Pick<PullComment, "actor" | "body" | "anchor">[], importer: string | undefined): (Observation | null | undefined)[] {
  const out: (Observation | null | undefined)[] = comments.map(() => undefined);
  if (!importer) return out;
  const partAt = (i: number) => {
    const c = comments[i]!;
    return !c.anchor && c.actor === importer ? observationPart(c.body) : undefined;
  };
  // The importer emits pull-metadata before any replies. Its original PR
  // number can differ from the destination number after a migration.
  let origin: Part | undefined;
  for (let i = 0; i < comments.length; i++) {
    const first = partAt(i);
    if (!first || first.part !== 1 || first.parts > comments.length - i) continue;
    if (first.kind === "pull-metadata" ? origin !== undefined : !origin || !sameImport(first, origin)) continue;
    const payloads = [first.payload];
    for (let k = 2; k <= first.parts; k++) {
      const p = partAt(i + k - 1);
      if (!p || p.part !== k || p.parts !== first.parts || p.kind !== first.kind || p.id !== first.id ||
          p.sha256 !== first.sha256 || !sameImport(p, first)) break;
      payloads.push(p.payload);
    }
    if (payloads.length !== first.parts) continue;
    const json = payloads.join("");
    if (Buffer.byteLength(json) > captureBytes || createHash("sha256").update(json, "utf8").digest("hex") !== first.sha256) continue;
    let record: unknown;
    try {
      record = JSON.parse(json);
    } catch {
      continue;
    }
    if (record === null || typeof record !== "object" || Array.isArray(record)) continue;
    const row = record as Record<string, unknown>;
    const url = `https://github.com/${first.repository}/pull/${first.number}`;
    if (row.id !== first.id || !githubLink(row.html_url)) continue;
    const user = row.user;
    if (user !== null && (!user || typeof user !== "object" || !("id" in user) || !githubId(user.id) ||
        !("login" in user) || typeof user.login !== "string" || !recordText(user.login, 100, true))) continue;
    if (first.kind === "pull-metadata") {
      if (row.number !== first.number || row.html_url !== url) continue;
      origin = first;
    } else if (!row.html_url.startsWith(url + "#") ||
               (first.kind === "discussion-comment" && row.html_url !== `${url}#issuecomment-${first.id}`)) continue;
    out[i] = { kind: first.kind, record: row };
    for (let k = 1; k < first.parts; k++) out[i + k] = null;
    i += first.parts - 1;
  }
  return out;
}

/* ---------------------------------------------------------------- native Forge Source API */

export type ObjectFormat = "sha1" | "sha256";

// A UTF-8 BOM can be part of a Git filename. Preserve it across the byte-to-string round trip.
const utf8Text = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
const utf8Enc = new TextEncoder();

function validOid(format: ObjectFormat, oid: string) {
  return typeof oid === "string" && oid.length === (format === "sha1" ? 40 : 64) && /^[0-9a-f]+$/.test(oid) && !/^0+$/.test(oid);
}

function objectHash(format: ObjectFormat, kind: "tree" | "blob" | "commit" | "tag", length: number) {
  return createHash(format).update(`${kind} ${length}\0`);
}

function verifyObject(format: ObjectFormat, kind: "blob" | "commit" | "tag", oid: string, body: Uint8Array) {
  if (objectHash(format, kind, body.length).update(body).digest("hex") !== oid) {
    throw new ForgePageError(`mismatched Git ${kind} identity`);
  }
}

/** The capabilities row carries the format even when the resulting ref map is empty. */
export function detectObjectFormat(input: ReadonlyMap<string, string> | string): ObjectFormat {
  const oid = typeof input === "string" ? input : input.values().next().value;
  if (oid?.length === 64) return "sha256";
  if (oid?.length === 40) return "sha1";
  throw new ForgePageError("missing or invalid Git object format");
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw new ForgePageError("invalid hex bytes");
  return Buffer.from(hex, "hex");
}

export function strToHex(text: string): string {
  return bytesToHex(utf8Enc.encode(text));
}

export function hexToStr(hex: string): string {
  return utf8Text.decode(hexToBytes(hex));
}

function postForm(
  forge: Forge,
  path: string,
  fields: Record<string, string | undefined>,
  { byteLimit = MAX_BROWSE_REPLY, retry503 = true }: { byteLimit?: number; retry503?: boolean } = {},
) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined) params.set(k, v);
  }
  return readJsonText(forge, path, byteLimit, { form: params.toString(), retry503 });
}

export class ForgeHttpError extends Error {
  readonly status: number;
  readonly path: string;
  readonly body: string;
  readonly code?: string;

  constructor(path: string, status: number, body: string) {
    let code: string | undefined;
    try {
      const parsed = JSON.parse(body) as { code?: unknown; error?: unknown };
      if (typeof parsed.code === "string") code = parsed.code;
      else if (typeof parsed.error === "string") code = parsed.error;
    } catch {
      // Non-JSON error body.
    }
    super(`forge ${path}: ${status} ${body.slice(0, 300)}`);
    this.name = "ForgeHttpError";
    this.status = status;
    this.path = path;
    this.body = body;
    this.code = code;
  }
}

async function postFormJson<T>(forge: Forge, path: string, fields: Record<string, string | undefined>, byteLimit?: number): Promise<T> {
  const { response: r, body } = await postForm(forge, path, fields, { byteLimit });
  if (!r.ok) throw new ForgeHttpError(path, r.status, body);
  return snapshotJson(body, fields.expected_head, fields.expected_ref_tip);
}

// HTTP_SOURCE_API.md bounds the form independently of the item count and decoded blob sizes.
const MAX_FORM_BYTES = 256 * 1024;
const MAX_BROWSE_REPLY = 16 * 1024 * 1024;

// Only the item count changes on a retry. Keep the cursor and all selection fields pinned.
async function browsePage<T>(count: number, read: (count: number) => Promise<T>, growth?: PageGrowth) {
  let divisor = 2;
  for (;;) {
    try {
      return { page: await read(count), count };
    } catch (error) {
      if (!(error instanceof ForgeHttpError) || error.status !== 413 || count <= 1) throw error;
      const metadata = error.path === "/api/v1/source/commit-range" && error.code === "commit_metadata_bytes_limit_exceeded";
      if (error.code !== "resource_limit" && !metadata) throw error;
      count = Math.max(1, Math.floor(count / divisor));
      // Repeatedly serializing a large prefix can cost more than reading
      // the whole tail. Cut faster only on walks that can grow back.
      if (growth) {
        growth.refused();
        divisor *= 2;
      }
    }
  }
}

async function browseBatch<T>(
  forge: Forge, path: string, fields: [string, string][], key: "path_hex" | "commit", values: string[],
) {
  const params = new URLSearchParams(fields);
  // URLSearchParams produces ASCII and the repeated fields contain only lowercase hex.
  // Account for every '&', field name and '=' before sending even the first request.
  let length = params.toString().length;
  let fit = 0;
  for (const value of values) {
    if (!value || value.length > 8192 || /[^0-9a-f]/.test(value)) throw new ForgePageError("invalid batch coordinate");
    length += key.length + 2 + value.length;
    if (length > MAX_FORM_BYTES) break;
    fit++;
  }
  if (!fit) throw new ForgePageError("batch coordinate exceeds form limit");
  const { page, count } = await browsePage(fit, async n => {
    const form = new URLSearchParams(fields);
    for (let i = 0; i < n; i++) form.append(key, values[i]!);
    const { response, body } = await readJsonText(forge, path, MAX_BROWSE_REPLY, { form: form.toString() });
    if (!response.ok) throw new ForgeHttpError(path, response.status, body);
    const tip = params.get("expected_ref_tip") ?? params.get("expected_commit");
    return snapshotJson<T>(body, params.get("expected_head") ?? undefined, tip ?? undefined);
  });
  return { page, requested: values.slice(0, count) };
}

function parsePerson(raw: string): Person {
  const m = raw.match(/^(.*?) <([^>]*)> (-?\d+) ([+-]\d{4})$/);
  if (!m) return { name: raw, email: "", time: 0, tz: "+0000" };
  return { name: m[1]!, email: m[2]!, time: Number(m[3]), tz: m[4]! };
}

/** Parses raw Git commit body bytes into the viewer's `Commit` structure. */
export function parseCommitBody(oid: string, raw: Uint8Array): Commit {
  const text = utf8Text.decode(raw);
  const split = text.indexOf("\n\n");
  const headerPart = split < 0 ? text.replace(/\n$/, "") : text.slice(0, split);
  const msgPart = (split < 0 ? "" : text.slice(split + 2)).replace(/\n+$/, "");
  let tree: string | undefined;
  let field: string | undefined;
  const parents: string[] = [];
  let author: Person = { name: "", email: "", time: 0, tz: "+0000" };
  let committer: Person = { name: "", email: "", time: 0, tz: "+0000" };
  for (const line of headerPart.split("\n")) {
    if (line.startsWith(" ")) {
      if (!field || field === "tree" || field === "parent") throw new ForgePageError("invalid commit header continuation");
      continue; // Opaque continuation such as a signature.
    }
    const sp = line.indexOf(" ");
    if (sp < 1) throw new ForgePageError("malformed commit header");
    field = line.slice(0, sp);
    const val = line.slice(sp + 1);
    // Like the native source reader, normalize only parsed edges. The object
    // hash covers the original body, including the spelling of these IDs.
    if (field === "tree") {
      if (tree !== undefined) throw new ForgePageError("duplicate commit tree");
      tree = val.toLowerCase();
    } else if (field === "parent") parents.push(val.toLowerCase());
    else if (field === "author") author = parsePerson(val);
    else if (field === "committer") committer = parsePerson(val);
  }
  if (!tree) throw new ForgePageError("missing commit tree");
  const nl = msgPart.indexOf("\n");
  return {
    oid,
    tree,
    parents,
    author,
    committer,
    subject: nl < 0 ? msgPart : msgPart.slice(0, nl),
    body: nl < 0 ? "" : msgPart.slice(nl + 1).replace(/^\n+/, ""),
  };
}

interface RefRead extends SourceSelection {
  type: string;
  read_only: boolean;
  transaction_created: boolean;
  published: boolean;
}

function refSelection(page: RefRead, type: string, expected?: SourceSelection) {
  if (page.type !== type || page.read_only !== true || page.transaction_created !== false || page.published !== false) {
    throw new ForgePageError("invalid ref observation");
  }
  return sourceSelection(page, expected, "ref");
}

interface BrowseRead extends RefRead {
  ref: string | null;
  ref_hex: string;
  source_ref_tip: string;
}

// The repository selection spans all readers. The branch and its tip belong
// to this walk only, since other branches can share a commit at the same head.
function browseSelection(
  page: BrowseRead, type: string, params: { ref: SourceRef; format: ObjectFormat }, expected?: SourceSelection,
) {
  const selection = refSelection(page, type, expected);
  const text = typeof params.ref === "string" ? params.ref : null;
  if (page.object_format !== params.format || page.ref !== text || page.ref_hex !== refHexOf(params.ref) ||
      !validOid(params.format, page.source_ref_tip)) {
    throw new ForgePageError("mismatched source ref or tip");
  }
  return selection;
}

interface RefPage extends RefRead {
  namespace: string;
  direct_refs_only: boolean;
  cursor_encoding: string;
  after: string | null;
  limit: number;
  next_after: string | null;
  refs: { ref: string | null; ref_hex: string; object_id: string }[];
}

// An unchanged default tip proves nothing about other names, even those pointing at a known commit.
// Strict native byte order plus matching every row and the final count proves set equality.
async function checkInventory(forge: Forge, ad: Advertisement, selection: SourceSelection) {
  const total = ad.refs.size - Number(ad.refs.has("HEAD")) + (ad.byteRefs?.size ?? 0);
  const verified: { name: SourceRef; oid: string; peeled?: string }[] = [];
  let after: string | undefined;
  let limit = 100;
  for (;;) {
    let page: RefPage;
    try {
      page = await postFormJson<RefPage>(forge, "/api/v1/source/refs", {
        object_format: selection.object_format, expected_head: selection.snapshot_token,
        namespace: "all", cursor_encoding: "hex", limit: String(limit), after,
      }, 1024 * 1024);
    } catch (error) {
      if (error instanceof ForgeHttpError && error.status === 413 && error.code === "resource_limit" && limit > 1) {
        limit = Math.floor(limit / 2);
        continue;
      }
      throw error;
    }
    refSelection(page, "source_refs", selection);
    if (page.namespace !== "all" || page.direct_refs_only !== true || page.cursor_encoding !== "hex" ||
        page.after !== (after ?? null) || page.limit !== limit || !Array.isArray(page.refs) ||
        page.refs.length !== Math.min(limit, total - verified.length)) {
      throw new ForgePageError("mismatched ref inventory");
    }
    for (const row of page.refs) {
      if (typeof row?.ref_hex !== "string" || row.ref_hex.length > 2048 || row.ref_hex <= (after ?? "") ||
          !validOid(selection.object_format, row.object_id)) {
        throw new ForgePageError("mismatched advertised ref");
      }
      if (row.ref === null) {
        const direct = ad.byteRefs?.get(row.ref_hex);
        if (direct?.oid !== row.object_id) throw new ForgePageError("mismatched advertised ref");
        verified.push({ name: { hex: row.ref_hex }, oid: direct.oid, peeled: direct.peeled });
      } else {
        if (typeof row.ref !== "string" || !row.ref.startsWith("refs/") || strToHex(row.ref) !== row.ref_hex ||
            ad.refs.get(row.ref) !== row.object_id) throw new ForgePageError("mismatched advertised ref");
        verified.push({ name: row.ref, oid: row.object_id, peeled: ad.peeled?.get(row.ref) });
      }
      after = row.ref_hex;
    }
    if (page.next_after !== (verified.length === total ? null : after)) throw new ForgePageError("invalid ref continuation");
    if (page.next_after === null) return verified;
  }
}

interface TagRead extends RefRead {
  ref_hex: string;
  object_id: string;
  peeled_object: string;
  peeled_kind: "commit" | "tree" | "blob";
  signature_verified: false;
  tagger_is_authenticated_principal: false;
  annotation_count: number;
  annotations: { object_id: string; target: string; target_kind: string; body_bytes: number; body_hex: string;
    signature: "absent" | "opaque_unverifiable"; signature_verified: false }[];
}

// Imported messages are arbitrary bytes. Keep only complete, displayable first lines.
function tagSubject(body: Buffer, start: number, budget: number) {
  const newline = body.indexOf(10, start);
  const line = body.subarray(start, newline < 0 ? body.length : newline);
  if (line.length > Math.min(256, budget) || line.includes(0)) return null;
  const text = line.toString("utf8");
  return Buffer.from(text).equals(line) ? text.trim() : null;
}

// The outer tag's Git ID commits to every target link. Check the original bytes before rendering a peel.
function checkTag(tag: TagRead, refHex: string, oid: string, peeled: string | undefined, budget: number) {
  const format = tag.object_format;
  if (tag.ref_hex !== refHex || tag.object_id !== oid || !validOid(format, tag.peeled_object) ||
      tag.signature_verified !== false || tag.tagger_is_authenticated_principal !== false ||
      (peeled !== undefined && peeled !== tag.peeled_object) || !["blob", "tree", "commit"].includes(tag.peeled_kind) ||
      !Array.isArray(tag.annotations) || tag.annotation_count !== tag.annotations.length || tag.annotation_count > 64) {
    throw new ForgePageError("mismatched advertised tag");
  }
  let expected = oid;
  let subject: string | null = "";
  let remaining = 4 * 1024 * 1024;
  for (const [i, entry] of tag.annotations.entries()) {
    const kind = i + 1 === tag.annotation_count ? tag.peeled_kind : "tag";
    if (entry?.object_id !== expected || !validOid(format, entry.target) || entry.target_kind !== kind ||
        entry.signature_verified !== false || (entry.signature !== "absent" && entry.signature !== "opaque_unverifiable") ||
        !Number.isSafeInteger(entry.body_bytes) || entry.body_bytes < 1 || entry.body_bytes > Math.min(remaining, 1024 * 1024) ||
        typeof entry.body_hex !== "string" || entry.body_hex.length !== entry.body_bytes * 2) {
      throw new ForgePageError("invalid tag chain");
    }
    const body = Buffer.from(hexToBytes(entry.body_hex));
    verifyObject(format, "tag", expected, body);
    // Match parse_annotated_tag's import profile. Only the two target fields must be unique and unfolded.
    const separator = body.indexOf("\n\n");
    const headers = body.toString("latin1", 0, separator < 0 ? body.length : separator);
    if (i === 0 && separator >= 0) subject = tagSubject(body, separator + 2, budget);
    const targets = new Map<string, string>();
    let targetField = false;
    for (const line of headers.split("\n")) {
      if (targetField && line.startsWith(" ")) throw new ForgePageError("folded tag target");
      const space = line.indexOf(" ");
      const key = space < 0 ? "" : line.slice(0, space);
      targetField = key === "object" || key === "type";
      if (!targetField) continue;
      if (targets.has(key)) throw new ForgePageError("duplicate tag target");
      targets.set(key, line.slice(space + 1));
    }
    if (targets.get("object") !== entry.target || targets.get("type") !== kind) {
      throw new ForgePageError("mismatched tag edge");
    }
    remaining -= entry.body_bytes;
    expected = entry.target;
  }
  if (expected !== tag.peeled_object) throw new ForgePageError("mismatched tag target");
  return { kind: tag.peeled_kind, target: expected, depth: tag.annotation_count, subject };
}

// Native RefName syntax is defined in ASCII. Callers bound the original bytes.
function validRefName(name: string) {
  return name.startsWith("refs/") && !/[\x00-\x20\x7f~^:?*\[\\]/.test(name) &&
    !name.includes("..") && !name.includes("@{") && !name.endsWith(".") &&
    name.split("/").every(part => part !== "" && !part.startsWith(".") && !part.endsWith(".lock"));
}

function validBranchRef(name: string) {
  return name.startsWith("refs/heads/") && validRefName(name);
}

/** Bind the clone advertisement and direct refs to one authenticated symbolic HEAD.
 * Without a tree to pin, only a named, explicitly unborn branch can select the snapshot. */
export async function resolveForgeRefs(
  forge: Forge,
  ad: Advertisement,
  expected: SourceSelection | undefined,
  repositoryId: string,
) {
  const { format } = ad;
  const expectedHead = expected?.snapshot_token;
  const path = "/api/v1/default-branch";
  const query = expectedHead === undefined ? path : `${path}?${new URLSearchParams({ expected_head: expectedHead })}`;
  const { response, body } = await readJsonText(forge, query, 32 * 1024);
  if (!response.ok) throw new ForgeHttpError(path, response.status, body);
  const branch = snapshotJson<RefRead & { default_reference_hex: string | null; tip: string | null; unborn: boolean }>(body, expectedHead);
  const selection = refSelection(branch, "default_branch", expected);
  const hex = branch.default_reference_hex;
  if (typeof hex !== "string" || hex.length > 2 * 1024) throw new ForgePageError("missing or oversized default ref");
  const defaultRef = hexToStr(hex);
  if (selection.repository_id !== repositoryId || selection.object_format !== format ||
      !validBranchRef(defaultRef) ||
      strToHex(defaultRef) !== hex || (ad.head !== undefined && defaultRef !== ad.head)) {
    throw new ForgePageError("mismatched default ref");
  }
  if (expectedHead === undefined) {
    if (branch.unborn !== true || branch.tip !== null || ad.refs.has("HEAD") || ad.refs.has(defaultRef)) {
      throw new ForgePageError("inconsistent unborn default ref");
    }
  } else if (branch.unborn !== false || defaultRef !== (ad.head ?? "refs/heads/main") ||
      !ad.refs.has(defaultRef) || branch.tip !== ad.refs.get(defaultRef)) {
    throw new ForgePageError("mismatched default ref");
  }
  const refs: ForgeRef[] = [];
  let previewBytes = 1024 * 1024;
  for (const { name, oid, peeled } of await checkInventory(forge, ad, selection)) {
    if (refStartsWith(name, "refs/tags/")) {
      const refHex = refHexOf(name);
      const tag = await postFormJson<TagRead>(forge, "/api/v1/source/tags/inspect", {
        object_format: format, ref_hex: refHex, expected_head: selection.snapshot_token, expected_object: oid,
      }, 12 * 1024 * 1024);
      refSelection(tag, "source_tag", selection);
      const inspected = checkTag(tag, refHex, oid, peeled, previewBytes);
      if (inspected.subject) previewBytes -= Buffer.byteLength(inspected.subject);
      refs.push({ name, oid, tag: inspected });
    } else {
      refs.push({ name, oid });
    }
  }
  return { refs, selection, defaultRef };
}

const sourceKinds = new Map([
  ["100644", "file"], ["100755", "executable"], ["120000", "symlink"], ["040000", "directory"], ["160000", "gitlink"],
]);

/** Check the complete listing against the tip commit, independently of display and pagination order. */
export function verifyTree(
  format: ObjectFormat,
  root: string,
  byPath: ReadonlyMap<string, TreeEntry>,
  children: ReadonlyMap<string, readonly TreeEntry[]>,
) {
  const oidBytes = format === "sha1" ? 20 : 32;
  // Git trees commit to mode, name and OID. Size comes from the listing.
  // One blob can have many names and modes, but only one byte length.
  const sizes = new Map<string, number>();
  for (const [dir, entries] of children) {
    // Git compares raw basenames with a virtual slash for trees. The stored mode has no leading zero.
    let length = 0;
    const rows = entries.map(entry => {
      if (entry.type === "blob") {
        const size = sizes.get(entry.oid);
        if (size !== undefined && size !== entry.size) throw new ForgePageError("conflicting blob sizes");
        sizes.set(entry.oid, entry.size);
      }
      const name = entry.path.slice(dir ? dir.length + 1 : 0);
      const raw = componentBytes(name);
      const mode = entry.type === "tree" ? "40000 " : entry.mode + " ";
      length += mode.length + raw.length + 1 + oidBytes;
      return { mode, raw, order: entry.type === "tree" ? Buffer.concat([raw, Buffer.of(47)]) : raw, oid: entry.oid };
    });
    rows.sort((a, b) => Buffer.compare(a.order, b.order));
    const hash = objectHash(format, "tree", length);
    for (const row of rows) hash.update(row.mode).update(row.raw).update("\0").update(row.oid, "hex");
    if (hash.digest("hex") !== (dir ? byPath.get(dir)?.oid : root)) throw new ForgePageError("mismatched Git tree identity");
  }
}

/** Paginates `POST /api/v1/source/whole-tree` into the full `TreeEntry[]` list for a ref/commit. */
export async function wholeTree(
  forge: Forge,
  params: {
    ref: string;
    format: ObjectFormat;
    expectedHead?: string;
    expectedRefTip?: string;
    atCommit?: string;
    /** The page generator can consume lossless path keys. Text callers must never get an escaped alias. */
    pathMode?: "utf8" | "lossless";
    limit?: number;
  },
): Promise<{ selection: SourceSelection; snapshotToken: string; sourceRefTip: string; rootTree: string; entries: TreeEntry[] }> {
  const entries: TreeEntry[] = [];
  let selection: SourceSelection | undefined;
  let rootTree: string | undefined;
  let snapshotToken = params.expectedHead;
  let sourceRefTip = params.expectedRefTip;
  let afterPathHex: string | undefined;
  let previous: Buffer | undefined;
  let limit = params.limit ?? 2000;
  const growth = new PageGrowth(limit);
  for (;;) {
    const { page, count } = await browsePage(limit, n => postFormJson<BrowseRead & {
      commit: string;
      root_tree: string;
      entries: { path_hex: string; mode: string; kind: string; object_id: string; size: number | null }[];
      next_after_path_hex: string | null;
    }>(forge, "/api/v1/source/whole-tree", {
      object_format: params.format,
      ref_hex: strToHex(params.ref),
      expected_head: snapshotToken,
      expected_ref_tip: sourceRefTip,
      at_commit: params.atCommit,
      after_path_hex: afterPathHex,
      limit: String(n),
      include_blob_sizes: "true",
    }, MAX_BROWSE_REPLY), growth);
    selection = browseSelection(page, "source_whole_tree", params, selection);
    snapshotToken ??= page.snapshot_token;
    sourceRefTip ??= page.source_ref_tip;
    if (page.commit !== (params.atCommit ?? sourceRefTip)) throw new ForgePageError("mismatched tree commit");
    rootTree ??= page.root_tree;
    if (page.root_tree !== rootTree || !validOid(params.format, rootTree)) throw new ForgePageError("mismatched root tree");
    if (!Array.isArray(page.entries) || page.entries.length > count) throw new ForgePageError("invalid tree page count");
    if (afterPathHex && !page.entries.length) throw new ForgePageError("empty tree continuation");
    let pathBytes = 0;
    for (const e of page.entries) {
      const { path, key } = browsePath(e?.path_hex, previous);
      pathBytes += e.path_hex.length;
      if (params.pathMode !== "lossless" && hasBytePath(path)) throw new ForgePageError("unsupported non-UTF-8 tree path");
      previous = key;
      const type: TreeEntry["type"] = e.kind === "directory" ? "tree" : e.kind === "gitlink" ? "commit" : "blob";
      if (!validOid(params.format, e.object_id) || !sourceKinds.has(e.mode) || sourceKinds.get(e.mode) !== e.kind ||
          (type === "blob" ? e.size === null || !Number.isSafeInteger(e.size) || e.size < 0 : e.size !== null)) {
        throw new ForgePageError("invalid source tree entry");
      }
      entries.push({
        mode: e.mode,
        type,
        oid: e.object_id,
        size: e.size === null ? -1 : e.size,
        path,
      });
    }
    if (page.next_after_path_hex === null) break;
    if (!page.entries.length || page.next_after_path_hex !== page.entries.at(-1)?.path_hex) {
      throw new ForgePageError("invalid tree path continuation");
    }
    afterPathHex = page.next_after_path_hex;
    limit = growth.next(count, page.entries.length === count && pathBytes < MAX_BROWSE_REPLY / 2);
  }
  return { selection, snapshotToken, sourceRefTip, rootTree, entries };
}

const SERVER_MAX_LAST_CHANGES_TREE_ENTRIES = 500_000;
const SERVER_MAX_LAST_CHANGES_RESOLVED = 250_000;

interface LastChangesPage extends BrowseRead {
  start_commit: string;
  entries: { path_hex: string; commit_id: string }[];
  next_after_path_hex: string | null;
  next_commit: string | null;
  next_cursor: string | null;
  root_reached: boolean;
  commits_scanned: number;
  tree_entries_visited: number;
}

function browsePath(hex: string, previous?: Buffer) {
  if (typeof hex !== "string" || !hex || hex.length > 8192 || hex.length % 2 || /[^0-9a-f]/.test(hex)) {
    throw new ForgePageError("invalid tree path bytes");
  }
  const key = Buffer.from(hex, "hex");
  if (key.includes(0)) throw new ForgePageError("invalid tree path");
  const path = pathKey(key);
  if (path.split("/").some(part => !part || part === "." || part === "..")) {
    throw new ForgePageError("invalid tree path");
  }
  // Native cmp_path_components orders a/b before a.ext. NUL sorts before every legal name byte.
  for (let i = 0; i < key.length; i++) if (key[i] === 47) key[i] = 0;
  if (previous && previous.compare(key) >= 0) throw new ForgePageError("invalid tree path order");
  return { key, path };
}

/**
 * Paginates `POST /api/v1/source/last-changes` across commit windows and pages.
 *
 * Retry oversized replies with fewer rows. For a scan budget refusal, restart the window with
 * fewer commits, then try the server ceiling for a single dense commit. With `stopWhenResolved`,
 * return only the requested tip paths and require a result for each one.
 */
export async function forgeLastChanges(
  forge: Forge,
  params: {
    ref: string;
    format: ObjectFormat;
    expectedHead: string;
    expectedRefTip: string;
    maxCommits?: number;
    maxTreeEntries?: number;
    limit?: number;
    /** Pass the verified commitRange rows to also check tree changes at window boundaries. */
    firstParents?: readonly string[] | readonly Pick<Commit, "oid" | "tree">[];
    selection?: SourceSelection;
    stopWhenResolved?: ReadonlyMap<string, unknown> | ReadonlySet<string>;
    onProgress?: (stats: {
      windows: number;
      commitsScanned: number;
      resolved: number;
      remainingTipPaths?: number;
      windowCommits: number;
    }) => void;
  },
): Promise<Map<string, string>> {
  const last = new Map<string, string>();
  const { firstParents, stopWhenResolved: tipPaths } = params;
  const idAt = (i: number) => {
    const row = firstParents?.[i];
    return typeof row === "string" ? row : row?.oid;
  };
  const refHex = strToHex(params.ref);
  const cursors = new Set<string>();
  const starts = new Set([params.expectedRefTip]);
  let selection = params.selection;
  let start = params.expectedRefTip;
  let cursor: string | undefined;
  let windowCommits = Math.max(1, params.maxCommits ?? 128);
  const maxWindowCommits = Math.max(windowCommits, 2048);
  let maxTreeEntries = Math.min(
    SERVER_MAX_LAST_CHANGES_TREE_ENTRIES,
    Math.max(1, params.maxTreeEntries ?? SERVER_MAX_LAST_CHANGES_TREE_ENTRIES),
  );
  let maxResolved = 100_000;
  let limit = params.limit ?? 5000;
  const growth = new PageGrowth(limit);
  let windows = 0;
  let total = 0;

  windows: for (;;) {
    // Changing a scan budget can change the entire window. Only merge fully drained windows.
    const staged = new Map<string, string>();
    let after: string | undefined;
    let previous: Buffer | undefined;
    // Lower positions are newer. Null marks a commit that changed no path.
    let positions: Map<string, number | null> | undefined;
    let scanned = 0;
    let visited = 0;
    let root = false;
    let rows = 0;
    let page: LastChangesPage;
    for (;;) {
      try {
        const reply = await browsePage(limit, n => postFormJson<LastChangesPage>(forge, "/api/v1/source/last-changes", {
          object_format: params.format,
          ref_hex: refHex,
          expected_head: params.expectedHead,
          expected_ref_tip: params.expectedRefTip,
          cursor,
          after_path_hex: after,
          max_commits: String(windowCommits),
          max_tree_entries: String(maxTreeEntries),
          max_resolved_entries: String(maxResolved),
          limit: String(n),
        }, MAX_BROWSE_REPLY), growth);
        page = reply.page;
        limit = reply.count;
      } catch (err) {
        if (!(err instanceof ForgeHttpError) || err.status !== 413) throw err;
        if (err.code !== "tree_entries_limit_exceeded" && err.code !== "last_changes_entries_limit_exceeded") throw err;
        if (windowCommits > 1) {
          windowCommits = Math.floor(windowCommits / 2);
        } else if (err.code === "tree_entries_limit_exceeded" && maxTreeEntries < SERVER_MAX_LAST_CHANGES_TREE_ENTRIES) {
          maxTreeEntries = SERVER_MAX_LAST_CHANGES_TREE_ENTRIES;
        } else if (err.code === "last_changes_entries_limit_exceeded" && maxResolved < SERVER_MAX_LAST_CHANGES_RESOLVED) {
          maxResolved = SERVER_MAX_LAST_CHANGES_RESOLVED;
        } else {
          throw err;
        }
        continue windows;
      }

      selection = browseSelection(page, "source_last_changes", params, selection);
      if (page.start_commit !== start || !validOid(params.format, start) || !Array.isArray(page.entries) ||
          page.entries.length > limit || rows + page.entries.length > maxResolved) {
        throw new ForgePageError("mismatched last-change page");
      }
      rows += page.entries.length;
      if (after === undefined) {
        scanned = page.commits_scanned;
        visited = page.tree_entries_visited;
        root = page.root_reached;
        const end = total + scanned;
        if (!Number.isSafeInteger(scanned) || scanned < 1 || scanned > windowCommits ||
            !Number.isSafeInteger(visited) || visited < 0 || visited > maxTreeEntries || typeof root !== "boolean" ||
            (firstParents && (idAt(total) !== start || end > firstParents.length || root !== (end === firstParents.length)))) {
          throw new ForgePageError("invalid last-change window");
        }
        if (firstParents) {
          positions = new Map();
          for (let i = total; i < end; i++) {
            // The first parent can be just beyond this scan, even for a merge.
            const commit = firstParents[i]!;
            const parent = firstParents[i + 1];
            const unchanged = typeof commit !== "string" && typeof parent === "object" && commit.tree === parent.tree;
            positions.set(idAt(i)!, unchanged ? null : i);
          }
        }
      } else if (page.commits_scanned !== scanned || page.tree_entries_visited !== visited || page.root_reached !== root ||
                 !page.entries.length) {
        throw new ForgePageError("inconsistent last-change window");
      }
      let pathBytes = 0;
      for (const e of page.entries) {
        const position = positions?.get(e?.commit_id);
        if (!validOid(params.format, e?.commit_id) || (positions && position === undefined)) {
          throw new ForgePageError("commit outside last-change window");
        }
        if (position === null) throw new ForgePageError("last-change commit has unchanged tree");
        const { key, path } = browsePath(e.path_hex, previous);
        pathBytes += e.path_hex.length;
        previous = key;
        if ((tipPaths ? !tipPaths.has(path) : hasBytePath(path)) || last.has(path)) continue;
        // Native component order puts the directory before its children.
        // It changed with this child or more recently, possibly in a newer window.
        const slash = path.lastIndexOf("/");
        if (slash >= 0 && tipPaths && positions && position !== undefined) {
          const parent = path.slice(0, slash);
          if (tipPaths.has(parent) && !last.has(parent)) {
            const id = staged.get(parent);
            const parentPosition = id === undefined ? undefined : positions.get(id);
            if (parentPosition == null || parentPosition > position) throw new ForgePageError("inconsistent last-change parent");
          }
        }
        staged.set(path, e.commit_id);
      }
      if (page.next_after_path_hex === null) break;
      if (page.entries.length !== limit || page.next_after_path_hex !== page.entries.at(-1)?.path_hex ||
          page.next_commit !== null || page.next_cursor !== null) {
        throw new ForgePageError("invalid last-change path continuation");
      }
      after = page.next_after_path_hex;
      limit = growth.next(limit, pathBytes < MAX_BROWSE_REPLY / 2);
    }

    if (root) {
      if (page.next_commit !== null || page.next_cursor !== null) throw new ForgePageError("last-change continuation past root");
    } else {
      const next = page.next_commit;
      if (!next || !validOid(params.format, next) || (firstParents && next !== idAt(total + scanned)) ||
          typeof page.next_cursor !== "string" || page.next_cursor.length > 256) {
        throw new ForgePageError("invalid last-change history continuation");
      }
      start = continuation(next, starts);
      cursor = continuation(page.next_cursor, cursors);
    }
    for (const [path, oid] of staged) last.set(path, oid);
    total += scanned;
    const remainingTipPaths = tipPaths && tipPaths.size - last.size;
    windows++;
    params.onProgress?.({ windows, commitsScanned: total, resolved: last.size, remainingTipPaths, windowCommits });
    if (remainingTipPaths === 0) return last;
    if (root) {
      if (tipPaths) throw new ForgePageError("missing last-change for a live path");
      return last;
    }

    // Grow the window back gradually on sparse segments.
    if (windowCommits < maxWindowCommits && scanned >= windowCommits && visited * 4 < maxTreeEntries) {
      windowCommits = Math.min(maxWindowCommits, windowCommits * 2);
    }
  }
}

/** Paginates `POST /api/v1/source/commit-range` along first-parent history. */
export async function commitRange(
  forge: Forge,
  params: {
    ref: SourceRef;
    format: ObjectFormat;
    selection?: SourceSelection;
    expectedHead?: string;
    expectedRefTip?: string;
    /** A verified merge parent reached through this ref. The ref tip stays pinned. */
    startCommit?: string;
    stopCommit?: string;
    stopWhenKnown?: ReadonlyMap<string, unknown> | ReadonlySet<string>;
    limit?: number;
    maxTotal?: number;
  },
): Promise<{ snapshotToken: string; sourceRefTip: string; commits: Commit[] }> {
  const commits: Commit[] = [];
  if (params.maxTotal !== undefined && (!Number.isSafeInteger(params.maxTotal) || params.maxTotal < 1)) {
    throw new ForgePageError("invalid history bound");
  }
  if (params.startCommit !== undefined && (!params.expectedHead || !params.expectedRefTip ||
      !validOid(params.format, params.startCommit))) throw new ForgePageError("invalid or unpinned history start");
  let selection = params.selection;
  let expected: string | undefined;
  let snapshotToken = params.expectedHead;
  let sourceRefTip = params.expectedRefTip;
  let cursor: string | undefined;
  const cursors = new Set<string>();
  // Short merged branches often rejoin already fetched history within a few commits.
  // Start small there, then grow on verified full pages that have room.
  const ceiling = params.limit ?? 500;
  const growth = new PageGrowth(ceiling);
  let pageLimit = params.startCommit ? Math.min(16, ceiling) : ceiling;
  for (;;) {
    const remaining = params.maxTotal === undefined ? pageLimit : Math.min(pageLimit, params.maxTotal - commits.length);
    if (remaining <= 0) break;
    const { page, count } = await browsePage(remaining, n => postFormJson<BrowseRead & {
      start_commit: string;
      stop_commit: string | null;
      commits: { object_id: string; tree_id: string; parents: string[]; body_hex: string }[];
      next_commit: string | null;
      next_cursor: string | null;
      root_reached: boolean;
      stop_reached: boolean;
    }>(forge, "/api/v1/source/commit-range", {
      object_format: params.format,
      ref_hex: refHexOf(params.ref),
      expected_head: snapshotToken,
      expected_ref_tip: sourceRefTip,
      start_commit: cursor ? undefined : params.startCommit,
      cursor,
      stop_commit: params.stopCommit,
      limit: String(n),
      // Each raw byte needs two hex digits. Refuse an impossible reply
      // during the native walk, before constructing its JSON body.
      max_metadata_bytes: String(MAX_BROWSE_REPLY / 2),
    }, MAX_BROWSE_REPLY), growth);
    selection = browseSelection(page, "source_commit_range", params, selection);
    snapshotToken ??= page.snapshot_token;
    sourceRefTip ??= page.source_ref_tip;
    if (!cursor) expected = params.startCommit ?? sourceRefTip;
    if (page.start_commit !== expected || page.stop_commit !== (params.stopCommit ?? null)) {
      throw new ForgePageError("mismatched history bounds");
    }
    if (!Array.isArray(page.commits) || page.commits.length > count) throw new ForgePageError("commit range exceeded requested count");
    let joined = false;
    let bodyBytes = 0;
    for (const row of page.commits) {
      if (!expected || row.object_id !== expected || row.object_id === params.stopCommit) {
        throw new ForgePageError("mismatched first-parent history");
      }
      const body = hexToBytes(row.body_hex);
      bodyBytes += row.body_hex.length;
      verifyObject(params.format, "commit", expected, body);
      const commit = parseCommitBody(expected, body);
      if (!validOid(params.format, commit.tree) || row.tree_id !== commit.tree ||
          !Array.isArray(row.parents) || row.parents.length !== commit.parents.length ||
          commit.parents.some((p, i) => p !== row.parents[i] || !validOid(params.format, p))) {
        throw new ForgePageError("invalid commit tree or parent");
      }
      // Check the entire returned page, even when some of its suffix is already known.
      if (params.stopWhenKnown?.has(row.object_id)) joined = true;
      if (!joined) commits.push(commit);
      expected = commit.parents[0];
    }
    const stopped = expected !== undefined && expected === params.stopCommit;
    if (page.root_reached !== (expected === undefined) || page.stop_reached !== stopped ||
        page.next_commit !== (stopped ? null : expected ?? null)) {
      throw new ForgePageError("inconsistent commit continuation");
    }
    if (page.root_reached || stopped) {
      if (page.next_cursor !== null) throw new ForgePageError("unexpected terminal continuation");
      break;
    }
    if (!page.commits.length) throw new ForgePageError("commit continuation made no progress");
    cursor = continuation(page.next_cursor, cursors);
    if (joined || (expected && params.stopWhenKnown?.has(expected))) break;
    // A short side branch can rejoin known history on its next read.
    // Keep the reduced size for that read, then resume normal growth.
    const reducedBranch = params.stopWhenKnown !== undefined && count < remaining;
    pageLimit = growth.next(count, !reducedBranch && page.commits.length === count && bodyBytes < MAX_BROWSE_REPLY / 2);
  }
  return { snapshotToken: snapshotToken!, sourceRefTip: sourceRefTip!, commits };
}

/** Reads complete blob bytes for a path at the current ref tip via `POST /api/v1/source/blob`. */
export async function readBlob(
  forge: Forge,
  params: {
    ref: string;
    path: string;
    format: ObjectFormat;
    expectedHead: string;
    expectedCommit: string;
  },
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let totalLen = 0;
  let offset = 0;
  for (;;) {
    const page = await postFormJson<{
      content_hex: string;
      next_offset: number | null;
    }>(forge, "/api/v1/source/blob", {
      object_format: params.format,
      ref_hex: strToHex(params.ref),
      expected_head: params.expectedHead,
      expected_commit: params.expectedCommit,
      path_hex: strToHex(params.path),
      offset: String(offset),
      limit: String(1024 * 1024),
    });
    const part = hexToBytes(page.content_hex);
    chunks.push(part);
    totalLen += part.length;
    if (page.next_offset === null) break;
    if (!part.length || page.next_offset !== totalLen) throw new ForgePageError("invalid blob continuation");
    offset = page.next_offset;
  }
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

export const MAX_BATCH_BLOBS = 256;

// Native byte budgets can split a batch only between items. A missing suffix without a
// continuation would silently turn an omitted blob into a placeholder or leave an old diff.
function checkBatch(requested: readonly string[], returned: string[], next: number | null) {
  if (!returned.length || returned.length > requested.length ||
      next !== (returned.length === requested.length ? null : returned.length) ||
      returned.some((id, i) => id !== requested[i])) {
    throw new ForgePageError("invalid batch response order or continuation");
  }
}

/**
 * Reads many blobs at a pinned visible ref tip in bounded batches via `POST /api/v1/source/blobs`.
 * Splits on both form bytes and the 256-path ceiling, resumes on server `next_index` boundaries,
 * decodes RFC 4648 base64 payloads, and maps `too_large` entries to `null`.
 */
export async function readBlobs(
  forge: Forge,
  params: {
    ref: string;
    selection?: SourceSelection;
    paths: readonly string[];
    /** During generation the whole-tree listing is independently bound to the selected tip. */
    expectedEntries?: ReadonlyMap<string, TreeEntry>;
    format: ObjectFormat;
    expectedHead: string;
    expectedCommit: string;
    maxTotalBytes?: number;
    maxBlobBytes?: number;
  },
): Promise<Map<string, Uint8Array | null>> {
  const out = new Map<string, Uint8Array | null>();
  if (params.paths.length === 0) return out;
  let selection = params.selection;
  const blobLimit = params.maxBlobBytes ?? 10 * 1024 * 1024;
  const batchLimit = params.maxTotalBytes ?? 4 * 1024 * 1024;
  const refHex = strToHex(params.ref);
  for (let sliceStart = 0; sliceStart < params.paths.length; sliceStart += MAX_BATCH_BLOBS) {
    const keys = params.paths.slice(sliceStart, sliceStart + MAX_BATCH_BLOBS);
    const slice = keys.map(path => {
      if (hasBytePath(path) && !params.expectedEntries?.has(path)) throw new ForgePageError("unbound byte path");
      return pathHex(path);
    });
    let offset = 0;
    let limit = slice.length;
    while (offset < slice.length) {
      const chunk = slice.slice(offset, offset + limit);
      const pairs: [string, string][] = [
        ["object_format", params.format],
        ["ref_hex", refHex],
        ["expected_head", params.expectedHead],
        ["expected_commit", params.expectedCommit],
      ];
      if (params.maxTotalBytes !== undefined) pairs.push(["max_total_bytes", String(params.maxTotalBytes)]);
      if (params.maxBlobBytes !== undefined) pairs.push(["max_blob_bytes", String(params.maxBlobBytes)]);
      const { page, requested } = await browseBatch<BrowseRead & {
        commit: string;
        total_bytes: number;
        next_index: number | null;
        blobs: (
          | { path_hex: string; status: "ok"; object_id: string; mode: string; size: number; content_base64: string }
          | { path_hex: string; status: "too_large"; object_id: string; mode: string; size: number }
          | { path_hex: string; status: "not_found" | "not_a_blob" }
        )[];
      }>(forge, "/api/v1/source/blobs", pairs, "path_hex", chunk);

      selection = browseSelection(page, "source_blobs", params, selection);
      limit = requested.length;
      if (!Array.isArray(page.blobs)) throw new ForgePageError("missing blob batch");
      checkBatch(requested, page.blobs.map(item => item.path_hex), page.next_index);
      if (page.commit !== params.expectedCommit) throw new ForgePageError("mismatched blob batch commit");
      let total = 0;
      for (const [index, item] of page.blobs.entries()) {
        // checkBatch matched the exact request bytes, even after a partial batch.
        const path = keys[offset + index]!;
        if (item.status !== "ok" && item.status !== "too_large") throw new ForgePageError("missing pinned blob");
        if (!validOid(params.format, item.object_id) || !["100644", "100755", "120000"].includes(item.mode) ||
            !Number.isSafeInteger(item.size) || item.size < 0 || (item.status === "too_large") !== (item.size > blobLimit)) {
          throw new ForgePageError("invalid blob metadata");
        }
        if (params.expectedEntries) {
          const expected = params.expectedEntries.get(path);
          if (expected?.type !== "blob" || expected.oid !== item.object_id || expected.size !== item.size || expected.mode !== item.mode) {
            throw new ForgePageError("mismatched blob coordinates");
          }
        }
        if (item.status === "ok") {
          // The server permits one initial blob larger than the aggregate budget.
          total += item.size;
          if ((index > 0 && total > batchLimit) ||
              typeof item.content_base64 !== "string" || item.content_base64.length !== 4 * Math.ceil(item.size / 3)) {
            throw new ForgePageError("invalid blob length or batch budget");
          }
          const data = Buffer.from(item.content_base64, "base64");
          if (data.length !== item.size || data.toString("base64") !== item.content_base64) throw new ForgePageError("invalid blob encoding");
          verifyObject(params.format, "blob", item.object_id, data);
          out.set(path, data);
        } else {
          out.set(path, null);
        }
      }
      if (page.total_bytes !== total) throw new ForgePageError("mismatched blob batch total");
      offset += page.blobs.length;
    }
  }
  return out;
}

export interface NativeReviewHunk {
  old: { byte_start: number; byte_end: number; line_start: number; line_count: number };
  new: { byte_start: number; byte_end: number; line_start: number; line_count: number };
  before_hex: string;
  after_hex: string;
}

export interface NativeReviewEntry {
  path_hex: string;
  kind: "added" | "deleted" | "modified" | "mode_changed" | "type_changed";
  before: { object_id: string; mode: string } | null;
  after: { object_id: string; mode: string } | null;
  content:
    | { kind: "identical" }
    | { kind: "object_only" }
    | { kind: "binary"; before_bytes: number; after_bytes: number }
    | {
        kind: "text";
        additions: number;
        deletions: number;
        before_bytes: number;
        after_bytes: number;
        hunks: NativeReviewHunk[];
      };
}

function hunkLines(span: NativeReviewHunk["old"], hex: string, size: number, prior?: NativeReviewHunk["old"]) {
  if (!span || typeof hex !== "string") throw new ForgePageError("missing review hunk span");
  const { byte_start, byte_end, line_start, line_count } = span;
  const byteGap = byte_start - (prior?.byte_end ?? 0);
  const lineGap = line_start - (prior ? prior.line_start + prior.line_count : 0);
  if (![byte_start, byte_end, line_start, line_count, size].every(n => Number.isSafeInteger(n) && n >= 0) ||
      size > 1024 * 1024 || line_count > 100_000 ||
      byte_end > size || (byte_end - byte_start) * 2 !== hex.length ||
      lineGap < 0 || lineGap > byteGap || (lineGap === 0) !== (byteGap === 0) ||
      (hex.length && byte_end < size && !hex.endsWith("0a"))) {
    throw new ForgePageError("inconsistent review hunk span");
  }
  // Compare exact bytes, including the LF. Decode only for display so invalid UTF-8
  // and a change to the last newline cannot turn into equal context.
  const bytes = Buffer.from(hexToBytes(hex)).toString("latin1");
  const lines = bytes ? bytes.split(/(?<=\n)/, line_count + 1) : [];
  if (lines.length !== line_count || bytes.includes("\0")) throw new ForgePageError("inconsistent review hunk lines");
  return lines;
}

function buildHunkLines(a: string[], b: string[]): DiffLine[] {
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let aEnd = a.length;
  let bEnd = b.length;
  while (aEnd > start && bEnd > start && a[aEnd - 1] === b[bEnd - 1]) {
    aEnd--;
    bEnd--;
  }
  const out: DiffLine[] = [];
  for (let i = 0; i < start; i++) out.push({ t: " ", text: a[i]! });
  const aMid = a.slice(start, aEnd);
  const bMid = b.slice(start, bEnd);
  if (aMid.length * bMid.length <= 250_000 && aMid.length > 0 && bMid.length > 0) {
    const m = aMid.length;
    const n = bMid.length;
    const dp = new Uint32Array((m + 1) * (n + 1));
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        dp[i * (n + 1) + j] =
          aMid[i] === bMid[j]
            ? dp[(i + 1) * (n + 1) + (j + 1)]! + 1
            : Math.max(dp[(i + 1) * (n + 1) + j]!, dp[i * (n + 1) + (j + 1)]!);
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (aMid[i] === bMid[j]) {
        out.push({ t: " ", text: aMid[i]! });
        i++;
        j++;
      } else if (dp[(i + 1) * (n + 1) + j]! >= dp[i * (n + 1) + (j + 1)]!) {
        out.push({ t: "-", text: aMid[i]! });
        i++;
      } else {
        out.push({ t: "+", text: bMid[j]! });
        j++;
      }
    }
    while (i < m) out.push({ t: "-", text: aMid[i++]! });
    while (j < n) out.push({ t: "+", text: bMid[j++]! });
  } else {
    for (const line of aMid) out.push({ t: "-", text: line });
    for (const line of bMid) out.push({ t: "+", text: line });
  }
  for (let i = aEnd; i < a.length; i++) out.push({ t: " ", text: a[i]! });
  const displayed: DiffLine[] = [];
  for (const { t, text } of out) {
    const lf = text.endsWith("\n");
    const bytes = Buffer.from(lf ? text.slice(0, -1) : text, "latin1");
    const decoded = utf8Text.decode(bytes);
    const invalid = decoded.includes("\uFFFD") && !bytes.equals(Buffer.from(decoded));
    displayed.push({ t, text: invalid ? "hex " + bytes.toString("hex") : decoded.replaceAll("\r", "␍") });
    if (!lf) displayed.push({ t: "\\", text: "No newline at end of file" });
  }
  return displayed;
}

function reviewBlob(side: NativeReviewEntry["before"]) {
  return side !== null && side.mode !== "040000" && side.mode !== "160000";
}

// hunkLines has checked the spans and original hex. A gap can hide unchanged
// context, but there is no such context against an absent or empty side.
function checkReviewBlob(entry: NativeReviewEntry, side: "before" | "after", format: ObjectFormat) {
  const object = entry[side];
  const { content } = entry;
  if (!object || !reviewBlob(object) || content.kind !== "text") return;
  const before = side === "before";
  const size = before ? content.before_bytes : content.after_bytes;
  const otherSize = before ? content.after_bytes : content.before_bytes;
  const hash = objectHash(format, "blob", size);
  let end = 0;
  for (const h of content.hunks) {
    const span = before ? h.old : h.new;
    if (span.byte_start !== end) break;
    hash.update(before ? h.before_hex : h.after_hex, "hex");
    end = span.byte_end;
  }
  if (end !== size) {
    if (!otherSize) throw new ForgePageError("incomplete review blob");
    return;
  }
  if (hash.digest("hex") !== object.object_id) throw new ForgePageError("mismatched review blob");
}

/** Validate the native path list before the display layer omits directories. */
function reviewFiles(entries: NativeReviewEntry[], format: ObjectFormat, listedOnly?: string) {
  if (!Array.isArray(entries)) throw new ForgePageError("missing review entries");
  let last = "";
  for (const e of entries) {
    if (typeof e?.path_hex !== "string" || e.path_hex <= last || e.path_hex.length > 8192 ||
        e.path_hex !== e.path_hex.toLowerCase()) throw new ForgePageError("invalid review path order");
    const path = hexToStr(e.path_hex);
    if (path.includes("\0") || path.split("/").some(p => !p || p === "." || p === "..")) {
      throw new ForgePageError("invalid review path");
    }
    last = e.path_hex;
    const { before, after, content } = e;
    for (const side of [before, after]) {
      if (side !== null && (!validOid(format, side?.object_id) || !sourceKinds.has(side.mode))) {
        throw new ForgePageError("invalid review object");
      }
    }
    const kind = !before ? (after ? "added" : null) : !after ? "deleted"
      : before.mode.slice(0, 3) !== after.mode.slice(0, 3) ? "type_changed"
      : before.mode !== after.mode ? "mode_changed"
      : before.object_id !== after.object_id ? "modified" : null;
    if (!kind || kind !== e.kind) throw new ForgePageError("inconsistent review change");
    const hasBlob = reviewBlob(before) || reviewBlob(after);
    if (listedOnly || !hasBlob) {
      if (content?.kind !== "object_only") throw new ForgePageError("invalid review object listing");
    } else if (content?.kind === "identical") {
      if (!reviewBlob(before) || !reviewBlob(after) || before?.object_id !== after?.object_id) throw new ForgePageError("invalid review identity");
    } else if (content?.kind === "binary" || content?.kind === "text") {
      if (![content.before_bytes, content.after_bytes].every(n => Number.isSafeInteger(n) && n >= 0) ||
          (!reviewBlob(before) && content.before_bytes) || (!reviewBlob(after) && content.after_bytes)) {
        throw new ForgePageError("invalid review sizes");
      }
      if (content.kind === "text" && (!Array.isArray(content.hunks) || content.hunks.length > 4096 ||
          !Number.isSafeInteger(content.additions) || content.additions < 0 || content.additions > content.after_bytes ||
          !Number.isSafeInteger(content.deletions) || content.deletions < 0 || content.deletions > content.before_bytes ||
          (!content.hunks.length && (content.before_bytes || content.after_bytes)))) {
        throw new ForgePageError("invalid review text");
      }
    } else {
      throw new ForgePageError("unknown review content");
    }
  }
  const files = reviewEntriesToFileDiffs(entries, listedOnly);
  for (const entry of entries) {
    checkReviewBlob(entry, "before", format);
    checkReviewBlob(entry, "after", format);
  }
  return files;
}

function directoryOnly(e: NativeReviewEntry) {
  return (e.before === null || e.before.mode === "040000") && (e.after === null || e.after.mode === "040000");
}

/** Converts native Forge `source_commit_diff` / `source_diff` entries into viewer `FileDiff[]`. */
export function reviewEntriesToFileDiffs(entries: NativeReviewEntry[], notDrawnReason?: string): FileDiff[] {
  const files: FileDiff[] = [];
  for (const e of entries) {
    // Skip pure directory entries; files, symlinks, and gitlinks stay.
    if (directoryOnly(e)) continue;
    const path = pathKey(Buffer.from(hexToBytes(e.path_hex)));
    const status: FileDiff["status"] =
      e.kind === "added"
        ? "added"
        : e.kind === "deleted"
          ? "deleted"
          : e.kind === "mode_changed"
            ? "mode"
            : "modified";
    const file: FileDiff = {
      oldPath: path, newPath: path, status, oldMode: e.before?.mode, newMode: e.after?.mode,
      newBlob: reviewBlob(e.after) ? e.after?.object_id : undefined,
      oldGitlink: e.before?.mode === "160000" ? e.before.object_id : undefined,
      newGitlink: e.after?.mode === "160000" ? e.after.object_id : undefined,
      binary: e.content.kind === "binary", additions: 0, deletions: 0, hunks: [], omitted: 0,
    };
    if (e.content.kind === "text") {
      const { before_bytes, after_bytes } = e.content;
      file.additions = e.content.additions;
      file.deletions = e.content.deletions;
      file.hunks = e.content.hunks.map((h, i, all) => {
        if (!h?.old || !h.new) throw new ForgePageError("missing review hunk");
        const headerOldStart = h.old.line_count === 0 ? h.old.line_start : h.old.line_start + 1;
        const headerNewStart = h.new.line_count === 0 ? h.new.line_start : h.new.line_start + 1;
        return {
          header: `@@ -${headerOldStart},${h.old.line_count} +${headerNewStart},${h.new.line_count} @@`,
          oldStart: h.old.line_start + 1,
          newStart: h.new.line_start + 1,
          lines: buildHunkLines(
            hunkLines(h.old, h.before_hex, before_bytes, all[i - 1]?.old),
            hunkLines(h.new, h.after_hex, after_bytes, all[i - 1]?.new),
          ),
        };
      });
    } else if (e.content.kind === "object_only") {
      file.notDrawn = notDrawnReason;
    }
    files.push(file);
  }
  return files;
}

/**
 * A null file list denotes a path budget refusal. An empty array means zero files.
 * Fetches one commit's bounded first-parent diff from `POST /api/v1/source/commit-diff`.
 * If the diff exceeds the per-file or total line/byte ceiling (HTTP 413), falls back to
 * `paths_only=true` so changed paths are still listed cleanly without invoking stock git.
 */
export async function commitDiff(
  forge: Forge,
  params: {
    ref: string;
    format: ObjectFormat;
    expectedHead: string;
    expectedRefTip: string;
    atCommit: string;
    maxFileLines?: number;
    maxTotalLines?: number;
  },
): Promise<CommitDiff> {
  const fields = {
    object_format: params.format,
    ref_hex: strToHex(params.ref),
    expected_head: params.expectedHead,
    expected_ref_tip: params.expectedRefTip,
    at_commit: params.atCommit,
    max_file_lines: String(params.maxFileLines ?? 2000),
    max_total_lines: String(params.maxTotalLines ?? 12000),
  };
  const { response: r, body: text } = await postForm(forge, "/api/v1/source/commit-diff", fields);
  if (r.ok) {
    const parsed = snapshotJson<{ commit: string; paths_only: boolean; entries: NativeReviewEntry[] }>(text, params.expectedHead, params.expectedRefTip);
    if (parsed.commit !== params.atCommit || parsed.paths_only !== false) throw new ForgePageError("mismatched commit comparison");
    return { files: reviewFiles(parsed.entries, params.format), listedOnly: false };
  }
  if (r.status === 413) {
    const why = "This commit diff exceeded the bounded line or byte limit, so its lines are not drawn.";
    const { response: listedRes, body: listedText } = await postForm(forge, "/api/v1/source/commit-diff", {
      ...fields,
      paths_only: "true",
      max_changes: "20000",
    });
    if (listedRes.ok) {
      const listed = snapshotJson<{ commit: string; paths_only: boolean; entries: NativeReviewEntry[] }>(listedText, params.expectedHead, params.expectedRefTip);
      if (listed.commit !== params.atCommit || listed.paths_only !== true) throw new ForgePageError("mismatched commit comparison");
      return { files: reviewFiles(listed.entries, params.format, why), listedOnly: true };
    }
    if (listedRes.status === 413) return { files: null, listedOnly: true };
    throw new Error(`forge /api/v1/source/commit-diff (paths_only): ${listedRes.status} ${listedText.slice(0, 300)}`);
  }
  throw new Error(`forge /api/v1/source/commit-diff: ${r.status} ${text.slice(0, 300)}`);
}

interface CommitDiff {
  files: FileDiff[] | null;
  listedOnly: boolean;
}

export const MAX_BATCH_COMMIT_DIFFS = 256;

interface CommitDiffRequest {
  ref: SourceRef;
  selection?: SourceSelection;
  commits: readonly string[];
  history: ReadonlyMap<string, Commit>;
  format: ObjectFormat;
  expectedHead: string;
  expectedRefTip: string;
  maxFileLines?: number;
  maxTotalLines?: number;
  maxBatchOutputBytes?: number;
  maxBatchDiffLines?: number;
}

type ComparedCommit = CommitDiff & { oid: string };
type StageComparisons = (batch: readonly ComparedCommit[]) => Promise<void>;

/**
 * Read first-parent diffs in native batches. The generator stages one
 * validated response at a time, including paths-only omissions. A later
 * continuation can still fail, so only the caller can publish the frame.
 * Callers without a writer receive the complete ordered result.
 */
export function commitDiffs(forge: Forge, params: CommitDiffRequest): Promise<ComparedCommit[]>;
export function commitDiffs(forge: Forge, params: CommitDiffRequest, stage: StageComparisons): Promise<void>;
export async function commitDiffs(
  forge: Forge, params: CommitDiffRequest, stage?: StageComparisons,
): Promise<ComparedCommit[] | void> {
  const out: ComparedCommit[] = [];
  let selection = params.selection;
  const refHex = refHexOf(params.ref);
  const why = "This commit diff exceeded the bounded line or byte limit, so its lines are not drawn.";

  for (let sliceStart = 0; sliceStart < params.commits.length; sliceStart += MAX_BATCH_COMMIT_DIFFS) {
    const slice = params.commits.slice(sliceStart, sliceStart + MAX_BATCH_COMMIT_DIFFS);
    let offset = 0;
    let limit = slice.length;
    while (offset < slice.length) {
      const chunk = slice.slice(offset, offset + limit);
      const pairs: [string, string][] = [
        ["object_format", params.format],
        ["ref_hex", refHex],
        ["expected_head", params.expectedHead],
        ["expected_ref_tip", params.expectedRefTip],
        ["max_file_lines", String(params.maxFileLines ?? 2000)],
        ["max_total_lines", String(params.maxTotalLines ?? 12000)],
        ["fallback_paths_only", "true"],
        ["fallback_max_changes", "20000"],
      ];
      if (params.maxBatchOutputBytes !== undefined) {
        pairs.push(["max_batch_output_bytes", String(params.maxBatchOutputBytes)]);
      }
      if (params.maxBatchDiffLines !== undefined) {
        pairs.push(["max_batch_diff_lines", String(params.maxBatchDiffLines)]);
      }
      const { page, requested } = await browseBatch<BrowseRead & {
        next_index: number | null;
        commits: {
          commit: string;
          first_parent: string | null;
          before_tree: string | null;
          after_tree: string | null;
          paths_only: boolean;
          listed_only: boolean;
          too_many_paths: boolean;
          entries: NativeReviewEntry[];
        }[];
      }>(forge, "/api/v1/source/commit-diffs", pairs, "commit", chunk);

      selection = browseSelection(page, "source_commit_diffs", params, selection);
      limit = requested.length;
      if (!Array.isArray(page.commits)) throw new ForgePageError("missing commit diff batch");
      checkBatch(requested, page.commits.map(item => item?.commit), page.next_index);
      const verified: ComparedCommit[] = [];
      for (const item of page.commits) {
        const commit = params.history.get(item.commit);
        const parent = commit?.parents[0] ?? null;
        if (!commit || item.first_parent !== parent || typeof item.listed_only !== "boolean" ||
            item.paths_only !== item.listed_only || typeof item.too_many_paths !== "boolean" || !Array.isArray(item.entries)) {
          throw new ForgePageError("mismatched commit comparison");
        }
        if (item.too_many_paths) {
          if (!item.listed_only || item.entries.length || item.before_tree !== null || item.after_tree !== null) {
            throw new ForgePageError("inconsistent commit comparison omission");
          }
          verified.push({ oid: item.commit, listedOnly: true, files: null });
        } else {
          const before = parent === null ? null : params.history.get(parent)?.tree;
          if (before === undefined || item.before_tree !== before || item.after_tree !== commit.tree) {
            throw new ForgePageError("mismatched commit comparison trees");
          }
          verified.push({
            oid: item.commit,
            listedOnly: item.listed_only,
            files: reviewFiles(item.entries, params.format, item.listed_only ? why : undefined),
          });
        }
      }
      // A bad last item invalidates this entire response. Wait for all
      // its writes before reading a suffix under the same selection.
      if (stage) await stage(verified);
      else out.push(...verified);
      offset += page.commits.length;
    }
  }
  if (!stage) return out;
}

export type PullDiff =
  | { base: string; files: FileDiff[]; fileByComment?: Map<number, number> }
  | { omitted: "no_common_ancestor" | "multiple_merge_bases" | "resource_limit" | "repository_unavailable" };

interface PullDiffReply extends SourceSelection {
  type: string;
  profile: string;
  mode: string;
  pull_request: { number: number; version: number } | null;
  complete: boolean;
  read_only: boolean;
  transaction_created: boolean;
  published: boolean;
  approval_created: boolean;
  line_origin: number;
  context_lines: number;
  before_ref_hex: string;
  after_ref_hex: string;
  requested_before: string;
  requested_after: string;
  compared_before: string;
  before_tree: string;
  after_tree: string;
  path_prefixes_hex: string[];
  entry_count: number;
  entries: NativeReviewEntry[];
}

// Index original byte offsets once per referenced side, before display escaping or
// line alignment. Unchanged context outside the hunks is a legitimate selection.
function reviewOffsets(content: Extract<NativeReviewEntry["content"], { kind: "text" }>, side: SourceAnchor["side"]) {
  const size = side === "before" ? content.before_bytes : content.after_bytes;
  let byteEnd = 0;
  let block = 0;
  const lines = new Map<number, { start: number; end: number; block: number }>();
  for (const h of content.hunks) {
    const span = side === "before" ? h.old : h.new;
    const bytes = Buffer.from(side === "before" ? h.before_hex : h.after_hex, "hex");
    if (!bytes.length) continue;
    if (span.byte_start !== byteEnd) block++;
    byteEnd = span.byte_end;
    let line = span.line_start;
    for (let start = 0; start < bytes.length; ) {
      const lf = bytes.indexOf(10, start);
      const end = lf === -1 ? bytes.length : lf + 1;
      lines.set(line++, { start: span.byte_start + start, end: span.byte_start + end, block });
      start = end;
    }
  }
  const complete = !block && byteEnd === size;
  return { lines, complete };
}

function reviewLocations(page: PullDiffReply, comments: readonly PullComment[]) {
  const locations = new Map<number, number>();
  if (!comments.some(c => c.anchor_status === "exact")) return locations;
  const entries = new Map(page.entries.filter(e => !directoryOnly(e)).map((entry, file) => [entry.path_hex, { entry, file }]));
  const offsets = new Map<string, ReturnType<typeof reviewOffsets>>();
  for (const c of comments) {
    const a = c.anchor;
    if (!a || c.anchor_status !== "exact") continue;
    // A direct comparison can legitimately use a different before tree.
    if (a.compared_base !== page.compared_before) {
      if (a.comparison === "direct") continue;
      throw new ForgePageError("mismatched pull comment base");
    }
    const match = entries.get(a.path_hex);
    const side = match?.entry[a.side];
    if (!match || !side || a.blob !== side.object_id || a.mode !== side.mode) {
      throw new ForgePageError("mismatched pull comment file");
    }
    const { content } = match.entry;
    if (content.kind !== "text") continue;
    const key = match.file + a.side;
    let index = offsets.get(key);
    if (!index) {
      index = reviewOffsets(content, a.side);
      offsets.set(key, index);
    }
    const first = index.lines.get(a.line_start);
    const last = index.lines.get(a.line_start + a.line_count - 1);
    if (a.byte_end > (a.side === "before" ? content.before_bytes : content.after_bytes) ||
        (index.complete && (!first || !last)) ||
        (first && first.start !== a.byte_start) || (last && last.end !== a.byte_end)) {
      throw new ForgePageError("mismatched pull comment lines");
    }
    if (first && last && first.block === last.block) locations.set(c.version, match.file);
  }
  return locations;
}

/** Compare the PR's recorded tips, even after either live branch moves or disappears. */
export async function pullDiff(
  forge: Forge, pull: PullRecord, selection: SourceSelection, history?: ReadonlyMap<string, Commit>,
  comments: readonly PullComment[] = [],
): Promise<PullDiff> {
  const data = pull.data;
  if (!data || pull.merge_only) throw new ForgePageError("missing pull comparison coordinates");
  const path = `/api/v1/pulls/${pull.number}/diff`;
  const { response: r, body: text } = await postForm(forge, path, {
    object_format: selection.object_format,
    mode: "merge-base",
    expected_head: selection.snapshot_token,
    expected_version: String(pull.version),
    expected_before: data.target_tip,
    expected_after: data.source_tip,
  }, { byteLimit: 8 * 1024 * 1024, retry503: false });
  if (!r.ok) {
    // A missing fork history, ambiguous base or bounded refusal has no file count.
    const error = new ForgeHttpError(path, r.status, text);
    const code = error.code;
    if ((r.status === 409 && (code === "no_common_ancestor" || code === "multiple_merge_bases")) ||
        (r.status === 413 && code === "resource_limit") ||
        (r.status === 503 && code === "repository_unavailable")) return { omitted: code };
    throw error;
  }

  const page = snapshotJson<PullDiffReply>(text, selection.snapshot_token);
  sourceSelection(page, selection, "pull");
  const format = selection.object_format;
  if (page.type !== "source_diff" || page.profile !== "native-tree-review-v1" || page.mode !== "merge-base" ||
      page.complete !== true || page.read_only !== true || page.transaction_created !== false ||
      page.published !== false || page.approval_created !== false || page.line_origin !== 0 || page.context_lines !== 3 ||
      !Array.isArray(page.path_prefixes_hex) || page.path_prefixes_hex.length !== 0 ||
      !Array.isArray(page.entries) || page.entries.length > 512 || page.entry_count !== page.entries.length) {
    throw new ForgePageError("incomplete pull comparison");
  }
  // A fork or a deleted ref can leave no local history for a recorded tip.
  const base = history?.get(page.compared_before);
  const source = history?.get(data.source_tip);
  if (page.pull_request?.number !== pull.number || page.pull_request.version !== pull.version ||
      (data.target_tip === data.source_tip && page.compared_before !== data.source_tip) ||
      (base && base.tree !== page.before_tree) || (source && source.tree !== page.after_tree) ||
      page.before_ref_hex !== data.target_ref_hex || page.after_ref_hex !== data.source_ref_hex ||
      page.requested_before !== data.target_tip || page.requested_after !== data.source_tip ||
      ![page.compared_before, page.before_tree, page.after_tree].every(id => validOid(format, id))) {
    throw new ForgePageError("mismatched pull comparison");
  }
  const files = reviewFiles(page.entries, format);
  const fileByComment = reviewLocations(page, comments);
  return { base: page.compared_before, files, ...(fileByComment.size ? { fileByComment } : {}) };
}
