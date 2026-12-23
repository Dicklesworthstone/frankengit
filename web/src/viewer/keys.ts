// The KV keys the page generator writes and worker.js reads. Both sides use these functions, so a
// URL and the page generated for it always agree on one key.
//
// All payload keys use repositoryScope(slug, repositoryId), not the bare display slug. The
// frame is the one stable root. Rebinding a slug or upgrading old unscoped pages must never
// expose another repository's leftover payload through a newly published frame.
//
//   c:<slug>             the repository's frame data (shell.ts Chrome), JSON
//   v:<scope>:<id>:<h>   one immutable value and its metadata
//   i:<scope>:<h>        one immutable shard of the frame's directory
//
// Logical names (also the physical keys for frames predating the directory):
//   p:<scope>:<page>     a page fragment, gzip-compressed, with { t: title, b: tab, d?: description }
//   j:<scope>:files      every file path at the default branch, gzip-compressed JSON, for "Go to file"
//   r:<scope>:<blob id>  a blob's raw bytes
//   x:<scope>:<2 hex>    the sorted ids of every commit starting with those digits, JSON, to resolve
//                        an abbreviated commit id
//
// Page names: "" (home), tree/<path>, blob/<path>, commits/<n>, commit/<id>, branches and tags
// (with /<n> after page one),
// issues/open/<n>, issues/closed/<n>, issues/<number> (with /<n> after page one), likewise for pulls,
// milestones/<open|closed>/<n> for plans and milestones/<number>/<open|closed>/<n> for issue membership.

const encoder = new TextEncoder();

/** KV keys may be 512 bytes; a longer page name is replaced by its SHA-256. */
const MAX_KEY_BYTES = 480;

/** A frame selects only this run's logical keys, including pages reused without rendering. */
export type PageIndex = { version: 1; entries: Record<string, string> } | { version: 1; shards: Record<string, string> };
/** Frame layouts supported by this Worker (`p:` legacy keys and `v:`/`i:` indexed frames). */
export const FRAME_LAYOUT_LEGACY = "legacy-p-v0";
export const FRAME_LAYOUT_INDEXED_V1 = "indexed-v1";
export const SUPPORTED_FRAME_LAYOUTS = [FRAME_LAYOUT_LEGACY, FRAME_LAYOUT_INDEXED_V1] as const;
export type FrameLayout = (typeof SUPPORTED_FRAME_LAYOUTS)[number];
/** The frame layout emitted by `src/viewer/generate.ts`. */
export const GENERATOR_FRAME_LAYOUT: FrameLayout = FRAME_LAYOUT_INDEXED_V1;
export const INLINE_ENTRIES = 128;
export const SHARD_BYTES = 4 * 1024 * 1024;
export const payloadKey = (scope: string, id: string, hash: string) => `v:${scope}:${id}:${hash}`;
export const shardKey = (scope: string, hash: string) => `i:${scope}:${hash}`;

// The generated metadata is flat. KV can return its properties in a different order.
export function payloadIdentity(bytesHash: string, metadata: unknown): string {
  if (metadata == null) return JSON.stringify([bytesHash, null]);
  if (typeof metadata !== "object" || Array.isArray(metadata)) throw new SyntaxError("Invalid page metadata");
  return JSON.stringify([bytesHash, metadata], Object.keys(metadata).sort());
}

export async function sha256(value: string | ArrayBuffer): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", typeof value === "string" ? encoder.encode(value) : value));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function repositoryScope(slug: string, repositoryId: string): string {
  if (!SLUG.test(slug) || !/^[0-9a-f]{32}$/.test(repositoryId)) throw new Error("Invalid generated repository identity");
  return `${slug}:${repositoryId}`;
}

// A continuation precondition, never a lookup key or a visibility grant. A regeneration
// of the same input must keep working, including when its publication time changes.
export function navigationSource(scope: string, frame: { branch: string; tip: string | null; snapshot?: string | null }) {
  return sha256(JSON.stringify([scope, frame.branch, frame.tip, frame.snapshot ?? null]));
}

export async function pageKey(slug: string, page: string): Promise<string> {
  const key = `p:${slug}:${page}`;
  if (encoder.encode(key).length <= MAX_KEY_BYTES) return key;
  return `p:${slug}:#${await sha256(page)}`;
}

export const chromeKey = (slug: string) => `c:${slug}`;
// Leave the first page at its original name. Never append a page number to
// a Git path, where any suffix could also name a real directory.
export const directoryPage = (first: string, page: number) =>
  page === 1 ? first : `directory/${page}/${first}`;
export const refPage = (kind: "branches" | "tags", page: number) =>
  page === 1 ? kind : `${kind}/${page}`;
export const discussionPage = (kind: "issues" | "pulls", number: number, page: number) =>
  page === 1 ? `${kind}/${number}` : `${kind}/${number}/${page}`;
export const milestonePage = (number: number | null, state: "open" | "closed", page: number) =>
  number === null ? `milestones/${state}/${page}` : `milestones/${number}/${state}/${page}`;
export const filesKey = (slug: string) => `j:${slug}:files`;
export const rawKey = (slug: string, oid: string) => `r:${slug}:${oid}`;
export const idsKey = (slug: string, prefix: string) => `x:${slug}:${prefix}`;

/** Page metadata stored beside each fragment. */
export interface PageMeta {
  /** Title. */
  t: string;
  /** Tab. */
  b: string;
  /** Description. */
  d?: string;
}

export const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
