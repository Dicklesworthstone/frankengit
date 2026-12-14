// The KV keys the page generator writes and worker.js reads. Both sides use these functions, so a
// URL and the page generated for it always agree on one key.
//
// All payload keys use repositoryScope(slug, repositoryId), not the bare display slug. The
// frame is the one stable root. Rebinding a slug or upgrading old unscoped pages must never
// expose another repository's leftover payload through a newly published frame.
//
//   p:<scope>:<page>     a page fragment, gzip-compressed, with { t: title, b: tab, d?: description }
//   c:<slug>             the repository's frame data (shell.ts Chrome), JSON
//   j:<scope>:files      every file path at the default branch, gzip-compressed JSON, for "Go to file"
//   r:<scope>:<blob id>  a blob's raw bytes
//   x:<scope>:<2 hex>    the sorted ids of every commit starting with those digits, JSON, to resolve
//                        an abbreviated commit id
//
// Page names: "" (home), tree/<path>, blob/<path>, commits/<n>, commit/<id>, branches, tags,
// issues/open/<n>, issues/closed/<n>, issues/<number>, and the same three for pulls.

const encoder = new TextEncoder();

/** KV keys may be 512 bytes; a longer page name is replaced by its SHA-256. */
const MAX_KEY_BYTES = 480;

export function repositoryScope(slug: string, repositoryId: string): string {
  if (!SLUG.test(slug) || !/^[0-9a-f]{32}$/.test(repositoryId)) throw new Error("Invalid generated repository identity");
  return `${slug}:${repositoryId}`;
}

export async function pageKey(slug: string, page: string): Promise<string> {
  const key = `p:${slug}:${page}`;
  if (encoder.encode(key).length <= MAX_KEY_BYTES) return key;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(page)));
  return `p:${slug}:#${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export const chromeKey = (slug: string) => `c:${slug}`;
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
