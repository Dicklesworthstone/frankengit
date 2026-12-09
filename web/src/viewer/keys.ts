// The KV keys the page generator writes and worker.js reads. Both sides use these functions, so a
// URL and the page generated for it always agree on one key.
//
//   p:<slug>:<page>      a page fragment, gzip-compressed, with { t: title, b: tab, d?: description }
//   c:<slug>             the repository's frame data (shell.ts Chrome), JSON
//   j:<slug>:files       every file path at the default branch, gzip-compressed JSON, for "Go to file"
//   r:<slug>:<blob id>   a blob's raw bytes
//   x:<slug>:<2 hex>     the sorted ids of every commit starting with those digits, JSON, to resolve
//                        an abbreviated commit id
//
// Page names: "" (home), tree/<path>, blob/<path>, commits/<n>, commit/<id>, branches, tags,
// issues/open/<n>, issues/closed/<n>, issues/<number>, and the same three for pulls.

const encoder = new TextEncoder();

/** KV keys may be 512 bytes; a longer page name is replaced by its SHA-256. */
const MAX_KEY_BYTES = 480;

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
