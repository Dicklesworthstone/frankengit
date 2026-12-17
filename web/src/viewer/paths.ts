// Path keys live only inside the generator. Git forbids NUL, so a NUL followed
// by lowercase hex can represent a non-text component without colliding with
// any real text, including U+FFFD, literal percent escapes or a BOM. Keep the
// separators so parent lookups never have to parse a rendered name.
export const hasBytePath = (key: string) => key.includes("\0");

/** Call only after rejecting NUL in the source bytes. */
export function pathKey(raw: Buffer): string {
  const text = raw.toString("utf8");
  if (!text.includes("\ufffd") || Buffer.from(text).equals(raw)) return text;
  const parts: string[] = [];
  let start = 0;
  for (const part of text.split("/")) {
    const slash = raw.indexOf(47, start);
    const bytes = raw.subarray(start, slash < 0 ? raw.length : slash);
    parts.push(Buffer.from(part).equals(bytes) ? part : "\0" + bytes.toString("hex"));
    start = slash + 1;
  }
  return parts.join("/");
}

export function pathHex(key: string): string {
  if (!hasBytePath(key)) return Buffer.from(key).toString("hex");
  return key.split("/").map(part => part.startsWith("\0") ? part.slice(1) : Buffer.from(part).toString("hex")).join("2f");
}

export function componentBytes(part: string) {
  return part.startsWith("\0") ? Buffer.from(part.slice(1), "hex") : Buffer.from(part);
}

/** Printable path for titles, file types and download suggestions. Never use as a lookup key. */
export function pathLabel(key: string): string {
  if (!hasBytePath(key)) return key;
  return key.split("/").map(part => {
    if (!part.startsWith("\0")) return part;
    return componentBytes(part).toString("latin1").replace(/[^a-zA-Z0-9._~-]/g,
      c => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
  }).join("/");
}

type Kind = "tree" | "blob";

/** Encodes each text path segment for a URL, keeping the slashes. */
export const encodePath = (path: string) => path.split("/").map(encodeURIComponent).join("/");

/** Byte paths have a separate page namespace, so even a literal hex filename stays distinct. */
export function pathPage(kind: Kind, key: string) {
  return hasBytePath(key) ? kind + "-hex/" + pathHex(key) : kind + "/" + key;
}

export function pathUrl(ctx: { base: string; branch: string }, kind: Kind, key: string) {
  if (!key) return ctx.base + "/";
  const binary = hasBytePath(key);
  const route = binary ? kind + "-hex" : kind;
  const path = binary ? pathHex(key) : encodePath(key);
  return `${ctx.base}/${route}/${encodeURIComponent(ctx.branch)}/${path}${kind === "tree" ? "/" : ""}`;
}
