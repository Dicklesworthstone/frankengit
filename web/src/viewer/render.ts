// Text, Markdown, code and diff rendering for the forge pages. Everything that comes from a
// repository (file contents, names, commit messages, issue text) is untrusted: it is escaped,
// and Markdown's raw HTML passes only through a tag and attribute allowlist whose URLs are
// checked and resolved here.
import hljs from "highlight.js";
import { Marked, type Tokens } from "marked";
import { pathKey, pathLabel, pathUrl } from "./paths";
import { selectionHref } from "./shell";
export { encodePath } from "./paths";

export const escape = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "Dec 8, 2026" in UTC, inside a <time> the page script may restate relative to now. */
export function date(seconds: number, relative = true) {
  const d = new Date(seconds * 1000);
  const iso = d.toISOString();
  const text = `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}`;
  return `<time datetime="${iso}"${relative ? " data-rel" : ""} title="${iso.replace("T", " ").replace(/\.\d+Z$/, " UTC")}">${text}</time>`;
}
export const dayKey = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);
export function dayLabel(key: string) {
  const [y, m, d] = key.split("-").map(Number);
  return `${MONTHS[m! - 1]} ${d}, ${y}`;
}

export function bytes(n: number) {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
}
export const grouped = (n: number) => n.toLocaleString("en-US");
export const plural = (n: number, one: string, many = `${one}s`) => `${grouped(n)} ${n === 1 ? one : many}`;

/* ---------------------------------------------------------------- syntax highlighting */

const BY_NAME: Record<string, string> = {
  "Cargo.lock": "toml",
  Dockerfile: "dockerfile",
  Makefile: "makefile",
  GNUmakefile: "makefile",
  "CMakeLists.txt": "cmake",
  ".gitignore": "bash",
  ".gitattributes": "bash",
  ".editorconfig": "ini",
  Justfile: "makefile",
  justfile: "makefile",
};
const BY_EXT: Record<string, string> = {
  rs: "rust", toml: "toml", md: "markdown", markdown: "markdown", json: "json", jsonl: "json", json5: "json",
  ts: "typescript", tsx: "typescript", mts: "typescript", cts: "typescript", js: "javascript", mjs: "javascript", cjs: "javascript", jsx: "javascript",
  py: "python", sh: "bash", bash: "bash", zsh: "bash", fish: "bash", yml: "yaml", yaml: "yaml", c: "c", h: "c", cc: "cpp", cpp: "cpp", hpp: "cpp", cxx: "cpp",
  go: "go", java: "java", kt: "kotlin", swift: "swift", rb: "ruby", php: "php", cs: "csharp", sql: "sql", html: "xml", htm: "xml", xml: "xml", svg: "xml",
  css: "css", scss: "scss", less: "less", ini: "ini", cfg: "ini", conf: "ini", lua: "lua", pl: "perl", r: "r", diff: "diff", patch: "diff",
  proto: "protobuf", graphql: "graphql", tf: "ini", nix: "nix", zig: "zig", hs: "haskell", ml: "ocaml", ex: "elixir", exs: "elixir", erl: "erlang",
  dart: "dart", scala: "scala", vim: "vim", ps1: "powershell", bat: "dos", cmd: "dos", tex: "latex", lean: "plaintext", wgsl: "rust", glsl: "glsl",
  dockerfile: "dockerfile", mk: "makefile", s: "x86asm", asm: "x86asm", wat: "lisp", csv: "plaintext", tsv: "plaintext", txt: "plaintext", lock: "plaintext",
};

/** The highlight.js language for a path, if one fits. */
export function language(path: string): string | undefined {
  const name = path.slice(path.lastIndexOf("/") + 1);
  if (Object.hasOwn(BY_NAME, name)) return BY_NAME[name];
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return undefined;
  const ext = name.slice(dot + 1).toLowerCase();
  const lang = Object.hasOwn(BY_EXT, ext) ? BY_EXT[ext] : undefined;
  return lang && hljs.getLanguage(lang) ? lang : undefined;
}

/** The display name of a path's highlighting language ("Rust", "TypeScript"). */
export function languageName(path: string): string | undefined {
  const lang = language(path);
  return lang ? (hljs.getLanguage(lang)?.name ?? lang) : undefined;
}

/**
 * Highlighted HTML split into lines with balanced spans: every line closes the spans still
 * open at its end and the next line reopens them, so each line stands alone in a table row.
 */
export function splitHighlighted(html: string): string[] {
  const lines: string[] = [];
  const open: string[] = [];
  let line = "";
  let i = 0;
  while (i < html.length) {
    const c = html[i]!;
    if (c === "<") {
      const end = html.indexOf(">", i);
      const tag = html.slice(i, end + 1);
      if (tag.startsWith("</")) open.pop();
      else open.push(tag);
      line += tag;
      i = end + 1;
    } else if (c === "\n") {
      lines.push(line + "</span>".repeat(open.length));
      line = open.join("");
      i++;
    } else {
      line += c;
      i++;
    }
  }
  lines.push(line + "</span>".repeat(open.length));
  return lines;
}

/** Lines of code as HTML: highlighted when a language fits and the file is small enough. */
export function codeLines(text: string, path: string, highlight = true): string[] {
  const lang = highlight ? language(path) : undefined;
  const body = text.endsWith("\n") ? text.slice(0, -1) : text;
  if (lang && lang !== "plaintext" && body.length <= 400_000) {
    try {
      return splitHighlighted(hljs.highlight(body, { language: lang, ignoreIllegals: true }).value);
    } catch {
      /* fall through to plain text */
    }
  }
  return body.split("\n").map(escape);
}

/* ---------------------------------------------------------------- Markdown */

/** Where relative links and images in a document resolve. */
export interface LinkContext {
  /** /forge/<slug> */
  base: string;
  branch: string;
  /** The directory the document is in, "" for the root. */
  dir: string;
  /** Path at the tip -> blob id and kind, to resolve images to raw URLs and directories to trees. */
  lookup: (path: string) => { oid: string; type: "blob" | "tree" | "commit" | "symlink" } | undefined;
  /** Issue/PR numbers that exist, for #123 references in issue text. */
  numbers?: (n: number) => "issues" | "pulls" | undefined;
  /** Whether a raw copy of this blob is published. */
  hasRaw?: (oid: string) => boolean;
}

function normalize(path: string): string | undefined {
  const out: string[] = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (!out.length) return undefined;
      out.pop();
    } else out.push(part);
  }
  return out.join("/");
}

/** Resolves a document link. Unsafe schemes yield undefined; the link is then dropped. */
export function resolveUrl(raw: string, ctx: LinkContext | undefined, image: boolean): string | undefined {
  const url = raw.trim();
  if (!url) return undefined;
  if (/^(https?:|mailto:)/i.test(url)) return url;
  if (/^data:image\/(png|gif|jpeg|webp);base64,[a-z0-9+/=]+$/i.test(url) && image) return url;
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith("//")) return undefined;
  if (url.startsWith("#")) return url;
  if (!ctx) return undefined;
  const hash = url.indexOf("#");
  const query = url.indexOf("?");
  const cut = Math.min(hash < 0 ? url.length : hash, query < 0 ? url.length : query);
  const fragment = hash >= 0 ? url.slice(hash) : "";
  const encoded = url.slice(0, cut);
  let target: string;
  try {
    target = decodeURIComponent(encoded);
    if (target.includes("\0")) return undefined;
  } catch {
    // Markdown can address a byte-only file with percent-encoded octets.
    // Decode once, before resolving dot components relative to the document.
    if (encoded.length > 3 * 4096 || encoded.includes("\0")) return undefined;
    // Latin-1 gives each UTF-8 octet its own code unit while replacing %HH.
    const octets = Buffer.from(encoded).toString("latin1").replace(/%([0-9a-f]{2})/gi,
      (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
    const bytes = Buffer.from(octets, "latin1");
    if (bytes.includes(0)) return undefined;
    target = pathKey(bytes);
  }
  const path = normalize(target.startsWith("/") ? target : `${ctx.dir}/${target}`);
  if (path === undefined) return undefined;
  if (path === "") return `${ctx.base}/${fragment}`;
  const found = ctx.lookup(path);
  if (image) {
    if (found?.type === "blob" && (ctx.hasRaw?.(found.oid) ?? true)) {
      return `${ctx.base}/raw/${found.oid}/${encodeURIComponent(pathLabel(path.slice(path.lastIndexOf("/") + 1)))}`;
    }
    return undefined;
  }
  return pathUrl(ctx, found?.type === "tree" ? "tree" : "blob", path) + fragment;
}

const VOID = new Set(["br", "hr", "img", "source", "wbr"]);
const ALLOWED = new Set([
  "a", "abbr", "b", "blockquote", "br", "center", "code", "dd", "del", "details", "div", "dl", "dt", "em", "h1", "h2", "h3", "h4", "h5", "h6",
  "hr", "i", "img", "ins", "kbd", "li", "mark", "ol", "p", "picture", "pre", "q", "s", "samp", "small", "source", "span", "strike", "strong",
  "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul", "var", "wbr",
]);
/** Elements removed together with everything inside them. */
const DROP = new Set(["script", "style", "iframe", "object", "embed", "noscript", "template", "textarea", "title", "select", "svg", "math", "frameset", "frame", "applet"]);
const ATTRS: Record<string, Set<string>> = {
  "*": new Set(["align", "title", "dir", "lang"]),
  a: new Set(["href"]),
  img: new Set(["src", "alt", "width", "height"]),
  source: new Set(["srcset", "media", "type"]),
  td: new Set(["colspan", "rowspan", "width"]),
  th: new Set(["colspan", "rowspan", "width"]),
  table: new Set(["width"]),
  details: new Set(["open"]),
  ol: new Set(["start", "type"]),
  p: new Set(["width"]),
  div: new Set(["width"]),
};

// Only local destinations produced by resolveUrl depend on the selected tree.
// Fragment-only, mail and external links keep their original navigation.
function documentHref(url: string, ctx: LinkContext | undefined) {
  return ctx && url.startsWith(ctx.base + "/") ? selectionHref(url) : `href="${escape(url)}"`;
}

function attributes(tag: string, raw: string, ctx: LinkContext | undefined): string | undefined {
  let out = "";
  const re = /([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const m of raw.matchAll(re)) {
    const name = m[1]!.toLowerCase();
    if (!(ATTRS["*"]!.has(name) || ATTRS[tag]?.has(name))) continue;
    let value = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "");
    if (name === "href") {
      const url = resolveUrl(value, ctx, false);
      if (url) out += " " + documentHref(url, ctx);
      continue;
    } else if (name === "src") {
      const url = resolveUrl(value, ctx, true);
      if (!url) return undefined;
      value = url;
    } else if (name === "srcset") {
      const parts = value.split(",").map((p) => p.trim().split(/\s+/));
      const resolved = parts.map(([u, d]) => [resolveUrl(u ?? "", ctx, true), d] as const);
      if (resolved.some(([u]) => !u)) continue;
      value = resolved.map(([u, d]) => (d ? `${u} ${d}` : u)).join(", ");
    } else if ((name === "width" || name === "height") && !/^\d{1,4}%?$/.test(value)) continue;
    out += ` ${name}="${escape(value)}"`;
  }
  if (tag === "a" && /\bhref="https?:/.test(out)) out += ' rel="nofollow noopener" target="_blank"';
  if (tag === "img") out += ' loading="lazy" decoding="async"';
  return out;
}

function decodeEntities(s: string) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (all, e: string) => {
    const lower = e.toLowerCase();
    if (lower === "amp") return "&";
    if (lower === "lt") return "<";
    if (lower === "gt") return ">";
    if (lower === "quot") return '"';
    if (lower === "apos") return "'";
    if (lower === "nbsp") return " ";
    const code = lower.startsWith("#x") ? parseInt(lower.slice(2), 16) : parseInt(lower.slice(1), 10);
    return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : all;
  });
}

/** Raw HTML from a document, reduced to the allowlist. Text keeps its entities; stray < is escaped. */
export function sanitizeHtml(html: string, ctx: LinkContext | undefined): string {
  let out = "";
  let i = 0;
  let dropping: string | undefined;
  while (i < html.length) {
    const lt = html.indexOf("<", i);
    const text = html.slice(i, lt < 0 ? html.length : lt);
    if (!dropping) out += text.replace(/&(?!(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]{1,31});)/gi, "&amp;").replace(/>/g, "&gt;");
    if (lt < 0) break;
    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      i = end < 0 ? html.length : end + 3;
      continue;
    }
    const m = html.slice(lt).match(/^<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s"'>\/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*(\/?)>/);
    if (!m) {
      if (!dropping) out += "&lt;";
      i = lt + 1;
      continue;
    }
    i = lt + m[0].length;
    const closing = m[1] === "/";
    const tag = m[2]!.toLowerCase();
    if (dropping) {
      if (closing && tag === dropping) dropping = undefined;
      continue;
    }
    if (DROP.has(tag)) {
      if (!closing && !m[4]) dropping = tag;
      continue;
    }
    if (!ALLOWED.has(tag)) continue;
    if (closing) {
      if (!VOID.has(tag)) out += `</${tag}>`;
      continue;
    }
    const attrs = attributes(tag, m[3] ?? "", ctx);
    if (attrs === undefined) continue;
    out += `<${tag}${attrs}>`;
  }
  return out;
}

export function slugify(text: string) {
  return (
    text
      .toLowerCase()
      .replace(/<[^>]+>/g, "")
      .replace(/&[a-z0-9#]+;/g, "")
      .replace(/[^\p{L}\p{N}\s_-]/gu, "")
      .trim()
      .replace(/\s/g, "-") || "section"
  );
}

/** GitHub-flavoured Markdown with sanitized HTML, resolved links and highlighted code. */
export function markdown(src: string, ctx?: LinkContext): string {
  const ids = new Map<string, number>();
  let inAnchor = false;
  const md = new Marked({ gfm: true, breaks: false, async: false });
  md.use({
    renderer: {
      html(token: Tokens.HTML | Tokens.Tag) {
        // Inline HTML can open and close an anchor in separate tokens.
        const html = sanitizeHtml(token.text, ctx);
        for (const tag of html.matchAll(/<\/?a(?=[ >])/g)) inAnchor = tag[0] === "<a";
        return html;
      },
      link(token: Tokens.Link) {
        if (inAnchor) return this.parser.parseInline(token.tokens);
        inAnchor = true;
        const inner = this.parser.parseInline(token.tokens);
        inAnchor = false;
        const href = resolveUrl(token.href, ctx, false);
        if (!href) return inner;
        const external = /^https?:/i.test(href);
        return `<a ${documentHref(href, ctx)}${token.title ? ` title="${escape(token.title)}"` : ""}${external ? ' rel="nofollow noopener" target="_blank"' : ""}>${inner}</a>`;
      },
      image(token: Tokens.Image) {
        const src = resolveUrl(token.href, ctx, true);
        if (!src) return escape(token.text);
        return `<img src="${escape(src)}" alt="${escape(token.text)}"${token.title ? ` title="${escape(token.title)}"` : ""} loading="lazy" decoding="async">`;
      },
      heading(token: Tokens.Heading) {
        const inner = this.parser.parseInline(token.tokens);
        let id = slugify(inner);
        const seen = ids.get(id) ?? 0;
        ids.set(id, seen + 1);
        if (seen) id = `${id}-${seen}`;
        return `<h${token.depth} id="${escape(id)}"><a class="anchor" href="#${escape(id)}" aria-hidden="true" tabindex="-1">#</a>${inner}</h${token.depth}>\n`;
      },
      code(token: Tokens.Code) {
        const lang = (token.lang ?? "").trim().split(/\s+/)[0]!.toLowerCase();
        const known = lang && hljs.getLanguage(lang) ? lang : undefined;
        let body = escape(token.text);
        if (known && token.text.length <= 200_000) {
          try {
            body = hljs.highlight(token.text, { language: known, ignoreIllegals: true }).value;
          } catch {
            /* plain */
          }
        }
        return `<div class="codeblock"><pre><code${known ? ` class="language-${known}"` : ""}>${body}</code></pre><button type="button" class="copy" data-copy aria-label="Copy code">Copy</button></div>\n`;
      },
      text(token: Tokens.Text | Tokens.Escape) {
        if ("tokens" in token && token.tokens) return this.parser.parseInline(token.tokens);
        const html = "escaped" in token && token.escaped ? token.text : escape(token.text);
        return inAnchor ? html : references(html, ctx);
      },
      table(token: Tokens.Table) {
        const head = `<tr>${token.header.map((c) => this.tablecell(c)).join("")}</tr>`;
        const rows = token.rows.map((r) => `<tr>${r.map((c) => this.tablecell(c)).join("")}</tr>`).join("");
        return `<div class="table"><table><thead>${head}</thead><tbody>${rows}</tbody></table></div>\n`;
      },
    },
  });
  try {
    return md.parse(src) as string;
  } catch {
    return `<pre>${escape(src)}</pre>`;
  }
}

/** Links #123 to an issue or pull request of this repository when one exists. */
function references(html: string, ctx: LinkContext | undefined) {
  if (!ctx?.numbers) return html;
  return html.replace(/(^|[\s(\[])#([1-9]\d{0,15})\b/g, (all, before: string, digits: string) => {
    const kind = ctx.numbers!(Number(digits));
    return kind ? `${before}<a ${selectionHref(`${ctx.base}/${kind}/${digits}`)}>#${digits}</a>` : all;
  });
}

/* ---------------------------------------------------------------- diffs */

export interface DiffLine {
  /** " ", "+", "-", or "\\" for "No newline at end of file". */
  t: string;
  text: string;
}
export interface Hunk {
  header: string;
  oldStart: number;
  newStart: number;
  lines: DiffLine[];
}
export interface FileDiff {
  oldPath: string;
  newPath: string;
  status: "added" | "deleted" | "modified" | "renamed" | "copied" | "mode";
  binary: boolean;
  additions: number;
  deletions: number;
  hunks: Hunk[];
  /** Lines omitted to keep the page bounded. */
  omitted: number;
  /** Why the change is not drawn at all, when its patch was not read (its counts are then 0). */
  notDrawn?: string;
  oldMode?: string;
  newMode?: string;
  /** Result blob in a native comparison. Trees and submodules never supply it. */
  newBlob?: string;
  /** Gitlinks name commits in a separate repository, never a local commit link. */
  oldGitlink?: string;
  newGitlink?: string;
  similarity?: number;
}

/** Undoes Git's C-style quoting of a path ("a/b\tc"). */
export function unquote(s: string): string {
  if (!s.startsWith('"')) return s;
  const body = s.slice(1, s.lastIndexOf('"'));
  const bytesOut: number[] = [];
  const enc = new TextEncoder();
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c !== "\\") {
      bytesOut.push(...enc.encode(c));
      continue;
    }
    const n = body[++i]!;
    const map: Record<string, number> = { n: 10, t: 9, r: 13, '"': 34, "\\": 92, a: 7, b: 8, f: 12, v: 11 };
    if (n in map) bytesOut.push(map[n]!);
    else if (/[0-7]/.test(n)) {
      bytesOut.push(parseInt(body.slice(i, i + 3), 8));
      i += 2;
    } else bytesOut.push(...enc.encode(n));
  }
  return new TextDecoder().decode(new Uint8Array(bytesOut));
}

const stripPrefix = (p: string) => {
  const u = unquote(p);
  return u === "/dev/null" ? u : u.replace(/^[ab]\//, "");
};

/**
 * Parses `git log -p` patch text for one commit. Diff lines beyond `fileLines` per file or
 * `totalLines` per commit are counted but not kept.
 */
export function parsePatch(patch: string, fileLines = 2000, totalLines = 12000): FileDiff[] {
  const files: FileDiff[] = [];
  let file: FileDiff | undefined;
  let hunk: Hunk | undefined;
  let kept = 0;
  let oldLeft = 0;
  let newLeft = 0;
  const lines = patch.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (hunk && (oldLeft > 0 || newLeft > 0)) {
      const t = line[0];
      if (t === " " || t === "+" || t === "-") {
        if (t === "+") {
          file!.additions++;
          newLeft--;
        } else if (t === "-") {
          file!.deletions++;
          oldLeft--;
        } else {
          oldLeft--;
          newLeft--;
        }
        if (hunk.lines.length < fileLines && kept < totalLines) {
          hunk.lines.push({ t, text: line.slice(1) });
          kept++;
        } else file!.omitted++;
        continue;
      }
      if (line === "") {
        // A blank context line whose leading space was trimmed by an editor never occurs in
        // Git output; treat a bare empty line as context to stay in step with the counts.
        oldLeft--;
        newLeft--;
        if (hunk.lines.length < fileLines && kept < totalLines) hunk.lines.push({ t: " ", text: "" });
        continue;
      }
    }
    if (line.startsWith("\\ ") && hunk) {
      if (hunk.lines.length < fileLines && kept < totalLines) hunk.lines.push({ t: "\\", text: line.slice(2) });
      continue;
    }
    if (line.startsWith("diff --git ")) {
      const rest = line.slice(11);
      let a = "";
      let b = "";
      const half = (rest.length - 1) / 2;
      if (Number.isInteger(half) && rest.slice(0, half).replace(/^"?a\//, "") === rest.slice(half + 1).replace(/^"?b\//, "")) {
        a = stripPrefix(rest.slice(0, half));
        b = stripPrefix(rest.slice(half + 1));
      } else {
        const m = rest.match(/^("(?:[^"\\]|\\.)*"|\S+) ("(?:[^"\\]|\\.)*"|\S+)$/);
        a = stripPrefix(m?.[1] ?? rest);
        b = stripPrefix(m?.[2] ?? rest);
      }
      file = { oldPath: a, newPath: b, status: "modified", binary: false, additions: 0, deletions: 0, hunks: [], omitted: 0 };
      files.push(file);
      hunk = undefined;
      continue;
    }
    if (!file) continue;
    if (line.startsWith("new file mode ")) {
      file.status = "added";
      file.newMode = line.slice(14);
    } else if (line.startsWith("deleted file mode ")) {
      file.status = "deleted";
      file.oldMode = line.slice(18);
    } else if (line.startsWith("old mode ")) {
      file.oldMode = line.slice(9);
      if (file.status === "modified") file.status = "mode";
    } else if (line.startsWith("new mode ")) file.newMode = line.slice(9);
    else if (line.startsWith("rename from ")) {
      file.oldPath = unquote(line.slice(12));
      file.status = "renamed";
    } else if (line.startsWith("rename to ")) file.newPath = unquote(line.slice(10));
    else if (line.startsWith("copy from ")) {
      file.oldPath = unquote(line.slice(10));
      file.status = "copied";
    } else if (line.startsWith("copy to ")) file.newPath = unquote(line.slice(8));
    else if (line.startsWith("similarity index ")) file.similarity = parseInt(line.slice(17), 10);
    else if (line.startsWith("--- ")) {
      const p = stripPrefix(line.slice(4).replace(/\t$/, ""));
      if (p !== "/dev/null") file.oldPath = p;
    } else if (line.startsWith("+++ ")) {
      const p = stripPrefix(line.slice(4).replace(/\t$/, ""));
      if (p !== "/dev/null") file.newPath = p;
    } else if (line.startsWith("Binary files ") || line === "GIT binary patch") file.binary = true;
    else if (line.startsWith("@@")) {
      const m = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/);
      if (!m) continue;
      hunk = { header: line, oldStart: Number(m[1]), newStart: Number(m[3]), lines: [] };
      oldLeft = m[2] === undefined ? 1 : Number(m[2]);
      newLeft = m[4] === undefined ? 1 : Number(m[4]);
      file.hunks.push(hunk);
    }
  }
  if (file?.status === "mode" && file.hunks.length) file.status = "modified";
  for (const f of files) if (f.status === "mode" && (f.additions || f.deletions)) f.status = "modified";
  return files;
}
