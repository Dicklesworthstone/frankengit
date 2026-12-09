// Read-only access to a repository's objects in a local bare mirror, for the forge page
// generator. The generator renders the refs that `fg serve-http` advertises; it reads their
// objects here because a Git object id names its bytes exactly, so the mirror's copy of an id
// is the forge's copy. It refuses an advertised tip the mirror does not hold.
//
// Every command runs with a fixed environment: no user or system config, no pager, no
// replacement objects, no textconv, no external diff, and no quoting of paths.
import { randomBytes } from "node:crypto";

const ENV: Record<string, string> = {
  PATH: process.env.PATH ?? "/usr/bin:/bin",
  HOME: "/nonexistent",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_NO_REPLACE_OBJECTS: "1",
  GIT_TERMINAL_PROMPT: "0",
  GIT_PAGER: "cat",
  LC_ALL: "C",
};

const utf8 = new TextDecoder("utf-8", { fatal: false });

export class Git {
  constructor(
    readonly dir: string,
    /** Extra `-c` settings for every command. */
    private readonly config: string[] = [],
  ) {}

  argv(args: string[]) {
    return ["git", "--git-dir", this.dir, "-c", "core.quotePath=false", ...this.config.flatMap((c) => ["-c", c]), ...args];
  }

  /** Runs git to completion and returns stdout; a non-zero exit throws with stderr. */
  async run(args: string[], input?: string): Promise<Uint8Array> {
    const p = Bun.spawn(this.argv(args), { env: ENV, stdin: input === undefined ? "ignore" : new TextEncoder().encode(input), stdout: "pipe", stderr: "pipe" });
    const [out, err, code] = await Promise.all([new Response(p.stdout).bytes(), new Response(p.stderr).text(), p.exited]);
    if (code !== 0) throw new Error(`git ${args[0]} exited ${code}: ${err.trim().slice(0, 400)}`);
    return out;
  }

  async text(args: string[], input?: string) {
    return utf8.decode(await this.run(args, input));
  }

  /** Streams stdout as raw chunks; `input` is written to stdin. */
  async *stream(args: string[], input?: string): AsyncGenerator<Uint8Array> {
    const p = Bun.spawn(this.argv(args), { env: ENV, stdin: input === undefined ? "ignore" : new TextEncoder().encode(input), stdout: "pipe", stderr: "pipe" });
    const errText = new Response(p.stderr).text();
    const reader = p.stdout.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      yield value;
    }
    const code = await p.exited;
    if (code !== 0) throw new Error(`git ${args[0]} exited ${code}: ${(await errText).trim().slice(0, 400)}`);
  }
}

/** A record from splitOn; `truncated` when it was longer than the limit and was cut to it. */
export type Piece = Buffer & { truncated?: true };

/**
 * Splits a byte stream on a separator sequence. Linear in the input: a long record is kept as
 * its chunks and joined once. A record longer than `limit` bytes is cut to its first `limit`
 * bytes and marked `truncated`; the rest is read and dropped, so memory stays bounded.
 */
export async function* splitOn(chunks: AsyncIterable<Uint8Array>, separator: Uint8Array, limit = Number.POSITIVE_INFINITY): AsyncGenerator<Piece> {
  const sep = Buffer.from(separator);
  let parts: Buffer[] = [];
  let kept = 0;
  let truncated = false;
  // Bytes at the end of the last chunk that may be the start of a separator.
  let carry = Buffer.alloc(0);
  const keep = (bytes: Buffer) => {
    if (!bytes.length) return;
    const room = limit - kept;
    if (bytes.length > room) truncated = true;
    if (room <= 0) return;
    const part = bytes.length > room ? bytes.subarray(0, room) : bytes;
    parts.push(part);
    kept += part.length;
  };
  const finish = (): Piece => {
    const out: Piece = parts.length === 1 ? parts[0]! : Buffer.concat(parts);
    if (truncated) out.truncated = true;
    parts = [];
    kept = 0;
    truncated = false;
    return out;
  };
  for await (const raw of chunks) {
    // A copy: kept records hold views into it, whatever the stream later does with its buffers.
    const incoming = Buffer.from(raw);
    const chunk = carry.length ? Buffer.concat([carry, incoming]) : incoming;
    let start = 0;
    for (;;) {
      const at = chunk.indexOf(sep, start);
      if (at < 0) break;
      keep(chunk.subarray(start, at));
      yield finish();
      start = at + sep.length;
    }
    const hold = Math.min(sep.length - 1, chunk.length - start);
    keep(chunk.subarray(start, chunk.length - hold));
    carry = Buffer.from(chunk.subarray(chunk.length - hold));
  }
  keep(carry);
  if (kept || truncated) yield finish();
}

/** A separator no commit message, path or diff line will contain by chance. */
export function sentinel() {
  return `\x01fgv${randomBytes(12).toString("hex")}\x02`;
}

/** One `git cat-file --batch` process serving object reads in order. */
export class Objects {
  private proc;
  private reader;
  private chunks: Uint8Array[] = [];
  private available = 0;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(git: Git) {
    this.proc = Bun.spawn(git.argv(["cat-file", "--batch"]), { env: ENV, stdin: "pipe", stdout: "pipe", stderr: "inherit" });
    this.reader = this.proc.stdout.getReader();
  }

  private async more() {
    const { done, value } = await this.reader.read();
    if (done) throw new Error("git cat-file ended early");
    this.chunks.push(value);
    this.available += value.length;
  }

  /** Removes and returns exactly `n` bytes. */
  private async take(n: number): Promise<Uint8Array> {
    while (this.available < n) await this.more();
    const out = new Uint8Array(n);
    let o = 0;
    while (o < n) {
      const c = this.chunks[0]!;
      const k = Math.min(c.length, n - o);
      out.set(c.subarray(0, k), o);
      o += k;
      if (k === c.length) this.chunks.shift();
      else this.chunks[0] = c.subarray(k);
    }
    this.available -= n;
    return out;
  }

  private async line(): Promise<string> {
    for (;;) {
      let seen = 0;
      for (const c of this.chunks) {
        const at = c.indexOf(10);
        if (at >= 0) return utf8.decode(await this.take(seen + at + 1)).slice(0, -1);
        seen += c.length;
      }
      await this.more();
    }
  }

  /** The object's type and bytes, or undefined when the mirror lacks it. */
  read(oid: string): Promise<{ type: string; data: Uint8Array } | undefined> {
    const job = this.queue.then(async () => {
      this.proc.stdin.write(`${oid}\n`);
      this.proc.stdin.flush();
      const head = await this.line();
      if (head.endsWith(" missing")) return undefined;
      const [, type, size] = head.split(" ");
      const data = await this.take(Number(size));
      await this.take(1);
      return { type: type!, data };
    });
    this.queue = job.catch(() => undefined);
    return job;
  }

  close() {
    this.proc.stdin.end();
  }
}

export interface Ref {
  name: string;
  /** The ref's own object (a tag object for an annotated tag). */
  oid: string;
  /** The commit it finally names. */
  commit: string;
  annotated: boolean;
}

export interface Person {
  name: string;
  email: string;
  /** Seconds since the epoch. */
  time: number;
  /** "+0100" */
  tz: string;
}

export interface Commit {
  oid: string;
  tree: string;
  parents: string[];
  author: Person;
  committer: Person;
  subject: string;
  body: string;
}

const FIELDS = ["%H", "%T", "%P", "%an", "%ae", "%at", "%ai", "%cn", "%ce", "%ct", "%ci", "%B"];

function person(name: string, email: string, time: string, iso: string): Person {
  return { name, email, time: Number(time), tz: iso.slice(-5) };
}

function commitFrom(parts: string[]): Commit {
  const [oid, tree, parents, an, ae, at, ai, cn, ce, ct, ci, message = ""] = parts;
  const text = message.replace(/\n+$/, "");
  const nl = text.indexOf("\n");
  return {
    oid: oid!,
    tree: tree!,
    parents: parents ? parents.split(" ") : [],
    author: person(an!, ae!, at!, ai!),
    committer: person(cn!, ce!, ct!, ci!),
    subject: nl < 0 ? text : text.slice(0, nl),
    body: nl < 0 ? "" : text.slice(nl + 1).replace(/^\n+/, ""),
  };
}

/**
 * Commits from `git log` with their metadata, and with `-p` among `extra` their patch text.
 * `revs` go on stdin (with --stdin), so any number of tips or commits can be named.
 */
export async function* log(
  git: Git,
  revs: string[],
  extra: string[] = [],
  maxRecordBytes = Number.POSITIVE_INFINITY,
): AsyncGenerator<{ commit: Commit; patch: string; truncated: boolean }> {
  if (!revs.length) return;
  const sep = sentinel();
  const format = `${sep}${FIELDS.join("%x00")}%x00`;
  const args = ["log", "--no-color", "--no-ext-diff", "--no-textconv", `--format=${format}`, ...extra, "--stdin", "--"];
  for await (const record of splitOn(git.stream(args, revs.join("\n") + "\n"), Buffer.from(sep), maxRecordBytes)) {
    if (!record.length) continue;
    const text = utf8.decode(record);
    const parts = text.split("\0", FIELDS.length);
    let at = 0;
    for (let i = 0; i < FIELDS.length; i++) at = text.indexOf("\0", at) + 1;
    // A cut record's patch ends mid-file and misses later files: the caller gets none of it.
    const truncated = record.truncated === true;
    yield { commit: commitFrom(parts), patch: truncated ? "" : text.slice(at).replace(/^\n+/, ""), truncated };
  }
}

/** At most `limit` bytes of a git command's output as text, and whether the rest was dropped. */
export async function boundedText(git: Git, args: string[], limit: number): Promise<{ text: string; truncated: boolean }> {
  // The random sentinel never occurs in the output, so the whole output is one record.
  let text = "";
  let truncated = false;
  for await (const piece of splitOn(git.stream(args), Buffer.from(sentinel()), limit)) {
    text = utf8.decode(piece);
    truncated = piece.truncated === true;
  }
  return { text, truncated };
}

/** The paths `to` changes against `from`, or every path of `to` when there is no `from`. */
export async function changedPaths(git: Git, to: string, from?: string): Promise<{ status: string; path: string }[]> {
  const args = ["diff-tree", "-r", "-z", "--no-commit-id", "--name-status", "--no-renames", ...(from ? [from, to] : ["--root", to])];
  const fields: string[] = [];
  for await (const field of splitOn(git.stream(args), new Uint8Array([0]))) fields.push(utf8.decode(field));
  const out: { status: string; path: string }[] = [];
  for (let i = 0; i + 1 < fields.length; i += 2) out.push({ status: fields[i]!, path: fields[i + 1]! });
  return out;
}

export interface TreeEntry {
  mode: string;
  type: "blob" | "tree" | "commit";
  oid: string;
  /** Blob size; -1 for trees and submodules. */
  size: number;
  path: string;
}

/** The complete tree of `treeish`, recursively, trees included. */
export async function tree(git: Git, treeish: string): Promise<TreeEntry[]> {
  const out: TreeEntry[] = [];
  for await (const record of splitOn(git.stream(["ls-tree", "-r", "-t", "-l", "-z", "--full-tree", treeish]), new Uint8Array([0]))) {
    if (!record.length) continue;
    const text = utf8.decode(record);
    const tab = text.indexOf("\t");
    const [mode, type, oid, size] = text.slice(0, tab).split(/\s+/);
    out.push({ mode: mode!, type: type as TreeEntry["type"], oid: oid!, size: size === "-" ? -1 : Number(size), path: text.slice(tab + 1) });
  }
  return out;
}

/**
 * For every path changed by a non-merge commit reachable from `tip`, the newest such commit.
 * Directories get the newest commit that changed anything beneath them.
 */
export async function lastChanges(git: Git, tip: string): Promise<Map<string, string>> {
  const last = new Map<string, string>();
  const sep = sentinel();
  const args = ["log", "--no-color", "--no-renames", "--name-only", "-z", `--format=${sep}%H`, tip, "--"];
  for await (const record of splitOn(git.stream(args), Buffer.from(sep))) {
    if (!record.length) continue;
    const fields = utf8.decode(record).split("\0");
    const oid = fields[0]!;
    for (let i = 1; i < fields.length; i++) {
      const path = fields[i]!.replace(/^\n/, "");
      if (!path) continue;
      if (!last.has(path)) last.set(path, oid);
      for (let slash = path.lastIndexOf("/"); slash > 0; slash = path.lastIndexOf("/", slash - 1)) {
        const dir = path.slice(0, slash);
        if (last.has(dir)) break;
        last.set(dir, oid);
      }
    }
  }
  return last;
}

/** The refs a forge advertised, resolved against the mirror. A missing object refuses. */
export async function resolveRefs(git: Git, advertised: Map<string, string>): Promise<Ref[]> {
  const out: Ref[] = [];
  const names = [...advertised.keys()].sort();
  if (!names.length) return out;
  const input = names.map((n) => `${advertised.get(n)}\n`).join("");
  const check = (await git.text(["cat-file", "--batch-check=%(objectname) %(objecttype)"], input)).trim().split("\n");
  for (const [i, name] of names.entries()) {
    const line = check[i] ?? "";
    if (line.endsWith("missing")) throw new Error(`the mirror lacks ${name} at ${advertised.get(name)}; fetch it before rendering`);
    const [oid, type] = line.split(" ");
    let commit = oid!;
    if (type === "tag") commit = (await git.text(["rev-parse", "--verify", `${oid}^{commit}`])).trim();
    else if (type !== "commit") continue;
    out.push({ name, oid: oid!, commit, annotated: type === "tag" });
  }
  return out;
}
