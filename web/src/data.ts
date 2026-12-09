/**
 * Facts read from the FrankenGit repository when the site is built. Nothing here is typed in
 * by hand: each number is counted or parsed from the checked-in source, docs and registries,
 * and the build stops when a source changes shape, so the page cannot drift from the repository.
 */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

export const repoRoot = resolve(import.meta.dir, "../..");
const read = (path: string) => readFileSync(join(repoRoot, path), "utf8");

function must<T>(value: T | undefined | null, what: string): T {
  if (value === undefined || value === null || (typeof value === "number" && Number.isNaN(value))) {
    throw Error(`data: could not read ${what}; the source changed shape, so update src/data.ts`);
  }
  return value;
}

function git(...args: string[]) {
  const run = Bun.spawnSync(["git", "-C", repoRoot, ...args], { stdout: "pipe", stderr: "pipe" });
  return run.exitCode === 0 ? run.stdout.toString().trim() : undefined;
}

/* ---------- The revision this site describes ---------- */
export const revision = {
  commit: must(git("rev-parse", "HEAD"), "HEAD"),
  date: must(git("log", "-1", "--format=%cs"), "HEAD date"),
  commits: Number(must(git("rev-list", "--count", "HEAD"), "commit count")),
  first: must(git("log", "--reverse", "--format=%cs", "--max-parents=0", "HEAD")?.split("\n")[0], "first commit"),
};

/* ---------- Code ---------- */
const walk = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    const s = statSync(path);
    return s.isDirectory() ? (name === "target" ? [] : walk(path)) : [path];
  });

const crateDirs = readdirSync(join(repoRoot, "crates"))
  .filter((name) => name.startsWith("fgit-") && existsSync(join(repoRoot, "crates", name, "Cargo.toml")))
  .sort();

let srcLines = 0;
let testAttrs = 0;
let rootsForbidding = 0;
let roots = 0;
for (const name of crateDirs) {
  const dir = join(repoRoot, "crates", name);
  for (const file of walk(dir).filter((f) => f.endsWith(".rs"))) {
    const text = readFileSync(file, "utf8");
    if (file.startsWith(join(dir, "src"))) srcLines += text.split("\n").length - (text.endsWith("\n") ? 1 : 0);
    testAttrs += text.match(/#\[test\]/g)?.length ?? 0;
  }
  const candidates = [join(dir, "src/lib.rs"), join(dir, "src/main.rs")];
  if (existsSync(join(dir, "src/bin"))) candidates.push(...readdirSync(join(dir, "src/bin")).filter((f) => f.endsWith(".rs")).map((f) => join(dir, "src/bin", f)));
  for (const root of candidates.filter((f) => existsSync(f))) {
    roots++;
    if (/^\s*#!\[forbid\(unsafe_code\)\]/m.test(readFileSync(root, "utf8"))) rootsForbidding++;
  }
}

const lock = read("Cargo.lock");
const lockPackages = [...lock.matchAll(/^name = "([^"]+)"$/gm)].map((m) => m[1]!);
/** Crates a Rust Git server would usually lean on, checked for absence in Cargo.lock. */
const usual = ["tokio", "hyper", "openssl", "openssl-sys", "rustls", "ring", "libgit2-sys", "git2", "gix", "flate2", "libz-sys", "miniz_oxide", "ssh2", "russh", "reqwest", "axum", "clap"];

export const code = {
  crates: crateDirs.length,
  lines: srcLines,
  tests: testAttrs,
  roots,
  rootsForbidding,
  lockPackages: lock.match(/^\[\[package\]\]$/gm)?.length ?? 0,
  absent: usual.filter((name) => !lockPackages.includes(name)),
  present: usual.filter((name) => lockPackages.includes(name)),
  docs: readdirSync(join(repoRoot, "docs")).filter((f) => f.endsWith(".md")).length,
  /** Rows in the dependency registry: every crate in the graph must match one. */
  registryRows: read("registries/dependency_policy.tsv").match(/^DEP-\d+\t/gm)?.length ?? 0,
  nightly: must(read("rust-toolchain.toml").match(/channel = "([^"]+)"/)?.[1], "toolchain channel"),
};
if (code.rootsForbidding !== code.roots) throw Error(`data: ${code.roots - code.rootsForbidding} crate roots lack #![forbid(unsafe_code)]; the page says all of them have it`);

/* ---------- Evidence quoted from the README ---------- */
const readme = read("README.md");
const tierA = must(readme.match(/passed all (\d+) rows and all ([\d,]+) checks/), "Tier A result in README");
const tierAGit = must(readme.match(/Tier A covers pinned Git ([\d.]+) over `git:\/\/` in SHA-1 and SHA-256\s+across\s+(\w+) repository histories/), "Tier A scope in README");
const tierABinary = must(readme.match(/On November 24 the optimized `([0-9a-f]+)` binary/), "Tier A binary in README");
const mirror = must(
  readme.match(/mirrored this project’s ([\d.]+) GB history over raw Git, smart HTTP and SSH at `([0-9a-f]+)`[\s\S]*?all ([\d,]+) object IDs[\s\S]*?Raw Git took (\d+) seconds, smart HTTP (\d+) seconds and SSH (\d+) seconds/),
  "self-mirror numbers in README",
);
export const evidence = {
  tierA: { rows: Number(tierA[1]), checks: tierA[2]!, git: tierAGit[1]!, histories: tierAGit[2]!, binary: tierABinary[1]! },
  mirror: { gb: mirror[1]!, at: mirror[2]!, objects: mirror[3]!, raw: Number(mirror[4]), http: Number(mirror[5]), ssh: Number(mirror[6]) },
};

/** The generated claim table between the README's franken-claims-status markers. */
export const claims = must(readme.match(/<!-- franken-claims-status:begin -->([\s\S]*?)<!-- franken-claims-status:end -->/)?.[1], "claims table")
  .split("\n")
  .filter((l) => /^\| CLM-/.test(l))
  .map((l) => {
    const [id, cls, state, scope, wording] = l.split("|").slice(1, -1).map((c) => c.trim());
    return { id: id!, cls: cls!, state: state!, scope: scope!, wording: wording! };
  });

/* ---------- Agent credential scopes, from the sponsored-credential guide's table ---------- */
const credentialsDoc = read("docs/SPONSORED_AGENT_CREDENTIALS.md");
const scopeTable = must(credentialsDoc.split(/^\| Explicit scope \| Available operations \|$/m)[1], "agent scope table")
  .split("\n")
  .slice(2)
  .filter((_, i, all) => all.slice(0, i + 1).every((l) => l.startsWith("|")));
const documented = new Map(
  scopeTable.map((l) => {
    const m = must(l.match(/^\| `([a-z-]+)` \| (.+?) \|$/), `agent scope row ${l}`);
    return [m[1]!, m[2]!.replace(/`/g, "")] as const;
  }),
);
// Scopes the guide describes in prose rather than in its table.
documented.set(
  "source-branch-create",
  "Create an absent task branch inside the credential's ref ceiling, at an explicitly supplied current branch tip",
);
/** The operations the CLI actually encodes, in its own order (crates/fgit-cli/src/agent_credentials/output.rs). */
const encoder = must(read("crates/fgit-cli/src/agent_credentials/output.rs").split("let operations = [")[1]?.split("]")[0], "agent operation encoder");
export const scopes = [...encoder.matchAll(/\(\w+, "([a-z-]+)"\)/g)].map((m) => ({
  name: m[1]!,
  grants: must(documented.get(m[1]!), `a description of the ${m[1]} scope`),
}));
if (scopes.length < 12) throw Error(`data: expected the agent operations, found ${scopes.length}`);

/* ---------- The dated reality check ---------- */
const reality = read("docs/REALITY_CHECK_AND_BRIDGE_PLAN.md");
const realityHead = must(reality.match(/^# FrankenGit reality check and bridge plan — (.+)$/m)?.[1], "reality check date");
const realityAt = must(reality.match(/At `HEAD ([0-9a-f]{40})`/)?.[1], "reality check revision");
const goalTable = must(reality.split(/^## Complete \d+-goal/m)[1]?.split(/^## /m)[0], "40-goal table");
export const goals = goalTable
  .split("\n")
  .filter((l) => /^\| \d+ \|/.test(l))
  .map((l) => {
    const cells = l.split(" | ");
    const n = Number(cells[0]!.replace(/[|\s]/g, ""));
    const outcome = cells[1]!.trim();
    const state = cells[3]!.trim();
    return { n, outcome: outcome.replace(/`/g, ""), detail: cells[2]!.trim(), state };
  });
if (goals.length < 30) throw Error(`data: expected the goal checklist, found ${goals.length} rows`);
const legendLine = must(goalTable.match(/^Status legend: (.+)$/m)?.[1], "goal status legend");
/** The reality check's own definitions of its states. */
export const legend = Object.fromEntries(
  [...legendLine.matchAll(/`([A-Z]+)` = ([^;]+?)(?:;|\. No broad)/g)].map((m) => [m[1]!, m[2]!.trim()]),
) as Record<string, string>;
export const promotionRule = must(legendLine.match(/(No broad goal below is promoted to `WORKING` while [^.]+)\./)?.[1], "WORKING promotion rule");
export const realityCheck = { date: realityHead, at: realityAt };

/** The measured 5 GiB clone table: stock Git against FrankenGit's own servers, by revision. */
const cloneTable = must(reality.split("| Server and transport (stock Git 2.54.0 client) | Clone wall seconds | Server CPU seconds | Server peak RSS KiB |")[1], "clone cost table")
  .split("\n")
  .slice(2)
  .filter((l, i, all) => all.slice(0, i + 1).every((x) => x.startsWith("|")));
export const clones = cloneTable.map((l) => {
  const [who, wall, cpu, rss] = l.split("|").slice(1, -1).map((c) => c.trim());
  const at = who!.match(/at `([0-9a-f]+)`/)?.[1];
  return {
    label: who!.replace(/`/g, ""),
    stock: who!.startsWith("Stock"),
    transport: must(who!.match(/raw Git|SSH|smart HTTP/)?.[0], `transport in ${who}`),
    at: at ?? "",
    wall: Number(wall!.replace(/,/g, "")),
    cpu: Number(cpu!.replace(/,/g, "")),
    rss: Number(rss!.replace(/,/g, "")),
  };
});
if (clones.length < 5 || clones.some((c) => !c.wall)) throw Error("data: clone cost table changed shape");

/* ---------- Negative evidence ---------- */
export const negative = read("registries/negative_evidence.tsv")
  .split("\n")
  .filter((l) => /^NEG-\d+\t/.test(l))
  .map((l) => {
    const [id, cls, hypothesis, disposition, evidence, , state] = l.split("\t");
    return { id: id!, cls: cls!, hypothesis: hypothesis!, disposition: disposition!, evidence: evidence!, state: state! };
  });

/* ---------- Refusal vocabulary, from crates/fgit-types/src/vocabulary.rs ---------- */
const vocabulary = read("crates/fgit-types/src/vocabulary.rs");
function codes(enumName: string) {
  const body = must(vocabulary.split(`pub enum ${enumName} {`)[1]?.split(/^}/m)[0], `enum ${enumName}`);
  // Code points come from this enum's own impl: both enums have a SchemaUnsupported, with different points.
  const impl = must(vocabulary.split(`impl ${enumName} {`)[1]?.split(/^}/m)[0], `impl ${enumName}`);
  const out: { name: string; doc: string; point: string; group: string }[] = [];
  let doc: string[] = [];
  let group = "";
  for (const raw of body.split("\n")) {
    const line = raw.trim();
    const heading = line.match(/^\/\/ ---- (.+?) \(0x0(\d)xx\) ----$/);
    if (heading) group = heading[1]!;
    else if (line.startsWith("///")) doc.push(line.replace(/^\/\/\/\s?/, ""));
    else if (/^[A-Z]\w*,$/.test(line)) {
      const name = line.slice(0, -1);
      const point = must(impl.match(new RegExp(`Self::${name} => (0x[0-9a-f]{4}),`))?.[1], `code point of ${name}`);
      // The first sentence of the doc comment; intra-doc links lose their brackets.
      const first = doc.join(" ").replace(/\[`?([\w:]+)`?\]\([^)]*\)/g, "$1").replace(/\[`([^`]+)`\]/g, "$1").split(/(?<=\.)\s/)[0]!;
      out.push({ name, doc: first, point, group });
      doc = [];
    } else if (line === "") doc = [];
  }
  return out;
}
/** Rejected before a seal exists: no canonical trace, and no proof of anything. */
export const rejections = codes("RequestRejectionCode");
/** Terminal decisions on a sealed transaction: they are repository history. */
export const refusals = codes("RefusalCode");
if (refusals.length < 40 || rejections.length < 8) throw Error(`data: refusal vocabulary looks wrong (${refusals.length}, ${rejections.length})`);
for (const [list, range] of [[rejections, /^0x00/], [refusals, /^0x0[12]/]] as const)
  for (const r of list) if (!range.test(r.point)) throw Error(`data: ${r.name} has code point ${r.point} outside its range`);
if (new Set(refusals.map((r) => r.point)).size !== refusals.length) throw Error("data: two refusals share a code point");

/* ---------- MCP tools, from the generated registry the server is checked against ---------- */
interface McpTool {
  name: string;
  support_profile: string;
  read_mutation: string;
  owner_subsystem: string;
  idempotency: string;
  receipt: string;
  description: string;
}
const mcpRegistry = JSON.parse(read("crates/fgit-schema/generated/mcp_tools.json")) as { total_count: number; active_count: number; unsupported_count: number; tools: McpTool[] };
export const mcp = {
  total: mcpRegistry.total_count,
  active: mcpRegistry.active_count,
  tools: mcpRegistry.tools.map((t) => ({
    name: t.name.replace(/^frankengit_/, ""),
    active: t.support_profile === "active",
    kind: t.read_mutation,
    area: t.owner_subsystem,
    keyed: t.idempotency === "required_durable_key",
    receipt: t.receipt,
    description: t.description,
  })),
};
if (mcp.tools.length !== mcp.total) throw Error("data: MCP registry count disagrees with its tool list");
if (mcp.tools.some((t) => t.kind === "mutation" && !t.keyed)) throw Error("data: a mutating MCP tool lacks a durable key; the agents chapter says none does");

/* ---------- Optional facts recorded from a run of the real fg binary ----------
 * src/recorded.json is not checked in and nothing in this checkout writes it yet. Without it the
 * pages show the documented commands instead of recorded output. */
const recordedPath = resolve(import.meta.dir, "recorded.json");
export interface Recorded {
  fg: { commit: string; version?: string };
  mcpTools?: string[];
  context?: unknown;
  doctor?: unknown;
  refusals?: { command: string; output: string }[];
}
export const recorded: Recorded | undefined = existsSync(recordedPath) ? JSON.parse(readFileSync(recordedPath, "utf8")) : undefined;
