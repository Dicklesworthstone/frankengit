/**
 * Real inputs for the figures that run FrankenGit in the page, gathered when the site is built:
 * objects and history from this checkout, a pack written by the engine itself, and a recording of
 * the live forge for when the reader's browser can't reach it. Each becomes one content-hashed file
 * under /data/, fetched only by the figure that needs it.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { run } from "./client/wasi";
import { repoRoot, revision } from "./data";

const web = resolve(import.meta.dir, "..");
export const enginePath = join(web, "engine/dist/fgit-web.wasm");
if (!existsSync(enginePath)) throw Error(`${enginePath} is missing: run \`bash web/scripts/site.sh engine\` first.`);
export const engineBytes = readFileSync(enginePath);

function gitBytes(args: string[]) {
  const r = Bun.spawnSync(["git", "-C", repoRoot, ...args], { stdout: "pipe", stderr: "pipe" });
  if (r.exitCode !== 0) throw Error(`samples: git ${args.join(" ")} failed: ${r.stderr.toString()}`);
  return new Uint8Array(r.stdout);
}
const git = (args: string[]) => new TextDecoder().decode(gitBytes(args));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** Runs one engine op at build time, exactly as a figure runs it in the browser. */
const module = await WebAssembly.compile(engineBytes);
export async function engine(op: string, request: Record<string, unknown>) {
  const r = await run(module, { stdin: JSON.stringify({ op, ...request }) });
  const reply = JSON.parse(new TextDecoder().decode(r.stdout));
  if (!reply.ok) throw Error(`samples: ${op} refused: ${reply.error ?? JSON.stringify(reply).slice(0, 300)}`);
  return reply;
}

/* ---------- This checkout at the revision the site describes ---------- */
const head = revision.commit;
const rootTree = git(["rev-parse", `${head}^{tree}`]).trim();
const names = git(["ls-tree", "--name-only", rootTree]).trim().split("\n");
export const repo = {
  commit: { id: head, body: git(["cat-file", "commit", head]) },
  tree: { id: rootTree, body: hex(gitBytes(["cat-file", "tree", rootTree])) },
  docs: { id: git(["rev-parse", `${head}:docs`]).trim(), body: hex(gitBytes(["cat-file", "tree", `${head}:docs`])) },
  readme: git(["rev-parse", `${head}:README.md`]).trim(),
  names,
};

/* ---------- The README's recent history, as a pack fgit-pack wrote ---------- */
const VERSIONS = 8;
const versions = git(["log", `-${VERSIONS}`, "--format=%H%x09%cs%x09%s", head, "--", "README.md"])
  .trim()
  .split("\n")
  .map((line) => {
    const [commit, date, subject] = line.split("\t") as [string, string, string];
    const blob = git(["rev-parse", `${commit}:README.md`]).trim();
    return { commit, date, subject, blob, body: gitBytes(["cat-file", "blob", blob]) };
  });
const built = await engine("pack.build", {
  format: "sha1",
  objects: versions.map((v) => ({ kind: "blob", body: hex(v.body), path: "README.md" })),
});
const readmePack = Buffer.from(built.pack as string, "hex");
const readme = {
  path: "README.md",
  versions: versions.map(({ commit, date, subject, blob, body }) => ({ commit, date, subject, blob, bytes: body.length })),
  receipt: built.receipt,
};

/* ---------- Every commit reachable from the revision ---------- */
const log = git(["log", "--format=%H %ct %P", head]).trim().split("\n");
const position = new Map(log.map((line, i) => [line.slice(0, 40), i]));
export const history = {
  head,
  // Newest first. ids: 8 hex digits per commit, concatenated; times: seconds; parents: positions.
  ids: log.map((l) => l.slice(0, 8)).join(""),
  times: log.map((l) => Number(l.split(" ")[1])),
  parents: log.map((l) =>
    l
      .split(" ")
      .slice(2)
      .map((p) => position.get(p))
      .filter((p): p is number => p !== undefined),
  ),
  subjects: Object.fromEntries(
    git(["log", "--first-parent", "-40", "--format=%h%x09%s", head])
      .trim()
      .split("\n")
      .map((l) => l.split("\t") as [string, string]),
  ),
};

/* ---------- The live forge, recorded ----------
 * Figures ask frankengit.com/forge directly; this copy stands in when they can't reach it. A build
 * that can't reach the forge either reuses the last recording, which says when it was made. */
const FORGE = process.env.FORGE_PUBLIC ?? "https://frankengit.com/forge/frankengit.git";
const UA = { "user-agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)" };
const cache = join(process.env.FRANKENGIT_WEB_HOME ?? join(process.env.HOME ?? "/tmp", ".cache/frankengit-web"), "recorded-forge.json");
const ABSENT = "0123456789abcdef0123456789abcdef01234567";

async function record() {
  const bytes = async (path: string, init: RequestInit = {}) => {
    const r = await fetch(`${FORGE}/${path}`, { ...init, headers: { ...UA, ...(init.headers ?? {}) }, signal: AbortSignal.timeout(20_000) });
    if (!r.ok) throw Error(`${path}: HTTP ${r.status}`);
    return new Uint8Array(await r.arrayBuffer());
  };
  const advert = await bytes("info/refs?service=git-upload-pack");
  const advert2 = await bytes("info/refs?service=git-upload-pack", { headers: { "git-protocol": "version=2" } });
  const snap = JSON.parse(
    new TextDecoder().decode(
      await bytes("api/v1/source/tree", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "ref=refs%2Fheads%2Fmain&object_format=sha1",
      }),
    ),
  );
  const proof = (oid: string) => bytes(`api/v1/source/verified-object?object_format=sha1&object_id=${oid}&expected_head=${encodeURIComponent(snap.snapshot_token)}`);
  return {
    at: new Date().toISOString(),
    advert: hex(advert),
    advert2: hex(advert2),
    head: snap.snapshot_token as string,
    commit: snap.source_commit as string,
    tree: snap.root_tree as string,
    present: hex(await proof(snap.source_commit)),
    absent: { id: ABSENT, envelope: hex(await proof(ABSENT)) },
  };
}
export let forge: Awaited<ReturnType<typeof record>>;
try {
  forge = await record();
  mkdirSync(dirname(cache), { recursive: true });
  writeFileSync(cache, JSON.stringify(forge));
} catch (error) {
  if (!existsSync(cache)) throw Error(`samples: the live forge is unreachable (${error}) and nothing was recorded before`);
  forge = JSON.parse(readFileSync(cache, "utf8"));
  console.warn(`samples: the live forge is unreachable (${error}); using the recording from ${forge.at}`);
}
// A recording is only useful if the engine accepts it, so check it the way the page will.
export const checked = await engine("proof.verify", { envelope: forge.present, head: forge.head, object: forge.commit, format: "sha1" });
if (!checked.verified) throw Error(`samples: the recorded proof for ${forge.commit} does not verify: ${JSON.stringify(checked).slice(0, 300)}`);

export const samples: Record<string, { data: string | Uint8Array; ext: string }> = {
  repo: { data: JSON.stringify(repo), ext: "json" },
  readme: { data: JSON.stringify(readme), ext: "json" },
  "readme-pack": { data: new Uint8Array(readmePack), ext: "pack" },
  history: { data: JSON.stringify(history), ext: "json" },
  forge: { data: JSON.stringify(forge), ext: "json" },
};

/** The crates whose code the engine runs: its `info` list (web/engine/src/main.rs), read here so the page can't drift from it. */
const mainRs = readFileSync(join(web, "engine/src/main.rs"), "utf8");
export const engineCrates = [...(mainRs.match(/const CRATES: &\[&str\] = &\[([\s\S]*?)\];/)?.[1] ?? "").matchAll(/"(fgit-[a-z-]+)"/g)].map((m) => m[1]!);
if (engineCrates.length < 10) throw Error("samples: could not read the engine's crate list from web/engine/src/main.rs");

/** Numbers the page states in prose, measured from the samples rather than typed in. */
export const measured = {
  engineBytes: engineBytes.length,
  readmeVersions: versions.length,
  readmeBytes: versions.reduce((n, v) => n + v.body.length, 0),
  readmePackBytes: readmePack.length,
  readmeDeltas: built.receipt.deltas as number,
  commits: log.length,
  merges: history.parents.filter((p) => p.length > 1).length,
  proofHashes: (checked.path?.siblings?.length ?? 0) as number,
  proofBytes: checked.bytes as number,
  proofLeaves: (checked.path?.leaves ?? 0) as number,
};
