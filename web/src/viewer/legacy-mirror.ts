// Explicit legacy-forge compatibility reader (frankengit-br5r / frankengit-sbmj).
//
// Loaded ONLY via dynamic import from generate.ts when a live `fg serve-http` deployment predates
// the native Forge Source API (returns HTTP 404 on `POST /api/v1/source/whole-tree`), the operator
// config explicitly declares a trusted local `mirror`, and `--no-mirror-fallback` is not set.
//
// Deletion condition: remove this file and its dynamic fallback branch in generate.ts once all
// live forges run `fg >= b29d67b15` (closing frankengit-br5r) and before generating pages for any
// untrusted / non-owner repository (frankengit-epic-zy8q.1 ruling).
import type { Advertisement, PullHistory } from "./forge";
import {
  boundedText,
  changedPaths,
  type Commit,
  Git,
  lastChanges,
  log,
  Objects,
  type Ref,
  resolveRefs,
  type TreeEntry,
  tree as readTree,
} from "./git";
import { type FileDiff, parsePatch } from "./render";

const MAX_PATCH_BYTES = 64 * 1024 * 1024;

export interface LegacyMirrorBundle {
  refs: Ref[];
  tipRef: Ref;
  entries: TreeEntry[];
  commits: Map<string, Commit>;
  order: string[];
  last: Map<string, string>;
  readBlob: (entry: TreeEntry) => Promise<Uint8Array>;
  readCommitDiffs: (
    todo: string[],
    onCommit: (commit: Commit, files: FileDiff[], listedOnly: boolean) => Promise<void>,
  ) => Promise<{ rendered: number; oversized: number }>;
  readPullCommitsAndDiff: (
    h: PullHistory,
    commits: Map<string, Commit>,
  ) => Promise<{ prCommits: Commit[]; files: FileDiff[] | undefined }>;
  close: () => void;
}

export async function loadLegacyMirror(
  mirrorDir: string,
  ad: Advertisement,
  branch: string,
  step: (msg: string) => void,
): Promise<LegacyMirrorBundle> {
  const git = new Git(mirrorDir, ["core.bigFileThreshold=1m", "diff.renameLimit=1000"]);
  const refs = await resolveRefs(git, ad.refs);
  const tipRef = refs.find((r) => r.name === `refs/heads/${branch}`);
  if (!tipRef) throw new Error(`the forge advertises no refs/heads/${branch}`);
  step(`${refs.length} refs (legacy mirror compatibility); ${branch} at ${tipRef.commit}`);

  const entries = await readTree(git, tipRef.commit);
  step(`${entries.length} tree entries at the tip (legacy mirror)`);

  const commits = new Map<string, Commit>();
  for await (const { commit } of log(git, [...new Set(refs.map((r) => r.commit))])) commits.set(commit.oid, commit);
  const order = (await git.text(["rev-list", tipRef.commit])).trim().split("\n");
  step(`${commits.size} commits reachable from advertised refs; ${order.length} on ${branch}`);

  const last = await lastChanges(git, tipRef.commit);
  if (!last.has("")) last.set("", tipRef.commit);
  step(`last change found for ${last.size} paths (legacy mirror)`);

  const objects = new Objects(git);

  async function listedOnly(to: string, from: string | undefined): Promise<FileDiff[]> {
    const why = `This patch is over ${MAX_PATCH_BYTES / 1048576} MiB, so its lines are not drawn.`;
    return (await changedPaths(git, to, from)).map(({ status, path }) => ({
      oldPath: path,
      newPath: path,
      status: status === "A" ? "added" : status === "D" ? "deleted" : status === "T" ? "mode" : "modified",
      binary: false,
      additions: 0,
      deletions: 0,
      hunks: [],
      omitted: 0,
      notDrawn: why,
    }));
  }

  return {
    refs,
    tipRef,
    entries,
    commits,
    order,
    last,
    async readBlob(e: TreeEntry): Promise<Uint8Array> {
      const o = await objects.read(e.oid);
      if (!o) throw new Error(`the mirror lacks blob ${e.oid} (${e.path})`);
      return o.data;
    },
    async readCommitDiffs(todo, onCommit) {
      let rendered = 0;
      let oversized = 0;
      for await (const { commit, patch, truncated } of log(
        git,
        todo,
        ["--no-walk=unsorted", "-p", "--diff-merges=first-parent", "--root"],
        MAX_PATCH_BYTES,
      )) {
        const files = truncated ? await listedOnly(commit.oid, commit.parents[0]) : parsePatch(patch);
        if (truncated) oversized++;
        await onCommit(commit, files, truncated);
        rendered++;
      }
      return { rendered, oversized };
    },
    async readPullCommitsAndDiff(h, commitMap) {
      const d = h.pull.data;
      if (!d) return { prCommits: [], files: undefined };
      const prCommits: Commit[] = [];
      let files: FileDiff[] | undefined;
      try {
        for await (const { commit } of log(git, [`${d.target_tip}..${d.source_tip}`], ["--reverse", "-n", "250"])) {
          prCommits.push(commit);
          if (!commitMap.has(commit.oid)) commitMap.set(commit.oid, commit);
        }
        const { text, truncated } = await boundedText(
          git,
          ["diff", "--no-color", "--no-ext-diff", "--no-textconv", `${d.target_tip}...${d.source_tip}`],
          MAX_PATCH_BYTES,
        );
        files = truncated ? await listedOnly(d.source_tip, d.target_tip) : parsePatch(text);
      } catch {
        // Mirror may lack closed/orphan PR tips; render metadata without diff.
      }
      return { prCommits, files };
    },
    close() {
      objects.close();
    },
  };
}
