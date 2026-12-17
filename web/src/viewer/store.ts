// Where generated pages go: Workers KV through `wrangler kv bulk put`, or a local directory for
// previews. A manifest beside the generator's state records what each key last held, so a run
// can skip rendering and uploading entries with a known matching value.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { VisibilityPermitStage } from "../visibility";

export interface Entry {
  key: string;
  value: Uint8Array;
  metadata?: Record<string, unknown>;
  /** A digest of what the value was rendered from, to skip rendering it next time. */
  source?: string;
}

interface Manifest {
  /** Bumped when the renderer changes what an unchanged input renders to. */
  version: number;
  entries: Record<string, { h: string; s?: string }>;
}

const digest = (e: Entry) => {
  const h = createHash("sha256");
  h.update(e.value);
  h.update("\0");
  h.update(JSON.stringify(e.metadata ?? null));
  return h.digest("hex").slice(0, 32);
};

/** Upload batches stay well under the API's 10,000 keys and 100 MB per request. */
const BATCH_KEYS = 5000;
const BATCH_BYTES = 60 * 1024 * 1024;
const localFile = (dir: string, key: string) => join(dir, createHash("sha256").update(key).digest("hex"));

export type StoreTarget = { kind: "kv"; namespaceId: string; cwd: string } | { kind: "dir"; dir: string };

export class Store {
  private manifest: Manifest;
  private pending: (Entry & { h: string })[] = [];
  private pendingBytes = 0;
  private readonly manifestPath: string;
  private readonly target: StoreTarget;
  private readonly beforeWrite?: (stage: VisibilityPermitStage) => Promise<unknown>;
  readonly written: string[] = [];
  skipped = 0;
  unchanged = 0;

  constructor(
    stateDir: string,
    target: StoreTarget,
    version: number,
    beforeWrite?: (stage: VisibilityPermitStage) => Promise<unknown>,
  ) {
    this.target = target;
    this.beforeWrite = beforeWrite;
    mkdirSync(stateDir, { recursive: true });
    this.manifestPath = join(stateDir, target.kind === "kv" ? `manifest-${target.namespaceId}.json` : "manifest-local.json");
    const loaded: Manifest | undefined = existsSync(this.manifestPath) ? JSON.parse(readFileSync(this.manifestPath, "utf8")) : undefined;
    // A renderer change keeps the digests (so unchanged bytes are still not re-uploaded) but
    // forgets the source digests, so every page is rendered again.
    this.manifest = { version, entries: loaded?.entries ?? {} };
    if (loaded && loaded.version !== version) for (const e of Object.values(this.manifest.entries)) delete e.s;
    if (target.kind === "dir") mkdirSync(target.dir, { recursive: true });
  }

  // Local state can outlive its preview directory or a failed overwrite. Check both files before
  // skipping either rendering or writing. Rebuild damaged entries and propagate I/O errors.
  private matches(key: string, hash: string): boolean {
    if (this.target.kind === "kv") return true;
    const file = localFile(this.target.dir, key);
    try {
      for (const path of [file, file + ".json"]) {
        const stat = statSync(path);
        if (!stat.isFile() || stat.size > BATCH_BYTES) return false;
      }
      const sidecar = JSON.parse(readFileSync(file + ".json", "utf8"));
      return sidecar?.key === key && Object.hasOwn(sidecar, "metadata") &&
        digest({ key, value: readFileSync(file), metadata: sidecar.metadata }) === hash;
    } catch (error) {
      if (error instanceof SyntaxError || (error as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw error;
    }
  }

  /** True when `key` was last written from exactly `source`, so rendering it again can be skipped. */
  current(key: string, source: string) {
    const known = this.manifest.entries[key];
    const hit = known?.s === source && this.matches(key, known.h);
    if (hit) this.skipped++;
    return hit;
  }

  /** Every key the manifest holds. */
  keys() {
    return Object.keys(this.manifest.entries);
  }

  async put(e: Entry) {
    const h = digest(e);
    const known = this.manifest.entries[e.key];
    if (known?.h === h && this.matches(e.key, h)) {
      known.s = e.source;
      this.unchanged++;
      return;
    }
    this.pending.push({ ...e, h });
    this.pendingBytes += e.value.length;
    if (this.pending.length >= BATCH_KEYS || this.pendingBytes >= BATCH_BYTES * 0.7) await this.flush();
  }

  async flush(): Promise<boolean> {
    let flushed = false;
    while (this.pending.length) {
      const batch: typeof this.pending = [];
      let size = 0;
      for (const next of this.pending) {
        if (batch.length >= BATCH_KEYS) break;
        const cost = Math.ceil(next.value.length / 3) * 4 + next.key.length + 200;
        if (batch.length && size + cost > BATCH_BYTES) break;
        batch.push(next);
        size += cost;
      }
      await this.write(batch);
      // An upload may have raced a privacy change. Do not record it as a completed publication
      // or advance to the final frame unless fg still permits the repository afterwards.
      await this.beforeWrite?.("post_batch_commit");
      this.pending.splice(0, batch.length);
      for (const e of batch) {
        this.manifest.entries[e.key] = { h: e.h, s: e.source };
        this.written.push(e.key);
      }
      this.pendingBytes = this.pending.reduce((n, e) => n + e.value.length, 0);
      this.save();
      flushed = true;
    }
    return flushed;
  }

  private async write(batch: Entry[]) {
    if (this.target.kind === "dir") {
      await this.beforeWrite?.("batch_write");
      for (const e of batch) {
        const file = localFile(this.target.dir, e.key);
        writeFileSync(file, e.value);
        writeFileSync(file + ".json", JSON.stringify({ key: e.key, metadata: e.metadata ?? null }));
      }
      return;
    }
    const body = JSON.stringify(batch.map((e) => ({ key: e.key, value: Buffer.from(e.value).toString("base64"), base64: true, ...(e.metadata ? { metadata: e.metadata } : {}) })));
    // The project's pinned wrangler (package.json), not whichever one a PATH lookup finds.
    const wrangler = join(this.target.cwd, "node_modules", ".bin", "wrangler");
    for (let attempt = 1; ; attempt++) {
      // Recheck on retries too: a failed upload must not retain an old visibility permit.
      await this.beforeWrite?.(attempt === 1 ? "batch_write" : "batch_retry");
      // A bulk upload can partially succeed even when its acknowledgement or the final permit
      // is lost. Forget old digests first, so a restart can never skip a required restoration.
      if (attempt === 1) this.invalidateUpload(batch);
      const p = Bun.spawn([wrangler, "kv", "bulk", "put", "/dev/stdin", "--namespace-id", this.target.namespaceId, "--remote"], {
        cwd: this.target.cwd,
        stdin: new TextEncoder().encode(body),
        stdout: "pipe",
        stderr: "pipe",
      });
      const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
      if (code === 0 && /Success/.test(out + err)) return;
      if (attempt >= 4) throw new Error(`wrangler kv bulk put failed (${code}): ${(err || out).trim().slice(-600)}`);
      await Bun.sleep(5000 * attempt);
    }
  }

  private invalidateUpload(batch: Entry[]) {
    const entries = this.manifest.entries;
    const previous: Manifest["entries"] = {};
    for (const { key } of batch) {
      if (entries[key]) {
        previous[key] = entries[key];
        delete entries[key];
      }
    }
    if (!Object.keys(previous).length) return;
    try {
      this.save();
    } catch (error) {
      // No upload has started. A same-process retry must try the invalidation again.
      Object.assign(entries, previous);
      throw error;
    }
  }

  private save() {
    const tmp = `${this.manifestPath}.next`;
    try {
      writeFileSync(tmp, JSON.stringify(this.manifest));
      renameSync(tmp, this.manifestPath);
    } catch (error) {
      rmSync(tmp, { force: true });
      throw error;
    }
  }

  async close() {
    const flushed = await this.flush();
    if (!flushed) {
      await this.beforeWrite?.("post_batch_commit");
      this.save();
    }
  }
}
