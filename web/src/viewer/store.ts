// Where generated pages go: Workers KV through `wrangler kv bulk put`, or a local directory for
// previews. A manifest beside the generator's state records what each key last held, so a run
// can skip rendering and uploading entries with a known matching value.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { VisibilityPermitStage } from "../visibility";
import { INLINE_ENTRIES, type PageIndex, payloadIdentity, payloadKey, SHARD_BYTES, shardKey } from "./keys";
import type { Tab } from "./shell";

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
  entries: Record<string, { h: string; s?: string; physical?: string }>;
}

const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
const digest = (e: Entry) => hash(payloadIdentity(hash(e.value), e.metadata));

/** Upload batches stay well under the API's 10,000 keys and 100 MB per request. */
const BATCH_KEYS = 5000;
const BATCH_BYTES = 60 * 1024 * 1024;
const VALUE_BYTES = 25 * 1024 * 1024;
const METADATA_BYTES = 1024;
const metadataBytes = (metadata: object) => Buffer.byteLength(JSON.stringify(metadata));
const localFile = (dir: string, key: string) => join(dir, createHash("sha256").update(key).digest("hex"));

/** Keep the existing display cap, then fit both fields to KV's serialized UTF-8 budget. */
export function pageMetadata(title: string, tab: Tab, description?: string) {
  function clipped(limit: number) {
    // Slicing between a surrogate pair would change the text on a KV round trip.
    const prefix = (text: string) => text.slice(0, limit).replace(/[\uD800-\uDBFF]$/, "").toWellFormed();
    return { t: prefix(title), b: tab, ...(description ? { d: prefix(description) } : {}) };
  }
  let low = 0;
  let high = 300;
  const full = clipped(high);
  if (metadataBytes(full) <= METADATA_BYTES) return full;
  // Find the largest common cap that fits, including JSON escapes and the tab.
  while (low + 1 < high) {
    const mid = Math.floor((low + high) / 2);
    if (metadataBytes(clipped(mid)) <= METADATA_BYTES) low = mid;
    else high = mid;
  }
  return clipped(low);
}

function replaceFile(path: string, value: string | Uint8Array) {
  const tmp = path + ".next";
  try {
    writeFileSync(tmp, value);
    renameSync(tmp, path);
  } catch (error) {
    rmSync(tmp, { force: true });
    throw error;
  }
}

export type StoreTarget = { kind: "kv"; namespaceId: string; cwd: string } | { kind: "dir"; dir: string };

export class Store {
  private manifest: Manifest;
  private pending: (Entry & { h: string; logical: string })[] = [];
  private pages?: { scope: string; entries: Map<string, string> };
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

  /** Start empty. The persistent manifest includes old runs and is never a membership list. */
  beginPages(scope: string) {
    if (this.pages) throw new Error("Page generation already started");
    this.pages = { scope, entries: new Map() };
  }

  private select(id: string, h: string) {
    const entries = this.pages!.entries;
    const prior = entries.get(id);
    if (prior && prior !== h) throw new Error("Conflicting values for one generated key");
    entries.set(id, h);
    return prior === undefined;
  }

  /** Split large directories by one hash byte so each request needs at most one extra read. */
  async sealPages(): Promise<PageIndex> {
    if (!this.pages) throw new Error("No page generation in progress");
    const { scope, entries } = this.pages;
    this.pages = undefined;
    const ordered = (pairs: [string, string][]) =>
      Object.fromEntries(pairs.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
    if (entries.size <= INLINE_ENTRIES) return { version: 1, entries: ordered([...entries]) };

    const buckets = new Map<string, [string, string][]>();
    for (const [id, h] of entries) {
      const prefix = id.slice(0, 2);
      const bucket = buckets.get(prefix) ?? [];
      // Two 64-digit hex strings, four quotes, a colon and a comma per entry.
      if ((bucket.length + 1) * 134 + 1 > SHARD_BYTES) throw new Error("Generated page directory shard too large");
      bucket.push([id, h]);
      buckets.set(prefix, bucket);
    }
    const shards: Record<string, string> = {};
    for (const prefix of [...buckets.keys()].sort()) {
      const value = new TextEncoder().encode(JSON.stringify(ordered(buckets.get(prefix)!)));
      const h = hash(value);
      await this.queue({ key: `i:${scope}:${prefix}`, value }, shardKey(scope, h), hash(payloadIdentity(h, null)));
      shards[prefix] = h;
    }
    return { version: 1, shards };
  }

  /** True when `key` was last written from exactly `source`, so rendering it again can be skipped. */
  current(key: string, source: string) {
    const known = this.manifest.entries[key];
    if (known?.s !== source || !/^[0-9a-f]{64}$/.test(known.h)) return false;
    const id = hash(key);
    const physical = this.pages ? payloadKey(this.pages.scope, id, known.h) : key;
    if ((known.physical ?? key) !== physical || !this.matches(physical, known.h)) return false;
    if (this.pages) this.select(id, known.h);
    this.skipped++;
    return true;
  }

  /** Every key the manifest holds. */
  keys() {
    return Object.keys(this.manifest.entries);
  }

  async put(e: Entry) {
    // A preview must not select a payload that an upload would refuse on every retry.
    if (e.value.byteLength > VALUE_BYTES) throw new RangeError("KV value exceeds 25 MiB");
    if (e.metadata && metadataBytes(e.metadata) > METADATA_BYTES) throw new RangeError("KV metadata exceeds 1024 bytes");
    const h = digest(e);
    if (!this.pages) return this.queue(e, e.key, h);
    const id = hash(e.key);
    if (!this.select(id, h)) return; // Multiple paths can refer to the same raw blob.
    await this.queue(e, payloadKey(this.pages.scope, id, h), h);
  }

  private async queue(e: Entry, physical: string, h: string) {
    const known = this.manifest.entries[e.key];
    if (known?.h === h && (known.physical ?? e.key) === physical && this.matches(physical, h)) {
      known.s = e.source;
      this.unchanged++;
      return;
    }
    this.pending.push({ ...e, key: physical, logical: e.key, h });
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
        this.manifest.entries[e.logical] = { h: e.h, s: e.source, physical: e.key === e.logical ? undefined : e.key };
        this.written.push(e.logical);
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
        // The frame is the only mutable publication pointer. A concurrent preview must read
        // either the complete old JSON or the complete new JSON, even on a short write.
        writeFileSync(file + ".json", JSON.stringify({ key: e.key, metadata: e.metadata ?? null }));
        if (e.key.startsWith("c:")) replaceFile(file, e.value);
        else writeFileSync(file, e.value);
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
      // is lost. Forget overwritten keys first. An immutable upload at a different address
      // cannot overwrite the prior bytes, and only gets recorded after acknowledgement.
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
    replaceFile(this.manifestPath, JSON.stringify(this.manifest));
  }

  async close() {
    const flushed = await this.flush();
    if (!flushed) {
      await this.beforeWrite?.("post_batch_commit");
      this.save();
    }
  }
}
