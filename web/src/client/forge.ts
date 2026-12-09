/**
 * The live forge at frankengit.com/forge, asked from the page. Every answer is checked by the engine
 * in the page rather than trusted; when the forge can't be reached, figures fall back to the
 * recording made when the site was built, and say so.
 */
import { fromHex, sample } from "./engine";

export const FORGE = "/forge/frankengit.git";

export interface Recorded {
  at: string;
  advert: string;
  advert2: string;
  head: string;
  commit: string;
  tree: string;
  present: string;
  absent: { id: string; envelope: string };
}
export const recorded = () => sample<Recorded>("forge");

async function get(path: string, init: RequestInit = {}, timeout = 12_000) {
  const r = await fetch(`${FORGE}/${path}`, { cache: "no-store", ...init, signal: AbortSignal.timeout(timeout) });
  return r;
}

/** The ref advertisement a `git clone` reads first (protocol v0, or v2 when asked). */
export async function advertisement(v2 = false): Promise<{ bytes: Uint8Array; live: boolean; at?: string }> {
  try {
    const r = await get("info/refs?service=git-upload-pack", v2 ? { headers: { "git-protocol": "version=2" } } : {});
    if (!r.ok) throw Error(`HTTP ${r.status}`);
    return { bytes: new Uint8Array(await r.arrayBuffer()), live: true };
  } catch {
    const rec = await recorded();
    return { bytes: fromHex(v2 ? rec.advert2 : rec.advert), live: false, at: rec.at };
  }
}

export interface Snapshot {
  head: string;
  commit: string;
  tree: string;
  live: boolean;
  at?: string;
  /** The root tree's entries at that head, when the forge answered live. */
  entries?: { name: string; id: string; kind: string }[];
}

/** The current authority head for refs/heads/main, as an `alg:N:hex` pin. */
export async function snapshot(): Promise<Snapshot> {
  try {
    const r = await get("api/v1/source/tree", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "ref=refs%2Fheads%2Fmain&object_format=sha1",
    });
    if (!r.ok) throw Error(`HTTP ${r.status}`);
    const j = await r.json();
    if (typeof j.snapshot_token !== "string") throw Error("no snapshot token");
    const name = (hex: string) => new TextDecoder().decode(Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16)));
    const entries = Array.isArray(j.entries)
      ? j.entries.map((e: { name_hex: string; object_id: string; kind: string }) => ({ name: name(e.name_hex), id: e.object_id, kind: e.kind }))
      : undefined;
    return { head: j.snapshot_token, commit: j.source_commit, tree: j.root_tree, live: true, entries };
  } catch {
    const rec = await recorded();
    return { head: rec.head, commit: rec.commit, tree: rec.tree, live: false, at: rec.at };
  }
}

/**
 * The forge's verified-read envelope for one object under one pinned head. Only a live snapshot can
 * be asked about live; a recorded one is answered from the recording (the commit and one absent id).
 */
export async function envelope(oid: string, snap: Snapshot): Promise<{ bytes: Uint8Array; status: number } | undefined> {
  if (!snap.live) {
    const rec = await recorded();
    if (oid === rec.commit) return { bytes: fromHex(rec.present), status: 200 };
    if (oid === rec.absent.id) return { bytes: fromHex(rec.absent.envelope), status: 200 };
    return undefined;
  }
  const r = await get(`api/v1/source/verified-object?object_format=sha1&object_id=${oid}&expected_head=${encodeURIComponent(snap.head)}`);
  return { bytes: new Uint8Array(await r.arrayBuffer()), status: r.status };
}
