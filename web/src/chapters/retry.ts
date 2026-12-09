import { refusals, rejections } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, copy, figure, panel, section, seg, toggle, type Chapter } from "../parts";

/** A refusal named in the copy, checked against the vocabulary so a rename breaks the build. */
const known = (name: string) => {
  if (!refusals.some((r) => r.name === name)) throw Error(`retry: ${name} is not in RefusalCode`);
  return name;
};

export const retry: Chapter = {
  id: "retry",
  number: "02",
  label: "One answer per request",
  short: "Retries",
  icon: "retry",
  colour: "#ffc857",
  title: "A retry gets the *original answer*.",
  thesis:
    "A network attempt and a change are different things. FrankenGit seals each request under a stable transaction identity before doing any work, and from then on the transaction has exactly one outcome: a committed record or a named refusal. A dropped connection can’t lose that outcome or duplicate it. The client asks again, and gets the same answer.",
  sections: [
    ["seal", "Drop the connection, ask again"],
    ["refusals", "Every failure has a name"],
    ["quarantine", "Nothing is visible until it is checked"],
  ],
  blurb: "Every FrankenGit request is sealed under a stable identity and ends in exactly one outcome, which a retry recovers instead of repeating.",
};

const groups: [string, string, typeof refusals][] = [
  ["before", "Rejected before sealing", rejections],
  ["agent", "Agent protocol", refusals.filter((r) => r.point.startsWith("0x01"))],
  ["admission", "Refs and admission", refusals.filter((r) => r.point.startsWith("0x02"))],
];
if (groups.reduce((n, [, , list]) => n + list.length, 0) !== refusals.length + rejections.length)
  throw Error("retry: a refusal fell outside the catalog groups");

const catalog = () =>
  groups
    .map(
      ([id, label, list]) =>
        `<section class="codes" data-group="${id}" aria-label="${label}"><h4>${label} <span>${list.length}</span></h4><ul>${list
          .map((r) => `<li data-name="${r.name.toLowerCase()}" data-doc="${escape(r.doc.toLowerCase())}"><code class="pt">${r.point}</code><b>${r.name}</b><span>${copy(r.doc.replace(/`/g, ""))}</span></li>`)
          .join("")}</ul></section>`,
    )
    .join("");

export const renderRetry = () =>
  chapterOpen(retry) +
  section({
    id: "seal",
    eyebrow: "Stable identity",
    title: "Drop the connection. *Ask again.*",
    kicker:
      "Every push gets a transaction id derived from who sent it, its idempotency key and a digest of the canonical request. Send the same push twice and the store recognises it; reuse the key for a different push and it is rejected before anything is sealed. Edit the push and watch the id.",
    more: ["Transaction identity in the contract", blob("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")],
    body: figure({
      name: "seal",
      engine: "fgit-authority",
      todo: "Change the key, the branch or the commit, then send it. Every attempt is sealed in your browser against one store.",
      room: [1240, 760, 640],
      note: "A rejection happens before a seal exists and leaves no trace. Once sealed, a transaction can be retried and asked about, but never applied twice and never silently dropped.",
      body: `<div class="seal-grid"><div class="seal-compose"><p class="micro">Compose a push</p>
<label class="sfield"><span>Idempotency key</span><input type="text" data-key value="push-7f3a" maxlength="64" spellcheck="false" autocomplete="off" autocapitalize="off"></label>
<div class="sfield"><span>Branch</span>${seg(
        "ref",
        "Branch",
        [
          ["refs/heads/main", "main"],
          ["refs/heads/release", "release"],
          ["refs/heads/pack-reader", "pack-reader"],
        ],
        "refs/heads/main",
      )}</div>
<div class="sfield"><span>New commit</span>${seg(
        "new",
        "New commit",
        [
          ["head", "this revision"],
          ["parent", "its parent"],
          ["older", "forge main"],
        ],
        "head",
      )}</div>
<div class="seal-id" data-preview aria-live="polite"></div>
<div class="acts"><button type="button" class="btn sm go" data-send>Send this push</button>${toggle("drop", "Lose the reply")}</div></div>
<div class="seal-log"><div class="seal-lanes" aria-hidden="true"><span>Client</span><span>Server</span></div><ol class="sas" data-attempts aria-live="polite"></ol><div class="seal-sum" data-sum></div><div class="acts"><button type="button" class="btn sm" data-story>Replay the story</button><button type="button" class="btn sm" data-clear>Clear the log</button></div></div></div>`,
    }),
  }) +
  section({
    id: "refusals",
    eyebrow: "Typed refusal",
    title: "Every failure has *a name*.",
    kicker: `A refusal is part of repository history: it gets a decision position, so an audit or a retry can find it. FrankenGit names ${refusals.length} of them, each with a fixed code point, plus ${rejections.length} rejections for requests that never reach a seal. Unsupported behaviour is refused by name, never quietly handled some other way.`,
    more: ["The vocabulary in fgit-types", blob("crates/fgit-types/src/vocabulary.rs")],
    body: figure({
      name: "refusals",
      todo: "Search the vocabulary: try “ref”, “budget”, “capability” or “stale”.",
      kind: "registry",
      source: ["code"],
      note: `Read from \`crates/fgit-types/src/vocabulary.rs\` when this site was built. A peer that speaks a newer vocabulary is refused, never misread.`,
      body: `<div class="find"><label for="refusal-q" class="sr">Search refusals</label><input id="refusal-q" type="search" placeholder="Search ${refusals.length + rejections.length} codes by name or meaning" autocomplete="off" spellcheck="false" data-q><p class="count" aria-live="polite" data-count></p></div><div class="catalog" data-catalog>${catalog()}</div>`,
    }),
  }) +
  section({
    id: "quarantine",
    eyebrow: "Bounded admission",
    title: "Nothing is visible until *it is checked*.",
    kicker:
      "An incoming pack lands in quarantine. Framing, object headers, tree order, delta chains and expanded size are checked against budgets fixed before the work starts, and every object’s id is computed again. Only a complete, valid closure can be named by a decision, and a refusal names the limit it hit.",
    layout: "split",
    more: ["Import limits and profiles", blob("docs/LOCAL_SOURCE_IMPORT_PROFILES.md")],
    body:
      panel(
        `<ol class="gates">${[
          ["Framing", "PackFramingInvalid", "header, trailer and checksum"],
          ["Objects", "ObjectHeaderInvalid", "type and declared length"],
          ["Trees", "TreeEntryOrderingInvalid", "entry order, mode and name rules"],
          ["Deltas", "DeltaBudgetExceeded", "depth, fan-out, total work, cycles"],
          ["Size", "DecompressionBudgetExceeded", "expanded bytes and expansion ratio"],
          ["Identity", "NativeObjectIdMismatch", "every object ID recomputed"],
          ["Closure", "ObjectClosureIncomplete", "nothing referenced is missing"],
        ]
          .map(([gate, code, what]) => `<li><b>${gate}</b><span>${what}</span><code>${known(code!)}</code></li>`)
          .join("")}</ol>`,
        "gates-panel",
      ),
  }) +
  chapterClose;
