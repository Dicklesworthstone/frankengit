import { refusals, rejections } from "../data";
import { blob, escape } from "../layout";
import { chapterClose, chapterOpen, copy, figure, panel, section, seg, type Chapter } from "../parts";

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
    "A network attempt and a change are different things. FrankenGit seals each request under a stable transaction identity before it does any work, and from then on the transaction has exactly one terminal outcome: a committed record or a named refusal. A dropped connection proves nothing either way, so a client asks for the outcome by identity, and a retry returns that outcome instead of applying the change twice.",
  sections: [
    ["drop", "Drop the connection"],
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
    id: "drop",
    eyebrow: "Stable identity",
    title: "Drop the connection. *Ask again.*",
    kicker:
      "Pick the moment a merge request loses its connection, then retry it. Whatever happened on the server, the retry finds the same sealed transaction and gets its one outcome back.",
    more: ["Transaction identity in the contract", blob("docs/NORMATIVE_PROTOCOL_CONTRACTS.md")],
    body: figure({
      name: "drop",
      todo: "Choose where the connection drops, send the request, then retry it the same way or with a changed body.",
      kind: "model",
      source: ["model"],
      room: [720, 540, 500],
      note:
        "`IdempotencyKeyReuse` is a rejection: it happens before a seal exists and leaves no trace. Once a transaction is sealed, cancelling it leaves it undecided and retryable. There is deliberately no `Cancelled` refusal in the vocabulary.",
      body: `<div class="drop-ctl">${seg("cut", "Where the connection drops", [["none", "It doesn’t"], ["before", "Before the seal"], ["sealed", "After the seal"], ["after", "After publication"]], "after")}<div class="drop-acts"><button type="button" class="btn sm go" data-send>Send the merge</button><button type="button" class="btn sm" data-retry disabled>Retry, same body</button><button type="button" class="btn sm" data-change disabled>Retry, changed body</button></div></div>
<div class="drop-grid"><div class="wire" aria-hidden="true"><svg viewBox="0 0 640 170"><g class="lanes"><path d="M0 34H640"/><path d="M0 140H640"/><text x="632" y="24" text-anchor="end">CLIENT</text><text x="632" y="130" text-anchor="end">SERVER</text></g><g data-wire></g></svg></div>
<ol class="drop-log" aria-live="polite" data-log><li class="idle">Nothing sent yet. The repository head is at <b>41</b>.</li></ol></div>`,
    }),
  }) +
  section({
    id: "refusals",
    eyebrow: "Typed refusal",
    title: "Every failure has *a name*.",
    kicker: `A refusal is part of repository history: it gets a decision position, so an audit or a retry can find it. FrankenGit has ${refusals.length} of them, each with a fixed code point, and ${rejections.length} rejections for requests that never got as far as a seal. Unsupported behaviour is refused by name; it never falls back to something else.`,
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
      "An incoming pack lands in quarantine. Its framing, object headers, tree ordering, delta chains and expanded size are checked against budgets fixed before the work starts, and every object’s ID is computed again. Only a complete, valid closure can be named by a decision. Resource limits are part of the compatibility contract: a refusal says which limit was hit, and when `fg import` stops at its byte budget it names the flag and the value that would admit the history.",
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
