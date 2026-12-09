/** Filters the negative-evidence ledger by area. */
import { $$, seg } from "./lib";

export default function init(root: HTMLElement) {
  const items = $$(root, "[data-neg] > li");
  seg(root, "cls", (v) => {
    for (const li of items) li.hidden = v !== "all" && li.dataset.cls !== v;
  });
}
