/** Filters the MCP tool registry by kind and name. */
import { $, $$, seg } from "./lib";

export default function init(root: HTMLElement) {
  const items = $$(root, "[data-tools] li");
  const input = $<HTMLInputElement>(root, "[data-q]");
  let kind = "all";
  const apply = () => {
    const words = input.value.toLowerCase().trim().replace(/[\s-]+/g, "_").split("_").filter(Boolean);
    for (const li of items) {
      const name = li.textContent!.toLowerCase();
      li.hidden = !((kind === "all" || li.dataset.kind === kind) && words.every((w) => name.includes(w)));
    }
  };
  seg(root, "kind", (v) => {
    kind = v;
    apply();
  });
  input.addEventListener("input", apply);
}
