/** Search the refusal vocabulary. The markup already holds every code; this only filters it. */
import { $, $$ } from "./lib";

export default function init(root: HTMLElement) {
  const input = $<HTMLInputElement>(root, "[data-q]");
  const count = $(root, "[data-count]");
  const items = $$(root, ".codes li");
  const groups = $$(root, ".codes");
  const apply = () => {
    const words = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const li of items) {
      const hay = `${li.dataset.name} ${li.dataset.doc}`;
      const hit = words.every((w) => hay.includes(w));
      li.hidden = !hit;
      if (hit) shown++;
    }
    for (const g of groups) g.hidden = $$(g, "li").every((li) => li.hidden);
    count.textContent = words.length ? `${shown} of ${items.length}` : `${items.length} codes`;
  };
  input.addEventListener("input", apply);
  apply();
}
