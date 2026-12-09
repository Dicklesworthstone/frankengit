/** The 40-goal grid: filter by state from the legend, open a goal to read its evidence. */
import { $, $$ } from "./lib";

export default function init(root: HTMLElement) {
  const legend = $$<HTMLButtonElement>(root, "[data-legend] button");
  const goals = $$(root, "[data-goals] > li");
  let filter = "";
  for (const b of legend) {
    b.addEventListener("click", () => {
      filter = filter === b.dataset.state ? "" : b.dataset.state!;
      for (const o of legend) o.setAttribute("aria-pressed", String(o.dataset.state === filter));
      for (const g of goals) g.classList.toggle("dim", Boolean(filter) && g.dataset.state !== filter);
    });
  }
  $(root, "[data-goals]").addEventListener("click", (e) => {
    const button = (e.target as Element).closest<HTMLButtonElement>("button");
    if (!button) return;
    const open = button.getAttribute("aria-expanded") !== "true";
    button.setAttribute("aria-expanded", String(open));
    const detail = button.nextElementSibling as HTMLElement | null;
    if (detail) detail.hidden = !open;
    button.parentElement!.classList.toggle("open", open);
  });
}
