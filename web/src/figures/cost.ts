/** The clone-cost chart is drawn at build time; this switches the measure it shows. */
import { $, seg } from "./lib";

export default function init(root: HTMLElement) {
  const chart = $(root, ".cost");
  seg(root, "metric", (v) => (chart.dataset.metric = v));
}
