/** Asks the Worker whether the live forge answers, and says so plainly either way. */
import { $ } from "./lib";

interface Status {
  up: boolean;
  ms?: number;
  checked?: string;
  branches?: number;
  tags?: number;
  main?: string | null;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export default async function init(root: HTMLElement) {
  const text = $(root, "[data-forge-text]");
  try {
    const started = performance.now();
    const response = await fetch("/forge/_status", { cache: "no-store" });
    const status = (await response.json()) as Status;
    const ms = status.ms ?? Math.round(performance.now() - started);
    root.classList.toggle("up", status.up);
    root.classList.toggle("down", !status.up);
    if (!status.up) {
      text.textContent = "The forge isn’t answering right now. The server may be restarting; the pages below will say so too.";
      return;
    }
    // Everything after the latency comes from the forge's own ref advertisement, read just now.
    const refs = [
      status.main ? `main at ${status.main.slice(0, 12)}` : "",
      status.branches !== undefined ? plural(status.branches, "branch", "branches") : "",
      status.tags !== undefined ? plural(status.tags, "tag", "tags") : "",
    ].filter(Boolean);
    text.textContent = `The forge is answering (${ms} ms from the edge)${refs.length ? `: ${refs.join(" · ")}` : ""}.`;
  } catch {
    root.classList.add("down");
    text.textContent = "Couldn’t reach the status check. The links below go straight to the forge.";
  }
}
