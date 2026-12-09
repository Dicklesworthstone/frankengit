/** The credential builder: pick operations, see the grant and the exact `fg agent-credential issue` command. */
import { $, $$, embedded, seg } from "./lib";

const PUBLISHING = ["source-publish", "source-branch-create"];

export default function init(root: HTMLElement) {
  const roles = embedded<Record<string, string[]>>(root, "roles");
  const buttons = $$<HTMLButtonElement>(root, "[data-op]");
  const expiry = $<HTMLSelectElement>(root, "[data-expiry]");
  const sum = $(root, "[data-sum]");
  const cmd = $(root, "[data-cmd]");
  const copy = $<HTMLButtonElement>(root, "[data-copy-cmd]");
  const on = new Set<string>();

  const role = seg(root, "role", (v) => {
    on.clear();
    for (const op of roles[v] ?? []) on.add(op);
    paint();
  });

  const paint = () => {
    for (const b of buttons) b.setAttribute("aria-pressed", String(on.has(b.dataset.op!)));
    // Keep the encoder's order, which is the order of the buttons.
    const ops = buttons.map((b) => b.dataset.op!).filter((op) => on.has(op));
    const secs = Number(expiry.value);
    const hours = secs / 3600;
    const life = hours >= 24 ? `${hours / 24} day${hours / 24 === 1 ? "" : "s"}` : `${hours} hour${hours === 1 ? "" : "s"}`;
    const publishing = ops.filter((o) => PUBLISHING.includes(o));
    sum.innerHTML = ops.length
      ? `<p><b>${ops.length}</b> of ${buttons.length} operations · expires after <b>${life}</b></p>${
          publishing.length
            ? `<p class="warn">${publishing.map((p) => `<code>${p}</code>`).join(" and ")} also need a ref ceiling and a path ceiling; without them the issue command refuses.</p>`
            : ""
        }<p class="dim">Every operation not listed is denied. Holding the token is not enough to publish: each request also runs as a bounded IntentRun.</p>`
      : `<p class="dim">No operations: the credential would identify the agent and allow nothing.</p>`;
    const lines = [
      "fg agent-credential issue ./repository TENANT_ID REPOSITORY_ID \\",
      "  --trusted-local --incarnation INCARNATION_ID \\",
      "  --principal SPONSOR_ID --agent AGENT_ID --sponsor-kind human \\",
      "  --token-file ./agent.token --issued-at $NOW \\",
      `  --expires-at $((NOW + ${secs})) \\`,
      `  --operations ${ops.join(",") || "<none>"} \\`,
      ...(publishing.length ? ["  --source-ref-scope prefix:<hex of refs/heads/agent/> \\", "  --source-path-hex <hex of the allowed path> \\"] : []),
      "  --idempotency-key issue-agent-credential-1",
    ];
    cmd.textContent = lines.join("\n");
  };

  for (const b of buttons) {
    b.addEventListener("click", () => {
      const op = b.dataset.op!;
      if (on.has(op)) on.delete(op);
      else on.add(op);
      role.set("");
      paint();
    });
  }
  expiry.addEventListener("change", paint);
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(cmd.textContent ?? "");
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Select and copy";
    }
    setTimeout(() => (copy.textContent = "Copy command"), 1600);
  });
  for (const op of roles.review ?? []) on.add(op);
  paint();
}
