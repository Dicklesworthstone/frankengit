/** Git object IDs in both hash formats, computed by the browser's Web Crypto with Git's blob framing. */
import { $, digest } from "./lib";

const visible = (s: string) => s.replaceAll("\\", "\\\\").replaceAll("\n", "\\n").replaceAll("\t", "\\t");

export default function init(root: HTMLElement) {
  const input = $<HTMLTextAreaElement>(root, "[data-in]");
  const hdr = $(root, "[data-hdr]");
  const body = $(root, "[data-body]");
  const out1 = $(root, "[data-sha1]");
  const out256 = $(root, "[data-sha256]");
  let seq = 0;
  const run = async () => {
    const mine = ++seq;
    const bytes = new TextEncoder().encode(input.value);
    const header = new TextEncoder().encode(`blob ${bytes.length}\0`);
    const framed = new Uint8Array(header.length + bytes.length);
    framed.set(header);
    framed.set(bytes, header.length);
    hdr.textContent = `blob ${bytes.length}`;
    const text = visible(input.value);
    body.textContent = text.length > 140 ? `${text.slice(0, 140)}…` : text;
    const [a, b] = await Promise.all([digest("SHA-1", framed), digest("SHA-256", framed)]);
    if (mine !== seq) return;
    out1.textContent = a;
    out256.textContent = b;
  };
  input.addEventListener("input", () => void run());
  void run();
}
