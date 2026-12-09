/** Small shared pieces for the figures: a frame loop that sleeps off screen, canvases that fit, controls, and the page's palette. */
import type { Reply } from "../client/engine";

// The figures are also imported by tests and by the stills script, where there is no window.
export const reduced = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

export const $ = <T extends Element = HTMLElement>(root: ParentNode, selector: string): T => {
  const el = root.querySelector<T>(selector);
  if (!el) throw Error("Missing " + selector);
  return el;
};
export const $$ = <T extends Element = HTMLElement>(root: ParentNode, selector: string): T[] => [
  ...root.querySelectorAll<T>(selector),
];
export const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));
export const mix = (a: number, b: number, t: number) => a + (b - a) * t;
export const smooth = (t: number) => {
  const c = clamp(t, 0, 1);
  return c * c * (3 - 2 * c);
};
/** Minus signs and grouping the way the text around the figures sets them. */
export const fmt = (v: number, digits = 0) =>
  v
    .toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })
    .replace("-", "−");


/** mulberry32: the figures that draw lots are repeatable from their seed. */
export function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Runs `fn` the first time half of `el`, or half a screen of it, is in view. */
export function seen(el: Element, fn: () => void) {
  const watch = new IntersectionObserver(
    (list) => {
      const e = list.at(-1)!;
      if (!e.isIntersecting || (e.intersectionRatio < 0.5 && e.intersectionRect.height < innerHeight * 0.5)) return;
      watch.disconnect();
      fn();
    },
    { threshold: [0, 0.25, 0.5, 0.75, 1] },
  );
  watch.observe(el);
}

export interface Loop {
  running: boolean;
  /** Draws one frame soon, whether or not the loop is running. */
  poke(): void;
}

/** Calls draw on every frame while `root` is on screen and the page is visible. */
export function loop(root: Element, draw: (dt: number, now: number) => void, running = !reduced): Loop {
  let raf = 0;
  let last = 0;
  let shown = false;
  let once = false;
  const tick = (now: number) => {
    raf = 0;
    once = false;
    const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
    last = now;
    draw(dt, now);
    if (running) wake();
  };
  const wake = () => {
    if (raf || document.hidden || !shown || !(running || once)) return;
    if (!last || performance.now() - last > 100) last = performance.now() - 16;
    raf = requestAnimationFrame(tick);
  };
  new IntersectionObserver(
    ([entry]) => {
      shown = entry!.isIntersecting;
      if (!shown && raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
      wake();
    },
    { rootMargin: "60px" },
  ).observe(root);
  document.addEventListener("visibilitychange", wake);
  return {
    get running() {
      return running;
    },
    set running(v) {
      running = v;
      wake();
    },
    poke() {
      once = true;
      wake();
    },
  };
}

/** Keeps a canvas at its displayed size. Calls back with CSS pixels after every change. */
export function fit(
  canvas: HTMLCanvasElement,
  onSize: (w: number, h: number, ratio: number) => void,
  maxRatio = 2,
) {
  const apply = () => {
    const { clientWidth: w, clientHeight: h } = canvas;
    if (!w || !h) return;
    const ratio = Math.min(maxRatio, devicePixelRatio || 1);
    const pw = Math.round(w * ratio);
    const ph = Math.round(h * ratio);
    if (canvas.width !== pw || canvas.height !== ph) {
      canvas.width = pw;
      canvas.height = ph;
    }
    onSize(w, h, ratio);
  };
  new ResizeObserver(apply).observe(canvas);
  apply();
}

/** Calls back with the width of an element, so that drawn text keeps its size on a phone. */
export function onWidth(el: Element, draw: (w: number) => void) {
  let last = 0;
  const apply = () => {
    const w = Math.max(280, Math.round(el.clientWidth));
    if (w === last) return;
    last = w;
    draw(w);
  };
  new ResizeObserver(apply).observe(el);
  apply();
}

export interface Slider {
  value: number;
  set(v: number): void;
}
/** Binds a range control: keeps its fill and its readout in step with its value. */
export function range(
  root: ParentNode,
  name: string,
  shown: (v: number) => string,
  onInput: (v: number) => void,
): Slider {
  const label = $(root, `[data-range="${name}"]`);
  const input = $<HTMLInputElement>(label, "input");
  const output = $<HTMLOutputElement>(label, "output");
  const paint = () => {
    const lo = Number(input.min);
    const hi = Number(input.max);
    const v = Number(input.value);
    input.style.setProperty("--p", `${((v - lo) / (hi - lo)) * 100}%`);
    const text = shown(slider.value);
    output.textContent = text;
    input.setAttribute("aria-valuetext", text);
  };
  const slider: Slider = {
    value: Number(input.value),
    /** The readout keeps exact values that the slider's own steps cannot hold. */
    set(v) {
      slider.value = v;
      input.value = String(v);
      paint();
    },
  };
  input.addEventListener("input", () => {
    slider.value = Number(input.value);
    paint();
    onInput(slider.value);
  });
  paint();
  return slider;
}

export function seg(root: ParentNode, name: string, onPick: (v: string) => void) {
  const group = $(root, `[data-seg="${name}"]`);
  const buttons = $$<HTMLButtonElement>(group, "button");
  const state = {
    value: buttons.find((b) => b.getAttribute("aria-pressed") === "true")?.dataset.v ?? "",
    set(v: string) {
      state.value = v;
      for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.v === v));
    },
  };
  group.addEventListener("click", (event) => {
    const button = (event.target as Element).closest<HTMLButtonElement>("button");
    if (!button) return;
    state.set(button.dataset.v!);
    onPick(state.value);
  });
  return state;
}

export function toggle(root: ParentNode, name: string, onChange: (on: boolean) => void) {
  const button = $(root, `[data-toggle="${name}"]`);
  const state = { on: button.getAttribute("aria-pressed") === "true" };
  button.addEventListener("click", () => {
    state.on = !state.on;
    button.setAttribute("aria-pressed", String(state.on));
    onChange(state.on);
  });
  return state;
}

export const line = (pts: [number, number][]) =>
  pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`).join("");

/** The page's colours, for canvases. Kept in step with site.css. */
export const C = {
  ink: "#05070b",
  panel: "#0c111a",
  text: "#eaeff7",
  soft: "#c5cfde",
  muted: "#97a5ba",
  faint: "#7b889c",
  line: "rgba(196,212,238,0.09)",
  line2: "rgba(196,212,238,0.17)",
  head: "#ff8a3d",
  gold: "#ffc857",
  ok: "#3ee0b0",
  refuse: "#ff5d73",
  agent: "#a78bfa",
  sky: "#5cc8ff",
  pink: "#f472b6",
};

const SVG = "http://www.w3.org/2000/svg";
/** Creates an SVG element with attributes. */
export function svg<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number> = {}, text?: string) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  if (text !== undefined) el.textContent = text;
  return el;
}

/** A short hex digest, the way the page shows IDs. */
export const short = (hex: string, n = 8) => hex.slice(0, n);

/** SHA-256 or SHA-1 of bytes, as lowercase hex, using the browser's own Web Crypto. */
export async function digest(algorithm: "SHA-1" | "SHA-256", bytes: Uint8Array) {
  const buffer = await crypto.subtle.digest(algorithm, bytes as unknown as ArrayBuffer);
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Reads data a figure's markup carries (parts.ts `embed`). */
export function embedded<T>(root: ParentNode, name: string): T {
  return JSON.parse($(root, `script[data-embed="${name}"]`).textContent!) as T;
}

/** Escapes text for markup the figures build. */
export const esc = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, reduced ? 0 : ms));

/* ---------- Engine figures ---------- */

/** Writes the engine's measured run time into the figure's badge, and pulses it. */
export function stamp(root: Element, reply: Pick<Reply, "ms">, extra = "") {
  const badge = root.querySelector<HTMLElement>("[data-eng]");
  const out = badge?.querySelector<HTMLElement>("[data-ms]");
  if (!badge || !out) return;
  const t = reply.ms < 1 ? `${reply.ms.toFixed(2)} ms` : reply.ms < 10 ? `${reply.ms.toFixed(1)} ms` : `${Math.round(reply.ms)} ms`;
  out.textContent = extra ? `${t} · ${extra}` : t;
  badge.classList.remove("ran");
  void badge.offsetWidth;
  badge.classList.add("ran");
}
/** Marks a figure busy while the engine loads or runs, so its controls don't double-fire. */
export function busy(root: Element, on: boolean) {
  root.classList.toggle("is-busy", on);
  root.querySelector<HTMLElement>("[data-eng]")?.classList.toggle("loading", on);
}
/** An object id, shortened, with the whole id on hover and for screen readers. */
export const oid = (hex: string, n = 8) => `<code class="oid" title="${esc(hex)}">${esc(hex.slice(0, n))}</code>`;
/** A refusal's name, as the engine gave it (nested names joined with ›). */
export const refusal = (name: string) => `<span class="refusal">${esc(name)}</span>`;
/** An accepted outcome. */
export const accepted = (text: string) => `<span class="accepted">${esc(text)}</span>`;
