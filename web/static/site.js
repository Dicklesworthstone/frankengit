const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- Header ---------- */
const bar = $(".progress i");
// The mark is a branch: as the page scrolls, the authority head advances along its main line,
// one exact predecessor at a time, and the commits behind it light up.
const nodes = $$(".top .mark [data-node]");
let lastHead = -1;
let queued = 0;
function scrolled() {
  queued = 0;
  document.body.classList.toggle("scrolled", scrollY > 24);
  const room = document.documentElement.scrollHeight - innerHeight;
  const progress = room > 0 ? Math.min(1, scrollY / room) : 0;
  if (bar) bar.style.transform = `scaleX(${progress})`;
  const head = calm ? nodes.length - 1 : Math.min(nodes.length - 1, Math.floor(progress * nodes.length));
  if (head === lastHead) return;
  lastHead = head;
  nodes.forEach((node, i) => {
    node.toggleAttribute("data-lit", i < head);
    node.toggleAttribute("data-head", i === head);
  });
}
addEventListener("scroll", () => (queued ||= requestAnimationFrame(scrolled)), { passive: true });
scrolled();

const menu = $(".menu");
if (menu) {
  addEventListener("click", (event) => {
    if (menu.open && (!menu.contains(event.target) || event.target.closest("a"))) menu.open = false;
  });
  addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !menu.open) return;
    menu.open = false;
    $("summary", menu).focus();
  });
}

/* ---------- Copy buttons on command blocks ---------- */
addEventListener("click", async (event) => {
  const button = event.target.closest?.("button[data-copy]");
  if (!button) return;
  const label = $("span", button);
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    if (label) label.textContent = "Copied";
  } catch {
    if (label) label.textContent = "Select to copy";
  }
  setTimeout(() => label && (label.textContent = "Copy"), 1600);
});
