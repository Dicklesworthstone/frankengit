/**
 * Browser smoke test for a running copy of the site (`site.sh serve`, or the live domain).
 *
 *   bun src/smoke.ts [base-url]      default http://127.0.0.1:8788
 *
 * Crawls every same-origin page linked from the home page, then opens each one at a desktop
 * and a phone viewport. A page fails if it answers with an error status, logs a console
 * error or uncaught exception, scrolls sideways, or has a figure that never mounts after it
 * is scrolled into view. The forge itself (/forge/frankengit.git/...) is FrankenGit's own UI
 * and has its own tests; only its lobby at /forge/ is checked here. Exit status 1 on any
 * failure.
 *
 * Browser: the installed Google Chrome by default; set SMOKE_CHANNEL (for example
 * "chromium") or SMOKE_EXECUTABLE to use another build.
 */
import { chromium, type Page } from "playwright-core";

const base = new URL(process.argv[2] ?? "http://127.0.0.1:8788");
const viewports = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "phone", width: 390, height: 844 },
] as const;

const browser = await chromium.launch(
  process.env.SMOKE_EXECUTABLE
    ? { executablePath: process.env.SMOKE_EXECUTABLE }
    : { channel: process.env.SMOKE_CHANNEL ?? "chrome" },
);
const failures: string[] = [];

/** Same-origin page paths, without the forge's own UI or file downloads. */
function pagePath(href: string): string | null {
  const url = new URL(href, base);
  if (url.origin !== base.origin) return null;
  if (url.pathname.startsWith("/forge/") && url.pathname !== "/forge/") return null;
  if (/\.[a-z0-9]+$/i.test(url.pathname)) return null;
  return url.pathname;
}

async function crawl(page: Page): Promise<string[]> {
  const seen = new Set<string>(["/"]);
  const queue = ["/"];
  while (queue.length) {
    const path = queue.shift()!;
    await page.goto(new URL(path, base).href);
    const hrefs = await page.$$eval("a[href]", (links) => links.map((a) => (a as HTMLAnchorElement).href));
    for (const href of hrefs) {
      const found = pagePath(href);
      if (found && !seen.has(found)) {
        seen.add(found);
        queue.push(found);
      }
    }
  }
  return [...seen].sort();
}

async function check(page: Page, path: string, viewport: string) {
  const where = `${path} (${viewport})`;
  const errors: string[] = [];
  const onConsole = (m: { type(): string; text(): string }) => {
    if (m.type() === "error") errors.push(m.text());
  };
  const onError = (e: Error) => errors.push(e.message);
  page.on("console", onConsole);
  page.on("pageerror", onError);
  try {
    const response = await page.goto(new URL(path, base).href, { waitUntil: "load" });
    const status = response?.status() ?? 0;
    // The forge lobby answers 503 while the forge is down; that is its designed offline state.
    if (status >= 400 && !(path === "/forge/" && status === 503)) failures.push(`${where}: HTTP ${status}`);
    // A chapter's page holds its chapter in view until the reader scrolls; a small wheel releases
    // that hold the way a reader would, so the scripted scrolling below isn't pulled back.
    await page.mouse.wheel(0, 1);
    // Scroll through the page so every lazily mounted figure starts.
    const figures = await page.$$("[data-fig]");
    for (const figure of figures) {
      await figure.scrollIntoViewIfNeeded();
      await page
        .waitForFunction((el) => (el as HTMLElement).dataset.ready !== undefined, figure, { timeout: 5000 })
        .catch(async () => failures.push(`${where}: figure ${await figure.getAttribute("data-fig")} did not mount`));
    }
    const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (sideways > 1) failures.push(`${where}: scrolls sideways by ${sideways}px`);
    for (const error of errors) failures.push(`${where}: ${error}`);
  } finally {
    page.off("console", onConsole);
    page.off("pageerror", onError);
  }
}

try {
  const crawler = await browser.newPage();
  const paths = await crawl(crawler);
  await crawler.close();
  for (const viewport of viewports) {
    const context = await browser.newContext({
      viewport: { width: viewport.width, height: viewport.height },
      isMobile: viewport.name === "phone",
      hasTouch: viewport.name === "phone",
    });
    const page = await context.newPage();
    for (const path of paths) await check(page, path, viewport.name);
    const missing = await page.goto(new URL("/no-such-page/", base).href);
    if (missing?.status() !== 404) failures.push(`/no-such-page/ (${viewport.name}): expected 404, got ${missing?.status()}`);
    await context.close();
  }
  console.log(`smoke: ${paths.length} pages x ${viewports.length} viewports against ${base.origin}`);
} finally {
  await browser.close();
}

if (failures.length) {
  for (const failure of failures) console.error(`FAIL ${failure}`);
  process.exit(1);
}
console.log("smoke: no failures");
