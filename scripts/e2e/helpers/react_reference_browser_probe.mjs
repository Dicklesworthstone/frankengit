#!/usr/bin/env node
/**
 * Real Google Chrome Playwright probe driving the React 19 reference client
 * (`web/react-reference/`) against live `fg serve-http` via a loopback proxy.
 *
 * Verifies:
 *  1. Unauthorized 401 refusal without leaking repository content.
 *  2. Authenticated source browse + live RepositoryAuthorityHead watermark.
 *  3. Offline WebCrypto Merkle + native Git SHA-1/SHA-256 verified-blob proof
 *     acceptance AND bit-flipped tamper rejection.
 *  4. Issue open + REAL dropped-response after canonical commit + full
 *     browser `page.reload()` + identical-key idempotent retry proving exact
 *     single-issue convergence and zero stuck optimistic UI.
 *  5. Server API schema_version mismatch -> fail-closed read-only fallback mode.
 *  6. Zero uncaught page errors and zero unhandled promise rejections.
 */

import { createRequire } from 'node:module';
import path from 'node:path';
import process from 'node:process';

const require = createRequire(import.meta.url);

function arg(name) {
  const idx = process.argv.indexOf(`--${name}`);
  if (idx < 0 || idx + 1 >= process.argv.length) {
    throw new Error(`Missing required argument --${name}`);
  }
  return process.argv[idx + 1];
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function main() {
  const chrome = arg('chrome');
  const appUrl = arg('app-url');
  const proxyOrigin = arg('proxy-origin');
  const token = arg('token');
  const format = arg('format');
  const playwrightPath = arg('playwright-path');

  const { chromium } = require(path.resolve(playwrightPath));
  const browser = await chromium.launch({
    executablePath: chrome,
    headless: true,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
  });

  const pageErrors = [];
  const consoleErrors = [];

  try {
    const context = await browser.newContext();
    await context.addInitScript(() => {
      globalThis.__fgUnhandledRejections = [];
      globalThis.addEventListener('unhandledrejection', (ev) => {
        globalThis.__fgUnhandledRejections.push(String(ev.reason));
      });
    });

    const page = await context.newPage();
    page.on('pageerror', (err) => pageErrors.push(String(err)));
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.goto(appUrl, { waitUntil: 'networkidle', timeout: 30_000 });

    // 1. Unauthenticated / bad-token browse MUST refuse with HTTP 401 and leak zero entries!
    await page.getByTestId('token-input').fill('0'.repeat(64));
    await page.getByTestId('connect-btn').click();
    await page.getByTestId('error-banner').waitFor({ state: 'visible', timeout: 15_000 });
    const unauthErr = (await page.getByTestId('error-banner').textContent()) ?? '';
    assert(unauthErr.includes('HTTP 401'), `Expected HTTP 401 refusal, got: ${unauthErr}`);
    const leakedEntries = await page.locator('[data-testid="tree-entries-list"] li').count();
    assert(leakedEntries === 0, `Unauthorized browse leaked ${leakedEntries} tree entries!`);

    // 2. Connect with valid token -> tree browse + live RepositoryAuthorityHead watermark
    await page.getByTestId('token-input').fill(token);
    await page.getByTestId('connect-btn').click();
    await page.getByTestId('tree-entry-README.md').waitFor({ state: 'visible', timeout: 15_000 });
    const watermarkHead = ((await page.getByTestId('watermark-head').textContent()) ?? '').trim();
    const watermarkSnap = ((await page.getByTestId('watermark-snapshot').textContent()) ?? '').trim();
    const watermarkFmt = ((await page.getByTestId('watermark-format').textContent()) ?? '').trim();
    assert(watermarkHead !== 'unobserved' && watermarkHead.length >= 32, `Bad watermarkHead: ${watermarkHead}`);
    assert(watermarkSnap.startsWith('alg:2:'), `Bad snapshot token: ${watermarkSnap}`);
    assert(watermarkFmt === format, `Expected format ${format}, got ${watermarkFmt}`);

    // Click README.md -> blob content loads
    await page.locator('[data-testid="tree-entry-README.md"] button').click();
    await page.getByTestId('blob-panel').waitFor({ state: 'visible', timeout: 15_000 });
    const blobContent = (await page.getByTestId('blob-content').textContent()) ?? '';
    assert(blobContent.includes('FrankenGit D-WEB reference fixture'), `Unexpected README content: ${blobContent}`);

    // 3a. Offline cryptographic Merkle + native Git verified-blob acceptance!
    await page.getByTestId('verify-blob-btn').click();
    await page.waitForFunction(
      () => {
        const s = document.querySelector('[data-testid="verified-read-badge"]')?.getAttribute('data-verify-status');
        return s === 'verified' || s === 'rejected';
      },
      null,
      { timeout: 15_000 },
    );
    const verifiedStatus = await page.getByTestId('verified-read-badge').getAttribute('data-verify-status');
    const verifiedBadgeText = (await page.getByTestId('verified-read-badge').textContent()) ?? '';
    assert(
      verifiedStatus === 'verified' && verifiedBadgeText.includes(`VERIFIED OFFLINE (${format})`),
      `Expected verified badge, got status=${verifiedStatus}: ${verifiedBadgeText}`,
    );

    // 3b. Planted 1-byte tamper in real FGC1 proof envelope -> offline verifier MUST reject fail-closed!
    const armTamper = await fetch(`${proxyOrigin}/_test/fault?mode=tamper_verified_blob`, { method: 'POST' });
    assert(armTamper.ok, 'Failed to arm tamper_verified_blob fault');
    await page.getByTestId('verify-blob-btn').click();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="verified-read-badge"]')?.getAttribute('data-verify-status') === 'rejected',
      null,
      { timeout: 15_000 },
    );
    const tamperedBadgeText = (await page.getByTestId('verified-read-badge').textContent()) ?? '';
    assert(
      tamperedBadgeText.includes('VERIFICATION FAILED'),
      `Tampered proof was not rejected cleanly: ${tamperedBadgeText}`,
    );

    // 4. Switch to Issues -> arm REAL dropped reply after canonical commit -> reload -> idempotent retry!
    await page.getByTestId('tab-issues').click();
    await page.getByTestId('issues-view').waitFor({ state: 'visible', timeout: 15_000 });

    const armDrop = await fetch(`${proxyOrigin}/_test/fault?mode=drop_issue_open_reply`, { method: 'POST' });
    assert(armDrop.ok, 'Failed to arm drop_issue_open_reply fault');

    await page.getByTestId('issue-title-input').fill(`Lost Reply Issue (${format})`);
    await page.getByTestId('issue-body-input').fill('Committed canonically before dropped HTTP reply.');
    await page.getByTestId('create-issue-btn').click();

    // Pending recovery panel appears and optimistic draft rolled back cleanly!
    await page.getByTestId('pending-recovery-panel').waitFor({ state: 'visible', timeout: 15_000 });
    const stuckOptimistic = await page.getByTestId('optimistic-issue-draft').count();
    assert(stuckOptimistic === 0, 'Optimistic draft remained stuck after dropped reply!');
    const pendingKeyTextBefore = (await page.locator('[data-testid="pending-mutation-item"] code').first().textContent()) ?? '';
    assert(pendingKeyTextBefore.startsWith('fgsdk-'), `Unexpected idempotency key: ${pendingKeyTextBefore}`);

    // Full browser reload! SessionStorage retains the exact original Idempotency-Key!
    await page.reload({ waitUntil: 'networkidle', timeout: 30_000 });
    await page.getByTestId('pending-recovery-panel').waitFor({ state: 'visible', timeout: 15_000 });
    const pendingKeyTextAfter = (await page.locator('[data-testid="pending-mutation-item"] code').first().textContent()) ?? '';
    assert(
      pendingKeyTextAfter === pendingKeyTextBefore,
      `Key changed across reload: ${pendingKeyTextBefore} != ${pendingKeyTextAfter}`,
    );

    // Reconnect token (in-memory only, never persisted!) and retry with exact original key!
    await page.getByTestId('token-input').fill(token);
    await page.getByTestId('connect-btn').click();
    await page.getByTestId('tree-entry-README.md').waitFor({ state: 'visible', timeout: 15_000 });
    await page.getByTestId(`retry-pending-${pendingKeyTextAfter}`).click();
    await page.waitForFunction(
      () => document.querySelectorAll('[data-testid="pending-mutation-item"]').length === 0,
      null,
      { timeout: 15_000 },
    );

    // Switch to Issues tab -> EXACTLY 1 issue exists (idempotent convergence, zero duplicate!)
    await page.getByTestId('tab-issues').click();
    await page.getByTestId('issue-row-1').waitFor({ state: 'visible', timeout: 15_000 });
    const issueCount = await page.locator('[data-testid="issues-list"] li').count();
    assert(issueCount === 1, `Expected exactly 1 issue after lost-reply retry, got ${issueCount}`);

    // Append idempotent comment cleanly
    await page.getByTestId('comment-issue-num-input').fill('1');
    await page.getByTestId('comment-body-input').fill('Verified idempotent comment.');
    await page.getByTestId('append-comment-btn').click();
    await page.waitForFunction(
      () => (document.querySelector('[data-testid="status-message"]')?.textContent ?? '').includes('Comment appended to #1'),
      null,
      { timeout: 15_000 },
    );

    // 5. Server schema_version mismatch -> fail-closed read-only fallback mode!
    const armVersion = await fetch(`${proxyOrigin}/_test/fault?mode=schema_version_mismatch`, { method: 'POST' });
    assert(armVersion.ok, 'Failed to arm schema_version_mismatch fault');
    await page.getByTestId('refresh-issues-btn').click();
    await page.getByTestId('readonly-fallback-banner').waitFor({ state: 'visible', timeout: 15_000 });
    const createDisabled = await page.getByTestId('create-issue-btn').isDisabled();
    assert(createDisabled === true, 'create-issue-btn must be disabled in read-only fallback mode!');

    const unhandledRejections = await page.evaluate(() => globalThis.__fgUnhandledRejections ?? []);
    assert(pageErrors.length === 0, `Uncaught page errors: ${JSON.stringify(pageErrors)}`);
    assert(unhandledRejections.length === 0, `Unhandled promise rejections: ${JSON.stringify(unhandledRejections)}`);

    console.log(
      JSON.stringify({
        passed: true,
        format,
        watermarkHead,
        watermarkSnap,
        verifiedBadgeText,
        tamperedBadgeText,
        recoveredIdempotencyKey: pendingKeyTextAfter,
        issueCountAfterReloadRetry: issueCount,
        readOnlyFallbackActive: true,
        pageErrors: [],
        unhandledRejections: [],
      }),
    );
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
