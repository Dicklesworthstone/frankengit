import { describe, expect, test } from 'bun:test';
import {
  BrowserStoragePendingStore,
  deriveDeterministicIdempotencyKey,
  FrankenGitApiError,
  FrankenGitHttpClient,
  MemoryPendingMutationStore,
  SCHEMA_REST_SURFACE_CATALOG,
  VerifiedReadError,
  verifyBlobEnvelopeOffline,
  verifyRefEnvelopeOffline,
  type FetchLike,
} from '../generated/index.ts';

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('FrankenGitHttpClient generated TypeScript SDK', () => {
  test('catalog is non-empty and derived from fgit-schema registry', () => {
    expect(SCHEMA_REST_SURFACE_CATALOG.length).toBeGreaterThan(50);
    const issueOpen = SCHEMA_REST_SURFACE_CATALOG.find(
      (e) => e.tool === 'frankengit_issue_open',
    );
    expect(issueOpen).toBeDefined();
    expect(issueOpen?.subsystem).toBe('forge');
  });

  test('refuses non-HTTPS remote origins while allowing trusted loopback', () => {
    expect(
      () =>
        new FrankenGitHttpClient({
          repositoryBaseUrl: 'http://example.invalid/repo',
        }),
    ).toThrow(FrankenGitApiError);
    const ok = new FrankenGitHttpClient({
      repositoryBaseUrl: 'http://127.0.0.1:8080/repo',
    });
    expect(ok.connected).toBe(false);
  });

  test('typed refusals for 401/403/404/409/413 and auto-disconnect on 401', async () => {
    for (const [status, code] of [
      [401, 'unauthorized'],
      [403, 'forbidden'],
      [404, 'not_found'],
      [409, 'source_snapshot_moved'],
      [413, 'payload_too_large'],
    ] as const) {
      const client = new FrankenGitHttpClient({
        repositoryBaseUrl: 'http://127.0.0.1:9001/repo',
        fetchImpl: async () => jsonResponse({ error: code }, status),
      });
      client.setBearerToken('a'.repeat(64));
      let caught: unknown;
      try {
        await client.listIssues();
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(FrankenGitApiError);
      const apiErr = caught as FrankenGitApiError;
      expect(apiErr.status).toBe(status);
      expect(apiErr.code).toBe(code);
      expect(client.connected).toBe(status !== 401);
    }
  });

  test('preserves deterministic Idempotency-Key across lost-response retry and simulated reload', async () => {
    const backed = new Map<string, string>();
    const fakeStorage = {
      get length() {
        return backed.size;
      },
      clear: () => backed.clear(),
      getItem: (k: string) => backed.get(k) ?? null,
      key: (i: number) => Array.from(backed.keys())[i] ?? null,
      removeItem: (k: string) => {
        backed.delete(k);
      },
      setItem: (k: string, v: string) => {
        backed.set(k, v);
      },
    } as Storage;

    const seenKeys: string[] = [];
    let attempt = 0;
    const fetchMock: FetchLike = async (_input, init) => {
      attempt += 1;
      const headers = init?.headers as Record<string, string>;
      seenKeys.push(headers['Idempotency-Key'] ?? '');
      if (attempt === 1) {
        throw new TypeError('Simulated dropped network response after server commit');
      }
      return jsonResponse({
        type: 'issue_decision',
        schema_version: 1,
        tx_id: 'tx-recovered-1',
        decision_sequence: 7,
        outcome: 'committed',
      });
    };

    const store1 = new BrowserStoragePendingStore(fakeStorage);
    const client1 = new FrankenGitHttpClient({
      repositoryBaseUrl: 'http://127.0.0.1:9002/repo',
      fetchImpl: fetchMock,
      pendingStore: store1,
    });
    client1.setBearerToken('b'.repeat(64));

    const expectedKey = await deriveDeterministicIdempotencyKey('fgsdk', [
      '/api/v1/issues/1/open',
      'expected_version=0&title=Test+Lost+Reply&body=Body',
    ]);

    let failed = false;
    try {
      await client1.createIssue({
        number: 1,
        title: 'Test Lost Reply',
        body: 'Body',
      });
    } catch {
      failed = true;
    }
    expect(failed).toBe(true);
    expect(client1.pendingMutations().length).toBe(1);
    expect(client1.pendingMutations()[0]?.idempotencyKey).toBe(expectedKey);
    expect(client1.pendingMutations()[0]?.state).toBe('lost_response_recoverable');

    // Simulate full browser reload: fresh store + fresh client reading same sessionStorage.
    const store2 = new BrowserStoragePendingStore(fakeStorage);
    const client2 = new FrankenGitHttpClient({
      repositoryBaseUrl: 'http://127.0.0.1:9002/repo',
      fetchImpl: fetchMock,
      pendingStore: store2,
    });
    client2.setBearerToken('b'.repeat(64));
    const pendingAfterReload = client2.pendingMutations();
    expect(pendingAfterReload.length).toBe(1);
    const receipt = await client2.retryPendingMutation(pendingAfterReload[0]!.idempotencyKey);
    expect(receipt.tx_id).toBe('tx-recovered-1');
    expect(seenKeys.length).toBe(2);
    expect(seenKeys[0]).toBe(seenKeys[1]);
    expect(client2.pendingMutations().length).toBe(0);
  });

  test('in-flight AbortSignal cancellation aborts cleanly without unhandled rejections', async () => {
    const controller = new AbortController();
    const client = new FrankenGitHttpClient({
      repositoryBaseUrl: 'http://127.0.0.1:9003/repo',
      fetchImpl: async (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Aborted by caller', 'AbortError'));
          });
        }),
    });
    client.setBearerToken('c'.repeat(64));
    const pending = client.listIssues(undefined, { signal: controller.signal });
    controller.abort();
    let aborted = false;
    try {
      await pending;
    } catch (err) {
      aborted = err instanceof DOMException && err.name === 'AbortError';
    }
    expect(aborted).toBe(true);
  });

  test('API schema_version mismatch fails closed into read-only fallback mode', async () => {
    const client = new FrankenGitHttpClient({
      repositoryBaseUrl: 'http://127.0.0.1:9004/repo',
      pendingStore: new MemoryPendingMutationStore(),
      fetchImpl: async () =>
        jsonResponse({
          type: 'issue_page',
          schema_version: 999,
          issues: [],
        }),
    });
    client.setBearerToken('d'.repeat(64));
    let mismatchErr: FrankenGitApiError | null = null;
    try {
      await client.listIssues();
    } catch (err) {
      if (err instanceof FrankenGitApiError) mismatchErr = err;
    }
    expect(mismatchErr?.apiVersionMismatch).toBe(true);
    expect(client.isReadOnlyFallback).toBe(true);

    // Subsequent mutations must fail closed while read-only fallback is active.
    let mutationErr: FrankenGitApiError | null = null;
    try {
      await client.createIssue({ number: 1, title: 'Blocked', body: 'Nope' });
    } catch (err) {
      if (err instanceof FrankenGitApiError) mutationErr = err;
    }
    expect(mutationErr?.code).toBe('read_only_fallback_active');
  });

  test('offline verified-read rejects corrupt FGC1 magic and invalid pinned head tokens', async () => {
    const badMagic = new Uint8Array([0x00, 0x01, 0x02, 0x03]);
    let refErr: VerifiedReadError | null = null;
    try {
      await verifyRefEnvelopeOffline(badMagic, {
        expectedHeadToken: `alg:2:${'aa'.repeat(32)}`,
        expectedRef: 'refs/heads/main',
      });
    } catch (err) {
      if (err instanceof VerifiedReadError) refErr = err;
    }
    expect(refErr?.code).toBe('INVALID_FRAME');

    let blobErr: VerifiedReadError | null = null;
    try {
      await verifyBlobEnvelopeOffline(badMagic, {
        expectedHeadToken: 'not-a-head-token',
        expectedRef: 'refs/heads/main',
        expectedPath: 'README.md',
      });
    } catch (err) {
      if (err instanceof VerifiedReadError) blobErr = err;
    }
    expect(blobErr?.code).toBe('INVALID_FRAME');
  });
});
