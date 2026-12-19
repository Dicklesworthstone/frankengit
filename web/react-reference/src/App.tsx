import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BrowserStoragePendingStore,
  decodeHexUtf8,
  FrankenGitApiError,
  FrankenGitHttpClient,
  VerifiedReadError,
  type AuthorityWatermark,
  type IssueSnapshot,
  type ObjectFormat,
  type PendingMutationRecord,
  type SourceTreeEntry,
  type VerifiedBlobResult,
} from '../../sdk/generated/index.ts';

type ActiveTab = 'browse' | 'issues' | 'pulls';

interface OptimisticIssueDraft {
  readonly number: number;
  readonly title: string;
  readonly body: string;
  readonly idempotencyKey: string;
}

interface VerifiedBadgeState {
  readonly status: 'idle' | 'verifying' | 'verified' | 'rejected';
  readonly result: VerifiedBlobResult | null;
  readonly errorCode: string | null;
  readonly message: string;
}

function initialRepoBaseUrl(): string {
  const params = new URLSearchParams(globalThis.location?.search ?? '');
  const paramRepo = params.get('repo');
  if (paramRepo && paramRepo.startsWith('/')) {
    return `${globalThis.location.origin}${paramRepo}`;
  }
  return `${globalThis.location?.origin ?? 'http://127.0.0.1:8080'}/repo`;
}

function initialObjectFormat(): ObjectFormat {
  const params = new URLSearchParams(globalThis.location?.search ?? '');
  return params.get('format') === 'sha256' ? 'sha256' : 'sha1';
}

/**
 * Minimal real-DOM React reference client consuming FrankenGit's public
 * authenticated HTTP API via the schema-generated TypeScript SDK.
 *
 * Security invariants:
 * - Zero `dangerouslySetInnerHTML`: renders inert text nodes only.
 * - Bearer tokens remain in-memory only (never stored in localStorage/sessionStorage).
 * - Displays exact `RepositoryAuthorityHead` / `snapshot_token` watermarks on every view.
 * - Preserves deterministic `Idempotency-Key` records in `sessionStorage` so lost
 *   HTTP responses or browser reloads recover idempotently without duplicates.
 * - Rolls back optimistic state and enters read-only fallback on API version mismatch
 *   or protocol refusal.
 */
export function App() {
  const [repoBaseUrl, setRepoBaseUrl] = useState<string>(initialRepoBaseUrl);
  const [objectFormat, setObjectFormat] = useState<ObjectFormat>(initialObjectFormat);
  const [tokenInput, setTokenInput] = useState<string>('');
  const [connected, setConnected] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<ActiveTab>('browse');

  const [watermark, setWatermark] = useState<AuthorityWatermark | null>(null);
  const [pinnedHead, setPinnedHead] = useState<string>('');
  const [readOnlyFallback, setReadOnlyFallback] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>('Disconnected. Connect a Bearer token to browse.');
  const [lastError, setLastError] = useState<string | null>(null);

  // Browse state
  const [selectedRef, setSelectedRef] = useState<string>('refs/heads/main');
  const [currentPath, setCurrentPath] = useState<string>('');
  const [treeEntries, setTreeEntries] = useState<readonly SourceTreeEntry[]>([]);
  const [selectedFilePath, setSelectedFilePath] = useState<string>('');
  const [blobText, setBlobText] = useState<string>('');
  const [commitSummary, setCommitSummary] = useState<string>('');
  const [verifiedBadge, setVerifiedBadge] = useState<VerifiedBadgeState>({
    status: 'idle',
    result: null,
    errorCode: null,
    message: 'Select a file and click Verify Offline Proof.',
  });

  // Issues & Pulls state
  const [issues, setIssues] = useState<readonly IssueSnapshot[]>([]);
  const [pullsCount, setPullsCount] = useState<number>(0);
  const [optimisticIssue, setOptimisticIssue] = useState<OptimisticIssueDraft | null>(null);
  const [issueTitle, setIssueTitle] = useState<string>('');
  const [issueBody, setIssueBody] = useState<string>('');
  const [commentIssueNumber, setCommentIssueNumber] = useState<string>('1');
  const [commentBody, setCommentBody] = useState<string>('');
  const [pendingMutations, setPendingMutations] = useState<readonly PendingMutationRecord[]>([]);

  const abortRef = useRef<AbortController | null>(null);

  const pendingStore = useMemo(
    () => new BrowserStoragePendingStore(globalThis.sessionStorage),
    [],
  );

  const client = useMemo(
    () =>
      new FrankenGitHttpClient({
        repositoryBaseUrl: repoBaseUrl,
        objectFormat,
        pendingStore,
      }),
    [repoBaseUrl, objectFormat, pendingStore],
  );

  useEffect(() => {
    setPendingMutations(client.pendingMutations());
    return () => {
      abortRef.current?.abort();
    };
  }, [client]);

  const syncClientMetadata = useCallback(() => {
    if (client.lastWatermark) {
      setWatermark(client.lastWatermark);
      setPinnedHead((prev) => (prev ? prev : client.lastWatermark!.snapshot_token));
    }
    setConnected(client.connected);
    setReadOnlyFallback(client.isReadOnlyFallback ? client.readOnlyReason ?? 'Read-only mode active' : null);
    setPendingMutations(client.pendingMutations());
  }, [client]);

  const startRequest = useCallback((): AbortSignal => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    return ctrl.signal;
  }, []);

  const handleApiError = useCallback(
    (err: unknown, context: string) => {
      syncClientMetadata();
      if (err instanceof DOMException && err.name === 'AbortError') {
        setStatusMessage(`${context}: cancelled cleanly.`);
        return;
      }
      if (err instanceof FrankenGitApiError) {
        setLastError(`${context}: HTTP ${err.status} (${err.code}) - ${err.message}`);
        if (err.apiVersionMismatch) {
          setOptimisticIssue(null);
          setReadOnlyFallback(err.message);
        }
        return;
      }
      if (err instanceof VerifiedReadError) {
        setLastError(`${context}: [${err.code}] ${err.message}`);
        return;
      }
      setLastError(`${context}: ${err instanceof Error ? err.message : String(err)}`);
    },
    [syncClientMetadata],
  );

  const loadTree = useCallback(
    async (path: string) => {
      setLastError(null);
      const signal = startRequest();
      try {
        const res = await client.listTree({ ref: selectedRef, path: path || undefined }, { signal });
        syncClientMetadata();
        setCurrentPath(path);
        setTreeEntries(res.entries);
        setStatusMessage(`Loaded ${res.entries.length} tree entries at ${path || '/'}.`);
        try {
          const commitRes = await client.getCommit(selectedRef, { signal });
          syncClientMetadata();
          setCommitSummary(`${commitRes.source_commit.slice(0, 16)} — ${decodeHexUtf8(commitRes.body_hex).split('\n\n')[1]?.trim() ?? ''}`);
        } catch {
          // Commit summary is best-effort display alongside tree.
        }
      } catch (err) {
        handleApiError(err, 'Tree browse');
      }
    },
    [client, selectedRef, startRequest, syncClientMetadata, handleApiError],
  );

  const loadBlob = useCallback(
    async (path: string) => {
      setLastError(null);
      const signal = startRequest();
      try {
        const res = await client.readBlob({ ref: selectedRef, path }, { signal });
        syncClientMetadata();
        setSelectedFilePath(path);
        setBlobText(decodeHexUtf8(res.content_hex));
        setVerifiedBadge({
          status: 'idle',
          result: null,
          errorCode: null,
          message: 'Unverified HTTP read. Click Verify Offline Proof to check Merkle + Git hashes.',
        });
        setStatusMessage(`Loaded blob ${path} (${res.returned_bytes} bytes).`);
      } catch (err) {
        handleApiError(err, 'Blob read');
      }
    },
    [client, selectedRef, startRequest, syncClientMetadata, handleApiError],
  );

  const verifySelectedBlobOffline = useCallback(async () => {
    const targetPath = selectedFilePath;
    const targetPin = pinnedHead || watermark?.snapshot_token || '';
    if (!targetPath || !targetPin) {
      setVerifiedBadge({
        status: 'rejected',
        result: null,
        errorCode: 'MISSING_PIN',
        message: 'Select a file and pin a RepositoryAuthorityHead snapshot token first.',
      });
      return;
    }
    setLastError(null);
    setVerifiedBadge({
      status: 'verifying',
      result: null,
      errorCode: null,
      message: 'Fetching FGC1 proof envelope and verifying Merkle + Git hashes offline...',
    });
    const signal = startRequest();
    try {
      const verified = await client.getAndVerifyBlobOffline(selectedRef, targetPath, targetPin, { signal });
      syncClientMetadata();
      setBlobText(verified.textUtf8);
      setVerifiedBadge({
        status: 'verified',
        result: verified,
        errorCode: null,
        message: `VERIFIED OFFLINE (${verified.objectFormat}): commit=${verified.commitOid.slice(0, 12)} blob=${verified.blobOid.slice(0, 12)} gen=${verified.generation}`,
      });
      setStatusMessage(`Cryptographically verified ${targetPath} under pinned head.`);
    } catch (err) {
      syncClientMetadata();
      const code = err instanceof VerifiedReadError ? err.code : err instanceof FrankenGitApiError ? err.code : 'UNKNOWN';
      const msg = err instanceof Error ? err.message : String(err);
      setVerifiedBadge({
        status: 'rejected',
        result: null,
        errorCode: code,
        message: `VERIFICATION FAILED [${code}]: ${msg}`,
      });
    }
  }, [client, selectedRef, selectedFilePath, pinnedHead, watermark, startRequest, syncClientMetadata]);

  const loadIssues = useCallback(async () => {
    setLastError(null);
    const signal = startRequest();
    try {
      const page = await client.listIssues({ after: 0, limit: 50 }, { signal });
      syncClientMetadata();
      setIssues(page.issues);
      setStatusMessage(`Loaded ${page.issues.length} canonical issue(s).`);
    } catch (err) {
      handleApiError(err, 'Issue list');
    }
  }, [client, startRequest, syncClientMetadata, handleApiError]);

  const loadPulls = useCallback(async () => {
    setLastError(null);
    const signal = startRequest();
    try {
      const page = await client.listPullRequests({ after: 0, limit: 50 }, { signal });
      syncClientMetadata();
      const rows = Array.isArray(page['pulls']) ? page['pulls'] : [];
      setPullsCount(rows.length);
      setStatusMessage(`Loaded ${rows.length} canonical pull request(s).`);
    } catch (err) {
      handleApiError(err, 'Pull request list');
    }
  }, [client, startRequest, syncClientMetadata, handleApiError]);

  const handleConnect = useCallback(async () => {
    setLastError(null);
    try {
      client.setBearerToken(tokenInput);
      setTokenInput('');
      setConnected(true);
      setStatusMessage('Connected with in-memory Bearer token.');
      await loadTree('');
    } catch (err) {
      handleApiError(err, 'Connect');
    }
  }, [client, tokenInput, loadTree, handleApiError]);

  const handleDisconnect = useCallback(() => {
    abortRef.current?.abort();
    client.disconnect();
    setConnected(false);
    setTreeEntries([]);
    setBlobText('');
    setIssues([]);
    setStatusMessage('Disconnected. In-memory token cleared.');
  }, [client]);

  const handleCreateIssue = useCallback(async () => {
    setLastError(null);
    const nextNumber = issues.reduce((max, row) => Math.max(max, row.number), 0) + 1;
    const trimmedTitle = issueTitle.trim();
    const trimmedBody = issueBody.trim();
    if (!trimmedTitle || !trimmedBody) {
      setLastError('Issue title and body are required.');
      return;
    }
    const optimistic: OptimisticIssueDraft = {
      number: nextNumber,
      title: trimmedTitle,
      body: trimmedBody,
      idempotencyKey: 'pending',
    };
    setOptimisticIssue(optimistic);
    const signal = startRequest();
    try {
      const receipt = await client.createIssue(
        { number: nextNumber, title: trimmedTitle, body: trimmedBody },
        { signal },
      );
      setOptimisticIssue(null);
      setIssueTitle('');
      setIssueBody('');
      syncClientMetadata();
      setStatusMessage(`Issue #${nextNumber} decided (tx=${String(receipt.tx_id ?? 'ok')}).`);
      await loadIssues();
    } catch (err) {
      // Fail-closed optimistic rollback: never leave stuck optimistic UI state!
      setOptimisticIssue(null);
      handleApiError(err, 'Create issue');
    }
  }, [client, issues, issueTitle, issueBody, startRequest, syncClientMetadata, loadIssues, handleApiError]);

  const handleAppendComment = useCallback(async () => {
    setLastError(null);
    const num = Number.parseInt(commentIssueNumber, 10);
    if (!Number.isSafeInteger(num) || num < 1 || !commentBody.trim()) {
      setLastError('Valid issue number and non-empty comment body required.');
      return;
    }
    const signal = startRequest();
    try {
      const receipt = await client.appendIssueComment(
        { number: num, body: commentBody.trim() },
        { signal },
      );
      setCommentBody('');
      syncClientMetadata();
      setStatusMessage(`Comment appended to #${num} (tx=${String(receipt.tx_id ?? 'ok')}).`);
      await loadIssues();
    } catch (err) {
      handleApiError(err, 'Append comment');
    }
  }, [client, commentIssueNumber, commentBody, startRequest, syncClientMetadata, loadIssues, handleApiError]);

  const handleRetryPending = useCallback(
    async (idempotencyKey: string) => {
      setLastError(null);
      const signal = startRequest();
      try {
        const receipt = await client.retryPendingMutation(idempotencyKey, { signal });
        syncClientMetadata();
        setStatusMessage(
          `Recovered pending mutation with original key ${idempotencyKey} (tx=${String(receipt.tx_id ?? 'ok')}).`,
        );
        await loadIssues();
      } catch (err) {
        handleApiError(err, 'Retry pending mutation');
      }
    },
    [client, startRequest, syncClientMetadata, loadIssues, handleApiError],
  );

  return (
    <main className="fg-shell">
      <header className="fg-banner" data-testid="authority-watermark-banner">
        <h1>FrankenGit React Reference Client</h1>
        <p data-testid="status-message">{statusMessage}</p>
        {readOnlyFallback && (
          <div className="fg-badge fg-badge-warn" data-testid="readonly-fallback-banner">
            READ-ONLY FALLBACK ACTIVE: {readOnlyFallback}
          </div>
        )}
        {lastError && (
          <p className="fg-badge fg-badge-err" data-testid="error-banner">
            {lastError}
          </p>
        )}
        <div className="fg-watermark" data-testid="authority-watermark">
          <div>
            <strong>Head:</strong>{' '}
            <span data-testid="watermark-head">{watermark?.source_head ?? 'unobserved'}</span>
          </div>
          <div>
            <strong>Snapshot Token:</strong>{' '}
            <span data-testid="watermark-snapshot">{watermark?.snapshot_token ?? 'unobserved'}</span>
          </div>
          <div>
            <strong>Format:</strong>{' '}
            <span data-testid="watermark-format">{watermark?.object_format ?? objectFormat}</span>
          </div>
          <div>
            <strong>Schema:</strong>{' '}
            <span>v{watermark?.schema_version ?? 1}</span>
          </div>
        </div>
      </header>

      <section className="fg-card" aria-label="Connection">
        <div className="fg-row">
          <label>
            Repo URL:{' '}
            <input
              data-testid="repo-url-input"
              value={repoBaseUrl}
              onChange={(e) => setRepoBaseUrl(e.target.value)}
              size={40}
            />
          </label>
          <label>
            Format:{' '}
            <select
              data-testid="format-select"
              value={objectFormat}
              onChange={(e) => setObjectFormat(e.target.value as ObjectFormat)}
            >
              <option value="sha1">sha1</option>
              <option value="sha256">sha256</option>
            </select>
          </label>
          <label>
            Bearer Token:{' '}
            <input
              data-testid="token-input"
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="64-hex token (in-memory only)"
              size={32}
            />
          </label>
          <button type="button" data-testid="connect-btn" onClick={() => void handleConnect()}>
            Connect
          </button>
          <button
            type="button"
            data-testid="disconnect-btn"
            onClick={handleDisconnect}
            disabled={!connected}
          >
            Disconnect
          </button>
        </div>
      </section>

      {pendingMutations.length > 0 && (
        <section className="fg-card" data-testid="pending-recovery-panel">
          <h2>Recoverable Pending Mutations (Original Idempotency Keys)</h2>
          <ul className="fg-list">
            {pendingMutations.map((rec) => (
              <li key={rec.idempotencyKey} data-testid="pending-mutation-item">
                <span>
                  {rec.actionLabel} — key=<code>{rec.idempotencyKey}</code> ({rec.state})
                </span>{' '}
                <button
                  type="button"
                  data-testid={`retry-pending-${rec.idempotencyKey}`}
                  onClick={() => void handleRetryPending(rec.idempotencyKey)}
                  disabled={readOnlyFallback !== null}
                >
                  Retry with Original Key
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <nav className="fg-row" style={{ marginBottom: '1rem' }}>
        <button
          type="button"
          data-testid="tab-browse"
          onClick={() => {
            setActiveTab('browse');
            void loadTree(currentPath);
          }}
        >
          Source Browse
        </button>
        <button
          type="button"
          data-testid="tab-issues"
          onClick={() => {
            setActiveTab('issues');
            void loadIssues();
          }}
        >
          Issues ({issues.length})
        </button>
        <button
          type="button"
          data-testid="tab-pulls"
          onClick={() => {
            setActiveTab('pulls');
            void loadPulls();
          }}
        >
          Pull Requests ({pullsCount})
        </button>
      </nav>

      {activeTab === 'browse' && (
        <section className="fg-card" data-testid="browse-view">
          <div className="fg-row">
            <label>
              Ref:{' '}
              <input
                data-testid="ref-input"
                value={selectedRef}
                onChange={(e) => setSelectedRef(e.target.value)}
              />
            </label>
            <button type="button" data-testid="reload-tree-btn" onClick={() => void loadTree('')}>
              Load Root Tree
            </button>
            {commitSummary && <span data-testid="commit-summary">HEAD: {commitSummary}</span>}
          </div>

          <ul className="fg-list" data-testid="tree-entries-list">
            {treeEntries.map((entry) => {
              const name = decodeHexUtf8(entry.name_hex);
              const nextPath = currentPath ? `${currentPath}/${name}` : name;
              return (
                <li key={entry.name_hex} data-testid={`tree-entry-${name}`}>
                  <button
                    type="button"
                    onClick={() =>
                      void (entry.kind === 'directory' ? loadTree(nextPath) : loadBlob(nextPath))
                    }
                  >
                    [{entry.kind}] {name}
                  </button>{' '}
                  <code>{entry.object_id.slice(0, 16)}</code>
                </li>
              );
            })}
          </ul>

          {selectedFilePath && (
            <div style={{ marginTop: '1rem' }} data-testid="blob-panel">
              <h3>File: {selectedFilePath}</h3>
              <div className="fg-row" style={{ marginBottom: '0.5rem' }}>
                <label>
                  Pinned Head Token:{' '}
                  <input
                    data-testid="pinned-head-input"
                    value={pinnedHead}
                    onChange={(e) => setPinnedHead(e.target.value)}
                    size={72}
                  />
                </label>
                <button
                  type="button"
                  data-testid="verify-blob-btn"
                  onClick={() => void verifySelectedBlobOffline()}
                >
                  Verify Offline Proof
                </button>
              </div>
              <div
                data-testid="verified-read-badge"
                data-verify-status={verifiedBadge.status}
                className={
                  verifiedBadge.status === 'verified'
                    ? 'fg-badge fg-badge-ok'
                    : verifiedBadge.status === 'rejected'
                      ? 'fg-badge fg-badge-err'
                      : 'fg-badge fg-badge-warn'
                }
              >
                {verifiedBadge.message}
              </div>
              <pre className="fg-code" data-testid="blob-content">
                {blobText}
              </pre>
            </div>
          )}
        </section>
      )}

      {activeTab === 'issues' && (
        <section className="fg-card" data-testid="issues-view">
          <div className="fg-row">
            <button type="button" data-testid="refresh-issues-btn" onClick={() => void loadIssues()}>
              Refresh Issues
            </button>
          </div>
          {optimisticIssue && (
            <p className="fg-badge fg-badge-warn" data-testid="optimistic-issue-draft">
              Submitting optimistic issue #{optimisticIssue.number}: {optimisticIssue.title}...
            </p>
          )}
          <ul className="fg-list" data-testid="issues-list">
            {issues.map((issue) => (
              <li key={issue.number} data-testid={`issue-row-${issue.number}`}>
                <strong>
                  #{issue.number} [{issue.state}] {issue.title}
                </strong>{' '}
                (v{issue.version})
                <div className="fg-code">{issue.body}</div>
              </li>
            ))}
          </ul>

          <h3>Open New Issue (Idempotent)</h3>
          <div className="fg-row">
            <input
              data-testid="issue-title-input"
              placeholder="Issue title"
              value={issueTitle}
              onChange={(e) => setIssueTitle(e.target.value)}
              disabled={readOnlyFallback !== null}
            />
            <input
              data-testid="issue-body-input"
              placeholder="Issue body"
              value={issueBody}
              onChange={(e) => setIssueBody(e.target.value)}
              disabled={readOnlyFallback !== null}
            />
            <button
              type="button"
              data-testid="create-issue-btn"
              onClick={() => void handleCreateIssue()}
              disabled={readOnlyFallback !== null}
            >
              Open Issue
            </button>
          </div>

          <h3>Append Comment (Idempotent)</h3>
          <div className="fg-row">
            <input
              data-testid="comment-issue-num-input"
              value={commentIssueNumber}
              onChange={(e) => setCommentIssueNumber(e.target.value)}
              size={6}
              disabled={readOnlyFallback !== null}
            />
            <input
              data-testid="comment-body-input"
              placeholder="Comment text"
              value={commentBody}
              onChange={(e) => setCommentBody(e.target.value)}
              disabled={readOnlyFallback !== null}
            />
            <button
              type="button"
              data-testid="append-comment-btn"
              onClick={() => void handleAppendComment()}
              disabled={readOnlyFallback !== null}
            >
              Append Comment
            </button>
          </div>
        </section>
      )}

      {activeTab === 'pulls' && (
        <section className="fg-card" data-testid="pulls-view">
          <h2>Pull Requests</h2>
          <p data-testid="pulls-count">Observed pull requests: {pullsCount}</p>
        </section>
      )}
    </main>
  );
}
