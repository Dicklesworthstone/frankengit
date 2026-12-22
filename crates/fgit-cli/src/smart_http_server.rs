//! Explicit loopback repository HTTP service with operator credentials.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fgit_crypto::sha256_digest;
use fgit_node::index_maintenance::{IndexKind, MaintenanceConfig, MaintenanceGroup};
use fgit_node::outcome_checkpoint::{
    AutoOutcomeCheckpointConfig, AutoOutcomeCheckpointService, DEFAULT_AUTO_CHECKPOINT_POLL_MS,
    DEFAULT_AUTO_CHECKPOINT_PRIORITY_THRESHOLD, DEFAULT_AUTO_CHECKPOINT_SOFT_THRESHOLD,
    MAX_REPLAY_BATCHES_LIMIT, OutcomeCheckpointLimits,
};
use fgit_node::s3_fifo::EvictionPolicy;
use fgit_node::{
    AuthorityRetryPolicy, GitDaemonReceiveProcessingTimeout, GitDaemonServerLimits,
    GitDaemonServerReceipt, GitDaemonSessionTimeout, HttpIngressPolicy, HttpTrustedOrigin,
    NodeConfig, OneNode,
};
use fgit_types::{
    GitHashAlgorithm, PrincipalId, RefName, RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::publication_support::quote;
use crate::workflow_command::artifacts as workflow_artifacts;

use crate::service_stop as stop_file;

mod repositories;

#[cfg(target_os = "linux")]
mod workflow;

#[cfg(all(test, unix))]
mod token_file_tests;

const USAGE: &str = "usage: fg serve-http <storage-root> <tenant-id> <repository-id> <loopback-or-trusted-proxy-address>
  --trusted-local (--token-file <path> --principal <id> | --credentials-file <path> | --canonical-credentials)
  [--trusted-proxy-profile <private-file>]
  [--allow-receive] [--allow-issues] [--allow-discussions] [--allow-outcomes] [--allow-pulls] [--allow-source]
  [--allow-protection] [--enable-default-branch-admin] [--allow-queues] [--allow-queue-landings]
  [--lfs-root <private-directory>] [--artifact-root <absolute-private-directory>]
  [--require-lfs-payloads <absolute-private-directory>]
  [--expected-incarnation <id>] [--max-sessions <1..1000000>] [--max-in-flight <1..16>]
  [--idle-timeout-secs <1..86400>] [--head-timeout-secs <1..300>] [--session-timeout-secs <1..3600>]
  [--max-pre-head-total <1..4096>] [--max-pre-head-per-peer <1..512>]
  [--auth-failure-limit <1..10000>] [--auth-failure-window-secs <1..3600>]
  [--session-secs-per-mib <n>] [--session-max-extension-secs <n>]
  [--continuous --stop-file <path>]
  [--auto-checkpoint-threshold <1..65535>] [--auto-checkpoint-priority <1..65535>]
  [--auto-checkpoint-poll-ms <10..60000>] [--auto-checkpoint-max-decisions <1..65536>]
  [--disable-auto-checkpoint]
  [--processing-timeout-secs <1..3600>] [--receive-max-input-mib <1..1024>]
  [--receive-max-expanded-mib <1..65536>] [--receive-max-blob-mib <1..1024>] [--pack-max-expanded-mib <1..65536>] [--upload-max-graph-edges <1..268435456>] [--upload-keepalive-secs <0..300>] [--pack-max-blob-mib <non-zero>] [--pack-compression default|adaptive] [--delta-base-mode linear|arborescence] [--eviction-policy s3-fifo-adaptive|s3-fifo-static|lru-baseline] [--object-decode-cache-kib <0..4194304>] [--budget-controller lyapunov|static] [--combiner-window-mode static|adaptive] [--pack-cache-mib <0..65536>] [--received-pack-cache-mib <0..65536>] [--authority-retry-policy adaptive|fixed] [--enable-ref-in-want] [--enable-object-info] [--no-upload-visibility-warmup] [--no-persistent-upload-visibility]
  [--trusted-origin <origin>] [--entitlement-file <path>] [--serving-cell <32-hex-cell-id>]
  [--max-asset-bytes <1..536870912>]
  [--plane-keys-file <private-file> [--plane-staging-root <private-directory>]
    [--plane-credential-key-file <private-file>]]
  [--metrics-address <numeric-loopback-address>] [--import-receipts-dir <directory>] [--backup-receipt-file <path>]
  [--index-state-dir <private-directory> --index-state init|resume
   --index-profile lexical|symbols|both --index-format sha1|sha256
   [--index-token-profile ascii-word-postings-v1|unicode-word-postings-v1] (lexical or both, repeat on resume)
   [--index-symbol-state-dir <private-directory>]
   --index-ref <full-ref> [--index-ref <full-ref> ...]
   [--index-interval-secs <1..3600>] [--index-attempt-timeout-secs <1..3600>]
   [--index-max-files <1..20000>] [--index-max-source-bytes <1..268435456>]]
  [--workflow-trusted-local
   (--workflow-ref <full-ref> | --workflow-ref-hex <full-ref-bytes>)
   --workflow-format sha1|sha256 --workflow-dir <committed-directory>
   --workflow-input <repository-path> [--workflow-input <repository-path> ...]
   --workflow-run-parent <absolute-private-directory>
   [--workflow-interval-ms <10..60000>] [--workflow-attempt-timeout-secs <1..3600>]
   [--workflow-step-timeout-secs <1..3600>] [--workflow-run-timeout-secs <1..3600>]
   [--workflow-stream-bytes <1..2097152>] [--workflow-total-output-bytes <2..16777216>]
   [--workflow-ordered-branch-updates [--workflow-allow-ancestor-checks]]
   [--workflow-publish-checks --workflow-principal <id>]
   [--workflow-land-queue-head --workflow-landing-principal <id>]
   [--workflow-refresh-queue-head --workflow-refresh-principal <id>]
   [--workflow-pull-request <number> | --workflow-merge-queue <number> |
    --workflow-pull-requests [--workflow-max-pull-requests <1..64>]]
   [--workflow-artifact-logs]
   [--workflow-artifact <workflow:job:output> ...]
   [--workflow-artifact-hex <workflow-hex:job:output-hex> ...]
   [--workflow-artifact-input <workflow:consumer:producer:output:destination> ...]
   [--workflow-artifact-input-hex <workflow-hex:consumer:producer:output-hex:destination-hex> ...]
   [--workflow-artifact-retained-input <workflow:consumer:manifest-sha256:artifact-sha256:output:destination> ...]
   [--workflow-artifact-retained-input-hex <workflow-hex:consumer:manifest-sha256:artifact-sha256:output-hex:destination-hex> ...]
   [--workflow-max-artifact-mib <1..64>] [--workflow-max-artifact-total-mib <1..512>]
   [--workflow-max-artifact-input-total-mib <1..512>]
   [--workflow-merge-candidate-ref <separate-ci-branch> |
    --workflow-merge-candidate-ref-prefix <collection-ci-namespace>]
   [--workflow-merge-principal <id>
    --workflow-merge-committer <name-and-email> --workflow-merge-timestamp <positive-unix-seconds>
    [--workflow-merge-profile path|exact-renames|builtin-attributes-v1|recursive-path-merge-v1|compact-path-merge-v1]
    [--workflow-merge-method merge-commit|squash|rebase]
    Merge/squash: --workflow-merge-author <name-and-email> --workflow-merge-message <text>
    Rebase: --workflow-merge-upstream <native-oid> --workflow-merge-empty stop|drop|keep]]

Continuous mode has no lifetime request cap or idle retirement. It requires an
initially absent stop file in an existing operator-owned directory. Create that
regular file to stop accepting and drain every accepted request before shutdown.
The file is never removed automatically. Inaccessible or non-regular control
entries cause a draining error, not silent continued service. Do not combine
--continuous with --max-sessions or --idle-timeout-secs; all per-request deadlines,
connection limits, credentials and quotas remain enforced.

--auth-failure-limit (default 32) bounds refused credentials per client address
within --auth-failure-window-secs (default 60). Above it, every request with
credentials from that address gets HTTP 429 with Retry-After, a correct token
included, until the window has passed. Requests without credentials are never
counted: Git sends its first request without them. The limit does not apply
behind a trusted proxy, where all clients share one address.

--combiner-window-mode defaults to static (also configurable via
FGIT_COMBINER_WINDOW_MODE=static|adaptive). In static mode pushes use fixed
single-commit bounds while still enforcing the hard concurrent-writer queue
ceiling (FGIT_COMBINER_HARD_QUEUE_CEILING, default 32). In adaptive mode the
Mondrian conformal + CUSUM/e-process controller tracks commit latency and sheds
excess concurrent backlog (never a lone push with no other writer in flight)
with HTTP 429, Retry-After, and an explicit message confirming nothing changed.

Optional index maintenance requires --allow-source and scoped credentials.
Create each private state directory with mode 0700 before starting; select init
once, then resume. Select 1-32 full refs and lexical, symbols or both profiles.
The both profile requires --index-symbol-state-dir for separate symbol progress;
--index-state-dir then holds lexical progress. Each worker waits 5 seconds
between passes by default, reconciles one attempt at a time with a 300-second
ceiling, and preserves its own pending publication recovery
across restarts. --index-attempt-timeout-secs only narrows inherited budgets.
The interval is a polling delay, not a catch-up deadline. Readiness follows
authentication and exclusive progress ownership for every configured profile;
no index attempt starts before readiness succeeds. A controller failure drains
the HTTP service. Stopping the listener also cancels and drains maintenance
before node shutdown. Index work does not run inside requests and does not
publish repository state.

On Linux, the optional workflow service runs selected committed scripts as a
native sibling of the HTTP listener. It requires --credentials-file, --continuous,
--stop-file and a separate --workflow-trusted-local acknowledgement that trusts
all future selected scripts with host-user privileges. Select 1-64 distinct,
non-overlapping repository input paths covering the workflow directory, and an existing absolute private run
parent. The worker waits 1000 ms between polls and bounds each attempt to 300 seconds
by default. Use --workflow-ref-hex for exact branch or tag bytes instead of
--workflow-ref. --workflow-publish-checks and --workflow-principal require an explicit
--expected-incarnation. Workflow file/log capture requires --artifact-root. Readiness
follows exclusive workflow custody; execution begins after readiness is flushed.
Execution defaults to 60 seconds per step, 600 seconds per workflow, 262144 bytes
per captured stream, and 16777216 bytes of total execution output. The four
workflow execution-limit options select finite operator caps; step time may not
exceed workflow time. The separate attempt deadline, request cancellation, and
committed job/step timeout-minutes may stop work sooner. Longer runs also need
an appropriate --workflow-attempt-timeout-secs; no execution option extends it.
--workflow-ordered-branch-updates replays reachable branch changes after settlement.
It accepts a plain branch, one explicit --workflow-pull-request source head, or
source heads discovered by --workflow-pull-requests. Merge candidates and queues
remain excluded. An explicit check publisher still uses the current-tip guard,
and refusals for superseded results count as non-green.
Add --workflow-allow-ancestor-checks with ordered updates and an explicit publisher
to publish historical results while their executed commit remains a verified
ancestor of that same visible branch. Older results cannot satisfy a newer
commit's required check. Preserve this policy with the original custody on restart.
Stopping drains execution and reports workflow_service_drained before HTTP drain.
Select up to 64 exact workflow/job/output files with --workflow-artifact or its
byte-safe hex form. Logs and files share the capture allowance: 16 MiB per payload
and 64 MiB cumulative by default. Explicit artifact inputs copy a successful
direct dependency's captured output into .fgit-artifacts/<destination> in a fresh
consumer workspace, with a separate 64 MiB cumulative delivery allowance. The
entire input/output contract is checked before jobs start; delivery revalidates
current-attempt provenance and bytes. Missing, unsafe or oversized outputs refuse
success. Artifact downloads still require the independent artifact-read grant.
The exact-ref merge-candidate group requires --workflow-pull-request or
--workflow-merge-queue, plus --expected-incarnation.
It authorizes ordinary exact-old create/rewrite of the selected CI branch, then
executes the actual prepared candidate there. The CI branch must differ
from both PR branches. Explicit stable commit metadata makes it reproducible;
conflicts never run scripts. Canonical checks name that candidate and CI ref.
Use --workflow-merge-candidate-ref-hex for raw branch bytes instead of text.
--workflow-merge-queue selects the current canonical queue head using --workflow-ref
as its fixed target. It requires the complete merge-candidate group and defaults to
merge-commit; --workflow-merge-method squash selects explicit one-parent candidate
construction and landing. --workflow-merge-method rebase selects complete-series
replay with --workflow-merge-upstream and --workflow-merge-empty stop|drop|keep.
It keeps explicit --workflow-merge-committer and --workflow-merge-timestamp, but
rejects --workflow-merge-author/--workflow-merge-message to preserve source metadata.
Rebase permits only path/exact-renames profiles and the exact queue selection;
fixed-PR and collection rebase watches are refused. The upstream hash format must
match --workflow-format. Original replay parameters and complete series evidence
remain bound through readiness, landing and restart.
Queue custody and reporting span changes of head PR; unresolved
work blocks later execution. Target landing is disabled by default. The separate
--workflow-land-queue-head --workflow-landing-principal <id> pair authorizes guarded
landing of the exact tested candidate after successful check publication. It
requires --workflow-publish-checks, the complete queue/candidate configuration and
--expected-incarnation. CI writing, check publication and target landing use
independently configured principals; none grants an HTTP request authority.
Current queue/PR/tips/policy, checks and reviews are revalidated. Missing approval
waits without sealing a refusal; unknown landing outcomes stop later execution.
Original landing custody survives restart. No landing starts before readiness.
--workflow-refresh-queue-head --workflow-refresh-principal <id> separately enables
a guarded target-only PR update when the next queue head records an older target.
It requires automatic queue landing and its complete configuration. The refresh
principal is explicit and independent from CI writing, check publication and landing.
Full original metadata and guards are retained before submission; uncertain original
outcomes recover before later work. Queue order and source content stay unchanged.
The new PR version needs a new candidate and current evidence. No refresh starts
before readiness, and pending refresh custody still fences work if the grant is
removed on restart. These operator flags never grant an HTTP request permission.
--workflow-pull-requests discovers visible open same-repository PRs targeting
--workflow-ref and executes their source heads, one member per poll in rotating
order. It requires --expected-incarnation and trusts scripts from every current
and future eligible PR. It cannot be combined with a fixed PR or merge queue.
Add --workflow-ordered-branch-updates to replay each member's missed reachable
source changes in order. The collection retains ordered mode even before its
first PR is discovered; preserve that mode and check source policy on restart.
To test actual merge/squash trees, supply --workflow-merge-candidate-ref-prefix
(or --workflow-merge-candidate-ref-prefix-hex for raw bytes) and the complete
merge writer/metadata group. The prefix is an operator-exclusive branch namespace
stem without a trailing slash: PR 7 uses <stem>/pr-7. Each PR has its own stable
CI ref and original candidate custody. The namespace must be disjoint from
visible PR source/target branches. No target landing or PR metadata refresh is
granted. Mode, namespace or commit-input changes cannot bypass retained custody.
--workflow-max-pull-requests defaults to 64 and bounds
all retained members, including closed or hidden PRs. Durable membership and
each member's original execution/check custody survive restart; there is no
automatic retirement. Incomplete discovery or capacity overflow refuses new
admission. Unknown execution in any member stops the service. See
docs/NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md for scope and recovery.
No workflow option enables receive, source or another HTTP permission. See
docs/NATIVE_HTTP_WORKFLOW_SERVICE.md for retained custody and recovery limits.

Provisioning (reads/authenticates the repository, opens no listener):
  fg serve-http <storage-root> <tenant-id> <repository-id> 127.0.0.1:0
    --trusted-local --print-credentials-header [--expected-incarnation <id>]

Requires an existing repository. Git pushes, issue APIs, PR APIs, source APIs,
protection APIs and outcome queries are disabled by default. --allow-receive enables
Git pushes for receive-scoped tokens. --allow-issues, --allow-discussions, --allow-outcomes, --allow-pulls,
--allow-source, --allow-protection, --allow-queues and --allow-queue-landings
require --credentials-file and the token's
appropriate scopes. No switch enables another service. --allow-source exposes
read-only source queries to read-scoped tokens; it grants no mutation permission.
--allow-discussions enables the independent discussions-read/discussions-write
scopes for native repository discussions, including their browser workspace.
--enable-default-branch-admin independently enables canonical default-branch
changes for default-branch-write tokens. It requires --credentials-file and an
already installed canonical administrator policy; it cannot bootstrap ownership.
Reads and the browser selector additionally require --allow-source and read scope.
Ordinary receive, protection-write and narrowed ref-write grants do not authorize
this operation. See docs/HTTP_DEFAULT_BRANCH_API.md for exact expectations/retry.

--token-file keeps the static Git-only profile and contains 64 lowercase hex
characters, optionally followed by one newline. --credentials-file is reloaded
for every request and contains token HASHES, never plaintext bearer secrets:
  frankengit-http-credentials-v1 <tenant-id> <repository-id> <incarnation-id>
  <sha256-of-64-character-token> <principal-id> <comma-separated-scopes>
Optional v2 uses frankengit-http-credentials-v2 in the same bound header and adds
a fourth field on every row: all, none, or comma-separated exact:<lowercase-hex> /
prefix:<lowercase-hex> selectors. Prefixes must end with a slash in decoded bytes.
At most 64 selectors / 4096 decoded bytes per row restrict every Git and native
source/merge ref write, including deletes and both ends of renames. They do not
filter reads or grant a service. See docs/HTTP_REF_WRITE_SCOPES.md.
Optional v3 uses frankengit-http-credentials-v3 in the same bound header and adds
a fifth field on every row: token or mfa:<64-lowercase-hex-ed25519-verifying-key>.
Rows with mfa:<key> authenticate as multi-factor ONLY when the request also
presents a valid, non-expired X-FrankenGit-Mfa-Proof: <issued>:<expires>:<128-hex-sig>
header signed by that key over the bound tenant/repository/incarnation/principal/
token-hash/window payload (see `fg mfa-proof --help`). Without the header they
remain single-factor; malformed, forged, or expired proofs are refused with 401.
Choose scopes once in this order:
  read,receive,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,reviews-write,merges-write,protection-read,protection-write,lfs-read,lfs-write,artifact-read,queues-read,queues-write,queues-land,notifications-read,notifications-write,discussions-read,discussions-write,default-branch-write,releases-read,releases-write,attachments-read,attachments-write
No scope implies another. The header must match the exact repository incarnation.
At most 256 entries and 64 KiB are accepted; a header alone revokes all tokens.
Duplicate hashes or malformed rows refuse the entire table. Files must be private
regular files on Unix (0600 or stricter), not symlinks. Atomically replace the
table to rotate/revoke credentials without restarting. Already authenticated
in-flight requests retain their bounded grant.

On Unix, --lfs-root enables Git LFS basic and resumable Tus transfers in an existing
private (0700) artifact-fabric directory. It requires --credentials-file and
independent lfs-read/lfs-write grants; neither grants Git reads or pushes.
Stock Git LFS uses <repository-url>/info/lfs with Basic token-as-password or
Bearer credentials. Payloads are SHA-256 verified before immutable publication
and before download; interrupted Tus uploads resume from verified checkpoints.
The bounded profile accepts objects up to 512 MiB, at most 100 objects per batch,
and at most 512 MiB total declared payload bytes per batch. Payloads are retained
permanently; pointer-aware collection and LFS locking remain outside this profile.
--require-lfs-payloads <absolute-private-directory> independently requires complete
payload custody for supported pointers in proposed Git history before receive
publication. Use the same root as --lfs-root when this listener also accepts LFS
uploads. It grants no credential scope or receive access. Git pointer files are
never rewritten. See docs/RECEIVE_LFS_PAYLOAD_POLICY.md for bounds and refusals.
See docs/GIT_LFS_BASIC_TRANSFER.md for provisioning and custody/backup limits.

On Linux, --artifact-root enables read-only workflow artifact metadata/downloads
from an existing absolute private (0700) custody root. Requires --credentials-file
and the independent artifact-read grant. It exposes the ENTIRE selected repository
incarnation's trusted-workflow-local-owner namespace, including outputs produced
from hidden refs. Git, issue, PR, LFS and check grants do not imply this access.
GET /api/v1/artifacts/<artifact-sha256> inspects complete verified custody;
GET /api/v1/artifacts/<artifact-sha256>/content downloads verified bytes (64 MiB max).
Use exact artifact IDs from workflow result or saved job artifact receipts. No
upload, directory listing, caller-selected path/trust scope, producer authority,
canonical check or cache reuse is granted. See docs/HTTP_WORKFLOW_ARTIFACTS.md.

Git requests authenticate with a Bearer token or Basic token-as-password; the
native APIs accept only an explicit Bearer token. Any request other than GET or
HEAD whose Origin or Sec-Fetch-Site names another site is refused with 403.
--trusted-origin names one more origin to accept, exactly as a browser sends it
(for example https://git.example.com): the public origin of the external TLS
terminator in front of this listener.
--entitlement-file <path> configures an optional offline display-only signed
support entitlement file exposed at GET /api/v1/installation/entitlement to
authenticated readers; an absent, malformed, or expired file never prevents
startup or modifies serving behaviour (see docs/ENTITLEMENT_FILE.md).
--metrics-address <numeric-loopback-address> binds a dedicated loopback /metrics
Prometheus exposition listener (GET /metrics is also served on the main listener
behind operator bearer credentials). --import-receipts-dir and --backup-receipt-file
configure optional off-path background receipt sampling (see docs/METRICS.md).
Stock Git pushes obtain a discovery-scoped retry URL. Native metadata mutations
need a client-selected Idempotency-Key; reuse it only for the identical command.
Rotation to a new token for the same principal preserves its retry identity.
The opt-in issue API is at <repository-url>/api/v1/issues:
  GET /api/v1/issues[?limit=50&after=N&expected_head=TOKEN]
  GET /api/v1/issues/N[?limit=50&after_version=V&expected_head=TOKEN]
  POST /api/v1/issues/N/<open|edit|close|reopen|comment>
POST bodies use application/x-www-form-urlencoded and require expected_version
(0 for open, a positive exact predecessor otherwise). Open needs title and body;
comment needs body; edit accepts title/body/label or clear_labels=true. Repeated
label fields form a set. Replies are bounded JSON. Continuation requires the
first page's snapshot_token and uses that retained head across ordinary writes.
Unavailable snapshots return 409; they are never replaced with a different head.

The independently enabled native PR API is at <repository-url>/api/v1/pulls:
  GET /api/v1/pulls[?limit=50&after=N&expected_head=TOKEN]
  GET /api/v1/pulls/N[?expected_head=TOKEN]
  POST /api/v1/pulls/N/<open|update|close>
Each metadata POST is a complete URL-encoded command containing expected_version,
object_format (sha1 or sha256), source_ref, target_ref, source_tip, target_tip,
title and body. Closing preserves the exact prior data. No latest-tip lookup,
implicit partial edit, automatic issue number or cross-repository PR is supplied.
PR pages retain snapshots and current hidden-ref policy. Use pulls-read/pulls-write
grants; write does not imply read. Candidate preparation/resolution/inspection
require read AND pulls-read on one token. Review and merge endpoints use their
own reviews-read/reviews-write/merges-write grants; see docs/HTTP_REVIEW_MERGE_API.md.

Read-only source queries use body-bearing POSTs with NO Idempotency-Key:
  POST /api/v1/source/tree    (ref, object_format; optional path_hex, limit, after_hex)
  POST /api/v1/source/blob    (ref, object_format, path_hex; optional offset, limit)
  POST /api/v1/source/search  (ref, object_format, needle_hex; optional case, path_prefix_hex)
Bodies use application/x-www-form-urlencoded, not URL query parameters. Raw paths,
file bytes and search excerpts use hexadecimal byte encoding. Every response names
its source commit and exact snapshot_token. Supply expected_head for continuation;
source browsing uses strict current-head pins, not retained historical pagination.
expected_commit can additionally compare the selected ref tip. Source reads never
stage objects or create transactions. Search match limits are explicitly partial,
not complete no-match results. See docs/HTTP_SOURCE_API.md for limits and examples.

Complete independently pinned file proofs use the same read grant and --allow-source:
  GET /api/v1/source/verified-blob?ref_hex=HEX&path_hex=HEX&expected_head=PIN
This bodyless read returns a bounded binary canonical proof, requires an exact
current-head pin, and rejects Idempotency-Key. Select --root-layout ref-merkle-v2
or authority-object-merkle-v2 when initializing a new repository; existing legacy
roots are not migrated.
Use fg verify-read with a separately trusted head to check the complete response.
Original tree witnesses include sibling entries within the authorized ref.
See docs/VERIFIED_BLOB_READS.md for byte limits and the complete client flow.

Standalone object membership/absence proofs use the same read gate:
  GET /api/v1/source/verified-object?object_format=sha256&object_id=HEX&expected_head=PIN
All three selectors are required. The exact native ID and independently trusted
head bind a complete V2 binary proof of cumulative object admission, not current
ref reachability or stored content. Only authority-object-merkle-v2 is supported;
any hidden-ref policy refuses. Sponsored agents need source-verified-read.
Use fg verify-object to verify the original response offline. See
docs/VERIFIED_OBJECT_READS.md for limits, refusal behavior and the client flow.

Standalone forge-position membership/absence proofs use the same read gate:
  GET /api/v1/source/verified-forge-position?stream_hex=HEX&expected_head=PIN
Both selectors are required. The canonical lowercase ASCII stream label and
independently trusted head bind a complete V2 binary proof directly under
RepositoryAuthorityHeadBody::forge_position_root. Only
authority-forge-position-merkle-v2 (layout code 3) is supported; any hidden-ref
policy refuses before inspection. Sponsored agents need source-verified-read.
Use fg verify-forge-position to verify the original response offline.

The independently enabled queue API uses queues-read/queues-write:
  GET /api/v1/queues[?limit=50&after=N&expected_head=TOKEN]
  GET /api/v1/queues/N[?expected_head=TOKEN]
  POST /api/v1/queues/N/<enqueue|dequeue|reorder>
Writes require Idempotency-Key, expected_incarnation, object_format,
expected_version and target_ref (or target_ref_hex). Enqueue also requires
pull_request, expected_pull_request_version, source_ref (or source_ref_hex),
expected_source_tip and expected_target_tip; priority defaults to zero.
Dequeue requires pull_request and reason. Reorder repeats entry=N for every
queued PR in its exact desired order. Queue management moves no refs and grants
no review or merge authority. Outcome recovery retains its separate grant.

--allow-queue-landings independently enables POST /api/v1/queues/N/land,
/land-candidate and /land-squash for queues-land tokens whose reference-write
ceiling permits the target branch. /land uses form metadata and fast-forwards
the exact head. /land-candidate and /land-squash use multipart command + bundle
parts to publish an exact prepared two-parent or one-target-parent candidate.
Queue preparation defaults to merge-commit; method=squash explicitly prepares
the squash candidate and its /land-squash recipe.
Queue formation, PR merge and queue completion
publish with the target move in one canonical decision. Supply the enqueue
coordinates with positive expected_version and expected_policy_epoch; candidate
metadata also requires merge_base and expected_commit. Priority is inapplicable.
Required reviews, checks and queue-required branch policy still apply. This grants
no queue reads or management and accepts no merge-method fallback, actor override
or supplied success claim. A decided candidate retry may omit the bundle part.
A narrowed token cannot retry a denied target; use outcomes-read to recover the
original key. See docs/NATIVE_HTTP_QUEUES.md for exact guards and recovery.

The independently enabled protection API uses protection-read/protection-write:
  GET /api/v1/protection
  POST /api/v1/protection
Replacement requires a complete URL-encoded form with positive expected_version,
expected_epoch, repeated administrator=<principal-hex> fields and either repeated
required_reviewer=<raw-reference-bytes-hex>:<principal-hex> fields or clear=true.
Current canonical administrators authorize replacement; proposed administrators
cannot authorize themselves. First installation remains local through fg protection
set or the separate MCP protection-admin profile. Reuse the original Idempotency-Key
only for the identical complete command. See docs/HTTP_PROTECTION_API.md.

Outcome lookup uses a bodyless POST and the ORIGINAL Idempotency-Key:
  POST /api/v1/outcomes                 (metadata transaction or atomic push)
  POST /api/v1/outcomes/receive         (whole recorded non-atomic session)
  POST /api/v1/outcomes/receive/INDEX   (non-atomic push; zero-based command index)
No original command body, transaction ID or pack is needed. The authenticated
principal can inspect only its own key scope. These queries never re-seal,
resubmit or cancel work. Missing/undecided observations do not prove rollback;
a single receive-command result does not prove completion of the whole session.
INDEX is canonical decimal within the native receive command limit.

Forwarded identity headers never authenticate. This is an operator credential
profile, not organization/team IAM, per-ref/per-item ACLs, account lifecycle or
TLS. Use an authenticated external TLS terminator for nonlocal access.
Default bounds: 1024 requests, 4 in flight, 300-second phases, a 128 MiB receive
input and 4096 MiB receive expanded envelope (resolved objects spill to scratch),
and a 4096 MiB upload pack envelope (packs stream; memory is the delta window);
metadata forms have a separate 256 KiB ceiling and pages contain at most 100 entries.
Outcome replies have a separate per-principal quota; single-transaction replies
are capped at 16 KiB and whole-session replies at 16 MiB. Source reads have another
independent quota, 1 MiB maximum file slices, and an 8 MiB JSON response ceiling.
";

enum CredentialInput {
    Static {
        token_file: PathBuf,
        principal: PrincipalId,
    },
    Reloadable(PathBuf),
    CanonicalOnly,
    HeaderOnly,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct HttpServiceFlags(u16);
impl HttpServiceFlags {
    const RECEIVE: u16 = 1 << 0;
    const ISSUES: u16 = 1 << 1;
    const DISCUSSIONS: u16 = 1 << 2;
    const OUTCOMES: u16 = 1 << 3;
    const PULLS: u16 = 1 << 4;
    const SOURCE: u16 = 1 << 5;
    const PROTECTION: u16 = 1 << 6;
    const QUEUES: u16 = 1 << 7;
    const QUEUE_LANDINGS: u16 = 1 << 8;

    const fn get(self, bit: u16) -> bool {
        self.0 & bit != 0
    }
    const fn with(self, bit: u16, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }
    const fn receive(self) -> bool {
        self.get(Self::RECEIVE)
    }
    const fn issues(self) -> bool {
        self.get(Self::ISSUES)
    }
    const fn discussions(self) -> bool {
        self.get(Self::DISCUSSIONS)
    }
    const fn outcomes(self) -> bool {
        self.get(Self::OUTCOMES)
    }
    const fn pulls(self) -> bool {
        self.get(Self::PULLS)
    }
    const fn source(self) -> bool {
        self.get(Self::SOURCE)
    }
    const fn protection(self) -> bool {
        self.get(Self::PROTECTION)
    }
    const fn queues(self) -> bool {
        self.get(Self::QUEUES)
    }
    const fn queue_landings(self) -> bool {
        self.get(Self::QUEUE_LANDINGS)
    }
    const fn with_receive(self, enabled: bool) -> Self {
        self.with(Self::RECEIVE, enabled)
    }
    const fn with_issues(self, enabled: bool) -> Self {
        self.with(Self::ISSUES, enabled)
    }
    const fn with_discussions(self, enabled: bool) -> Self {
        self.with(Self::DISCUSSIONS, enabled)
    }
    const fn with_outcomes(self, enabled: bool) -> Self {
        self.with(Self::OUTCOMES, enabled)
    }
    const fn with_pulls(self, enabled: bool) -> Self {
        self.with(Self::PULLS, enabled)
    }
    const fn with_source(self, enabled: bool) -> Self {
        self.with(Self::SOURCE, enabled)
    }
    const fn with_protection(self, enabled: bool) -> Self {
        self.with(Self::PROTECTION, enabled)
    }
    const fn with_queues(self, enabled: bool) -> Self {
        self.with(Self::QUEUES, enabled)
    }
    const fn with_queue_landings(self, enabled: bool) -> Self {
        self.with(Self::QUEUE_LANDINGS, enabled)
    }
}

struct Options {
    config: NodeConfig,
    tenant: TenantId,
    repository: RepositoryId,
    listen: SocketAddr,
    credentials: CredentialInput,
    services: HttpServiceFlags,
    limits: GitDaemonServerLimits,
    idle_timeout: Duration,
    stop_file: Option<PathBuf>,
    auto_checkpoint: AutoOutcomeCheckpointConfig,
    index_maintenance: Option<MaintenanceGroup>,
    #[cfg(target_os = "linux")]
    workflow_service: Option<fgit_node::workflow_watch::WorkflowWatchConfig>,
}

fn number(
    flags: &BTreeMap<&str, &str>,
    name: &str,
    default: u64,
    maximum: u64,
) -> Result<u64, String> {
    let Some(value) = flags.get(name) else {
        return Ok(default);
    };
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(format!("{name} requires a canonical positive decimal"));
    }
    let value: u64 = value
        .parse()
        .map_err(|_| format!("{name} is out of range"))?;
    if value == 0 || value > maximum {
        return Err(format!("{name} must be in 1..={maximum}"));
    }
    Ok(value)
}

fn parse(arguments: &[String]) -> Result<Options, String> {
    if arguments.len() < 4 {
        return Err(USAGE.into());
    }
    if arguments.len() > 320
        || arguments.iter().any(|arg| arg.len() > 4096)
        || arguments.iter().map(String::len).sum::<usize>() > 32768
    {
        return Err("serve-http arguments exceed the bounded profile".into());
    }
    if arguments[0].is_empty() {
        return Err("storage root must not be empty".into());
    }
    let tenant = TenantId::from_hex(&arguments[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&arguments[2]).map_err(|_| "invalid repository ID")?;
    let listen: SocketAddr = arguments[3]
        .parse()
        .map_err(|_| "expected a numeric socket address")?;
    let mut flags = BTreeMap::new();
    let mut index_refs = Vec::new();
    let mut workflow_inputs = Vec::new();
    let mut workflow_artifact_selections = Vec::new();
    let mut workflow_artifact_inputs = Vec::new();
    let mut workflow_retained_artifact_inputs = Vec::new();
    let mut index = 4;
    while index < arguments.len() {
        let name = arguments[index].as_str();
        index += 1;
        let boolean = matches!(
            name,
            "--trusted-local"
                | "--allow-receive"
                | "--allow-issues"
                | "--allow-discussions"
                | "--allow-outcomes"
                | "--allow-pulls"
                | "--allow-source"
                | "--allow-protection"
                | "--enable-default-branch-admin"
                | "--allow-queues"
                | "--allow-queue-landings"
                | "--canonical-credentials"
                | "--print-credentials-header"
                | "--continuous"
                | "--workflow-trusted-local"
                | "--workflow-ordered-branch-updates"
                | "--workflow-allow-ancestor-checks"
                | "--workflow-publish-checks"
                | "--workflow-land-queue-head"
                | "--workflow-refresh-queue-head"
                | "--workflow-pull-requests"
                | "--workflow-artifact-logs"
                | "--enable-ref-in-want"
                | "--enable-object-info"
                | "--no-upload-visibility-warmup"
                | "--no-persistent-upload-visibility"
                | "--disable-auto-checkpoint"
        );
        if !boolean
            && !matches!(
                name,
                "--token-file"
                    | "--principal"
                    | "--credentials-file"
                    | "--lfs-root"
                    | "--require-lfs-payloads"
                    | "--artifact-root"
                    | "--expected-incarnation"
                    | "--stop-file"
                    | "--max-sessions"
                    | "--max-in-flight"
                    | "--idle-timeout-secs"
                    | "--head-timeout-secs"
                    | "--max-pre-head-total"
                    | "--max-pre-head-per-peer"
                    | "--auth-failure-limit"
                    | "--auth-failure-window-secs"
                    | "--session-timeout-secs"
                    | "--session-secs-per-mib"
                    | "--session-max-extension-secs"
                    | "--processing-timeout-secs"
                    | "--receive-max-input-mib"
                    | "--receive-max-expanded-mib"
                    | "--receive-max-blob-mib"
                    | "--pack-max-expanded-mib"
                    | "--upload-max-graph-edges"
                    | "--upload-keepalive-secs"
                    | "--pack-max-blob-mib"
                    | "--pack-compression"
                    | "--delta-base-mode"
                    | "--eviction-policy"
                    | "--object-decode-cache-kib"
                    | "--budget-controller"
                    | "--combiner-window-mode"
                    | "--pack-cache-mib"
                    | "--received-pack-cache-mib"
                    | "--authority-retry-policy"
                    | "--trusted-origin"
                    | "--trusted-proxy-profile"
                    | "--plane-keys-file"
                    | "--plane-staging-root"
                    | "--plane-credential-key-file"
                    | "--identity-storage-root"
                    | "--identity-tenant"
                    | "--identity-repository"
                    | "--identity-object-format"
                    | "--capacity-state-dir"
                    | "--capacity-account"
                    | "--max-asset-bytes"
                    | "--entitlement-file"
                    | "--serving-cell"
                    | "--metrics-address"
                    | "--import-receipts-dir"
                    | "--backup-receipt-file"
                    | "--auto-checkpoint-threshold"
                    | "--auto-checkpoint-priority"
                    | "--auto-checkpoint-poll-ms"
                    | "--auto-checkpoint-max-decisions"
                    | "--index-state-dir"
                    | "--index-symbol-state-dir"
                    | "--index-state"
                    | "--index-profile"
                    | "--index-token-profile"
                    | "--index-format"
                    | "--index-ref"
                    | "--index-interval-secs"
                    | "--index-attempt-timeout-secs"
                    | "--index-max-files"
                    | "--index-max-source-bytes"
                    | "--workflow-ref"
                    | "--workflow-ref-hex"
                    | "--workflow-dir"
                    | "--workflow-input"
                    | "--workflow-run-parent"
                    | "--workflow-format"
                    | "--workflow-interval-ms"
                    | "--workflow-attempt-timeout-secs"
                    | "--workflow-principal"
                    | "--workflow-landing-principal"
                    | "--workflow-refresh-principal"
                    | "--workflow-pull-request"
                    | "--workflow-max-pull-requests"
                    | "--workflow-merge-queue"
                    | "--workflow-artifact"
                    | "--workflow-artifact-hex"
                    | "--workflow-artifact-input"
                    | "--workflow-artifact-input-hex"
                    | "--workflow-artifact-retained-input"
                    | "--workflow-artifact-retained-input-hex"
                    | "--workflow-max-artifact-mib"
                    | "--workflow-max-artifact-total-mib"
                    | "--workflow-max-artifact-input-total-mib"
            )
            && crate::workflow_merge_watch::server_option(name).is_none()
            && !crate::workflow_limits::is_option(name)
        {
            return Err("unknown serve-http option".into());
        }
        let value = if boolean {
            ""
        } else {
            let value = arguments
                .get(index)
                .ok_or_else(|| format!("missing value for {name}"))?;
            index += 1;
            if value.is_empty() || (value.starts_with("--") && name != "--workflow-merge-message") {
                return Err(format!("missing value for {name}"));
            }
            value.as_str()
        };
        if name == "--index-ref" {
            if index_refs.len() == 32 {
                return Err("index maintenance accepts at most 32 refs".into());
            }
            index_refs.push(
                RefName::try_new(value.as_bytes()).map_err(|_| "invalid index maintenance ref")?,
            );
        } else if name == "--workflow-input" {
            if workflow_inputs.len() == 64 {
                return Err("workflow service accepts at most 64 inputs".into());
            }
            workflow_inputs.push(value.as_bytes().to_vec());
        } else if matches!(name, "--workflow-artifact" | "--workflow-artifact-hex") {
            if workflow_artifact_selections.len() >= 64 {
                return Err("at most 64 workflow artifact selections are permitted".into());
            }
            workflow_artifact_selections.push(workflow_artifacts::selection(
                value,
                name == "--workflow-artifact-hex",
            )?);
        } else if matches!(
            name,
            "--workflow-artifact-input" | "--workflow-artifact-input-hex"
        ) {
            if workflow_artifact_inputs.len() + workflow_retained_artifact_inputs.len() >= 64 {
                return Err("at most 64 workflow artifact input selections are permitted".into());
            }
            workflow_artifact_inputs.push(workflow_artifacts::input_selection(
                value,
                name == "--workflow-artifact-input-hex",
            )?);
        } else if matches!(
            name,
            "--workflow-artifact-retained-input" | "--workflow-artifact-retained-input-hex"
        ) {
            if workflow_artifact_inputs.len() + workflow_retained_artifact_inputs.len() >= 64 {
                return Err("at most 64 workflow artifact input selections are permitted".into());
            }
            workflow_retained_artifact_inputs.push(workflow_artifacts::retained_input_selection(
                value,
                name == "--workflow-artifact-retained-input-hex",
            )?);
        } else if flags.insert(name, value).is_some() {
            return Err(format!("duplicate serve-http option {name}"));
        }
    }
    let trusted_proxy =
        crate::guarded_git_server::parse_http_trusted_proxy_profile(&flags, listen)?;
    if !flags.contains_key("--trusted-local") {
        return Err(
            "--trusted-local is required for this operator-owned capability profile".into(),
        );
    }
    let stop_file = match (flags.contains_key("--continuous"), flags.get("--stop-file")) {
        (false, None) => None,
        (true, Some(path)) => {
            if flags.contains_key("--max-sessions") || flags.contains_key("--idle-timeout-secs") {
                return Err(
                    "--continuous cannot be combined with --max-sessions or --idle-timeout-secs"
                        .into(),
                );
            }
            Some(PathBuf::from(*path))
        }
        _ => return Err("--continuous and --stop-file must be supplied together".into()),
    };
    let credentials = if flags.contains_key("--print-credentials-header") {
        if !index_refs.is_empty()
            || !workflow_inputs.is_empty()
            || !workflow_artifact_selections.is_empty()
            || !workflow_artifact_inputs.is_empty()
            || !workflow_retained_artifact_inputs.is_empty()
            || flags.keys().any(|name| {
                !matches!(
                    *name,
                    "--trusted-local" | "--print-credentials-header" | "--expected-incarnation"
                )
            })
        {
            return Err(
                "header provisioning cannot be combined with serving or credential options".into(),
            );
        }
        CredentialInput::HeaderOnly
    } else if flags.contains_key("--canonical-credentials") {
        if flags.contains_key("--credentials-file")
            || flags.contains_key("--token-file")
            || flags.contains_key("--principal")
        {
            return Err(
                "--canonical-credentials cannot be combined with --credentials-file, --token-file or --principal"
                    .into(),
            );
        }
        CredentialInput::CanonicalOnly
    } else if let Some(path) = flags.get("--credentials-file") {
        if flags.contains_key("--token-file") || flags.contains_key("--principal") {
            return Err(
                "--credentials-file cannot be combined with --token-file or --principal".into(),
            );
        }
        CredentialInput::Reloadable(PathBuf::from(*path))
    } else {
        let token_file = PathBuf::from(*flags.get("--token-file").ok_or(
            "supply --canonical-credentials, --credentials-file, or --token-file with --principal",
        )?);
        let principal = PrincipalId::from_hex(
            flags
                .get("--principal")
                .copied()
                .ok_or("--principal is required with --token-file")?,
        )
        .map_err(|_| "invalid principal ID")?;
        CredentialInput::Static {
            token_file,
            principal,
        }
    };
    let allow_issues = flags.contains_key("--allow-issues");
    let allow_discussions = flags.contains_key("--allow-discussions");
    let allow_outcomes = flags.contains_key("--allow-outcomes");
    let allow_pulls = flags.contains_key("--allow-pulls");
    let allow_source = flags.contains_key("--allow-source");
    let allow_protection = flags.contains_key("--allow-protection");
    let default_branch_admin = flags.contains_key("--enable-default-branch-admin");
    let allow_queues = flags.contains_key("--allow-queues");
    let allow_queue_landings = flags.contains_key("--allow-queue-landings");
    if flags.contains_key("--lfs-root") {
        if !matches!(
            &credentials,
            CredentialInput::Reloadable(_) | CredentialInput::CanonicalOnly
        ) {
            return Err(
                "Git LFS requires explicit scopes in --credentials-file or --canonical-credentials"
                    .into(),
            );
        }
        #[cfg(not(unix))]
        return Err("the Git LFS artifact-fabric backend requires Unix".into());
    }
    if let Some(root) = flags.get("--artifact-root") {
        if !matches!(
            &credentials,
            CredentialInput::Reloadable(_) | CredentialInput::CanonicalOnly
        ) {
            return Err(
                "workflow artifacts require explicit artifact-read in --credentials-file or --canonical-credentials"
                    .into(),
            );
        }
        if root.len() > 4096 || !Path::new(root).is_absolute() {
            return Err("artifact root must be an absolute bounded private directory".into());
        }
        #[cfg(not(unix))]
        return Err("workflow artifact custody requires Unix".into());
    }
    if (allow_issues
        || allow_discussions
        || allow_outcomes
        || allow_pulls
        || allow_source
        || allow_protection
        || default_branch_admin
        || allow_queues
        || allow_queue_landings)
        && !matches!(
            &credentials,
            CredentialInput::Reloadable(_) | CredentialInput::CanonicalOnly
        )
    {
        return Err(
            "issue/discussion/PR/source/protection/default-branch/queue/outcome endpoints require explicit scopes in --credentials-file or --canonical-credentials"
                .into(),
        );
    }
    let index_maintenance = if !index_refs.is_empty()
        || flags.keys().any(|name| name.starts_with("--index-"))
    {
        if !allow_source {
            return Err("index maintenance requires --allow-source and scoped credentials".into());
        }
        let required = |name: &str| -> Result<&str, String> {
            flags
                .get(name)
                .copied()
                .ok_or_else(|| format!("index maintenance requires {name}"))
        };
        let profiles: &[IndexKind] = match required("--index-profile")? {
            "lexical" => &[IndexKind::Lexical],
            "symbols" => &[IndexKind::Symbols],
            "both" => &[IndexKind::Lexical, IndexKind::Symbols],
            _ => return Err("--index-profile must be lexical, symbols or both".into()),
        };
        if profiles.len() == 1 && flags.contains_key("--index-symbol-state-dir") {
            return Err("--index-symbol-state-dir requires --index-profile both".into());
        }
        let format = match required("--index-format")? {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            _ => return Err("--index-format must be sha1 or sha256".into()),
        };
        let initialize = match required("--index-state")? {
            "init" => true,
            "resume" => false,
            _ => return Err("--index-state must be init or resume".into()),
        };
        let interval = Duration::from_secs(number(&flags, "--index-interval-secs", 5, 3600)?);
        let timeout =
            Duration::from_secs(number(&flags, "--index-attempt-timeout-secs", 300, 3600)?);
        let default_limits = fgit_forge::source_search::SearchLimits::default();
        let search_limits = fgit_forge::source_search::SearchLimits {
            max_files: number(
                &flags,
                "--index-max-files",
                default_limits.max_files as u64,
                default_limits.max_files as u64,
            )? as usize,
            max_total_bytes: number(
                &flags,
                "--index-max-source-bytes",
                default_limits.max_total_bytes as u64,
                default_limits.max_total_bytes as u64,
            )? as usize,
            ..default_limits
        };
        let mut configs = Vec::with_capacity(profiles.len());
        for (ordinal, &kind) in profiles.iter().enumerate() {
            let directory = required(if ordinal == 0 {
                "--index-state-dir"
            } else {
                "--index-symbol-state-dir"
            })?;
            let config = MaintenanceConfig::try_new(
                kind,
                format,
                PathBuf::from(directory),
                initialize,
                interval,
                index_refs.clone(),
            )
            .and_then(|config| config.with_attempt_timeout(timeout))
            .and_then(|config| config.with_search_limits(search_limits))
            .map_err(|error| error.to_string())?;
            configs.push(config);
        }
        Some(
            MaintenanceGroup::try_new(configs)
                .and_then(|group| {
                    group.with_token_profile_option(flags.get("--index-token-profile").copied())
                })
                .map_err(|error| error.to_string())?,
        )
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    if !workflow_inputs.is_empty()
        || !workflow_artifact_selections.is_empty()
        || !workflow_artifact_inputs.is_empty()
        || !workflow_retained_artifact_inputs.is_empty()
        || flags.keys().any(|name| name.starts_with("--workflow-"))
    {
        return Err("native workflow service requires Linux".into());
    }
    #[cfg(target_os = "linux")]
    let workflow_service = workflow::parse(
        &flags,
        workflow_inputs,
        workflow_artifact_selections,
        workflow_artifact_inputs,
        workflow_retained_artifact_inputs,
    )?;
    let sessions = number(&flags, "--max-sessions", 1024, 1_000_000)? as usize;
    let in_flight = number(&flags, "--max-in-flight", 4, 16)? as usize;
    let limits = GitDaemonServerLimits::try_new(sessions, in_flight).map_err(|e| e.to_string())?;
    let idle_timeout = Duration::from_secs(number(&flags, "--idle-timeout-secs", 300, 86400)?);
    let head_timeout = Duration::from_secs(number(
        &flags,
        "--head-timeout-secs",
        HttpIngressPolicy::DEFAULT_HEAD_TIMEOUT.as_secs(),
        HttpIngressPolicy::MAX_HEAD_TIMEOUT.as_secs(),
    )?);
    let max_pre_head_total = usize::try_from(number(
        &flags,
        "--max-pre-head-total",
        HttpIngressPolicy::DEFAULT_MAX_PRE_HEAD_TOTAL as u64,
        HttpIngressPolicy::MAX_PRE_HEAD_TOTAL as u64,
    )?)
    .map_err(|_| "--max-pre-head-total out of range".to_owned())?;
    let max_pre_head_per_peer = usize::try_from(number(
        &flags,
        "--max-pre-head-per-peer",
        HttpIngressPolicy::DEFAULT_MAX_PRE_HEAD_PER_PEER as u64,
        HttpIngressPolicy::MAX_PRE_HEAD_PER_PEER as u64,
    )?)
    .map_err(|_| "--max-pre-head-per-peer out of range".to_owned())?;
    let auth_failure_limit = u32::try_from(number(
        &flags,
        "--auth-failure-limit",
        u64::from(HttpIngressPolicy::DEFAULT_AUTH_FAILURE_LIMIT),
        u64::from(HttpIngressPolicy::MAX_AUTH_FAILURE_LIMIT),
    )?)
    .map_err(|_| "--auth-failure-limit out of range".to_owned())?;
    let auth_failure_window = Duration::from_secs(number(
        &flags,
        "--auth-failure-window-secs",
        HttpIngressPolicy::DEFAULT_AUTH_FAILURE_WINDOW.as_secs(),
        HttpIngressPolicy::MAX_AUTH_FAILURE_WINDOW.as_secs(),
    )?);
    let ingress_policy = HttpIngressPolicy::new()
        .with_head_timeout(head_timeout)
        .and_then(|p| p.with_max_pre_head_total(max_pre_head_total))
        .and_then(|p| p.with_max_pre_head_per_peer(max_pre_head_per_peer))
        .and_then(|p| p.with_auth_failure_limit(auth_failure_limit, auth_failure_window))
        .map_err(str::to_owned)?;
    let timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(number(
        &flags,
        "--session-timeout-secs",
        300,
        3600,
    )?))
    .map_err(|e| e.to_string())?;
    let processing = GitDaemonReceiveProcessingTimeout::try_new(Duration::from_secs(number(
        &flags,
        "--processing-timeout-secs",
        300,
        3600,
    )?))
    .map_err(|e| e.to_string())?;
    let bytes = |name, default, maximum| -> Result<usize, String> {
        usize::try_from(number(&flags, name, default, maximum)? * 1024 * 1024)
            .map_err(|_| "byte envelope is not supported on this platform".into())
    };
    let mut config = NodeConfig::new(arguments[0].clone().into(), tenant, repository)
        .with_persistent_graph_ancestry(true)
        .with_http_ingress_policy(ingress_policy)
        .with_git_daemon_session_timeout(timeout)
        .with_git_daemon_receive_processing_timeout(processing)
        .with_git_daemon_receive_byte_envelope(
            // The pushed pack itself is still held in memory; its expanded
            // content spills to scratch (frankengit-88fk).
            Some(bytes("--receive-max-input-mib", 128, 1024)?),
            Some(bytes("--receive-max-expanded-mib", 4096, 65536)?),
        );
    config = crate::guarded_git_server::apply_session_work_scaling(config, &flags)?;
    config = crate::guarded_git_server::apply_upload_pack_features(config, &flags);
    config = crate::guarded_git_server::apply_upload_graph_edges(config, &flags)?;
    config = crate::guarded_git_server::apply_upload_keepalive(config, &flags)?;
    config = crate::guarded_git_server::apply_receive_blob_limit(config, &flags)?;
    // Served packs stream through scratch custody (frankengit-8xyq), so the
    // node's default upload envelope stands unless the operator names one.
    if flags.contains_key("--pack-max-expanded-mib") {
        let mib = number(&flags, "--pack-max-expanded-mib", 1, 65536)?;
        config = config.with_selected_pack_byte_envelope(
            usize::try_from(mib * 1024 * 1024)
                .map_err(|_| "byte envelope is not supported on this platform".to_owned())?,
        );
    }
    if let Some(value) = flags.get("--pack-max-blob-mib") {
        config = config.with_selected_pack_blob_limit(
            fgit_cli::parse_pack_blob_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--pack-compression") {
        config = config.with_adaptive_pack_compression(
            fgit_cli::parse_pack_compression(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--delta-base-mode") {
        config = config.with_delta_base_mode(
            fgit_cli::parse_delta_base_mode(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--eviction-policy") {
        config = config.with_eviction_policy(parse_eviction_policy(value)?);
    }
    if let Some(value) = flags.get("--object-decode-cache-kib") {
        config = config.with_object_decode_cache_bytes(parse_object_decode_cache_kib(value)?);
    }
    if let Some(value) = flags.get("--budget-controller") {
        config = config.with_budget_controller_mode(
            fgit_node::BudgetControllerMode::parse(value).map_err(str::to_owned)?,
        );
    }
    if let Some(value) = flags.get("--combiner-window-mode") {
        config = config.with_combiner_window_mode(
            fgit_node::CombinerWindowMode::parse(value).map_err(str::to_owned)?,
        );
    }
    if let Some(value) = flags.get("--pack-cache-mib") {
        config = config.with_pack_cache_bytes(
            fgit_cli::parse_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--received-pack-cache-mib") {
        config = config.with_received_pack_cache_bytes(
            fgit_cli::parse_received_pack_cache_mib(value).map_err(|error| error.to_string())?,
        );
    }
    if let Some(value) = flags.get("--authority-retry-policy") {
        config = config.with_authority_retry_policy(parse_authority_retry_policy(value)?);
    }
    if allow_discussions {
        config = config.with_http_discussions();
    }
    if allow_protection {
        config = config.with_http_protection_admin();
    }
    if default_branch_admin {
        config = config.with_http_default_branch_admin();
    }
    if allow_queues {
        config = config.with_http_queue_management();
    }
    if allow_queue_landings {
        config = config.with_http_queue_landings();
    }
    if let Some(root) = flags.get("--lfs-root") {
        config = config.with_http_lfs_root(PathBuf::from(*root));
    }
    config = crate::guarded_git_server::apply_receive_lfs_flag(config, &flags)?;
    if let Some(root) = flags.get("--artifact-root") {
        config = config.with_workflow_artifact_root(PathBuf::from(*root));
    }
    if let Some(origin) = flags.get("--trusted-origin") {
        config = config.with_http_trusted_origin(
            HttpTrustedOrigin::try_new(origin).map_err(|refusal| refusal.to_string())?,
        );
    }
    if let Some(trusted_proxy) = trusted_proxy {
        config = config.with_http_trusted_proxy(trusted_proxy);
    }
    match (
        flags.get("--plane-keys-file"),
        flags.get("--plane-staging-root"),
    ) {
        (Some(keys_file), staging_root) => {
            if !listen.ip().is_loopback() {
                return Err(
                    "--plane-keys-file requires a loopback listen address (plane channel is loopback-only)"
                        .into(),
                );
            }
            config = config.with_plane_channel(fgit_node::PlaneChannelConfig {
                keys_file: PathBuf::from(*keys_file),
                staging_root: staging_root.map(PathBuf::from),
                credential_key_file: flags.get("--plane-credential-key-file").map(PathBuf::from),
            });
        }
        (None, Some(_)) => {
            return Err("--plane-staging-root requires --plane-keys-file".into());
        }
        (None, None) => {}
    }
    if flags.contains_key("--plane-credential-key-file") && !flags.contains_key("--plane-keys-file")
    {
        return Err("--plane-credential-key-file requires --plane-keys-file".into());
    }
    match (
        flags.get("--identity-storage-root"),
        flags.get("--identity-tenant"),
        flags.get("--identity-repository"),
    ) {
        (Some(id_root), Some(id_tenant), Some(id_repo)) => {
            let id_tenant = TenantId::from_hex(id_tenant)
                .map_err(|_| "invalid --identity-tenant".to_owned())?;
            let id_repo = RepositoryId::from_hex(id_repo)
                .map_err(|_| "invalid --identity-repository".to_owned())?;
            let id_format = match flags.get("--identity-object-format").copied() {
                None | Some("sha1") => fgit_types::GitHashAlgorithm::Sha1,
                Some("sha256") => fgit_types::GitHashAlgorithm::Sha256,
                Some(_) => {
                    return Err(
                        "invalid field --identity-object-format: expected sha1 or sha256"
                            .to_owned(),
                    );
                }
            };
            config = config.with_identity_authority(fgit_node::IdentityAuthorityConfig::new(
                PathBuf::from(*id_root),
                id_tenant,
                id_repo,
                id_format,
            ));
        }
        (None, None, None) => {
            if flags.contains_key("--identity-object-format") {
                return Err(
                    "--identity-object-format requires --identity-storage-root, --identity-tenant and --identity-repository"
                        .into(),
                );
            }
        }
        _ => {
            return Err(
                "--identity-storage-root, --identity-tenant and --identity-repository must be supplied together"
                    .into(),
            );
        }
    }
    if let Some(cap_dir) = flags.get("--capacity-state-dir") {
        let mut cap_cfg = fgit_node::CapacityQuotaConfig::new(PathBuf::from(*cap_dir));
        if let Some(raw_acct) = flags.get("--capacity-account") {
            let acct = PrincipalId::from_hex(raw_acct)
                .map_err(|_| "invalid --capacity-account".to_owned())?;
            cap_cfg = cap_cfg.with_fallback_account(acct);
        }
        config = config.with_capacity_quota(cap_cfg);
    } else if flags.contains_key("--capacity-account") {
        return Err("--capacity-account requires --capacity-state-dir".into());
    }
    if let Some(raw_max) = flags.get("--max-asset-bytes") {
        let parsed = raw_max
            .parse::<u64>()
            .map_err(|_| "--max-asset-bytes must be a positive integer")?;
        if parsed == 0 || parsed > fgit_node::HARD_MAX_CUSTODY_BYTES {
            return Err(format!(
                "--max-asset-bytes must be in 1..={} (512 MiB hard ceiling)",
                fgit_node::HARD_MAX_CUSTODY_BYTES
            ));
        }
        config = config.with_forge_custody_max_bytes(parsed);
    }
    if let Some(path) = flags.get("--entitlement-file") {
        config = config.with_support_entitlement_file(
            crate::guarded_git_server::validate_entitlement_file_path(path)?,
        );
    }
    if let Some(serving_cell) = crate::guarded_git_server::parse_http_serving_cell(&flags)? {
        config = config.with_serving_cell(serving_cell);
    }
    if let Some(metrics_cfg) = crate::guarded_git_server::parse_http_metrics_config(&flags)? {
        config = config.with_http_metrics(metrics_cfg);
    }
    if let Some(incarnation) = flags.get("--expected-incarnation") {
        config = config.with_expected_repository_incarnation(
            RepositoryIncarnationId::from_hex(incarnation)
                .map_err(|_| "invalid repository incarnation")?,
        );
    }
    let disable_auto_checkpoint = flags.contains_key("--disable-auto-checkpoint");
    let has_auto_checkpoint_tuning = flags.contains_key("--auto-checkpoint-threshold")
        || flags.contains_key("--auto-checkpoint-priority")
        || flags.contains_key("--auto-checkpoint-poll-ms")
        || flags.contains_key("--auto-checkpoint-max-decisions");
    if disable_auto_checkpoint && has_auto_checkpoint_tuning {
        return Err(
            "--disable-auto-checkpoint cannot be combined with --auto-checkpoint-* options".into(),
        );
    }
    if has_auto_checkpoint_tuning && stop_file.is_none() {
        return Err("--auto-checkpoint-* options require --continuous --stop-file".into());
    }
    let auto_soft = number(
        &flags,
        "--auto-checkpoint-threshold",
        DEFAULT_AUTO_CHECKPOINT_SOFT_THRESHOLD,
        MAX_REPLAY_BATCHES_LIMIT - 1,
    )?;
    let default_priority = DEFAULT_AUTO_CHECKPOINT_PRIORITY_THRESHOLD.max(auto_soft);
    let auto_priority = number(
        &flags,
        "--auto-checkpoint-priority",
        default_priority,
        MAX_REPLAY_BATCHES_LIMIT - 1,
    )?;
    let auto_poll_ms = number(
        &flags,
        "--auto-checkpoint-poll-ms",
        DEFAULT_AUTO_CHECKPOINT_POLL_MS,
        60_000,
    )?;
    let auto_max_decisions = usize::try_from(number(
        &flags,
        "--auto-checkpoint-max-decisions",
        MAX_REPLAY_BATCHES_LIMIT,
        MAX_REPLAY_BATCHES_LIMIT,
    )?)
    .map_err(|_| "--auto-checkpoint-max-decisions out of range".to_owned())?;
    let auto_checkpoint = AutoOutcomeCheckpointConfig {
        enabled: stop_file.is_some() && !disable_auto_checkpoint,
        soft_threshold_decisions: auto_soft,
        priority_threshold_decisions: auto_priority,
        poll_interval_ms: auto_poll_ms,
        limits: OutcomeCheckpointLimits {
            max_decisions: auto_max_decisions,
            ..OutcomeCheckpointLimits::default()
        },
        ..AutoOutcomeCheckpointConfig::default()
    };
    if auto_checkpoint.enabled {
        auto_checkpoint
            .validate()
            .map_err(|e| format!("invalid auto-checkpoint configuration: {e}"))?;
    }
    Ok(Options {
        config,
        tenant,
        repository,
        listen,
        credentials,
        services: HttpServiceFlags::default()
            .with_receive(flags.contains_key("--allow-receive"))
            .with_issues(allow_issues)
            .with_discussions(allow_discussions)
            .with_outcomes(allow_outcomes)
            .with_pulls(allow_pulls)
            .with_source(allow_source)
            .with_protection(allow_protection)
            .with_queues(allow_queues)
            .with_queue_landings(allow_queue_landings),
        limits,
        idle_timeout,
        stop_file,
        auto_checkpoint,
        index_maintenance,
        #[cfg(target_os = "linux")]
        workflow_service,
    })
}

fn parse_authority_retry_policy(value: &str) -> Result<AuthorityRetryPolicy, String> {
    match value {
        "adaptive" => Ok(AuthorityRetryPolicy::Adaptive),
        "fixed" => Ok(AuthorityRetryPolicy::Fixed),
        _ => Err("unsupported --authority-retry-policy: expected adaptive or fixed".to_owned()),
    }
}

fn parse_eviction_policy(value: &str) -> Result<EvictionPolicy, String> {
    match value {
        "s3-fifo-adaptive" => Ok(EvictionPolicy::S3FifoAdaptive),
        "s3-fifo-static" => Ok(EvictionPolicy::S3FifoStatic),
        "lru-baseline" => Ok(EvictionPolicy::LruBaseline),
        _ => Err(
            "unsupported --eviction-policy: expected s3-fifo-adaptive, s3-fifo-static, or lru-baseline"
                .to_owned(),
        ),
    }
}

fn parse_object_decode_cache_kib(value: &str) -> Result<usize, String> {
    let kib = value.parse::<usize>().map_err(|_| {
        "invalid --object-decode-cache-kib: expected integer 0..=4194304".to_owned()
    })?;
    if kib > 4_194_304 {
        return Err(format!(
            "--object-decode-cache-kib {kib} exceeds maximum 4194304 (4 GiB)"
        ));
    }
    kib.checked_mul(1024)
        .ok_or_else(|| "object decode cache byte budget overflow".to_owned())
}

fn token_digest(bytes: &[u8]) -> Result<[u8; 32], String> {
    let token = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if token.len() != 64
        || !token
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err("token file must contain exactly 64 lowercase hexadecimal characters and at most one final newline".into());
    }
    Ok(sha256_digest(token))
}

fn read_token(path: &Path) -> Result<[u8; 32], String> {
    let before =
        fs::symlink_metadata(path).map_err(|e| format!("cannot inspect token file: {e}"))?;
    if !before.is_file() || before.len() > 66 {
        return Err("token must be a bounded regular file, not a symlink or device".into());
    }
    let mut file = open_token_file(path, &before)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(67)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read token file: {e}"))?;
    token_digest(&bytes)
}

fn open_token_file(path: &Path, before: &fs::Metadata) -> Result<File, String> {
    // The path can change after symlink_metadata. Refuse a substituted symlink
    // during open and do not wait for a writer if it has become a FIFO.
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let descriptor = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| format!("cannot open token file: {e}"))?;
        File::from(descriptor)
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| format!("cannot open token file: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot inspect opened token file: {e}"))?;
    if !opened.is_file() || opened.len() > 66 {
        return Err("opened token file is not a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev()
            || before.ino() != opened.ino()
            || before.mode() & 0o077 != 0
            || opened.mode() & 0o077 != 0
        {
            return Err(
                "token file must be stable and private: remove all group/other permissions".into(),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = before;
    Ok(file)
}

pub fn run(arguments: &[String]) -> Result<u8, String> {
    if arguments == ["--help"] {
        println!("{USAGE}\n{}", repositories::USAGE);
        return Ok(0);
    }
    if arguments
        .iter()
        .any(|argument| argument == "--repositories-file")
    {
        return repositories::run(arguments);
    }
    let options = parse(arguments)?;
    let stop = options
        .stop_file
        .as_ref()
        .map(|path| stop_file::StopFile::arm(path))
        .transpose()
        .map_err(|error| format!("cannot arm HTTP stop control: {error}"))?;
    let credential = match &options.credentials {
        CredentialInput::Static { token_file, .. } => Some(read_token(token_file)?),
        _ => None,
    };
    let lfs_enabled = options.config.http_lfs_root().is_some();
    let lfs_payloads_required = options.config.receive_lfs_root().is_some();
    let artifacts_enabled = options.config.workflow_artifact_root().is_some();
    let metrics_bound = options.config.http_metrics().bound_address.clone();
    #[cfg(target_os = "linux")]
    let workflow_enabled = options.workflow_service.is_some();
    #[cfg(not(target_os = "linux"))]
    let workflow_enabled = false;
    let workflow_non_green = Cell::new(false);
    let mut node = OneNode::open_existing(options.config).map_err(|e| e.to_string())?;
    if matches!(&options.credentials, CredentialInput::HeaderOnly) {
        let authentication = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string());
        let header = format!(
            "frankengit-http-credentials-v1 {} {} {}",
            options.tenant,
            options.repository,
            node.repository_incarnation_id()
        );
        let cleanup = node.shutdown().map_err(|e| e.to_string());
        authentication?;
        cleanup?;
        let mut out = io::stdout().lock();
        writeln!(out, "{header}")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let mut auto_checkpoint_worker: Option<AutoOutcomeCheckpointService> = None;
    let serving = (|| -> Result<GitDaemonServerReceipt, String> {
        if let CredentialInput::Reloadable(path) = &options.credentials {
            node.validate_smart_http_credentials_file(path)
                .map_err(|e| e.to_string())?;
        }
        node.validate_smart_http_lfs_storage()
            .map_err(|e| e.to_string())?;
        node.validate_receive_lfs_storage().map_err(|code| {
            format!(
                "cannot open required LFS custody: {}",
                fgit_cli::humanize_refusal_code(code)
            )
        })?;
        #[cfg(unix)]
        if artifacts_enabled {
            node.validate_workflow_artifact_storage()
                .map_err(|error| error.to_string())?;
        }
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .map_err(|e| e.to_string())?;
        node.bring_into_service(head.receipt().generation())
            .map_err(|e| e.to_string())?;
        if stop.is_some() && options.auto_checkpoint.enabled {
            auto_checkpoint_worker = Some(
                AutoOutcomeCheckpointService::start(&node, options.auto_checkpoint)
                    .map_err(|e| format!("cannot start auto outcome checkpoint worker: {e}"))?,
            );
        }
        let listener = TcpListener::bind(options.listen)
            .map_err(|e| format!("cannot bind HTTP listener: {e}"))?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        let route = std::str::from_utf8(node.git_daemon_repository_path().as_bytes())
            .map_err(|_| "invalid canonical route")?;
        let url = format!("http://{address}{route}");
        let mode = match &options.credentials {
            CredentialInput::Reloadable(_) => "reloadable",
            CredentialInput::CanonicalOnly => "canonical",
            _ => "static",
        };
        let control = stop.as_ref().map(stop_file::StopControl::new);
        let report_ready = || -> io::Result<()> {
            let metrics_field = metrics_bound
                .as_ref()
                .and_then(|slot| {
                    *slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                })
                .map_or_else(String::new, |bound| {
                    format!(
                        ",\"metrics_url\":{}",
                        quote(&format!("http://{bound}/metrics"))
                    )
                });
            let mut output = io::stdout().lock();
            writeln!(output, "{{\"type\":\"smart_http_listening\",\"schema_version\":1,\"url\":{},\"receive_enabled\":{},\"issues_enabled\":{},\"discussions_enabled\":{},\"outcomes_enabled\":{},\"pulls_enabled\":{},\"source_enabled\":{},\"protection_enabled\":{},\"queues_enabled\":{},\"queue_landings_enabled\":{},\"lfs_enabled\":{},\"lfs_payloads_required\":{lfs_payloads_required},\"artifacts_enabled\":{},\"workflow_enabled\":{},\"repository_incarnation\":{},\"credential_mode\":{},\"lifetime\":{}{metrics_field}}}",
            quote(&url), options.services.receive(), options.services.issues(), options.services.discussions(), options.services.outcomes(), options.services.pulls(),
            options.services.source(), options.services.protection(), options.services.queues(), options.services.queue_landings(), lfs_enabled, artifacts_enabled, workflow_enabled, quote(&node.repository_incarnation_id().to_string()), quote(mode), quote(if stop.is_some() { "continuous" } else { "bounded" }))
            .and_then(|()| output.flush())
        };
        let services = fgit_node::smart_http::server::HttpRepositoryServices::NONE
            .with_receive(options.services.receive())
            .with_issues(options.services.issues())
            .with_outcomes(options.services.outcomes())
            .with_pulls(options.services.pulls())
            .with_source(options.services.source());
        #[cfg(target_os = "linux")]
        if let Some(workflow) = options.workflow_service {
            let CredentialInput::Reloadable(path) = &options.credentials else {
                return Err("workflow service requires scoped credentials".into());
            };
            let Some(control) = control else {
                return Err("workflow service requires continuous stop control".into());
            };
            let report_workflow_drained =
                |receipt: &fgit_node::workflow_watch::WorkflowWatchReceipt| {
                    workflow_non_green.set(
                        workflow_non_green.get()
                            || receipt.non_green()
                            || receipt.interrupted()
                            || receipt.requires_reconciliation()
                            || receipt.publication_pending(),
                    );
                    let mut output = io::stdout().lock();
                    writeln!(output, "{}", receipt.to_json()).and_then(|()| output.flush())
                };
            return node
                .serve_repository_http_with_workflow_and_index_services_until_stopped(
                    &listener,
                    options.limits.max_in_flight(),
                    path,
                    services,
                    workflow,
                    options.index_maintenance,
                    &|| control.should_stop(),
                    &report_ready,
                    &report_workflow_drained,
                )
                .map_err(|error| error.to_string());
        }
        if let Some(maintenance) = options.index_maintenance {
            let CredentialInput::Reloadable(path) = &options.credentials else {
                return Err("index maintenance requires scoped credentials".into());
            };
            return if let Some(control) = control {
                node.serve_repository_http_with_index_maintenance_until_stopped(
                    &listener,
                    options.limits.max_in_flight(),
                    path,
                    services,
                    maintenance,
                    &|| control.should_stop(),
                    &report_ready,
                )
            } else {
                node.serve_repository_http_with_index_maintenance_bounded(
                    &listener,
                    options.limits,
                    path,
                    services,
                    options.idle_timeout,
                    maintenance,
                    &report_ready,
                )
            }
            .map_err(|error| error.to_string());
        }
        report_ready().map_err(|e| format!("cannot report HTTP readiness: {e}"))?;
        if let Some(control) = control {
            let should_stop = || control.should_stop();
            let force_stop = || control.force_stop();
            let stopped_by_signal = || control.stopped_by_signal();
            let drain = fgit_node::smart_http::server::HttpDrainControls {
                force_stop: &force_stop,
                stopped_by_signal: &stopped_by_signal,
                signal_drain_grace: fgit_node::smart_http::server::DEFAULT_SIGNAL_DRAIN_GRACE,
            };
            // One continuous service, not repeated bounded windows: quotas and
            // accepted-child accounting remain live until the requested stop.
            return match &options.credentials {
                CredentialInput::Static { principal, .. } => node
                    .serve_smart_http_until_stopped_with_drain(
                        &listener,
                        options.limits.max_in_flight(),
                        credential.ok_or("static credential missing")?,
                        *principal,
                        options.services.receive(),
                        &should_stop,
                        drain,
                    ),
                CredentialInput::Reloadable(path) => node
                    .serve_repository_http_until_stopped_with_drain(
                        &listener,
                        options.limits.max_in_flight(),
                        path,
                        services,
                        &should_stop,
                        drain,
                    ),
                CredentialInput::CanonicalOnly => node
                    .serve_repository_http_with_canonical_credentials_until_stopped_with_drain(
                        &listener,
                        options.limits.max_in_flight(),
                        services,
                        &should_stop,
                        drain,
                    ),
                CredentialInput::HeaderOnly => {
                    return Err("header-only operation cannot serve".into());
                }
            }
            .map_err(|error| error.to_string());
        }
        match &options.credentials {
            CredentialInput::Static { principal, .. } => node.serve_smart_http_bounded(
                &listener,
                options.limits,
                credential.ok_or("static credential missing")?,
                *principal,
                options.services.receive(),
                options.idle_timeout,
            ),
            CredentialInput::Reloadable(path) if options.services.source() => node
                .serve_repository_http_with_source_bounded(
                    &listener,
                    options.limits,
                    path,
                    services,
                    options.idle_timeout,
                ),
            CredentialInput::Reloadable(path) if options.services.pulls() => node
                .serve_repository_http_with_pull_requests_bounded(
                    &listener,
                    options.limits,
                    path,
                    options.services.receive(),
                    options.services.issues(),
                    options.services.outcomes(),
                    options.idle_timeout,
                ),
            CredentialInput::Reloadable(path) => node
                .serve_repository_http_with_credentials_file_bounded(
                    &listener,
                    options.limits,
                    path,
                    options.services.receive(),
                    options.services.issues(),
                    options.services.outcomes(),
                    options.idle_timeout,
                ),
            CredentialInput::CanonicalOnly => node
                .serve_repository_http_with_canonical_credentials_bounded(
                    &listener,
                    options.limits,
                    services,
                    options.idle_timeout,
                ),
            CredentialInput::HeaderOnly => return Err("header-only operation cannot serve".into()),
        }
        .map_err(|e| e.to_string())
    })();
    let auto_checkpoint_drain = auto_checkpoint_worker
        .take()
        .map(AutoOutcomeCheckpointService::finish)
        .transpose()
        .map_err(|e| e.to_string());
    let retry_snapshot = node.authority_retry_snapshot();
    let cache_stats = node.object_decode_cache_stats();
    let lyapunov_snapshot = node.lyapunov_budget_snapshot();
    let cas_witness_snapshot = fgit_node::cas_witness_telemetry_snapshot();
    let _starvation_floor = fgit_witness::retry::STARVATION_ATTEMPTS;
    let cleanup = node.shutdown().map_err(|e| e.to_string());
    {
        let mut diag = io::stderr().lock();
        for epoch in &retry_snapshot.epoch_history {
            let _ = writeln!(diag, "{}", epoch.to_json_line());
        }
        let _ = writeln!(diag, "{}", retry_snapshot.summary_json_line());
        let _ = writeln!(diag, "{}", cache_stats.to_ndjson_json("object_decode"));
        let _ = writeln!(diag, "{}", lyapunov_snapshot.to_ndjson_json());
        let _ = writeln!(diag, "{}", cas_witness_snapshot.to_json());
        let _ = diag.flush();
    }
    let receipt = match (serving, auto_checkpoint_drain, cleanup) {
        (Ok(receipt), Ok(_), Ok(())) => receipt,
        (Err(error), Ok(_), Ok(())) => return Err(error),
        (Ok(_), Err(error), Ok(())) => {
            return Err(format!(
                "HTTP service drained but auto outcome checkpoint worker failed: {error}"
            ));
        }
        (Ok(_), Ok(_), Err(error)) => {
            return Err(format!(
                "HTTP service drained but node shutdown failed: {error}"
            ));
        }
        (Err(error), Err(auto_err), Ok(())) => {
            return Err(format!(
                "HTTP service failed ({error}); auto outcome checkpoint drain also failed ({auto_err})"
            ));
        }
        (Ok(_), Err(auto_err), Err(cleanup)) => {
            return Err(format!(
                "auto outcome checkpoint drain failed ({auto_err}); node shutdown also failed ({cleanup})"
            ));
        }
        (Err(error), _, Err(cleanup)) => {
            return Err(format!(
                "HTTP service failed ({error}); node shutdown also failed ({cleanup})"
            ));
        }
    };
    let mut output = io::stdout().lock();
    writeln!(
        output,
        "{{\"type\":\"smart_http_drained\",\"schema_version\":1,\"accepted\":{},\"completed_transports\":{},\"refused_transports\":{}}}",
        receipt.accepted_sessions(),
        receipt.completed_sessions(),
        receipt.refused_sessions()
    )
    .and_then(|()| output.flush())
    .map_err(|error| format!("cannot report HTTP drain: {error}"))?;
    Ok(u8::from(workflow_non_green.get()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn arguments() -> Vec<String> {
        [
            "state",
            &"11".repeat(16),
            &"22".repeat(16),
            "127.0.0.1:0",
            "--trusted-local",
            "--token-file",
            "token",
            "--principal",
            &"33".repeat(16),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    #[test]
    fn pack_compression_requires_one_explicit_supported_profile() {
        let baseline = parse(&arguments()).unwrap();
        assert!(!baseline.config.adaptive_pack_compression());
        for (value, enabled) in [("default", false), ("adaptive", true)] {
            let mut args = arguments();
            args.extend(["--pack-compression", value].map(str::to_owned));
            let selected = parse(&args).unwrap();
            assert_eq!(selected.config.adaptive_pack_compression(), enabled);
            assert_eq!(
                selected.config.selected_pack_blob_limit(),
                baseline.config.selected_pack_blob_limit()
            );
            assert_eq!(
                selected.config.pack_cache_bytes(),
                baseline.config.pack_cache_bytes()
            );
            assert_eq!(
                selected.config.received_pack_cache_bytes(),
                baseline.config.received_pack_cache_bytes()
            );
            assert!(!selected.services.receive());
        }
        for extra in [
            vec!["--pack-compression"],
            vec!["--pack-compression", ""],
            vec!["--pack-compression", "ADAPTIVE"],
            vec!["--pack-compression", "fixed"],
            vec!["--pack-compression", "adaptive "],
            vec![
                "--pack-compression",
                "default",
                "--pack-compression",
                "adaptive",
            ],
            vec![
                "--pack-compression",
                "adaptive",
                "--pack-compression",
                "adaptive",
            ],
            vec!["--pack-compression", "--pack-max-expanded-mib", "64"],
        ] {
            let mut args = arguments();
            args.extend(extra.iter().copied().map(str::to_owned));
            assert!(parse(&args).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn authority_retry_policy_requires_one_explicit_supported_mode() {
        let baseline = parse(&arguments()).unwrap();
        assert_eq!(
            baseline.config.authority_retry_policy(),
            AuthorityRetryPolicy::Adaptive
        );
        for (value, expected) in [
            ("adaptive", AuthorityRetryPolicy::Adaptive),
            ("fixed", AuthorityRetryPolicy::Fixed),
        ] {
            let mut args = arguments();
            args.extend(["--authority-retry-policy", value].map(str::to_owned));
            let selected = parse(&args).unwrap();
            assert_eq!(selected.config.authority_retry_policy(), expected);
            assert!(!selected.services.receive());
        }
        for extra in [
            vec!["--authority-retry-policy"],
            vec!["--authority-retry-policy", ""],
            vec!["--authority-retry-policy", "ADAPTIVE"],
            vec!["--authority-retry-policy", "default"],
            vec!["--authority-retry-policy", "fixed "],
            vec![
                "--authority-retry-policy",
                "adaptive",
                "--authority-retry-policy",
                "fixed",
            ],
            vec![
                "--authority-retry-policy",
                "fixed",
                "--authority-retry-policy",
                "fixed",
            ],
            vec!["--authority-retry-policy", "--pack-max-expanded-mib", "64"],
        ] {
            let mut args = arguments();
            args.extend(extra.iter().copied().map(str::to_owned));
            assert!(parse(&args).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn optional_upload_pack_features_are_independent_and_do_not_enable_push() {
        for (extra, want_ref, object_info) in [
            (vec![], false, false),
            (vec!["--enable-ref-in-want"], true, false),
            (vec!["--enable-object-info"], false, true),
            (
                vec!["--enable-ref-in-want", "--enable-object-info"],
                true,
                true,
            ),
        ] {
            let mut args = arguments();
            args.extend(extra.into_iter().map(str::to_owned));
            let selected = parse(&args).unwrap();
            assert_eq!(selected.config.upload_pack_ref_in_want_enabled(), want_ref);
            assert_eq!(
                selected.config.upload_pack_object_info_enabled(),
                object_info
            );
            assert!(!selected.services.receive());
        }
        for flag in crate::guarded_git_server::UPLOAD_PACK_FEATURE_FLAGS {
            for extra in [[flag, flag], [flag, "true"]] {
                let mut args = arguments();
                args.extend(extra.map(str::to_owned));
                assert!(parse(&args).is_err());
            }
        }
        assert!(
            parse(&arguments())
                .unwrap()
                .config
                .upload_visibility_warmup()
        );
        let mut disabled = arguments();
        disabled.push("--no-upload-visibility-warmup".into());
        assert!(!parse(&disabled).unwrap().config.upload_visibility_warmup());
        assert!(
            parse(&arguments())
                .unwrap()
                .config
                .persistent_upload_visibility()
        );
        let mut no_persist = arguments();
        no_persist.push("--no-persistent-upload-visibility".into());
        assert!(
            !parse(&no_persist)
                .unwrap()
                .config
                .persistent_upload_visibility()
        );
    }

    #[test]
    fn required_lfs_custody_neither_enables_transfers_nor_grants_receive() {
        #[cfg(unix)]
        {
            let mut args = arguments();
            args.extend([
                "--require-lfs-payloads".into(),
                "/operator/lfs-custody".into(),
            ]);
            let selected = parse(&args).unwrap();
            assert!(!selected.services.receive());
            assert!(selected.config.http_lfs_root().is_none());
            assert_eq!(
                selected.config.receive_lfs_root(),
                Some(Path::new("/operator/lfs-custody"))
            );
        }
        for extra in [
            vec!["--require-lfs-payloads"],
            vec!["--require-lfs-payloads", ""],
            vec!["--require-lfs-payloads", "relative-custody"],
            vec![
                "--require-lfs-payloads",
                "/one",
                "--require-lfs-payloads",
                "/two",
            ],
        ] {
            let mut args = arguments();
            args.extend(extra.iter().map(|value| (*value).to_owned()));
            assert!(parse(&args).is_err(), "{extra:?}");
        }
    }

    #[test]
    fn safe_defaults_require_credentials_and_do_not_enable_receive() {
        let options = parse(&arguments()).unwrap();
        assert!(!options.services.receive());
        assert!(!options.services.issues());
        assert!(!options.services.discussions());
        assert!(!options.services.outcomes());
        assert!(!options.services.pulls());
        assert!(!options.services.source());
        assert!(!options.services.protection());
        assert!(!options.services.queues());
        assert!(!options.config.http_queue_management_enabled());
        assert!(!options.services.queue_landings());
        assert!(!options.config.http_queue_landings_enabled());
        assert!(options.index_maintenance.is_none());
        #[cfg(target_os = "linux")]
        assert!(options.workflow_service.is_none());
        assert!(!options.config.http_protection_admin_enabled());
        assert!(!options.config.http_discussions_enabled());
        assert!(options.config.http_lfs_root().is_none());
        assert!(options.config.receive_lfs_root().is_none());
        assert!(options.config.workflow_artifact_root().is_none());
        assert_eq!(options.limits.max_sessions(), 1024);
        assert_eq!(options.limits.max_in_flight(), 4);
        let mut args = arguments();
        args.retain(|arg| arg != "--trusted-local");
        assert!(parse(&args).is_err());
    }

    #[test]
    fn discussion_http_launch_requires_independent_scoped_credentials() {
        let mut args = arguments();
        args.push("--allow-discussions".into());
        assert!(parse(&args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend([
            "--credentials-file".into(),
            "grants".into(),
            "--allow-discussions".into(),
        ]);
        let options = parse(&args).unwrap();
        assert!(options.services.discussions() && options.config.http_discussions_enabled());
        assert!(
            !options.services.issues()
                && !options.services.pulls()
                && !options.services.receive()
                && !options.services.source()
        );
        args.push("--allow-discussions".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn workflow_options_are_rejected_during_header_provisioning() {
        for flags in [
            vec!["--workflow-trusted-local"],
            vec!["--workflow-input", "ci"],
            vec!["--workflow-ref", "refs/heads/main"],
        ] {
            let mut args = arguments()[..5].to_vec();
            args.push("--print-credentials-header".into());
            args.extend(flags.into_iter().map(str::to_owned));
            assert!(
                parse(&args)
                    .err()
                    .unwrap()
                    .contains("header provisioning cannot be combined")
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn workflow_options_require_linux() {
        let mut args = arguments()[..5].to_vec();
        args.extend(
            ["--credentials-file", "grants", "--workflow-input", "ci"]
                .into_iter()
                .map(str::to_owned),
        );
        assert!(parse(&args).err().unwrap().contains("requires Linux"));
    }

    #[test]
    fn lfs_requires_an_explicit_custody_root_and_scoped_credentials() {
        let mut static_args = arguments();
        static_args.extend(["--lfs-root".into(), "lfs-custody".into()]);
        assert!(parse(&static_args).is_err());

        let mut scoped = arguments()[..5].to_vec();
        scoped.extend(
            ["--credentials-file", "grants", "--lfs-root", "lfs-custody"]
                .into_iter()
                .map(str::to_owned),
        );
        #[cfg(unix)]
        {
            let options = parse(&scoped).unwrap();
            assert_eq!(
                options.config.http_lfs_root(),
                Some(Path::new("lfs-custody"))
            );
            assert!(
                !options.services.receive()
                    && !options.services.source()
                    && !options.services.pulls()
            );
        }
        #[cfg(not(unix))]
        assert!(parse(&scoped).is_err());
        scoped.extend(["--lfs-root".into(), "other".into()]);
        assert!(parse(&scoped).is_err());
        let mut header = arguments()[..5].to_vec();
        header.extend(
            ["--print-credentials-header", "--lfs-root", "lfs-custody"]
                .into_iter()
                .map(str::to_owned),
        );
        assert!(parse(&header).is_err());
    }

    #[test]
    fn artifacts_require_an_explicit_private_root_and_scoped_credentials() {
        let mut static_args = arguments();
        static_args.extend(["--artifact-root".into(), "/private/artifacts".into()]);
        assert!(parse(&static_args).is_err());
        let mut scoped = arguments()[..5].to_vec();
        scoped.extend(
            [
                "--credentials-file",
                "grants",
                "--artifact-root",
                "/private/artifacts",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        #[cfg(unix)]
        {
            let options = parse(&scoped).unwrap();
            assert_eq!(
                options.config.workflow_artifact_root(),
                Some(Path::new("/private/artifacts"))
            );
            assert!(
                !options.services.receive()
                    && !options.services.source()
                    && !options.services.pulls()
                    && !options.services.issues()
                    && !options.services.discussions()
            );
            assert!(options.config.http_lfs_root().is_none());
        }
        #[cfg(not(unix))]
        assert!(parse(&scoped).is_err());
        let mut relative = scoped.clone();
        *relative.last_mut().unwrap() = "relative-artifacts".into();
        assert!(parse(&relative).is_err());
        scoped.extend(["--artifact-root".into(), "/another".into()]);
        assert!(parse(&scoped).is_err());
        let mut header = arguments()[..5].to_vec();
        header.extend(
            [
                "--print-credentials-header",
                "--artifact-root",
                "/private/artifacts",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        assert!(parse(&header).is_err());
    }

    fn maintenance_arguments() -> Vec<String> {
        let mut args = arguments()[..5].to_vec();
        args.extend(
            [
                "--credentials-file",
                "grants",
                "--allow-source",
                "--index-state-dir",
                "maintenance",
                "--index-state",
                "init",
                "--index-profile",
                "lexical",
                "--index-format",
                "sha1",
                "--index-ref",
                "refs/heads/main",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        args
    }

    #[test]
    fn lexical_token_selection_requires_one_explicit_lexical_worker() {
        let mut args = maintenance_arguments();
        assert!(
            parse(&args).unwrap().index_maintenance.unwrap().configs()[0]
                .token_profile()
                .is_none()
        );
        let position = args
            .iter()
            .position(|arg| arg == "--index-profile")
            .unwrap()
            + 1;
        args.extend(["--index-token-profile", "unknown"].map(str::to_owned));
        assert!(parse(&args).is_err());
        *args.last_mut().unwrap() = "unicode-word-postings-v1".into();
        let lexical = parse(&args).unwrap().index_maintenance.unwrap();
        assert_eq!(
            lexical.configs()[0].token_profile().unwrap().as_str(),
            "unicode-word-postings-v1"
        );
        args[position] = "symbols".into();
        assert!(parse(&args).is_err());
        args[position] = "both".into();
        args.extend(["--index-symbol-state-dir", "symbols"].map(str::to_owned));
        let group = parse(&args).unwrap().index_maintenance.unwrap();
        assert_eq!(
            group.configs()[0].token_profile(),
            lexical.configs()[0].token_profile()
        );
        assert_eq!(group.configs()[1].token_profile(), None);
        args.extend(["--index-token-profile", "unicode-word-postings-v1"].map(str::to_owned));
        assert!(parse(&args).is_err());
    }

    #[test]
    fn maintenance_requires_complete_explicit_scope_and_uses_bounded_defaults() {
        let args = maintenance_arguments();
        let options = parse(&args).unwrap();
        let group = options.index_maintenance.unwrap();
        assert_eq!(group.configs().len(), 1);
        let maintenance = &group.configs()[0];
        assert_eq!(maintenance.kind(), IndexKind::Lexical);
        assert_eq!(maintenance.format(), GitHashAlgorithm::Sha1);
        assert_eq!(maintenance.directory(), Path::new("maintenance"));
        assert!(maintenance.initialize());
        assert_eq!(maintenance.interval(), Duration::from_secs(5));
        assert_eq!(maintenance.attempt_timeout(), Duration::from_secs(300));
        assert_eq!(maintenance.refs()[0].as_bytes(), b"refs/heads/main");
        assert!(!options.services.receive());
        for flag in [
            "--index-state-dir",
            "--index-state",
            "--index-profile",
            "--index-format",
            "--index-ref",
        ] {
            let mut missing = args.clone();
            let at = missing.iter().position(|arg| arg == flag).unwrap();
            missing.drain(at..at + 2);
            assert!(parse(&missing).is_err(), "{flag}");
        }
        let mut no_source = args;
        no_source.retain(|arg| arg != "--allow-source");
        assert!(parse(&no_source).is_err());
    }

    #[test]
    fn maintenance_supports_symbols_resume_and_canonical_sorted_refs() {
        let mut args = maintenance_arguments();
        for (flag, value) in [
            ("--index-state", "resume"),
            ("--index-profile", "symbols"),
            ("--index-format", "sha256"),
        ] {
            let at = args.iter().position(|arg| arg == flag).unwrap();
            args[at + 1] = value.into();
        }
        args.extend(
            [
                "--index-ref",
                "refs/heads/develop",
                "--index-interval-secs",
                "1",
                "--index-attempt-timeout-secs",
                "7",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let group = parse(&args).unwrap().index_maintenance.unwrap();
        assert_eq!(group.configs().len(), 1);
        let config = &group.configs()[0];
        assert_eq!(config.kind(), IndexKind::Symbols);
        assert_eq!(config.format(), GitHashAlgorithm::Sha256);
        assert!(!config.initialize());
        assert_eq!(config.interval(), Duration::from_secs(1));
        assert_eq!(config.attempt_timeout(), Duration::from_secs(7));
        assert_eq!(
            config
                .refs()
                .iter()
                .map(RefName::as_bytes)
                .collect::<Vec<_>>(),
            [b"refs/heads/develop".as_slice(), b"refs/heads/main"]
        );
    }

    #[test]
    fn both_indexes_keep_separate_progress_with_the_same_explicit_scope() {
        let mut args = maintenance_arguments();
        for (flag, value) in [
            ("--index-profile", "both"),
            ("--index-format", "sha256"),
            ("--index-state", "resume"),
        ] {
            let at = args.iter().position(|arg| arg == flag).unwrap();
            args[at + 1] = value.into();
        }
        args.extend(
            [
                "--index-symbol-state-dir",
                "symbol-maintenance",
                "--index-ref",
                "refs/heads/develop",
                "--index-interval-secs",
                "2",
                "--index-attempt-timeout-secs",
                "11",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let options = parse(&args).unwrap();
        let group = options.index_maintenance.unwrap();
        let configs = group.configs();
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].kind(), IndexKind::Lexical);
        assert_eq!(configs[0].directory(), Path::new("maintenance"));
        assert_eq!(configs[1].kind(), IndexKind::Symbols);
        assert_eq!(configs[1].directory(), Path::new("symbol-maintenance"));
        for config in configs {
            assert_eq!(config.format(), GitHashAlgorithm::Sha256);
            assert!(!config.initialize());
            assert_eq!(config.interval(), Duration::from_secs(2));
            assert_eq!(config.attempt_timeout(), Duration::from_secs(11));
            assert_eq!(
                config
                    .refs()
                    .iter()
                    .map(RefName::as_bytes)
                    .collect::<Vec<_>>(),
                [b"refs/heads/develop".as_slice(), b"refs/heads/main"]
            );
        }
        assert!(!options.services.receive());
        assert!(!options.services.pulls());
    }

    #[test]
    fn both_indexes_require_distinct_explicit_progress_without_ignored_options() {
        let mut both = maintenance_arguments();
        let at = both
            .iter()
            .position(|arg| arg == "--index-profile")
            .unwrap();
        both[at + 1] = "both".into();
        assert!(
            parse(&both)
                .err()
                .unwrap()
                .contains("--index-symbol-state-dir")
        );
        both.extend(["--index-symbol-state-dir".into(), "maintenance".into()]);
        assert!(
            parse(&both).is_err(),
            "one directory cannot hold both owners"
        );
        *both.last_mut().unwrap() = "symbols".into();
        assert!(parse(&both).is_ok());
        both.extend(["--index-symbol-state-dir".into(), "different".into()]);
        assert!(
            parse(&both).is_err(),
            "a duplicate destination is ambiguous"
        );
        for profile in ["lexical", "symbols"] {
            let mut single = maintenance_arguments();
            let at = single
                .iter()
                .position(|arg| arg == "--index-profile")
                .unwrap();
            single[at + 1] = profile.into();
            single.extend(["--index-symbol-state-dir".into(), "symbols".into()]);
            assert!(
                parse(&single)
                    .err()
                    .unwrap()
                    .contains("requires --index-profile both"),
                "the extra directory must not be silently ignored"
            );
        }
    }

    #[test]
    fn maintenance_refuses_ambiguous_scopes_and_unbounded_scheduling() {
        for (flag, value) in [
            ("--index-state", "auto"),
            ("--index-profile", "unknown"),
            ("--index-format", "auto"),
            ("--index-ref", "main"),
        ] {
            let mut args = maintenance_arguments();
            let at = args.iter().position(|arg| arg == flag).unwrap();
            args[at + 1] = value.into();
            assert!(parse(&args).is_err(), "{flag}");
        }
        for seconds in ["0", "01", "3601"] {
            for flag in ["--index-interval-secs", "--index-attempt-timeout-secs"] {
                let mut args = maintenance_arguments();
                args.extend([flag.into(), seconds.into()]);
                assert!(parse(&args).is_err());
            }
        }
        for (flag, bad) in [
            ("--index-max-files", "0"),
            ("--index-max-files", "20001"),
            ("--index-max-source-bytes", "0"),
            ("--index-max-source-bytes", "268435457"),
        ] {
            let mut args = maintenance_arguments();
            args.extend([flag.into(), bad.into()]);
            assert!(parse(&args).is_err(), "{flag} {bad}");
        }
        let mut narrowed = maintenance_arguments();
        narrowed.extend([
            "--index-max-files".into(),
            "12".into(),
            "--index-max-source-bytes".into(),
            "65536".into(),
        ]);
        let parsed = parse(&narrowed).unwrap();
        let group = parsed.index_maintenance.unwrap();
        assert_eq!(group.configs()[0].search_limits().max_files, 12);
        assert_eq!(group.configs()[0].search_limits().max_total_bytes, 65536);
        let mut duplicate = maintenance_arguments();
        duplicate.extend(["--index-ref".into(), "refs/heads/main".into()]);
        assert!(parse(&duplicate).is_err());
        let mut too_many = maintenance_arguments();
        for n in 0..32 {
            too_many.extend(["--index-ref".into(), format!("refs/heads/topic-{n}")]);
        }
        assert!(parse(&too_many).is_err());
        let mut header = arguments()[..5].to_vec();
        header.extend(
            [
                "--print-credentials-header",
                "--index-ref",
                "refs/heads/main",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        assert!(parse(&header).is_err());
    }

    #[test]
    fn non_loopback_and_unbounded_limits_are_refused_before_side_effects() {
        let mut args = arguments();
        args[3] = "0.0.0.0:8080".into();
        assert!(parse(&args).is_err());
        for (flag, value) in [
            ("--max-in-flight", "17"),
            ("--max-sessions", "0"),
            ("--idle-timeout-secs", "0"),
            ("--session-timeout-secs", "3601"),
            ("--receive-max-input-mib", "1025"),
            ("--pack-max-expanded-mib", "0"),
            ("--pack-max-expanded-mib", "65537"),
            ("--upload-keepalive-secs", "301"),
        ] {
            let mut args = arguments();
            args.extend([flag.into(), value.into()]);
            assert!(parse(&args).is_err(), "{flag}");
        }
    }
    #[test]
    fn http_upload_keepalives_default_on_and_the_operator_can_disable_them() {
        let keepalive = |extra: &[&str]| {
            let mut args = arguments();
            args.extend(extra.iter().map(|value| (*value).to_owned()));
            parse(&args).map(|options| options.config.upload_keepalive().interval())
        };
        assert_eq!(keepalive(&[]), Ok(Some(Duration::from_secs(5))));
        assert_eq!(keepalive(&["--upload-keepalive-secs", "0"]), Ok(None));
        assert_eq!(
            keepalive(&["--upload-keepalive-secs", "30"]),
            Ok(Some(Duration::from_secs(30)))
        );
    }

    #[test]
    fn http_upload_session_can_disable_work_extension() {
        let baseline = parse(&arguments()).unwrap().config;
        let mut args = arguments();
        args.extend([
            "--session-secs-per-mib".into(),
            "0".into(),
            "--session-max-extension-secs".into(),
            "0".into(),
        ]);
        let configured = parse(&args).unwrap().config;
        assert_eq!(
            baseline.git_daemon_session_work_scaling(),
            fgit_node::GitDaemonSessionWorkScaling::DEFAULT
        );
        assert_eq!(
            configured.git_daemon_session_work_scaling(),
            fgit_node::GitDaemonSessionWorkScaling::FLAT
        );
        *args.last_mut().unwrap() = "1".into();
        assert_eq!(
            parse(&args).err().as_deref(),
            Some("invalid session work scaling")
        );
    }

    /// frankengit-8xyq: served packs stream, so the upload envelope is the
    /// node's 4 GiB default unless named, and a named one may exceed the old
    /// 1 GiB ceiling.
    #[test]
    fn the_pack_envelope_keeps_the_node_default_unless_named() {
        // Only the upload limits: the receive envelope also defaults to 4 GiB
        // (frankengit-88fk), so a search of the whole config cannot tell them
        // apart.
        let debug = |args: &[String]| {
            let config = format!("{:?}", parse(args).unwrap().config);
            let start = config
                .find("selected_pack_limits: PackLimits {")
                .expect("the upload limits are printed");
            let end = start + config[start..].find('}').expect("the limits close");
            config[start..end].to_owned()
        };
        let default = debug(&arguments());
        assert!(
            default.contains("max_total_expanded_bytes: 4294967296"),
            "{default}"
        );
        let mut args = arguments();
        args.extend(["--pack-max-expanded-mib".into(), "8192".into()]);
        let widened = debug(&args);
        assert!(
            widened.contains("max_total_expanded_bytes: 8589934592"),
            "{widened}"
        );
        assert!(!widened.contains("max_total_expanded_bytes: 4294967296"));
    }

    /// frankengit-88fk: the receive delta-work bound follows the receive
    /// expanded envelope (2 x expanded + one unit per pack entry) instead of
    /// staying at the fixed 256 MiB default that no flag could raise.
    #[test]
    fn the_receive_delta_work_bound_follows_the_expanded_envelope() {
        let debug = |args: &[String]| format!("{:?}", parse(args).unwrap().config);
        // The 4096 MiB default (owner decision on frankengit-88fk, 2026-10-30).
        let default = debug(&arguments());
        assert!(default.contains("max_delta_work: 8590934592"), "{default}");
        let mut args = arguments();
        args.extend(["--receive-max-expanded-mib".into(), "1024".into()]);
        let narrowed = debug(&args);
        assert!(
            narrowed.contains("max_delta_work: 2148483648"),
            "{narrowed}"
        );
        assert!(
            !narrowed.contains("max_delta_work: 8590934592"),
            "{narrowed}"
        );
        // Above the old 1024 MiB ceiling, as large histories need.
        let mut args = arguments();
        args.extend(["--receive-max-expanded-mib".into(), "8192".into()]);
        assert!(debug(&args).contains("max_delta_work: 17180869184"));
        let mut args = arguments();
        args.extend(["--receive-max-expanded-mib".into(), "65537".into()]);
        assert!(parse(&args).is_err());
    }

    /// frankengit-8llu: serve-http takes the receive blob ceiling exactly as
    /// fg serve and serve-ssh do, and leaves it unset by default.
    #[test]
    fn the_receive_blob_ceiling_has_the_same_explicit_opt_in_as_other_transports() {
        let ceiling = |extra: &[&str]| {
            let mut args = arguments();
            args.extend(extra.iter().map(|value| (*value).to_owned()));
            parse(&args).map(|options| options.config.git_daemon_receive_blob_limit())
        };
        assert_eq!(ceiling(&[]), Ok(None));
        assert_eq!(
            ceiling(&["--receive-max-blob-mib", "128"]),
            Ok(Some(128 << 20))
        );
        for refused in ["0", "1025", "many"] {
            assert!(ceiling(&["--receive-max-blob-mib", refused]).is_err());
        }
    }

    #[test]
    fn selected_blob_limit_has_the_same_explicit_opt_in_as_other_transports() {
        assert_eq!(
            parse(&arguments())
                .unwrap()
                .config
                .selected_pack_blob_limit(),
            None
        );
        for (value, bytes) in [
            ("1", 1 << 20),
            ("32", 32 << 20),
            ("33", 33 << 20),
            ("96", 96 << 20),
        ] {
            let mut args = arguments();
            args.extend(["--pack-max-blob-mib".into(), value.into()]);
            assert_eq!(
                parse(&args).unwrap().config.selected_pack_blob_limit(),
                Some(bytes)
            );
        }
        for value in ["0", "18446744073709551615", "-1", "+1", "1.5"] {
            let mut args = arguments();
            args.extend(["--pack-max-blob-mib".into(), value.into()]);
            assert!(parse(&args).is_err(), "{value}");
        }
        let mut duplicate = arguments();
        duplicate
            .extend(["--pack-max-blob-mib", "32", "--pack-max-blob-mib", "96"].map(str::to_owned));
        assert!(parse(&duplicate).is_err());
        let mut missing = arguments();
        missing.push("--pack-max-blob-mib".into());
        assert!(parse(&missing).is_err());
    }

    #[test]
    fn pack_cache_capacity_has_the_shared_default_and_zero_disables_it() {
        for (flag, default, capacity) in [
            (
                "--pack-cache-mib",
                64 << 20,
                NodeConfig::pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
            (
                "--received-pack-cache-mib",
                128 << 20,
                NodeConfig::received_pack_cache_bytes as fn(&NodeConfig) -> usize,
            ),
        ] {
            assert_eq!(capacity(&parse(&arguments()).unwrap().config), default);
            for (value, bytes) in [("0", 0), ("1", 1 << 20), ("128", 128 << 20)] {
                let mut args = arguments();
                args.extend([flag.into(), value.into()]);
                assert_eq!(capacity(&parse(&args).unwrap().config), bytes);
            }
            for value in ["65537", "18446744073709551615", "-1", "+1", "1.5"] {
                let mut args = arguments();
                args.extend([flag.into(), value.into()]);
                assert!(parse(&args).is_err(), "{flag}: {value}");
            }
            let mut duplicate = arguments();
            duplicate.extend([flag, "0", flag, "1"].map(str::to_owned));
            assert!(parse(&duplicate).is_err());
            let mut missing = arguments();
            missing.push(flag.into());
            assert!(parse(&missing).is_err());
        }
        let mut args = arguments();
        args.extend(["--pack-cache-mib", "1", "--received-pack-cache-mib", "0"].map(str::to_owned));
        let independent = parse(&args).unwrap().config;
        assert_eq!(independent.pack_cache_bytes(), 1 << 20);
        assert_eq!(independent.received_pack_cache_bytes(), 0);
    }

    /// frankengit-root-doctrine-x2mv.4.31: the one trusted browser origin
    /// reaches the node configuration only in exact form, and only once.
    #[test]
    fn a_trusted_origin_is_exact_single_and_off_by_default() {
        assert_eq!(
            parse(&arguments()).unwrap().config.http_trusted_origin(),
            None
        );
        let mut args = arguments();
        args.extend(["--trusted-origin".into(), "https://git.example.com".into()]);
        let options = parse(&args).unwrap();
        assert_eq!(
            options
                .config
                .http_trusted_origin()
                .map(HttpTrustedOrigin::as_str),
            Some("https://git.example.com")
        );
        for refused in ["https://git.example.com/", "https://Git.example.com", "*"] {
            let mut args = arguments();
            args.extend(["--trusted-origin".into(), refused.into()]);
            assert!(parse(&args).is_err(), "{refused}");
        }
        args.extend(["--trusted-origin".into(), "https://other.example".into()]);
        assert!(parse(&args).is_err());
    }

    #[test]
    fn entitlement_file_option_is_optional_validated_and_display_only() {
        assert_eq!(
            parse(&arguments())
                .unwrap()
                .config
                .support_entitlement_file(),
            None
        );
        let mut args = arguments();
        args.extend([
            "--entitlement-file".into(),
            "/nonexistent/path/entitlement.json".into(),
        ]);
        let options = parse(&args).unwrap();
        assert_eq!(
            options.config.support_entitlement_file(),
            Some(Path::new("/nonexistent/path/entitlement.json"))
        );
        // Oversized or NUL-containing path is refused at parse time.
        let mut bad_nul = arguments();
        bad_nul.extend(["--entitlement-file".into(), "/tmp/bad\0path".into()]);
        assert!(parse(&bad_nul).is_err());
        let mut bad_len = arguments();
        bad_len.extend([
            "--entitlement-file".into(),
            format!("/{}", "a".repeat(4097)),
        ]);
        assert!(parse(&bad_len).is_err());
        // Duplicate flag is refused.
        args.extend(["--entitlement-file".into(), "/tmp/second.json".into()]);
        assert!(parse(&args).is_err());
    }

    #[test]
    fn metrics_options_accept_loopback_and_refuse_non_loopback_address() {
        assert_eq!(
            parse(&arguments())
                .unwrap()
                .config
                .http_metrics()
                .listen_address,
            None
        );
        let mut args = arguments();
        args.extend([
            "--metrics-address".into(),
            "127.0.0.1:0".into(),
            "--import-receipts-dir".into(),
            "/tmp/imports".into(),
            "--backup-receipt-file".into(),
            "/tmp/backup.json".into(),
        ]);
        let parsed = parse(&args).unwrap();
        assert_eq!(
            parsed.config.http_metrics().listen_address,
            Some("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            parsed.config.http_metrics().import_receipts_dir.as_deref(),
            Some(Path::new("/tmp/imports"))
        );
        assert_eq!(
            parsed.config.http_metrics().backup_receipt_path.as_deref(),
            Some(Path::new("/tmp/backup.json"))
        );

        let mut non_loopback = arguments();
        non_loopback.extend(["--metrics-address".into(), "0.0.0.0:9100".into()]);
        assert!(parse(&non_loopback).is_err());

        let mut public_ip = arguments();
        public_ip.extend(["--metrics-address".into(), "10.0.0.5:9100".into()]);
        assert!(parse(&public_ip).is_err());
    }

    #[test]
    fn serving_cell_option_switches_deployment_profile_and_rejects_invalid_hex() {
        use fgit_node::degradation_runtime::DeploymentProfile;

        assert_eq!(
            parse(&arguments()).unwrap().config.deployment_profile(),
            DeploymentProfile::Embedded
        );

        let mut hosted = arguments();
        hosted.extend(["--serving-cell".into(), "11".repeat(16)]);
        assert_eq!(
            parse(&hosted).unwrap().config.deployment_profile(),
            DeploymentProfile::Hosted
        );

        for bad in ["00".repeat(16), "11".repeat(15), "GG".repeat(16)] {
            let mut invalid = arguments();
            invalid.extend(["--serving-cell".into(), bad]);
            assert!(parse(&invalid).is_err());
        }
    }
    #[test]
    fn duplicate_flags_cannot_change_the_security_profile() {
        let mut args = arguments();
        args.extend(["--principal".into(), "44".repeat(16)]);
        assert!(parse(&args).is_err());
        let mut args = arguments();
        args.extend(["--allow-receive".into(), "--allow-receive".into()]);
        assert!(parse(&args).is_err());
        let mut args = arguments();
        args.push("--allow-receive".into());
        assert!(parse(&args).unwrap().services.receive());
    }
    #[test]
    fn token_encoding_is_exact_and_errors_do_not_echo_secrets() {
        let token = "a".repeat(64);
        for ending in ["", "\n", "\r\n"] {
            assert_eq!(
                token_digest(format!("{token}{ending}").as_bytes()).unwrap(),
                sha256_digest(token.as_bytes())
            );
        }
        for bytes in [
            b"".as_slice(),
            b"short",
            b"secret token",
            &[b'A'; 64],
            &[b'a'; 65],
        ] {
            let error = token_digest(bytes).unwrap_err();
            assert!(!error.contains("secret token"));
        }
        assert!(token_digest(format!("{token}\n\n").as_bytes()).is_err());
    }
    #[test]
    fn reloadable_mode_never_accepts_a_static_principal_override() {
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(matches!(
            parse(&args).unwrap().credentials,
            CredentialInput::Reloadable(_)
        ));
        assert!(!parse(&args).unwrap().services.receive());
        for extra in [
            vec!["--principal".into(), "33".repeat(16)],
            vec!["--token-file".into(), "token".into()],
        ] {
            let mut invalid = args.clone();
            invalid.extend(extra);
            assert!(parse(&invalid).is_err());
        }
    }
    #[test]
    fn issue_api_requires_explicit_opt_in_and_file_scopes() {
        let mut static_args = arguments();
        static_args.push("--allow-issues".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(!parse(&args).unwrap().services.issues());
        args.push("--allow-issues".into());
        let options = parse(&args).unwrap();
        assert!(options.services.issues());
        assert!(!options.services.receive());
        assert!(!options.services.outcomes());
        assert!(!options.services.pulls());
        args.push("--allow-issues".into());
        assert!(parse(&args).is_err());
    }
    #[test]
    fn outcome_recovery_is_opt_in_and_does_not_enable_either_write_service() {
        let mut static_args = arguments();
        static_args.push("--allow-outcomes".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(!parse(&args).unwrap().services.outcomes());
        args.push("--allow-outcomes".into());
        let options = parse(&args).unwrap();
        assert!(options.services.outcomes());
        assert!(
            !options.services.receive() && !options.services.issues() && !options.services.pulls()
        );
        args.push("--allow-outcomes".into());
        assert!(parse(&args).is_err());
    }
    #[test]
    fn pull_requests_require_explicit_file_grants_and_do_not_enable_other_services() {
        let mut static_args = arguments();
        static_args.push("--allow-pulls".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(!parse(&args).unwrap().services.pulls());
        args.push("--allow-pulls".into());
        let options = parse(&args).unwrap();
        assert!(options.services.pulls());
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.outcomes()
        );
        args.push("--allow-pulls".into());
        assert!(parse(&args).is_err());
    }
    #[test]
    fn source_reads_are_opt_in_and_do_not_enable_publication_or_other_apis() {
        let mut static_args = arguments();
        static_args.push("--allow-source".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(!parse(&args).unwrap().services.source());
        args.push("--allow-source".into());
        let options = parse(&args).unwrap();
        assert!(options.services.source());
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.discussions()
                && !options.services.outcomes()
                && !options.services.pulls()
        );
        let mut all = args.clone();
        all.extend([
            "--allow-pulls".into(),
            "--allow-issues".into(),
            "--allow-outcomes".into(),
            "--allow-receive".into(),
        ]);
        let all = parse(&all).unwrap();
        assert!(
            all.services.source()
                && all.services.pulls()
                && all.services.issues()
                && all.services.outcomes()
                && all.services.receive()
        );
        args.push("--allow-source".into());
        assert!(parse(&args).is_err());
    }
    #[test]
    fn default_branch_admin_requires_scoped_credentials_and_is_independently_enabled() {
        let mut static_args = arguments();
        static_args.push("--enable-default-branch-admin".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        assert!(
            !parse(&args)
                .unwrap()
                .config
                .http_default_branch_admin_enabled()
        );
        args.push("--enable-default-branch-admin".into());
        let options = parse(&args).unwrap();
        assert!(options.config.http_default_branch_admin_enabled());
        assert!(
            !options.services.receive()
                && !options.services.source()
                && !options.services.protection()
        );
        assert!(!options.config.http_protection_admin_enabled());
        args.push("--enable-default-branch-admin".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn protection_requires_scoped_credentials_and_never_enables_other_services() {
        let mut static_args = arguments();
        static_args.push("--allow-protection".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        let defaults = parse(&args).unwrap();
        assert!(!defaults.services.protection());
        assert!(!defaults.config.http_protection_admin_enabled());
        args.push("--allow-protection".into());
        let options = parse(&args).unwrap();
        assert!(options.services.protection());
        assert!(options.config.http_protection_admin_enabled());
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.discussions()
                && !options.services.outcomes()
                && !options.services.pulls()
                && !options.services.source()
        );
        args.push("--allow-protection".into());
        assert!(parse(&args).is_err());
        let mut provisioning = arguments()[..5].to_vec();
        provisioning.extend([
            "--print-credentials-header".into(),
            "--allow-protection".into(),
        ]);
        assert!(parse(&provisioning).is_err());
    }
    #[test]
    fn queue_management_requires_its_own_ceiling_and_reloadable_credentials() {
        let mut static_args = arguments();
        static_args.push("--allow-queues".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        let defaults = parse(&args).unwrap();
        assert!(!defaults.services.queues() && !defaults.config.http_queue_management_enabled());
        args.push("--allow-queues".into());
        let options = parse(&args).unwrap();
        assert!(options.services.queues() && options.config.http_queue_management_enabled());
        assert!(
            !options.services.queue_landings() && !options.config.http_queue_landings_enabled()
        );
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.discussions()
                && !options.services.outcomes()
                && !options.services.pulls()
                && !options.services.source()
                && !options.services.protection()
        );
        args.push("--allow-queues".into());
        assert!(parse(&args).is_err());
    }
    #[test]
    fn queue_landing_is_independent_of_management_and_requires_scoped_credentials() {
        let mut static_args = arguments();
        static_args.push("--allow-queue-landings".into());
        assert!(parse(&static_args).is_err());
        let mut args = arguments()[..5].to_vec();
        args.extend(["--credentials-file".into(), "grants".into()]);
        let defaults = parse(&args).unwrap();
        assert!(
            !defaults.services.queue_landings() && !defaults.config.http_queue_landings_enabled()
        );
        args.push("--allow-queue-landings".into());
        let options = parse(&args).unwrap();
        assert!(options.services.queue_landings() && options.config.http_queue_landings_enabled());
        assert!(!options.services.queues() && !options.config.http_queue_management_enabled());
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.discussions()
                && !options.services.outcomes()
                && !options.services.pulls()
                && !options.services.source()
                && !options.services.protection()
        );
        let mut both = args.clone();
        both.push("--allow-queues".into());
        let options = parse(&both).unwrap();
        assert!(options.config.http_queue_landings_enabled());
        assert!(options.config.http_queue_management_enabled());
        args.push("--allow-queue-landings".into());
        assert!(parse(&args).is_err());
        let mut provisioning = arguments()[..5].to_vec();
        provisioning.extend([
            "--print-credentials-header".into(),
            "--allow-queue-landings".into(),
        ]);
        assert!(parse(&provisioning).is_err());
    }
    #[test]
    fn header_provisioning_is_a_separate_read_only_operation() {
        let mut args = arguments()[..5].to_vec();
        args.push("--print-credentials-header".into());
        assert!(matches!(
            parse(&args).unwrap().credentials,
            CredentialInput::HeaderOnly
        ));
        args.push("--allow-receive".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn continuous_cli_mode_requires_an_explicit_stop_control() {
        let base = arguments();
        assert!(parse(&base).unwrap().stop_file.is_none());
        for flags in [vec!["--continuous"], vec!["--stop-file", "stop"]] {
            let mut args = base.clone();
            args.extend(flags.into_iter().map(str::to_owned));
            assert!(parse(&args).is_err());
        }
        let mut args = base;
        args.extend(["--continuous".into(), "--stop-file".into(), "stop".into()]);
        let options = parse(&args).unwrap();
        assert_eq!(options.stop_file, Some(PathBuf::from("stop")));
        assert_eq!(options.limits.max_in_flight(), 4);
        assert!(!options.services.receive());
    }

    #[test]
    fn continuous_cli_mode_never_silently_ignores_requested_retirement_limits() {
        for (flag, value) in [("--max-sessions", "2"), ("--idle-timeout-secs", "1")] {
            let mut args = arguments();
            args.extend([flag.into(), value.into()]);
            assert!(parse(&args).is_ok());
            args.extend(["--continuous".into(), "--stop-file".into(), "stop".into()]);
            assert!(parse(&args).is_err());
        }
    }

    #[test]
    fn continuous_cli_does_not_relax_scopes_or_connection_bounds() {
        let mut args = arguments();
        args.extend(["--continuous".into(), "--stop-file".into(), "stop".into()]);
        let mut too_many = args.clone();
        too_many.extend(["--max-in-flight".into(), "17".into()]);
        assert!(parse(&too_many).is_err());
        args.extend(["--max-in-flight".into(), "16".into()]);
        assert!(parse(&args).is_ok());
        args.push("--allow-issues".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn continuous_reloadable_mode_preserves_all_independent_endpoint_ceilings() {
        let mut args = arguments()[..5].to_vec();
        args.extend([
            "--credentials-file".into(),
            "grants".into(),
            "--continuous".into(),
            "--stop-file".into(),
            "stop".into(),
        ]);
        let options = parse(&args).unwrap();
        assert!(options.stop_file.is_some());
        assert!(
            !options.services.receive()
                && !options.services.issues()
                && !options.services.discussions()
                && !options.services.outcomes()
                && !options.services.pulls()
                && !options.services.source()
                && !options.services.protection()
        );
        assert!(!options.config.http_protection_admin_enabled());
        assert!(!options.config.http_discussions_enabled());
        for flag in [
            "--allow-receive",
            "--allow-issues",
            "--allow-discussions",
            "--allow-outcomes",
            "--allow-pulls",
            "--allow-source",
            "--allow-protection",
            "--allow-queues",
            "--allow-queue-landings",
        ] {
            let mut selected = args.clone();
            selected.push(flag.into());
            let options = parse(&selected).unwrap();
            assert_eq!(options.services.receive(), flag == "--allow-receive");
            assert_eq!(options.services.issues(), flag == "--allow-issues");
            assert_eq!(
                options.services.discussions(),
                flag == "--allow-discussions"
            );
            assert_eq!(
                options.config.http_discussions_enabled(),
                flag == "--allow-discussions"
            );
            assert_eq!(options.services.outcomes(), flag == "--allow-outcomes");
            assert_eq!(options.services.pulls(), flag == "--allow-pulls");
            assert_eq!(options.services.source(), flag == "--allow-source");
            assert_eq!(options.services.protection(), flag == "--allow-protection");
            assert_eq!(options.services.queues(), flag == "--allow-queues");
            assert_eq!(
                options.services.queue_landings(),
                flag == "--allow-queue-landings"
            );
            assert_eq!(
                options.config.http_queue_management_enabled(),
                flag == "--allow-queues"
            );
            assert_eq!(
                options.config.http_queue_landings_enabled(),
                flag == "--allow-queue-landings"
            );
            assert_eq!(
                options.config.http_protection_admin_enabled(),
                flag == "--allow-protection"
            );
        }
    }

    #[test]
    fn plane_channel_cli_flags_enforce_loopback_and_staging_pairing() {
        let mut args = arguments();
        args.extend([
            "--plane-keys-file".into(),
            "plane.keys".into(),
            "--plane-staging-root".into(),
            "plane-staging".into(),
        ]);
        let options = parse(&args).unwrap();
        let cfg = options.config.plane_channel().unwrap();
        assert_eq!(cfg.keys_file, PathBuf::from("plane.keys"));
        assert_eq!(cfg.staging_root, Some(PathBuf::from("plane-staging")));
        assert_eq!(cfg.credential_key_file, None);

        args.extend([
            "--plane-credential-key-file".into(),
            "plane-credentials.key".into(),
        ]);
        let options = parse(&args).unwrap();
        assert_eq!(
            options.config.plane_channel().unwrap().credential_key_file,
            Some(PathBuf::from("plane-credentials.key")),
        );

        let mut minting_only = arguments();
        minting_only.extend([
            "--plane-credential-key-file".into(),
            "plane-credentials.key".into(),
        ]);
        assert!(parse(&minting_only).is_err());

        let mut staging_only = arguments();
        staging_only.extend(["--plane-staging-root".into(), "plane-staging".into()]);
        assert!(parse(&staging_only).is_err());

        let mut provisioning = arguments()[..5].to_vec();
        provisioning.extend([
            "--print-credentials-header".into(),
            "--plane-keys-file".into(),
            "plane.keys".into(),
        ]);
        assert!(parse(&provisioning).is_err());
    }

    #[test]
    fn http_ingress_policy_flags_parse_and_refuse_out_of_range() {
        let default_policy = parse(&arguments()).unwrap().config.http_ingress_policy();
        assert_eq!(default_policy, HttpIngressPolicy::new());

        let mut custom_args = arguments();
        custom_args.extend(
            [
                "--head-timeout-secs",
                "15",
                "--max-pre-head-total",
                "128",
                "--max-pre-head-per-peer",
                "12",
                "--auth-failure-limit",
                "10",
                "--auth-failure-window-secs",
                "120",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let custom = parse(&custom_args).unwrap().config.http_ingress_policy();
        assert_eq!(custom.head_timeout(), Duration::from_secs(15));
        assert_eq!(custom.max_pre_head_total(), 128);
        assert_eq!(custom.max_pre_head_per_peer(), 12);
        assert_eq!(custom.auth_failure_max_per_window(), 10);
        assert_eq!(custom.auth_failure_window(), Duration::from_secs(120));

        for (flag, bad) in [
            ("--head-timeout-secs", "0"),
            ("--head-timeout-secs", "301"),
            ("--max-pre-head-total", "0"),
            ("--max-pre-head-total", "4097"),
            ("--max-pre-head-per-peer", "0"),
            ("--max-pre-head-per-peer", "513"),
            ("--auth-failure-limit", "0"),
            ("--auth-failure-limit", "10001"),
            ("--auth-failure-window-secs", "0"),
            ("--auth-failure-window-secs", "3601"),
        ] {
            let mut bad_args = arguments();
            bad_args.extend([flag.to_owned(), bad.to_owned()]);
            assert!(parse(&bad_args).is_err(), "{flag}={bad} must be refused");
        }
    }
}
