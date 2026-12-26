# Stock Git receive discovery and retry URLs

Owning work: `frankengit-root-doctrine-x2mv.4.8`. This is the stock-receive
compatibility slice, not closure of the serving-lifecycle or full transport bead.

## Native listener path

An authenticated GET to `{repository-route}/info/refs?service=git-receive-pack`
without an explicit `Idempotency-Key` receives a bodyless, non-cacheable 307
redirect to:

```text
{repository-route}/.fgit-receive/{64-lowercase-hex-characters}/info/refs?service=git-receive-pack
```

The identifier comes from 32 fresh bytes of Asupersync OS entropy. The ordinary
Git client retains that discovery-selected base for its subsequent receive RPC.
The adapter recognizes only receive discovery and receive RPC below that base,
normalizes the repository route, and supplies `fg-http-v1-{identifier}` as the
bounded retry key. The redirect also reports this key in its `Idempotency-Key`
response header. Other endpoints below an attempt URL are refused.

Malformed nonces and unrecognized attempt suffixes pass unchanged to the
ordinary router, so their status, authentication challenge and error body do
not reveal whether the repository route is configured. Recognized aliases
validate the ordinary endpoint policy and authenticate before retry-key
conflicts or synthesized-header limits are evaluated. Unscoped receive RPCs
also authenticate before interpreting retry headers. No alias error creates
an attempt or publishes repository state (`frankengit-g8fo.1`). The shared
Origin/`Sec-Fetch-Site` preflight runs before any attempt adaptation, so a
cross-site POST receives the same refusal even when adaptation would otherwise
challenge credentials, reject a retry header or select a fresh attempt.

The reserved `fgagent_` Bearer namespace passes unchanged to canonical agent
authentication, including malformed tokens and forbidden Git operations. The
stock adapter neither consults the legacy credential table nor rewrites an
attempt URL or retry key for these requests. Canonical metadata/source grants
retain their existing handler and cannot become Git publication permission.

Every redirected discovery and RPC authenticates independently. The identifier
is public routing/idempotency data, not a bearer capability, an approval, a
policy snapshot, or an authority receipt. Revoked credentials and disabled
receive service still refuse. Existing credential-file incarnation checks,
mutation quotas, pack quarantine, native semantic sealing and authority-head
publication remain in force. Forwarded headers confer no authority.

Explicit-key clients retain their original route and behavior. On an attempt
URL an explicit key must match the URL-derived key exactly; conflicting,
duplicate, empty and hop-by-hop keys are refused. Original and synthesized
headers both obey byte/count limits. Body bytes and transfer framing are copied
unchanged; there is no new pack buffer or content-derived transaction key.

## Challenge-authenticated clients (frankengit-g8fo)

Git adopts a redirected base only after its first request (`http.c`
`http_request_recoverable` in Git 2.54.0). A client that authenticates through a
credential helper sends that first request without credentials and gets the 401
challenge. The redirect then arrives on the authenticated retry: Git follows it
for that one GET but posts its receive RPC to the unscoped route with no key.

An unscoped receive RPC without an explicit `Idempotency-Key` is therefore a
fresh attempt. After the same authentication, route and receive-permission checks,
and before any entropy is drawn, the adapter supplies a new
`fg-http-v1-{identifier}` key. That is exactly what a new discovery would select.
The client lacks only the reconnect recovery that an attempt URL gives, and stock
Git does not use it. An unauthenticated or unpermitted key-less RPC is still
refused before `100 Continue`, and an explicit key keeps its own identity.

## What constitutes a retry

Reusing the same attempt URL and same authenticated principal retains the
same native retry namespace across reconnects and listener restarts. No mutable
in-memory session table must survive. The canonical admission protocol, not the
URL adapter, detects a different sealed request under an existing key.

A fresh discovery is a new attempt, even when the eventual ref commands happen
to be identical. This is essential for create/delete/recreate: the later create
must not recover an old successful create without actually recreating the ref.
Starting a new `git push` invocation normally starts new discovery; it is **not**
automatic recovery of the preceding invocation's terminal decision. Recovery of
that exact decision requires retaining its attempt URL or reported key and
using the existing authenticated outcome/retry interfaces.

This listener remains an operator-selected loopback profile. This change does
not add TLS, organization IAM, unlimited serving, or a protocol-v2 push service.
It does not change the native transaction identity formula or any canonical
schema.

## Structural preparation and writer admission

The HTTP adapter completes the entire fixed-length or chunked message and
validates the native pack before waiting for the server's writer permit. The
same bounded parser is used by immediate handoffs and the consuming
`ReceiveRpc::into_quarantine` path. Its private `ReceiveQuarantine` owns only
the parsed request, structural receipt and checked entries; it grants no ref,
object-visibility or policy authority.

After the wait, the node materializes a fresh authenticated head and passes the
quarantine to the ordinary native validator. Cancellation during the wait
is checked again before the handoff. The gate checks the work clock under the
lock even when a slot is free, including after speculative placement. A stopped
request leaves the slot available, wakes another waiter and returns the
pre-admission `writer_capacity` refusal. Only granted permits contribute to
the wait histogram. Native object validation, staging, sealing
and publication still use the existing one-writer envelope. A malformed pack
cannot spend that capacity, and a successful or ambiguous authority result is
not rewritten because response delivery is cancelled. This preparation split
does not implement the remaining cross-session combiner.

The existing pack ceilings apply independently to each admitted connection.
When increasing `--max-in-flight`, budget for multiple decoded quarantines
waiting on the writer, using their expanded-byte limits rather than compressed
request sizes. No unbounded preparation workers are introduced.

Write admission defaults to `--combiner-window-mode static` (also configurable
via `FGIT_COMBINER_WINDOW_MODE=static|adaptive`). Static mode keeps fixed
single-commit bounds while still enforcing the hard concurrent-writer ceiling
(`FGIT_COMBINER_HARD_QUEUE_CEILING`, default `32`). Adaptive mode adds Mondrian
conformal + CUSUM/e-process stall tracking and sheds surplus concurrent writers
when another push is already in flight or waiting; a lone push behind nobody is
never refused for load. Any load or capacity refusal returns HTTP `429 Too Many
Requests` with `Retry-After` and a plain-text body stating that the server is
busy, that the push changed nothing, and when to retry.

## When another writer publishes first

Every check of a push holds at one repository head. If another transaction is
published before the push, by a second server on the same store or by an `fg`
command, the push is checked again at the newer head with the same bytes and the
same transaction identity (section 5.2 of the
[normative contracts](NORMATIVE_PROTOCOL_CONTRACTS.md)). The client sends
nothing twice. Losing that race is never a reason to refuse; a refusal names what
the newer head really forbids, for example a branch that has moved.

- A non-atomic push keeps the commands that are already decided. Only the others
  are checked again.
- From the second check on, the credential is asked again too. If the token, the
  key or its permission is gone or has changed, nothing more is decided and the
  client reads that the credential no longer has the permission it had when the
  push arrived. A push that no other writer overtakes keeps the grant that it was
  given when it arrived.
- If the other writer changed something that the check does not use, such as an
  issue or a token, the credential is asked again but the check of the pack is
  kept.
- There are at most 16 checks (`AdmissionLimits::max_cas_replans`), within the
  time limit of the push. If other writers win all of them, the client reads
  `this repository kept changing while the push was being checked; push again`.
  No decision is stored for the commands that are still open.

SSH pushes, `git://` pushes to an operator-named principal and the tag commands
follow the same rule. `git://` has no credential to ask again; tag commands check
the visibility of the tag again, but not the credential.

## Large-RPC probe bodies

Before a request exceeds `http.postBuffer`, Git's remote-curl sends a separate
RPC whose entire body is the flush packet `0000`. Both upload-pack and
receive-pack answer this probe with HTTP 200 and an empty result. The adapter
holds at most four candidate prefix bytes across decoded fragments. A mismatch
or any following byte returns that prefix and input to the ordinary parser;
the probe exception never admits an empty command list with additional data.

HTTP framing must complete first. Upload-pack also verifies the entire gzip
member, including its trailer, before releasing any reply. Cancellation,
truncated framing, corrupt compression and resource limits still refuse.
Receive probes create no quarantine handoff, terminal decision or session
binding; consuming a probe through a probe-unaware handoff still refuses.
Authentication, route and service permissions apply to every probe. A complete
probe counts as an HTTP request and uses the ordinary connection, body and
time limits. It leaves both the listener's shared mutation quota and the
node's push quota available for the subsequent push. For chunked or four-byte
bodies the decoder charges both quotas on the first non-probe payload before
Git parsing. The listener still charges known pushes before `100 Continue`.

The `frankengit-wh86.1` regressions extend the original `frankengit-wh86`
scope: split transport reads, both native hash domains, upload protocols
v0/v1/v2, invalid suffixes and gzip boundaries. The existing native receive
test retains generation/recovery checks and the successful following request
on the same attempt. The smart HTTP smoke sends real probe requests and checks
unchanged canonical state before the ordinary push, beside its large-push and
clone-back checks. Authored regressions do not establish a current passing lane;
revision-bound execution and original wh86 acceptance remain separate.

## Verification

Focused adapter, authorization and resource tests:

```sh
cargo test -p fgit-node --lib smart_http::server::stock_receive
```

The native integration campaign requires an already-built `fg` and drives its
actual HTTP listener, not a substitute server:

```sh
FG_BIN=/absolute/path/to/fg scripts/e2e/suites/node/stock_http_receive.sh
```

For each SHA-1/SHA-256 repository it covers ordinary create/delete/recreate
without an Idempotency-Key header, distinct discovery attempts, independent
authentication, conflicting-key refusal, delete-only publication, restart and
exact terminal replay, atomic multi-ref push, clone-back identity/fsck, and
read-only refusal. The key replay twin recreates the branch first: retrying an
old deletion must recover its earlier acknowledgement without deleting the
newly recreated branch. Every listener must drain. Failure artifacts are
retained, and the shared harness records the suite's terminal result.

Each listener invocation owns a distinct capture directory, so reopening a
writable node preserves the earlier listener's stdout, stderr and drain receipt.
The smart-HTTP driver accepts `--artifact-dir` for a new retained directory;
both native HTTP suites preserve their FGE work directories on success and
failure. When supplying a relocated Git client, its matching HTTP helpers must
be accessible at the client's reported `git --exec-path` inside the sandbox.

`scripts/e2e/suites/transport/smart_http_smoke.sh` pushes through a credential
helper (401 challenge, then retry), beside a wrong-password twin that publishes
nothing. `scripts/e2e/suites/git-lfs/basic_transfer.sh` takes the same path.

The separate `scripts/tests/smart_http_discovery_oracle.py` uses
`git-http-backend` only in a development test. It establishes the Git client's
redirect behavior, **not** FrankenGit server or canonical-admission behavior.
At introduction, its exact source blob `df44672653f36d30c468888082ad19094b708cc4`
passed with installed Git 2.47.3 both normally and under Python `-O`; each run
performed three successful pushes through three distinct attempt URLs. These
are unpinned client observations, not pinned conformance evidence.

The introducing session had no Rust toolchain. The Rust tests, native campaign,
rustfmt, Clippy and complete verification lanes were not run. The native
campaign must pass at an explicitly recorded source revision and binary digest
before this slice is credited as verified. No bead closure is claimed here.
