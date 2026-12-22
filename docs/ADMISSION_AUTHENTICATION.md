# Authentication facts in durable admission

The node retains the authentication method established by its existing ingress
verifiers and exposes that bounded fact to canonically activated ref policies.
It supports ordinary Git receive, native HTTP branch commands, buffered and
file-backed bundle import, workspace publication, rebases, and native merge
publication, including reviewed merges and fast-forward PR publication. HTTP
issue, pull request, protection, and conversation writes retain the same fact
in committed and refused admission evidence.

| Entry boundary | Recorded method | Policy strength |
| --- | --- | --- |
| Accepted HTTP token + valid short-lived Ed25519 `X-FrankenGit-Mfa-Proof` (`frankengit-http-credentials-v3`) | `HttpMultiFactor` | `multi_factor` |
| Accepted HTTP token — canonical `fg_pat_<64hex>` or reloadable/static file token, including Basic token-as-password (or v3 `mfa:` row without proof) | `HttpToken` | `single_factor` |
| Authorized SSH deploy-key command (canonical deploy-key stream or reloadable/static key table) | `SshDeployKey` | `single_factor` |
| Canonical sponsored agent credential, bounded metadata profile | `AgentCredential` with full witness | `single_factor` |
| Configured raw Git principal (`git-daemon`), local CLI `--trusted-local`, MCP launch principal, or public session constructor | `OperatorAssertion` | `none` |
| Historical principal snapshot 1.0 or compatibility projection without provenance | Unknown | Authentication policies refuse missing evidence. |

Only the node's credential boundary can attach HTTP/SSH provenance to a receive
session. Request bodies cannot select it. A principal identifier supplied to a
public embedding constructor remains an explicit operator assertion. The
existing read/write grants, repository selection, ref ceiling, quota and
canonical protection gates continue to apply independently.

## Install an authentication requirement

The existing `fg protection set`, HTTP, and MCP protection administration paths
compile or accept a bounded canonical policy frame. For example:

```text
policy credential_required {
  rule authenticated {
    when actor.authentication >= single_factor then allow
  }
  default deny "a verified credential is required"
}
```

This selects `reference_authentication_v1`. The profile accepts native ref
name/scope/create/delete/update facts, actor ID, and authentication comparisons.
It validates the complete program before evaluation. Principal kind,
memberships, snapshot selectors, evidence, aggregates, time, force intent and
ancestry remain unavailable, including behind negation or unreachable branches.
The restricted input has no fields for invented values of those facts. Ordinary
tokens and SSH keys cannot satisfy `multi_factor` or `hardware_backed`.
`HttpMultiFactor` (tag `5` in Principal Snapshot 1.1) satisfies `multi_factor`
only when a `frankengit-http-credentials-v3` row enrolls an Ed25519 verifying key
and the request presents a valid, non-expired `X-FrankenGit-Mfa-Proof` header
bound to the exact tenant, repository, incarnation, principal, token digest, and
bounded validity window (`<= 300s`). Without that header, the row authenticates
as `HttpToken` (`single_factor`); malformed, forged, expired, or hop-by-hop
`Connection`-nominated proofs fail closed with HTTP 401. Neither `HttpToken`
nor `HttpMultiFactor` satisfies `hardware_backed`.

Policies that also reference attempt-pinned `aggregate unix-seconds` select
`reference_time_window_v1` (required forge event kind `31`, policy-decision
schema `1.7`), pinning one host-clock Unix instant per admission attempt and
replaying historical decisions against that recorded `evaluated_at` instant.
Ambient clock selectors (`now.*`, `clock.*`) remain refused at compile time.

Policies that reference canonical team membership (`actor.teams contains <org>/<team>`)
select `reference_team_membership_v1` (required forge event kind `32`,
policy-decision schema `1.8`). Team membership is resolved directly from the
canonical `AggregateId::Organisation` and `AggregateId::Team` streams at the
exact admission basis, taking immediate effect on the next decision without any
cache reload. Historical membership snapshots and per-head RCR principal /
authentication evidence are inspectable via `fg at <root> <tenant> <repo> <pos> orgs|teams|evidence`.

## Canonical tokens, deploy keys, and authenticated reviews

Canonical principal credentials live in the same authority-head CAS stream as
all other repository truth (`frankengit-root-doctrine-x2mv.4.13`):

- **Personal access tokens (`fg token create|list|rotate|revoke`)**: secrets use
  the format `fg_pat_<64 lowercase hex>` generated from host OS entropy; only
  their SHA-256 digests commit to canonical `AggregateId::PrincipalToken`
  state. `fg serve-http --canonical-credentials` (or `--credentials-file`,
  which also verifies `fg_pat_` tokens live) checks the current authenticated
  head on every request with no cache, so rotation or revocation takes effect
  immediately on the next request.
- **SSH deploy keys (`fg deploy-key create|list|rotate|revoke`)**: Ed25519
  public keys commit to `AggregateId::DeployKey` state (rejecting malformed or
  small-order points). `fg serve-ssh --canonical-deploy-keys` evaluates every
  command against the current authenticated head via `CanonicalDeployKeyAuthorizer`
  and `fgit_identity::deploy_key::DeployKeyBinding`; a revoked canonical key
  never falls back to file-backed or static key tables. Both SSH CLI forms
  require an identity-authority bundle or an explicit `--unowned-repositories`
  assertion. When identity is configured, file-backed and inline credentials
  also pass live owner-lifecycle checks. Without `--canonical-deploy-keys`,
  these explicit sources retain their exact key, principal and scope limits;
  the identity configuration does not admit additional canonical keys. See
  [SSH repository ownership](GIT_SERVICE_LIFETIME.md#ssh-repository-ownership).
- **Organisations and teams (`fg org ...`, `fg team ...`)**: commit to
  `AggregateId::Organisation` and `AggregateId::Team` streams and produce
  canonical `<org-slug>/<team-slug>` labels for `actor.teams` policies.
- **Review authentication strength and `require_authenticated_reviewers`**:
  native review admissions stamp the actual verified `ReviewAuthentication`
  (`OperatorAssertion`, `HttpToken`, `SshDeployKey`, `AgentCredential`,
  `HttpMultiFactor`) onto the committed `NativeReviewEvent` while keeping
  transaction identity (`SealAttempt` / `TxId`) transport-independent for
  cross-transport idempotent retry recovery. Branches configured with
  `--require-authenticated-reviewers` (CLI), `require_authenticated_reviewers=true`
  (HTTP), or `"require_authenticated_reviewers": true` (MCP) refuse
  `OperatorAssertion`, `AgentCredential`, and legacy unrecorded reviews during
  merge quorum and path-review checks, admitting only non-operator
  authenticated votes (`HttpToken`, `SshDeployKey`, `HttpMultiFactor`).
  `fg pr review` accepts either `--trusted-local --principal <id>` (recorded as
  `OperatorAssertion`) or `--token <fg_pat_...>` (verified live with
  `reviews-write` scope and recorded as `HttpToken`).
- **Persisted-head readiness-audit generation**: every production `OneNode::open_existing`
  consumer across `fgit-node` and `fgit-cli` transitions the cell into service
  using `bring_into_service_at_current_head()` (the persisted authority head
  generation rather than hardcoded `HeadGeneration::FIRST`).

## Canonical accounts and immutable repository ownership (`frankengit-epic-zy8q.26`)

Accounts live in the same canonical authority-head CAS event stream established
above (`crates/fgit-forge/src/event/account.rs` and
`crates/fgit-forge/src/event/repository_ownership.rs`), never in a local
database row or credential file of record:

- **Account aggregate (`AggregateId::Account(AccountNumber)`, stream `account/<n>`, wire kind `41`)**:
  maps 1:1 to a canonical `PrincipalId`, records `AccountKind` (`human` or
  `organisation`), and holds one immutable primary identity key:
  1. `ExternalNumericId { provider, external_id, login }` — deduplicated strictly
     on `(provider, external_id)` so two accounts with the same `login` and
     different external numeric IDs are distinct accounts and renaming `login`
     attribution (`UpdateAttribution`) preserves identity;
  2. `VerifiedEmail { email }` (lowercase canonical email); or
  3. `OperatorHandle { handle }` (self-hosted ASCII slug).
- **Short-lived account sessions (`fg_ses_<64 lowercase hex>`)**: only SHA-256
  digests commit to `AggregateId::Account`. Every HTTP self-management request
  (`/api/v1/account`, `/api/v1/account/tokens`, `/api/v1/account/ssh-keys`,
  `/api/v1/account/sessions/end`, `/api/v1/account/sessions/end-all`) verifies
  the session live via `fgit_identity::session::Session::establish` and
  `Session::authorize` across the closed half-open window `[issued_at, expires_at)`
  (maximum lifetime 7 days, no cache). Expired-but-unended sessions do not
  count against the 128-session concurrent cap. `EndSession` and atomic
  `EndAllSessions` take effect on the very next request across every route of
  the account.
- **Account personal access tokens, SSH keys, and sponsored agent credentials**:
  - Account PATs reuse canonical `AggregateId::PrincipalToken` (`fg_pat_<64hex>`)
    bound to the account's `PrincipalId` (`fg account token create|list|revoke`
    and HTTP self-management). On both shared-authority and single-repository
    nodes, account-bound PATs and account SSH keys require canonical repository
    ownership (or explicit administrator status on the primary node for PATs)
    and fail closed on unowned repositories.
  - Account SSH public keys commit to `AggregateId::Account` (validated Ed25519;
    duplicate keys across accounts are refused with `duplicate_ssh_key`;
    a key removed by the repository's owning account immediately fails closed
    with `DeployKeyRefusal::Revoked` in `CanonicalDeployKeyAuthorizer` without
    file fallback, while an unrelated account removing a key never shadows the
    repository's own canonical deploy keys).
  - Account sponsored agent credentials reuse canonical
    `AggregateId::AgentCredential` (`fgagent_<64hex>`) with `sponsor = account.principal`,
    enforcing the 30-day maximum lifetime (`2_592_000` seconds).
  - Multi-repository deployments point each route at a shared canonical identity
    authority node (`--identity-storage-root`, `--identity-tenant`,
    `--identity-repository`) so one canonical revocation applies on the very
    next request across every repository route and transport.
  - Derived `frankengit-http-credentials-v4` (preserving every canonical token
    scope including `source-*` and `milestones-*`, plus per-token `never` or
    `expires:<unix_secs>` expiry enforced on read) and
    `frankengit-ssh-deploy-keys-v2` files can be deterministically regenerated
    atomically from canonical state (`fg account render-credentials`),
    reproducing exact grants with zero file-only credentials.
  - Non-claim: account, token, and deploy-key aggregate reads currently share
    the repository-wide `event_history::HistoryReadLimits::DEFAULT` (`65,536`
    events) replay envelope pending bounded-history checkpoint reads
    (`frankengit-root-doctrine-x2mv.4.7`).
- **Canonical repository ownership encoding choice and rationale
  (`AggregateId::RepositoryOwnership(RepositoryId)`, stream `repo-owner/<32hex>`, wire kind `42`)**:
  repository ownership is encoded as its own single-version immutable aggregate
  keyed by `RepositoryId` rather than a list field on `Account`. Keying the
  stream by `RepositoryId` makes the one-owner invariant structural at
  `AggregateVersion::FIRST`: any second owner assignment fails closed at
  `ExpectedVersion::NewStream` even under concurrent CAS, while single-repository
  authorization checks (`zy8q.28` private repos, shared-authority HTTP/SSH
  ownership checks) resolve the owner in one stream lookup without scanning
  every account. Listing an account's repositories reads the canonical
  `repo-owner/*` frontier directly (`zy8q.28`, `zy8q.38`, `zy8q.40`, `zy8q.41`
  all share this single source of truth). Ownership is recorded once on
  creation/import (`fg init --owner-account`, `fg import --owner-account`, or
  `fg account repo assign`) and never mutated while routing-authority decision
  `frankengit-b5ph` remains open. It is strictly an authorization attribute —
  never a placement record, never a local database row, and never the FG-104
  economic tenant/billing domain (`frankengit-fg104-billing-ledger-1v3q`).

Protection activation remains administrator-authorized, exact-version and
exact-epoch, with the existing authority-head CAS as its publication point.
An allow result never substitutes for a required review or CI check.

## Canonical evidence and retries

Principal snapshot 1.1 appends a nonzero authentication-method tag to the
unchanged identity/configuration payload. Principal snapshot 1.0 retains its
original frame and identity and never gains inferred authentication facts.
Explicit operator assertion is therefore distinguishable from unknown legacy
provenance, including for negated authentication predicates.

Required forge event kind 18 selects the new profile. Policy-decision schema
1.4 retains the exact activated snapshot, original structural facts, verdict,
trace, and method. Its method must match the named principal snapshot exactly:
HTTP and SSH methods are not interchangeable merely because they have equal
strength. Historical event kinds 16/17 and policy schemas 1.0–1.3 keep their
original semantics. Unknown versions, malformed frames, changed methods,
substituted snapshots, and changed traces refuse.

Authentication is evidence about an attempt; it is not a new transaction
identity. `TxId`, seals, client keys, complete-session descriptors, and
non-atomic child keys keep their existing derivation. A terminal outcome is
resolved before a retry attempts fresh policy evaluation. Changing the token,
transport, or current policy cannot replace that outcome or reinterpret the
original authentication receipt. A fresh request evaluates the current policy
and the provenance established for that request.

The session-bound sealed-merge preparation API derives the exact offered
evidence from the same verified session used for publication. The existing
context-only preparation API remains an explicit operator assertion. Offering
evidence prepared under a different authentication method cannot substitute a
different principal receipt into a new decision.

Metadata-only commands retain their existing authorization and validation
rules. Their evidence binds the authenticated principal to the exact metadata
request and effects; it does not fabricate a ref-policy evaluation for a
command that changes no references.

## Scope and verification

The legacy transport-method receipts contain no credential secret or individual
credential handle and do not establish issuer, expiry, sponsor chain, principal
kind, membership, capability root, MFA, or hardware binding.
[Sponsored agent credentials](SPONSORED_AGENT_CREDENTIALS.md) add exact schema 1.2
principal snapshots and schema 1.5 policy evidence for the bounded metadata
profile. They retain the agent and sponsor witness without changing the older
formats or permitting agent code, review, merge or administration effects.
Canonical principal tokens, SSH deploy keys, organisation/team policy
membership (`reference_team_membership_v1`, schema 1.8), review authentication
strength enforcement, and persisted-head readiness-audit generation are
implemented under `frankengit-root-doctrine-x2mv.4.13`. Multi-tenant external
IdP/OIDC/SAML federation and account-level billing/quota enforcement remain
separate downstream work (`frankengit-epic-zy8q.26`, `.62`, `.63`).

Focused tests cover restricted policy evaluation, canonical event/evidence
versions, provenance and trace substitution, refusal evidence, historical
readback, real HTTP branch/merge and metadata publication, native file-backed
bundle import, sealed workspace offers, raw Git versus the authorized SSH
command binding, restart, and exact-key recovery. The SSH command-binding test
does not replace the existing SSH cryptographic-handshake suite. Test execution
status is reported separately from this coverage inventory.
