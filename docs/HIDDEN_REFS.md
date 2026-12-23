# Canonical Hidden-Ref Visibility Policies (`fg hidden-refs`)

Status: Implemented for single-node canonical storage and live transport servers (`serve-http`, `serve-ssh`, `serve`).

## Overview

FrankenGit enforces repository-wide hidden-ref visibility policies stored in the canonical repository configuration (`RepositoryIncarnationConfiguration.policy_root`) and updated through ordinary `RepositoryAuthorityHead` conditional replacement.

Use `fg hidden-refs` to inspect, install, replace, or clear the hidden-ref policy:

```bash
# Inspect current rules, policy epoch, and acting principal:
frankengit hidden-refs show <storage-root> <tenant-id> <repository-id> --trusted-local \
  [--object-format sha1|sha256]

# Install or replace ordered hide/unhide rules:
frankengit hidden-refs set <storage-root> <tenant-id> <repository-id> --trusted-local \
  --principal <admin-or-operator-id> \
  --idempotency-key <durable-retry-key> \
  --expected-epoch <current-policy-epoch> \
  --rule refs/private \
  --rule '!refs/private/public' \
  [--object-format sha1|sha256]

# Clear all hidden-ref rules so every ref is visible again:
frankengit hidden-refs set <storage-root> <tenant-id> <repository-id> --trusted-local \
  --principal <admin-or-operator-id> \
  --idempotency-key <durable-retry-key> \
  --expected-epoch <current-policy-epoch> \
  --clear \
  [--object-format sha1|sha256]
```

## Rule Syntax (`RefVisibility::push_rule`)

Rules use upstream Git `transfer.hideRefs` semantics:

- A plain pattern (for example `refs/private` or `refs/ci`) **hides** matching refs.
- A `!`-prefixed pattern (for example `!refs/private/public`) **unhides** matching refs.
- Matching is byte-exact or slash-bounded: `refs/private` hides `refs/private` and `refs/private/tip`, never `refs/privatex`.
- Rules are evaluated in exact submission order; the **last matching rule wins**.
- Non-UTF-8 Git ref names may be configured with `--rule-hex <lowercase-hex>`.
- Passing `--clear` removes the policy (`policy_root = None`) and restores full ref visibility.

## Authority, Coexistence, and Live Reload

- **Sealed transitions & idempotency:** Every `fg hidden-refs set` seals its `expected_epoch`, acting principal, and exact rule list under `--idempotency-key`. Replaying the same key with identical arguments returns the original terminal decision; reusing the same key with different rules or `--expected-epoch` is refused. A wrong `--expected-epoch` is refused (`EvidenceStale`). Setting exactly the rules that are already in force under a new key is refused with the same code, because nothing would change: compare with `fg hidden-refs show` first.
- **Branch-protection coexistence:** Hidden-ref policies and branch protection (`fg protection set`) can be installed in either order. Installing hidden refs first preserves them when branch protection is later installed; installing hidden refs after branch protection requires `--principal` to be one of the current branch-protection administrators and preserves all branch-protection rules intact.
- **Principal attribution:** Every committed transition records a canonical `PrincipalSnapshotRecord`, so `fg hidden-refs show` reports `updated_by` across restarts.
- **Live reload without restart:** `fg serve-http`, `fg serve-ssh`, and `fg serve` (`git://`) invalidate cached visibility state whenever `RepositoryAuthorityHead.configuration_root` changes, so the updated policy takes effect on the next Git session with no server restart.
- **Fail-closed storage integrity:** Without a policy, every ref is visible. If a configured `policy_root` cannot be read or fails validation, snapshot materialization and `fg doctor` fail closed rather than serving unfiltered refs.

## What Hiding Covers

Across stock Git over HTTP, SSH, and `git://` (wire protocols v0, v1, and v2; both SHA-1 and SHA-256), as well as native forge surfaces:

1. **Ref advertisements (`ls-remote`, `clone`, `fetch`, `ls-refs`, `receive-pack`):** Hidden refs and their peeled (`^{}`) records are omitted from ref advertisements and symbolic-ref targets.
2. **Wants by object ID (`upload-pack` v0/v1/v2, `object-info`, negotiation):** Objects reachable solely from hidden refs are refused with the same unknown/unavailable errors as absent objects; `have`/`common` negotiation and `object-info` do not confirm hidden-only tips.
3. **Bundles and exports (`fg export`, `fg bundle`, ATP transfers):** Hidden refs and hidden-only object closures are excluded from visible exports and bundle generation.
4. **Push reports (`receive-pack`):** Pushing to a hidden ref is refused with `HiddenRefUnauthorized` before checking old-OID expectations, so the response does not reveal whether the hidden ref exists or disclose its current object ID. An atomic push that names a hidden ref is refused as a whole. Stock Git 2.56.1 still updates the other refs of such a push.
5. **Restricted sessions and forge reads:** Verified reads, PR/queue/notification/graph views, and restricted error messages omit hidden ref names and hidden-only object IDs unless the client supplied them itself.

## Explicit Non-Claims (What Hiding Does Not Cover)

- **Already-fetched objects:** Hiding a ref does **not** revoke objects that a client already fetched before the policy took effect, nor does it purge commits that remain reachable from another visible ref.
- **Reachable shared history:** If a commit is reachable from BOTH a hidden ref and a visible ref (for example `refs/heads/main`), that commit and its ancestors remain fetchable via the visible ref.
- **Local filesystem access:** Trusted-local operators with direct filesystem access to `<storage-root>` can read the authority store directly; hidden-ref policies enforce protocol and session disclosure boundaries, not host-disk encryption.
