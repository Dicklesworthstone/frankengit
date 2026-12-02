# Canonical default-branch management through MCP

MCP now exposes the same native symbolic HEAD workflow as `fg branch default`
and `fg branch set-default`. This completes the branch lifecycle: an operator
can explicitly move the default to an existing branch before deleting or
renaming the former default with the ordinary branch tools.

## Independent launch grants

| Operation | MCP tool | Required launch authority |
|---|---|---|
| Observe symbolic HEAD and its tip | `frankengit_default_branch` | `--allow-source` |
| Select the default branch | `frankengit_default_branch_set` | `--trusted-local --allow-default-branch-writes --principal <id> --expected-incarnation <id>` |
| Recover an original transaction | `frankengit_transaction_outcome` | `--allow-outcomes`, with the same launch-bound principal and incarnation |

The write grant does not imply source reads, ordinary source writes, protection
configuration, or recovery. Likewise, `--allow-source-writes` grants no
default-branch administration. A read-only launch needs no operator principal.

For an operator who needs observation, selection and recovery:

```sh
fg-mcp "$STORAGE" "$TENANT" "$REPOSITORY" --trusted-local \
  --allow-source --allow-default-branch-writes --allow-outcomes \
  --principal "$PRINCIPAL" --expected-incarnation "$INCARNATION" \
  --object-format sha1
```

Use `sha256` for a SHA-256 repository. The repository format and incarnation
remain fixed for the process. Tool arguments cannot replace the principal,
sponsor, repository, incarnation or object format.

A sponsored-agent launch may observe the default under `--allow-source` and
its current canonical `source-read` scope. Authentication, expiry, revocation,
original request lifetime and hidden-ref filtering still apply on every call.
The agent profile rejects `--allow-default-branch-writes`; its discovery and
dispatch exclude the setter even if operator flags are planted internally.
Native admission also refuses a canonically declared agent presented through
trusted-local operator attribution, including after credential revocation.

## Observe the exact default

After the standard MCP initialization handshake, call:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "frankengit_default_branch",
    "arguments": {}
  }
}
```

The structured result includes the repository binding, `source_head`,
`snapshot_token`, `default_reference_hex`, `default_reference`, `tip` and
`unborn`. It also reports `read_only:true`, `transaction_created:false` and
`published:false`.

| Native state | `default_reference_hex` | `tip` | `unborn` |
|---|---|---|---|
| No symbolic target | `null` | `null` | `false` |
| An unborn target | Exact target bytes as lowercase hex | `null` | `true` |
| An existing default branch | Exact target bytes as lowercase hex | Native commit OID | `false` |

`default_reference` is a convenience UTF-8 rendering. It is null for an absent
or non-UTF-8 target; the hex field distinguishes those cases and retains every
byte. No conventional branch name is inferred. Repository names remain
untrusted data.

The optional `expected_head` argument accepts an exact prior `snapshot_token`.
A changed current authority head returns `snapshot_moved`; it does not select a
historical version. The native reader checks canonical visibility of both
HEAD and its target before returning either the name or tip. A hidden default
returns `default_branch_unavailable` without revealing which name was hidden.

## Seal the intended change

The setter requires all of the following:

| Input | Meaning |
|---|---|
| Exactly one of `expected_default`, `expected_default_hex`, or `expect_no_default:true` | Exact old symbolic target, or an explicitly absent symbolic HEAD. |
| Exactly one of `reference` or `reference_hex` | Existing target branch to select. |
| `expected_tip` | Exact current commit OID at that target branch. |
| `idempotency_key` | Original durable client key for this complete command. |

Both old and new names must be full `refs/heads/...` names of at most 1024
bytes. The hex forms preserve raw bytes and accept only lowercase hex.
`expected_tip` is nonzero lowercase hex in the repository's native SHA-1 or
SHA-256 domain. The key is 1–256 printable ASCII bytes.

An unborn HEAD already has a symbolic target. Supply that target as the old
expectation; `expect_no_default:true` means actual absence and will refuse
against an unborn target. False, null, omitted expectations, multiple encodings,
force flags and caller-selected authority fields are rejected.

For example, after observing `refs/heads/main` as the current default and
obtaining the exact visible `refs/heads/topic` tip with
`frankengit_ref_list`, submit the following shape. Replace the illustrative
OID with that observed native tip:

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "frankengit_default_branch_set",
    "arguments": {
      "expected_default": "refs/heads/main",
      "reference": "refs/heads/topic",
      "expected_tip": "0123456789abcdef0123456789abcdef01234567",
      "idempotency_key": "default-transition-001"
    }
  }
}
```

The read's `expected_head` pins an authority snapshot. The setter's
`expected_default` pins the old symbolic target. These are different
preconditions: administration seals the exact target names and target tip
while native admission selects and authenticates each actual publication basis.

The adapter calls `OneNode::admit_default_branch_trusted_local_in` with the
original request context, operator session and key. Native admission verifies
the old target, the new branch's exact tip, visible reachability and actual
native Commit identity. It rechecks the current canonical administrator set
on each publication basis. Before a protection policy exists, the existing
trusted-local bootstrap rule applies; after installation, only its current
administrators may create a new default-branch decision. HTTP and narrowed
ref-write sessions are not substituted for this trusted-local boundary.

The command changes only canonical symbolic HEAD. It does not edit direct
refs, import objects, retarget PRs or modify protection. A same-target request
is a valid sealed no-op and still requires administrator authority. A stale
old target, wrong tip or missing target produces the native terminal refusal.

## Terminal receipts and original-key recovery

The `default_branch_publication` result contains the ordinary canonical
`tx_id`, `decision_sequence`, committed/refused outcome and record identity.
Its `expected_default_reference_hex`, `default_reference_hex` and
`expected_tip` describe the sealed command. It explicitly reports:

```json
{
  "historical_outcome": true,
  "current_default_asserted": false,
  "direct_refs_changed": false,
  "delivery_acknowledged": null
}
```

There is no post-publication read that can replace a known decision with a
current-state error. An exact retry returns the original terminal receipt even
after a later default change, deletion of the former target, administrator
rotation, reopen, or stopped new-publication intake. An original refused
decision remains refused after a later policy change. Read the default again
to observe its present state.

Keep the complete original command and original durable key. After a lost
response, timeout or disconnect, either query `frankengit_transaction_outcome`
with that key under the independent recovery grant, or retry the identical
setter command using a new JSON-RPC ID and the same key. Do not refresh the
expectations or substitute a fresh key to resolve an uncertain attempt.
Changing the command under an already used key is refused by the native seal.

A canonical refusal retains its terminal receipt and is marked as an MCP
tool error. Cancellation, budget exhaustion and infrastructure failures after
admission retain outcome uncertainty; they do not establish rollback. Broken
output stops processing before the following request.

## Implementation and verification

The adapter is in `crates/fgit-cli/src/mcp/backend/default_branch.rs`.
Registration includes launch parsing, discovery, mutation annotations, dispatch,
the sponsored read allowlist, the authoritative MCP registry and all three
generated registry/schema/parity artifacts.

Focused tests cover closed grammar, raw names, both native hash domains,
absent versus unborn rendering, snapshot mismatches, separate grants,
canonical nonadmin refusals, declared-agent exclusion, same-target decisions,
stopped-intake historical retries, policy rotation, canceled contexts and
lost-output recovery. The sponsored source matrix includes read-only scope,
metadata-only rejection, revocation, expiry and completed-request rejection.

Run the native checks with the pinned Rust toolchain:

```sh
cargo test --locked -p fgit-cli --lib mcp::backend::default_branch
cargo test --locked -p fgit-cli --lib mcp::backend::agent::tests
cargo test --locked -p fgit-cli --lib every_active_native_tool
cargo test --locked -p fgit-schema --test mcp_registry
```

The Rust tests were authored and source-reviewed but could not be executed in
the implementation environment because its Rust toolchain was unavailable.
Generated artifact rendering was checked independently: the emitter reproduced
all three existing artifacts byte-for-byte before adding the two new entries.

See [native source writes](MCP_SOURCE_WRITES.md) for subsequent ordinary branch
deletion or rename, and [MCP read-only server](MCP_READ_ONLY_SERVER.md) for the
source catalog and snapshot conventions.
