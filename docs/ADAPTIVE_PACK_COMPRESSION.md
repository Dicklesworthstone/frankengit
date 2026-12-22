# Adaptive pack compression

FrankenGit can encode newly constructed Git packs with frequency-derived
Huffman trees. Select it explicitly for an export or a Git serving process:

```sh
frankengit export <storage-root> <tenant-id-hex> <repository-id-hex> <new-pack-path> \
  --expected-incarnation <id> --pack-compression adaptive

frankengit serve <storage-root> <tenant-id-hex> <repository-id-hex> <listen-address> \
  --expected-incarnation <id> --pack-compression adaptive
```

The same `--pack-compression default|adaptive` option is accepted by
`serve-http` and `serve-ssh`. Their existing authentication, transport,
lifetime, and resource options remain applicable. Omitting the option or
selecting `default` uses the established compression policy.

Library callers can opt in with
`NodeConfig::with_adaptive_pack_compression(true)`. Pack construction APIs can
select the profiles directly:

| Pack profile | Profile identifier | Delta behavior |
| --- | --- | --- |
| `PackWriteProfile::ADAPTIVE_V1` | `git-pack-adaptive-v1` | Bounded in-pack deltas |
| `PackWriteProfile::ADAPTIVE_V1_THIN` | `git-pack-adaptive-v1-thin` | Independently proven client-held bases permitted |
| `PackWriteProfile::ADAPTIVE_NO_DELTA_V1` | `git-pack-adaptive-no-delta-v1` | Full base entries only |

The serving path still chooses the delta policy from the negotiated Git
capabilities. Enabling adaptive coding does not enable OFS_DELTA or thin
packs for a client that did not negotiate them. Pack-cache identities include
the selected profile. Existing verified received-pack reuse may serve an
already encoded pack without recompressing it; this option selects the codec
for newly encoded data.

## Encoding policy

`DeflateProfile::ADAPTIVE` is the new frozen `adaptive-huffman-v1` codec
profile. It retains the existing bounded greedy LZ77 search: 32 KiB history,
32 KiB block boundaries, at most 64 match candidates, and no lazy matching.

Each block is tokenized once. Its literal/length and distance frequencies
produce deterministic length-limited Huffman trees. Package-merge bounds data
codes to 15 bits and code-length codes to 7 bits. The dynamic header uses the
RFC 1951 repeat codes to compress runs of code lengths.

The encoder compares the exact dynamic, fixed, and stored costs, including
headers, match extra bits, stored alignment, and final padding. Dynamic coding
wins only when it is strictly smaller than the existing fixed/stored choice.
Input chunk boundaries and output draining do not change the resulting bytes.

The adaptive pack profiles inherit the existing V6 bounded delta search and
32 MiB large-blob streaming threshold; the no-delta profile inherits the
corresponding bounded streaming policy. They do not raise the independently
configured object, expanded-pack, receive, cache, session, or work limits.
An over-budget encode returns the existing typed refusal.

## Compatibility and operating tradeoffs

These are new profile identifiers. All earlier codec and pack profiles keep
their existing output bytes, and the default remains unchanged. Adaptive
packs contain standard Git pack and zlib streams; object identity is still
verified from the reconstructed native object bytes in the repository's SHA-1
or SHA-256 domain.

Adaptive tree construction consumes additional bounded CPU work and memory.
It can reduce encoded size on skewed or match-heavy data, but the result
depends on the corpus. It makes no general throughput or repository-wide
size guarantee. A transport timeout or work limit can still refuse an
expensive pack. Operators should measure representative clone/fetch/export
workloads before selecting it broadly.

## Validation coverage

The codec tests include small-alphabet optimality checks, RFC depth and
repeat-code boundaries, exact bit accounting, resource and cancellation
refusals, fixed/stored fallback, and streaming invariance. Existing frozen
profile fingerprints remain covered. An optional, explicitly selected
external zlib oracle cross-decodes independent compressed streams in both
directions; see [the codec guide](../crates/fgit-deflate/README.md).

Pack tests reconstruct native object bodies and identities in both hash
domains and compare deterministic repeated writes. Existing streamed/planned
pack parity tests include adaptive full, thin, and no-delta profiles.
Node configuration and CLI tests cover selection, capability-preserving
profile mapping, independent limits, and invalid or repeated options.

These checks do not qualify the complete distributed deployment, prove a
performance target, or change a bead's independent verification status.
