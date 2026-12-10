# Security Policy

FrankenGit is in active pre-1.0 implementation targeting the ratified
single-node, single-tenant release profile (`frankengit-epic-zy8q.2`,
`frankengit-epic-zy8q.56`). For a concise summary of the single-node security
posture, memory-safety boundary, and artifact verification procedure, see
[`docs/SECURITY_OVERVIEW_SINGLE_NODE.md`](docs/SECURITY_OVERVIEW_SINGLE_NODE.md).

## Supported release series and fix window

- **Supported series:** Single-node, single-tenant `0.x` pre-1.0 releases
  produced by Doodlestein Self-Releaser (DSR, `frankengit-fg035-dsr-release-crz`)
  once the first single-node release cuts under `frankengit-epic-zy8q.19`.
- **Before the first tagged release:** Security fixes land directly on `main`
  (mirrored to `master`).
- **Fix window:** To be published with the first tagged single-node release by
  the repository owner; until that release ships, no fixed commercial SLA or
  backport window applies.

## Reporting a vulnerability

Use GitHub's private security-advisory flow for this repository. Do not open a
public issue containing exploit details, credentials, private repository data,
or a working proof of concept against a deployed system.

Include:

- affected document, commit SHA, crate/binary, protocol/format version, or
  registry row;
- threat actor and required access;
- exact invariant, capability, trust boundary, or authority primitive violated;
- reproduction steps, minimal model, packet/object corpus, or deterministic
  trace;
- impact and whether it crosses repositories, principals, or release hosts;
- suggested mitigation, if known;
- disclosure constraints.

## Disclosure timeline

Proposed coordinated disclosure timeline: **90 days** from initial private report
receipt (adjustable by mutual agreement for active exploitation or complex
protocol fixes), **pending owner confirmation** alongside the supported fix
window before the first tagged single-node release.

## Release signing-key fingerprints

Offline Ed25519 release-signing key provisioning is tracked as an owner custody
prerequisite before the first DSR release (`FG-035`,
`frankengit-fg035-dsr-release-crz`). **No production release signing key
fingerprint is published yet.** Once provisioned, the exact key ID and SHA-256
fingerprint will be pinned in this section; operators must refuse any release
binary or manifest signed by a key not pinned here.

## Highest-priority areas

- pure-Rust Git object, pack, pkt-line, archive, diff, and signature parsing;
- authority-head compare-and-exchange, ABA prevention, transaction seals,
  terminal outcomes, and decision-batch replay;
- ref plus forge-event atomicity and policy-snapshot TOCTOU;
- authentication, capability attenuation, revocation, and confused-deputy
  attacks;
- hidden/private refs, artifacts, indexes, and Context Packet disclosure;
- TreeFS path resolution, symlink/reparse/hardlink escape, and workspace secret
  isolation;
- Asupersync cancellation, obligation leaks, and orphaned external effects;
- serving-profile boundaries (`docs/SERVING_PROFILES.md`), cross-site request
  forgery, and Profile 3 direct-reach isolation controls;
- Markdown/SVG/rendered active content and source-span confusion;
- RaptorQ decode acceptance without original commitments or repair overwriting
  newer state;
- GC, legal hold, active seal, restore, and deletion-root omission;
- local DSR release resume, symlink/path collision, target substitution,
  signing, SBOM, and root-last manifest errors;
- dependency-policy, transitive unsafe, build-script, proc-macro, and
  supply-chain violations.

## Explicit non-claims (single-node profile)

The ratified single-node, single-tenant release profile explicitly excludes and
makes **no security or availability claim** for:

- distributed multi-node operation, replication, or partition/region-loss
  recovery (`frankengit-fg036b-distributed-faults-3ab`);
- networked ATP-Git transfer (`frankengit-root-doctrine-x2mv.4.88`);
- Git LFS (`frankengit-fg053-lfs-i3h`);
- multi-tenant / cross-tenant isolation (`frankengit-fg071-cross-tenant-oracle-nrpg`);
- native TLS termination inside `fg` (`frankengit-root-doctrine-x2mv.4.30`;
  see [`docs/SERVING_PROFILES.md`](docs/SERVING_PROFILES.md));
- untrusted hostile CI runners outside the local trusted-workflow boundary.

## Licence and canonical references

FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider; **not** OSI-approved open source — see
[`docs/LICENSING_DECISION.md`](docs/LICENSING_DECISION.md)).

Canonical semantics are defined in
[`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](docs/NORMATIVE_PROTOCOL_CONTRACTS.md),
and the full threat model is [`SECURITY_THREAT_MODEL.md`](SECURITY_THREAT_MODEL.md).
