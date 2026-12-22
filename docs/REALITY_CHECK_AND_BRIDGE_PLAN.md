# FrankenGit reality check and bridge plan

## December 21, 2026 — assessment from `736b09a8c` to `354b2a989`

**Do not release yet. FrankenGit works as a forge on one machine for people who already know it. It has no release to download, nobody outside the project has tried it, and its largest costs come from storing every version of every file whole.** Since December 18 the project closed 73 beads, created 84 and landed 272 commits. The number of release owners still open is the same as on December 14: 9 of 45.

This section replaces the December 18 decision, counts and work order. Older sections stay below for comparison. **Consumers:** the release owner, the batch verifier and implementers choosing work. **Gates:** the `single-node` release. **Delete when:** a clean candidate passes the gate and the public forges run it.

### The five questions

1. **What works?** Over HTTP and SSH, stock Git can clone, fetch and push in both hash formats. Pull requests, issues, reviews, protected branches, HTTP webhooks, search, single-repository backup and restore, basic Git LFS and local repair exist and have real tests. A random sample of closed beads mostly holds up: 20 of 29 fully delivered, 9 partly, none empty.
2. **What does not work?** There is no release, no TLS and no isolation for untrusted CI. Merging a branch that renamed and edited a file reports a conflict that stock Git does not have. The shipped daily backup leaves out release assets, attachments and LFS files. Over HTTP, a merge commit, squash or rebase needs a second account even when no rule asks for a review. A push from a shallow clone, as CI jobs and agents often make, fails with HTTP 400. Two rarer fetches give a wrong result without an error (gap 28). A power cut can undo a push that was acknowledged, or leave a repository unreadable (gap 36). In a repository with a `.gitattributes` file, the default merge reports a conflict for every file that both sides changed (gap 12). An agent on the same machine can act as its own independent verifier.
3. **What blocks us?** The release gate contains cells that can never pass, nobody has run all required suites on one commit, and fixes are merged but not deployed. Until today the release also waited for work it does not promise.
4. **Would finishing every open bead close the gap?** No. Thirteen gaps had no bead when this check began, ten more turned up in the second pass, two in the last, five while the live server was being moved and the required suites were run, one in the final code scan, two from generated Git sessions and one from simulated power cuts. With those filed, the known single-node gaps have owners. Storage has an owner but no planned steps, and the full 1.0 depends on decisions listed under "Decisions".
5. **Which goals had no bead?** The checklist has 70 goals: 48 outcomes and 22 definition-of-done items. The beads that were open when this check began cover 38 of them fully and 30 partly. One, trustworthy evidence from other systems, had no owner, and one, package registries, is now outside 1.0. The uncovered parts are gaps 11 to 19, 22 and 27 to 36 in the bridge plan. Two goals work completely today, and 52 work in part.

### What FrankenGit already does that is worth showing

The first version of this assessment listed only faults. These five things ran live on December 22, on throwaway repositories, with the debug build described below. Until that day the README's opening mentioned none of them.

| Capability | What happened |
| --- | --- |
| **Read the past of the whole forge.** | `fg at … decision:3 issues` showed issue 1 open. `fg at … latest issues` showed it closed. The same works for branches, pull requests, reviews and teams. |
| **Ask what became of a write.** | `fg outcome` with the write's key returned its exact decision. For a key it had never seen, it answered `key_not_observed` and said that this does not prove the write failed. |
| **Retry without fear.** | Repeating a command returned the original decision and created nothing. The same key with other content was refused. |
| **Check the server instead of trusting it.** | `fg verify-read` accepted a file only with a proof up to a head the client already knew. A made-up head was refused. This needs a repository created with a Merkle layout. |
| **Start with one binary.** | No root and no database server. `fg setup init`, `fg setup claim` and `fg serve-http` took 0.3 s together. A first push and clone took 0.4 s more. |

This is the project's best argument, and nobody could find it. It is now the README's front page (`795903fbe`), with a five-minute trial that a required suite runs exactly as printed (`4ede208aa`). Both await independent verification.

### Four causes behind the gaps

Fixing 36 gaps one by one would repeat the same repair several times. Most come from four causes.

**A. The caller supplies a fact that the repository should supply** (gaps 6, 9, 15, 17). The agent's verifier brings its own key. The evidence exporter picks its own rank. The merge request names its own reviewers. The receipt states an isolation that nobody measured. *The right design is already in the code.* A required check (`RequiredWorkflowCheck`, `crates/fgit-forge/src/event/protection.rs:91`) names an administrator-chosen publisher, must match the exact commit, and only the newest result counts. Apply those three rules to verifiers, outside evidence and reviews, and do not invent four more designs.

  | Fact | Who supplies it today | Who should |
  | --- | --- | --- |
  | Which key may verify an agent's change | The verifier, inside its own envelope | Canonical policy (`iwv2p`) |
  | That the agent's checks passed | A receipt the caller wrote | The repository's own check record (`iwv2p`, `ckw6`) |
  | Who must review a merge | The merge request names at least one person; branch protection is checked too | Branch protection alone (`wupkt`) |
  | Which commit outside evidence is about | Free text that nothing reads | A typed field compared with the candidate (`8d3np`) |
  | How strong outside evidence is | Its exporter | A limit per signer in policy (`8d3np`) |
  | What contained a CI job | Fixed words in the receipt's decoder | What the substrate observed (`doa10`) |
  | Which objects are under a hold | A flag on one GC command† | Canonical hold records (`wdf0n`) |

  The test is the same each time: change only the caller's input, and the decision must not become more permissive.

**B. Work counts as done before a user can reach it** (gaps 1, 5, 13, 14, 18, 19, 21). Library tests pass, a bead closes, and the server, the lane or the README never uses the result. The closing rule in `AGENTS.md` §16.2 stops new cases. `fg doctor --engines` and the quickstart suite find the old ones.

**C. Versions of one file are stored as if they were unrelated** (gap 7 and part of 2). This is not special to one repository. In all ten measured below, 90% to 99% of the bytes repeat earlier versions of the same path.

**D. Every writer publishes alone** (gap 8). One publication can already carry many decisions if they come from one push (`crates/fgit-admission/src/microbatch.rs`). The repair is to let waiting pushes share that path.

### What was checked

The checkout is shared and held other agents' uncommitted edits. No result here qualifies a release.

| Check | Result |
| --- | --- |
| Licence gate, toolchain links, `claims-status` | Pass at `736b09a8c` |
| `fgit-registry-check docs` | Pass at `2685b0f9b` |
| `fgit-registry-check constitution` | Pass at `736b09a8c`. It fails if `CARGO_TARGET_DIR` points at a directory shared with other projects, because their `blake3` builds contain assembly. |
| `cargo fmt --all -- --check` | Failed on 35 files at `736b09a8c`; reported fixed in `34c37c068`, not rechecked |
| Web tests, run as `site.sh` runs them | Pass at `736b09a8c`: 151 viewer tests and 86 account tests |
| Live `fg` suites | First clone 19 of 19, HTTP smoke 4 of 4, push verdicts 23 of 23, one-node bring-up. The first binary was a December 21 debug build of unknown revision, SHA-256 `5993dcbe…`. The faults found with it were repeated on December 22 with a debug build of `0aa6090db`, SHA-256 `869c78a8…`. |
| New live tests | Idle connections lock HTTP. A rename plus an edit gives a false conflict in all four merge profiles. A criss-cross history is refused by three of the four. JSON request bodies get 415. `fg verify-read` gets 409 on a default repository. `fg token create` without `--label` fails with `CanonicalFramingInvalid`. |
| Random sample of closed beads | 29 of 630 closed features, bugs and tasks, seed 20261221. 20 hold, 9 partly delivered, 0 hollow, 0 regressed. The 95% range for "partly" is about 17% to 49%. |
| First start as an ordinary user | Works with three `fg` commands, a push and a clone, 0.7 s in all. Not documented for a laptop. |
| `--help` on about 73 commands | 62 good, 7 print help but exit non-zero, 4 print the general text. `fg --help` itself prints one line of 2,074 characters, names 15 commands and exits 2. |
| Verified reads | A correct head passes. An old head, a made-up head and an unsupported layout all give the same "HTTP 409" message. |
| Storage of the live forge that hosts this repository | 16.9 GB in 88,921 files. One file, the issue tracker export, accounts for 15.72 GB as 1,365 whole copies. |
| README claims | About 70 checked: 46 true, 4 outdated, 10 overstated, 4 understated, 1 wrong, 5 sections marked as future |
| Every HTTP route | 48 route prefixes called on a throwaway server with the release build of `0aa6090db`. None is a stub: 16 answered 200, 18 asked for a specific missing field, 14 refused for login or scope reasons. |
| Agent access and its withdrawal | `agent/agent_principals.sh` 9 of 9 with the same build. A withdrawn credential got 401 over HTTP and a refusal over MCP. |
| Code scan at `354b2a989` | 50 crates. No `todo!` and no placeholder on a production path was found. Four crates are in no shipped forge program: two are measuring tools, two have no user (`leoo5`). Of 692 discarded results, 32 matter (gap 35). The rest were sorted by kind, and only the kinds that change stored state were read. |
| Public site before the switch | Home page and Git up and current. Generated pages stuck at December 14 (frankengit) and December 9 (asupersync). |

Six read-only reviews covered separate areas. I repeated the findings that led to new beads, either live or in the code. Findings marked † come from a review and were not repeated.

### Vision checklist and gap analysis

Severity follows the skill's rule. Critical blocks the core promise, Major breaks an important promise, Minor can wait. "Covered" asks whether the open beads would deliver the goal if all were finished.

| # | Outcome | Status | Severity | Covered | Evidence |
| ---: | --- | --- | --- | --- | --- |
| 1 | Import, retry and export | PARTIAL | Major | Partly | Works for 717 refs†. An interrupted mixed import is open (`p1rs`). |
| 2 | Clone, fetch and push | PARTIAL | Major | Yes | Works, except a push from a shallow clone (`7e4pl`) and two rarer fetches (`kv3ag`, `nmozk`). Large clones were 22x to 26x stock Git when last measured (`jf3rs`, `zy8q.51`). |
| 3 | Serve a team over SSH and HTTP | PARTIAL | Critical | Partly | Four idle connections stop HTTP; a fix landed in `cc9ea032e` and is not verified (`sd5kt`). No TLS (`x2mv.4.30`). |
| 4 | Attribute writes and revoke access | PARTIAL | Major | Yes | Command-line and MCP writers name themselves (`zy8q.15`). |
| 5 | Enforce review and checks | PARTIAL | Major | Yes | Real suites replaced hollow ones; awaiting verification (`esdx`). |
| 6 | Review, rebase and merge | PARTIAL | Major | Partly | Of 122 real merges that stock Git makes cleanly, `fg` makes 95 (`euhq1`, `jom8r`). Criss-cross refused, a merge commit over HTTP needs a second account. |
| 7 | Keep issue and inbox history | PARTIAL | Major | Partly | Issues plus pull requests stop at 16,384 (`x2mv.4.7`). |
| 8 | Events and webhooks | PARTIAL | Major | Partly | HTTP works, HTTPS refuses. Compacting the outbox drops undelivered webhooks (`n0x85`). `fg046b` is a release owner. |
| 9 | Browser and terminal UI | PARTIAL | Minor | Yes | Browser UI is real. No terminal UI (`fg094`). |
| 10 | Search current, authorised state | PARTIAL | Major | Yes | A 6,650-file cold index took 62.3 s. One of the two public servers still runs the build that spins (`br5r`). |
| 11 | Untrusted CI | STUB | Critical | Partly | No isolation (`25cs`). Receipts claimed some; a fix landed in `864a130ae` and is not verified (`doa10`). |
| 12 | Sponsored agent change | PARTIAL | Critical | Partly | Works locally. The verifier can be the author (`iwv2p`). |
| 13 | Recover after losing a host | PARTIAL | Critical | Partly | One repository restores. The installation backup is incomplete. |
| 14 | Object storage off the node | STUB | Major | Yes | No crate depends on `fgit-object-store`† (`x2mv.4.61`). |
| 15 | Migrate an organisation | PARTIAL | Major | Partly | No archive import yet (`zy8q.29` onward). Members and teams have no owner. |
| 16 | One terminal decision | PARTIAL | Critical | Partly | Holds under `kill -9`. A power cut can undo an acknowledged decision (`9kt0k`, `owayu`). Automatic checkpoints run in one server mode. |
| 17 | Sustained writes | WRONG_APPROACH | Critical | Partly | One writer, no batching across sessions (`x2mv.4.9`). On slow storage every second push of a single client is refused (`ui81z`). |
| 18 | ATP transfer | PARTIAL | Minor | Yes | Encrypted by default. Collision screening landed in `263c8377e`, not verified (`k9a94`). |
| 19 | Shared workspaces | PARTIAL | Minor | Yes | Works on Linux. No sharing on macOS†. |
| 20 | Explain graph decisions | PARTIAL | Minor | Yes | The agent graph view was repaired. |
| 21 | Garbage collection | PARTIAL | Major | Partly | Runs only from the command line and never removes deleted history†. |
| 22 | Repair | PARTIAL | Major | Yes | The default skipped larger objects, exited 0 and kept one local copy†. A new default landed in `0f24e2a60`; its tests have not run (`fkbd4`). |
| 23 | Verified reads | PARTIAL | Major | Partly | Off on default repositories, with no explanation. |
| 24 | History and bisection | PARTIAL | Minor | Yes | `fg038` in progress. |
| 25 | Adapt from measurements | PARTIAL | Minor | Partly | Most controllers report and do not decide (`leoo5`). |
| 26 | External evidence | PARTIAL | Major | **No** | Works from the command line. Old evidence satisfies a new commit, for merges and direct pushes. |
| 27 | Reuse build results | PARTIAL | Minor | Yes | Reuse is still refused (`x2mv.4.69`). |
| 28 | Proofs tied to production | PARTIAL | Major | Partly | Two "closed" history classes never run the production code. |
| 29 | Diagnose a degraded system | PARTIAL | Major | Yes | The degradation decision shapes HTTP error replies and has no other effect (`leoo5`). |
| 30 | Upgrade and recover | PARTIAL | Critical | Partly | Upgrade lane passed 28 of 28†, before a later storage change. Used live once, on December 22. Going back needs a copy of the store after one push of 64 objects or more (`015yy`). |
| 31 | Ship with DSR | STUB | Critical | Partly | No publish path and no DSR entry (`fg035`). |
| 32 | Performance and cost | WRONG_APPROACH | Critical | Partly | Every version of a file is stored whole. All ten registry targets are `specified`. |
| 33 | Several regions | STUB | Minor | Partly | The clustered backend is only built in a test†. |
| 34 | Enterprise controls | PARTIAL | Minor | Yes | Organisations, teams and tokens work. No SSO or SCIM. |
| 35 | Packages and containers | NOT_STARTED | Minor | Out of 1.0 | Generic artifacts only (ruling on `fjsz`). |
| 36 | Collaborate across peers | PARTIAL | Minor | Yes | Bundles work. The federation module has no caller†. |
| 37 | Queue and stack changes | PARTIAL | Major | Yes | Autonomous merge trusts its caller (`ckw6`). |
| 38 | Host this project | PARTIAL | Critical | Yes | This repository's forge runs `0aa6090db` since December 22, and its pages are current again. The asupersync forge (`br5r`) and the site's Worker (`07dbk`) are still from December 9. |
| 39 | An unaffiliated operator succeeds | UNPROVEN | Major | Yes | Never tried (`x2mv.4.65`). A quickstart exists since December 22 (`2mbus`, `0javs`). |
| 40 | Construction and licensing rules | PARTIAL | Major | Partly | Checks pass. The strict native-link check runs in no lane. |
| 41 | APIs and MCP | PARTIAL | Major | Partly | 79 MCP tools over stdio†. HTTP takes only form bodies. No OpenAPI. |
| 42 | Git LFS | WORKING | Minor | Yes | Basic transfer over HTTP†. No locks. Outside the first release. |
| 43 | Private hosted projects | UNPROVEN | Major | Yes | Sign-in merged; accounts must exist first (`zy8q.27`). |
| 44 | Install and recover | PARTIAL | Critical | Yes | Nothing to install yet. |
| 45 | Wake an idle repository | UNPROVEN | Minor | Yes | Not measured at scale (`rqe2`). |
| 46 | Organisation impact | PARTIAL | Minor | Yes | Awaiting verification (`9zbb`). |
| 47 | Measure user outcomes | UNPROVEN | Minor | Yes | Nothing measured (`t6yp`). |
| 48 | Maintenance does not starve service | PARTIAL | Major | Yes | `6cyf` awaits verification. The public server still shows the old fault. |

| DoD | Requirement (plan §49) | Status | Severity | Covered | Evidence |
| ---: | --- | --- | --- | --- | --- |
| 1 | Pure Rust, no unsafe, one runtime | PARTIAL | Major | Partly | Holds, with one recorded exception. The strict link check is off. |
| 2 | Tier-A Git matrix | PARTIAL | Critical | Yes | `fg019c`, `fg090`, `erh3` |
| 3 | Transaction invariants under faults | PARTIAL | Major | Yes | `x2mv.4.81`, plus gap 18 |
| 4 | Durability and clean restore | PARTIAL | Critical | Partly | The new head is never synced (`9kt0k`, `iq68j`); no restore on a second host (`zy8q.12`); incomplete backup |
| 5 | Batching meets throughput goals | WRONG_APPROACH | Critical | Partly | `x2mv.4.9`, `x3lm` |
| 6 | TreeFS end to end | PARTIAL | Minor | Partly | Two crash drills written today; no mount (`mwck`) |
| 7 | ATP optional and identical | PARTIAL | Minor | Yes | `k9a94` landed, not verified |
| 8 | GC, holds and deletion proven | PARTIAL | Major | Partly | Holds last for one call†. Deleted history stays. |
| 9 | One RaptorQ class through loss drills | PARTIAL | Major | Yes | The striped profile works; it became the default in `0f24e2a60`, not verified (`fkbd4`) |
| 10 | Declared product scope | PARTIAL | Major | Partly | Scope now settled: merge queue in, package registries out |
| 11 | Agent flow end to end | PARTIAL | Critical | Yes | `iwv2p`, `p7sa`, `x2mv.4.24` |
| 12 | Search generations safe | PARTIAL | Major | Yes | `fg032`; the head-floor guard is called only by tests |
| 13 | Independent security assessment | NOT_STARTED | Major | Yes | `x2mv.4.66` |
| 14 | Upgrade and rollback proven | PARTIAL | Critical | Partly | `zy8q.14`, `br5r`, `015yy` |
| 15 | DSR builds, signs and publishes | STUB | Critical | Partly | `fg035` |
| 16 | Doctor and evidence help in incidents | PARTIAL | Major | Yes | `fg051b`, `rsrlf` |
| 17 | Performance and unit cost | WRONG_APPROACH | Critical | Yes | `zy8q.13`, `x2mv.4.82` |
| 18 | Licence stated consistently | WORKING | Minor | Yes | Licence gate passes |
| 19 | Hosts and releases itself | PARTIAL | Critical | Partly | Hosts itself on a current build again. Releases nothing yet. `x2mv.4.25`, `br5r` |
| 20 | An outside organisation succeeds | NOT_STARTED | Major | Yes | `x2mv.4.65` |
| 21 | No expired critical claims | PARTIAL | Major | Yes | `x2mv.4.82` |
| 22 | No contradiction left as a detail | PARTIAL | Major | Partly | Two contradictions settled today |

**Closed, but not in effect.** I also checked 21 recent features for a production caller and a default state. These are the ones where the closed bead and a default server disagree. They were chosen, not sampled.

| Closed work | What a user gets today | Follow-up |
| --- | --- | --- |
| Reachability bitmaps (`yjtl`, `1okr`, `zewke`) | Nothing. No code builds or reads a bitmap while serving. | `czma3` |
| Smaller packs (`6tv6`) | Nothing by default. The better delta search needs a second flag that the bead does not name. | `jf3rs` |
| Clustered authority (`rs36`) | A separate daemon. No `fg serve` command can use it. | `leoo5`, `fg036` |
| Break-glass, the emergency override (`fg043b`) | Nothing. Only its own tests call it, and a required suite with that name tests the library. An operator uses a trusted local protection change instead. | `leoo5` |
| Certified policy evaluation (`po3tr`) | A report. Push and merge checks do not use it. | `leoo5` |
| Degradation policy (`blik`) | It shapes HTTP error replies. On six serving paths the result is discarded, and the refusals come from other checks. | `leoo5` |
| Adaptive batch window (`x3lm`, landed but still open) | It calculates a batch size that only tests read. Its one effect on a server is to refuse pushes. | `ui81z` |
| Forge projection refresh (`fqxs`) | Only tests call it. The separate read model for issues and pull requests is used. | `leoo5` |
| Repair overhead (`738g`) | 1.413x only with a flag and eight separate devices. At the measured commit, plain `fg repair protect` cost 2.186x, skipped objects over 4.125 MiB with a warning and exited 0. `0f24e2a60` changes the default; not measured yet. | `fkbd4` |
| Automatic checkpoints (`sv9k`) | On for `serve-http` and `serve-ssh`, only with a stop file | `31f2g` |
| Agent verification (`ig0k`) | The hardcoded approval is gone, but any key can still be the verifier. | `iwv2p` |
| Search spin loop, page deployment (`btmb`, `85na`, `znx5`) | Merged, and live on one of the two public servers since December 22. The page job cannot run from a deployment slot. | `br5r`, `vdsvz` |

### Decisions

The owner approved six recommendations on December 21 and delegated the rest. Each ruling is a comment on its bead, and the owner may reverse any of them.

| Question | Ruling |
| --- | --- |
| Update the public servers? | Yes, with a rehearsed rollback (`br5r`) |
| Interruption points with no implementation in required suites? | Five cells become published non-claims. Three others proved reachable and become real drills (`olg41`). |
| May work outside the first release block its owners? | No. Three edges changed (`pss8`). |
| ADR-0010 | Amended; the recorded negative result is accepted (`x2mv.4.84`). |
| First release target | Linux x86-64 only. The owner holds the signing key (`fg035`). |
| Closing rule and focus | In `AGENTS.md` §16.2 |
| The nightly advance blocks the release? | No. Two more edges changed (`pgej`). |
| `fg051b` waits for a superseded CLI design and the REST programme? | No. It tests the CLI that ships. That was the longest chain in front of the release. |
| 1.0 scope | Merge queue in, package registries later (`fjsz`) |

The last three of these rulings cut the open beads in front of the release exit test (`zy8q.19`) from 29 to 24, and its longest chain from five to three. No acceptance line was dropped. Defects found later raised the count again; see the bridge plan.

### Bridge plan

Every gap has the same six parts. "Closed by existing beads" describes the tracker before this pass.

**The numbers that must move.** Each gap has one, so progress does not depend on how many beads close.

| Gap | Number | Today | Target | Change the plan if |
| ---: | --- | --- | --- | --- |
| 1 | Required suites passing at one commit | 31 of the 31 that need no build. Of the other 51, two ran and failed without a product fault | 83 of 83 | More than 20 fail for product reasons |
| 2 | Release owners open | 9, unchanged since December 14 | 0 | Unchanged for one more week |
| 3 | Idle connections that stop HTTP | 4 | More than 64 | |
| 4 | Commands from a clean commit to a signed file | Not possible | 1, plus the owner's signature | |
| 5 | Age of the public pages | Minutes for this repository, 13 days for asupersync | Under 1 hour | CPU stays above 20% after the switch |
| 6, 17 | Ways to approve your own work | 3 known | 0 | |
| 7 | Stored bytes over packed bytes, this project and asupersync | 109x and 500x (December 9) | 2x | Path-based deltas stay above 2x in the prototype |
| 8 | Pushes per publication when 16 wait | 1 | More than 8 | Shared publication raises p99 for a single writer |
| 11 | Kinds of data missing from the daily backup | 3 | 0 | |
| 12 | Real merges with stock Git's result, of those it makes cleanly | 95 of 122 (42 of 44 on Flask and Requests, 53 of 78 on projects with large files). No wrong clean tree. | 98%, and never a wrong clean tree | A wrong clean tree appears |
| 13 | Commands a newcomer must find for themselves | 3 before December 22, 0 with the new README | 0 | |
| 14 | First-use commands without usable help | 5, `fg --help` included | 0 | |
| 16 | Default repositories that can prove a read | None | All new ones | The Merkle layout fails the cost rule |
| 21 | Finished parts without effect | At least 12, and two crates | 0 | |
| 36 | Disk states after a simulated power cut that lose an acknowledged push or do not open | Every state without the unsynced log; 18 of 20 with a half-finished checkpoint | 0 | The fix costs a single push more than 10% |

**The shortest road to a release.** The exit test `zy8q.19` has 34 open beads in front of it. Some were added so that a release can be installed and started from its README, and six are defects found on December 22 (`015yy`, `ui81z`, `0tih0`, `iq68j`, `9kt0k`, `owayu`). They split into seven lanes that can run at the same time.

| Lane | Work, in order | Who |
| --- | --- | --- |
| Verify what exists | `x2mv.1.1`, `x2mv.1.2`, `fg051b`, `fg088`, `fg083b`, `ivb5`, `x2mv.4.84` | A verifier. No code is expected. |
| Know the distance | `0tih0` (the harness), `olg41`, then `e7vsp`, then a bead for each failure | One implementer, on a reserved build machine |
| Keep what was acknowledged | `iq68j` (a newer `fsqlite`), then `owayu`, then `9kt0k`; prove them with `i3dqf` | One implementer who knows the authority store |
| Safe to expose | `sd5kt` (landed, needs a verifier); `ui81z`; `015yy`; `fg019c`; `fg046b`; `utb5q` (backup) | One implementer each |
| Build and sign | `x2mv.4.81`, `0zjt`, `4x9ar`, `p8ei0` (landed, needs a verifier), then `fg035` | One implementer; the owner signs |
| Let a stranger start | `2mbus` (first screen of the README) and `0javs` (the quickstart as a test): both done, waiting for a verifier | A verifier |
| Green fast lane | `x2mv.4.12`, `x2mv.4.82`, `x2mv.4.26`, then `zy8q.8` | The batch orchestrator |

The first lane is the cheapest: seven beads need reading and running, not writing. The last complete run of all package tests was on December 12, with 46 of 49 packages green.

**Capacity.** Between December 7 and 22 the project created 320 beads and closed 194, so open work grew by 126. This assessment added 63 of them, and the last eight make that worse: seven are defects or their proof, one is deferred. The plan ends only if fewer beads are filed than verified, which is why new capabilities are deferred.

**Order.** (a) What stops a release: 1 to 5, 34, 36. (b) What an outsider can exploit or a user can lose: 6, 9, 11, 17, 20, 29, 30, 31, 35. (c) What a newcomer meets first: 12 to 16, 28, 33. (d) Proof: 18, 19, 25, 27. (e) Defaults that do nothing: 21. (f) Limits of scale: 7, 8. (g) After the first release: 10, 22, 23, 24, 26.

#### Critical

**Gap 1. The release gate cannot pass and nobody knows the distance** (outcomes 31, 44; DoD 15)
- *Now:* `scripts/e2e/lib.sh` counts any `unsupported` cell as failure, and three required suites always report one. No record exists of all required suites on one commit (82 when this check began, 83 now).
- *Target:* every required suite can pass on a correct build, and one run lists what fails.
- *Steps:* move five cells to optional suites and publish them as non-claims; turn three into real crash drills; run every suite once and give each failure a cause and a bead.
- *First run, December 22, all at `0aa6090db`:* the 31 suites that need no build all pass. Three failed at first: one because the export had no Git metadata, one because `/dev/shm` was full, and one because a debug build reached the 15 s database limit that the release build stays far below. All three passed when rerun unchanged with that corrected. Of the other 51, which compile tests, only two ran before the shared disk fell under the 25 GB that I leave free. Both failed without a product fault: in one a build never started, in the other all 21 tests passed and the harness did not see it (gap 34). This run needs a reserved build machine and that fix.
- *Proof:* `test_verify_release_single_node.py` fails when a required suite has an unconditional non-pass cell. One receipt set carries one source SHA and one binary digest.
- *Needs:* gap 34, a reserved build machine and about 20 GB of free disk. *Size:* M. *Closed by existing beads:* yes (`olg41`, `e7vsp`, `osol`).

**Gap 2. Nine release owners are open** (outcomes 2, 5, 8, 29, 37, 40; DoD 2, 16, 21)

| Owner | What is left | Who acts next |
| --- | --- | --- |
| `fg019c` | Finish the hidden-object push case; run at one commit | Implementer, then verifier |
| `fg046b` | Commit the corrected corpus; run at one commit | Implementer, then verifier |
| `fg083b` | Rerun admission tests after `dffe97975` | Verifier |
| `fg051b` | Verification at one commit; no longer waits for `fg051a` | Verifier |
| `fg088` | Verification; its out-of-profile edges are gone | Verifier |
| `fg090` | Finish `erh3`; smart-HTTP owner beads `x2mv.1.1` and `x2mv.1.2` look shipped and need verification | Implementer, then verifier |
| `x2mv.4.82` | Fewer stale claims, fresh receipts | Orchestrator |
| `x2mv.4.84` | Verification of the ruling | Verifier |
| `fg035` | Gap 4 | Implementer |

- *Needs:* verifier time more than code. *Size:* L. *Closed by existing beads:* yes.

**Gap 3. Four idle connections stop the HTTP server** (outcome 3)
- *Now:* `--max-in-flight` defaults to 4 and `read_head` has no deadline (`crates/fgit-node/src/smart_http/server.rs`). Four sockets that send nothing hold every slot for up to 300 s.
- *Target:* with 64 idle connections, a valid clone starts in under 2 s.
- *Steps:* a head deadline; a separate pool for connections without a request that drops its oldest member when full; transient accept errors do not end the listener.
- *Proof:* the lockout test fails on the parent commit and passes on the fix, for HTTP and SSH, also behind a trusted proxy.
- *State:* a fix landed in `cc9ea032e`. It is not in the build that the public forge runs, and nobody has verified it.
- *Needs:* a verifier. *Size:* M. *Closed by existing beads:* yes (`sd5kt`).

**Gap 4. No release can be built, signed or published** (outcome 31; DoD 15)
- *Now:* `verify.sh release` and `publish()` always refuse. DSR has no entry for the project.
- *Target:* one command builds a Linux x86-64 `fg` from a clean commit with manifest, SBOM, provenance and signature, and publishes it only when the gate is green.
- *Steps:* the target build; the manifest and SBOM; a signing step that reads the owner's key from outside the repository; a DSR entry; an installer that verifies the signature.
- *Proof:* a clean machine installs the published file, verifies it and passes the first-clone suite. A changed byte, a wrong key and a red gate are each refused.
- *Needs:* gaps 1 to 3. *Size:* L. *Closed by existing beads:* yes, once `fg035` gets child beads.

**Gap 5. The public servers run old code** (outcomes 10, 30, 38, 48; DoD 14, 19)
- *Before:* binaries from December 8 and 9. One averaged 91% of a CPU, and generated pages were one to two weeks old.
- *Now:* the forge of this repository runs a release build of `0aa6090db` since December 22, 04:58 UTC. The switch interrupted it for about 40 s, after a first attempt that stopped by itself and restarted the old server. Its generated pages show the commits of the same day again, from the generator that matches the site's older Worker (gap 33). The asupersync forge has not moved: its store is 81 GB and this machine has no room for a copy.
- *What the rehearsal taught:* a request during the first warm-up can get HTTP 503. A forge from before repository ownership needs an owner record, and then its sync account needs a grant. A plain swap back to the old binary stops working after the first large push (gap 30).
- *Target:* both forges run one immutable build with a rollback that has been used once.
- *Steps left:* a snapshot or another disk for asupersync; switch it; let the page job run from a slot (`vdsvz`); watch CPU and page age for a day.
- *Proof:* before and after CPU, page timestamps, clone parity and one rollback, all recorded on the bead. The rollback was rehearsed on small stores, not on the live forge.
- *Needs:* disk space. *Size:* M. *Closed by existing beads:* yes (`br5r`).

**Gap 6. An agent can approve its own change** (outcomes 12, 37; DoD 11)
- *Now:* `fg agent execute-ecc` accepts any signing key as an independent verifier. Autonomous merge takes its policy and check results from the caller.
- *Target:* verifier keys come from canonical policy, and the merge reads checks from the repository, as required checks already do (cause A).
- *Steps:* reuse the shape of `RequiredWorkflowCheck` for a policy record that names verifier keys and their owners; refuse a verifier with the author's key, credential or sponsor; bind the attestation to the exact candidate.
- *Proof:* self-approval by the same key, a new key and a delegated key all fail through the real binary, next to a permitted independent approval.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* yes (`iwv2p`, `ckw6`, `p7sa`, `x2mv.4.24`).

**Gap 7. Storage and clone cost** (outcomes 2, 32; DoD 17)
- *Now:* every object is a whole file. The median is 31 times a packed Git repository and 190 times for agent-written ones. On this project's own forge, 93% of the bytes are 1,365 copies of one tracker file whose neighbouring versions differ by a median of 20 KB. Ten local repositories show the same shape:

  | Repository | Whole objects | Git's pack | Ratio | Largest file's share | Bytes that repeat an earlier version of the same path |
  | --- | ---: | ---: | ---: | ---: | ---: |
  | asupersync | 196.1 GB | 490 MB | 400x | 93% (tracker) | 96% |
  | frankensqlite | 105.2 GB | 335 MB | 314x | 49% (tracker) | 99% |
  | coding_agent_session_search | 21.6 GB | 458 MB | 47x | 57% (tracker) | 92% |
  | franken_networkx | 21.3 GB | 227 MB | 94x | 51% (tracker) | 96% |
  | frankensearch | 16.9 GB | 54 MB | 312x | 74% (tracker) | 97% |
  | frankentui | 11.6 GB | 80 MB | 146x | 65% (tracker) | 98% |
  | beads_rust | 4.5 GB | 129 MB | 35x | 58% (tracker) | 90% |
  | ultimate_bug_scanner | 2.0 GB | 38 MB | 52x | 24% (program) | 94% |
  | fastapi_rust | 393 MB | 6 MB | 71x | 50% (tracker) | 97% |
  | mcp_agent_mail | 204 MB | 13 MB | 16x | 42% (program) | 91% |

  All ten belong to one owner and were written with agents, so this says nothing about conventional repositories. It does show that the path of a file is the best hint for its delta base.
- *Target:* object bytes at most 2x packed on frankengit and asupersync, and a clone that mostly copies stored deltas.
- *Two findings that change the design* (measured December 22; ADR-0004 Amendment 1 chose the format):
  1. **The cap of 64 dependents per full copy cannot meet the 2x target.** The ruling accepted the cap and noted that nobody had measured it. On tracker files it forces far more full copies than Git keeps:

     | Repository | Versions of the tracker | Full copies in Git's pack | Full copies under the cap | Their size against the whole packed repository |
     | --- | ---: | ---: | ---: | ---: |
     | asupersync | 6,828 | 8 | 106 | 823 MB, 1.68x |
     | frankensearch | 1,753 | 3 | 27 | 59 MB, 1.09x |
     | frankensqlite | 3,960 | 13 | 61 | 315 MB, 0.94x |

     The size is estimated from 41 to 60 sampled versions each, with zlib. The cap exists so that losing one full copy costs at most 64 objects. Repair symbols for the few heavily used full copies keep that promise for much less. Priced on the whole packs of four repositories, as a multiple of Git's own pack:

     | Rule for full copies | asupersync | frankensearch | frankensqlite | This project |
     | --- | ---: | ---: | ---: | ---: |
     | Cap of 64 dependents (accepted) | 3.50x | 2.49x | 2.15x | 1.49x |
     | Only the format's own limits, no protection | 1.60x | 1.26x | 1.25x | 1.05x |
     | A second copy of every full copy with more than 64 dependents | 2.27x | 1.72x | 1.63x | 1.24x |
     | **Two repair symbols per 16, on those copies only** | **1.68x** | **1.32x** | **1.30x** | **1.07x** |
     | The same, with 1,024 records in a large-file segment instead of 256 | 1.15x | 1.07x | 1.05x | 1.02x |

     These are prices, not a format. They assume one delta tree per segment and leave out manifests. Symbols inside a segment do not help when the whole file is lost, and the last row raises that loss from 256 objects to 1,024.
  2. **Slow reads come from copying, not from decoding.** The prototype applied 50 deltas one after another, and each step wrote the whole file again. That explains its 3.2 s worst case on asupersync. Combining the deltas first and copying once gave identical bytes:

     | Tracker file, 50 deltas | One after another | Combined, then one copy | Bytes copied before |
     | --- | ---: | ---: | ---: |
     | asupersync, 49 MB | 3,175 ms | 160 ms | 2,397 MB |
     | frankensqlite, 31 MB | 985 ms | 7 ms | 1,526 MB |
     | frankengit, 16 MB | 235 ms | 10 ms | 784 MB |

     This was a Python test with line-based deltas on real versions, without decompression or hashing. The same chains in Rust: 1,827 ms against 31 ms for asupersync, 90 ms against 2.1 ms for this project. Copying asupersync's file once also takes 31 ms, so this step has reached its floor there. Inflating the full copy and hashing the result come next.
- *Steps:* first repeat the prototype offline with the cap, without it, and with combined deltas, then amend ADR-0004; the encoder, with the next newer version of the same path as first choice of base (as in Git, so that current files stay quick to read; smaller in 125 of 126 sampled pairs) and the dense index the ADR requires; the delta segment format and publication; the read path; reuse on the wire; a resumable re-encoding job; GC and repair for delta bases.
- *Proof:* the acceptance on `zy8q.51` and exit test `zy8q.13`.
- *Needs:* nothing. Its four prerequisites are closed. *Size:* XL. *Closed by existing beads:* **partly.** `zy8q.51` has no child beads.

**Gap 8. One writer and a 16,384 ceiling** (outcomes 7, 16, 17; DoD 5)
- *Now:* each push publishes alone. In the load test of December 10, with 16 agents, throughput stopped growing at 262 to 281 pushes a minute, p99 reached 7.67 s, and the server refused nothing while the queue grew (`docs/PUSH_THROUGHPUT.md`). Issues and pull requests together stop at 16,384.
- *Target:* waiting pushes share one publication, and forge state has no fixed ceiling.
- *Approach, revised:* when a publication ends, the next one takes everything that is waiting. There is no timer and nothing to tune. A push waits for at most the publication in progress plus its own. A model of the same load, with 0.19 s for a publication and 11.5 ms for each extra push:

  | Offered per minute | Measured: accepted, p50 / p99 | Model, one push each | Model, take what waits | Pushes per publication |
  | ---: | ---: | ---: | ---: | ---: |
  | 120 | 120, 0.20 / 0.30 s | 120, 0.26 / 0.67 s | 120, 0.23 / 0.44 s | 1.1 |
  | 240 | 232 to 239, 0.21 / 2.15 s | 240, 0.36 / 0.99 s | 240, 0.27 / 0.45 s | 1.3 |
  | 480 | 262 to 281, 1.22 / 7.04 s | 302, 3.19 / 3.45 s | 480, 0.30 / 0.50 s | 1.9 |
  | 720 | 223 to 233, 1.67 / 7.67 s | 302, 3.19 / 3.45 s | 720, 0.34 / 0.51 s | 2.7 |
  | 1,440 | Not measured | 302, 3.19 / 3.45 s | 1,440, 0.39 / 0.56 s | 6.2 |

  The 11.5 ms comes from a measurement: one push that updates several branches is one publication, and each extra branch cost 11 ms at 4 branches, 4.5 ms at 16 and 3.3 ms at 32. An earlier version assumed 4 ms. One client sent all the changes, so separate logins and packs are not in that figure. The measured columns give the worse of two runs. The model reproduces the ceiling, not the shape of the tail, because it leaves out retries after a rejected push. Its use is the comparison. Waiting 50 ms to collect more pushes was slower at every load up to 1,440 a minute, so the adaptive controller (`x3lm`) waits until a measurement shows a need for it.
- *Steps:* extend the batch path that one push already uses to several sessions (`x2mv.4.9`); refuse early when the queue passes a stated bound; then `x2mv.4.7` (tree-structured forge state), `uxo2`, `cr3p`. Tune with `x3lm` only if the measured curve calls for it.
- *Proof:* the December 10 load, rerun: concurrent pushes keep one decision each under crash and retry, and a single quiet writer is not slower. 20,000 issues and pull requests with bounded read cost.
- *Needs:* nothing. *Size:* XL. *Closed by existing beads:* yes.

**Gap 9. Untrusted CI has no isolation, and receipts say otherwise** (outcome 11)
- *Now:* `ProcessSubstrate::launch` runs on the trusted host. Some receipts claim containment.
- *Target:* receipts state exactly what contained the job; hostile code runs only inside a real boundary.
- *Steps:* verify the receipt fix that landed in `864a130ae` (`doa10`); then the isolation boundary (`25cs`).
- *Proof:* a job that tries to read a host file, reach the network and outlive its deadline fails at each, next to a permitted job.
- *Needs:* a ruling on the CI boundary (`x2mv.4.14`, D5) for the second part only. *Size:* S, then XL. *Closed by existing beads:* yes, after the ruling.

**Gap 10. No TLS** (outcomes 3, 8, 14)
- *Now:* `serve-http` needs a proxy for any remote user, and HTTPS webhooks are refused.
- *Target:* a pure-Rust TLS server and client under the dependency rules.
- *Steps:* choose and admit the TLS closure (`x2mv.4.30`), then webhooks, then object storage (`88g7`).
- *Proof:* interoperability with stock Git and curl, certificate errors, slow handshakes.
- *Needs:* the dependency decision in `x2mv.4.14`. *Size:* L. *Closed by existing beads:* yes.

**Gap 36. A power cut can undo an acknowledged push or damage the repository** (outcomes 13, 16; DoD 3, 4)
- *Now:* the server syncs every object and then answers "ok" without ever syncing the log that holds the new repository head. Process kills cannot show this, and all our crash tests kill processes. On copies built to match what a disk may hold after a power cut, in both hash formats:

  | What the disk kept | Result |
  | --- | --- |
  | Objects, but not the log | The branch is back at the commit before the push. `fg doctor` exits 0. (`9kt0k`) |
  | The complete log and an old `-shm` index | The same. So syncing the log alone does not fix it. (`owayu`) |
  | Half of a checkpoint and only the header of the log | 12 of 20 stores do not open. In 6 more `fg doctor` exits 0 and the refs cannot be read. (`iq68j`, `00ziy`) |
  | Half of a checkpoint and the complete log | 6 of 6 open at the newest commit. |

- *Cause:* `fgit-authority-fsqlite` never sets `PRAGMA synchronous`, and the library's default does not sync commits. The contract (section 9) puts durability before visibility. If a sync at commit did fail, today's code would tell the client that nothing was applied, although the record may be in the log.
- *Target:* whatever was acknowledged is there after any power cut that POSIX allows, or the store refuses in words.
- *Steps:* in this order: `fsqlite` 0.4.13, which syncs the log before a checkpoint and fits our runtime (`iq68j`); have the first process that opens a store rebuild the index, where I found no published version that does this for a store opened for writing (`owayu`); sync every authority commit, then exempt only staging, and report a failed sync as an unknown outcome (`9kt0k`). Independent of these, make `fg doctor` follow the head (`00ziy`).
- *Proof:* a suite that records the server's real writes and syncs, builds the possible disk states and opens each one (`i3dqf`). It must find all three defects on the old commit.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* **no.**

#### Major

**Gap 11. The daily backup is incomplete and does not say so** (outcomes 13, 44; DoD 4)
- *Now:* `ops/packaging/single-node/frankengit-backup.sh` runs `fg backup export` with default options. That leaves out LFS files, release assets and attachments, and stops at 1 GiB. The receipt lists what it covers but not what it omits, and `/metrics` then reports a healthy backup.
- *Target:* the shipped job saves everything the installation serves, or fails and names what is missing.
- *Steps:* pass the LFS root; archive release assets and attachments (`<storage root>/forge-custody`) with digests; derive size limits from the store, the 32 MiB limit for one file included; add an `omitted` list to the receipt; let doctor and `/metrics` treat a non-empty list as unhealthy. Each run also restores one archive into a scratch directory, in rotation, and records the date of the last proven restore. A backup nobody has restored is only a hope.
- *Proof:* a drill with an LFS file, a release asset and an attachment restores all three on another path. A backup with a removed root fails and names it.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* **no.**

**Gap 12. Merge reports conflicts that stock Git does not** (outcome 6)
- *Now, measured on 144 real merges from six repositories:* stock Git makes 122 cleanly, and `fg` gives the same tree for 95. The other 27 fail for these reasons, and none for a rename:

  | Cause | Merges | Where |
  | --- | ---: | --- |
  | Limits: 1 MiB for three versions of a file together, 16,384 lines for two, a diff that runs out after a few dozen changed lines in a long file | 20 | `crates/fgit-forge/src/preparation.rs` near line 1028 (`euhq1`) |
  | Any `.gitattributes` file at all. 78 of the 198 projects on this machine have one. | 5 | `preparation/attributes.rs`, `Legacy(true)` (`jom8r`) |
  | `merge=union`, which no profile supports | 2 | `t1hi7`, deferred |

- *First steps, before any rename work:* make the finished `builtin-attributes-v1` profile the default; raise the limits and use the finished compact diff. The compact diff without new limits recovers only 3 of the 20.
- *Also:* only identical files count as renamed (`crates/fgit-diff/src/lib.rs`, `exact_object_renames`), so a branch that renames and edits a file conflicts with any edit on the other side. The default profile refuses histories with two merge bases and prints a raw debug value.
- *Target:* the default merge agrees with pinned Git on a declared corpus, and every difference is listed. The two kinds of error are not equal: an unnecessary conflict costs minutes, a wrong clean merge costs trust. The second must be zero at every step.
- *Steps:* an exact similarity search in pure Rust (idea 3 below); a default profile with rename detection and recursive bases; directory renames refused with a clear message; readable errors.
- *Proof:* a differential corpus against pinned Git 2.54.0 covers rename plus edit on either side, rename/rename, rename/delete, criss-cross and directory renames, in both hash formats. A second part replays real merges (`lzcdj`), because the invented cases would not have shown the two main causes.
- *Needs:* the Git oracle fix in `mey1`. *Size:* L. *Closed by existing beads:* **no.**

**Gap 13. No way in for a newcomer** (outcomes 39, 44; DoD 20)
- *Done on December 22:* a new opening of 144 lines with a trial that works as printed in bash, zsh and dash; the integration history moved to `docs/INTEGRATION_LOG.md`; each main idea carries a status line; the overstated claims are corrected (`2mbus`). A required suite extracts the trial and runs it, and refuses 14 broken versions of it (`0javs`). Not tested: the build step on a clean machine.
- *Before:* the README had about 28,000 words, no quickstart, and its first usable block was at line 375. Ten claims were overstated. The path itself is short and works without root, but only the system-wide install guide describes `fg setup`, with about 30 `sudo` commands. `fg setup init` does not print what to run next.
- *Target:* the first screen says what works and what does not. One command starts a forge in a directory, prints the clone address and the token, and says how to stop it. Within five minutes the reader has pushed, cloned, and used the first three capabilities in the table above.
- *Steps left:* `fg setup start <directory>`, which runs the three existing steps and serves until interrupted (`m19d3`).
- *Proof:* a suite extracts the quickstart from the README and runs it as written against a fresh `fg`. It includes one read of the past, one outcome lookup and one repeated write. The website should show the recorded output of that suite as its demonstration, so that the demonstration cannot show something that does not work.
- *Needs:* nothing for a source build; gap 4 for a download. *Size:* M. *Closed by existing beads:* **no.**

**Gap 14. First errors do not help** (outcomes 29, 39)
- *Now:* `fg --help` prints one 2,074-character line, leaves out about 58 commands and exits 2. `fg init`, `fg export`, `fg at` and `fg reflog` print that same line for `--help`. Five more cases. `fg token create` without its documented-optional label fails with `CanonicalFramingInvalid`. A wrong scope name, or right names in the wrong order, makes a whole credentials file "invalid or exceeds its bounds", without line or name. A token in the wrong format starts the server and then fails every request. `fg verify-read` prints the same "HTTP 409" for an old head, a wrong head and an unsupported layout. Merge prints object IDs as byte arrays. The program's name is also a job-control command in every shell: 416 documented command lines start with a bare `fg` and fail as typed (`wu1kh`).
- *Target:* each error names the input at fault and the next step.
- *Steps:* a second name for the binary; a real `fg --help`, grouped by task, exit 0, generated from the command table so that it cannot omit a command; fix the five cases; add an error test for each first-use command.
- *Proof:* one bad input per first-use command, checked for the field, the reason and the remedy, without leaking secrets.
- *Needs:* nothing. *Size:* S. *Closed by existing beads:* **no.**

**Gap 15. A lone maintainer cannot make a merge commit over HTTP** (outcomes 6, 39)
- *Now:* fast-forward works for one account, and so does the queue. `POST /pulls/N/merge`, which makes merge commits, squashes and rebases, requires at least one reviewer who is not the person merging (`ReviewRequirements::new`, `submitter_cannot_review_own_merge`). MCP does the same. The local command line can merge. An earlier version of this plan said that no merge was possible; running it showed otherwise.
- *Target:* repository policy decides. Where no review is required, the maintainer merges. Where one is, nothing changes.
- *Steps:* make the reviewer list optional and rely on the check of canonical protection that already runs on this route; record "no review required by policy" in the merge evidence.
- *Proof:* the same merge succeeds without a review rule and is refused with one. A caller cannot turn a rule off.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* **no.**

**Gap 28. A push from a shallow clone is refused, and two fetches are silently wrong** (outcome 2)
- *Now:* stock Git sends a `shallow` packet before its ref commands. `parse_command_line` (`crates/fgit-wire/src/receive/mod.rs:1227`) takes it for a malformed command and the client sees a bare HTTP 400. Stock Git's own server accepts the same push. `git fetch --unshallow` or a blobless clone avoids it.
- *Target:* the push works whenever the repository already has the missing parents, and is refused with Git's own message when it does not.
- *Steps:* accept and bound the packets; treat them as a hint and check history against the repository itself; never store a history with a hole (`7e4pl`).
- *Proof:* depth 1 and depth 3, over HTTP and SSH, in both hash formats, compared with stock Git's server. A shallow clone of another repository is refused beside them.
- *Also here, found by generated sessions:* `git fetch --deepen` on a complete clone hides its history (`kv3ag`), and over protocol 0 and 1 a plain fetch can miss a new tag (`nmozk`). Both exit 0. The first was copied faithfully from the pinned Git 2.54.0, which has the same fault as a server; Git corrected it in 2.55.0. Matching the pin is therefore not always right, and `docs/SHALLOW_FETCH_SERVING.md` has to name the departure. Both have a known cause in `crates/fgit-node/src/upload_visibility/`. The generator itself becomes a suite (`2zmpv`).
- *Needs:* nothing. *Size:* S. *Closed by existing beads:* **no.**

**Gap 29. Compacting the outbox loses undelivered webhooks** (outcomes 7, 8, 48)
- *Now:* a repository stops accepting changes at 16,384 outbox entries. The only command that makes room, `fg webhook compact --settle-projection`, also drops events that a registered webhook has not received, and exits 0. Reproduced twice on December 22. Without that flag nothing can be compacted, because a successful delivery is never recorded as settled. The command is not in the documentation.
- *Target:* an entry leaves the outbox only after every registered reader has finished it or given it up.
- *Steps:* make the command refuse while a webhook is behind; add a delivery record per webhook; only then compact automatically (`n0x85`, then `31f2g`).
- *Proof:* with a receiver that is down, compaction keeps every event and says who is behind. After recovery all of them arrive.
- *Needs:* nothing. *Size:* S for the refusal, M for the record. *Closed by existing beads:* **no.**

**Gap 30. An older release cannot read a store after one large push** (outcome 30; DoD 14)
- *Now:* a push of 64 objects or more is stored in a file format that builds before December 13 do not know. They then answer every clone with `MissingCanonicalObject`, which looks like data loss. Reproduced in both hash formats with the two builds that served the public forges. The upgrade campaign pushes one small commit and does not see it.
- *Target:* an older release that meets a newer store says so, by name, and changes nothing.
- *Steps:* a record per repository of the storage features in use; every command checks it first; the upgrade rules cover new kinds of file, not only new schemas (`015yy`).
- *Proof:* two real binaries, both hash formats, a large push between them.
- *Needs:* nothing. It must be in the first release, because a released program cannot learn it later. *Size:* M. *Closed by existing beads:* **no.** Found by the rehearsal.

**Gap 31. A single client's pushes are refused as overload** (outcomes 2, 17)
- *Now:* after 12 pushes whose commit takes longer than 250 ms, the default server refuses every second push with HTTP 429, even when nobody else is pushing. On a copy of this project's forge, 6 of 24 pushes failed. With `--combiner-window-mode static` none did, and the public forge now runs that way.
- *Target:* a push that waits behind nobody is never refused for load.
- *Steps:* change the rule or the default, and say in the refusal what happened (`ui81z`).
- *Proof:* 30 serial pushes against a slowed store, all accepted; real overload is still refused.
- *Needs:* nothing. *Size:* S. *Closed by existing beads:* **no.** Found by the switch.

**Gap 32. The page job cannot run from a deployment slot** (outcome 38)
- *Now:* a slot has no `wrangler` and allows no link to one, so the page unit in `ops/forge/systemd/` fails after minutes of rendering. The live unit runs from a pinned export instead.
- *Steps and proof:* `vdsvz`. *Size:* S. *Closed by existing beads:* **no.**

**Gap 33. The website cannot read the pages that the current generator publishes** (outcome 38; DoD 19)
- *Now:* the Worker behind frankengit.com is from December 9. On December 16 to 18 the generator changed how it stores pages. A run on December 22 uploaded 9,497 entries and reported success, and visitors saw nothing new. The page job now uses the last generator that the Worker understands.
- *Why the Worker was not updated:* the current one shows a repository only if its forge confirms that it is public. The old asupersync build cannot answer that, so its pages and its public clone address would stop working.
- *Target:* forge, Worker and generator move in that order, and the generator refuses a layout that the Worker cannot read.
- *Steps and proof:* `07dbk`. *Needs:* asupersync moved. *Size:* M. *Closed by existing beads:* **no.** Found by the switch.

**Gap 34. Required suites fail although their tests passed** (outcomes 31, 44; DoD 15)
- *Now:* remote builds are this project's default, and the build machine also runs the tests. It prints the results on stderr, and the harness shows a suite only the first 4 KB of each stream. 33 of the 40 required suites that run `cargo test` judge that text, about 13 of them on stdout alone. The build machine also lacks the suite's variables and files, which 15 suites use.
- *Target:* the same verdict for a remote and a local build, and a missing result is an error with its own name.
- *Steps and proof:* one harness function that builds remotely and runs the test program here, used by all of them (`0tih0`). Tried by hand on one program, and it works. No assertion gets weaker.
- *Needs:* nothing. It comes before the next full run. *Size:* M. *Closed by existing beads:* **no.** Found by the first full run.

**Gap 16. Verified reads are off by default** (outcome 23; DoD 12)
- *Now:* `fg init` picks the `legacy` layout, which cannot prove a read (`extract_init_root_layout`). There is no migration. The guard against an older head is called only from tests, and nothing can prove that a path is absent.
- *Target:* new repositories support verified reads, and existing ones can move.
- *Steps:* prove that a path is absent with the tree objects that already exist (idea 4 below); measure the cost of the Merkle layout; make it the default for new repositories if it holds; an explicit, resumable migration; use the head-floor guard in `fg verify-read`.
- *Proof:* `fg init`, push and `fg verify-read` succeed with no extra flag; an older head and a changed byte are refused; migration keeps every object and decision.
- *Needs:* nothing. *Size:* L. *Closed by existing beads:* **no.**

**Gap 17. Old outside evidence satisfies a new commit** (outcome 26)
- *Now:* a branch rule names a signer, a claim and a minimum rank. It cannot name the commit, and the evaluation never compares one (`evaluate_satisfied_requirements`). The exporter chooses its own claim rank.
- *Target:* evidence counts only for the commit it was made for, inside a stated age, at a rank the policy allows that signer.
- *Steps:* carry the subject commit in the signed record; compare it with the merge candidate, as a required check does (cause A); cap rank per signer; add a maximum age.
- *Proof:* evidence for the parent commit, expired evidence and an inflated rank are refused next to a valid case.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* **no.**

**Gap 18. Two proof classes do not run the production code** (outcome 28; DoD 3)
- *Now:* `HIST-06` and `HIST-08` are marked `closed-differentially`, but `fgit-proof-bridge` does not depend on the crates that hold the combiner, garbage collection or repair. The traces use a local helper and fixed numbers.
- *Target:* the traces come from the production paths, or the inventory says "model only".
- *Steps:* correct the two rows now; then drive `GcWorker`, repair and the combiner and project what they did.
- *Proof:* breaking the production component makes the Lean check fail.
- *Needs:* nothing. *Size:* S, then M. *Closed by existing beads:* **no.**

**Gap 19. The strict native-link check runs in no lane** (outcome 40; DoD 1)
- *Now:* `scripts/verify.sh:51` passes `--require-observed-linkage` when `FGIT_REQUIRE_OBSERVED_LINKAGE=1`, and that switch is tested. No lane sets it. An earlier version of this plan said that no script passes the flag.
- *Target:* release lanes fail when a build script's output was not observed.
- *Steps:* set the switch in `release` and `release-single-node`, after a build in the lane's own target directory.
- *Proof:* the lane fails with an empty target directory and with a planted native link.
- *Needs:* nothing. *Size:* S. *Closed by existing beads:* **no.**

**Gap 27. Evidence expires when nothing relevant changed** (DoD 21; gap 2)
- *Now:* a result counts only at the commit where it was observed. Since December 7 the project made 1,425 commits. Only 511 (36%) changed anything that goes into the binary. 583 changed documents, the tracker or the website, and 312 changed tests or suites. In one stretch, 42 commits in a row left the binary's inputs untouched. Verifiers therefore repeat work, or a bead waits.
- *Target:* a result stays valid while everything it depends on is identical, and a machine decides that.
- *Steps:* one repository command prints a digest of the tracked product inputs (first-party sources, manifests, lock file, toolchain) and of one suite with its helpers. A verification records both digests beside the commit. The batch gate accepts it at a later commit if both digests match.
- *Limits:* the release itself is still tested at one clean commit with one binary. A change to a shared test helper expires every suite that loads it. An unknown input expires the result.
- *Proof:* a documentation commit keeps a receipt valid; a one-byte change to a source file, the lock file or a helper expires it.
- *Needs:* nothing. *Size:* S. *Closed by existing beads:* **no.** Found in the second ambition round.

**Gap 20. Collision screening misses some import paths** (outcomes 2, 18)
- *Before:* pushes and packed imports were screened. File-backed bundles, loose import, ATP and backup restore were not. `263c8377e` says that it closes these paths; nobody has verified it.
- *Target:* every path that admits a SHA-1 object screens it once. *Proof:* an object that trips the detector is refused on each path, next to a permitted object. No colliding pair in Git's framing is public, so the test needs a hook that a release build does not contain. *Size:* M. *Closed by existing beads:* yes (`k9a94`).

**Gap 21. Defaults that do nothing** (outcomes 22, 25, 29, 32; DoD 9, 16)
- *Target:* each engine is on, opt-in with a documented reason, or gone, and `fg doctor --engines` shows which.
- *Steps:* the report first (`rsrlf`), because it proves the others; then `jf3rs`, `czma3`, `31f2g` (after gap 29), `fkbd4`, `leoo5`.
- *Proof:* a non-zero counter on a default server after normal use. *Size:* L. *Closed by existing beads:* yes.

**Gap 35. Errors that users rely on are dropped** (outcomes 5, 22; DoD 9)
- *Now:* after renaming a file into place, 65 places check that the folder was synced and 22 ignore a failure and report success. They include repair keys, release files and account records. Four places drop a failure to publish a check result, so a merge can wait for a check that never comes. After a refused reload, three places ignore a failure to restore the old repository table.
- *Target:* the operation reports the failure and can be retried. Data that can be rebuilt may go on, with a count.
- *Proof:* a folder sync that fails on demand, a crash between rename and sync, and a static test against new ignored syncs (`petfr`). Found by reading; no loss was seen.
- *Needs:* nothing. *Size:* M. *Closed by existing beads:* **no.**

**Gap 22. Deleted history cannot be removed** (outcome 21; DoD 8)
- *Now:* collection keeps everything that was ever admitted, so a pushed secret stays readable to an operator for good. A hold lasts for one command.
- *Target:* an authorised, recorded purge removes named objects from storage, derived data and repair symbols, and holds are durable.
- *Proof:* the secret's bytes are gone from every file under the storage root, old decisions still verify, and a held object is refused.
- *Needs:* the first release. *Size:* L. *Closed by existing beads:* **no.** Filed as deferred.

**Gap 23. Outsiders have no ordinary API** (outcome 41)
- *Now:* HTTP takes only form bodies with hex-encoded fields, and there is no OpenAPI description.
- *Target:* JSON requests and a generated description for the routes that exist.
- *Steps:* let `fg048b` start with the shipped server and routes instead of the superseded framework.
- *Proof:* a generated client opens an issue, reviews and merges. *Size:* L. *Closed by existing beads:* partly (`fg048a`, `fg048b`).

**Gap 24. Moving in from GitHub** (outcome 15)
- *Now:* Git history imports. Issues, pull requests and releases have a plan that waits for one research task (`zy8q.29`). Members and teams have no owner.
- *Target:* one archive in, one parity report out. *Size:* XL. *Closed by existing beads:* partly.

**Gap 25. Nobody outside has tried it** (outcomes 13, 39; DoD 4, 13, 20)
- *Steps:* restore at least 1 GiB on a second machine (`zy8q.12`); an outside operator (`x2mv.4.65`); a security assessment (`x2mv.4.66`).
- *Needs:* gaps 4, 11 and 13. *Size:* L. *Closed by existing beads:* yes.

#### Minor, after the first release

**Gap 26. The wider platform** (outcomes 9, 14, 33 to 36, 41)
- *Now:* `fg036` (regions), `fg100` (packages), `fg101` (enterprise), `fg102` (runners) and `fg104` (billing) are open umbrellas without open children.
- *Target:* each has children or a published "not in 1.0". Packages now have the second.
- *Size:* XL. *Closed by existing beads:* no, because the umbrellas hold no work.

#### Ideas that are worth more than their cost

Each one names the known result it uses, what was measured, what must stay true, and what happens if it fails. Ideas that nothing here needs were left out.

| # | Idea | Gap | Known result | Evidence so far |
| ---: | --- | ---: | --- | --- |
| 1 | Combine deltas, then copy once | 7 | Copy and insert programs compose, and composition is associative. Applying the combined program equals applying each in turn. | 20 to 140 times faster on three real files |
| 2 | Limit rebuild cost in bytes, not steps | 7 | The storage and recreation trade-off (Bhattacherjee et al., 2015); light trees with short paths (Khuller, Raghavachari and Young, 1995) | Git keeps 8 full copies of 6,828 versions |
| 3 | Find renamed files exactly without comparing every pair | 12 | Prefix filtering for similarity joins (Chaudhuri et al., 2006; Bayardo et al., 2007) | 892 comparisons instead of 2,560,000, none of 710 true pairs missed |
| 4 | Prove that a file does not exist | 16 | A Git tree object lists every entry and is named by its hash, so the tree is itself the proof | By inspection; not built |
| 5 | Stop sampling when the answer is clear | 21, closures | Sequential testing (Wald, 1945) | 12 good beads in a row are enough |
| 6 | Take whatever is waiting | 8 | Batch service without a timer | Model in gap 8 |

**1. Combine, then copy.** *Must hold:* the final object is still checked against its native Git ID and its stored digest, exactly as ADR-0004 A1.3 demands, so a mistake in the combination cannot return wrong bytes. *Tests:* equality with step-by-step application over random programs, real chains and hostile programs, inside the existing work limits. *If it fails:* step-by-step application stays as the reference and the fallback.

**2. Bytes, not steps.** For a file whose versions form a line, allowing a rebuild to touch `b` times the file's own size costs about `b / (b - 1)` times the bytes of the deltas alone: twice at `b = 2`, three times at 1.5, five times at 1.25. This gives the format one number to choose instead of three. The published guarantee assumes that a delta costs the same in both directions, which is not true here, so the encoder must check the limit for each object. *If it fails:* the depth limit of 50 remains.

**3. Exact rename search.** Order each file's chunks from rare to common. Two files that share at least half of the larger one must share a chunk in the first half of each list, counted in bytes, so only files that meet there are compared. Unlike sketches, this cannot miss a pair. It is deterministic and needs no random seed. On 1,600 deleted and 1,600 added files from frankengit it made 892 comparisons and took 2.4 s instead of 38.8 s in Python; on asupersync it made 674 comparisons and also missed none. *If it fails:* a file made of common chunks only could produce many candidates; the existing pair limit then reports that it was reached.

**4. Proof of absence.** To show that `src/x` exists, a server already sends the tree objects along the path. The same trees show that it does not exist, because each is complete and its hash is fixed by the commit. No new format is needed for the core of the proof. Only a reader who may see the directory may receive it.

**5. When to stop sampling.** Take one closed bead at random. Add 0.27 if it holds up and subtract 1.13 if it is only partly delivered. Stop at +2.94 ("about 10% or fewer are partial") or at -2.94 ("still about 31%"). Each conclusion is wrong at most about 5% of the time at those two rates, however often one looks. The typical sample is 17 beads if things are good and 15 if they are not. If the true rate lies in between, the test can take 70 and does not decide well. *Consumer:* the batch verifier, who tightens or relaxes the closing rule on the result.

**Left out on purpose.** The adaptive batch controller, more statistical controllers, graph-based bead ranking and content-defined chunks. The first two answer questions nobody has measured, the third has no consumer, and `NEG-054` already rejected the fourth.

#### How this plan could fail

| What goes wrong | Early sign | Response |
| --- | --- | --- |
| The first full run shows far more failures than expected | More than 20 product failures in `e7vsp` | Stop everything but those failures and the lockout. Publish the count. |
| Nobody verifies | The number of open release owners does not move for a week | Implementers of finished owners become verifiers of each other's work until it moves |
| The storage format is fixed too early | A format bead starts before the 64-dependent cap has been measured offline | Hold the format. The prototype costs days; a wrong durable format costs a migration. |
| New features return under other names | More beads filed than verified in a week | Defer them. The freeze has no exception for good ideas, this plan's included. |
| The live switch loses data or time | Any difference in refs, issues or decisions on the rehearsal copy | Do not switch. The old binaries and units stay in place until the new ones have run for a week. |
| The plan becomes the product | This document grows and the numbers above do not move | Update only the numbers |

#### Dependency graph

```mermaid
flowchart LR
  subgraph now["Start now, nothing blocks these"]
    G1["1: gate and first full run"]
    G3["3: HTTP lockout"]
    G36["36: acknowledged means on disk"]
    G5["5: deploy current build"]
    G6["6: verifier trust"]
    G11["11: complete backup"]
    G14["14: first errors"]
    G17["17: evidence bound to commit"]
    G18["18, 19: honest proofs and link check"]
    G20["20: collision screening"]
  end
  G2["2: nine owners"]
  G4["4: build, sign, publish"]
  REL["First release"]
  G13["13: README and quickstart"]
  G25["25: outside operator, second host"]
  G12["12: merge like Git"]
  G15["15: merge commit with one account"]
  G28["28: push from a shallow clone"]
  G16["16: verified reads by default"]
  G21["21: defaults that work"]
  G7["7: stored deltas"]
  G8["8: shared publication"]
  G1 --> G2 --> G4 --> REL
  G3 --> REL
  G36 --> REL
  G36 --> G8
  G5 --> REL
  G13 --> G25
  G11 --> G25
  REL --> G25
  G21 --> G7
  REL --> G7
  REL --> G8
  REL --> LATER["10, 22, 23, 24, 26"]
```

#### Verification plan

| When | What proves progress | Who |
| --- | --- | --- |
| Each gap | The proof line above, through the real `fg`, with a permitted twin for each refusal | A verifier who did not write it |
| Each "default" or "wired" claim | The production caller, the default, and a non-zero engine counter | Same |
| Weekly until release | Rerun the failing suites from gap 1 at one commit and publish the count | Batch verifier |
| Before release | All 83 suites at one clean commit and one binary | Release owner |
| After release | A stranger installs, clones, pushes, backs up and restores from the README alone | Outside operator |
| Closures | Sample newly closed beads at random, one at a time, with the stopping rule in idea 5 | Batch verifier |

### How the plan changed

Five rounds revised it in place.

| Round | What changed | What it corrected |
| --- | --- | --- |
| 1, `f31a13070` | Live proof of five strong features, four causes behind the gaps, one number for each gap, five release lanes, storage measured on ten repositories, a full walk as a new user | The plan listed only faults, and progress could only be counted in beads |
| 2, `1596b9a4f` | Where each trusted fact comes from, batching without a tuned window, results that expire only when an input changes, backups that prove a restore, ways the plan could fail | The plan relied on a controller that nothing had shown to be necessary |
| 3 | Combined deltas, a limit in bytes, exact rename search, proof of absence, a stopping rule for samples | The plan and an earlier comment on `zy8q.51` asked for an explanation that `docs/DELTA_STORAGE_PROTOTYPE.md` §4 already gives. The accepted storage profile contains a cap that misses its own target. |
| 4 | Every idea had to pass a short experiment first. Three contracts, two new defects, five ideas dropped, seven beads deferred | The first three rounds cited known results but gave no scores, no comparison with a plain alternative and no fallback rule. The December 18 rounds gave all of that on paper and measured little of it. |
| 5 | Three questions that nobody had asked the running program. Gap 36 is new, gap 12 has another order, eight beads | The plan fixed merges in the order that seemed likely, not the order that real merges need. It took crash safety for granted, because every crash test passed. |

#### Round 4: ideas that had to pass an experiment

**Why the December 18 method was not repeated.** Its five rounds turned the two "alien" skills into sixteen contracts with scores from 13 to 50. All sixteen now have code. Four of them have no production caller:

| December 18 contract | Score then | Today |
| --- | ---: | --- |
| A1 reachability bitmaps for clones | 20.8 | Nothing builds or reads one while serving (`czma3`) |
| A12 which commits get a bitmap | 16.7 | No caller |
| A6 combining pushes, with a statistical window | 16.7 | The combiner has no caller. The controller in front of it is on by default and refuses pushes of a single quiet client (`ui81z`). |
| A14 quotas and sync between cells | 13.3 | No caller, and no second cell |

A score multiplies guesses. None of these guesses was tested before the code was written. So this round added one rule: **an idea enters the plan only after an experiment that could have killed it, against the plainest alternative, and with its future caller named.**

**What passed.**

| | 1. Generated Git sessions | 2. Stored deltas with repair symbols | 3. One publication for all waiting pushes |
| --- | --- | --- | --- |
| Problem, measured | Every transport defect of this check was found by hand | Whole files cost 400x Git's pack on asupersync; the accepted cap would still cost 3.5x | 262 to 281 pushes a minute, p99 7.67 s |
| Method | Property-based testing with shrinking (graveyard §6.12, §6.15); Good and Turing's estimate of what is still unseen | Copy programs combine and the order of combining does not matter; erasure codes (§1.1) on the few copies that many objects need | Flat combining (§14.2) as a queue served in batches |
| Experiment | About 300 random sessions against `fg` and stock Git | Four whole packs priced; 50 real deltas in Rust | Cost of each extra change in one publication; model of the December 10 load |
| Result | Found a known defect in 7 s and two new ones; 30 steps shrunk to 5 | 1.07x to 1.68x stored; 31 ms instead of 1,827 ms to read | 1,440 a minute at p99 0.56 s in the model |
| Plain alternative | More hand-written suites | A second copy: up to 2.27x, misses the target | A 50 ms window: slower at every load up to 1,440 |
| Score | 5×5×4 / (2×1) = 50, tier S | 5×4×4 / (4×2) = 10, tier A | 4×3×3 / (4×2) = 4.5, tier A |
| Relevance, of 5 | 4.8 | 4.4 | 4.2 |
| Way in | An optional suite, required once both defects are fixed | Offline prototype, then ADR-0004 Amendment 2, then background re-encoding of old data | One push at a time stays the reference |
| Budget and what happens at the limit | One minute per shard and a cap on disk; stops and says so | 256 MiB of window per worker; above it, a full copy | A bound on the queue; above it, an early refusal |
| Cost of being wrong | Stop too early: a defect reaches users. Run longer: minutes of machine time. So it stops at 300 clean sessions per format. | One lost full copy costs all its dependents, so copies with more than 64 get symbols | No decision at run time, so nothing to calibrate |
| Fallback | A harness error is its own state, never a pass | Delta-by-delta reading; whole objects | One push per publication |
| Proof that behaviour is unchanged | Test only | Every read still checks the native Git ID and the digest; combined equals step by step for every chain | The same decisions as one at a time, for random concurrent pushes |
| Target | 300 sessions per format in shards under a minute | At most 2x on both named repositories; p99 at most twice a full-copy read plus 5 ms | 480 a minute at p99 under 1 s; a single client no slower |
| Main risk | Intended differences drown real ones; each needs a listed reason | A durable format fixed too early | Batches change who wins a conflict |
| Interference | None | With garbage collection: a base must outlive its dependents (`fp1fj`) | With client retries: rerun the load with retries on |
| To repeat it | Seeds in the suite's log | Scripts and rules in `l2j6s` | Figures and rule in a comment on `x2mv.4.9` |
| Existing code | `proptest` exists; not needed, because the generator drives two programs from outside | `fgit-raptorq` in this workspace | The batch path that one push already uses |
| Papers | Known results, not reread for this round | Same | Same |
| Undo | Remove one manifest row | Drop the new generation; whole objects stay until it is durable | One switch |
| Owner | `2zmpv` | `l2j6s`, then the seven deferred beads | `x2mv.4.9` |

**The two new defects.** Both were repeated by hand with plain Git commands.

- `git fetch --deepen=1` on a complete clone of four commits leaves one visible commit and exits 0. Stock Git 2.56.1 leaves all four; the pinned 2.54.0 has the same fault (`kv3ag`).
- Over protocol 0 and 1, a plain `git fetch` misses a new tag `v1` when `v1.0` also exists, and exits 0. Current Git clients use protocol 2 and are not affected (`nmozk`).

The sessions covered 45 kinds of clone, fetch, push and `ls-remote` over HTTP. Apart from the known shallow push and these two, `fg` gave stock Git's result, with no wrong object, no lost ref and no crash. After the first two kinds were set aside, 113 sessions with more commands showed one more difference, an intended one. This says something about those commands only: not about SSH, two clients at once, or a server that stops in the middle.

**What was dropped.**

| Idea | Why |
| --- | --- |
| Buy each repair symbol where it saves most | At most 0.04x better than the plain rule, once worse, and it needs a failure rate nobody knows |
| A second copy of heavily used full copies | Misses the 2x target on asupersync |
| A faster way to combine deltas | Combining takes under 0.1 ms; the copy is all that is left |
| A tuned or statistical batch window | Slower than no window at every load up to 1,440 a minute |
| Campaigns that test several controllers together | Most of them are not in use. Seven beads are deferred until their parts have callers (`x3lm`, `5a6t`, `3a9ci`, `gbvi9`, `64zbq`, `8wmnz`, `l6r7w`). |

The rest of the graveyard's own top-ten list is either already here (S3-FIFO caches, RaptorQ, leapfrog joins, the evidence ledger, and the fast hash table that Rust's standard library uses), needs unsafe code that this project forbids (epoch reclamation, sequence locks), or solves a problem that one machine does not have (SWIM membership).

#### Round 5: ask the running program

Round 4 let ideas compete. Round 5 started from three questions, each with an experiment that takes about a minute: what is on disk when the client hears "ok", what happens to real merges, and what is true when several clients push while the server is killed.

| | 1. Acknowledged means on disk | 2. Disk states from real traces | 3. Real merges decide the merge work |
| --- | --- | --- | --- |
| Problem, measured | The log with the new head is synced 0 times in a server's life | All crash tests kill a process, so a missing sync is invisible | 27 of 122 clean merges fail, none for the reason the plan put first |
| Method | Write-ahead rule and group commit (graveyard, storage sections) | Record writes and syncs, then build the states a file system may leave (ALICE, 2014; CrashMonkey, 2018) | Differential testing on histories instead of invented cases; Myers' diff storing only reachable cells |
| Experiment | System-call traces, one with `io_uring` off; copies with single files left behind | The same, plus half-finished checkpoints with random halves | 144 merges rebuilt from six repositories |
| Result | Three defects | They were found within an hour; `fg005b` with 14 kill sites could not see them | Two causes explain all 27; one fix already exists and is not the default |
| Plain alternative | One sync of the log: tried on copies, still loses pushes when the index is old | More kill tests: 36 random kills, 281 acknowledged pushes, nothing lost | Only switch to the compact diff: recovers 3 of 20 |
| Score | 5×5×4 / (2×1) = 50, tier S | 5×5×4 / (3×1) = 33, tier S | 4×5×3 / (2×1) = 30, tier S |
| Relevance, of 5 | 4.9 | 4.7 | 4.5 |
| Way in | Newer library first, then the safe setting everywhere, then exemptions | Optional suite, required once the three defects are fixed | New default profile; old names keep their behaviour |
| Budget and what happens at the limit | One sync costs 2.5 ms (p90 5.1 ms); eight per push about 11% | One minute per shard and a disk cap; stops and says so | Memory and work limits per merge and in total; above them a refusal that is not called a conflict |
| Cost of being wrong | Too few syncs: work is lost. Too many: milliseconds. So sync unless exempted. | A missed state: false confidence. So it prints what it does not cover. | A wrong clean tree costs trust, a refusal minutes |
| Calibration and trigger | None needed; the exemptions go if a new disk state loses data | The plain `kill -9` control must pass in every run | The target share is measured per release |
| Fallback | Sync every commit | Reports `unsupported` without a tracer | The profile can still be named |
| Proof that behaviour is unchanged | Same decisions, same bytes; only the moment of the sync moves | Test only | Same trees for every merge that works today |
| Target | 0 lost pushes; a single push at most 10% slower | Finds all three defects on the old commit | 98% of clean merges |
| Main risk | Declared finished after the first of the three fixes | A state that cannot happen raises a false alarm | Hostile input at the larger limits |
| Interference | With batching: one sync for many pushes. Measure batching only after this fix. | None | With the queue: many merges at once share one budget |
| To repeat it | Tables and steps in the beads | Same | Method and figures in `lzcdj` and `euhq1` |
| Existing code | `fsqlite` 0.4.13; `asupersync` stays at 0.5.0 | None that fits; the tracer is `strace` | `MyersCompact` and `builtin-attributes-v1` in this workspace |
| Papers | Known results, not reread for this round | Same | Same |
| Undo | One setting; the library version | Remove one manifest row | Old profile names stay valid; the bead lists each place that picks the default |
| Owner | `iq68j`, `9kt0k`, `owayu`, `00ziy` | `i3dqf` | `jom8r`, `euhq1`, then `lzcdj` |

**What held up.** Five clients pushed to three branches while the server was killed and restarted at random. In 36 kills and 281 acknowledged pushes nothing was lost, every branch history had a valid order, and the server was back within 0.6 s each time. The checker was tested by hiding one acknowledged push, and it noticed 6 of 6 times. This now belongs to the generated sessions (`2zmpv`).

**What was dropped.**

| Idea | Why |
| --- | --- |
| Make a single push faster | It takes as long as a push to stock Git over HTTP: 179 and 174 ms in SHA-1, 139 and 137 ms in SHA-256, inside the spread of the controls |
| A diff that needs only linear memory | No measured file needs more than 4.8 million cells; the compact form is enough |
| Rename detection as the first merge step | None of the 27 failures is a rename. The bead stays, at P2. |
| Sync the `-shm` index as well | A sync per commit, and a torn index would still be trusted |

### The December 18 defects G1–G14

| Defect | State now |
| --- | --- |
| G1 linkage and unsafe checks | Repaired in the checker source (`4q5r`). The strict mode is not used by any lane (gap 19). |
| G2 attack matrix | The three wrong rows and the stale exemption are corrected (`8agl`). |
| G3 doctor silent skip, G4 proxy tests | Closed (`ighk`, `ekeu`). My review found no remaining gap. |
| G5 text-search-only suites | They now run real tests. `esdx` awaits verification. |
| G6 compatibility ledger | Wired into the release driver. `p1rs` and `erh3` are open. |
| G7 missing MCP tools | Present, in operator mode (`rtqa`). |
| G8 portability gate | Passes. The bypass flag now appears only in the suite that tests for it. |
| G9 diverged remotes | Resolved: `main` and `master` match on both sides at `2685b0f9b`. `ivb5` is still open and blocks `osol`. |
| G10 spin loop, mutable deployment | Fixed in `main`. Live for frankengit since December 22, not for asupersync. |
| G11 stale blocking edges | Removed for `fg048c`, `fg088`, `fg090`, `fg051b`, `x2mv.4.84` and `osol`. |
| G12 degradation without callers | Used now for HTTP error replies. On six serving paths the result is discarded (`leoo5`). |
| G13 self-approval | Partly fixed (`iwv2p`). |
| G14 proofs, nightly, performance checks | Performance beads closed. The nightly advance follows the release. Two proof classes need work (gap 18). |

### How the beads were reviewed

The first set had 13 beads. The set has 63 now, all with the label `reality-check-2026-12-21`. The review prompt was applied five times to the first 51, once to the next four, and four times to the eight of ambition round 5. An independent reviewer did the second of those four and found 12 errors. The worst: the fix for the lost push would have looked finished while the push was still lost, one criterion asked for something that no version can do, and the merge change missed nine places that choose the default.

| Round | How | What it changed |
| --- | --- | --- |
| 1 | Every bead read in full; every path, line and symbol looked up | 27 beads corrected |
| 2 | A script checked each bead for tests, logs, a permitted twin and crash cases, and compared all with older beads | Missing tests and logs added, overlaps linked |
| 3 | The claims were run again on a live server | Three claims were wrong and are corrected |
| 4 | An independent reviewer tried to refute 14 beads | One was wrong as titled, several were corrected, two new defects filed (`7e4pl`, `n0x85`) |
| 5 | Everything reread. The upgrade rehearsal, the README trial, the live switch and the first required suites were run | Six new defects filed (`015yy`, `wu1kh`, `ui81z`, `vdsvz`, `07dbk`, `0tih0`) |

Before that scan, a pass of the checking scripts found nothing to change except line numbers that moved because fixes landed. The dependency graph has no cycle, and `bv` ranks the set without a warning. The seven delta-storage beads and four others are deferred until the first release passes.

After the fifth round, a scan of the code for unused parts and dropped errors led to one more bead (`petfr`) and a longer list in `leoo5`. A helper process was to do that scan. It stopped answering after a minute, and I noticed only hours later.

**What this shows about the method.** Reading found wrong details. Running the program found the defects: all six of the last round came from doing what a user or an operator does. The next check should start there. Round 4 of the plan bears this out: a program that did random things found two defects in minutes that all the reading had missed.

**Already in work.** Other agents have landed code for five of the beads since they were filed: `sd5kt` (`cc9ea032e`), `k9a94` (`263c8377e`), `doa10` (`864a130ae`), `fkbd4` (`0f24e2a60`) and `p8ei0` (`253d3fb27`). None is verified yet.

**My own mistakes in this pass, now corrected.**

- The quickstart suite was made required with an invalid gate, and then without its row in the reviewed bindings table. The release driver refused the profile from `4ede208aa` until `1593b04e4`.
- The first attempt at the live switch stopped on a sorting error in my backup script. It restarted the old server by itself after about ten seconds.
- I first published the public pages with the current generator, which the site's Worker cannot read. For about 15 minutes the page header showed new counts above old content.
- An earlier version of this plan said that no merge was possible for one person and that no script used the strict linkage switch. Both were wrong; see gaps 15 and 19.

### Limits of this assessment

- The closure sample was judged by reviewers against the code. I did not repeat all 29 judgements.
- Performance figures are the project's own recorded measurements, from several commits and machines. The storage breakdown was measured on December 22 on the live forge.
- Most live tests used debug builds. The first had an unknown revision; the faults that led to beads were repeated with a build of `0aa6090db`.
- The two new crash drills passed at `86395967d`. None of the three edited suites has a passing run yet: two failed because of gap 34, and the third was stopped when the shared temporary disk was full.
- The scan for unused parts compares names in the text of the code. It can miss an unused part whose name is common, and I searched by hand only the ones listed.
- MCP tools were not called one by one.
- The power-cut states were built by hand on copies, for `fsqlite` 0.4.10 and small repositories. No machine was switched off, and nothing here says how often such a state occurs. A file system that writes in order, as ZFS does, is less exposed.
- The merge sample is 24 random merges from each of six repositories. Four are by one author and have unusually large files. Histories with several merge bases and merges where one side changed nothing were left out. The issue tracker's folder was removed from the trees.
- The generated sessions ran over HTTP with one client at a time, mostly on tiny repositories, against stock Git 2.56.1 and not the pinned 2.54.0. They ended when the disk was nearly full.
- The storage table counts every object reachable from any ref in local clones on December 22. It estimates what whole-object storage would hold; only the first forge was measured on disk.
- "No bead" means that searches of titles, descriptions and acceptance text found none.

---

## December 18, 2026 — release decision and bridge plan at `05c463fae` (audited across `5a04617b0` → `d0027365d` → `05c463fae` → `7f11ac7fe`)

**Hold the pre-1.0 single-node release; full 1.0 remains materially distant.** Between December 14 (`80d0290db`) and December 18 (`d0027365d`, plus subsequent commits through `7f11ac7fe`), **374 commits** landed on `main` and cleared the single-node suite-discovery structural error: `scripts/e2e/run_all.sh --profile single-node --list` now exits `0` with all **58/58 required suites** present and **0 unregistered**, and `scripts/verify_release_single_node.py --graph-only --skip-prereqs` now exits `3` (`dormant_open_owners`, `45/45` owners reached, `9` open). Yet forensic inspection of every crate, registry, and newly landed suite plus live execution exposed **14 concrete gate-integrity, security, branch-hygiene, and proof-theater defects (G1–G14)** — including a **live-failing CLOSED required G0 suite (`harness_portability.sh`, exit 1, 52/55)**, a **429-ahead / 20-behind `main <-> origin/main` split-brain** (`f2a0cd7f9`, 14 unique ~11k-LOC commits missing from local `main`; was `408`-ahead at `d0027365d`), **two active live dogfood outages** (stale `HTTP 405` page refresh from systemd executing mutable `/data/projects/frankengit/web` against Dec 8/9 binaries + a **91.2% CPU / 934+ CPU-min infinite spin-loop & fsync storm** in `index_maintenance` on `frankengit-forge-asupersync`), a **degraded RCH build fleet** blocking `./scripts/verify.sh docs`/`constitution` with exit `120`, **catastrophic production storage/wire amplification (`189.58x` agent-driven / `31.01x` all-12 / `22–26x` clone wire bloat)**, **unwired parallel combining (`MAX_CONCURRENT_WRITERS=1`, `FlatCombiner`/`fgit-witness` 0 production callers)**, **zero native TLS outside SSH**, and **76 active zero-overlap Dec 18 bridge & Ambition Rounds 1–5 beads** (`42 + 34` across the two coordinated bridge lanes, with `6` concurrent exact duplicates cleanly `deferred` and `0` graph cycles) covering all `G1–G14` gate-integrity/live-outage/split-brain defects, Wave 2–4 scale/crypto/ecosystem gaps, and compiled Alien-Artifact / Alien-Graveyard contracts `A1–A16` with paired companion E2E verification campaigns.

This in-place refresh supersedes the December 14 release counts, code-wiring snapshot, and work order while retaining the December 14, December 11, December 3, November 26, and October 30 sections intact below for comparison. **Consumer:** release owner, independent batch verifier, and active swarm implementers. **Feature gated:** pre-1.0 `single-node` release (`./scripts/verify.sh release-single-node`) and Plan §49 1.0 delivery. **Deletion / retirement condition:** retire this December 18 section once a clean, revision-bound candidate passes the repaired gate-integrity & portability controls, reconciles `origin/main`, closes all 45 kept single-node owners honestly, and updates the live dogfood installation via immutable deploy slots.

### Direct answers to the five reality-check questions

1. **Where are we really against the README and comprehensive plan vision?** Roughly **69% by post-bridge bead count** (`677/903` live pre-bridge, `677/985` live post-bridge across `1,010` total JSONL records including 25 tombstones), **~75–85% on single-node core engine implementation**, **~35–45% on full Plan §49 1.0 vision**, and **0% shipped** (public GitHub Releases API returns `[]`; `./scripts/verify.sh full` and `release` remain unconditional exit-3 `refuse_dormant`; live `frankengit.com/forge/frankengit/` is 430+ commits stale with `frankengit-forge-pages.service` failing every 15 min on `HTTP 405`).
2. **What genuinely works end-to-end vs. only in library code / stubs / deliberate stops?**
   - *Genuine working vertical slices:* Pure-Rust Git object/pack/delta/DEFLATE, SHA-1 & SHA-256 dual-hash, Smart HTTP & native SSH upload/receive, `FsqliteAuthorityStore` CAS/RCR/outbox/incarnation, native issues/PRs/reviews/milestones/discussions/webhooks/DNS-rebinding guard (`fg046`), TreeFS sparse materialization, trusted-local workflows & merge queue (`fg083b`), signed backup/restore & RaptorQ drills, `fgit-atp-git` TCP multipath + `fgit-statistics` telemetry, `fgit-exchange` (`fg evidence` + protected-branch check tightening), static forge viewer (`112/112` Bun tests), and zero-unsafe discipline (`67/67` crate roots `#![forbid(unsafe_code)]`, `0` `todo!()`/`unimplemented!()`/`unsafe`/`Command::new("git")`).
   - *Library/test-only or broken/stubbed:* `fgit-policy::degradation` (`0` production callers), `fgit-txn::FlatCombiner`/per-core `lanes` (`0` production callers, `MAX_CONCURRENT_WRITERS=1`), `fgit-projection` (notification inbox only, zero issue/PR/search read models), `fgit-witness` (`0` production callers), `fgit-object-store` (`TlsTransportNotAdmitted`, `0` dependents), `fgit-runner` (`TrustedHostOnly`, null `BuildInputCapsule`), `fgit-release-attempt` (26-line `--release-gate-probe`-only stub), `fgit-tui`/GraphQL/Packages-OCI (`0` production code), `GRAPH-007` (reads `0` `IntentRun`s/leases/effects), `execute-ecc` (self-minted `VerifierAttestation { upheld: true }` on seeds `100`/`200`).
3. **What are the biggest gaps blocking real adoption or release?** (a) Hard **52/52 `verification_debt` deadlock** (0 closures across 375+ commits, 9 stale 15–40d `in_progress` slots, ~19 off-tracker commits); (b) live-failing CLOSED G0 gate `harness_portability.sh` (`52/55`, exit 1); (c) `main <-> origin/main` `[ahead 430, behind 20]` split-brain (`408` at `d0027365d`); (d) live dogfood `HTTP 405` + `91.2%` CPU `index_maintenance` spin-loop; (e) gate-integrity/anti-theater holes `G1–G7` + stale 80d `rework` (`fg019c`, `fg046b`, `0zjt`/`fg035`) + stale OD-1 `fg048c` transitive blocking edges; (f) `189.58x`/`31.01x` storage amplification, `22–26x` clone wire bloat, `16,384` forge-position cliff, zero native TLS, and degraded RCH fleet.
4. **How accurately do the existing beads cover those gaps?** **Incompletely before today's bridge:** all 9 single-node owners and major Wave 2–4 epics existed, but **31 baseline gaps had NO bead (`NO_BEAD`)** — including the live CPU spin-loop, live-failing G0 `harness_portability.sh`, `origin/main` split-brain, OD-1 `fg048c` transitive deadlock, all 7 gate-integrity defects `G1–G7`, `fgit-policy::degradation` 0-caller gap, `execute-ecc` verifier bypass & `GRAPH-007` mismatch, orphaned `HIST-05` + `HIST-04..08`, 50-crate nightly fallout, immutable deploy slots, remaining 5 `perf_targets.py` oracle gaps, `sha1dc`, `fgit-pack` adaptive/winnowing, and `NEG-049` striping — plus Ambition Rounds 1–5 escalated architectural/math contracts `A1–A16`. All **76 active Dec 18 bridge & ambition beads** (`42 + 34` across the two coordinated bridge lanes, `6` duplicates cleanly `deferred`) are now explicitly tracked with zero overlap and zero cycles.
5. **What is the optimal prioritized work order?** **Wave 0** (unblock RCH fleet, drain `52/52` verification debt & reclaim stale `in_progress` zombies, reconcile `origin/main` [`ivb5`], fix G0 `harness_portability.sh` [`vk0o`], fix live CPU spin-loop [`btmb`] & deploy slots [`85na`/`znx5`], clear OD-1 `fg048c` edges [`ffep`], fix 80d-stale `fg046b`/`fg019c`/`0zjt`) → **Wave 1** (close all gate-integrity/anti-theater/security holes `4q5r`, `8agl`, `ighk`, `ekeu`, `esdx`, `p1rs`, `erh3`, `blik`, `rtqa`, `ig0k`, `pgej` + independent joint campaigns `7sqj`, `osol`, `k8eq`) → **Wave 2** (break storage/wire/writer/16,384/RaptorQ cliffs `6tv6`, `sv9k`, `738g`, `auyv`, `zy8q.51`, `x2mv.4.9`, `x2mv.4.7`, `cr3p`) → **Wave 3** (`sha1dc` `6e92`, Lean `HIST-04..08` `l2ft`+`3wzm`, TLS, hostile CI, `fgit-projection`, `fgit-tui`) → **Wave 4** (D2 `rs36`, cross-repo dedup `pj3v`, D-WEB `tapj`, autonomous merge `ckw6`, DSR matrix, second-host DR).

### Delta since December 14 (`80d0290db` → `d0027365d`)

| Dimension | December 14 (`80d0290db`) | December 18 (`d0027365d`) | Brutal Reality |
| --- | ---: | ---: | --- |
| Commits since prior cut | — | +353 commits | High commit velocity, **0** of the 9 single-node owners closed. |
| Git divergence (`main...origin/main`) | Not measured | **`[ahead 429, behind 20]`** (`408` at `d0027365d`) | All 14 non-merge commits on `origin/main` (`f2a0cd7f9`, ~11k LOC: web GitHub OAuth, plane sessions/PATs, principal lifecycle, admission perf) are missing locally; 3-arg `merge-tree` shows 10 conflicted files (31 hunks). |
| Kept `single-node` owners open | 9 of 45 | 9 of 45 | Commits landed off-tracker for 5 (`fg051b`, `fg083b`, `fg088`, `fg090`, `.4.84`), none transitioned out of `open`; `fg046b` script is **guaranteed red**; `fg019c` untouched 80d; `fg035` still dormant; `fg051b` & `fg090` still transitively blocked by superseded OD-1 `fg048c`. |
| Required `single-node` scripts absent / failing | 7 of 58 absent | **0 absent; 1 CLOSED G0 gate FAILING LIVE** | Discovery fixed (`run_all.sh --profile single-node --list` exit `0`, manifest `5704e050...`, bindings `9a84b4c7...`). **However**, closed required G0 suite `harness_portability.sh` **FAILS LIVE (exit 1, 52/55)**; 29/58 required suites hardcode `RCH_CARGO_WRAPPER_BYPASS=1`; 2 required suites are `grep -qF`-only; 1 is `--list`-only; `doctor_evidence.py` silently skips `authority.fsqlite`; `degradation_matrix.py` uses synthetic proxies for 9–10/12 rows. |
| Undeclared siblings in claimed areas | 9 | **0** | `d00k` (`93802d627`) reconciled all 9 (`raptorq_hardening_e2e` required; 8 optional; `docs/SINGLE_NODE_RELEASE_PROFILE.md:47` still says 113 optional vs 117 actual; `single-node.tsv:81` has trailing-dot typo `x2mv.4.8.`). |
| Tracker records (live / closed / debt) | 877 / 677 / 42 | **985** (1,010 w/ 25 tombstones) / 677 / **52** (`35 batch_pending` + `17 in_progress` at `7f11ac7fe`) | `verification_debt` at hard ceiling (`52/52`, remaining `0`), `in_progress` at `17/20` (fails `.4.82` AC1 `<16`), **9 stale 15–40d `in_progress` + 7 stale 80d `rework` slots**, ~19 Dec 17–18 commits landed off-tracker. |
| Live `frankengit.com/forge/frankengit/` | Failing visibility check | **Stale since `2026-12-14` + 91.2% CPU spin-loop** | `frankengit-forge-pages.service` fails every 15m (`HTTP 405` on `/api/v1/visibility`) because systemd runs mutable `/data/projects/frankengit/web` against Dec 8/9 binaries; `frankengit-forge-asupersync` (`PID 2508788`) burned **934+ CPU-min** looping on `Budget("index files")` every 4–8s with an fsync storm. |
| Public GitHub Releases API | `[]` | `[]` | Zero shipped releases; `./scripts/verify.sh full` and `release` remain unconditional exit-3 `refuse_dormant`. |
| Build fleet (`rch status`) | `RCH-E413` on Oct 21 | **Degraded** (`17%` build pass rate, `14/15` workers untracked, `ovh-b` `RCH-E330 free 0 B`, `ovh-a` `RCH_SYNC_LIVE_CHECKOUT_REFUSED`) | `./scripts/verify.sh docs` and `constitution` exited `120` via RCH; prebuilt Dec 13 `fgit-registry-check` diagnostic exited `0`. |

### Live execution observations at `5a04617b0` (explicit provenance limits)

All live runs below were executed on the shared Linux x86\_64 host (`rustc 1.100.0-nightly 908501772 2026-08-30`, pinned `nightly-2026-08-31`). The working tree contained active peer edits (`crates/fgit-cli/src/mcp/mod.rs`, untracked `mcp_*` campaign files, `.beads/issues.jsonl`, and stray `node/` + `MissingCanonicalObject`). Native `fg` runs used an existing Dec 18 debug executable (`/data/ssd/work/frankengit-targets/tanbluff_ag/debug/fg`, SHA-256 `18f9d038c2f73ba3417014108233ee4376fc169cfc9e648548bc07de2d523643`) whose exact build revision is unverified; **no result below qualifies a clean release artifact**.

| Check / suite | Result | Concrete observation and limit |
| --- | --- | --- |
| `./scripts/license_gate.sh` | **PASS (exit 0)** | `LicenseRef-MIT-OpenAI-Anthropic-Rider`, `osi-approved: no` consistent across checked surfaces. |
| `cargo fmt --all -- --check` | **PASS (exit 0)** | Zero formatting diffs across the workspace. |
| `scripts/e2e/run_all.sh --profile single-node --list` | **PASS (exit 0)** | All 58 required suites discovered; 0 missing; 0 unregistered. |
| `python3 scripts/verify_release_single_node.py --graph-only` | **DORMANT (exit 3)** | `outcome=dormant_open_owners`, `owners_reached=45/45`, `owners_open=9`, `suites_missing=0`, `manifest_digest=5704e050...`. |
| `./scripts/verify.sh docs` & `constitution` | **BLOCKED (exit 120)** | RCH selected `ovh-b` which refused cold upload with `RCH-E330` (`free 0 bytes`, `local_fallback_allowed: false`); `14/15` workers lack repo convergence. |
| Prebuilt Dec 13 `fgit-registry-check` (`docs`/`constitution`/`claims`) | **PASS (exit 0, diagnostic)** | Accepted 526 Markdown files, 623 registry rows, 3,795 Rust files, and all 36 SHA-256 bindings in `claims.tsv`. Diagnostic only (stale Dec 13 checker binary, cached linkage note). |
| `python3 scripts/test_verify_release_single_node.py` | **PASS (26/26, 70.7 s)** | All 26 single-node profile driver unit/control tests passed (up from 22 on Dec 14). |
| `test_perf_targets.py` | **PASS (54/54, 1.86 s)** | All 54 performance-oracle and semantic-mutation tests passed (up from 4 on Dec 14). |
| `cd web && bun test` (Bun `1.4.5`) | **PASS (112/112, 8,269 expects, 22.6 s)** | Covers `t4u1` private visibility diagnostics, `ztev` skew/recovery probe, and `vfy8` viewer snapshots. |
| `FGIT_PROOF_BRIDGE_BIN=... bash proofs/fg041/check.sh` | **PASS (exit 0); `--dpor` FAIL (exit 1)** | Base Lean `v4.32.0` replay passed (8 traces, `Vectors.lean` 11,330 B) using prebuilt `whiteowl` bridge; `--dpor` failed (`Unknown identifier trace_dpor_conflict_first_wins`) because that older bridge predates `DporRace.lean:79` and RCH blocked rebuilding a fresh bridge. |
| `FG_BIN=... scripts/one_node_bringup.sh` | **PASS (exit 0, 24 s)** | Empty-repo `init` -> `doctor` -> bounded `serve` (236 B) -> `export` (32 B). |
| 8-suite live E2E batch (`run_all.sh`) | **6/8 PASS, 2/8 FAIL (exit 69)** | Passed: `calm_conformance`, `settled_decisions_gate`, `storage_maintenance_e2e`, `scoped_event_feed`, `verified_blob_http`, `authority_companions` (89 assertions). Failed fail-closed with exit `69` (`FGIT_ORACLE_UNAVAILABLE`): `tag_lifecycle`, `raptorq_hardening_e2e` because pinned `git-2.54.0` is absent from `~/.cache/frankengit/git-oracle`. |
| 4 newly landed single-node suites (`doctor_evidence`, `adr0010_reconciliation`, `merge_queue_races`, `degradation_matrix`) | **4/4 REPORTED PASS (72 assertions, 172 s)** | **CAUGHT LIVE SILENT-SKIP BUG:** `fg051b_doctor_report.json` (`sha256: 0b58d710b1e854f1e5219947767271ee5965d2745fbc29bd70506e6256aea926`) passed while completely omitting `corrupt_authority_detected` and `restored_authority_clean` in BOTH SHA-1 and SHA-256 because `find_sqlite_file()` looks for `.sqlite`/`.db` instead of `authority.fsqlite`! |
| `scripts/e2e/suites/harness/harness_portability.sh` (CLOSED G0 required suite) | **FAIL (exit 1, `52/55`)** | Run `20261218T222955Z-1114311-fd300b04` failed `FG-000A-PORT-019` (98 scripts / 14 required single-node suites invoking `python3`/`jq`/`awk`), `FG-000A-PORT-020` (15 scripts / 2 required suites `first_clone.sh` & `ssh_transport_security.sh` shelling to host `git`), and `FG-000A-PORT-036` (orphan `scripts/e2e/live/push_bench_github.sh`). `bare_exit_reads == 0` (ready to promote `PORT-035`). |
| 8 other required `static-check` suites (`calm_conformance`, `license_consistency`, `settled_decisions_gate`, `harness_json`, `harness_mechanics`, `doc_equivalence`, `policy_rollout_replay`, `protected_refs_breakglass`) | **8/8 PASS (279 assertions)** | Direct runs at `5a04617b0` passed (`10+22+9+21+167+14+15+21`); note `policy_rollout_replay` and `protected_refs_breakglass` are `grep -qF`-only (G5). |
| `scripts/tests/verify_test.sh` & `scripts/check_toolchain_bootstrap_links.sh` | **PASS (`76/76` + exit 0)** | All 76 verify-script harness tests (`46+12+12+6`) and bootstrap link checks (`nightly-2026-08-31`) passed cleanly. |
| 12 Python oracle/helper `unittest` suites | **PASS (`101/101`)** | `test_perf_targets` (54), `test_candidate_rehearsal_reader` (9), `test_operator_interrupted_recovery_oracle` (7), `test_cross_tenant_oracle` (5), `test_cold_under_load` (4), `test_push_hosted_topology` (4), `test_push_github_compare` (4), `test_policy_degradation_matrix` (4), `test_compat_ledger` (4), `test_adr0010_reconciliation` (3), `test_doctor_evidence` (2), `test_workflow_merge_queue_races` (1). |
| `node scripts/verify_js.mjs runtime` | **FAIL (exit 3)** | `js_runtime_version_mismatch`: expected pinned Node `26.8.1`, host has `26.14.0`. |
| Workspace static safety & stub scan (`2,708` `src/*.rs`) | **PASS (0 violations)** | `67/67` crate roots declare `#![forbid(unsafe_code)]`; `0` `todo!()`, `0` `unimplemented!()`, `0` `unsafe` blocks/fns, `0` `extern "C"`, `0` `Command::new("git")`; `36/36` `claims.tsv` SHA-256 digests match. |

### Fourteen newly discovered gate-integrity, security, branch-hygiene, and proof-theater defects (G1–G14)

These defects violate `AGENTS.md` §16.3 (RH-1 gate self-weakening, RH-2 proof-class inflation, RH-5 tautological/vacuous tests) and must be closed before any single-node or 1.0 claim can be trusted:

1. **G1 — Constitutional checker native-linkage & transitive-unsafe blind spots ([`tools/registry-check/src/enabled_macros.rs`](../tools/registry-check/src/enabled_macros.rs#L824-L878), [`main.rs`](../tools/registry-check/src/main.rs#L3551-L3552), [`VERIFY_SPEC.md`](../VERIFY_SPEC.md#L93-L113)):**
   - `check_native_linkage_policy` fails OPEN (exit `0` with only a note) when compiled build-script outputs are absent, AND only inspects three `ffi_policy` strings (`no_foreign_engine_declared`, `no_ffi`, `host_assembled_stack_stub_no_foreign_engine`). It silently **ignores** `blake3`'s `host_assembled_native_default;_pure_rust_forced_workspace_override`, `asupersync`'s `no_foreign_runtime`, 29 `os_abi_shim_no_foreign_engine` rows, `no_native_provider`, and `prohibited`. A broken `blake3` `pure` override linking C/ASM would pass `constitution`.
   - `check_unsafe_ledger_policies` (`main.rs:4721-4920`) counts `unsafe_tokens` in every transitive crate and **never asserts on `unsafe_tokens`**.
   - `extern "C"` scan misses `extern "C-unwind"`, `extern "system"`, and `#[link(name = ...)]`; subprocess scan matches only literal `"Command::new(\"git\")"` / `"Command::new(\"libgit2\")"`; `crate_layers.tsv` allows 3 L3 crates (`fgit-atp-git`, `fgit-compaction`, `fgit-runner`) to list `L3` in `allowed_dependency_layers`; `VERIFY_SPEC.md` §5.2 still falsely claims 5 already-implemented checks are "not yet enforced".
2. **G2 — `registries/attack_matrix.tsv` semantic misroutes and stale `ATK-018` exemptions:**
   - **3 outright misroutes** (0% overlap with described threat): `ATK-011` (Webhook SSRF & DNS rebinding) points to `scripts/e2e/suites/security/submodule_nondelegation.sh`; `ATK-013` (private-code snippet leakage, query fanout DoS, mixed-generation cache) points to `crates/fgit-admission/tests/pinned_snapshot_toctou.rs`; `ATK-015` (peer equivocation, CRDT LWW on protected refs, schema skew rollback) points to `crates/fgit-admission/tests/receive_admission_adversarial.rs`.
   - **7 partial-coverage mismatches** where 1–2 advertised attack classes are absent from the mapped file: `ATK-001`, `ATK-002`, `ATK-004`, `ATK-009`, `ATK-010`, `ATK-012`, `ATK-014`, `ATK-016`.
   - **`ATK-018` stale exemption:** `scripts/e2e/suites/security/resource_ceilings.tsv:27-33` hardcodes `7` `non-admitted` surfaces (`workflow-yaml`, `package-parser`, `webhook-payload`, `atp-transfer-block`, `lfs-pointer`, `policy-language`, `api-body`) claiming no production parser exists in this checkout, and `resource_ceilings.sh:74` asserts `7` — even though those parsers now exist in production crates.
3. **G3 — Live-proved silent-skip bug and Python-synthesized schema in `FG-051b` ([`scripts/e2e/helpers/doctor_evidence.py`](../scripts/e2e/helpers/doctor_evidence.py#L217-L221)):**
   - `find_sqlite_file()` filters on `.sqlite`/`.db`, missing FrankenGit's `authority.fsqlite`; `if sqlite_file is not None:` (`:375`) silently skips `corrupt_authority_detected` and `restored_authority_clean` in live runs (proved in `fg051b_doctor_report.json` above). Similar conditional skips guard incarnation and object corruption (`:340, 353`).
   - `make_finding()` (`:110-134`) synthesizes `code`/`severity`/`claim_class`/`remediation`/`non_claim` in Python rather than reading native `fg doctor --json` output; `--help` checks cover only 10 verbs and ~5/20 subsystems; `:871-890` runs its "live concurrent" check sequentially.
4. **G4 — Synthetic proxy inflation in `FG-088` ([`scripts/e2e/helpers/policy_degradation_matrix.py`](../scripts/e2e/helpers/policy_degradation_matrix.py#L541-L865), [`crates/fgit-node/tests/degradation_matrix.rs`](../crates/fgit-node/tests/degradation_matrix.rs#L1152-L1170), [`registries/degradation_modes.tsv`](../registries/degradation_modes.tsv#L15-L18)):**
   - 9–10 of 12 degradation classes in `policy_degradation_matrix.py` substitute unrelated proxies while stamping BOTH `"embedded": "pass"` and `"hosted": "pass"` (`DEG-001` runs read-only server without `--allow-receive`; `DEG-003/006` run `if dpath.exists(): rmtree` on dirs never created; `DEG-004` runs `git ls-remote`; `DEG-007` runs HTTP `git clone`; `DEG-008` runs non-FF push; `DEG-009` passes `--authority-retry-policy fixed`; `DEG-010` "Runner compromised" sends invalid `Bearer ffff...` to `GET /info/refs`; `DEG-012` passes wrong `--expected-incarnation`).
   - Rust `deg_011` (`degradation_matrix.rs:1152-1170`) is a `fs::read_to_string().contains("UnavailableTargetStep")` file grep; `degradation_modes.tsv` rows `DEG-009` and `DEG-012` cite production `.rs` files containing **zero** `#[test]` functions.
5. **G5 — Hollow `grep -qF`-only and `--list`-only required suites in `single-node.tsv`:**
   - `scripts/e2e/suites/policy/policy_rollout_replay.sh` and `scripts/e2e/suites/policy/protected_refs_breakglass.sh` (the sole compatibility producer for `GCM-051` Branch protection!) never compile or execute code — they only `grep -qF '<test_name>'` in `.rs` files.
   - `scripts/e2e/suites/account_security/auth_recovery_races.sh:34` executes `cargo test ... reauth:: -- --list` instead of running the tests.
   - `scripts/e2e/suites/security/webhook_ssrf_corpus.sh:359` (`FG-046b`) is **structurally red**, asserting deleted test `webhook_duplicate_delivery_reports_duplicate_suppressed ... ok` while `:81-268` still accept any nonzero CLI exit without checking typed refusal causes (despite `db24924b4` already landing typed Rust SSRF/DNS-rebinding tests under `fg046`).
6. **G6 — `FG-090` compatibility ledger unwired from release gates & `GCM-035` / 16-row single-node disconnect:**
   - Neither `fgit-release`, `scripts/verify.sh release`, nor `scripts/verify_release_single_node.py` invokes `compat_ledger`.
   - Of 31 `single-node,v1-full` rows in `registries/compatibility_ledger.tsv`: `GCM-035` (*Archive generation*) has `producer_suites=none` (permanently blocking release), **16 rows have zero `required` producers** in `single-node.tsv`, `GCM-053` (*Releases and assets*) leans on DSR's `dsr_release_contract.sh` instead of forge releases, and only 3 are fully required (one of which is `grep -qF`-only `GCM-051`).
7. **G7 — `p7sa` (`3d2685cea`) missing MCP wiring and half-covered crash matrix:**
   - `crates/fgit-cli/src/mcp/` has **zero callers** for `execute_agent_run_trusted_local_in`, `recover_agent_execution_in`, or `collect_agent_situation_in` (violating AC5); `scripts/e2e/suites/agent/execution_orchestrator.sh:33-37` checks CLI wiring by `grep`ping `.rs` files without running `fg`; and AC2 tests only 3 of 6 required crash stages (omitting irreversible start, output staging, and check recording).
8. **G8 — Live-failing CLOSED G0 gate `harness_portability.sh`, 29/58 `RCH_CARGO_WRAPPER_BYPASS=1` scripts, and `single-node.tsv:81` typo (`frankengit-harness-portability-g0-repair-vk0o`):**
   - `scripts/e2e/suites/harness/harness_portability.sh` (`frankengit-fg000a-e2e-harness-4ci` [CLOSED]) exits `1` live (`52/55`: `PORT-019` 98 scripts / 14 required suites, `PORT-020` 15 scripts / 2 required suites `first_clone.sh` & `ssh_transport_security.sh` shelling to host `git`, `PORT-036` orphan `scripts/e2e/live/push_bench_github.sh`). Meanwhile `bare_exit_reads == 0` meets the exact promotion condition for `PORT-035`, 29 of 58 required suites violate `AGENTS.md §16.2` by hardcoding `RCH_CARGO_WRAPPER_BYPASS=1`, and `single-node.tsv:81` has a trailing dot `frankengit-root-doctrine-x2mv.4.8.`.
9. **G9 — Severe `main <-> origin/main` `[ahead 430, behind 20]` split-brain (`408` at `d0027365d`) & dirty root artifacts (`frankengit-reconcile-origin-main-divergence-ivb5`):**
   - `git cherry -v main origin/main` proves ALL 14 non-merge commits on `origin/main` (`f2a0cd7f9`, ~11k LOC: web GitHub OAuth & session revocation, plane-channel sessions/PATs/agent credentials, principal reactivation/deprovisioning, admission borrowed-ref-map perf, MCP native ref bytes, hidden-ref staging) are missing from local `main`; 3-arg `git merge-tree` reports 10 directly conflicted files (31 hunks) + schema regeneration; stray root files (`MissingCanonicalObject`, Dec 9 `node/`, 56 MB `.playwright-mcp/`) break clean-checkout lanes.
10. **G10 — Live `91.2%` CPU spin-loop & fsync storm in `index_maintenance` + mutable checkout deploy coupling (`frankengit-index-maint-refusal-backoff-btmb`, `frankengit-decouple-live-forge-deploy-slot-85na`):**
    - `crates/fgit-node/src/bin/index_maintenance/backend.rs:36-78` flattens deterministic snapshot budget refusals (`Budget("index files")`/`Budget("files")`) into untyped `AttemptFailure::Refused(String)` and `fg-index-maintain.rs:522-536` calls `progress.save()` (fsync storm) and immediately re-traverses the unchanged commit forever (`934+ CPU-min` observed live on `frankengit-forge-asupersync` PID `2508788`). Separately, `frankengit-forge-pages.service` runs `bun src/viewer/generate.ts` directly out of mutable `/data/projects/frankengit/web` against Dec 8/9 binary slots, guaranteeing recurring `HTTP 405` outages whenever viewer APIs evolve.
11. **G11 — Stale pre-OD-1 `fg048c` transitive blocking chains on kept single-node owners (`frankengit-retire-stale-od1-fg048c-edges-ffep`):**
    - Permanently `blocked` pre-OD-1 `frankengit-fg048c-fastapi-admission-hogb` STILL transitively blocks BOTH `FG-051b` (`-> fg051a -> fg048 -> fg048c`) AND `FG-090` (`-> x2mv.1.2 -> x2mv.1.1 -> fg048c`), while `FG-088` blocks on `fg065-hosted-ops-fsai -> fg036-distributed-ejy -> fg036b-distributed-faults-3ab [excluded]` (missed by `frankengit-pss8`).
12. **G12 — Zero production callers for `fgit-policy::degradation` + Rust `FG-090` split-brain + fake `derived-index-store/marker` wipe (`frankengit-eliminate-fg088-fg051b-proxy-theater-blik`, `frankengit-gcm035-archive-suite-compat-gate-erh3`):**
    - `crates/fgit-policy/src/degradation.rs` (905 LOC) has **0 production callers** in `fgit-node`/`fgit-admission`/`fgit-cli`; `doctor_causal_matrix.rs:344-351` creates and deletes an empty dummy `derived-index-store/marker` instead of a real index; `compat_ledger.sh` executes a 1,483-LOC Python reimplementation rather than native Rust `fgit_evidence::compat_ledger` + FG-055 `EvidenceRecord`s, and `tools/registry-check/src/main.rs:1989-2015` (line `2005`: `if suites != "none"`) allows `producer_suites=none` on active `required-v1` rows.
13. **G13 — Self-minted `VerifierAttestation` (`upheld: true`), hardcoded `PrincipalId([0x52;16])`, `native/situation.rs` error swallowing, and dishonest `GRAPH-007` (`frankengit-harden-agent-ecc-verifier-graph007-ig0k`):**
    - `crates/fgit-cli/src/agent_tasks/native/execution.rs:159-165` self-issues capability chains and hardcodes `VerifierAttestation { ..., upheld: true }` on synthetic seeds `100`/`200`; `crates/fgit-node/src/agent_execution.rs:1157` hardcodes `PrincipalId([0x52; 16])` with 0 CLI callers for `publish_capability_revocations_durable_in` and `abort_agent_execution_reservation_in`; `native/situation.rs:72-112` hardcodes `refs/heads/main`, `full_authorized()`, swallows errors, and emits `"not_observed"`; and **`GRAPH-007`** (`crates/fgit-node/src/graph_views.rs:1641-1873`) reads ONLY `agent_credentials` + first 100 issues/PRs (`0` `IntentRun`s, `0` `NativeTaskStore` leases, `0` `EffectJournal`s — contradicting `registries/graph_views.tsv`).
14. **G14 — Orphaned Lean `HIST-05`, 48-package untested `x2mv.4.84` nightly advancement, and 5 remaining `perf_targets.py` oracle gaps (`frankengit-lean-proof-bridge-hist04-hist05-l2ft`, `frankengit-nightly-advancement-50crate-fallout-pgej`, `frankengit-harden-perf-targets-oracle-gaps-auyv`):**
    - `COVERAGE_INVENTORY.md:49` & `crates/fgit-proof-bridge/src/inventory.rs:109-114` cite CLOSED `x2mv.4.47` as owner of `HIST-05` with zero fail-closed check in `fgit-proof-bridge-gen check-inventory`; `x2mv.4.84` tested only 2 leaf crates (`fgit-types`, `fgit-deflate`), left 48 packages untested on 109-day-old `nightly-2026-08-31`, and missed 3 hardcoded script pins (`verify_selected_cargo_fixture_sources.py:164`, `doctor_evidence.py:489`, `compat_ledger.py:970`); and `perf_targets.py` still tests only 36 unpaginated/pooled entries (`0.22%` of `16,384`) for `PERF-007`, omits forge issue/PR readback in `PERF-009`, times `PERF-001` through Python `CloneMeter`, captures only 1 cold sample (0 incremental) for `PERF-008`, and omits `independent_replay.sh` from `verify.sh perf`.

### Architecture, scale, and vision reality (75% pre-bridge / 69% post-bridge bead closure vs ~35–45% end-to-end vision delivery)

- **Workspace closure (`41/49` crates reachable from `fgit-cli`):** 8 crates sit outside (`fgit-object-store` [orphaned, `TlsTransportNotAdmitted`], `fgit-runner` [unlinked from `fgit-node`/`fgit-cli`, `TrustedHostOnly`, `output_store` 0 callers], `fgit-porcelain` [unlinked], `fgit-witness` [unlinked — sole caller of `fgit_statistics::RetryBackoffController`], `fgit-slo`, `fgit-benchmark`, `fgit-lab`, `fgit-proof-bridge`). Inside the linked 41 crates, major subsystems remain unwired in production:
  - **`fgit-txn`**: `FlatCombiner` and per-core append-only `lanes` have **0 production callers** (`MAX_CONCURRENT_WRITERS = 1` at `crates/fgit-node/src/lib.rs:7007`; push throughput collapses above `262–281 pushes/min` with `p99 7.67 s` and zero backpressure shedding, `NEG-051`; `fgit-node/src/node_lanes.rs` is only a per-route `OneNode` handle mutex pool).
  - **`fgit-projection` (`sqlmodel-frankensqlite`)**: Wired into **exactly 1 production file** (`crates/fgit-node/src/treefs_workspace/notifications.rs`); zero repo/ref/PR/issue/discussion/search/graph read models consume it.
  - **`fgit-runner`**: Sole non-test `ContainmentSubstrate` (`ProcessSubstrate::launch`, `crates/fgit-runner/src/lib.rs:1148-1152`) returns `TrustedHostOnly`; `crates/fgit-node/src/treefs_workspace/trusted_workflow/artifacts.rs:579` and `artifacts/logs.rs:252` hardcode `build_input_capsule_id: null, check_receipt_id: null, cache_reuse_authorized: false` (`artifacts/retained.rs:257-259` rejects non-null); `fgit_runner::output_store` (receipt/quarantine custody) has 0 production callers.
  - **`fgit-node::OneNode::refine_source_initial_local_in` (`fgit-graph::refinement`)**: `crates/fgit-node/src/source_retrieval/context/refinement.rs:85` has 0 production callers outside `#[cfg(test)]` (`semantic_refinement: false`); no D10 embedding/reranker model is wired.
  - **`fgit-tui` (`ftui`)**: Does not exist under `crates/`; `DEP-236..256` remain `specified`; `fg094a` was prematurely closed.
  - **Zero native TLS outside SSH**: `fgit-object-store`, `webhook/transport.rs`, `notification_delivery/push_digest.rs`, and `notification_delivery/smtp.rs` all refuse `https://`/`smtps://`/`STARTTLS`; `serve-http` is plaintext HTTP; `serve-atp`/`fetch-atp` is plaintext TCP with a static SHA-256 bearer header.
- **Storage & wire amplification (`NEG-053..055`, `NEG-058`):** Production still stores whole uncompressed objects (`31.01x` all-12 median, **`189.58x` agent-driven median**, `677.72x` predicted `asupersync`, `10.42x` dogfood `PERF-010`). `zy8q.51` and `zy8q.13` have 0 LOC; `fgit-pack/src/writer.rs:413` still hardcodes `FIXED_OR_STORED` instead of `DeflateProfile::ADAPTIVE`, and `writer.rs:2863-2869` stretches `BaseDeltaIndex` stride to `768 B` on 32–49 MiB blobs (causing `8.97x` amplification & `115 GiB` VmHWM on `asupersync` and `22–26x` clone wire bloat / 11–14 min clones).
- **Hard state cliffs:** `fgit-codec/src/canonical_state.rs:20-22` pins `MAX_FORGE_POSITION_STATE_ENTRIES = 16_384` and `MAX_OUTBOX_STATE_ENTRIES = 16_384` (`x2mv.4.7`); pre-layout-6 repos hit `MAX_REPLAY_BATCHES = 65_536` (`outcome.rs:95`) with no automatic background checkpointing; `.fguv1` upload visibility still rewrites and fsyncs `70.85 MiB` synchronously every 65th push (`cr3p`).
- **Registries & formal proofs:** `invariants.tsv` is **1 implemented / 16 specified**; all 26 `calm_operations`, 25 `durable_objects`, 8 `publication_primitives`, and 10 `performance_targets` remain `specified`. Lean covers `HIST-01..03` only (0 live Rust `crash`, `lostResponse`, or `forge-effect` traces); `HIST-04..08` had **zero active beads**.
- **Unreconciled contradictions & tracker hygiene:** Plan §4.2 vs §49.10 (`fjsz`, 101d blocked), single-node excluded-owner transitive scheduling (`pss8`), `NEG-049` RaptorQ `2.186x` vs `<1.5x` contradiction, 4 blocked owner rulings (`zy8q.4..7`), 92d P0 `fg048c` superseded by OD-1, **7 hollow open umbrellas** whose children were all tombstoned (`FG-098..104`), **11 prematurely closed beads** (`fg040`, `fg034`, `fg006`, `fg094a`, `fg077.1`, `fg041`, `fg039`, `fg036a/c`, `fg093a/b/c`, `fg092b`, `fg095`), **24 zombie beads >=30d stale**, and ~19 Dec 17–18 commits whose beads still show `open`.

### Phase 1 Complete Vision Checklist & Gap Analysis (All 48 Outcomes + CLI/MCP + Hollow Umbrellas at `d0027365d`)

Status taxonomy per `reality-check-for-project`: `WORKING` (code + tests + E2E verified), `PARTIAL` (real path exists with unmet acceptance), `STUB` (placeholder/hardcoded/deliberate refusal only), `UNPROVEN` (code exists, missing live/E2E proof), `NOT_STARTED` (zero production code), `REGRESSED` (was working/closed, now failing live), `WRONG_APPROACH` (architecturally unable to hit target without redesign), `NO_BEAD` (vision goal/gap had zero bead coverage prior to Dec 18 bridge).

| # | Vision Outcome (README / Plan §49) | Status (Dec 18) | Severity | Existing Beads Close It? | Concrete Code / Live Evidence & Dec 14 → Dec 18 Delta |
| ---: | --- | --- | --- | --- | --- |
| 1 | Import, retry & export | `PARTIAL` | Major | Partially | Loose/pack/export exist (`pc9g` closed); interrupted mixed import replay + `GCM-035` archive E2E missing (`p1rs`, `erh3`). |
| 2 | Clone, fetch & push (SHA-1/256) | `WRONG_APPROACH` / `PARTIAL` | Critical | Partially | Smart HTTP/SSH/pack work, but `fgit-pack` hardcodes `FIXED_OR_STORED` & `768 B` stride -> `22–26x` clone wire bloat & 11–14m `frankengit` clone timeout (`6tv6`, `.4.60`); `first_clone.sh` uses host `git` (`vk0o`). |
| 3 | Serve team over SSH & HTTP | `PARTIAL` | Critical | Partially | Native SSH & Smart HTTP work, but plaintext HTTP only (0 native TLS `x2mv.4.30`/`88g7`), `ssh_transport_security.sh` uses host `git` (`vk0o`), `origin/main` missing 14 commits (`ivb5`). |
| 4 | Attribute each write & revoke | `PARTIAL` | Major | Partially | Principal/PAT/session lifecycle fixes sit unmerged on `origin/main` (`ivb5`); `auth_recovery_races.sh` runs `-- --list` only (`esdx`); `agent_execution.rs:1157` hardcodes `PrincipalId([0x52; 16])` (`ig0k`). |
| 5 | Enforce review & check rules | `PARTIAL` | Major | Partially | Stock push landing + `fgit-exchange` check tightening wired, but `protected_refs_breakglass.sh` & `policy_rollout_replay.sh` are `grep -qF`-only (`esdx`). |
| 6 | Review, rebase & merge | `PARTIAL` | Major | Yes (`mey1`) | Pinned merge/rebase comparison still in `rework` (`mey1`). |
| 7 | Retain issues & inbox history | `WRONG_APPROACH` / `PARTIAL` | Critical | Partially | Hard `MAX_FORGE_POSITION_STATE_ENTRIES = 16_384` & `MAX_OUTBOX_STATE_ENTRIES = 16_384` cliff in `canonical_state.rs:20-22` (`x2mv.4.7`); `fgit-projection` wired ONLY to inbox (`fg093`). |
| 8 | Reconcile events & webhooks | `REGRESSED` / `PARTIAL` | Critical | Partially | Scoped feeds & `fg046` Rust DNS rebinding work, BUT `webhook_ssrf_corpus.sh` (`fg046b`, 80d `rework`) is structurally RED on deleted test `E2E-027` + defaults to shared `target/` (`esdx`, `fg046b`). |
| 9 | Read & edit in browser & TUI | `PARTIAL` / `NOT_STARTED` | Major | Partially | Web viewer tests pass `112/112` Bun (`vfy8`, `t4u1`, `ztev`), but live viewer is broken (`HTTP 405`), `fgit-tui` has **0 code** (`fg094a` prematurely closed), and D-WEB SDK/React app had `NO_BEAD` (`tapj`). |
| 10 | Search current authorized state | `REGRESSED` / `WRONG_APPROACH` | Critical | Partially | Initial lexical/symbol search works, BUT live `index_maintenance` pins **91.2% CPU (934+ CPU-min)** looping on `Budget("index files")` (`btmb`), `refine_source_initial_local_in` has 0 callers, and `agent_situation.rs` raw-scans blobs. |
| 11 | Run & settle CI (hostile) | `STUB` / `PARTIAL` | Critical | Partially | Trusted-local workflow works, but `ProcessSubstrate::launch` returns `TrustedHostOnly` (`fg034` prematurely closed; `25cs`/`.4.12` open); `ATK-018` exempts 7 live parsers (`8agl`). |
| 12 | Complete a sponsored agent change | `PARTIAL` / `STUB` | Critical | No (pre-bridge) | `p7sa`/`sjzo` landed off-tracker, BUT `execute-ecc` self-mints `VerifierAttestation { upheld: true }` on seeds `100`/`200` (`ig0k`), MCP has 0 callers & 3/6 crash stages missing (`rtqa`), `situation.rs` swallows errors. |
| 13 | Recover after losing a host | `PARTIAL` | Major | Yes (`C12`) | Local backup/restore works, but `doctor_evidence.py` silently skipped `authority.fsqlite` (`ighk`), `PERF-009` omits forge readback (`auyv`), and second-host destructive restore (`C12`) remains open. |
| 14 | Off-node object storage | `STUB` | Critical | Partially | `fgit-object-store` is orphaned (`0` dependents) and returns `TlsTransportNotAdmitted` (`fg006` prematurely closed; `.4.61` + `x2mv.4.30` open). |
| 15 | Migrate an organization | `UNPROVEN` | Major | Yes (`C29`/`C30`) | `zy8q.29` (real GitHub archive spike) blocked from claim by 52/52 verification debt; `zy8q.30` open. |
| 16 | Publish one terminal decision | `PARTIAL` | Major | No (pre-bridge) | Authority CAS works, but pre-layout-6 hits `MAX_REPLAY_BATCHES = 65_536` with no auto-checkpoint (`sv9k`) and `HIST-04`/`HIST-05` lacked live Lean traces (`l2ft`, `3wzm`). |
| 17 | Sustain hot writes | `WRONG_APPROACH` | Critical | Partially | `MAX_CONCURRENT_WRITERS = 1` (`fgit-node/src/lib.rs:7007`), `FlatCombiner`/`lanes`/`fgit-witness` have **0 production callers**, throughput collapses at `262–281 pushes/min` (`p99 7.67s`, `NEG-051`), `.fguv1` stalls `70.85 MiB` every 65th push (`x2mv.4.9`, `cr3p`). |
| 18 | Accelerate Git transfer (ATP) | `PARTIAL` | Major | Yes (`.4.88`) | Real TCP multipath + `fgit-statistics` telemetry wired (`dummy_race` gone), but plaintext TCP + static SHA-256 bearer only (`x2mv.4.30`, `.4.88` in `batch_pending`). |
| 19 | Share immutable workspaces | `PARTIAL` | Minor | Yes (`.4.40`) | TreeFS sparse materialization wired; shared-host accounting in `batch_pending` (`.4.40`). |
| 20 | Explain graph decisions (`GRAPH-001..009`) | `PARTIAL` / `WRONG_APPROACH` | Major | No (pre-bridge) | `graph_views.tsv` claims all 9 `implemented`, yet **`GRAPH-007`** reads ONLY `agent_credentials` + 100 issues/PRs (`0` `IntentRun`s/leases/effects, `ig0k`) and `fgit-graph::refinement` has 0 callers. |
| 21 | Reclaim bytes safely (GC) | `PARTIAL` | Major | Partially | Retention pins exist (`.4.10` closed), but `HIST-08` GC/repair race proof had `NO_BEAD` (`3wzm`) and cross-repo dedup GC had `NO_BEAD` (`pj3v`). |
| 22 | Repair & compact (RaptorQ) | `WRONG_APPROACH` / `PARTIAL` | Critical | No (pre-bridge) | `raptorq_hardening_e2e` passed 12/12 (reconciled by `d00k`), BUT `NEG-049` (`2.186x` overhead vs `<1.5x` target) & `>4.125 MiB` chunking had `NO_BEAD` (`738g`). |
| 23 | Verify reads independently | `PARTIAL` | Major | Yes (`fg037`) | HTTP blob proof ran 5/5; `fg037` in `batch_pending`; `16,384` flat-array ceiling limits scale proofs until Merkle-Radix (`x2mv.4.7`). |
| 24 | Recover & bisect history | `PARTIAL` | Minor | Yes (`fg038c`) | `fg038c` sitting in `batch_pending`. |
| 25 | Adapt from measured evidence | `PARTIAL` | Major | Partially | `fgit-statistics` wired into ATP; `fgit-witness` (`RetryBackoffController`) has **0 production callers**; `DEG-009` test pointer cites 0-test `.rs` file (`ekeu`, `blik`). |
| 26 | Import external evidence | `PARTIAL` | Minor | Yes (`.4.68`) | `fgit-exchange` genuinely wired into `fg evidence` + `protection.rs:1511`; `.4.68` in `batch_pending`. |
| 27 | Reuse build results | `STUB` | Major | Partially | `crates/fgit-node/src/treefs_workspace/trusted_workflow/artifacts.rs:579` & `logs.rs:252` hardcode `build_input_capsule_id: null, cache_reuse_authorized: false`; `fg040` prematurely closed (`8j8t`, `.4.69` open). |
| 28 | Relate proofs to production | `PARTIAL` | Critical | No (pre-bridge) | Lean `v4.32.0` covers `HIST-01..03` only (`0` live `crash`/`lostResponse`/`forge_effect_pubs`); `HIST-05` **orphaned** (cites closed `x2mv.4.47`); `invariants.tsv` is `1/17` implemented (`l2ft`, `3wzm`, `k8eq`). |
| 29 | Diagnose a degraded system | `REGRESSED` / `STUB` | Critical | No (pre-bridge) | `FG-088` has 0 production callers + ~9/12 proxy rows (`ekeu`, `blik`); `FG-051b` silently skips `authority.fsqlite` + fakes `marker` wipe (`ighk`, `blik`); both blocked by stale OD-1 `fg048c` (`ffep`). |
| 30 | Upgrade & recover | `PARTIAL` | Major | Partially | Live dogfood upgrade broke `HTTP 405` due to mutable `/data/projects/frankengit/web` coupling (`85na`, `znx5`); `C14` open. |
| 31 | Ship with DSR (`single-node` / `v1`) | `REGRESSED` / `STUB` | Critical | No (pre-bridge) | Discovery fixed (58/58), BUT closed G0 `harness_portability.sh` **FAILS LIVE (52/55)** (`vk0o`), `FG-090` unwired + `GCM-035` missing (`p1rs`, `erh3`), `fgit-release-attempt` is a 26-line stub (`fg035`/`0zjt` 80d stale), `verify.sh full`/`release` exit 3 dormant. |
| 32 | Meet performance & cost targets | `WRONG_APPROACH` | Critical | No (pre-bridge) | Storage amplification is `31.01x` all-12 / `189.58x` agent-driven / `10.42x` `PERF-010` (`NEG-058`, `zy8q.51`, `6tv6`); 5 `perf_targets.py` oracle gaps remain (`auyv`); `performance_targets.tsv` 10/10 `specified`. |
| 33 | Operate across regions | `NOT_STARTED` / `UNPROVEN` | Critical | No (pre-bridge) | Plan D2 clustered `AuthorityStore` (`fgit-authorityd`) had `NO_BEAD` (`rs36`); `fg036b` in `batch_pending`, `fg065` open. |
| 34 | Enforce enterprise controls | `PARTIAL` / `NOT_STARTED` | Major | No (hollow) | `FG-101` (`q14h`) is a hollow umbrella (children `fg101a/b/c` tombstoned); `zy8q.6/.7` owner decisions blocked; `origin/main` holds unmerged principal/PAT fixes (`ivb5`). |
| 35 | Publish packages & containers | `NOT_STARTED` | Major | No (hollow) | `FG-100` (`sbn3`) is a hollow umbrella (`fg100a/b/c/d` tombstoned); 0 OCI/Cargo/npm code; blocked on `fjsz` (§4.2 vs §49.10). |
| 36 | Collaborate across peers | `PARTIAL` | Minor | Yes (`fg063`) | Bundles work; `fg063` in `rework`. |
| 37 | Queue & stack changes | `PARTIAL` | Major | Partially | `fg083b` (`90e50536a`) landed genuine SHA-1/SHA-256 merge-queue races (`jq -e` breaks `PORT-019`, `vk0o`); stacked changes `FG-103` is a hollow tombstoned umbrella; policy-gated autonomous merge had `NO_BEAD` (`ckw6`). |
| 38 | Host & release this project | `REGRESSED` | Critical | No (pre-bridge) | Live `frankengit-forge` is 430+ commits stale, `frankengit-forge-pages.service` fails every 15m (`HTTP 405`), `frankengit-forge-asupersync` pins 91.2% CPU (`btmb`, `85na`, `znx5`, `br5r`). |
| 39 | Enable unaffiliated operator | `UNPROVEN` | Major | Yes (`.4.65`) | Zero external operator rehearsal (`x2mv.4.65` open). |
| 40 | Construction & licensing rules | `PARTIAL` | Critical | No (pre-bridge) | Static scan passes (67/67 `#![forbid(unsafe_code)]`, `license_gate` OK), BUT `fgit-registry-check` fails open on native linkage, ignores `blake3`/`asupersync` `ffi_policy`, never asserts `unsafe_tokens` (`4q5r`), and `attack_matrix.tsv` has 3 outright misroutes (`8agl`). |
| 41 | Supported APIs, REST, GraphQL & MCP | `PARTIAL` / `NOT_STARTED` | Major | Partially | 78 `fg` CLI verbs & 116 `fg-mcp` tools wired, BUT `p7sa` has 0 MCP callers (`rtqa`), `FG-099` GraphQL is a hollow tombstoned umbrella (0 code), `fg compat-ledger` CLI missing (`erh3`). |
| 42 | Use Git LFS | `PARTIAL` | Minor | Yes (`fg053`) | Excluded from `single-node`; `fg053` open; `fg098b` LFS locks tombstoned. |
| 43 | Private hosted project | `UNPROVEN` | Major | Partially | Web GitHub OAuth & plane-channel sessions sit unmerged on `origin/main` (`ivb5`); `C46` open. |
| 44 | Install & recover | `PARTIAL` | Major | Partially | `C57` closed, but `install_single_node.sh` uses host `git` (`vk0o`) and zero public DSR releases exist. |
| 45 | Wake an idle repository | `PARTIAL` | Minor | Yes (`t82l`) | `t82l` closed; needs cold-catalog verification under load (`rqe2`). |
| 46 | Trace organization impact | `PARTIAL` | Minor | Yes (`9zbb`) | `fgit-node/src/org_impact.rs` wired; `9zbb` in `batch_pending`. |
| 47 | Measure agent & user outcomes | `UNPROVEN` | Minor | Yes (`t6yp`) | `t6yp` open. |
| 48 | Avoid maintenance starvation | `REGRESSED` / `PARTIAL` | Critical | No (pre-bridge) | Live `index_maintenance` starves CPU at 91.2% with fsync storm (`btmb`); `6cyf` in `batch_pending`. |

#### Audit of hollow tombstoned umbrellas (`FG-098..104`), prematurely closed beads, and CLI/MCP surfaces

- **7 hollow open umbrellas (children 100% tombstoned — zero executable implementation beads):** `FG-098` (Git extensions: `fg098a..f` tombstoned), `FG-099` (GraphQL: `fg099a..b` tombstoned), `FG-100` (Packages/OCI: `fg100a..d` tombstoned), `FG-101` (Enterprise SSO/SCIM/compliance: `fg101a..c` tombstoned; `zy8q.63` covers OIDC only), `FG-102` (Managed elastic runners: `fg102a..b` tombstoned), `FG-103` (Stacked changes: `fg103a..b` tombstoned), `FG-104` (Billing ledger: `fg104a..c` tombstoned). These require explicit owner revival or documented v1.x scope deferral (`fjsz`, `zy8q.4..7`).
- **11 prematurely closed beads whose advertised vision scope remains unshipped in production:** `fg040`/`fg040a/b` (build reuse hardcoded `null`/`false` in `crates/fgit-node/src/treefs_workspace/trusted_workflow/artifacts.rs:579` & `logs.rs:252`), `fg034`/`fg034a/b` (`ProcessSubstrate::launch` returns `TrustedHostOnly`), `fg006`/`fg006a/b` (`fgit-object-store` orphaned & `TlsTransportNotAdmitted`), `fg094a` (`fgit-tui` does not exist; `DEP-236..256` `specified`), `fg077.1` (closed while `NEG-049` `2.186x` vs `<1.5x` & `>4.125 MiB` unresolved), `fg041`/`fg041a/b/c` (`HIST-04..08` unprojected, `HIST-05` orphaned), `fg039` (`fgit-exchange` closed before cross-org live adversarial proof), `fg036a/c` (closed while D2 clustered `AuthorityStore` has 0 code), `fg093a/b/c` (`fgit-projection` wired ONLY to inbox, 0 issue/PR/search read models), `fg092b` (`DeflateProfile::ADAPTIVE` implemented but never wired in `fgit-pack/src/writer.rs:413`), `fg095`/`fg095a/b/c` (hostile execution still `TrustedHostOnly`).
- **CLI & MCP dispatch audit (Variant E):** All **78** top-level `fg` verbs in `crates/fgit-cli/src/{main.rs,lib.rs}` dispatch to real Rust code (`0` `todo!()`/`unimplemented!()`), and all **116** `fg-mcp` tools in `crates/fgit-schema/generated/mcp_tools.json` pass launch-time `validate_server_parity`. The exact incomplete/stubbed surfaces are: (1) `crates/fgit-release/src/bin/fgit-release-attempt.rs` (26-line `--release-gate-probe`-only stub); (2) `fg agent task native execute-ecc` (`execution.rs:165` hardcoded `upheld: true` on synthetic seeds `100`/`200`); (3) `fg agent task native situation` (`situation.rs:110` hardcoded `"not_observed"` + error swallowing); (4) unwired `publish_capability_revocations_durable_in` & `abort_agent_execution_reservation_in`; (5) missing `fg compat-ledger` native Rust CLI; and (6) `p7sa`'s 3 new `OneNode` agent methods having **0** MCP tools.

### Phase 2 Comprehensive Per-Gap Bridge Plan (Baseline Engineering Blueprint)

Before ambition escalation, every Critical and Major gap maps to an explicit resolution contract (preserving existing owners and adding zero-overlap bridge beads where `Existing Beads Close It?` is `No` or `Partially`):

1. **Gap Cluster C1 — Tracker Debt, Git Split-Brain & G0 Portability (`Outcomes 2, 3, 31, 40`):**
   - *Current → Target:* `52/52` debt deadlock, `main...origin/main [ahead 430, behind 20]`, closed G0 `harness_portability.sh` exit 1 (`52/55`), 29/58 `RCH_CARGO_WRAPPER_BYPASS=1` scripts, stale pre-OD-1 `fg048c` transitive edges → `<16` `in_progress` + drained `batch_pending`, clean semantic merge of all 14 `origin/main` commits with 3-way `.beads/issues.jsonl` union + clean root, strict Layer-0/Layer-1 `harness_portability.sh` exit 0 (`PORT-019/020/035/036` + RCH-policy check), all 15 host-`git` scripts routed through pinned `git-2.54.0` `oracle.sh`, and deterministic `transitive_scheduling_anomalies` check (`ivb5`, `vk0o`, `ffep`, `x2mv.4.82`).
2. **Gap Cluster C2 — Live Dogfood Outages & Zero-Spin Maintenance (`Outcomes 10, 30, 38, 48`):**
   - *Current → Target:* Live `HTTP 405` every 15m from mutable `/data/projects/frankengit/web` against Dec 8/9 binaries + `91.2%` CPU / `934+ CPU-min` spin-loop in `index_maintenance` → typed `PermanentForSource(source_head, tip_commit, config_digest)` vs `Transient` backoff in `index_maintenance` (`btmb`), immutable version-coupled deploy slots in `ops/forge/deploy-slot.sh` + `ops/forge/systemd/` (`85na`), and pre-switchover self-indexing/visibility/full-clone qualification gate `scripts/dogfood_qualify.sh` (`znx5`, `br5r`).
3. **Gap Cluster C3 — Gate Integrity, Anti-Theater & Runtime Wiring (`Outcomes 5, 8, 29, 31, 40`):**
   - *Current → Target:* Fail-open `fgit-registry-check` linkage (`4q5r`), 3 misrouted `attack_matrix.tsv` rows + stale `ATK-018` (`8agl`), `authority.fsqlite` silent-skip + Python-synthesized `doctor` schema (`ighk`), `FG-088` proxy theater (`ekeu`) & 0-caller `fgit-policy::degradation` + fake `marker` wipe (`blik`), grep-only / `--list`-only required suites (`esdx`), unwired `FG-090` + missing `GCM-035` (`p1rs`) & Python split-brain (`erh3`), 48-package untested `x2mv.4.84` nightly advancement (`pgej`), 80d-stale `fg019c`/`fg046b`/`0zjt` → 100% live-exercised, fail-closed, mutation-killed gates jointly verified by `7sqj` and `osol`.
4. **Gap Cluster C4 — Agent Security, `GRAPH-007` Honesty & Formal Proof Bridge (`Outcomes 12, 20, 28, 41`):**
   - *Current → Target:* Self-minted `VerifierAttestation`, hardcoded `[0x52; 16]`, error-swallowing `situation.rs`, dishonest `GRAPH-007`, missing `p7sa` MCP tools & 3/6 crash stages, orphaned `HIST-05` & zero live `crash`/`lostResponse`/`forge_effect_pubs` in Lean → external Ed25519 `fg agent verify-ecc`, CLI revoke/abort, real `GRAPH-007` (`ig0k`), full MCP + 6-stage crash matrix (`rtqa`), Phase-1 `HIST-04`/`HIST-05` + mechanical orphan-bead gate (`l2ft`) → `HIST-06..08` (`3wzm`), jointly verified by `k8eq`.
5. **Gap Cluster C5 — Storage, Wire, Concurrency, State-Cliff & Perf-Oracle Wall (`Outcomes 2, 7, 16, 17, 22, 32`):**
   - *Current → Target:* `189.58x`/`31.01x` storage amplification, `22–26x` clone wire bloat, `MAX_CONCURRENT_WRITERS=1` (`p99 7.67s`), `16,384` forge-position & `65,536` replay cliffs, `70.85 MiB` `.fguv1` sync stall, `NEG-049` `2.186x` RaptorQ overhead, 5 `perf_targets.py` oracle gaps → `fgit-pack` adaptive DEFLATE + winnowed `BaseDeltaIndex` (`6tv6`) + `DUR-025` delta store (`zy8q.51`), cross-session `FlatCombiner` (`x2mv.4.9`), Merkle-Radix state tree (`x2mv.4.7`), incremental `.fguv1` (`cr3p`), auto-checkpointing (`sv9k`), systematic RaptorQ striping (`738g`), and full paginated/forge-verified `perf_targets.py` (`auyv`).
6. **Gap Cluster C6 — 1.0 Core Subsystems & Ecosystem (`Outcomes 9, 11, 14, 27, 33–37, 41`):**
   - *Current → Target:* Pure-Rust `sha1dc` (`6e92`), native TLS (`x2mv.4.30`/`88g7`), hostile CI (`25cs`), exact-capsule build reuse (`x2mv.4.69`), real `fgit-projection` read models (`fg093`), `fgit-tui` (`fg094b/c`), D2 clustered `AuthorityStore` (`rs36`), cross-repo dedup (`pj3v`), D-WEB TS SDK (`tapj`), policy-gated autonomous merge (`ckw6`), and owner-gated disposition of `FG-098..104`.

```mermaid
flowchart LR
  subgraph W0["Wave 0: Unblock Fleet, Git & Live Forge"]
    IVB5["ivb5: Reconcile origin/main"]
    VK0O["vk0o: Fix G0 harness_portability"]
    BTMB["btmb: Fix 91% CPU spin-loop"]
    FFEP["ffep: Retire OD-1 fg048c edges"]
    ZNX5["znx5: Dogfood qualify gate"]
    S85NA["85na: Immutable deploy slots"]
    BTMB -.-> S85NA
    ZNX5 -.-> S85NA
  end
  subgraph W1["Wave 1: Gate Integrity, Runtime Wiring & Verifier"]
    Q45R["4q5r / 8agl / esdx: Checker & Suites"]
    DEGD["ekeu + ighk + blik: Real Faults & Policy Wiring"]
    CMPT["p1rs + erh3: GCM-035 & Rust fg compat-ledger"]
    AGNT["rtqa + ig0k: MCP + External Verifier + GRAPH-007"]
    PGEJ["pgej: 50-crate Nightly Fallout"]
    S7SQJ["7sqj: G1-G7 Mutation-Kill Campaign"]
    OSOL["osol: Single-Node Bridge Rehearsal"]
    Q45R --> S7SQJ
    DEGD --> S7SQJ
    CMPT --> S7SQJ
    IVB5 --> OSOL
    VK0O --> OSOL
    BTMB --> OSOL
    FFEP --> OSOL
    DEGD --> OSOL
    CMPT --> OSOL
    PGEJ --> OSOL
  end
  subgraph W2["Wave 2-3: Scale, Math & Formal Proof"]
    PACK["6tv6 + zy8q.51: Pack Adaptive + Delta Store"]
    COMB["x2mv.4.9 + cr3p + x2mv.4.7 + sv9k"]
    RAPT["738g: Systematic RaptorQ + >4.125 MiB"]
    LEAN["l2ft: HIST-04/05 + Orphan Gate"]
    LEAN2["3wzm: HIST-06..08"]
    K8EQ["k8eq: Agent + Proof Campaign"]
    AGNT --> K8EQ
    LEAN --> K8EQ
    LEAN --> LEAN2
  end
  W0 --> W1
  W1 --> W2
```

### Phase 4 Ambition Rounds (Revised In-Place — Escalating Through 5 Distinct Passes)

#### Ambition Round 1 — Structural Unification Beyond Incremental Bug Fixes
*Why Phase 2 alone barely scratches the surface:* Patching `G1–G14` individually stops today's bleeding, but leaves three systemic architectural traps intact: (a) every push still triggers full-repo tree walks in `index_maintenance` and full-authority replays in `fgit-projection`; (b) future PRs can re-introduce RH-5 proxy theater, 0-caller policy crates, or orphaned proof-inventory citations without compiler/checker refusal; and (c) binary promotion to `frankengit.com` checks only synthetic fixtures rather than shadow-replaying real production traffic.

Round 1 elevates the bridge in-place across three unified architectural pillars (all `#![forbid(unsafe_code)]`, Asupersync-only):
1. **Closed-Loop Anti-Theater Constitutional Compiler (`fgit-registry-check` + `fgit-proof-bridge-gen`):** Upgrade static enforcement from syntax checks to semantic product-vs-process verification — exhaustive `FfiPolicy` matching + fail-closed linkage (`4q5r`), mandatory non-empty `producer_suites` on every active `required-v1` row (`erh3`), mandatory non-zero `#[test]` functions on every `degradation_modes.tsv` & `attack_matrix.tsv` target (`ekeu`, `8agl`), mandatory non-zero production callers for `fgit-policy::degradation` (`blik`), fail-closed `fault_witness` & `authority.fsqlite` presence checks (`ighk`), and mechanical `.beads/issues.jsonl` liveness enforcement on every `planned-*` proof-inventory row (`l2ft`).
2. **Unified Watermarked Delta-Propagation Engine (Replacing Full-Tree Scans & Full-Authority Replays):** Instead of maintaining separate ad-hoc refresh loops for lexical search, symbol indexing, `GRAPH-007`, and `sqlmodel` projections, unify them behind ONE watermarked delta-propagation pipeline (`(parent_commit -> tip_commit)` Git tree diff + canonical `RepositoryDecisionBatch` forge-event log) so a 1-commit push touching 3 files on a 100k-file repo performs `O(|changed files|)` work instead of `O(|repo|)`, while preserving full-recompute fallback and bit-exact generation equivalence.
3. **Shadow-Canary Immutable Deployment Slots (`ops/forge/deploy-slot.sh` + `scripts/dogfood_qualify.sh`):** Couple immutable release slots (`85na`) with pre-switchover qualification (`znx5`) AND loopback shadow-canary diffing (replaying real read-only visibility, viewer, clone, and indexed-search probes against both `current` and `candidate` slots before atomic stop-file drain and symlink flip, with instant automatic rollback on any unratified divergence).
#### Ambition Round 2 — Co-Designed Transfer, Caching, Storage & Write-Path Breakthroughs
*Why Round 1 is still a far cry from optimal:* Round 1 fixes incremental indexing and gate integrity, but leaves FrankenGit losing head-to-head against stock Git and mature forges on four end-to-end physics walls: `O(|graph|)` cold-clone reachability walks (blowing the 300s dogfood budget), LRU cache scan-pollution under mixed clone+browse load, `189.58x`/`26x` storage+wire bloat, and `262 pushes/min` (`p99 7.67s`) write collapse.

Round 2 co-designs four coupled performance planes with strict output/ordering isomorphism proofs:
1. **Roaring-Bitmap Commit-Graph Reachability Index + Adaptive Pack/Delta Store (`fgit-pack` `L1` + `zy8q.51`):** Pair `fgit-pack` dynamic Huffman (`DeflateProfile::ADAPTIVE`) and winnowing rolling-hash `BaseDeltaIndex` (`6tv6`) + `DUR-025` delta storage (`zy8q.51`, `189.58x -> <5x` on-disk, `26x -> <2x` wire) with a canonical **Pure-Rust Roaring-Bitmap Commit-Graph Reachability Index** extending existing `crates/fgit-pack/src/{bitmap.rs,commit_graph.rs}` (`L1`, zero `L1->L2` dep on `fgit-graph`, ADR-0003 `fgit_crypto::sha256_digest` footer checksum). Cold/incremental `upload-pack` `want \setminus have` closure computation collapses from minutes of BFS graph traversal to microseconds of compressed `ANDNOT` bitmap algebra — verified bit-identical against the BFS oracle across SHA-1 and SHA-256, with automatic fail-closed BFS fallback if a bitmap generation is stale or corrupt.
2. **Pure-Rust S3-FIFO Scan-Resistant Caching (`fgit-node`):** Replace naive LRU caches in `fgit-node` (object/delta decode cache, pack computation cache, `node_lanes.rs` handle cache) with safe `#![forbid(unsafe_code)]` **S3-FIFO** (`Small 10% / Main 90% / Ghost` ring queues, Yang et al. SOSP 2023) so a single full clone cannot evict the hot working set (HEAD trees, active PR packs, ref snapshots), eliminating pointer chasing and cutting mixed-workload p99 latency.
3. **Co-Designed Write Pipeline (`FlatCombiner` + Incremental `.fguv1` + 16-Way Merkle-Radix + Auto-Checkpointing):** Combine cross-session `FlatCombiner` group commit + `fgit-witness` overload shedding above `WriterGate(1)` (`x2mv.4.9`), incremental append-only `.fguv1` upload visibility (`cr3p`, eliminating the `70.85 MiB` synchronous stall every 65th push), canonical 16-way Merkle-Radix state chunking (`x2mv.4.7`, eliminating the `16,384` forge-position/outbox cliff while enabling `O(log_16 N)` verified reads), and automatic background `DecisionHistoryWithAdmissionClosureV1` checkpointing (`sv9k`, eliminating the `65,536` replay cliff).
4. **End-to-End Verification & Security Co-Design:** Upgrade `fgit-lab` fault testing from ad-hoc manual scenarios to systematic causal fault discovery, and upgrade `fgit-agent` authorization from static JSON grants to cryptographic caveat-attenuated capability chains with verifiable revocation maps.
#### Ambition Round 3 — Deep CS/Math Breakthroughs (`$alien-graveyard` + `$extreme-software-optimization`, All `#![forbid(unsafe_code)]`)
*Digging deep into the last 60 years of buried CS/math grounded in `/data/projects/alien_cs_graveyard/alien_cs_graveyard.md`:* Every candidate below passes the mandatory **`EV >= 2.0`** gate, enforces **pure-Rust `#![forbid(unsafe_code)]` + Asupersync-only**, declares an **expected-loss decision model**, specifies a **deterministic conservative fallback trigger**, and includes an **isomorphism proof obligation** (`AGENTS.md §7`):

| Contract | Buried CS / Math Primitive (Graveyard Ref) | Measured FrankenGit Hotspot | EV Score & Tier | Expected-Loss Model & Fallback Trigger | Isomorphism Proof & Target Gain |
| --- | --- | --- | --- | --- | --- |
| **A1 — Reachability & Closure Algebra** | **Roaring Bitmaps (`§7.14`)** + dense topological commit-graph numbering + **FST compressed ref/path tables (`§7.17`)** | Full-history `frankengit` clone blows 300s budget (`web/README.md:6`); `O(commits + trees + blobs)` graph walk per `upload-pack` | **`EV = (5×5×5)/(3×2) = 20.8` (Tier S)** | Admit bitmap acceleration iff `bitmap_generation == authority_head_gen` and checksum verifies; fall back automatically to canonical BFS closure on miss, corruption, or budget exhaustion (`<=64 MiB` RAM cap). | Bit-exact object OID set parity against BFS oracle across SHA-1 & SHA-256 (`sha256sum` golden check); `want \setminus have` closure time `-90%+` on 10k-commit repos. |
| **A2 — Z-Set Incremental View Maintenance** | **DBSP / Z-Set Delta Evaluation (`§8.15 IVM`)** over signed tuples `(key, weight ∈ {-1,+1}, gen)` + **Provenance Lineage (`§8.9`)** | `index_maintenance` re-walks full tree every pass (live `91.2%` CPU spin-loop); `fgit-projection` (`fg093`) replays full authority; `PERF-008` has 0 incremental refresh lag | **`EV = (5×5×5)/(3×2) = 20.8` (Tier S)** | Choose incremental delta vs full rebuild by expected freshness-cost loss (`delta_files / total_files < θ_rebuild`); fall back deterministically to full watermarked rebuild on retraction anomaly, checkpoint corruption, or `delta_count > budget`. | Algebraic equivalence `Query(State_t ⊕ Δ) == Query(FullRecompute(t+1))` under reorder, duplicate, retraction, and SIGKILL recovery; 1-commit push reindex drops from `O(repo_files)` to `O(changed_files)`. |
| **A3 — Scan-Resistant Eviction** | **S3-FIFO (`§15.1`, Yang et al. SOSP 2023)** — three safe `VecDeque` rings (`Small 10% / Main 90% / Ghost`) with online ghost-hit posterior split | Mixed clone + web/API browse workloads in `fgit-node` thrash naive LRU caches (pack/object decode & `node_lanes.rs` handles) | **`EV = (4×5×5)/(2×1) = 50.0` (Tier S)** | Online split `small_cap/main_cap` tuned by ghost-hit posterior with bounded hysteresis; deterministic static 10/90 or LRU fallback via config flag if calibration drifts or microbench regresses. | Pure cache-layer transparency: zero change to canonical bytes, ordering, or authorization; `+15–40%` hit rate on scan-heavy Zipf+clone traces, lower p99 decode latency vs LRU comparator. |
| **A4 — Lineage-Driven Fault Injection → Lean** | **LDFI (`§13.13`, Alvaro et al.)** + **Hierarchical Delta Debugging (`§6.15`)** + **Deterministic Simulation (`§6.20`)** + stuttering-bisimulation Lean refinement (`proofs/fg041`; strictly `L2` trait-generic in `fgit-lab` extending `minimize.rs`/`search.rs`, live `OneNode` driver in `fgit-node` `L4`!) | Hand-written fault tests missed `authority.fsqlite` skip & 9/12 `FG-088` proxies; Lean `HIST-04..08` has `0` live `crash`/`lostResponse`/`forge` traces | **`EV = (5×4×4)/(3×2) = 13.3` (Tier A)** | Prioritize minimal hitting-set fault cuts by expected invariant-violation yield (`never_lost_write`, `at_most_once_effect`, `atomic_ref_forge`, `anti_rollback`) under explicit step/time budget; fall back to seeded deterministic sweep if lineage graph is incomplete. | Every discovered minimal cut replays deterministically from `(seed, fault_set)` and exports via `fgit-proof-bridge` (`L2`) directly to `Refinement.lean` (`leanprover/lean4:v4.32.0`), beating random-chaos violations-per-CPU-hour by `>=5x`. |
| **A5 — Asymmetric Caveat-Attenuated Capabilities & Revocation Proofs** | **Biscuit-style Asymmetric Ephemeral Ed25519 Caveat Chains (`§11.8` evolution)** using existing `ed25519-dalek` (`DEP-051`) + ADR-0003 `fgit_crypto::{sha256_digest, merkle}` (ZERO shared symmetric `root_key`, ZERO `blake3` dep!) + **mandatory final `ek_{last}` PoP seal** (defeating block-stripping truncation!) + per-hop revocable `hop_capability_id_i` + third-party Ed25519 verifier discharge + **CONIKS-style Sparse-Merkle Key Transparency (`§11.16`)** | `execute-ecc` self-mints `VerifierAttestation { upheld: true }` (`execution.rs:165`); `agent_execution.rs:1157` hardcodes `[0x52; 16]`; revocation lacks compact non-membership proof | **`EV = (5×4×4)/(3×2) = 13.3` (Tier A)** | Require primary attenuated ephemeral-Ed25519 chain + final `ek_{last}` PoP seal + third-party independent verifier Ed25519 discharge + fresh SHA-256 sparse-Merkle non-revocation proofs for every `[root_id, hop_id_1..k]` verified offline using ONLY public keys; fail closed (`typed refusal`, zero self-approval) on any missing/stripped/expired/revoked caveat or stale root. | Exact KAT golden vectors across SHA-1 & SHA-256 domains, suffix-truncation attack refusal, zero-shared-secret offline verifier isolation, constant-time Ed25519 verification, strict backward compatibility with `fg agent` canonical principal accounting. |
| **A6 — Calibrated Group-Commit + Crypto/Coding Suite** | **Flat Combining (`§14.2`)** + integer-only **Conformal Prediction (`§12.1`)** & **CUSUM (`§12.13`)** reusing existing `fgit-statistics::{conformal,e_process,regime}` (zero `f64`!) + **Stevens 27-DV `sha1dc`** + **Winnowing Gear-hash `BaseDeltaIndex`** + **Chu-Liu/Edmonds Delta Arborescence** + **RFC 6330 `(k,m)` LRC/RaptorQ (`§1.1/§1.4`)** + **16-Way Merkle-Radix (`§11.13`)** | `MAX_CONCURRENT_WRITERS=1` (`p99 7.67s`, `NEG-051`), `189.58x` storage / `26x` clone bloat (`NEG-058`), `16,384` cliff, `NEG-049` `2.186x` RaptorQ vs `<1.5x`, SHAttered/Shambles SHA-1 risk | **`EV = (5×4×5)/(3×2) = 16.7` (Tier S)** | Size `FlatCombiner` microbatch window using integer ppm Mondrian CRC + `EProcess`-bridged CUSUM (`α = 0.01`); on drift or interference with retry controller, fall back immediately to conservative single-tx `WriterGate(1)` mode; `--delta-base-mode linear` rollback for arborescence. | Deterministic tie-break order matches serial `fgit-reference` oracle (`HIST-06` Lean equivalence); `sha1dc` `<0.01%` false-trigger (~1.15x overhead); winnowing + depth-bounded `<=50` arborescence `O(N/w)` RAM; `(k=4,m=2)`/`(k=6,m=2)` striping `<=1.50x` overhead (`NEG-049` resolved). |
| **A7 — Authenticated ATP AEAD + Per-Symbol Anti-Pollution + Anytime-Valid E-Processes** | **Promoted Pure-Rust RFC 7748 X25519 (`fgit-ssh::x25519 -> fgit-crypto::x25519`) + `Noise_IK` / `XChaCha20-Poly1305` (`DEP-031`, `§11.19`)** + **Per-Symbol `fgit-crypto::merkle` SHA-256 Anti-Pollution (`§11.13`)** + **Exact Integer `u128` ppm Anytime-Valid E-Processes (`§0.18`, Ramdas 2023)** | Plaintext ATP TCP + static SHA-256 bearer + 1-packet RaptorQ block-pollution DoS (`V09`); optional-stopping / p-hacked CI perf gates (`V23`) | **`EV = (5×4×4)/(3×2) = 13.3` (Tier A)** | Refuse non-loopback plaintext fail-closed; drop forged/corrupted fountain symbols in `O(log N)` before RFC 6330 decode & fail over to Git HTTP/SSH if all ATP peers fail; fall back to conservative fixed-quantile perf gate when `n < n_min`. | Zero new external crates (`DEP-031`/`DEP-051` + promoted `fgit_crypto::{x25519, merkle, derive}`, zero `DEP-181` `blake3` scope creep); directed lower-bound integer rounding (`W' <= W`) keeps `P_{H0}(∃t: wealth_ppm >= 100_000_000) <= 10_000 ppm` exact under arbitrary CI peeking; bit-exact Git transfer equivalence. |

*Reproducibility, composition & legal guardrails (per `alien-graveyard` Step 6):* Every contract above ships with a pinned repro pack (`env.json`, `manifest.json`, `constellation.lock`, `LicenseRef-MIT-OpenAI-Anthropic-Rider` IP clearance — all algorithms are published academic literature / RFC 6330 / RFC 7748 / Apache-MIT-safe clean-room Rust), an explicit interference microbench whenever two controllers compose (e.g., `FlatCombiner` conformal window + `RetryBackoffController` timescale separation), and one-commit `git revert` rollback.

#### Ambition Round 4 — Alien-Artifact Math Compilation (`$alien-artifact-coding` + `$alien-graveyard` Composition & Decision Core)
*Why Round 3 still fell short of true alien-artifact quality:* Auditing `A1–A7` against `alien-artifact-coding` (`25-COMPOSITION-COMPATIBILITY-MATRIX.md`, `02-CONFORMAL-RISK-ADVANCED.md`, `03-SHEAF-TOPOLOGY-OBSTRUCTIONS.md`, `11-COMPOSITIONAL-LATENCY-ALGEBRAS.md`, `15-PROOF-OBLIGATIONS-LIBRARY.md`, `DECISION-TEMPLATES.md`, `GALAXY-BRAIN.md`) exposed FOUR structural flaws: (1) `A6` naively composed `Split Conformal × Changepoint` (`-` **Tension** in Family 25 — exchangeability violation causing calibration leakage); (2) `A2`/`A3`/`A6`/`B10` still used magic constants (`θ_rebuild=0.25`, `n<32`, `10/90`) instead of compiled asymmetric expected-loss matrices `a* = argmin_a Σ_s L(a, s) P(s | e)`; (3) FrankenGit's #1 systemic defect class — **local-to-global gluing failures** (`authority.fsqlite` skipped while doctor passed, `GRAPH-007` disagreeing with `IntentRun`s, stale index/revocation skew) — had no formal coherence detector; and (4) `upload-pack` (300s clone budget) and `receive-pack` (`NEG-051` 7.67s tail) lacked compositional end-to-end latency certificates, while cyclic multi-way `GRAPH-007`/`org_impact` joins lacked worst-case optimal execution.

Round 4 compiles four new Tier S/A contracts (`A8–A11`) and upgrades `A1–A6`, `B10`, and `B11` cleanly in-place:

| Contract | Alien-Artifact Math Family & Composition | Measured FrankenGit Failure Signature | EV Score & Proof Obligation | Compiled Runtime Artifacts & Fallback Trigger |
| --- | --- | --- | --- | --- |
| **A8 — Cellular Sheaf Coherence & Categorical Descent** | **Sheaf Cohomology (`03-SHEAF-TOPOLOGY-OBSTRUCTIONS`: Čech 0-cochain coboundary `δ⁰(s)_{ij}` + 2-simplex `ρ_{ijk}`) × Categorical Descent (`05-CATEGORY-TOPOS-DESCENT`) (`++`)** | Non-gluable local truths across `{AuthorityHead, ObjectStore, PackBitmap, LexicalIndex, SymbolIndex, SqlmodelProjection, RevocationMap, PolicyEpoch}` (`FG-051b`, `GRAPH-007`, future D2 split-brain) | **`EV = (5×5×5)/(3×2) = 20.8` (Tier S)** · Obligation #5 (*Local-to-Global Coherence*) | Pure-Rust `O(E)` overlap restriction checker `ρ_{ij}` in `fgit-evidence` (`L2`) + live section extraction in `fgit-node` (`L4`) + repo-scoped `fg doctor --check-coherence` (`crates/fgit-cli/src/lib.rs:778`, NOT `installation_doctor.rs`!): non-zero gluing obstruction emits a compact `obstruction_witness` card + deterministic topological descent repair sequence; bounded cover cap falls back to conservative full canonical verification. |
| **A9 — Compositional Min-Plus Latency Certificates** | **Tropical/Min-Plus Network Calculus (`11-COMPOSITIONAL-LATENCY-ALGEBRAS`) × Queueing Theory (`31-QUEUEING-THEORY`: exact M/G/1 P-K `c=1`, Kingman G/G/c `c>1`) (`++`)** | `upload-pack` blows 300s dogfood clone budget (`web/README.md:6`); `receive-pack` collapses at `p99 7.67s` (`NEG-051`) without causal per-stage budget attribution | **`EV = (5×4×5)/(3×2) = 16.7` (Tier S)** · Obligation #9 (*Compositional Latency*) & Family 31 (`ρ = λ/μ < 0.85`) | Strictly **integer-only fixed-point** (`u64`/`u128` ns, B/s, ppm — ZERO `f64`!) min-plus service curves `β_clone` & `β_push` (`h = T + ceil(b/R)`, `v = b + r*T`) + Little's Law / P-K (`c=1`) / Kingman (`c>1`) monitor in `fgit-witness` (`L2`, depends only on `fgit-statistics` + `fgit-types`), wired into `perf_targets.py` and the **NEW `fg witness` top-level CLI verb** (`L4`); bound violation triggers typed overload shedding (`503 Retry-After`). |
| **A10 — Worst-Case Optimal Joins + Provenance Semirings** | **Leapfrog Triejoin (`§8.1`, AGM bound) × Provenance Semirings (`§8.9`) (`++`)** | Cyclic 6-way `GRAPH-007` (`IntentRuns ⋈ Tasks ⋈ Leases ⋈ Effects ⋈ Principals ⋈ PRs`, `ig0k`) & multi-repo `org_impact` (`9zbb`) risk intermediate join blowup and lack compact auth/decision witnesses | **`EV = (4×5×4)/(3×2) = 13.3` (Tier A)** · Obligation #1 (*Decision Safety*) + `AGENTS.md §8` witness | Sorted dense-integer trie iterators with galloping seek in `fgit-graph` (`L2`, pure filter trait — zero `fgit-graph -> fgit-policy` dep!) bridged in `fgit-node` (`L4`), annotating every tuple with `(minimal_why_witness, min_auth_epoch)` so authorization filtering and decision-path witnesses compute in one AGM-optimal pass; falls back to bounded depth-limited traversal on budget exhaustion. |
| **A11 — Compiled Expected-Loss Decision Core & Galaxy-Brain Transparency Engine** | **Bayesian Decision Theory (`DECISION-TEMPLATES.md`) × Mondrian CRC (`02-CONFORMAL-RISK-ADVANCED`) × Anytime-Valid E-Processes (`15zs`) (`++`)** | Magic thresholds in `A2` (`θ=0.25`), `A3` (`10/90`), `A6` (`n<32` + `Conformal × Changepoint` `-` tension!), `B10`/`znx5` (static canary promote), `738g` (repair) + opaque operator decisions | **`EV = (5×5×5)/(2×2) = 31.25` (Tier S)** · Obligations #2 (*Finite-Sample Reliability*) & #3 (*Anytime Monitoring Validity*) | Strictly **integer-only `u64`/`u128` ppm** (ZERO `f64`, closing `NEG-025`) extending existing `crates/fgit-statistics/src/expected_loss.rs` (690 LOC) with 5 compiled asymmetric Loss Matrices (`Cache Admission`, `IVM Delta-vs-Rebuild`, `Combiner Microbatch`, `Policy/Canary Delivery`, `Storage Repair`) + resolving `A6`'s `-` tension via **Mondrian CRC + Ramdas E-Process (`15zs`) bridge** + acyclic `fgit-evidence -> fgit-statistics` `L2` **Galaxy-Brain Transparency Cards** exposed via repo `fg doctor --explain` (`lib.rs:778`), `fg compat-ledger --explain`, and **NEW top-level `fg witness --galaxy-brain`** (`L4`). |

**Compiled Asymmetric Loss Matrices (Replacing All Magic Thresholds Across `A2`, `A3`, `A6`, `B10`/`znx5`, `738g`):**
- *Policy / Shadow-Canary Delivery (`B10`/`znx5` + `15zs` e-process):* `L(promote, clean)=1, L(promote, noisy)=12, L(promote, degraded)=50`; `L(hold, clean)=5, L(hold, noisy)=1, L(hold, degraded)=3`; `L(rollback, clean)=15, L(rollback, noisy)=8, L(rollback, degraded)=1`.
- *IVM Delta vs Full Rebuild (`A2`):* `L(delta, small_valid)=1, L(delta, large_or_skewed)=14, L(delta, corrupted)=80`; `L(full_rebuild, small_valid)=12, L(full_rebuild, large_or_skewed)=2, L(full_rebuild, corrupted)=1`.
- *Cache Admission (`A3` S3-FIFO):* `L(admit_main, high_reuse)=1, L(admit_main, medium)=4, L(admit_main, one_hit)=18`; `L(admit_small, high_reuse)=3, L(admit_small, medium)=2, L(admit_small, one_hit)=7`; `L(reject, high_reuse)=30, L(reject, medium)=8, L(reject, one_hit)=1`.
- *Combiner Microbatch (`A6` Mondrian CRC + `15zs` e-process):* `L(batch_large, steady)=1, L(batch_large, bursty)=3, L(batch_large, io_stall)=45`; `L(batch_small, steady)=4, L(batch_small, bursty)=1, L(batch_small, io_stall)=12`; `L(conservative_single_tx_shed, steady)=11, L(conservative_single_tx_shed, bursty)=6, L(conservative_single_tx_shed, io_stall)=2`.
- *Storage Repair (`738g` LRC/RaptorQ):* `L(defer, clean)=1, L(defer, minor_corrupt)=8, L(defer, severe_corrupt)=50`; `L(local_lrc_repair, clean)=5, L(local_lrc_repair, minor_corrupt)=1, L(local_lrc_repair, severe_corrupt)=12`; `L(global_raptorq_repair, clean)=15, L(global_raptorq_repair, minor_corrupt)=6, L(global_raptorq_repair, severe_corrupt)=1`.

#### Ambition Round 5 — Deep Frontier Math Escalation ("Stuff Even Terry Tao Has to Concentrate Super Hard On!" — Bounded by Strict Complexity Budget)
*Why Round 4 can STILL go one level higher without crossing into ornamental math:* Five core forge problems remain governed by crude heuristics or dormant code even after Round 4: (a) **which** commits get Roaring reachability bitmaps (`A1`) within a fixed `64 MiB` RAM cap (stock Git's fixed-stride heuristic wastes RAM on cold linear chains and misses high-fanout merge hubs); (b) **how close** `DUR-025` + `6tv6` + `szl7` actually sit to the theoretical compression floor (`NEG-058` `189.58x` has no empirical entropy benchmark, risking both under-optimization and diminishing-returns churn); (c) **provably sound policy & query optimization** (`fgit-policy` branch/check/capability predicates & `A10` Leapfrog graph filters need pushdown without ANY possibility of silently widening authorization); (d) **sublinear multi-cell anti-entropy & coordination-free quota conservation** for D2 clustered authority (`rs36`, `fg104`); and (e) **single-shard repair I/O halving, zero-download PoR, and activating `4,841 LOC` of truly dormant `fgit-statistics`/`fgit-witness` math (`2,346 LOC` dormant `fgit-statistics` + `2,495 LOC` unlinked `fgit-witness`)** (`A15–A16`).

Round 5 compiles five final high-EV frontier contracts (`A12–A16`) while enforcing `alien-artifact-coding`'s strict **Complexity Budget (`7` families across `>100K LOC`, max 1–2 per subsystem)** and **Diminishing-Returns Stop Ledger**:

| Contract | Frontier Math Primitive (Alien-Artifact / Graveyard Ref) | Measured FrankenGit Leverage | EV Score & Proof Obligation | Compiled Runtime Artifacts & Fallback Trigger |
| --- | --- | --- | --- | --- |
| **A12 — Submodular CELF/Knapsack-CELF Bitmap Selection + Integer Empirical Entropy Floor + SuRF-Mixed** | **Submodular Maximization (`27-COMBINATORICS-SUBMODULAR`: exact `(1 - 1/e)` uniform cardinality AND Leskovec Knapsack-CELF `>= (1 - 1/sqrt(e))` under non-uniform `64 MiB` Roaring byte-size cap!)** + **Information/Coding Theory (`23-INFO × 35-CODING = ++`)** + **SuRF-Mixed (`§8.13`: 4-bit real range suffix + 4-bit SHA-256 point suffix)** | Maximizes `upload-pack` walk reduction under `A1`'s `64 MiB` bitmap budget (`>2x` better hit efficiency than stock Git fixed stride); computes integer milli-bits/byte conditional entropy floor `H_emp(O_t \| O_{<t})` (`info_budget` card) for `NEG-058`/`DUR-025`; adds `O(1)` negative OID prefix & range filters over pack/delta stores | **`EV = (5×5×4)/(3×2) = 16.7` (Tier A)** · Obligation #12 (*`(1-1/e)` cardinality / `(1-1/sqrt(e))` knapsack*) + Information Lower Bound | Pure-Rust integer CELF + Leskovec Knapsack-CELF (`max(f(S_unit), f(S_density))`) in **`crates/fgit-pack/src/celf_bitmap.rs` (`L1`, zero `L1->L2` dep on `fgit-graph`!)** + `SuRF-Mixed` (`4-bit real` for order-preserving range probes + `4-bit fgit_crypto::sha256_digest` strictly for point probes, bypassing hash bits on ranges!) in `crates/fgit-pack/src/surf_filter.rs` (`L1`, zero `blake3` dep!) + integer `info_budget` Galaxy-Brain card in `crates/fgit-benchmark/src/entropy_floor.rs` (`L2`) flagging diminishing returns within 15% of floor. |
| **A13 — Algebraic Normalization + E-Graph Certified Policy & Query Rewriter** | **Algebraic Normalization (`07`) × E-Graph Equality Saturation (`§6.6` / `08-CERTIFIED-REWRITE-PIPELINES`) (`++`)** | Evaluates complex branch-protection, enterprise, ephemeral-Ed25519 capability caveat, and `A10` Leapfrog authorization-pushdown predicates on every push/query without ANY risk of widening permissions (`AGENTS.md §8–9`) | **`EV = (4×5×4)/(3×2) = 13.3` (Tier A)** · Obligation #7 (*Rewrite Soundness*) | Extends existing `crates/fgit-policy/src/{eval.rs,compile.rs}` (`L2`, zero dep on `fgit-graph`/`fgit-evidence`!) with bounded pure-Rust e-graph saturator (`max_nodes = 4096`, `max_iters = 16`) emitting compact **Rewrite Certificates** checked in `O(proof_len)` via **rule-table LHS→RHS AST replay + SHA-256 step chain**; `crates/fgit-node` (`L4`) bridges certified predicates into `fgit-graph::leapfrog` (`A10`) & `fgit-evidence::galaxy_brain` (`A11`); timeout/invalid cert executes unrewritten AST fail-closed. |
| **A14 — Merkle-Interval Anti-Entropy & Escrow Bounded-Counter Quotas (Wave 4 D2)** | **Merkle-Interval Anti-Entropy (`§13.14`, `O(d log(N/d))`)** + **Escrow / Bounded-Counter CRDTs (`§8.12`)** | Eliminates `O(N)` full-keyspace scans during multi-cell replication (`rs36`) and eliminates global cross-region locks on push/storage quota checks (`fg104`) while preserving `usage <= quota` conservation mathematically | **`EV = (4×4×5)/(3×2) = 13.3` (Tier A, Wave 4)** · Conservation Invariant + Anti-Rollback | Strictly layered: pure-`L0` Escrow bounded-counter algebra extending `crates/fgit-resource/src/quota/` (`fgit-types` ONLY, zero `L0->L2` dep!), ADR-0003 `fgit_crypto::merkle` SHA-256 Merkle-Interval reconciliation in `crates/fgit-authority/src/merkle_interval.rs` (`L2`, zero `blake3` dep!), and durable `FsqliteAuthorityStore` `SIGKILL`-recovery + WAN sync in `crates/fgit-node` (`L4`). |
| **A15 — Hierarchical LRC + Zero-Download PoR (`fgit-raptorq` / `fgit-repair`)** | **Local Reconstruction Codes (`§1.4`, `(k=6,l=2,g=2)`/`(k=8,l=2,g=2)`)** + **Challenge-Response Proofs of Retrievability (`§11.10`)** | Even after `738g` fixes `NEG-049` with `(k=6,m=2)` striping (`1.33x`), recovering 1 lost shard still reads all `k=6` surviving domains (`6x` repair BW); auditing remote backups currently requires full download | **`EV = (5×4×4)/(3×2) = 13.3` (Tier A)** · Repair Bandwidth Halving + PoR Soundness | Local XOR parity groups of `k/2` shards cut single-shard repair I/O by **50%** while retaining `<1.5x` total storage & global RFC 6330 RaptorQ multi-domain recovery; `fgit-crypto::merkle` SHA-256 spot-check `PoR` audits remote/off-node backups in `<32 KiB` (zero `DEP-181` `blake3` leakage); automatic fallback to global RaptorQ decode on `>=2` failures in one local group. |
| **A16 — Causal SCM Counterfactual Diagnosis + Dormant `fgit-statistics`/`fgit-witness` Activation** | **Structural Causal Model (`21-CAUSAL-INFERENCE`)** + **Neely `LyapunovGovernor` (`fgit-statistics/src/lyapunov.rs`)** + **`OffPolicyEvaluator` (`off_policy.rs`)** + **`fgit-witness` (`voi`/`ladder`/`sketch`/`retry`)** | **`4,841 LOC` of pure-Rust math (`2,346 LOC` dormant `fgit-statistics` modules [`expected_loss`, `beta_bernoulli`, `controller`, `off_policy`, `elimination`, `lyapunov`, `conformal`] + `2,495 LOC` 100%-unlinked `fgit-witness`, out of `6,358 LOC` total) has ZERO production callers**, while `joint_budget.rs` lacks Lyapunov stability and `fg doctor` reports symptoms instead of counterfactual root-cause interventions (`P(p99_ok \| do(action))`) | **`EV = (5×5×5)/(2×2) = 31.25` (Tier S)** · Queue Stability ($\limsup \frac{1}{T}\sum \mathbb{E}[Q_t] < \infty$) + Causal Identifiability | Activates dormant `LyapunovGovernor`, `expected_loss::compare_ppm`, `SplitConformal`, `OffPolicyEvaluator`, and `fgit-witness::{voi,ladder,sketch,retry}` (building alongside already-live `EProcess`/`Cusum`/`PolicyGate` in `adaptive_retry.rs` & `atp_transfer/telemetry.rs`) into `joint_budget.rs`, `fgit-benchmark`, `OneNode::refine_source_initial_local_in`, and `fg doctor --diagnose-latency --json`; emits Level 2 Galaxy-Brain Causal Cards; falls back deterministically to static foreground floor on calibration drift. |

**Mandatory Timescale-Separation Hierarchy (`>= 10x` Separation Across All 6 Active Controllers — Zero Limit-Cycle Oscillation):**
`τ_S3-FIFO (~10 us–1 ms) << τ_FlatCombiner (~2–20 ms) << τ_RetryController (~100 ms–2 s) << τ_LyapunovJointBudget (~1–10 s) << τ_ZSetIVM/Backoff (~10–60 s) << τ_LRC/RaptorQ/AutoCkpt (~1–15 min)`. Enforced via explicit interference microbenches in companion verification campaigns (`8wmnz` + Round 4 control-plane campaign).

**Complexity Budget & Pairwise Composition Verification (`alien-artifact-coding` Family 25 + Diminishing-Returns Ledger):**
- **Total active families across the entire `>100K LOC` workspace (`49` crates): `7`** (strictly inside the `5–8` family ceiling, max `1–2` families per subsystem): (1) Bayesian Decision/Loss + Lyapunov + Causal SCM (`A11`/`A16`), (2) Mondrian CRC + Anytime-Valid E-Processes + Changepoint + CVaR/DRO (`A6`/`15zs`/`A9`/`A11`), (3) Sheaf Cohomology + Categorical Descent (`A8`), (4) Tropical/Min-Plus Network Calculus + Queueing (`A9`), (5) Submodular + Information/Coding Theory (`A1`/`A12`/`A15`/`738g`), (6) Algebraic Normalization + E-Graph Certified Rewrites + Leapfrog/Provenance + LDFI/Lean (`A4`/`A10`/`A13`/`l2ft`/`3wzm`), (7) Cryptographic Capability & Transparency Algebra (`A5`/`6e92`/`h12z`).
- **Zero unresolved `-` tensions (`25-COMPOSITION-COMPATIBILITY-MATRIX.md`):**
  - `Bayesian Decision × Mondrian CRC` → `++`
  - `Anytime-Valid E-Processes × Changepoint (CUSUM/BOCPD)` → `++` (explicitly eliminates the `Conformal × Changepoint` `-` tension!)
  - `Sheaf Cohomology × Categorical Descent` → `++`
  - `Queueing × Tropical/Min-Plus Network Calculus` → `++`
  - `Information Theory × Coding Theory (LRC/RaptorQ)` → `++`
  - `Algebraic Normalization × E-Graph Equality Saturation` → `++`
  - `Graph Theory (Leapfrog) × Causal/Provenance Semirings` → `++`
- **Explicitly REJECTED low-EV / ornamental math (Diminishing-Returns Stop Rules):** Fully Homomorphic Encryption (`§11.1`), ORAM (`§11.2`), zkSNARKs (`§11.3`), Babai Graph Isomorphism (`§10.1`), Spiking Neural Networks (`§12.8`), Rough-Path signatures (`09`), and Learned Indexes (`§8.4` — unsafe under adversarial Git OID distributions) are explicitly barred unless a concrete measured failure signature later justifies `EV >= 2.0`. Furthermore, **Wave 0 operational gates (`52/52` debt, `origin/main` merge, `harness_portability.sh`, live CPU spin-loop) ALWAYS preempt Wave 2–4 math**.

#### Execution waves and exact ownership (existing owners preserved; 76 active zero-overlap Dec 18 bridge & Ambition Rounds 1–5 beads verified across 5 refinement rounds)

| Wave | Scope & Strategic Goal | Existing Active Owners Preserved | New Zero-Overlap Implementation & Companion Test Beads Added (2026-12-18, All Verified & Acyclic) |
| --- | --- | --- | --- |
| **Wave 0 — Unblock Fleet, Tracker, Git & Live Forge** | Restore RCH worker convergence/disk (`14/15` workers + `ovh-b`/`ovh-a`), clear stale zombie `in_progress` slots (`<16` for `.4.82`), drain `35` `batch_pending` + transition ~19 landed Dec 17–18 beads with SHA-bound receipts, reconcile `main <-> origin/main` (`[ahead 429, behind 20]`) & root hygiene, fix live-failing G0 `harness_portability.sh`, stop live 91.2% CPU `index_maintenance` spin-loop, decouple live forge systemd deploy slots & add shadow-canary deployment qualification probe, clear OD-1 `fg048c` transitive blocking edges, fix 80d-stale `fg046b`/`fg019c`/`0zjt`, rule on `pss8`/`fjsz`/`zy8q.4..7`. | `x2mv.4.82`, `fg046b`, `fg019c`, `fg035`/`0zjt`, `x2mv.4.84`, `br5r`, `pss8`, `fjsz`, `zy8q.4..7` | `frankengit-index-maint-refusal-backoff-btmb` (P0), `frankengit-harness-portability-g0-repair-vk0o` (P0), `frankengit-reconcile-origin-main-divergence-ivb5` (P0), `frankengit-retire-stale-od1-fg048c-edges-ffep` (P1), `frankengit-decouple-live-forge-deploy-slot-85na` (P1), `frankengit-znx5` (P1), companion shadow-canary E2E `frankengit-ij4e` (P1) |
| **Wave 1 — Close Gate-Integrity, Anti-Theater, Verifier & Toolchain Holes (G1–G14)** | Eliminate every silent-skip, proxy-theater, `grep -qF`-only, fail-open linkage, misrouted attack-matrix, unwired compatibility-ledger/Rust split-brain, 0-caller `fgit-policy::degradation`, self-minted agent `VerifierAttestation`/`GRAPH-007` mismatch, missing MCP wiring, and 50-crate nightly fallout defect — then verify composition via two independent companion E2E campaigns (`7sqj` + `osol`). | `fg051b`, `fg088`, `fg090`, `p7sa`, `sjzo`, `fxol`, `d00k` | `frankengit-4q5r` (G1 + static Sheaf overlap, P0), `frankengit-ighk` (G3, P0), `frankengit-ekeu` (G4, P0), `frankengit-8agl` (G2, P1), `frankengit-esdx` (G5, P1), `frankengit-p1rs` (G6, P1), `frankengit-rtqa` (G7, P1), `frankengit-gcm035-archive-suite-compat-gate-erh3` (P1), `frankengit-eliminate-fg088-fg051b-proxy-theater-blik` (P1), `frankengit-harden-agent-ecc-verifier-graph007-ig0k` (P1), `frankengit-nightly-advancement-50crate-fallout-pgej` (P1), `frankengit-7sqj` (G8 audit campaign, P1), `frankengit-verify-single-node-bridge-rehearsal-osol` (Tier-1 single-node rehearsal, P1) |
| **Wave 2 — Break Storage, Wire, Concurrency, Caching, Indexing, Control Plane & SLO Cliffs (Contracts A1–A3, A6, A8–A12, A15–A16)** | Fix `fgit-pack` adaptive DEFLATE + winnowing (`6tv6`) + Chu-Liu/Edmonds arborescence (`szl7`) -> `DUR-025` delta store (`<=5x`) + Roaring reachability (`yjtl`/`1okr`) + Submodular CELF landmarks/Entropy/SuRF (`zewke`/`83jl5`) + sharded cold ingestion (`mfu9`) + Z-Set IVM (`fqxs`/`2fbv`) + S3-FIFO (`b74j`/`qi3s`) + Conformal/CUSUM `FlatCombiner` (`x3lm`/`5a6t`) + activate dormant `fgit-statistics::LyapunovGovernor` & `fgit-witness` + `>=10x` timescale separation (`3a9ci`) + 5-Loss Decision Core & Galaxy-Brain (`gj1zu`/`6mj0m`) + Sheaf `H¹` Coherence (`ryafl`/`joc0i`) + Min-Plus Network Calculus (`u4g6t`/`hnola`) + Integer `CVaR_0.99`/DRO (`7mfqd`) + auto-checkpointing (`sv9k`) + systematic RaptorQ (`738g`) + Hierarchical LRC 50% BW cut & zero-download PoR (`1vgmt`) + `perf_targets.py` (`auyv`/`1s2a`) + companion campaigns (`lwfj`, `l6r7w`). | `zy8q.51`, `zy8q.13`, `x2mv.4.9`, `x0v8`, `x2mv.4.7`, `cr3p`, `uxo2`, `b854`/`nb4f`/`gzlq`, `x2mv.4.63`, `fg093` | `frankengit-6tv6` (P1), `frankengit-szl7` (P1), `frankengit-mfu9` (P1), `frankengit-sv9k` (P1), `frankengit-738g` (P1), `frankengit-1vgmt` (`A15` LRC+PoR, P1), `frankengit-yjtl`+`frankengit-1okr` (`A1`), `frankengit-zewke`+`frankengit-83jl5` (`A12`), `frankengit-fqxs`+`frankengit-2fbv` (`A2`), `frankengit-b74j`+`frankengit-qi3s` (`A3`), `frankengit-x3lm`+`frankengit-5a6t` (`A6`), `frankengit-ryafl`+`frankengit-joc0i` (`A8`), `frankengit-u4g6t`+`frankengit-hnola` (`A9`), `frankengit-7mfqd` (integer `CVaR`/DRO in `fgit-statistics` `L2` -> `fgit-slo`/`fgit-benchmark`, P1), `frankengit-gj1zu`+`frankengit-6mj0m` (`A11` Core+Galaxy-Brain), `frankengit-3a9ci` (`A11`/`A16` Lyapunov+`fgit-witness`+`>=10x` separation, P1), `frankengit-harden-perf-targets-oracle-gaps-auyv`+`frankengit-1s2a`, companion campaigns `frankengit-lwfj` (P1) & `frankengit-l6r7w` (6-controller interference, P1) |
| **Wave 3 — Cryptographic Hardening, Authenticated ATP, Certified Rewrites, Leapfrog, Causal SCM, LDFI, Asymmetric Capability Chains & Formal Proofs (Contracts A4–A5, A7, A10, A13, A16)** | Pure-Rust `sha1dc` (`6e92`), Authenticated `Noise_IK`/`XChaCha20-Poly1305` ATP + Merkle anti-pollution (`h12z`), activate existing integer `fgit-statistics::EProcess` (`15zs`), live `OneNode::refine_source_initial_local_in` (`fgit-graph::refinement`) integer Submodular CELF (`6f16`), `fgit-runner::output_store` receipt/quarantine custody + real `BuildInputCapsule` (`8j8t`), Leapfrog Triejoin + Provenance Semirings (`ltnen`/`ma1jb`), Policy E-Graph Certified Rewriter (`po3tr`/`a2tmb`), Cross-Entity 9-Family `NormalFormDerivationReceipt` over `fgit-reference` + Certified `FG-095` Workflow DAG Fusion (`a2e66`), Causal SCM Counterfactual Diagnosis via `OffPolicyEvaluator` (`gbvi9`), Lean `HIST-04..08` (`l2ft`, `3wzm`), LDFI (`pqhf`/`sreu`), Biscuit-style Ephemeral Ed25519 Capability Chains/CONIKS (`8259`/`o9j7`), companion campaigns (`k8eq`, `8wmnz`, `89ax`, `64zbq`), TLS (`x2mv.4.30`/`88g7`), hostile CI (`25cs`), `fgit-tui` (`fg094b/c`), safe Markdown (`x2mv.4.11`). | `x2mv.4.30`, `88g7`, `25cs`, `x2mv.4.69`, `fg094b/c`, `x2mv.4.11`, `x2mv.4.81`, `x2mv.4.66` | `frankengit-6e92` (P1), `frankengit-h12z` (`A7`, P1), `frankengit-15zs` (existing `EProcess` activation, P1), `frankengit-6f16` (Submodular CELF refinement, P1), `frankengit-8j8t` (`output_store`, P1), `frankengit-ltnen`+`frankengit-ma1jb` (`A10`), `frankengit-po3tr`+`frankengit-a2tmb` (`A13` policy E-Graph), `frankengit-a2e66` (9-family `NormalFormDerivationReceipt` + certified DAG fusion, P1), `frankengit-gbvi9` (`A16` Causal SCM, P1), `frankengit-lean-proof-bridge-hist04-hist05-l2ft` (P1), `frankengit-3wzm` (P1), `frankengit-pqhf`+`frankengit-sreu` (`A4`), `frankengit-8259`+`frankengit-o9j7` (`A5`), companion campaigns `frankengit-verify-agent-proof-bridge-campaign-k8eq` (P1), `frankengit-8wmnz` (P1), `frankengit-89ax` (P1), `frankengit-64zbq` (Round 5 frontier campaign, P1) |
| **Wave 4 — Full 1.0 & Subsequent Ecosystem Scope (Contract A14)** | Plan D2 clustered `AuthorityStore` + `fgit-authorityd` (`rs36`), Merkle-Interval Anti-Entropy & Escrow CRDT Quotas (`k1hfq`/`saguw`), tenant-safe cross-repo dedup (`pj3v`), D-WEB TS SDK + React reference app (`tapj`), policy-gated autonomous merge (`ckw6`), DSR native target matrix, second-host DR (`zy8q.12`), external adopter (`x2mv.4.65`), and owner-gated revival of `FG-098..104`. | `fg036`, `fg065`, `fg053`, `fg063`, `fg098..104`, `zy8q.12`, `zy8q.14`, `zy8q.19`, `x2mv.4.23/24/25/65` | `frankengit-rs36` (P2), `frankengit-k1hfq`+`frankengit-saguw` (`A14`, P2), `frankengit-pj3v` (P2), `frankengit-tapj` (P2), `frankengit-ckw6` (P2), companion Wave 4 ecosystem campaign `frankengit-zyut` (P2) |

*(Exact deduplication receipt across Rounds 1–5: 6 concurrently created exact duplicate beads — `frankengit-yf8h` → `b74j`+`qi3s`, `frankengit-2xjk` → `8259`+`o9j7`, `frankengit-vgewm` → `ryafl`+`joc0i`, `frankengit-7ynct` → `ltnen`+`ma1jb`, `frankengit-8gux3` → `zewke`+`83jl5`, `frankengit-supdr` → `k1hfq`+`saguw` — were cleanly transitioned to `deferred` with every downstream edge repointed cleanly, yielding **76 active zero-overlap Dec 18 bridge beads** [`42 + 34` across the two coordinated bridge lanes], **`0` cycles** in `br dep cycles` & `scripts/bv_compat.sh --robot-insights`, and **`1,010` total JSONL records** [`985` live + `25` tombstones, `677` closed, `192` open, `61` actionable, `17` `in_progress`, `35` `batch_pending`, `33` `blocked`, `11` `deferred`, `0` dirty].)*

#### End-to-End Verification Plan (Exit Criteria Once Bridge Completes)

1. **Constitutional & Release-Profile Gates (`Wave 0–1`):** `./scripts/verify.sh docs`, `./scripts/verify.sh constitution`, `./scripts/license_gate.sh`, `scripts/e2e/suites/harness/harness_portability.sh` (`55/55`, exit `0`), `scripts/e2e/suites/product/gate_integrity_audit.sh` (`7sqj`, M1–M7 100% killed), `frankengit-verify-single-node-bridge-rehearsal-osol`, and `./scripts/verify.sh release-single-node` (45/45 kept owners closed honestly, 0 missing suites, real 57-row `compat_ledger` green, signed DSR artifacts).
2. **Scale, Indexing, Caching & Durability Gates (`Wave 2`):** `scripts/e2e/suites/benchmark/wave2_scale_companion.sh` (`lwfj`) + `frankengit-8wmnz` proving CG2b `<=5x` storage amplification, `<2x` clone wire ratio, `>=90%` Roaring closure speedup, `>=20%` S3-FIFO hit-rate uplift, live 6,645-file `frankengit` & 45 MiB-blob `asupersync` sharded+Z-Set indexing (`0` CPU spin), auto outcome checkpointing, and `<1.5x` `(k=6,m=2)` striped + 10 MiB chunked RaptorQ recovery.
3. **Security, Formal Proof & Ecosystem Gates (`Wave 3–4`):** `scripts/e2e/suites/security/wave3_hardening_companion.sh` (`89ax`) + `frankengit-verify-agent-proof-bridge-campaign-k8eq` + `bash proofs/fg041/check.sh --dpor` (`HIST-01..08` verified under Lean `v4.32.0`, all planted mutants rejected, `sha1dc` SHAttered/Shambles blocked, ATP AEAD/anti-pollution verified, Biscuit-style ephemeral Ed25519 capability chains & CONIKS revocation verified, Ramdas e-process verified, `OneNode::refine_source_initial_local_in` & `output_store` verified) + `scripts/e2e/suites/ecosystem/wave4_ecosystem_companion.sh` (`zyut`) + `./scripts/verify.sh full` & `./scripts/verify.sh release` (DSR-only, zero GitHub Actions).

#### Phase 5 plan-space refinement log & final convergence receipt (`9a96306e4`, 2×5 sequential rounds converged to 0 defects)

- **Cycle 1 (Rounds 1–5 on initial 28 beads `B1..B13`, `A1..A6`, `A1-T..A6-T`, `B10-T`, `B11-T`, `A-MASTER`):** Created `frankengit-8wmnz` (`A-MASTER`); unlocked Wave 0 parallelism on `B10` (`85na`); added planted-mutant controls, cancellation containment, pre-allocation ceilings, and `frankengit.e2e.v1` NDJSON receipts — converged to `0/28` defects.
- **Cycle 2 (Rounds 1–5 after Ambition Rounds 4–5 materialized `A8..A14` + `A8-T..A14-T`, total 42 refined beads):**
  - *Round 1 (Completeness & corner cases):* Added `SectionState::NotConfigured` vs `UnobservedCover` distinction (`A8` `ryafl`), dual-hash `SHA-1`/`SHA-256` curve calibration + cold-start guard (`A9` `u4g6t`), `O(1)` empty-relation short-circuit & canonical variable ordering (`A10` `ltnen`), malformed-DAG cycle guard & 8-bit `SuRF-Hash` (`A12` `zewke`), canonical AC-sorting & SHA-256 step-chain binding (`A13` `po3tr`), raw non-UTF-8 Merkle ranges & `SIGKILL` Escrow debit replay (`A14` `k1hfq` / `A14-T` `saguw`).
  - *Round 2 (Topology & parallelism):* Unlocked parallel development of `A10` and `A13` (`A13-T` `a2tmb` blocks on both `A13` and `A10`); aligned `A9-T -> A1/A3/A6`, `A12 -> B11`, `A14 -> A11/A8`; confirmed `frankengit-gj1zu` (`A11`) as `#1` highest-impact keystone (`0.4610`) and `fg048c` as `#1` repository bottleneck keystone (`10`).
  - *Round 3 (Tests, Galaxy-Brain replay & rollback controls):* Added planted non-vacuity/falsification controls, instant rollback-toggle parity checks, offline Galaxy-Brain card replay verification, `#![forbid(unsafe_code)]`, and `B2` Layer-1 portability across all 7 new companion test beads (`6mj0m`, `joc0i`, `hnola`, `ma1jb`, `83jl5`, `a2tmb`, `saguw`).
  - *Round 4 (Adversarial & pre-allocation ceilings):* Eliminated all 4 remaining findings (`4/42 -> 0/42`): NaN/negative-duration guard + A/A stability (`A9-T`), 10k-edge star-graph DoS & empty-relation controls (`A10-T`), cyclic parent-link & 0-byte blob entropy controls (`A12-T`), 512-clause AC stress & cross-policy certificate replay refusal (`A13-T`).
  - *Round 5 (Final Convergence — zero changes required):* Confirmed **`ROUND 5 CONVERGENCE DEFECTS: []`** across all **42** peer-refined beads (`2,581..9,767` chars each, every implementation bead paired with a companion test/campaign bead, zero forbidden OSI/worktree wording, zero `RCH_CARGO_WRAPPER_BYPASS=1` endorsement).
- **Cycle 3 — Fresh-Eyes Adversarial Cross-Codebase Audit Pass A (`05c463fae`, across the 34-bead lane + full Dec 18 bridge doc against live `Cargo.toml`, `registries/crate_layers.tsv`, `registries/dependency_policy.tsv`, and Rust sources):**
  - Caught and fixed **14 concrete engineering & doc blunders** before a single line of implementation ran: (1) **Constitutional crate-layer violation in `7mfqd`** (`fgit-benchmark` [`L2`] cannot depend on `fgit-slo` [`L4`] -> relocated `tail_budget.rs` into `fgit-statistics` [`L2`] with explicit `Cargo.toml` edges in `fgit-benchmark` & `fgit-slo`); (2) **Duplicate X25519 + `DEP-181` `blake3` scope creep in `h12z`/`1vgmt`/`738g`/`l6r7w`** (`crates/fgit-ssh/src/x25519.rs` already implements 240-LOC safe RFC 7748 X25519 -> promote `fgit-ssh::x25519` into `fgit-crypto::x25519` and reuse `fgit_crypto::{merkle, derive, envelope}` instead of leaking storage-only `blake3`); (3) **`fgit_runner::output_store` contract misconception in `8j8t`** (`output_store.rs:1-21` stores exact-capsule execution receipts, quarantines & `OutputStorePin` using `fgit-crypto` SHA-256 `Commitment`s, NOT raw payloads, plus explicit `fgit-runner.workspace = true` in `fgit-node/Cargo.toml`); (4) **Existing `fgit-statistics::e_process` API alignment in `15zs`** (`EProcess` is already a `const fn` Bernoulli `u128` `PARTS_PER_MILLION` martingale with directed lower-bound rounding `W' <= W` -> added companion `BoundedRatioEProcess`, purged float literals, added explicit `fgit-benchmark/Cargo.toml` edge); (5) **Knapsack submodular bound bug + self-contradictory heading in `6f16` & `l6r7w`** (fixed variable-cost knapsack guarantee to `>= 393_469 ppm` [`1 - 1/sqrt(e)`] vs unit-cost `>= 632_120 ppm` [`1 - 1/e`], clarified `fg witness --galaxy-brain` introduced by `gj1zu`); (6) **Missing `fgit-witness` `Cargo.toml` edges & `fgit-resource` `L0` boundary guard in `3a9ci`**; (7) **`OpeAssumptionFailure` vs runtime `OpeRefusal::{OutsideSupport, EffectiveSampleTooSmall}` enum correction in `gbvi9`**; (8) **Exact verified `fg` CLI verb count (`78`, not `73`) in `ighk`** and real `fg index symbols`/`fg symbol-index` (not `fg symbols`) in `mfu9`; (9) **Real `Sha1CollisionDetector`/`Sha1BlockContext`/`BlockObserver` binding in `6e92`** & typo `.starts_with(""nightly-")` fix in `4q5r`; (10) **`FG-000A-PORT-019`/`vk0o` Layer-1 portability notes + `related` edges across all companion campaigns (`7sqj`, `lwfj`, `89ax`, `zyut`, `l6r7w`, `64zbq`, `znx5`)**; and (11) **Full internal count/path/contract reconciliation** across this Dec 18 section (`31 -> 76`, `677/934 -> 677/985`, `artifacts.rs:582 -> artifacts.rs:579`, `A12–A14 -> A12–A16`).
- **Cycle 4 — Fresh-Eyes Adversarial Cross-Codebase Audit Pass B (`05c463fae`, across the 42-bead lane `B1..B13`, `A1..A14`, `A1-T..A14-T`, `B10-T`, `B11-T`, `A-MASTER` + tables above):**
  - Caught and fixed **12 concrete constitutional, cryptographic, mathematical, and codebase-reuse blunders** across 24 beads + the Rounds 2–5 tables: (1) **Hard `L1 -> L2` layer violation + reused 2,246 LOC in `A1` (`yjtl`) & `A12` (`zewke`)** (`fgit-pack` [`L1`] cannot depend on `fgit-graph` [`L2`] -> moved Roaring bitmaps & CELF/SuRF strictly into `fgit-pack` [`L1`], extending existing `bitmap.rs` [872L] & `commit_graph.rs` [1,374L]); (2) **Hard `L2 -> L4` layer violation + reused 1,977 LOC in `A4` (`pqhf`)** (`fgit-lab` [`L2`] cannot import `fgit-node` [`L4`] -> kept `fgit-lab` trait-generic over `fgit-authority` [`L2`], extending `minimize.rs` [614L] & `search.rs` [1,363L], with live `OneNode` LDFI CLI in `fgit-node` [`L4`]); (3) **Hard `L0 -> L2` layer violation in `A14` (`k1hfq`)** (`fgit-resource` [`L0`, `fgit-types` only] hosts only pure-`L0` `quota/escrow.rs`, with durable `FsqliteAuthorityStore` recovery & WAN sync in `fgit-node` [`L4`]); (4) **Symmetric keyed-BLAKE3 offline-verifier cryptographic bug in `A5` (`8259`/`o9j7`)** (symmetric Macaroons require sharing `root_key` with offline verifiers, destroying verifier independence -> upgraded to **Biscuit-style asymmetric ephemeral Ed25519 caveat-attenuation chains** over `ed25519-dalek` [`DEP-051`] + ADR-0003 `fgit_crypto::sha256_digest`); (5) **ADR-0003 unnecessary `blake3` dependency across `A1`/`A3`/`A5`/`A12`/`A14`/`B7`** (switched all new footers, transcripts, Sparse-Merkle maps, SuRF-Hash suffixes, shard hashes, and Merkle-Interval digests to canonical `fgit_crypto::sha256_digest` — zero new `blake3` deps); (6) **`f64`/`NaN` drift & reused 1,622 LOC in `fgit-statistics` (`A11` `gj1zu`, `A6` `x3lm`, `A9` `u4g6t`, `A12` `zewke`)** (strict integer-only `u64`/`u128` ppm / ns / milli-bits, ZERO `f64`, extending existing `expected_loss.rs` [690L], `conformal.rs` [174L], `e_process.rs` [310L], `regime.rs` [240L]); (7) **Submodular knapsack theorem overclaim in `A12` (`zewke`/`83jl5`)** (separated exact `(1 - 1/e)` uniform cardinality from Leskovec Knapsack-CELF `>= (1 - 1/sqrt(e))` under `64 MiB` Roaring byte caps); (8) **Acyclic `L2` DAG & `L4` bridges pinned in `A9`/`A10`/`A11`/`A13`** (extending existing `fgit-policy/src/{eval.rs,compile.rs}` [708L+598L], zero `L2` cycles); (9) **Wrong `fg doctor` target in `A8` (`ryafl`) & unregistered `fg witness` verb (`A9`/`A11`)** (corrected `installation_doctor.rs` to repo-scoped `crates/fgit-cli/src/lib.rs:778` and explicitly marked `fg witness` as a NEW top-level CLI verb); (10) **7 explicit `related` coordination edges** added linking `A6`/`A9`/`A11`/`A13`/`A-MASTER` to `3a9ci`, `7mfqd`, `a2e66`, `l6r7w`, and `64zbq`; (11) **`B3` (`ivb5`) & table divergence synced to `05c463fae` (`ahead 423, behind 20`)**; and (12) **zero residual `f64`/`blake3`/`L1->L2`/`L2->L4`/`L0->L2` defects across all 42 beads** (`2,850..9,767` chars each).
- **Cycle 5 — Fresh-Eyes Adversarial Verification Pass C (`7f11ac7fe`, mechanical validation of all 122 `file:line` citations, every `frankengit-*` bead ID, projected post-bridge workspace crate graph across all 50 packages, and dependency completeness):**
  - Caught and fixed **8 additional concrete defects** across our beads + this Dec 18 section: (1) **Architectural misconception in `a2e66` / `64zbq`** (`crates/fgit-txn/src/lib.rs:1-115` ALREADY delegates unified folding to `fgit_reference::effect::ReferenceFolder` over `BTreeMap`/`BTreeSet`; the 9 `*_normal_form_tests.rs` files are per-entity test modules, NOT 9 separate normalizers -> reframed `a2e66` around certified `FG-095` workflow DAG dead-step/capsule fusion + a canonical `NormalFormDerivationReceipt` audit wrapper & cross-entity 9-family confluence suite over `fgit-reference`, zero second evaluator); (2) **Nonexistent bead ID in `esdx`** (stale suffix `-284k` -> real `frankengit-fg046b-webhook-ssrf-rdro`); (3) **Wrong method namespace in `6f16`** (`fgit-graph::refinement::refine_source_initial_local_in` -> real `fgit_node::OneNode::refine_source_initial_local_in` at `crates/fgit-node/src/source_retrieval/context/refinement.rs:85`); (4) **Missing `Cargo.toml` edge in `p1rs`** (explicitly add `fgit-evidence.workspace = true` to `crates/fgit-release/Cargo.toml`, `L2 -> L2`); (5) **Missing acyclic blocking/coordination edges** (`3wzm --blocks--> l2ft` on shared `proofs/fg041/` Lean files; `l6r7w --blocks--> 4q5r, x3lm, b74j` for the exact controllers/stages it tests; `1vgmt`/`3a9ci --related--> gj1zu` + single-schema `GalaxyBrainCard` ownership clarification on `15zs`/`1vgmt`); (6) **10 shifted `file:line` citations reconciled** (`maintenance.rs:50,534,549-553`, `doctor_evidence.py:110-134` & `:871-890`, `single-node.tsv:81`, `web/README.md:6`, `inventory.rs:109-114`, `agent_execution.rs:1157`, `execution.rs:159-165`, `graph_views.rs:1641-1873`, `tools/registry-check/src/main.rs:260-268,7399`); and (7) **Projected post-bridge 50-package crate graph verified 100% layer-compliant & acyclic (`0` crate cycles)**.
- **Cycle 6 — Fresh-Eyes Deep Crypto, Algorithm & Line-Drift Pass D (`7f11ac7fe`, second full adversarial sweep across the 42-bead lane + Cargo-layer DAG simulation):**
  - Caught and fixed **8 deeper cryptographic, algorithmic, mathematical, and codebase-alignment defects** before implementation: (1) **Closed `A5` (`8259`/`o9j7`) suffix-truncation vulnerability** (mandating a final `ek_{last}` Ed25519 proof-of-possession seal verified against `last_block.next_ephemeral_pk`, plus per-hop offline revocable `hop_capability_id_i` rather than root-only `delegation_chain_ids`, and building `revocation_tree.rs` directly on existing 1,083-LOC `crates/fgit-crypto/src/merkle.rs`); (2) **Fixed `A12` (`zewke`/`83jl5`) `SuRF-Hash` range-query false-negative bug** (upgraded to `SuRF-Mixed`: 4-bit real next-byte suffix for order-preserving range queries + 4-bit ADR-0003 SHA-256 strictly for point lookups, verified across 100k point + 10k range probes); (3) **Closed `A13` (`po3tr`/`a2tmb`) hash-only certificate loophole** (requiring rule-table LHS→RHS AST replay at every proof step in addition to SHA-256 chain continuity, with a planted hash-chained-but-unsound `Deny -> Allow` negative control, plus synced `a2e66` boundary note); (4) **Tightened mathematical statements** (`A8` exact Čech 0-cochain coboundary `δ⁰(s)_{ij}` + 2-simplex `ρ_{ijk}`, `A9` exact integer Min-Plus closed forms `h = T + ceil(b/R)` / `v = b + r*T` + M/G/1 P-K `c=1` vs Kingman G/G/c `c>1`, `A10` equijoin AGM scope); (5) **Reused 326-LOC `crates/fgit-projection/src/watermark.rs` in `A2` (`fqxs`) & removed illegal `L0` crate option (`fgit-types`/`fgit-resource`) + added oversize-item bypass cap in `A3` (`b74j`)**; (6) **Aligned `A14` (`k1hfq`) Merkle-Interval domain separation with `crates/fgit-crypto/src/merkle.rs`**; (7) **Simulated all 12 proposed Cargo edges against `registries/crate_layers.tsv` (12/12 `OK`, `0` Cargo cycles) and verified 100% of `blocks` edge directions across all 42 beads**; and (8) **Reconciled shifted line numbers in `A1`/`A5`/`A9`/`B2`/`B7`/`B8` (`web/README.md:6`, `single-node.tsv:81`, `agent_execution.rs:1157`, `graph_views.rs:1641-1873`, `inventory.rs:109-114`) + remaining internal prose counts (`3 → 5` Ambition Rounds, `Three → Five` Round 5 intro, neutral `42 + 34 = 76` wording, `7f11ac7fe` `ahead 429`).**
- **Cycle 7 — Fresh-Eyes `B1–B13` Line-Content, Bead-ID & Edge-Case Verification Pass E (`de0b07ebb`):**
  - Caught and fixed **7 final precision defects** across 9 beads + this Dec 18 section: (1) **Tightened `A-MASTER` (`8wmnz`) title & Wave 3 vs Wave 4 scope** (honestly titled `A1–A6 & A8–A13` matching its exact 12 `blocks` companions, with `A7` [`h12z`] and Wave-4 `A14-T` [`saguw`] explicitly linked `related` so Wave 3 never deadlocks on Wave-4 `rs36`); (2) **Fixed 2 truncated bead IDs in `A14` (`k1hfq`)** (`frankengit-fg036`/`fg065`/`fg104` → exact `frankengit-fg036-distributed-ejy` / `frankengit-fg065-hosted-ops-fsai` / `frankengit-fg104-billing-ledger-1v3q`); (3) **Hardened `A5` (`8259`) third-party discharge against cross-chain/cross-tenant transplant** (binding `final_chain_transcript_digest || ecc_commitment || verifier_key_id || tenant_id || repository_id || hash_algorithm || expires_epoch`); (4) **Eliminated integer floor-division bias & div-by-zero in `A12` (`zewke`) Knapsack-CELF** (exact `u128` cross-multiplication `delta_a * cost_b` vs `delta_b * cost_a`, `cost = max(1, bytes)`, skip `cost > B_max`); (5) **Verified live transitive blocker chains for `B4` (`ffep`)** (`fg051b` 2 paths → `fg048c`, `fg090` 3 paths → `fg048c`, `fg088` → `fg065-hosted-ops-fsai → fg036-distributed-ejy → fg036b-distributed-faults-3ab`); (6) **Corrected 7 shifted `B1`/`B2`/`B5`/`B7`/`B11` line-content ranges** (`tools/registry-check/src/main.rs:1989-2015` [line `2005` `if suites != "none"`], `fg-index-maintain.rs:522-536`, `harness_portability.sh:571-577`, `merge_queue_races.sh:83-91`, `execution.rs:159-166` / `161-165`, `agent_execution.rs:800-855`, `scripts/verify.sh:204-215`, plus full `scripts/e2e/suites/security/webhook_ssrf_corpus.sh:22`); and (7) **Purged the last 5 stale `408`/`1977-2003` references in this document (`0` stale needles remaining).**
- **Final tracker & graph receipt (`de0b07ebb`: `br stats --no-db --json`, `br dep cycles`, `br sync --status`, `scripts/bv_compat.sh`):**
  - `1,010` total JSONL records (`985` live + `25` tombstones): `677` closed, `192` open, `18` `in_progress`, `34` `batch_pending` (`verification_debt = 52/52` at hard ceiling), `20` `rework`, `33` explicitly `blocked`, `11` `deferred`, `0` dirty records (`Status: In sync`); `375` commits since `80d0290db`, `main...origin/main = [ahead 430, behind 20]`.
  - **Pass-3 Machine-Derived Symbol & Count Verification (`de0b07ebb`):** Verified 41/41 cited Rust traits/structs/methods against `crates/`, fixed `42/49 -> 41/49` `fgit-cli` crate reachability (`8` outside including `fgit-runner`), fixed `fgit-release-attempt.rs` (`27 -> 26` LOC), tightened `15zs` & `A16`/`3a9ci` to exact machine-derived dormant LOC (`4,841 LOC` truly dormant = `2,346 LOC` `fgit-statistics` + `2,495 LOC` unlinked `fgit-witness`, crediting already-live `EProcess`/`Cusum`/`PolicyGate` in `crates/fgit-authority-fsqlite/src/adaptive_retry.rs` & `crates/fgit-node/src/atp_transfer/telemetry.rs`), hardened Mermaid `LEAN --> LEAN2`, and verified `67/67` crate roots `#![forbid(unsafe_code)]`, `116` `fg-mcp` tools, `58` required + `117` optional `single-node.tsv` rows, and `36` `claims.tsv` SHA-256 digests.
  - `br dep cycles` & `scripts/bv_compat.sh --robot-insights`: **`Cycles: []`** (`0` cycles across all `1,010` records).
  - `python3 -B scripts/verify_release_single_node.py --graph-only --skip-prereqs`: `exit 3`, `dormant_open_owners`, exact **`owners_expected = 45, owners_reached = 45, owners_open = 9, suites_missing = 0`** (`manifest_digest = 5704e050...`, `bindings_digest = 9a84b4c7...` — zero unintended mutation of `FG-091`).
  - **Revision-bound verifier guardrails:** Forensic audit comments citing exact file:line defects added (no status mutations) to `fg088`, `fg090`, `fg051b`, `x2mv.4.84`, `p7sa`, `sjzo`, `fg046b`, `fg019c`, and `br5r`.
  - **Top `bv_compat.sh --robot-triage` recommendations (8 of top 10 are our refined Dec 18 bridge & Alien-Artifact beads):** `#1 frankengit-gj1zu` (`A11` Decision Core + Galaxy-Brain, `0.4610`, P1), `#2 frankengit-harden-agent-ecc-verifier-graph007-ig0k` (`0.3526`, P1), `#3 frankengit-index-maint-refusal-backoff-btmb` (`0.3475`, P0), `#4 frankengit-harden-perf-targets-oracle-gaps-auyv` (`0.2894`, P2), `#5 frankengit-6tv6` (`0.2752`, P1), `#6 frankengit-reconcile-origin-main-divergence-ivb5` (`0.2686`, P0), `#7 frankengit-eliminate-fg088-fg051b-proxy-theater-blik` (`0.2614`, P1), `#8 frankengit-harness-portability-g0-repair-vk0o` (`0.2608`, P0), `#10 frankengit-gcm035-archive-suite-compat-gate-erh3` (`0.2482`, P1).

---

## December 14, 2026 — release decision at `80d0290db`

**Hold the pre-1.0 single-node release.** A team can push with stock Git, refresh a pull request, require a check for that exact tip and land it in a controlled local run. An operator can restore selected authority data and exercise real repair. The open question for a prospective user is whether the **same supported installation** survives an interrupted check, an ambiguous write, credential revocation and loss of the original host. The evidence below covers separate parts of that journey. No production deployment, 1.0 completion or release date follows from it.

This update to `frankengit-65fe` is for the release owner and independent batch verifier. It supersedes the December 11 scheduling and release counts. Keep the earlier failures for comparison. Replace this decision when one named clean candidate has run the controls and recovery paths below. The underlying defects include a broken discovery set, an observed page-generation outage and performance checks that accept incorrect results.

Across the [48 outcomes](#current-decision-for-each-of-the-48-outcomes), 34 are partial, six blocked, five unproven and three have observed failures at the boundary being assessed. The failures concern release discovery, performance comparisons and page refresh. These are judgments about whole outcomes. The [12 local runs](#from-one-working-operation-to-one-supported-installation) completed 305 harness assertions against one prebuilt executable. That gives concrete reasons to keep building on the current design. The [work order](#work-order-for-the-release-owner-and-batch-verifier) starts with failures that prevent a user from seeing an up-to-date installation or a verifier from testing the candidate.

The release checks were repeated after the planning changes. The same nine owners remained unfinished, discovery reported the same two sets, and all 22 driver fixtures completed again. Manifest SHA-256 was `ca26c782d229d78cd4f36e445701d01b1ba889d7a7084145e582d0130fb15211` and bindings SHA-256 was `ef1caf34b6c7fc875498d907e68ecbfba2c64941aa7d01be3c90e5936d724453`.

### What the candidate would have to clear

| Question | December 11 | December 14 | Consequence |
| --- | ---: | ---: | --- |
| Retained single-node owners still unfinished | 10 | 9 of 45 | The other 36 have closed records. Those decisions do not qualify a new executable. |
| Required scripts absent | 11 | 7 of 58 | The graph-only check exits 1 with `manifest_missing` and executes zero suites. |
| Undeclared siblings in claimed areas | 1 | 9 | The separate discovery command exits 1 and names both sets. Fixing only the missing paths still leaves a structural failure. |

The owner set comes from the [profile registry](../registries/release_profiles.tsv). The [manifest](../scripts/e2e/manifests/single-node.tsv) and [reviewed bindings](../scripts/e2e/manifests/single-node.bindings.tsv) now distinguish claim, execution method, target and attribution. The December 11 owner-swap result is historical. All 22 local [driver tests](../scripts/test_verify_release_single_node.py) completed successfully with the distributed discovery change present (committed in `80d0290db` during this review). The negative controls include swapped owners, unknown values, wrong targets and changed bindings. These fixtures exercise the driver. They provide zero candidate suite results.

| Missing path under `scripts/e2e/suites/` | Owner | What must actually run |
| --- | --- | --- |
| `adr/adr0010_reconciliation.sh` | `.4.84` open | Resolve the toolchain evaluation conflict under the single-checkout rule. Replay compatibility, determinism and performance on an intentionally selected dated pin. |
| `release/fast_lane_baseline.sh` | `.4.82` rework | Demonstrate the current fast baseline and its failure control on the assembled revision. |
| `policy/degradation_matrix.sh` | FG-088 open | Exercise each [degraded mode](../ARCHITECTURE.md#20-degradation-matrix) and recovery. Include authority loss and an unresolved higher acknowledged root. |
| `raptorq/raptorq_failure_domain.sh` | FG-077.1 closed | Compare custody, device independence, key loss and corruption requirements against the existing hardening campaign. Reconcile its exact identity and binding only after that comparison. |
| `recovery/doctor_evidence.sh` | FG-051b open | Diagnose a damaged installation with a known cause and demonstrate safe recovery beside the healthy case. |
| `release/compat_ledger.sh` | FG-090 open | Consume actual supported Git/API results. Remove or alter one input and refuse the affected claim. |
| `workflow/merge_queue_races.sh` | FG-083b open | Race a tested candidate against target movement, changed approvals and queue reordering. Recover the original outcome after reply loss. |

The other three outstanding owners **have paths**. FG-019c and FG-046b are in rework for receive and webhook evidence. FG-035 still needs a complete DSR target attempt. Retain original failures, drain on interruption and rerun the real affected suites. The [full and release functions](../scripts/verify.sh#L213-L236) still have explicit dormant exits. A prerequisite can fail first. The public [release listing](https://api.github.com/repos/Dicklesworthstone/frankengit/releases) returned HTTP 200 and an empty array during this review. That says nothing about private builds. Any publication still requires an exact, signed local manifest, last, and the declared native target evidence. Keep the four exclusions explicit and retain `LicenseRef-MIT-OpenAI-Anthropic-Rider` on every asset.

### Why the open queue cannot finish this by itself

At intake the tracked export had SHA-256 `1a1eae3d5114888ac6e25e979051388fc152626b1dc69d43c786e9ab74d3581c`. Authoritative `br list -a --no-db --limit 0 --json` returned 877 live records. Of these, 677 were closed, 110 open, 19 in progress, 23 awaiting batch verification, 21 in rework, 22 blocked and five deferred. The compatibility view also counted 25 tombstones. Seven unassigned IDs appeared in `br ready`, versus 31 advisory recommendations counted as actionable. Neither queue is a measure of product completion.

I followed only blocking prerequisites from each of the [48 original anchors](#how-to-close-each-gap), including the anchor itself and stopping at closed records. **33** paths encounter unfinished work outside open and in-progress, **nine** stay inside those states and **six** start at a closed record (1, 16, 21, 22, 44, 45). A closed anchor can still leave major integration work. For example, FG-077.1 is closed while its required path is missing. No entire goal lacked a related record. Specific acceptance conditions below lacked an owner or an effective check.

The nine retained owners reach **27 distinct unfinished records** including themselves. Sixteen are open, five in rework, four in progress, one pending batch and one blocked. Only `frankengit-fg093-projection-substrate-1pu5` intersected the seven unassigned ready IDs. The limiting work is distributed across existing assignees, the verifier and owner decisions.

Two prerequisites deserve an explicit decision under `frankengit-pss8`. FG-088 depends on FG-036 which depends on FG-036b. FG-090 depends on FG-053. Distributed faults and LFS therefore still affect scheduling even though neither is a single-node claim. Both chains reach CG5. No unfinished path from the retained set to networked ATP or the cross-tenant campaign appeared under the same rule. The [December 9 decision](SINGLE_NODE_RELEASE_PROFILE.md) defines the direct set. Preserve all edges and obligations pending a ruling. A scheduling dependency grants no additional product claim.

### New observations that change the order of work

**1. Give every discovered suite a reviewed disposition.** At `80d0290db` the nine undeclared paths below are relative to `scripts/e2e/suites/`.

| Area | Scripts without a matching entry | Review before registration |
| --- | --- | --- |
| account_security, security | `ssh_deploy_key_identity_guard.sh`, `principal_deprovision.sh`, `private_read_surfaces.sh` | Confirm principal revocation and denied read coverage in the relevant served profiles. |
| forge, node | `account_export_reimport.sh`, `graph_views_nb10.sh` | Check account history and generation/disclosure coverage against the exact named owner. |
| transport | `fgit_ssh_ucr22.sh`, `ssh_multi_repo_routing.sh` | The exported-boundary consumer script invokes Cargo and lacks the standard suite declarations. Keep that evidence distinct from a live multi-repository SSH test. |
| treefs | `shared_host_materialization.sh` | Distinguish shared-block accounting under a trusted UID from hostile process isolation. |
| repair | `raptorq_hardening_e2e.sh` | This is the same owner as the missing RaptorQ row. Do not count two independent unimplemented features or grant automatic equivalence. |

The repair overlap is testable. The existing script [chooses its execution method](../scripts/e2e/suites/repair/raptorq_hardening_e2e.sh#L468-L484). With the executable below it recovered a byte-identical bundle, checked 12 cloned blobs per format through the pinned Git oracle and recorded key revocation and erasure checks. Its terminal still cannot satisfy a different suite ID. Compare the two contracts, including actual failure-domain separation, and retain a negative control that moves the script without updating its reviewed binding. Re-run discovery before compiling any candidate. A blanket `optional` change would conceal missing proof.

**2. Restore page generation without weakening publication policy.** The [generator](../web/src/viewer/generate.ts#L135) obtains a permit [before opening its store](../web/src/viewer/publication.ts#L18-L23). At 19:03:50 and 19:19:36 EST the user service logged a visibility refusal and failure for both `frankengit-forge` and `frankengit-forge-asupersync`. This differs from the older whole-tree 404 reported on `br5r`. The current [permit check](../web/src/visibility.ts#L129-L179) returns the same absence on a local binding problem, failed request, malformed response or genuine policy denial. The logs identify the stopping point only. Local Bun 1.4.5 viewer tests completed 32/32 at `80d0290db`, including controlled public and denied generation. They cannot establish live freshness.

Give the authorized operator a bounded reason and a safe next action (`frankengit-t4u1`). Keep public responses indistinguishable. Test old/new server and generator combinations during rotation, with a private transition between writes. Require current authority before retry. The operator still owns recovery of both installations on `br5r`. Verify the rendered revision and freshness independently after a successful run. This assessment read service status and logs only.

**3. Prove that the performance lane can detect a wrong answer.** All ten [targets](../registries/performance_targets.tsv) are specified, pending ratification. The [four unit tests](../scripts/e2e/suites/benchmark/test_perf_targets.py) ran successfully at `80d0290db`. The cases below use the actual comparison statements extracted without edits from [perf_targets.py](../scripts/e2e/suites/benchmark/perf_targets.py) (SHA-256 `01d0623d59a8d19bce03d4249294dbaee5e4547e30811e6404651dc8cb3787b2`). Each trial initialized the row's Boolean to true. These controlled inputs test what the predicate rejects. They say nothing about the correctness of any actual server response.

| Row and lines | Input that kept the Boolean true | Control that set it false | Work before accepting timing |
| --- | --- | --- | --- |
| PERF-007, 676–677 and 687–692 | Reverse 32 issues and four PRs or duplicate one identity throughout. Substitute unrelated exit 101 for the over-limit errors. | Remove one issue or allow limit 101. | Compare canonical identities, versions and exact order. Check typed failures for both lists. The 100/101 request limit differs from the 16,384-entry state bound. |
| PERF-008, 770–775 | Repeat a `source_context_initial` packet with `files=[{}]` or identical impossible offsets. | Empty result or changed repeat. | Resolve every reported span against the authorized canonical bytes at the same generation. Test identical wrong packets as well as changed ones. |

The same source compares OID sets for PERF-001, losing ref names. PERF-002 [counts local pack files](../scripts/e2e/suites/benchmark/perf_targets.py#L321-L329) or the entire objects directory. A local pack length cannot establish HTTP egress. The shell [accepts host Git](../scripts/e2e/suites/benchmark/perf_targets.sh#L33-L48), while the comparison requires a pinned, sandboxed oracle. One server also handles repeated fresh client directories. Record client and server cache state separately. Keep the raw [NEG-058](NEGATIVE_EVIDENCE_LEDGER.md) observation of 708,508 versus 67,986 bytes (10.42× against a proposed 5× ceiling on one 24-commit corpus). That earlier host-Git result justifies investigation. It cannot qualify an active target. Fix the oracle on `frankengit-nb4f` before using the numbers to choose an optimization.

### From one working operation to one supported installation

Reproduce on the canonical checkout. The baseline is `80d0290db61aed9f54d351ef401d4d1b6fbdeea9`, tree `c4c216c871b7ccda88b3f3a50a670aff8f1cef08`. The shared checkout was dirty and diverged from the cached remote. Its pre-existing changes include CLI, admission and proof work. The intake began one commit earlier at `c669d37ed`. The [graph-only driver](../scripts/verify_release_single_node.py) and `scripts/e2e/run_all.sh --profile single-node --list` each exited 1. The driver with `--skip-prereqs` and the diagnostic executable and digest below exited 1 with `manifest_unregistered`, seven missing, zero passed, `release_evidence=false`. The license gate exited 0 at the named revision. No Cargo union, clean native build, governed verification, DSR publication or independent review was performed here.

For every row below, `FG_BIN` was a private copy of an existing Linux executable with SHA-256 `78d89699f4f7de835b5e88403e50a90e8338251c7d147c2ebef83d56479313e6`. Its build revision was not established. The source SHA above identifies the harness. Use the same Node 26.8.1 pin and verify the installed Git 2.54.0 oracle through `scripts/e2e/oracle/oracle.sh verify git-2.54.0` first. The figures are terminal assertion counts and the final event's `elapsed_ms` for one run each. All twelve terminals report containment OK, zero outstanding obligations and skipped cleanup with retained evidence. No timing here is a throughput benchmark.

| Script under `scripts/e2e/suites/` | Terminal | ms | Boundary exercised |
| --- | ---: | ---: | --- |
| `tier-a/git_daemon_differential.sh` | 21/21 | 405751 | 18 rows, 624 checks, no harness errors. Raw loopback versus pinned Git file transport. |
| `transport/stock_http_push_faults.sh` | 70/70 | 11290 | Two HTTP interruption boundaries and process loss with intact storage. |
| `workflow/stock_push_landing.sh` | 3/3 | 145068 | 11 cases per hash format, including exact refreshed checks and ordered recovery. |
| `workflow/queue_merge_service.sh` | 1/1 | 13250 | Service driver completion. Queue race acceptance remains open. |
| `agent/source_publication.sh` | 1/1 | 26424 | Sponsored source driver. Whole-run settlement remains open. |
| `forge/scoped_event_feed.sh` | 7/7 | 29837 | HTTP and MCP scope, pagination, append and restart. |
| `search/initial_retrieval_cli.sh` | 64/64 | 64103 | Initial lexical and symbol retrieval. |
| `verify/verified_blob_http.sh` | 5/5 | 5578 | HTTP blob proof flow. |
| `recovery/authority_companions.sh` | 40/40 | 7714 | Local archive, companion handling and interrupted restore. |
| `repair/raptorq_hardening_e2e.sh` | 12/12 | 9459 | Native hardening path, including bundle parity and key lifecycle. |
| `operator/remote_issue.sh` | 62/62 | 119784 | Actual Node clients, native HTTP, canonical issue and inbox reads, recovery and drain in both formats. |
| `operator/backup.sh` | 19/19 | 10902 | Export, sign, refuse a newer omitted checkpoint, restore without original paths and resume with local replicas. |

Tier A `results.json` has SHA-256 `bd46ca215c6a6acade4637bb85215f0c55bacf439f86559272243f61d165c7c4`. The four recorded differences cover reachable wants, filters, HEAD deletion policy and push options. Retain those differences and the narrower transport scope in generated claims. A fault run with intact storage cannot establish disaster recovery.

**The next complete demonstration** should use the same installed artifact, tenant, native OIDs, transaction keys and outside-held anchors across the team, agent and recovery runs (`.4.23`, `.4.24`, C12, `fb05`). Use a separate test repository of at least 1 GiB with at least 10,000 commits. Preserve original failures and repeat in both formats.

1. Obtain the candidate from the verified installer on an empty host. Record installed hash and policy, software and schema versions. Start timing at the documented operator entry point. Repeat with a similarly named wrong executable.
2. Import the repository, publish a sponsored binary edit, push an update and force one stale review and one wrong-tip check. Verify denied attempts cannot move the protected target. Revoke one otherwise eligible actor while the authorized control continues.
3. Interrupt before durable intent, after the script exits, after head replacement and before the response. Recover the same sealed key, then change its body. Require one terminal decision, one atomic ref/PR result, no silent script replay, and explicit unresolved custody where completion cannot be established. Observe the original outbox obligation separately from external delivery.
4. Restore on an independent host without the first host's database, projections, cache or secrets. Withhold the newest acknowledged root once. Refuse rollback. Restore the intact twin, rebuild derived views, compare refs, Git bytes, review and issue histories, outcomes and policy. Verify fresh credentials work and revoked credentials disclose nothing. Measure outage, operator actions, transferred bytes, rebuild work and residual obligations.
5. Only after those comparisons, repeat the upgrade and rollback boundary, package with DSR and hand the public procedure to an unaffiliated operator. Keep the campaign separate from the 45-owner profile. This is a product acceptance sequence and grants no gate exception.

### What the user-facing tests establish

Run [the pinned controller](../scripts/verify_js.mjs) with Node 26.8.1 on Linux x64, once for each scope below. All three reported the dirty `80d0290db` harness. The named source SHA alone cannot reproduce uncommitted changes. These counts overlap focused reruns and should never be added together.

| Scope | Result | Interpretation and next test |
| --- | --- | --- |
| Browser, 202 files | 5,666 successful, one skip. With Chrome supplied, 5,667 successful, zero skips. | The native browser case exercises the compact encoder. The count includes module tests. Still exercise real edit, revoked save, reconnection and mobile reads against a candidate. |
| Scripts, 89 files | First run 1,875 successful, one failure and 12 skipped. Repeat 1,876 successful and 12 skipped. | The [backup deadline case](../scripts/tests/repository-backup-recovery-cli.test.mjs#L163-L168) expected `native_import_deadline` and got `backup_deadline`. Isolating that case produced four expected results then the mismatch again. Record when the child started and who stopped it (`5z7r`). This finding establishes neither data loss nor a faulty restore. |
| Operator, 246 files | Both full attempts exited 124 after 600 seconds. With Git 2.54.0 available, TAP reached number 5,249, with one visible failure and no aggregate terminal. | Twelve source-edit files were reported interrupted. The supervisor observed descendants after runner exit and later reported group quiescence. Compare per-file costs and contention to an isolated control under the same enforced budget (`gbfe`). |
| Pinned subsets | Without the fixture root, 376 failures in eight pull files reported unavailable Git. With the pin, those files completed 392/392. The 49-file suffix from `source_edit_publish` completed 1,440 with 13 skipped. | After verifying pinned Git 2.47.3, [the twelve refactoring cases](../tests/operator/source_edit_refactoring_git_oracle.test.mjs) completed 12/12 separately. The remaining skip requires a non-Linux host. Separate runs provide no replacement terminal for the 246-file profile. |

In the second operator attempt [the issue test](../tests/operator/forge-issues.test.mjs#L715-L719) expected `submitted_unknown` after stalling the reply. The callback rejected `issue_operator_cancelled_or_deadline` without printing the actual state. It succeeded five times in isolation. The [operator](../scripts/lib/forge-issue-operator.mjs#L88-L143) spends the same 100 ms on preparation, token, reads and two durability barriers before sending. Capture the original phase and prove the peer received one body before demanding post-send uncertainty (`3lf8`). Retain an unsent twin. A retry must reconcile the saved key first.

The twelve skipped scripts cases need `FG_NATIVE_BIN`. A focused 62-test run using the original 437,686,136-byte debug binary recorded 54 successes and eight [size refusals](../scripts/operator/source_package_native.mjs#L20-L31) before native package capture. Removing debug sections from a private copy produced 114,421,568 bytes, SHA-256 `df8677a37ba466bae6fca32a3f7feb029f6285c4fe5f9c0145a26be3fa2342c3`. At mode 0775 that copy elicited eight [ownership refusals](../scripts/operator/workflow_watch_io.mjs#L102-L107). At 0500 the expanded selection `scripts/tests/repository-backup-export*.test.mjs` and `scripts/tests/source_package_native.test.mjs` completed 115/115, including the twelve previously skipped cases. The size and mode checks behaved as specified. Preserve both controls for packaging. The transformed file is a second diagnostic artifact with no release identity.

### What changed under the architecture

The [README](../README.md) contains a dated October snapshot and a December 11 integration boundary. Neither is a live inventory. Its historical 5.35 GB mirror used an enlarged limit. For onboarding, test the documented defaults beside the larger envelope and retain refusals with actual byte counts. The prebuilt Tier A run above used a much smaller corpus.

* **Integration progressed.** The manifest traversal including target-specific dependencies reaches 42 of 49 crates under `crates/` from `fgit-cli`. This is a source upper bound. The seven outside are benchmark, lab, object-store, porcelain, proof-bridge, slo and witness. Several are expected to be independent tools. In particular, supersede the old “library only” finding for goal 26. [The CLI](../crates/fgit-cli/src/evidence_commands.rs#L674) now calls [durable evidence import](../crates/fgit-node/src/evidence_exchange.rs#L834). [Network ATP](../crates/fgit-cli/src/bundle/atp.rs#L886) and [organization impact](../crates/fgit-node/src/org_impact.rs) also have real entry points. Check negative cases at those consumers.
* **Capacity still matters.** The served [writer limit](../crates/fgit-node/src/lib.rs#L6983) is one. This says nothing about parallel preparation inside a writer. The [canonical codec](../crates/fgit-codec/src/canonical_state.rs) limits forge positions and outbox entries to 16,384 each. Measure hot-write service, rebuild cost and cold reopen separately. See the [scale experiments](#what-breaks-at-scale). Preserve budgets, current grant checks, exact predecessor publication, ordered effects and recovery on every comparison.
* **There are deliberate stops.** The [transport](../crates/fgit-object-store/src/lib.rs#L184) refuses unadmitted TLS. The [runner](../crates/fgit-runner/src/lib.rs#L1150) has a trusted-host boundary. The [artifact producer](../crates/fgit-node/src/treefs_workspace/trusted_workflow/artifacts.rs#L579) emits null capsule and check IDs with reuse disabled. A supported remote store, hostile CI and safe reusable build outputs each need substantive work.
* **Claim coverage is narrow.** The seven [claim rows](../registries/claims.tsv) have 36 matching path and SHA-256 references, including repetitions. Six rows are marked verified and one implemented. The [invariant registry](../registries/invariants.tsv) records one implemented and 16 specified. All 26 CALM operations, 25 durable object rows and eight publication primitives are marked specified. All nine graph views are marked implemented. These are recorded classifications and hash comparisons. The [proof inventory](../proofs/fg041/generated/COVERAGE_INVENTORY.md) gives two reference classes and one bounded Rust differential. HIST-04 through HIST-08 still require work, including lost replies, full admission, batching, durable crash recovery and GC/repair races. HIST-09 excludes unbounded histories and regional replication.
* **Decisions still matter.** Respect OD-1 for owned HTTP and browser code and OD-4 for the narrow transitive probe. Keep `nightly-2026-08-31` until the dated advancement is reconciled under `.4.84` on canonical main. Escalate the §4.2.1 versus §49.10 packages and queue scope to `frankengit-audit-contract-reconcile-fjsz`. Retain both obligations pending a ruling. The release hold remains independent of that interpretation.

### Current decision for each of the 48 outcomes

Use the numbers with the [source, test, cost and effort table](#how-to-close-each-gap), [Plan §§4 and 7 index](#requirements-that-cut-across-product-areas) and [22 completion clauses](#execution-order-and-definition-of-done). The December 14 findings and ordering take precedence over earlier assessments. **Partial** means a real path exists with unmet acceptance. **Blocked** identifies a known refusal, missing capability or decision. **Unproven** means the reviewed evidence cannot establish the whole outcome. **Failed** marks an observed failure at the stated boundary. Each anchor is one way into the work, even if the anchor is already closed. C numbers abbreviate `frankengit-epic-zy8q.N`, .4 numbers abbreviate `frankengit-root-doctrine-x2mv.4.N`, and short IDs omit `frankengit-`.

| # | User outcome | Current finding and decisive next comparison | Anchor at intake |
| ---: | --- | --- | --- |
| 1 | Import, retry and export | Partial. Loose and packed paths exist. Interrupt a mixed import and compare every exported ID, ref and retry outcome. | `pc9g` closed |
| 2 | Clone, fetch and push | Partial. Tier A and HTTP interruption worked within scope. Replay all carriers, policy differences and limits on the candidate. | `.4.60` blocked |
| 3 | Serve a team over SSH and HTTP | Partial. Test proxy and SSH routing together during key rotation, reload and drain. Include the newly discovered multi-repo consumer. | C17 open |
| 4 | Attribute each write | Partial. Revoke a team grant between authentication and admission. Compare every endpoint and the existing-session case. | C15 open |
| 5 | Enforce review and check rules | Partial. The stock landing run binds refreshed tips. Race a stale vote, a new tip and a late result across restart. | `.4.23` open |
| 6 | Review, rebase and merge | Blocked. Rework the pinned merge comparison. Compare conflict classification and resulting trees under both hash formats. | `mey1` rework |
| 7 | Retain issues and inbox history | Partial. Issue, inbox and recovery worked on small inputs. Compare every page and restart across the 4,096 and 16,384 boundaries. | `.4.7` active |
| 8 | Reconcile events | Partial. Scoped feeds survived restart. Require durable outbox custody through a lost acknowledgement and retry. Check webhook rework separately. | `.4.52` rework |
| 9 | Read and edit in the browser and terminal | Partial. Module coverage is substantial. Demonstrate an unsaved edit through disconnection and revoked save on real clients, including the API-only TUI. | `4stu` blocked |
| 10 | Search current authorized state | Partial. Initial retrieval ran. Compare a complete same-generation scan with ranked and progressive results after pushes, revocation and rebuild. | `v3wo` blocked |
| 11 | Run and settle CI | Blocked. The trusted runner is usable within its boundary. Recover interrupted attempts once, drain children and independently establish hostile isolation. | `.4.12` active |
| 12 | Complete a sponsored change | Partial. The source driver finished. Recover sponsor, grant, effect receipts, exact bytes and verifier independence through a cancelled run. | `.4.24` open |
| 13 | Recover after losing a host | Partial. Companion and backup runs establish local recovery. Lose the original host and measure restore against an outside-held floor. | C12 open |
| 14 | Use off-node object storage | Blocked. Resolve TLS admission and test conditional remote writes, ambiguous responses and root-last durability against real storage. | `.4.61` open |
| 15 | Migrate an organization | Unproven. Reconcile a repeated partial archive, issue links, discussion, identities, attachments and round-trip export against external originals. | C30 open |
| 16 | Publish exactly one terminal decision | Partial. Replay exists. Compare decisions, ref and forge effects to a serial history under competing preparations and lost replies. | `.4.47` closed |
| 17 | Sustain hot writes | Partial. Measure useful concurrency behind the one-writer gate. Compare ordered batch outcomes and tail latency under CAS loss. | `.4.9` active |
| 18 | Accelerate Git transfer | Partial. TCP service is wired. Replay real path races under loss with identical closure, commitments, cancellation and accounted cost. | `.4.88` pending |
| 19 | Share immutable workspaces | Partial. Shared-host work awaits review. Compare physical sharing and exact unchanged bases after concurrent edits, crash and export. | `.4.40` pending |
| 20 | Explain graph decisions | Partial. Regenerate all nine declared views at a single authorized position. Require exact stable ties and decision witnesses. | `.4.64` pending |
| 21 | Reclaim bytes safely | Partial. Recheck retention against new pins and holds at deletion. Compare restorability and actually reclaimed bytes. | `.4.10` closed |
| 22 | Repair and compact | Partial. Hardening ran. Demonstrate independent domain loss, original commitments, interrupted activation and the required release binding. | FG-077.1 closed |
| 23 | Verify reads independently | Partial. HTTP blob proof ran. Check wrong-head, absence, fork and stale-floor cases with a separately trusted reader. Preserve the distinction between membership and reachability. | FG-037 active |
| 24 | Recover and bisect history | Partial. Compare bisection with full replay across checkpoint restoration and changes to disclosure policy. | FG-038c pending |
| 25 | Adapt from measured evidence | Partial. Live telemetry code exists. Inject drift, missing support and sequence gaps. Replay fallback and drain losing paths. | `.4.88` pending |
| 26 | Import external evidence | Partial. The CLI now reaches durable import. Change origin trust and replay stale evidence. Require all current local checks. | `.4.68` pending |
| 27 | Reuse build results | Blocked. Bind actual toolchain, policy and inputs, then re-execute sampled hits and reject changed twins. | `.4.69` open |
| 28 | Relate proofs to production | Partial. Extend HIST-03 through actual admission, mixed effects, shutdown and recovery. Demonstrate rejection of a known false trace. | `.4.81` active |
| 29 | Diagnose a degraded system | Blocked. Run the missing doctor and degradation cases. Require a correct, bounded operator remedy with redacted evidence. | FG-051b open |
| 30 | Upgrade and recover | Partial. Interrupt a supported predecessor-to-candidate transition at every write. Verify old readers, epochs and rollback refusal. | C14 open |
| 31 | Ship with DSR | Failed. Discovery stops before the first candidate suite. Require exact native target evidence, signatures, fresh install and reconciliation. | C19 open |
| 32 | Meet performance and cost targets | Failed oracle controls. Correct semantics, transport and storage accounting before comparing runs and asking the owner to ratify targets. | `.4.63` blocked |
| 33 | Operate across regions | Unproven. Partition a live placement transition. Require tenant isolation, fenced owners, acknowledged-root recovery and measured failover. | FG-065 open |
| 34 | Enforce enterprise controls | Partial. Demonstrate provision, expiry, billing and removal at actual admission with independent audit and tenant separation. | FG-101 open |
| 35 | Publish packages and containers | Blocked. Resolve product scope. Require independent clients to publish, retrieve and verify each admitted protocol. | FG-100 open |
| 36 | Collaborate across peers | Partial. Bundles are useful. Reconcile a partition, duplicate delivery and revoked peer under explicit trust. | FG-063 rework |
| 37 | Queue and stack changes | Partial. Service run completed. Invalidate an exact candidate during reorder, cancellation and moving target. Require the missing race campaign. | FG-083b open |
| 38 | Host and release this project | Failed page refresh on both installations. Prove freshness after repair, then take an ordinary change through the self-hosted release path. | `.4.25` open |
| 39 | Enable an unaffiliated operator | Unproven. Observe an outside team migrating, serving, restoring and exporting from the published materials. Count every intervention. | `.4.65` open |
| 40 | Meet construction and licensing rules | Partial. Local D14 check completed. Inspect actual distributed binaries, dependencies and rider, then close independent assessment findings. | `.4.66` open |
| 41 | Use supported APIs and MCP | Partial. Compare visibility, pagination, mutation identity and refusals at one position across every promised client. | FG-096b open |
| 42 | Use Git LFS | Partial. Exercise a stock client, interrupted transfer, retry, GC and restored companion bytes. Excluded from the narrow claim. | FG-053 open |
| 43 | Operate a private hosted project | Unproven. Follow sign-up, signed routing and private import through revocation, cache invalidation and restart. | C46 open |
| 44 | Install and recover | Partial. Packaging has a closed record. Require exact signed assets on empty targets, initial credential rotation and restore. | C57 closed |
| 45 | Wake an idle repository | Partial. Validate residency policy against a cold catalog, rebuild, authorized first read and warm twin. Report real memory and tail cost. | `t82l` closed |
| 46 | Trace organization impact | Partial. Compare pinned multi-repository paths to full traversal. Revoke one repository mid-query and reject stale continuations. | `9zbb` pending |
| 47 | Measure agent and user outcomes | Unproven. Reconcile consented attempts, completions, retries, missing observations and review cost before claiming gains. | `t6yp` open |
| 48 | Avoid maintenance starvation | Partial. Test foreground demand with concurrent repair, checkpoint and outbox work. Bound debt age and observe cancellation and restart. | `6cyf` pending |

### Work order for the release owner and batch verifier

**If the next investment is one engineering day**, restore the two failing page jobs under their existing owner and reconcile the actual suite list with its bindings. In parallel, move the ready projection work forward and have the respective assignees and verifier resolve stalled receive, webhook and workflow evidence. These choices address user-visible freshness, the first release refusal and a prerequisite shared by several later outcomes. They do not depend on choosing a new optimization. Keep the single-node release and 1.0 decisions separate.

The review added seven repairs, three independent tests and one owner question, plus the assessment record. The gaps are specific to the observed cases. Retain existing acceptance and ownership for the broader work. Within each row the implementing owner also owes unit, refusal, real-path, cancellation, resource and retry tests. The separate verifier should alter one observation while holding all others constant, preserve the first failure and record exact tool and candidate digests, evidence class, timing, cleanup and outstanding obligations.

| Order within each independent line of work | Who consumes the outcome | Stop or proceed |
| --- | --- | --- |
| Review `pss8` with the owner. In parallel, reconcile `d00k` with existing `dzam` and `d8bn`. | Existing independent rehearsal `fxol`, then C19 | Require both discovery differences empty, exact owner, method and target, one distinct terminal per required suite, and the wrong-binary and swapped-owner refusals. Keep the full 49-owner obligation. |
| Diagnose `t4u1`, then independently rehearse `ztev`. | `br5r` and the two forge operators | Recover fresh publication with current grants. Prove a private transition cannot serve cached output, including during version skew. |
| Establish acquisition and native timing on `5z7r`, submission timing on `3lf8`, and the complete profile under budget on `gbfe`. Then run `arji`. | The operator owner `.4.59` and backup owner `.4.21` | Interrupt a real write and backup together. Reconcile each at the correct position without repeating an effect. The [advisory plan](../scripts/bv_compat.sh) points to `.4.21` as unblocking three tasks. It is already assigned. |
| Establish pinned measurement on `b854` before comparison repair on `nb4f`. Then independently replay `gzlq`. | `.4.63`, CG2b and the performance owner | Require planted defects to fail, paired controls to succeed, identical output and an A/A baseline. Revisit the storage overage and hot-write work only with comparable observations. |
| Deliver the cross-product demonstration above with `fb05`. Continue `rqe2`, `wna9` and `cr3p` for load, disclosure and scale. | Release, security and adoption owners | Qualify the exact single-node artifact under its own rules. Keep broader durability, hostile execution, economics, hosted operation and independent adoption requirements for 1.0. |

The three revisions to the plan connected the team change to an independent restore, challenged the measurement predicates, and added version-skew and interruption tests. Five reviews checked dependency direction, missing independent controls, the full operator deadline, test ownership and evidence boundaries, then the final graph and coverage. No further split was justified. No release owner or existing dependency changed.

At the planning checkpoint, before handoff, `br` returned 889 live records and 14 unassigned ready IDs. The seven new ready IDs were `pss8`, `d00k`, `t4u1`, `b854`, `5z7r`, `3lf8` and `gbfe`. Refresh with `br ready --unassigned --no-db --json` before any claim. `scripts/bv_compat.sh` triage, plan, insights and graph reported 39 advisory actionable records, 1,069 blocking edges and no cycle. The 25 tombstones remain separate. Export status reported zero dirty records.

**Inspection limits.** I read AGENTS and README in full, indexed the text of 524 tracked Markdown files (7,044,137 bytes across 3,500 sections), and reviewed the requirements, decisions and relevant technical passages. This was a selective reading of the wider corpus. I checked the 48 source and test pairs for existence and examined implementations, callers and controls, with the deepest checks on the fresh findings above. The checkout had 314 tracked suite shell files and 2,690 tracked Rust source files under crate source directories. All surveyed crate root lib/main files contained the unsafe-code prohibition. Literal source checks found no direct foreign Git invocation of the form `Command::new("git")`, explicit unsafe block, or placeholder `todo!` or `unimplemented!` macro. Rust syntax searches also found no such placeholder macros. The 74 lexical mock, stub, fake or placeholder hits include test and explanatory uses. None of these searches establishes the absence of indirect calls, behavioral stubs, unsafe transitive code or omissions. Apply the same scrutiny to new candidate artifacts before changing the decision.

## December 11, 2026 — second assessment at `fd2e274e6`

**Hold release.** The protected-push path works in a bounded run. Recovery after cancellation, independent restore and candidate verification still require separate decisions. The highest-value change is to settle the original cancelled workflow once and recover the same protected change after restart. In parallel, fix suite discovery and prove that each reported result belongs to the requested executable and test. Keep the owner-approved release scope intact.

This review extends the [original 44 goals](#vision-checklist-and-bridge) at `2de0f4fc0` below. It adds four requirements, executable test references and measurements, and separates the status of the product from the status of the work queue. The release owner and independent verifier can retire these two December 11 sections together when a later assessment replaces the evidence and resolves the discrepancies. All tracker counts here refer to the instant stated. No stage promotes release credit.

**What changed since the first assessment.** At `fd2e274e603781a1f548e8d777049e604dbf5894`, `cccda5926` stages eligible bulk objects in bounded immutable segments and `fb6ea2959` adds persisted and incremental upload visibility. The former path is in `crates/fgit-object-fabric/src/local_segments.rs`. It caps batches at 4,096 eligible objects and 12 MiB raw payload, with a 4 MiB individual ceiling. It still publishes placement before authority. Demand private readback, interrupted-stage cleanup, one sealed outcome and an independent import comparison before crediting the `pc9g` target. `ij46` was awaiting batch review. Neither improvement is demonstrated by running an older executable.

**What ran here.** A dirty shared checkout at the revision above supplied the harness. Native tests used the original B digest `86912eb77737b4adbe1c81d0af2a57024366bae6bf394dd2a9dec822bf89356a` from `320c63b78`. The oracle revalidated its Git 2.54.0 pin. All ten script terminals succeeded with no skips. These are outer harness assertions. They have different granularity and must not be summed as product coverage.

| Script under `scripts/e2e/suites/` | Declared kind | Assertions | Harness ms | Log SHA-256 prefix |
| --- | --- | ---: | ---: | --- |
| `calm/calm_conformance.sh` | static-check | 10 | 736 | `fdcc10559e633cb9` |
| `graph/commit_ancestry_graph_e2e.sh` | e2e-binary | 14 | 8033 | `55af3c4d2e56b8fa` |
| `storage/import_batch.sh` | e2e-binary | 1 | 4440 | `b15850d99ed95b61` |
| `node/incremental_fetch.sh` | e2e-binary | 97 | 34573 | `e0967c9b7d294b12` |
| `workflow/queue_merge_service.sh` | e2e-binary | 1 | 9689 | `19a916e3eba7a9bd` |
| `forge/scoped_event_feed.sh` | e2e-binary | 7 | 10678 | `e985122c07717885` |
| `workflow/stock_push_landing.sh` | e2e-binary | 3 | 110516 | `ed96fc839f003e20` |
| `repair/storage_maintenance_e2e.sh` | e2e-binary | 14 | 2363 | `96b1679d262b7694` |
| `node/tag_lifecycle.sh` | e2e-binary | 19 | 8833 | `58f52032b18c9dee` |
| `workflow/watch_publication.sh` | e2e-binary | 1 | 20731 | `c23bcbd6e4ed8cee` |

The stock-push driver emitted 22 case records across both object formats, including protected fast-forward, ordered restart and check pagination. The incremental-fetch driver checked v1/v2 clients and interrupted transfers. CALM compared names in three sources. None exercised the five failing cancellation tests from the earlier batch log, a 1 GiB host-loss recovery, a new Rust build or an installed release.

### Previously missing acceptance cases

These are gaps in acceptance coverage at intake. Adjacent mechanisms already had owners. “Missing” here means the search found no specific active exit test for the combined requirement. Keep existing obligations in place.

| # | Requirement | Boundary found | Work |
| ---: | --- | --- | --- |
| 45 | Wake a cold repository | **Unproven.** No measured idle-to-active profile. HTTP catalog preparation opens routes and shuts down secondary nodes. Listener idle timeout alone does not measure per-repository residency. | A6, E3, §39.3 and §48.3. Account for shared and marginal costs separately. `frankengit-t82l` |
| 46 | Explain organization-wide dependency and provenance effects | **Partial.** Architecture algorithms and package evidence exist. No demonstrated cross-repository generation-bound product query was found. | §4.2 and graph architecture §5.2. Keep recommendations advisory and omit unauthorized inputs before traversal. `frankengit-9zbb` |
| 47 | Measure adoption and agent outcomes by cohort | **Unproven.** HTTP service counters in docs/METRICS.md cannot reconstruct acceptance, omissions, review burden or operating time. | §48.3–5. Keep observational costs separate from billing, consent separate from service admission and estimates outside policy. `frankengit-t6yp` |
| 48 | Prevent background work from starving either users or other maintenance | **Partial.** The repair controller reserves a foreground floor. No joint checkpoint, repair and outbox fairness trial surfaced. | A4, O2, O5. Preserve conservation in the runtime ledger and refuse work that cannot fit, even during recovery. `frankengit-6cyf` |

### One test that connects the separate successes

In the first pass the unit of acceptance changed from a command to **one recovered change**. Run this as an independent continuation of team day (`.4.23`), agent day (`.4.24`) and the second-host drill (C12). Each keeps its existing acceptance. Use a dedicated disposable corpus, ordinary principals and the actual published interfaces. Keep repeated runs distinct by run ID while holding input commitments and initial state fixed.

| Boundary | Positive run | Controlled interruption or refusal | Compare on the other host |
| --- | --- | --- | --- |
| Import and edits | Reuse the team-day corpus with ≥10,000 commits, ≥200 MB, tags, renames and a gitlink. Scale it to the C12 ≥1 GiB requirement. Select an ordinary and a sponsored binary change. | Refuse an over-budget edit before publication. Compare scoped approval with a mismatched scope. | Authorized object IDs, original binary bytes, expected references and catalogue scope. |
| Exact checks | Refresh an open PR and publish a check for the exact new candidate using the pinned client. | Stop before intent, after intent, after child exit and before durable settlement. Keep the original custody evidence. | Only the matching plan can settle. A retained fence prevents a second execution. Failed containment stays unresolved. |
| Protected merge | Merge the checked tip once, with a current review. | Lose the reply and retry the same sealed request, then change its meaning under the same key. | One outcome and RCR, ref plus PR together, unchanged historical state and explicit refusal for changed meaning. |
| Recovery | Retrieve signed backups, including companion objects if selected, verify in quarantine, then restore to a new independent instance. | Race identical downloads and interrupt one. Include a damaged companion and an unavailable highest root. | Recover from the winning intact copy with the original host unavailable. Compare retained facts, quarantine failures, first authorized read, recovery time and outstanding obligations. |
| User isolation | Read the change as an authorized collaborator through supported clients. | Revoke a second collaborator and repeat after restore. | No old session authority carried into the new instance, no private body or graph count disclosed. |

Preserve the pre-loss digest set outside the source host. An executing worker, a successful CLI exit and a successful retry are observations. The authority and verified recovered state decide the result. Conduct destruction only inside the dedicated test environment. LFS and distributed service retain their separate scopes.

### What the single-node runner can distinguish

A second pass tested whether the right suite could earn credit for the wrong obligation. We repeated the repository's two-owner fixture (`build_fixture_workspace` in `scripts/test_verify_release_single_node.py`) in seven fresh directories, one change at a time. Each execution used the real shell runner except for the explicit graph-only diagnostic. The fake owners and assertions are solely runner controls.

| Only change to the control | Exit | Outcome | Suites reported successful |
| --- | ---: | --- | ---: |
| None | 0 | pass | 2 |
| Swap both retained owners across their required rows | 0 | pass | 2 |
| Unknown proof class in a required row | 0 | pass | 2 |
| Unknown target in a required row | 0 | pass | 2 |
| Require an unattainable terminal | 1 | failed | 2 |
| Duplicate a suite ID | 1 | refused | 0 |
| Graph only | 0 | pass | 0 |

[Manifest parsing and owner equality](../scripts/verify_release_single_node.py#L173-L331) preserve the owner set through a swap. The [shell runner](../scripts/e2e/run_all.sh#L1266-L1356) compares terminal outcomes and reports evidence kinds. The required rows describe 45 owners with eight owning multiple suites. Presence of all owners does not establish applicability.

Of the 58 required entries, the 47 present scripts declare 28 Cargo wrappers, eight static checks, seven binary harnesses and four pinned-oracle harnesses. Forty have a literal `fge_context bead` line and seven have none. Thirty-six of those lines name the row's manifest owner; four name a different record for DSR release, storage maintenance, resource ceilings and TreeFS export. Parent/child or shared-suite attribution can be legitimate. Require an explicit reviewed relationship before assigning credit. In particular, an independent static vocabulary check can be correct within its scope. Blanket rejection of wrappers or forced string equality would destroy valid coverage.

The repair must distinguish declared **claim**, actual **execution method** and supported **target**. Use existing profile, acceptance and lane contracts. Check tuple membership against an independently reviewed binding, validate allowed gate and target vocabulary, require an explicit evidence mapping and preserve the detailed per-suite results. Validate the clean and invalid cases with equal owner and suite counts. Re-run C19 separately after every real prerequisite is met. This is a gap in candidate verification. No real release succeeded in these controls.

### What breaks at scale

The third pass tests end-to-end cost. The `ij46` author report on `fb6ea2959` cites a pre-final 11,430,000-edge run. A cold read fell from 66,031 to 1,488 ms. A one-commit update took 6,519 ms, of which about 30 ms was the delta walk and 6,480 ms synchronous serialization and sync. Even eliminating the walk entirely would remove under 0.5% of that sample. Force-push and deletion remained around 19.7–19.8 s. This is one earlier observation with no new p99 or current-candidate credit.

At `fd2e274e6`, [the request path](../crates/fgit-node/src/upload_visibility.rs#L1147-L1164) still calls [the full encoder](../crates/fgit-node/src/upload_visibility/persistence.rs#L223-L362), which enumerates all objects to assign dense IDs and gather names. A bounded delta traversal can coexist with full-snapshot write work. Preserve the original `ij46` acceptance. Test this before choosing an encoding change.

1. **Discriminate mechanisms.** Hold the change fixed, grow the base, repeat with persistence enabled and disabled, then hold the base fixed and vary the change. Interleave A/A and candidate samples. Measure traversal, indexing, encoded bytes, file sync, response, post-response work, failed attempts and the next cold start separately. Compare the complete visible set, names, negotiation order and refusal codes with a fresh canonical walk.
2. **Compare alternatives.** Evaluate a bounded, supersession-aware writer owned by a closing runtime region against immutable partition reuse with a verified base and bounded delta depth. Keep a reference full rebuild. Test reversal, changed limits, new blob roots, overlapping generations, cancellation and incomplete writes. A cache miss may cost time. It may never alter disclosure or publish truth. Reject moved cost, unbounded debt or poorer cold restart outside the agreed budget. Retain the existing reader and opt-out as rollback controls.
3. **Check shared budgets.** For each resource dimension, outstanding grants plus protected reserve must fit capacity without double-counting consumed reserve. Track debt by work class as opening backlog plus arrivals minus completed and explicitly relinquished work. A cancelled request does not erase unsettled work. Compare oldest eligible age under feasible load, then overdrive one class. Require bounded refusal and progress where the declared floors remain feasible. Restore the prior scheduling policy on conservation or ordering drift.
4. **Check utility.** In organization impact queries, condense strongly connected components only after authorization and compare reachable sets to scalar traversal on tied and cyclic inputs. Evaluate agent gains using accepted changes as a denominator, disjoint cohorts, elapsed windows, late outcomes and missing support. Report cost, rollback and review effort together. No inferred rank, estimated cost or convenience metric may authorize an operation.

### Requirements that cut across product areas

This index uses Plan numbering. Each reference points to the implementation and acceptance row in this section. The 16 v1 scope items in order map to **1 · 3 · 2 · 2 · 4 · 5 · 6 · 7 · 8 · 9 · 10 · 11/27 · 12/19 · 13/22/23 · 14/44 · 15**. The 12 subsequent areas in order map to **35 · 10/20 · 37 · 46 · 36 · 36 · 33 · 11/33 · 25 · 11/27 · 34 · 15/39**. Both lists preserve the explicit package and queue contradiction.

| Plan §7 | Goal numbers in requirement order, starting with item 1 |
| --- | --- |
| Correctness C1–C12 | 16 · 16/8 · 16 · 16/23 · 1/2 · 2/6 · 5 · 10/20 · 13/30 · 22 · 1/2 · 21 |
| Availability A1–A6 | 23/29 · 13/33 · 10/20 · 48 · 14/33 · 45 |
| Construction M1–M6 | 40 · 2/40 · 11/40 · 40 · 1/2/9 · 30/40 |
| Security S1–S8 | 4 · 12 · 11/12 · 9/12 · 11 · 33/43 · 34 · 31/40 |
| Operations O1–O6 | 28/30 · 29/48 · 23/29 · 13/22 · 29/48 · 29/44 |
| Agents G1–G8 | 12 · 12/47 · 12 · 12/26 · 12/40 · 11/12 · 10/20 · 41 |
| Economics E1–E6 | 44 · 32/34/47 · 14/45 · 19 · 17 · 32/34 |

For §44 phases 0–9 the most decisive missing evidence respectively is current target linkage, a production fault replay, candidate Tier A, transfer parity under loss, isolated workspaces, a complete team day, a recovered agent day, position-bound decisions, independent host loss and a hosted operation without a correctness fork. For §48 keep correctness (13/16/21/22), performance (1/2/10/17/19), economics (32/45/48), agent utility (12/27/47) and product adoption (15/38/39/47) as distinct populations. The §49 mapping below remains applicable.

### Dependencies and test ownership

Every implementation includes its own tests. The following independent campaigns test interactions beyond any single fix. They cannot substitute for the original unit, fault, performance or batch requirements.

| Independent test | Inputs | Required observation |
| --- | --- | --- |
| `frankengit-fxol` | `dzam`, `1eoj`, `frankengit-d8bn`, C57 | A second consumer verifies the exact packaged executable, authorized tuples and retained terminals. |
| `frankengit-fb05` | `gemr`, `4stu`, `nsxg`, `.4.23`, `.4.24`, C12 | Restore the same reviewed binary change across the interruption points above. |
| `frankengit-rqe2` | `frankengit-t82l` and `frankengit-6cyf` | A cold wake preserves foreground progress while all three controllers are busy. |
| `frankengit-wna9` | `frankengit-9zbb` and `frankengit-t6yp` | Authorization and consent changes remain effective across retries and measured outcomes. |
| `frankengit-cr3p` | `ij46` and `xz5l` are related, so baseline work can start immediately. | Compare total cost and exact visibility with a fresh traversal as history grows. |

The C19 acceptance test also depends on `frankengit-d8bn`. No additions were made to the ratified 45-owner profile or FG-091. A C19 dependency is a tracker prerequisite for the acceptance test. It does not change what the shell lane currently enforces.

### What the second assessment changed

**Completing only open and in-progress work would still leave gaps.** At intake the tracker had 852 live records, with 637 closed and 215 unfinished. Of 48 goals, the prerequisite chain for 27 reached work outside those two states, 17 had a named path inside them and four lacked the particular acceptance case. For example, the workflow and release decisions remain separate from the successful protected push. The four new cases and the additional runner defect have explicit tests. Five more Beads cover independent interactions. The older plan's two new C19 dependencies now have a third, `frankengit-d8bn`.

**Release preflight remains blocked.** At `fd2e274e6` the direct single-node runner with `--skip-prereqs` returned 1 and `manifest_unregistered`. It reached all 45 owners, ten still open, and reported 11 missing scripts out of 58, including four for closed owners. Discovery found `suites-repair-compaction_e2e` outside the required set. Zero suites ran. Resolve discovery, binding and applicability together. Then repeat without diagnostic options against the packaged executable. This run cannot establish what the skipped prerequisites would do.

**How far the inspection reached.** We indexed all 520 tracked Markdown files (114,257 lines), reviewed relevant passages, inventoried the 287 suite scripts and followed the source paths below. The Rust survey covered 2,612 files under source directories including tests. Keyword and syntax searches for `todo!` and `unimplemented!` produced no hits there. The CLI's normal first-party dependency closure reached 41 of 49 packages including the CLI itself. None of these counts proves functional integration. On the older binary, `--help` at 70 top-level spellings returned zero for 60. It returned 2 for `init`, `export`, `serve`, `serve-ssh`, `workspace`, `at` and `doctor`, and 1 for `index`, `index-maintain` and `symbol-index`. These are diagnostics. They neither exercise subcommands nor classify a nonzero exit as a broken product.

The three revisions above added a recovered-change test, challenged the assignment of test results and separated processing time from persistence cost. Five subsequent reviews had different purposes.

1. Trace coverage back to explicit obligations and add interruption, budget and retry criteria to the runner fix.
2. Check dependency direction. Require C57 packaging before the independent candidate rehearsal. Preserve distinct provider campaigns and the owner's narrow C19 ruling.
3. Strengthen the five earlier repairs and independent tests with named unit controls, live cases, restart behavior, expected decisions, resource limits and structured logs. The implementing Bead retains its tests.
4. Reconcile 154 plan entries to 48 goals. The 152 items from §§4, 7, 44, 48 and 49 needed §31.8 for bisection and §30.1 for LFS. Check each source link and adjacent suite against the reviewed revision.
5. Recheck the 15 new or expanded work items against the user journeys, required controls, ownership and dependency graph. No additional split or dependency was justified. Preserve the inherited scope decisions for the owner.

After the additions, the compatibility view counted 862 live records and 1,062 edges with no cycle. Its 48 actionable records included work outside the 30 unassigned ready records returned by `br`. Of the additions, `frankengit-d8bn`, `frankengit-cr3p`, `frankengit-t82l` and `frankengit-6cyf` appeared in that ready result. Refresh before claiming. Average forecast confidence was 0.46. Use the execution order below and require actual outcomes before scheduling a release.

The local evidence bundle `frankengit-reality-fd2e274e6.zip` contains the exact requirement mapping, inventories, runner controls, summarized receipts and Bead checks. For a new run use the [reproduction steps](#reproducing-and-challenging-this-assessment) with the revision and scripts above. Capture the first failure as well as retries.


### How to close each gap

The first column joins to the numbered findings below. P and V mean sections of the [comprehensive plan](../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md) and [verification specification](../VERIFY_SPEC.md). Each change names a starting implementation path and an existing adjacent test, followed by the additional work and measurement. A test link identifies a place to inspect or extend. Only results with receipts above or below count as runs. `wrapper` means a Cargo test wrapper. `binary` is the suite's declared kind and may include other tools. For every extension use a permitted control, a typed refusal, repeat after interruption and compare the ordinary-operation oracle. Bind timing to corpus, target, binary, limits, retries and raw samples.

**Would only completing open and in-progress work suffice?** For each row we followed the named anchor and its transitive unfinished blocking edges using `br show` at the start of this review. **Outside** means at least one necessary record was in a different state. **Inside** means this anchor's path fits those two states. That answers the scheduling question only. The rest of the row and the earlier acceptance column still need demonstration. **New** means acceptance was absent at intake. Sizes M, L and XL mean a bounded path, multiple components and a multi-environment campaign. Severity reflects harm to the stated outcome, independent of C19 scope.

| Goal and source | Impact | Anchor and queue | Starting code and existing suite | Implementation, decisive control and cost |
| --- | --- | --- | --- | --- |
| 1 · P12 V11 | Critical L | `pc9g` · inside | [node/loose_import](../crates/fgit-node/src/loose_import.rs) · [storage/import_batch](../scripts/e2e/suites/storage/import_batch.sh) (binary) | Separate staged segment custody from admission. Replay mixed boundary objects after interruption and compare all exported IDs. Report syncs, ingest seconds and restart scan bytes against pinned Git. |
| 2 · P18 V11 | Critical L | `.4.60` · outside | [node/upload_visibility](../crates/fgit-node/src/upload_visibility.rs) · [node/incremental_fetch](../scripts/e2e/suites/node/incremental_fetch.sh) (binary) | Compare negotiated wants and sent closure against a full walk after fetch interruption. Include default and enlarged limits. Count redundant objects, transfer bytes and first-byte tails. |
| 3 · P18 V11 | Critical L | `C17` · outside | [cli/guarded_git_server](../crates/fgit-cli/src/guarded_git_server.rs) · [transport/trusted_proxy](../scripts/e2e/suites/transport/trusted_proxy.sh) (binary) | Bind account routing to each serving profile and revalidate on reload. Drain a connection during rotation. Compare accepted sessions and connection p99 under a stable catalog. |
| 4 · P11 V20 | Critical L | `C15` · outside | [node/identity_records](../crates/fgit-node/src/identity_records.rs) · [agent/agent_principals](../scripts/e2e/suites/agent/agent_principals.sh) (binary) | Resolve current grants once per admission basis across all write paths. Repeat a mutation after team removal and measure revocation lag for session, token and key. |
| 5 · P32 V16 | Critical M | `.4.23` · outside | [node/admission_authentication](../crates/fgit-node/src/admission_authentication.rs) · [workflow/stock_push_landing](../scripts/e2e/suites/workflow/stock_push_landing.sh) (binary) | Bind each vote and check to the exact refreshed tip. Race two approvals with replacement and compare the single RCR. Record time from push to current check. |
| 6 · P25 V16 | Critical L | `mey1` · outside | [node/merge_delivery](../crates/fgit-node/src/merge_delivery.rs) · [diff/merge_differential](../scripts/e2e/suites/diff/merge_differential.sh) (wrapper) | Distinguish a global Git option from a subcommand flag in the sandboxed oracle. Compare conflict paths and final trees, then measure merge latency on increasing file counts. |
| 7 · P24 V16 | Major M | `.4.7` · inside | [node/treefs_workspace/issues](../crates/fgit-node/src/treefs_workspace/issues.rs) · [forge/issues_notifications](../scripts/e2e/suites/forge/issues_notifications.sh) (binary) | Checkpoint the position and rebuild the inbox from retained decisions. Compare every page around a restart and report cold reads at 10k and 100k events. |
| 8 · P24 V15 | Critical L | `.4.52` · outside | [node/event_history](../crates/fgit-node/src/event_history.rs) · [forge/scoped_event_feed](../scripts/e2e/suites/forge/scoped_event_feed.sh) (binary) | Reserve one bounded delivery attempt before dispatch. Reconcile lost acknowledgements and retry after restart. Track oldest pending age, duplicate receipts and unrelated route progress. |
| 9 · P28 V16 | Major M | `4stu` · inside | [node/smart_http/server/issues/rendered](../crates/fgit-node/src/smart_http/server/issues/rendered.rs) · [forge/browser_markdown_csp](../scripts/e2e/suites/forge/browser_markdown_csp.sh) (real-browser) | Share the inert renderer across views and load the real editor modules. Preserve plain bytes through a failed save. Measure first render, peak memory and navigation at the size limit. |
| 10 · P27 V17 | Major L | `v3wo` · inside | [node/source_index_service](../crates/fgit-node/src/source_index_service.rs) · [search/active_repo_index](../scripts/e2e/suites/search/active_repo_index.sh) (binary) | Preserve explicit omissions while continuing the index. Compare results with a same-generation scan after revoke, restart and push. Measure segments, freshness lag and cold query p99. |
| 11 · P29 V20 | Critical XL | `.4.12` · inside | [node/workflow_artifacts](../crates/fgit-node/src/workflow_artifacts.rs) · [workflow/watch_publication](../scripts/e2e/suites/workflow/watch_publication.sh) (binary) | Persist intent before spawning and bind cancellation settlement to the original plan. Replay all five named failures. Report time to quiescence and outstanding obligations under simultaneous stops. |
| 12 · P26 V20 | Critical XL | `.4.24` · outside | [agent/ecc](../crates/fgit-agent/src/ecc.rs) · [agent/source_publication](../scripts/e2e/suites/agent/source_publication.sh) (binary) | Carry sponsor, diff and object closure through broker receipts into admission. Resume a cancelled run and compare replay with a single execution. Count consumed budgets and unnecessary repeated effects. |
| 13 · P21 V18 | Critical XL | `C12` · outside | [node/outcome_checkpoint](../crates/fgit-node/src/outcome_checkpoint.rs) · [operator/backup](../scripts/e2e/suites/operator/backup.sh) (binary) | Compare retained decisions against a clean reference export before and after the destructive drill in an isolated test environment. Report bytes, unacknowledged interval, RPO and RTO. |
| 14 · P13 V7 | Critical XL | `.4.61` · outside | [object-store/lib](../crates/fgit-object-store/src/lib.rs) · [objectstore/authority](../scripts/e2e/suites/objectstore/authority.sh) (wrapper) | Admit the client transport before enabling remote segments. Reconcile conditional retries after uncertain writes. Count range requests per GiB, retained bytes and egress. |
| 15 · P31 V11 | Critical XL | `C30` · inside | [node/releases_attachments](../crates/fgit-node/src/releases_attachments.rs) · [operator/github_issue_migration](../scripts/e2e/suites/operator/github_issue_migration.sh) (binary) | Match stable remote IDs in a quarantine import. Repeat a partial archive and compare attachments, links and export. Record completion by repository size and retry cost. |
| 16 · P15 V9 | Critical XL | `.4.47` · outside | [node/node_lanes](../crates/fgit-node/src/node_lanes.rs) · [authority/seal_outcome_races](../scripts/e2e/suites/authority/seal_outcome_races.sh) (wrapper) | Replay the same sealed identity across conflicting preparations, disconnects and restart. Compare the complete effect trace with the sequential reference. Record retries and terminal ambiguity. |
| 17 · P16 V10 | Major XL | `.4.9` · inside | [node/node_lanes](../crates/fgit-node/src/node_lanes.rs) · [txn/lanes_equivalence](../scripts/e2e/suites/txn/lanes_equivalence.sh) (wrapper) | Prepare disjoint work in bounded lanes and combine in declared order. Force CAS loss and check the serial oracle. Count useful decisions per transition, reused work and p99 under skew. |
| 18 · P18 V13 | Major XL | `.4.88` · inside | [node/atp_transfer/mod](../crates/fgit-node/src/atp_transfer/mod.rs) · [transport/atp_transfer_e2e](../scripts/e2e/suites/transport/atp_transfer_e2e.sh) (binary) | Replace the constructed race with measured paths. Compare all object commitments under loss, drain losing paths and measure CPU, redundant bytes and signed fallback decisions. |
| 19 · P17 V14 | Critical L | `.4.40` · inside | [node/treefs_workspace](../crates/fgit-node/src/treefs_workspace.rs) · [treefs/sparse_workspace_host](../scripts/e2e/suites/treefs/sparse_workspace_host.sh) (binary) | Pin immutable bases and account for overlays. Compare constrained exports with the authorized tree after crash. Measure startup and actual incremental bytes for 1,000 workspaces. |
| 20 · P27 V17 | Major L | `.4.64` · inside | [graph/generation](../crates/fgit-graph/src/generation.rs) · [graph/commit_ancestry_graph_e2e](../scripts/e2e/suites/graph/commit_ancestry_graph_e2e.sh) (binary) | Fix one immutable generation vector. Compare incremental and complete results under tie permutations. Measure visited edges, cold p99 and witness size. |
| 21 · P19 V19 | Critical XL | `.4.10` · outside | [node/storage_maintenance/gc](../crates/fgit-node/src/storage_maintenance/gc.rs) · [repair/storage_maintenance_e2e](../scripts/e2e/suites/repair/storage_maintenance_e2e.sh) (binary) | Recheck all active roots at the deletion fence. Race legal hold, new pin and grace expiry. Verify a retained restore and measure actual freed space, debt and pause time. |
| 22 · P20 V18 | Critical XL | `fg077.1` · outside | [node/storage_maintenance/raptorq_repair](../crates/fgit-node/src/storage_maintenance/raptorq_repair.rs) · [repair/compaction_e2e](../scripts/e2e/suites/repair/compaction_e2e.sh) (binary) | Place independent symbols across declared domains, remove one domain and verify commitments after interrupted activation. Count repair bytes, scratch and foreground read tails. |
| 23 · P14 V8 | Major L | `fg037` · inside | [node/verified_reads](../crates/fgit-node/src/verified_reads.rs) · [verify/verified_reads_tamper](../scripts/e2e/suites/verify/verified_reads_tamper.sh) (wrapper) | Compare a separately pinned reader with the service across forks and absent objects. Measure proof bytes, verification latency and stale-read classification. |
| 24 · P31 V16 | Major L | `fg038c` · outside | [node/aggregate_history](../crates/fgit-node/src/aggregate_history.rs) · [forge/bisection](../scripts/e2e/suites/forge/bisection.sh) (binary) | Show historic policy as data under current disclosure rules. Compare restored first matches to linear replay. Measure retained bytes and random historical lookup tails. |
| 25 · P33 V21 | Major L | `.4.88` · inside | [cli/bundle/atp](../crates/fgit-cli/src/bundle/atp.rs) · [statistics/adaptive_authority_retry](../scripts/e2e/suites/statistics/adaptive_authority_retry.sh) (binary) | Bind real samples to regime and sequence, inject drift and replay the selected path. Measure fallback frequency and candidate regret against a fixed policy with identical seeds. |
| 26 · P34 V24 | Major L | `.4.68` · inside | [exchange/lib](../crates/fgit-exchange/src/lib.rs) · [evidence/exchange_adversarial](../scripts/e2e/suites/evidence/exchange_adversarial.sh) (wrapper) | Validate upstream scope and intersect evidence with local requirements. Prove stale imports cannot reduce required checks. Report verified bytes, added checks and work reused. |
| 27 · P29 V20 | Major L | `.4.69` · inside | [node/treefs_workspace/trusted_workflow/artifacts](../crates/fgit-node/src/treefs_workspace/trusted_workflow/artifacts.rs) · [packages/artifact_provenance](../scripts/e2e/suites/packages/artifact_provenance.sh) (wrapper) | Commit the complete build inputs before reuse. Recompute sampled hits and vary toolchain and policy independently. Measure verified hits, CPU saved and false reuse. |
| 28 · P40 V25 | Critical XL | `.4.81` · inside | [proof-bridge/bin/fgit-proof-bridge-gen/race](../crates/fgit-proof-bridge/src/bin/fgit-proof-bridge-gen/race.rs) · [proof/proof_lane](../scripts/e2e/suites/proof/proof_lane.sh) (wrapper) | Pair emitter and kernel inputs, reject a false variant and compare both winner orders with the production decision trace. Report explored schedules, bound and replay time. |
| 29 · P34 V26 | Critical L | `fg051b` · outside | [node/smart_http/server/metrics](../crates/fgit-node/src/smart_http/server/metrics.rs) · [operator/metrics](../scripts/e2e/suites/operator/metrics.sh) (binary) | Drive the operator through degraded dependencies to recovery using public commands. Inspect bounded redacted records, queue age, time to diagnosis and read overhead. |
| 30 · P42 V24 | Critical XL | `C14` · outside | [codec/canonical_state](../crates/fgit-codec/src/canonical_state.rs) · [chronicle/incarnation_migration](../scripts/e2e/suites/chronicle/incarnation_migration.sh) (wrapper) | Bind both real executable digests, interrupt migration at each write boundary and compare epochs and resume state. Record outage, replay bytes and latest safe rollback point. |
| 31 · P41 V24 | Critical XL | `C19` · outside | [release/lib](../crates/fgit-release/src/lib.rs) · [release/single_node_profile](../scripts/e2e/suites/release/single_node_profile.sh) (binary) | Reconcile suite identity and evidence type before launching a named candidate. Compare required with unique successful terminals and retained target hashes. Track build time, aborted attempts and orphan counts. |
| 32 · P39 V23 | Critical XL | `.4.63` · inside | [slo/lib](../crates/fgit-slo/src/lib.rs) · [benchmark/perf_baseline](../scripts/e2e/suites/benchmark/perf_baseline.sh) (benchmark) | Predeclare hardware classes and owner thresholds. Compare A/A, baseline and candidate at constant offered load. Include all refused requests, total amplification, CPU, RSS and cost per accepted operation. |
| 33 · P22 V7 | Critical XL | `fg065` · outside | [cli/supervisor/runtime](../crates/fgit-cli/src/supervisor/runtime.rs) · [node/multicell_faults](../scripts/e2e/suites/node/multicell_faults.sh) (wrapper) | Fence relocation by authority position and drain former owners. Recover after partition with no acknowledged rollback. Measure failover lag, misplaced requests and cross-account interference. |
| 34 · P36 V20 | Major XL | `fg101` · outside | [cli/identity_commands](../crates/fgit-cli/src/identity_commands.rs) · [operator/entitlement_display](../scripts/e2e/suites/operator/entitlement_display.sh) (binary) | Resolve entitlement scope before changing admission. Exercise provision, expiry, grace and deprovisioning. Report maximum revocation delay, refusal counts and conserved usage by epoch. |
| 35 · P30 V16 | Major XL | `fg100` · outside | [cli/artifact_command](../crates/fgit-cli/src/artifact_command.rs) · [packages/artifact_provenance](../scripts/e2e/suites/packages/artifact_provenance.sh) (wrapper) | Obtain the scope ruling and implement each selected package protocol over immutable payloads. Compare independent downloads and digests after conflicts. Meter storage and request amplification. |
| 36 · P23 V18 | Major XL | `fg063` · outside | [cli/bundle](../crates/fgit-cli/src/bundle.rs) · [federation/federation_bundles](../scripts/e2e/suites/federation/federation_bundles.sh) (wrapper) | Reconcile partitions using typed trust and import receipts. Replay a duplicate and withdraw a peer. Compare retained decisions, backlog age and replicated bytes. |
| 37 · P25 V16 | Critical L | `fg083b` · outside | [cli/queue](../crates/fgit-cli/src/queue.rs) · [workflow/queue_merge_service](../scripts/e2e/suites/workflow/queue_merge_service.sh) (binary) | Recompute the exact train after invalidation. Race two enqueues, cancellation and tip change. Compare ordering and resulting RCR, queue age and wasted checks. |
| 38 · P50 V24 | Critical XL | `.4.25` · outside | [cli/release_rc_commands](../crates/fgit-cli/src/release_rc_commands.rs) · [release/dsr_release_contract](../scripts/e2e/suites/release/dsr_release_contract.sh) (wrapper) | Use ordinary contributor permissions on the project and recover a previously published candidate. Compare published source and installed hashes. Record stale-page interval and intervention time. |
| 39 · P49 V27 | Critical XL | `.4.65` · outside | [cli/setup_commands](../crates/fgit-cli/src/setup_commands.rs) · [release/install_single_node](../scripts/e2e/suites/release/install_single_node.sh) (binary) | Use an independent operator and only the published materials. Record every intervention and elapsed time through a complete migration, destruction drill, restore and external export. |
| 40 · P5 V5 | Critical L | `.4.66` · inside | [tools/registry-check/src/main](../tools/registry-check/src/main.rs) · [license/license_consistency](../scripts/e2e/suites/license/license_consistency.sh) (static-check) | Bind the dated toolchain, target linkage, policy and D14 to distributed artifacts. Require an independent assessment and zero unresolved critical claims. Record target coverage and audit time. |
| 41 · P31 V16 | Major XL | `fg096b` · outside | [cli/mcp/mod](../crates/fgit-cli/src/mcp/mod.rs) · [mcp/mcp_stdio_live_client](../scripts/e2e/suites/mcp/mcp_stdio_live_client.sh) (binary) | Run equivalent requests through each advertised API against one position. Compare visibility, cursors, refusal codes and idempotency. Measure response size and streaming latency. |
| 42 · P30 V12 | Major L | `fg053` · outside | [node/blob_placement](../crates/fgit-node/src/blob_placement.rs) · [git-lfs/basic_transfer](../scripts/e2e/suites/git-lfs/basic_transfer.sh) (binary) | Reconcile interrupted payload and companion publication. Compare independently fetched bytes and references after GC. Measure network retries, duplicate storage and resume latency. |
| 43 · P32 V20 | Critical XL | `C46` · outside | [node/plane_channel](../crates/fgit-node/src/plane_channel.rs) · [operator/hosted_topology](../scripts/e2e/suites/operator/hosted_topology.sh) (binary) | Drive a private import through the signed plane. Compare allowed and revoked views on all generated surfaces after restart. Record cache age and time to revoke. |
| 44 · P37 V24 | Major XL | `C57` · outside | [cli/setup_commands](../crates/fgit-cli/src/setup_commands.rs) · [release/install_single_node](../scripts/e2e/suites/release/install_single_node.sh) (binary) | Install onto empty targets, rotate first-use credentials, restart and restore using only supplied configuration. Report install time, required manual steps and rollback duration. |
| 45 · P39 V23 | Major L | `t82l` · new | [cli/smart_http_server/repositories](../crates/fgit-cli/src/smart_http_server/repositories.rs) · [transport/catalog_reload](../scripts/e2e/suites/transport/catalog_reload.sh) (binary) | Reopen a quiescent repository without a resident repository process or mutable clone. Compare the first verified read with the warm control. Separate dormant bytes, monthly requests, shared listener RSS and wake latency. |
| 46 · P27 V17 | Major XL | `9zbb` · new | [graph/architecture](../crates/fgit-graph/src/architecture.rs) · [graph/architecture_analysis](../scripts/e2e/suites/graph/architecture_analysis.sh) (wrapper) | Join provenance from an authorized set of repositories at an explicit generation vector. Change one input and compare exposed paths with exhaustive traversal. Count edges, truncations and authorized output bytes. |
| 47 · P48 V23 | Major L | `t6yp` · new | [node/smart_http/server/metrics](../crates/fgit-node/src/smart_http/server/metrics.rs) · [operator/metrics](../scripts/e2e/suites/operator/metrics.sh) (binary) | Measure accepted agent changes and user journeys from consented, bounded records. Reconcile arrived, incomplete and repeated outcomes. Publish missing support explicitly and measure collection cost. |
| 48 · P7 V15 | Critical L | `6cyf` · new | [repair/lib](../crates/fgit-repair/src/lib.rs) · [repair/scrub_scheduler](../scripts/e2e/suites/repair/scrub_scheduler.sh) (wrapper) | Reserve service floors while scrub, checkpoint and outbox share finite resources. Under continuous mixed load compare maximum debt age, useful foreground work, refusals and cancellation drain. |

---

## December 11, 2026 — release decision

**Hold the single-node release.** A developer can use a native node today to exchange Git objects, publish sponsored changes, recover sealed outcomes and inspect issue history. The release runner cannot assemble the required test set. Workflow cancellation and recovery still have recorded failures. No evidence qualifies the full 1.0 system.

**The next useful milestone is a team recovering a protected change after a stop.** Push a real update, run its exact check, interrupt the worker at the point of settlement, restart, reconcile one terminal result, merge once and recover that decision on a different host. Require a denied user to see nothing before or after recovery. That journey would exercise the boundaries where the individual successes below stop.

This section replaces the December 3 decision for the release owner and the independent batch verifier (`frankengit-root-doctrine-x2mv.4.90`). Use it to select work for the [single-node profile](SINGLE_NODE_RELEASE_PROFILE.md) and to challenge any broader [Plan §49](../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#49-definition-of-done) claim. Retire this section when a newer revision-bound assessment reconciles discovery, execution receipts and the acceptance graph. Earlier dated sections retain the original failures and measurements.

### What changed and what reached users

- **Source** at `2de0f4fc04269aa91cc7e3000de1ef7bf63a43f6`, tree `af47ed8ee0304e2697e39b2996d80d5f3f70845e`, is 370 commits beyond `794553e2`. The old claim of exhausted capacity is obsolete. So are the staging-only compaction finding and the blanket loopback-only description of Git serving. A supported team deployment remains unqualified.
- **Hosted observation** on December 11 found a reachable [project page](https://frankengit.com/forge/frankengit/) whose latest linked commit was `dbfc46d91e331a2438c564c4012bf8ccd64fe557`, 35 commits behind the cut. The [public release listing](https://api.github.com/repos/Dicklesworthstone/frankengit/releases?per_page=5) returned an empty array. Neither observation identifies the running executable. No signed target set, fresh installation or independent operator journey was established. `frankengit-br5r` and `frankengit-sbmj` track serving and scale gaps.
- **Working checkout** initially had 26 tracked modifications and eight untracked entries, including server, upload and storage work. Static counts use the committed tree. Direct tests used this shared Linux checkout and pre-existing executables. No result below qualifies the dirty checkout, the eventual documentation commit or the current Rust workspace. No production writes, release publication or Actions runs were needed.

### Why the release decision is negative

There are three different questions here. A dependency can be closed while its suite is missing. A suite can run against the wrong executable. A correct executable can still fail the product test.

1. **Ownership.** The [profile checker](../scripts/verify_release_single_node.py) in graph-only mode reached all 45 retained FG-091 owners and returned 3. Three are in rework (FG-019c receive-pack, FG-046b webhooks, `.4.82` fast baseline). Seven are open (FG-035 DSR, FG-051b doctor, FG-077.1 repair domains, FG-083b queue races, FG-088 degradation, FG-090 compatibility and `.4.84` ADR-0010). Distributed operation, networked ATP, LFS and multiple tenants remain outside this profile. The broader `full` and `release` paths in [verify.sh](../scripts/verify.sh) remain dormant.
2. **Discovery.** The [manifest](../scripts/e2e/manifests/single-node.tsv) has 58 required and 104 optional entries. Despite its one-to-one header comment, multiple required suites can serve one owner. Listing it returned **1**, with **11 missing and one unregistered**. Seven missing IDs cover ADR reconciliation, fast baseline, degradation, repair domains, doctor, compatibility and queue races. Four more belong to *closed* owners, below. The unregistered-suite check precedes the dormant return. Fixing only the ten open owners cannot resolve the mismatch.
3. **Execution.** The profile helper does not establish a fresh `FG_BIN` the way the general E2E lane does. `node/incremental_fetch.sh` and `repair/storage_maintenance_e2e.sh` require it. `node/first_clone.sh` can choose a different build. The temporary run is reduced to counts. In an isolated two-owner control using [the repository test fixture](../scripts/test_verify_release_single_node.py), graph-only returned `outcome=pass` with **0/2** suites run. The executing control returned the same outcome with **2/2**. This demonstrates ambiguity in the diagnostic record. The real graph refused. All four existing Python tests succeeded, including the planted graph defects.
4. **Behavior.** At `320c63b78001cb09b6b0375df6b23cc290235158`, the independent `.4.82` rerun at 65,535 file descriptors recorded **49 successful, 1 failed** in `trusted_ref_workflow` and **6 successful, 4 failed** in `trusted_watch_settlement_recovery`. The first failure is `collection_stop_drains_active_member_and_never_admits_a_second_child`. The others concern cancelled checks, v2 evidence, clean-stop reuse and the reconciliation fence. See the `.4.82` record and `x2mv482-320c-b.log`. The earlier 1,024-descriptor exhaustion cannot explain away these failures. C8 separately requires two real fast runs at the lower limit. Neither run was repeated here.

| Closed work | Required path under `scripts/e2e/suites/` | What the verifier needs |
| --- | --- | --- |
| FG-087 | `checker/layer_constitution_gate.sh` | Exercise the layer checker with both a clean tree and a forbidden edge. |
| FG-011b | `obligations/runtime_evidence.sh` | Drive a real obligation to settlement and distinguish an outstanding one. |
| `.4.85` | `constitution/settled_decisions_gate.sh` | Demonstrate the settled owner decisions against compliant and drifting inputs. |
| `.4.87` | `compaction/compaction_root_last_e2e.sh` | Inspect the existing `repair/compaction_e2e.sh` against root-last acceptance, fill gaps and register exactly one truthful identity. |

### What actually ran

The direct runs below use two distinct Linux executables. **A** has SHA-256 `5abefed713ff9520b2bbbee7ab7788c1ba2cddc1866011a667bfbb4dee6b4f7f` and no demonstrated source binding. **B** has SHA-256 `86912eb77737b4adbe1c81d0af2a57024366bae6bf394dd2a9dec822bf89356a` and the earlier `320c63b78` release build log (`fg-320c.log`). The log records conflicting local and remote configuration and a local build. It provides no remote attestation. Twenty-two paths under `crates/` and `scripts/` changed between B's revision and the cut. A harness reporting the checkout SHA cannot change the provenance of either binary.

| Exercise and reproducible entry point | Observation at the cut | Limit |
| --- | --- | --- |
| README one-node bring-up on A | One connection drained, 236-byte advertisement, 32-byte empty pack. | Empty repository only. |
| `forge/issues_notifications.sh`, `forge/bisection.sh`, `agent/task_store_persistence.sh` under [E2E suites](../scripts/e2e/suites) on A | Issue flow completed 15 assertions, historical lookup completed, private task-store restart completed nine assertions with real `br`. | Local processes, unknown source build. |
| `tier-a/git_daemon_differential.sh` on A | All 18 rows and 624 checks succeeded with sandboxed, pinned Git 2.54.0. Seven histories, both formats. Results SHA-256 `5b31b45c81bb651db7f5a8e0e7a90ec930bb90ae517452ac617cc282221e14a1`. | Raw loopback Git only. Retain DIV-TA-001, 002, 003 and 006. No official candidate receipt. |
| Same raw differential repeated on B | All 18 rows, 624 checks and 21 harness assertions succeeded, with zero harness errors. Results SHA-256 `d5abe93b98849cddc2d9098a2796fef9a527c6802a375e1d57e591df0a14565b`. | Same four divergences. This strengthens evidence for `320c63b78`. Smart HTTP, SSH and the newer build remain separate. |
| `agent/source_publication.sh` on B | Sponsored task branch and native source publication completed in both formats, including replay and revocation controls. E2E log SHA-256 `71e96d5da8dab2d89a32fe97ad45bbb0d618cd2d640558822b683bf809ea6c6a`. | Does not settle independent verifier, hostile execution or complete delegation. |
| `scripts/e2e/helpers/forge_bisection.py` then native checkpoint, backup, preflight, restore, retry and readback on B | Ten decisions per format. Each v2 archive had four objects (79,836 and 80,292 bytes). Wrong digest exited 2 before creating scratch. Preflight published no destination. Fresh instance reopened, retry reported prior publication. Refs, transaction and RCR matched, and issue history still showed the closure at decision 2. | Same machine with source retained. No second-host destruction, signature, 1 GiB, RPO or RTO credit. |

The default oracle was absent (exit 69). The repository [oracle script](../scripts/e2e/oracle/oracle.sh) rebuilt it offline from the pinned archive and checked source and executable digests. The Git binary SHA-256 was `56bc0af7515e4a5a9a35b6b49f4a2e8952aa302d1d193957170f58188277df11`. This is a non-production differential only.

**JavaScript and proof checks.** The host Node was 26.15.0. The following [JS profiles](../scripts/verify_js.mjs) ran under checksum-checked Node 26.8.1. These are direct harness counts, including any reported skips.

| Profile | Passed | Failed | Skipped | Interpretation |
| --- | ---: | ---: | ---: | --- |
| browser, Chrome selected | 5,386 | 0 | 0 | Initial 5,385 plus one skip. Selecting Chrome exercised the offline compact encoder. Most cases are module tests. |
| operator, pinned oracle installed | 6,608 | 0 | 26 | Initial 376 failures with the oracle missing cleared on rerun. The skips remain unqualified. |
| scripts | 1,791 | 6 | 6 | Four scope expectations, one controller import and one concurrent backup case. Exit 1. |

The binary editor VM stopped at the new `./source-edit-lfs.mjs` import before assertions. Four credential expectations still assume blanket denial after `e55b610e8` separated publication and outcome-read scopes. Both groups reproduced in isolation. The concurrent Git/LFS destination case failed **10 of 12** isolated trials (six private-file refusals, four changed-file refusals). The link/temporary-name lifetime in [the replica implementation](../scripts/lib/repository-backup-replication.mjs#L247-L263) is a hypothesis. There is no demonstrated data loss. Test the interleaving directly before changing any integrity check.

The prebuilt registry checker (`921922ee8a6968bb4403cd419767d3380a0781cd355b8b69595183448adf320f`) accepted the checkout's 522 Markdown files, 616 registry rows and constitution scan of 3,656 Rust files. Licensing, bootstrap links and security documentation checks succeeded. These checks used existing tools and cached linkage. Lean 4.32 replayed eight reference traces and separately rejected the planted false variant. The `--dpor` run failed on missing `trace_dpor_conflict_*` names with an older generator. The [current emitter](../crates/fgit-proof-bridge/src/bin/fgit-proof-bridge-gen/race.rs) contains the names. Rebuild and pair the generator with the candidate before attributing a source failure or crediting the older `3c4fef2af` proof campaign. AGENTS §16.2 reserves Cargo and the union lanes for the batch workflow. No fresh Rust suite, official Tier A, fast, full or release result is claimed.

### Vision checklist and bridge

The numbered goals preserve the December 3 comparison and expand the later owner decisions. They derive from the [README](../README.md), Plan §§4, 47–49, [normative contracts](NORMATIVE_PROTOCOL_CONTRACTS.md), [integration profile](ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md), [verification specification](../VERIFY_SPEC.md) and [threat model](../SECURITY_THREAT_MODEL.md). The code column names a way to challenge the observation. Paths without prefixes refer to [node sources](../crates/fgit-node/src), [CLI sources](../crates/fgit-cli/src) or the named crate. The final column specifies the next acceptance experiment. It confers no completion credit.

**Reading the table.** Partial means real behavior with missing scope or integration. Unproven means the required experiment is absent or insufficient. Refused identifies a deliberate execution boundary. Library means no demonstrated production caller for the claimed path. Failed refers to an observed test, with its revision above. The working checks below are limited to the exercised paths. `.4.n` expands to `frankengit-root-doctrine-x2mv.4.n`, Cn to `frankengit-epic-zy8q.n`. FG numbers identify existing work by title. Short suffixes identify Beads under `frankengit-`, including the `audit-*` parents referenced below.

#### Source, team and operator experience

| # | User outcome | Evidence and status | Owner and next acceptance experiment |
| ---: | --- | --- | --- |
| 1 | Import, retry and export an ordinary repository | **Partial.** `loose_import.rs`, `received_pack_restore.rs` and the clone ladder support substantial histories. `pc9g` records 14,514 syncs for 3,624 objects. | `pc9g`, `tz5z`, `p9b5`, C10–11. Batch durable work without changing head order. Repeat imports after interruption, compare exported object IDs and exercise 4,096 refs under defaults. |
| 2 | Clone, fetch and push branches and tags in both formats | **Partial.** `upload_visibility`, `receive_staging` and Tier A establish a raw Git subset. HTTP credentials, atomic refusal and transport parity have separate tests. | `.4.60`, `.4.33`, `aitq`, `asb8`, FG-019c, FG-090/098, C9. Bind all rows to one build, then repeat signed-off transports with default postBuffer, a helper, denied refs, atomic rejection and disconnects. |
| 3 | Expose a supported SSH/HTTP team server | **Partial.** `guarded_git_server.rs` permits explicit trusted-proxy service. C58 closed at `45938173d`. `smart_http_server.rs` limits plane keys to loopback. | C17–18, `.4.30`, `.4.23`. Exercise each serving profile and refused sources, credential rotation and shutdown with actual clients and the declared TLS boundary. |
| 4 | Attribute every mutation to a current account | **Partial.** `identity_records.rs` and `agent_credentials` handle principals, keys and sponsorship. `.4.13` awaits batch review. | C15, C26–28, C68–70, `.4.13`, `jkbo`, `zooz`. Change team membership between prepare and publish, check all write paths and restart. Verify revoked credentials cannot publish. |

Assigning one primary outcome to each unfinished record gives 75 in goals 1–15, 41 in 16–30 and 93 in 31–44. This is a navigation aid. For example, `.4.88` is indexed under transfer (18) and explicitly requires live telemetry and deterministic fallback (25). These assignments neither divide engineering effort nor change dependencies.
| 5 | Protect a change with current reviews and checks | **Partial.** `admission_authentication.rs` and trusted-workflow records support exact candidates. Recovered settlement remains in question. | `.4.12`, `.4.23`, C15. Refresh a PR through a real push. Reject the old quorum and check, then admit the refreshed tip exactly once. |
| 6 | Review, update, rebase and merge a PR | **Partial.** `merge_delivery.rs` and `smart_http/server/source/rebase` are real. `mey1` reports the diff/merge oracle never reached the intended command. | `mey1`, `.4.23`, FG-083a. Recover the pinned differential, compare conflicts, run protected merges under head movement and verify ref plus forge in one RCR. |
| 7 | Use issues, labels, discussions and an inbox over time | **Partial.** `treefs_workspace/issues.rs`, `notifications.rs` and the issue run show working narrow flows. Growth and delivery remain separate. | FG-045 and its mail child, `.4.7`. Page past the former 4,096-event limit, restart, verify no missing or duplicate visible events and exactly one external handoff. |
| 8 | Retry, deliver and reconcile events | **Partial.** `event_history.rs` and `webhook/` have durable paths. The outbox has a bounded representation and `.4.52` records dead-letter replay refusal. | FG-046/046b, `.4.52`, `e0eg`. Exercise exhaustion, authorised replay and revoked delivery with one budget, stable cursor and durable disposition. |
| 9 | Read and edit through the browser and terminal | **Partial.** Owned HTTP and vanilla UI are ratified. `fgit-doc` appears in issue paths. Browser tests succeeded, the binary editor controller test failed, and no node/CLI `ftui::` caller surfaced. | `4stu`, `.4.11`, FG-050/094. Exercise editing and safe rendering with real navigation, failed upload, permissions and restart. Qualify the TUI independently. |
| 10 | Search current authorised source and forge state | **Partial.** `source_index_service.rs` persists indexes. `v3wo`, `aq57` and [the live run](evidence/agent-context-live-2026-12-10.ndjson) show omission pressure, including exit 3 with 15 omissions. | FG-032b/c, `v3wo`, `aq57`. Include isolated oversized files, many scattered omissions, force-push and revocation. Compare visible results to a full scan at one position. |
| 11 | Run CI, drain workers, own artifacts and settle checks | **Failed** in the `320c63b78` workflow tests. `fgit-runner/src/lib.rs` also declares `TrustedHostOnly`. Process exit alone cannot authorize workspace reuse. | `.4.12` → `.4.82`, `25cs`, FG-102. Reproduce all five failures and paired successes. Stop before and after intent, lose a worker, reconcile after restart, prove quiescence or retain custody. Qualify isolation separately. |
| 12 | Complete a sponsored agent change | **Partial.** `agent_publication` and `agent_journal` support real publication. No complete node/CLI `EvidenceCarryingChange` path identified. | `.4.24`, FG-074/096, `p7sa`, `sjzo`, `gemr`. Drive IntentRun → ContextPacket → TreeFS → broker → evidence → ordinary admission with budget exhaustion, sponsor revocation and an independent verifier. |
| 13 | Recover independently after loss | **Partial.** `outcome_checkpoint.rs` and the two local restores preserve selected refs and outcomes. Concurrent replica download failed intermittently. | `nsxg`, `.4.21`, C12. Retrieve verified immutable replicas concurrently, destroy the source, restore ≥1 GiB on another host and compare exports, policy, outcomes, recovery time and refused damaged copies. |
| 14 | Run with real off-node object storage | **Library / refused.** `fgit-object-store/src/lib.rs` returns `TlsTransportNotAdmitted` on the relevant path. No normal CLI dependency. | `88g7`, `.4.30`, `.4.61`, FG-036. Exercise an admitted transport and backend with conditional writes, lost responses, reordered reads and fresh-host reconstruction. |
| 15 | Migrate and export a real GitHub organization | **Unproven.** Operator modules and `releases_attachments` cover pieces. Module tests cannot establish a complete external migration. | FG-049, C29–36, C41, C47–48. Acquire an authorised archive, predict footprint, import twice, compare IDs, comments, attachments and privacy, then independently export. |

#### Authority, storage and performance

| # | User outcome | Evidence and status | Owner and next acceptance experiment |
| ---: | --- | --- | --- |
| 16 | Publish one stable sealed outcome across faults | **Partial.** Authority, `node_lanes.rs`, replay and checkpoint logic exist. `fgit-authority/src/outcome.rs` bounds replay at 65,536 batches. | `.4.47`, `.4.81`, FG-019c. Compare schedules to the reference across CAS loss, ambiguous responses, repeated keys, restarts and checkpoint boundaries. Require one terminal outcome and atomic effects. |
| 17 | Sustain useful concurrent writes on a hot repository | **Partial.** Batching exists but `MAX_CONCURRENT_WRITERS` is 1. Negative throughput evidence below. | `.4.9`, `.4.63`, C55, `p9b5`, `uxo2`, `x0v8`. Compare parallel preparation and ordered publication to serial outcomes at contention and large ref counts. Price refusals and retries. |
| 18 | Accelerate transfers without changing Git semantics | **Partial.** `atp_transfer/mod.rs` contains `dummy_race` and constructed path candidates. Local ATP and transfer code cannot demonstrate a live multi-endpoint race. | `.4.88`. Race real endpoints under loss and cancellation. Compare bytes, order, receipts and total work against plain transfer, including deterministic fallback. Excluded from C19. |
| 19 | Share immutable TreeFS bases safely | **Partial.** `treefs_workspace` supports sparse trusted materialization. `461v` awaits review of export with undisclosed siblings. | `461v`, `mwck`, `.4.40`. Compare standard and sparse exports, retain hidden siblings, interrupt writes, measure isolation and physical sharing across 1,000 workspaces. |
| 20 | Explain graph choices at a fixed generation | **Partial.** `ancestry_metadata` and GRAPH-001 cover ancestry. Eight further graph views are specified. No direct node/CLI `fgit_graph::algorithms` use found. | FG-064 and child, `.4.64`, `ij46`, `xz5l`. Replay context, impact and reviewer choices under fixed ties and work limits. Compare cold and warm results before and after policy changes. |
| 21 | Reclaim eligible bytes while preserving holds | **Partial.** `storage_maintenance/gc.rs` revalidates the publication fence and persists grace. `.4.86` has evidence at `885ebd408`. Historical closures can remain live. | `.4.10`, `1bku`, FG-101. Race a new pin or hold against collection, restart across grace, compare actual bytes reclaimed and recover all retained roots. |
| 22 | Scrub, repair and compact production data | **Partial.** `storage_maintenance/compaction.rs` activates placement and can reclaim loose objects. `.4.87` has 23 plus 14 earlier checks at `320c63b78`. `raptorq_repair` pages up to 65,536 inventory entries. Co-located custody limits loss coverage. | FG-077/077b and FG-077.1, `.4.10`, `dzam`. Remove a declared failure domain, challenge bad symbols, race authority replacement, restart on each side of activation and verify committed bytes before reclamation. |
| 23 | Verify reads independently of the serving node | **Partial.** `verified_reads/` supplies proofs. The standalone witness crate is outside CLI reach. | FG-037/086, `.4.82`. Use an independent pin and validate inclusion, absence, fork and rollback behavior through each advertised client at the same generation. |
| 24 | Recover and bisect prior forge decisions | **Partial.** `aggregate_history.rs` and `capsule_history.rs` plus the restore exercise show issue history. `fgit-codec/src/canonical_state.rs` bounds forge positions and outbox entries at 16,384. | FG-038/b/c, `.4.7`. Exercise long mixed histories, policy and check records across checkpoints. Compare bisection with a linear oracle. These are entry limits. |
| 25 | Adapt only when measured evidence supports it | **Partial.** `fgit-authority-fsqlite` uses adaptive retry. `bundle/atp.rs` supplies empty regime samples on the reviewed path. | `.4.88`, `.4.63`. Replay timestamped samples across drift, low support and hard caps. Match deterministic fallback and record the decision cost. |
| 26 | Consume external evidence without relaxing local checks | **Library.** `fgit-exchange` is absent from the normal CLI closure. | `.4.68`. Import a real upstream pack, then stale and incompatible variants. Compare required checks and demonstrate that importing can only tighten them. |
| 27 | Reuse deterministic build outputs | **Partial.** `treefs_workspace/trusted_workflow/artifacts.rs` emits no capsule and disables reuse on the examined path. | `.4.69` after `.4.12`. Require a matching BuildInputCapsule, change a tool or policy to force a miss, reverify sampled hits and reject altered output. |
| 28 | Tie formal properties to deployed refinement | **Unproven.** Reference replay succeeded. Generator mismatch blocked DPOR here. Most invariant and publication rows remain specified. | `.4.81`, FG-041. Use a same-revision generator, compare native and Lean conflict histories, require rejection of false variants and bind every claimed invariant to the applicable fault suite. |
| 29 | Diagnose a degraded live system | **Partial.** `fg doctor`, scrub and verification paths exist. Required doctor and degradation suites are missing. | FG-051/b, FG-088, `.4.54`, `.4.59`. Inject pressure and lost dependencies, drive real operator commands, verify bounded redacted evidence, recovery and replay classification. |
| 30 | Upgrade, roll back or refuse safely | **Partial.** `.4.62` records 28/28 across `8f85a91ae` → `320c63b78`. C14 still needs a deployed predecessor digest or qualifying prior candidate. | C14, FG-059, `.4.84`. Interrupt the actual old-to-new pair at each irreversible boundary. Prove compatible reopen or typed rollback refusal, preserving policy epochs. |

#### Release, service and adoption

| # | User outcome | Evidence and status | Owner and next acceptance experiment |
| ---: | --- | --- | --- |
| 31 | Produce a signed native release with DSR | **Refused.** The [release profile](../registries/release_profiles.tsv) and runner exist. Discovery fails before execution. No public release seen. | `dzam`, `1eoj`, C57, FG-035, C19 then FG-091. Exercise each exact target, package, sign, interrupt final publication, reconcile the same assets and install independently. |
| 32 | Meet published performance, cost and recovery limits | **Unproven.** The ladder, prototype and negative trials below have different denominators and profiles. | `.4.63`, C10–13, C55. Set thresholds before running. Measure CPU, memory, paid requests, total bytes, tails, loss and recovery time on the named topology. |
| 33 | Operate across tenants, cells and regions | **Unproven.** Local authority and a placement design exist. No full cross-region custody or tenant campaign demonstrated. | FG-036/036b, FG-065/071, C44–46. Rehearse partition, cell loss, migration and concurrent access. Require one authority successor, no tenant disclosure and auditable recovery. |
| 34 | Apply enterprise identity, compliance and billing | **Partial.** Native identity and [plane contract](ADR-0018-PRODUCT-PLANE-PROFILE.md) cover part of the trust boundary. Owner decisions remain open. | C4–7, C20–24, C38–43, C62–64, C69/71/73, FG-101/104. Exercise sign-in, one-minute deprovisioning, residency, entitlement expiry, read-only grace, export and held deletion. |
| 35 | Publish and consume packages and containers | **Unproven.** `workflow_artifacts` and attachments do not establish registry protocols. Plan §§4.2.1 and 49.10 need reconciliation. | `fjsz` then FG-100. Obtain scope ruling, push and pull each declared format using real clients, reject conflicting immutable tags, exercise retention and restore. |
| 36 | Collaborate offline and across peers | **Partial.** Bundles provide local transfer. Peer trust, moderation and recovery remain unqualified. | `.4.44`, FG-063. Verify offline, import the same update twice, reconcile disagreement after a partition and refuse withdrawn authority. |
| 37 | Queue and stack changes with precise invalidation | **Partial.** `smart_http/server/queues` has sealed candidates. The profile lacks the race suite. | FG-083/a/b, FG-103, `fjsz`. Race tip changes, cancellation and stale evidence, enforce queue order and one publication. Resolve the 1.0 scope conflict explicitly. |
| 38 | Host and release FrankenGit with ordinary checks | **Unproven.** Public page and earlier mirror receipts establish only a portion. | `.4.25`, `br5r`, `sbmj`, C19. Route a real change through review, checks, DSR, upgrade and rollback rehearsal with ordinary credentials. |
| 39 | Let an unaffiliated organization operate unaided | **Unproven.** No qualifying outside operator record found. | `.4.65`. Supply only published installation material. Require an independent migration, operating interval, backup, destructive restore drill and export with interventions disclosed. |
| 40 | Satisfy the constitution, assessment and licensing | **Partial.** Checker results and OD-1/OD-4 are real. Cached linkage, seven claims and an internal review do not qualify a deployed build. | `.4.66`, `.4.81`, `.4.84`, C74, FG-091. Bind locked dependencies and linkage to every target. Require independent assessment, D14 on shipped assets and zero unresolved critical claims. |
| 41 | Use supported REST, GraphQL and MCP surfaces | **Partial.** `smart_http/` and CLI agent tasks are live paths. One successful MCP or module flow cannot cover cross-client semantics. | FG-048/b/c, FG-099, FG-096/b/c. Compare operations through each declared client for identical positions, visibility, paging, retries, typed refusals and resource limits. |
| 42 | Store and retrieve LFS content through Git | **Partial.** JS replica and editing paths exist. No qualified stock-client LFS lifecycle on the release profile. | FG-053, `nsxg`, `4stu`. Exercise authorized upload, fetch, resumed download, migration, GC and restore with companion digests. Keep outside C19. |
| 43 | Sign up, import and serve a private project online | **Partial.** `plane_channel` and `releases_attachments` exist. The project page cannot establish authentication or a complete private journey. | C15–16, C25–28, C35–36, C45–46, C68–70, C75–77. Drive consent, revocation and replay through the signed channel, then test generated pages, search and edge caches as a second user. |
| 44 | Install and recover a self-hosted deployment | **Unproven.** A manual bring-up exists. No qualifying packaged installation on all promised targets. | C57, C59–61, C17–19. Start from empty machines, use the first-run credential once, verify binds, reboot, upgrade, restore and tear down each advertised deployment. |

**Narrow working checks.** On B the raw Git differential (goal 2), sponsored publication and replay (12), checksum-bound local restore of a retained outcome (13/16), and bisection of the restored issue (24) worked for both object formats. These are useful regression controls for the broader rows.

### Performance decisions

| Decision | Measured evidence | Next comparison and stop rule |
| --- | --- | --- |
| Separate transfer limits from export deadlines | The [clone ladder](evidence/clone-ladder-2026-12-10.ndjson) at `0f07fa922` reaches the 15,864 MiB rung with a 16,384 MiB envelope. Exports at 12,241 and 15,864 hit deadlines. The [clock trial](evidence/clone-ladder-2026-12-10-export-clock.ndjson) and [envelope trial](evidence/clone-ladder-2026-12-10-export-envelope.ndjson) distinguish those failures from the 195,751,592,636-byte full case. `5143ff291` improves the refusal. | `1tl9`, C10. Replay every rung with defaults and declared overrides, cold and warm, against the same manifest and stock oracle. Measure first byte, completion, peak RSS, output digest and drain. An improved error leaves that rung unsupported. |
| Pay for fewer stored bytes only if reads and repair stay affordable | [Delta prototype](DELTA_STORAGE_PROTOTYPE.md) depth 50 gives median **object** amplification 1.48× against 31.01× whole. Worst repository p99 reconstruction rises from 163.53 ms to 3,238.77 ms. This is offline. | C50 → C52 → C51 → C13. Decide ADR-0004 before changing encoding. Compare depths 10 and 50, include authority, indexes and caches in median **total** ≤5×. Reject unbounded repair fan-out, mismatched bytes or unacceptable cold tails. Preserve rollback to verified prior placement. |
| Increase successful decisions per unit cost | [NEG-051 and NEG-052](NEGATIVE_EVIDENCE_LEDGER.md) separate saturation and principal quotas. As offered pushes increased from 480 to 720/minute, accepted throughput fell from 262.43 to 233.43. A/A fell from 281.18 to 222.80. | `.4.9`, `.4.63`, C55/72. Establish the saturation knee with constant quota, corpus and machine. Compare serial, A/A and candidate distributions by outcome. Reject a nominal gain purchased by dropping work, moving cost to recovery or changing ordering. |

For each performance result retain exact sources, target, toolchain, policy, warm-up, repetitions, raw samples, p50/p95/p99, CPU, RSS, requests, bytes, refusals and recovery cost. Compare byte identity, stable ties, numerical choices and seeded draws where applicable. Stop or roll back at semantic drift. Preserve adverse results in the existing negative-evidence process.

### Coverage and contradictions

**Would completing all open and in-progress Beads finish the vision? No.** At intake `br list --status all --limit 0 --no-db --json` returned 846 live issues from 871 exported records. There were 637 closed, 135 open, 13 in progress, 14 batch pending, 27 rework, 15 blocked and five deferred. That is 209 unfinished, 61 outside open and in progress. The 25-record difference is excluded from this calculation. `br ready --unassigned --no-db --json` returned 21, while advisory triage counted 39 actionable. Neither count measures delivered capability.

Even expanding the counterfactual to *all* unfinished work leaves a proof problem. The closed-owner suite discrepancy is an observed counterexample to using status as a release oracle. Each broad goal has an owner or explicit decision path. Before this audit, five specific gaps lacked a dedicated open repair and acceptance case in the searched tracker. Their precise scope follows. Each Bead carries the implementation, unit controls and real end-to-end test obligations together, including adverse cases, cancellation, retained inputs, structured logs and independent verification.

| Newly filed work | Priority and size | Acceptance and relationship |
| --- | --- | --- |
| `frankengit-dzam` | P1, medium | Recover the four closed mappings above without deleting coverage. Test missing, duplicate, renamed and unexpected IDs alongside the real positive campaigns. Blocks C19. |
| `frankengit-1eoj` | P1, medium | Bind all selected executions to one digest, retain per-ID terminal records and distinguish diagnostics. Refuse mismatched builds, equal counts with wrong IDs, cancellation and omitted terminals. Blocks C19. |
| `frankengit-nsxg` | P1, medium | Force both competing download orders with separate processes, preserve file checks, test conflicts, interruption and retry. Related to `.4.21`. |
| `frankengit-gemr` | P1, small | Check independent grants and refusals in both formats against a real node. Verify replay and revocation without exposing credentials. Related to `.4.59`. |
| `frankengit-4stu` | P2, small | Load the actual editor dependency graph, preserve binary and LFS controls and prove the controller assertions execute. Related to `.4.18`. |

After filing and refinement, `br` reported 877 exportable records, 877 unique exported IDs, zero dirty records and all five new defects among 26 unassigned ready results. [The compatibility launcher](../scripts/bv_compat.sh) reported 852 live nodes, 1,044 graph edges and zero cycles. The two new blocking dependencies target C19. The approved FG-091 owner set and the narrower profile exclusions were preserved. No bug was closed here.

**Decisions reserved for the owner.** Resolve `frankengit-audit-contract-reconcile-fjsz` on package and queue scope. Resolve C4–7 on D16 entitlements, product terms, cryptographic admission and self-hosted SSO before claiming those features. Reconcile ADR-0010 in `.4.84` under the binding main-only rule. No side branch or floating nightly is authorized. OD-1 ratifies owned HTTP and the vanilla UI. OD-4 covers only the recorded transitive `stacker` → `psm` probe assembled through `cc`. [ADR-0018](ADR-0018-PRODUCT-PLANE-PROFILE.md) limits the eight plane components to zero repository authority. Only the exact authority-head transition can publish. The license remains `LicenseRef-MIT-OpenAI-Anthropic-Rider`, outside OSI approval.

### Execution order and definition of done

Sizes express engineering breadth. Small covers one bounded harness, medium crosses a component boundary, large needs multiple subsystems or environments, and a campaign needs independent operators or multiple revisions. The order below is a recommendation for execution. Only recorded Bead dependencies control claims.

1. **P0, large, start with the failed workflow.** `.4.12` owns the cancellation and recovery path. Reproduce the failures on a named candidate, verify ownership fences, then rerun `.4.82` and C8 under their respective limits. Keep `.4.84` blocked until its prerequisites hold. Run the five new independent repairs in parallel where ownership permits. The quickest isolated checks are the editor and grant regressions.
2. **P1, large, make the team path usable.** After stable admission, run C9–11, C15–18 and `.4.23` against the same digest. Exercise the exact protected change described above. Keep the broader `.4.24` agent journey distinct. Advance C12–14 with independent storage, real predecessor builds and a measured restore. Preserve the original failures if any step only succeeds under an override.
3. **P1, campaign, qualify the narrow release.** Resolve all ten retained owners, both new dependencies and every other C19 prerequisite. Require zero missing and unexpected suite IDs, exact terminal coverage, C57 packaging, DSR-native target evidence, root-last signatures and a fresh install. Publish the four profile exclusions with the candidate. A discovered suite, a clean graph or a local browser test cannot grant this decision.
4. **Full scope, campaign.** Finish the remaining storage, hostile execution, search, graph, ATP and hosted journeys under the decisions above. Close independent security findings and all 22 requirements below at the applicable revisions. Require self-hosted release and independent adoption before 1.0.

| Plan §49 clauses | Checklist rows and final evidence |
| --- | --- |
| 1 · 2 · 3 · 4 | 40 target linkage · 1–3 transport matrix · 16/28 fault refinement · 13/22/32 independent durability and recovery |
| 5 · 6 · 7 · 8 · 9 | 17/32 hot writes · 19 materialization · 18/25 transfer · 21 retention · 22 real repair domain |
| 10 · 11 · 12 · 13 | 4–11/35/37 product scope · 12/19/27 agents · 10/20/23 generations · 3–5/33/40/43 independent assessment |
| 14 · 15 · 16 · 17 · 18 | 30/40 upgrade epochs · 31/44 DSR · 29 replay · 17/32 economics · 40 D14 |
| 19 · 20 · 21 · 22 | 38 self-release · 15/39 external operation · 28/40 claims · 34/35/37/40 explicit rulings |

### Reproducing and challenging this assessment

From canonical `main`, record the actual revision and dirty state first. These diagnostics do not run a release. Compare outputs with the cut above before reusing a count.

```bash
git rev-parse HEAD
git status --short
scripts/bv_compat.sh --robot-triage
br ready --unassigned --no-db --json
br show frankengit-epic-zy8q.19 frankengit-root-doctrine-x2mv.4.82 --no-db --json
python3 -B scripts/test_verify_release_single_node.py
python3 -B scripts/verify_release_single_node.py --graph-only --skip-prereqs --sha "$(git rev-parse HEAD)"
out=$(mktemp -d)
bash scripts/e2e/run_all.sh --profile single-node --list --out "$out"
```

For the native differential, supply an independently identified `FG_BIN`, a verified `FGIT_ORACLE_ROOT` and a new output directory. Use `scripts/e2e/suites/tier-a/git_daemon_differential.sh`, retain `work/tier-a/results.json` and compare `fg_sha256` with the supplied binary. Run `node scripts/verify_js.mjs` with each of `browser`, `operator` and `scripts` in turn, under the pinned interpreter. Record `FG_TEST_CHROMIUM` and the oracle root. The local audit archive is `/data/tmp/frankengit-reality-20261211-2de0f4fc0.zip`. It contains the goal index, the discovery mismatch, test summaries, raw Git differential results, recovery checks and SHA-256 digests. This machine-local copy is outside the release evidence registry. The profile manifest digest at the cut was `a66d967daf9898440246a68f8cfe31f727aa2e1df0d941f48717e66935fc5261`.

**Extent of inspection.** The committed-tree inventory indexed 520 Markdown files (114,053 lines), then followed the product requirements into focused specs, code, tests and receipts. AGENTS and README were read in full. Other documents were indexed and selectively examined. The source screen read 2,609 Rust source files including embedded tests. The inventory also counted 1,032 separate Rust test files and 287 suite scripts. All 65 conventionally located crate roots checked contained `forbid(unsafe_code)`. Rust syntax searches found no `todo!` or `unimplemented!` calls in the scanned source. Literal checks found no unsafe blocks or `Command::new("git")`. These searches cannot rule out indirection or establish reachable production behavior.

The normal non-optional manifest walk, including platform edges, reaches **41 of 48** first-party crates from `fgit-cli` including itself and `fgit-release`. Outside it are benchmark, exchange, lab, object-store, proof-bridge, slo and witness. The checker is separate. This counts possible linkage, including tools with legitimate separate roles. The lock has 283 packages, with Asupersync 0.5.0 and FrankenSQLite 0.4.10. The dated toolchain is `nightly-2026-08-31`.

Across 16 inspected registries, the [seven claim rows](../registries/claims.tsv) had 36 matching digest bindings over 19 distinct artifacts. Six rows say verified and one implemented. In contrast, 26 CALM operations, 24 durable objects, eight publication primitives and 16 of 17 invariants remain specified (74 of 75). Only one of nine [graph views](../registries/graph_views.tsv) says implemented. These counts describe registry states. Verify freshness, scope and applicability at the eventual candidate.

---

## Historical assessment — December 3, 2026

The following observations describe `794553e2`. For the current release decision and superseded findings use the December 11 section above.

**At `HEAD 794553e24e405316abe682b6f0b2cc6c3dcfeee2` (200 commits beyond November 26), `fgit-cli`'s normal dependency closure rose from 36/48 to 40/48 crates as ATP-Git, GC/RaptorQ/repair/compaction, `fgit-lab` PCT, and persisted `GRAPH-001` ancestry indexing landed, and the `projection_file_gate` leak was fixed. Yet FrankenGit is still NOT deployable or releasable: the delivery pipeline is deadlocked at 20/20 `in_progress` slots with zero closures in 22+ days, `cargo fmt` fails on 79 files / 361 hunks, strict RCH `fgit-node --lib` fails 45/2,948 tests at `2e931960`, mechanical constitutional checkers miss dependency shadowing (`DEP-257`/`DEP-258`) and prohibited `.github/workflows/*.yml` RCH/Actions directives, and line-level code inspection exposed material production defects inside the freshly wired GC, compaction, RaptorQ, and ATP-Git slices. Nine newly verified `NO_BEAD` gaps have been filed via `br` and wired acyclically into the release graph.**

**Consumer, gate, observed defect, and retirement ([AGENTS.md](../AGENTS.md) §16.3):** the repository owner, swarm implementers, and independent batch verifier (`GoldLotus` / `BatchOrchestrator`) use this document to sequence Wave 0 capacity/fast-lane recovery, constitutional immune-system repair, real durability/scale/security exits, and release readiness gating `frankengit-fg091-release-gate-vem2`. Observed defects driving this refresh: deadlocked tracker capacity (`20/20` with 12+ zombie slots), failing fast-lane formatting/unit baselines, undetected constitutional checker/workflow/ADR-0010/D1-D4 drifts, and production correctness/custody defects inside `.4.10` and `.4.22`. Supersede this top section in place once an independent union batch verification closes Wave 0 and produces a fresh revision-bound gate receipt. This document grants no closure credit, architecture ruling, or gate exemption.

**Source boundary:** canonical `main` at `794553e24e405316abe682b6f0b2cc6c3dcfeee2` (`2026-12-03`). Inventory: **49 workspace packages** (48 `crates/fgit-*` + `tools/registry-check`), **2,423** production Rust `src/` files (**1,081,407 LOC**), **986** `tests/` files (**401,855 LOC**), **479** Markdown documents (**106,337 LOC**), **255** E2E shell suites, **893** JS/MJS files across `tests/` and `scripts/`, and **283** locked packages in `Cargo.lock`. All 511 lines of [AGENTS.md](../AGENTS.md) and all 1,564 lines of [README.md](../README.md) were read in full alongside the constitutional hierarchy, all 17 ADRs, `VERIFY_SPEC.md`, `SECURITY_THREAT_MODEL.md`, `scripts/verify.sh`, all 15 registries, `proofs/fg041`, and owning Rust implementations. No implementer `cargo test`, `cargo clippy`, `cargo build`, or `./scripts/verify.sh` was invoked (honoring [AGENTS.md](../AGENTS.md) §16.2).

## Phase 1: Brutally honest answers to the five core questions

1. **What is genuinely real and working today?**
   - **Pure-Rust, safe-only, single-runtime core:** 66/66 workspace library and binary roots declare `#![forbid(unsafe_code)]` at line 1; lexical scans across all 2,423 `src/` files find **0** `todo!()`, **0** `unimplemented!()`, **0** `unsafe` blocks, **0** `extern "C"`, **0** `asm!`, **0** `Command::new("git")`, and **0** `NotImplemented` stubs. `Cargo.lock` resolves one `asupersync 0.5.0`, `fsqlite 0.4.10`, `sqlmodel-core 0.5.0`, `sqlmodel-frankensqlite 0.5.0`, and pure-Rust `blake3 1.8.7` (with Owner Decision D4's recorded transitive `stacker 0.1.25`/`psm 0.1.32`/`cc 1.4.3` stack-probe carve-out).
   - **Real native Git & single-node forge engine:** SHA-1 and SHA-256 native objects, pack/delta/DEFLATE, quarantined receive, upload-pack (including v2 negotiation-only & object-info), raw Git/SSH/loopback Smart HTTP carriers, embedded FrankenSQLite authority (`RepositoryAuthorityHead` CAS, sealed transactions, 64-decision microbatching, outcome checkpoints), PR/review/protection/rebase/merge/sealed-squash-queue paths, issues/discussions/labels/inboxes (`projection_file_gate` leak fixed in [`notifications.rs`](../crates/fgit-node/src/treefs_workspace/notifications.rs)), persisted Unicode lexical/symbol search, persisted `GRAPH-001` commit ancestry index (`794553e2`, first row in [`registries/graph_views.tsv`](../registries/graph_views.tsv) to reach `implemented`), trusted-local workflow watch/check publication, sparse Linux TreeFS workspaces, aggregate repository checkpoints, signed backup/restore components, verified reads, decision-addressed `at`/`bisect`, and a contained Lean 4.32.0 core (`proofs/fg041`).
   - **Real product-crate convergence:** **40 of 48** `crates/fgit-*` packages are now in `fgit-cli`'s normal dependency closure (39 unconditional + `fgit-runner` Linux-only), up from 36/48 on November 26. Outside `fgit-cli` under `crates/` remain **3 product crates** (`fgit-exchange`, `fgit-object-store`, `fgit-witness`) and **5 tooling/verification crates** (`fgit-benchmark`, `fgit-lab`, `fgit-proof-bridge`, `fgit-release`, `fgit-slo`), plus the 49th workspace package `fgit-registry-check` at `tools/registry-check/`.

2. **What is missing, broken, incomplete, or still library-only?**
   - **Broken baseline & deadlocked delivery:** `cargo fmt --all -- --check` fails on **79 files / 361 hunks**; strict RCH `fgit-node --lib` at `2e931960` failed **45/2,948 tests** across 8 subsystems (`upload_visibility`: 13, `treefs_workspace`: 8, `smart_http`: 7, `verified_reads`: 7 all at `fgit-node/src/lib.rs:14419` [line `14444` at `794553e2`], `source_retrieval`: 4, `quarantine_validator/lfs`: 3, `agent_credentials`: 2, `upload_refusal`: 1); `in_progress` is locked at **20/20 hard limit (`remaining = 0`)** with 12+ zombie slots untouched for 22–54 days and **0 bead closures since November 11**.
   - **Constitutional immune-system holes:** `DEP-257` (`chacha20`) and `DEP-258` (`poly1305`) are silently shadowed by `DEP-030` and `DEP-102` (lowest ID wins in [`tools/registry-check/src/main.rs`](../tools/registry-check/src/main.rs)); `check_manifests` never enforces `allow_direct_first_party` on 9 direct manifest edges across 7 crates (the residual hole warned in `ADR-0003` Amendment 1); phantom `DEP-004` (`pure-rust-crypto`) stays `active` matching 0 crates; `.github/workflows/*.yml` contains prohibited `RCH_CARGO_WRAPPER_BYPASS: '1'`, `actions/upload-artifact`, `actions/cache`, and hardcoded `rustup toolchain install`; `ADR-0010` mandates side-branch evaluation contradicting [AGENTS.md](../AGENTS.md) Standing Policy while `rust-toolchain.toml` (`nightly-2026-08-31`) is **94 days old** (vs 6-week cadence); settled Owner Decisions D1 and D4 remain unreconciled across ADRs, Plan §31.7/§43.2–43.3/§47, Constitution, README, and `registries/verification_lanes.tsv`.
   - **Defective production wiring in newly landed slices:**
     - **GC ([`gc.rs`](../crates/fgit-node/src/storage_maintenance/gc.rs)):** `tombstones.log` is write-only and `GcCreationReceipt`/`grace_target` are fabricated fresh every invocation so `--grace-generations > 0` never matures; `sweep_abandoned_staging` deletes `.stage`/`.fg-bundle-*`/`.fg-stream-*`/`.tmp-*` without active-writer leases or age checks (live push/import data-loss race); nested `runtime().block_on(...)` runs O(N) inside `async fn`; obsolete `maintenance/raptorq/*.rq` and `maintenance/compaction/*` are never reclaimed.
     - **Compaction ([`compaction.rs`](../crates/fgit-node/src/storage_maintenance/compaction.rs)):** `fg compact --apply` stops at `StagedCompaction::stage` (`visible=false, durable=false`), never calls `publish`, never advances authority head, never switches `OneNode` reads to compacted segments, never reclaims loose objects (strictly increases disk usage), marks `>8 KiB` objects `DocumentedDrop`, and hardcodes `b"frankengit-compaction-nightly-2026-08-31"`.
     - **RaptorQ repair ([`raptorq_repair.rs`](../crates/fgit-node/src/storage_maintenance/raptorq_repair.rs)):** stores `.rq` bundles on the same local disk (`local-node-raptorq-v1`), derives HMAC `AuthKey` deterministically from public `(tenant_id, repo_id, incarnation_id)` ([`storage_maintenance/mod.rs`](../crates/fgit-node/src/storage_maintenance/mod.rs)), skips all `>8 KiB` objects (`NEG-049`: 12.456× amplification on tiny repos), and caps unsorted `read_dir` at 4,096 files.
     - **ATP-Git ([`atp_transfer/mod.rs`](../crates/fgit-node/src/atp_transfer/mod.rs)):** offline create-only local files (`--trusted-local`), zero network transport, synthetic hardcoded in-memory `PathCandidate`s (100us / 250us), CLI passes empty `regime_samples_ppm` ([`bundle/atp.rs`](../crates/fgit-cli/src/bundle/atp.rs)), stack-local ephemeral `NodeTransferEffectBroker`, fabricated `dummy_race`/`NoopLookup` on replay, and `NEG-048` proves per-object manifests lose to `IncrementalBundle` on wire bytes (3,075 B vs 779 B).
   - **Hard operational, scale, security, and release walls:** `MAX_CONCURRENT_WRITERS = 1`; `16,384`-entry forge-position/outbox ceiling ([`canonical_state.rs`](../crates/fgit-codec/src/canonical_state.rs)); `65,536`-batch replay cap ([`outcome.rs`](../crates/fgit-authority/src/outcome.rs)); loopback-only HTTP with 0 admitted TLS crates; 64-repository static HTTP/SSH cap; `ProcessSubstrate::launch()` unconditionally returns `Err(TrustedHostOnly)` ([`fgit-runner/src/lib.rs`](../crates/fgit-runner/src/lib.rs)); `AsupersyncHttpTransport::new()` unconditionally returns `Err(TlsTransportNotAdmitted)` ([`fgit-object-store/src/lib.rs`](../crates/fgit-object-store/src/lib.rs)); 0 production callers for `fgit-object-store`, `fgit-exchange`, `fgit-witness`, `fgit-agent::ecc` (despite misleading doc comment in `agent_publication.rs`), `fgit-graph::algorithms`, and `BuildInputCapsule` reuse (`fgit-calm` *is* consulted in admission via `fgit_forge::event::admission::classify_event` in `crates/fgit-admission/src/merge/native/metadata.rs:17,163`, corrected 2026-12-03); 1 prod file each for `fgit-projection` and `fgit-doc`; 0 `ftui` code; 6 legacy standalone binaries still in `fgit-node/src/bin/`; `scripts/verify.sh full` and `release` remain unconditional dormant exit-3 refusals; 74/75 rows across `invariants.tsv` (16/17), `calm_operations.tsv` (26/26), `durable_objects.tsv` (24/24), and `publication_primitives.tsv` (8/8) remain `specified`; **0 published GitHub Releases**.

3. **What is the single biggest bottleneck / risk?**
   - **Verification & capacity deadlock compounded by unverified feature accumulation.** With `in_progress` pinned at `20/20` (12+ zombie slots) and 0 closures for 22+ days, work bypasses formal claim discipline (`794553e2` landed 5,487 lines for `.4.36` while `.4.36` remained `open`), formatting drifted to 79 files, 45 `fgit-node --lib` tests broke without gating subsequent merges, and newly wired slices (`.4.10`, `.4.22`) reached `batch_pending` carrying severe production defects. No amount of additional feature coding can close the gap to a qualified release until Wave 0 clears zombie capacity, restores a green fast-lane baseline at one named SHA, repairs the constitutional checkers, and resumes independent batch verification (`x2mv.4.29`).

4. **If we finish all existing open/rework/pending beads, will we hit the full vision?**
   - **Before this audit: NO.** Nine concrete defects/contradictions had **no owning bead** (fast-lane/zombie-capacity baseline recovery; dependency shadowing + `allow_direct_first_party` enforcement; `.github/workflows/*.yml` RCH/Actions violations; `ADR-0010` contradiction + 94-day nightly pin; D1/D4 ADR/Plan/README/lane reconciliation; production GC defects; staging-only compaction; RaptorQ same-disk/public-key/8 KiB limits; offline/synthetic ATP-Git).
   - **After adding those 9 beads: every internal engineering gap now has a concrete, non-duplicate owner**, *except* three things that internal code completion alone cannot fabricate: (a) two open owner architecture/scope rulings (`frankengit-audit-contract-reconcile-fjsz` for 1.0 merge-queue/packages scope and `frankengit-b5ph` for tenant routing authority), (b) independent security assessment & sustained self-hosting (`.4.66`, `.4.25`), and (c) an unaided external organization migrating, operating, destroying/restoring, and exporting (`.4.65`).

5. **Which promised goals or newly uncovered defects had `NO_BEAD`?**
   - All **9 verified `NO_BEAD` gaps** are now tracked by newly created, self-contained beads (implementation + unit/E2E tests with structured NDJSON logging together in each bead per [AGENTS.md](../AGENTS.md) §16.2):
     `frankengit-root-doctrine-x2mv.4.82` (P0), `frankengit-root-doctrine-x2mv.4.83` (P0), `frankengit-fg035-dsr-release-crz.1` (P1), `frankengit-root-doctrine-x2mv.4.84` (P1), `frankengit-root-doctrine-x2mv.4.85` (P1), `frankengit-root-doctrine-x2mv.4.86` (P1), `frankengit-root-doctrine-x2mv.4.87` (P1), `frankengit-fg077-raptorq-permeation-2zav.1` (P1), and `frankengit-root-doctrine-x2mv.4.88` (P2). See the dedicated table below.

## Fresh revision-bound evidence at `794553e2` (December 3, 2026)

| Check | Exact source / date | Observed result | Evidence class / consequence |
| --- | --- | --- | --- |
| `cargo fmt --all -- --check` | `794553e2` (2026-12-03) | **FAIL (exit 1): 79 files / 361 hunks** | Immediate fast-lane blocker; tracked in `.4.82`. |
| Prior strict RCH `fgit-node --lib` receipt (`/data/tmp/fg-main-ancestor-followthrough.c6INXU/node-all-targets-main-failures.json`) | `2e931960` (2026-12-03, job `30124452377265895`) | **FAIL: 45 failed / 2,903 passed** (2,948 run); integration tests halted before running | Real regressions across 8 subsystems (`upload_visibility`: 13, `treefs_workspace`: 8, `smart_http`: 7, `verified_reads`: 7 at `lib.rs:14419`, `source_retrieval`: 4, `quarantine_validator/lfs`: 3, `agent_credentials`: 2, `upload_refusal`: 1); tracked in `.4.82`. |
| `bash scripts/license_gate.sh` | `794553e2` (2026-12-03) | **PASS (exit 0)** | `LicenseRef-MIT-OpenAI-Anthropic-Rider`, `osi-approved: no`. Source check only. |
| `bash scripts/check_toolchain_bootstrap_links.sh` | `794553e2` (2026-12-03) | **PASS (exit 0)** | Pin `nightly-2026-08-31` matches bootstrap doc, but is **94 days old** vs `ADR-0010` 6-week cadence (`.4.84`). |
| `bash scripts/tests/verify_test.sh` | `794553e2` (2026-12-03) | **PASS (exit 0): 68/68** (44 + 12 + 12) | Verifier command-contract fixture tests; no native compile/runtime proof. |
| `bash scripts/tests/bv_compat.sh` | `794553e2` (2026-12-03) | **PASS (exit 0): 8/8** | Wrapper compatibility checks only. |
| `registries/claims.tsv` SHA-256 verification | `794553e2` (2026-12-03) | **PASS: 7/7 claims (`CLM-001`..`CLM-007`), 36/36 artifact digests** | Matches `README.md` L1394–1404 verbatim; artifact identity check, not live Rust execution. |
| Pure Lean `4.32.0` (`proofs/fg041/{OrderedResidue,FalseVariant,Vectors,Refinement}.lean`) | `794553e2` (2026-12-03) | **PASS** (`FalseVariant.lean` rejected: `Tactic 'rfl' failed`) | Contained model + committed vector proof only; does not regenerate vectors from current Rust. |
| `bash scripts/e2e/oracle/oracle.sh verify git-2.54.0` | `794553e2` (2026-12-03) | **FAIL (exit 69): `FGIT_ORACLE_UNAVAILABLE`** | Default `$HOME/.cache/frankengit/git-oracle` has `runs/` and `sources/` but no local binary receipt on this host. |
| Live GitHub Releases API (`curl -A "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)"`) | live, 2026-12-03 | **`[]` (HTTP 200, 0 releases)** | Zero public packaged releases exist. |
| Workspace `src/` & manifest scan (49 packages) | `794553e2` (2026-12-03) | **66/66** `#![forbid(unsafe_code)]`; **0** `todo!`/`unimplemented!`/`unsafe`/`extern "C"`/`asm!`/`Command::new("git")`; **40/48** in `fgit-cli` closure; **283** locked packages | Lexical + manifest/lockfile evidence; does not prove absence of behavioral shortcuts (which line-level audit caught in `.4.10`/`.4.22`) or release linkage. |
| `scripts/verify.sh` (`full` & `release` inspection) | `794553e2` (2026-12-03) | **Unconditional dormant exit-3 refusals** (`L198`, `L219`) | Release qualification remains explicitly unimplemented/dormant. |

## What changed since November 26 (200 commits to `794553e2`)

- **Real product-crate convergence (`36/48 → 40/48`):** `4513324f` linked `fgit-atp-git` and `fgit-statistics` into `fgit-node`/`fgit-cli`; `16f3d5f0` + `3e895733` linked `fgit-compaction`, `fgit-raptorq`, and `fgit-repair` into `fgit-node`/`fgit-cli` (`fg gc`, `fg repair`, `fg compact`); `e6c5d2a5` + `eb7fcfc1` wired `fgit-lab` deterministic PCT scheduling into [`crates/fgit-node/tests/admission_pct_lab.rs`](../crates/fgit-node/tests/admission_pct_lab.rs) and `scripts/verify.sh lab-admission` (cooperative async interleaving tests in-memory `MemoryAuthorityStore`; persisted `OneNode`/`FsqliteAuthorityStore` tests sequential `block_on` order only).
- **First implemented graph view (`794553e2`):** persisted `GRAPH-001` commit ancestry index landed in [`crates/fgit-node/src/ancestry_metadata/persistent.rs`](../crates/fgit-node/src/ancestry_metadata/persistent.rs) with `fg graph ancestry` ([`crates/fgit-cli/src/graph.rs`](../crates/fgit-cli/src/graph.rs)) and evidence at [`docs/evidence/ancestry-index-2026-12-03.ndjson`](evidence/ancestry-index-2026-12-03.ndjson), making `GRAPH-001` the first of 9 rows in [`registries/graph_views.tsv`](../registries/graph_views.tsv) to reach `implemented`.
- **Verified fix of Nov 26 inbox resource leak:** `projection_file_gate` in [`crates/fgit-node/src/treefs_workspace/notifications.rs`](../crates/fgit-node/src/treefs_workspace/notifications.rs) now stores `Weak<FileGate>` with `Drop`-driven map cleanup, retiring the unbounded strong-`Arc` growth finding from November 26 (pending independent batch verification on `n70.2`).
- **Additional landed slices:** Unicode lexical/symbol search (`fa2cf18d`), aggregate repository checkpoint recovery (`d4693a4e`), agent workspace acknowledgement hardening (`92c7995b`), and sealed squash merge-queue candidates across CLI/HTTP/MCP/browser (`b19b8ec8`, `c7fb8f84`, `8f8406bc`).
- **Newly exposed regressions & structural defects:** line-level audit of the newly wired `.4.10` and `.4.22` code, the constitutional checker, `.github/workflows/*.yml`, and `ADR-0010`/D1/D4 uncovered all 9 `NO_BEAD` gaps listed below; meanwhile, 45 `fgit-node --lib` failures and 79-file `rustfmt` drift accumulated while `in_progress` remained locked at `20/20`.

## Complete 40-goal Vision-to-Code-to-Owner Checklist (December 3, 2026)

Status legend: `PARTIAL` = real bounded production code with missing breadth, fixes, or integration; `LIBRARY` = standalone crate/module without a required production caller; `UNPROVEN` = promised operational/scale/external exit lacks qualifying current evidence; `REFUSED` = required surface explicitly refuses today. No broad goal below is promoted to `WORKING` while fast-lane formatting, `fgit-node --lib` tests, and union batch verification remain red. Abbreviated `.4.N` means `frankengit-root-doctrine-x2mv.4.N`.

| # | Promised outcome (Plan §4.1–4.2, §49 DoD, innovations & beyond-parity) | Concrete status & code/evidence at `794553e2` | Status | Owning beads (incl. new `NO_BEAD`) |
| --- | --- | --- | --- | --- |
| 1 | Create, import, and export native repositories with exact retries | Real loose/packed/bundle/checkpoint paths; `fg import` per-object durability bottleneck (`pc9g`) and crash/retry qualification open | PARTIAL | FG-106, `pc9g`, `eq4h`, `855v`, `tz5z`, `.4.28` |
| 2 | Ordinary clone/fetch/push, branch/tag listing, and atomic refs (SHA-1 & SHA-256) | Owned Git engine & 3 carriers; 13 `upload_visibility` + 1 `upload_refusal` lib failures at `2e931960`; local Git 2.54.0 oracle receipt missing (exit 69); current authenticated Tier A unrun | PARTIAL / UNPROVEN | `.4.82`, `.4.60`, FG-090, FG-098, `.4.33`, `1tl9` |
| 3 | Supported authenticated SSH/HTTP team deployment | Scoped tokens & SSH deploy keys with live reload; HTTP hardcoded loopback-only (`MAX_IN_FLIGHT = 16`, 64-repo cap); 0 admitted TLS crates; 7 `smart_http` lib failures at `2e931960` | PARTIAL | `.4.82`, FG-105, `.4.30`, `.4.13` |
| 4 | Users, orgs, teams, sessions, tokens, and keys govern every request | `fgit-identity` library exists; CLI/MCP write principals remain operator-asserted; full user/org/team/session/MFA governance incomplete | PARTIAL | `.4.13`, FG-101, `.4.3` |
| 5 | Current authentication, policy, reviews, and checks gate protected mutations | Native exact-candidate reviews, quorum, checks, and bounded ref DSL; fabricated principal facts / fail-open receive gaps open in `.4.6` | PARTIAL | `.4.6`, `.4.12`, `.4.20` |
| 6 | PR open/update/reopen/comment/review/diff/rebase/merge on ordinary repos | Broad CLI/HTTP/MCP/browser paths + frontier merge & sealed squash queue; 8 `treefs_workspace` failures at `2e931960`; full team-day/race/restart exit open | PARTIAL | `.4.82`, `.4.20`, `.4.23`, `.4.58`, `rffg`, `lh8z` |
| 7 | Issues, discussions, labels, and useful notifications | Native issue/discussion/label/inbox paths; `projection_file_gate` Weak fix landed (`n70.2` pending); full notification/discussion product exit open | PARTIAL | FG-045, `n70.2` |
| 8 | Event feeds and canonical external-delivery custody | Cursor-paged feed/outbox + bounded delivery paths; `16,384`-entry outbox cap; full settlement/recovery/SSRF/replay qualification open | PARTIAL | `.4.35`, `.4.55`, `.4.52`, FG-046/046b |
| 9 | Safe Markdown and supported browser UI (+ TUI profile) | `fgit-doc` used in 1 prod file (`.4.11` BLOCKED); owned HTTP + vanilla JS UI shipped per Owner Decision D1, but `ADR-0011`/`0013`/Plan/README still contradict D1; 0 `ftui` code | PARTIAL | `.4.85`, `.4.11`, `.4.14`, FG-050, `.4.46`, FG-094 |
| 10 | Lexical/symbol/semantic search stays fresh across source and forge writes | Persisted Unicode lexical/symbol search (`fa2cf18d`) with generation stamps; 4 `source_retrieval` failures at `2e931960`; full automatic lifecycle/semantic/evidence exit open | PARTIAL | `.4.82`, `.4.19`, FG-032a/b/c, `ltkt` |
| 11 | Event → exact workflow candidate → execution → artifacts/check → protected merge | Trusted-local watcher/runner/check publication real; `ProcessSubstrate::launch()` refuses hostile isolation (`Err(TrustedHostOnly)`, `25cs` BLOCKED); 5 `.4.70` check tests open | PARTIAL / REFUSED | `.4.12`, `.4.70`, `25cs`, `.4.69` |
| 12 | Sponsored agent context → workspace → broker → ECC → ordinary admission | Context packets, scoped credentials, task-branch/source publication, workspace acks (`92c7995b`) real; `fgit-agent::ecc`/`delegation`/`handoff`/`outcome_learning`/`action_packet` have **0 prod callers** (`agent_publication.rs` doc comment overstates ECC); 2 `agent_credentials` failures at `2e931960` | PARTIAL | `.4.82`, `.4.24`, `.4.34`, `p7sa`, `xcu9`, `sjzo` |
| 13 | Independently restore accepted source, forge, outcomes, and policy | Aggregate checkpoint recovery (`d4693a4e`) + signed backup/restore components; independent clean-site destroy/restore drill with measured RPO/RTO open | PARTIAL / UNPROVEN | `.4.21`, `.4.42`, `.4.62` |
| 14 | Object-store-backed node with conformance under deployed topology | `fgit-object-store` has **0 workspace consumers**; `AsupersyncHttpTransport::new` unconditionally returns `Err(TlsTransportNotAdmitted)` | LIBRARY / REFUSED | `88g7`, `.4.61`, FG-036 |
| 15 | Real GitHub migration and documented round-trip compatibility | Extensive JS operator modules & synthetic-peer suites; live GitHub migration and same-revision full operator matrix unexecuted | PARTIAL / UNPROVEN | FG-049, `.4.59`, `.4.65` |
| 16 | One stable sealed identity, one terminal outcome, atomic ref/forge roots under faults | Authority/chronicle/admission + `fgit-lab` PCT harness (`e6c5d2a5`, in-memory async + sequential `Fsqlite`); union verification & persisted async interleaving open | PARTIAL / UNPROVEN | `.4.82`, `.4.29`, `.4.47`, `.4.51`, FG-019c |
| 17 | Hot-repository parallel preparation and bounded group publication meet targets | 64-decision per-session microbatching real; `MAX_CONCURRENT_WRITERS = 1`; `fgit-calm` is consulted for forge event admission (`crates/fgit-admission/src/merge/native/metadata.rs:17,163`), while `fgit-witness` has 0 consumers and the 1,024-ref 3 s target & quadratic ref-state growth remain open | PARTIAL | `.4.9`, `.4.39`, `x0v8`, `.4.63`, `uxo2` |
| 18 | Optional ATP-Git on a real transfer with parity and measured savings | Linked in `fgit-cli` (`4513324f`) but **offline create-only files**, synthetic hardcoded path race (100us/250us), empty regime samples, ephemeral broker, `NEG-048` loses wire bytes (3,075 B vs 779 B) | PARTIAL | `.4.22`, **`.4.88`** |
| 19 | Sparse shared-base workspaces with exact export and quiescence | Linux trusted sparse adapter + reflink/private-copy reuse; FUSE mount (`mwck`) and 1,000-workspace physical cost proof absent | PARTIAL | `zb0q`, `mwck`, `.4.38`, `.4.40` |
| 20 | Position-bound graph decisions with stable ties and complexity witnesses | `GRAPH-001` persisted ancestry index landed (`794553e2`, `implemented` in `graph_views.tsv`); `GRAPH-002..009` still `specified`; `fgit-graph::algorithms` has **0 prod callers** | PARTIAL | `.4.36`, `.4.64`, FG-064 |
| 21 | GC, legal holds, and retention safely free real node storage | `fg gc` wired (`16f3d5f0`/`3e895733`), but [`gc.rs`](../crates/fgit-node/src/storage_maintenance/gc.rs) has **write-only tombstones** (grace never matures), **live-staging race deletion**, nested O(N) `block_on`, and zero maintenance-dir reclamation | PARTIAL | `.4.10`, **`.4.86`**, FG-101 |
| 22 | Scrub, RaptorQ repair, and compaction maintain actual node data | Scrub real; `fg compact --apply` is **staging-only** (never publishes, never switches reads, never reclaims, drops `>8 KiB`, hardcodes nightly); `fg repair` stores `.rq` on **same disk**, derives HMAC key from **public IDs**, skips `>8 KiB` (`NEG-049` 12.456×), caps unsorted `read_dir` at 4,096 | PARTIAL | `.4.10`, **`.4.87`**, **`fg077.1`**, FG-077/077b, FG-036 |
| 23 | Independently pinned verified reads across product boundaries | Native proof/envelope + CLI/HTTP/browser consumers; **7 `verified_reads` lib failures** at `2e931960` (`fgit-node/src/lib.rs:14419`) | PARTIAL | `.4.82`, `.4.41`, `c7tb`, FG-037 |
| 24 | Complete decision-addressed forge snapshots and bisection | `fg at`, `fg bisect`, history/checkpoint mechanisms exist; full nonempty durable-history & checkpoint qualification open | PARTIAL | FG-038/b/c |
| 25 | Bounded statistical adaptation actually used with deterministic fallback | `fgit-authority-fsqlite` adaptive retry wired; ATP-Git passes empty `regime_samples_ppm`; sustained contention A/B proof open | PARTIAL | `.4.37`, **`.4.88`** |
| 26 | Upstream evidence can only tighten local verification | `fgit-exchange` remains a **0-consumer island** outside `fgit-cli` | LIBRARY | `.4.68` |
| 27 | Deterministic workflow outputs reuse exact `BuildInputCapsule`s safely | Artifact store has consumers; `fgit-runner/src/output_store.rs` capsule-keyed reuse has **0 prod callers** in `fgit-node`/`fgit-cli` | LIBRARY / PARTIAL | `.4.69`, `.4.12` |
| 28 | Formal claims accurately cover the production refinement boundary | Pure Lean 4.32.0 passes cleanly (`FalseVariant` rejected) & 36/36 `claims.tsv` digests match; `ASSUMPTIONS.md` still cites stale `0.4.9`; full Rust-history refinement bridge open | PARTIAL | `.4.67`, **`.4.85`**, FG-041 |
| 29 | Doctor, observability, and evidence support real incidents | `fg doctor`/`fsck`/`scrub` real; `fgit-node/src/bin/` still carries 6 legacy standalone binaries (`.4.54` rework); causal diagnosis & full operator matrix open | PARTIAL | FG-051, FG-088, `.4.54`, `.4.59` |
| 30 | Native upgrades, rollback, and mixed-version recovery | Versioned codecs & recovery pieces exist; full two-build interrupted upgrade/rollback campaign unexecuted | UNPROVEN | `.4.62` |
| 31 | Exact native DSR release builds/tests/signs/publishes root-last | `scripts/verify.sh full` & `release` exit 3 dormant; `.github/workflows/*.yml` has prohibited RCH bypass, hosted Actions services & hardcoded `rustup`; `ops/dsr/frankengit.yaml.example` omits Windows; **0 public GitHub Releases** | REFUSED | **`fg035.1`**, FG-035, FG-091, `0zjt`, `.4.81` |
| 32 | Published performance, economics, and RPO/RTO met for named profiles | Bounded historical micro-runs; no sustained team/global workload proof (`1,000 ops/s / 5,000 ws` team, `100k ops/s / 1M ws` global) | UNPROVEN | `.4.63`, `.4.21`, FG-036c |
| 33 | Hosted multi-tenant / multi-region operations preserve one authority | Single-host primitives only; `b5ph` (tenant routing authority) open; no deployed multi-region service | PARTIAL / UNPROVEN | FG-036/036b, FG-065, FG-102, FG-071, `b5ph` |
| 34 | Enterprise identity, compliance, residency, and billing without correctness fork | Protocol/library fragments; live SSO/SCIM/deprovision/legal-hold/residency/billing exits open | PARTIAL | FG-101, FG-104 |
| 35 | Declared package and container protocol waves work | Generic immutable artifacts ≠ package registries; 1.0 inclusion scope unresolved (`fjsz`) | PARTIAL / UNPROVEN | FG-100, `fjsz` |
| 36 | Federation / offline collaboration preserves identity, trust, and authority | Bundle/protocol slices; deployed peer lifecycle/moderation/conflict exit open | PARTIAL | FG-063 |
| 37 | Merge queue and stacked changes satisfy their final scope | Sealed squash queue candidates landed (`b19b8ec8`+); queue-train/stacked breadth & 1.0 scope ruling (`fjsz`) open | PARTIAL | FG-083/a/b, FG-103, `fjsz` |
| 38 | FrankenGit hosts and releases itself without privileged exceptions | Long-lived dogfooding and self-release exit unexecuted | UNPROVEN | `.4.25`, FG-091 |
| 39 | Outside organization migrates, operates, destroys/restores, and exports unaided | No qualifying external adopter artifact | UNPROVEN | `.4.65` |
| 40 | Constitution, security gates, licensing, and honest claims qualify deployed profile | 66/66 `forbid(unsafe_code)` & D14 licence gate pass; **but** `DEP-257`/`258` shadowed, `allow_direct_first_party` unenforced on 9 edges, `DEP-004` phantom, `ADR-0010` vs `AGENTS.md` conflict, 94-day nightly pin, unreconciled D1/D4 docs, `verification_lanes.tsv` missing 3 lanes, 74/75 core registry rows `specified` | PARTIAL | **`.4.83`**, **`fg035.1`**, **`.4.84`**, **`.4.85`**, `.4.15`, `.4.14`, `.4.3`, `.4.66`, FG-071, `fjsz` |

## Nine newly uncovered `NO_BEAD` gaps & created beads (December 3, 2026)

Every bead below is self-contained (keeping implementation + mapped unit/E2E tests with structured NDJSON logging together in the same bead per [AGENTS.md](../AGENTS.md) §16.2), preserves zero cycles (`bv_compat --robot-insights` `Cycles=[]`), and blocks `frankengit-fg091-release-gate-vem2`.

| Bead ID | Pri | Type | Wave / State | Concrete `file:line` defect & acceptance scope | Blocks / Blocked by |
| --- | --- | --- | --- | --- | --- |
| `frankengit-root-doctrine-x2mv.4.82` | P0 | bug | Wave 0 (`READY`, #4 in `bv` triage) | Clear 20/20 zombie `in_progress` capacity deadlock (12+ slots untouched 22–54 days), fix **79-file / 361-hunk** `rustfmt` drift, and fix all **45 failing `fgit-node --lib` tests** observed at `2e931960` across 8 subsystems without weakening assertions. | Blocks `.4.84`, `fg091`; related `.4.26`, `.4.29` |
| `frankengit-root-doctrine-x2mv.4.83` | P0 | bug | Wave 0 (`READY`) | Fix dependency-policy shadowing (`DEP-257` shadowed by `DEP-030`, `DEP-258` by `DEP-102` in `tools/registry-check/src/main.rs:3810–3825` & `enabled_macros.rs:616`), enforce `allow_direct_first_party` in `check_manifests:2667–2706` (reconciling 9 direct manifest edges across 7 crates), and retire phantom `DEP-004` (`pure-rust-crypto`). | Blocks `.4.84`, `fg091` |
| `frankengit-fg035-dsr-release-crz.1` | P1 | bug | Wave 0 (`READY`) | Remove prohibited `RCH_CARGO_WRAPPER_BYPASS: '1'` (`source-snapshot.yml:14`, `review-protection-activation-verify.yml:11`), hosted `actions/upload-artifact` & `actions/cache/*` (`source-snapshot.yml:32–37`, `authenticated-publication.yml:24–40`), and hardcoded `rustup toolchain install` (`index-maintenance.yml`, `source-symbols.yml`, `symbol-index.yml`); enforce in `fgit-registry-check`; align Windows scope in `ops/dsr/frankengit.yaml.example:21–25`. | Blocks `fg035`, `fg091` |
| `frankengit-root-doctrine-x2mv.4.85` | P1 | docs | Wave 0 (`READY`) | Reconcile settled Owner Decisions D1 & D4 and live facts across `ADR-0001..0017`, `COMPREHENSIVE_PLAN` §31.7/§43.2–43.3/§47 (resolve D1/D4 ID collision), `DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md:40`, `ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md:7,241`, `README.md:21 vs 30`, `proofs/fg041/ASSUMPTIONS.md:17`, `registries/verification_lanes.tsv` (add `e2e`/`proof`/`lab-admission`), and `NEG-024`/`NEG-032`; preserve open owner decisions `fjsz` and `b5ph`. | Blocks `fg091`; related `.4.14`, `fjsz` |
| `frankengit-root-doctrine-x2mv.4.86` | P1 | bug | Wave 0 (`READY`, #10 in `bv` triage) | Fix production GC defects in [`gc.rs`](../crates/fgit-node/src/storage_maintenance/gc.rs): persist & parse `tombstones.log` across invocations so `--grace-generations > 0` genuinely matures; protect active staging paths with writer leases/grace ages before `sweep_abandoned_staging`; eliminate nested O(N) `runtime().block_on(...)` inside `async fn`; reclaim obsolete `maintenance/raptorq/*.rq` & `maintenance/compaction/*`. | Blocks `.4.87`, `fg091`; related `.4.10` |
| `frankengit-root-doctrine-x2mv.4.84` | P1 | task | Wave 1 (`blocked` by `.4.82`, `.4.83`) | Amend [`ADR-0010`](ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md) (L28/L67) to eliminate side-branch contradiction with [AGENTS.md](../AGENTS.md) Standing Policy, then execute a clean nightly advancement from the 94-day-old `nightly-2026-08-31` pin with full compatibility/determinism/perf evidence. | Blocked by `.4.82`, `.4.83`; blocks `fg091` |
| `frankengit-root-doctrine-x2mv.4.87` | P1 | feature | Wave 2 (`blocked` by `.4.86`) | Complete root-last compaction publication in [`compaction.rs`](../crates/fgit-node/src/storage_maintenance/compaction.rs): call `StagedCompaction::publish`, advance authority head, wire `OneNode` read-path to compacted microsegments, reclaim loose objects, handle `>8 KiB` objects cleanly without `DocumentedDrop`, and replace hardcoded `b"frankengit-compaction-nightly-2026-08-31"` with dynamic provenance. | Blocked by `.4.86`; blocks `fg091`; related `.4.10` |
| `frankengit-fg077-raptorq-permeation-2zav.1` | P1 | feature | Wave 2 (`blocked` by `.4.10`) | Harden production RaptorQ repair in [`raptorq_repair.rs`](../crates/fgit-node/src/storage_maintenance/raptorq_repair.rs) & [`storage_maintenance/mod.rs`](../crates/fgit-node/src/storage_maintenance/mod.rs): enforce separate failure-domain custody (not same-disk `local-node-raptorq-v1`), replace public-ID-derived `AuthKey` with secret key-hierarchy custody, pack/segment `>8 KiB` and tiny objects to eliminate `NEG-049` 12.456× amplification, and remove unsorted 4,096 `read_dir` cap. | Blocked by `.4.10`; blocks `fg077`, `fg091` |
| `frankengit-root-doctrine-x2mv.4.88` | P2 | feature | Wave 3 (`blocked` by `.4.22`) | Replace offline create-only / synthetic-path-race ATP-Git in [`atp_transfer/mod.rs`](../crates/fgit-node/src/atp_transfer/mod.rs) with real multi-endpoint networked transfer, real RTT/loss telemetry feeding `fgit-statistics` CUSUM/regime detection, persisted `NodeTransferEffectBroker` / replay lookup, and packed/batch manifest amortization beating `IncrementalBundle` wire bytes (reversing `NEG-048`) with rollback. | Blocked by `.4.22`; blocks `fg091` |

## Multi-wave bridge plan (Ambition Rounds ×3 + Refinement Rounds ×5)

| Wave | Goal & strategic leverage | Concrete owners (existing + new) | Hard observable exit criterion |
| --- | --- | --- | --- |
| **Wave 0** | **Unblock verification, capacity, and the constitutional immune system** | **`.4.82`**, **`.4.83`**, **`fg035.1`**, **`.4.85`**, `.4.29`, `.4.26` | Zombie `in_progress` slots reclaimed (`< 16/20`), `cargo fmt --all -- --check` exits 0, all 45 `fgit-node --lib` failures pass at one named SHA, independent batch verifier drains `16 batch_pending` + `26 rework`, `DEP-257`/`258` + `allow_direct_first_party` + workflow hygiene enforced mechanically, D1/D4/ADRs/lanes reconciled. |
| **Wave 1** | **Toolchain cadence, persistent scale architecture & projection backbone** | **`.4.84`**, `.4.9`, `.4.39`, `x0v8`, `pc9g`, FG-093c, `.4.47`, `.4.51` | Nightly advanced cleanly on `main`; replace quadratic per-decision ref-state copies and `16,384`/`65,536` single-writer cliffs with authenticated MMR/HAMT + cross-session preparation/combiner + `fgit-calm` monotone commutation + `fgit-witness` reuse + persisted `Fsqlite` async PCT interleaving; 1,024-ref push `< 3 s` with A/A control; `fg import` batched durability. |
| **Wave 2** | **Real storage durability: GC, root-last compaction, and real-custody RaptorQ** | **`.4.86`**, **`.4.87`**, **`fg077.1`**, `.4.10`, `.4.21`, `.4.42`, `.4.62` | Persisted GC grace maturation + lease-safe staging sweep + maintenance cleanup; root-last compaction publishes, serves reads from microsegments, and shrinks disk; RaptorQ stores symbols in a separate failure domain with secret-derived HMAC keys and beats `NEG-049`; independent clean-site destroy/restore & two-build upgrade/rollback prove measured RPO/RTO. |
| **Wave 3** | **Admitted TLS, off-node object store & networked ATP-Git** | `.4.30`, `.4.13`, `88g7`, `.4.61`, **`.4.88`**, `.4.22`, FG-036 | Admit pure-Rust TLS boundary (or ratified terminator contract) ending loopback-only HTTP; remove `TlsTransportNotAdmitted` in `fgit-object-store` with real `fg` consumer; execute real two-endpoint networked ATP-Git with live RTT/CUSUM telemetry and wire-byte parity + savings reversing `NEG-048`. |
| **Wave 4** | **Authenticated team-day, hostile CI sandbox, and real ECC agent-day** | `.4.6`, `.4.20`, `.4.23`, `.4.12`, `.4.70`, `25cs`, `.4.24`, `.4.34`, `.4.38`, `.4.40`, `.4.55`, `.4.68`, `.4.69`, FG-045, `.4.11` | Real team-day over authenticated SSH & HTTPS (two principals, competing merges, required checks, inbox/events, crash/retry, revocation); real hostile isolation substrate replacing `Err(TrustedHostOnly)` + `BuildInputCapsule` reuse; sponsored agent task wired end-to-end through `fgit-agent::ecc` (`EvidenceCarryingChange`, `VerifierAttestation`, independence classification), revocable mid-run with quiescence and budget conservation; `fgit-exchange` evidence import tightening local policy. |
| **Wave 5** | **Graph intelligence fabric, search/UI/TUI completion & legacy cleanup** | `.4.36`, `.4.64`, FG-064, FG-032, `.4.19`, FG-050, FG-094, `.4.54`, `.4.59` | Wire `fgit-graph::algorithms` into real routing/impact/reviewer consumers advancing `GRAPH-002..009` with generation pins and tie-break witnesses; retire 6 legacy `fgit-node/src/bin/` binaries; complete live operator matrix + declared browser/`ftui` profiles. |
| **Wave 6** | **Release gates, security audit, self-hosting, external adoption & hosted scope** | FG-035, FG-091, `0zjt`, `.4.60`, `.4.63`, `.4.66`, `.4.25`, `.4.65`, `fjsz`, `b5ph`, FG-063/083/100/101/102/104 | Owner settles `fjsz` (1.0 merge-queue/packages) and `b5ph` (tenant routing authority); replace dormant exit-3 in `scripts/verify.sh full` & `release` with real target-native gates; pass independent security audit (`.4.66`); publish signed root-last DSR release; complete long-lived dogfood/self-release (`.4.25`) and unaided external adopter drill (`.4.65`). |

### Three Ambition Rounds applied (December 3, 2026)

1. **Round 1 — End-to-end operational exits over micro-slices:** Refused to treat "40/48 crates linked" or "command exists" as done. Every newly linked feature (`.4.10` GC/compaction/RaptorQ, `.4.22` ATP-Git, `.4.36` `GRAPH-001`, `.4.47` `fgit-lab`) was audited down to concrete runtime behavior, exposing why staging-only compaction, write-only tombstones, same-disk public-key RaptorQ, and offline synthetic ATP-Git cannot satisfy operational durability or transfer exits.
2. **Round 2 — Unifying structural engines instead of piecemeal workarounds:** Rather than raising `16,384` / `65,536` / `8 KiB` constants or multiplying ad-hoc caches, sequenced the bridge around unified engines already present in the workspace: persistent authenticated MMR/HAMT + `fgit-calm` + `fgit-witness` (Wave 1), root-last compacted microsegments + secret-keyed separate-domain RaptorQ (Wave 2), admitted pure-Rust TLS unlocking both `serve-http` and `fgit-object-store` (Wave 3), and real `fgit-agent::ecc` + `fgit-exchange` + `BuildInputCapsule` composition (Wave 4).
3. **Round 3 — Hardening the mechanical immune system & economics together:** Closed the silent checker gaps (`DEP-257`/`258` shadowing, unenforced `allow_direct_first_party`, `.github/workflows/*.yml` RCH/Actions violations) in Wave 0 so future waves cannot silently regress, and coupled every performance/storage optimization (`pc9g`, `x0v8`, `NEG-048`, `NEG-049`, 1,000-workspace physical cost) to A/A equivalence and rollback proofs.

### Five Plan-Space Refinement Rounds performed (December 3, 2026)

| Round | Audit lens | Concrete plan / tracker correction made |
| --- | --- | --- |
| 1 | Exhaustive 40-goal + 15-registry coverage | Cross-checked all 22 §49 DoD classes, 16 v1 items, 10 innovations, 5 beyond-parity promises, all 17 ADRs, and all 15 registries; flagged 74/75 core registry rows still `specified`, `verification_lanes.tsv` missing 3 lanes, and the `ADR-0010` vs `AGENTS.md` contradiction. |
| 2 | Line-level code & wiring truth vs prose/comments | Disproved false-green appearances in `.4.10` (`gc.rs`, `compaction.rs`, `raptorq_repair.rs`), `.4.22` (`atp_transfer/mod.rs`), `agent_publication.rs` ("ECC-checked" without calling `fgit_agent::ecc`), `fgit-runner` (`TrustedHostOnly`), `fgit-object-store` (`TlsTransportNotAdmitted`), and `fgit-lab` (`Fsqlite` sequential vs in-memory async); confirmed real fixes (`projection_file_gate` Weak cleanup, `GRAPH-001` persisted ancestry, 40/48 closure). |
| 3 | Proof-class discipline & honest failure retention | Kept the 45 `fgit-node --lib` failures at `2e931960`, 79-file `rustfmt` drift, local Git 2.54.0 exit-69 receipt absence, and `0` public GitHub Releases front-and-center without downgrading any assertion or conflating Lean/fixture passes with live Rust deployment proof. |
| 4 | Bounds, concurrency, custody & failure domains | Caught live push/import data-loss race in `sweep_abandoned_staging`, nested O(N) `block_on` inside async GC, same-disk public-ID HMAC keying in RaptorQ, `MAX_CONCURRENT_WRITERS = 1`, `16,384`/`65,536` limits, and `64`-repo static catalog caps; wrote explicit refusal/permitted twins and NDJSON logging into every new bead. |
| 5 | Acyclic tracker graph, preservation & hygiene | Caught and fixed a `parent-child` + reverse `blocks` mutual deadlock on `fg035.1` and `fg077.1` discovered by `br blocked` (re-parenting both cleanly to `x2mv.4` while keeping `blocks` edges onto `fg035`, `fg077`, and `fg091`), verified `bv_compat --robot-insights` `Cycles = []`, verified byte-identical preservation of all 747 pre-existing records (comments, statuses, assignees), and kept code + tests united in every bead. |

## Tracker handoff & preservation receipt (December 3, 2026)

- **Tracker mutation method:** All 9 new beads and all dependency edges were created strictly through the `br` CLI (`br create`, `br dep add`, `br dep remove`, `br sync --flush-only`, `--actor RealityCheckAudit`). No existing bead was claimed, closed, reassigned, or had its status/comments/acceptance altered.
- **Preservation proof (`.beads/issues.jsonl`):**
  - Pre-audit baseline (preserving 25 pre-existing uncommitted peer tracker edits on disk): **747 lines** (`722` live + `25` tombstones), SHA-256 `42dc8bf1f0ddff2a4bde5841da18f7d26fc0b4047f78f8dc498c8f51191ac7c7`.
  - Post-audit export (`br sync --status`: `Dirty issues: 0`, `Status: In sync`): **756 lines** (`731` live + `25` tombstones, `+9` new beads), SHA-256 `bf3d79f4a2cf423ed3b2ae33f8977d3e74c973e47f3bd72a4c50fa85d8d1bdeb`.
  - Automated field-by-field diff confirmed **0 missing IDs**, **0 mutated comments/statuses/assignees across all 747 pre-existing records**, and **exactly 3 existing parent records updated** (`frankengit-fg035-dsr-release-crz`, `frankengit-fg077-raptorq-permeation-2zav`, `frankengit-fg091-release-gate-vem2`, adding only `blocks` dependencies + `updated_at`).
- **Live tracker & graph validation (`br stats --no-db --json`, `br ready --unassigned --no-db --json`, `scripts/bv_compat.sh`):**
  - Status counts: `closed: 556`, `open: 96`, `rework: 26`, `in_progress: 20` (**`20/20 at-hard`, `remaining: 0`**), `batch_pending: 16` (`verification_debt: 36/52 soft-limit`), `blocked: 12`, `deferred: 5`, `tombstones: 25`.
  - `br ready --unassigned --no-db --json`: **26** ready candidates (up from 21), including all **5 Wave-0 unblocked new beads** (`.4.82`, `.4.83`, `fg035.1`, `.4.85`, `.4.86`); the 4 sequenced downstream beads (`.4.84`, `.4.87`, `fg077.1`, `.4.88`) are cleanly blocked solely by their intended predecessors.
  - `scripts/bv_compat.sh --robot-insights`: **`Cycles = []` (0 cycles)**, `NodeCount = 731`, `EdgeCount = 859`.
  - `scripts/bv_compat.sh --robot-triage`: `actionable_count = 48`, `readiness_blocked_count = 80`; `.4.82` ranks **#4 overall** (`score = 0.2972`) and `.4.86` ranks **#10** (`score = 0.2225`).
  - `scripts/bv_compat.sh --robot-plan`: `10` parallel tracks, `total_actionable = 48`, `total_blocked = 80`.

---

## Historical assessment — November 26, 2026 (superseded above)

> **Archive note:** The November 26, 2026 and October 30–November 11, 2026 assessments below are retained verbatim for historical evidence provenance. Use the **December 3, 2026 (`HEAD 794553e2`)** assessment above for current status, counts, wiring, and owning beads.

**On November 23, two Linux workers completed sponsored publication and remote inbox reads in both Git hash formats. Across two machines, signed repository backups restored a Git ref, its exact file contents and modes, and an issue that a fresh HTTP listener served with the original history. A supported team deployment, independent whole-installation recovery and a qualified release remain open.**

The native PR metadata gateway at `2373546a` accepts exact Git branch bytes
in all five lifecycle commands. The stock-push campaign at `5b114a69` passed
eight cases across SHA-1 and SHA-256. In each format the synchronizer refreshed
three existing PRs, covering a byte-named source, target and both branches.
Re-polling and restarting published zero duplicate updates. The PR collection
then published a successful check for the exact refreshed byte-named source.
The 50 PR collection, merge collection, queue and artifact cases also passed
on the same executable. [Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh)

The durable remote PR client at `3ddd2a18` also accepts branch bytes and
retains the original wire form and key. Ten saved text requests regenerated
byte-for-byte. The ordinary remote PR campaign first exposed a review reader
that rejected the native label fields. The repair at `345c5101` retains
labels, their exact version and actor at the pinned review snapshot. At
`657245fc`, all 45 campaign assertions passed against `2373546a`, including
five byte-name lifecycle commands in each Git format. Each recovered the
original outcome through the saved key and left the branch tips intact.
[Remote PR client](REMOTE_PULL_REQUESTS.md) · [Native operator campaign](../scripts/e2e/suites/operator/remote_pull.sh)

On the native `1a482067` executable, both Git formats refused a receive-only
operator credential at original-key lookup. A combined grant committed the
three reviewed branch effects, including a non-UTF-8 name. The split-grant
candidate serves the two outcome reads with a separately selected credential.
Its opt-in form pins the writer, tenant, repository, and incarnation for a
check before native admission. The older gateway refused that form in both
formats and left the original key unregistered and the native branch page
identical. The pinned Node suite at `a7ae1784` passed 44 operator tests,
including the credential selected for each of the three HTTP requests.
[Branch transaction operator](REMOTE_BRANCH_TRANSACTIONS.md) · [Native split-grant campaign](../scripts/e2e/suites/operator/remote_branch_transaction.sh)

The source-matched `6e226d8a` native executable passed the split-grant
campaign and the existing branch-transaction smoke. In both hash formats a
mismatched writer reached the gateway and received a request-level 403 before
key registration. A correctly scoped receive-only credential published all
three requested effects, with the outcome reads using a separate outcomes-read
credential. The campaign truncated the native reply after its headers and
recovered the identical seal and decision with a rotated reader after restart,
with zero repeat publication requests. A stale mixed batch recorded
`ExpectedOldRefMismatch` and left the canonical refs intact. All four listeners
drained their 30 accepted connections. Independent node and release
qualification remain open on `.4.81`.
[Split-grant campaign](../scripts/e2e/suites/operator/remote_branch_transaction.sh) · [Native transaction smoke](../scripts/e2e/suites/smokes/branch_transaction.sh)

Two distinct stock pushes while the native watcher was stopped exposed a
delivery gap in both Git formats. On restart only the second commit ran and
published a check, although the authority history contained both changes.
The opt-in trusted-local watch at `b05bdd0a` reuses durable settlement
identities as its restart position. It replays pending branch updates in
authenticated batch order and executes the original tree after proving its
commit remains reachable from the current visible branch.

The stock Git 2.54.0 suite at `a97cb32a` passed all 12 native cases using the
`b05bdd0a` debug executable. In SHA-1 and SHA-256, two pushes made while the
watcher was stopped ran once each from their distinct original trees. A
restart reconstructed missing settlement without rerunning either script.
The older job received `TargetRefMoved` on check publication and the
current-tip job published successfully. In each format a separate case
refused the unreachable historical source before acquiring execution custody.
After the branch advanced and restored reachability, the earlier update,
recreation and new update ran in order. Fifteen focused Rust tests passed
across the branch history, recovery, tag and CLI controls. Comment 6295 on
`.4.12` records the source, binary and suite receipts. Broader event
delivery, canonical publication of historical results and durable exact
build-capsule cache reuse remain open.
[Watch contract](NATIVE_REF_WORKFLOW_WATCH.md) · [Check publication](TRUSTED_WORKFLOW_CHECK_PUBLICATION.md) · [Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh)

At `eb5ffba5`, the operator-owned HTTP workflow controller uses the same
ordered branch selection with `--workflow-ordered-branch-updates`. The
prior native service replayed only the second of two pushes made while
stopped. With the new option, SHA-1 and SHA-256 executed each original
tree in order, recovered a missing settlement at startup and served the
authenticated checks read before draining. The option retains local
execution evidence. The stock Git and ordinary HTTP workflow suites each
passed 14 cases, and 36 focused Rust tests passed at the same source
revision. Comment 6297 on `.4.12` records executable and terminal receipts.
[HTTP controller](NATIVE_HTTP_WORKFLOW_SERVICE.md#replay-missed-branch-updates)

At `c3890e06`, both ordered branch entry points accept the existing explicit
check publisher. In each Git format, two pushes made while the HTTP controller
was stopped executed in order. The older check received `TargetRefMoved`.
Recovering its acknowledgement reused the same decision without another
authority write. The exact current-tip success appeared on the PR and allowed
a protected branch update that the earlier success could not authorize. The
stock Git and ordinary HTTP suites passed 16 and 14 cases respectively.
Seven native configuration refusals, the Cargo syntax lane and the native
`fg_at` regression also passed. RCH disk admission blocked the focused Rust
unit-test groups. Comment 6299 on `.4.12` records the exact receipts.
[Check publication](NATIVE_WATCH_CHECK_PUBLICATION.md#interrupted-publication-and-source-movement)

At `9c9e06cf`, `fg serve-http --workflow-ref-hex` selects exact Git branch
bytes. In each Git hash format, pinned stock Git 2.54.0 made two pushes to
the same branch ending in byte `ff` while the HTTP controller was stopped.
On restart, the controller ran both original trees in authority order,
refused the stale check at publication, and served the current-tip success
on a PR whose source retained the exact branch bytes. A second restart
dispatched and published nothing again. At harness revision `ba1282a7`,
the stock Git suite passed 18 cases and the ordinary HTTP suite passed 14.
Both suites used the same independently verified executable. The original
RCH artifact delivery ran out of local space, and recovery retrieved the
same executable. Bead `.4.12` remains in progress for historical check
publication, ordered PR and queue triggers, and durable capsule reuse.
[HTTP workflow reference selection](NATIVE_HTTP_WORKFLOW_SERVICE.md) · [Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh)

On the `9c9e06cf` executable, a CLI or HTTP restart with latest-only
selection could settle the second of two offline pushes and skip the first
even after ordered mode resumed. Pinned stock Git reproduced the gap through
both entry points in SHA-1 and SHA-256. At `1a482067`, the first ordered
poll durably binds that mode to the existing custody scope. A latest-only
restart refuses new execution. HTTP also refuses before readiness. Resuming
the same scope in ordered mode ran both original trees, preserved the
earlier settlement and repeated no jobs. The stock Git suite passed 20
native cases and the ordinary HTTP suite passed 14 on the same
source-verified executable. Cargo check compiled the command and its
`fg_at` integration target. Bead `.4.12` records the separate native,
compile and artifact transfer outcomes.
[Ordered restart and upgrade](NATIVE_REF_WORKFLOW_WATCH.md#ordered-branch-execution-after-a-restart)

The integrated review at `749ce41d` brings ordered HTTP check publication
and scoped atomic branch transactions together on main `7ccf7d1d`.
In both Git formats, a remote operator submitted two two-ref transactions
with separate write and outcome credentials while the CI publisher was
stopped. Both transactions retained their original decisions. Restart ran
each exact commit tree once, oldest first. The superseded check received
`TargetRefMoved`, and protection admitted landing after the exact new-tip
check appeared. A repeat poll left the authority head and run count intact.
The stock workflow campaign passed 22 cases and the native incremental
fetch suite passed 97 assertions on the same source-matched executable.
[Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh) · [Native incremental fetch](../scripts/e2e/suites/node/incremental_fetch.sh)

The proof bridge at `b4bf422a` follows the same sealed loser through
re-preparation at the winner's head in both writer schedules. The disjoint
writes both commit. The same-ref Rust controls refuse the losing precondition
in either order. All 19 bridge package tests and all 23 ordinary proof
assertions passed. Lean rejected the old truncated traces, a flipped retry
decision and a duplicate winning order. The production authority and fault
traces remain open on `.4.81`, along with the release-blocking invariants.
[Proof lane](../proofs/fg041/README.md)

With the opt-in PR synchronizer and publishing CI already running, a push from
stock Git 2.54.0 refreshed an existing PR to version 2 and exposed the successful
job at the pushed commit. One PR update occurred in each Git hash format, even
with an unrelated non-UTF-8 branch at a page boundary. A second scenario
restarted the synchronizer, refused landing on a stale success or a wrong job,
then landed the exact pushed bytes at merged PR version 3. All six native
cases passed with the operator and harness at `9581ea70` and the Linux
executable from `aba5fc05`. The Node operator suite passed 5,976 tests with
ten skips. All nine optional native tests passed separately. Delivery of every
intermediate push and durable reuse of an exact build capsule remain open on
`.4.12`. [Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh)

A separate local-import comparison exposed a Git compatibility gap on
`aba5fc05`. Pinned Git created, enumerated and packed a branch ending in byte
FF. The native importer refused the loose and packed versions before
publication in both hash formats. All four corresponding ASCII-name imports
succeeded. Bead `.4.60`, comment 6286, records the eight inputs and original
ref bytes. Main now includes the byte-preserving importer from `6dec391e`,
source revalidation from `d9559819` and the new raw-ref recovery tests in
`5ef8e378`. The complete native import and CLI test targets passed 19 tests at
that revision. The same executable accepted all eight original inputs. A
reopened branch listing matched stock Git's complete reference and object IDs
in SHA-1 and SHA-256, including byte FF, in loose and packed layouts. Bead
`.4.60`, comment 6293, retains the exact replay and executable. Its broader
Tier A acceptance remains open. The repository suite and receipt generator
also passed all 18 declared rows and all 624 checks at `5ef8e378` using that
debug executable. Comment 6294 retains the machine receipt.
[Native import reader](../crates/fgit-node/src/loose_import/source_io.rs)

At `a2b7bd4c`, a release-proof check now catches a lost transaction outcome in
a mixed batch. The original exporter showed only the advancing head. The same
reference history now carries both the commit and the refusal, and the kernel
checks that the decision sequence advanced by two and the repository sequence
by one. On the clean revision, `./scripts/verify.sh proof` passed all 23
assertions across eight retained histories, both scheduled writer orders and
the claim checks. Removing the decisions, flipping the refusal or repeating a
transaction each failed the kernel check. Bead `.4.81`, comment 6284, records
the native generator and exact inputs. The 16 specified release-blocking
invariants still need their production evidence. [Release-proof checker](../proofs/fg041/README.md)

A sandboxed stock Git 2.54.0 client pushed a fresh commit to the source branch of an existing PR over the native receive service. The HTTP checks endpoint reported the PR's recorded tip as stale. After an explicit version-checked refresh of the same PR, the protected queue refused the old success and a success for the wrong required job. The exact job at the new tip allowed the fast-forward. A native read returned the pushed bytes and the PR advanced to merged version 3. The campaign ran for SHA-1 and SHA-256 on two Linux workers, using the `8ab3cd0c` executable and harness revisions `5464793b` and `2a1a400d`. [Stock-push campaign](../scripts/e2e/suites/workflow/stock_push_landing.sh)

At harness `d2c2be33` with the `f5960537` release executable, both Git formats ran the workflow at the pushed commit before anyone refreshed the PR. Each of the two settled runner reports named its executed commit, one original and one pushed. The HTTP checks view still selected the original coordinates at PR version 1 and correctly returned an empty page. The explicit refresh updated those coordinates. The protected queue then refused the stale success and wrong job, accepted the matching check, and landed the pushed bytes. Bead `.4.12`, comment 6272, retains both runs. At harness `ab1d7be1`, `fg pr show` and `fg pr checks` read the same authenticated snapshot after the landing. Both formats showed merged PR version 3 and exactly the full check record the HTTP client had observed for the pushed commit. [Stock push and recorded execution](../scripts/e2e/helpers/stock_push_workflow_landing.py)

Eleven further native suites passed on `8ab3cd0c`, covering HTTP workflow scheduling, queue and PR checks, artifact retrieval, restart, and service drain. An interrupted trusted process can leave the workspace in operator custody when the executor cannot establish that descendants relinquished access. At `ec8ffec2`, three runner tests confirmed that the ordinary host backend refuses a request for isolated execution before spawn and that explicit trusted execution runs the same benign command. Durable cache reuse from the exact build capsule and the broader event-delivery requirements remain open on `frankengit-root-doctrine-x2mv.4.12`. [Workflow recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md) · [Runner policy](WORKFLOW_COORDINATOR_EXECUTION.md)

A repeated runner failure led to a separate repair. Releasing an owned sparse-workspace lock now unlocks its open file description even if another descriptor still refers to it. A non-owner cannot release it. At `3670b9c4`, the entire runner package passed 375 tests and ignored four, including the original 200-iteration crash and live-lease test. For merge preparation, pinned stock Git and FrankenGit agreed on the base in a 100,000-commit history. At `444f1454`, the complete forge and diff packages passed 779 tests and ignored one opt-in corpus. Both `q0as` and `rffg` await independent batch verification. [Sparse workspace](../crates/fgit-runner/tests/sparse_workspace.rs) · [Merge preparation](../crates/fgit-forge/src/preparation.rs)

The native webhook dispatcher also recovered an ambiguous delivery without changing its idempotency key or starving a competing eligible route. At `557941a3` all eight focused cases passed. The complete CLI run at `a7e4c7e9` passed 1,752 tests, failed 13 and ignored five. Eleven failures were in MCP and two involved PR labels. The original October stall has no retained route journal to identify its cause. Bead `e0eg` remains in progress. [Fanout integration tests](../crates/fgit-cli/src/webhook_commands/dispatcher/fanout/integration.rs)

At `41e04063`, the complete node package ran 183 test executables. It finished with 3,921 passes, 54 failures and 13 ignores across 14 failing targets. The worker matched all 3,281 compiler inputs. Fifty-two failure names recur from `ab6ac053`. One new failure exposed a native budget that a late verified read could extend. A second occurred when the workflow test stopped immediately after its second local report became visible, while publication could still be scanning other entries. That original test passed twice in isolation on the same executable. At `d8473a44` its regression checks the two committed decisions again through a complete service restart and authenticated-head comparison. Beads `1tl9` and `.4.12` retain the original failures in comments 6274 and 6275. [Workflow service and restart test](../crates/fgit-node/tests/trusted_ref_workflow/service.rs)

At `d8473a44`, the full workflow integration passed 35 of 39 tests. The two-second budget case timed out waiting for a report and passed on five isolated replays of the same executable. At `2c734164`, the same target passed 38 of 39. Restart preserved both checks and the authenticated head without repeating either job. A failed job recovered its exact settlement bytes from the retained execution handoff. Losing both records stopped publication. The remaining failure expected a stopped PR job to release its workspace. On an exact replay, its native report recorded a cancelled step, a retained workspace and `containment_unproved`. The assertion ended that test before its second-child and restart checks. Bead `.4.12`, comment 6281, retains the original reports. [Failed-job recovery](../crates/fgit-node/tests/trusted_ref_workflow/check_reporting.rs) · [Collection stop case](../crates/fgit-node/tests/trusted_ref_workflow/service_pull_requests.rs)

The optimized `40519591` executable also passed the stock-push and PR collection campaigns in both hash formats. The merged PR's CLI and HTTP checks agreed at the same authenticated head. Damaging a retained execution handoff blocked new PR jobs, and restoring its exact bytes recovered the check and let the next PR run once. In the separate twelve-case CLI run and dispatch campaign, all eight interrupted cases retained their workspaces, suppressed later jobs and left no observed fixture descendants alive. All four uninterrupted controls closed their workspaces. Harness `ebe53584` recorded zero skips across the three campaigns. [PR collection](../scripts/e2e/suites/workflow/pull_request_collection.sh) · [CLI signal and recovery](../scripts/e2e/suites/workflow/signal_drain.sh)

At `aba5fc05`, `fg pr show --checks` reads the PR and its workflow observations at one authenticated head. On native SHA-1 and SHA-256 repositories, stock Git 2.54.0 pushed the new commit, the stale PR returned an empty checks page, and the protected merge landed only with the required job at that commit. Both the CLI and Chrome 158 displayed all 21 published jobs across two pages. A missing PR before a visible one disclosed neither PR data nor checks. Updating protection invalidated the old snapshot while the new one remained readable. The stock-push harness at `fba5f708` also retains the 20-plus-one regression. The CLI binary target passed 909 of 912 tests. Two pre-existing label tests expect different diagnostic wording. A socket fixture exceeded the worker’s Unix path limit and passed on the same binary with a shorter temporary path. All 9 `fg_at` integration tests passed. All-event scheduling, interrupted-workspace containment and exact-capsule cache reuse remain open on `.4.12`. [PR checks interface](PULL_REQUEST_WORKFLOW_CHECKS.md) · [Native stock-push campaign](../scripts/e2e/helpers/stock_push_workflow_landing.py)

One recurring node failure identified an internal fetch diagnostic that the server could send to clients. At `587bec27` the Git error encoder restricts those messages to 17 reviewed reasons. All 11 scoped tests passed, including a private-label refusal, permitted sparse requests in both hash formats and the original operator resource flags. The subsequent `40519591` candidate also checks the actual native deadline, poll budget, cost budget and cancellation before crediting a verified read. The old code at `de2521dd` moved an already expired two-second deadline forward by 18.000026810 seconds. At `40519591` that regression and all 23 companion controls passed. The full node run above predates both repairs. [Public Git diagnostics](../crates/fgit-node/src/upload_refusal.rs)

The whole node package at `ab6ac053` finished with 3,900 passed, 56 failed and 13 ignored. Fifty-four of the failing names also failed at `ab877391`. The two additional failures were raw Git deadlines. Across 23 source, index and worker executables, 230 of 231 tests passed, including all 37 joined Initial, context and sponsored source cases. The failing symbol refresh fixture still expected the former 20,000-declaration ceiling. Persistent indexes admit 131,072 declarations, with 20,000 retained for interactive work. At `e6168cdb` the entire native symbol-index target passed 26/26. Full rebuild and refresh produced the same generation for the original permitted omission. Both refused the over-limit corpus before staging and retained the old generation. FG-032a is awaiting independent batch verification. The full CLI at `d78cb7c3` finished with 1,759 passed, 17 failed and five ignored. The sponsored source MCP case passed. Ten other MCP failures and two PR-label failures recurred, and five HTTP option assertions failed. At `e65f362f`, the entire HTTP catalog target passed 32/32 and the three affected executable tests passed 3/3, covering all five earlier HTTP failures. [Persistent symbol limits](../crates/fgit-forge/src/source_symbols/engine.rs) · [Native full-build and refresh regression](../crates/fgit-node/tests/source_symbol_index/refresh.rs)

The same `40519591` release build served the complete original 5,349,966,674-byte history over raw Git, smart HTTP and SSH. All three stock Git 2.54.0 mirrors matched the original 33,636,244-byte pack, selected ref and 45,661 reachable objects. Each passed strict `fsck`. All 12 quiet and ordinary clients received the expected size or deadline message, and all nine servers drained. Wall times were 147.898 seconds for raw Git, 146.552 for HTTP and 154.775 for SSH. Other compilers were present in all 51 host samples. The six source-mirror files and 45,671 original native-store files retained their exact pre-run digests. First-clone verification still reads selected canonical object bodies. Bead `1tl9` remains in progress for work proportional to transmitted pack size. Comments 6279 and 6280 preserve the qualified before-and-after and native results. [Upload verification and reuse](../crates/fgit-node/src/quarantine_validator/received_pack_restore.rs)

Pinned Git 2.54.0 also exercised 48 sparse-clone cases against six fresh `f5960537` stores across both hash formats and all three transports. The client requested protocols 0 and 2. In all 36 permitted cases, the IDs omitted from the clone matched Git’s own list, lazy checkout restored the original file bytes and tree, and the worktree was clean. A tracked `main:.sparse`, its exact blob ID and a combined filter all worked. All 12 revision-expression requests received the expected refusal. Two generic transport tests at `41e04063` still expect these permitted forms to fail. Bead `.4.33` retains that discrepancy in comment 6276. The separate complete `git_daemon_v2` target passed all seven tests at `8f6889e5`, including both empty-repository formats. [Native partial-clone selection](PARTIAL_CLONE_SERVING.md) · [Protocol-v2 integration](../crates/fgit-node/tests/git_daemon_v2.rs)

At `6fc393cc`, the kernel accepted two fresh reference executions in which different transactions won the same head. The concurrency lab scheduled both writers. The Rust reference model produced the outcomes. Lean checked each head generation, the common pair of sealed writers and the opposite winners. A changed generation failed the existing refinement theorem. Changing only the winning transaction preserved the generations and passed the older checker, then failed the new winner theorem. The proof E2E lane completed 18 assertions with zero skips. The complete proof-bridge Rust package at `23485b5f` also passed 14 tests across four targets. Its Rust sources and dependencies matched the kernel-check revision. At `eb5fdbf1`, changing the first recorded generation from 1 to 0 still passed the kernel check because natural-number subtraction saturated at zero. At `20375573` the kernel rejected that changed history and below-genesis coordinates in both proposed and interrupted publications. It accepted the three adjacent valid inputs, all eight original histories and both competing-writer schedules. The complete proof campaign passed 20 assertions with zero skips. The release registries and native durability checks remain open under `.4.81`. [Kernel race check](../proofs/fg041/DporRace.lean) · [Bridge from the concurrency lab](../crates/fgit-proof-bridge/src/bin/fgit-proof-bridge-gen/race.rs)

At `e5b9192d`, `bash proofs/fg041/check.sh --dpor` ran the proof bridge and pinned Lean kernel for both schedules. Previously that invocation ignored the argument and reported success even with a missing bridge. The new checker refused the same input. Its full proof E2E passed all 20 assertions, including the registry demotion drills. The kernel also proved that two individually valid histories reporting the same winner fail the coverage check. The four existing model claims retained their scope. [Proof checker and assumptions](../proofs/fg041/README.md)

The ordinary vector generator previously accepted a recorded decision sequence of 2 where the reference model produced 1. The changed recording rendered exactly the same 8,514 bytes of Lean vectors as the original, and the pinned kernel accepted them. At `85f18c72`, both `check` and `generate` replay the original Rust inputs first. Both refused the altered `simple_commit` recording at step 4 and preserved the existing vector file. The eight original histories still produced byte-identical vectors. The independent Rust package passed all 15 tests, and the pinned Lean lane passed all 20 assertions. The wider release invariants remain open on `.4.81`. [Corpus replay](../crates/fgit-proof-bridge/src/lib.rs) · [Regression test](../crates/fgit-proof-bridge/tests/bridge_gate.rs)

At `8c71b850`, the pinned Rust compiler accepted four same-domain comparisons and function calls and rejected all four cross-domain cases with the precise type error E0308. All 137 tests in `fgit-types` passed, including its eight native format tests and 11 doctests. At `29955259`, the registry binds the eight compiler judgements to CLM-007. Changing one recorded result demoted only that claim. INV-004 remains specified for the wider production boundary. Separately, stock Git 2.54.0 cloned each of two empty native repositories at `f5960537` with its advertised SHA-1 or SHA-256 format and unborn `refs/heads/main`. The scoped type result and the stock wire observations are recorded on `.4.81`, comment 6273. [Compiler inputs and results](../crates/fgit-types/tests/fixtures/git_oid_domain_matrix.json) · [Native Git type interface](../crates/fgit-types/src/native.rs)

The ordinary search CLI and HTTP server exercised lexical, path and Rust declaration results for SHA-1 and SHA-256. At harness `7de074de` the `441103e9` executable passed all 30 assertions. On the original CLI, conflicting object-format flags could silently select whichever value came last. At `40702b0a`, both Initial and context reject duplicates before opening the index. The native suite passed all 38 assertions in both hash formats combined. The baseline graph package at `23485b5f` passed 149 tests across six targets. Each reported span matched the original bytes, including path coordinates, and hydrated context anchors retained their original row labels. The three-channel query returned a resource refusal at 32 work units and completed with a 4,096-unit budget. On a new node, the two HTTP index controllers built from the same Git tip. After a clean stop, a conditional branch update and a restart from both checkpoints, a repository reader saw the new declaration and a pulls-only reader received 403. The emitted phase is Initial. Semantic and graph refinement remain open. [Native search campaign](../scripts/e2e/suites/search/initial_retrieval_cli.sh)

A client can also request progressive ranked context through `fg search --progressive` or authenticated `POST /api/v1/source/search-progressive`. At `33b06423` the native CLI/HTTP suite passed 50/50 across SHA-1 and SHA-256. The client received the original labeled hits first. A successful refinement supplied ranked excerpts from that same snapshot. When the requested source bytes exceeded the allowance, the client received the unchanged Initial answer and a typed failure. Insufficient Initial work returned HTTP 413 before any search result. A pulls-only token received 403. The deterministic ranker covers the returned lexical, path and symbol rows. Semantic and history expansion remain open. [Progressive source context](SOURCE_CONTEXT.md#progressive-ranked-context)

At `677d9dbd`, the index builder used one canonical encoding per stored segment. The full graph package passed 151 tests across six targets. In both Git hash formats, native builds retained all 28 immutable keys and their exact bytes, both generation and snapshot IDs, and all 64 ranked hits. Across 12 counterbalanced A/A/B blocks on the four-segment SHA-1 development fixture, paired median wall time fell 9.33%. Median peak RSS rose about 7.2 MiB. The measurements apply to this 64-file fixture. [Persisted segment encoder](../crates/fgit-graph/src/lexical/stored.rs)

The October history at `1dc3bcba` has one selected ref and 45,661 reachable objects, totalling 5,349,966,674 payload bytes. Against pinned Git 2.54.0, raw Git and smart HTTP mirrors on `441103e9` reproduced every object ID and passed strict fsck. They took 1,212.772 and 1,121.007 seconds respectively, compared with 14.765 and 15.068 seconds for two stock raw Git runs. The test supplied the node through a symbolic link. Its secure cache rejected that path, so those two native timings measure fallback. Direct-path SSH on the same executable timed out after 1,223.742 seconds and the server exceeded its 40-second drain. Across the three transports, all 12 default-envelope and short-deadline cases gave both quiet and normal clients the applicable operator flag. [Native upload reader](../crates/fgit-node/src/quarantine_validator/received_pack_restore.rs)

One reason the real cached pack fell back was its cumulative reconstruction work. Original Rust code refused at entry 35,254 of 45,661. With `a13cb73e`, the resolver expires an OFS base after its last direct child in an ordered restore. The exact input charged 5,737,503,425 reconstruction bytes within the original 8 GiB cumulative and 64 MiB resident limits. Against sandboxed stock Git, all 45,661 native typed headers and all 5,349,966,674 payload bytes matched. The pack package passed 340 tests and ignored nine. This qualifies the resolver on that history. Native transport timing, wire-pack identity and service drain each require a separate result. [OFS restore policy](../crates/fgit-pack/src/delta/ofs_restoration.rs)

With the physical storage path at `a13cb73e`, stock raw Git and smart HTTP mirrors both received the exact retained 33,636,244-byte pack. Its SHA-256 was `e862b41649a011b7d1c4d29fca56b99aac45c449fd28adece53bc9abb2473831`. Each mirror matched the ref and all 45,661 reachable object IDs, passed strict fsck and drained cleanly. Raw Git took 1,311.617 seconds wall and 1,345.64 seconds of server CPU. HTTP took 1,323.760 seconds wall and 1,384.35 seconds of server CPU. These development measurements overlapped other compilation on the host. SSH at the same source timed out after 1,234.663 seconds and the daemon drained. All twelve quiet and normal refusal controls identified the relevant server flag. On a smaller 36-object fixture, the same client failed with one-second keepalives on the parent and succeeded at `52d11579` after receiving seven authenticated keepalive replies. The SSH package passed 93 tests across six targets at that revision. [SSH protocol progress](../crates/fgit-node/src/ssh/work_control.rs)

At `52d11579`, one optimized Linux executable delivered the original pack over each transport. All three stock Git mirrors matched the ref and 45,661 objects, passed strict fsck and drained. SSH used a five-second keepalive interval with two missed replies allowed. The native servers had an 8,192 MiB expanded-object envelope, a 1,800-second session, 128 MiB of received-pack custody and a disabled generated-pack cache. All twelve quiet and ordinary deadline and envelope refusals gave the applicable operator flag.

| Server and transport (stock Git 2.54.0 client) | Clone wall seconds | Server CPU seconds | Server peak RSS KiB |
| --- | ---: | ---: | ---: |
| Stock raw Git, run 1 | 14.765 | 0.43 | 62,552 |
| Stock raw Git, run 2 | 15.068 | 0.70 | 62,652 |
| Native raw Git at `52d11579` | 424.296 | 325.26 | 677,840 |
| Native SSH at `52d11579` | 507.575 | 371.12 | 694,392 |
| Native smart HTTP at `52d11579` | 413.118 | 346.36 | 601,284 |
| Native raw Git at `42e867e5` | 307.788 | 283.65 | 666,028 |
| Native SSH at `42e867e5` | 399.964 | 348.15 | 684,304 |
| Native smart HTTP at `42e867e5` | 343.132 | 303.91 | 676,496 |
| Native raw Git at `f5960537` | 80.326 | 73.20 | 511,496 |
| Native smart HTTP at `f5960537` | 115.565 | 95.17 | 515,984 |
| Native SSH at `f5960537` | 79.268 | 72.92 | 528,552 |

On the same corpus the later `42e867e5` executable returned the identical original pack and matched the ref and all reachable objects over all three transports. All three strict fsck and drain checks succeeded. The native runs exercised cold service processes on a shared host. Compilation and CPU availability varied, and HTTP peak RSS increased on the later run. For byte equivalence the stock client captured the transmitted pack, whose header, trailer and SHA-256 matched the retained original. Returning those bytes still required verifying expanded objects against canonical storage. [Cold reuse and integrity checks](VERIFIED_RECEIVED_PACK_REUSE.md#disposable-custody-across-service-restarts)

The 5 GiB clone also exposed a separate deadline defect during package verification. At `ab6ac053` a real raw Git session returned a pack after its configured five-second Database budget expired while its 15-second transport was still live. Two isolated reruns reproduced it. The `42e867e5` clone used the same upload implementation. Its byte and timing measurements stand, and its independent Database limit remains unqualified. The contract starts the Database clock at the greeting and lets verified object reads earn a bounded extension. A separate 25 ms fixture saw a TCP reset while reading the response during the package run. The worker did not record the bytes received before the reset. All 15 isolated reruns of that fixture completed normally. A 65 ms delay before the greeting reproduced the reset before negotiation. The original package trace cannot identify its cause. At `bd1b30de` the five-second Database limit refused the idle session and all 11 raw Git deadline tests passed. At `76f05501`, 10 focused node tests checked greeting time, remaining quotas, both hash domains and verified-read credit. [Served-pack Database budget](GIT_COMPATIBILITY_MATRIX.md)

At `665f9e36` the optimized binary with the corrected Database clock failed all three original 5 GiB mirror attempts. Raw Git and SSH exhausted the Database deadline while verifying the visible graph, at 36.373 and 35.869 seconds. Smart HTTP completed discovery and reached selected pack materialization, then refused after 211.813 seconds (207.23 seconds of server CPU). All 12 short-clock and default-envelope checks delivered the expected diagnostic, and all nine servers drained. The source passed strict fsck and contained the original ref and 45,661 object IDs. No candidate mirror passed fsck on this revision. In the cold restore path, all pack members were reconstructed before the first independent canonical body verification, so the service could expend most of its budget before a verified read earned more time. [Cold restoration](../crates/fgit-node/src/quarantine_validator/received_pack_restore.rs) · [Visible graph verification](../crates/fgit-node/src/upload_visibility.rs)

At `a184cab0`, stock Git listed the exact original refs on two page-evicted runs in 16.928 and 16.711 seconds. Both read 271,278,080 bytes from storage. All three mirrors reached selected-pack materialization. Raw Git, smart HTTP and SSH then refused the Database deadline after 147.064, 144.264 and 156.349 seconds respectively. All twelve negative controls and nine service drains produced the expected outcomes. On the preceding `c546e3df` smart HTTP replay, the process used 144.09 CPU seconds during a 130.05-second interval after reading the custody slot, with zero further read or write system calls. None of these four full mirrors delivered the original pack.

On the exact 33,636,244-byte wire pack, the standalone optimized framed reader at `251843ab` took 3.684, 3.676 and 3.664 seconds. Its byte-at-a-time parent took 5.867, 5.808 and 5.841. All six runs produced identical entry offsets, types, delta metadata, inflated programs, reconstructed object IDs and resolver work. An instrumented parse counted 232,742,616 external deadline calls. The `e306afd5` reader still charges every codec work unit and checks cancellation inside each bounded input and output chunk. It made 3,999,486 external calls and produced identical trailer, program and object digests. With a wall-clock and atomic cancellation probe, parse time was 4.050 seconds compared with 10.998 seconds on the framed parent. With the native Database and Asupersync context attached on the same CPU, the byte-at-a-time, framed and bounded-polling readers took 93.735, 41.375 and 4.477 seconds respectively. All nine runs across the three callback configurations reproduced the same 45,661 object identities and 21,699,543,260 units of resolver work. The full pack package at `e306afd5` passed 342 tests with nine explicit ignores across 38 harnesses. At `f5960537`, stock Git then completed the original mirror on all three transports with the independent Database clock active. The source ref, all 45,661 object identities, the original 33,636,244-byte wire pack and strict fsck matched for each. All twelve quiet and ordinary refusal controls returned the applicable operator flag, and all nine servers drained. The runs used the same 8,192 MiB object envelope, 1,800-second session, 128 MiB received-pack cache and disabled generated-pack cache as the earlier trials. Smart HTTP also used a 900-second processing allowance. The Linux executable had SHA-256 `dbb210bc5a064f95ac1ee10923ee26ac1659694b1eed6f7112b0cbe3e55260a8`. Both build-time comparisons matched all 5,578 tracked paths. [Framed pack reader](../crates/fgit-pack/src/reader.rs)

The 1,024-ref native comparison at `52d11579` published all refs on the initial operation and preserved them on repeat. Its two non-atomic pushes took 12.815 and 12.831 seconds, compared with 0.104 and 0.101 seconds for atomic push. A separate repository with exactly 1,000 tags and zero head refs mirrored in 10.703 seconds. The controlled A/B retained October's combiner on both sides and varied only the November receive optimizations. Non-atomic timings moved from 15.585 to 11.738 seconds and from 15.544 to 12.723 seconds. A later native trace attributed 6.865 seconds of a 12.454-second non-atomic push to staging evidence. Warming the outcome cache alone at `db5876cf` gave mixed results. At `72a616d2`, consecutive independent decisions share a bounded transaction for immutable evidence. In a same-host comparison against `db5876cf`, the median 1,024-ref push fell from 13.632 to 8.468 seconds. One thousand tags took 7.821 seconds versus 12.456 seconds. The 1,024-ref history contained sixteen 64-decision publications and 1,024 distinct transaction and decision-record identities. All ref maps and retries matched. A separate 24-trial atomic comparison had medians of 0.120 and 0.114 seconds, with one unexplained 1.421-second candidate tail. The three-second non-atomic criterion remains open on `frankengit-x0v8`. [Many-ref comparison](../scripts/e2e/helpers/many_ref_admission.py)

The `f5960537` large-clone binary also passed the complete 18-row raw Git differential. All 624 checks ran, and the suite and official receipt generator both exited zero. Receipt SHA-256 was `f6bfd526758883e9c50fc383e9467e11d7ebce110788dbd23cd2b13163f1a7b5`. Two stock raw Git control runs after the native campaign took 15.648 and 14.849 seconds on the same host, with server CPU of 0.55 and 0.50 seconds. Both matched every object identity and passed strict fsck. Other compilation was active during both stock trials.

At `72a616d2`, the complete admission package passed 783 tests and failed two. Both failing names occurred at `2decd7a0`. One of those failures subsequently passed at `bae34056`. On that integrated revision all 11 frontier commit-metadata tests passed after upstream required both selected tips before fast-forward validation and verified historical commit bytes before using their parents. The tests covered SHA-1 and SHA-256, cancellation, cache reuse and the original valid history. All 3,299 Rust and manifest inputs matched before and after. The other earlier failure, first-version notification withdrawal, remains with FG-045. Bead `.4.36` retains the native result in comment 6278. All 22 receive microbatch integration tests and 81 delivery-fault tests passed. The integrated node library compiled at `b40280cf`, with all 3,290 Rust/build inputs matched on the worker before and after compilation.

The authority-store package at `db5876cf` passed 293 tests and ignored two. This includes the two previously failing cache-hit checks, rollback after a lost compare-and-swap, and ordinary storage above the cache limits. At `2b80bc18`, 17 of 18 selected node tests passed. The remaining test compared the heads of two independently initialized stores whose configuration roots differ. At `24f4d50e`, it checked each store's complete authenticated head before and after staging. All 18 tests passed, including the interrupted-write and retry cases. The worker matched all 5,565 tracked files. Bead `x0v8`, comment 6269, records both runs. [Per-store staging test](../crates/fgit-node/src/tests/prepared_closure.rs)

Ten more stock Git pushes at `72a616d2` measured the cost of keeping a complete ref-state body for each independent change. Each run started with a fresh node. In ascending and descending size order, 512 refs took 2.19 and 2.06 seconds, 1,024 took 7.59 and 6.49 seconds, and 2,048 took 22.40 and 20.93 seconds. Both orders produced the same ref maps and byte counts. The stored ref-state bodies occupied 6,531,184 bytes at 512 refs, 26,024,298 at 1,024 and 103,893,872 at 2,048. The 2,048-ref nodes held 109,132,953 bytes of immutable payloads in total. All ten persisted head chains contained the expected independent transaction and RCR identities. In a separate syscall trace, `db5876cf` and `72a616d2` performed 1,481 and 312 file syncs respectively for the 1,024-ref fixture. The four untraced pushes recorded zero physical read bytes. Historical reads decode each selected snapshot and validate its root. A future storage improvement must keep those historical states recoverable. Bead `x0v8`, comment 6267, records the two traces and all ten scale trials. [Native push fixture](../scripts/e2e/helpers/many_ref_admission.py) · [Canonical ref-state frame](../crates/fgit-admission/src/lib.rs)

The original bounded cold-restore test at `d2390148` reported zero verified bytes. At `c546e3df`, the same test passed in SHA-1 and SHA-256, alongside all eight restore tests and seven upload-work-budget tests. Across the identical 180-case selection, the archived baseline had 167 passes and 13 failures. The candidate had 168 passes and 12 failures. The other twelve failures reproduced at the same assertions on both binaries. Both source comparisons matched all 5,574 tracked files. [Verified pack restoration](../crates/fgit-node/src/quarantine_validator/received_pack_restore.rs) · [Read-accounting regression](../crates/fgit-node/src/quarantine_validator/tests/received_pack_restore/recency.rs)

The `a184cab0` Tier A receipt recorded 10 of 18 passing rows and 571 of 582 passing checks. The wide SHA-256 clone and v0 fetch reached the Database deadline, v1 fetch saw a connection reset, and two SHA-256 server processes exceeded the 60-second drain limit. All nine SHA-1 rows and SHA-256 import passed. A replay of the preserved wide and push histories on a lightly loaded worker passed all 80 targeted assertions with the same optimized binary, Git oracle and limits. The wide clone took 2.78 seconds and the two daemons drained in 0.117 and 0.120 seconds. The same worker then ran the unchanged complete suite and official receipt generator. All 18 rows and 624 checks passed in 1,483 seconds, and the longest of 18 observed drain intervals was 0.133 seconds. A final wide and push replay on the original machine also passed 80/80 in 53.06 seconds. The cause of the earlier whole-suite failures remains unresolved. The passing receipt SHA-256 is `a16678cb9e32eae3b53a26e4dcc69e2c3419d4f5ad71bfa7aeb4f7351ad3bd45`. A separate native source-context suite on that ELF passed all 62 assertions, including metadata-only updates in both object formats. [Tier A differential](../scripts/e2e/suites/tier-a/git_daemon_differential.sh) · [Source-context suite](../scripts/e2e/suites/search/initial_retrieval_cli.sh)

Main subsequently added optional ranked source-context selection to native reads, CLI, HTTP and MCP at `c9b76b0e`. Trusted workspaces can preserve Git submodule identities as checked empty directories at `bef3c69a`. Event pages can reuse a bounded index of a verified head at `67430c78`. These changes landed after the binaries used for the preceding campaigns. The event change still needs an executed regression at its own revision. [Ranked context](NATIVE_AGENT_CONTEXT_READ.md) · [Trusted workspaces](TRUSTED_WORKSPACE_COMMAND.md) · [Event reads](FORGE_EVENT_CURSOR_READS.md)

The 18-row Tier A differential at `665f9e36` passed 624 of 652 checks against pinned Git 2.54.0. Sixteen rows passed, including raw import, clone, fetch and push in SHA-1 and SHA-256. The v2 advertisement row in each hash format failed on seven histories. FrankenGit advertised `ref-in-want` and `object-info` beyond the pinned stock default. The same 28 checks had failed at `9d77d748`. [Tier A differential](../scripts/e2e/suites/tier-a/git_daemon_differential.sh)

The quarantine validator also hashed the same resolved object twice, then allocated and discarded a blob copy. At `42e867e5` it derives one native identity and parses non-blob structure. Independent expected-ID comparisons and canonical integrity reads remain in place. On 512 original objects sampled by kind and length (91,550,238 bytes), median time for this operation went from 0.275154 to 0.127150 seconds. On all 45,661 original objects, two baseline runs of the same operation took 30.599 and 30.709 seconds. The candidate took 13.655 seconds and derived every stock Git identity. These measurements begin with materialized object bytes. At the test-only descendant `11c65456`, the complete object package passed 89 tests and ignored four. [Native object identification](../crates/fgit-git-object/src/lib.rs)

The pre-repair binary at `76145366` lost known staging data when an unfamiliar file blocked a restore retry. At `9d77d74890281eb0b76c9b66d4301bbfe772ddac`, the same requests preserved the file and the hard link to the published database. Removing the unfamiliar file let the original restore complete. At `0747a02f`, the backend all-target run passed 291 tests and ignored two, including a real WAL/FEC checkpoint, the exact ten Linux files after final close, and refusal of a planted eleventh file. The same-revision product on a second worker passed all 40 restore assertions. The adapter Bead is awaiting independent batch verification. The original suite passed 34/34. The extended suite at `1351be767ca4f41ddd0f7f593daf68ad9e1429af` passed 40/40, including a read of the original issue number, author, title and body in each hash format. The older binary failed six of the extended assertions. The repaired Linux executable had SHA-256 `7c71d75ceda1e501b81c7faf5aae699911a326d643ad624d1fd7d5f83d9c57a0`. [Native restore campaign](../scripts/e2e/suites/recovery/authority_companions.sh).

Each source worker archive from sponsored publication contained 138 immutable bodies, one head and 13 issuance rows. The recovery worker restored both into instance 99 and produced the same export bytes as a separate restore on the source worker. Both installations authenticated the same repository incarnation and generation 13 in each Git format. Two freshly initialized archives also round-tripped byte for byte. These all-heads logical archives omit Git object payloads. The signed repository archive below covers selected Git objects and a restored issue service. Independent whole-installation recovery remains a deployment criterion. The recovery executable also repeated the 30 sponsored publication cases and 62 issue/inbox assertions on the second machine. The same operator ran both machines. [Authority export contract](OFFSITE_NATIVE_RECOVERY.md).

At `9d77d748` the local, HTTPS and resumable backup-job suites passed 19, five and four assertions. A second Linux machine restored both signed archives using the shipped `52052ce0` operator and executable, a separately supplied witness, public key, approval and generation floor. Each restore authenticated generation four, one ref and six selected Git objects. Fresh reads matched the independently computed commit, tree, blob IDs, executable mode and binary contents. The issue and both events matched their source. On each restored node a new HTTP listener served the original issue history to an authorized reader, returned 403 to a reader with only pull-request scope, and drained. The SHA-256 restore refused a 65,536-byte acquisition budget before creating a destination or recording approval. It completed with 87,424 bytes available. The same operator ran both machines. Capsule recovery, PR history, recovery time after destructive site loss and independent operation remain open in `frankengit-root-doctrine-x2mv.4.21`. [Signed recovery](SIGNED_REPOSITORY_BACKUPS.md) · [Operator campaign](../scripts/e2e/operator_backup_smoke.py).

An in-place upgrade exercise used the same two development binaries. The older, newer and older binaries each wrote an issue in succession. At each step the opposite version read all accumulated issues, authenticated the same head, and exported byte-identical authority data. This covered six version transitions across the two Git formats. The release-candidate upgrade command, unknown-major refusal, and protection and workflow records remain open under `frankengit-root-doctrine-x2mv.4.62`.

At `9d77d748`, the raw Git differential suite passed 16 of 18 rows with the debug binary against sandboxed Git 2.54.0. Of 652 checks, 28 failed. All failures concerned the default v2 advertisements for `ref-in-want` and `object-info`, across seven corpora in each hash format. Four separate upstream packet captures confirmed that Git advertises both when `uploadpack.allowRefInWant` and `transfer.advertiseObjectInfo` are enabled, and omits both by default. Clone, fetch, push and import rows passed. The default advertisement rows and the release-profile Tier A gate remain open under `frankengit-root-doctrine-x2mv.4.60`. [Tier A rows](../registries/compatibility_tiers.tsv) · [Authorized upload-pack capabilities](UPLOAD_PACK_VISIBILITY_AND_TAGS.md).

At `76145366e3b145f5419457cb30fe1295bb079b1a`, the sponsored-source campaign drove HTTP and MCP through 15 recorded cases per hash format, including allowed writes, scope refusals and recovery after credential rotation. The issue and inbox campaign completed 62 assertions across three JavaScript clients using the same native service, including denied reads and restart. The tested Linux `fg` had SHA-256 `e856b591d65b8c44e2abacf698865fffdba73ee46bad7e237aa2c2e3dcac5425`. The worker matched every Rust source, Cargo manifest, lockfile and toolchain input. Both terminal receipts and the case-level measurements are recorded under Beads `frankengit-root-doctrine-x2mv.4.34.1` and `frankengit-fg045-issues-notifications-n70.2`. [Sponsored-source campaign](../scripts/e2e/suites/agent/source_publication.sh) · [Issue and inbox campaign](../scripts/e2e/suites/operator/remote_issue.sh).

Previously, the CLI and node all-target compiler checks exited 0 at `5019dfd9e5e54ec290a81ee8695d0e488e4316d8` after repairs to sponsored writes, cumulative object-closure checks, multi-repository HTTP catalog access and the lifetime of inbox locks. The broader native test build at `76145366` stopped before Rust test execution because the pull-request label test lacked its forge event import. `52052ce0` restores that import and retains the original assertion.

The CLI and authority-storage all-target tests at `9d77d748` finished with exit 101. Across 88 Rust test executables, 2,035 tests passed, 15 failed and seven were ignored. The 15 failures occurred in five CLI targets. One default-branch Cargo test omitted the campaign's required executable flag. Running the actual campaign exposed a production failure at command six, where the default-branch admission path read a supported schema-2 repository configuration using the schema-1 decoder. `4e156f2b` connects both layout readers to the authenticated configuration decoder, preserves strict future-version refusal, and supplies the missing flag. The authority all-target compiler check exited 0 on that revision. The two authority test executables passed all 22 tests. The repaired binary passed the original two-case default-branch campaign. With the four-case driver at `17dc25b6`, the same binary completed 46 commands in each combination of SHA-1 or SHA-256 and legacy or ref-merkle-v2, including commit, refusal, policy rotation, retry after output failure and cold recovery. Its SHA-256 was `d1c5fe51f307b6457ea0311b3542ef5905087c17cfd1ea87dcf4ce6c24903a44`. Independent batch verification remains open. [Layout readers](../crates/fgit-authority/src/outcome.rs) · [Default-branch campaign](../scripts/e2e/default_branch_smoke.py).

The main verification campaign ran at `6194cf96096b612dc63fb4d9f48c2a06b57dea6c`, tree `049d69a794b9c3fa158ea9e58f250015b788e26c`. The release owner and independent batch verifier can use it to sequence team use, agent use, recovery and release. The observed problems are a native build break, stale capability descriptions and a retained per-recipient resource in continuous operation. Supersede this section in place when independent receipts at a later revision settle those questions. The October–November 11 record below retains the provenance of earlier results.

During the audit, main advanced five commits to `72db4b11a54bbd3335f290a6ace75cf3ef2d6632`, tree `33342b9c1f98e5a0c8ee79bc4a22c328aef0c338`. Those five commits change 108 files and add independently granted PR check evidence, open PR retargeting and opaque gitlink edits through TreeFS, CLI, HTTP and MCP. Both failing imports, the type's defining module, the lockfile and the toolchain are identical at both revisions. On the newer revision, the changed browser retarget and operator remote-pull test files passed 120/120 with pinned Node. The JS profiles were subsequently rerun from a clean checkout of the newer revision. The retained-binary exercises used the earlier client and harness. [Browser retarget tests](../tests/browser/pulls-retarget.test.mjs), [operator tests](../tests/operator/remote_pull.test.mjs).

At `0747a02f`, the 33 MiB file-backed bundle campaign completed in both Git object formats. It checked that an expected-old mismatch publishes a refusal, advances the authority head, preserves every ref, invalidates the old snapshot pin and replays the same receipt. The default-branch Cargo target passed all three tests. The CLI/authority all-target run finished with 2,109 passed, 13 failed and six ignored across 93 executables. The remaining failures were in the CLI library, the `fg` binary unit tests and `workflow_queue_merge`. The native mapped fetch, incremental bundle and four-case default-branch suites passed on this revision. `frankengit-bt22` and `frankengit-2c8r` are awaiting independent batch verification. [Bundle regression](../crates/fgit-cli/tests/bundle_stream_export_large_blobs/incremental_fetch.rs) · [Public snapshot contract](NATIVE_GIT_BUNDLES.md).

At `52052ce0`, the original CLI all-target compiler command exited 0. The combined node, admission and CLI test run finished with 6,378 passed, 84 failed and 18 ignored across 268 executables. The two inbox lock tests and ten scoped source/branch tests also passed together in a separate exact-name run. Eight recipients across three inbox kinds returned to zero retained gates after every read. Cancelling a queued reader let a reopened reader rebuild the same projection and reuse its watermark. The source-matched native service passed all 62 issue/inbox assertions. The inbox Bead is awaiting independent review. [Inbox regression](../crates/fgit-node/src/treefs_workspace/pull_request/tests/notifications.rs).

Two other sponsored HTTP tests had failed before exercising a large publication. At `ab877391`, their inputs use the actual metadata limit and a correctly declared unified patch hunk. The expanded service campaign at `58e82266` passed 32 cases with each of the `52052ce0` and `0747a02f` binaries. In each format, 532,597 input bytes produced a bundle larger than 527 KB. The read-only credential was refused, the scoped writer published the expected tree, and a fresh process read the new tip. [Sponsored HTTP campaign](../scripts/e2e/helpers/agent_source_publication.py).

Integrating upstream `f633cc9c` exposed a second build break at `d406e35b`. The asynchronous PR label planner failed with E0309 before the native clients could link. At `49308d00`, the original `cargo check --locked -p fgit-cli --all-targets --jobs 2` exited 0 on the same worker. All Rust, Cargo and toolchain inputs matched each revision. The eight JavaScript files changed by the merge passed 118 tests at `d406e35b` with Node 26.8.1 after moving temporary files off a quota-exhausted filesystem. [Metadata planner](../crates/fgit-admission/src/merge/native/metadata.rs).

At `9d77d748`, the native concurrent-writer campaign passed 38 assertions with pinned Git 2.54.0 in an isolated loopback network. All eight additive issue comments committed once and retained their authenticated actors and bodies after retry and restart. Eight title edits against the same version produced one winner and seven typed refusals. This run covered one Linux node. The broader interleaving property and independent verification remain open under `frankengit-root-doctrine-x2mv.4.39`. [Concurrent-writer campaign](../scripts/e2e/suites/node/concurrent_writers.sh).

At `0d373a0c`, the original CLI compiler command exited 0. A clean checkout and its native Linux binary passed the sponsored-write, remote issue, interrupted authority restore, default-branch and pull-request suites. All 107 acceptance IDs completed. Sponsored writes and task-branch creation had 16 permitted, refused or replayed outcomes in each Git format. The binary’s SHA-256 is `c4b3b77322e46528e745adc440f4c0c99b1aa7f3f8cead302d399c1ca2272635`. [Sponsored workflow](../scripts/e2e/suites/agent/source_publication.sh).

The queue campaign initially stopped at command 46. Closing the PR changed its title, which the node refused with `EvidenceStale`. At `3826255d`, the campaign keeps that refusal, closes with the recorded data, and completes 135 native commands per format against the same binary. Those commands include fast-forward landing, prepared two-parent landing, terminal retries and reads of the earlier queue state. The separate HTTP PR workflow failed while draining watch settlement. The HTTP queue workflow stopped during a repeated bootstrap import with `ExpectedOldRefMismatch`. The protected team workflow remains open. [Queue campaign](../scripts/e2e/merge_queue_smoke.py), [HTTP queue workflow](../scripts/e2e/helpers/workflow_queue_merge_service.py).

The 14 named node regressions for sponsored source writes, branch creation, upload limits and inbox locks all passed at `0d373a0c`. The complete CLI package run had 1,749 passes, 16 failures and five ignored tests. At `2decd7a0`, all 81 native merge fault tests and 22 receive microbatch tests passed. The sparse-ref test checked both drivers against sequential admission for 72 commands over 1,024 inherited refs in each Git format, including every commit record and the two new head versions. The complete admission package had 782 passes and two failures. Those failures concern a notification withdrawal following PR retargeting and cached parent metadata at the selected frontier. The sponsored compiler repair is awaiting independent batch verification. [Sparse-ref comparison](../crates/fgit-admission/tests/receive_microbatch/ref_state.rs), [additive label tests](../crates/fgit-admission/tests/native_merge_delivery_faults/pull_request/labels/addition.rs).

## What a user can do

- **A sponsored agent can now reach ordinary publication in the source.** HTTP and MCP map separate grants for reading current source, reading proofs, preparing a candidate, creating a task branch, publishing a scoped change, and reading PR feedback. Branch creation requires an absent permitted destination and a visible source tip. The node binds the original identity and deadline, and admission rechecks the grant at the deciding basis. Those paths let a sponsor grant task-branch creation without handing over a general write credential. One acceptance test still needs to follow the same sponsored task through resource use, independent review, cancellation and recovery after restart. [Branch request](../crates/fgit-node/src/agent_credentials/branch_creation.rs), [publication request](../crates/fgit-node/src/agent_credentials/source_publication.rs), [MCP scope dispatch](../crates/fgit-cli/src/mcp/backend/agent.rs), [binary campaign](../scripts/e2e/suites/agent/source_publication.sh).
- **A team can do substantial work in one node.** SSH and loopback HTTP route explicit multi-repository catalogs. The forge implements issue assignment and labels, standalone discussions, private inboxes, PR search, review, protected merge and queue-head landing. Rebase can preserve and inspect a complete rewritten series, then publish a check for the candidate it actually executed. Requirements for user/org authentication, a supported deployment boundary, hostile CI, independent restart and race testing still govern a team rollout. [HTTP catalog](MULTI_REPOSITORY_HTTP.md), [SSH catalog](MULTI_REPOSITORY_SSH.md), [PR rebase](NATIVE_PULL_REQUEST_REBASE.md), [candidate CI](TRUSTED_REBASE_WORKFLOW.md).
- **Two features described as disconnected have production callers.** The authority-store transaction retry driver selects a bounded backoff plan and feeds terminal observations to the adaptive controller. Its deadline, fallback and attempt limit still apply. Separately, the inbox opens a persistent FrankenSQLite projection with an authenticated watermark. These findings supersede the historical claim that retries never consult statistics and the old inventory listing projection outside the CLI dependency tree. The retry implementation still needs a sustained contention comparison. [Retry driver](../crates/fgit-authority-fsqlite/src/engine.rs), [controller](../crates/fgit-authority-fsqlite/src/adaptive_retry.rs), [inbox reader](../crates/fgit-node/src/treefs_workspace/notifications.rs).
- **A repository checkpoint now covers more than terminal outcomes.** The CLI dispatches `fg checkpoint repository` to a node path that audits the selected object closure, stages and rereads the capsule, then activates it through the authority head. The older outcomes-only command remains available. Signed archive selection, independent witnesses, damaged-replica acquisition and resume have implementations. A timed fresh-site recovery still has to establish which authorities, keys, external artifacts, placement and subsequent writes survive a real loss. [CLI](../crates/fgit-cli/src/checkpoint.rs), [activation](../crates/fgit-node/src/outcome_checkpoint.rs), [binary regression](../crates/fgit-cli/tests/checkpoint_cli.rs), [replica recovery](DAMAGED_REPLICA_RECOVERY.md).

## Verification at `72db4b11`

| Exercise | Result |
| --- | --- |
| Clean client profiles | With pinned Node 26.8.1 and Chrome selected, the browser profile passed all 4,552. The operator profile passed 5,944 and skipped 10. The scripts profile passed 1,583 and skipped four. The 120 changed-file tests overlap these profiles. The optional native cells are identified in the TAP logs. |
| Native CLI, all targets | Both private-import errors reproduced in the newer Rust source. Worker `vmi1149989` reported Cargo exit 101. RCH initially withheld acknowledgement because the two audit documents changed locally during execution. Recovering the original job `30120788904378660` returned `terminal_acknowledged=true` and exit 101. That recovery confirms the compiler outcome. It does not certify a clean source-content receipt for this first attempt. A clean-baseline retry met a transfer-namespace refusal on `hz2`. A separate detached checkout reached that worker, which refused disk admission before Cargo started (RCH-E330, exit 120). RCH found no higher-capacity worker. The audit obtained no clean whole-tree build receipt at this revision. |
| Source policy and formatting | Pinned rustfmt still exited 1. The differences fell from 139 hunks in 26 files at intake to 84 hunks in 12 files. Locked offline Cargo metadata resolved. A retained constitutional checker scanned 3,165 Rust files and returned success. It explicitly used cached native-linkage observations, which cannot attest what a current release binary links. The same checker's docs mode accepted the revised audit branch with 467 Markdown files and 505 registry rows. |
| Worker inputs | Direct SHA-256 comparison matched all 3,166 tracked Rust files and 5,532 of 5,542 total tracked paths. The worker omitted nine FG-041 Lean files. At transfer time the remaining difference was the Beads export containing this audit's two new rows. The aggregate compiler input therefore carried RCH's dirty marker. The runner log and path-level comparison are retained alongside the test output. |

## Evidence at `6194cf96`

The sessions used a clean isolated checkout on Linux x86-64, pinned Node 26.8.1 and the dated Rust nightly. The shared checkout contained a pre-existing untracked transport helper. The isolated tree excludes it. Local raw evidence is in `/data/tmp/frankengit-reality-evidence-6194cf96-20261122`. Its `evidence-summary.json` (SHA-256 `8d96229e360d92728e6698efc354b062ca7a61a395719a10034978bdfac896aa`) records the commands, raw filenames and SHA-256 digests. No result transfers to a later product revision.

| Exercise | Result and interpretation |
| --- | --- |
| Browser profile, first attempt | 169 test files, 4,544 passed, one failed, one skipped. SHA-1 parent-page membership reported `fetch failed` at `tests/browser/search-context-membership.test.mjs:89`. The real Chromium cell skipped. The complete failing file passed 66/66 in isolation. |
| Browser profile with Chrome selected | All 4,546 passed, zero skips with `FG_TEST_CHROMIUM=/usr/bin/google-chrome`. This exercises the browser profile, including the compact encoder in Chrome. The initial failure remains an intermittent or environment-sensitive observation with undetermined cause. A full browser session against a deployment built from this revision remains unverified. |
| Operator and scripts profiles | Operator ran 219 files, 5,939 passed, zero failed, ten skipped. Scripts ran 76 files, 1,583 passed, zero failed, four skipped. Skips include optional native integrations and a host-specific case. These profiles exercise the shipped JS code and test peers. |
| Real GitHub issue migration client and native service | Client and harness at `6194cf96`, pinned Node, retained Linux `fg` SHA-256 `7ebe5c2c0cdacf4625beea7e0344709c21bc6bad6e0f8fee8437ef014243071e`. Suite terminal pass, 43 assertion IDs, one attempt across SHA-1 and SHA-256. Synthetic GitHub input, actual native HTTP writes, independent Rust readback, recovery and drain. This qualifies the exercised migration flow only. It does not qualify live GitHub, every new assignee mapping or a build of this revision. |
| Native node and signed backup | The same retained executable initialized and authenticated a fresh head, served one raw Git session and exported a 32-byte empty pack. A separate focused run of `repository-backup-export.test.mjs` and `repository-backup-native-approval.test.mjs` with the binary supplied completed 50/50, including both hash formats. These exercises add actual process coverage to the broader profiles that skipped native cells. Production source identity for this retained binary was not independently established. |
| Source, model and harness | Locked offline Cargo metadata resolved. Forty-eight crate library roots and the checker root declare `forbid(unsafe_code)`. Source/AST searches for Rust `todo!` and `unimplemented!` found no implementation in crate source. Remaining gaps include explicit refusals, disconnected callers and incomplete workflows. The licence and bootstrap checks passed. All six claim rows matched their listed SHA-256 artifacts. The pinned Lean 4.32.0 checker accepted the ordered-residue model and rejected its planted false theorem. A separate Lean invocation checked `Refinement.lean` against the committed vectors, including its nonempty-corpus theorem. The audit did not regenerate the vectors from a new Rust execution. The verifier command-contract shell suite passed 67 fixture tests (43 + 12 + 12). A retained docs checker accepted 466 Markdown files and 505 registry rows on the original tree. |
| Native formatting, compilation and release | Pinned rustfmt exited 1 with changes in 26 files. A strict remote CLI all-target check reached first-party Rust and exited 101. Both E0603 errors concern `ExpectedRefState` imported through a private binding in `fgit-reference`. The worker matched 5,512 of 5,521 tracked paths, including every Rust file. The nine omitted paths were under proofs/fg041, checked locally in the Lean lane. No new native binary was produced. Inspection of the verifier found an explicit dormancy refusal in the full lane. The release lane also checks licensing and the DSR runner probe before its dormancy refusal. |
| Git and shipped state | The installed Git 2.54.0 oracle matched its source and binary digests. The dated README reports 18 rows/624 checks at `18f77336`, limited to raw Git. Current Tier A was not executed. The public Releases API returned HTTP 200 and an empty first page on November 22. The audit found no evidence of a packaged public release or independent adoption. Private installations were outside its visibility. [Public releases](https://github.com/Dicklesworthstone/frankengit/releases). |

The failing native command can be repeated from an isolated checkout with the pinned toolchain. Supply a fresh target directory and the applicable canonical project root to the worker. The important compiler locations are `agent_branch.rs:6:30`, `agent_source.rs:8:30` and the private binding in `fgit-reference/src/intent.rs:27`.

```sh
CARGO_TARGET_DIR=/data/frankengit-targets/reality-recheck \
  RCH_REQUIRE_REMOTE=1 cargo check --locked -p fgit-cli --all-targets --jobs 2
```

The major risk in carrying forward October evidence is that the protocol itself changed. Since the November 12 tracker commit `0022c528`, 65 commits changed 596 files through the assessed revision. New paths include Git v2 negotiation-only fetch and object-info, hybrid pack reuse, live catalogs, PR rebase checks, path-scoped agent publication and source workspace refresh. The current pinned-oracle campaign, the authenticated carriers, and the two-hash sponsored publication campaign answer different questions. [Wire implementation](../crates/fgit-wire/src/object_info.rs), [negotiation tests](../crates/fgit-wire/tests/v2_negotiation_only.rs), [declared Tier A rows](../registries/compatibility_tiers.tsv).

## Vision checklist and bridge

The numbering follows all 22 acceptance classes in [plan §49](../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#49-definition-of-done). The concluding rows cover the additional deployment and beyond-parity promises. Each row names the observable result still owed. Work references such as `.4.23` abbreviate `frankengit-root-doctrine-x2mv.4.23`. FG numbers are the existing tracker titles. A code path in this table means inspected implementation, except where the execution table names a run.

| §49 | Current status and source | Work needed for acceptance and owning work |
| --- | --- | --- |
| 1. Construction | **Partial qualification.** One admitted Asupersync 0.5.0 / FrankenSQLite 0.4.10 constellation. D4 records the narrow transitive stack-probe exception. First-party lint roots and metadata are inspectable. | Rebuild the selected production closure and check actual link outputs and source gates on each supported target. Preserve D4’s exact boundary. `.4.26`, FG-035. [Constitution](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) |
| 2. Git compatibility | **Partial.** At `f5960537` the declared raw Git Tier A suite passed 18/18 rows and 624/624 checks against Git 2.54.0. The same binary served the 5.35 GB history over raw Git, smart HTTP and SSH. All twelve quiet and ordinary refusal controls named the applicable operator flag. | Qualify the remaining authenticated transport and restart cases. The older `a184cab0` whole-suite discrepancy and 13 upload-visibility failures at `41e04063` remain open. Include negotiation-only and filtered fetch where claimed. `.4.60`, `.4.33`, `1tl9`. [Compatibility matrix](GIT_COMPATIBILITY_MATRIX.md) |
| 3. Authority and exact retries | **Partial.** Seals, conditional head replacement, terminal lookup, per-session non-atomic groups, and atomic ref/forge publication exist. Current fault acceptance is open. | Compete two writers, interrupt acknowledgement, restart and recover the original key after later state changes. Compare every resulting ref, event and terminal with the reference model in both hash domains. FG-019c, `.4.29`, `.4.47`. [Normative contracts](NORMATIVE_PROTOCOL_CONTRACTS.md) |
| 4. Durability and recovery | **Partial.** A second machine restored a signed archive and served the original Git files and issue history in both hash formats. The same operator ran both ends. | Repeat with an independent operator and a fresh destination. Restore policy, PRs, notifications, outcomes and retained obligations, then serve and mutate. Time RPO/RTO including failure to recover the latest authority. `.4.21`, `.4.42`, `.4.62`. [Recovery](OFFSITE_NATIVE_RECOVERY.md) |
| 5. Hot-repository writes | **Partial.** At `72a616d2`, the median 1,024-ref non-atomic push fell from 13.632 to 8.468 seconds. Every command retained its transaction and RCR. Doubling from 1,024 to 2,048 refs quadrupled the stored ref-state bytes in two fresh trials. | Meet the three-second target while preserving historical reads and the independent outcomes of every command. Measure contended p50/p99, retries, bytes and cost with A/A controls, cold reopen and competing sessions. `.4.9`, `.4.37`, `x0v8`, `uxo2`. [Native push fixture](../scripts/e2e/helpers/many_ref_admission.py) |
| 6. Sparse workspaces | **Partial.** TreeFS exports native objects, Linux trusted tools share verified input blocks where supported, and selected-source clients can reconcile edits with proven upstream additions/deletions. | Verify ordinary tools on the declared platform matrix, same-base isolation, cancellation, conflicting edits and restart. Measure physical allocation for 1,000 workspaces including fallback copies. `.4.38`, `.4.40`, FG-026. [TreeFS](GIT_TREE_FS.md), [workspace refresh](SOURCE_WORKSPACE_REFRESH.md) |
| 7. ATP-Git | **Library.** Transfer planning, have-sets and reconstruction exist outside the normal CLI dependency graph. | Deliver one real transfer across independently operated endpoints with ordinary-transfer object parity, loss, cancel/drain, and measurements of wire bytes, CPU and cost. `.4.22`. [Transfer code](../crates/fgit-atp-git/src/lib.rs) |
| 8. Retention and GC | **Partial.** Quarantine and staged publication reduce residue. A CAS loser or crash can still leave data. | On a real node, mark from authenticated roots, honor holds and pending obligations, race a new root against sweep, reopen, and prove reclaimed bytes and unchanged reachable content. `.4.10`, FG-101. [Retention contract](NORMATIVE_PROTOCOL_CONTRACTS.md) |
| 9. Repair and compaction | **Library plus bounded recovery.** Native scrub and damaged backup recovery exist. RaptorQ, repair and compaction are outside the CLI closure. | Lose a placement, reconstruct in quarantine, verify every original commitment, recheck current authority/retention, then publish. Repeat during deletion and compaction, measuring surviving replicas and cost. `.4.10`, FG-077, FG-036. [Scrub](NATIVE_OBJECT_SCRUB.md), [repair](../crates/fgit-repair/src/lib.rs) |
| 10. Team forge | **Partial.** Issues, discussions, notifications, PRs, reviews, branches, rebase, protected merge and queue-head landing have real service routes. A stock push, explicit PR refresh, required check and protected landing completed in both hash formats. Four post-spawn cancellation cases still fail. | Run one protected team workflow over both authenticated carriers with competing merges, check/review invalidation, original-key recovery, delivery and restart. Bound long-lived inbox resources. Queue trains, stacked changes and package protocols retain separate scope. `.4.23`, `.4.12`, FG-045, FG-083, FG-100. [Queues](NATIVE_MERGE_QUEUE.md), [notifications](NATIVE_NOTIFICATIONS.md) |
| 11. Agent work | **Partial.** A revocable canonical credential can now authorize scoped writes. Independently granted context, task adapters, workspace, journal and single-publication settlement exist. | Execute the whole sponsored task through HTTP/MCP, bind evidence and verifier independence, revoke mid-run, restart with original pins and account for every remaining effect and budget. `.4.24`, `.4.34`, `p7sa`. [Agent credentials](SPONSORED_AGENT_CREDENTIALS.md), [journal](AGENT_EFFECT_JOURNAL.md) |
| 12. Search and graph | **Partial.** Native CLI and HTTP stream authorized lexical, path and symbol matches, then ranked excerpts from one snapshot. A sponsored MCP reader exercised both indexes and retained the source-operation grant boundary. Exact ancestry and graph algorithms exist. All nine graph-view registry rows remain specified. | Source changes and controller restart have native coverage. Exercise mixed metadata updates and the outstanding semantic and graph consumers. Bind each graph consumer to one generation, check ordered ties and omissions on revoked data, and verify cancellation/rebuild. FG-032, FG-064 and its NB-10 child, `.4.19`. [Graph registry](../registries/graph_views.tsv) |
| 13. Security and hostile execution | **Partial or refused by profile.** HTTP checks scoped credentials on loopback and SSH uses deploy keys. Trusted workflows execute real processes. The runner distinguishes trusted-host process execution from hostile-code isolation. | Qualify an approved network boundary, revocation and credential rotation, then the actual isolation substrate including scratch storage, egress, secrets and reap on cancellation. Require independent assessment of shipped interfaces. `.4.13`, `.4.30`, `.4.66`, `25cs`, FG-071. [Runner](../crates/fgit-runner/src/lib.rs), [threat model](../SECURITY_THREAT_MODEL.md) |
| 14. Upgrades | **Unproven at deployment scope.** Versioned codecs, fresh destination instances and exact recovery provide components. | Use two identified builds, an interrupted upgrade, retained originals and replay through the supported rollback boundary. Verify subsequent serve/write behavior. `.4.62`. [Checkpoint recovery](NATIVE_CHECKPOINT_RECOVERY.md) |
| 15. Release | **Refused.** DSR’s example names Linux and macOS on x86-64 and arm64. Full and release retain dormant gates. | Declare exact required suites/assets per supported target, execute target-native installation and smoke, verify provenance/SBOM/signatures, then publish the signed manifest last through DSR. FG-035, FG-091, `.4.81`. [Verifier](../scripts/verify.sh), [manifest](../ops/dsr/frankengit.yaml.example) |
| 16. Operator and incident handling | **Partial.** Doctor authenticates the head, fsck/scrub inspect selected bytes, and check/claim/evidence code has product consumers. | Diagnose a known fault through the CLI after restart. Bind the causal report to observed state and identify dependencies missing for replay. Run shipped operators against a current native binary. FG-051, FG-088, `.4.59`. [fsck](../crates/fgit-cli/src/fsck.rs) |
| 17. Performance and economics | **Unproven at target scope.** Bounded historical clone, pack, merge and multicell measurements exist. Warm sharing, adaptive backoff and deterministic cache reuse each address different costs. | Measure one sustained named workload with skew, restart, cold/warm data, tails, amplification and physical costs. Separate Git identity and order equivalence from representation or timing changes. `.4.63`, FG-036c. [Benchmark limits](../crates/fgit-slo/src/lib.rs), [negative results](NEGATIVE_EVIDENCE_LEDGER.md) |
| 18. Licensing | **Checked for the current source wording.** The licence gate returned success for `LicenseRef-MIT-OpenAI-Anthropic-Rider`, OSI marker `no`. | Recheck packaged source and exact assets when release candidates exist. D14, FG-035. [Licensing decision](LICENSING_DECISION.md) |
| 19. Self-hosting | **Unproven.** The node can host Git data. The required sustained dogfood and self-release have a separate operational exit. | Serve the project on a long-lived node, retain routine parity/restore evidence, and release it with ordinary credentials and gates. `.4.25`, FG-091. |
| 20. External adoption | **Unproven.** Native migration/backup exercises and synthetic source capture provide developer evidence. | An outside organization independently migrates, operates, loses/restores and exports its repository. Preserve its receipts and unresolved support needs. `.4.65`, FG-049. [Migration](NATIVE_ISSUE_IMPORT.md) |
| 21. Honest claims and formal core | **Bounded verification.** One artifact-binding row, four contained Lean-model rows, one implemented benchmark row, and one bounded Git type-checking row. At `e5b9192d` the canonical checker replayed opposite winners in a bounded two-writer reference race and refused an unavailable bridge. The model assumes linearizable CAS, observable crash/retry history and publication-epoch preservation. | Extend coverage to remaining history classes and real native fault/recovery observations. Bind each additional claim to exact source, proof class and artifact. `.4.67`, `.4.81`, FG-041. [Claims](../registries/claims.tsv), [assumptions](../proofs/fg041/ASSUMPTIONS.md) |
| 22. Scope and consistency | **Open decision.** D1 ratified the owned HTTP/embedded vanilla UI and D4 the stack-probe exception. The earlier accepted ADR-0013 still calls Rust/WASM the primary web surface. Plan §4.2.1 separately leaves packages/merge queue for an owner ruling. | Reconcile superseded text and explicitly settle which queue/package profiles block 1.0. Preserve the original acceptance of both until that ruling. `fjsz`, `.4.14`, FG-083, FG-100. [Constitution](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md), [earlier ADR](ADR-0013-WEB3-PRIMARY-WEB-UI.md) |
| Beyond parity | **Mixed.** Head-pinned ref/blob proofs have API and client consumers. Decision-addressed views and bisection are bounded. Evidence exchange is a library. Trusted artifacts do not yet establish exact build-capsule reuse across trust domains. | Verify a served proof against an independent pin, query complete non-empty forge history, import external evidence under local policy, and replay a capsule-keyed build with an independent result check. `.4.41`, FG-038, `.4.68`, `.4.69`. [Verifier](../crates/fgit-verified-read/src/lib.rs), [historical CLI](../crates/fgit-cli/src/at.rs), [exchange](../crates/fgit-exchange/src/lib.rs) |
| Cluster, offline and hosted profiles | **Partial libraries and local products.** Bundles and recovery support offline exchange. An S3-compatible authority adapter exists, but its built-in HTTPS constructor returns `TlsTransportNotAdmitted`. The embedded web UI exists. The ftui surface remains specified. | Qualify a real backend under ambiguous response and region loss. Demonstrate offline reconciliation, hosted identity/residency, billing evidence, federation and the declared registry/UI profiles. FG-036/036b, FG-063, FG-100/101/102/104, `.4.61`, `88g7`. [Object-store constructor](../crates/fgit-object-store/src/lib.rs), [integration profile](ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md) |

### Where the finite limits matter

The plan’s team envelope is 1,000 active operations per second and 5,000 concurrent workspaces. Its global envelope is at least 100,000 operations per second and one million workspaces. The plan explicitly classifies them as topology stress targets. A successful two-hash 100,000-file candidate run, a 20,000-file compatibility corpus, and a single-host capacity benchmark each vary a different dimension. None measures sustained team concurrency. A cutover decision needs a named mix of metadata reads, fetches, pushes and workflows, cold reopen, p99 and maximum latency, bytes read/written, storage growth, denial counts and a recovery drill on the same profile. Keep the 65,536-step admission history paths and the 16,384-entry forge/outbox bounds in that workload. Raising the limits would postpone the failure without measuring replay cost. [Scale envelopes](../COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#34-scale-envelopes), [admission history limit](../crates/fgit-admission/src/merge/native/history.rs), [forge and outbox limits](../crates/fgit-codec/src/canonical_state.rs).

## Beads intake and subsequent verification

At 16:49 UTC on November 25, the authoritative inventory contained 166 unresolved Beads. Of these, 26 were ready and unassigned, 20 were in progress and 11 awaited independent batch verification. The remaining state counts were 92 open, 26 in rework, 12 blocked and five deferred. Ready and unassigned is a subset of the open and rework records. The tracker refused a new claim for `frankengit-fg093c-projection-evidence-5qky` because all 20 implementation slots were occupied.

At the initial intake, `br list --status all --no-db --limit 0 --json` returned 715 live records. Of these, 556 were closed, 100 open, 26 in rework, 15 in progress, 12 blocked, five deferred and one batch-pending. The wrapped graph accounted for 740 source records including tombstones, with 715 live nodes and 843 edges. It found zero cycles. Wrapped triage ranked 51 actionable records. The authoritative unassigned-ready query returned 34. The top-ranked lexical search task and the open team/agent exit tests answer different questions. The direct holder of the remaining batch-pending state was the verified-read transport bead, `.4.41`.

The count of closed records conceals two different situations. Some historically open titles describe defects that have received substantial implementation since they were filed, including adaptive retry. Conversely, the independently closed persistent inbox and checkpoint slices have deliberately bounded acceptance. Their closure alone cannot establish bounded long-running service memory or complete disaster recovery. The earlier reviewed-candidate scale work, `frankengit-t0iw`, now reads **closed** in the tracker. Its recorded 100,000-inherited-file exercise belongs to the two-hash candidate workflow at `3e84c21e`. The closure reason separately cites focused tests at `0eab00f8` and `e970c06c`. The tracker still contains the campaign record. Its original temporary receipt path was unavailable on this host during this audit.

**Every major vision category has an owner. Two specific defects warranted new issues.** The first is P0 `frankengit-root-doctrine-x2mv.4.34.1`, a child of the sponsored-agent integration work and related to the blocked fast-lane bead `.4.26`. The compiler points to `agent_branch.rs:6` and `agent_source.rs:8`. Both admission paths import `ExpectedRefState` from `fgit_reference::intent`, where the binding is private. Its public defining module is `fgit_reference::refs`. The compiler stopped here, so the evidence does not establish that fixing the imports would be sufficient. The Bead retains the original all-target command, both feature-specific allowed/refused cases and the current-binary agent workflow. [Branch import](../crates/fgit-admission/src/merge/native/protection/agent_branch.rs), [source import](../crates/fgit-admission/src/merge/native/protection/agent_source.rs), [public declaration](../crates/fgit-reference/src/refs.rs).

The second affects sustained service operation. In the inbox reader, `projection_file_gate` inserts a strong `Arc` and path in a process-wide map. Each distinct tenant/repository incarnation, principal and thread kind can select a different file. The function has no removal path. The HTTP, CLI and MCP callers all reach this reader. The persistent projection is deliberately reusable. The same-path serialization is necessary during repair. The resource problem is that historical keys keep their synchronization objects after the last holder and waiter leave. This is a source finding. A sustained workload is needed to quantify its cost. [Lock and caller](../crates/fgit-node/src/treefs_workspace/notifications.rs), [HTTP caller](../crates/fgit-node/src/smart_http/server/issues.rs), [MCP caller](../crates/fgit-cli/src/mcp/backend/notifications.rs).

P2 `frankengit-fg045-issues-notifications-n70.2` is a child of FG-045. Its acceptance keeps code and tests together. Exercise distinct permitted recipients and kinds in a continuous service, verify a bound or retirement after quiescence, retain serialization for holders and waiters across reopen/rebuild, cancel a waiter and verify later reads, and compare pages and authority to canonical replay. An original-key retry or an inbox database on disk cannot establish this memory-lifetime property. Delivery remains with the implementation owner and independent verifier.

Both issues were open and unassigned immediately after their creation. That ready query returned 36, including both new IDs. Wrapped triage ranked 53 advisory candidates. The graph contained 717 live nodes and zero cycles. The audit preserved all 740 original serialized records and added the two issues through `br`. The November 24 tracker lists both repairs as `batch_pending`.

Finishing all currently open and in-progress records would leave rework, blocked decisions and deferred scope. Even finishing every internal record cannot itself produce an external adopter’s observation, a signed target-native release, or measured deployment objectives. The acceptance dependencies below give the owner concrete stopping points. They preserve existing Bead dependencies and original acceptance.

## Recommended order and exit tests

1. **Get one candidate that a second verifier can run.** Use a clean named Git tree, complete worker source, dated toolchain and returned native binary digest. Repair actual compiler and format failures first. Preserve the initial failing browser input and test the unmodified profile repeatedly before deciding whether the failure is in the product, harness, or host. Run current Tier A, the two-hash sponsored source-publication suite, full affected crates, and the full operator matrix at that digest. The source-qualified `f5960537` binary has a complete Tier A result. The sponsored compiler repair `.4.34.1` and admission lint repair `94lr` both await independent verification. The constitution checker passed at `abca3a51`. Current release linkage and target coverage still need fresh evidence. Report skips, refusals and original failures individually. Owners are `.4.26`, `.4.29`, `.4.59`, `.4.60`, `5f68` and their existing assignees.
2. **Put a team through one protected change.** Use a supported authenticated network boundary, two actual principals, SSH and HTTP against the same repository. Push a topic branch, open a PR, run the exact candidate, record required checks and review, race a competing update and interrupt the successful response. Reopen the node and prove that one target tip, PR result and delivery obligation agree, the original key recovers the decision, and a revoked reader cannot see the protected ref. Resolve the deployment contract before granting production credit. Owners are `.4.23`, `.4.30`, `.4.20`, `.4.12` and `.4.55`.
3. **Give a sponsored agent that same path with less authority.** Connect the two-machine branch/publication workflow to task claim, authenticated indexed context, workspace edits, candidate proof and separately authorized review on the same installation. Revoke or interrupt at a responsibility boundary, reopen, account for spent budgets and recover the original outcome without repeating an external effect. End with quiescence or explicit retained debt. Standing up another agent-specific mutation API would miss this test. Owners are `.4.24`, `.4.34`, `p7sa`, `sjzo` and `xcu9`.
4. **Restore what the team and agent actually produced.** Use an independently retained trust pin and a fresh destination. Check the selected branch and Git bytes, PR/review/checks, permissions, outcome recovery, pending delivery, and a subsequent write. Include an incomplete newest backup and a stale repair proposal. Record lost or externally required materials and measured RPO/RTO. The existing migration and signed-backup receipts establish starting points for `.4.21`, `.4.42` and `.4.62`.
5. **Qualify operating limits and release the declared profile.** Exercise supported concurrent tenants, cold history, full disks within the test budget, physical workspace sharing, cross-cell faults and sustained service cost. Resolve queue/package scope under `fjsz`. Require exact suite membership and target-native evidence, then DSR’s signed root-last manifest, ordinary self-hosting, and an independent external adoption drill. Public release and fleet-scale claims become eligible only at their respective exits. Owners are `.4.10`, `.4.63`, `.4.66`, `.4.81`, FG-035/091, `.4.25` and `.4.65`.

The inventory at both revisions found 16 of 17 invariant rows, all 26 CALM operation rows, all 24 durable-object rows and all eight publication primitive rows marked `specified`. These values describe registered qualification. They cannot measure implementation percentage. The locked normal-dependency graph reaches 36 of the 48 first-party crate directories from `fgit-cli`, including the CLI itself. ATP-Git, compaction, exchange, object-store, RaptorQ, repair and witness are the seven product implementation crates still outside that graph. The other five outside are benchmark, lab, proof-bridge, release and SLO tooling. Independent tools can have legitimate consumers outside `fg`. [Invariants](../registries/invariants.tsv), [publication primitives](../registries/publication_primitives.tsv), [workspace](../Cargo.toml).

### Refinements that changed the plan

The first expansion followed a change beyond a successful Git write into review, check, merge and uncertain response recovery. The second followed it across agent expiry and complete site loss. The third added sustained resource use between requests, which exposed the new inbox obligation. Five checks refined the handoff.

1. Compared all §49 goals and subsequent deployment goals to authoritative Bead descriptions. Restored distinct release, security, dogfood and external-party exits.
2. Traced normal callers and runtime refusals. Removed obsolete prerequisites to implement projection, retry control, whole-closure checkpoints and sponsored source publication from scratch.
3. Matched each result to its oracle, binary and revision. Preserved the first browser failure, ran the real browser cell and exercised native backup cells separately.
4. Checked finite-history, per-request and long-lived resource ownership. Included the distinct-key inbox lifetime, warm/cold comparisons, aborts and restart.
5. Rechecked the new issues’ parentage, acceptance, existing records and final graph. The remaining milestones fit existing work.

The audit covered the full 497-line contributor contract and 1,507-line README at intake, reviewed the constitutional and subsystem contracts, checked the 22 completion criteria, and followed representative implementation paths to callers and tests. The original inventory counted 466 Markdown files checked by the retained docs checker and 3,147 tracked Rust files. It is a product-level assessment with targeted source inspection, not an exhaustive statement-by-statement review of that corpus. The audit commit contains the README pointer, this plan and the two issues.

## Historical assessment, October 30 through November 11

The historical passages below retain their original dates, source revisions, unresolved findings and evidence. Use the November 22 checklist above for current status.

FrankenGit has a substantial native Git node and increasingly useful forge paths. The implementation has advanced materially beyond the October 21 assessment. It still does not deliver the complete authenticated team forge, sponsored agent workflow, independently recovered deployment, scale envelope, or release promised by the plan. Its main problem is now completing and qualifying the joins between real components. Neither crate count nor closed-Bead count measures that distance.

**Source boundary:** full intake and clean-source JS execution at `bab013c14fe7973a3f0eed0a1abd10046c770061`; follow-on source review through `a28eddaba44d0903707570ad20f822c1b78265bf`. Shared `main` advanced during the audit. The seven intervening commits change 21 files; their implementation changes were inspected separately. JS test/profile directories are unchanged across those revisions, but the executed results below remain attributed to `bab013c1`. No native-test or whole-workspace result is transferred between revisions. This document is prepared on the isolated branch `codex/reality-check-20261030`; the audit makes no product-code changes.

**Consumer, gate, observed defect and retirement:** the owner and independent batch verifier use this existing bridge to choose the work gating usable team operation, agent operation, recovery and release. The observed defects are incomplete product composition, unverified acceptance, finite-history ceilings, and unresolved construction contracts. Supersede this document in place after the next revision-bound assessment. It grants no deployment authority, closure credit, architecture ruling or gate exemption.

## 1. Direct answers

**Workflow join, November 2:** source
`9714e183d99ec6ea69842585e6180196cd502232` removes the watcher's stale top-level-only
input guard and fixes real check-publication rejection of native post-run
`shared_inputs` statistics. Immutable start-marker/source/compiled-plan checks
remain intact; cache observations require the closed native profile and zero
resident state. A new discovered lane runs the actual JS watcher and publisher,
checks canonical Rust PR observations for success/failure/dependent skip, and
recovers original outcomes through denied/permitted grants without re-execution
or authority movement. Its explicitly older `a9d65885` native receipt completes
15 assertions across both formats, zero failures or skips; the separate
17-file Node process/schema-peer corpus completes 522 tests at the same source.
The old binary explicitly refuses the narrower nested-input profile, which stays
unqualified; the watcher retains the unresolved attempt without broadening or
replay. See [exact workflow evidence and limits](TRUSTED_WORKFLOW_CHECK_AUTOMATION.md#verification-boundary).
Original `.4.59` whole-matrix/current-native/independent acceptance remains open.

1. **What is real?** Native SHA-1/SHA-256 objects, pack/delta/DEFLATE, import/export, quarantined receive, upload-pack, three Git carriers, embedded authority, sealed transactions, native PR/review/protection/merge paths, issue operations, indexed retrieval, trusted workflows, sparse host workspaces, backup components, verified reads and historical queries. These have substantial implementations and checked-in tests. The audit's fresh execution is narrower than that source inventory.
2. **What is incomplete?** A supported authenticated team deployment; full current protected-PR/CI acceptance; sustained history scaling; canonical agent execution through ECC; hostile-code isolation; composed GC/repair/RaptorQ/compaction; an off-node authority/fabric deployment; broader graph/ATP consumers; a qualified native release; and the hosted, enterprise, package and federation scope.
3. **What controls progress?** Independent verification and the executable build path, unresolved owner decisions, then completing the team-day, agent-day and destroy/restore outcomes. Verification debt reached its configured hard limit during this assessment; the one later spare slot was claimed for the concrete harness cleanup defect described below. Adding feature slices without draining that debt increases the gap between source and accepted capability.
4. **Would finishing all open work finish the vision?** The remaining tracker now has owners for every major capability class in this checklist. That is a much better position than an untracked vision. It is still insufficient to infer completion: several older closed items were library slices, current acceptance is unexecuted or disputed, and contradictory scope/construction contracts remain. Completion requires the full original acceptance of the open work, the independent closure audit, resolved owner rulings, and the product/release exits at named revisions.
5. **Which goals have no Bead?** No wholly unowned major goal was established by this review. Unfinished code is not automatically `NO_BEAD`. Existing owners cover the observed defects, including remote fixture selection, live operator evidence, team/agent integration, recovery, security, economics and external adoption. No duplicate epic is warranted. This is a capability-class coverage finding, not a proof that every sentence in 393 Markdown documents has an exhaustive acceptance mapping.

## 2. Fresh evidence and its limits

The initial clean source contains 48 `fgit-*` crates plus the registry checker, 1,515 crate `src` Rust files and 694,489 source lines including inline tests. The Markdown inventory contains 393 root/docs documents and 74,455 lines. All 484 lines of [AGENTS.md](../AGENTS.md) and all 964 lines of [README.md](../README.md) were read. The broader investigation covered the constitutional hierarchy, plan scope/roadmap/definition of done, verification and threat contracts, owning subsystem specifications, source, callers, tests, registries and authoritative Beads. It does not claim a line-by-line review of all auxiliary documents or all Rust source.

Execution host: Linux x86_64; Rust `nightly-2026-08-31`, rustc `90850177249efe0321573c569aec5d12b257f8d6`; pinned Node 26.8.1; installed Git 2.56.0. The separately pinned Git 2.54.0 oracle's source and binary digests verify here. Installed Git used by JS fixture tests is not silently promoted to that pinned oracle.

Raw stdout/stderr, command/exit/duration receipts, authoritative issue observations, source inventory, claim comparisons and final graph observations are retained outside source at `/data/tmp/frankengit-reality-20261030-bab013c1`. `evidence-summary.json` indexes the retained evidence by SHA-256. These local files are reproducible audit evidence, not portable released assets.

| Check | Exact source | Observed result | Evidence class / consequence |
| --- | --- | --- | --- |
| Pinned bootstrap links | `bab013c1` | exit 0 | Bootstrap metadata only. |
| D14 licence gate | `bab013c1` | exit 0 | `LicenseRef-MIT-OpenAI-Anthropic-Rider`; OSI marker `no`. |
| Locked offline Cargo metadata | `bab013c1` | exit 0 | Resolved graph, not compilation. One Asupersync 0.5.0; fsqlite 0.4.10. |
| Formatting | `bab013c1` | exit 1, three files | `received_pack.rs`, its tests, and `streaming_blobs.rs`. |
| Formatting after follow-on commits | `a28eddab` | exit 1, the same three files (identical formatter diff) | No formatter repairs performed by this audit. |
| Browser JS profile, 130 files | `bab013c1` | exit 1: 3,824 passed, 1 failed, 1 skipped; 3,826 total | 88.4 s. Real Chromium cell skipped. Module/peer evidence, not a Rust server gate. |
| Scripts JS profile, 69 files | `bab013c1` | exit 0: 1,435 passed, 0 failed, 2 skipped; 1,437 total | 212.9 s. Native proof cells skipped; exit 0 is not complete required coverage. |
| Operator JS profile, 178 files | `bab013c1` | exit 1: 5,094 passed, 2 failed, 13 skipped; 5,109 total, 594.1 s | Peer/fixture and operator evidence; native cells without a supplied `fg` are non-pass. |
| Browser failure's complete test file | `bab013c1` | exit 0: 60/60 on one focused rerun | First full-profile failure remains; rerun does not make that profile green. |
| Operator failure's complete test file | `bab013c1` | exit 0: 13/13 on one focused rerun | First profile assertion failure remains. |
| Verifier command-contract shell suite | `bab013c1` | exit 0: 16 tests | Hermetic command routing; no native compilation/product claim. |
| Strict remote CLI/all-target syntax | `bab013c1` and `a28eddab` | exit 103 / `RCH-E413`, before compilation | Healthy workers selected; negative Cargo fixtures misclassified. No compiler outcome. |
| Migration failure’s complete test file | `a28eddab` | exit 0: 11/11 on one focused rerun | File unchanged since `bab013c1`; initial operator profile still failed. |
| Pinned oracle verification | `bab013c1` | exit 0 | Oracle is available; current Tier A was not executed. |
| Claim artifact digests | `bab013c1` | CLM-001..005 match; CLM-006 has two mismatches | Identity comparison only; Lean was not rerun. CLM-006 is already `implemented`, not a readiness proof. |
| Public GitHub Releases API | live, October 30 | empty list | No published GitHub release observed; no inference about private deployments. |

The browser failure is `tests/browser/search-context-membership.test.mjs:53`, the SHA-256 raw-path/tree-order case, reporting `fetch failed`. That file explicitly uses an independent native-schema HTTP fixture, not Rust `fg`. The first operator failure is `tests/operator/branch_bootstrap_cli.test.mjs:80`: the stalled-output test expected exit 4 and observed 2 under its 80 ms deadline. Both files passed once in isolation. A second operator failure, `tests/operator/native_issue_migration_cli.test.mjs:91`, exited with `fetch failed` before the expected held outcome read in its SIGINT case. That unchanged test file also passed once in a focused rerun at `a28eddab` (see its separate receipt); the original profile failure remains. Treat these as observed suite instability requiring diagnosis; their causes were not proved, and no assertion or timeout was weakened. Concurrent profile execution and shared-host load are part of this observation, not evidence of a product root cause.

The scripts profile skips its two real-native-proof cells. The operator corpus also contains tests pinned to Git 2.47.3; those skip despite the separate canonical 2.54.0 oracle being available. Its optional actual-`fg` cells skip without `FG_NATIVE_BIN`. A fixture named “native” does not mean native product execution occurred. All completed owned profiles report process-group quiescence; the operator owner also reports quiescence, with failure artifacts retained.

AGENTS §16.2 reserves union verification and closure to the batch orchestrator. This audit did not appoint itself that verifier or run Cargo test/build/Clippy or `scripts/verify.sh`. It attempted the permitted syntax boundary with a private target and strict remote execution. No local fallback, fixture deletion, gate relaxation or peer target was used. The first invocation from the isolated `/data/tmp` worktree correctly refused an out-of-canonical-root path; correcting the invocation to the configured `/data/projects/frankengit` root reached the distinct fixture defect. Both attempts are retained.

### Native implementation follow-through — October 31

The implementation work following this assessment has delivered real repairs. Its evidence below is additional to the original audit, whose failures and source boundaries remain intact. The owner and independent batch verifier should use these results to locate the remaining acceptance work, rather than repeat fixed source findings or transfer a component result to a later whole-project revision.

| Implemented outcome | Exact source and executed evidence | Remaining boundary |
| --- | --- | --- |
| Streaming attestation rechecks actual content before signing, authentication and copy installation | `d858461f`: focused streaming 38 tests and attestation union 111 tests completed without failures or skips; actual same-metadata mutation refusal and unchanged permitted twin | Two bounded traversals add read/hash work; quiescent-filesystem assumption remains. `i3ex` is pending independent verification. |
| Native node includes genesis in empty-prefix checkpoint replay and preserves default reused-blob caller limits while respecting explicit selected-blob policy | `3291cd71c2dbb6eaac4a280663cf9b27329146ea`: full node library **1,784 passed, zero failed, eight existing ignored, zero filtered**; authority `outcome_index` integration **64/64**, none ignored or filtered | All five preceding native failures execute successfully. This is node-library plus focused authority evidence, not workspace or release qualification. Both remote terminal-zero receipts are acknowledged with custody retired. |
| Real native PR/issue/tag campaigns can execute through the repaired build path | Actual `fg` built at `299edb1d`; PR and issue campaigns include retained historical-pin reads, and the issue campaign includes an unknown-pin refusal twin; tag lifecycle executes 19 assertions with the pinned Git 2.54.0 oracle receipt | The PR campaign's missing unknown-pin twin was found during the follow-through and executes successfully in the later campaign described below. Earlier real-binary results do not satisfy the same-revision campaigns still required by `.4.26`. No universal Git-compatibility claim. |
| Browser profile executes its real Chromium cell | `6d14970c`: 3,835 passed, zero failed or skipped, Chrome 156.0.8078.79 | Module/fixture/browser proof remains separate from Rust server and deployment proof. |

At frozen source `3f2ce5087ae51513167d740c27d96629483ea156`, the full native node library completed **1,787 passed, zero failed, eight existing ignored, zero filtered**. This executes all three added regressions: independent 15-by-15 scope permissions, deferred/once-only native webhook contact over loopback TCP with a runtime-owned context, and review byte-line empty/final-fragment/binary cases. Private query loans, exact retry/parsing branches, bounded streaming buffers and large future frames also compile; no performance result is inferred.

The canonical `fast` retry on `vmi1264463` completed docs (415 Markdown files / 491 rows), constitution (2,403 Rust files), 16 verifier command-contract tests, formatting, all-target workspace compilation and seven schema byte comparisons. Workspace tests then exited **101 with four failing targets**: the CLI Unix socket fixture, workflow HTTP service, zero-old atomic receive parity and cross-child pack computation caching. Clippy was not reached. The remote terminal result is acknowledged with all recorded custody retired. Earlier worker-supervisor refusals remain negative infrastructure evidence. Native-linkage policy explicitly reports unevaluated without returned build-script outputs; a source constitution exit zero is not linkage proof.

The ensuing source repairs are `c67ac0ba` (short private socket fixture), `7b13c473` (verify exact source snapshot before ordinary event reservation, retain merge-publication and post-reservation custody), `395d2b80` (isolate computation-cache fixture from valid received-pack reuse), and `9e559223` (retain original atomic refusal causes while rejecting successful siblings). The workflow regression uses an unrelated canonical transition with the same source tip: stale-head dispatch reserves nothing, while its exact-head twin reserves once and runs two real jobs in both hash domains. At **`47bac4437712ae6aaf8802f5bcfe64108dcd32b3`**, the complete node library passes **1,814 / zero failed / eight existing ignored / zero filtered**; wire receive tests pass **26/26**; the affected node integration targets pass **59/59**; and CLI unit tests plus the real HTTP workflow campaign pass **959 + 1**, with zero failures, skips or filters. All four earlier failing workspace targets therefore have direct successful revalidation at that source. Jobs 499/500/502/503 are terminal-zero and acknowledged with all recorded custody retired. Original assertions, ignore attributes and protocol pin checks remain intact. These are affected-target results, not a rerun of the complete canonical gate.

The differential lane now builds its named native test through Cargo/RCH and binds the returned executable to its package, test source, host, private output and completed receipt, including the approved isolated rustc-wrapper layout and wrapper-bound sealed delivery namespace. All **27** verifier/host-runner command-contract tests completed at `47bac4437712ae6aaf8802f5bcfe64108dcd32b3`; they intentionally use fake commands and are distinct from native conformance. At that same source the **real Rust differential test executes on the caller against pinned Git 2.54.0**, and canonical E3 reports **100/100 assertions**: six diff, six merge and two merge-base cases, two determinism repetitions and five resource-refusal cells, retaining the three declared divergence profiles. Receipt SHA-256 is `750734aa0be48de23eb5d24829242f38196b5a6be5d4d06d655363bae4737b33`; job 498 is terminal-zero and acknowledged with custody retired. The finite corpus does not establish universal Git compatibility. This session authored the new host runner, so a separate independent reviewer must accept that changed harness and the original `mey1` acceptance.

The earlier differential compilation at `2676c7b7` completed remotely, but controller artifact retrieval required 18.8 GB against 2.9 GB available, withholding its compiler receipt and local execution. Supported same-job recovery used private SSD staging with original identities and limits; its incomplete custody remains retained. The later successful build selects 2.34 MB from an isolated dependency-free source worktree without weakening source, output or resource guards. Its success does not retroactively acknowledge the earlier job or settle its retained obligations.

Subsequent private queue/bundle lint repairs retain ordering, identity bytes, typed refusals and the object cap before discovery insertion. At `ef4f3aa521e4a83df69f4d6debb7da5a0e5d237f`, all **42** index-maintenance binary tests pass with no ignored or filtered cases; six focused forge queue tests also pass, with 351 tests filtered. At `6a790375bb84bfabef3552daa9f1a0aa498f8dc1`, the complete node library again passes **1,814 / zero failed / eight existing ignored / zero filtered**, including actual full-bundle trait reads and exact-cap permitted/refused twins. These later observations do not transfer the earlier wire/CLI/differential results to a different revision.

A new native `fg` build at **`a9d65885fde8a996c229827b3a86e136b2583bba`** completed through strict remote Cargo/RCH. Its exact package/bin/source/host/private delivery binding is checked; binary SHA-256 is `95d06ddd1e10f696f4212df08c0c6d0e11b3e3e0a495cd435afb05f44633f2d1`. Job `30088827368374287` is terminal-zero and acknowledged with all recorded custody retired. Using that binary, canonical `run_all.sh` at **campaign source `1c6f358840c5093edc3999a0f66cb42e06c7ceba`** completes **four of four real campaigns**, one attempt, no failures/skips/unsupported cases: PR lifecycle, issue lifecycle, PR reopen/review/races, and tag lifecycle. The first three execute both hash domains; tag executes 19 assertions including its pinned Git 2.54.0 hostile control. The added PR unknown-pin twin requires empty refused output and byte-identical canonical state beside the existing retained-pin permits. Receipt SHA-256 is `9f5cd297b8b1193cacc5220871b58bb44b50ae738f2aaa01a8b31144cec820d3`. Binary and campaign revisions are distinct and explicitly retained; these successful runs do not establish the original single-revision canonical `fast` acceptance.

The private test-helper refactor at `a9d65885` initially missed 50 sibling call sites and failed compilation; that failed result is retained. `07ceb141` repairs every reported caller. At **`1c6f358840c5093edc3999a0f66cb42e06c7ceba`**, the complete node library then passes **1,814 / zero failed / eight existing ignored / zero filtered** in 274.29 seconds. Job `30088827368374288` is terminal-zero and acknowledged with all recorded custody retired. This executes the repaired helper consumers and deferred once-only test receiver through the existing real node tests. No assertion or ignore attribute was removed.

At that same `1c6f3588` source, focused native admission queue tests pass **seven / zero failed / zero ignored / 336 filtered**, job `30088827368374291`. The complete keep-going workspace/all-target Clippy attempt then exits **101**, job `30088827368374294`, with **24 error records at exactly 12 distinct HTTP/WorkflowWatchReceipt sites**. None of the 22 repaired private test diagnostics remains. Both results are acknowledged and all recorded custody retired. **Correction to the previous handoff:** three of those sites are private (`Profile` and two serving helpers); nine are public (eight serving methods and `WorkflowWatchReceipt`). Calling all 12 frozen public sites overstated the ownership blocker. The private repair can proceed without a public contract change; the nine public sites remain subject to SM-5. No allowance or public signature substitution was introduced. This failed lint result does not qualify the full workspace or dependent targets.

The three private sites are repaired at **`c9c7f873325f02a5eba4c74ece0d6abd59065636`**, preserving every public function signature, service value, credential check and cancellation boundary. Its exact Rust patch SHA-256, `ba6add0ccc94579fbeb6bcc1f2aec1f17294d407632d86fcae01446c3f3888ec`, matches the frozen validation input: base `f57782a379695d1d34467c8cafe86a13ef208da7` plus RCH overlay `d08f1e3409642b8a87ed3f6a79602f4c09198e8723de2c1e79924ac780bcd36e`. All-target node compilation exits zero, job `30088827368374303`. The native all-target test command exits **101**: its unit target reports **1,813 passed / one failed / eight existing ignored / zero filtered**, 381.67 seconds, job `30088827368374304`. The new real authenticated event test passes all 32 deployment profiles under both hash domains, retaining exact permitted bodies and adjacent forbidden/no-disclosure cases. The failure is the existing 4,200-commit history fixture: import staging exhausts its request deadline at `branches/tests.rs:533`. Integration targets did not execute after the unit failure. Both job results are acknowledged with all recorded custody retired. These explicit-overlay observations are not a same-revision canonical `fast` result or independent batch acceptance of the published commit.

The unchanged history test passes its **one isolated rerun**, **one passed / zero failed / zero ignored / 1,821 filtered**, 30.86 seconds, job `30088827368374311`. No deadline, fixture size or assertion was changed. The broad failure remains a failure; run-context sensitivity is observed without proving its cause. The earlier worker-load sample was 10.14 / 10.88 / 10.66; no simultaneous load sample was captured for the isolated execution. The following no-fail-fast integration attempt, job `30088827368374325`, observes **19 passed / one failed** in `guarded_git_daemon`, then ends **137** when RCH loses its managed target directory (`RCH-E330`, `monitor_unavailable`). The last HTTP non-atomic executable reports nine successful cases and one unfinished large-session case. This interruption is separate from the earlier assertion failure and does not establish a completed integration suite. Both jobs are acknowledged with all recorded custody retired.

The first guarded-daemon assertion failure was a stale expectation: the existing [conditional-deletion contract](GIT_COMPATIBILITY_MATRIX.md#conditional-deletion-of-an-absent-ref) requires `stale info` for a present ref's zero-old deletion, including DIV-TA-004. **`282c7427847b5f83361338a06aa92f777b6446e9`** corrects that strict expected byte string while preserving the atomic sibling-abort, typed terminal cause, exact ref state and correct-old permitted-delete assertions in both hash domains. Before the edit, four real pinned Git 2.54.0 Bubblewrap controls confirm its documented unconditional-delete divergence in both formats and both modes. Those controls do not claim byte equality for FrankenGit's refusal. At that exact `282c7427` revision, native `guarded_git_daemon` still exits **101**, **19 passed / one failed / zero ignored / zero filtered**, 11.75 seconds, job `30088827368374329`. The corrected present-ref assertion succeeds; the unchanged next assertion finds the otherwise-valid sibling also receiving `stale info` instead of the expected `atomic push failed`. The single atomic terminal is duplicated across command outcomes; status projection therefore supplies the transaction cause for each command, and the wire layer cannot recover missing cause attribution. This is an unresolved integration failure, not a completed receive repair. Terminal 101 is acknowledged and all recorded custody retired.

Four additional real pinned Git 2.54.0 Bubblewrap controls qualify that diagnosis: an ordinary wrong-nonzero-old deletion receives `incorrect old value provided` in non-atomic mode while its sibling succeeds; atomic mode returns `atomic transaction failed` for both, preserving the present ref and refusing the sibling. Both hash domains execute. Raw stdin and transcript/exit/hash captures are retained in run `git-2.54.0-stale-old-attribution-control.dwz96fPT`. Verified pinned `builtin/receive-pack.c:1980–2020` distinguishes an earlier update failure, which preserves the offender's cause and gives siblings `atomic push failure`, from transaction-commit failure. FrankenGit's current helper uses the third spelling `atomic push failed`. The earlier all-zero controls remain a separate declared DIV-TA-004 case. Initial probe transcript-path/framing errors are retained as harness errors. Neither these upstream controls nor the guarded failure qualify byte parity. Reconcile the phase-specific diagnostic contract and DIV-TA-004, preserving hidden-ref nondisclosure and exact historical replay, before further material receive changes; a per-command witness is not yet an agreed required design. No new divergence, public schema change or further expected-byte edit was made. Owner handoffs 2045–2046 retain that distinction.

The subsequent complete keep-going workspace/all-target Clippy attempt at **`282c7427847b5f83361338a06aa92f777b6446e9`** exits **101**, job `30088827368374338`, with **18 error records at exactly nine public sites**: eight HTTP serving APIs and `WorkflowWatchReceipt`. The three private HTTP diagnostics are absent; no additional error sites occur. Build-finished reports false. Terminal 101 is acknowledged and all recorded custody retired. This is a failed workspace gate, not qualification of dependent targets; public migration still requires the owner's SM-5 disposition.

The separately rerun complete `smart_http_non_atomic` target at **`282c7427847b5f83361338a06aa92f777b6446e9`** passes **10 / zero failed / zero ignored / zero filtered**, 415.84 seconds, job `30088827368374347`. This includes the 4,097-command session under both hash domains, canonical outcome/count checks, original-key recovery, restart, identical retry and reordered-key refusal. Terminal zero is acknowledged and all recorded custody retired. This finishes the previously interrupted executable; it does not replace the failed broad unit run, interrupted integration union, guarded-daemon failure or canonical `fast` acceptance.

The long-history fixture's setup selected the ordinary Database context (15 seconds / 50,000 polls), although [the import contract](LOCAL_IMPORT_BUDGET.md) and both actual CLI import paths select the existing bounded import reservation. **`0865c09ed0b29312a2b176f8c32df39254ccdfe4`** corrects only that setup call and comment. The setup allowance is intentionally larger; production policy, source limits, the 4,200-commit fixture, both hash domains, all assertions and ordinary branch-operation contexts remain unchanged. At base `52ebe2c0` plus exact one-file overlay `0b1043a1fad297f07c194fb00bc542261e0ef127d80da6186e007e4195407672` (patch SHA-256 `130b969f1bd65ef5e06fac1a09f0827fd362f69ce1ac16a02350a2c67cd56f75`), branch/transaction tests pass **13 / zero failed / zero ignored / 1,809 filtered**, strict import-budget tests **five / zero failed / zero ignored / 1,817 filtered**, and full node units **1,814 / zero failed / eight existing ignored / zero filtered**, 231.53 seconds. Jobs 353/355/356 are acknowledged with custody retired. A separate clean-commit run at **`0865c09e`** also passes **1,814 / zero failed / eight existing ignored / zero filtered**, 599.38 seconds, job `30088827368374358`, acknowledged and retired. These different run contexts establish no speedup. The earlier Database-context failure remains recorded.

The following native binary attempt at that commit returns **103 before compilation**: worker 114's source-authority supervisor exits status 9 without a holder completion receipt. Own job `30088827368374359` / `rchw-6279b5d3-ffcf-48d3-96e4-70ff4bb373fe` is terminal one, acknowledged, preparation/execution false and all own custody retired. No unknown holder is cleared. There is no current binary result from that attempt.

**`90bd55fcb69cd61cccfc3ff5d92db08b8941b097`** routes every tag-campaign Git call through the verified pinned sandbox, including fixture construction, protocol-v1 tag listing, protocol-v1 clone and object observations. The old clone/fetch/push interfaces and all 19 tag acceptance IDs remain intact; native init/import stdout and stderr now use canonical capture. The new closed oracle command tests fail **40 passed / five failed** before implementation, then pass **45 / zero failed** after; these fake Git/Bubblewrap tests establish command contracts only. A separate real Git 2.54.0 tag campaign passes **19 / zero failed** using the previously qualified native binary at `a9d65885` and the explicit candidate patch SHA-256 `7d2d2ea0d84b0a121328140aac6f20ac6867b4a832f508843d09164e4aebc78b`. Receipt SHA-256 is `66568070915c12a1660fd0818bf369d76fb2854863a5c4283c0b165aec78cb51`. That mixed-source reference run tests the harness wiring; it does not satisfy final same-source native acceptance. Earlier tag observations used a system ordinary client and pinned hostile control only; they are not retroactively all-pinned evidence.

GitHub records [PR #33](https://github.com/Dicklesworthstone/frankengit/pull/33) externally merged at 16:13 UTC on October 31, head `0865c09e`, merge `162a3ddcecd991a00bf2503df5e62d3521562665`. This merge record is not an independent batch-verification result. Main subsequently adds mapped incremental fetch at `ef0656d1`/`e897651e`, incorporates the unchanged tag fix at `87875187` and the existing documentation correction at `483a4583`. The private integrated source **`2b2100a2def5299267f4b41849e0c12f22fe6eca`** repeats the command-contract selftest: **45 / zero failed**, one attempt, no skipped/unsupported cases or containment errors; receipt SHA-256 `3ea113b5bc6a8d490ddb4395e54ef698b122bc9e665ec295a85df54857d0452c`. This remains fake-command evidence.

The actual native `fg` build at that exact clean `2b2100a2` source ends **137** on worker 122, job `30088827368374362` / `rchw-ac0c59b3-dd4b-46ac-acf8-e28f9354d69c`: the active managed target directory disappears during Asupersync compilation, producing `RCH-E330` / `monitor_unavailable`. RCH's zero free-space reading is from that failed directory observation, not proof of disk exhaustion; its last reported peak output is 572,506,112 bytes under the unchanged 10 GiB growth reservation and 10 GiB protected floor. No Cargo completion receipt or executable is returned. Terminal 137 is acknowledged and all recorded custody is retired. The four dependent same-source native campaigns therefore **did not run**. No cleanup attribution, local fallback, guard waiver, stale-binary substitution or further blind rebuild is used. The earlier 19-assertion tag reference, committed `0865c09e` node result and failed build remain separate evidence. Required current native acceptance stays open under AGENTS section 15. Main has since reached `bc10f8e1` with independent queue, MCP, backup and other work; no earlier result qualifies those later changes.

On renewed work, current main `60e46c47` is integrated at **`fb813139d1f98e2be6866cd8f8cd05fb7707e635`**. Fresh worker 115 telemetry supports a normal narrow binary build without a guard override. Job `30088827368374387` / `rchw-368e9c6c-3faa-4dfb-b66d-6a03e95c6dd9` reaches dependency compilation, then its active managed target also disappears during Asupersync compilation. Its last reported peak output is 574,218,240 bytes. The caller returns **one**; the recovery record has returned 137, but the journal remains **running/finalize, unacknowledged, with all recorded custody still retained** after a source-lock supervisor status 9 and missing holder-completion receipt. There is no qualified executable or current six-campaign result. The implementation worktree stays clean and frozen at `fb813139`; no replay, forced ownership clearing or source movement is used. This unresolved custody is distinct from the acknowledged, retired job 362.

The subsequent **November 1 UTC** qualification attempt uses a separate immutable worktree at **`7d62e0e6478fa9bcc45edbc5e841affde76df1ab`**, one compiler job, debug information disabled, the pinned nightly, locked dependencies and an invocation-unique source/target. Worker 114 admits job **`30088827368374437` / `rchw-ccaa50ab-f3bc-4256-8fee-7e1e197e4ad8`**. Compilation passes Asupersync and reaches FrankenSQLite core and FrankenGit storage crates, but ends **137 at the external one-hour deadline**, after 3,607,750 ms. Deadline observations report 881,659,904 peak output bytes and 722,001,920 peak growth bytes under unchanged 10 GiB growth and 10 GiB free-space limits. No executable or completed Cargo success receipt returns; the six prepared native campaigns **do not run**. This new terminal result is acknowledged, with source/tree/pair custody retired. It does not acknowledge old job 387, whose separate source remains held.

GDB observes the exact owned compiler in LLVM 23.1 local ThinLTO, processing nested ScalarEvolution/PHI expressions; it detaches successfully without changing host tracing policy. This locates a long optimizer phase, not an established infinite loop or compiler bug: the default build subsequently advances beyond Asupersync. [Cargo documents](https://doc.rust-lang.org/cargo/reference/profiles.html#lto) that explicit `lto="off"` disables the local LTO permitted by the default `false`. A separate same-source candidate using only that additional profile override is refused **103 / `RCH-I003` / no free slots before compilation**. Its build/runtime behavior and performance remain untested. No repository profile, timeout, test, storage floor, dependency or public contract is changed. Read-only cache preview finds no eligible removals in its scanned roots, and checked worker ballast pools have zero releasable bytes; no cleanup or capacity override is performed.

At `7d62e0e6`, the existing checker compiled at `3f2ce508` has byte-identical checker source and validates **422 Markdown files / 491 registry rows**, then **2,512 Rust source files**, with exit zero. Native linkage explicitly remains unevaluated without returned build-script outputs. Offline pinned Git 2.54.0 source and binary digests also verify; that alone is not a live tag campaign. Raw build/diagnostic output, exact terminal journal, refusal and SHA-256 index are retained at `/data/tmp/frankengit-gap-work-20261030/7d62-native-evidence.json`. Original `.4.26` acceptance remains **in progress**: no current canonical `fast` zero, no current PR/issue/tag campaign result, no test changes or weakened assertions, and no batch gate or closure. The concrete next attempt is the documented LTO-off recipe after normal worker admission becomes available, followed by qualification and the six original campaigns. These failed attempts earn no delivered-capability credit.

The existing scoped-event campaign executes real native CLI, HTTP and MCP calls in both hash domains: **five / zero failed**, first at campaign source `fb813139` and then with the cleanup candidate below. Canonical frame parity, independent grants/refusal twins, restart/append/stale pins and owned service drain execute. Both runs use the separately qualified binary at `a9d65885`, so they are **mixed-source diagnostic references**, not current native acceptance, indexed O(limit), live PR hidden-ref coverage or complete `.4.35` proof. The second receipt SHA-256 is `03a7d7a85820d6de50ac88fe185a8e9d1642adbbb1c5afbcb533f31ce7e610e5`.

**`164d8471c4f68a3eafa3eea09e42f8d01849d4d8`** fixes a concrete shared-harness defect tracked as `frankengit-tempdir-subshell-cleanup-1hsm`: the documented `work=$(fge_tempdir NAME)` allocation changed only a subshell's array, leaving the parent without cleanup ownership. Validated allocation basenames now survive through private per-run state. Successful disposable scratch is removed; registered artifacts, explicit preservation, failed runs and `FGE_KEEP_TEMP` retain their work and report it. Invalid registry names and changed work-parent/leaf symlinks fail before pruning, and removal failures become non-pass results. Its scope is caller E2E scratch; RCH target lifetime remains outside this change.

At that clean committed `164d8471` source, mechanics pass **95 / zero failed** and the existing planted-negative selftest passes **162 / zero failed**, with no skips/unsupported cases and completed containment. Eight real child-shell modes inspect the filesystem and terminal record after exit. The full red test input reports 84/11 before implementation; the original 52 mechanics assertions remain. The full harness profile is still **failed**: candidate base `fb813139` plus exact patch SHA-256 `7944cdae2e855f1fd4f1fcd51259cddd670c1a74bd96a5f826e2cd4da0077047` reports **169 passed / two failed**; unchanged `fb813139` reports **126 / two failed**. Structured comparison preserves all 128 original outcomes and the exact two `FG-000A-PORT-019/020` findings against existing Python/Git drivers, while adding 43 passing checks. No gate exemption, assertion suppression or scope narrowing is introduced. The native event reference also confirms its registered summary and command journal remain readable after successful cleanup. The initial batch-review handoff was withdrawn to **in_progress** after finding the additional failure path below; neither handoff nor this component evidence grants accepted-capability credit. `.4.26` remains in progress.

The follow-on review finds that zero-assertion, duplicate-ID and outstanding-obligation failures are classified after the old pruning point. The initial fix could therefore delete their scratch before reporting failure. The implementer openly withdraws the handoff, preserves the earlier observations, and adds five child modes for zero-run, skip, unsupported, obligation and duplicate cases. The expanded pre-correction input reports **116 passed / nine failed**; **`acd4215a`** moves pruning after complete terminal classification and makes removal errors update that classification. At clean committed **`3b203eb0325803942ed8160a87067775d335031f`**, mechanics report **125 / zero failed**, the planted-negative selftest **162 / zero failed**, and the full profile **199 passed / two failed**, with all 128 baseline outcomes unchanged and all 73 added checks passing. The two original portability findings remain non-pass; no full-profile green is claimed. The corrected component is returned to **batch_pending** with original acceptance mapped for an independent verifier. It remains unclosed, and the original `.4.26` acceptance is unchanged.


Further real child execution at `4366cf8c505c339d7e933a84b12625371f845aff` finds two additional allocation defects: an accepted trailing-dot name becomes a forbidden `..` retry name, and simultaneous callers can share a directory and overwrite each other's payloads. `1hsm` is returned to **in_progress**, preserving the earlier handoff and failures. **`ef75e564`** introduces exclusive Bash reservations in private run state; **`9abb11151aa95d117d0fb1a71eb0471c8512879d`** preserves the original filename-length budget by placing unchanged candidate basenames in a separate guarded claim directory. Reservations cannot be reissued; existing files, broken symlinks and unexpected parent failures preserve data and report their outcomes. No new dependency, production authority or deletion scope is introduced.

The pre-fix expanded test reports **128 passed / nine failed**. Atomic `mkdir` alone still reports **132 / five failed**: retained syscall diagnostics show the installed uutils 0.10.0 returning zero after four non-parent `mkdir` calls receive `EEXIST`. This is an observed local-tool behavior, not a FrankenGit engine or performance claim. A subsequent test catches the implementer's own prefixed-claim filename-length regression (**151 / five failed**); the separate claim directory corrects it without amending away that history. At clean committed **`9abb1115`**, mechanics pass **167 / zero failed**, and the original planted-negative selftest passes **162 / zero failed**, with no skipped or unsupported assertions and completed containment. New cases inspect actual post-exit filesystem state, including four fixed rounds of sixteen owned and joined allocators with distinct paths and isolated payloads. A seeded prior reservation tests retry exclusion; it is not a real crash-durability proof or hostile-code sandbox.

The full profile at **`9abb1115`** remains **failed: 241 passed / two failed**. All **201** baseline assertion outcomes at untouched `4366cf8c` (**199 / two failed**) are unchanged, and all **42** new assertions pass. The same `FG-000A-PORT-019/020` Python/Git findings remain; no gate is narrowed or exempted. Profile receipt SHA-256 is `a0c385e1953358b83e42c38f233897363f86d046aeb28992faae5a53109bce9b`; selftest receipt is `eb21f861395830426b27fca13d8d1aee5e3b47d1801cc57a8b23d16909281944`. Raw stdout/stderr, red cases, syscall traces and the structured baseline comparison are retained under `/data/tmp/frankengit-gap-work-20261030/`. Comment **5821** maps every original acceptance condition and returns the component to **batch_pending** for independent review; it is not closed. PR [#34](https://github.com/Dicklesworthstone/frankengit/pull/34) was externally merged at `ec56ae6a`; that merge is not independent acceptance. Subsequent main/master `7ad7a245` contains additional peer workflow code outside this execution. The original `.4.26` acceptance and unacknowledged job 387 custody remain unresolved.

**`883dc7bf71466c2154f34ab5915d25d141df84d3`** begins the source-discovery repair for six tracked artifact-module Rust files hidden by the broad generated-output ignore. Root-only exceptions expose them to Git and repository-root `rg`, but the installed `rg` 14.1 still omits them from scoped searches. **`665bc3925f79b2d2933a40d1549282b67d3b73bc`** completes that same repair with three source-parent ignore overrides: all six files appear from repository and `crates` scopes, and all four node/two CLI files appear from their package scopes. Git confirms all six unignored while generated root/crate/E2E artifacts remain ignored. The failed initial scoped checks are retained; no global tool replacement or runtime Rust change was made.

Two intervening attempts on worker 126 stopped before compilation at a source-lock supervisor refusal; their own terminal records are acknowledged and retired, and no unknown holder was cleared. The alternate worker was used only after a fresh read-only observation established capacity above the unchanged growth and free-space requirements. Earlier infrastructure failures remain separate from compiler and runtime results.

Main independently incorporated the code repairs through `d943e9a5` by observed revision `fb3394c3`; its additional queue and incremental-bundle work is outside the older executed results above. PR [#32](https://github.com/Dicklesworthstone/frankengit/pull/32) merged an earlier head, `ef5ab2ba`, and is a historical integration record. The shared checkout, peer work and managed build targets were preserved.

The controlling gap remains accepted capability. `.4.26` stays **in progress** until one current `fast` lane exits zero with counts/replay, the real PR/issue/tag campaigns execute at that same revision, and an independent batch gate accepts the result. The frozen public HTTP/WorkflowWatchReceipt interface migration and the phase-specific atomic diagnostic contradiction are routed to their owner under AGENTS SM-5 and section 15; signatures are not redefined merely to silence lint. Authoritative `br stats --no-db --json` at 17:31 UTC reports verification debt **51/52**, with **37** unassigned ready items. The later bounded Bash-only `1hsm` claim consumes that spare slot (51 to 52); handing it to batch review does not drain verification debt. Wrapped triage and the leading original acceptance were rechecked before that choice. The missing stable native target, current gate evidence and independent-verifier requirement still control broader work. No broad checklist row below is promoted to WORKING, and neither `full` nor `release` is qualified by these component results. Raw follow-through streams, terminal receipts and the user-requested granular execution checklist are retained at `/data/tmp/frankengit-gap-work-20261030/`.

### Operator interoperability follow-through — November 1

The connected module profiles exposed a real product join failure: JavaScript backup export, verification and restore rejected the mandatory transport/checkpoint fields emitted by native Rust. **`0da4aee5`** and **`197bb26b6c1abacf870af1d1143dc4b2249de8b5`** validate the complete versioned envelope, share that validation across the adapters, and preserve signature, approval, identity, resource and publication checks. Checkpoint observations grant neither freshness nor authority. New real-native tests create canonical issues, export/verify/sign/restore them and read the restored state through Rust in both hash domains. Explicit test-only schema peers now match the Rust renderer; they remain separate from live evidence.

**`65cbd20d`** connects the existing pinned Node verifier to the discovered E2E runner and forwards its once-built `FG_BIN` to the existing native child tests. The same verifier now discovers the three previously omitted root supervisor test files. At clean source **`197bb26b`**, the complete **251-file** campaign exits zero: operator **5,126 passed / zero failed / four skipped** out of 5,130; scripts **1,493 passed / zero failed or skipped**. Both owned Node process groups are quiescent. Controller regressions retain a planted assertion failure and reject an exit-zero command with no test corpus. The Node pin remains `tests/node-version`, 26.8.1; no second controller, dependency, timeout widening or retry workaround is added.

These are **mixed-source diagnostic results**: JS and harness source `197bb26b`, qualified older Rust binary `a9d65885` with SHA-256 `95d06ddd1e10f696f4212df08c0c6d0e11b3e3e0a495cd435afb05f44633f2d1`. Four optional Git 2.47.3 oracle skips earn no coverage. A separate bounded diagnostic executes the actual remote issue CLI against real Rust HTTP in both domains: creation, original-key recovery, stale refusal, permitted successor, canonical issue/event readback and owned drain. It establishes no new product defect. Terminal refusal advances the head/snapshot while leaving issue state and events unchanged; the diagnostic's initial whole-page equality assumption was corrected explicitly. This is neither every-entrypoint live coverage nor current native, browser, differential, D10, `fast`, `full` or release acceptance.

The first `65cbd20d` campaign's five operator failures and `0da4aee5` campaign's 108 script failures remain recorded. Two earlier fixture fetch failures are still unexplained; bounded probes did not reproduce them, and no speculative production retry/header change was committed. Initial miniature scratch was pruned before diagnosis, but raw red TAP survived and failure retention was corrected. Raw streams, predeclared file hashes, failed probes and the granular execution TODO remain under `/data/tmp/frankengit-gap-work-20261030`; final campaign artifacts are `/data/frankengit-targets/noble_operator_wiring_197bb26b`.

Published main `4234e97d` is integrated at **`00a4a9755b01c5860069fec344fa7838b1c561f8`**. Scripts, tests, checker source and the lane registry are byte-identical to the tested `197bb26b`; the executed result remains attributed to that tested source. Comment **5825** maps all five original `.4.59` conditions and leaves it **in progress**, including the missing same-revision build, complete entrypoint matrix, missing-route negative and typed version refusal. `.4.26` is now **blocked** on actual native admission/custody: the 7d62 selection remains unacknowledged, while the separate 8589 job is refused by the disk guard before Cargo and retires its custody. The LTO-off recipe has not compiled. Old job 387 remains separately held; no local-build bypass, guard waiver, forced unlock, self-close or independent batch acceptance is claimed.

**Live issue and runtime continuation:** `2425a1a37d8fc42c6e78d244c2cb252c0b9c5a92` adds a discovered real remote-issue HTTP campaign using the existing owned native service lifecycle. It drives all eight actions in both hash domains, checks canonical Rust issue/event state, stale refusal beside its current-version twin, original-key recovery, independent outcome grants and service drain. The same Node pin now supplies a typed exit-3 mismatch and an explicit identity-only command. Installed Node 22.2.0 and 22.22.1 both refuse before corpus work; 26.8.1 identity succeeds. This identifies admitted runtimes without claiming a causal replay of all historical unsupported-runtime failures.

At clean **`1acb74740eec9b6eb69fef08187b8c71de49557d`**, the complete **252-file** campaign exits zero: operator **5,129 passed / zero failed / four skipped**, out of 5,133; scripts **1,494 passed / zero failed or skipped**. The discovered live issue suite separately reports **nine / zero failed**. Both module groups are quiescent and both E2E terminals report containment `ok`. Root receipt SHA-256 is `04f07f32ff332762fa2759f23023e45d1eab7f04557172f39e8774a7ec141d22`; artifacts are `/data/frankengit-targets/noble_operator_wiring_1acb`. These remain **mixed-source diagnostics using qualified older native `a9d65885`**, with four optional Git-oracle skips earning no coverage.

The first `2425a1a3` campaign remains **failed**: operator 5,125 passed / one failed / four skipped, scripts 1,494 passed. Its redirect peer saw zero requests; the selected port was not retained. A separate real control proves a concrete fixture hazard: this host allocates ephemeral ports from 1024 through 65535, including Fetch-forbidden ports. Port 6000 receives zero requests with `bad port`, while the 6001 twin receives one. `1acb7474` shares bounded test-only allocation across the GitHub pull peer and issue fixture, retiring forbidden selections before publishing a URL. Regressions first report one passed / two failed; the affected focused set then reports **86 / zero failed**. Original redirect/contact/mutation assertions remain; there is no production retry or connection-header workaround. Older failures without retained ports remain unexplained.

**`6bc8747b219e972a32e10b8164eb9f9bd0e2f46f`** adds the required project User-Agent to PR publication, with **129 / zero failed or skipped** at that clean source. A bounded native diagnostic also executes PR open/update/stale-close refusal/close/reopen, original-key recovery and Rust readback in both domains, using source fixtures checked by sandboxed pinned Git 2.54.0. It does not cover candidate review/merge/fast-forward or establish Git conformance. The probe's initial oracle-directory and close-metadata assumptions were corrected from owning code; all failed inputs remain in the existing TODO/raw evidence. Scripts/tests differ from full-tested `1acb7474` only by this separately checked two-line header/assertion change after integrating published `4385b0cf` at `b3baa680d4e0f79c96a221ab7eb6291aefb3bd29`.

The strict-remote native attempt at `2425a1a3`, job **30088827368374467** on `hz4`, ends **120 before Cargo**: free 20,284,063,744 bytes cannot cover the unchanged 10 GiB growth reservation plus 10 GiB protected floor. Its acknowledgement and source/tree/pair retirement are all true; old jobs 387 and 7ba remain separately held. Two earlier local invocations failed option validation before admission. No compiler result or current native campaign is claimed; the LTO-off hypothesis remains untested. [PR #36](https://github.com/Dicklesworthstone/frankengit/pull/36) was externally merged at 05:50:14 UTC, merge `cee6b12bd81fb6b692ec342d8d4a6efb02fa60fd`, head `8377a38b`; that is not independent batch acceptance. Comment **5826** maps the continuation to every original `.4.59` condition. It remains **in progress**, including the absent full operator frontend/matrix and same-revision native qualification; `.4.26` remains **blocked**. No condition is moved to a follow-up or self-closed.

**Shipped issue-client integration and native search repair:**
`aefb787f190697e63442963ec0a4ac63f92f5fc2` corrects a real native routing
defect exposed by `forge_issues.mjs`: read-only issue search rejected a POST body
coalesced with its headers, and inherited mutation quota/writer classification
from the method heuristic. Parsed issue operations now distinguish body intake
from mutation; search uses the existing read quota without a writer permit.
GET-body and search-idempotency-key refusals remain. New real embedded/TCP
regressions cover buffered and `100 Continue` split requests, occupied writers,
independent quota exhaustion and unchanged authority in both hash domains.
These Rust tests still require execution and independent batch verification.

The existing discovered issue campaign now includes the shipped `IssueClient`
through `forge_issues.mjs`, all seven mutations, exact-record status/retry,
denied-write uncertainty and permitted exact retry, native Rust readback, and
list/history/search continuation. `9b6313c771cd4b3b2639f7bea1197c20deaeb902`
corrects a pending probe expectation from the retained-basis contract: ordinary
publication preserves a selected historical view; an unknown pin refuses.
No production snapshot policy changed. Node issue requests now identify the
project while preserving client headers, redirect policy and cancellation.

At clean `aefb787f`, focused JavaScript checks report **47 passed, zero failed or
skipped**, and the unchanged-source docs checker exits zero with **427 Markdown
files / 492 registry rows**. The header assertion failed before repair. Actual
older native `a9d65885` executes the seven forge mutations/recovery/grant twins
in SHA-1 before search fails. An exact-body control returns **buffered 400 /
split 200**; a separate CLI control confirms retained-history success and an
unknown-pin 409. These are diagnostic controls, not repaired-native acceptance.
The initial event comparison incorrectly expected HTTP to repeat the CLI's
per-event issue number; owning serializers justify explicit number validation
plus comparison of every remaining field. All failed runs remain retained.

Frozen `aefb787f` underwent strict remote syntax qualification with a fresh
private target. The first worker refused **103 / no slots before Cargo** after
capacity fell. The separate normal `hz4` job **30088827368374473** reached
`fgit-node`, then exited **101** because transfer filters omitted tracked
`trusted_workflow/artifacts/inputs.rs` and `logs.rs`, producing E0583 and
derivative E0599 errors. This incomplete remote source is neither a valid source
failure nor a successful gate. Its terminal acknowledgement and source/tree/pair
retirement are all true.

A supported private `.rch/config.toml` in the new frozen `9b6313c7` build worktree
anchors only `artifacts/` and `artifacts/**` to the repository root. All other
entries in the 80-pattern exclusion list remain identical. A real rsync dry run
selects all **2,579 tracked Rust files**, including both missing modules, while
secret files and root generated outputs remain excluded. Effective-config
comparison confirms exactly two changes; config lint reports no errors or
warnings. The config digest is
`23c22f55b48a447afda68dbef0c82bed4d3dac2261e985a6721646a258b0ac0c`.
This is a local source-selection correction, not a global RCH edit or worker
transfer/compiler result. The follow-on strict check refuses **103 / RCH-I002**
before Cargo under critical disk/I/O pressure. One job, debug/LTO disabled,
normal disk/deadline guards and strict source receipts remain in force. No
native executable, new Rust-test execution or repaired end-to-end success is
claimed. [Draft PR #37](https://github.com/Dicklesworthstone/frankengit/pull/37)
contains the concrete change; `.4.59` remains in progress and `.4.26` blocked,
with original acceptance and old custody obligations unchanged.

**Native PR and compiler follow-through — November 1, 13:43–14:37 UTC:**
`c36bfaf1b39b4ce3e4d3bb1c1f9dd827ad626677` adds a discovered actual PR operator
campaign for all six form-only commands in both object formats. Its **15
assertions complete with no failures or skips** against older native `a9d65885`:
canonical Rust metadata, discussion and complete ref maps; original-key
recovery/replay; stale/current twins; independent outcome/code grants; divergent
refusal and permitted exact fast-forward; and native service drain. Sandboxed
pinned Git 2.54.0 checks fixture integrity and both ancestry predicates. Removing
the real native PR deployment switch makes the affected CLI fail with HTTP 403;
SIGTERM after publication leaves an incomplete campaign, clean native drain and
no owned process group. These controls do not qualify a newer Rust executable.
The first candidate's incorrect JSON assumption for the native textual ref
listing was corrected to a strict count/order/unique/native-width parser; raw
failure evidence remains.

The source-complete `9b6313c7` node test check reaches a real E0432, repaired by
`9ace51976726687c7c870eaed0bd69e3fcff2bf6`: an existing workflow-input test imports
its configuration from the actual public module rather than a nonexistent root
export. A subsequent worker source-lock supervisor terminates before Cargo;
its retained-ownership diagnostic and separate local retirement flags are both
preserved without inferring remote custody discharge.

Independent `hz4` native job **30090342971736083** compiles the node, then exits
**101** at two actual CLI errors. Every worker source entry (**4,824 files /
71,746,935 bytes**) matches frozen `9ace5197` by SHA-256, size and executable
mode; all 2,579 tracked Rust files are present. Its acknowledgement and
source/tree/pair retirement are true. No executable or prepared native campaign
is claimed. `b1a28f23ea05abdeb1bd6508e45f07e0c943d844` corrects historical read
fences through existing public request liveness/cancellation APIs and maps cell
lifecycle refusal to the existing typed snapshot boundary, preserving authority
privacy, final-head fences, all assertions and shutdown handling. Requalification
of these repairs remains required. Original `.4.26` comment **5828** records the
evidence without changing acceptance, status or ownership.

[PR #37](https://github.com/Dicklesworthstone/frankengit/pull/37) was externally
merged at `c16c97145c11facca51d59ba8e02f4031555b742` at 13:48:32 UTC. Published
`81c628a0` is integrated on the follow-up branch at `7138b74a`. Its newer issue
locking/import work is outside frozen `9ace5197` evidence. Candidate review,
reviewed merge, the complete operator matrix, current native/default-profile
fast/full/release gates and independent acceptance remain open.

The next combined node/CLI syntax preflight at `6e710383` admits **no job**:
no fresh worker clears the unchanged growth reservations plus protected floor.
Its orchestration stops before Cargo; no local fallback, guard waiver or stale
artifact substitution follows. The current private worktree has the same
declared source-preserving transfer configuration, ready for a later stable
verification cut. The failed native build is fully retired, while the earlier
uncertain source-holder observation and old custody obligations remain separate.

At frozen `495541419f0d295b5b0e6972be9e38fd8495b8a4`, fresh normal capacity on
`hz2` permits the combined node/CLI **all-target syntax check**. Job
**30090342971736092** completes Cargo and RCH with exit **0**, acknowledged,
with source/tree/pair custody released. Every full-receipt entry (**4,850 files /
152,005,256 bytes**) matches local SHA-256, size and executable mode; all
**2,584 tracked Rust files** are included. Receipt root:
`83fcf4049743a5a2ff947b9b8c563b1c0b8f297b90b304f2d60125a02cc3056c`.
This checks the repaired consumers and test compilation, not test execution or
a native binary. The follow-on native preflight admits no job: the warm worker
has 19.66 GiB free against the unchanged 20 GiB growth-plus-floor requirement,
and no other fresh eligible worker exists. [PR #38](https://github.com/Dicklesworthstone/frankengit/pull/38)
contains the follow-through and was externally merged at
`b2371e895b21318f47507c51cef2923cf7c48159` at 15:08:08 UTC. Original Beads
`.4.59` and `.4.26` comments **5829** and **5830** retain the complete acceptance
conditions. Current-native campaigns and independent acceptance remain open.
No default-profile or full/release result is implied.

**Exact-candidate operator follow-through — November 1, 20:11–20:47 UTC:**
`3e0fc1c178d53fce5ff177b894b20c43b17b70d6` connects the four remaining
`remote_pull.mjs` candidate actions to the existing native campaign.
`841861beed0f5bee8238756e22a8b7f5063f67a9` connects real review snapshots and
candidate capture/inspection/drafting/staging to the same sender. Live intake
exposed a production defect: native HTTP emits raw Git OIDs, but the review
snapshot reader rejected them as `invalid_review_oid`. The repair qualifies only
known network fields using the explicit selected hash domain; retained captures
still require qualified identities. Scope, snapshot, ordering, exact counters,
ref bytes and all existing refusal checks remain. Both read clients also now
send the required project User-Agent; actual socket assertions failed before
the repair. No Rust wire, public API, dependency or gate change is involved.

At clean `841861be`, the predeclared twelve-file focused corpus completes
**533 passed / zero failed or skipped** under Node 26.8.1. **Oracle-profile
correction (November 1, 23:46 UTC):** the candidate fixture honored the pinned
sandbox override, but the resolution fixture hard-coded host Git and ignored
it. The earlier statement that the entire corpus used sandboxed Git 2.54.0 is
withdrawn; the observed focused-test counters remain. Original Bead correction
**5832** and the corrected PR #40 description preserve this reporting error.
Separately, the existing central E2E runner completes **27 assertions,
zero failures or skips**, both hash formats, all three entrypoints and normal
native drain. The binary remains **older native `a9d65885`**, SHA-256
`95d06ddd1e10f696f4212df08c0c6d0e11b3e3e0a495cd435afb05f44633f2d1`.
This is mixed-source diagnostic evidence, not newer Rust qualification. Root
receipt SHA-256: `622cf899619ddbf8bc2868b7206e8e52348521790ee6c5c4c29818c597684678`;
raw artifacts: `/data/frankengit-targets/noble_operator_pull_packages_bound_841861be`.
The lane checks independent reviewer/submitter grants, stale/current review
streams, missing/withdrawn approvals, exact method refusal/permitted merge,
original-key recovery without the saved bundle, independent package pins,
unchanged state before explicit publication and exact final ref maps.

The raw-wire regressions fail in all four new both-hash/open-or-merged cases
before repair. First-run campaign mistakes are retained: invalid credential
scope order, an incorrect merge-actor expectation for `last_metadata_actor`,
and an incorrect qualified-OID expectation for the native candidate report.
The first focused header run used the fixture's default host Git; it earns no
pinned-Git credit. The attempted correction through the override covered the
candidate fixture, but missed the hard-coded resolution fixture; the whole-run
profile claim was therefore still incorrect, as recorded above. Removing `--allow-source`
proved an ineffective candidate-route negative: the complete lane still passed,
and this earns no negative credit. Corrected native deployment controls remove
`--allow-pulls`: both read entrypoints refuse 403, while restored permitted twins
complete against the same unchanged canonical repository. Cancellation after
actual approval yields an incomplete driver and normal native drain with no
owned process group. These bounded controls do not qualify current Rust.

Newer peer received-pack restart code on published `e3d269b5` is outside the
older executable's evidence. Under the replacement contributor contract's
development limits, current native build/test/default gates belong to the
independent batch lane; no implementer Cargo build or test was started. Original
`.4.59` acceptance remains open for the full entrypoint matrix, conflict
resolution/squash breadth, same-source native execution and independent review;
`.4.26` retains its complete original fast/native/custody requirements.

**Resolved-content and oracle follow-through — November 1, 23:38 UTC:**
`ca7e90a7` connects genuine conflict resolution to the existing discovered
operator lane. At clean `cf2f1a174198d84ab25cd5b07d30ffa19cc5bd91`, its final
**43 assertions complete with zero failures or skips**, containment OK and no
outstanding obligations. All prior 27 assertions remain. Four new hash/method
cases resolve an actual content conflict to explicit binary bytes and executable
mode, independently check every new Git object and commit/tree/parent identity,
preserve the sibling and original conflict package, and require complete ordered
unique Rust ref reads. Revoked source-read grants refuse 403; restoring them
permits the same package. Missing approval refuses before independently reviewed
merge-commit/squash publication and original-key recovery. Canonical Rust file
reads confirm the exact published binary bytes and mode. Root receipt SHA-256:
`677e02a7ccc64c08edb58ab42819dbd42cd345a4dc551551f0552914359d8844`;
artifacts: `/data/frankengit-targets/noble_operator_resolution_grant_bound_20261101`.
The binary is still older native `a9d65885` with the digest recorded above; this
does not qualify newer peer Rust code or general merge compatibility.

`94ed91251f55f0e348d9b39cb8bce71512873395` repairs the fixture integration that
caused the earlier oracle-profile reporting error. Both candidate and resolution
fixtures now verify the existing repository `git-2.54.0` pin/receipt and invoke
only that binary inside Bubblewrap, with private fixture bytes and explicit
commit metadata. Ambient Git and executable overrides are removed; original
per-command deadlines and output bounds remain. Two missing-oracle tests first
fail against an inert ambient-command sentinel, then require refusal before that
sentinel and cleanup of owned temporary directories. At clean `94ed9125`, the
predeclared **15-file corpus completes 654 tests, zero failures or skips**. This
is the enforced fixture profile; it does not retroactively qualify the earlier
533-test run. Raw output and the file/hash input list are retained under
`/data/tmp/frankengit-gap-work-20261030/enforced-oracle-focused*`.

Cancellation at `94ed9125` after successful native resolution leaves an incomplete
driver, two normal native service drains and no owned process group. No production
adapter defect surfaced in the new resolution cases. PR #40 was externally
merged at `351dfd2c987baf5483d5964401d8eb679013a92d`; the extension follows on a
separate branch. The original full operator, same-source current native,
default fast/full/release, independent review and old custody conditions remain
open. No Bead closure, gate relaxation or new production dependency is implied.

### Wave 0–1 remediation snapshot — 2026-11-11

Following the 2026-11-11 reality check against baseline `dabc375df279d8ccced553b0f88c3f1684852072`,
Wave 0 and Wave 1 landed directly on `main` (per explicit owner authorization under
[AGENTS.md](../AGENTS.md) §13) and were independently verified and gate-closed
through `1222893751c398bce06ee4980fd40dc770fa7519`:

- **Verification debt drained & workspace compilation restored (`e48202fd`, `12228937`):**
  40 previously pending Beads were independently verified and closed (with 4 defective
  slices returned to `rework` with exact diagnostics), cutting `verification_debt`
  from `52/52` to `10/52`. `fg-mcp` double-compilation was deduplicated via
  `fgit_cli::mcp` (`e970c06c`, `8e6c8f3b`; `fgit-cli --lib` 523/523 and `--bins`
  835/835 passing), and `cargo fmt --all -- --check` exits `0`.
- **macOS (`darwin/arm64`) verification parity (`a7c9eac3`, `818c0771`, `436a547d`, `eaff7251`):**
  `scripts/tests/verify_test.sh` (67/67), `scripts/tests/bv_compat.sh` (8/8),
  `scripts/e2e/suites/oracle/oracle_selftest.sh` (68/68), and all three local JS
  profiles (`scripts` 1,583/1,583, `browser` 4,278/4,278, `operator` 5,169/5,169)
  pass with zero failures on Darwin.
- **DSR manifest, artifact hygiene, and constitutional sync (`1a326b70`, `34a74caa`, `489a8582`):**
  `ops/dsr/frankengit.yaml.example` aligns `act_job_map` with `docs-integrity` and
  enumerates the 4-target matrix; 185 patch-transport debris files were inventoried
  in `registries/artifact_inventory.tsv` and removed under owner approval; and
  [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md),
  [`docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md`](ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md),
  `registries/dependency_policy.tsv`, and [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](NEGATIVE_EVIDENCE_LEDGER.md)
  (`NEG-001`..`NEG-046`) are reconciled on Asupersync `0.5.0`, FrankenSQLite `0.4.10`,
  `sqlmodel-frankensqlite 0.5.0`, `ftui 0.10.0`, Owner Decision D1 (pure-Rust stack),
  and Owner Decision D4 (`psm 0.1.32` stack-probe carve-out). Both
  `./scripts/verify.sh --no-artifact docs` and `./scripts/verify.sh --no-artifact constitution`
  exit `0` at `cb36aafb`, while `full` and `release` continue to return dormant
  exit `3` until their remaining implementation and native-asset gates close.

## 3. What has improved since October 21

**Moving-head workspace evidence at `01c89ae7cd9ff454f803cefd00cbca21cd558034`:**
the existing native lifecycle now retains local edits across an explicitly leased
upstream bundle update, obtains a canonical refusal for a separately staged stale
proposal, acquires the actual next native source package, and reviews/applies
refresh before a fresh publication. Both hash domains exercise disjoint CRLF/no-
final-newline merging, independent executable-mode composition, an explicit local
deletion choice against upstream binary content, old approval/editor-image
refusals, exact pack identity, Rust readback and historical outcomes-only recovery
after terminal files are moved aside. Original workspace/unselected files survive;
remote unselected siblings remain canonical.

Two existing native suites execute **35 assertions, zero failures or skips**,
retaining all prior 29 IDs and adding six refresh observations. Artifacts:
`/data/frankengit-targets/noble_refresh_final_20261102`; receipt SHA-256
`b641cd47c2571ed8e71878d2d32a3d4499e516a45c140520ccc252e637c7da02`.
The supplied binary remains older `a9d65885`. Cancellation after the refreshed
commit leaves an incomplete driver, two normal service drains and no owned group;
fresh Rust reads retain the merged executable bytes and upstream sibling.

The five-file reference suite is separately **153/153 tests** at
`1ef71eef7853bd50f926b282b1fcff278860f0d6`, whose scripts/native inputs match the
native-tested source. Its earlier **152/153** result failed because the Git oracle
inherited an unavailable linked-checkout Git directory; the private explicit-format
fixture preserves every comparison. Earlier native probes correctly refused a
create-only import used as an update and an index built before a canonical refusal
advanced authority. Those failed receipts remain retained. No production refresh
defect was found or production semantics changed; this is native verification
coverage for previously fixture-only joins. Complete current-native, whole
operator and independent acceptance remain open.

**Native source-acquisition join at `55b2df8be5e5115379643f6aaea6eb281f803124`:**
the workspace campaign now reads actual Initial context from a persisted native
lexical index, captures a complete selected package with native `verify-read`,
inspects it offline after the acquisition listener drains, then executes the
existing sparse-workspace/packed-authoring/publication/recovery flow. Imported
objects and the expected path/blob selection are independently framed before
acquisition; the context and package themselves are native reads. Both formats
retain the original 17 assertions and add four, with canonical Rust result reads.

That join exposed real package-client incompatibilities: the native joined
response keeps its complete source envelopes in the content/path channels, and
native excerpts carry declared lineage fields. The client now checks both
envelopes against the joined coordinates and accepts only matching closed lineage
metadata. Legacy input behavior, unknown-field refusals and portable non-authority
claims remain. Both Node acquisition clients now send the required honest project
User-Agent; socket regressions failed before the repair.

At that exact committed source, the predeclared 21-file sandboxed corpus executes
**671 tests, zero failures or skips**. Two existing native suites complete **29
assertions, zero failures or skips**, including all six native-package test cases
(four explicitly labelled peer/provider controls and two native scenarios).
Artifacts: `/data/frankengit-targets/noble_native_package_final_20261102`;
receipt SHA-256 `8c2e60f8212f8b446c9ab08bc5eb991d2b99df53c59dbd594d68ee4890fd3456`.
The supplied binary remains older `a9d65885`, not a current Rust build.

Failed evidence is retained: the initial conjunctive query correctly returned
no selected files; actual native inputs exposed the envelope/lineage defects;
the first committed focused run at `c85194cd` was **670/671** because the sandbox
lacked localhost resolution for its private-CA TLS test. The native-package
suite was **3/6** because its fixtures inherited an aliased scratch path. A
read-only hosts bind and canonical fixture directory correct those environments
without changing assertions or product custody checks. The first committed
workspace result was separately **21/21**; it did not make the combined run pass.

At the final source, a disabled native source route causes a typed 403 and no
package/workspace or canonical change. SIGTERM after successful publication leaves
an incomplete driver, two normal service drains and no owned process group;
fresh Rust reads retain the committed executable edit and unchanged sibling.
Full current-native, operator/frontend matrix and independent acceptance remain
open. No Bead closure, gate waiver or owner architecture decision is inferred.

**Partial-directory continuation at `c1bfefebbf776b9e4dd88ce11677b9245608c466`:**
the known v3 unchanged-child refusal remains, with an explicit v4 permitted
profile. It retains the already available parent metadata from the independently
selected source package, reuses strict commit/tree codecs and native hashes,
checks the original membership chain, preserves unchanged siblings and rebuilds
the complete result root. Candidate save/reopen, packed authoring, verified
preparation and the one-shot journal all reverify the same self-contained basis.
No native wire, authority, dependency or runtime contract changes.

At that exact committed source, the predeclared 15-file corpus executes **422
tests, zero failures or skips**, in the pinned whole-process Node/Git Bubblewrap
profile. The earlier `683bf65b` corpus was **417/418**: an existing concurrent
recovery test observed the temporary two-link publication window. The repair
waits only for the recognized writer to settle, preserves strict single-link
reads and strengthens concurrent recovery from two readers to eight. Its committed
tests caught an iterator-shadowing error at `0143504e` (**419/422**); the corrected
source is the stated final result. Those failed outputs remain retained.

The same final source completes **17 live assertions, zero failures or skips**,
including both hash formats, the v3-refusal/v4-permit twin, unchanged nested sibling,
exact native pack and Rust readback, verified-evidence custody, and reopening after
original inputs are moved aside. Receipt SHA-256:
`632e5b179d922fca56f3a7e4a3f2ddff11fb4736dde5d8962bac7c7b14135574`;
artifacts: `/data/frankengit-targets/noble_parent_trees_final_20261102`.
Native is still explicitly older `a9d65885`; input packages remain independently
framed fixtures, not native acquisition. Cancellation after successful apply
leaves an incomplete driver, one normal service drain and no owned process group,
without undoing publication. Original current-native, full operator and independent
acceptance remain open. PR #41 was externally merged; PR #42 was externally closed
unmerged without comments, so the continuation uses a new owned review branch and
does not reopen or overwrite that review.

At **`6338449ce17a9203542be9ff27b54f8a5a8e1b48`**, the source-workspace operator
join exposes and repairs a real client mismatch: native inspection includes
modified parent-directory rows, while authoring matched every row as a file
effect. The v3 validator now reconstructs and hash-checks both complete directory
sides before matching only the validated leaves; it retains all original rows.
Unknown or missing child evidence still refuses. This is bounded support, not
general partial-directory inspection. Source CLI errors also retain HTTP status,
and the shared transport supplies the required honest project identity.

The discovered workspace lane completes **13 assertions, zero failures or skips**
at that exact source against the explicitly older `a9d65885` native binary. It
captures binary local edits, creates/deletes files, changes modes, independently
checks the exact pack, publishes through native admission and checks Rust source
reads, then recovers the same original key without redispatch. Root receipt
SHA-256: `1a8fe2e01e94d38e2cdd1f74be8046d5e89d28dfb62983e8227c7ee13a21519a`;
artifacts: `/data/frankengit-targets/noble_operator_workspace_bound_20261102`.
The predeclared nine-file focused corpus executes **199 tests, zero failures or
skips**, with the entire pinned Node process and verified Git 2.54.0 inside
Bubblewrap. An initial sandbox omitted the TLS fixture's OpenSSL configuration
and reported 196/3; adding only that read-only configuration permits the same
unchanged corpus. The failing logs remain retained. Cancellation after a real
apply leaves an incomplete driver, one normal service drain and no owned process
group; it does not undo the publication. Fixture input packages, schema-peer
tests and older-native execution remain separate evidence classes. Original
`.4.59` full operator/current-native/independent acceptance and `.4.26` remain open.

- **Agent context now has consumers.** The earlier “uncalled bridge” conclusion is obsolete. `context_packet_for_run` is used by native retrieval and the shared document adapter. `fg agent context`, authenticated HTTP `source/agent-context`, and independently granted MCP `frankengit_agent_context` reach that implementation. They bind an authenticated source position and preserve untrusted excerpts and omissions. They remain read-only invocation-local runs. Native run/effect journals and the concrete Beads task adapter also exist; journal creation/recovery does not constitute a resumed executing agent controller. See [agent context](AGENT_CONTEXT_COMMAND.md) and [the node journal](../crates/fgit-node/src/agent_journal.rs).
- **Receive publication really batches.** [The admission microbatch driver](../crates/fgit-admission/src/microbatch.rs) is called from production receive paths. Up to 64 independent decisions and 1 MiB of batch bytes share an exact-predecessor CAS, retaining each child seal/outcome and wire-order semantics. Non-atomic recovery admits up to 16,384 commands; atomic/import transactions retain 4,096. This corrects the old one-CAS-per-ref statement. Cross-session lane/combiner/witness integration and measured contention acceptance remain open.
- **The total-history merge cliff has been addressed in source.** [Merge preparation](../crates/fgit-forge/src/preparation.rs) uses exact frontier merge-base traversal; [native candidate admission](../crates/fgit-admission/src/merge/native/objects.rs) can validate additions above authenticated selected objects. It is obsolete to say every repository over 4,096 total commits or 100,000 total files must fail. `rffg` and `lh8z` retain historical large-repository observations and still need independent acceptance. Deep/wide ancestry, multiple bases, reviewed full-closure paths and independent tree/byte limits remain bounded. The new verified commit-metadata cache is a real consumer, not completion of all graph generations.
- **Repeated serving work has been reduced.** Authority closure prefix reuse, pack-computation caching, received-pack reuse, and visible upload projection reuse exist. At `a28eddab`, the previous projection's verified object facts seed a new walk while current selection and logical budgets are reapplied. Exact matching received packs can avoid recompression. These caches do not establish persistent checkpointing, whole-service RSS bounds or sustained scale. `1tl9` records a native pack-cache test expectation conflict observed at `60746dd1`/`81966cee`; this audit did not execute that native test at either assessed revision.
- **Private candidate custody reaches more paths.** Imports, bundles, reviewed workspaces and native merge candidates now retain synced private objects through preparation. Refused preparation need not place the whole candidate in the public object fabric. A later successful placement followed by CAS loss, process death or abandoned retained history still needs GC. This is a real mitigation, not `fg gc` or repair completion.
- **Scrub is a native read path.** At `a28eddab`, the object fabric verifies native identity, length and strong commitment through 64 KiB chunks. `fg scrub` checks page allowance before payload reading and permits explicit independent object/page/sweep budgets up to the documented limits. It does not repair, delete, prove graph closure or certify unobserved pages. See [native scrub](NATIVE_OBJECT_SCRUB.md).
- **Several old contract defects were repaired.** The verifier no longer exports the prohibited local-build bypass. Licence metadata and the production `#[expect]` checker hole were repaired earlier. The fsqlite family is now checksum-pinned at 0.4.10; the later `6097e50f` adds a missing node test dependency. These changes must not be reported as still absent, or promoted to an unexecuted current full gate.

## 4. Vision-to-code-to-owner checklist

`PARTIAL` means a real bounded implementation with missing breadth or integration. `LIBRARY` means mechanisms exist without the required product consumer. `UNPROVEN` means the promised outcome lacks the required current evidence. `REFUSED` means a required surface explicitly refuses. None of the broad goals below is certified fully `WORKING` by this audit; that does not mean their component capabilities are fake.

Abbreviated `.4.N` means `frankengit-root-doctrine-x2mv.4.N`. FG names identify the existing uniquely titled records in the authoritative `br` snapshot. The first 15 rows cover the plan's 16 v1 scope items; remaining rows preserve all core innovations, beyond-parity features, roadmap exits and §49 completion classes.

| # | Testable promised outcome | Current implementation / remaining gap | Status | Existing owning work |
| --- | --- | --- | --- | --- |
| 1 | Create, import and export native repositories with exact retries | CLI/node and real loose/packed/bundle paths; larger-profile and crash/retry qualification outstanding | PARTIAL | FG-106, `eq4h`, `855v`, `tz5z`, `.4.28` |
| 2 | Ordinary clone/fetch/push, branch/tag listing and atomic refs in declared SHA-1/SHA-256 profiles | Owned Git engine and three carriers; historical Tier A is 18 rows/624 checks at `18f77336` over `git://`; current matrix not run | PARTIAL / UNPROVEN | `.4.60`, FG-090, FG-098, `.4.33` |
| 3 | Supported authenticated SSH/HTTP deployment | Deploy-key/scoped-token adapters and live reload; HTTP is loopback-only, admitted native TLS absent | PARTIAL | FG-105, `.4.30`, `.4.13` |
| 4 | Users, orgs, teams, sessions, tokens and keys actually govern requests | Identity library exists; trusted-local CLI/MCP principal attribution is not remote account authentication | PARTIAL | `.4.13`, FG-101, closure audit `.4.3` |
| 5 | Current authentication/policy/reviews/checks gate every protected mutation | Native exact-candidate reviews, quorum, checks and bounded canonical ref DSL; complete authenticated fact supply/general policy still missing | PARTIAL | `.4.6`, `.4.12`, `.4.20` |
| 6 | PR open/update/reopen/comment/review/diff/merge on ordinary repositories | Many native/HTTP/MCP/browser paths and frontier merge improvements; complete team-day, race/restart and breadth remain | PARTIAL | `.4.20`, `.4.23`, `.4.58`, `rffg`, `lh8z` |
| 7 | Issues, discussions, labels and useful notifications | Native issue/comment/assignment/label paths; complete discussions/notification product not delivered | PARTIAL | FG-045 |
| 8 | Event feeds and canonical external-delivery custody | Native feed/outbox and explicit Weak canonical dispatch/replay paths; complete settlement/recovery/security acceptance still open | PARTIAL | `.4.35`, `.4.55`, `.4.52`, FG-046 |
| 9 | Safe Markdown and supported browser UI | Native safe renderer and served JS UI; primary Rust/WASM/framework decision reconciliation and full browser qualification incomplete | PARTIAL | `.4.11`, `.4.14`, FG-050, `.4.46` |
| 10 | Lexical/symbol results stay fresh across source and forge writes | Real persisted indexes, generation stamps, maintenance and authorization; full automatic lifecycle/GC/evidence remains | PARTIAL | `.4.19`, FG-032a/b/c |
| 11 | Event → exact workflow candidate → execution → artifacts/check → protected merge | Trusted-local native watcher/runner/check paths; hostile isolation and exact capsule-keyed cache remain incomplete | PARTIAL | `.4.12`, `.4.70`, `25cs`, `.4.69` |
| 12 | Sponsored agent context → workspace → broker → ECC → ordinary admission | Real read-only context and task/journal pieces; no complete revocable executing/recoverable agent product established | PARTIAL | `.4.24`, `.4.34`, `p7sa`, `xcu9`, `sjzo` |
| 13 | Independently restore accepted source, forge, outcomes and policy | Native backup/authority recovery and JS signing/replication/recovery components; full clean drill and measured profile outstanding | PARTIAL / UNPROVEN | `.4.21`, `.4.42`, `.4.62` |
| 14 | Object-store-backed node with conformance under deployed topology | Adapter library exists; built-in HTTPS constructor returns `TlsTransportNotAdmitted`; object-store not in `fg` closure | LIBRARY / REFUSED | `88g7`, `.4.61`, FG-036 |
| 15 | Real GitHub migration and documented round-trip compatibility | Extensive operator modules; many tests use protocol peers; live migration/operator and external adopter acceptance absent | PARTIAL / UNPROVEN | FG-049, `.4.59`, `.4.65` |
| 16 | One stable sealed identity, one terminal outcome, atomic ref/forge roots under faults | Real authority/chronicle/admission; current orchestrated union and closure reconciliation still required | PARTIAL / UNPROVEN | `.4.29`, `.4.47`, `.4.51`, FG-019c |
| 17 | Hot-repository parallel preparation and bounded group publication meet targets | Per-session microbatches real; writer gate remains one; cross-session lanes/witness integration and sustained measurements incomplete | PARTIAL | `.4.9`, `.4.39`, `x0v8`, `.4.63` |
| 18 | Optional ATP-Git on a real transfer with parity and measured savings | Transfer mechanisms remain outside `fg` normal closure | LIBRARY | `.4.22` |
| 19 | Sparse shared-base workspaces with exact export and quiescence | Linux trusted sparse adapter, reflink/private-copy source reuse and typed exports; FUSE and physical 1,000-workspace cost proof absent | PARTIAL | `zb0q`, `mwck`, `.4.38`, `.4.40` |
| 20 | Position-bound graph decisions with stable ties and complexity witnesses | Exact ancestry/frontier/cache consumers exist; all nine graph-view registry rows still `specified`; full routing/impact/reviewer consumers missing | PARTIAL | `.4.36`, `.4.64`, FG-064 |
| 21 | GC, legal holds and retention safely free real node storage | Candidate staging avoids some residue; no complete authority-rooted node mark/grace/revalidate/sweep product | LIBRARY / PARTIAL | `.4.10`, FG-101 |
| 22 | Scrub, RaptorQ repair and compaction maintain actual node data | Native read-only scrub real; repair/RaptorQ/compaction libraries remain outside product closure | PARTIAL / LIBRARY | `.4.10`, FG-077/077b, FG-036 |
| 23 | Independently pinned verified reads across product boundaries | Native proof/envelope, HTTP/CLI/browser integration; full object-membership breadth and independent acceptance incomplete | PARTIAL | `.4.41`, `c7tb`, FG-037 |
| 24 | Complete decision-addressed forge snapshots and bisection | `at`, `bisect`, history/checkpoint mechanisms exist; complete nonempty durable-history and checkpoint product qualification remains | PARTIAL | FG-038/b/c |
| 25 | Bounded statistical adaptation is actually used and falls back deterministically | Retry controller is linked/constructed; production retry loops inspected do not call its observation/backoff policy | PARTIAL / LIBRARY | `.4.37` |
| 26 | Upstream evidence can only tighten local verification | `fgit-exchange` schema/signing/import-policy library has no `fg` product consumer | LIBRARY | `.4.68` |
| 27 | Deterministic workflow outputs reuse exact BuildInputCapsules safely | Artifact store has real consumers; that is distinct from capsule-keyed reuse and poisoning spot-checks | PARTIAL / LIBRARY | `.4.69`, `.4.12` |
| 28 | Formal claims accurately cover the production refinement boundary | Contained Lean model and bounded trace bridge; no proof of all production Rust histories | PARTIAL | `.4.67`, FG-041 |
| 29 | Doctor/observability/evidence support real incidents | Head/object doctor, fsck, scrub and receipts; causal diagnosis and complete replay/operational coverage incomplete | PARTIAL | FG-051, FG-088 |
| 30 | Native upgrades, rollback and mixed-version recovery | Protocol/versioning pieces exist; required two-build operator campaign unexecuted here | UNPROVEN | `.4.62` |
| 31 | Exact native DSR release builds/tests/signs/publishes root-last | Release library/runner wiring exists; `full` unconditionally refuses and release ends dormant; native target matrix incomplete | REFUSED | FG-035, FG-091, `0zjt` |
| 32 | Published performance/economics/RPO/RTO met for named profiles | Bounded historical samples; no qualifying sustained deployment/target campaign from this audit | UNPROVEN | `.4.63`, `.4.21`, FG-036 |
| 33 | Hosted multi-tenant/multi-region operations preserve one authority | Foundational protocols and single-host models; no complete operated multi-region service established | PARTIAL / UNPROVEN | FG-036/036b, FG-065, FG-102, FG-071 |
| 34 | Enterprise identity/compliance/residency/billing work without a correctness fork | Protocol/library fragments; live SSO/SCIM/deprovision/hold/residency/billing exits remain | PARTIAL | FG-101, FG-104 |
| 35 | Declared package/container protocol waves work | Generic immutable artifacts are not package registries | PARTIAL / UNPROVEN | FG-100 |
| 36 | Federation/offline collaboration preserves identity, trust and current authority | Bundle/protocol slices; complete deployed peer lifecycle/moderation/conflict acceptance remains | PARTIAL | FG-063 |
| 37 | Merge queue and stacked changes satisfy their final scope | Mechanisms and open/rework campaigns; queue/package v1-versus-subsequent scope is explicitly contradictory | PARTIAL | FG-083/a/b, FG-103, `fjsz` |
| 38 | FrankenGit hosts and releases itself without privileged exceptions | Native node exists; long-lived dogfood/release exit remains open | UNPROVEN | `.4.25`, FG-091 |
| 39 | An outside organization migrates, operates, restores and exports unaided | No qualifying adopter artifact established; a project-run demo cannot satisfy it | UNPROVEN | `.4.65` |
| 40 | Constitution, security gates, licensing and honest claims qualify the deployed profile | First-party roots forbid unsafe and licence gate succeeds at the named source; contract/native-linkage reconciliation, current constitution execution and independent security/cross-tenant acceptance remain | PARTIAL | `.4.15`, `.4.14`, `.4.3`, `.4.66`, FG-071, `fjsz` |

The manifest traversal and locked metadata agree on **35 of 48 product crates** in `fg`'s union normal dependency closure, including target-specific normal edges and excluding dev/build edges. Thirteen are outside: five tooling/evidence/release crates (benchmark, lab, proof-bridge, release, SLO), and **eight product islands** (ATP-Git, compaction, exchange, object-store, projection, RaptorQ, repair, witness). Reachability is not a call-site or deployment proof: the linked retry controller and uncomposed agent journal demonstrate the distinction.

The first-party source screen found no `todo!`, `unimplemented!`, unsafe block, `extern "C"`, inline `asm!`, or direct `Command::new("git")` matches in the scanned crate `src` files. Every workspace library/binary root examined carries an early `#![forbid(unsafe_code)]`. This is lexical/source-root evidence, not an AST proof, transitive audit, complete shell-execution audit or proof that no behavioral stub exists.

## 5. Controlling gaps and contradictions

### 5.1 Verification has not caught up with implementation

The authoritative intake has **699 live issues**: 509 closed, 104 open, 18 rework, 11 blocked, 5 deferred, 42 batch_pending and 10 in_progress; 25 tombstones make 724 export rows. Forty pending items belong to RainyReef and two to ChartreuseStone. Verification debt is **52**, versus soft **28** and current hard **52**. Earlier 36/36 and the all-IcyIbis queue describe old snapshots. Owner-authorized cap increases are recorded on `.4.56`; they are not evidence that the queue drained.

`br ready --unassigned --no-db --json` returns 39 candidates in the intake. That read does not waive capacity limits or assign the work. Wrapped graph triage reports 50 advisory actionable records and no cycles; the authoritative cycle query also reports none. Those counts describe different queries, not 11 missing authorized claims. No claim was attempted and no capacity guard was bypassed.

The exact source preflight still refuses two intentionally invalid checker fixtures: one names absent `build.rs`, another `/absolute/unpublished`. These are negative test data, not selected CLI dependencies. `.4.72` already owns correcting that selection while retaining real-selected-dependency refusal twins. A repository helper for that campaign exists; its presence does not establish that the installed RCH 2.1.34 used here contains the correction. Both current syntax attempts stopped before compilation. Fixing fixture selection must not delete the fixtures, supply fake paths, exclude all tests or permit genuine bad dependencies.

### 5.2 Required owner decisions remain unresolved *(historical October 30 snapshot — see December 3 section above)*

> **Superseded historical note (December 3, 2026):** Asupersync `0.5.0` / FrankenSQLite `0.4.10` / `sqlmodel-frankensqlite 0.5.0` are now admitted, Owner Decisions **D1** (owned HTTP + embedded vanilla JS UI) and **D4** (`psm 0.1.32` transitive stack-probe carve-out) are settled, and `fgit-cli` now reaches **40/48** crates (`36/48` on Nov 26). Reconciliation of stale ADR/Plan/Constitution/README text is tracked by `frankengit-root-doctrine-x2mv.4.85`; remaining genuinely open owner decisions are **`frankengit-audit-contract-reconcile-fjsz`** (1.0 merge queue/packages scope) and **`frankengit-b5ph`** (tenant routing authority). The original October 30 text follows verbatim:

- **Runtime admission:** the constitution and integration profile still require/contemplate Asupersync 0.4.x; the admitted constellation and resolved build select 0.5.0. The constitution also retains the stale statement that no constellation has been admitted. There are still 162 dependency-policy rationales naming `asupersync_0.4.9`. The old fsqlite 0.3.7 rationale count is obsolete: it is zero in this snapshot. `.4.15` owns reconciliation.
- **Gateway/UI/operator architecture:** ADR-0011 adopts fastapi_rust; current HTTP is owned routing. ADR-0013 requires a primary Rust/WASM real-DOM UI while retaining a TypeScript/React alternative; the current served shell and substantial operator flows are JS. The pack/DEFLATE/delta verifier in JS and its production recovery use require the `.4.14`/`.4.44` disposition. Continued implementation does not ratify an exception.
- **Native dependency surface:** locked metadata includes `stacker`/`psm` in the normal CLI closure. The admitted psm 0.1.32 build source selects x86_64 assembly and invokes `cc::Build::compile`. That is source/graph evidence; this audit did not obtain a fresh linker observation. Preserve the owner/native-linkage decision and its ledger obligations instead of declaring a transitive pure-Rust audit complete.
- **1.0 scope:** plan §4.2 defers packages/merge queue; §49.10 includes them in 1.0; compatibility rows distinguish `planned` from `required-v1`. The plan explicitly records the contradiction, owned by `fjsz`. No completion claim may quietly choose the smaller interpretation.

These are AGENTS §15 stop conditions for affected implementation/launch decisions. This assessment records them and proposes their resolution work; it does not amend normative semantics.

### 5.3 Trusted-local tools are not a full team/agent security boundary

HTTP credentials and SSH deploy keys perform real bounded authentication and scope checks, including reload/revocation behavior. They do not complete user/org/team/session/MFA policy integration. HTTP refuses non-loopback listeners and does not terminate admitted TLS. CLI/MCP write principals remain operator-asserted. Current context endpoints bind sponsorship to existing host credentials but grant no durable agent credential or publication capability.

Trusted workflows execute reviewed scripts as the host user. Sparse directories, environment clearing, deadlines and process receipts do not create hostile-code isolation. `25cs` remains the owner of that substrate. The sponsored agent exit still needs a persisted authenticated run, current revocation, brokered effect execution, cumulative budget conservation, sparse edits, ECC/verifier policy, ordinary publication, original-outcome recovery and real cleanup. Read-only packets or read-only journal reconstruction do not meet it.

### 5.4 Warm caches do not remove cold or sustained-operation limits

The native writer admission gate is still one. Cold/fallback closure history retains its 65,536-step bound. Forge-position/outbox bodies cap **16,384 entries**; this is not automatically a universal lifetime-event count because layout/frontier consumption differs. Required-check history independently limits **4,096 steps, 65,536 batches/events and 128 MiB**. Recent merges can now avoid unrelated old history, but deep/wide traversal and independent content/tree limits still refuse. Repair, compaction and retention still need composed product consumers and sustained-operation qualification.

**Outcome checkpoint source update, 2026-10-31:** production durable/native-merge admission now consumes retained outcome leaves through the selected object fabric (`41e5e378`). [Native checkpoint maintenance](INTEGRATION_LOG.md#retained-outcome-checkpoints) adds `fg checkpoint outcomes`: bounded trusted-local creation, exact-head publication, and verified repeated-call no-ops. It preserves refs, forge state and terminal outcomes. Maintenance refuses missing or corrupt newest evidence; admission separately retains its bounded genesis fallback for unusable outcome checkpoints. The `DecisionHistoryOnly` profile does not provide complete backup/restore or remove the independent cold-closure and history limits above. This source update makes no sustained-scale or executed-test claim.

Likewise, pack and received-pack caches have separate retention budgets; they are not total RSS or disk bounds. New large-blob streaming and scrub allowances do not raise unrelated ingress, metadata, page, whole-sweep or runtime limits. Qualify each named profile with cold, warm, changed-head, crash/restart and hostile cohorts rather than merely increasing constants.

### 5.5 Release and proof boundaries remain explicit

`scripts/verify.sh` now respects normal Cargo/RCH routing and private targets. Its `run_full` still unconditionally calls the dormant refusal. `run_release` performs licence/runner-probe work and ends in another dormant refusal; a prerequisite failure may stop it earlier. These are source observations, not new full/release invocations.

The [public releases endpoint](https://api.github.com/repos/Dicklesworthstone/frankengit/releases?per_page=100) returned `[]` on October 30. No shipped GitHub binary or private deployment is inferred. Matching CLM-002..005 artifact hashes preserve only the contained model identity and named assumptions. They do not execute Lean anew or prove Rust refinement. The single-host multicell benchmark remains a benchmark with explicit non-claims, not a multi-host SLO.

**Terminal-resolution source update:** native outcome queries and mutation preflights, plus asynchronous receive, merge, metadata, review, settlement and replay admission, now reuse the authenticated cumulative outcome witness. The helper rechecks the exact head token, repository and outcome root before reconciling accelerator hints. This removes the separate pre-admission genesis scan on a stable retained-checkpoint path; it does not remove root recomputation, every CAS-loss replay, or independent object-history limits. Terminal-only bounded replay preserves recovery during sustained head movement and unavailable older history. The authority resolution and outcome-index suites passed 84 tests with the pinned toolchain. Native/admission integration tests were added but could not be executed in this environment because compilation of the unchanged Asupersync dependency exceeded the memory limit; this is not a whole-node or sustained-scale acceptance claim.

**Retained-checkpoint recovery source update:** `fg backup export`, `verify` and `restore` now preserve and strictly verify the selected retained outcome archive through bounded `FGSRC002` evidence. Exact original manifests and envelopes survive relocation; fresh destination readback verifies them before objects, manifests and WAL precede authority publication. Interrupted restores normalize all three data paths before database reopen. `FGSRC001` remains readable and explicitly reports absent retained evidence. Four codec tests and eight native recovery tests were added, including source deletion, both Git formats, unchanged root/capsule maintenance, successor publication, interruptions, legacy compatibility and corruption refusal. These tests were not executed because of the native dependency memory blocker above. This closes the source-level omission of selected outcome leaves from repository backup; complete signed-capsule recovery, external-artifact closure, inactive checkpoint archives and measured RPO/RTO remain unqualified.

## 6. Bridge: complete product outcomes using existing owners

Every row includes implementation and its tests in the same owning unit of work, per AGENTS §16.2. Separate independent campaigns remain where the original tracker already requires them. Do not split tests off merely to harvest implementation closures. The ordering below is prioritization, not permission to invent blocking dependencies.

| Workstream / goals | Existing owners | Concrete implementation and acceptance | Dependencies / size |
| --- | --- | --- | --- |
| A. Establish one executable source and drain verification (16, 28, 31, 40) | `.4.72`, `.4.26`, `.4.18`, `.4.29`, `.4.56`, `.4.3` | Correct selected Cargo input discovery with invalid-data/invalid-real-dependency twins. At one explicit SHA run the orchestrated syntax/test/lint/docs/constitution/product union. Map every pending item's full acceptance to results; close independently or return unmet lines to rework. Retain first failures, skips, cancellation/slot cleanup and current source receipts. Diagnose the three JS failure observations and native cache-test interaction without weakening assertions. | No feature-credit substitution; L–XL |
| B. Resolve construction and scope contracts (37, 40) | `.4.14`, `.4.15`, `.4.44`, `fjsz`, FG-048c | Record owner rulings for the framework/UI/operator/native-linkage/scope conflicts. Reconcile exact runtime/checksum/features, rationales and enabled linkage evidence; keep planted forbidden counterparts. Port or admit actual consumers only under that ruling. Do not edit the spec to excuse a failed implementation. | Owner decisions, upstream qualified artifacts; L |
| C. Make the team deployment authenticated (3–5, 12, 34) | `.4.13`, `.4.30`, `.4.34`, `.4.6`, FG-101 | Bind each request and RCR to real identity/auth-strength/current membership. Expose revocable token/key lifecycle. Select an admitted TLS or explicitly ratified same-host terminator profile. Test next-request revocation, cross-tenant/ref denial, MFA versus token/operator twins, current org changes, reload, disconnect and bounded drain. | B; L–XL |
| D. Finish the protected team-day (1–11, 16, 24) | `.4.23`, `.4.20`, `.4.12`, `.4.58`, `rffg`, `lh8z`, FG-019c | Run the existing substantial repository scenario through stock clients on SSH and HTTP: two developers, authenticated review, synthetic exact merge/squash CI, required check/quorum, competing merges, lost reply, restart and original outcome. Include safe browser review, issue/comment/search freshness and historical state. Preserve newly permitted large-history cases and deep/wide refusal twins. | A/C and original owner graph; XL |
| E. Make history and contention costs sustainable (6, 10, 16, 17, 20, 32) | `.4.7`, `.4.9`, `.4.36`, `.4.39`, `uxo2`, `x0v8`, `p9b5`, `8g42` | Complete authenticated checkpoint/frontier reuse, actual cross-session preparation/combining and conservative witness reuse. Keep the sequential oracle and each child's seal/outcome. Compare cold/warm/changed-head and long-history behavior, cancellation at gather/order/stage/CAS/ack, and missing/corrupt-cache fallbacks. Measure decisions/CAS, reads/bytes, useful throughput and p50/p99 with A/A, baseline/candidate and rollback/negative results. | A; protocol-preserving slices can precede broad deployment; XL |
| F. Complete canonical event delivery (8) | `.4.35`, `.4.55`, `.4.52`, FG-046/046b, `e0eg` | Wire the real event to route-plan/attempt/terminal authority receipts and replay custody. Test definite refusal, lost acknowledgement, indeterminate after send, reopen, fanout, revocation, SSRF and no automatic unsafe resend. Team-day's “exactly once” wording must name the tested schedule or receiver idempotency contract: ordinary HTTP supplies no blanket receiver exactly-once guarantee. Canonical event uniqueness remains mandatory. | C/D as applicable; L |
| G. Restore and maintain real accepted state (13, 14, 21, 22, 24, 30) | `.4.10`, `.4.21`, `.4.42`, `.4.61`, `.4.62`, `88g7`, FG-036/077 | Complete source+forge+outcome+policy capsule restore into a clean environment; serve and mutate the restored node. Admit live HTTPS/backend conformance, authenticated GC mark/grace/revalidation/sweep, original-commitment repair and current-retention checks. Exercise highest-root corruption, key loss/rotation, large objects, in-flight work, crashes, stale repair, legal holds and mixed versions. Measure scoped RPO/RTO and storage amplification; decode success alone never passes. | A/B, authority/fabric owners; XL |
| H. Qualify search, interfaces and migration (7, 9, 10, 15, 23, 29) | `.4.19`, FG-032/045/048/049/050/051, `.4.41`, `.4.59`, `.4.71` | Run admitted interfaces against actual `fg`, with a real browser where required. Keep exact generation/current authorization checks, immutable trust pins and explicit omissions. Exercise raw-byte/host-representability and safe-rendering twins, maintenance after source and forge writes, migration pagination/conflict/retry, and export-back identity. Account for every required native/oracle/browser cell; module peers remain a distinct class. | B/C and original subsystem graph; L–XL |
| I. Deliver the sponsored agent-day (12, 19) | `.4.24`, `.4.34`, `.4.38`, `.4.40`, `p7sa`, `xcu9`, `sjzo`, `zb0q`, `mwck`, FG-096 | Compose the now-live context reader with persisted run control, canonical revocation, concrete task ownership, sparse host edits, checked effect adapters, cumulative budgets, ECC/verifier checks and ordinary admission. Restart must preserve responsibility without replaying effects or resetting spend. Revoke/cancel at every process/workspace/network/secret/publication boundary; require quiescence or explicit retained debt/containment failure. Measure physical shared-workspace cost separately from logical reflink counters. | C, G where persistence consumed, hostile execution before untrusted tools; XL |
| J. Give advanced libraries real bounded consumers (18, 20, 25–28) | `.4.22`, `.4.37`, `.4.64`, `.4.67`, `.4.68`, `.4.69`, FG-064 | Add an actual ATP transfer with ordinary-transfer parity; feed/consult retry observations with support/regime fallback; execute position-bound graph decisions; close one differential Rust/model history without overstating the theorem; import evidence only as extra local requirements; reuse exact capsule-keyed outputs with forbidden-class and poisoning twins. Each optimization needs a product caller, reproducible economics and a rollback. | Relevant completed authority/CI/identity frontier; XL collectively |
| K. Earn release, security, dogfood and external adoption (29–32, 38–40) | FG-035/091, `0zjt`, `.4.25`, `.4.62`, `.4.63`, `.4.65`, `.4.66`, FG-071/088 | Build/test the complete selected native asset matrix, verify checksums/SBOM/provenance/signatures/install/smoke, and publish the signed manifest last through repository commands. Prove exact required-suite equality and owner reachability. Execute independent listener/JS/authority/security assessment, real upgrades, long-lived self-hosting and an outside organization's unaided migrate/operate/destroy/restore/export. A project-run dry run cannot close the external exit. | A/B and all selected release owners; XL |
| L. Preserve full hosted and subsequent scope (33–37) | FG-036/063/065/083/100/101/102/103/104 | Complete separate multi-region/federation/queue/stacked-change/package/enterprise/billing/runner exits with tenancy, residency, retention, revocation and fault evidence. Use current authority for irreversible effects. Resolve the 1.0 scope contradiction before choosing the release matrix; neither generic artifacts nor library protocols satisfy these product promises. | Owner scope ruling and declared core prerequisites; XL |

The most useful immediate unit of progress is a complete existing acceptance boundary: first a source the independent verifier can execute, then an authenticated protected team workflow, a recoverable sponsored agent change, and a clean destroy/restore. ATP, graph, TreeFS cost, performance and hosted scope remain part of the destination; they are not removed to make the near-term exit easier.

## 7. Ambition and refinement performed in place

The invoked skill's frozen bead-generation and refinement templates guide this pass. AGENTS overrides generic suggestions to create duplicate test Beads, call bare `bv`, self-close or run the union as an implementer.

Three ambition passes changed the bridge in concrete ways:

1. Replace component-presence milestones with team-day, agent-day, destroy/restore and external-adopter outcomes. Preserve all v1, 1.0 and subsequent capability classes, including the unresolved queue/package scope.
2. Use the existing verified history/frontier/object facts across real consumers instead of introducing more isolated algorithms. Require current authority and logical budget checks even when cached immutable bytes avoid repeated work. Treat cold/restart behavior as part of the mechanism.
3. Couple economics to correctness across the whole outcome: useful bytes, reads, decisions/CAS, workspace physical cost, tails and cleanup/repair debt. Make original-outcome recovery and receiver-acknowledgement ambiguity explicit, rather than claiming deployment quality from a microbenchmark or HTTP response.

Five refinement passes checked the proposal:

| Pass | Check | Concrete correction retained |
| --- | --- | --- |
| 1 | Coverage against 16 v1 items, ten roadmap phases, beyond-parity goals and all 22 §49 classes | Expand the earlier 30-goal matrix to 40 so hosted/enterprise/packages/federation/upgrades/doctor/adopter exits remain separately visible. No new capability-class owner gap established. |
| 2 | Current code and ownership | Retire the uncalled-agent-bridge, one-CAS-per-ref, total-history merge wall and verifier-bypass assertions; distinguish actual native scrub/staging progress from complete GC/repair. Preserve existing owners. |
| 3 | Proof classes and executable inputs | Retain all three initial JS failures despite one successful focused rerun of each affected file; separate skipped native/Chromium/oracle cells, preflight refusal, matching proof artifacts and actual native execution. Review the later 21-file source delta without upgrading older tests. |
| 4 | Bounds, authorization and failure/recovery | Keep cold-history/check/outbox/frontier limits, separate object/page/sweep/cache budgets, current revocation, losing-CAS residue and external acknowledgement ambiguity in each exit. No blind limit increases or weaker goldens. |
| 5 | Final graph, full acceptance and reviewable handoff | Confirm existing owners and graph consistency; keep code/tests together, require independent closure, and prepare only additive tracker evidence. No scope laundering, artificial dependency edges or capacity waiver. Empirical obligations remain open; tracker notes were withdrawn after the preservation failure described below. |

These passes refine an execution plan. They are not five independent reviews and do not prove that every latent defect has been found.

## 8. Tracker handoff and audit boundaries

**No tracker edits are retained.** All observed product gaps already have owners. One attempted additive root-epic note through `br 0.7.6 --no-db` in the isolated branch unexpectedly reassigned six pre-existing comment IDs and removed several empty assignee fields during its source round trip. Existing comment text was retained, but changing unrelated stable references is unacceptable for this audit. The preservation check caught it before any commit. `br history restore` restored the exact reviewed branch-local backup, verified byte-for-byte at SHA-256 `cacf1cb1f683edc128b870b32f1e16f2d92b44e878df8bf37b057515fc233c90`. No shared tracker write, forced merge, forced import, manual JSONL edit or cache repair followed. The attempted comment, before/after comparison and restore receipts remain in the external evidence directory.

This is an explicit limitation of the skill's tracker handoff: source-bound corrections and refined acceptance routes are recorded above for the existing owners, but were not applied as Beads comments because the available write path changed unrelated comment identities. Resolve that tooling preservation behavior before retrying the notes. No new feature Bead is justified by the 40-goal coverage review; this newly observed tracker-write problem is a separate tooling handoff defect, not claimed as safely tracked or repaired here.

The shared checkout and its pre-existing migration state/untracked transport helper are not edited, staged, reset, stashed or committed by this audit. The review branch is based on `a28eddab`. Runtime files are unchanged by the audit. Ordinary `br` discovery in an auxiliary worktree resolves the common repository's tracker. The attempted note therefore used an explicit branch-local `--db .../.beads/beads.db --no-db` path, followed by `br sync --flush-only` in that same source mode. The subsequent exact restore leaves the branch tracker identical to its base. No tracker application is hidden in the documentation change.

Final wrapped triage, insights, plan and suggestions all exit 0 against the restored 724-row export. Insights report no cycles, and the branch-explicit authoritative `br dep cycles --no-db --json` also reports none. Live counts and debt are unchanged from intake: 699 live, 25 tombstones, 42 pending plus 10 in progress. The final graph is observed, not rewritten; advisory suggestions are not evidence that every dependency or acceptance detail is optimal. Exact equality with the pre-mutation export proves that no status, owner, original comment ID, relation or acceptance field was retained as an audit side effect.

The initial issue inventory and current owning records were read with `br`; all graph analysis uses `scripts/bv_compat.sh`. No Bead was claimed, closed, reassigned, moved to batch_pending, given a gate, or had its acceptance reduced. Existing findings are routed to their existing owners. The audit creates no new implementation epic and makes no delivery credit claim for these notes.

The preceding assessment remains in this file's Git history. This refresh supersedes its factual snapshot in place. It establishes no current native test pass, whole-workspace green, full/release pass, private deployment inventory, universal Git compatibility, performance leadership, full Rust proof or independently accepted closure wave.
