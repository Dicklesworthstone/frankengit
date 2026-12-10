# Keeping GitHub Primary with a Second Push URL

During a migration pilot or dual-run period where GitHub remains the system of
record, the simplest way to keep a FrankenGit copy current requires no webhook
and no server-side mirror: configure `origin` with two push URLs so each local
`git push` updates GitHub and FrankenGit in sequence.

## Quick reference (shared receipt and wizard text)

The block below is included verbatim from
[`docs/snippets/github_second_push_url.txt`](snippets/github_second_push_url.txt)
so import receipts, the setup wizard, and this guide cannot drift.

<!-- BEGIN SNIPPET: docs/snippets/github_second_push_url.txt -->
```text
Keep GitHub as your primary remote and mirror every push to FrankenGit:

1. Register both push URLs on `origin` (once any push URL is set, Git stops
   pushing to the fetch URL unless GitHub is also listed):

   git remote set-url --add --push origin <github-url>
   git remote set-url --add --push origin <frankengit-url>
   git remote -v

2. Push as usual (`git push origin <branch>`). Git pushes to GitHub first and
   FrankenGit second.

3. If one remote rejects the push, Git exits non-zero even though the other
   remote may have accepted it. Inspect both tips:

   git ls-remote <github-url> refs/heads/<branch>
   git ls-remote <frankengit-url> refs/heads/<branch>

4. Bring FrankenGit back in line with GitHub using an explicit expected old tip
   (never use a blind `git push --force`):

   git push --force-with-lease=refs/heads/<branch>:<frankengit-oid> <frankengit-url> <github-oid>:refs/heads/<branch>

Limits: dual pushes are sequential and not atomic; GitHub remains the system of
record; refs created only on FrankenGit are not copied back to GitHub.
```
<!-- END SNIPPET: docs/snippets/github_second_push_url.txt -->

## Setup

Git uses a remote's fetch URL as its push destination only when no `pushurl`
entries exist. The moment you add a `pushurl` for FrankenGit, Git stops pushing
to the fetch URL unless you add `<github-url>` as a push URL too.

Run both commands in your working copy, listing GitHub first:

```bash
git remote set-url --add --push origin <github-url>
git remote set-url --add --push origin <frankengit-url>
git remote -v
```

`git remote -v` should show one `(fetch)` line pointing at `<github-url>` and
two `(push)` lines: `<github-url>` first and `<frankengit-url>` second.

## Credentials for each host

Git resolves HTTP credentials per host or URL prefix (`credential.<url>.helper`
in `.gitconfig`, or distinct host entries in a credential manager). Configure
separate helpers or tokens for GitHub and FrankenGit so a GitHub PAT is never
sent to a FrankenGit listener and a FrankenGit operator bearer credential is
never sent to GitHub:

```bash
git config --global credential.https://github.com.helper <github-helper>
git config --global credential.<frankengit-origin>.helper <frankengit-helper>
```

For loopback testing or single-node deployments using operator bearer
credentials, bind the helper to the exact `<frankengit-origin>` (scheme, host,
and port) rather than a wildcard.

## What happens when one remote rejects a push

Stock `git push` iterates through each configured `pushurl` independently. It
does not roll back the first remote when the second remote refuses, and it does
not skip the second remote when the first remote refuses:

- **GitHub accepts, FrankenGit rejects** (for example, FrankenGit has a
  protected-branch rule that requires review on `refs/heads/main`): Git prints
  the successful update to `<github-url>`, then prints
  `! [remote rejected] ...` for `<frankengit-url>`, and exits with status `1`.
  GitHub now points at the new commit while FrankenGit remains at the old tip.
- **GitHub rejects, FrankenGit accepts** (for example, a GitHub pre-receive
  hook, ruleset, or branch protection refuses the push): Git prints
  `! [remote rejected] ...` for `<github-url>`, continues to `<frankengit-url>`,
  publishes the commit on FrankenGit, and exits with status `1`. FrankenGit now
  points at the unaccepted commit while GitHub remains at the prior tip.

In both cases, stock `git push` exits non-zero (`1`), signalling that the two
remotes have diverged.

## Detecting divergence

Compare the exact object IDs on both remotes with `git ls-remote`:

```bash
git ls-remote <github-url> refs/heads/<branch>
git ls-remote <frankengit-url> refs/heads/<branch>
```

If the two commit OIDs differ, record `<github-oid>` (the authoritative tip)
and `<frankengit-oid>` (the tip currently stored on FrankenGit).

## Recovering back to GitHub's tip

Never run a blind `git push --force` against FrankenGit: if another writer
published to FrankenGit between your inspection and your recovery push, a blind
force push silently overwrites it. Instead, pass the exact observed tip to
`--force-with-lease=<ref>:<expected-old-oid>`:

- **When GitHub rejected and FrankenGit advanced** (rewind FrankenGit back to
  `<github-oid>` only if FrankenGit is still at `<frankengit-oid>`):

  ```bash
  git push --force-with-lease=refs/heads/<branch>:<frankengit-oid> <frankengit-url> <github-oid>:refs/heads/<branch>
  ```

- **When GitHub accepted and FrankenGit rejected** (for example due to branch
  protection): resolve the blocking policy on FrankenGit (or land through the
  required review/queue path), then advance FrankenGit to `<github-oid>` using
  the same explicit expected-old-tip guard:

  ```bash
  git push --force-with-lease=refs/heads/<branch>:<frankengit-oid> <frankengit-url> <github-oid>:refs/heads/<branch>
  ```

Re-run `git ls-remote` on both URLs to confirm identical tips.

## Limits

- **Not atomic:** pushes to GitHub and FrankenGit execute as two independent
  Git protocol exchanges. A crash, disconnect, or policy refusal on one remote
  can leave the two remotes temporarily out of sync until you run the recovery
  command above.
- **GitHub remains primary:** this workflow treats GitHub as the sole system of
  record. Recovery always reconciles FrankenGit to GitHub's tip.
- **One-way mirror:** refs created or updated directly on FrankenGit (for
  example via FrankenGit's native UI or agents pushing only to FrankenGit) are
  not automatically copied back to GitHub.

## Verification

This flow and the shared snippet parity check are verified by
[`scripts/e2e/suites/transport/second_push_url.sh`](../scripts/e2e/suites/transport/second_push_url.sh)
against a real `fg serve-http` listener on loopback and a local bare repository
standing in for GitHub, with no external network access.
