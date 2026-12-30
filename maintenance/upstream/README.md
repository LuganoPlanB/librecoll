# Recoll source and fork patches

The lock pins the imported upstream commit, tree and version. The original
import at librecoll commit `3636b4cdd68f2c3bb74d1d359281be20e143fe06`
reconstructs to tree `78726e23f850feb235e73a1ac54183554d02b36d` before
this maintenance directory is added. Rebased fork history can have an
older merge base, so the lock is the source of the upstream revision.

Run from the librecoll root with Python 3.9 or later and Git supporting
`--no-lazy-fetch` (verified with Git 2.47.3). The default source repository
is the sibling `recoll` checkout. It must already contain the pinned objects.
When using `--upstream`, supply its checkout root or bare Git repository.

```sh
python3 maintenance/upstream/sync.py verify
python3 maintenance/upstream/sync.py verify --upstream /path/to/recoll
```

Verification reads metadata from the fork's committed HEAD, resolves the exact
pin in the upstream repository and replays its ordered patches. Add
`--worktree` to verify local changes, including non-ignored untracked files.
For worktree verification, use a checkout that preserves Git file modes and
symlinks. Verification writes temporary objects and an index outside both
repositories and compares full Git tree IDs, including file modes and symlink
targets.

Only the exact paths and directory prefixes listed under `owned` in the
lock are carried over from the candidate. A matching upstream path or a
file/directory collision fails verification. All other changes must be
represented by the patch series. Each patch entry records its purpose,
affected paths, tests and removal condition. Generate patches relative to
their immediate predecessor with `git diff --binary --full-index`.

## Prepare an upstream update

Start with a clean librecoll checkout and the desired commit already present in
the upstream repository. `preview` and `prepare` resolve its committed HEAD
once by default. Supply `--revision` to select a different local revision and
`--upstream` to select its repository. The chosen commit must descend from the
pin. An unchanged pin reports an empty update.

```sh
python3 maintenance/upstream/sync.py preview
python3 maintenance/upstream/sync.py preview --revision "$UPSTREAM_SHA"
python3 maintenance/upstream/sync.py prepare
```

`preview` reconstructs and checks the proposed tree without keeping an update
session. `prepare` does the same replay and verification, then places the
uncommitted source, patch and lock changes in a new branch's linked worktree.
By default the branch and sibling worktree names include the upstream commit
prefix. Use `--branch` and `--destination` to set them explicitly. The
destination must be a new path outside both repositories. Review the printed
upstream range and patch report before reviewing the worktree.

```sh
python3 maintenance/upstream/sync.py prepare --branch planb/recoll-update --destination ../recoll-update
python3 maintenance/upstream/sync.py verify --fork ../recoll-update --worktree
```

An `applied` patch matched directly. If direct replay fails, the tool checks
whether the change is already present and tries a three-way application when
needed. A `changed` three-way proposal, `redundant` patch or `conflicting`
patch stops replay with exit status 2. `prepare` prints a private session path
and an edit checkout for that patch. For a three-way proposal the checkout
contains the proposal. For a conflict it contains the patch's immediate
predecessor so the printed Git diagnostics and previous patch can guide the
edit. If upstream renamed a path, edit the new path here.

Use `prepare --edit-patch` with a filename from the lock to pause for review
even when that patch applies cleanly. The edit checkout includes the selected
patch and its predecessors. The remaining patches run after review. This
option also works against the current pin for a patch-only refresh.

```sh
python3 maintenance/upstream/sync.py prepare --edit-patch 002-headless-meson.patch
```

Review the difference against that predecessor. Edit the checkout if needed
and regenerate the one patch with `refresh`. Use `refresh --drop` when review
shows the upstream change makes the patch obsolete. `resume` replays the
reviewed patch and its successors using the original selected commit. Repeat
the review steps if another patch pauses. `abort` discards a paused session
and its edits. Running `prepare` again starts a separate session.

```sh
python3 maintenance/upstream/sync.py refresh /path/to/printed/session
python3 maintenance/upstream/sync.py refresh --drop /path/to/printed/session
python3 maintenance/upstream/sync.py resume /path/to/printed/session
python3 maintenance/upstream/sync.py abort /path/to/printed/session
```

The original checkout stays in place. The topic checkout is for verification
and review before any separate commit, publication or release. Keep a paused
session in a temporary directory that will remain available until review
finishes. Set `TMPDIR` before `prepare` to choose that directory outside both
repositories and their Git storage. Updates keep `vcpkg.json`'s version string
in sync with the pinned Recoll version and preserve its dependency settings.

## Review, merge, and roll back

Review the candidate's upstream range, target commit and tree IDs, source and
manifest versions, patch order, and any refreshed or dropped fixes. Check each
overlay change separately against the declared ownership list. Include the
focused and target test results with the PR so a reviewer can reproduce the
tree without relying on the fork's merge base.

After review, commit the verified topic changes and open the PR when those
actions are authorized. Rebase-merge only with separate merge authorization.
On the resulting clean checkout, run `python3 maintenance/upstream/sync.py
verify` with the local upstream objects and compare the reported tree ID with
the reviewed candidate. If the merge changes the tree, verify and review the
resulting changes before treating it as the reviewed input. The next update
starts from the commit recorded in the lock, including after a rebase merge.

The Windows packaging workflow checks the committed Git tree before starting
either Windows build. The workflow runner acquires only the locked commit
from the canonical upstream into a temporary bare repository, then runs the
same verifier as maintainers. The existing release job publishes only after
the builds succeed on a push to `master`. A PR checks the candidate without
triggering that job.

To roll back an in-progress update, use `abort` for a paused session. For a
prepared topic, the original checkout is still at its starting commit. Keep
the topic if it contains review work that should be retained. To roll back a
merged update, prepare a separately reviewed revert that restores the prior
source, pin, patch series and vcpkg manifest together. Verify the reverted
tree against the prior upstream pin before merging the revert.

## Verification matrix

| Scope | Checks |
| --- | --- |
| Prepared and merged trees | Run the verifier against the recorded upstream objects and compare the reported tree IDs. |
| Portable replay | Run both Python suites below. They cover clean updates, failed and reviewed replays, and successive imports from fresh clones separated by rebases. The fixtures also run the packaging verifier invocation against local upstream objects. |
| Windows x64 and ARM64 | Run the headless Meson configuration and compile. For each packaged artifact, run the CLI help and import the packaged Python extension with its bundled dependencies. Record architecture and prerequisite gaps separately. |

Run the portable replay tests on a host with executable bits and symlinks.
Set `RECOLL_SYNC_TEST_UPSTREAM` if the committed upstream objects live
outside the sibling checkout.

```sh
python3 maintenance/upstream/test_verify.py
python3 maintenance/upstream/test_update.py
```
