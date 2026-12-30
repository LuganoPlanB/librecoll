"""Rehearse upstream maintenance using disposable local Git histories."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


SYNC = Path(__file__).with_name("sync.py")
MAINTENANCE = Path("maintenance/upstream")
LOCK = MAINTENANCE / "upstream.lock.json"
MANIFEST = "vcpkg.json"
WORKFLOW = ".github/workflows/windows-headless.yml"
FEATURE = "src/feature.txt"
FOLLOWUP = "src/followup.txt"
OWNED = "docs/owned.txt"
PATCH_ONE = "001-feature.patch"
PATCH_TWO = "002-followup.patch"


def git(repo, *args):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    result = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo),
         "-c", "user.name=Update fixture", "-c", "user.email=update@example.invalid",
         *args], capture_output=True, env=env, check=False
    )
    if result.returncode:
        raise RuntimeError(f"fixture git {args[0]} in {repo}: {result.stderr.decode()}")
    return result.stdout


def git_value(repo, *args):
    return git(repo, *args).decode().strip()


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write(repo, name, content):
    file = repo / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content, encoding="utf-8")


def working_files(repo):
    return {
        str(path.relative_to(repo)): (path.stat().st_mode, path.read_bytes())
        for path in repo.rglob("*")
        if path.is_file() and ".git" not in path.relative_to(repo).parts
    }


def checkout_state(repo):
    index = Path(os.fsdecode(git(repo, "rev-parse", "--path-format=absolute", "--git-path",
                                 "index").rstrip(b"\n")))
    return (git(repo, "rev-parse", "HEAD"), index.read_bytes(),
            working_files(repo))


class UpdateTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(prefix="recoll-sync-update-test-")
        self.addCleanup(private.cleanup)
        self.directory = Path(private.name)
        self.fork = self.directory / "fork"
        self.upstream = self.directory / "recoll"
        self.topic = self.directory / "topic"
        for repo in (self.fork, self.upstream):
            repo.mkdir()
            git(repo, "init", "-q", "--template=")
        lines = [f"line {number}" for number in range(1, 21)]
        lines[9] = "feature=base"
        self.original = "\n".join(lines) + "\n"
        for repo in (self.fork, self.upstream):
            write(repo, FEATURE, self.original)
            write(repo, FOLLOWUP, "followup=base\n")
            write(repo, "src/RECOLL-VERSION.txt", "1.46.3\n")
        self.pin = commit(self.upstream, "Upstream base")
        commit(self.fork, "Rebased fork base")
        lock = {
            "schema": 1,
            "upstream": {
                "repository": "https://framagit.org/medoc92/recoll.git",
                "commit": self.pin,
                "tree": git(self.upstream, "rev-parse", "HEAD^{tree}").decode().strip(),
                "version": "1.46.3",
            },
            "owned": {"files": [OWNED, MANIFEST], "directories": [str(MAINTENANCE)]},
            "patches": [],
        }
        write(self.fork, OWNED, "fork overlay\n")
        self.manifest = {
            "name": "recoll-fixture", "version-string": "1.46.3",
            "builtin-baseline": "f" * 40, "dependencies": [{"name": "xapian", "default-features": False}],
        }
        write(self.fork, MANIFEST, json.dumps(self.manifest, indent=2) + "\n")
        for name, path, text in (
            (PATCH_ONE, FEATURE, self.original.replace("feature=base", "feature=fork")),
            (PATCH_TWO, FOLLOWUP, "followup=fork\n"),
        ):
            write(self.fork, path, text)
            patch_path = self.fork / MAINTENANCE / "patches" / name
            patch_path.parent.mkdir(parents=True, exist_ok=True)
            patch_path.write_bytes(git(self.fork, "diff", "--binary", "--full-index", "--", path))
            git(self.fork, "add", "--", path)
            lock["patches"].append({
                "file": name, "paths": [path], "rationale": "Fixture fix",
                "tests": "Assert fixture output", "remove_when": "Upstream includes the fix",
            })
        write(self.fork, LOCK, json.dumps(lock))
        self.fork_start = commit(self.fork, "Reviewed fork delta")

    def invoke(self, command, *args, fork=None, upstream=None, temp=None, code=0):
        upstream_before = (checkout_state(self.upstream), git(self.upstream, "for-each-ref"))
        fork_before = checkout_state(self.fork)
        refs_before = git(self.fork, "for-each-ref")
        if command in {"verify", "preview", "prepare"}:
            args = ("--fork", str(fork or self.fork), "--upstream", str(upstream or self.upstream), *args)
        result = subprocess.run(
            [sys.executable, str(SYNC), command, *args],
            env={**os.environ, "TMPDIR": str(temp or self.directory)},
            capture_output=True, text=True, check=False
        )
        self.assertEqual(upstream_before,
                         (checkout_state(self.upstream), git(self.upstream, "for-each-ref")))
        self.assertEqual(fork_before, checkout_state(self.fork))
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        if command not in {"prepare", "resume"} or "Prepared " not in result.stdout:
            self.assertEqual(refs_before, git(self.fork, "for-each-ref"))
        return result.stdout + result.stderr

    def prepare(self, *args, code=0):
        return self.invoke("prepare", "--branch", "trial/update", "--destination", str(self.topic),
                           *args, code=code)

    def paused(self, detail, *args):
        refs = git(self.fork, "for-each-ref")
        output = self.prepare(*args, code=2)
        self.assertIn(detail, output)
        session = Path(next(line.removeprefix("Session: ") for line in output.splitlines()
                            if line.startswith("Session: ")))
        self.assertFalse(self.topic.exists())
        self.assertEqual(git(self.fork, "for-each-ref"), refs)
        return session

    def assert_topic(self, target):
        self.assertEqual(git(self.topic, "branch", "--show-current").strip(), b"trial/update")
        self.assertEqual(git(self.topic, "rev-parse", "HEAD").decode().strip(), self.fork_start)
        self.assertEqual(git(self.topic, "diff", "--cached", "--name-only"), b"")
        self.assertEqual((self.topic / OWNED).read_text(), "fork overlay\n")
        pin = json.loads((self.topic / LOCK).read_bytes())["upstream"]
        self.assertEqual(pin["commit"], target)
        self.assertEqual((self.topic / FOLLOWUP).read_text(), "followup=fork\n")
        self.assertIn("Verified tree", self.invoke("verify", "--worktree", fork=self.topic))

    def test_unchanged_head(self):
        self.assertIn("No update", self.invoke("preview"))
        self.assertIn("No update", self.prepare())
        self.assertFalse(self.topic.exists())
        self.assertFalse(list(self.directory.glob("recoll-sync-*")))

    def test_clean_advance_and_empty_second_preview(self):
        write(self.upstream, "src/new.txt", "upstream addition\n")
        write(self.upstream, "src/RECOLL-VERSION.txt", "1.46.4\n")
        target = commit(self.upstream, "Advance upstream")
        preview = self.invoke("preview")
        self.assertIn(f"{self.pin}..{target}", preview)
        self.assertIn(f"applied {PATCH_ONE}", preview)
        self.assertIn(f"applied {PATCH_TWO}", preview)
        self.assertIn("Prepared trial/update", self.prepare())
        self.assert_topic(target)
        self.assertEqual((self.topic / "src/new.txt").read_text(), "upstream addition\n")
        self.assertEqual(json.loads((self.topic / LOCK).read_bytes())["upstream"]["version"], "1.46.4")
        self.assertEqual((self.topic / "src/RECOLL-VERSION.txt").read_text(), "1.46.4\n")
        manifest = json.loads((self.topic / MANIFEST).read_bytes())
        self.assertEqual(manifest, {**self.manifest, "version-string": "1.46.4"})
        commit(self.topic, "Reviewed update")
        second = self.invoke("preview", fork=self.topic)
        self.assertIn("No update", second)
        self.assertNotIn("applied", second)

    def test_stale_manifest_is_rejected(self):
        write(self.fork, MANIFEST, json.dumps({**self.manifest, "version-string": "1.46.2"}))
        self.assertIn("vcpkg.json version-string", self.invoke("verify", "--worktree", code=1))
        commit(self.fork, "Stale manifest")
        self.assertIn("vcpkg.json version-string", self.invoke("verify", code=1))
        self.assertIn("vcpkg.json version-string", self.prepare(code=1))

    def test_select_clean_patch_and_replay_successor(self):
        write(self.upstream, "src/new.txt", "upstream addition\n")
        target = commit(self.upstream, "Clean advance")
        session = self.paused(f"selected {PATCH_ONE}", "--edit-patch", PATCH_ONE)
        edit = session / "edit"
        self.assertIn("feature=fork", (edit / FEATURE).read_text())
        self.assertEqual((edit / FOLLOWUP).read_text(), "followup=base\n")
        write(edit, FEATURE, self.original.replace("feature=base", "feature=reviewed"))
        self.invoke("refresh", str(session))
        self.assertIn(f"applied {PATCH_TWO}", self.invoke("resume", str(session)))
        self.assert_topic(target)
        self.assertIn("feature=reviewed", (self.topic / FEATURE).read_text())

    def test_select_clean_patch_at_current_pin(self):
        session = self.paused(f"selected {PATCH_ONE}", "--edit-patch", PATCH_ONE)
        self.invoke("refresh", str(session))
        self.assertIn("No changes to prepare", self.invoke("resume", str(session)))
        self.assertFalse(session.exists())
        self.assertFalse(self.topic.exists())

    def test_temporary_storage_cannot_be_inside_upstream(self):
        output = self.invoke("verify", temp=self.upstream, code=1)
        self.assertIn("temporary storage must be outside", output)
        self.assertFalse(list(self.upstream.glob("recoll-sync-*")))

    def test_upstream_subdirectory_cannot_hide_destination(self):
        write(self.upstream, "src/new.txt", "upstream addition\n")
        commit(self.upstream, "Clean advance")
        destination = self.upstream / "hidden-topic"
        self.assertIn("upstream must be the repository root",
                      self.invoke("prepare", "--destination", str(destination),
                                  upstream=self.upstream / "src", code=1))
        self.assertFalse(destination.exists())

    def test_destination_cannot_use_separate_upstream_git_directory(self):
        storage = self.directory / "upstream-storage"
        git(self.upstream, "init", "--separate-git-dir", str(storage))
        write(self.upstream, "src/new.txt", "upstream addition\n")
        commit(self.upstream, "Clean advance")
        destination = storage / "hidden-topic"
        self.assertIn("outside the fork and upstream repositories",
                      self.invoke("prepare", "--destination", str(destination), code=1))
        self.assertFalse(destination.exists())

    def test_resume_rechecks_destination_ancestor(self):
        text = self.original.replace("feature=base", "feature=upstream")
        write(self.upstream, FEATURE, text)
        commit(self.upstream, "Conflict to review")
        parent = self.directory / "destination-parent"
        parent.mkdir()
        self.topic = parent / "topic"
        session = self.paused(f"conflicting {PATCH_ONE}")
        write(session / "edit", FEATURE, text.replace("feature=upstream", "feature=reviewed"))
        self.invoke("refresh", str(session))
        parent.rmdir()
        parent.symlink_to(self.upstream, target_is_directory=True)
        self.assertIn("destination no longer resolves", self.invoke("resume", str(session), code=1))
        self.assertFalse((self.upstream / "topic").exists())
        self.assertTrue(session.is_dir())
        self.invoke("abort", str(session))

    def test_three_way_proposal_requires_review(self):
        text = self.original.replace("line 8\n", "upstream nearby\n")
        write(self.upstream, FEATURE, text)
        target = commit(self.upstream, "Change patch context")
        session = self.paused(f"changed {PATCH_ONE}")
        expected = text.replace("feature=base", "feature=fork")
        self.assertEqual((session / "edit" / FEATURE).read_text(), expected)
        self.invoke("refresh", str(session))
        self.invoke("resume", str(session))
        self.assertFalse(session.exists())
        self.assert_topic(target)
        self.assertEqual((self.topic / FEATURE).read_text(), expected)

    def test_overlapping_hunk_and_frozen_target(self):
        text = self.original.replace("feature=base", "feature=upstream")
        write(self.upstream, FEATURE, text)
        target = commit(self.upstream, "Overlap with fork fix")
        self.assertIn(f"conflicting {PATCH_ONE}", self.invoke("preview", code=2))
        self.assertFalse(list(self.directory.glob("recoll-sync-*")))
        session = self.paused(f"conflicting {PATCH_ONE}")
        self.assertEqual((session / "edit" / FEATURE).read_text(), text)
        write(self.upstream, "src/after.txt", "newer local upstream HEAD\n")
        commit(self.upstream, "Move upstream HEAD while paused")
        resolved = text.replace("feature=upstream", "feature=reviewed")
        write(session / "edit", FEATURE, resolved)
        self.invoke("refresh", str(session))
        self.invoke("resume", str(session))
        self.assert_topic(target)
        self.assertEqual((self.topic / FEATURE).read_text(), resolved)
        self.assertFalse((self.topic / "src/after.txt").exists())

    def test_upstreamed_fix_requires_explicit_drop(self):
        write(self.upstream, FEATURE, self.original.replace("feature=base", "feature=fork"))
        target = commit(self.upstream, "Take the fork fix upstream")
        session = self.paused(f"redundant {PATCH_ONE}")
        self.assertIn("review the paused patch", self.invoke("resume", str(session), code=1))
        self.assertIn("refresh --drop", self.invoke("refresh", str(session), code=1))
        self.invoke("refresh", "--drop", str(session))
        self.assertIn(f"dropped {PATCH_ONE}", self.invoke("resume", str(session)))
        self.assert_topic(target)
        self.assertFalse((self.topic / MAINTENANCE / "patches" / PATCH_ONE).exists())

    def test_successive_reviews_use_the_immediate_predecessor(self):
        text = self.original.replace("feature=base", "feature=upstream")
        write(self.upstream, FEATURE, text)
        write(self.upstream, FOLLOWUP, "followup=upstream\n")
        target = commit(self.upstream, "Overlap with both patches")
        session = self.paused(f"conflicting {PATCH_ONE}")
        write(session / "edit", OWNED, "unrelated edit\n")
        self.assertIn("cannot change a fork-owned path", self.invoke("refresh", str(session), code=1))
        (session / "edit" / OWNED).unlink()
        resolved = text.replace("feature=upstream", "feature=resolved")
        write(session / "edit", FEATURE, resolved)
        self.invoke("refresh", str(session))
        output = self.invoke("resume", str(session), code=2)
        self.assertIn(f"conflicting {PATCH_TWO}", output)
        self.assertEqual((session / "edit" / FEATURE).read_text(), resolved)
        write(session / "edit", FOLLOWUP, "followup=fork\n")
        self.invoke("refresh", str(session))
        self.invoke("resume", str(session))
        self.assert_topic(target)
        self.assertEqual((self.topic / FEATURE).read_text(), resolved)

    def test_refresh_rescans_same_size_edit_with_preserved_mtime(self):
        text = self.original.replace("feature=base", "feature=upstream")
        write(self.upstream, FEATURE, text)
        target = commit(self.upstream, "Overlap with fork patch")
        session = self.paused(f"conflicting {PATCH_ONE}")
        edit = session / "edit" / FEATURE
        replay = session / "replay.git"
        # Model a filesystem or Git build that cannot distinguish the two
        # edits by their stat fields, while keeping both inputs on disk.
        git(replay, "config", "core.checkStat", "minimal")
        git(replay, "config", "core.trustctime", "false")
        old_time = 1_700_000_000_000_000_000
        os.utime(edit, ns=(old_time, old_time))
        self.assertIn("edited patch is empty", self.invoke("refresh", str(session), code=1))

        reviewed = text.replace("feature=upstream", "feature=reviewed")
        self.assertEqual(len(reviewed.encode()), len(edit.read_bytes()))
        write(session / "edit", FEATURE, reviewed)
        os.utime(edit, ns=(old_time, old_time))
        self.invoke("refresh", str(session))
        self.invoke("resume", str(session))
        self.assert_topic(target)
        self.assertEqual((self.topic / FEATURE).read_text(), reviewed)

    def test_rename_refresh(self):
        renamed = "src/feature-renamed.txt"
        git(self.upstream, "mv", FEATURE, renamed)
        target = commit(self.upstream, "Rename feature upstream")
        session = self.paused(f"conflicting {PATCH_ONE}")
        write(session / "edit", renamed, self.original.replace("feature=base", "feature=fork"))
        self.invoke("refresh", str(session))
        self.invoke("resume", str(session))
        self.assert_topic(target)
        paths = json.loads((self.topic / LOCK).read_bytes())["patches"][0]["paths"]
        self.assertEqual(paths, [renamed])
        self.assertFalse((self.topic / FEATURE).exists())

    def test_upstream_delete_and_reviewed_drop(self):
        (self.upstream / FEATURE).unlink()
        target = commit(self.upstream, "Remove feature upstream")
        session = self.paused(f"conflicting {PATCH_ONE}")
        self.invoke("refresh", "--drop", str(session))
        self.invoke("resume", str(session))
        self.assert_topic(target)
        self.assertFalse((self.topic / FEATURE).exists())

    def test_owned_path_collision(self):
        write(self.upstream, OWNED, "upstream also owns it\n")
        commit(self.upstream, "Collide with overlay")
        self.assertIn(f"upstream collides with fork-owned path: {OWNED}", self.prepare(code=1))
        self.assertFalse(self.topic.exists())

    def test_divergent_history(self):
        tree = git(self.upstream, "rev-parse", "HEAD^{tree}").decode().strip()
        unrelated = git(self.upstream, "commit-tree", tree, "-m", "Unrelated root").decode().strip()
        git(self.upstream, "update-ref", "HEAD", unrelated)
        self.assertIn("cannot establish ancestry", self.prepare(code=1))
        self.assertFalse(self.topic.exists())

    def test_dirty_fork(self):
        write(self.fork, "untracked.txt", "keep this file\n")
        self.assertIn("fork working tree or index has local changes", self.prepare(code=1))
        self.assertFalse(self.topic.exists())

    def test_missing_patch_blocks_preparation(self):
        (self.fork / MAINTENANCE / "patches" / PATCH_ONE).unlink()
        commit(self.fork, "Broken replay metadata")
        self.assertIn("patch files differ from series", self.prepare(code=1))
        self.assertFalse(self.topic.exists())

    def test_abort_and_restart(self):
        write(self.upstream, FEATURE, self.original.replace("feature=base", "feature=upstream"))
        target = commit(self.upstream, "Conflict to abort and restart")
        first = self.paused(f"conflicting {PATCH_ONE}")
        self.invoke("abort", str(first))
        self.assertFalse(first.exists())
        second = self.paused(f"conflicting {PATCH_ONE}")
        self.assertNotEqual(first, second)
        write(second / "edit", FEATURE, self.original.replace("feature=base", "feature=resolved"))
        self.invoke("refresh", str(second))
        self.invoke("resume", str(second))
        self.assert_topic(target)


    def install_packaging_fixture(self):
        root = SYNC.resolve().parents[2]
        shutil.copyfile(SYNC, self.fork / MAINTENANCE / SYNC.name)
        path = self.fork / WORKFLOW
        path.parent.mkdir(parents=True)
        shutil.copyfile(root / WORKFLOW, path)
        lock = json.loads((self.fork / LOCK).read_bytes())
        lock["owned"]["files"].append(WORKFLOW)
        write(self.fork, LOCK, json.dumps(lock))
        commit(self.fork, "Add packaging workflow fixture")

    def verify_packaging_step(self, fork, pin, tree, iteration):
        runner_temp = self.directory / f"runner temp {iteration}"
        upstream_git = runner_temp / "recoll-upstream.git"
        upstream_git.mkdir(parents=True)
        git(upstream_git, "init", "--quiet", "--bare", "--template=")
        git(upstream_git, "fetch", "--no-tags", "--depth=1", "--no-recurse-submodules",
            "--", str(self.upstream), f"{pin}:refs/recoll/pin")
        object_contents = working_files(upstream_git)

        workflow = (fork / WORKFLOW).read_text(encoding="utf-8")
        invocation = re.search(
            r"^      - name: Verify fork reconstruction\n"
            r"        shell: bash\n        run: (.+)$", workflow, re.M
        )
        self.assertIsNotNone(invocation)
        command = invocation.group(1)
        self.assertEqual(
            command, 'python3 maintenance/upstream/sync.py verify --upstream "$RUNNER_TEMP/recoll-upstream.git"'
        )
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", command], cwd=fork,
            env={**os.environ, "RUNNER_TEMP": str(runner_temp), "TMPDIR": str(runner_temp)},
            capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"Verified tree {tree} from Recoll {pin}", result.stdout)
        self.assertEqual(working_files(upstream_git), object_contents)

    def rebase_import(self, fork, branch, checkout, expected_tree):
        proposed = commit(checkout, f"Import {branch}")
        git(fork, "commit", "--allow-empty", "-qm", "Concurrent fork history")
        rebased_base = git_value(fork, "rev-parse", "HEAD")
        git(checkout, "rebase", rebased_base)
        rebased = git_value(checkout, "rev-parse", "HEAD")
        self.assertNotEqual(proposed, rebased)
        self.assertEqual(git_value(checkout, "rev-parse", "HEAD^"), rebased_base)
        git(fork, "merge", "--ff-only", branch)
        self.assertEqual(git_value(fork, "rev-parse", "HEAD^{tree}"), expected_tree)

    def assert_upstream_commits_absent(self, fork, commits):
        objects = git_value(fork, "rev-parse", "--path-format=absolute", "--git-path", "objects")
        self.assertFalse((Path(objects) / "info/alternates").exists())
        for revision in commits:
            with self.assertRaises(RuntimeError):
                git(fork, "cat-file", "-e", f"{revision}^{{commit}}")

    def test_two_imports_after_rebases_from_fresh_clones(self):
        self.install_packaging_fixture()
        fork = self.fork
        previous = self.pin
        seen_upstream = [previous]
        overlay_path = git_value(fork, "rev-parse", f"HEAD:{OWNED}")
        workflow_blob = git_value(fork, "rev-parse", f"HEAD:{WORKFLOW}")
        first_lock = None

        for generation in (1, 2):
            version = f"1.46.{3 + generation}"
            added_path = f"src/upstream-{generation}.txt"
            write(self.upstream, added_path, f"upstream addition {generation}\n")
            write(self.upstream, "src/RECOLL-VERSION.txt", version + "\n")
            pin = commit(self.upstream, f"Upstream revision {generation}")
            seen_upstream.append(pin)
            self.assert_upstream_commits_absent(fork, seen_upstream)

            branch = f"trial/import-{generation}"
            checkout = self.directory / f"import-{generation}"
            output = self.invoke("prepare", "--branch", branch, "--destination", str(checkout),
                                 fork=fork)
            self.assertIn(f"Upstream range: {previous}..{pin}", output)
            applied = re.findall(r"^applied (\S+)", output, re.M)
            self.assertEqual(applied, [PATCH_ONE, PATCH_TWO])
            verified = self.invoke("verify", "--worktree", fork=checkout)
            tree = re.search(r"Verified tree ([0-9a-f]{40})", verified).group(1)
            self.assertIn(f"Verified candidate tree {tree}", output)
            self.assertEqual((checkout / added_path).read_text(), f"upstream addition {generation}\n")
            self.assertEqual((checkout / FEATURE).read_text().count("feature=fork"), 1)
            self.assertEqual((checkout / FOLLOWUP).read_text().count("followup=fork"), 1)
            self.assertEqual((checkout / "src/RECOLL-VERSION.txt").read_text().strip(), version)
            self.assertEqual(json.loads((checkout / MANIFEST).read_bytes())["version-string"], version)
            lock = json.loads((checkout / LOCK).read_bytes())
            self.assertEqual(lock["upstream"]["commit"], pin)
            self.assertEqual([patch["file"] for patch in lock["patches"]], [PATCH_ONE, PATCH_TWO])
            if generation == 1:
                first_lock = lock
            else:
                self.assertEqual((checkout / "src/upstream-1.txt").read_text(), "upstream addition 1\n")

            self.rebase_import(fork, branch, checkout, tree)
            fresh = self.directory / f"fresh-{generation}"
            git(self.directory, "clone", "--quiet", "--no-local", "--no-tags", "--", str(fork), str(fresh))
            self.assert_upstream_commits_absent(fresh, seen_upstream)
            self.assertEqual(git_value(fresh, "rev-parse", "HEAD^{tree}"), tree)
            self.assertEqual(git_value(fresh, "rev-parse", f"HEAD:{OWNED}"), overlay_path)
            self.assertEqual(git_value(fresh, "rev-parse", f"HEAD:{WORKFLOW}"), workflow_blob)
            self.verify_packaging_step(fresh, pin, tree, generation)
            self.assert_upstream_commits_absent(fresh, seen_upstream)
            self.assertIn("No update", self.invoke("preview", fork=fresh))
            fork, previous = fresh, pin

        unexpected = "src/not-in-pinned-tree.txt"
        write(self.upstream, unexpected, "future upstream file\n")
        commit(self.upstream, "Unimported upstream revision")
        write(fork, unexpected, git_value(self.upstream, "show", f"HEAD:{unexpected}") + "\n")
        self.assertIn(f"A\t{unexpected}", self.invoke("verify", "--worktree", fork=fork, code=1))
        (fork / unexpected).unlink()

        write(fork, LOCK, json.dumps(first_lock))
        write(fork, MANIFEST, json.dumps({**self.manifest, "version-string": "1.46.4"}))
        stale = self.invoke("verify", "--worktree", fork=fork, code=1)
        self.assertIn("differs from candidate", stale)
        self.assertIn("A\tsrc/upstream-2.txt", stale)


if __name__ == "__main__":
    unittest.main(verbosity=2)
