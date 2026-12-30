"""Offline tests using the real patch series and disposable Git checkouts."""

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


MAINTENANCE = Path("maintenance/upstream")
ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = Path(os.environ.get("RECOLL_SYNC_TEST_UPSTREAM", ROOT.with_name("recoll"))).resolve()


def git(repo, *args, data=None):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=Replay fixture",
         "-c", "user.email=replay@example.invalid", *args],
        input=data, capture_output=True, check=True
    ).stdout.strip()


def fixture(repo, source, tree, checkout=False):
    repo.mkdir()
    git(repo, "init", "--quiet", "--template=")
    objects = git(source, "rev-parse", "--path-format=absolute", "--git-path", "objects")
    (repo / ".git/objects/info/alternates").write_bytes(objects + b"\n")
    git(repo, "read-tree", tree)
    if checkout:
        git(repo, "checkout-index", "-a")


def commit(repo):
    tree = git(repo, "write-tree").decode()
    git(repo, "update-ref", "HEAD", git(repo, "commit-tree", tree, "-m", "Fixture").decode())
    return tree


class VerifyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="recoll-sync-test-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.fork = self.directory / "fork"
        fixture(self.fork, ROOT, git(ROOT, "rev-parse", "HEAD^{tree}").decode(), checkout=True)
        shutil.copytree(ROOT / MAINTENANCE, self.fork / MAINTENANCE,
                        dirs_exist_ok=True, symlinks=True)

    def verify(self, *args, upstream=UPSTREAM):
        return subprocess.run(
            [sys.executable, str(self.fork / MAINTENANCE / "sync.py"), "verify",
             "--upstream", str(upstream), *args],
            capture_output=True, text=True, check=False
        )

    def assert_rejected(self, result, detail):
        self.assertEqual(result.returncode, 1, result)
        self.assertIn(detail, result.stderr)

    def test_complete_worktree(self):
        git(self.fork, "add", "-A")
        tree = commit(self.fork)
        index = (self.fork / ".git/index").read_bytes()
        result = self.verify("--worktree")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Verified tree {tree}", result.stdout)
        self.assertEqual((self.fork / ".git/index").read_bytes(), index)

    def test_committed_tree_includes_modes_and_symlinks(self):
        executable = self.fork / MAINTENANCE / "fixture-executable"
        executable.write_text("#!/bin/sh\n", encoding="utf-8")
        executable.chmod(0o755)
        (self.fork / MAINTENANCE / "fixture-link").symlink_to(executable.name)
        git(self.fork, "add", "-A")
        tree = commit(self.fork)
        self.assertEqual(git(self.fork, "status", "--porcelain"), b"")
        self.assertIn(b"100755 blob", git(self.fork, "ls-tree", tree, str(MAINTENANCE / executable.name)))
        self.assertIn(b"120000 blob", git(self.fork, "ls-tree", tree, str(MAINTENANCE / "fixture-link")))
        executable.write_text("working copy only\n", encoding="utf-8")
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"Verified tree {tree}", result.stdout)

    def test_missing_patch(self):
        git(self.fork, "add", "-A")
        commit(self.fork)
        name = "001-wide-window-api.patch"
        (self.fork / MAINTENANCE / "patches" / name).unlink()
        result = self.verify("--worktree")
        self.assert_rejected(result, "patch files differ from series")
        self.assertIn(name, result.stderr)

    def test_missing_series_entry_and_patch(self):
        lock_path = self.fork / MAINTENANCE / "upstream.lock.json"
        lock = json.loads(lock_path.read_bytes())
        patch = lock["patches"].pop(0)
        (self.fork / MAINTENANCE / "patches" / patch["file"]).unlink()
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        git(self.fork, "add", "-A")
        commit(self.fork)
        self.assert_rejected(self.verify(), "M\tsrc/common/rclinit.cpp")

    def test_undeclared_file(self):
        git(self.fork, "add", "-A")
        commit(self.fork)
        (self.fork / "src/undeclared-sync-fixture.txt").write_text("extra\n", encoding="utf-8")
        self.assert_rejected(self.verify("--worktree"), "A\tsrc/undeclared-sync-fixture.txt")

    def test_undeclared_mode_change(self):
        git(self.fork, "add", "-A")
        commit(self.fork)
        path = self.fork / "README.md"
        path.chmod(path.stat().st_mode ^ stat.S_IXUSR)
        self.assert_rejected(self.verify("--worktree"), "M\tREADME.md")

    def test_upstream_owned_path_collision(self):
        lock_path = self.fork / MAINTENANCE / "upstream.lock.json"
        lock = json.loads(lock_path.read_bytes())
        upstream = self.directory / "upstream"
        fixture(upstream, UPSTREAM, lock["upstream"]["tree"])
        blob = git(upstream, "hash-object", "-w", "--stdin", data=b"upstream addition\n")
        git(upstream, "update-index", "--add", "--cacheinfo", f"100644,{blob.decode()},docs/FAQ.txt")
        lock["upstream"]["tree"] = commit(upstream)
        lock["upstream"]["commit"] = git(upstream, "rev-parse", "HEAD").decode()
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        git(self.fork, "add", "-A")
        commit(self.fork)
        self.assert_rejected(self.verify(upstream=upstream),
                             "upstream collides with fork-owned path: docs/FAQ.txt")


if __name__ == "__main__":
    unittest.main(verbosity=2)
