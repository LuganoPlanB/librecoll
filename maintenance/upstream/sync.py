#!/usr/bin/env python3
"""Verify and update the librecoll patch series from local Recoll objects."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MAINTENANCE = "maintenance/upstream"
LOCK = f"{MAINTENANCE}/upstream.lock.json"
MANIFEST = "vcpkg.json"
UPSTREAM_REPOSITORY = "https://framagit.org/medoc92/recoll.git"
OBJECT_ID = re.compile(r"[0-9a-f]{40}")
APPLY = ("apply", "--cached", "--binary", "--whitespace=nowarn")
SESSION_FILE = "recoll-sync-session.json"
REVIEW_REQUIRED = 2


class SyncError(Exception):
    """A validation or Git operation failed."""


def git(*args, cwd=None, git_dir=None, data=None):
    # Keep hooks, user configuration, replacement refs and lazy fetches out of
    # replay. Explicit repository arguments determine every Git operation.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LC_ALL="C")
    command = [
        "git", "--no-optional-locks", "--no-replace-objects", "--no-lazy-fetch",
        "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false",
    ]
    if git_dir is not None:
        command.append(f"--git-dir={git_dir}")
    result = subprocess.run(
        [*command, *args], cwd=cwd, input=data, capture_output=True, env=env, check=False
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise SyncError(f"git {args[0]} failed ({result.returncode}): {detail}")
    return result.stdout


def object_directory(repo):
    path = git("rev-parse", "--path-format=absolute", "--git-path", "objects", cwd=repo)
    if b"\n" in path.rstrip(b"\n"):
        raise SyncError(f"unsupported newline in Git object directory for {repo}")
    return path


def git_path(repo, option):
    value = git("rev-parse", "--path-format=absolute", option, cwd=repo)
    return Path(os.fsdecode(value.removesuffix(b"\n"))).resolve()


def repository_paths(fork, upstream):
    fork_root = git_path(fork, "--show-toplevel")
    if fork != fork_root:
        raise SyncError(f"fork must be the checkout root: {fork_root}")
    upstream_git = git_path(upstream, "--absolute-git-dir")
    bare = git("rev-parse", "--is-bare-repository", cwd=upstream).strip() == b"true"
    upstream_root = upstream_git if bare else git_path(upstream, "--show-toplevel")
    if upstream != upstream_root:
        raise SyncError(f"upstream must be the repository root: {upstream_root}")
    return {
        fork, upstream_root, upstream_git, git_path(upstream, "--git-common-dir"),
        git_path(fork, "--absolute-git-dir"), git_path(fork, "--git-common-dir"),
        Path(os.fsdecode(object_directory(upstream).removesuffix(b"\n"))).resolve(),
        Path(os.fsdecode(object_directory(fork).removesuffix(b"\n"))).resolve(),
    }


def inside_repository(path, protected):
    return any(path == root or root in path.parents for root in protected)


def temporary_parent(fork, upstream):
    protected = repository_paths(fork, upstream)
    default = Path("/tmp") if os.name != "nt" else Path(
        os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")
    ) / "Temp"
    value = next((os.environ[key] for key in ("TMPDIR", "TEMP", "TMP") if os.environ.get(key)), default)
    parent = Path(value).resolve()
    if inside_repository(parent, protected):
        raise SyncError("temporary storage must be outside the fork and upstream repositories")
    return parent


class Replay:
    def __init__(self, directory):
        self.directory = directory

    def initialize(self, fork, upstream):
        # Alternate object stores are only read. New objects and the index live here.
        self.run("init", "--quiet", "--bare", "--template=", "--object-format=sha1")
        (self.directory / "objects/info/alternates").write_bytes(
            object_directory(fork) + object_directory(upstream)
        )

    def run(self, *args, **kwargs):
        return git(*args, git_dir=self.directory, **kwargs)

    def tree(self):
        return self.run("write-tree").decode().strip()

    def blob(self, tree, path):
        return self.run("cat-file", "blob", f"{tree}:{path}")

    def entries(self, tree):
        records = self.run("ls-tree", "-r", "-t", "-z", tree).split(b"\0")
        return {
            os.fsdecode(path): fields
            for fields, path in (record.split(b"\t", 1) for record in records if record)
        }

    def snapshot(self, fork, worktree):
        head = git("rev-parse", "--verify", "HEAD^{tree}", cwd=fork).decode().strip()
        if not worktree:
            return head
        return self.scan_worktree(fork, head)

    def scan_worktree(self, directory, base_tree):
        # A reset to the same tree can retain cached stat data. Start with
        # an empty private index so equal-size edits are read from disk even
        # when the filesystem reports the same timestamps.
        self.run("read-tree", "--empty")
        self.run("read-tree", "-i", "--reset", base_tree)
        self.run(f"--work-tree={directory}", "add", "-A", "--", ".", cwd=directory)
        return self.tree()

    def diff(self, before, after):
        return self.run(
            "diff", "--binary", "--full-index", "--no-renames", "--no-ext-diff",
            "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", before, after
        )

    def changed_paths(self, before, after):
        changed = self.run(
            "diff-tree", "-r", "--no-renames", "--name-only", "-z", before, after
        )
        return sorted(os.fsdecode(path) for path in changed.split(b"\0") if path)

    def replace_files(self, files, removed, existing):
        records = [f"0 {'0' * 40}\t{path}".encode() + b"\0" for path in removed]
        for path, data in files.items():
            mode = existing.get(path, b"100644").split(b" ", 1)[0]
            blob = self.run("hash-object", "-w", "--stdin", data=data).strip()
            records.append(mode + b" " + blob + b"\t" + path.encode() + b"\0")
        self.run("update-index", "-z", "--index-info", data=b"".join(records))


def repo_path(value):
    if not isinstance(value, str) or not value or "\\" in value or "\0" in value:
        raise SyncError(f"invalid repository path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(
        part.casefold() == ".git" or part == ".." for part in path.parts
    ) or not path.parts:
        raise SyncError(f"invalid repository path: {value!r}")
    return value


def within(path, root):
    return path == root or path.startswith(root + "/")


def owned(path, rules):
    return path in rules["files"] or any(within(path, root) for root in rules["directories"])


def load_lock(replay, candidate):
    lock = json.loads(replay.blob(candidate, LOCK))
    pin = lock["upstream"]
    if lock["schema"] != 1 or pin["repository"] != UPSTREAM_REPOSITORY:
        raise SyncError("unsupported lock schema or upstream identity")
    for key in ("commit", "tree"):
        if not OBJECT_ID.fullmatch(pin[key]):
            raise SyncError(f"upstream {key} must be a full Git object ID")

    rules = lock["owned"]
    for key in ("files", "directories"):
        rules[key] = [repo_path(path) for path in rules[key]]
    roots = rules["files"] + rules["directories"]
    if (MAINTENANCE not in rules["directories"] or MANIFEST not in rules["files"]
            or len(set(roots)) != len(roots)):
        raise SyncError("invalid fork-owned paths")
    if any(within(path, root) for root in roots for path in roots if path != root):
        raise SyncError("overlapping fork-owned paths")

    filenames = set()
    for patch in lock["patches"]:
        name = repo_path(patch["file"])
        if "/" in name or not name.endswith(".patch") or name in filenames:
            raise SyncError(f"invalid or repeated patch filename: {name}")
        filenames.add(name)
        paths = [repo_path(path) for path in patch["paths"]]
        if not paths or len(paths) != len(set(paths)) or any(owned(path, rules) for path in paths):
            raise SyncError(f"invalid affected paths for patch {name}")
        if any(not patch[key].strip() for key in ("rationale", "tests", "remove_when")):
            raise SyncError(f"incomplete review metadata for patch {name}")
    return lock


def pinned_tree(replay, upstream, pin):
    commit = git("rev-parse", "--verify", f"{pin['commit']}^{{commit}}", cwd=upstream)
    if commit.decode().strip() != pin["commit"]:
        raise SyncError("upstream pin must name a commit")
    tree = replay.run("rev-parse", "--verify", f"{pin['commit']}^{{tree}}").decode().strip()
    if tree != pin["tree"]:
        raise SyncError(f"upstream tree mismatch: {tree}, expected {pin['tree']}")
    version = replay.blob(tree, "src/RECOLL-VERSION.txt").decode().strip()
    if version != pin["version"]:
        raise SyncError(f"upstream version mismatch: {version}, expected {pin['version']}")
    return tree


def check_collisions(entries, rules):
    roots = rules["files"] + rules["directories"]
    for path, fields in entries.items():
        if any(within(path, root) for root in roots) or (
            not fields.startswith(b"040000 ") and any(within(root, path) for root in roots)
        ):
            raise SyncError(f"upstream collides with fork-owned path: {path}")


def apply_series(replay, candidate, upstream_tree, patches):
    replay.run("read-tree", upstream_tree)
    previous = upstream_tree
    for patch in patches:
        name = patch["file"]
        try:
            data = replay.blob(candidate, f"{MAINTENANCE}/patches/{name}")
            replay.run(*APPLY, data=data)
        except SyncError as error:
            raise SyncError(f"patch {name}: {error}") from error
        current = replay.tree()
        paths = set(replay.changed_paths(previous, current))
        if paths != set(patch["paths"]):
            raise SyncError(f"patch {name} changed unexpected paths: {sorted(paths)}")
        previous = current


def restore_owned(replay, entries, rules):
    for path in rules["files"]:
        if path not in entries or entries[path].startswith(b"040000 "):
            raise SyncError(f"missing fork-owned file: {path}")
    overlay = b"".join(
        fields + b"\t" + os.fsencode(path) + b"\0"
        for path, fields in entries.items()
        if owned(path, rules) and not fields.startswith(b"040000 ")
    )
    replay.run("update-index", "-z", "--index-info", data=overlay)


def load_manifest(replay, candidate, version):
    manifest = json.loads(replay.blob(candidate, MANIFEST))
    if not isinstance(manifest, dict):
        raise SyncError(f"{MANIFEST} must contain a JSON object")
    if manifest.get("version-string") != version:
        raise SyncError(
            f"{MANIFEST} version-string {manifest.get('version-string')!r} "
            f"does not match the Recoll version {version!r}"
        )
    return manifest


def verify_tree(replay, upstream, candidate):
    lock = load_lock(replay, candidate)
    load_manifest(replay, candidate, lock["upstream"]["version"])
    entries = replay.entries(candidate)
    series_dir = f"{MAINTENANCE}/patches"
    patch_paths = {f"{series_dir}/{patch['file']}" for patch in lock["patches"]}
    actual_patches = {path for path in entries if path.startswith(series_dir + "/")}
    if actual_patches != patch_paths:
        raise SyncError(f"patch files differ from series: {sorted(actual_patches ^ patch_paths)}")

    upstream_tree = pinned_tree(replay, upstream, lock["upstream"])
    check_collisions(replay.entries(upstream_tree), lock["owned"])
    apply_series(replay, candidate, upstream_tree, lock["patches"])
    restore_owned(replay, entries, lock["owned"])
    reconstructed = replay.tree()
    if reconstructed != candidate:
        changed = replay.run("diff-tree", "-r", "--no-renames", "--name-status",
                             reconstructed, candidate).decode(errors="replace").strip()
        raise SyncError(
            f"reconstructed tree {reconstructed} differs from candidate {candidate}\n{changed}"
        )
    return lock


def verify(fork, upstream, worktree=False):
    parent = temporary_parent(fork, upstream)
    with tempfile.TemporaryDirectory(prefix="recoll-sync-", dir=parent) as directory:
        replay = Replay(Path(directory))
        replay.initialize(fork, upstream)
        candidate = replay.snapshot(fork, worktree)
        lock = verify_tree(replay, upstream, candidate)
        print(f"Verified tree {candidate} from Recoll {lock['upstream']['commit']} "
              f"with {len(lock['patches'])} patches.")


def clean_head(fork):
    root = git_path(fork, "--show-toplevel")
    if fork != root:
        raise SyncError(f"fork must be the checkout root: {root}")
    if git("status", "--porcelain=v1", "--untracked-files=all", cwd=fork):
        raise SyncError("fork working tree or index has local changes")
    return git("rev-parse", "--verify", "HEAD^{commit}", cwd=fork).decode().strip()


def target_pin(replay, upstream, pin, revision):
    target = git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}",
                 cwd=upstream).decode().strip()
    try:
        git("merge-base", "--is-ancestor", pin["commit"], target, cwd=upstream)
    except SyncError as error:
        raise SyncError(f"cannot establish ancestry from {pin['commit']} to {target}") from error
    tree = replay.run("rev-parse", "--verify", f"{target}^{{tree}}").decode().strip()
    version = replay.blob(tree, "src/RECOLL-VERSION.txt").decode().strip()
    if not version:
        raise SyncError("target Recoll version is empty")
    return {**pin, "commit": target, "tree": tree, "version": version}


def save_session(directory, state):
    temporary = directory / (SESSION_FILE + ".new")
    temporary.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    temporary.replace(directory / SESSION_FILE)


@contextmanager
def locked_session(directory):
    marker = directory / SESSION_FILE
    if marker.is_symlink() or not marker.is_file():
        raise SyncError(f"no update session at {directory}")
    state = json.loads(marker.read_bytes())
    if state.get("directory") != str(directory) or state.get("schema") != 1:
        raise SyncError(f"invalid update session at {directory}")
    guard = directory.with_name(directory.name + ".lock")
    try:
        guard.mkdir(mode=0o700)
    except FileExistsError as error:
        raise SyncError(f"update session is locked: {guard}") from error
    try:
        yield json.loads(marker.read_bytes())
    finally:
        guard.rmdir()


def try_patch(replay, predecessor, data):
    try:
        replay.run(*APPLY, data=data)
    except SyncError as direct_error:
        replay.run("read-tree", "-i", "--reset", predecessor)
        try:
            replay.run(*APPLY, "--reverse", "--check", data=data)
        except SyncError:
            pass
        else:
            return "redundant", predecessor, "The change already applies in reverse."
        try:
            replay.run(*APPLY, "--3way", data=data)
        except SyncError as merge_error:
            replay.run("read-tree", "-i", "--reset", predecessor)
            return "conflicting", predecessor, f"{direct_error}\n{merge_error}"
        merged = replay.tree()
        if merged == predecessor:
            return "redundant", predecessor, "Three-way application made no change."
        return "changed", merged, "Three-way application needs review."
    current = replay.tree()
    if current == predecessor:
        return "redundant", predecessor, "Application made no change."
    return "applied", current, None


def pause_update(replay, directory, state, name, predecessor, proposed, reason):
    edit = directory / "edit"
    if edit.exists():
        shutil.rmtree(edit)
    edit.mkdir()
    replay.run("read-tree", "-i", "--reset", proposed)
    replay.run(f"--work-tree={edit}", "checkout-index", "-a", cwd=edit)
    state["paused"] = {"patch": name, "predecessor": predecessor}
    save_session(directory, state)
    print(reason)
    print(f"Session: {directory}")
    print(f"Edit checkout: {edit}")


def refresh(directory, state, drop):
    paused = state["paused"]
    if paused is None:
        raise SyncError("the session has no patch awaiting review")
    name = paused["patch"]
    blob = None
    if not drop:
        replay = Replay(directory / "replay.git")
        previous = paused["predecessor"]
        current = replay.scan_worktree(directory / "edit", previous)
        lock = load_lock(replay, state["fork_tree"])
        paths = replay.changed_paths(previous, current)
        if not paths:
            raise SyncError("the edited patch is empty. Use refresh --drop to remove it explicitly")
        roots = lock["owned"]["files"] + lock["owned"]["directories"]
        if any(within(path, root) or within(root, path) for path in paths for root in roots):
            raise SyncError("a refreshed patch cannot change a fork-owned path")
        data = replay.diff(previous, current)
        blob = replay.run("hash-object", "-w", "--stdin", data=data).decode().strip()
    state["reviewed"][name] = blob
    state["paused"] = None
    save_session(directory, state)
    print(f"{'Dropped' if drop else 'Refreshed'} {name}. Run resume to replay the remaining patches.")


def check_destination(state):
    destination = Path(state["destination"])
    if destination.resolve() != destination:
        raise SyncError(f"destination no longer resolves to its original path: {destination}")
    protected = repository_paths(Path(state["fork"]), Path(state["upstream"]))
    if inside_repository(destination, protected):
        raise SyncError("topic worktree must be outside the fork and upstream repositories")
    if destination.exists() or destination.is_symlink():
        raise SyncError(f"destination already exists: {destination}")
    return destination


def publish_candidate(replay, state, candidate):
    fork = Path(state["fork"])
    destination = check_destination(state)
    head = state["fork_head"]
    branch = state["branch"]
    if clean_head(fork) != head:
        raise SyncError("fork HEAD changed during preparation")
    data = replay.diff(state["fork_tree"], candidate)
    git("worktree", "add", "-b", branch, "--", str(destination), head, cwd=fork)
    try:
        git("apply", "--binary", "--whitespace=nowarn", data=data, cwd=destination)
        if replay.snapshot(destination, worktree=True) != candidate:
            raise SyncError("topic worktree does not match the verified candidate")
    except (SyncError, OSError) as error:
        try:
            git("worktree", "remove", "--force", "--", str(destination), cwd=fork)
            git("update-ref", "-d", f"refs/heads/{branch}", head, cwd=fork)
        except (SyncError, OSError) as cleanup_error:
            raise SyncError(f"{error}\nTopic cleanup failed: {cleanup_error}") from error
        raise
    print(f"Prepared {branch} at {destination}")


def replay_update(replay, directory, state, publish):
    fork = Path(state["fork"])
    upstream = Path(state["upstream"])
    if clean_head(fork) != state["fork_head"]:
        raise SyncError("fork HEAD changed since the update started")
    if state["paused"] is not None:
        raise SyncError("review the paused patch with refresh before resuming")
    if publish:
        check_destination(state)

    baseline = state["fork_tree"]
    lock = load_lock(replay, baseline)
    target = state["target"]
    print(f"Upstream range: {lock['upstream']['commit']}..{target['commit']}")
    previous = pinned_tree(replay, upstream, target)
    check_collisions(replay.entries(previous), lock["owned"])
    replay.run("read-tree", previous)
    reviewed = state["reviewed"]
    series = []
    files = {}
    for patch in lock["patches"]:
        name = patch["file"]
        path = f"{MAINTENANCE}/patches/{name}"
        if name in reviewed:
            if reviewed[name] is None:
                print(f"dropped {name} (reviewed)")
                continue
            data = replay.run("cat-file", "blob", reviewed[name])
            replay.run(*APPLY, data=data)
            current = replay.tree()
            status, reason = "changed", None
        else:
            data = replay.blob(baseline, path)
            status, current, reason = try_patch(replay, previous, data)
            if reason is None and name == state["edit_patch"]:
                status, reason = "selected", "Patch selected for review."
        if reason is not None:
            print(f"{status} {name}")
            if publish:
                pause_update(replay, directory, state, name, previous, current, reason)
            else:
                print(reason)
            return REVIEW_REQUIRED
        paths = replay.changed_paths(previous, current)
        if name not in reviewed and paths != sorted(patch["paths"]):
            raise SyncError(f"patch {name} changed unexpected paths: {paths}")
        series.append({**patch, "paths": paths})
        refreshed = replay.diff(previous, current)
        context = " (patch context refreshed)" if status == "applied" and refreshed != data else ""
        print(f"{status} {name}{context}")
        files[path] = refreshed
        previous = current

    entries = replay.entries(baseline)
    restore_owned(replay, entries, lock["owned"])
    updated_lock = {**lock, "upstream": target, "patches": series}
    if updated_lock != lock:
        files[LOCK] = (json.dumps(updated_lock, indent=2) + "\n").encode()
    if target["version"] != lock["upstream"]["version"]:
        manifest = load_manifest(replay, baseline, lock["upstream"]["version"])
        manifest["version-string"] = target["version"]
        files[MANIFEST] = (json.dumps(manifest, indent=2) + "\n").encode()
    removed = [f"{MAINTENANCE}/patches/{patch['file']}" for patch in lock["patches"]]
    replay.replace_files(files, removed, entries)
    candidate = replay.tree()
    verify_tree(replay, upstream, candidate)
    print(f"Verified candidate tree {candidate}")
    if candidate == baseline:
        print("No changes to prepare.")
    elif publish:
        publish_candidate(replay, state, candidate)
    return 0


def start_update(fork, upstream, args):
    if object_directory(fork) == object_directory(upstream):
        raise SyncError("fork and upstream must use separate repositories")
    head = clean_head(fork)
    directory = Path(tempfile.mkdtemp(prefix="recoll-sync-", dir=temporary_parent(fork, upstream)))
    retain = False
    try:
        replay = Replay(directory / "replay.git")
        replay.initialize(fork, upstream)
        baseline = replay.run("rev-parse", f"{head}^{{tree}}").decode().strip()
        lock = verify_tree(replay, upstream, baseline)
        target = target_pin(replay, upstream, lock["upstream"], args.revision)
        if args.edit_patch and not any(patch["file"] == args.edit_patch for patch in lock["patches"]):
            raise SyncError(f"patch is not in the locked series: {args.edit_patch}")
        if target == lock["upstream"] and not args.edit_patch:
            print(f"No update. Recoll is already pinned at {target['commit']}.")
            return 0
        state = {
            "schema": 1, "directory": str(directory), "fork": str(fork),
            "upstream": str(upstream), "fork_head": head, "fork_tree": baseline,
            "target": target, "paused": None, "reviewed": {}, "edit_patch": args.edit_patch,
        }
        publish = args.command == "prepare"
        if publish:
            suffix = target["commit"][:12]
            branch = args.branch or f"planb/recoll-sync-{suffix}"
            git("check-ref-format", f"refs/heads/{branch}", cwd=fork)
            if branch.startswith("-"):
                raise SyncError(f"invalid topic branch: {branch}")
            destination = (
                args.destination.resolve() if args.destination is not None
                else fork.with_name(f"{fork.name}-recoll-sync-{suffix}")
            )
            state.update(branch=branch, destination=str(destination))
        result = replay_update(replay, directory, state, publish)
        retain = publish and result == REVIEW_REQUIRED
        return result
    finally:
        if not retain:
            shutil.rmtree(directory)


def continue_update(args):
    directory = args.session.resolve()
    with locked_session(directory) as state:
        if args.command == "abort":
            shutil.rmtree(directory)
            print(f"Aborted update session {directory}")
            return 0
        if args.command == "refresh":
            refresh(directory, state, args.drop)
            return 0
        result = replay_update(Replay(directory / "replay.git"), directory, state, publish=True)
        if result == 0:
            shutil.rmtree(directory)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify_command = commands.add_parser("verify", help="reconstruct and compare the fork tree")
    verify_command.add_argument(
        "--worktree", action="store_true", help="check the working tree including non-ignored files"
    )
    preview = commands.add_parser("preview", help="check an upstream update without keeping a session")
    prepare = commands.add_parser("prepare", help="prepare a verified candidate on a fresh branch")
    for command in (verify_command, preview, prepare):
        command.add_argument("--fork", type=Path, default=ROOT)
        command.add_argument("--upstream", type=Path)
    for command in (preview, prepare):
        command.add_argument("--revision", default="HEAD", help="local upstream revision (default HEAD)")
    preview.set_defaults(edit_patch=None)
    prepare.add_argument("--branch", help="fresh fork branch (default uses the upstream SHA)")
    prepare.add_argument("--destination", type=Path, help="path for the new worktree")
    prepare.add_argument("--edit-patch", metavar="FILENAME", help="pause for review of this patch")
    refresh_command = commands.add_parser("refresh", help="regenerate the paused patch from its edit checkout")
    refresh_command.add_argument("--drop", action="store_true", help="explicitly drop the paused patch")
    resume = commands.add_parser("resume", help="continue replay with reviewed patch edits")
    abort = commands.add_parser("abort", help="discard the isolated update session")
    for command in (refresh_command, resume, abort):
        command.add_argument("session", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command in {"refresh", "resume", "abort"}:
            return continue_update(args)
        fork = args.fork.resolve()
        upstream = (args.upstream or fork.with_name("recoll")).resolve()
        if args.command == "verify":
            verify(fork, upstream, args.worktree)
        else:
            return start_update(fork, upstream, args)
    except (SyncError, OSError, UnicodeError, KeyError, TypeError, ValueError) as error:
        print(f"recoll-sync: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
