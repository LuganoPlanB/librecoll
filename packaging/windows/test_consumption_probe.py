import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from consumption_probe import Replay, restore_profile


class ConsumptionTests(unittest.TestCase):
    def test_exact_cli_and_python_hit_sets_reject_stale_file(self):
        reports = []
        path = Path("documents/évolving note.txt")
        url = f"file:///{path.as_posix()}"
        encoded = base64.b64encode(url.encode("utf-8"))
        hit = b"Recoll query: token\n1 results\nurl " + encoded + b"\n"
        miss = b"Recoll query: token\n0 results\n"
        expected = {"present": path, "erased": None}
        replay = Replay(Path("package"), Path("work"), {}, "3.11.9", reports, "minimal", 1)
        profile = Path("profile")
        python = json.dumps({"present": [url], "erased": []}).encode("utf-8")
        stale = json.dumps({"present": [url], "erased": [url]}).encode("utf-8")
        with patch.object(replay, "run", side_effect=[hit, miss, python, hit, hit, stale]):
            replay.case("initial-cli", replay.cli, profile, expected)
            replay.case("initial-python", replay.python, profile, expected)
            replay.case("stale-cli", replay.cli, profile, expected)
            replay.case("stale-python", replay.python, profile, expected)
        self.assertEqual([row["status"] for row in reports], ["pass", "pass", "fail", "fail"])

    def test_migration_and_rollback_copy_database_and_relocate_private_cache(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = root / "checkpoint"
            (snapshot / "xapiandb").mkdir(parents=True)
            database = snapshot / "xapiandb" / "state"
            database.write_bytes(b"checked-in document")
            config = 'topdirs = "C:/Documents"\ncachedir = C:/old/cache\ndbdir = xapiandb\n'
            (snapshot / "recoll.conf").write_text(config, encoding="utf-8")
            migrated = root / "migrated profile"
            restore_profile(snapshot, migrated)
            (migrated / "xapiandb" / "state").unlink()
            rollback = root / "rollback profile"
            restore_profile(snapshot, rollback)
            self.assertEqual((rollback / "xapiandb" / "state").read_bytes(), database.read_bytes())
            for profile in (migrated, rollback):
                self.assertEqual((profile / "recoll.conf").read_text(encoding="utf-8").splitlines(), [
                    'topdirs = "C:/Documents"', "dbdir = xapiandb", f"cachedir = {(profile / 'cache').as_posix()}",
                ])
                self.assertTrue((profile / "cache").is_dir())
            self.assertEqual((snapshot / "recoll.conf").read_text(encoding="utf-8"), config)


if __name__ == "__main__":
    unittest.main()
