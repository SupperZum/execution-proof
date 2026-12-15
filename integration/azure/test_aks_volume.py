"""Exercise the exact non-root entrypoint used on AKS Disk CSI remounts."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase

from aks_workloads import private_state_command


class Volume(TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.state = Path(tmp) / "control"
        self.command = [*private_state_command("worker")[:4], str(self.state), "/usr/bin/true"]

    def test_remount_tightens_private_state_without_touching_contents(self):
        subprocess.run(self.command, check=True)
        self.state.mkdir()
        self.state.chmod(0o2770)
        database = self.state / "launch.sqlite"
        database.write_bytes(b"previous incarnation")
        database.chmod(0o660)
        for _ in range(2):
            subprocess.run(self.command, check=True)
            self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
            self.assertEqual(database.stat().st_mode & 0o777, 0o600)
            self.assertEqual(database.read_bytes(), b"previous incarnation")

    def test_rejects_links_and_world_access(self):
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o777)
        self.assertNotEqual(subprocess.run(self.command, capture_output=True).returncode, 0)
        self.state.chmod(0o700)
        other = self.state.parent / "other"
        other.write_text("other")
        other.chmod(0o660)
        link = self.state / "entry"
        link.symlink_to(other)
        self.assertNotEqual(subprocess.run(self.command, capture_output=True).returncode, 0)
        link.unlink()
        os.link(other, link)
        self.assertNotEqual(subprocess.run(self.command, capture_output=True).returncode, 0)
        self.assertEqual(other.stat().st_mode & 0o777, 0o660)
