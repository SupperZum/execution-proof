"""Execute the rendered Run Command against local stand-ins for curl and the installer."""

from hashlib import sha384
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from qualification.run_command import ORDER, render, run_command_resource

CLIENT = "11111111-1111-4111-8111-111111111111"


class RunCommand(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.dir)])
        self.blobs = self.dir / "blobs"
        self.blobs.mkdir()
        self.log = self.dir / "installed.log"
        installer = f"import sys\nopen({str(self.log)!r}, 'a').write(' '.join(sys.argv[1:]) + ' ' + str(len(sys.stdin.buffer.read())) + '\\n')\n"
        self.files = {"install_host.py": installer.encode()}
        for kind in ORDER:
            self.files[kind + ".tar.gz"] = (kind * 7).encode()
        for name, data in self.files.items():
            (self.blobs / name).write_bytes(data)
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        # curl stand-in: IMDS returns a token, blob URLs copy from the local store.
        (bin_dir / "curl").write_text(
            "#!/bin/bash\nout=''; url=''\nwhile [ $# -gt 0 ]; do case $1 in -o) out=$2; shift;; http*) url=$1;; esac; shift; done\n"
            'case $url in *169.254.169.254*) echo \'{"access_token":"t.o.k"}\';; '
            f'*) cp "{self.blobs}/${{url##*/}}" "$out";; esac\n'
        )
        (bin_dir / "curl").chmod(0o755)
        self.env = dict(os.environ, PATH=f"{bin_dir}:/usr/bin:/bin")

    def steps(self, kinds):
        return [(k, k + ".tar.gz", sha384(self.files[k + ".tar.gz"]).hexdigest()) for k in kinds]

    def run_script(self, script):
        path = self.dir / "run.sh"
        path.write_text(script)
        return subprocess.run(["bash", path], env=self.env, capture_output=True, timeout=30)

    def test_installs_in_order_with_pins_and_no_secrets(self):
        installer = ("install_host.py", sha384(self.files["install_host.py"]).hexdigest())
        script = render("stage01", "images", CLIENT, installer, self.steps(ORDER))
        self.assertNotIn("PRIVATE", script)
        self.assertNotIn("t.o.k", script)
        result = self.run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        rows = self.log.read_text().splitlines()
        self.assertEqual([row.split()[0] for row in rows], list(ORDER))
        self.assertTrue(all(row.split()[1] == "--sha384" for row in rows))
        resource = run_command_resource("/subscriptions/x/vm", "onb17-install", script)
        self.assertFalse(resource["body"]["properties"]["asyncExecution"])

    def test_rejects_swapped_payload_and_wrong_order(self):
        installer = ("install_host.py", sha384(self.files["install_host.py"]).hexdigest())
        steps = self.steps(("identity", "authority"))
        (self.blobs / "authority.tar.gz").write_bytes(b"replaced")
        result = self.run_script(render("stage01", "images", CLIENT, installer, steps))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([r.split()[0] for r in self.log.read_text().splitlines()], ["identity"])
        with self.assertRaises(ValueError):
            render("stage01", "images", CLIENT, installer, self.steps(("authority", "identity")))
        with self.assertRaises(ValueError):
            render("stage01", "images", CLIENT, ("install_host.py", "0" * 95), steps)


if __name__ == "__main__":
    unittest.main()
