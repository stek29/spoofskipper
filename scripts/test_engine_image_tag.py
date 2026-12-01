from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("engine-image-tag.py")
REPLACE = "github.com/sagernet/sing-box => github.com/stek29/spoofskipper-sing-box"


class EngineImageTagTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "scripts").mkdir()
        (self.root / "engine").mkdir()
        shutil.copyfile(SCRIPT, self.root / "scripts" / SCRIPT.name)
        self.env = self.root / ".env"
        self.env.write_text(
            "VERSION_ENGINE=8\nENGINE_IMAGE_TAG=v8-sb1.14.6-ss.1\nVERSION_OTHER=3\n",
            encoding="utf-8",
        )
        self.go_mod = self.root / "engine/go.mod"
        self.go_mod.write_text(f"replace {REPLACE} v1.14.6-ss.1\n", encoding="utf-8")

    def run_helper(self, *args):
        return subprocess.run(
            [sys.executable, self.root / "scripts" / SCRIPT.name, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_check_pinned_tag(self):
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "v8-sb1.14.6-ss.1")

    def test_release_counter_drift(self):
        self.env.write_text(self.env.read_text().replace("VERSION_ENGINE=8", "VERSION_ENGINE=9"))
        self.assertNotEqual(self.run_helper().returncode, 0)
        self.assertEqual(self.run_helper("--write").returncode, 0)
        self.assertEqual(
            self.env.read_text(),
            "VERSION_ENGINE=9\nENGINE_IMAGE_TAG=v9-sb1.14.6-ss.1\nVERSION_OTHER=3\n",
        )
        self.assertEqual(self.run_helper().returncode, 0)

    def test_fork_pin_drift(self):
        self.go_mod.write_text(f"replace (\n\t{REPLACE} v1.14.7-ss.2 // pin\n)\n")
        self.assertNotEqual(self.run_helper().returncode, 0)
        result = self.run_helper("--write")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "v8-sb1.14.7-ss.2")

    def test_untagged_replacement_rejected(self):
        self.go_mod.write_text("replace github.com/sagernet/sing-box => ../sing-box\n")
        self.assertNotEqual(self.run_helper("--write").returncode, 0)
        self.assertIn("ENGINE_IMAGE_TAG=v8-sb1.14.6-ss.1\n", self.env.read_text())


if __name__ == "__main__":
    unittest.main()
