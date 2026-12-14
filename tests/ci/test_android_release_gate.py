"""Exercise the actual badging guard with synthetic output, without an APK or signing keys."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


class AndroidReleaseGateTest(unittest.TestCase):
    def test_badging_fails_closed(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8"))
        step = next(step for job in workflow["jobs"].values() for step in job["steps"]
                    if step.get("name") == "Verify Release APK")
        script = step["run"]
        guard = script[script.index("if ! BADGING="):script.index("ls -lh")]
        subprocess.run(["bash", "-n"], input=guard, text=True, check=True)
        valid = "package: name='io.github.xiangwen.wifideck' versionCode='300'"
        cases = [
            ("valid", 0, valid, 0),
            ("tool error despite valid text", 7, valid, 1),
            ("empty", 0, "", 1),
            ("wrong package", 0, valid.replace("deck", "deck2"), 1),
            ("debuggable", 0, valid + "\napplication-debuggable", 1),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "aapt2"
            tool.write_text('#!/bin/sh\nprintf "%s\\n" "$TEXT"\nexit "$RC"\n', encoding="utf-8")
            tool.chmod(0o700)
            for name, rc, output, expected in cases:
                with self.subTest(name=name):
                    env = dict(PATH=os.defpath, RC=str(rc), TEXT=output,
                               APK_PATH="fixture", BUILD_TOOLS=tmp)
                    result = subprocess.run(["bash", "-eo", "pipefail"], input=guard,
                                            text=True, capture_output=True, env=env)
                    self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
