"""Exercise the actual badging guard with synthetic output, without an APK or signing keys."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]


def extract_step_run_script(workflow_text: str, step_name: str) -> str:
    """Extract the `run:` block of a named workflow step using only the Python stdlib."""
    lines = workflow_text.splitlines()
    matched_scripts = []

    i = 0
    while i < len(lines):
        item_match = re.match(r"^(\s*)-\s+(.*)$", lines[i])
        if not item_match:
            i += 1
            continue

        item_indent = len(item_match.group(1))
        item_lines = [lines[i]]
        i += 1
        while i < len(lines):
            line = lines[i]
            if line.strip() and (len(line) - len(line.lstrip(" "))) <= item_indent:
                break
            item_lines.append(line)
            i += 1

        first_after_dash = item_match.group(2)
        key_indent = len(item_lines[0]) - len(first_after_dash)
        normalized = [(" " * key_indent) + first_after_dash] + item_lines[1:]

        found_name = None
        found_run = None
        j = 0
        while j < len(normalized):
            line = normalized[j]
            name_match = re.match(r"^ {" + str(key_indent) + r"}name:\s*(.+?)\s*$", line)
            if name_match:
                raw_name = name_match.group(1)
                if len(raw_name) >= 2 and raw_name[0] == raw_name[-1] and raw_name[0] in ("'", '"'):
                    raw_name = raw_name[1:-1]
                found_name = raw_name
                j += 1
                continue

            run_block = re.match(
                r"^ {" + str(key_indent) + r"}run:\s*\|[-+]?(?:\s+#.*)?$", line
            )
            if run_block:
                j += 1
                body_lines = []
                while j < len(normalized):
                    sub = normalized[j]
                    if sub.strip() and (len(sub) - len(sub.lstrip(" "))) <= key_indent:
                        break
                    body_lines.append(sub)
                    j += 1
                found_run = textwrap.dedent("\n".join(body_lines))
                continue

            run_inline = re.match(r"^ {" + str(key_indent) + r"}run:\s*(.+?)\s*$", line)
            if run_inline:
                found_run = run_inline.group(1)
                j += 1
                continue

            j += 1

        if found_name == step_name:
            if not found_run or not found_run.strip():
                raise AssertionError(f"Step {step_name!r} has an empty or missing run script")
            matched_scripts.append(found_run)

    if len(matched_scripts) != 1:
        raise AssertionError(
            f"Expected exactly 1 step named {step_name!r}, found {len(matched_scripts)}"
        )
    return matched_scripts[0]


class AndroidReleaseGateTest(unittest.TestCase):
    def test_extractor_fails_closed(self):
        with self.assertRaises(AssertionError):
            extract_step_run_script("jobs:\n  a:\n    steps:\n      - name: Other\n        run: |\n          echo hi\n",
                                    "Verify Release APK")
        with self.assertRaises(AssertionError):
            extract_step_run_script("jobs:\n  a:\n    steps:\n      - name: Verify Release APK\n",
                                    "Verify Release APK")

    def test_badging_fails_closed(self):
        workflow_text = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        script = extract_step_run_script(workflow_text, "Verify Release APK")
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
