"""Step 35: typed alone, flagscan asks for the prefix, then a file or text; bin\\ makes it a command."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import Keyboard, run, sample
from toolkit import asking

BIN = Path(__file__).resolve().parent.parent / "bin"
TEXT = "c2FtcGxle3R5cGVkfQ=="   # base64 of sample{typed}
ZIP_FLAG = "[+] sample{inside_a_zip}"
TYPED_FLAG = "[+] sample{typed}"
HEADER = "flag prefix: sample  (flags look like sample{...})"   # each scan's first line


class DoneWhen(unittest.TestCase):
    def test_flagscan_works_from_any_folder(self):
        """`flagscan sample flag_in.zip` typed in another folder, with bin\\ on the PATH (Windows) or a link to
        bin/flagscan on it, as ~/.local/bin holds (WSL). Only this test's PATH changes."""
        with tempfile.TemporaryDirectory() as folder:
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            if os.name == "nt":
                env["PATH"] = f"{BIN}{os.pathsep}{env['PATH']}"
                command = ["cmd", "/c", "flagscan"]
            else:
                links = Path(folder, "links")
                links.mkdir()
                (links / "flagscan").symlink_to(BIN / "flagscan")
                env["PATH"] = f"{links}{os.pathsep}{env['PATH']}"
                command = ["flagscan"]
            done = subprocess.run([*command, "sample", sample("flag_in.zip"), "--no-tools"], cwd=folder, env=env,
                                  capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace"))
        self.assertIn(ZIP_FLAG, done.stdout.decode("utf-8", "replace"))

    def test_typed_alone_it_asks(self):
        code, out, err = run(keyboard=["sample", sample("flag_in.zip"), ""])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith(asking.ASK_PREFIX + asking.ASK_FIRST))
        self.assertIn(ZIP_FLAG, out)
        self.assertEqual(out.count(HEADER), 1)
        self.assertTrue(out.endswith(asking.ASK_NEXT))   # then the empty line stopped it


class Answers(unittest.TestCase):
    def test_text_is_scanned_as_text(self):
        code, out, err = run(keyboard=["sample", TEXT, ""])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(asking.NOT_A_FILE + "\n" + HEADER, out)
        self.assertIn("[text you typed] 20 bytes", out)
        self.assertIn(TYPED_FLAG, out)

    def test_the_next_one_keeps_the_prefix(self):
        code, out, err = run(keyboard=["sample", sample("flag_in.zip"), TEXT, ""])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count(HEADER), 2)
        self.assertLess(out.index(ZIP_FLAG), out.index(asking.ASK_NEXT), out.index(TYPED_FLAG))

    def test_dragged_paths_lose_their_quotes(self):
        """Windows puts a dragged path with a space in "...", WSL in '...'; typed without quotes it is taken whole."""
        with tempfile.TemporaryDirectory() as folder:
            spaced = os.path.join(folder, "my flag.zip")
            shutil.copy(sample("flag_in.zip"), spaced)
            code, out, err = run(keyboard=["sample", f'"{spaced}"', f"'{spaced}'", spaced, ""])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count(f"[{spaced}] 264 bytes"), 3)
        self.assertEqual(out.count(ZIP_FLAG), 3)
        self.assertNotIn(asking.NOT_A_FILE, out)

    def test_several_files_dragged_at_once(self):
        code, out, err = run(keyboard=["sample", f'"{sample("flag_in.zip")}" {sample("base64.txt")}', ""])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count(HEADER), 1)
        self.assertTrue(any(line.startswith("2 files scanned, ") for line in out.splitlines()))

    def test_a_wrong_prefix_is_asked_again(self):
        code, out, err = run(keyboard=["sample{...}", "sample", sample("flag_in.zip"), ""])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith(asking.ASK_PREFIX + "type the flag prefix without the braces: sample\n"
                                       + asking.ASK_PREFIX + asking.ASK_FIRST))
        self.assertIn(ZIP_FLAG, out)

    def test_a_folder_is_not_scanned(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err = run(keyboard=["sample", folder, ""])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"{folder} is a folder: drag in the files inside it\n{asking.ASK_FIRST}", out)
        self.assertNotIn(HEADER, out)

    def test_text_starting_with_a_dash_is_not_an_option(self):
        code, out, err = run(keyboard=["sample", "-x sample{dash}", ""])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("[+] sample{dash}", out)

    def test_options_apply_to_each_scan(self):
        code, out, err = run("--no-tools", "--quiet", keyboard=["sample", sample("flag_in.zip"), TEXT, ""])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count("tools: off for this scan (--no-tools)"), 2)
        self.assertNotIn("  File type: ", out)   # --quiet: findings only

    def test_a_wrong_option_is_refused_before_asking(self):
        code, out, err = run("--passphrase", "sunset", "--no-tools", keyboard=["sample", sample("flag_in.zip"), ""])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: --passphrase is for steghide, which is off for this scan"))


class Stopping(unittest.TestCase):
    def test_an_empty_prefix_stops(self):
        self.assertEqual(run(keyboard=[""]), (0, asking.ASK_PREFIX, ""))

    def test_the_end_of_the_input_stops(self):
        """No empty line: the input just ends (Ctrl+Z then Enter on Windows, Ctrl+D in WSL)."""
        code, out, err = run(keyboard=["sample", sample("flag_in.zip")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count(HEADER), 1)
        self.assertTrue(out.endswith(asking.ASK_NEXT + "\n"))

    def test_ctrl_c_stops_quietly(self):
        class Interrupted(Keyboard):
            def readline(self, *args):
                line = super().readline(*args)
                if not line:
                    raise KeyboardInterrupt
                return line

        with mock.patch("tests.helpers.Keyboard", Interrupted):
            code, out, err = run(keyboard=["sample"])
        self.assertEqual((code, err), (130, ""))
        self.assertTrue(out.endswith(asking.ASK_FIRST + "\n"))

    def test_piped_input_keeps_the_error(self):
        code, out, err = run()   # the helpers tell flagscan no one is at the keyboard
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: nothing was given\n"))


class Understood(unittest.TestCase):
    def test_what_a_line_names(self):
        zip_path, text_path = sample("flag_in.zip"), sample("base64.txt")
        for line, expected in (
            (zip_path, ("files", [zip_path])),
            (f'  "{zip_path}"  ', ("files", [zip_path])),
            (f"{zip_path} '{text_path}'", ("files", [zip_path, text_path])),
            (f"{zip_path} {zip_path}.missing", ("text", f"{zip_path} {zip_path}.missing")),
            ("it's a flag: sample{x}", ("text", "it's a flag: sample{x}")),
            (f"  {TEXT}  ", ("text", TEXT)),
        ):
            with self.subTest(line=line):
                self.assertEqual(asking.understood(line), expected)


class Launchers(unittest.TestCase):
    def test_the_windows_launcher_has_windows_line_endings(self):
        data = (BIN / "flagscan.cmd").read_bytes()   # cmd.exe can misread a batch file with LF endings
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))
        self.assertIn(b'python "%~dp0..\\flagscan.py" %*', data)

    def test_the_wsl_launcher_is_a_shell_script(self):
        data = (BIN / "flagscan").read_bytes()
        self.assertTrue(data.startswith(b"#!/bin/sh\n"))
        self.assertNotIn(b"\r", data)


if __name__ == "__main__":
    unittest.main()
