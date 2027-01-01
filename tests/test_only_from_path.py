"""Step 53: flagscan runs only programs from the folders on the PATH, never one lying in the current folder.

Windows looks for a bare name in the current folder first, so in a challenge's folder the challenge's own
exiftool.exe, wsl.exe, python.bat or gswin64c.exe would run. The stand-ins here are harmless: batch files that
print a word, and copies of Windows' own where.exe, which only complains about its arguments.
"""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import HAS_PILLOW, run, sample
from toolkit import cli, tools
from toolkit.tools import Location

TREE = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
ENDING = ".bat" if WINDOWS else ""
SWITCH = "NoDefaultCurrentDirectoryInExePath"


class _Folders(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()

    def program(self, place, name, content=b"@echo PLANTED\r\n"):
        """A file this system takes for a program, in the folder `place` of this test's own folder."""
        path = self.folder / place / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o755)
        return str(path)

    def found(self, name, *path, at="."):
        """Where the program `name` is found with these folders on the PATH, from the current folder `at`."""
        folders = [folder if folder in ("", ".") or not (self.folder / folder).is_dir() else str(self.folder / folder)
                   for folder in path]
        with contextlib.chdir(self.folder / at), mock.patch.dict(os.environ, {"PATH": os.pathsep.join(folders)}):
            return tools._on_path(name)


class Looking(_Folders):
    def test_the_first_folder_on_the_path_that_has_it(self):
        self.program("empty", "other" + ENDING)
        first, _ = self.program("first", "exiftool" + ENDING), self.program("second", "exiftool" + ENDING)
        self.assertEqual(self.found("exiftool", "empty", "first", "second"), first)
        self.assertIsNone(self.found("steghide", "empty", "first", "second"))

    def test_never_the_current_folder(self):
        self.program("challenge", "exiftool" + ENDING)
        (self.folder / "tools").mkdir()
        for path in (["tools"], [".", "tools"], ["", "tools"], ["tools", ""], [os.path.join("..", "challenge")], []):
            with self.subTest(path=path), contextlib.chdir(self.folder / "challenge"), \
                    mock.patch.dict(os.environ, {"PATH": os.pathsep.join(path)}):
                self.assertIsNone(tools._on_path("exiftool"))

    def test_the_real_one_is_found_past_the_planted_one(self):
        self.program("challenge", "exiftool" + ENDING)
        real = self.program("tools", "exiftool" + ENDING)
        self.assertEqual(self.found("exiftool", ".", "tools", at="challenge"), real)

    def test_the_current_folder_counts_when_the_path_has_it_in_full(self):
        mine = self.program("mine", "exiftool" + ENDING)
        self.assertEqual(self.found("exiftool", "mine", at="mine"), mine)

    def test_what_is_not_a_program(self):
        (self.folder / "tools" / ("exiftool" + ENDING)).mkdir(parents=True)
        if WINDOWS:
            self.program("tools", "steghide")       # no ending
            self.program("tools", "steghide.txt")
        else:
            os.chmod(self.program("tools", "steghide"), 0o644)
        for name in ("exiftool", "steghide"):
            self.assertIsNone(self.found(name, "tools"), name)

    @unittest.skipUnless(WINDOWS, "only Windows goes by a program's ending")
    def test_endings_on_windows(self):
        self.program("tools", "exiftool.CMD")
        first = self.program("tools", "exiftool.EXE")
        self.assertEqual(self.found("exiftool", "tools").lower(), first.lower(), "in the order of PATHEXT")
        self.program("tools", "wsl.exe.bat")
        self.assertIsNone(self.found("wsl.exe", "tools"), "a name with its ending is looked for as it is")
        wsl = self.program("tools", "wsl.exe")
        self.assertEqual(self.found("wsl.exe", "tools"), wsl)

    def test_everything_else_is_found_where_it_was_before(self):
        """From an empty folder, the same answers as Python's own lookup, which was used until then."""
        names = [*tools.TOOLS_BY_NAME, "python", "python3", "git", "sh", "no-such-program"] + ["wsl.exe", "cmd"] * WINDOWS
        with contextlib.chdir(self.folder):
            for name in names:
                mine, before = tools._on_path(name), shutil.which(name)
                with self.subTest(name=name):
                    self.assertEqual(mine and os.path.normcase(mine), before and os.path.normcase(before))


class Wsl(unittest.TestCase):
    def test_wsl_is_always_started_by_its_full_path(self):
        full, started = r"C:\Windows\System32\wsl.exe", []

        def run_it(command, **how):
            started.append(command)
            return subprocess.CompletedProcess(command, 0, b"/tmp/flagscan-a1B2c3\n", b"")

        with mock.patch.object(tools, "_wsl", lambda: full), mock.patch.object(tools.subprocess, "run", run_it):
            tools._look_in_wsl(["exiftool"])
            self.assertEqual(tools._make_in_wsl({"in.bin": b"x", "more.bin": b"y"}, 5), "/tmp/flagscan-a1B2c3")
            tools._remove_in_wsl("/tmp/flagscan-a1B2c3")
            tools._run_in("exiftool", Location("WSL", "/usr/bin/exiftool"), ["-j"], "C:\\x", False, 5, None)
        self.assertEqual([command[0] for command in started], [full] * 5)


class LeftAlone(_Folders):
    """What the report says of such a file."""

    def left_alone(self, *path, at="challenge"):
        with contextlib.chdir(self.folder / at), \
                mock.patch.dict(os.environ, {"PATH": os.pathsep.join(str(self.folder / folder) for folder in path)}):
            return tools.left_alone()

    @unittest.skipUnless(WINDOWS, "only Windows looks in the current folder first")
    def test_the_names_flagscan_starts_something_by(self):
        for name in ("exiftool.bat", "WSL.EXE", "python.cmd",
                     "exiftool.txt", "steghide", "notes.exe", "node.js", "stegseek.exe"):   # no scan runs these
            self.program("challenge", name)
        (self.folder / "challenge" / "binwalk.exe").mkdir()
        self.assertEqual(self.left_alone(), ["WSL.EXE", "exiftool.bat", "python.cmd"])
        self.assertEqual(self.left_alone("challenge"), [], "on the PATH they are programs like any other")

    def test_nothing_to_say(self):
        self.program("challenge", "exiftool" if not WINDOWS else "exiftool.txt")
        self.assertEqual(self.left_alone(), [])

    def test_the_sentence(self):
        for names, start in ((["exiftool.exe"], "exiftool.exe in this folder was not run: "),
                             (["exiftool.exe", "wsl.exe"], "exiftool.exe and wsl.exe in this folder were not run: "),
                             (["a.exe", "b.exe", "c.exe"], "a.exe, b.exe and c.exe in this folder were not run: ")):
            with mock.patch.object(tools, "left_alone", lambda: names):
                self.assertEqual(cli.left_alone_line(), start + "flagscan only runs programs from the folders on your PATH")
        with mock.patch.object(tools, "left_alone", lambda: []):
            self.assertEqual(cli.left_alone_line(), "")

    def test_at_the_top_of_the_report_and_in_its_json(self):
        for names, lines in ((["exiftool.exe"], 1), ([], 0)):
            with self.subTest(names=names), mock.patch.object(tools, "left_alone", lambda: names):
                report = self.folder / f"{lines}.json"
                code, out, err = run("sample", sample("plain_flag.txt"), "--no-tools", "--json", report)
                self.assertEqual((code, err), (0, ""))
                top = out.split("\n\n")[0].splitlines()[2:]
                warnings = json.loads(report.read_text(encoding="utf-8"))["warnings"]
                self.assertEqual(top, [f"[!] {line}" for line in warnings])
                self.assertEqual(len(warnings), lines)


@unittest.skipUnless(WINDOWS, "only Windows looks in the current folder first")
class Planted(_Folders):
    """The whole program, started from a folder that holds stand-ins, as on a normal Windows."""

    def start(self, *command, plant=(), where_exe=()):
        there = Path(tempfile.mkdtemp(dir=self.folder))
        for name in plant:
            (there / name).write_bytes(b"@echo PLANTED\r\n")
        for name in where_exe:
            shutil.copy(Path(os.environ["SystemRoot"], "System32", "where.exe"), there / name)
        env = {name: value for name, value in os.environ.items() if name.lower() != SWITCH.lower()}
        env |= {"PATH": f"{TREE / 'bin'}{os.pathsep}{env['PATH']}", "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        done = subprocess.run(command, cwd=there, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=100)
        return done.returncode, done.stdout + done.stderr

    def test_the_tools_found_are_the_same(self):
        flagscan = (sys.executable, str(TREE / "flagscan.py"), "--tools")
        self.assertEqual(self.start(*flagscan, plant=["exiftool.bat", "steghide.cmd"], where_exe=["wsl.exe", "zsteg.exe"]),
                         self.start(*flagscan))

    def test_the_flagscan_command_and_what_the_report_says(self):
        code, out = self.start("cmd", "/c", "flagscan", "sample", sample("plain_flag.txt"), "--no-tools",
                               plant=["python.bat", "exiftool.bat"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("PLANTED", out)
        self.assertEqual(out.splitlines()[2], "[!] exiftool.bat and python.bat in this folder were not run: "
                                              "flagscan only runs programs from the folders on your PATH")
        self.assertIn("[+] sample{plain_sight}", out)

    def test_the_command_passes_its_exit_code_on_and_leaves_the_window_as_it_was(self):
        _, out = self.start("cmd", "/v:on", "/c", f"call flagscan sample & echo code=!errorlevel! set=[!{SWITCH}!]")
        self.assertIn(f"code=2 set=[!{SWITCH}!]", out.splitlines(), "2: no files were given; and cmd shows the name "
                      "of a variable that isn't set as it was typed")

    @unittest.skipUnless(HAS_PILLOW, "needs Pillow")
    def test_ghostscript_for_a_converter(self):
        """Pillow starts it by its bare name for an EPS picture, whatever the file is called."""
        eps = self.folder / "drawing.png"
        eps.write_bytes(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 20 20\n%%EndComments\n0 0 20 20 rectfill\n%%EOF\n")
        _, out = self.start(sys.executable, str(TREE / "flagscan.py"), "--convert", "bmp", str(eps),
                            where_exe=["gswin32c.exe", "gswin64c.exe", "gs.exe"])
        self.assertNotIn("Command '[", out, "what Pillow says when the program it started failed")


if __name__ == "__main__":
    unittest.main()
