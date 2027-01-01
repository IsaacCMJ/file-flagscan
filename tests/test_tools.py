"""Tests for Step 25: the tool adapter, the one place that finds and runs outside programs.

Most tests stand in a fake for what's installed, so they give the same answer on any machine.
The last class runs real tools (steghide, exiftool) and is skipped where they aren't installed.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples

from tests.helpers import blocks, run as run_flagscan, sample
from toolkit import tools
from toolkit.model import Kind
from toolkit.tools import Location

PYTHON = {"pytool": Location("this system", sys.executable)}   # Python itself, standing in for a tool


def fake_tools(**where):
    """A stand-in for locate_all(): every known tool missing, except the ones given."""
    found = {tool.name: None for tool in tools.TOOLS}
    for name, place in where.items():
        found[name] = Location(place, f"/usr/bin/{name}")
    return found


class Finding(unittest.TestCase):
    """Looking on this system first, then inside WSL."""

    def locate(self, here=(), in_wsl=None, windows=True):
        tools.locate_all.cache_clear()
        which = lambda name: f"/here/{name}" if name in here else None
        try:
            with mock.patch.object(tools, "_on_path", which), \
                 mock.patch.object(tools, "_wsl", lambda: "wsl.exe" if windows else None), \
                 mock.patch.object(tools, "_look_in_wsl", lambda names: {n: f"/usr/bin/{n}" for n in (in_wsl or ()) if n in names}):
                return tools.locate_all()
        finally:
            tools.locate_all.cache_clear()

    def test_this_system_comes_first(self):
        found = self.locate(here=("steghide",), in_wsl=("steghide", "exiftool"))
        self.assertEqual(found["steghide"], Location("this system", "/here/steghide"))
        self.assertEqual(found["exiftool"], Location("WSL", "/usr/bin/exiftool"))
        self.assertIsNone(found["zsteg"])

    def test_no_wsl_means_this_system_only(self):
        found = self.locate(here=(), in_wsl=("steghide",), windows=False)
        self.assertIsNone(found["steghide"])

    def test_every_planned_tool_is_known(self):
        self.assertEqual([tool.name for tool in tools.TOOLS],
                         ["steghide", "stegseek", "zsteg", "pngcheck", "exiftool", "binwalk", "mmls", "fls",
                          "icat", "tshark", "node"])


class Running(unittest.TestCase):
    def run_python(self, script, args=(), files=None, seconds=30):
        with mock.patch.object(tools, "locate_all", lambda: PYTHON):
            return tools.run("pytool", ["-c", script, *args], files=files, seconds=seconds)

    def test_the_data_arrives_as_a_file_and_new_files_come_back(self):
        result = self.run_python("print(open('in.txt').read().upper()); open('out.txt', 'w').write('made')",
                                 files={"in.txt": b"hello"})
        self.assertTrue(result.ran)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.output.strip(), "HELLO")
        self.assertEqual(result.files, {"out.txt": b"made"}, "only files the program created come back")

    def test_files_written_in_folders_come_back_with_their_folders(self):
        # a program that keeps folders, as tsk_recover did with a disk image's files (Step 28)
        script = ("import os; os.makedirs('out/home/kim'); open('out/home/kim/notes.txt', 'w').write('hi');"
                  "open('out/top.txt', 'w').write('top'); os.makedirs('out/empty')")
        result = self.run_python(script, files={"in.bin": b"disk"})
        self.assertEqual(result.files, {"out/home/kim/notes.txt": b"hi", "out/top.txt": b"top"})

    def test_a_link_the_program_made_is_not_followed(self):
        # a link could point anywhere on the machine; where links can't be made, nothing comes back either
        script = chr(10).join(["import os",
                               "try:",
                               "    os.symlink(os.path.dirname(os.__file__), 'away')",
                               "    os.symlink(os.__file__, 'file_link')",
                               "except OSError:",
                               "    pass",
                               "open('real.txt', 'w').write('real')"])
        result = self.run_python(script)
        self.assertEqual(result.files, {"real.txt": b"real"})

    def test_its_normal_output_is_kept_as_bytes_too(self):
        # zsteg -E writes a reading's raw bytes there (Step 27b); read as text, they would be spoiled
        script = "import sys; sys.stdout.buffer.write(bytes(range(256))); print('note', file=sys.stderr)"
        result = self.run_python(script)
        self.assertEqual(result.stdout, bytes(range(256)), "only the normal output, byte for byte")
        self.assertIn("note", result.output)

    def test_arguments_arrive_exactly_as_given(self):
        odd = ["a b", 'q"uote', "semi;colon", "$HOME", "back\\slash", "", "x.jpg; rm -rf ~"]
        result = self.run_python("import sys, json; print(json.dumps(sys.argv[1:]))", odd)
        self.assertEqual(json.loads(result.output), odd, "nothing is read by a shell")

    def test_the_folder_is_deleted_afterwards(self):
        result = self.run_python("import os; print(os.getcwd())")
        folder = result.output.strip()
        self.assertIn("flagscan-tool-", folder)
        self.assertFalse(os.path.exists(folder))

    def test_a_failing_program_reports_its_exit_code(self):
        result = self.run_python("import sys; print('broken', file=sys.stderr); sys.exit(3)")
        self.assertEqual((result.ran, result.code), (True, 3))
        self.assertIn("broken", result.output)

    def test_a_hanging_program_is_stopped(self):
        result = self.run_python("import time; time.sleep(10)", seconds=1)
        self.assertTrue(result.timed_out)

    def test_a_missing_tool_runs_nothing(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            result = tools.run("steghide", ["--version"])
        self.assertFalse(result.ran)

    def test_skipped_and_stopped_messages(self):
        note = tools.skipped("steghide", "steghide")
        self.assertEqual(note.kind, Kind.NOTE)
        self.assertEqual(note.message, "steghide skipped: steghide isn't installed. "
                                       "To install it in Ubuntu: sudo apt install steghide")
        warning = tools.stopped("steghide", "steghide", 120)
        self.assertEqual(warning.kind, Kind.WARNING)
        self.assertIn("stopped after 120 seconds", warning.message)


class FoldersRemoved(unittest.TestCase):
    """A tool's folder goes even when it is still in use at first, as a Windows folder is for some milliseconds after a
    program in WSL has ended (Step 25b)."""

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="flagscan-test-")
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        Path(self.folder, "in.bin").write_bytes(b"x")

    def test_as_soon_as_it_is_let_go(self):
        # Windows doesn't remove a folder that a running program was started in (Linux does)
        program = subprocess.Popen([sys.executable, "-c", "import time; print('started', flush=True); time.sleep(0.3)"],
                                   cwd=self.folder, stdout=subprocess.PIPE)
        with program:
            program.stdout.readline()
            tools._remove(self.folder)
            self.assertFalse(os.path.exists(self.folder))

    def test_one_that_is_never_let_go_doesnt_stop_the_scan(self):
        with mock.patch.object(tools, "REMOVE_SECONDS", 0.05), mock.patch.object(tools.shutil, "rmtree") as tried:
            tools._remove(self.folder)
        self.assertGreater(tried.call_count, 1)
        self.assertTrue(os.path.exists(self.folder), "it stays, and nothing is raised")


class SharedPlace(unittest.TestCase):
    """One folder for several runs on the same files (Step 36: Sleuth Kit on a disk image)."""

    def run_python(self, script, place, args=(), seconds=30):
        with mock.patch.object(tools, "locate_all", lambda: PYTHON):
            return tools.run("pytool", ["-c", script, *args], seconds=seconds, place=place)

    def test_its_files_are_written_once_for_every_run(self):
        script = "import os; print(os.getcwd()); print(open('in.bin').read())"
        with tools.Place({"in.bin": b"disk"}) as place:
            first, second = self.run_python(script, place), self.run_python(script, place)
        self.assertEqual(first.output, second.output, "the same folder, the same file")
        folder, contents = first.output.split()
        self.assertEqual(contents, "disk")
        self.assertFalse(os.path.exists(folder), "removed when the place is closed")

    def test_files_written_in_it_dont_come_back(self):
        with tools.Place({"in.bin": b"disk"}) as place:
            result = self.run_python("open('out.txt', 'w').write('made'); print('done')", place)
        self.assertEqual((result.code, result.files), (0, {}), "what it prints is the way back")

    def test_nothing_is_made_until_a_program_runs(self):
        with tools.Place({"in.bin": b"disk"}) as place:
            self.assertEqual(place._made, {})

    def test_without_room_inside_wsl_a_folder_here_is_used(self):
        with mock.patch.object(tools, "_make_in_wsl", lambda files, seconds: None), tools.Place({"in.bin": b"x"}) as place:
            folder, in_wsl = place.folder("WSL")
            self.assertFalse(in_wsl)
            self.assertEqual(Path(folder, "in.bin").read_bytes(), b"x")
            self.assertEqual(place.folder("WSL"), (folder, False), "asked once")

    def test_only_a_place_of_its_own_is_ever_removed_inside_wsl(self):
        with mock.patch.object(tools.subprocess, "run") as started, mock.patch.object(tools, "_wsl", lambda: "wsl.exe"):
            for folder in ("/tmp", "/", "/tmp/flagscan-abc", "/tmp/flagscan-abcdef/..", "/home/kim"):
                tools._remove_in_wsl(folder)
            started.assert_not_called()
            tools._remove_in_wsl("/tmp/flagscan-a1B2c3")
            self.assertEqual(started.call_args[0][0], ["wsl.exe", "-e", "rm", "-rf", "--", "/tmp/flagscan-a1B2c3"])


class RunEach(unittest.TestCase):
    """One program run for each of many items, as one command (Step 36: icat for each file of a disk)."""

    ECHO = ("import sys; item = sys.argv[1]; sys.exit(3) if item == 'bad' else None; "
            "sys.stdout.buffer.write(open('in.bin', 'rb').read() + item.encode())")

    def run_each(self, script, items, seconds=30):
        with mock.patch.object(tools, "locate_all", lambda: PYTHON), tools.Place({"in.bin": b"disk:"}) as place:
            return tools.run_each("pytool", ["-c", script], items, place, seconds)

    def test_what_each_run_wrote_comes_back_by_item(self):
        result = self.run_each(self.ECHO, ["12", "64-128-2"])
        self.assertEqual((result.ran, result.timed_out), (True, False))
        self.assertEqual(result.files, {"12": b"disk:12", "64-128-2": b"disk:64-128-2"})

    def test_a_run_that_failed_is_left_out(self):
        self.assertEqual(self.run_each(self.ECHO, ["1", "bad", "2"]).files, {"1": b"disk:1", "2": b"disk:2"})

    def test_bytes_come_back_exactly(self):
        script = "import sys; sys.stdout.buffer.write(bytes(range(256)) + b'\\n12 0 5\\n')"
        self.assertEqual(self.run_each(script, ["a", "b"]).files, {"a": bytes(range(256)) + b"\n12 0 5\n",
                                                                     "b": bytes(range(256)) + b"\n12 0 5\n"})

    def test_when_the_limit_stops_it_the_runs_before_still_count(self):
        script = "import sys, time; time.sleep(4) if sys.argv[1] == 'slow' else None; sys.stdout.buffer.write(b'ok')"
        result = self.run_each(script, ["fast", "slow", "never"], seconds=2)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.files, {"fast": b"ok"})

    def test_only_plain_words(self):
        for item in ("a b", "*", "x;rm", "", "$HOME", "a\nb"):
            with self.assertRaises(ValueError, msg=item):
                self.run_each(self.ECHO, [item])

    def test_nothing_to_run(self):
        result = self.run_each(self.ECHO, [])
        self.assertEqual((result.ran, result.code, result.files), (True, 0, {}))

    def test_a_missing_tool_runs_nothing(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()), tools.Place({"in.bin": b"x"}) as place:
            self.assertFalse(tools.run_each("icat", ["in.bin"], ["5"], place).ran)
            self.assertEqual(place._made, {}, "no folder made for it")

    def test_reading_what_the_script_wrote(self):
        out = b"12 0 3\nabc13 1 0\n14 0 0\n15 0 10\npart"
        self.assertEqual(tools._read_each(out), {"12": b"abc", "14": b""}, "a run cut off part way through is left out")


@unittest.skipUnless(tools.locate_all().get("fls") and tools.locate_all()["fls"].where == "WSL",
                     "needs Sleuth Kit inside WSL")
class RealPlaceInWsl(unittest.TestCase):
    """A place inside WSL's own /tmp, with the real Sleuth Kit (Step 36)."""

    def test_the_image_is_copied_in_once_and_removed_afterwards(self):
        image = make_samples.fat12_image({"a.txt": b"hello\n", "b.txt": b"there\n"})
        with tools.Place({"in.bin": image}) as place:
            listing = tools.run("fls", ["-r", "-p", "in.bin"], place=place)
            folder, in_wsl = place.folder("WSL")
            numbers = [line.split()[1].rstrip(":") for line in listing.output.splitlines() if line.startswith("r/r")]
            copied = tools.run_each("icat", ["in.bin"], numbers, place)
        self.assertTrue(in_wsl)
        self.assertRegex(folder, r"^/tmp/flagscan-[A-Za-z0-9]{6}$")
        self.assertEqual(sorted(copied.files.values()), [b"hello\n", b"there\n"])
        self.assertNotEqual(subprocess.run(["wsl.exe", "-e", "test", "-e", folder]).returncode, 0, "removed")

    def test_without_room_in_wsls_tmp_it_still_works_from_a_folder_here(self):
        image = make_samples.fat12_image({"a.txt": b"hello\n"})
        with mock.patch.object(tools, "WSL_SPARE", 1 << 60), tools.Place({"in.bin": image}) as place:
            listing = tools.run("fls", ["-r", "-p", "in.bin"], place=place)
            folder, in_wsl = place.folder("WSL")
        self.assertFalse(in_wsl)
        self.assertIn("a.txt", listing.output)
        self.assertFalse(os.path.exists(folder), "removed when the place is closed")


class CommandLine(unittest.TestCase):
    def test_tools_option_lists_every_tool(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools(steghide="WSL")):
            code, out, _ = run_flagscan("--tools")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"steghide +found \(WSL\)")
        self.assertRegex(out, r"stegseek +missing")
        self.assertIn("to install it in Ubuntu: sudo apt install stegseek", out)
        self.assertIn("1 found, 10 missing", out)

    def test_every_scan_starts_with_a_tools_line(self):
        found = fake_tools(steghide="WSL", exiftool="WSL", binwalk="this system")
        with mock.patch.object(tools, "locate_all", lambda: found):
            _, out, _ = run_flagscan("sample", sample("plain_flag.txt"))
        self.assertEqual(out.splitlines()[1], "tools: binwalk (this system); steghide, exiftool (WSL); "
                                              "missing: stegseek, zsteg, pngcheck, mmls, fls, icat, tshark, node  "
                                              "(see --tools)")

    def test_nothing_installed(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            _, out, _ = run_flagscan("sample", sample("plain_flag.txt"))
        self.assertTrue(out.splitlines()[1].startswith("tools: none found; missing: steghide"))


@unittest.skipUnless(tools.locate_all().get("steghide") and tools.locate_all().get("exiftool"),
                     "needs steghide and exiftool installed (here or in WSL)")
class RealTools(unittest.TestCase):
    """Runs the real programs, wherever they are: on this system, or inside WSL from Windows."""

    def test_steghide_runs(self):
        result = tools.run("steghide", ["--version"])
        self.assertEqual(result.code, 0)
        self.assertIn("steghide version", result.output)

    def test_a_file_reaches_the_program_in_its_folder(self):
        result = tools.run("exiftool", ["note.txt"], files={"note.txt": b"hello from flagscan"})
        self.assertEqual(result.code, 0)
        self.assertRegex(result.output, r"File Name\s*: note\.txt")
        self.assertRegex(result.output, r"File Size\s*: 19 bytes")

    def test_its_folder_is_gone_afterwards(self):
        # from Windows an empty folder stayed in the temp folder after every run of a tool in WSL, until Step 25b
        made, make = [], tempfile.mkdtemp
        with mock.patch.object(tools.tempfile, "mkdtemp", lambda **given: made.append(make(**given)) or made[-1]):
            result = tools.run("exiftool", ["in.txt"], files={"in.txt": b"is its folder still there?"})
        self.assertTrue(result.ran)
        self.assertEqual([os.path.exists(folder) for folder in made], [False])


if __name__ == "__main__":
    unittest.main()
