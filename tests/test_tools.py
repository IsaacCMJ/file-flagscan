"""Tests for Step 25: the tool adapter, the one place that finds and runs outside programs.

Most tests stand in a fake for what's installed, so they give the same answer on any machine.
The last class runs real tools (steghide, exiftool) and is skipped where they aren't installed.
"""
import json
import os
import sys
import unittest
from unittest import mock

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
            with mock.patch.object(tools.shutil, "which", which), \
                 mock.patch.object(tools, "_wsl_available", lambda: windows), \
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
                          "tsk_recover", "tshark", "node"])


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
        # tsk_recover copies a disk image's files out with their folders (Step 28)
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
                                              "missing: stegseek, zsteg, pngcheck, mmls, fls, tsk_recover, tshark, node  "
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


if __name__ == "__main__":
    unittest.main()
