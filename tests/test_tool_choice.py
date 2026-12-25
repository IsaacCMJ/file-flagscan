"""Step 34b: choosing the outside tools for one scan: --no-tools uses none, --binwalk --zsteg only those."""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers import blocks, run, sample
from toolkit import cli, tools
from toolkit.checks import load_checks
from toolkit.config import load_config
from toolkit.engine import choose_tools

CHECKS = load_checks()
TOOL_CHECKS = {name: item for name, item in CHECKS.items() if any(need in tools.TOOLS_BY_NAME for need in item.needs)}
TITLES = tuple(f"  {item.title}: " for item in TOOL_CHECKS.values())   # how their step lines start
# a picture, a steghide picture, a capture, a disk image and a zip: in a full scan every tool has work to do
SAMPLES = ("zsteg_zlib.png", "steghide_clue_artist.jpg", "capture_traffic.pcapng", "disk_fat.img", "flag_in.zip")


class Asked:
    """Stands in for tools.run: notes each program a check asks for, and answers that it isn't installed,
    so nothing starts."""

    def __init__(self):
        self.names = []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        self.names.append(name)
        return tools.Result(name)


def tool_steps(text):
    """The step lines of the tools' checks in a report, or in one block of it."""
    return [line.strip() for line in text.splitlines() if line.startswith(TITLES)]


class DoneWhen(unittest.TestCase):
    def test_no_tools_starts_no_program(self):
        """A full scan of five samples asks for no program, doesn't even look for one (on Windows that
        starts wsl.exe), and starts nothing. The tools' checks get no step line; the top line says why."""
        asked = Asked()
        started = mock.Mock(side_effect=AssertionError("a program was started"))
        looked = mock.Mock(side_effect=AssertionError("the tools were looked for"))
        with mock.patch.object(tools, "run", asked), mock.patch.object(tools, "locate_all", looked), \
                mock.patch.object(subprocess, "run", started), mock.patch.object(subprocess, "Popen", started):
            code, out, err = run("sample", *(sample(name) for name in SAMPLES), "--profile", "full", "--no-tools")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(asked.names, [])
        self.assertEqual(out.splitlines()[1], "tools: off for this scan (--no-tools)")
        self.assertEqual(tool_steps(out), [])
        self.assertIn("[+] sample{inside_a_zip}", out)   # flagscan's own checks still run
        self.assertTrue(any(line.startswith("5 files scanned, ") for line in out.splitlines()))

    def test_naming_tools_picks_them(self):
        """--binwalk --zsteg: only those two are asked for, zsteg even in a quick scan, in the place the full
        profile gives it (after binwalk); the top line names the tools left off."""
        asked = Asked()
        with mock.patch.object(tools, "run", asked):
            code, out, err = run("sample", *(sample(name) for name in SAMPLES), "--binwalk", "--zsteg")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(set(asked.names), {"binwalk", "zsteg"})
        self.assertIn("; off for this scan: steghide, pngcheck, exiftool, sleuthkit, tshark  (see --tools)",
                      out.splitlines()[1])
        self.assertEqual(tool_steps(blocks(out)["zsteg_zlib.png"]),
                         ["Binwalk: skipped: binwalk isn't installed", "zsteg: skipped: zsteg isn't installed"])
        self.assertEqual(tool_steps(blocks(out)["capture_traffic.pcapng"]), ["Binwalk: skipped: binwalk isn't installed"])


class Options(unittest.TestCase):
    def test_no_tools_with_a_tool_named_is_naming_it(self):
        said = []
        for options in (["--binwalk"], ["--no-tools", "--binwalk"]):
            asked = Asked()
            with mock.patch.object(tools, "run", asked):
                said.append((run("sample", sample("flag_in.zip"), *options), asked.names))
        self.assertEqual(said[0], said[1])
        self.assertEqual(set(said[0][1]), {"binwalk"})

    def test_a_passphrase_needs_steghide(self):
        for options in (["--no-tools"], ["--binwalk"]):
            with self.subTest(options=options):
                code, out, err = run("sample", sample("steghide_clue_artist.jpg"), "--passphrase", "sunset", *options)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("error: --passphrase is for steghide, which is off for this scan: "
                                               "add --steghide to use it\n"))
        asked = Asked()
        with mock.patch.object(tools, "run", asked):
            code, out, err = run("sample", sample("steghide_clue_artist.jpg"), "--passphrase", "sunset", "--steghide")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(set(asked.names), {"steghide"})

    def test_the_converters_refuse_them(self):
        for args, option in ((["--encode", "abc", "--no-tools"], "--no-tools"),
                             (["--rebuild", sample("dump_xxd.txt"), "--zsteg"], "--zsteg"),
                             (["--pdf", "out.pdf", sample("zsteg_zlib.png"), "--tshark", "--binwalk"], "--binwalk")):
            with self.subTest(args=args):
                code, out, err = run(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith(f"error: {option} is for scanning: the converters use no outside tools\n"))

    def test_the_json_report_has_the_same_line(self):
        with tempfile.TemporaryDirectory() as folder:
            wanted = os.path.join(folder, "report.json")
            code, out, err = run("sample", sample("flag_in.zip"), "--no-tools", "--json", wanted)
            document = json.loads(Path(wanted).read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertEqual(document["tools"], "tools: off for this scan (--no-tools)")


class ToolsLine(unittest.TestCase):
    """The line at the top of a scan, with made-up tools found: steghide on this system, binwalk in WSL."""
    FOUND = {**{tool.name: None for tool in tools.TOOLS}, "steghide": tools.Location("this system", r"C:\x\steghide.exe"),
             "binwalk": tools.Location("WSL", "/usr/bin/binwalk")}

    def line(self, picked):
        with mock.patch.object(tools, "locate_all", lambda: self.FOUND):
            return cli.tools_line(picked)

    def test_without_a_tool_option_it_is_as_before(self):
        self.assertEqual(self.line(None), "tools: steghide (this system); binwalk (WSL); missing: stegseek, zsteg, "
                         "pngcheck, exiftool, mmls, fls, icat, tshark, node  (see --tools)")

    def test_no_tools(self):
        self.assertEqual(self.line(set()), "tools: off for this scan (--no-tools)")

    def test_tools_named(self):
        self.assertEqual(self.line({"binwalk", "zsteg"}), "tools: binwalk (WSL); missing: zsteg; off for this scan: "
                         "steghide, pngcheck, exiftool, sleuthkit, tshark  (see --tools)")

    def test_every_tool_named(self):
        self.assertEqual(self.line(set(tools.CHOICES)), "tools: steghide (this system); binwalk (WSL); missing: zsteg, "
                         "pngcheck, exiftool, mmls, fls, icat, tshark  (see --tools)")

    def test_sleuthkit_stands_for_its_three_programs(self):
        self.assertEqual(self.line({"sleuthkit"}), "tools: none found; missing: mmls, fls, icat; off for this "
                         "scan: steghide, zsteg, pngcheck, exiftool, binwalk, tshark  (see --tools)")


class Lists(unittest.TestCase):
    """choose_tools: a profile's lists for one scan, with the real checks and flagscan.toml."""
    CONFIG = load_config()
    QUICK = CONFIG["sequence"]["default"]["quick"]

    def chosen(self, picked, profile="quick", config=None):
        return choose_tools(config or self.CONFIG, profile, CHECKS, picked)["sequence"]["default"][profile]

    def test_no_tools_leaves_out_the_tools_checks_only(self):
        self.assertEqual(self.chosen(set()), [name for name in self.QUICK if name not in TOOL_CHECKS])
        self.assertEqual(set(self.chosen(set(), "full")) & set(TOOL_CHECKS), set())
        self.assertIn("pixel_directions", self.chosen(set(), "full"))

    def test_a_tool_named_runs_where_the_full_profile_has_it(self):
        chosen = self.chosen({"zsteg"})
        at = chosen.index("zsteg")
        self.assertEqual(chosen[at - 1:at + 2], ["archives", "zsteg", "passphrase_clues"])
        self.assertEqual(set(chosen) & set(TOOL_CHECKS), {"zsteg"})

    def test_tools_named_keep_the_full_profiles_order(self):
        chosen = self.chosen({"zsteg", "pngcheck", "binwalk", "exiftool"})
        self.assertEqual([name for name in chosen if name in TOOL_CHECKS], ["exiftool", "binwalk", "pngcheck", "zsteg"])

    def test_a_tool_named_brings_the_checks_it_builds_on(self):
        """Step 38b: steghide tries the clues the passphrase_clues check lists, so a list that leaves that
        check out (the brief one) takes it in with steghide, just before it."""
        brief = self.CONFIG["sequence"]["default"]["brief"]
        self.assertEqual(self.chosen({"steghide"}, "brief"), brief + ["passphrase_clues", "steghide"])
        self.assertEqual(self.chosen(set(), "brief"), brief)
        self.assertEqual(self.chosen({"steghide"}), [name for name in self.QUICK if name not in TOOL_CHECKS
                                                     or name == "steghide"], "where a list has both, nothing moves")

    def test_exiftool_named_too_comes_before_the_clues(self):
        """exiftool's fields are clues too (Step 27), so with both named it runs before the clue check."""
        self.assertEqual(self.chosen({"steghide", "exiftool"}, "brief")[-4:],
                         ["archives", "exiftool", "passphrase_clues", "steghide"])

    def test_a_file_types_own_list_changes_too(self):
        config = {**self.CONFIG, "sequence": {**self.CONFIG["sequence"],
                                              "png": {"quick": ["file_type", "flag_search", "pngcheck"]}}}
        sequences = choose_tools(config, "quick", CHECKS, {"zsteg"})["sequence"]
        self.assertEqual(sequences["png"]["quick"], ["file_type", "flag_search", "zsteg"])

    def test_a_tool_no_list_has_goes_last(self):
        config = {"sequence": {"default": {"quick": ["file_type", "flag_search"], "mine": ["file_type"]}}}
        self.assertEqual(self.chosen({"zsteg"}, config=config), ["file_type", "flag_search", "zsteg"])

    def test_a_name_the_config_gets_wrong_is_left_for_the_engine_to_report(self):
        config = {"sequence": {"default": {"quick": ["file_type", "no_such_check", "binwalk"]}}}
        self.assertEqual(self.chosen(set(), config=config), ["file_type", "no_such_check"])

    def test_the_config_given_is_not_changed(self):
        config = load_config()
        before = copy.deepcopy(config)
        choose_tools(config, "full", CHECKS, {"zsteg"})
        choose_tools(config, "quick", CHECKS, set())
        self.assertEqual(config, before)


class EveryTool(unittest.TestCase):
    """Keeps --no-tools whole when a check or a tool is added: a check that runs a program says so in its
    `needs`, and some option stands for every program a check needs."""

    def test_a_check_declares_each_program_it_runs(self):
        for name, item in CHECKS.items():
            source = Path(sys.modules[item.run.__module__].__file__).read_text(encoding="utf-8")
            with self.subTest(check=name):
                self.assertEqual(source.count("tools.run("), source.count('tools.run("'))   # each names its program
                self.assertLessEqual(set(re.findall(r'tools\.run\("([^"]+)"', source)), set(item.needs))

    def test_an_option_stands_for_every_program_a_check_needs(self):
        covered = {program for programs in tools.CHOICES.values() for program in programs}
        self.assertLessEqual(covered, set(tools.TOOLS_BY_NAME))
        for name, item in TOOL_CHECKS.items():
            with self.subTest(check=name):
                self.assertLessEqual({need for need in item.needs if need in tools.TOOLS_BY_NAME}, covered)

    def test_the_help_names_every_option(self):
        for option in ["--no-tools"] + [f"--{choice}" for choice in tools.CHOICES]:
            self.assertIn(option, cli.USAGE)

    def test_what_a_check_uses_comes_before_it(self):
        """Step 38b: each check a check `uses` is a real check, and comes before it in every list that has both."""
        self.assertEqual(CHECKS["steghide"].uses, ("passphrase_clues",))
        for name, item in CHECKS.items():
            for used in item.uses:
                with self.subTest(check=name, uses=used):
                    self.assertIn(used, CHECKS)
                    for lists in load_config()["sequence"].values():
                        for names in lists.values():
                            if name in names and used in names:
                                self.assertLess(names.index(used), names.index(name))


if __name__ == "__main__":
    unittest.main()
