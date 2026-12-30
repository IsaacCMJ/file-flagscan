"""Tests for everything built in Steps 1 to 6. Each class covers one step."""
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import FEW_TRIES, blocks, run, sample, usable
from toolkit import checks, engine
from toolkit.config import ConfigError, load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.report import TerminalReporter

PREFIX = make_samples.PREFIX


class CommandLine(unittest.TestCase):
    """Step 1: wrong input gives an error plus the right way to type it, and nothing is scanned."""

    def assert_rejected(self, args, message):
        code, out, err = run(*args)
        self.assertEqual(code, 2)
        self.assertEqual(out, "", "nothing may be scanned when the input is wrong")
        self.assertIn(message, err)
        self.assertIn("usage:", err)

    def test_nothing_typed(self):
        self.assert_rejected([], "nothing was given")

    def test_prefix_left_out(self):
        self.assert_rejected([sample("plain_flag.txt")], "the flag prefix is missing")

    def test_braces_typed(self):
        self.assert_rejected(["sample{...}", sample("plain_flag.txt")], "without the braces: sample")

    def test_no_files(self):
        self.assert_rejected([PREFIX], "no files were given")

    def test_missing_file_stops_everything(self):
        self.assert_rejected([PREFIX, sample("plain_flag.txt"), sample("no_such_file.png")], "no such file")

    def test_folder_instead_of_file(self):
        self.assert_rejected([PREFIX, Path(sample("x")).parent], "folders, not files")

    def test_help(self):
        code, out, _ = run("--help")
        self.assertEqual(code, 0)
        self.assertIn("usage:", out)

    def test_passphrases_reach_the_checks(self):
        # since Step 26: what is typed with --passphrase travels in the run's context, in the order typed
        seen = []

        def remember_the_context(target, context, *args, **kwargs):
            seen.append(context.passphrases)
            return iter(())

        with mock.patch("toolkit.cli.scan", remember_the_context):
            run(PREFIX, sample("plain_flag.txt"), "--passphrase", "sunset", "--passphrase", "old pier")
            run(PREFIX, sample("plain_flag.txt"))
        self.assertEqual(seen, [("sunset", "old pier"), ()])


class Report(unittest.TestCase):
    """Step 2: one block per file, symbols, next actions as a numbered list, a summary line."""

    def test_one_block_per_file(self):
        _, out, _ = run(PREFIX, sample("plain_flag.txt"), sample("noise.dat"), "--demo")
        self.assertEqual(list(blocks(out)), ["plain_flag.txt", "noise.dat"])

    def test_demo_shows_every_kind(self):
        _, out, _ = run(PREFIX, sample("plain_flag.txt"), "--demo")
        block = blocks(out)["plain_flag.txt"]
        for symbol in ("[+]", "[!]", "[*]", "[~]", "[>]"):
            self.assertIn(symbol, block)
        self.assertIn("found in: text chunk 'Comment', via base64", block)

    def test_next_actions_are_a_numbered_list_at_the_end(self):
        _, out, _ = run(PREFIX, sample("plain_flag.txt"), "--demo")
        lines = blocks(out)["plain_flag.txt"].splitlines()
        heading = lines.index("  [>] Suggested next actions:")
        self.assertTrue(lines[heading + 1].strip().startswith("1. "))
        self.assertTrue(lines[heading + 2].strip().startswith("2. "))
        self.assertEqual(len(lines), heading + 3, "the to-do list must be the last thing in the block")

    def test_summary_counts_files_and_flags(self):
        _, out, _ = run(PREFIX, sample("two_flags.txt"), sample("noise.dat"))
        self.assertEqual(out.strip().splitlines()[-1], "2 files scanned, 2 flags")
        _, out, _ = run(PREFIX, sample("noise.dat"))
        self.assertEqual(out.strip().splitlines()[-1], "1 file scanned, no flags")

    def test_colour_only_on_a_screen(self):
        class Screen(io.StringIO):
            def isatty(self):
                return True

        findings = [Finding(Kind.FLAG, "sample{x}"), Finding(Kind.WARNING, "odd"), Finding(Kind.NOTE, "fact")]
        for stream, expect_colour in ((Screen(), True), (io.StringIO(), False)):
            TerminalReporter(stream).file(Target("f", b""), findings)
            self.assertEqual("\033[" in stream.getvalue(), expect_colour)
        coloured = [line for line in stream.getvalue().splitlines() if "\033[" in line]
        self.assertEqual(coloured, [])

    def test_empty_block_says_nothing_found(self):
        stream = io.StringIO()
        TerminalReporter(stream).file(Target("f", b""), [])
        self.assertIn("nothing found", stream.getvalue())

    def test_a_finding_of_several_lines_stays_inside_its_block(self):
        # since Step 28b: a group on a disk's timeline, or a shell history, is one finding of several lines
        stream = io.StringIO()
        TerminalReporter(stream).file(Target("disk.img", b""),
                                      [Finding(Kind.NOTE, "shell history of kim (2 commands):\n  ls\n  exit")])
        out = stream.getvalue()
        self.assertIn("  [*] shell history of kim (2 commands):\n        ls\n        exit\n", out)
        self.assertTrue(blocks(out)["disk.img"].endswith("        exit"), "the block doesn't end at those lines")


class FileType(unittest.TestCase):
    """Step 3: the real type comes from the first bytes; next actions come from the config."""

    def test_every_sample_reports_its_real_type(self):
        _, out, _ = run(PREFIX, *(sample(s.name) for s in make_samples.SAMPLES), clue_tries=FEW_TRIES)
        report = blocks(out)
        for s in make_samples.SAMPLES:
            with self.subTest(sample=s.name, why=s.about):
                self.assertIn(f"  File type: {s.type}\n", report[s.name] + "\n")

    def test_each_type_gets_its_own_actions(self):
        _, out, _ = run(PREFIX, sample("picture.png"), sample("photo.jpg"))
        report = blocks(out)
        self.assertIn("zsteg -a", report["picture.png"])
        self.assertIn("steghide", report["photo.jpg"])
        self.assertNotIn("steghide", report["picture.png"])

    def test_action_carries_the_file_name(self):
        _, out, _ = run(PREFIX, sample("picture.png"))
        self.assertIn(f"zsteg -a {sample('picture.png')}", out)

    def test_actions_come_from_the_config_not_the_code(self):
        context = Context(prefix=PREFIX, config={"next_actions": {"png": ["my own advice for {file}"]}})
        findings = checks.load_checks()["file_type"].run(Target("a.png", make_samples.SAMPLES[7].data), context)
        self.assertEqual([f.message for f in findings if f.kind is Kind.NEXT], ["my own advice for a.png"])

    def test_broken_or_missing_config_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "flagscan.toml"
            broken.write_text("png = [oops")
            with self.assertRaises(ConfigError):
                load_config(broken)
            with self.assertRaises(ConfigError):
                load_config(Path(folder) / "not_there.toml")


class FlagSearch(unittest.TestCase):
    """Step 4: flags with the given prefix are found in the raw bytes, and nothing else is."""

    def flags_in(self, block):
        return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]

    def test_every_sample_gives_exactly_its_flags(self):
        _, out, _ = run(PREFIX, *(sample(s.name) for s in usable(make_samples.SAMPLES)), clue_tries=FEW_TRIES)
        report = blocks(out)
        for s in usable(make_samples.SAMPLES):
            with self.subTest(sample=s.name, why=s.about):
                # a sample marked profile="full" must give nothing in this quick scan (test_wide_pixels runs full)
                self.assertEqual(self.flags_in(report[s.name]), s.flags if s.profile == "quick" else [])

    def test_another_prefix_finds_nothing(self):
        _, out, _ = run("academy", *(sample(s.name) for s in make_samples.SAMPLES), clue_tries=FEW_TRIES)
        self.assertNotIn("[+]", out)
        self.assertTrue(any(line.endswith(" scanned, no flags") for line in out.splitlines()))   # Step 34 adds a line

    def test_flag_shows_where_it_was_found(self):
        _, out, _ = run(PREFIX, sample("plain_flag.txt"))
        self.assertIn("found in: offset 0xc, via plain sight", out)


class Registry(unittest.TestCase):
    """Step 6: a file dropped into toolkit/checks/ becomes a check, with nothing else edited."""

    def test_list_shows_the_checks(self):
        code, out, _ = run("--list")
        self.assertEqual(code, 0)
        self.assertIn("file_type", out)
        self.assertIn("flag_search", out)

    def test_a_new_file_becomes_a_check(self):
        new_file = Path(checks.__file__).parent / "throwaway_for_test.py"
        new_file.write_text(
            "from ..model import Finding, Kind\n"
            "from . import check\n\n"
            "@check('throwaway', about='Only exists during one test')\n"
            "def throwaway(target, context):\n"
            "    return [Finding(Kind.NOTE, 'the throwaway check ran')]\n")
        try:
            _, listing, _ = run("--list")
            # since Step 7 a check runs once the config's sequence names it
            context = Context(prefix=PREFIX, config={"sequence": {"default": {"quick": ["throwaway"]}}})
            (_, findings), = engine.scan(Target("f", b"x"), context, checks.load_checks())
        finally:
            new_file.unlink()
            checks.REGISTRY.pop("throwaway", None)
            sys.modules.pop("toolkit.checks.throwaway_for_test", None)
        self.assertIn("throwaway", listing)
        self.assertEqual([finding.message for finding in findings if finding.kind is not Kind.STEP],
                         ["the throwaway check ran"])


if __name__ == "__main__":
    unittest.main()
