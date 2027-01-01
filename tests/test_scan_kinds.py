"""Tests for Step 38: a brief scan and a detailed one.

--brief is a first look in seconds: flagscan's own quick checks (the "brief" list in flagscan.toml),
no outside program unless one is named, and smaller limits ([limits.brief]). --detailed is the full
profile with bigger limits ([limits.full]): every file inside is followed. The usual scan is as before.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from tests.test_steghide import FakeSteghide
from toolkit import cli, tools
from toolkit.checks import load_checks
from toolkit.config import load_config
from toolkit.engine import profile_limits, profiles, sequence_for
from toolkit.model import Context, Target

CHECKS = load_checks()


def steps(block):
    """The step lines of a block, by the check's title: {"Hidden files": "1 file inside (see below)"}."""
    return dict(line.strip().split(": ", 1) for line in block.splitlines()[1:]
                if line.startswith("  ") and not line.startswith("   ") and ": " in line and line.strip()[:1] not in "[")


def pictures_inside(count):
    """Unreadable bytes holding `count` small PNGs, one after another, each of its own size (the same bytes
    twice are examined once)."""
    return b"".join(make_samples.unreadable(64) + make_samples.png_bytes(4 + number, 4) for number in range(count))


class TheProfiles(unittest.TestCase):
    def test_the_config_has_three(self):
        self.assertEqual(profiles(load_config()), ["brief", "quick", "full"])

    def test_brief_runs_no_outside_program(self):
        for name in sequence_for("unknown", "brief", load_config()):
            with self.subTest(check=name):
                self.assertEqual([need for need in CHECKS[name].needs if need in tools.TOOLS_BY_NAME], [])

    def test_brief_is_part_of_the_usual_list_in_the_same_order(self):
        config = load_config()
        brief, quick = sequence_for("unknown", "brief", config), sequence_for("unknown", "quick", config)
        self.assertEqual([name for name in quick if name in brief], brief)


class ProfileLimits(unittest.TestCase):
    def test_a_profiles_own_limits_go_on_top(self):
        config = {"limits": {"hidden": 20, "targets": 200, "brief": {"hidden": 5}, "full": {"hidden": 1000}}}
        self.assertEqual(profile_limits(config, "brief")["limits"], {"hidden": 5, "targets": 200})
        self.assertEqual(profile_limits(config, "quick")["limits"], {"hidden": 20, "targets": 200},
                         "a profile without a table of its own gets the plain limits, and no profile's table")
        self.assertEqual(config["limits"]["hidden"], 20, "a copy: the config isn't changed")

    def test_the_real_config(self):
        config = load_config()
        self.assertEqual([profile_limits(config, name)["limits"]["hidden"] for name in ("brief", "quick", "full")],
                         [5, 20, 1000])


class BriefScan(unittest.TestCase):
    def test_it_says_so_at_the_top_and_at_the_end(self):
        code, out, _ = run("sample", sample("base64.txt"), "--brief")
        lines = out.splitlines()
        self.assertEqual(code, 0)
        self.assertEqual(lines[1:3], ["tools: off for this scan (--brief)", cli.SCAN_LINES["brief"]])
        self.assertEqual(lines[-1], cli.BRIEF_END)
        self.assertIn("[+] sample{one_layer_base64}", out)

    def test_it_starts_no_outside_program_and_doesnt_look_for_one(self):
        never = mock.Mock(side_effect=AssertionError("an outside program was asked for"))
        with mock.patch.object(tools, "run", never), mock.patch.object(tools, "locate_all", never), \
                mock.patch.object(tools, "run_each", never):
            code, out, _ = run("sample", sample("flag_in.zip"), sample("whole.jpg"), sample("disk_fat.img"), "--brief")
        self.assertEqual(code, 0)
        self.assertNotIn("crashed", out)
        self.assertIn("[+] sample{inside_a_zip}", out)

    def test_profile_brief_is_the_same(self):
        self.assertEqual(run("sample", sample("base64.txt"), "--profile", "brief"), run("sample", sample("base64.txt"), "--brief"))

    def test_a_tool_named_still_runs(self):
        code, out, _ = run("sample", sample("plain_flag.txt"), "--brief", "--binwalk")
        self.assertEqual(code, 0)
        self.assertIn("Binwalk: ", out)
        self.assertNotIn("(--brief)", out.splitlines()[1], "the tools line names the tool, as with --no-tools --binwalk")

    def test_it_follows_fewer_files_inside(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "many.dat"
            path.write_bytes(pictures_inside(8))
            report = {name: blocks(run("sample", path, *option)[1]) for name, option in
                      (("brief", ["--brief"]), ("usual", ["--no-tools"]))}
        self.assertEqual(steps(report["brief"]["many.dat"])["Hidden files"], "5 files inside (see below)")
        self.assertIn("3 more signatures inside were not followed (the limit is 5", report["brief"]["many.dat"])
        self.assertEqual(steps(report["usual"]["many.dat"])["Hidden files"], "8 files inside (see below)")

    def test_its_steps(self):
        _, out, _ = run("sample", sample("whole.png"), "--brief")
        self.assertEqual(list(steps(blocks(out)["whole.png"])),
                         ["File type", "Extension check", "PNG chunks", "Metadata", "PNG size", "Pixel bits", "Wider pixel scan",
                          "Flag search", "Strings", "Hidden files"])

    def test_the_json_says_brief(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.json"
            run("sample", sample("plain_flag.txt"), "--brief", "--json", report)
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(document["profile"], "brief")
        self.assertEqual(document["summary"][-1], cli.BRIEF_END)


class AToolNamedWithIt(unittest.TestCase):
    """Step 38b: a tool named with --brief brings the checks its check builds on. steghide tries the
    passphrases written in the file, which the passphrase_clues check lists, as in the usual scan."""

    def test_steghide_tries_the_clues_in_the_file(self):
        fake = FakeSteghide(passphrase="old pier")
        with mock.patch.object(tools, "run", fake):
            code, out, _ = run("sample", sample("steghide_clue_comment.jpg"), "--brief", "--steghide")
        block = blocks(out)["steghide_clue_comment.jpg"]
        self.assertEqual(code, 0)
        self.assertEqual(fake.tried(), ["", "old pier"])
        self.assertIn('came out with "old pier", a clue from the comment', block)
        self.assertEqual(list(steps(block))[-2:], ["Passphrase clues", "Steghide"])

    def test_without_steghide_no_clues_are_listed(self):
        _, out, _ = run("sample", sample("steghide_clue_comment.jpg"), "--brief")
        self.assertNotIn("Passphrase clues", out)

    @unittest.skipUnless(INSTALLED["steghide"], "needs steghide installed (here or in WSL)")
    def test_the_clue_samples_give_their_flag(self):
        for name in ("steghide_clue_comment.jpg", "steghide_clue_artist.jpg"):
            with self.subTest(sample=name):
                _, out, _ = run("sample", sample(name), "--brief", "--steghide")
                self.assertIn(f"[+] {make_samples.CLUE_FLAG}", out)


class DetailedScan(unittest.TestCase):
    def test_it_is_the_full_profile(self):
        _, out, _ = run("sample", sample("plain_flag.txt"), "--detailed", "--no-tools")
        self.assertEqual(out.splitlines()[2], cli.SCAN_LINES["full"])
        self.assertNotIn(cli.BRIEF_END, out)
        _, same, _ = run("sample", sample("plain_flag.txt"), "--profile", "full", "--no-tools")
        self.assertEqual(out, same)

    def test_it_follows_every_file_inside(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "many.dat"
            path.write_bytes(pictures_inside(30))
            _, out, _ = run("sample", path, "--detailed", "--no-tools", "--quiet")
        self.assertEqual(sum(1 for name in blocks(out) if name.startswith("many_0x")), 30,
                         "the usual scan follows 20 ('hidden' under [limits])")


class UsualScan(unittest.TestCase):
    def test_nothing_changes(self):
        _, out, _ = run("sample", sample("plain_flag.txt"), "--no-tools")
        self.assertEqual(out.splitlines()[2], "", "no scan line: the block starts after an empty line")
        self.assertNotIn(cli.BRIEF_END, out)


class WrongUse(unittest.TestCase):
    def test_only_one_kind_of_scan(self):
        for options in (["--brief", "--detailed"], ["--brief", "--profile", "quick"], ["--detailed", "--profile", "full"]):
            with self.subTest(options=options):
                code, out, err = run("sample", sample("plain_flag.txt"), *options)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("error: use one of --brief, --detailed and --profile, not "))

    def test_the_converters_refuse_them(self):
        for option in ("--brief", "--detailed"):
            with self.subTest(option=option):
                code, _, err = run("--encode", "abc", option)
                self.assertEqual(code, 2)
                self.assertTrue(err.startswith(f"error: {option} is for scanning: the converters don't scan"))

    def test_the_help_names_them(self):
        for option in ("--brief", "--detailed"):
            self.assertIn(option, cli.USAGE)


class InTheQuestions(unittest.TestCase):
    def test_typed_with_flagscan_every_scan_is_brief(self):
        code, out, _ = run("--brief", keyboard=["sample", sample("plain_flag.txt"), sample("base64.txt"), ""])
        self.assertEqual(code, 0)
        self.assertEqual(out.count(cli.SCAN_LINES["brief"]), 2)


if __name__ == "__main__":
    unittest.main()
