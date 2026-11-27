"""Tests for Step 33: the progress report, one line for each step of the scan, shown as it finishes.

The made-up checks here prove the engine's rules without depending on any real check; the runs of
the real tool check the wording Isaac chose ("Say why": not base64, decoded, skipped: <reason>).
"""
import base64
import io
import tempfile
import unittest
from pathlib import Path

from tests.helpers import blocks, run, sample
from toolkit import engine
from toolkit.checks import Check
from toolkit.decoding import BRUTE_MAX_LENGTH, DECODERS
from toolkit.model import Context, Finding, Kind, Target
from toolkit.report import TerminalReporter


def make_check(name, function, title="", types=()):
    return Check(name, about="made up for a test", types=types, speed="fast", needs=(), run=function, title=title)


def nothing(target, context):
    return []


def context_for(*names):
    return Context(prefix="sample", config={"sequence": {"default": {"quick": list(names)}}})


def step_messages(findings):
    return [finding.message for finding in findings if finding.kind is Kind.STEP]


def steps_of(block):
    """The progress lines of a block: from under its header down to the first blank line."""
    lines = []
    for line in block.splitlines()[1:]:
        if not line:
            break
        if not line.startswith("  found inside: "):
            lines.append(line.strip())
    return lines


def outcomes(block):
    """{step title: what it says}, e.g. {"Base64 Decode": "not base64", ...}"""
    return dict(line.split(": ", 1) for line in steps_of(block))


class Outcome(unittest.TestCase):
    """A check that doesn't write its own line gets one worked out from what it found."""

    def test_the_most_important_thing_found_decides(self):
        flag, warning = Finding(Kind.FLAG, "sample{a}"), Finding(Kind.WARNING, "odd")
        inside = Finding(Kind.DATA, "a zip inside", data=Target("x", b"x"))
        cases = [
            ([], "nothing spotted"),
            ([Finding(Kind.NOTE, "a fact")], "nothing spotted (details below)"),
            ([Finding(Kind.SAVED, "red bit 0", save_as="x/red_bit0.png")], "nothing spotted (details below)"),
            ([Finding(Kind.NOTE, "a fact"), Finding(Kind.NOTE, "readable: meet me at noon")],
             "readable text found (see below)"),
            ([Finding(Kind.NOTE, "a fact"), inside], "found something inside (see below)"),
            ([inside, warning], "something looks wrong (see below)"),
            ([warning, flag], "flag found"),
            ([flag, Finding(Kind.FLAG, "sample{b}")], "2 flags found"),
        ]
        for found, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(engine.outcome(found), expected)


class EngineSteps(unittest.TestCase):
    def scan(self, checks, names, target=None, progress=None):
        target = target or Target("f", b"anything")
        return list(engine.scan(target, context_for(*names), checks, progress=progress))

    def test_a_line_is_worked_out_for_a_check_that_writes_none(self):
        (_, findings), = self.scan({"quiet_one": make_check("quiet_one", nothing)}, ["quiet_one"])
        self.assertEqual(step_messages(findings), ["Quiet one: nothing spotted"])

    def test_a_check_title_is_used_when_it_has_one(self):
        (_, findings), = self.scan({"x": make_check("x", nothing, title="My own title")}, ["x"])
        self.assertEqual(step_messages(findings), ["My own title: nothing spotted"])

    def test_a_check_that_writes_its_own_lines_gets_no_extra_one(self):
        def chatty(target, context):
            return [Finding(Kind.STEP, "Part one: done", check="chatty"),
                    Finding(Kind.STEP, "Part two: skipped: nothing to do", check="chatty")]

        (_, findings), = self.scan({"chatty": make_check("chatty", chatty)}, ["chatty"])
        self.assertEqual(step_messages(findings), ["Part one: done", "Part two: skipped: nothing to do"])

    def test_a_crash_gets_a_line_and_a_warning(self):
        def broken(target, context):
            raise ValueError("boom")

        checks = {"broken": make_check("broken", broken), "after": make_check("after", nothing)}
        (_, findings), = self.scan(checks, ["broken", "after"])
        self.assertEqual(step_messages(findings), ["Broken: crashed (see below)", "After: nothing spotted"])
        self.assertTrue(any(f.kind is Kind.WARNING and "crashed: ValueError: boom" in f.message for f in findings))

    def test_a_check_for_another_file_type_leaves_no_line(self):
        checks = {"png_only": make_check("png_only", nothing, types=("png",))}
        (_, findings), = self.scan(checks, ["png_only"], Target("f", b"plain text"))
        self.assertEqual(step_messages(findings), [])

    def test_a_check_already_done_on_the_parent_says_so(self):
        ran = []
        checks = {"again": make_check("again", lambda target, context: ran.append(1) or [])}
        (_, findings), = self.scan(checks, ["again"], Target("f", b"x", skip_checks=("again",)))
        self.assertEqual(step_messages(findings), ["Again: skipped: already done on the file this came from"])
        self.assertEqual(ran, [], "the check itself must not run")

    def test_progress_hears_each_step_before_its_target_is_handed_back(self):
        events = []

        class Recorder:
            def begin(self, target):
                events.append(("begin", target.name))

            def step(self, target, finding):
                events.append(("step", target.name, finding.message))

        def unpack(target, context):
            if target.name == "box":
                return [Finding(Kind.DATA, "something inside", data=Target("inner", b"inner bytes"))]
            return []

        checks = {"unpack": make_check("unpack", unpack), "after": make_check("after", nothing)}
        for target, _ in engine.scan(Target("box", b"outer"), context_for("unpack", "after"), checks,
                                     progress=Recorder()):
            events.append(("done", target.name))
        self.assertEqual(events, [
            ("begin", "box"),
            ("step", "box", "Unpack: found something inside (see below)"),
            ("step", "box", "After: nothing spotted"),
            ("done", "box"),
            ("begin", "inner"),
            ("step", "inner", "Unpack: nothing spotted"),
            ("step", "inner", "After: nothing spotted"),
            ("done", "inner"),
        ])


class LiveReport(unittest.TestCase):
    def test_a_line_is_on_the_screen_before_the_next_check_starts(self):
        stream = io.StringIO()
        reporter = TerminalReporter(stream)
        screen = {}

        def second(target, context):
            screen["when the second check started"] = stream.getvalue()
            return []

        checks = {"first": make_check("first", nothing), "second": make_check("second", second)}
        for target, findings in engine.scan(Target("f.bin", b"x"), context_for("first", "second"), checks,
                                            progress=reporter):
            reporter.file(target, findings)
        shown = screen["when the second check started"]
        self.assertIn("[f.bin] 1 bytes\n  First: nothing spotted\n", shown)
        self.assertNotIn("Second", shown)
        self.assertIn("  Second: nothing spotted\n", stream.getvalue())

    def test_a_block_is_header_then_steps_then_findings_then_actions(self):
        _, out, _ = run("sample", sample("plain_flag.txt"))
        lines = blocks(out)["plain_flag.txt"].splitlines()
        steps = steps_of("\n".join(lines))
        self.assertEqual(steps[0], "File type: text", "the type comes first")
        self.assertIn("Flag search: flag found", steps)
        blank = lines.index("")
        self.assertEqual(lines[blank + 1], "  [+] sample{plain_sight}")
        self.assertEqual(lines[-1].strip()[:3], "3. ", "the to-do list is still the last thing")

    def test_the_type_is_shown_once_not_again_as_a_note(self):
        _, out, _ = run("sample", sample("plain_flag.txt"))
        self.assertIn("  File type: text\n", out)
        self.assertNotIn("[*] text\n", out)

    def test_a_file_found_inside_gets_its_block_after_the_whole_parent_block(self):
        _, out, _ = run("sample", sample("zip_after_png.png"))
        self.assertLess(out.index("binwalk -e"), out.index("[zip_after_png_after_end.zip]"),
                        "the parent's findings and actions come before the next block opens")

    def test_quiet_shows_the_findings_only(self):
        _, out, _ = run("sample", sample("plain_flag.txt"), "--quiet")
        self.assertNotIn("File type:", out)
        self.assertNotIn("Flag search:", out)
        self.assertIn("[*] text\n", out)
        self.assertIn("[+] sample{plain_sight}", out)
        _, short, _ = run("sample", sample("plain_flag.txt"), "-q")
        self.assertEqual(short, out)

    def test_a_flag_line_is_green_and_a_warning_line_yellow_on_a_screen(self):
        class Screen(io.StringIO):
            def isatty(self):
                return True

        stream = Screen()
        reporter = TerminalReporter(stream)
        target = Target("f", b"")
        for message in ("Flag search: flag found", "PNG size: something looks wrong (see below)",
                        "Strings: nothing spotted"):
            reporter.step(target, Finding(Kind.STEP, message))
        lines = stream.getvalue().splitlines()
        self.assertIn("\033[92mFlag search: flag found", lines[-3])
        self.assertIn("\033[93mPNG size: something looks wrong", lines[-2])
        self.assertEqual(lines[-1], "  Strings: nothing spotted")


class DecoderLines(unittest.TestCase):
    """The decode check writes a line for every decoder, then one for XOR on what they decoded."""

    def typed(self, text):
        _, out, _ = run("sample", "--text=" + text)
        return outcomes(blocks(out)["text you typed"])

    def test_every_decoder_has_a_line_in_order(self):
        _, out, _ = run("sample", sample("base64.txt"))
        titles = [line.split(": ", 1)[0] for line in steps_of(blocks(out)["base64.txt"])]
        start = titles.index(DECODERS[0].title)
        self.assertEqual(titles[start:start + len(DECODERS) + 1],
                         [item.title for item in DECODERS] + ["XOR (on decoded bytes)"])

    def test_a_base64_flag(self):
        said = self.typed(base64.b64encode(b"sample{step_by_step}").decode())
        self.assertEqual(said["Base64 Decode"], "flag found")
        self.assertEqual(said["Base32 Decode"], "not base32")
        self.assertEqual(said["Hex Decode"], "not hex")
        self.assertEqual(said["Binary Decode"], "not binary (0s and 1s in groups of 8)")
        self.assertEqual(said["URL Decode"], "no %-encoding")
        self.assertEqual(said["Morse Decode"], "not morse code")
        self.assertEqual(said["Caesar / ROT13"], "tried all 25 shifts, nothing spotted")

    def test_decoded_but_nothing_in_it(self):
        said = self.typed(base64.b64encode(bytes(range(200, 248))).decode())
        self.assertEqual(said["Base64 Decode"], "decoded, nothing spotted")
        self.assertEqual(said["XOR (on decoded bytes)"],
                         "tried every 1-byte key and keys from the flag's start, nothing spotted")

    def test_a_rot13_flag(self):
        said = self.typed("fnzcyr{ebg_guvegrra}")   # sample{rot_thirteen}
        self.assertEqual(said["Caesar / ROT13"], "flag found")

    def test_a_readable_message(self):
        said = self.typed(base64.b64encode(b"the password is hidden in the second file").decode())
        self.assertEqual(said["Base64 Decode"], "readable text found (see below)")

    def test_no_letters_means_nothing_to_rotate(self):
        said = self.typed("12345 67890 11111")
        self.assertEqual(said["Caesar / ROT13"], "nothing to change (no letters)")
        self.assertEqual(said["Atbash"], "nothing to change (no letters)")

    def test_too_short_to_decode(self):
        self.assertEqual(self.typed("hi")["Decode"], "skipped: the text is too short to decode")

    def test_a_long_line_skips_the_slow_decoders(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "long_line.txt"
            path.write_text("hello world " * 2000)
            _, out, _ = run("sample", path)
        said = outcomes(blocks(out)["long_line.txt"])
        for title in ("Reverse", "Caesar / ROT13", "ROT47", "Atbash"):
            self.assertEqual(said[title], f"skipped: the text is too long (over {BRUTE_MAX_LENGTH:,} characters)")


class OtherChecksSayWhy(unittest.TestCase):
    def test_strings_leaves_a_text_file_to_decode(self):
        _, out, _ = run("sample", sample("plain_flag.txt"))
        self.assertEqual(outcomes(blocks(out)["plain_flag.txt"])["Strings"],
                         "skipped: the file is text, which Decode reads whole")

    def test_xor_skips_a_big_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "big.txt"
            path.write_text("just some words on a line\n" * 3000)
            _, out, _ = run("sample", path)
        self.assertEqual(outcomes(blocks(out)["big.txt"])["XOR (whole file)"], "skipped: the file is over 64 KB")

    def test_the_extension_check(self):
        _, out, _ = run("sample", sample("plain_flag.txt"), sample("noise.dat"), sample("png_named.txt"))
        report = blocks(out)
        self.assertEqual(outcomes(report["plain_flag.txt"])["Extension check"], "the name matches the content")
        self.assertEqual(outcomes(report["noise.dat"])["Extension check"], "skipped: the name has no extension it knows")
        self.assertEqual(outcomes(report["png_named.txt"])["Extension check"], "something looks wrong (see below)")

    def test_an_empty_file(self):
        _, out, _ = run("sample", sample("empty.dat"))
        said = outcomes(blocks(out)["empty.dat"])
        self.assertEqual(said["Extension check"], "skipped: the file is empty")
        self.assertEqual(said["XOR (whole file)"], "skipped: the file is empty")

    def test_hidden_files_counts_what_it_found(self):
        _, out, _ = run("sample", sample("zip_after_png.png"), sample("png_inside.dat"))
        report = blocks(out)
        self.assertEqual(outcomes(report["zip_after_png.png"])["Hidden files"], "extra data after the end (see below)")
        self.assertEqual(outcomes(report["png_inside.dat"])["Hidden files"], "1 file inside (see below)")
        self.assertEqual(outcomes(report["zip_after_png_after_end.zip"])["Hidden files"],
                         "skipped: already done on the file this came from")

    def test_png_size(self):
        _, out, _ = run("sample", sample("whole.png"), sample("png_edited_height.png"))
        report = blocks(out)
        self.assertEqual(outcomes(report["whole.png"])["PNG size"], "the size matches its checksum")
        self.assertEqual(outcomes(report["png_edited_height.png"])["PNG size"], "something looks wrong (see below)")


if __name__ == "__main__":
    unittest.main()
