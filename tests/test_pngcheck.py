"""Tests for Step 27b: the pngcheck check, which reports the damage in a PNG that only pngcheck finds
(broken compressed pixels, bad row filters, chunks out of order, an iDOT chunk whose size doesn't
fit its count) and leaves out what the other checks already report.

Most tests stand in a fake pngcheck that prints what the real one (4.0.1) prints, so they give the
same answer on any machine. RealPngcheck runs the real program and is skipped where it isn't
installed.
"""
import unittest
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from tests.test_tools import fake_tools
from toolkit import advisor, checks, tools
from toolkit.checks.pngcheck import IMAGE, read_answer
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["pngcheck"]
PNG = make_samples.png_bytes()
OK = "OK: in.png (16x16, 24-bit RGB, non-interlaced, static, 89.7%).\n"


def answer(*problems):
    """What pngcheck prints in its plain mode: each problem after the file name and two spaces, then
    "ERROR: in.png"; with no problems, its OK line."""
    if not problems:
        return Result("pngcheck", ran=True, code=0, output=OK)
    return Result("pngcheck", ran=True, code=2,
                  output="".join(f"in.png  {problem}\n" for problem in problems) + "ERROR: in.png\n")


class Fake:
    """Stands in for tools.run: gives `result` and remembers what it was asked."""

    def __init__(self, result):
        self.result, self.calls = result, []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        self.calls.append((name, list(args), dict(files or {})))
        return self.result


def check_with(result, found=(), name="picture.png", data=PNG):
    """Run the check alone on one target with a fake pngcheck giving `result`. `found` are the
    findings the checks before it made on this same target."""
    target = Target(name, data)
    with mock.patch.object(tools, "run", Fake(result)):
        return CHECK.run(target, Context(PREFIX, load_config(), (), tuple((target, finding) for finding in found)))


def ran(name):
    """The step line a check leaves when it ran: all the engine needs to know it did."""
    return Finding(Kind.STEP, "ran", check=name)


def the_step(findings):
    return next(finding.message for finding in findings if finding.kind is Kind.STEP)


def warnings(findings):
    return [finding.message for finding in findings if finding.kind is Kind.WARNING]


def notes(findings):
    return [finding.message for finding in findings if finding.kind is Kind.NOTE]


class ReadingTheAnswer(unittest.TestCase):
    def test_a_problem_as_pngcheck_prints_it(self):
        self.assertEqual(read_answer("in.png  invalid IDAT row-filter type (7)\nERROR: in.png\n"),
                         (["invalid IDAT row-filter type (7)"], "ERROR"))

    def test_some_problems_have_a_colon_after_the_name(self):
        output = 'in.png:  invalid chunk name "\x82\xd4\xdd7" (ffffff82 ffffffd4 ffffffdd 37)\nERROR: in.png\n'
        self.assertEqual(read_answer(output)[0], ['invalid chunk name "\x82\xd4\xdd7" (ffffff82 ffffffd4 ffffffdd 37)'])

    def test_ok_is_its_verdict(self):
        self.assertEqual(read_answer(OK), ([], "OK"))

    def test_a_line_with_one_space_is_information_not_a_problem(self):
        # pngcheck 4.0.1 prints this for a cICP chunk (PNG's newer colour-space chunk) even in plain mode
        output = "\nin.png cICP   IEC 61966-2-1 sRGB \n" + OK
        self.assertEqual(read_answer(output), ([], "OK"))

    def test_an_answer_without_a_verdict(self):
        self.assertEqual(read_answer("pngcheck: can't open in.png\n"), ([], None))
        self.assertEqual(read_answer(""), ([], None))


class OnlyPngcheckFinds(unittest.TestCase):
    """Each problem the other checks miss is a warning in pngcheck's words, with what it means."""

    def test_damaged_compressed_pixels(self):
        findings = check_with(answer("zlib: inflate error = -3 (data error)"))
        self.assertEqual(the_step(findings), "PNGcheck: 1 problem the other checks missed (see below)")
        self.assertEqual(warnings(findings), ["pngcheck: zlib: inflate error = -3 (data error): the compressed pixel "
                                              "data is damaged, so the picture can't be fully unpacked"])

    def test_what_each_problem_means(self):
        meanings = {
            "invalid IDAT row-filter type (7)": "a row of pixels starts with a filter number that doesn't exist",
            "invalid IHDR sample depth (7)": "the header holds a value no PNG can have",
            "invalid IHDR image dimensions (0x16)": "the header holds a value no PNG can have",
            "invalid iDOT length": "Apple's iDOT chunk starts with how many parts the rows are split into",
            "first chunk must be IHDR": "a chunk is out of place, or missing",
            "IDAT chunks must be consecutive": "a chunk is out of place, or missing",
            "IDAT must follow PLTE in palette image": "a chunk is out of place, or missing",
            "multiple IHDR not allowed": "a chunk is out of place, or missing",
            "file doesn't end with an IEND chunk": "a chunk is out of place, or missing",
            "no IDAT chunks": "a chunk is out of place, or missing",
        }
        for problem, meaning in meanings.items():
            with self.subTest(problem=problem):
                [warning] = warnings(check_with(answer(problem)))
                self.assertTrue(warning.startswith(f"pngcheck: {problem}: {meaning}"), warning)

    def test_a_problem_without_a_known_meaning_is_shown_as_it_is(self):
        findings = check_with(answer("file has mDCV, but does not have cICP"))
        self.assertEqual(warnings(findings), ["pngcheck: file has mDCV, but does not have cICP"])

    def test_no_problems(self):
        findings = check_with(answer())
        self.assertEqual(the_step(findings), "PNGcheck: no problems found")
        self.assertEqual(len(findings), 1)

    def test_information_in_an_ok_answer_is_not_a_problem(self):
        findings = check_with(Result("pngcheck", ran=True, code=0, output="\nin.png cICP   IEC 61966-2-1 sRGB \n" + OK))
        self.assertEqual(the_step(findings), "PNGcheck: no problems found")

    def test_the_copy_is_always_called_in_png(self):
        fake = Fake(answer())
        with mock.patch.object(tools, "run", fake):
            CHECK.run(Target("my picture (1).png", PNG), Context(PREFIX, load_config()))
        self.assertEqual(fake.calls, [("pngcheck", [IMAGE], {IMAGE: PNG})])


class LeftToTheOtherChecks(unittest.TestCase):
    """Isaac's rule from Step 27: a problem another check already reported on the file is left out."""

    CRC = "CRC error in chunk IHDR (computed 90916836, expected 94eb6f9b)"

    def test_a_wrong_checksum_is_left_to_the_chunk_check_with_where_pngcheck_stopped(self):
        findings = check_with(answer(self.CRC), found=[ran("png_chunks")])
        self.assertEqual(the_step(findings), "PNGcheck: stopped at a problem left to the other checks (see below)")
        self.assertEqual(warnings(findings), [])
        self.assertEqual(notes(findings), ["pngcheck stops at the first problem it meets, and checked nothing after "
                                           "this one: " + self.CRC])

    def test_it_is_shown_when_the_chunk_check_didnt_run(self):
        self.assertEqual(warnings(check_with(answer(self.CRC))), ["pngcheck: " + self.CRC])

    def test_a_check_that_ran_on_another_file_doesnt_count(self):
        elsewhere = Target("other.png", PNG)
        target = Target("picture.png", PNG)
        context = Context(PREFIX, load_config(), (), ((elsewhere, ran("png_chunks")),))
        with mock.patch.object(tools, "run", Fake(answer(self.CRC))):
            self.assertEqual(warnings(CHECK.run(target, context)), ["pngcheck: " + self.CRC])

    def test_odd_chunk_names_and_lengths_and_unknown_chunks(self):
        for problem in ('invalid chunk name "\x82\xd4\xdd7" (ffffff82 ffffffd4 ffffffdd 37)',
                        "invalid chunk length (too large)",
                        "illegal (unless recently approved) unknown, public chunk FLAG"):
            with self.subTest(problem=problem):
                findings = check_with(answer(problem), found=[ran("png_chunks")])
                self.assertEqual(warnings(findings), [])

    def test_data_after_iend_is_left_to_the_hidden_files_check_and_needs_no_note(self):
        # pngcheck meets it only after checking the whole PNG, so nothing went unchecked
        findings = check_with(answer("additional data after IEND chunk"), found=[ran("hidden_files")])
        self.assertEqual(the_step(findings), "PNGcheck: nothing the other checks don't show")
        self.assertEqual(len(findings), 1)

    def test_an_idot_is_left_out_only_when_the_chunk_check_warned_about_it(self):
        # the chunk check warns about an iDOT of the wrong size, but trusts any iDOT of 28 bytes
        warned = Finding(Kind.WARNING, "made-up chunk iDOT (10 bytes)", check="png_chunks",
                         where="iDOT chunk at offset 0x21")
        findings = check_with(answer("invalid iDOT length (too short)"), found=[ran("png_chunks"), warned])
        self.assertEqual(warnings(findings), [])
        findings = check_with(answer("invalid iDOT length"), found=[ran("png_chunks")])
        self.assertEqual(len(warnings(findings)), 1)

    def test_a_warning_about_another_chunk_doesnt_cover_the_idot(self):
        other = Finding(Kind.WARNING, "the tEXt chunk's checksum is wrong", check="png_chunks",
                        where="tEXt chunk at offset 0x4d")
        self.assertEqual(len(warnings(check_with(answer("invalid iDOT length"), found=[ran("png_chunks"), other]))), 1)

    def test_only_the_repeats_are_left_out(self):
        findings = check_with(answer(self.CRC, "zlib: inflate error = -3 (data error)"), found=[ran("png_chunks")])
        self.assertEqual(the_step(findings), "PNGcheck: 1 problem the other checks missed (see below)")
        self.assertEqual(len(warnings(findings)), 1)


class HowItRuns(unittest.TestCase):
    def test_missing_says_skipped_and_gives_its_own_advice(self):
        findings = check_with(Result("pngcheck"))
        self.assertEqual(the_step(findings), "PNGcheck: skipped: pngcheck isn't installed")
        self.assertIn("sudo apt install pngcheck", notes(findings)[0])
        self.assertEqual([f.message for f in findings if f.kind is Kind.NEXT],
                         ["Check the compressed pixels and the order of the chunks: pngcheck -v picture.png"])

    def test_stopped_at_the_time_limit(self):
        findings = check_with(Result("pngcheck", ran=True, timed_out=True))
        self.assertEqual(the_step(findings), "PNGcheck: stopped after 120 seconds (see below)")
        self.assertIn("pngcheck was stopped after 120 seconds", warnings(findings)[0])

    def test_couldnt_be_started(self):
        findings = check_with(Result("pngcheck", ran=True, output="could not start it: [WinError 2] not found"))
        self.assertEqual(the_step(findings), "PNGcheck: skipped: pngcheck couldn't be started (see below)")
        self.assertEqual(warnings(findings), ["pngcheck couldn't be started: could not start it: [WinError 2] not found"])

    def test_an_answer_it_cant_read_is_never_no_problems(self):
        findings = check_with(Result("pngcheck", ran=True, code=1, output="pngcheck: can't open in.png\n"))
        self.assertEqual(the_step(findings), "PNGcheck: couldn't read its answer (see below)")
        self.assertEqual(warnings(findings), ["pngcheck gave an answer flagscan can't read: pngcheck: can't open in.png"])

    def test_an_error_whose_problem_cant_be_read(self):
        findings = check_with(Result("pngcheck", ran=True, code=2, output="something new\nERROR: in.png\n"))
        self.assertEqual(the_step(findings), "PNGcheck: couldn't read its answer (see below)")
        self.assertEqual(warnings(findings), ["pngcheck found a problem flagscan can't read: something new"])


class WhereItRuns(unittest.TestCase):
    def test_png_only(self):
        self.assertEqual(CHECK.types, ("png",))

    def test_after_the_checks_it_leaves_problems_to_in_both_profiles(self):
        for profile in ("quick", "full"):
            sequence = load_config()["sequence"]["default"][profile]
            for earlier in ("png_chunks", "png_size", "hidden_files", "binwalk"):
                self.assertLess(sequence.index(earlier), sequence.index("pngcheck"), (profile, earlier))

    def test_listed_as_a_check(self):
        _, out, _ = run("--list")
        self.assertIn("pngcheck", out)

    def test_other_files_dont_run_it(self):
        # not even as "skipped": the step line would show if it ran, installed or not
        _, out, _ = run(PREFIX, sample("whole.jpg"))
        self.assertNotIn("PNGcheck", out)

    def test_without_pngcheck_a_scan_says_skipped_and_gives_one_piece_of_pngcheck_advice(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            _, out, _ = run(PREFIX, sample("whole.png"))
        block = blocks(out)["whole.png"]
        self.assertIn("PNGcheck: skipped: pngcheck isn't installed", block)
        advice = [line for line in block.splitlines() if "pngcheck -v" in line]
        self.assertEqual(len(advice), 1, advice)
        self.assertIn("Check the compressed pixels and the order of the chunks: pngcheck -v", advice[0])


class Advice(unittest.TestCase):
    """The general advice to run pngcheck by hand goes once the check ran (it was the chunk check's
    to drop until Step 27b)."""

    ADVICE = [Finding(Kind.NEXT, "Check the chunks and checksums: pngcheck -v f.png", check="file_type"),
              Finding(Kind.NEXT, "Check the pixel bits for hidden data: zsteg -a f.png", check="file_type")]
    CONTEXT = Context(prefix="sample", config={})

    def test_dropped_when_the_pngcheck_check_ran(self):
        target = Target("f.png", b"x", checks_run=("png_chunks", "pngcheck"))
        kept = advisor.already_done(target, list(self.ADVICE), self.CONTEXT)
        self.assertEqual([f.message for f in kept], ["Check the pixel bits for hidden data: zsteg -a f.png"])

    def test_kept_when_only_the_chunk_check_ran(self):
        target = Target("f.png", b"x", checks_run=("png_chunks",))
        self.assertEqual(advisor.already_done(target, list(self.ADVICE), self.CONTEXT), self.ADVICE)


@unittest.skipUnless(INSTALLED["pngcheck"], "needs pngcheck installed (here or in WSL)")
class RealPngcheck(unittest.TestCase):
    """The real program, here or inside WSL, on the samples made for it and some older ones."""

    @classmethod
    def setUpClass(cls):
        names = ("png_broken_pixels.png", "png_bad_filter.png", "png_idat_apart.png", "png_odd_idot.png",
                 "png_apple_idot.png", "png_bad_idot.png", "png_edited_height.png", "png_edited_chunk.png",
                 "zip_after_png.png", "whole.png")
        cls.report = blocks(run(PREFIX, *(sample(name) for name in names))[1])

    def test_damaged_compressed_pixels(self):
        self.assertIn("[!] pngcheck: zlib: inflate error = -3 (data error): the compressed pixel data is damaged",
                      self.report["png_broken_pixels.png"])

    def test_a_filter_that_doesnt_exist(self):
        self.assertIn("[!] pngcheck: invalid IDAT row-filter type (7)", self.report["png_bad_filter.png"])

    def test_idat_chunks_apart(self):
        self.assertIn("[!] pngcheck: IDAT chunks must be consecutive: a chunk is out of place, or missing",
                      self.report["png_idat_apart.png"])

    def test_an_idot_whose_size_doesnt_fit_its_count(self):
        block = self.report["png_odd_idot.png"]
        self.assertIn("PNG chunks: nothing spotted", block, "the chunk check trusts its 28 bytes")
        self.assertIn("[!] pngcheck: invalid iDOT length: Apple's iDOT chunk", block)

    def test_apples_own_idot_is_fine(self):
        self.assertIn("PNGcheck: no problems found", self.report["png_apple_idot.png"])

    def test_an_idot_of_the_wrong_size_is_left_to_the_chunk_check(self):
        block = self.report["png_bad_idot.png"]
        self.assertIn("[!] made-up chunk iDOT (10 bytes)", block)
        self.assertIn("PNGcheck: stopped at a problem left to the other checks", block)
        self.assertIn("checked nothing after this one: invalid iDOT length (too short)", block)

    def test_an_edited_height_stops_it_and_the_repaired_copy_gets_a_run_of_its_own(self):
        self.assertIn("checked nothing after this one: CRC error in chunk IHDR", self.report["png_edited_height.png"])
        self.assertIn("PNGcheck: no problems found", self.report["png_edited_height.fixed_size.png"])

    def test_an_edited_text_chunk_stops_it(self):
        self.assertIn("checked nothing after this one: CRC error in chunk tEXt", self.report["png_edited_chunk.png"])

    def test_a_zip_after_the_png(self):
        self.assertIn("PNGcheck: nothing the other checks don't show", self.report["zip_after_png.png"])

    def test_a_whole_png(self):
        self.assertIn("PNGcheck: no problems found", self.report["whole.png"])

    def test_no_advice_to_run_it_by_hand(self):
        for name in ("whole.png", "png_broken_pixels.png"):
            with self.subTest(name=name):
                self.assertNotIn("pngcheck -v", self.report[name])


if __name__ == "__main__":
    unittest.main()
