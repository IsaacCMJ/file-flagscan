"""Tests for Step 26: steghide, tried with an empty passphrase, then any typed with --passphrase.

The steghide samples were made once with steghide and are kept in stored_samples/ (python
make_samples.py --steghide makes them again). RealSteghide runs the real program and is skipped
where it isn't installed. The other tests stand in a fake steghide (FakeSteghide below), so they
give the same answer on any machine.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import checks, tools
from toolkit.checks.passphrase_clues import NOTE_PREFIX
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["steghide"]
NOTHING = "steghide: could not extract any data with that passphrase!\n"
HIDDEN = b"The flag is sample{from_a_fake_steghide}\n"
GENERAL_ADVICE = "Try steghide with an empty passphrase"


class FakeSteghide:
    """Stands in for tools.run: a steghide that holds HIDDEN under `passphrase`, with the stored
    name `stored_name` (None: no name stored). Or, with `answer`, gives that Result to everything.
    It remembers every command it was given. Any other outside program (exiftool and binwalk, which
    run on every file since Step 27) looks missing, so a whole scan stays about steghide."""

    def __init__(self, passphrase="", stored_name="note.txt", answer=None):
        self.passphrase, self.stored_name, self.answer = passphrase, stored_name, answer
        self.commands = []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        if name != "steghide":
            return Result(name)   # not installed: its check says "skipped"
        self.commands.append(args)
        if self.answer is not None:
            return self.answer
        if args[args.index("-p") + 1] != self.passphrase:
            return Result(name, ran=True, code=1, output=NOTHING)
        if args[0] == "extract":
            return Result(name, ran=True, code=0, output='wrote extracted data to "out.bin".\n', files={"out.bin": HIDDEN})
        named = "embedded data:" if self.stored_name is None else f'embedded file "{self.stored_name}":'
        return Result(name, ran=True, code=0, output=f'"{args[1]}":\n  format: jpeg\n  capacity: 608.0 Byte\n'
                                                     f'  {named}\n    size: 41.0 Byte\n')

    def tried(self):
        """The passphrases extract was given, in order."""
        return [args[args.index("-p") + 1] for args in self.commands if args[0] == "extract"]


def clue_notes(*clues):
    """Clue notes as the passphrase_clues check leaves them: a bare clue, or (clue, where it came from)."""
    made = []
    for clue in clues:
        text, source = clue if isinstance(clue, tuple) else (clue, "")
        made.append(Finding(Kind.NOTE, NOTE_PREFIX + text, check="passphrase_clues", where=source))
    return made


def check_with(fake, passphrases=(), name="photo.jpg", data=None, depth=0, found=()):
    """Run the steghide check alone on one target, with the fake in place of the real program.
    `found` are findings the scan reports on this same target (the clue notes it reads)."""
    target = Target(name, data if data is not None else make_samples.jpeg_bytes(), depth=depth)
    context = Context(PREFIX, load_config(), tuple(passphrases), tuple((target, finding) for finding in found))
    with mock.patch.object(tools, "run", fake):
        return CHECK.run(target, context)


def of_kind(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


def scan_with(fake, *args):
    """Scan through the command line with the fake in place of the real program."""
    with mock.patch.object(tools, "run", fake):
        _, out, _ = run(PREFIX, *args)
    return out


class Passphrases(unittest.TestCase):
    def test_empty_first_then_the_typed_ones_in_order_each_once(self):
        fake = FakeSteghide(passphrase="never typed")
        check_with(fake, passphrases=("sunset", "", "old pier", "sunset"))
        self.assertEqual(fake.tried(), ["", "sunset", "old pier"])

    def test_it_stops_at_the_first_that_works(self):
        fake = FakeSteghide(passphrase="sunset")
        findings = check_with(fake, passphrases=("sunset", "old pier"))
        self.assertEqual(fake.tried(), ["", "sunset"])
        self.assertEqual(fake.commands[-1], ["info", "in.jpg", "-p", "sunset"], "the stored name is asked for last")
        self.assertEqual(of_kind(findings, Kind.STEP), ['Steghide: a hidden file came out with "sunset" (see below)'])

    def test_a_passphrase_reaches_steghide_exactly_as_typed(self):
        odd = 'a "quoted" pass; phrase $HOME'
        fake = FakeSteghide(passphrase=odd)
        findings = check_with(fake, passphrases=(odd,))
        self.assertEqual(fake.tried(), ["", odd])
        self.assertTrue(of_kind(findings, Kind.DATA))

    def test_typed_on_the_command_line(self):
        fake = FakeSteghide(passphrase="old pier")
        out = scan_with(fake, sample("whole.jpg"), "--passphrase", "sunset", "--passphrase", "old pier")
        os.remove(sample("whole.steghide.note.txt"))
        self.assertEqual(fake.tried(), ["", "sunset", "old pier"])
        self.assertIn('Steghide: a hidden file came out with "old pier" (see below)', out)
        self.assertIn('whole.jpg, steghide (passphrase "old pier")', blocks(out)["whole.steghide.note.txt"])


class Found(unittest.TestCase):
    def test_a_warning_then_the_file_as_new_data(self):
        findings = check_with(FakeSteghide(), name="challenges/photo.jpg")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: a hidden file came out with an empty passphrase (see below)"])
        self.assertEqual(of_kind(findings, Kind.WARNING),
                         ['steghide: a hidden file "note.txt" (41 bytes) came out with an empty passphrase'])
        new, = [finding for finding in findings if finding.kind is Kind.DATA]
        self.assertEqual(new.message, "the hidden file: photo.steghide.note.txt")
        self.assertEqual(new.save_as, "photo.steghide.note.txt")
        self.assertEqual((new.data.name, new.data.data), ("photo.steghide.note.txt", HIDDEN))
        self.assertEqual(new.data.origin, "challenges/photo.jpg, steghide (empty passphrase)")

    def test_it_is_scanned_and_saved_beside_the_picture(self):
        out = scan_with(FakeSteghide(), sample("whole.jpg"))
        saved = Path(sample("whole.steghide.note.txt"))
        try:
            self.assertEqual(saved.read_bytes(), HIDDEN)
        finally:
            saved.unlink()
        report = blocks(out)
        self.assertEqual(list(report), ["whole.jpg", "whole.steghide.note.txt"])
        self.assertIn(f"saved: {saved}", report["whole.jpg"])
        self.assertEqual(flags_in(report["whole.steghide.note.txt"]), ["sample{from_a_fake_steghide}"])
        self.assertNotIn(GENERAL_ADVICE, out, "steghide was run, so the advice to run it goes")

    def test_the_stored_name_cannot_lead_anywhere_else(self):
        cases = {
            "../../evil.txt": "photo.steghide.evil.txt",
            "..\\..\\evil.txt": "photo.steghide.evil.txt",
            "/etc/passwd": "photo.steghide.passwd",
            'a<b>:c|d?"e*.txt': "photo.steghide.a_b__c_d__e_.txt",
            "\x1b[31mred.txt": "photo.steghide._[31mred.txt",
            "..": "photo.steghide.hidden",
            " . ": "photo.steghide.hidden",
            "x" * 300: "photo.steghide." + "x" * 100,
            None: "photo.steghide.hidden",   # steghide was told not to store a name
        }
        for stored, expected in cases.items():
            with self.subTest(stored=stored):
                new, = [finding for finding in check_with(FakeSteghide(stored_name=stored)) if finding.kind is Kind.DATA]
                self.assertEqual(new.save_as, expected)
                self.assertEqual(new.data.name, expected)

    def test_the_stored_name_is_shown_safely(self):
        warning, = of_kind(check_with(FakeSteghide(stored_name="\x1b[31mred.txt")), Kind.WARNING)
        self.assertIn('"\\x1b[31mred.txt"', warning)
        warning, = of_kind(check_with(FakeSteghide(stored_name=None)), Kind.WARNING)
        self.assertEqual(warning, "steghide: a hidden file with no stored name (41 bytes) came out with an empty passphrase")

    def test_a_picture_inside_another_file_is_tried_too(self):
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder) / "bundle.zip"
            bundle.write_bytes(make_samples.zip_bytes({"inner.jpg": make_samples.jpeg_bytes()}))
            out = scan_with(FakeSteghide(), bundle)
        report = blocks(out)
        self.assertIn("Steghide: a hidden file came out with an empty passphrase (see below)", report["inner.jpg"])
        self.assertEqual(flags_in(report["inner.steghide.note.txt"]), ["sample{from_a_fake_steghide}"])


class NothingCameOut(unittest.TestCase):
    def test_with_the_empty_passphrase(self):
        findings = check_with(FakeSteghide(passphrase="secret"))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: nothing came out with an empty passphrase"])
        self.assertEqual(of_kind(findings, Kind.NEXT), ["If the challenge gives a passphrase anywhere, try it: "
                                                        "python flagscan.py sample photo.jpg --passphrase <passphrase>"])
        self.assertEqual(of_kind(findings, Kind.WARNING) + of_kind(findings, Kind.DATA), [])

    def test_with_typed_passphrases_too(self):
        findings = check_with(FakeSteghide(passphrase="secret"), passphrases=("sunset", "old pier"))
        self.assertEqual(of_kind(findings, Kind.STEP),
                         ['Steghide: nothing came out with 3 passphrases (empty, "sunset", "old pier")'])
        self.assertTrue(of_kind(findings, Kind.NEXT)[0].startswith("If the challenge gives another passphrase anywhere"))

    def test_inside_another_file_there_is_no_file_to_name(self):
        findings = check_with(FakeSteghide(passphrase="secret"), name="inner.jpg", depth=1)
        self.assertEqual(of_kind(findings, Kind.NEXT), ["If the challenge gives a passphrase anywhere, try it: "
                                                        "scan again with --passphrase <passphrase> added"])

    def test_its_own_advice_replaces_the_general_one(self):
        out = scan_with(FakeSteghide(passphrase="secret"), sample("whole.jpg"))
        self.assertNotIn(GENERAL_ADVICE, out)
        # A numbered action, but not the first here: exiftool and binwalk look missing in this test,
        # so their checks keep the advice to run them by hand as their own, and it comes first
        # because they run before steghide (see _own_advice in toolkit/checks/exiftool.py)
        self.assertRegex(out, r"\d\. If the challenge gives a passphrase anywhere, try it:")


class Clues(unittest.TestCase):
    """Since Step 26b: after the empty and typed passphrases, steghide tries the clues the
    passphrase_clues check found in this same file, which reach it as notes in the context."""

    def test_clues_are_tried_after_the_empty_and_typed_ones(self):
        fake = FakeSteghide(passphrase="never")
        check_with(fake, passphrases=("typed",), found=clue_notes("one", "two"))
        self.assertEqual(fake.tried(), ["", "typed", "one", "two"])

    def test_a_clue_that_works_names_where_it_came_from(self):
        fake = FakeSteghide(passphrase="old pier")
        findings = check_with(fake, found=clue_notes(("old pier", "the comment")))
        self.assertEqual(fake.tried(), ["", "old pier"])
        self.assertEqual(of_kind(findings, Kind.WARNING),
                         ['steghide: a hidden file "note.txt" (41 bytes) came out with "old pier", a clue from the comment'])

    def test_a_clue_already_tried_is_not_tried_again(self):
        fake = FakeSteghide(passphrase="never")
        check_with(fake, passphrases=("old pier",), found=clue_notes("old pier", "old pier"))
        self.assertEqual(fake.tried(), ["", "old pier"], "the typed one, and the clue, are the same passphrase")

    def test_nothing_came_out_counts_the_clues(self):
        fake = FakeSteghide(passphrase="never")
        findings = check_with(fake, passphrases=("typed",), found=clue_notes("one", "two", "three"))
        self.assertEqual(of_kind(findings, Kind.STEP),
                         ['Steghide: nothing came out with 5 passphrases (empty, "typed", 3 clues from the file)'])

    def test_one_clue_is_counted_in_the_singular(self):
        fake = FakeSteghide(passphrase="never")
        findings = check_with(fake, found=clue_notes("only one"))
        self.assertEqual(of_kind(findings, Kind.STEP),
                         ['Steghide: nothing came out with 2 passphrases (empty, 1 clue from the file)'])

    def test_only_this_files_clues_are_read(self):
        fake = FakeSteghide(passphrase="never")
        target = Target("photo.jpg", make_samples.jpeg_bytes())
        other = Target("other.jpg", b"x")
        found = ((other, clue_notes("theirs")[0]), (target, clue_notes("mine")[0]))
        with mock.patch.object(tools, "run", fake):
            CHECK.run(target, Context(PREFIX, load_config(), (), found))
        self.assertEqual(fake.tried(), ["", "mine"])

    def test_without_the_clue_check_there_are_no_clues(self):
        fake = FakeSteghide(passphrase="never")
        check_with(fake, passphrases=("typed",))   # nothing in context.found
        self.assertEqual(fake.tried(), ["", "typed"])


class CannotRun(unittest.TestCase):
    def test_not_installed(self):
        fake = FakeSteghide(answer=Result("steghide"))
        findings = check_with(fake, passphrases=("sunset",))
        self.assertEqual(len(fake.commands), 1)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: skipped: steghide isn't installed"])
        self.assertEqual(of_kind(findings, Kind.NOTE), ["steghide skipped: steghide isn't installed. "
                                                        "To install it in Ubuntu: sudo apt install steghide"])
        self.assertEqual(of_kind(findings, Kind.NEXT),
                         ['Try steghide with an empty passphrase: steghide extract -sf photo.jpg -p ""'])

    def test_not_installed_keeps_the_general_advice_once(self):
        out = scan_with(FakeSteghide(answer=Result("steghide")), sample("whole.jpg"))
        self.assertEqual(out.count(GENERAL_ADVICE), 1)

    def test_stopped(self):
        fake = FakeSteghide(answer=Result("steghide", ran=True, timed_out=True, where="WSL"))
        findings = check_with(fake, passphrases=("sunset", "old pier"))
        self.assertEqual(len(fake.commands), 1, "a picture that takes too long isn't tried again")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: stopped after 120 seconds (see below)"])
        self.assertEqual(of_kind(findings, Kind.WARNING), [tools.stopped("steghide", "steghide", 120).message])

    def test_a_file_steghide_cannot_read(self):
        complaint = ("This feature is not (yet) available. Please let me (shetzl@chello.at) know\n"
                     "be implemented in the near future. Steghide has to exit now. Sorry.\n"
                     'steghide: the bmp file "in.bmp" has a format that is not supported (biBitCount: 32).\n')
        fake = FakeSteghide(answer=Result("steghide", ran=True, code=1, output=complaint))
        findings = check_with(fake, passphrases=("sunset",), name="art/drawing.bmp", data=b"BM" + bytes(60))
        self.assertEqual(fake.commands[0][:3], ["extract", "-sf", "in.bmp"])
        self.assertEqual(len(fake.commands), 1, "the other passphrases are pointless")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: skipped: steghide couldn't read the file (see below)"])
        self.assertEqual(of_kind(findings, Kind.NOTE), ['steghide couldn\'t read the file: the bmp file "drawing.bmp" '
                                                        "has a format that is not supported (biBitCount: 32)."])
        self.assertEqual(of_kind(findings, Kind.NEXT), [])

    def test_steghide_cannot_be_started(self):
        fake = FakeSteghide(answer=Result("steghide", ran=True, output="could not start it: no such program"))
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Steghide: skipped: steghide couldn't be started (see below)"])
        self.assertEqual(of_kind(findings, Kind.WARNING), ["steghide couldn't be started: could not start it: no such program"])


class WhereItRuns(unittest.TestCase):
    def test_jpeg_bmp_and_wav_only(self):
        self.assertEqual(CHECK.types, ("jpg", "bmp", "wav"))
        fake = FakeSteghide()
        scan_with(fake, sample("whole.png"), sample("plain_flag.txt"))
        self.assertEqual(fake.commands, [])

    def test_in_both_profiles(self):
        sequences = load_config()["sequence"]["default"]
        self.assertIn("steghide", sequences["quick"])
        self.assertIn("steghide", sequences["full"])

    def test_listed_with_what_it_needs(self):
        _, out, _ = run("--list")
        self.assertRegex(out, r"steghide +fast +jpg, bmp, wav +Files hidden with steghide.*\(needs steghide\)")


@unittest.skipUnless(INSTALLED["steghide"], "needs steghide installed (here or in WSL)")
class RealSteghide(unittest.TestCase):
    """The real program on the stored samples."""

    def hidden(self, name):
        return next(content for file_name, _, _, content in make_samples.STEGHIDE_SAMPLES if file_name == name)

    def test_empty_passphrase(self):
        _, out, _ = run(PREFIX, sample("steghide_empty.jpg"))
        report = blocks(out)
        self.assertIn('steghide: a hidden file "note.txt" (41 bytes) came out with an empty passphrase',
                      report["steghide_empty.jpg"])
        self.assertEqual(flags_in(report["steghide_empty.steghide.note.txt"]), ["sample{no_passphrase_at_all}"])
        self.assertEqual(Path(sample("steghide_empty.steghide.note.txt")).read_bytes(), self.hidden("steghide_empty.jpg"))

    def test_a_passphrase_is_needed(self):
        _, out, _ = run(PREFIX, sample("steghide_passphrase.jpg"))
        self.assertIn("Steghide: nothing came out with an empty passphrase", out)
        self.assertTrue(out.strip().endswith("1 file scanned, no flags"))
        _, out, _ = run(PREFIX, sample("steghide_passphrase.jpg"), "--passphrase", "sunset", "--passphrase", "old pier")
        report = blocks(out)
        self.assertIn('Steghide: a hidden file came out with "old pier" (see below)', report["steghide_passphrase.jpg"])
        self.assertEqual(flags_in(report["steghide_passphrase.steghide.flag.txt"]), ["sample{typed_on_the_command_line}"])

    def test_bmp_and_wav(self):
        _, out, _ = run(PREFIX, sample("steghide_bitmap.bmp"), sample("steghide_sound.wav"))
        report = blocks(out)
        self.assertEqual(flags_in(report["steghide_bitmap.steghide.note.txt"]), ["sample{steghide_in_a_bmp}"])
        self.assertEqual(flags_in(report["steghide_sound.steghide.note.txt"]), ["sample{steghide_in_a_wav}"])

    def test_a_jpeg_steghide_cannot_read(self):
        _, out, _ = run(PREFIX, sample("photo.jpg"))
        self.assertIn("Steghide: skipped: steghide couldn't read the file (see below)", out)
        self.assertIn("steghide couldn't read the file: Unsupported marker type 0x7d", out)


if __name__ == "__main__":
    unittest.main()
