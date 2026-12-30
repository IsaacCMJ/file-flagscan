"""Tests for Step 49: linking files, the clue round.

Each file given is scanned on its own, so the steghide check tries only the clues found in the
picture itself. The clue round tries the clues found anywhere else in the run (another file given,
another file inside the same one, a file a picture gave up) on each picture steghide read but couldn't
open, in a Links section after the last file. Most tests stand in a fake steghide (Steghide below)
that hides a file in some pictures under passphrases of their own; RealSteghide runs the real program
on the stored "old pier" sample, and is skipped where steghide isn't installed.
"""
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import export, tools
from toolkit.checks.passphrase_clues import WHOLE_FILE, clues_in, text_clues
from toolkit.model import Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
NOTHING = "steghide: could not extract any data with that passphrase!\n"
PHOTO = make_samples.jpeg_parts(width=100, height=100)    # two pictures that hold no clue of their own
SECOND = make_samples.jpeg_parts(width=200, height=100)
FLAG = "sample{opened_by_a_clue_elsewhere}"
HIDDEN = f"The flag is {FLAG}\n".encode()
HINT = b"Remember: the password is old pier\n"   # as steghide_hint.txt: a labelled value, and short enough whole
ZERO_BYTE = b"Two lines to look at, and the first of them is broken.\npassword: sun\x00set\nkey: old pier\n"
ROUND = "Steghide, with clues from the other files: "   # how the step line of a picture's block in the round starts


class Steghide:
    """Stands in for tools.run: a steghide that holds a file in some pictures, each under a passphrase of
    its own ({the picture's bytes: (passphrase, the stored name, what the file holds)}), and nothing in
    any other picture, which it answers with a wrong passphrase every time, as steghide does. A passphrase
    in `slow` runs past the time limit; one in `broken` crashes the try, and so does one with a zero byte in
    it, as Python can't start any program with that. It remembers each passphrase tried and on which picture.
    Any other outside program looks missing, so a whole scan stays about steghide."""

    def __init__(self, hidden=None, slow=(), broken=()):
        self.hidden, self.slow, self.broken = dict(hidden or {}), set(slow), set(broken)
        self.tries = []   # (the picture's bytes, the passphrase) for each extract, in order

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        if name != "steghide":
            return Result(name)   # not installed: its check says "skipped"
        picture = files[args[args.index("-sf") + 1] if args[0] == "extract" else args[1]]
        passphrase = args[args.index("-p") + 1]
        if args[0] == "extract":
            self.tries.append((picture, passphrase))
            if "\0" in passphrase:
                raise ValueError("embedded null character")
            if passphrase in self.broken:
                raise OSError("the disk is full")
            if passphrase in self.slow:
                return Result(name, ran=True, timed_out=True)
        held = self.hidden.get(picture)
        if held is None or held[0] != passphrase:
            return Result(name, ran=True, code=1, output=NOTHING)
        if args[0] == "extract":
            return Result(name, ran=True, code=0, output='wrote extracted data to "out.bin".\n',
                          files={"out.bin": held[2]})
        return Result(name, ran=True, code=0, output=f'"{args[1]}":\n  format: jpeg\n  capacity: 608.0 Byte\n'
                                                     f'  embedded file "{held[1]}":\n    size: 41.0 Byte\n')

    def tried(self, picture):
        """The passphrases tried on this picture, in order: the scan's, then the round's."""
        return [passphrase for data, passphrase in self.tries if data == picture]


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


def note(message):
    return Finding(Kind.NOTE, message, check="a_check")


class TextClues(unittest.TestCase):
    """What a text file's own text offers (Isaac's choice): every labelled value, and the whole text when
    it is 40 characters or fewer."""

    def test_a_labelled_value_anywhere_in_the_text(self):
        text = "Dear diary, " * 20 + "the password is old pier, as always.\n" + "More words. " * 20
        self.assertEqual(text_clues(text), [("old pier", 'after "password"', 0)])

    def test_every_label_counts(self):
        text = "key: one\npass = two\nthe secret is three, of course\n" + "x" * 90
        self.assertEqual([clue for clue, _, _ in text_clues(text)], ["one", "two", "three"])

    def test_a_short_file_is_a_clue_whole(self):
        self.assertEqual(text_clues("old pier\n"), [("old pier", WHOLE_FILE, 1)])
        self.assertEqual(text_clues(HINT.decode()), [("old pier", 'after "password"', 0),
                                                     ("Remember: the password is old pier", WHOLE_FILE, 1)])

    def test_forty_characters_or_fewer(self):
        self.assertEqual(text_clues("a" * 40 + "\n"), [("a" * 40, WHOLE_FILE, 1)])
        self.assertEqual(text_clues("a" * 41), [])

    def test_a_long_texts_ordinary_lines_are_not_clues(self):
        self.assertEqual(text_clues("old pier\n" + "and a lot more besides that " * 10), [])


class CluesIn(unittest.TestCase):
    """Every clue one target of the run offers: its notes, read as on a picture, and a text file's text."""

    def test_a_png_text_chunk_and_a_zip_comment(self):
        found = clues_in(Target("a.png", make_samples.png_bytes()),
                         [note("text chunk Comment: old pier"), note("text chunk Software: paint 2.0")])
        self.assertEqual(found, [("old pier", "the text chunk Comment", 1), ("paint 2.0", "the text chunk Software", 2)])
        self.assertEqual(clues_in(Target("a.zip", b"PK\x05\x06" + bytes(18)), [note("zip comment: old pier")]),
                         [("old pier", "the zip comment", 1)])

    def test_a_text_file_in_utf16_or_with_a_byte_order_mark(self):
        for data in ("old pier".encode("utf-16"), b"\xef\xbb\xbfold pier\n"):
            with self.subTest(data=data):
                self.assertEqual(clues_in(Target("hint.txt", data), []), [("old pier", WHOLE_FILE, 1)])

    def test_a_value_with_a_zero_byte_in_it_is_left_out(self):
        self.assertEqual(clues_in(Target("hint.txt", ZERO_BYTE), []), [("old pier", 'after "key"', 0)])

    def test_a_file_that_isnt_text_offers_only_its_notes(self):
        self.assertEqual(clues_in(Target("a.bin", make_samples.noise(300)), []), [])


class InARun(unittest.TestCase):
    """The round, through the command line, with the fake steghide, in a folder of its own."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def put(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return str(path)

    def scan(self, fake, *args):
        with mock.patch.object(tools, "run", fake):
            code, out, err = run(PREFIX, *args)
        self.assertEqual(code, 0, err)
        return out

    def test_a_clue_in_another_file_opens_the_picture_in_either_order(self):
        hint, photo = self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO)
        for order in ((hint, photo), (photo, hint)):
            with self.subTest(first=Path(order[0]).name):
                fake = Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)})
                out = self.scan(fake, *order)
                self.assertEqual(fake.tried(PHOTO), ["", "old pier"])
                self.assertIn("\nLinks: 2 clues from the other files to try on 1 picture\n", out)
                linked = blocks(out, links=True)
                self.assertEqual(list(linked), ["photo.jpg", "photo.steghide.flag.txt"])
                self.assertIn(f'{ROUND}a hidden file came out with "old pier" (see below)', linked["photo.jpg"])
                self.assertIn(f'[!] steghide: a hidden file "flag.txt" ({len(HIDDEN)} bytes) came out with "old pier", '
                              f'a clue from {hint}, after "password"', linked["photo.jpg"])
                self.assertIn('[~] the hidden file: photo.steghide.flag.txt', linked["photo.jpg"])
                self.assertIn(f'found inside: {photo}, steghide (passphrase "old pier")', linked["photo.steghide.flag.txt"])
                self.assertEqual(flags_in(linked["photo.steghide.flag.txt"]), [FLAG])
                self.assertEqual((self.folder / "photo.steghide.flag.txt").read_bytes(), HIDDEN, "saved beside it")
                self.assertTrue(out.endswith("\n2 files scanned, 1 flag\n"), "each file counted once")

    def test_the_scans_own_blocks_stay_as_they_were(self):
        fake = Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO))
        scanned = blocks(out)["photo.jpg"]
        self.assertIn("Steghide: nothing came out with an empty passphrase", scanned)
        self.assertNotIn(ROUND, scanned)
        self.assertEqual(flags_in(scanned), [])

    def test_a_run_with_nothing_to_try_looks_as_before(self):
        hint, photo, png = self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO), self.put("a.png", make_samples.png_bytes())
        cases = {"a picture alone": (Steghide(), [photo]),
                 "a clue with no picture steghide reads": (Steghide(), [hint, png]),
                 "a picture that opened in its scan": (Steghide({PHOTO: ("", "note.txt", HIDDEN)}), [hint, photo])}
        for case, (fake, files) in cases.items():
            with self.subTest(case=case):
                out = self.scan(fake, *files)
                self.assertNotIn("Links:", out)
                self.assertEqual(blocks(out, links=True), {})

    def test_the_best_clue_goes_to_every_picture_first(self):
        files = [self.put("hint.txt", b"the password is alpha\n"), self.put("word.txt", b"beta\n"),
                 self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND)]
        fake = Steghide()
        out = self.scan(fake, *files)
        named = {PHOTO: "photo", SECOND: "second"}
        self.assertEqual([(named[data], passphrase) for data, passphrase in fake.tries[2:]],
                         [("photo", "alpha"), ("second", "alpha"),
                          ("photo", "the password is alpha"), ("second", "the password is alpha"),
                          ("photo", "beta"), ("second", "beta")],
                         "a labelled value, then the short files in the order found")
        for name in ("photo.jpg", "second.jpg"):
            self.assertIn(f"{ROUND}nothing came out with 3 clues", blocks(out, links=True)[name])

    def test_no_passphrase_twice_on_a_picture(self):
        commented = make_samples.with_segment(PHOTO, make_samples.jpeg_segment(0xFE, b"old pier"))
        cases = {"one typed with --passphrase": (PHOTO, [self.put("typed.txt", b"sunset\n")], ["--passphrase", "sunset"],
                                                 ["", "sunset"]),
                 "the picture's own clue": (commented, [self.put("own.txt", b"old pier\n")], [], ["", "old pier"]),
                 "the same clue in two files": (PHOTO, [self.put("hint.txt", HINT), self.put("note.txt", b"old pier\n")],
                                                [], ["", "old pier", "Remember: the password is old pier"])}
        for case, (picture, files, options, tried) in cases.items():
            with self.subTest(case=case):
                fake = Steghide()
                self.scan(fake, *files, self.put("photo.jpg", picture), *options)
                self.assertEqual(fake.tried(picture), tried)

    def test_a_picture_that_stays_closed(self):
        out = self.scan(Steghide(), self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO))
        block = blocks(out, links=True)["photo.jpg"]
        self.assertIn(f"{ROUND}nothing came out with 2 clues", block)
        self.assertNotIn("[*]", block, "no limit was reached")
        self.assertTrue(out.endswith("\n2 files scanned, no flags\n"))

    def keys(self, count):
        """A text file with `count` labelled values (key: c01, key: c02...), too long to be a clue whole."""
        return "".join(f"key: c{number:02}\n" for number in range(1, count + 1)).encode()

    def test_at_most_clues_more_a_picture(self):
        files = [self.put("keys.txt", self.keys(25)), self.put("photo.jpg", PHOTO)]
        fake = Steghide()
        block = blocks(self.scan(fake, *files), links=True)["photo.jpg"]
        self.assertEqual(fake.tried(PHOTO)[1:], [f"c{number:02}" for number in range(1, 21)])
        self.assertIn(f"{ROUND}nothing came out with 20 clues", block)
        self.assertIn("[*] 5 more clues not tried on it (the limit is 20 a picture, from 'clues' under [limits])", block)

    def test_a_detailed_scan_tries_more(self):
        fake = Steghide()
        self.scan(fake, self.put("keys.txt", self.keys(25)), self.put("photo.jpg", PHOTO), "--detailed")
        self.assertEqual(len(fake.tried(PHOTO)), 1 + 25, "the limit is 50 a picture with --detailed")

    def test_at_most_clue_tries_in_a_run(self):
        pictures = [make_samples.jpeg_parts(width=300 + number, height=100) for number in range(6)]
        files = [self.put(f"photo{number}.jpg", picture) for number, picture in enumerate(pictures)]
        fake = Steghide()
        out = self.scan(fake, self.put("keys.txt", self.keys(25)), *files)
        self.assertEqual(len(fake.tries), 6 + 100, "the scan's empty passphrases, then 100 in the round")
        self.assertEqual([len(fake.tried(picture)) - 1 for picture in pictures], [17, 17, 17, 17, 16, 16],
                         "each clue goes to every picture before the next")
        self.assertIn("\nLinks: stopped at the limit of 100 tries ('clue_tries' under [limits]); 20 more were left "
                      "untried\n", out)

    def test_a_chain_goes_on(self):
        # hint.txt opens photo.jpg; the file it holds names the passphrase of second.jpg
        fake = Steghide({PHOTO: ("old pier", "next.txt", b"the key is second door\n"),
                         SECOND: ("second door", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND))
        linked = blocks(out, links=True)
        self.assertEqual(list(linked), ["photo.jpg", "photo.steghide.next.txt", "second.jpg", "second.steghide.flag.txt"])
        self.assertIn('came out with "second door", a clue from photo.steghide.next.txt, after "key"', linked["second.jpg"])
        self.assertEqual(flags_in(linked["second.steghide.flag.txt"]), [FLAG])
        self.assertEqual(fake.tried(SECOND), ["", "second door"], "what came out of photo.jpg goes first")

    def test_what_came_out_is_gone_into_first(self):
        # a depth-first search (Isaac's choice): when photo.jpg opens, the clues in what came out of it are
        # tried on the pictures still closed before the round goes back to the clues of the files given
        third = make_samples.jpeg_parts(width=300, height=100)
        fake = Steghide({PHOTO: ("old pier", "next.txt", b"the key is second door\n"),
                         SECOND: ("second door", "flag.txt", HIDDEN)})
        self.scan(fake, self.put("hint.txt", HINT), self.put("notes.txt", b"sunset\n"), self.put("photo.jpg", PHOTO),
                  self.put("second.jpg", SECOND), self.put("third.jpg", third))
        named = {PHOTO: "photo", SECOND: "second", third: "third"}
        self.assertEqual([(named[data], passphrase) for data, passphrase in fake.tries[3:]],
                         [("photo", "old pier"),                          # the files given: the best clue first
                          ("second", "second door"),                      # then into what came out of photo.jpg
                          ("third", "second door"), ("third", "the key is second door"),
                          ("third", "old pier"),                          # and back to the files given
                          ("third", "Remember: the password is old pier"), ("third", "sunset")])

    def test_a_picture_found_late_gets_the_clues_tried_before_it(self):
        # photo.jpg's note says gamma, which opens nothing yet; then beta opens second.jpg, and what gamma opens
        # comes out of it. third.jpg gets the hint's clues, and then gamma, whose level was finished before it
        third = make_samples.jpeg_parts(width=300, height=100)
        fake = Steghide({PHOTO: ("alpha", "note.txt", b"the key is gamma\n"), SECOND: ("beta", "third.jpg", third),
                         third: ("gamma", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", b"key: alpha\nkey: beta\n" + b"and nothing else worth reading\n" * 2),
                        self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND))
        self.assertEqual(fake.tried(SECOND), ["", "gamma", "the key is gamma", "alpha", "beta"])
        self.assertEqual(fake.tried(third), ["", "alpha", "beta", "gamma"])
        self.assertTrue(out.endswith("\n3 files scanned, 1 flag\n"))

    def test_and_so_does_what_comes_out_of_that_picture(self):
        # the same, one step on: fourth.jpg comes out when the hint's level is finished too, and needs a clue from
        # it; fifth.jpg needs the comment in fourth.jpg, found after the last level was made
        third, fourth, fifth = (make_samples.jpeg_parts(width=width, height=100) for width in (300, 400, 500))
        fourth = make_samples.with_segment(fourth, make_samples.jpeg_segment(0xFE, b"key: epsilon"))
        fake = Steghide({PHOTO: ("alpha", "note.txt", b"the key is gamma\n"), SECOND: ("beta", "third.jpg", third),
                         third: ("gamma", "fourth.jpg", fourth), fourth: ("delta", "fifth.jpg", fifth),
                         fifth: ("epsilon", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", b"key: alpha\nkey: beta\nkey: delta\n" + b"and nothing else here\n" * 3),
                        self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND))
        self.assertEqual(fake.tried(fourth), ["", "epsilon", "key: epsilon", "alpha", "beta", "delta"])
        self.assertEqual(fake.tried(fifth), ["", "alpha", "beta", "delta", "gamma", "the key is gamma", "epsilon"])
        self.assertTrue(out.endswith("\n3 files scanned, 1 flag\n"))

    def test_the_same_picture_given_twice_is_tried_once(self):
        fake = Steghide()
        out = self.scan(fake, self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO), self.put("copy.jpg", PHOTO))
        self.assertEqual(list(blocks(out, links=True)), ["photo.jpg"])
        self.assertEqual(fake.tried(PHOTO), ["", "", "old pier", "Remember: the password is old pier"])

    def test_a_hint_beside_the_picture_in_a_zip(self):
        # compressed, as a challenge's zip usually is: a stored one shows the hint as a string of the zip
        # itself too, found first, so the clue would be named as from the zip
        chall = self.put("chall.zip", make_samples.zip_bytes({"hint.txt": HINT, "photo.jpg": PHOTO}, zipfile.ZIP_DEFLATED))
        out = self.scan(Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)}), chall)
        linked = blocks(out, links=True)
        self.assertIn(f"found inside: {chall}, inside the zip", linked["photo.jpg"])
        self.assertIn('a clue from hint.txt, after "password"', linked["photo.jpg"])
        self.assertEqual(flags_in(linked["photo.steghide.flag.txt"]), [FLAG])
        self.assertEqual((self.folder / "photo.steghide.flag.txt").read_bytes(), HIDDEN, "saved beside the zip")
        self.assertTrue(out.endswith("\n1 file scanned, 1 flag\n2 files found inside: add --save to keep them\n"))

    def test_with_save_what_it_holds_goes_in_the_same_folder(self):
        inner = make_samples.zip_bytes({"flag.txt": HIDDEN})
        chall = self.put("chall.zip", make_samples.zip_bytes({"hint.txt": HINT, "photo.jpg": PHOTO}))
        out = self.scan(Steghide({PHOTO: ("old pier", "inner.zip", inner)}), chall, "--save")
        folder = self.folder / "chall_extracted"
        self.assertEqual(sorted(path.name for path in folder.iterdir()), ["flag.txt", "hint.txt", "photo.jpg"])
        self.assertFalse((self.folder / "chall_extracted (1)").exists())
        self.assertEqual((self.folder / "photo.steghide.inner.zip").read_bytes(), inner, "the hidden file, beside the zip")
        self.assertIn(f"\nsaved 3 files in {folder}{os.sep}\n", out)

    def test_json_lists_what_opened_what(self):
        hint, photo = self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO)
        report = self.folder / "report.json"
        self.scan(Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)}), hint, photo, "--json", str(report))
        written = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(written["links"], [{"picture": photo, "passphrase": "old pier",
                                             "clue_from": f'{hint}, after "password"',
                                             "hidden_file": "photo.steghide.flag.txt"}])
        self.assertEqual([(Path(entry["name"]).name, entry["in_links"]) for entry in written["files"]],
                         [("hint.txt", False), ("photo.jpg", False), ("photo.jpg", True),
                          ("photo.steghide.flag.txt", True)])
        self.assertEqual(written["files_scanned"], 2)
        self.assertEqual(written["flags"], [{"flag": FLAG, "file": "photo.steghide.flag.txt"}])

    def test_the_brief_scan_has_no_round_unless_steghide_is_named(self):
        files = [self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO)]
        fake = Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)})
        self.assertNotIn("Links:", self.scan(fake, *files, "--brief"))
        self.assertNotIn("Links:", self.scan(fake, *files, "--no-tools"))
        self.assertEqual(flags_in(blocks(self.scan(fake, *files, "--brief", "--steghide"), links=True)
                                  ["photo.steghide.flag.txt"]), [FLAG])

    def test_quiet_keeps_what_came_out(self):
        out = self.scan(Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)}), self.put("hint.txt", HINT),
                        self.put("photo.jpg", PHOTO), "--quiet")
        block = blocks(out, links=True)["photo.jpg"]
        self.assertNotIn(ROUND, block)
        self.assertIn('came out with "old pier", a clue from', block)
        self.assertIn("[~] the hidden file: photo.steghide.flag.txt", block)

    def test_a_try_that_runs_too_long(self):
        fake = Steghide(slow={"old pier"})
        out = self.scan(fake, self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO))
        block = blocks(out, links=True)["photo.jpg"]
        self.assertIn(f"{ROUND}stopped after 120 seconds (see below)", block)
        self.assertIn("[!] steghide was stopped after 120 seconds", block)
        self.assertEqual(fake.tried(PHOTO), ["", "old pier"], "no more tries on it")

    def test_a_zero_byte_in_a_hint_doesnt_end_the_run(self):
        fake = Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)})
        report = self.folder / "report.json"
        out = self.scan(fake, self.put("hint.txt", ZERO_BYTE), self.put("photo.jpg", PHOTO), "--json", str(report))
        self.assertEqual(fake.tried(PHOTO), ["", "old pier"])
        self.assertIn("\n2 files scanned, 1 flag\n", out)
        self.assertEqual(json.loads(report.read_text(encoding="utf-8"))["flags"][0]["flag"], FLAG)

    def test_a_try_that_crashes_doesnt_end_the_run(self):
        files = [self.put("hint.txt", HINT), self.put("word.txt", b"second door\n"), self.put("photo.jpg", PHOTO)]
        whole = "Remember: the password is old pier"
        crashed = '[!] a try crashed, with "old pier": OSError: the disk is full'
        with self.subTest("a later clue opens the picture"):
            fake = Steghide({PHOTO: ("second door", "flag.txt", HIDDEN)}, broken={"old pier"})
            linked = blocks(self.scan(fake, *files), links=True)
            self.assertEqual(fake.tried(PHOTO), ["", "old pier", whole, "second door"])
            self.assertIn(crashed, linked["photo.jpg"])
            self.assertEqual(flags_in(linked["photo.steghide.flag.txt"]), [FLAG])
        with self.subTest("no other clue opens it"):
            block = blocks(self.scan(Steghide(broken={"old pier"}), *files), links=True)["photo.jpg"]
            self.assertIn(f"{ROUND}nothing came out with 2 clues\n", block)
            self.assertIn(crashed, block)
        with self.subTest("every try crashes"):
            block = blocks(self.scan(Steghide(broken={"old pier", whole, "second door"}), *files), links=True)["photo.jpg"]
            self.assertIn(f"{ROUND}crashed (see below)\n", block)
            self.assertIn('[!] 3 tries crashed, the first with "old pier": OSError: the disk is full', block)


class SavingAgain(unittest.TestCase):
    """--save, when the round goes back to a file given: its folder is filled on, not made again. A file
    given twice still gets a folder for each scan, as before."""

    def test_the_round_fills_the_same_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            saver = export.Saver(write=True)
            first, second = os.path.join(folder, "a.zip"), os.path.join(folder, "b.zip")
            for path, name, again in ((first, "one.txt", False), (second, "two.txt", False), (first, "three.txt", True),
                                      (first, "four.txt", False)):
                saver.start(path, again)
                saver.save(Target(name, name.encode(), depth=1))
            self.assertEqual(saver.lines(), [f"saved 2 files in {os.path.join(folder, 'a_extracted')}{os.sep}",
                                             f"saved 1 file in {os.path.join(folder, 'b_extracted')}{os.sep}",
                                             f"saved 1 file in {os.path.join(folder, 'a_extracted (1)')}{os.sep}"])
            self.assertEqual(sorted(os.listdir(os.path.join(folder, "a_extracted"))), ["one.txt", "three.txt"])


@unittest.skipUnless(INSTALLED["steghide"], "steghide isn't installed, here or in WSL")
class RealSteghide(unittest.TestCase):
    """The done-when: the passphrase written in a text file opens the stored "old pier" sample."""

    def test_the_hint_sample_opens_the_picture_in_either_order(self):
        saved = sample("steghide_passphrase.steghide.flag.txt")   # where the round saves what came out
        self.addCleanup(lambda: os.path.exists(saved) and os.remove(saved))
        hint, photo = sample("steghide_hint.txt"), sample("steghide_passphrase.jpg")
        for order in ((hint, photo), (photo, hint)):
            with self.subTest(first=Path(order[0]).name):
                _, out, _ = run(PREFIX, *order)
                linked = blocks(out, links=True)
                self.assertIn(f'a clue from {hint}, after "password"', linked["steghide_passphrase.jpg"])
                self.assertEqual(flags_in(linked["steghide_passphrase.steghide.flag.txt"]), [make_samples.CLUE_FLAG])

    def test_a_zip_holding_both(self):
        with tempfile.TemporaryDirectory() as folder:
            chall = Path(folder) / "chall.zip"
            chall.write_bytes(make_samples.zip_bytes({"hint.txt": HINT,
                                                      "photo.jpg": make_samples.stored("steghide_passphrase.jpg")}))
            _, out, _ = run(PREFIX, str(chall))
            self.assertEqual(flags_in(blocks(out, links=True)["photo.steghide.flag.txt"]), [make_samples.CLUE_FLAG])


if __name__ == "__main__":
    unittest.main()
