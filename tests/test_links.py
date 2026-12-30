"""Tests for Step 49: linking files, the clue round; and for the order Step 51 gives it (Nearness below).

Each file given is scanned on its own, so the steghide check tries only the clues found in the
picture itself. The clue round tries the clues found anywhere else in the run (another file given,
another file inside the same one, a file a picture gave up) on each picture steghide read but couldn't
open, in a Links section after the last file. Most tests stand in a fake steghide (Steghide below)
that hides a file in some pictures under passphrases of their own; RealSteghide runs the real program
on the stored "old pier" sample, and is skipped where steghide isn't installed.
"""
import gc
import json
import os
import shutil
import tempfile
import time
import unittest
import weakref
import zipfile
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import export, links, tools
from toolkit.checks import steghide
from toolkit.checks.passphrase_clues import WHOLE_FILE, clues_in, text_clues
from toolkit.config import load_config
from toolkit.footprint import Footprints
from toolkit.model import Context, Finding, Kind, Target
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


def plain(clues):
    """The clues without the lines they stand on."""
    return [clue[:3] for clue in clues]


class TextClues(unittest.TestCase):
    """What a text file's own text offers (Isaac's choice): every labelled value, and the whole text when
    it is 40 characters or fewer."""

    def test_a_labelled_value_anywhere_in_the_text(self):
        text = "Dear diary, " * 20 + "the password is old pier, as always.\n" + "More words. " * 20
        self.assertEqual(plain(text_clues(text)), [("old pier", 'after "password"', 0)])

    def test_every_label_counts(self):
        text = "key: one\npass = two\nthe secret is three, of course\n" + "x" * 90
        self.assertEqual([clue.text for clue in text_clues(text)], ["one", "two", "three"])

    def test_a_label_that_says_what_it_is_for_hides_none(self):
        # since Step 51
        for text, found in (("Key to the picture: the password is milk", ["the password is milk", "milk"]),
                            ("The password for the key is milk", ["milk", "milk"]),
                            ("key: the password is milk", ["the password is milk"])):
            with self.subTest(text=text):
                self.assertEqual([clue.text for clue in text_clues(text + "\n" + "x" * 90)], found)

    def test_one_long_line_of_labels(self):
        # each value stops after 200 characters: read to the end of the line, these would take minutes
        started = time.perf_counter()
        self.assertEqual([clue.text for clue in text_clues("key to a: " * 50_000 + "b")], [
            "key to a: key to a: key to a: b", "key to a: key to a: b", "key to a: b", "b"])
        self.assertLess(time.perf_counter() - started, 20)

    def test_a_short_file_is_a_clue_whole(self):
        self.assertEqual(plain(text_clues("old pier\n")), [("old pier", WHOLE_FILE, 1)])
        self.assertEqual(plain(text_clues(HINT.decode())), [("old pier", 'after "password"', 0),
                                                            ("Remember: the password is old pier", WHOLE_FILE, 1)])

    def test_forty_characters_or_fewer(self):
        self.assertEqual(plain(text_clues("a" * 40 + "\n")), [("a" * 40, WHOLE_FILE, 1)])
        self.assertEqual(text_clues("a" * 41), [])

    def test_a_long_texts_ordinary_lines_are_not_clues(self):
        self.assertEqual(text_clues("old pier\n" + "and a lot more besides that " * 10), [])

    def test_each_brings_its_line(self):
        # since Step 51: the names on a clue's line say which picture it is for
        text = "The passwords:\ncat.jpg password: milk, for now\ndog.jpg password: bone\n" + "and so on " * 9
        self.assertEqual([(clue.text, clue.line) for clue in text_clues(text)],
                         [("milk", "cat.jpg password: milk, for now"), ("bone", "dog.jpg password: bone")])
        self.assertEqual([clue.line for clue in text_clues("key: milk\r\n")], ["key: milk\r", "key: milk"])

    def test_a_very_long_line_is_kept_near_the_clue(self):
        text = "word " * 1000 + "12.jpg" + " " * 195 + "key: milk! " + "word " * 1000
        line = text_clues(text)[0].line
        self.assertEqual(len(line), 1 + 200 + len("key: milk") + 200 + 1)
        self.assertEqual(line[:6], "_2.jpg", "cut inside a name, which gets a _ there, so 2.jpg isn't named")
        self.assertEqual(line[-1], "_")


class CluesIn(unittest.TestCase):
    """Every clue one target of the run offers: its notes, read as on a picture, and a text file's text."""

    def test_a_png_text_chunk_and_a_zip_comment(self):
        found = clues_in(Target("a.png", make_samples.png_bytes()),
                         [note("text chunk Comment: old pier"), note("text chunk Software: paint 2.0")])
        self.assertEqual(plain(found), [("old pier", "the text chunk Comment", 1), ("paint 2.0", "the text chunk Software", 2)])
        self.assertEqual(plain(clues_in(Target("a.zip", b"PK\x05\x06" + bytes(18)), [note("zip comment: old pier")])),
                         [("old pier", "the zip comment", 1)])

    def test_a_text_file_in_utf16_or_with_a_byte_order_mark(self):
        for data in ("old pier".encode("utf-16"), b"\xef\xbb\xbfold pier\n"):
            with self.subTest(data=data):
                self.assertEqual(plain(clues_in(Target("hint.txt", data), [])), [("old pier", WHOLE_FILE, 1)])

    def test_a_value_with_a_zero_byte_in_it_is_left_out(self):
        self.assertEqual(plain(clues_in(Target("hint.txt", ZERO_BYTE), [])), [("old pier", 'after "key"', 0)])

    def test_a_file_that_isnt_text_offers_only_its_notes(self):
        self.assertEqual(clues_in(Target("a.bin", make_samples.noise(300)), []), [])


class Folder(unittest.TestCase):
    """For runs through the command line, with the fake steghide, in a folder of their own."""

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


class InARun(Folder):
    """The round itself."""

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
                              f'a clue from {hint}, after "password" (same folder)', linked["photo.jpg"])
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

    def test_equal_points_go_by_the_clue_and_then_the_picture(self):
        files = [self.put("hint.txt", b"the password is alpha\n"), self.put("word.txt", b"beta\n"),
                 self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND)]
        fake = Steghide()
        out = self.scan(fake, *files)
        named = {PHOTO: "photo", SECOND: "second"}
        self.assertEqual([(named[data], passphrase) for data, passphrase in fake.tries[2:]],
                         [("photo", "alpha"), ("second", "alpha"),
                          ("photo", "the password is alpha"), ("second", "the password is alpha"),
                          ("photo", "beta"), ("second", "beta")],
                         "a labelled value, then the short files in the order found, each on the first picture first")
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
        self.assertNotIn("more clue", block, "no limit was reached")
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

    def commented(self, count):
        """The photo with `count` comments, clues its scan reads in this order: own word 01, own word 02..."""
        photo = PHOTO
        for number in range(count, 0, -1):
            photo = make_samples.with_segment(photo, make_samples.jpeg_segment(0xFE, f"own word {number:02}".encode()))
        return photo

    def test_the_clues_left_over_are_those_of_the_other_files(self):
        # the photo's scan had no tries left for two of its comments, and keys.txt offers one of them too
        files = [self.put("keys.txt", self.keys(25) + b"key: own word 22\n"), self.put("photo.jpg", self.commented(22))]
        block = blocks(self.scan(Steghide(), *files), links=True)["photo.jpg"]
        self.assertIn("[*] 6 more clues not tried on it (the limit is 20 a picture, from 'clues' under [limits])", block)

    def test_a_pictures_own_clues_arent_offered_to_it_again(self):
        # its scan tried the first 20 of its 22 comments, and the round leaves the other two alone
        photo = self.commented(22)
        fake = Steghide()
        self.scan(fake, self.put("word.txt", b"old pier\n"), self.put("photo.jpg", photo))
        self.assertEqual(fake.tried(photo), ["", *(f"own word {number:02}" for number in range(1, 21)), "old pier"])

    def test_what_lies_deeper_than_the_limit_isnt_scanned(self):
        limits = load_config()["limits"]
        fake = Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)})
        with mock.patch("toolkit.cli.load_config", lambda: {**load_config(), "limits": {**limits, "depth": 0}}):
            linked = blocks(self.scan(fake, self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO)), links=True)
        self.assertEqual(list(linked), ["photo.jpg"])
        self.assertIn("[!] not followed: photo.steghide.flag.txt is nested deeper than the limit of 0", linked["photo.jpg"])
        self.assertEqual((self.folder / "photo.steghide.flag.txt").read_bytes(), HIDDEN, "but it is saved")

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
                         "the points are equal, so each clue goes to every picture before the next")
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

    def test_what_came_out_goes_first(self):
        # coming out of a picture is worth 5 points: when photo.jpg opens, the clues in what came out of it are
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
        # comes out of it. third.jpg gets the best clue of the run first: gamma, which was tried before it was there
        third = make_samples.jpeg_parts(width=300, height=100)
        fake = Steghide({PHOTO: ("alpha", "note.txt", b"the key is gamma\n"), SECOND: ("beta", "third.jpg", third),
                         third: ("gamma", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", b"key: alpha\nkey: beta\n" + b"and nothing else worth reading\n" * 2),
                        self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND))
        self.assertEqual(fake.tried(SECOND), ["", "gamma", "the key is gamma", "alpha", "beta"])
        self.assertEqual(fake.tried(third), ["", "gamma"])
        self.assertTrue(out.endswith("\n3 files scanned, 1 flag\n"))

    def test_and_so_does_what_comes_out_of_that_picture(self):
        # the same, one step on: fourth.jpg needs a clue from the hint, all tried before it came out; fifth.jpg needs
        # the comment in fourth.jpg, the picture it was hidden in
        third, fourth, fifth = (make_samples.jpeg_parts(width=width, height=100) for width in (300, 400, 500))
        fourth = make_samples.with_segment(fourth, make_samples.jpeg_segment(0xFE, b"key: epsilon"))
        fake = Steghide({PHOTO: ("alpha", "note.txt", b"the key is gamma\n"), SECOND: ("beta", "third.jpg", third),
                         third: ("gamma", "fourth.jpg", fourth), fourth: ("delta", "fifth.jpg", fifth),
                         fifth: ("epsilon", "flag.txt", HIDDEN)})
        out = self.scan(fake, self.put("hint.txt", b"key: alpha\nkey: beta\nkey: delta\n" + b"and nothing else here\n" * 3),
                        self.put("photo.jpg", PHOTO), self.put("second.jpg", SECOND))
        self.assertEqual(fake.tried(fourth), ["", "epsilon", "key: epsilon", "gamma", "the key is gamma", "alpha", "beta", "delta"])
        self.assertEqual(fake.tried(fifth), ["", "epsilon"])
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
        self.assertEqual(written["links"], [{"picture": photo, "picture_number": 2, "passphrase": "old pier",
                                             "clue_from": f'{hint}, after "password"', "clue_file_number": 1,
                                             "hidden_file": "photo.steghide.flag.txt", "points": 7,
                                             "signs": {"after_a_label": 4, "same_folder": 3}}])
        self.assertEqual([footprint["name"] for footprint in written["footprints"]][:2], [hint, photo])
        self.assertEqual(written["closed"], [])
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


class Nearness(Folder):
    """Step 51 (Isaac's choices): the pair with the most points goes next, the report says what spoke for a clue that
    opened a picture, and what stays closed gets a line with its nearest files. The signs are in test_nearness.py."""

    def pack(self, name, files, compression=zipfile.ZIP_DEFLATED):
        return self.put(name, make_samples.zip_bytes(files, compression))

    def names(self, fake, pictures):
        """The tries after the scan's own, as (the picture's name, the passphrase)."""
        return [(pictures[data], passphrase) for data, passphrase in fake.tries if passphrase]

    def test_the_best_pair_goes_first_whichever_picture_it_is_for(self):
        # the example of the step's brief: 30 junk values read first, and a note for each picture
        junk = "".join(f"key = junk{number}\n" for number in range(30)).encode()
        chall = self.pack("chall.zip", {"app.conf": junk, "cat.jpg": PHOTO, "notes/readme.txt": b"cat.jpg, password: milk\n",
                                        "photo.jpg": SECOND, "photo_hint.txt": HINT})
        fake = Steghide({PHOTO: ("milk", "cat.txt", HIDDEN), SECOND: ("old pier", "flag.txt", HIDDEN)})
        linked = blocks(self.scan(fake, chall), links=True)
        self.assertEqual(self.names(fake, {PHOTO: "cat", SECOND: "photo"}), [("cat", "milk"), ("photo", "old pier")])
        self.assertIn('came out with "milk", a clue from notes/readme.txt, after "password" (names it, one folder further)',
                      linked["cat.jpg"])
        self.assertIn('came out with "old pier", a clue from photo_hint.txt, after "password" (names match, same folder)',
                      linked["photo.jpg"])

    def test_one_text_with_every_password(self):
        pictures = [make_samples.jpeg_parts(width=300 + number, height=100) for number in range(6)]
        lines = "".join(f"the password for pic{number}.jpg is word{number}\n" for number in range(6)).encode()
        files = {f"pic{number}.jpg": picture for number, picture in enumerate(pictures)}
        fake = Steghide({picture: (f"word{number}", "flag.txt", HIDDEN) for number, picture in enumerate(pictures)})
        self.scan(fake, self.pack("chall.zip", {**files, "all.txt": lines}))
        for number, picture in enumerate(pictures):
            self.assertEqual(fake.tried(picture), ["", f"word{number}"], "its own line's password, and no other")

    def test_the_clue_is_said_to_come_from_the_file_itself(self):
        # in a zip that isn't compressed, the hint is a string of the zip as well, found first
        chall = self.pack("chall.zip", {"photo.jpg": PHOTO, "hint.txt": HINT}, zipfile.ZIP_STORED)
        linked = blocks(self.scan(Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)}), chall), links=True)
        self.assertIn('a clue from hint.txt, after "password" (same folder)', linked["photo.jpg"])

    def test_an_old_clue_that_names_a_picture_found_late(self):
        # inner.jpg comes out of photo.jpg, and a hint read long before that names it
        other = b"The password for inner.jpg is milk.\n" + b"And a few lines of nothing to read.\n" * 3
        fake = Steghide({PHOTO: ("old pier", "inner.jpg", SECOND), SECOND: ("milk", "flag.txt", HIDDEN)})
        linked = blocks(self.scan(fake, self.put("a.txt", b"key: other\n"), self.put("b.txt", other), self.put("hint.txt", HINT),
                                  self.put("photo.jpg", PHOTO)), links=True)
        self.assertEqual(fake.tried(SECOND), ["", "milk"])
        self.assertIn("(names it, one folder further)", linked["photo.steghide.inner.jpg"])

    def test_a_name_inside_a_longer_one_isnt_the_pictures(self):
        hint = self.put("hint.txt", b"The password for my.photo.jpg is milk.\n")
        out = self.scan(Steghide({PHOTO: ("milk", "flag.txt", HIDDEN)}), hint, self.put("photo.jpg", PHOTO))
        self.assertIn(f'a clue from {hint}, after "password" (same folder)', blocks(out, links=True)["photo.jpg"])

    def test_two_lines_of_a_comment(self):
        # the report shows a line break in a comment as a dot, and the name before it still counts; the lines are strings
        # of the file as well, "password: milk" with no name on it, which doesn't make milk a clue for both pictures
        cover = make_samples.png_bytes(extra=make_samples.text_chunk(b"Comment", b"photo.jpg\npassword: milk")
                                       + make_samples.text_chunk(b"Description", b"second.jpg\npassword: bone"))
        fake = Steghide({PHOTO: ("milk", "flag.txt", HIDDEN), SECOND: ("bone", "cat.txt", HIDDEN + b"again")})
        out = self.scan(fake, self.pack("chall.zip", {"cover.png": cover, "photo.jpg": PHOTO, "second.jpg": SECOND}))
        self.assertEqual((fake.tried(PHOTO), fake.tried(SECOND)), (["", "milk"], ["", "bone"]))
        self.assertIn('a clue from cover.png, the text chunk Comment, after "password" (names it, same folder)', out)

    def test_the_points_come_from_the_config(self):
        files = [self.put("cat_note.txt", b"key: milk\n"), self.put("word.txt", b"key: bone\n"), self.put("cat.jpg", PHOTO)]
        first = {}
        for points in (3, -3):
            fake = Steghide()
            config = {**load_config(), "nearness": {"names_match": points}}
            with mock.patch("toolkit.cli.load_config", lambda config=config: config):
                self.scan(fake, *files)
            first[points] = fake.tried(PHOTO)[1]
        self.assertEqual(first, {3: "milk", -3: "bone"})

    def test_a_locked_zip_points_to_the_hint_that_names_it(self):
        letter = b"Dear all, the word that opens vault.zip is the name of the boat we had when we were small.\n" * 2
        for locked in ({"flag.txt": HIDDEN}, {"boat.txt": HIDDEN}):
            zipped = self.put("vault.zip", make_samples.lock_zip(make_samples.zip_bytes(locked)))
            hint, other = self.put("letter.txt", letter), self.put("other.txt", b"Nothing to see here, move along.\n" * 3)
            for options in ([], ["--brief"], ["--no-tools"]):
                with self.subTest(locked=list(locked), options=options):
                    out = self.scan(Steghide(), other, zipped, hint, *options)
                    self.assertIn("\nLinks: the files nearest to 1 locked zip\n", out)
                    self.assertEqual(blocks(out, links=True)["vault.zip"].splitlines()[1:],
                                     [f"  [*] Nearest files: {hint} (names it, same folder)"])

    def test_a_chain_that_ends_at_a_locked_zip(self):
        vault = make_samples.lock_zip(make_samples.zip_bytes({"flag.txt": HIDDEN}))
        chall = self.pack("chall.zip", {"photo.jpg": PHOTO, "hint.txt": HINT, "vault.zip": vault})
        out = self.scan(Steghide({PHOTO: ("old pier", "next.txt", b"for the zip, think of a big fish with a long nose\n")}), chall)
        self.assertIn("[*] Nearest files: photo.steghide.next.txt (came out of a picture, one folder further)",
                      blocks(out, links=True)["vault.zip"])

    def test_a_picture_that_stays_closed_gets_the_line_too(self):
        long = b"The one with the boat: you will know the word when you see the harbour in photo.jpg again.\n"
        cases = {"after its tries": {"photo.jpg": PHOTO, "a.txt": long, "b.txt": HINT},
                 "with nothing to try on it": {"photo.jpg": PHOTO, "a.txt": long, "c.txt": long.replace(b"photo.jpg", b"it")}}
        for case, files in cases.items():
            with self.subTest(case=case):
                out = self.scan(Steghide(), self.pack("chall.zip", files))
                self.assertIn("  [*] Nearest files: a.txt (names it, same folder)", blocks(out, links=True)["photo.jpg"])
                self.assertEqual(out.count("Links:"), 1)
        self.assertIn("\nLinks: the files nearest to 1 picture\n", out)

    def test_no_line_when_none_stands_out(self):
        texts = {f"{name}.txt": b"Only words, and more of them than anyone would want.\n" + bytes(name, "ascii") for name in "abcd"}
        for count, line in ((3, "[*] Nearest files: a.txt (same folder), b.txt (same folder), c.txt (same folder)"), (4, None)):
            with self.subTest(texts=count):
                out = self.scan(Steghide(), self.pack("chall.zip", {"photo.jpg": PHOTO, **dict(list(texts.items())[:count])}))
                self.assertEqual("Links:" in out, line is not None)
                self.assertIn(line or "", out)

    def test_a_settings_file_goes_behind_a_letter(self):
        # also when no picture waits for its many clues; a scan that never runs steghide looks for no clues, so there
        # the two are equally near
        vault = self.put("vault.zip", make_samples.lock_zip(make_samples.zip_bytes({"flag.txt": HIDDEN})))
        settings, photo = self.put("app.conf", make_samples.settings_file(30)), self.put("photo.jpg", PHOTO)
        letter = self.put("letter.txt", b"Only words, and more of them than anyone would want to read here.\n")
        both = f"{settings} (same folder), {letter} (same folder)"
        for files, nearest in (([settings, letter], f"{letter} (same folder)"), ([settings], f"{settings} (same folder)"),
                               ([settings, letter, photo], f"{letter} (same folder)"), ([settings, letter, "--brief"], both),
                               ([settings, letter, photo, "--no-tools"], both)):
            with self.subTest(files=[Path(name).name for name in files]):
                self.assertIn(f"  [*] Nearest files: {nearest}",
                              blocks(self.scan(Steghide(), vault, *files), links=True)["vault.zip"].splitlines())

    def test_the_files_themselves_arent_kept(self):
        # only their clues: else a run over many big files would fill the memory
        board = links.Board(Context(prefix=PREFIX, config=load_config()))
        for name in ("hint.txt", "word.bin"):
            target = Target(name, HINT, own_name=name)
            Footprints().given(target)
            board.add(target, [note("string: old pier")], "", name)
            kept = weakref.ref(target)
            del target
            gc.collect()
            self.assertIsNone(kept(), name)
        self.assertEqual([source.name for source in board.sources], ["hint.txt", "word.bin"])

    def test_a_text_whose_flag_was_found_isnt_offered(self):
        found = self.put("found.txt", HIDDEN)
        self.assertNotIn("Links: ", self.scan(Steghide(), found, self.put(
            "vault.zip", make_samples.lock_zip(make_samples.zip_bytes({"flag.txt": HIDDEN})))))

    def test_json_has_the_nearest_files_with_their_points(self):
        vault = self.put("vault.zip", make_samples.lock_zip(make_samples.zip_bytes({"flag.txt": HIDDEN})))
        hint, report = self.put("letter.txt", b"What opens vault.zip is the name of the boat we had.\n"), self.folder / "report.json"
        self.scan(Steghide(), vault, hint, "--json", str(report))
        written = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(written["closed"], [{"file": vault, "number": 1, "nearest": [
            {"file": hint, "number": 2, "points": 9, "signs": {"names_it": 6, "same_folder": 3}}]}])
        self.assertEqual([(entry["name"], entry["in_links"]) for entry in written["files"]],
                         [(vault, False), (hint, False), (vault, True)])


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
    """The done-whens: the passphrase written in a text file opens the stored "old pier" sample (Step 49), and each
    picture of the nearness sample opens with the first clue tried on it (Step 51)."""

    def test_the_nearness_sample_opens_both_pictures_on_their_first_clue(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(steghide, "attempt", wraps=steghide.attempt) as tries:
            _, out, _ = run(PREFIX, shutil.copy(sample("nearness.zip"), folder), "--steghide")
        self.assertEqual([call.args[1] for call in tries.call_args_list if call.args[1]], ["milk", "old pier"])
        linked = blocks(out, links=True)
        for picture, clue, hidden, flag in (
                ("cat.jpg", '"milk", a clue from notes/readme.txt, after "password" (names it, one folder further)',
                 "cat.steghide.flag.txt", "sample{the_cat_drank_it}"),
                ("photo.jpg", '"old pier", a clue from photo_hint.txt, after "password" (names match, same folder)',
                 "photo.steghide.flag.txt", "sample{under_the_old_pier}")):
            with self.subTest(picture=picture):
                self.assertIn(clue, linked[picture])
                self.assertEqual(flags_in(linked[hidden]), [flag])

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
