"""Tests for Step 26b: the passphrase_clues check.

It lists the short texts the scan has already found in a picture, as passphrases the steghide
check can try. It reads what earlier checks reported (the scan hands it that in context.found)
and never parses the file itself, so these tests feed it findings rather than bytes.
"""
import tempfile
import unittest
from pathlib import Path

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import checks
from toolkit.checks.passphrase_clues import NOTE_PREFIX
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["passphrase_clues"]


def note(message, check="jpeg_segments", where="", how=""):
    return Finding(Kind.NOTE, message, check=check, where=where, how=how)


def run_on(found, limit=None):
    """Run the clue check on one picture, told that every finding in `found` was found on it."""
    target = Target("photo.jpg", make_samples.jpeg_bytes())
    settings = load_config()
    if limit is not None:
        settings = {**settings, "limits": {**settings["limits"], "clues": limit}}
    pairs = tuple((target, finding) for finding in found)
    return CHECK.run(target, Context(PREFIX, settings, (), pairs))


def clues(findings):
    """The clues listed, in order, each with where it came from."""
    return [(f.message[len(NOTE_PREFIX):], f.where) for f in findings
            if f.kind is Kind.NOTE and f.message.startswith(NOTE_PREFIX)]


def values(findings):
    return [clue for clue, _ in clues(findings)]


def the_step(findings):
    return next(f.message for f in findings if f.kind is Kind.STEP)


class Gathering(unittest.TestCase):
    """Every kind of short text the earlier checks report becomes a clue, named by where it is."""

    def test_a_comment(self):
        self.assertEqual(clues(run_on([note("comment: sunset")])), [("sunset", "the comment")])

    def test_an_exif_field(self):
        self.assertEqual(clues(run_on([note("EXIF Artist: moonlight", check="metadata")])),
                         [("moonlight", "EXIF Artist")])

    def test_an_xmp_field(self):
        self.assertEqual(clues(run_on([note("XMP dc:creator: moonlight", check="metadata")])),
                         [("moonlight", "XMP dc:creator")])

    def test_a_string_in_a_binary(self):
        self.assertEqual(clues(run_on([note("string: hunter2", check="strings", where="offset 0x10")])),
                         [("hunter2", "a string in the file")])

    def test_a_decoded_line_names_the_decoding(self):
        self.assertEqual(clues(run_on([note("readable: swordfish", check="decode", how="base64")])),
                         [("swordfish", "decoded text (base64)")])

    def test_text_at_the_start_of_the_pixel_bits(self):
        self.assertEqual(clues(run_on([note("the red bits start with text: butterfly", check="pixel_bits")])),
                         [("butterfly", "the pixel bits")])

    def test_a_field_exiftool_listed(self):
        # Step 27: exiftool's short values count too, named by the field they came from
        self.assertEqual(clues(run_on([note("IPTC Caption-Abstract: old pier", check="exiftool")])),
                         [("old pier", "IPTC Caption-Abstract")])

    def test_exiftool_fields_a_person_writes_come_first(self):
        found = [note("Photoshop IPTCDigest: 6538cc95", check="exiftool"),
                 note("PDF Author: moonlight", check="exiftool")]
        self.assertEqual(values(run_on(found)), ["moonlight", "6538cc95"])


class NotClues(unittest.TestCase):
    """Notes that carry no passphrase text, and texts too long to be one, are left out."""

    def test_a_long_plain_text_is_not_a_clue(self):
        self.assertEqual(clues(run_on([note("comment: " + "x" * 41)])), [])

    def test_the_exif_summary_and_field_counts_are_skipped(self):
        found = [note("EXIF: 5 fields, little-endian; camera Acme", check="metadata"),
                 note("XMP: 3 fields", check="metadata"),
                 note("GPS position: 51.5 N, 0.1 W", check="metadata")]
        self.assertEqual(clues(run_on(found)), [])

    def test_exiftools_warnings_are_not_clues(self):
        found = [note("exiftool's warning: Invalid xref table", check="exiftool"),
                 note("exiftool couldn't read the file: File format error", check="exiftool")]
        self.assertEqual(clues(run_on(found)), [])

    def test_a_field_that_could_not_be_shown_is_skipped(self):
        self.assertEqual(clues(run_on([note("EXIF UserComment: couldn't be shown", check="metadata")])), [])

    def test_a_step_a_warning_and_a_flag_are_ignored(self):
        found = [Finding(Kind.STEP, "Metadata: nothing spotted"),
                 Finding(Kind.WARNING, "comment: this looks wrong"),
                 Finding(Kind.FLAG, "sample{not_a_passphrase}")]
        self.assertEqual(clues(run_on(found)), [])

    def test_nothing_found_says_so(self):
        findings = run_on([])
        self.assertEqual(the_step(findings), "Passphrase clues: none found")
        self.assertEqual(clues(findings), [])


class Labelled(unittest.TestCase):
    """A line like "the passphrase is X" gives up its value, which is tried first."""

    def test_the_value_after_a_label(self):
        self.assertIn(("sunset", 'the comment, after "passphrase"'), clues(run_on([note("comment: the passphrase is sunset")])))

    def test_several_label_words_and_joiners(self):
        for text, value in (("password=hunter2", "hunter2"), ("key: swordfish", "swordfish"),
                            ("the secret is moonlight", "moonlight"), ("pass is zebra", "zebra")):
            with self.subTest(text=text):
                self.assertEqual(values(run_on([note(f"comment: {text}")]))[0], value)

    def test_a_label_that_says_what_it_is_for(self):
        # since Step 51 (Isaac's choice): up to 40 characters that start with for, of or to, or stand in brackets
        for text in ("The password for cat.jpg is milk", "password for cat.jpg: milk", "The password of the photo is milk",
                     "The password to open the zip is milk.", "Password (photo.jpg): milk", "KEY FOR THE SECOND PICTURE = milk",
                     "the passphrase for the zip, by the way, is not here, but the password is milk"):
            with self.subTest(text=text):
                self.assertEqual(values(run_on([note(f"comment: {text}")]))[0], "milk")

    def test_and_it_doesnt_hide_the_plain_label_after_it(self):
        for text in ("Key to the picture: the password is milk", "The secret of the photo: password = milk",
                     "Password for the zip: none. Key: milk", "The key to it all is that the password is milk"):
            with self.subTest(text=text):
                self.assertIn("milk", values(run_on([note(f"comment: {text}")])))
        self.assertEqual(values(run_on([note("comment: Password for cat.jpg: milk; pass: bone; key: fish and chips")])),
                         ["milk", "bone"], "the first plain label ends it, as before")

    def test_other_words_after_a_label_still_give_nothing(self):
        for text in ("password hint: milk and more of it", "the key players are milk, bread and a lot of butter",
                     "pass " + "to the left " * 4 + "is milk", "password for\nis: this one is not a value of anything"):
            with self.subTest(text=text):
                self.assertNotIn("milk", values(run_on([note(f"comment: {text}")])))

    def test_the_label_value_is_tried_before_the_whole_text(self):
        # the labelled value ranks first; the whole line is still offered, after it
        self.assertEqual(values(run_on([note("comment: the key is alpha")])), ["alpha", "the key is alpha"])

    def test_the_value_stops_at_the_sentence_end(self):
        # a passphrase followed by prose: only the passphrase is pulled out (the whole line is 44
        # characters, over the 40-character limit, so it isn't offered whole)
        self.assertEqual(values(run_on([note("comment: The passphrase is swordfish. Keep it secret.")])),
                         ["swordfish"])

    def test_a_joiner_inside_a_word_is_not_a_label(self):
        # "key island is beautiful": the "is" belongs to "island", so no value is pulled out, and only
        # the whole short line is a clue
        self.assertEqual(values(run_on([note("comment: key island is beautiful")])), ["key island is beautiful"])


class Ranking(unittest.TestCase):
    """Labelled values first, then places a person writes, then everywhere else."""

    def test_order_is_labelled_then_human_field_then_the_rest(self):
        found = [note("string: fromstring", check="strings"),         # rank 2
                 note("comment: plaincomment"),                        # rank 1 (a comment)
                 note("comment: the pass is topsecret")]               # rank 0 (labelled) + rank 1 (whole)
        self.assertEqual(values(run_on(found)),
                         ["topsecret", "plaincomment", "the pass is topsecret", "fromstring"])


class Trimming(unittest.TestCase):
    def test_wrapping_quotes_and_a_final_full_stop_go(self):
        for raw, clue in (('"sunset"', "sunset"), ("'sunset'", "sunset"), ("sunset.", "sunset"),
                          ('"sunset".', "sunset"), ('"sunset."', "sunset")):
            with self.subTest(raw=raw):
                self.assertEqual(values(run_on([note(f"comment: {raw}")]))[0], "sunset")


class Dedup(unittest.TestCase):
    def test_the_same_text_from_two_places_is_listed_once(self):
        found = [note("comment: sunset"), note("string: sunset", check="strings")]
        self.assertEqual(clues(run_on(found)), [("sunset", "the comment")], "kept once, from where it was first seen")


class Limit(unittest.TestCase):
    def test_at_most_the_limit_are_listed_and_the_rest_counted(self):
        found = [note(f"string: pass{n:02d}", check="strings") for n in range(25)]
        findings = run_on(found, limit=20)
        self.assertEqual(the_step(findings), "Passphrase clues: 25 found (see below)")
        self.assertEqual(len(clues(findings)), 20)
        extra = [f.message for f in findings if f.kind is Kind.NOTE and not f.message.startswith(NOTE_PREFIX)]
        self.assertEqual(extra, ["5 more short texts found but not tried (the limit is 20, from 'clues' under [limits])"])


class ThisFileOnly(unittest.TestCase):
    def test_only_texts_found_on_this_same_picture(self):
        here = Target("mine.jpg", make_samples.jpeg_bytes())
        other = Target("other.jpg", b"x")
        found = ((other, note("comment: theirs")), (here, note("comment: mine")))
        findings = CHECK.run(here, Context(PREFIX, load_config(), (), found))
        self.assertEqual(values(findings), ["mine"])


class WhereItRuns(unittest.TestCase):
    def test_pictures_steghide_can_open_only(self):
        self.assertEqual(CHECK.types, ("jpg", "bmp", "wav"))

    def test_runs_before_steghide_in_both_profiles(self):
        for profile in ("quick", "full"):
            sequence = load_config()["sequence"]["default"][profile]
            self.assertIn("passphrase_clues", sequence)
            self.assertLess(sequence.index("passphrase_clues"), sequence.index("steghide"))

    def test_listed_as_a_check(self):
        _, out, _ = run("--list")
        self.assertRegex(out, r"passphrase_clues .*jpg, bmp, wav")


class InARealScan(unittest.TestCase):
    """The check runs in the real pipeline (it needs no outside tool, so this works anywhere)."""

    def test_a_comment_is_listed_as_a_possible_passphrase(self):
        _, out, _ = run(PREFIX, sample("jpeg_comment.jpg"))
        self.assertIn(f"{NOTE_PREFIX}made with GIMP", blocks(out)["jpeg_comment.jpg"])


@unittest.skipUnless(INSTALLED["steghide"], "needs steghide installed (here or in WSL)")
class WithSteghide(unittest.TestCase):
    """The whole point: a clue in the file lets steghide open it with nothing typed."""

    def flags_in(self, block):
        return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]

    def test_a_comment_clue_opens_the_file(self):
        _, out, _ = run(PREFIX, sample("steghide_clue_comment.jpg"))
        report = blocks(out)
        self.assertIn('came out with "old pier", a clue from the comment', report["steghide_clue_comment.jpg"])
        self.assertEqual(self.flags_in(report["steghide_clue_comment.steghide.flag.txt"]),
                         ["sample{typed_on_the_command_line}"])

    @unittest.skipUnless(INSTALLED["exiftool"], "needs exiftool installed (here or in WSL)")
    def test_a_clue_only_exiftool_reads_opens_the_file(self):
        # Step 27: the passphrase sits in an IPTC caption, which only exiftool reads
        picture = make_samples.with_segment(make_samples.stored("steghide_passphrase.jpg"),
                                            make_samples.iptc_segment(b"old pier"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "steghide_clue_iptc.jpg"
            path.write_bytes(picture)
            _, out, _ = run(PREFIX, path)
        report = blocks(out)
        self.assertIn('came out with "old pier", a clue from IPTC Caption-Abstract', report["steghide_clue_iptc.jpg"])
        self.assertEqual(self.flags_in(report["steghide_clue_iptc.steghide.flag.txt"]), [make_samples.CLUE_FLAG])

    def test_a_metadata_clue_opens_the_file(self):
        _, out, _ = run(PREFIX, sample("steghide_clue_artist.jpg"))
        report = blocks(out)
        self.assertIn("came out with \"old pier\", a clue from EXIF Artist", report["steghide_clue_artist.jpg"])
        self.assertEqual(self.flags_in(report["steghide_clue_artist.steghide.flag.txt"]),
                         ["sample{typed_on_the_command_line}"])


if __name__ == "__main__":
    unittest.main()
