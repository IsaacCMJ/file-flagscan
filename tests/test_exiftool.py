"""Tests for Step 27: the exiftool check, which lists the metadata the other checks don't read.

Most tests stand in a fake exiftool that prints canned JSON, the way the real one does, so they
give the same answer on any machine. RealExiftool runs the real program and is skipped where it
isn't installed.
"""
import gzip
import json
import unittest
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from tests.test_tools import fake_tools
from toolkit import checks, tools
from toolkit.checks.exiftool import ARGUMENTS, COPY, WARNING_PREFIX, field_from_note
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["exiftool"]
# What exiftool always says about the copy it was handed: never to be shown
ABOUT_THE_COPY = {"SourceFile": "in.bin", "ExifTool:ExifToolVersion": 13.5, "System:FileName": "in.bin",
                  "System:FileModifyDate": "2026:12:06 03:41:55-05:00", "System:FilePermissions": 100777,
                  "File:FileType": "JPEG", "File:MIMEType": "image/jpeg", "Composite:ImageSize": "16 16"}


def answer(fields, after=""):
    """What exiftool prints for one file with these fields: a JSON list holding one object."""
    return Result("exiftool", ran=True, code=0, output=json.dumps([{**ABOUT_THE_COPY, **fields}], indent=2) + after)


class Fake:
    """Stands in for tools.run: gives `result` and remembers what it was asked."""

    def __init__(self, result):
        self.result, self.calls = result, []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        self.calls.append((name, args, files))
        return self.result


def check_with(result, data=None, name="photo.jpg"):
    """Run the exiftool check alone on one target, with a fake exiftool giving `result`."""
    target = Target(name, data if data is not None else make_samples.jpeg_bytes())
    with mock.patch.object(tools, "run", Fake(result)):
        return CHECK.run(target, Context(PREFIX, load_config()))


def notes(findings):
    return [finding.message for finding in findings if finding.kind is Kind.NOTE]


def flags(findings):
    return [(finding.message, finding.where, finding.how) for finding in findings if finding.kind is Kind.FLAG]


def the_step(findings):
    return next(finding.message for finding in findings if finding.kind is Kind.STEP)


PDF = make_samples.pdf_bytes()
PNG = make_samples.png_bytes()


class LeftOut(unittest.TestCase):
    """What describes the temporary copy, or only repeats other fields, is never shown."""

    def test_the_copy_and_the_worked_out_fields_are_never_shown(self):
        findings = check_with(answer({"PDF:Author": "Kt5"}), PDF, "paper.pdf")
        self.assertEqual(notes(findings), ["PDF Author: Kt5"])
        self.assertNotIn("in.bin", " ".join(finding.message for finding in findings))

    def test_what_another_check_shows_for_a_jpeg_is_left_to_it(self):
        fields = {"IFD0:Artist": "Kt5", "ExifIFD:UserComment": "hello", "GPS:GPSLatitudeRef": "N",
                  "XMP-dc:Creator": "Kt5", "JFIF:JFIFVersion": "1 1", "MPF0:MPFVersion": "0100",
                  "MPImage2:MPImageType": "Large Thumbnail", "File:Comment": "a JPEG comment",
                  "IPTC:Caption-Abstract": "look closer"}
        findings = check_with(answer(fields))
        self.assertEqual(notes(findings), ["IPTC Caption-Abstract: look closer"])
        self.assertEqual(the_step(findings), "ExifTool: 1 field the other checks don't read (see below)")

    def test_what_another_check_shows_for_a_png_is_left_to_it(self):
        fields = {"PNG:Comment": "a text chunk", "PNG-pHYs:PixelsPerUnitX": 2835, "IFD0:Copyright": "me",
                  "XMP-xmp:CreatorTool": "GIMP", "Photoshop:IPTCDigest": "6538cc95"}
        self.assertEqual(notes(check_with(answer(fields), PNG, "picture.png")), ["Photoshop IPTCDigest: 6538cc95"])

    def test_a_zip_members_headers_and_comment_are_left_to_the_archives_check(self):
        fields = {"ZIP:ZipFileName": "flag.txt", "File:Comment": "the zip comment"}
        findings = check_with(answer(fields), make_samples.zip_bytes({"flag.txt": b"x"}), "bundle.zip")
        self.assertEqual(notes(findings), [])
        self.assertEqual(the_step(findings), "ExifTool: nothing the other checks don't show")

    def test_a_gif_comment_is_shown_though_exiftool_keeps_it_with_the_file_type(self):
        fields = {"File:FileType": "GIF", "File:Comment": "hidden note in a GIF", "GIF:GIFVersion": "89a"}
        gif = b"GIF89a" + bytes(20)
        self.assertEqual(notes(check_with(answer(fields), gif, "anim.gif")), ["File Comment: hidden note in a GIF"])

    def test_no_text_no_line(self):
        fields = {"PDF:PageCount": 3, "PDF:Linearized": False, "PDF:PDFVersion": 1.4,
                  "PDF:Thumbnail": "(Binary data 2060 bytes, use -b option to extract)", "PDF:Keywords": ["", " "]}
        findings = check_with(answer(fields), PDF, "paper.pdf")
        self.assertEqual(notes(findings), [])
        self.assertEqual(the_step(findings), "ExifTool: no metadata")

    def test_a_date_of_all_zeros_is_no_date(self):
        fields = {"ZIP:ModifyDate": "0000:00:00 00:00:00"}   # a gzip that never had a date set
        self.assertEqual(notes(check_with(answer(fields), gzip.compress(b"x"), "notes.gz")), [])


class SearchedNotListed(unittest.TestCase):
    """The colour profile and version fields are searched for flags, but not listed."""

    def test_the_colour_profile_is_not_listed(self):
        fields = {"ICC_Profile:ProfileDescription": "sRGB IEC61966-2.1", "ICC-header:ProfileCMMType": "Lino",
                  "GIF:GIFVersion": "89a"}
        findings = check_with(answer(fields), PDF, "paper.pdf")
        self.assertEqual(notes(findings), [])
        self.assertEqual(the_step(findings),
                         "ExifTool: nothing to list (only colour-profile and version fields, searched for flags)")

    def test_a_flag_in_the_colour_profile_is_still_found(self):
        fields = {"ICC_Profile:ProfileDescription": "sample{in_the_colour_profile}"}
        findings = check_with(answer(fields), PDF, "paper.pdf")
        self.assertEqual(flags(findings), [("sample{in_the_colour_profile}", "ICC_Profile ProfileDescription", "exiftool")])
        self.assertEqual(the_step(findings), "ExifTool: flag found (see below)")


class Listed(unittest.TestCase):
    def test_each_field_by_group_and_name(self):
        fields = {"PDF:Title": "Meeting notes", "PDF:Author": "Kt5", "XMP-dc:Creator": "Kt5"}
        self.assertEqual(notes(check_with(answer(fields), PDF, "paper.pdf")),
                         ["PDF Title: Meeting notes", "PDF Author: Kt5", "XMP-dc Creator: Kt5"],
                         "XMP is the metadata check's only in JPEG and PNG: in a PDF it is shown here")

    def test_a_list_is_joined_and_a_long_value_cut_short(self):
        fields = {"IPTC:Keywords": ["harbour", "night"], "PDF:Subject": "x" * 150}
        self.assertEqual(notes(check_with(answer(fields), PDF, "paper.pdf")),
                         ["IPTC Keywords: harbour, night", "PDF Subject: " + "x" * 100 + "..."])

    def test_a_plain_flag_exiftool_reads_is_found_where_it_is(self):
        findings = check_with(answer({"PDF:Author": "sample{in_the_author}"}), PDF, "paper.pdf")
        self.assertEqual(flags(findings), [("sample{in_the_author}", "PDF Author", "exiftool")])

    def test_an_encoded_value_goes_through_the_decoders(self):
        encoded = make_samples.b64(b"sample{base64_in_the_title}")
        findings = check_with(answer({"PDF:Title": encoded}), PDF, "paper.pdf")
        self.assertIn(("sample{base64_in_the_title}", "PDF Title", "base64"), flags(findings))

    def test_a_date_is_listed_but_not_decoded(self):
        findings = check_with(answer({"PDF:CreateDate": "2004:08:24 12:24:31-07:00"}), PDF, "paper.pdf")
        self.assertEqual(notes(findings), ["PDF CreateDate: 2004:08:24 12:24:31-07:00"])


class Problems(unittest.TestCase):
    def test_a_warning_is_a_note(self):
        findings = check_with(answer({"ExifTool:Warning": "Invalid xref table"}), PDF, "paper.pdf")
        self.assertEqual(notes(findings), [WARNING_PREFIX + "Invalid xref table"])
        self.assertEqual(the_step(findings), "ExifTool: no metadata (see below)")

    def test_an_error_is_a_note(self):
        findings = check_with(answer({"ExifTool:Error": "File format error"}), b"BM" + bytes(40), "bitmap.bmp")
        self.assertEqual(notes(findings), ["exiftool couldn't read the file: File format error"])

    def test_in_files_flagscan_walks_itself_the_warnings_are_left_to_its_checks(self):
        # "Trailer data after PNG IEND chunk" is the hidden-files check's "extra data after the end"
        findings = check_with(answer({"ExifTool:Warning": "[minor] Trailer data after PNG IEND chunk"}), PNG, "x.png")
        self.assertEqual(notes(findings), [])

    def test_a_kind_of_file_exiftool_doesnt_read(self):
        for said in ({"ExifTool:Error": "Unknown file type"}, {"ExifTool:Warning": "Unsupported file type"}):
            with self.subTest(said=said):
                findings = check_with(answer(said), make_samples.noise(64), "blob.dat")
                self.assertEqual(notes(findings), [])
                self.assertEqual(the_step(findings), "ExifTool: nothing: exiftool doesn't read this kind of file")

    def test_text_printed_after_the_json_is_ignored(self):
        findings = check_with(answer({"PDF:Author": "Kt5"}, after="\nError: something - in.bin\n"), PDF, "paper.pdf")
        self.assertEqual(notes(findings), ["PDF Author: Kt5"])

    def test_an_answer_that_isnt_json(self):
        findings = check_with(Result("exiftool", ran=True, code=2, output="Can't locate Image/ExifTool.pm\n"))
        self.assertEqual(the_step(findings), "ExifTool: couldn't read its answer (see below)")
        self.assertEqual([f.message for f in findings if f.kind is Kind.WARNING],
                         ["exiftool gave no answer flagscan can read: Can't locate Image/ExifTool.pm"])


class HowItRuns(unittest.TestCase):
    def test_the_copy_is_always_called_in_bin(self):
        fake = Fake(answer({}))
        with mock.patch.object(tools, "run", fake):
            CHECK.run(Target("capture.pcap", b"\xd4\xc3\xb2\xa1" + bytes(20)), Context(PREFIX, load_config()))
        name, args, files = fake.calls[0]
        self.assertEqual((name, args[-1], list(files)), ("exiftool", COPY, [COPY]))
        self.assertEqual(args, ARGUMENTS)

    def test_missing_says_skipped_and_keeps_the_advice_to_run_it_by_hand(self):
        findings = check_with(Result("exiftool"))
        self.assertEqual(the_step(findings), "ExifTool: skipped: exiftool isn't installed")
        self.assertIn("sudo apt install libimage-exiftool-perl", notes(findings)[0])
        self.assertEqual([f.message for f in findings if f.kind is Kind.NEXT], ["Read the metadata: exiftool photo.jpg"])

    def test_stopped_at_the_time_limit(self):
        findings = check_with(Result("exiftool", ran=True, timed_out=True))
        self.assertEqual(the_step(findings), "ExifTool: stopped after 120 seconds (see below)")


class FieldFromNote(unittest.TestCase):
    """How the passphrase_clues check tells exiftool's fields from its other notes."""

    def test_a_field(self):
        note = Finding(Kind.NOTE, "IPTC Caption-Abstract: old pier", check="exiftool")
        self.assertEqual(field_from_note(note), ("IPTC Caption-Abstract", "old pier"))

    def test_not_a_field(self):
        for note in (Finding(Kind.NOTE, WARNING_PREFIX + "Invalid xref table", check="exiftool"),
                     Finding(Kind.NOTE, "exiftool couldn't read the file: File format error", check="exiftool"),
                     Finding(Kind.NOTE, "readable: hello there", check="exiftool"),
                     Finding(Kind.NOTE, "IPTC Caption-Abstract: old pier", check="metadata"),
                     Finding(Kind.FLAG, "IPTC Caption-Abstract: x", check="exiftool")):
            with self.subTest(note=note.message):
                self.assertIsNone(field_from_note(note))


class WhereItRuns(unittest.TestCase):
    def test_every_file_type(self):
        self.assertEqual(CHECK.types, ())

    def test_after_the_checks_it_fills_in_for_and_before_the_clues_in_both_profiles(self):
        for profile in ("quick", "full"):
            sequence = load_config()["sequence"]["default"][profile]
            for earlier in ("metadata", "png_chunks", "jpeg_segments", "archives", "flag_search"):
                self.assertLess(sequence.index(earlier), sequence.index("exiftool"), (profile, earlier))
            self.assertLess(sequence.index("exiftool"), sequence.index("passphrase_clues"), profile)

    def test_listed_as_a_check(self):
        _, out, _ = run("--list")
        self.assertIn("exiftool", out)

    def test_without_exiftool_a_scan_says_skipped_and_keeps_the_advice(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            _, out, _ = run(PREFIX, sample("whole.jpg"))
        block = blocks(out)["whole.jpg"]
        self.assertIn("ExifTool: skipped: exiftool isn't installed", block)
        self.assertIn("Read the metadata: exiftool", block)


@unittest.skipUnless(INSTALLED["exiftool"], "needs exiftool installed (here or in WSL)")
class RealExiftool(unittest.TestCase):
    """The real program, here or inside WSL."""

    def test_an_iptc_caption_is_listed(self):
        _, out, _ = run(PREFIX, sample("iptc_caption.jpg"))
        block = blocks(out)["iptc_caption.jpg"]
        self.assertIn("IPTC Caption-Abstract: sample{in_the_iptc_caption}", block)
        self.assertIn("ExifTool: flag found (see below)", block)

    def test_a_pdf_author_stored_as_utf16_hex_gives_its_flag(self):
        _, out, _ = run(PREFIX, sample("pdf_author.pdf"))
        block = blocks(out)["pdf_author.pdf"]
        self.assertIn("[+] sample{pdf_author_field}", block)
        self.assertIn("found in: PDF Author, via exiftool", block)
        self.assertIn("PDF Title: Meeting notes", block)

    def test_text_has_no_metadata(self):
        _, out, _ = run(PREFIX, sample("plain_flag.txt"))
        self.assertIn("ExifTool: no metadata", blocks(out)["plain_flag.txt"])

    def test_the_advice_to_run_it_by_hand_is_dropped_once_it_ran(self):
        _, out, _ = run(PREFIX, sample("whole.jpg"))
        self.assertNotIn("exiftool whole.jpg", out.replace(sample("whole.jpg"), "whole.jpg"))


if __name__ == "__main__":
    unittest.main()
