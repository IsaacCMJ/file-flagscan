"""Tests for Step 23: JPEG structure (the jpeg_segments check, and MPF pictures in hidden_files).

The samples' flags and types are checked with every other sample in test_flagscan; these check
the details: the segment walk, the summary line, comments, unknown APP segments, damage, and the
extra pictures a phone's MPF index lists after the end marker.
"""
import base64
import unittest

import make_samples
from make_samples import jpeg_parts, jpeg_segment, jpeg_with_mpf
from tests.helpers import blocks, run, sample
from toolkit.checks import load_checks
from toolkit.checks.hidden_files import mpf_pictures
from toolkit.checks.jpeg_segments import read_segments
from toolkit.model import Context, Kind, Target

CONTEXT = Context(prefix="sample", config={})
SCAN = bytes(range(128, 200))   # compressed-picture stand-in: no FF bytes


def run_check(data, name="x.jpg"):
    return load_checks()["jpeg_segments"].run(Target(name, data), CONTEXT)


def notes(findings):
    return [f.message for f in findings if f.kind is Kind.NOTE]


def warnings(findings):
    return [f.message for f in findings if f.kind is Kind.WARNING]


class Walk(unittest.TestCase):
    def test_a_whole_jpeg_has_no_problem(self):
        segments, problem = read_segments(jpeg_parts())
        self.assertIsNone(problem)
        self.assertEqual([marker for _, marker, _ in segments], [0xE0, 0xDB, 0xC0, 0xDA, 0xD9])

    def test_stuffed_bytes_and_restart_markers_stay_inside_the_picture(self):
        # inside the compressed picture a real FF is written FF 00, FF D0 to FF D7 are restart points,
        # and FF FF is a fill byte: none of them ends the picture; only the FF D9 after them does
        scan = b"\x10" + b"\xff\x00" + b"\x20" + b"\xff\xd3" + b"\x30" + b"\xff"
        data = jpeg_parts()[:-(len(SCAN) + 2)] + scan + b"\xff\xd9"
        segments, problem = read_segments(data)
        self.assertIsNone(problem)
        self.assertEqual([marker for _, marker, _ in segments][-2:], [0xDA, 0xD9])

    def test_a_progressive_jpeg_with_two_scans(self):
        data = (jpeg_parts(progressive=True)[:-2] + jpeg_segment(0xC4, bytes(17))
                + jpeg_segment(0xDA, b"\x01\x01\x00\x00\x3f\x00") + SCAN + b"\xff\xd9")
        self.assertEqual(notes(run_check(data))[0],
                         "640 x 480 pixels, progressive, segments: APP0 JFIF, DQT, SOF2, SOS, DHT, SOS, EOI")

    def test_damaged_cut_short_and_no_end(self):
        # stray bytes are stepped over when the segments carry on after them (the v0.5 review's fix 5);
        # damaged means nothing after them can be followed up to the picture data
        self.assertIsNone(read_segments(jpeg_parts(extra=b"\x12\x34"))[1])
        self.assertEqual(read_segments(b"\xff\xd8" + jpeg_segment(0xE0, b"JFIF\x00") + b"\x12\x34 and nothing more")[1],
                         ("damaged", 11))
        self.assertEqual(read_segments(b"\xff\xd8\xff\xfe\x00\x50short")[1], ("cut short", 2))
        self.assertEqual(read_segments(jpeg_parts(end=False))[1][0], "no end")


class Report(unittest.TestCase):
    def test_the_summary_line(self):
        self.assertEqual(notes(run_check(jpeg_parts()))[0],
                         "640 x 480 pixels, baseline, segments: APP0 JFIF, DQT, SOF0, SOS, EOI")

    def test_every_comment_is_shown_and_decoded(self):
        block = blocks(run("sample", sample("jpeg_comment.jpg"))[1])["jpeg_comment.jpg"]
        self.assertIn("  JPEG segments: flag found\n", block)
        self.assertIn("segments: APP0 JFIF, COM x2, DQT, SOF0, SOS, EOI", block)
        self.assertIn("[*] comment: made with GIMP\n      found in: COM segment at offset 0x14", block)
        self.assertIn("[+] sample{base64_in_a_comment}\n      found in: JPEG comment, via base64", block)

    def test_a_known_app_segment_is_not_noted(self):
        adobe = jpeg_segment(0xEE, b"Adobe\x00\x64\x00\x00\x00\x00\x01")
        exif = jpeg_segment(0xE1, b"Exif\x00\x00II*\x00\x08\x00\x00\x00")
        findings = run_check(jpeg_parts(extra=exif + adobe))
        self.assertIn("segments: APP0 JFIF, APP1 Exif, APP14 Adobe, DQT", notes(findings)[0])
        self.assertFalse(any("not one the tool knows" in note for note in notes(findings)))

    def test_an_unknown_app_segment_is_noted_and_scanned(self):
        report = blocks(run("sample", sample("jpeg_unknown_app.jpg"))[1])
        self.assertIn("[*] APP9 segment 'SECRET' at 0x14 (43 bytes): not one the tool knows, so its contents are "
                      "scanned below",
                      report["jpeg_unknown_app.jpg"])
        self.assertIn("jpeg_unknown_app_app9_0x14.txt", report)

    def test_no_end_marker_is_warned_about(self):
        block = blocks(run("sample", sample("jpeg_cut_short.jpg"))[1])["jpeg_cut_short.jpg"]
        self.assertIn("  JPEG segments: something looks wrong (see below)", block)
        self.assertIn("[!] no end marker (FF D9): the JPEG is cut short, or its end was overwritten", block)

    def test_a_signature_plus_random_bytes_is_damaged(self):
        self.assertIn("the segments can't be followed any further: the JPEG is damaged",
                      warnings(run_check(dict((s.name, s.data) for s in make_samples.SAMPLES)["photo.jpg"])))


class MultiPicture(unittest.TestCase):
    def test_reading_the_index(self):
        second = jpeg_parts(width=320, height=240)
        for order in ("<", ">"):
            with self.subTest(byte_order=order):
                data = jpeg_with_mpf(second, order=order)
                self.assertEqual(mpf_pictures(data), [(len(data) - len(second), len(second))])

    def test_no_index_or_one_that_points_outside_the_file(self):
        self.assertEqual(mpf_pictures(jpeg_parts()), [])
        # one byte off and nothing after it: the second picture would run past the end
        self.assertEqual(mpf_pictures(jpeg_with_mpf(jpeg_parts(), shift=1)), [])

    def test_a_listed_picture_is_a_note_not_a_warning(self):
        report = blocks(run("sample", sample("jpeg_mpf.jpg"))[1])
        outer = report["jpeg_mpf.jpg"]
        self.assertNotIn("[!]", outer)
        self.assertIn("[*] picture 2 of 2 in a multi-picture file (MPF), 186 bytes", outer)
        self.assertIn("APP2 MPF (2 pictures)", outer)
        self.assertNotIn("binwalk -e", outer, "nothing suspicious, so no advice to dig")
        self.assertIn("320 x 240 pixels", report["jpeg_mpf_mpf2.jpg"], "the picture is scanned as its own JPEG")

    def test_data_after_the_listed_pictures_still_warns(self):
        block = blocks(run("sample", sample("jpeg_mpf_extra.jpg"))[1])["jpeg_mpf_extra.jpg"]
        self.assertIn("[!] 30 bytes of extra data after the last picture of the multi-picture file (MPF)", block)
        self.assertIn("[+] sample{after_the_mpf_pictures}", block)

    def test_an_index_that_is_off_by_one_byte_is_not_trusted(self):
        block = blocks(run("sample", sample("jpeg_mpf_lie.jpg"))[1])["jpeg_mpf_lie.jpg"]
        self.assertIn("extra data after the end of the JPEG image, which is a JPEG image", block)
        self.assertNotIn("multi-picture file", block)

    def test_a_thumbnail_alone_gets_no_advice_to_dig(self):
        # since Step 23, "binwalk -e" is only advised when something suspicious was found
        self.assertNotIn("binwalk -e", blocks(run("sample", sample("photo_with_thumb.jpg"))[1])["photo_with_thumb.jpg"])

    def test_the_comment_flag_comes_from_the_comment_not_from_strings(self):
        block = blocks(run("sample", sample("jpeg_comment.jpg"))[1])["jpeg_comment.jpg"]
        self.assertEqual(block.count("sample{base64_in_a_comment}"), 2, "once as the flag, once in the advice")
        self.assertNotIn("string at offset", block)


if __name__ == "__main__":
    unittest.main()
