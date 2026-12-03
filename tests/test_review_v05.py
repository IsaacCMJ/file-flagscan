"""Tests for the v0.5 review's fixes 1 to 11 (2026-12-02).

The new samples' flags and types are checked with every other sample in test_flagscan; these check
what each fix changed: oddly typed GPS fields (1), numbered thumbnails (2), one decoding budget for
a picture's metadata (3), XMP values kept in attributes (4), junk and fill bytes between JPEG
segments (5), APP segments real devices write (6), big texts (7), and the small ones (8 to 11).
"""
import struct
import time
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from make_samples import (GPS_WHOLE_NUMBERS, b64, camera_photo, exif_bytes, jpeg_parts, jpeg_segment, jpeg_with_exif,
                          jpeg_with_junk, photoshop_xmp, xmp_packet)
from tests.helpers import SAMPLES, blocks, run, sample
from toolkit.checks import load_checks
from toolkit.checks.decode import decode_findings
from toolkit.decoding import first_pieces, line_count, ordered_pieces
from toolkit.exif import gps_position, read_exif, read_xmp
from toolkit.jpeg import app_name, walk
from toolkit.model import Context, Kind, Target

CONTEXT = Context(prefix="sample", config={})
RDF_START = ('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
             '<rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/"')
RDF_END = '</rdf:RDF></x:xmpmeta>'


def check(name, data, context=CONTEXT, file_name="x.jpg"):
    return load_checks()[name].run(Target(file_name, data), context)


def of_kind(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


def report(name):
    return blocks(run("sample", sample(name))[1])


def many_fields_xmp(values):
    """An XMP packet with one attribute per value: xmp:Field1="...", xmp:Field2="..."."""
    attributes = "".join(f' xmp:Field{number}="{value}"' for number, value in enumerate(values, 1))
    return (RDF_START + attributes + "/>" + RDF_END).encode("utf-8")


class OddlyTypedFields(unittest.TestCase):
    """Fix 1: a GPS or XMLPacket field of an unexpected type crashed the whole metadata check."""

    def test_whole_number_degrees_give_a_position(self):
        latitude, longitude, altitude, time_ = gps_position(read_exif(exif_bytes([], gps=GPS_WHOLE_NUMBERS))[0])
        self.assertAlmostEqual(latitude, 22 + 16 / 60 + 45 / 3600)
        self.assertAlmostEqual(longitude, 114 + 9 / 60 + 46 / 3600)
        self.assertEqual((altitude, time_), (15, None))

    def test_the_sample_shows_every_field_and_the_position(self):
        block = report("exif_odd_gps.jpg")["exif_odd_gps.jpg"]
        self.assertIn("  Metadata: flag found\n", block)
        self.assertIn("[*] EXIF XMLPacket: 1, 2, 3\n", block)
        self.assertIn("[*] EXIF GPSLatitude: 22, 16, 45\n", block)
        self.assertIn("[*] GPS position: 22.279167 N, 114.162778 E, altitude 15 m\n", block)
        self.assertIn("[+] sample{whole_number_gps}\n      found in: EXIF Artist, via base64", block)
        self.assertNotIn("crashed", block)

    def test_degrees_written_as_text_give_a_note(self):
        gps = [(0x01, 2, "N"), (0x02, 2, "22 16 45"), (0x03, 2, "E"), (0x04, 2, "114 9 46")]
        findings = check("metadata", jpeg_with_exif(exif_bytes([(0x013B, 2, "Kt5")], gps=gps)))
        notes = of_kind(findings, Kind.NOTE)
        self.assertIn("EXIF GPSLatitude: 22 16 45", notes)
        self.assertIn("GPS: a latitude and a longitude are there, but no position could be worked out from them "
                      "(see their lines above)", notes)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Metadata: 5 EXIF fields (see below)"])
        self.assertEqual(of_kind(findings, Kind.WARNING), [])

    def test_a_fraction_over_zero_or_a_lone_reference_gives_no_position(self):
        over_zero = [(0x02, 5, [(22, 0), (16, 1), (45, 1)]), (0x04, 5, [(114, 1), (9, 1), (46, 1)])]
        self.assertIsNone(gps_position(read_exif(exif_bytes([], gps=over_zero))[0]))
        self.assertIsNone(gps_position(read_exif(exif_bytes([], gps=[(0x01, 2, "N")]))[0]))

    def test_odd_altitude_time_and_date_are_left_out(self):
        gps = GPS_WHOLE_NUMBERS[:4] + [(0x06, 2, "high"), (0x07, 2, "noon"), (0x1D, 3, [2024])]
        self.assertEqual(gps_position(read_exif(exif_bytes([], gps=gps))[0])[2:], (None, None))

    def test_below_sea_level_as_a_byte_or_a_number(self):
        for reference in [(0x05, 1, b"\x01"), (0x05, 3, [1])]:
            with self.subTest(reference=reference):
                gps = GPS_WHOLE_NUMBERS + [reference]
                self.assertEqual(gps_position(read_exif(exif_bytes([], gps=gps))[0])[2], -15)

    def test_a_field_that_cant_be_shown_gets_a_note_and_the_rest_carry_on(self):
        from toolkit.checks import metadata
        real = metadata.field_text

        def broken_for_artist(field, order):
            if field.tag == 0x013B:
                raise ValueError("odd field")
            return real(field, order)

        with mock.patch.object(metadata, "field_text", broken_for_artist):
            findings = check("metadata", jpeg_with_exif(exif_bytes([(0x013B, 2, "Kt5"), (0x010F, 2, "Canon")])))
        notes = of_kind(findings, Kind.NOTE)
        self.assertIn("EXIF Artist: couldn't be shown", notes)
        self.assertIn("EXIF Make: Canon", notes)
        self.assertIn("EXIF: 2 fields, little-endian; camera Canon", notes)


class Thumbnails(unittest.TestCase):
    """Fix 2: a second thumbnail was saved under the first one's name and overwrote it."""

    def test_two_thumbnails_get_two_names(self):
        found = report("photoshop_thumbs.jpg")
        block = found["photoshop_thumbs.jpg"]
        self.assertIn("  Hidden files: 2 thumbnails (see below)\n", block)
        self.assertIn("[*] EXIF thumbnail, 186 bytes: compare it with the photo, an edited photo can keep its old "
                      "thumbnail\n      found in: offset 0x75\n  [~] the thumbnail: photoshop_thumbs.thumbnail.jpg", block)
        self.assertIn("[*] Photoshop thumbnail, 186 bytes: compare it with the photo, an edited photo can keep its "
                      "old thumbnail\n      found in: offset 0x169\n  [~] the thumbnail: photoshop_thumbs.thumbnail2.jpg",
                      block)
        self.assertIn("photoshop_thumbs.jpg, EXIF thumbnail\n", found["photoshop_thumbs.thumbnail.jpg"])
        self.assertIn("photoshop_thumbs.jpg, Photoshop thumbnail\n",
                      found["photoshop_thumbs.thumbnail2.jpg"])
        self.assertIn("160 x 107 pixels", found["photoshop_thumbs.thumbnail2.jpg"])

    def test_both_are_saved(self):
        run("sample", sample("photoshop_thumbs.jpg"))
        first = (Path(SAMPLES) / "photoshop_thumbs.thumbnail.jpg").read_bytes()
        second = (Path(SAMPLES) / "photoshop_thumbs.thumbnail2.jpg").read_bytes()
        self.assertEqual(first, jpeg_parts(width=160, height=120))
        self.assertEqual(second, jpeg_parts(width=160, height=107))

    def test_one_thumbnail_keeps_its_name(self):
        block = report("photo_with_thumb.jpg")["photo_with_thumb.jpg"]
        self.assertIn("[~] the thumbnail: photo_with_thumb.thumbnail.jpg", block)
        self.assertNotIn("thumbnail2", block)


class MetadataBudget(unittest.TestCase):
    """Fix 3: every metadata value was decoded, so 1,200 XMP fields took 31 s."""

    def setUp(self):
        self.small = Context(prefix="sample", config={"limits": {"pieces": 5}})

    def test_values_share_one_budget_exif_first(self):
        xmp = many_fields_xmp([f"plain value number {number}" for number in range(1, 41)])
        data = jpeg_with_exif(exif_bytes([(0x013B, 2, b64(b"sample{decoded_first}"))]), xmp)
        findings = check("metadata", data, self.small)
        self.assertEqual(of_kind(findings, Kind.STEP),
                         ["Metadata: flag found",
                          "Metadata: decoded 5 of 41 values, EXIF first ('pieces' under [limits] in flagscan.toml)"])
        self.assertEqual(of_kind(findings, Kind.FLAG), ["sample{decoded_first}"])
        self.assertIn("XMP xmp:Field40: plain value number 40", of_kind(findings, Kind.NOTE),
                      "a value past the budget is still listed")

    def test_a_value_past_the_budget_is_listed_but_not_decoded(self):
        values = [f"plain value number {number}" for number in range(1, 10)] + [b64(b"sample{too_late}")]
        findings = check("metadata", jpeg_with_exif(xmp=many_fields_xmp(values)), self.small)
        self.assertEqual(of_kind(findings, Kind.FLAG), [])
        self.assertIn(f"XMP xmp:Field10: {b64(b'sample{too_late}')}", of_kind(findings, Kind.NOTE))
        self.assertIn("Metadata: decoded 5 of 10 values, EXIF first ('pieces' under [limits] in flagscan.toml)",
                      of_kind(findings, Kind.STEP))

    def test_within_the_budget_there_is_no_extra_line(self):
        findings = check("metadata", jpeg_with_exif(xmp=many_fields_xmp(["one value", "another value"])), self.small)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Metadata: 2 XMP fields (see below)"])

    def test_the_default_budget_comes_from_flagscan_toml(self):
        values = [f"plain value number {number}" for number in range(1, 8)]
        findings = check("metadata", jpeg_with_exif(xmp=many_fields_xmp(values)),
                         Context(prefix="sample", config={"limits": {"pieces": 3}}))
        self.assertIn("Metadata: decoded 3 of 7 values, EXIF first ('pieces' under [limits] in flagscan.toml)",
                      of_kind(findings, Kind.STEP))


class XmpAttributes(unittest.TestCase):
    """Fix 4: values kept as attributes of list items (Photoshop's history, its text layers) were missed."""

    def test_every_value_gets_its_own_name(self):
        fields = read_xmp(photoshop_xmp("the hint"))
        self.assertEqual(fields, [
            ("xmpMM:History 1 stEvt:action", "created"),
            ("xmpMM:History 1 stEvt:when", "2024-05-01T10:12:33+08:00"),
            ("xmpMM:History 1 stEvt:softwareAgent", "Adobe Photoshop 25.1 (Windows)"),
            ("xmpMM:History 2 stEvt:action", "saved"),
            ("xmpMM:History 2 stEvt:instanceID", "xmp.iid:5f1e3c2a-8b4d-4c6e-9f0a-1b2c3d4e5f60"),
            ("xmpMM:History 2 stEvt:when", "2024-05-01T10:20:00+08:00"),
            ("xmpMM:DerivedFrom stRef:instanceID", "xmp.iid:0a1b2c3d"),
            ("xmpMM:DerivedFrom stRef:documentID", "xmp.did:4e5f6a7b"),
            ("photoshop:TextLayers 1 photoshop:LayerName", "note"),
            ("photoshop:TextLayers 1 photoshop:LayerText", "meet me at the old pier"),
            ("photoshop:TextLayers 2 photoshop:LayerName", "hint"),
            ("photoshop:TextLayers 2 photoshop:LayerText", "the hint"),
        ])

    def test_plain_lists_are_still_one_value(self):
        self.assertEqual(read_xmp(xmp_packet("Kt5", "a description")),
                         [("xmp:CreatorTool", "GIMP 2.10"), ("dc:creator", "Kt5"), ("dc:description", "a description")])

    def test_a_link_is_a_value(self):
        packet = (RDF_START + '><xmp:BaseURL rdf:resource="http://example.com/page"/></rdf:Description>'
                  + RDF_END).encode("utf-8")
        self.assertEqual(read_xmp(packet), [("xmp:BaseURL", "http://example.com/page")])

    def test_deep_nesting_is_read_as_text(self):
        depth = 200
        inner = "".join(f"<xmp:Part{level}>" for level in range(depth)) + "deep down" + \
            "".join(f"</xmp:Part{level}>" for level in reversed(range(depth)))
        packet = (RDF_START + ">" + inner + "</rdf:Description>" + RDF_END).encode("utf-8")
        fields = read_xmp(packet)
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0][1], "deep down")

    def test_the_sample_finds_the_text_layer_flag(self):
        block = report("xmp_history.jpg")["xmp_history.jpg"]
        self.assertIn("[*] XMP: 12 fields\n", block)
        self.assertIn("[*] XMP xmpMM:History 2 stEvt:action: saved\n", block)
        self.assertIn("[+] sample{layer_text}\n      found in: XMP photoshop:TextLayers 2 photoshop:LayerText, via base64",
                      block)


class JunkAndFillBytes(unittest.TestCase):
    """Fix 5: bytes between segments (junk) and extra FF bytes (fill) stopped the segment walks."""

    def test_junk_is_stepped_over(self):
        walked = walk(jpeg_parts(extra=b"\x12\x34"))
        self.assertEqual(walked.junk, [(20, b"\x12\x34")])
        self.assertIsNone(walked.problem)
        self.assertEqual([marker for _, marker, _ in walked.segments], [0xE0, 0xDB, 0xC0, 0xDA, 0xD9])

    def test_two_patches_of_junk_keep_the_segment_between_them(self):
        walked = walk(jpeg_with_junk(b"some hidden words here"))
        self.assertEqual([(offset, marker) for offset, marker, _ in walked.segments][:2], [(2, 0xE0), (22, 0xE1)])
        self.assertEqual(walked.junk, [(20, b"\x12\x34"), (58, b"some hidden words here")])

    def test_fill_bytes_are_not_junk(self):
        walked = walk(camera_photo(jpeg_parts(width=160, height=120), fill=3))
        self.assertEqual((walked.junk, walked.problem), ([], None))

    def test_random_bytes_are_still_damaged(self):
        photo = dict((s.name, s.data) for s in make_samples.SAMPLES)["photo.jpg"]
        self.assertEqual(walk(photo).problem, ("damaged", 20))

    def test_the_report_warns_and_scans_the_junk(self):
        found = report("jpeg_junk.jpg")
        block = found["jpeg_junk.jpg"]
        self.assertIn("  JPEG segments: something looks wrong (see below)\n", block)
        self.assertIn("[!] 2 bytes between segments, before the APP1 Exif segment: viewers skip them, so they can "
                      "hide data\n      found in: offset 0x14\n", block)
        self.assertIn("[!] 36 bytes between segments, before the DQT segment: viewers skip them, so they can hide "
                      "data\n      found in: offset 0x3a\n  [~] the bytes: jpeg_junk_between_0x3a.txt", block)
        self.assertEqual(block.count("[~] the bytes:"), 1, "2 bytes are too few to scan on their own")
        self.assertIn("jpeg_junk.jpg, between segments\n", found["jpeg_junk_between_0x3a.txt"])

    def test_metadata_still_reads_the_exif_after_junk(self):
        block = report("jpeg_junk.jpg")["jpeg_junk.jpg"]
        self.assertIn("  Metadata: 1 EXIF field (see below)\n", block)
        self.assertIn("[*] EXIF Artist: Kt5\n", block)

    def test_data_after_the_end_is_still_found_after_junk(self):
        findings = check("hidden_files", jpeg_with_junk(b"some hidden words here") + b"sample{after_the_end}")
        self.assertIn("21 bytes of extra data after the end of the JPEG image", of_kind(findings, Kind.WARNING))

    def test_fill_bytes_keep_a_thumbnail_a_thumbnail(self):
        block = report("jpeg_fill.jpg")["jpeg_fill.jpg"]
        self.assertIn("  JPEG segments: nothing spotted (details below)\n", block)
        self.assertIn("  Hidden files: 1 EXIF thumbnail (see below)\n", block)
        self.assertNotIn("found inside\n", block)


class DeviceSegments(unittest.TestCase):
    """Fix 6: APP segments that phones and cameras write were noted and scanned as unknown."""

    def test_they_are_named_not_noted(self):
        found = report("jpeg_device_apps.jpg")
        block = found["jpeg_device_apps.jpg"]
        self.assertIn("segments: APP0 JFIF, APP6 GoPro, APP7 Qualcomm, APP10 comment, APP11 JUMBF, DQT, SOF0, SOS, EOI",
                      block)
        self.assertNotIn("not one the tool knows", block)
        self.assertEqual(list(found), ["jpeg_device_apps.jpg"], "no block of its own for a known segment")

    def test_the_unicode_comment_is_shown_and_decoded(self):
        block = report("jpeg_device_apps.jpg")["jpeg_device_apps.jpg"]
        self.assertIn(f"[*] comment: {b64(b'sample{unicode_comment}')}\n      found in: APP10 segment at offset 0xa1",
                      block)
        self.assertIn("[+] sample{unicode_comment}\n      found in: JPEG comment, via base64", block)

    def test_names_from_exiftools_table(self):
        self.assertEqual(app_name(7, b"\x1aQualcomm Camera Attributes\x00"), "Qualcomm")
        self.assertEqual(app_name(5, b"\x00\x01ssuniqueid\x00"), "Samsung")
        self.assertEqual(app_name(11, b"JP\x00\x01\x00\x00\x00\x01"), "JUMBF")
        self.assertEqual(app_name(15, b"Q  85"), "GraphicConverter")
        self.assertIsNone(app_name(9, b"SECRET\x00"))
        self.assertIsNone(app_name(6, b"DJI thermal"), "DJI's thermal data is only told apart by the camera's make")


class BigTexts(unittest.TestCase):
    """Fix 7: v0.4's fix 1 made every piece of a big text just to count them (rockyou.txt: 20 s more)."""

    @staticmethod
    def mixed_text(lines):
        rows = []
        for number in range(lines):
            if number % 97 == 5:
                rows.append(b64(f"encoded line {number}".encode()))
            elif number % 89 == 7:
                rows.append(f"a line with a run in it Zm9vYmFyYmF6cXV4{number:04d} and more words")
            else:
                rows.append(f"plain words on line {number}, nothing to see")
        return ("\n".join(rows) + "\n").encode()

    def test_small_texts_get_every_piece_counted(self):
        data = self.mixed_text(300)
        every = ordered_pieces(data)
        self.assertEqual(first_pieces(data, 50), (every[:50], len(every), True))
        self.assertEqual(first_pieces(data, 5000), (every, len(every), True))

    def test_a_big_text_gives_the_same_first_pieces(self):
        data = self.mixed_text(30000)
        self.assertGreater(len(data), 1_000_000)
        for limit in (1, 50, 500):
            with self.subTest(limit=limit):
                chosen, total, exact = first_pieces(data, limit)
                self.assertEqual(chosen, ordered_pieces(data)[:limit])
                self.assertEqual((total, exact), (30000, False))

    def test_a_big_text_stops_early(self):
        data = b"".join(b"password%07d\n" % number for number in range(400000))   # like rockyou.txt: 6 MB
        started = time.perf_counter()
        chosen, total, exact = first_pieces(data, 500)
        self.assertLess(time.perf_counter() - started, 2, "it should stop after the first 499 lines")
        self.assertEqual((len(chosen), total, exact), (500, 400000, False))
        self.assertEqual(chosen[1], ("line 1", b"password0000000"))

    def test_lines_are_counted_like_splitlines(self):
        for data in (b"", b"a", b"a\n", b"a\r\nb\rc\nd", b"\n\n", b"a\r\n\r\nb\r", b"x\ry\n"):
            with self.subTest(data=data):
                self.assertEqual(line_count(data), len(data.splitlines()))

    def test_the_step_line_for_a_big_text(self):
        data = self.mixed_text(30000)
        findings = decode_findings(data, Context(prefix="sample", config={"limits": {"pieces": 5}}), "decode",
                                   steps=True)
        self.assertIn("Decode: tried 5 pieces of a text with 30,000 lines, the encoded-looking ones first "
                      "('pieces' under [limits] in flagscan.toml)", of_kind(findings, Kind.STEP))


class SmallOnes(unittest.TestCase):
    """Fixes 8 to 11."""

    @staticmethod
    def bad_entries(count):
        """An EXIF block whose IFD0 has `count` entries of a type (99) that doesn't exist."""
        entries = b"".join(struct.pack("<HHII", 0x9000 + number, 99, 1, 0) for number in range(count))
        return b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", count) + entries + struct.pack("<I", 0)

    def test_8_many_problems_make_one_short_sentence(self):
        _, _, problem = read_exif(self.bad_entries(300))
        self.assertEqual(problem, "300 entries with a type that doesn't exist (ExifVersion, tag 0x9001, tag 0x9002 "
                                  "and 297 more)")

    def test_8_a_few_problems_are_each_said(self):
        _, _, problem = read_exif(self.bad_entries(2))
        self.assertEqual(problem, "ExifVersion has a type (99) that doesn't exist; "
                                  "tag 0x9001 has a type (99) that doesn't exist")

    def test_9_exif_that_cant_be_read_is_not_called_missing(self):
        findings = check("metadata", jpeg_with_exif(b"not a TIFF header at all"))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Metadata: EXIF found, but it couldn't be read (see below)"])
        self.assertIn("EXIF: couldn't be read: it doesn't start with a TIFF header", of_kind(findings, Kind.NOTE))

    def test_9_xmp_that_cant_be_read_and_an_empty_packet(self):
        cases = [(b"<x:xmpmeta> never closed", "Metadata: XMP found, but it couldn't be read (see below)"),
                 ((RDF_START.split("<rdf:Description")[0] + RDF_END).encode(), "Metadata: an empty XMP packet (see below)")]
        for packet, step in cases:
            with self.subTest(step=step):
                self.assertEqual(of_kind(check("metadata", jpeg_with_exif(xmp=packet)), Kind.STEP), [step])

    def test_9_parts_with_commas_are_split_by_semicolons(self):
        findings = check("metadata", jpeg_with_exif(exif_bytes([(0x013B, 2, "Kt5")]), b"<x:xmpmeta> never closed"))
        self.assertEqual(of_kind(findings, Kind.STEP),
                         ["Metadata: 1 EXIF field; XMP found, but it couldn't be read (see below)"])

    def test_10_padding_after_a_packet_is_trimmed(self):
        packet = xmp_packet("Kt5", "a description")
        for padding in (bytes(100), b"\n  \r\n\x00\x00", b"   \t"):
            with self.subTest(padding=padding):
                self.assertEqual(read_xmp(packet + padding), read_xmp(packet))

    def test_10_a_utf16_packet_keeps_its_last_zero_byte(self):
        packet = xmp_packet("Kt5", "a description").decode("utf-8").encode("utf-16")
        self.assertEqual([value for _, value in read_xmp(packet)], ["GIMP 2.10", "Kt5", "a description"])

    def test_11_alike_segments_get_a_note_each(self):
        extra = b"".join(jpeg_segment(0xE9, b"SECRET\x00" + bytes([number]) * 30) for number in range(3))
        findings = check("jpeg_segments", jpeg_parts(extra=extra))
        notes = [note for note in of_kind(findings, Kind.NOTE) if note.startswith("APP9")]
        self.assertEqual(notes, [f"APP9 segment 'SECRET' at 0x{offset:x} (37 bytes): not one the tool knows, so its "
                                 "contents are scanned below" for offset in (0x14, 0x3d, 0x66)])
        self.assertEqual(len(of_kind(findings, Kind.DATA)), 3)


if __name__ == "__main__":
    unittest.main()
