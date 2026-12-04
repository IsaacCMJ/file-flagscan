"""Tests for Step 24: metadata (toolkit/exif.py reads EXIF and XMP; the metadata check reports it).

The samples' flags and types are checked with every other sample in test_flagscan; these check the
reader itself (both byte orders, the directories, damage), how values are shown, the GPS position,
XMP, and what the report says. One test reads the same EXIF with Pillow, to compare.
"""
import base64
import io
import struct
import unittest

from make_samples import GPS_HONG_KONG, exif_bytes, jpeg_with_exif, xmp_packet
from tests.helpers import HAS_PILLOW, blocks, run, sample
from toolkit.exif import Field, field_name, field_text, gps_position, read_exif, read_xmp
from toolkit.checks import load_checks
from toolkit.model import Context, Kind, Target


def by_name(fields, order="<"):
    return {field_name(f.directory, f.tag): field_text(f, order)[0] for f in fields}


class Reader(unittest.TestCase):
    def test_both_byte_orders(self):
        for order in ("<", ">"):
            with self.subTest(order=order):
                fields, found_order, problem = read_exif(exif_bytes([(0x013B, 2, "Kt5"), (0x0112, 3, [1])], order=order))
                self.assertEqual((found_order, problem), (order, None))
                self.assertEqual(by_name(fields, order), {"Artist": "Kt5", "Orientation": "1"})

    def test_the_exif_gps_and_thumbnail_directories_are_followed(self):
        tiff = exif_bytes([(0x010F, 2, "Apple")], exif=[(0x9003, 2, "2024:05:01 10:12:33")], gps=GPS_HONG_KONG,
                          thumbnail=[(0x0103, 3, [6])])
        fields, _, problem = read_exif(tiff)
        self.assertIsNone(problem)
        self.assertEqual({f.directory for f in fields}, {"IFD0", "Exif", "GPS", "IFD1"})
        names = by_name(fields)
        self.assertEqual(names["DateTimeOriginal"], "2024:05:01 10:12:33")
        self.assertEqual(names["Thumbnail Compression"], "6")
        self.assertNotIn("ExifOffset", names, "a link to another directory isn't a field of its own")

    def test_not_tiff(self):
        self.assertEqual(read_exif(b"nothing like a TIFF"), ([], None, "it doesn't start with a TIFF header"))

    def test_an_entry_that_points_outside_is_skipped_and_said(self):
        tiff = bytearray(exif_bytes([(0x013B, 2, "a long artist name"), (0x0110, 2, "OK")]))
        # the Artist entry is the second one (tags are sorted): its value offset is at 8 + 2 + 12 + 8
        struct.pack_into("<I", tiff, 8 + 2 + 12 + 8, 60000)
        fields, _, problem = read_exif(bytes(tiff))
        self.assertEqual(by_name(fields), {"Model": "OK"})
        self.assertEqual(problem, "Artist points outside the EXIF data")

    def test_a_loop_of_directories_stops(self):
        tiff = bytearray(exif_bytes([(0x0110, 2, "OK")]))
        struct.pack_into("<I", tiff, 8 + 2 + 12, 8)   # IFD0's "next directory" points back at itself
        fields, _, problem = read_exif(bytes(tiff))
        self.assertEqual(by_name(fields), {"Model": "OK"})
        self.assertIsNone(problem)

    def test_a_directory_claiming_too_many_entries(self):
        tiff = b"II*\x00\x08\x00\x00\x00" + struct.pack("<H", 5000)
        self.assertEqual(read_exif(tiff)[2], "the IFD0 directory is damaged")


class Values(unittest.TestCase):
    def show(self, directory, tag, kind, value, order="<"):
        return field_text(Field(directory, tag, kind, value), order)

    def test_fractions(self):
        self.assertEqual(self.show("Exif", 0x829A, 5, ((1, 120),))[0], "1/120")   # exposure time
        self.assertEqual(self.show("Exif", 0x829D, 5, ((18, 10),))[0], "1.8")     # f-number
        self.assertEqual(self.show("Exif", 0x920A, 5, ((50, 1),))[0], "50")

    def test_gps_angles_and_time(self):
        self.assertEqual(self.show("GPS", 0x02, 5, ((22, 1), (16, 1), (456, 10)))[0], "22° 16' 45.6\"")
        self.assertEqual(self.show("GPS", 0x07, 5, ((2, 1), (12, 1), (33, 1)))[0], "02:12:33")

    def test_windows_xp_fields_are_utf16(self):
        shown, text = self.show("IFD0", 0x9C9C, 1, "hello there\x00".encode("utf-16-le"))
        self.assertEqual((shown, text), ("hello there", b"hello there"))

    def test_user_comment_names_its_character_set(self):
        self.assertEqual(self.show("Exif", 0x9286, 7, b"ASCII\x00\x00\x00a note")[0], "a note")
        self.assertEqual(self.show("Exif", 0x9286, 7, b"UNICODE\x00" + "wide".encode("utf-16-le"))[0], "wide")
        self.assertEqual(self.show("Exif", 0x9286, 7, b"UNICODE\x00" + "wide".encode("utf-16-be"), ">")[0], "wide")

    def test_raw_bytes(self):
        self.assertEqual(self.show("Exif", 0x9000, 7, b"0232"), ("0232", b"0232"))   # readable: shown as text
        self.assertEqual(self.show("Exif", 0x9101, 7, b"\x01\x02\x03\x00")[0], "01 02 03 00")
        self.assertEqual(self.show("Exif", 0x927C, 7, bytes(300))[0], "300 bytes in the camera maker's own format")

    def test_numbers_are_not_decoded(self):
        self.assertIsNone(self.show("IFD0", 0x0112, 3, (1,))[1])


class GPS(unittest.TestCase):
    def test_position_altitude_and_time(self):
        fields, _, _ = read_exif(exif_bytes([], gps=GPS_HONG_KONG))
        latitude, longitude, altitude, time = gps_position(fields)
        self.assertAlmostEqual(latitude, 22.279333, places=6)
        self.assertAlmostEqual(longitude, 114.1628, places=6)
        self.assertEqual((altitude, time), (15.0, "2024:05:01 02:12:33 UTC"))

    def test_south_west_and_below_sea_level_are_negative(self):
        gps = [(0x01, 2, "S"), (0x02, 5, [(33, 1), (52, 1), (0, 1)]), (0x03, 2, "W"), (0x04, 5, [(70, 1), (30, 1), (0, 1)]),
               (0x05, 1, b"\x01"), (0x06, 5, [(4, 1)])]
        latitude, longitude, altitude, _ = gps_position(read_exif(exif_bytes([], gps=gps))[0])
        self.assertLess(latitude, 0)
        self.assertLess(longitude, 0)
        self.assertEqual(altitude, -4.0)

    def test_no_position(self):
        self.assertIsNone(gps_position(read_exif(exif_bytes([(0x010F, 2, "Apple")]))[0]))


class XMP(unittest.TestCase):
    def test_attributes_lists_and_alternatives(self):
        self.assertEqual(read_xmp(xmp_packet("Kt5", "a description")),
                         [("xmp:CreatorTool", "GIMP 2.10"), ("dc:creator", "Kt5"), ("dc:description", "a description")])

    def test_entities_and_broken_xml_are_refused(self):
        self.assertIsNone(read_xmp(b'<!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>'))
        self.assertIsNone(read_xmp(b"<x:xmpmeta><unclosed>"))

    def test_xmp_kept_inside_the_exif_is_shown_too(self):
        packet = xmp_packet("Kt5", "inside the exif")
        findings = load_checks()["metadata"].run(Target("x.jpg", jpeg_with_exif(exif_bytes([(0x02BC, 1, packet)]))),
                                                 Context("sample", {}))
        notes = [f.message for f in findings if f.kind is Kind.NOTE]
        self.assertIn("XMP dc:description: inside the exif", notes)
        self.assertFalse(any(note.startswith("EXIF XMLPacket") for note in notes))


class Report(unittest.TestCase):
    def test_every_field_by_name(self):
        block = blocks(run("sample", sample("exif_fields.jpg"))[1])["exif_fields.jpg"]
        self.assertIn("  Metadata: flag found\n", block)
        self.assertIn("[*] EXIF: 11 fields, little-endian; camera Canon EOS 5D; taken 2024:05:01 10:12:33", block)
        self.assertIn("[*] EXIF Artist: Kt5\n", block, "a 3-letter value is shown too")
        self.assertIn("[*] EXIF ExposureTime: 1/120\n", block)
        self.assertIn("[+] sample{in_the_description}\n      found in: EXIF ImageDescription, via base64", block)

    def test_gps_position_and_map_link(self):
        block = blocks(run("sample", sample("exif_gps.jpg"))[1])["exif_gps.jpg"]
        self.assertIn("  Metadata: 10 EXIF fields, a GPS position (see below)", block)
        self.assertIn("[*] GPS position: 22.279333 N, 114.162800 E, altitude 15 m, GPS time 2024:05:01 02:12:33 UTC", block)
        self.assertIn("1. Look the place up on a map: https://www.google.com/maps?q=22.279333,114.162800", block)

    def test_windows_xp_field_and_big_endian(self):
        report = blocks(run("sample", sample("exif_xp.jpg"), sample("exif_big_endian.jpg"))[1])
        self.assertIn("found in: EXIF XPComment, via base64", report["exif_xp.jpg"])
        self.assertIn("[*] EXIF: 1 field, big-endian", report["exif_big_endian.jpg"])

    def test_png_exif_and_xmp(self):
        report = blocks(run("sample", sample("exif_in.png"), sample("xmp_in.png"))[1])
        self.assertIn("found in: EXIF Copyright, via base64", report["exif_in.png"])
        self.assertIn("[*] XMP dc:creator: Kt5", report["xmp_in.png"])

    def test_xmp_in_a_jpeg(self):
        block = blocks(run("sample", sample("xmp_fields.jpg"))[1])["xmp_fields.jpg"]
        self.assertIn("[*] XMP: 3 fields", block)
        self.assertIn("[*] XMP xmp:CreatorTool: GIMP 2.10", block)
        self.assertIn("found in: XMP dc:description, via base64", block)

    def test_a_picture_without_metadata(self):
        self.assertIn("  Metadata: no EXIF or XMP", blocks(run("sample", sample("whole.jpg"))[1])["whole.jpg"])


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class SameAsPillow(unittest.TestCase):
    def test_pillow_reads_the_same_text(self):
        from PIL import Image
        from PIL.TiffImagePlugin import IFDRational
        exif = Image.Exif()
        exif[0x010F] = "Canon"
        exif[0x0110] = "EOS R5"
        exif[0x013B] = "an artist"
        exif[0x8298] = "(c) nobody"
        exif[0x0132] = "2024:05:01 10:12:33"
        exif[0x8825] = {1: "N", 2: (IFDRational(22), IFDRational(16), IFDRational(456, 10))}
        buffer = io.BytesIO()
        Image.new("RGB", (8, 8)).save(buffer, "JPEG", exif=exif.tobytes())
        data = buffer.getvalue()
        start = data.index(b"Exif\x00\x00") + 6
        fields, order, problem = read_exif(data[start:])
        self.assertIsNone(problem)
        ours = by_name(fields, order)
        theirs = Image.open(io.BytesIO(data)).getexif()
        for tag, name in ((0x010F, "Make"), (0x0110, "Model"), (0x013B, "Artist"), (0x8298, "Copyright"),
                          (0x0132, "DateTime")):
            with self.subTest(field=name):
                self.assertEqual(ours[name], theirs[tag])
        self.assertEqual(ours["GPSLatitude"], "22° 16' 45.6\"")


if __name__ == "__main__":
    unittest.main()
