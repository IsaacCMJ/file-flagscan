"""Tests for Step 27: the binwalk check, which reports the files inside a file that the
hidden-files check doesn't know, and cuts out the ones flagscan can open.

Most tests stand in a fake binwalk that prints a table the way the real one does, so they give
the same answer on any machine. RealBinwalk runs the real program and is skipped where it isn't
installed.
"""
import bz2
import gzip
import lzma
import struct
import unittest
import zlib
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from tests.test_tools import fake_tools
from toolkit import checks, tools
from toolkit.checks.binwalk import read_table
from toolkit.checks.hidden_files import gzip_end, sevenzip_end, stream_end, tar_end
from toolkit.config import load_config
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["binwalk"]
HEAD = "\nDECIMAL       HEXADECIMAL     DESCRIPTION\n" + "-" * 80 + "\n"
BZIP2 = bz2.compress(b"a note squeezed with bzip2\n")
PNG = make_samples.png_bytes()
# A 7z archive's first 32 bytes: its signature, version, a checksum, then where its last header
# starts (counted from byte 32) and how long that header is. Here: 20 bytes of packed data, then
# a 10-byte header, so the archive is 62 bytes long.
SEVEN_ZIP = (b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(4) + struct.pack("<QQ", 20, 10) + bytes(4)
             + make_samples.unreadable(20) + make_samples.unreadable(10))


def table(*rows):
    """What binwalk prints for one file: its table, one row per (offset, description)."""
    return Result("binwalk", ran=True, code=0,
                  output=HEAD + "".join(f"{offset:<14}0x{offset:<14X}{what}\n" for offset, what in rows) + "\n")


class Fake:
    """Stands in for tools.run: gives `result` and remembers how often it was asked."""

    def __init__(self, result):
        self.result, self.calls = result, 0

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS):
        self.calls += 1
        return self.result


def check_with(result, data, name="blob.dat", found=(), limit=None, skip=()):
    """Run the binwalk check alone on one target, with a fake binwalk giving `result`. `found` are
    findings the scan reports on this same target (hidden-files' finds, which binwalk skips)."""
    target = Target(name, data, skip_checks=tuple(skip))
    settings = load_config()
    if limit is not None:
        settings = {**settings, "limits": {**settings["limits"], "hidden": limit}}
    with mock.patch.object(tools, "run", Fake(result)):
        return CHECK.run(target, Context(PREFIX, settings, (), tuple((target, finding) for finding in found)))


def hidden_find(offset):
    """A find of the hidden-files check at this offset, as it reports one."""
    return Finding(Kind.WARNING, "ZIP archive found inside", check="hidden_files", where=f"offset 0x{offset:x}")


def notes(findings):
    return [finding.message for finding in findings if finding.kind is Kind.NOTE]


def cut_out(findings):
    return [finding.data for finding in findings if finding.kind is Kind.DATA]


def the_step(findings):
    return next(finding.message for finding in findings if finding.kind is Kind.STEP)


class ReadingTheTable(unittest.TestCase):
    def test_rows_as_binwalk_prints_them(self):
        output = HEAD + ("0             0x0             PNG image, 16 x 16, 8-bit/color RGB, non-interlaced\n"
                         "41            0x29            Zlib compressed data, default compression\n\n")
        self.assertEqual(read_table(output), [(0, "PNG image, 16 x 16, 8-bit/color RGB, non-interlaced"),
                                              (41, "Zlib compressed data, default compression")])

    def test_nothing_found(self):
        findings = check_with(table(), make_samples.noise(64))
        self.assertEqual(findings, [Finding(Kind.STEP, "Binwalk: nothing found", check="binwalk")])

    def test_colour_codes_are_ignored(self):
        output = HEAD + "\x1b[1m400\x1b[0m           0x190           \x1b[32mbzip2 compressed data\x1b[0m\n"
        self.assertEqual(read_table(output), [(400, "bzip2 compressed data")])

    def test_an_answer_without_binwalks_table_is_never_nothing_found(self):
        findings = check_with(Result("binwalk", ran=True, code=0, output="Analyzed 1 file in 4 ms\n"), make_samples.noise(64))
        self.assertEqual(the_step(findings), "Binwalk: couldn't read its answer (see below)")
        self.assertEqual([f.message for f in findings if f.kind is Kind.WARNING],
                         ["binwalk gave an answer flagscan can't read (a different version of binwalk?): "
                          "Analyzed 1 file in 4 ms"])


class AlreadyKnown(unittest.TestCase):
    """Finds the scan already knows about are left out."""

    def test_the_file_itself(self):
        findings = check_with(table((0, "PNG image, 16 x 16")), PNG, "picture.png")
        self.assertEqual(the_step(findings), "Binwalk: nothing new in its only find")
        self.assertEqual(notes(findings), [])

    def test_at_the_start_of_data_flagscan_cant_name_binwalk_says_what_it_is(self):
        data = b"hsqs" + make_samples.noise(200)
        findings = check_with(table((0, "Squashfs filesystem, little endian, version 4.0")), data, "disk.img")
        self.assertEqual(notes(findings), ["binwalk: Squashfs filesystem, little endian, version 4.0 (at 0x0)"])
        self.assertEqual(cut_out(findings), [], "the whole file is already being scanned")

    def test_where_hidden_files_already_found_something(self):
        data = make_samples.unreadable(16) + make_samples.zip_bytes({"a.txt": b"hello"})
        end_record = data.rfind(b"PK\x05\x06")
        findings = check_with(table((16, "Zip archive data, name: a.txt"), (end_record, "End of Zip archive")),
                              data, found=[hidden_find(16)])
        self.assertEqual(the_step(findings), "Binwalk: nothing new in its 2 finds",
                         "the zip hidden-files found, and the end record that belongs to that zip")

    def test_a_pngs_own_compressed_pixels_but_not_compressed_data_after_its_end(self):
        data = PNG + zlib.compress(b"a note squeezed after the picture")
        findings = check_with(table((0, "PNG image"), (0x29, "Zlib compressed data, default compression"),
                                    (len(PNG), "Zlib compressed data, default compression")), data, "x.png")
        self.assertEqual(notes(findings), [f"binwalk: Zlib compressed data, default compression (at 0x{len(PNG):x})"])
        self.assertEqual(cut_out(findings), [], "flagscan can't open a bare zlib stream, so it is only noted")

    def test_a_jpegs_exif_and_a_pdfs_compressed_pages(self):
        jpeg = make_samples.jpeg_with_exif(make_samples.exif_bytes([(0x013B, 2, "Kt5")]))
        findings = check_with(table((0, "JPEG image data, EXIF standard"), (12, "TIFF image data, little-endian")),
                              jpeg, "photo.jpg")
        self.assertEqual(notes(findings), [])
        pdf = make_samples.pdf_bytes()
        findings = check_with(table((0, "PDF document, version: 1.4"), (40, "Zlib compressed data, best compression")),
                              pdf, "paper.pdf")
        self.assertEqual(notes(findings), [])

    def test_inside_an_archive_flagscan_opens_everything_is_left_to_the_archives_check(self):
        tar = make_samples.tar_bytes({"picture.png": PNG})
        findings = check_with(table((0, "POSIX tar archive"), (512, "PNG image, 16 x 16")), tar, "pack.tar")
        self.assertEqual(notes(findings), [])
        zipped = make_samples.zip_bytes({"a.txt": b"a", "b.txt": b"b"})
        second = zipped.find(b"PK\x03\x04", 4)
        findings = check_with(table((0, "Zip archive data, name: a.txt"), (second, "Zip archive data, name: b.txt"),
                                    (zipped.rfind(b"PK\x05\x06"), "End of Zip archive")), zipped, "bundle.zip")
        self.assertEqual(notes(findings), [])

    def test_a_file_stuck_on_after_an_archive_is_not_inside_it(self):
        # where each archive ends is worked out, so what follows it is new
        archives = {"gz": gzip.compress(b"a cover note\n" * 50, mtime=0), "bz2": bz2.compress(b"a cover note\n" * 50),
                    "xz": lzma.compress(b"a cover note\n" * 50), "tar": make_samples.tar_bytes({"note.txt": b"a note\n"}),
                    "7z": SEVEN_ZIP}
        for kind, archive in archives.items():
            with self.subTest(kind=kind):
                findings = check_with(table((0, f"{kind} archive"), (len(archive), "bzip2 compressed data, block size = 900k")),
                                      archive + BZIP2, f"pack.{kind}")
                self.assertEqual(notes(findings), [f"binwalk: bzip2 compressed data, block size = 900k (at 0x{len(archive):x})"])
                self.assertEqual([piece.data for piece in cut_out(findings)], [BZIP2])

    def test_an_archive_whose_end_cant_be_worked_out_counts_to_the_end_of_the_file(self):
        damaged = gzip.compress(b"a cover note\n" * 50, mtime=0)[:30]   # cut short: no end to find
        rar = b"Rar!\x1a\x07\x00" + make_samples.noise(100)            # RAR's end isn't worked out
        for name, archive in (("damaged.gz", damaged), ("pack.rar", rar)):
            with self.subTest(name=name):
                findings = check_with(table((0, "archive"), (len(archive), "bzip2 compressed data, block size = 900k")),
                                      archive + BZIP2, name)
                self.assertEqual(notes(findings), [])

    def test_text_and_tables_of_numbers_are_not_files(self):
        data = make_samples.noise(400)
        findings = check_with(table((10, 'Copyright string: "copyright/ordfeminine"'), (90, "Unix path: /usr/lib/x"),
                                    (200, "SHA256 hash constants, little endian"),
                                    (300, "Base64 standard index table")), data)
        self.assertEqual(the_step(findings), "Binwalk: nothing new in its 4 finds")

    def test_text_that_only_describes_text(self):
        # an XML file, an HTML page, a script: the text checks read them whole
        for row in ('XML document, version: "1.0"', "HTML document header", "HTML document footer",
                    'Executable script, shebang: "/bin/sh"'):
            with self.subTest(row=row):
                findings = check_with(table((0, row)), b"#!/bin/sh\n<?xml version='1.0'?><html></html>\n", "page.txt")
                self.assertEqual(notes(findings), [])

    def test_a_key_in_a_text_file_is_still_noted(self):
        key = b"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeK\n-----END RSA PRIVATE KEY-----\n"
        findings = check_with(table((0, "PEM RSA private key")), key, "notes.txt")
        self.assertEqual(notes(findings), ["binwalk: PEM RSA private key (at 0x0)"])

    def test_in_a_program_only_what_flagscan_can_open(self):
        # machine code matches binwalk's short firmware signatures by chance
        program = b"\x7fELF" + make_samples.unreadable(596) + BZIP2 + make_samples.unreadable(100)
        findings = check_with(table((0, "ELF, 64-bit LSB shared object"), (300, "ESP Image (ESP32): segment count: 9"),
                                    (600, "bzip2 compressed data, block size = 900k")), program, "program.elf")
        self.assertEqual(notes(findings), ["binwalk: bzip2 compressed data, block size = 900k (at 0x258)"])


class NewFinds(unittest.TestCase):
    def test_a_find_flagscan_can_open_is_noted_and_cut_out(self):
        data = make_samples.unreadable(400) + BZIP2 + make_samples.unreadable(50)
        findings = check_with(table((400, "bzip2 compressed data, block size = 900k")), data, "bzip2_inside.dat")
        self.assertEqual(the_step(findings), "Binwalk: 1 find hidden files didn't make (see below)")
        self.assertEqual(notes(findings), ["binwalk: bzip2 compressed data, block size = 900k (at 0x190)"])
        [piece] = cut_out(findings)
        self.assertEqual(piece.name, "bzip2_inside_binwalk_0x190.bz2")
        self.assertEqual(piece.data, BZIP2, "from where it starts to where the bzip2 stream ends (Step 37)")
        self.assertEqual(piece.skip_checks, ("hidden_files", "binwalk"), "its bytes were all searched already")
        self.assertIn("binwalk at offset 0x190", piece.origin)
        self.assertIn("cut out: bzip2_inside_binwalk_0x190.bz2",
                      [finding.message for finding in findings if finding.kind is Kind.DATA])

    def test_xz_and_tar_pieces_stop_where_they_end(self):
        # Step 37: an archive binwalk finds is cut out up to its end, not to the end of the file
        packed, tar = lzma.compress(b"a note squeezed with xz\n"), make_samples.tar_bytes({"note.txt": b"a note\n"})
        data = make_samples.unreadable(300) + packed + make_samples.unreadable(100) + tar + make_samples.unreadable(50)
        at = 300 + len(packed) + 100
        findings = check_with(table((300, "xz compressed data"), (at, "POSIX tar archive (GNU)")), data)
        self.assertEqual([piece.data for piece in cut_out(findings)], [packed, tar[:1024]])

    def test_a_gif_stops_where_it_ends(self):
        # Step 41: a GIF binwalk finds is cut out up to its trailer
        from tests.test_hidden_files import gif_bytes
        gif = gif_bytes(pictures=2, comment=b"inside")
        data = make_samples.unreadable(300) + gif + make_samples.unreadable(400)
        findings = check_with(table((300, "GIF image data, version \"89a\", 1 x 1")), data)
        self.assertEqual([piece.data for piece in cut_out(findings)], [gif])

    def test_a_find_flagscan_cant_open_is_only_noted(self):
        data = make_samples.unreadable(300) + b"\x5d\x00\x00\x80\x00" + make_samples.unreadable(50)
        findings = check_with(table((300, "LZMA compressed data, properties: 0x5D")), data)
        self.assertEqual(notes(findings), ["binwalk: LZMA compressed data, properties: 0x5D (at 0x12c)"])
        self.assertEqual(cut_out(findings), [])

    def test_two_signatures_at_one_offset_give_one_piece(self):
        data = make_samples.unreadable(400) + BZIP2 + make_samples.unreadable(50)
        findings = check_with(table((400, "bzip2 compressed data, block size = 900k"),
                                    (400, "bzip2 compressed data, block size = 100k")), data)
        self.assertEqual(len(notes(findings)), 2)
        self.assertEqual(len(cut_out(findings)), 1)

    def test_a_png_piece_stops_where_the_png_ends(self):
        # Step 36: a PNG, JPEG or zip piece stops at its real end; other pieces still run to the end of the file
        data = make_samples.unreadable(100) + PNG + make_samples.unreadable(500)
        [piece] = cut_out(check_with(table((100, "PNG image, 16 x 16, 8-bit/color RGB, non-interlaced")), data))
        self.assertEqual(piece.data, PNG)

    def test_at_most_the_limit_are_followed(self):
        data = make_samples.noise(4000)
        rows = [(100 + 10 * number, f"LZMA compressed data, number {number}") for number in range(25)]
        findings = check_with(table(*rows), data, limit=20)
        self.assertEqual(the_step(findings), "Binwalk: 25 finds hidden files didn't make (see below)")
        self.assertEqual(len([note for note in notes(findings) if note.startswith("binwalk: ")]), 20)
        self.assertEqual(notes(findings)[-1], "5 more binwalk finds were not shown or followed (the limit is 20: "
                                              "'hidden' under [limits] in flagscan.toml)")


class FilesOnADisk(unittest.TestCase):
    """On a disk image, finds in the files the disk image check scans itself aren't cut out again (Step 36)."""

    def test_finds_in_a_file_on_the_disk_are_named_not_cut_out(self):
        image = bytearray(64 * 512)
        image[0x2000:0x2000 + len(PNG)] = PNG
        image[0x4000:0x4000 + len(BZIP2)] = BZIP2   # in free space
        scanned = Finding(Kind.DATA, "inside: /photos/cat.png", check="disk_image", data=Target("/photos/cat.png", PNG))
        findings = check_with(table((0x2000, "PNG image, 16 x 16, 8-bit/color RGB, non-interlaced"),
                                    (0x2029, "Zlib compressed data, default compression"),
                                    (0x4000, "bzip2 compressed data, block size = 900k")),
                              bytes(image), "disk.img", found=[scanned])
        self.assertEqual(the_step(findings), "Binwalk: 1 find hidden files didn't make, 2 skipped (see below)")
        self.assertEqual(notes(findings), ["binwalk: 2 finds are in files the disk image check scans itself, so they "
                                           "aren't cut out again: /photos/cat.png (2 finds, the first at 0x2000)",
                                           "binwalk: bzip2 compressed data, block size = 900k (at 0x4000)"])
        self.assertEqual([piece.name for piece in cut_out(findings)], ["disk_binwalk_0x4000.bz2"])

    def test_nothing_new_but_some_skipped(self):
        image = bytearray(64 * 512)
        image[0x2000:0x2000 + len(PNG)] = PNG
        scanned = Finding(Kind.DATA, "inside: /photos/cat.png", check="disk_image", data=Target("/photos/cat.png", PNG))
        findings = check_with(table((0x2000, "PNG image, 16 x 16, 8-bit/color RGB, non-interlaced")), bytes(image),
                              "disk.img", found=[scanned])
        self.assertEqual(the_step(findings), "Binwalk: nothing new in its only find, 1 skipped (see below)")
        self.assertEqual(notes(findings), ["binwalk: 1 find is in a file the disk image check scans itself, so it isn't "
                                           "cut out again: /photos/cat.png (at 0x2000)"])


class HowItRuns(unittest.TestCase):
    def test_a_piece_cut_out_of_a_file_already_searched_isnt_searched_again(self):
        fake = Fake(table((0, "PNG image")))
        with mock.patch.object(tools, "run", fake):
            findings = CHECK.run(Target("x_0x10.png", PNG, skip_checks=("hidden_files",)), Context(PREFIX, load_config()))
        self.assertEqual(the_step(findings), "Binwalk: skipped: already done on the file this came from")
        self.assertEqual(fake.calls, 0)

    def test_missing_says_skipped_and_keeps_the_advice_to_run_it_by_hand(self):
        findings = check_with(Result("binwalk"), PNG, "picture.png")
        self.assertEqual(the_step(findings), "Binwalk: skipped: binwalk isn't installed")
        self.assertIn("sudo apt install binwalk", notes(findings)[0])
        self.assertEqual([f.message for f in findings if f.kind is Kind.NEXT],
                         ["Look for files hidden inside: binwalk picture.png"])

    def test_stopped_at_the_time_limit(self):
        findings = check_with(Result("binwalk", ran=True, timed_out=True), PNG)
        self.assertEqual(the_step(findings), "Binwalk: stopped after 120 seconds (see below)")

    def test_a_failure_says_why(self):
        findings = check_with(Result("binwalk", ran=True, code=1, output="Traceback...\nOSError: no space left\n"), PNG)
        self.assertEqual(the_step(findings), "Binwalk: couldn't read the file (see below)")
        self.assertEqual(notes(findings), ["binwalk couldn't read the file: OSError: no space left"])

    def test_couldnt_be_started(self):
        findings = check_with(Result("binwalk", ran=True, output="could not start it: [WinError 2] not found"), PNG)
        self.assertEqual(the_step(findings), "Binwalk: skipped: binwalk couldn't be started (see below)")
        self.assertEqual([f.message for f in findings if f.kind is Kind.WARNING],
                         ["binwalk couldn't be started: could not start it: [WinError 2] not found"])


class WhereArchivesEnd(unittest.TestCase):
    """How the check works out where an archive ends, so a file stuck on after it is still found."""

    def test_a_compressed_stream_ends_where_its_data_does(self):
        note = b"a cover note\n" * 50
        for name, packed in (("gzip", gzip.compress(note, mtime=0)), ("bzip2", bz2.compress(note)),
                             ("xz", lzma.compress(note))):
            with self.subTest(name=name):
                finder = {"gzip": gzip_end, "bzip2": lambda d, c: stream_end(d, c, bz2.BZ2Decompressor),
                          "xz": lambda d, c: stream_end(d, c, lzma.LZMADecompressor)}[name]
                self.assertEqual(finder(packed + b"stuck on after", 1 << 20), len(packed))
                self.assertIsNone(finder(packed[:-5], 1 << 20), "cut short")
                self.assertIsNone(finder(packed, 100), "unpacks to more than the cap")

    def test_a_big_stream_is_unpacked_a_piece_at_a_time(self):
        packed = gzip.compress(bytes(30_000_000), mtime=0)   # 30 MB of zeros, about 30 KB packed
        self.assertEqual(gzip_end(packed + BZIP2, 50 << 20), len(packed))

    def test_a_tar_ends_after_its_last_member(self):
        tar = make_samples.tar_bytes({"note.txt": b"a note\n"})
        self.assertEqual(tar_end(tar), 1024, "one header block and one data block; only zeros follow")

    def test_a_7z_says_where_it_ends(self):
        self.assertEqual(sevenzip_end(SEVEN_ZIP + BZIP2), len(SEVEN_ZIP))
        self.assertIsNone(sevenzip_end(SEVEN_ZIP[:40]), "its last header would be past the end of the data")


class WhereItRuns(unittest.TestCase):
    def test_every_file_type(self):
        self.assertEqual(CHECK.types, ())

    def test_after_hidden_files_and_before_the_clues_in_both_profiles(self):
        for profile in ("quick", "full"):
            sequence = load_config()["sequence"]["default"][profile]
            self.assertLess(sequence.index("hidden_files"), sequence.index("binwalk"), profile)
            self.assertLess(sequence.index("archives"), sequence.index("binwalk"), profile)
            self.assertLess(sequence.index("binwalk"), sequence.index("passphrase_clues"), profile)

    def test_without_binwalk_a_scan_says_skipped_and_keeps_the_advice(self):
        with mock.patch.object(tools, "locate_all", lambda: fake_tools()):
            _, out, _ = run(PREFIX, sample("whole.png"))
        block = blocks(out)["whole.png"]
        self.assertIn("Binwalk: skipped: binwalk isn't installed", block)
        self.assertIn("Look for files hidden inside: binwalk", block)

    def test_the_advice_to_save_finds_with_binwalk_e_stays(self):
        # the hidden-files check's "binwalk -e" saves what it found to disk, which this check doesn't do
        _, out, _ = run(PREFIX, sample("zip_after_png.png"))
        self.assertIn("To save what was found inside to disk: binwalk -e", out)


@unittest.skipUnless(INSTALLED["binwalk"], "needs binwalk installed (here or in WSL)")
class RealBinwalk(unittest.TestCase):
    """The real program, here or inside WSL."""

    def test_a_bzip2_stream_in_the_middle_gives_its_flag(self):
        _, out, _ = run(PREFIX, sample("bzip2_inside.dat"))
        report = blocks(out)
        self.assertIn("binwalk: bzip2 compressed data, block size = 900k (at 0x190)", report["bzip2_inside.dat"])
        self.assertIn("[+] sample{bzip2_in_the_middle}", report["bzip2_inside_binwalk_0x190"])

    def test_a_bzip2_stream_after_a_gzip_gives_its_flag(self):
        _, out, _ = run(PREFIX, sample("bzip2_after_gzip.gz"))
        report = blocks(out)
        offset = len(make_samples.GZIP_COVER)
        self.assertIn(f"binwalk: bzip2 compressed data, block size = 900k (at 0x{offset:x})", report["bzip2_after_gzip.gz"])
        self.assertIn("[+] sample{bzip2_after_the_gzip}", report[f"bzip2_after_gzip_binwalk_0x{offset:x}"])

    def test_a_png_with_a_zip_after_it_has_nothing_new(self):
        _, out, _ = run(PREFIX, sample("zip_after_png.png"))
        self.assertIn("Binwalk: nothing new in its 4 finds", blocks(out)["zip_after_png.png"])

    def test_the_advice_to_run_it_by_hand_is_dropped_once_it_ran(self):
        _, out, _ = run(PREFIX, sample("whole.png"))
        self.assertNotIn("Look for files hidden inside: binwalk", out)


if __name__ == "__main__":
    unittest.main()
