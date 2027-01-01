"""Tests for Step 16: files inside files, and data after a file's official end. Since Step 36, a
piece cut out stops where its file ends (PNG, JPEG, zip), and on a disk image the files the disk
image check scans aren't cut out again; since Step 37, an archive piece stops where the archive
ends, or where unpacking stopped."""
import bz2
import gzip
import io
import lzma
import sqlite3
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import blocks, run, sample
from tests.test_archives import flags_in
from toolkit.checks import hidden_files as hidden
from toolkit.checks import load_checks
from toolkit.model import Context, Finding, Kind, Target


class WhereFilesEnd(unittest.TestCase):
    def test_png_ends_after_iend(self):
        png = make_samples.png_bytes()
        self.assertEqual(hidden.png_end(png), len(png))
        self.assertEqual(hidden.png_end(png + b"extra"), len(png))
        self.assertIsNone(hidden.png_end(png[:40]), "a PNG cut short has no end to find")

    def test_jpeg_ends_after_its_end_marker(self):
        jpeg = make_samples.jpeg_bytes()
        self.assertEqual(hidden.jpeg_end(jpeg), len(jpeg))
        self.assertEqual(hidden.jpeg_end(jpeg + b"\xff\xd9 more"), len(jpeg), "a later FF D9 in the extra data is not the end")

    def test_pdf_and_zip(self):
        pdf = make_samples.pdf_bytes()
        self.assertEqual(hidden.pdf_end(pdf), len(pdf) - 1, "just after %%EOF, before the final newline")
        archive = make_samples.zip_bytes({"a.txt": b"hello"})
        self.assertEqual(hidden.zip_end(archive), len(archive))


class AfterTheEnd(unittest.TestCase):
    def test_zip_after_png(self):
        _, out, _ = run("sample", sample("zip_after_png.png"))
        report = blocks(out)
        parent = report["zip_after_png.png"]
        self.assertRegex(parent, r"\[!\] \d+ bytes of extra data after the end of the PNG image, which is a ZIP archive")
        self.assertIn("[~] the extra data: zip_after_png_after_end.zip", parent)
        child = report["zip_after_png_after_end.zip"]
        self.assertIn("File type: ZIP archive", child)
        self.assertRegex(child, r"found inside: .*zip_after_png\.png, after the end, offset 0x[0-9a-f]+")

    def test_it_is_reported_once_not_also_as_a_file_inside(self):
        _, out, _ = run("sample", sample("zip_after_png.png"))
        self.assertNotIn("ZIP archive found inside", blocks(out)["zip_after_png.png"])

    def test_each_format(self):
        for name, description in (("text_after_png.png", "PNG image"), ("hint_after_jpeg.jpg", "JPEG image"),
                                  ("text_after_pdf.pdf", "PDF document"), ("text_after_zip.zip", "ZIP archive")):
            with self.subTest(sample=name):
                _, out, _ = run("sample", sample(name))
                self.assertIn(f"of extra data after the end of the {description}", out)

    def test_a_flag_shown_in_two_blocks_counts_once(self):
        _, out, _ = run("sample", sample("text_after_png.png"))
        self.assertEqual(out.count("[+] sample{after_the_png_end}"), 2, "in the PNG's block and in the extra data's block")
        self.assertIn("1 file scanned, 1 flag", out.splitlines())   # not the last line since Step 34

    def test_complete_files_get_no_warning(self):
        _, out, _ = run("sample", sample("whole.png"), sample("whole.jpg"), sample("bundle.zip"), sample("paper.pdf"))
        self.assertNotIn("[!]", out)
        self.assertNotIn("extra data", out)
        self.assertNotIn("found inside\n", out)   # the "X found inside" warning; a zip's own files are a different line

    def test_padding_after_the_end_is_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            padded = Path(folder) / "padded.png"
            padded.write_bytes(make_samples.png_bytes() + b"\x00" * 64 + b"\n")
            _, out, _ = run("sample", padded)
        self.assertNotIn("extra data", out)


class FilesInside(unittest.TestCase):
    def test_png_in_the_middle_of_other_data(self):
        _, out, _ = run("sample", sample("png_inside.dat"))
        report = blocks(out)
        self.assertIn("[!] PNG image found inside\n      found in: offset 0x12c", report["png_inside.dat"])
        self.assertIn("File type: PNG image", report["png_inside_0x12c.png"])
        self.assertIn("binwalk -e", report["png_inside.dat"])

    def test_a_found_file_is_not_searched_again(self):
        # two PDFs inside: the first one's copy runs on to the end of the file (a PDF piece has no
        # end of its own, Step 36) and so contains the second, which must be reported by the outer file only
        second = make_samples.pdf_bytes().replace(b"1.4", b"1.7")
        data = make_samples.unreadable(100) + make_samples.pdf_bytes() + make_samples.unreadable(50) + second
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "two.dat"
            path.write_bytes(data)
            _, out, _ = run("sample", path)
        self.assertEqual(out.count("PDF document found inside"), 2)
        self.assertEqual(len(blocks(out)), 3)

    def test_short_signatures_are_not_trusted_inside(self):
        data = make_samples.unreadable(100) + b"BM" + make_samples.unreadable(100) + b"MZ" + make_samples.unreadable(100)
        findings = load_checks()["hidden_files"].run(Target("f.dat", data), Context(prefix="sample", config={}))
        self.assertEqual(findings, [])

    def test_archives_are_left_to_the_archives_check(self):
        # a zip holding a stored PNG has a PNG signature inside it, and that is not a hidden file
        archive = make_samples.zip_bytes({"pic.png": make_samples.png_bytes()})
        findings = load_checks()["hidden_files"].run(Target("a.zip", archive), Context(prefix="sample", config={}))
        self.assertEqual(findings, [])

    def test_limit_on_how_many_are_followed(self):
        data = make_samples.unreadable(50) + (make_samples.png_bytes() + make_samples.unreadable(10)) * 6
        context = Context(prefix="sample", config={"limits": {"hidden": 4}})
        findings = load_checks()["hidden_files"].run(Target("many.dat", data), context)
        self.assertEqual(sum(1 for f in findings if f.kind is Kind.DATA), 4)
        self.assertIn("2 more signatures inside were not followed", [f.message for f in findings if f.kind is Kind.NOTE][0])



def pieces(data, context=None):
    """What the hidden-files check cut out of `data`, as bytes."""
    findings = load_checks()["hidden_files"].run(Target("f.dat", data), context or Context(prefix="sample", config={}))
    return [finding.data.data for finding in findings if finding.kind is Kind.DATA]


class PieceEnds(unittest.TestCase):
    """A piece stops where its file really ends (Step 36), in every kind of file."""

    def test_a_png(self):
        png = make_samples.png_bytes()
        self.assertEqual(pieces(make_samples.unreadable(100) + png + make_samples.unreadable(5000)), [png])

    def test_a_jpeg(self):
        jpeg = make_samples.jpeg_bytes()
        self.assertEqual(pieces(make_samples.unreadable(100) + jpeg + make_samples.unreadable(300)), [jpeg])

    def test_a_zip_with_another_after_it(self):
        # the last end record in the data is the second zip's: the first zip's own one is the one
        # whose list of members ends right before it
        first = make_samples.zip_bytes({"a.txt": b"first\n"})
        second = make_samples.zip_bytes({"b.txt": b"second\n"})
        data = make_samples.unreadable(100) + first + make_samples.unreadable(300) + second + make_samples.unreadable(50)
        self.assertEqual(pieces(data), [first, second])

    def test_a_pdf_still_runs_to_the_end(self):
        # an edited PDF has an %%EOF for each save, so the first one isn't its end
        tail = make_samples.pdf_bytes() + make_samples.unreadable(300)
        self.assertEqual(pieces(make_samples.unreadable(100) + tail), [tail])

    def test_a_damaged_png_runs_to_the_end(self):
        broken = make_samples.png_bytes()[:-12] + make_samples.unreadable(300)   # its IEND is gone
        self.assertEqual(pieces(make_samples.unreadable(100) + broken), [broken])

    def test_a_big_file_is_looked_through_a_step_at_a_time(self):
        big = make_samples.png_bytes(extra=make_samples.text_chunk(b"Comment", b"x" * 1_500_000))   # past the first megabyte
        data = make_samples.unreadable(10) + big + make_samples.unreadable(100)
        self.assertEqual(hidden.piece(data, 10, "png"), big)
        self.assertEqual(hidden.piece(data, 10, "rar"), data[10:], "a kind without an end of its own")

    def test_a_zip_cut_from_a_big_file_can_be_opened(self):
        # Python can't open a zip followed by more than 64 KB: cut to the end of the file, this one
        # couldn't be opened, and its flag was missed
        archive = make_samples.zip_bytes({"flag.txt": b"sample{cut_where_the_zip_ends}\n"}, zipfile.ZIP_DEFLATED)
        data = make_samples.unreadable(100) + archive + make_samples.unreadable(70000)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "blob.dat"
            path.write_bytes(data)
            _, out, _ = run("sample", path)
        self.assertIn("[+] sample{cut_where_the_zip_ends}", out)
        self.assertNotIn("can't be opened", out)


class ArchivePieceEnds(unittest.TestCase):
    """An archive piece stops where the archive ends (Step 37). A gzip has no end marker, so it is
    unpacked to find it; one whose end isn't found stops where unpacking stopped (Isaac's choice)."""

    NOTE = b"a note squeezed for Step 37\n" * 40

    def test_a_gzip_stops_where_it_ends(self):
        packed = gzip.compress(self.NOTE, mtime=0)
        self.assertEqual(pieces(make_samples.unreadable(100) + packed + make_samples.unreadable(5000)), [packed])

    def test_done_when_the_sample_is_cut_out_as_its_gzip(self):
        # Step 37's "done when": a gzip carved out of other data is exactly that gzip
        self.assertEqual(pieces(Path(sample("gzip_inside.dat")).read_bytes()), [make_samples.GZIP_INSIDE])
        _, out, _ = run("sample", sample("gzip_inside.dat"), "--no-tools")
        self.assertEqual(flags_in(blocks(out)["gzip_inside_0x12c"]), ["sample{gzip_cut_where_it_ends}"])

    def test_a_gzip_of_two_members_ends_after_the_first(self):
        # each member has its own signature, so the second is a piece of its own
        first, second = gzip.compress(b"first\n", mtime=0), gzip.compress(b"second\n", mtime=0)
        data = make_samples.unreadable(100) + first + second + make_samples.unreadable(50)
        self.assertEqual(pieces(data), [first, second])

    def test_a_7z_stops_where_it_ends(self):
        # its first 32 bytes say where its last header starts (20 bytes on) and how long it is (10 bytes)
        seven = (b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(4) + struct.pack("<QQ", 20, 10) + bytes(4)
                 + make_samples.unreadable(30))
        self.assertEqual(pieces(make_samples.unreadable(100) + seven + make_samples.unreadable(300)), [seven])
        self.assertEqual(pieces(make_samples.unreadable(100) + seven[:40]), [seven[:40]],
                         "its last header would be past the end of the data: to the end, where reading stopped")

    def test_a_damaged_gzip_stops_where_unpacking_stopped(self):
        packed = gzip.compress(self.NOTE, mtime=0)
        broken = packed[:10] + b"\x07" + packed[11:]   # its first block says it is of a type that doesn't exist
        self.assertEqual(pieces(make_samples.unreadable(100) + broken + make_samples.unreadable(500)), [broken[:11]],
                         "just after the byte where the damage showed")

    def test_a_gzip_whose_checksum_is_wrong_keeps_its_length(self):
        packed = gzip.compress(self.NOTE, mtime=0)
        edited = packed[:-8] + bytes(4) + packed[-4:]   # its CRC32, then the 4 bytes of its length
        self.assertEqual(pieces(make_samples.unreadable(100) + edited + make_samples.unreadable(500)), [edited])

    def test_a_gzip_cut_short_runs_to_the_end(self):
        packed = gzip.compress(self.NOTE, mtime=0)[:-10]
        self.assertEqual(pieces(make_samples.unreadable(100) + packed), [packed])

    def test_a_gzip_that_unpacks_to_too_much_stops_where_the_limit_was_met(self):
        bomb = gzip.compress(bytes(3 << 20), mtime=0)   # 3 MB of zeros, a few KB packed
        with mock.patch.object(hidden, "UNPACK_FOR_END", 1 << 20):
            [cut] = pieces(make_samples.unreadable(100) + bomb + make_samples.unreadable(50))
        self.assertTrue(bomb.startswith(cut) and len(cut) < len(bomb))
        self.assertGreater(len(zlib.decompressobj(31).decompress(cut)), 1 << 20, "more than the limit came out")

    def test_a_chance_signature_in_random_data_is_cut_short(self):
        # gzip's 4 signature bytes turn up by chance in big random or compressed data: unpacking what
        # follows them fails within a few bytes, so the piece is that small, not the rest of the file
        data = make_samples.unreadable(100) + b"\x1f\x8b\x08\x00" + make_samples.unreadable(100000)
        [cut] = pieces(data)
        self.assertLess(len(cut), 1000)

    def test_the_captures_broken_gzip(self):
        # the gzip downloaded in capture_traffic.pcapng is broken up by packet headers: unpacking it
        # stops at its checksum, 33 bytes in, so the piece is 37 bytes, not the 15,273 to the end
        data = Path(sample("capture_traffic.pcapng")).read_bytes()
        self.assertEqual(len(hidden.piece(data, 0x737, "gz")), 37)

    def test_bzip2_and_xz(self):
        for name, packed, make in (("bz2", bz2.compress(self.NOTE), bz2.BZ2Decompressor),
                                   ("xz", lzma.compress(self.NOTE), lzma.LZMADecompressor)):
            with self.subTest(name=name):
                data = make_samples.unreadable(10) + packed + make_samples.unreadable(300)
                self.assertEqual(hidden.piece(data, 10, name), packed)
                self.assertEqual(hidden.stream_stop(packed[:-3], make), len(packed) - 3, "cut short: to the end")
                broken = bytearray(packed)
                broken[len(broken) // 2] ^= 0xFF
                self.assertLess(hidden.stream_stop(bytes(broken) + make_samples.unreadable(5000), make), len(packed) + 5000)

    def test_a_tar_stops_after_its_last_member(self):
        tar = make_samples.tar_bytes({"note.txt": b"a note\n"})
        self.assertEqual(hidden.piece(b"x" * 7 + tar + b"more", 7, "tar"), tar[:1024],
                         "one header block and one data block: GNU tar reads it without the zeros after them")
        self.assertEqual(len(hidden.piece(b"x" * 7 + b"\x01" * 600, 7, "tar")), 512,
                         "a first header that can't be read: its block")

    def test_other_kinds_still_run_to_the_end(self):
        data = b"x" * 7 + b"Rar!\x1a\x07\x00" + make_samples.unreadable(300)   # a GIF stopped in Step 41, an ELF in 42
        self.assertEqual(hidden.piece(data, 7, "rar"), data[7:])


def gif_bytes(pictures=1, comment=b"", local=False):
    """A GIF of 1 x 1 pixel built by hand (Step 41): a 2-colour table, a comment in sub-blocks of up to
    255 bytes, and for each picture a timing block, then the picture, with a colour table of its own
    when `local`."""
    out = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) + b"\x00\x00\x00\xff\xff\xff"
    if comment:
        parts = [comment[at:at + 255] for at in range(0, len(comment), 255)]
        out += b"\x21\xfe" + b"".join(bytes([len(part)]) + part for part in parts) + b"\x00"
    for _ in range(pictures):
        out += b"\x21\xf9\x04\x00\x0a\x00\x00\x00"   # 0.1 s a picture
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0x80 if local else 0)
        out += (b"\xff\x00\x00\x00\xff\x00" if local else b"") + b"\x02\x02\x44\x01\x00"   # its one pixel
    return out + b"\x3b"


class GifPieceEnds(unittest.TestCase):
    """A GIF piece stops after its trailer, found by walking its blocks, or just after the byte where its
    blocks stopped adding up (Step 41). Before, it ran to the end of the file it was cut from: on the 210
    MB test disk, three pieces cut at "GIF87a" and "GIF89a" in documentation, of 155 MB each."""

    def test_a_gif_stops_at_its_end(self):
        for gif in (gif_bytes(), gif_bytes(pictures=3, comment=b"a comment", local=True),
                    gif_bytes(comment=b"x" * 1000)):
            with self.subTest(size=len(gif)):
                self.assertEqual(hidden.gif_end(gif + make_samples.unreadable(300)), len(gif))
                self.assertEqual(pieces(make_samples.unreadable(100) + gif + make_samples.unreadable(300)), [gif])

    def test_a_gif_python_draws(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow isn't installed")
        frames = [Image.new("RGB", (30, 20), colour) for colour in ("red", "green", "blue")]
        saved = io.BytesIO()
        frames[0].save(saved, "GIF", save_all=True, append_images=frames[1:], loop=0, comment=b"made by Pillow")
        gif = saved.getvalue()
        self.assertEqual(Image.open(io.BytesIO(gif)).n_frames, 3)
        self.assertEqual(hidden.piece(b"x" * 9 + gif + b"\x00" * 500, 9, "gif"), gif)

    def test_the_gif_built_by_hand_opens(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow isn't installed")
        with Image.open(io.BytesIO(gif_bytes(pictures=2, local=True))) as picture:
            self.assertEqual((picture.size, picture.n_frames), ((1, 1), 2))

    def test_a_big_gif_is_looked_through_a_step_at_a_time(self):
        gif = gif_bytes(comment=b"y" * 1_500_000)   # past the first megabyte
        self.assertEqual(hidden.piece(make_samples.unreadable(10) + gif + make_samples.unreadable(100), 10, "gif"), gif)

    def test_a_cut_short_gif_runs_to_the_end(self):
        gif = gif_bytes(pictures=2)
        for short in (gif[:-1], gif[:20], gif[:8]):   # no trailer; in the middle of a block; in the header
            with self.subTest(size=len(short)):
                self.assertIsNone(hidden.gif_end(short))
                self.assertEqual(hidden.gif_walk(short), (len(short), "short"))
                self.assertEqual(hidden.piece(b"x" * 5 + short, 5, "gif"), short)

    def test_a_broken_gif_stops_where_its_blocks_stop_adding_up(self):
        gif = gif_bytes(pictures=2)
        broken = gif[:19] + b"\x99" + gif[20:]   # no block starts with 99 (the first comes after the colour table)
        self.assertIsNone(hidden.gif_end(broken))
        self.assertEqual(hidden.piece(b"x" * 5 + broken + make_samples.unreadable(300), 5, "gif"), broken[:20])
        self.assertIsNone(hidden.gif_end(b"GIF90a" + gif[6:]), "not a GIF")

    def test_text_that_mentions_gif89a_gives_a_small_piece(self):
        # what binwalk took for GIFs on the test disk: "GIF89a" in documentation
        text = b"<li>Added support for GIF89a)\n<li>Added the ability to read files " * 2000
        at = text.index(b"GIF89a")
        self.assertEqual(hidden.gif_walk(text[at:]), (14, "broken"))
        self.assertEqual(hidden.piece(text, at, "gif"), text[at:at + 14])

    def test_the_block_shows_just_the_gif(self):
        gif = gif_bytes(comment=b"made by hand")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "holds_a_gif.dat"
            path.write_bytes(make_samples.unreadable(300) + gif + make_samples.unreadable(5000))
            _, out, _ = run("sample", path, "--no-tools")
        self.assertTrue(blocks(out)["holds_a_gif_0x12c.gif"].startswith(f"[holds_a_gif_0x12c.gif] {len(gif)} bytes"))


def elf_bytes(wide=True, little=True):
    """A small ELF built by hand (Step 42): its header, one segment, and four sections (the empty one,
    code, one that takes no room in the file, and the section names), the table of sections last."""
    order = "<" if little else ">"
    code, names = b"\x90" * 40, b"\x00.text\x00.bss\x00.shstrtab\x00"
    header_size, segment_size, section_size = (64, 56, 64) if wide else (52, 32, 40)
    code_at = header_size + segment_size
    names_at = code_at + len(code)
    table_at = names_at + len(names)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if little else 2, 1]) + bytes(9)
    if wide:
        header = ident + struct.pack(order + "HHIQQQIHHHHHH", 2, 62, 1, 0x401000, header_size, table_at, 0,
                                     header_size, segment_size, 1, section_size, 4, 3)
        segment = struct.pack(order + "IIQQQQQQ", 1, 5, code_at, 0x401000, 0x401000, len(code), len(code), 0x1000)
        def section(name, kind, offset, size):
            return struct.pack(order + "IIQQQQIIQQ", name, kind, 0, 0, offset, size, 0, 0, 1, 0)
    else:
        header = ident + struct.pack(order + "HHIIIIIHHHHHH", 2, 3, 1, 0x8049000, header_size, table_at, 0,
                                     header_size, segment_size, 1, section_size, 4, 3)
        segment = struct.pack(order + "IIIIIIII", 1, code_at, 0x8049000, 0x8049000, len(code), len(code), 5, 0x1000)
        def section(name, kind, offset, size):
            return struct.pack(order + "IIIIIIIIII", name, kind, 0, 0, offset, size, 0, 0, 1, 0)
    sections = (section(0, 0, 0, 0) + section(1, 1, code_at, len(code))
                + section(7, 8, names_at, 1 << 20)   # .bss: a megabyte in memory, nothing in the file
                + section(12, 3, names_at, len(names)))
    return header + segment + code + names + sections


class ElfAndSqlitePieceEnds(unittest.TestCase):
    """An ELF program and an SQLite database stop where their own header says (Step 42). Before, they ran
    to the end of the file they were cut from: on a Linux disk image, every program in a file the disk
    check didn't scan."""

    def test_an_elf_stops_at_its_end(self):
        for wide in (True, False):
            for little in (True, False):
                with self.subTest(wide=wide, little=little):
                    program = elf_bytes(wide, little)
                    self.assertEqual(hidden.elf_end(program + make_samples.unreadable(300)), len(program))
                    self.assertEqual(pieces(make_samples.unreadable(100) + program + make_samples.unreadable(300)),
                                     [program])

    def test_a_real_program(self):
        path = Path("/bin/true")   # in WSL or Linux
        if not path.exists():
            self.skipTest("no /bin/true here")
        program = path.read_bytes()
        self.assertEqual(hidden.elf_end(program + b"\x00" * 4096), len(program))

    def test_a_cut_short_elf_runs_to_the_end(self):
        program = elf_bytes()
        for short in (program[:-1], program[:70], program[:40]):   # its last byte gone; the tables gone; the header cut
            with self.subTest(size=len(short)):
                self.assertIsNone(hidden.elf_end(short))
                self.assertEqual(hidden.piece(b"x" * 5 + short, 5, "elf"), short)

    def test_an_elf_header_that_cant_be_gives_a_small_piece(self):
        program = elf_bytes()
        wrong = program[:52] + b"\x00\x01" + program[54:]   # a header size of 256
        self.assertEqual(hidden.elf_walk(wrong), (64, "broken"))
        self.assertEqual(hidden.piece(b"x" * 5 + wrong + make_samples.unreadable(300), 5, "elf"), wrong[:64])
        chance = b"\x7fELF" + make_samples.unreadable(300)   # four bytes met by chance
        self.assertLessEqual(len(hidden.piece(b"x" * 5 + chance, 5, "elf")), 64)

    def test_an_sqlite_database_stops_at_its_end(self):
        with tempfile.TemporaryDirectory() as folder:
            name = Path(folder) / "notes.db"
            database = sqlite3.connect(name)
            with database:
                database.execute("create table notes (body text)")
                database.executemany("insert into notes values (?)", [(f"note {number} " * 20,) for number in range(500)])
            database.close()
            stored = name.read_bytes()
        self.assertGreater(len(stored), 4096)
        self.assertEqual(hidden.sqlite_end(stored + make_samples.unreadable(300)), len(stored))
        self.assertEqual(pieces(make_samples.unreadable(100) + stored + make_samples.unreadable(300)), [stored])
        self.assertIsNone(hidden.sqlite_end(stored[:-1]), "cut short")
        disagree = stored[:92] + bytes([stored[92] ^ 1]) + stored[93:]
        self.assertIsNone(hidden.sqlite_end(disagree), "the page count isn't kept right: no end")
        self.assertEqual(hidden.piece(b"x" * 5 + disagree + b"y" * 300, 5, "sqlite"), disagree + b"y" * 300,
                         "so it runs to the end, as before")

    def test_sqlites_own_text_in_a_program_gives_a_small_piece(self):
        # libsqlite3 holds the text "SQLite format 3" and its zero byte; what follows isn't a page size
        held = b"\x7fELF..." + b"SQLite format 3\x00" + b"\x03\x07%s: not a database" + make_samples.unreadable(300)
        at = held.index(b"SQLite")
        self.assertEqual(hidden.sqlite_walk(held[at:]), (18, "broken"))
        self.assertEqual(hidden.piece(held, at, "sqlite"), held[at:at + 18])


def on_disk(image, files):
    """The hidden-files check on a disk image whose disk image check handed over `files` ({name: bytes})."""
    target = Target("disk.img", image)
    found = tuple((target, Finding(Kind.DATA, f"inside: {name}", check="disk_image", data=Target(name, data)))
                  for name, data in files.items())
    return load_checks()["hidden_files"].run(target, Context(prefix="sample", config={}, found=found))


def disk(*placed, size=128 * 512):
    """A disk image of zeros with each (offset, bytes) written in."""
    image = bytearray(size)
    for offset, data in placed:
        image[offset:offset + len(data)] = data
    return bytes(image)


def messages(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


class FilesOnADisk(unittest.TestCase):
    """The files the disk image check scans itself aren't cut out again (Step 36)."""

    CAT = make_samples.png_bytes(16, 16)
    LOOSE = make_samples.png_bytes(8, 8)   # in free space: only cutting it out finds it

    def test_a_file_on_the_disk_is_named_not_cut_out(self):
        findings = on_disk(disk((0x2000, self.CAT), (0x4064, self.LOOSE)), {"/photos/cat.png": self.CAT})
        self.assertEqual(messages(findings, Kind.STEP), ["Hidden files: 1 file inside, 1 skipped (see below)"])
        self.assertEqual(messages(findings, Kind.NOTE), ["1 file inside is a file the disk image check scans itself, "
                                                         "so it isn't cut out again: /photos/cat.png (offset 0x2000)"])
        self.assertEqual([finding.where for finding in findings if finding.kind is Kind.WARNING], ["offset 0x4064"])
        self.assertEqual([finding.data.data for finding in findings if finding.kind is Kind.DATA], [self.LOOSE])

    def test_only_a_match_of_the_whole_file_counts(self):
        # the copy on the disk ends differently: what's in the image isn't the file that was scanned
        findings = on_disk(disk((0x2000, self.CAT + b"sample{the_disk_differs}")), {"/photos/cat.png": self.CAT + b"other"})
        self.assertEqual(messages(findings, Kind.STEP), ["Hidden files: 1 file inside (see below)"])

    def test_a_signature_inside_one_of_the_files(self):
        report = make_samples.unreadable(600) + self.CAT + make_samples.unreadable(50)
        findings = on_disk(disk((0x1000, report)), {"/docs/report.bin": report})
        self.assertEqual(messages(findings, Kind.NOTE), ["1 file inside is in a file the disk image check scans itself, "
                                                         "so it isn't cut out again: /docs/report.bin (offset 0x1258)"])

    def test_several_in_one_file_are_counted_with_the_first(self):
        notes = make_samples.zip_bytes({"a.txt": b"one\n", "b.txt": b"two\n"})
        findings = on_disk(disk((0x2000, notes)), {"/docs/notes.zip": notes})
        self.assertEqual(messages(findings, Kind.STEP), ["Hidden files: 2 skipped (see below)"])
        self.assertEqual(messages(findings, Kind.NOTE), ["2 files inside are in files the disk image check scans itself, "
                                                         "so they aren't cut out again: /docs/notes.zip "
                                                         "(2 signatures, the first at offset 0x2000)"])

    def test_after_ten_files_the_rest_are_counted(self):
        files = {f"/p{number:02}.png": make_samples.png_bytes(number + 1, 4) for number in range(12)}
        image = disk(*((512 * (2 + 2 * number), data) for number, data in enumerate(files.values())))
        note, = messages(on_disk(image, files), Kind.NOTE)
        self.assertTrue(note.startswith("12 files inside are files the disk image check scans itself, so they aren't "
                                        "cut out again: /p00.png (offset 0x400), /p01.png (offset 0x800)"), note)
        self.assertTrue(note.endswith("/p09.png (offset 0x2800) and 2 more"), note)

    def test_without_the_disk_check_each_is_cut_out_as_before(self):
        findings = on_disk(disk((0x2000, self.CAT), (0x4064, self.LOOSE)), {})
        self.assertEqual(messages(findings, Kind.STEP), ["Hidden files: 2 files inside (see below)"])


if __name__ == "__main__":
    unittest.main()
