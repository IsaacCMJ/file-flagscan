"""Tests for Step 16: files inside files, and data after a file's official end. Since Step 36, a
piece cut out stops where its file ends (PNG, JPEG, zip), and on a disk image the files the disk
image check scans aren't cut out again."""
import tempfile
import unittest
import zipfile
from pathlib import Path

import make_samples
from tests.helpers import blocks, run, sample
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
        self.assertEqual(hidden.piece(data, 10, "gif"), data[10:], "a kind without an end of its own")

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
