"""Tests for Step 16: files inside files, and data after a file's official end."""
import tempfile
import unittest
from pathlib import Path

import make_samples
from tests.helpers import blocks, run, sample
from toolkit.checks import hidden_files as hidden
from toolkit.checks import load_checks
from toolkit.model import Context, Kind, Target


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
        # two PNGs inside: the first one's copy runs on to the end of the file and so contains the
        # second, which must be reported by the outer file only
        data = make_samples.unreadable(100) + make_samples.png_bytes() + make_samples.unreadable(50) + make_samples.png_bytes()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "two.dat"
            path.write_bytes(data)
            _, out, _ = run("sample", path)
        self.assertEqual(out.count("PNG image found inside"), 2)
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


if __name__ == "__main__":
    unittest.main()
