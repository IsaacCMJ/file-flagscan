"""Tests for Step 14: wrong extensions, broken headers, and the stricter signatures.

That every sample reports its real type is already checked in test_flagscan.
"""
import tempfile
import unittest
from pathlib import Path

import make_samples
from tests.helpers import SAMPLES, blocks, run, sample
from toolkit.checks.broken_header import repair
from toolkit.filetype import identify, type_for_extension


class WrongExtension(unittest.TestCase):
    def test_png_named_txt_gets_a_warning_and_advice(self):
        _, out, _ = run("sample", sample("png_named.txt"))
        block = blocks(out)["png_named.txt"]
        self.assertIn("[!] named .txt but the content is: PNG image", block)
        self.assertIn("1. Make a copy named png_named.png and open it as a PNG image", block,
                      "advice about what the tool saw comes before the general list")

    def test_text_named_png(self):
        _, out, _ = run("sample", sample("text_named.png"))
        self.assertIn("[!] named .png but the content is: text", out)

    def test_a_fitting_name_gets_no_warning(self):
        _, out, _ = run("sample", sample("whole.png"), sample("photo.jpg"), sample("notes.gz"), sample("plain_flag.txt"))
        # no wrong-extension warning. (photo.jpg is a JPEG start plus random bytes, which the JPEG
        # segments check, since Step 23, rightly calls damaged; that warning isn't about its name)
        self.assertNotIn("[!] named", out)

    def test_an_extension_the_tool_doesnt_know_says_nothing(self):
        _, out, _ = run("sample", sample("binary_flag.dat"), sample("noise.dat"))
        self.assertNotIn("[!]", out)

    def test_unrecognised_content_under_a_known_name(self):
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / "fake.png"
            fake.write_bytes(make_samples.noise(300))
            _, out, _ = run("sample", fake)
        self.assertIn("[!] named .png but it doesn't start like a PNG image", out)

    def test_extension_lookup(self):
        self.assertEqual(type_for_extension("photo.JPEG"), "jpg")
        self.assertEqual(type_for_extension("report.docx"), "zip", "a Word file really is a zip")
        self.assertIsNone(type_for_extension("no_extension"))
        self.assertIsNone(type_for_extension("thing.xyz"))


class BrokenHeader(unittest.TestCase):
    def check_repair(self, name, repaired_name, description, good_start):
        saved = Path(SAMPLES) / repaired_name
        saved.unlink(missing_ok=True)
        _, out, _ = run("sample", sample(name))
        report = blocks(out)
        self.assertIn(f"[!] this is a {description} with a broken header", report[name])
        self.assertIn(f"should start {good_start.hex(' ')}", report[name])
        self.assertIn(f"[~] repaired copy: {repaired_name}", report[name])
        self.assertIn("[*] saved: ", report[name])
        # the repaired copy is scanned as its own block, and now it is recognised
        self.assertIn(f"File type: {description}", report[repaired_name])
        self.assertIn(f"found inside: {sample(name)}, header repaired", report[repaired_name])
        # and it was really written to disk, beside the original, with the right first bytes
        self.assertTrue(saved.read_bytes().startswith(good_start))
        self.assertEqual(identify(saved.read_bytes())[1], description)

    def test_png(self):
        self.check_repair("broken_header.png", "broken_header.repaired.png", "PNG image", b"\x89PNG\r\n\x1a\n")

    def test_jpeg(self):
        self.check_repair("broken_header.jpg", "broken_header.repaired.jpg", "JPEG image", b"\xff\xd8\xff\xe0")

    def test_the_summary_counts_only_the_file_you_passed_in(self):
        _, out, _ = run("sample", sample("broken_header.png"))
        self.assertTrue(out.strip().endswith("1 file scanned, no flags"))

    def test_a_healthy_or_unrelated_file_is_not_repaired(self):
        self.assertIsNone(repair(make_samples.PNG_START + b"rest"))
        self.assertIsNone(repair(make_samples.noise(300)))
        self.assertIsNone(repair(b""))


class StricterSignatures(unittest.TestCase):
    """Short signatures need a second piece of evidence, or ordinary text would match them."""

    def test_text_starting_with_bm_or_mz_is_still_text(self):
        self.assertEqual(identify(b"BMW is a car maker, not a bitmap image at all")[0], "text")
        self.assertEqual(identify(b"MZ is how a Windows program starts, but this is a sentence" * 2)[0], "text")

    def test_tar_is_found_by_its_late_signature(self):
        tar = next(s for s in make_samples.SAMPLES if s.name == "pack.tar").data
        self.assertEqual(tar[257:262], b"ustar")
        self.assertEqual(identify(tar)[0], "tar")

    def test_every_new_type_has_next_actions_in_the_config(self):
        from toolkit.config import load_config
        from toolkit.filetype import DESCRIPTIONS
        actions = load_config()["next_actions"]
        for key in DESCRIPTIONS:
            self.assertIn(key, actions, f"no next actions for {key} in flagscan.toml")


if __name__ == "__main__":
    unittest.main()
