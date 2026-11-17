"""Tests for Phase 4: PNG. Step 18 covers the chunk walk, Step 19 the edited size."""
import struct
import time
import unittest
from pathlib import Path

import make_samples
from tests.helpers import SAMPLES, blocks, run, sample
from toolkit.checks import png_chunks


def block_of(name):
    _, out, _ = run("sample", sample(name))
    return blocks(out)[name]


class ReadingChunks(unittest.TestCase):
    def test_a_complete_png(self):
        chunks, stopped_at = png_chunks.read_chunks(make_samples.png_bytes())
        self.assertEqual([name for _, name, _, _ in chunks], [b"IHDR", b"IDAT", b"IEND"])
        self.assertTrue(all(ok for _, _, _, ok in chunks))
        self.assertIsNone(stopped_at)
        self.assertEqual(chunks[0][0], 8, "the first chunk starts right after the 8 magic bytes")

    def test_a_png_cut_short(self):
        chunks, stopped_at = png_chunks.read_chunks(make_samples.png_bytes()[:50])
        self.assertEqual([name for _, name, _, _ in chunks], [b"IHDR"])
        self.assertEqual(stopped_at, 33)

    def test_reading_stops_at_iend(self):
        chunks, stopped_at = png_chunks.read_chunks(make_samples.png_bytes() + b"anything after the end")
        self.assertEqual(chunks[-1][1], b"IEND")
        self.assertIsNone(stopped_at)

    def test_runs_of_the_same_chunk_are_counted(self):
        chunks = [(0, name, b"", True) for name in (b"IHDR", b"IDAT", b"IDAT", b"IDAT", b"IEND")]
        self.assertEqual(png_chunks._summary(chunks), "IHDR, IDAT x3, IEND")

    def test_the_three_kinds_of_text_chunk(self):
        for chunk, expected in ((make_samples.text_chunk(b"K", b"plain"), (b"K", b"plain", False)),
                                (make_samples.compressed_text_chunk(b"K", b"squeezed"), (b"K", b"squeezed", True)),
                                (make_samples.international_text_chunk(b"K", b"wide"), (b"K", b"wide", False))):
            name, body = chunk[4:8], chunk[8:-4]
            self.assertEqual(png_chunks.read_text_chunk(name, body), expected)


class InTheReport(unittest.TestCase):
    def test_summary_line(self):
        self.assertIn("[*] 16 x 16 pixels, chunks: IHDR, IDAT, IEND", block_of("whole.png"))

    def test_a_normal_png_gets_no_warning(self):
        self.assertNotIn("[!]", block_of("whole.png"))

    def test_text_chunk_is_shown_with_its_position(self):
        block = block_of("png_itxt_hint.png")
        self.assertIn("[*] text chunk Description: the password is in the blue pixels\n"
                      "      found in: iTXt chunk at offset 0x21", block)

    def test_flag_in_a_text_chunk_says_which_chunk(self):
        self.assertIn("[+] sample{in_a_png_comment}\n      found in: text chunk 'Comment', via base64",
                      block_of("png_comment_base64.png"))

    def test_a_flag_reached_by_two_checks_is_shown_once(self):
        # the comment is also a readable string in the file, so the strings check reaches the same flag
        self.assertEqual(block_of("png_comment_base64.png").count("[+] sample{in_a_png_comment}"), 1)

    def test_compressed_text_chunk(self):
        self.assertIn("[+] sample{in_compressed_text}\n      found in: text chunk 'Comment', via compressed text",
                      block_of("png_compressed_text.png"))

    def test_made_up_chunk_is_warned_about_and_scanned(self):
        _, out, _ = run("sample", sample("png_made_up_chunk.png"))
        report = blocks(out)
        self.assertIn("[!] made-up chunk seCr", report["png_made_up_chunk.png"])
        self.assertIn("[~] the chunk's contents: png_made_up_chunk_chunk_seCr.zip", report["png_made_up_chunk.png"])
        self.assertIn("[*] ZIP archive", report["png_made_up_chunk_chunk_seCr.zip"])
        self.assertIn("[+] sample{in_a_made_up_chunk}", report["hidden.txt"])

    def test_edited_chunk(self):
        self.assertIn("[!] the tEXt chunk's checksum is wrong: it was edited after the file was made",
                      block_of("png_edited_chunk.png"))

    def test_edited_height(self):
        block = block_of("png_edited_height.png")
        self.assertIn("[!] the IHDR chunk's checksum is wrong: the width or height was probably edited", block)
        # since Step 19 the tool repairs it, so the "fix it by hand" advice is dropped
        self.assertNotIn("The picture's size was probably edited", block)

    def test_damaged_png(self):
        self.assertIn("[!] the chunks can't be followed any further: the PNG is cut short or damaged",
                      block_of("picture.png"))


class EditedSize(unittest.TestCase):
    """Step 19: the real width or height is recovered from the IHDR checksum and a repaired copy saved."""

    def check_repair(self, name, real, shown):
        repaired_name = name.rsplit(".", 1)[0] + ".fixed_size.png"
        saved = Path(SAMPLES) / repaired_name
        saved.unlink(missing_ok=True)
        _, out, _ = run("sample", sample(name))
        report = blocks(out)
        self.assertIn(f"[!] the checksum matches {real[0]} x {real[1]}, but the file says {shown[0]} x {shown[1]}",
                      report[name])
        self.assertIn(f"1. Open the repaired copy and look at the part that was hidden: {repaired_name}", report[name])
        # the repaired copy is scanned as its own block, and now its checksum fits
        self.assertIn(f"[*] {real[0]} x {real[1]} pixels", report[repaired_name])
        self.assertNotIn("checksum is wrong", report[repaired_name])
        # and it was written beside the original
        self.assertEqual(struct.unpack(">II", saved.read_bytes()[16:24]), real)

    def test_height(self):
        self.check_repair("png_edited_height.png", (16, 32), (16, 16))

    def test_width(self):
        self.check_repair("png_edited_width.png", (24, 16), (12, 16))

    def test_no_size_fits(self):
        block = block_of("png_bad_checksum.png")
        self.assertIn("[!] no width or height up to 10,000 fits the IHDR checksum", block)
        self.assertIn("try larger heights by hand in a hex editor", block)
        self.assertNotIn("[~]", block)

    def test_a_healthy_png_is_left_alone(self):
        from toolkit.checks import load_checks
        from toolkit.model import Context, Target
        findings = load_checks()["png_size"].run(Target("ok.png", make_samples.png_bytes()), Context("sample", {}))
        self.assertEqual(findings, [])

    def test_search_is_quick(self):
        started = time.perf_counter()
        block_of("png_bad_checksum.png")   # the worst case: every height and width tried, none fits
        self.assertLess(time.perf_counter() - started, 3.0)


class Advice(unittest.TestCase):
    def test_pngcheck_advice_is_dropped_but_the_rest_stays(self):
        block = block_of("whole.png")
        self.assertNotIn("pngcheck", block)
        self.assertIn("zsteg", block)
        self.assertIn("binwalk", block)


if __name__ == "__main__":
    unittest.main()
