"""Tests for Phase 4: PNG. Step 18 covers the chunk walk."""
import unittest

import make_samples
from tests.helpers import blocks, run, sample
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
        self.assertIn("1. The picture's size was probably edited", block, "advice from what was seen comes first")

    def test_damaged_png(self):
        self.assertIn("[!] the chunks can't be followed any further: the PNG is cut short or damaged",
                      block_of("picture.png"))


class Advice(unittest.TestCase):
    def test_pngcheck_advice_is_dropped_but_the_rest_stays(self):
        block = block_of("whole.png")
        self.assertNotIn("pngcheck", block)
        self.assertIn("zsteg", block)
        self.assertIn("binwalk", block)


if __name__ == "__main__":
    unittest.main()
