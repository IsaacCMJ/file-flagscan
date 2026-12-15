"""Tests for Phase 4: PNG. Step 18 covers the chunk walk, Step 19 the edited size, Step 20 the pixel bits."""
import io
import struct
import time
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import HAS_PILLOW, SAMPLES, blocks, run, sample
from toolkit.checks import bit_planes, load_checks, pixel_bits
from toolkit.model import Context, Kind, Target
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
        self.assertIn("File type: ZIP archive", report["png_made_up_chunk_chunk_seCr.zip"])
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
        self.assertEqual([(f.kind, f.message) for f in findings], [(Kind.STEP, "PNG size: the size matches its checksum")])

    def test_search_is_quick(self):
        started = time.perf_counter()
        block_of("png_bad_checksum.png")   # the worst case: every height and width tried, none fits
        self.assertLess(time.perf_counter() - started, 3.0)


class LastBits(unittest.TestCase):
    """Step 20: turning the last bit of each colour value back into bytes. No Pillow needed."""

    # the worked example from the brief: pixel 1 is red 200, green 121, blue 37 and so on
    VALUES = bytes([200, 121, 37, 10, 11, 2, 4, 6])   # last bits: 0 1 1 0 1 0 0 0

    def test_msb_first(self):
        self.assertEqual(pixel_bits.last_bits_to_bytes(self.VALUES, "msb"), b"h")   # 01101000 is "h"

    def test_lsb_first(self):
        self.assertEqual(pixel_bits.last_bits_to_bytes(self.VALUES, "lsb"), bytes([0b00010110]))

    def test_leftover_bits_are_dropped(self):
        self.assertEqual(pixel_bits.last_bits_to_bytes(self.VALUES + bytes([1, 1, 1]), "msb"), b"h")
        self.assertEqual(pixel_bits.last_bits_to_bytes(bytes(5), "msb"), b"")

    def test_what_counts_as_a_message(self):
        looks = pixel_bits.looks_like_a_message
        self.assertTrue(looks(b"the password is in the second file"))
        self.assertTrue(looks(b"c2FtcGxle2VuY29kZWRfdGhlbl9oaWRkZW59"), "an encoding counts")
        self.assertFalse(looks(b"!U[sB9s;:5|f"), "junk from a wrong reading: half punctuation")
        self.assertFalse(looks(b"short text"), "under 12 characters")
        self.assertFalse(looks(b"aaaaaaaaaaaaaaaa"), "fewer than 4 different characters")

    def test_hiding_and_reading_agree(self):
        for order in ("msb", "lsb"):
            values = make_samples.hide_in_last_bits(bytes(48), b"hi!", order=order)
            self.assertEqual(pixel_bits.last_bits_to_bytes(values, order)[:3], b"hi!")


class WithoutPillow(unittest.TestCase):
    def test_the_check_says_it_was_skipped(self):
        context = Context(prefix="sample", config={})
        with mock.patch.object(pixel_bits, "Image", None):
            findings = load_checks()["pixel_bits"].run(Target("a.png", make_samples.png_bytes()), context)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].message, "Pixel bits: skipped: Pillow is not installed")
        self.assertIn("pixel bits skipped: reading pixels needs Pillow", findings[1].message)

    def test_list_says_it_needs_pillow(self):
        _, out, _ = run("--list")
        self.assertRegex(out, r"pixel_bits .*\(needs Pillow\)")
        self.assertRegex(out, r"bit_planes .*\(needs Pillow\)")

    def test_the_bit_planes_check_says_it_was_skipped(self):
        context = Context(prefix="sample", config={})
        with mock.patch.object(bit_planes, "Image", None):
            findings = load_checks()["bit_planes"].run(Target("a.png", make_samples.png_bytes()), context)
        self.assertEqual([f.message for f in findings],
                         ["Bit planes: skipped: Pillow is not installed",
                          "bit planes skipped: drawing them needs Pillow. Install it with: python -m pip install pillow"])


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class PixelBits(unittest.TestCase):
    """Step 20: the samples' flags are checked with every other sample; these check the details."""

    def test_each_reading_is_named_where_the_flag_was_found(self):
        for name, reading in (("lsb_rgb.png", "RGB, MSB-first"), ("lsb_blue_only.png", "B, MSB-first"),
                              ("lsb_reversed_bits.png", "RGB, LSB-first"), ("lsb_alpha.png", "A, MSB-first"),
                              ("lsb_in.bmp", "RGB, MSB-first")):
            with self.subTest(sample=name):
                self.assertIn(f"found in: pixel bits ({reading}), via least significant bits", block_of(name))

    def test_hidden_base64_is_decoded(self):
        block = block_of("lsb_base64.png")
        self.assertIn("[+] sample{encoded_then_hidden}\n      found in: pixel bits (RGB, MSB-first), "
                      "via least significant bits -> base64", block)
        # the red-only reading of this picture once gave the junk text !U[sB9s;:5|f
        self.assertEqual(block.count("start with text"), 1, "only the real reading shows its text")

    def test_text_that_is_only_the_flag_is_not_repeated(self):
        block = block_of("lsb_rgb.png")
        self.assertEqual(block.count("sample{hidden_in_the_last_bits}"), 2, "once as the flag, once in the advice")
        self.assertNotIn("start with text", block)

    def test_hidden_text_is_shown(self):
        self.assertIn("[*] the pixel bits (RGB, MSB-first) start with text: the password is in the second file",
                      block_of("lsb_hint.png"))

    def test_a_hidden_zip_is_opened(self):
        _, out, _ = run("sample", sample("lsb_zip.png"))
        report = blocks(out)
        self.assertIn("[!] a ZIP archive is hidden in the pixel bits (RGB, MSB-first)", report["lsb_zip.png"])
        self.assertIn("found inside: lsb_zip.lsb_RGB_msb.zip, inside the zip", report["flag.txt"])
        # the hidden file is cut at its own end, so the noise after it isn't reported as extra data
        self.assertNotIn("extra data", report["lsb_zip.lsb_RGB_msb.zip"])

    def test_nothing_hidden_means_nothing_reported(self):
        block = block_of("lsb_nothing.png")
        self.assertNotIn("[+]", block)
        self.assertNotIn("start with text", block)
        self.assertIn("[*] pixel bits: 8 readings of the last bit (RGB, R, G, B; MSB- and LSB-first), 32 x 32 pixels", block)

    def test_a_picture_with_transparency_gets_alpha_readings(self):
        self.assertIn("12 readings of the last bit (RGB, R, G, B, A, RGBA;", block_of("lsb_alpha.png"))

    def test_an_edited_size_is_read_on_the_repaired_copy(self):
        _, out, _ = run("sample", sample("png_edited_height.png"))
        report = blocks(out)
        self.assertIn("pixel bits are read on the repaired copy", report["png_edited_height.png"])
        self.assertIn("[*] pixel bits: 8 readings", report["png_edited_height.fixed_size.png"])

    def test_a_damaged_png_says_its_pixels_could_not_be_read(self):
        self.assertIn("[*] pixel bits not checked: Pillow couldn't read the pixels", block_of("picture.png"))

    def test_the_limit_on_colour_values(self):
        context = Context(prefix="sample", config={"limits": {"pixel_values": 300}})
        data = next(s for s in make_samples.SAMPLES if s.name == "lsb_rgb.png").data
        findings = load_checks()["pixel_bits"].run(Target("lsb_rgb.png", data), context)
        self.assertIn("only the first 300 colour values", findings[0].message)
        self.assertIn("sample{hidden_in_the_last_bits}", [f.message for f in findings if f.kind is Kind.FLAG],
                      "the flag sits in the first 256 bits, so it is still found")

    def test_a_large_picture_stays_quick(self):
        from PIL import Image
        buffer = io.BytesIO()
        Image.frombytes("RGB", (1000, 1000), bytes(make_samples.busy_pixels(1000, 1000))).save(buffer, "PNG")
        started = time.perf_counter()
        load_checks()["pixel_bits"].run(Target("big.png", buffer.getvalue()), Context(prefix="sample", config={}))
        self.assertLess(time.perf_counter() - started, 5.0)


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class BitPlanes(unittest.TestCase):
    """Step 21: every bit plane is saved as a picture, and a plane that looks drawn on is pointed out."""

    def planes_of(self, name):
        _, out, _ = run("sample", sample(name))
        return blocks(out)[name], Path(SAMPLES) / (name.rsplit(".", 1)[0] + "_planes")

    def test_all_24_planes_are_saved_in_a_folder(self):
        block, folder = self.planes_of("plane_drawing.png")
        expected = {f"{colour}_bit{bit}.png" for colour in ("red", "green", "blue") for bit in range(8)}
        self.assertEqual({path.name for path in folder.iterdir()}, expected)
        self.assertIn(f"[*] saved 24 pictures in {folder}", block)
        self.assertIn("[*] bit planes: 24 pictures, one for each bit of red, green and blue (scaled up 11x", block)

    def test_the_drawing_is_readable_in_its_plane(self):
        from PIL import Image
        _, folder = self.planes_of("plane_drawing.png")
        saved = Image.open(folder / "red_bit0.png")
        self.assertEqual(saved.size, (64 * 11, 24 * 11), "a 64 x 24 picture is scaled up 11 times")
        # shrink it back, one pixel per block, and compare with the word that was drawn
        drawn = list(saved.convert("L").resize((64, 24), Image.Resampling.NEAREST).getdata())
        self.assertEqual([1 if value else 0 for value in drawn], make_samples.FLAG_MASK)

    def test_the_drawn_plane_is_pointed_out(self):
        block, _ = self.planes_of("plane_drawing.png")
        self.assertRegex(block, r"\[!\] the red bit 0 plane looks drawn on: \d+% of neighbouring pixels agree, "
                                r"against \d+% in bit 1 above it")
        self.assertIn("1. Open the red bit 0 plane and look at it: red_bit0.png in plane_drawing_planes", block)
        self.assertEqual(block.count("looks drawn on"), 1, "only that plane")

    def test_a_drawing_in_the_alpha_channel(self):
        block, folder = self.planes_of("plane_alpha_drawing.png")
        self.assertIn("[!] the alpha bit 0 plane looks drawn on: every plane above it is one solid colour", block)
        self.assertEqual(len(list(folder.iterdir())), 32, "red, green, blue and alpha")

    def test_no_false_alarms(self):
        for name in ("plane_flat.png", "lsb_nothing.png", "lsb_rgb.png", "lsb_in.bmp", "whole.png"):
            with self.subTest(sample=name):
                block, _ = self.planes_of(name)
                self.assertNotIn("looks drawn on", block)

    def test_a_bmp_gets_its_planes_too(self):
        _, folder = self.planes_of("lsb_in.bmp")
        self.assertEqual(len(list(folder.iterdir())), 24)

    def test_a_grey_picture_has_8_planes(self):
        from PIL import Image
        buffer = io.BytesIO()
        Image.frombytes("L", (40, 40), make_samples.busy_pixels(40, 40, 1)).save(buffer, "PNG")
        findings = load_checks()["bit_planes"].run(Target("grey.png", buffer.getvalue()), Context("sample", {}))
        saved = [f.save_as for f in findings if f.kind is Kind.SAVED]
        self.assertEqual(saved, [f"grey_planes/grey_bit{bit}.png" for bit in range(7, -1, -1)])

    def test_a_damaged_png_says_its_planes_were_not_saved(self):
        self.assertIn("[*] bit planes not saved: Pillow couldn't read the pixels", block_of("picture.png"))

    def test_an_edited_size_gets_planes_for_the_repaired_copy(self):
        _, out, _ = run("sample", sample("png_edited_height.png"))
        report = blocks(out)
        self.assertIn("bit planes are saved for the repaired copy", report["png_edited_height.png"])
        self.assertIn("png_edited_height.fixed_size_planes", report["png_edited_height.fixed_size.png"])

    def test_a_huge_picture_is_drawn_from_its_top_rows(self):
        data = next(s for s in make_samples.SAMPLES if s.name == "plane_drawing.png").data
        context = Context(prefix="sample", config={"limits": {"plane_pixels": 640}})
        findings = load_checks()["bit_planes"].run(Target("plane_drawing.png", data), context)
        self.assertIn("only the first 10 of 24 rows", findings[0].message)

    def test_a_large_picture_stays_quick(self):
        from PIL import Image
        buffer = io.BytesIO()
        Image.frombytes("RGB", (1000, 1000), bytes(make_samples.busy_pixels(1000, 1000))).save(buffer, "PNG")
        started = time.perf_counter()
        load_checks()["bit_planes"].run(Target("big.png", buffer.getvalue()), Context(prefix="sample", config={}))
        self.assertLess(time.perf_counter() - started, 10.0)


class Advice(unittest.TestCase):
    def test_pngcheck_advice_is_dropped_but_the_rest_stays(self):
        block = block_of("whole.png")
        # since Step 27b the pngcheck check drops this (it ran) or gives its own (pngcheck is missing):
        # both are tested in tests/test_pngcheck.py
        self.assertNotIn("Check the chunks and checksums: pngcheck", block)
        self.assertIn("zsteg", block)
        # the binwalk line is the binwalk check's to drop (it ran) or keep (binwalk is missing) since
        # Step 27: both are tested in tests/test_binwalk.py


if __name__ == "__main__":
    unittest.main()
