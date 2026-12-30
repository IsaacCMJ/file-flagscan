"""Tests for Step 22: the wider pixel scan (pixel_bits_wide) and the other directions (pixel_directions).

A quick scan of every sample is checked in test_flagscan; here every sample is also scanned with
--profile full, where pixel_directions makes 7 times as many readings, and must still give
exactly its own flags. The rest check the details.
"""
import base64
import io
import os
import time
import unittest
import zipfile
from unittest import mock

import make_samples
from tests.helpers import FEW_TRIES, HAS_PILLOW, blocks, run, sample, usable
from toolkit.checks import load_checks, pixel_bits_wide
from toolkit.checks.pixel_bits_wide import channel_orders, pack_bits
from toolkit.model import Context, Kind, Target

CONTEXT = Context(prefix="sample", config={})


def data_of(name):
    return next(s for s in make_samples.SAMPLES if s.name == name).data


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


def plain_pack(columns, bits):
    """The slow, obvious way: every bit written out as 0 or 1, then 8 at a time into a byte."""
    stream = "".join(f"{column[pixel]:08b}"[8 - bits:] for pixel in range(len(columns[0])) for column in columns)
    whole = len(stream) // 8 * 8
    return bytes(int(stream[i:i + 8], 2) for i in range(0, whole, 8))


class PackBits(unittest.TestCase):
    def test_the_worked_example(self):
        # R=204 G=122 B=39 is 1100 1100, 0111 1010, 0010 0111. Lowest 2 bits, blue first: 11 10 00.
        # Four such pixels give 111000 four times: 11100011 10001110 00111000.
        red, green, blue = bytes([204] * 4), bytes([122] * 4), bytes([39] * 4)
        self.assertEqual(pack_bits([blue, green, red], 2), bytes([0b11100011, 0b10001110, 0b00111000]))

    def test_it_matches_the_plain_way_for_every_shape(self):
        for channels in range(1, 5):
            for bits in range(1, 5):
                for pixels in (8, 13, 1000):
                    columns = [os.urandom(pixels) for _ in range(channels)]
                    with self.subTest(channels=channels, bits=bits, pixels=pixels):
                        packed, plain = pack_bits(columns, bits), plain_pack(columns, bits)
                        self.assertTrue(plain.startswith(packed))
                        self.assertLessEqual(len(plain) - len(packed), channels * bits,
                                             "only the last few pixels that can't fill a group are left out")

    def test_too_few_pixels_give_nothing(self):
        self.assertEqual(pack_bits([b"\x01\x02"], 1), b"")


class ChannelOrders(unittest.TestCase):
    def test_rgb_alone_and_every_order(self):
        orders = channel_orders(("R", "G", "B"))
        self.assertEqual(orders[:3], [("R",), ("G",), ("B",)])
        self.assertEqual(len(orders), 3 + 6)
        self.assertIn(("B", "G", "R"), orders)

    def test_with_alpha_every_order_of_all_four_too(self):
        orders = channel_orders(("R", "G", "B", "A"))
        self.assertEqual(len(orders), 4 + 6 + 24)
        self.assertIn(("A", "R", "G", "B"), orders)
        self.assertEqual(len(set(orders)), len(orders), "no order twice")

    def test_grey_pictures(self):
        self.assertEqual(channel_orders(("L",)), [("L",)])
        self.assertEqual(channel_orders(("L", "A")), [("L",), ("A",), ("L", "A"), ("A", "L")])


class WithoutPillow(unittest.TestCase):
    def test_both_checks_say_they_were_skipped(self):
        for name, title in (("pixel_bits_wide", "Wider pixel scan"), ("pixel_directions", "Pixel directions")):
            with mock.patch.object(pixel_bits_wide, "Image", None):
                findings = load_checks()[name].run(Target("a.png", make_samples.png_bytes()), CONTEXT)
            with self.subTest(check=name):
                self.assertEqual([(f.kind, f.message) for f in findings],
                                 [(Kind.STEP, f"{title}: skipped: Pillow is not installed")])


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class Directions(unittest.TestCase):
    def test_each_direction_visits_the_pixels_in_its_order(self):
        from PIL import Image
        picture = Image.frombytes("L", (3, 2), b"abcdef")   # a b c
        expected = {                                        # d e f
            "rows from the top-left": b"abcdef", "rows from the top-right": b"cbafed",
            "rows from the bottom-left": b"defabc", "rows from the bottom-right": b"fedcba",
            "columns from the top-left": b"adbecf", "columns from the top-right": b"cfbead",
            "columns from the bottom-left": b"daebfc", "columns from the bottom-right": b"fcebda",
        }
        self.assertEqual(set(pixel_bits_wide.DIRECTIONS), set(expected))
        for direction, order in expected.items():
            turned = picture
            for turn in pixel_bits_wide.DIRECTIONS[direction]:
                turned = turned.transpose(turn)
            with self.subTest(direction=direction):
                self.assertEqual(turned.tobytes(), order)


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class WideScan(unittest.TestCase):
    def test_the_done_when_sample(self):
        _, out, _ = run("sample", sample("lsb_2bits_bgr.png"))
        block = blocks(out)["lsb_2bits_bgr.png"]
        self.assertIn("  Wider pixel scan: flag found\n", block)
        self.assertIn("[+] sample{two_bits_blue_first}\n      found in: pixel bits (lowest 2 bits, BGR, MSB-first), "
                      "via least significant bits", block)

    def test_every_order_with_alpha_and_lsb_first(self):
        self.assertIn("found in: pixel bits (lowest 4 bits, ARGB, LSB-first), via least significant bits",
                      blocks(run("sample", sample("lsb_4bits_argb.png"))[1])["lsb_4bits_argb.png"])

    def test_how_many_readings(self):
        report = blocks(run("sample", sample("lsb_nothing.png"), sample("lsb_alpha.png"))[1])
        self.assertIn("[*] wider pixel scan: 64 more readings (lowest 1 to 4 bits; R, G, B and every order of RGB; "
                      "MSB- and LSB-first), 32 x 32 pixels", report["lsb_nothing.png"])
        self.assertIn("[*] wider pixel scan: 260 more readings (lowest 1 to 4 bits; R, G, B, A and every order of RGB "
                      "and RGBA; MSB- and LSB-first), 32 x 32 pixels", report["lsb_alpha.png"])

    def test_step_20_readings_are_not_made_again(self):
        findings = load_checks()["pixel_bits_wide"].run(Target("lsb_rgb.png", data_of("lsb_rgb.png")), CONTEXT)
        self.assertEqual([f.message for f in findings if f.kind is Kind.FLAG], [],
                         "the flag sits in Step 20's own reading, so only pixel_bits reports it")

    def test_shuffled_copies_of_a_message_are_not_shown(self):
        # read in other channel orders, the ARGB sample's flag once gave ten lines of junk text,
        # such as aspmelf{uo_ribsta_plahf_rits: mostly letters, but no words
        for profile in ("quick", "full"):
            with self.subTest(profile=profile):
                self.assertNotIn("start with text", run("sample", sample("lsb_4bits_argb.png"), "--profile", profile)[1])

    def test_a_backwards_copy_is_not_shown(self):
        # rows from the right read Step 20's hidden hint backwards: drowssap eht ...
        _, out, _ = run("sample", sample("lsb_hint.png"), "--profile", "full")
        self.assertEqual(out.count("start with text"), 1, "only Step 20's reading, the right way round")
        self.assertNotIn("drowssap", out)

    def test_hidden_base64_in_a_wider_reading_is_decoded(self):
        values = make_samples.hide_in_low_bits(make_samples.busy_pixels(32, 32), 32, 32,
                                               base64.b64encode(b"sample{three_bits_of_base64}") + b"\x00",
                                               bits=3, order="GBR")
        findings = load_checks()["pixel_bits_wide"].run(Target("x.png", make_samples.png_from_pixels(32, 32, values)), CONTEXT)
        self.assertEqual([(f.message, f.where, f.how) for f in findings if f.kind is Kind.FLAG],
                         [("sample{three_bits_of_base64}", "pixel bits (lowest 3 bits, GBR, MSB-first)",
                           "least significant bits -> base64")])
        self.assertTrue(any(f.message.startswith("the pixel bits (lowest 3 bits, GBR, MSB-first) start with text: ")
                            for f in findings), "base64 reads as no language, but decoding it gives a flag")

    def test_a_hidden_zip_in_a_wider_reading_is_cut_and_opened(self):
        archive = make_samples.zip_bytes({"flag.txt": make_samples.squeezed(b"sample{zip_in_two_bits}")},
                                         zipfile.ZIP_DEFLATED)
        values = make_samples.hide_in_low_bits(make_samples.busy_pixels(64, 64), 64, 64, archive, bits=2, order="BGR")
        with self._picture("two_bit_zip.png", make_samples.png_from_pixels(64, 64, values)) as path:
            _, out, _ = run("sample", path)
        report = blocks(out)
        self.assertIn("[!] a ZIP archive is hidden in the pixel bits (lowest 2 bits, BGR, MSB-first)", report["two_bit_zip.png"])
        self.assertNotIn("extra data", report["two_bit_zip.lsb2_BGR_msb.zip"], "cut at the zip's own end")
        self.assertEqual(flags_in(report["flag.txt"]), ["sample{zip_in_two_bits}"])

    def test_an_edited_size_is_read_on_the_repaired_copy(self):
        report = blocks(run("sample", sample("png_edited_height.png"))[1])
        self.assertIn("  Wider pixel scan: skipped here: the repaired copy with the real size is read instead",
                      report["png_edited_height.png"])
        self.assertIn("[*] wider pixel scan: 64 more readings", report["png_edited_height.fixed_size.png"])

    def test_a_damaged_png_says_its_pixels_could_not_be_read(self):
        self.assertIn("  Wider pixel scan: skipped: Pillow couldn't read the pixels",
                      blocks(run("sample", sample("picture.png"))[1])["picture.png"])

    def test_a_large_picture_stays_quick(self):
        from PIL import Image
        buffer = io.BytesIO()
        Image.frombytes("RGB", (1000, 1000), bytes(make_samples.busy_pixels(1000, 1000))).save(buffer, "PNG")
        started = time.perf_counter()
        load_checks()["pixel_bits_wide"].run(Target("big.png", buffer.getvalue()), CONTEXT)
        self.assertLess(time.perf_counter() - started, 5.0)

    @staticmethod
    def _picture(name, data):
        """A temporary folder holding one picture; gives the picture's path."""
        import contextlib
        import tempfile
        from pathlib import Path

        @contextlib.contextmanager
        def made():
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / name
                path.write_bytes(data)
                yield path
        return made()


@unittest.skipUnless(HAS_PILLOW, "needs Pillow")
class OtherDirections(unittest.TestCase):
    def test_only_the_full_profile_reads_other_directions(self):
        _, quick, _ = run("sample", sample("lsb_columns.png"))
        self.assertNotIn("Pixel directions", quick)
        self.assertNotIn("[+]", quick)
        block = blocks(run("sample", sample("lsb_columns.png"), "--profile", "full")[1])["lsb_columns.png"]
        self.assertIn("  Pixel directions: flag found\n", block)
        self.assertIn("found in: pixel bits (RGB, MSB-first, columns from the top-left), via least significant bits", block)

    def test_a_bmp_hidden_in_its_own_byte_order(self):
        block = blocks(run("sample", sample("lsb_file_order.bmp"), "--profile", "full")[1])["lsb_file_order.bmp"]
        self.assertIn("found in: pixel bits (BGR, MSB-first, rows from the bottom-left), via least significant bits", block)

    def test_how_many_readings(self):
        report = blocks(run("sample", sample("lsb_nothing.png"), sample("lsb_alpha.png"), "--profile", "full")[1])
        self.assertIn("[*] pixel directions: 504 readings in 7 more directions (rows from the top-right, bottom-left and "
                      "bottom-right; columns from all four corners;", report["lsb_nothing.png"])
        self.assertIn("[*] pixel directions: 1904 readings in 7 more directions", report["lsb_alpha.png"])

    def test_every_sample_gives_exactly_its_flags_in_a_full_scan(self):
        _, out, _ = run("sample", *(sample(s.name) for s in usable(make_samples.SAMPLES)), "--profile", "full",
                        clue_tries=FEW_TRIES)
        report = blocks(out)
        for s in usable(make_samples.SAMPLES):
            with self.subTest(sample=s.name, why=s.about):
                self.assertEqual(flags_in(report[s.name]), s.flags)
        for s in usable(make_samples.SAMPLES):
            if s.profile == "full" and s.how:
                with self.subTest(sample=s.name, how=s.how):
                    self.assertIn(f"via {s.how}\n", report[s.name] + "\n")


if __name__ == "__main__":
    unittest.main()
