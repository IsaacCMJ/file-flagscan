"""Tests for the four bugs fixed in the v0.4 review (2026-12-02).

1. a long text was only decoded in part, and said nothing about it
2. text that isn't plain ASCII (UTF-8, UTF-16) was called "unknown data" and never decoded
3. the EXIF thumbnail in a photo was reported as a hidden JPEG
4. PNG chunks that real programs write were called "made-up"
"""
import unittest

import make_samples
from tests.helpers import blocks, run, sample
from toolkit.checks.decode import decode_findings
from toolkit.checks.hidden_files import jpeg_app_ranges
from toolkit.checks.png_chunks import known_chunk
from toolkit.decoding import _looks_encoded, ordered_pieces, pieces
from toolkit.filetype import identify, to_utf8
from toolkit.model import Context, Kind


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


# ---------------------------------------------------------------- Fix 1: long texts

class WhichPieces(unittest.TestCase):
    def test_looks_encoded(self):
        self.assertTrue(_looks_encoded(b"c2FtcGxlX2Jhc2U2NGhlcmU="))   # one unbroken base64 run
        self.assertTrue(_looks_encoded(b"deadbeefcafe1234"))           # hex
        self.assertTrue(_looks_encoded(b"01001000 01001001 01000010"))  # binary in groups
        self.assertTrue(_looks_encoded(b".- -... -.-. / -.. ."))       # morse
        self.assertFalse(_looks_encoded(b"the quick brown fox jumps"))  # ordinary prose
        self.assertFalse(_looks_encoded(b"short"))                     # too short

    def test_encoded_pieces_come_before_prose(self):
        data = b"ordinary words one here\nc2FtcGxlX2RlZXBfaW5fdGhlX2xvZw==\nordinary words two here\n"
        order = [piece for _, piece in ordered_pieces(data)]
        self.assertEqual(order[0], data.strip(), "the whole text is tried first")
        self.assertEqual(order[1], b"c2FtcGxlX2RlZXBfaW5fdGhlX2xvZw==", "then the encoded-looking run")
        self.assertEqual(order[2:], [b"ordinary words one here", b"ordinary words two here"])

    def test_the_limit_caps_the_list(self):
        data = make_samples.buried_base64(b"sample{x}", before=20, after=20)
        self.assertEqual(len(pieces(data, limit=10)), 10)

    def test_a_buried_flag_is_found_and_the_report_says_how_many_were_tried(self):
        data = make_samples.buried_base64(b"sample{deep}", before=20, after=20)
        findings = decode_findings(data, Context("sample", {"limits": {"pieces": 10}}), "decode", steps=True)
        self.assertIn("sample{deep}", [f.message for f in findings if f.kind is Kind.FLAG],
                      "the encoded-looking line is tried before the limit is reached")
        steps = [f.message for f in findings if f.kind is Kind.STEP]
        self.assertTrue(any(m.startswith("Decode: tried 10 of 41 lines and words") for m in steps), steps)

    def test_a_short_text_gets_no_tried_line(self):
        block = blocks(run("sample", sample("base64.txt"))[1])["base64.txt"]
        self.assertNotIn("Decode: tried", block)

    def test_the_whole_sample(self):
        block = blocks(run("sample", sample("buried_base64.txt"))[1])["buried_base64.txt"]
        self.assertEqual(flags_in(block), ["sample{deep_in_the_log}"])
        self.assertIn("Decode: tried 500 of 601 lines and words, the encoded-looking ones first "
                      "('pieces' under [limits] in flagscan.toml)", block)


# ---------------------------------------------------------------- Fix 2: text in any language

class WhatCountsAsText(unittest.TestCase):
    def test_plain_ascii_is_still_text(self):
        self.assertEqual(identify(b"just some plain english text, nothing special\n"), ("text", "text"))

    def test_utf8_with_other_languages(self):
        self.assertEqual(identify("旗幟在這裏，密碼是 hunter2。\n".encode("utf-8")), ("text", "text (UTF-8)"))
        self.assertEqual(identify("café résumé piñata\n".encode("utf-8")), ("text", "text (UTF-8)"))

    def test_utf16_le_be_and_bom(self):
        words = "hello world, the flag is near\n"
        self.assertEqual(identify(words.encode("utf-16-le")), ("text", "text (UTF-16)"))
        self.assertEqual(identify(words.encode("utf-16-be")), ("text", "text (UTF-16)"))
        self.assertEqual(identify(words.encode("utf-16"))[1], "text (UTF-16)", "the BOM form too")

    def test_binary_is_still_unknown(self):
        self.assertEqual(identify(make_samples.unreadable(500))[0], "unknown")
        self.assertEqual(identify(make_samples.noise(500))[0], "unknown")

    def test_to_utf8_converts_only_utf16(self):
        self.assertEqual(to_utf8("a flag is hidden here\n".encode("utf-16-le")), b"a flag is hidden here\n")
        self.assertEqual(to_utf8(b"plain ascii stays as it is"), b"plain ascii stays as it is")

    def test_a_flag_in_a_utf16_file_is_found(self):
        block = blocks(run("sample", sample("utf16_flag.txt"))[1])["utf16_flag.txt"]
        self.assertEqual(flags_in(block), ["sample{utf16_is_text}"])


# ---------------------------------------------------------------- Fix 3: the EXIF thumbnail

class ExifThumbnail(unittest.TestCase):
    def test_app_ranges_cover_the_thumbnail(self):
        photo = make_samples.jpeg_with_thumbnail(make_samples.jpeg_bytes())
        thumb_at = photo.index(b"\xff\xd8\xff", 2)
        self.assertTrue(any(start <= thumb_at < end for start, end in jpeg_app_ranges(photo)))

    def test_the_thumbnail_is_noted_not_called_a_hidden_file(self):
        report = blocks(run("sample", sample("photo_with_thumb.jpg"))[1])
        outer = report["photo_with_thumb.jpg"]
        self.assertIn("[*] EXIF thumbnail,", outer)
        self.assertNotIn("JPEG image found inside", outer)
        self.assertIn("[~] the thumbnail: photo_with_thumb.thumbnail.jpg", outer)
        self.assertRegex(outer, r"\[\*\] saved: .*photo_with_thumb\.thumbnail\.jpg")

    def test_the_thumbnail_is_scanned_as_its_own_block(self):
        report = blocks(run("sample", sample("photo_with_thumb.jpg"))[1])
        self.assertIn("photo_with_thumb.thumbnail.jpg", report)
        self.assertIn(", EXIF thumbnail", report["photo_with_thumb.thumbnail.jpg"])

    def test_a_real_jpeg_after_the_end_is_still_reported(self):
        # a JPEG appended after another JPEG's end marker is not a thumbnail: it must still be reported
        glued = make_samples.jpeg_bytes() + make_samples.jpeg_bytes()
        with self._file("glued.jpg", glued) as path:
            outer = blocks(run("sample", path)[1])["glued.jpg"]
        self.assertIn("after the end of the JPEG image", outer)
        self.assertNotIn("EXIF thumbnail", outer)

    @staticmethod
    def _file(name, data):
        import contextlib
        import tempfile
        from pathlib import Path

        @contextlib.contextmanager
        def made():
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / name
                path.write_bytes(data)
                yield str(path)
        return made()


# ---------------------------------------------------------------- Fix 4: PNG chunks real programs write

class KnownChunks(unittest.TestCase):
    def test_known_chunk(self):
        self.assertTrue(known_chunk(b"iDOT", bytes(28)))     # Apple, always 28 bytes
        self.assertFalse(known_chunk(b"iDOT", bytes(10)))    # wrong size: suspicious
        self.assertTrue(known_chunk(b"cLLI", bytes(8)))
        self.assertTrue(known_chunk(b"vpAg", bytes(9)))
        self.assertTrue(known_chunk(b"caBX", bytes(999)))    # variable size: any length
        self.assertFalse(known_chunk(b"seCr", bytes(8)))     # a name nothing writes

    def test_a_known_chunk_is_not_called_made_up(self):
        block = blocks(run("sample", sample("png_apple_idot.png"))[1])["png_apple_idot.png"]
        self.assertNotIn("made-up chunk", block)
        self.assertIn("iDOT", block, "it still appears in the chunk list")

    def test_a_known_chunk_at_the_wrong_size_is_still_warned_about(self):
        block = blocks(run("sample", sample("png_bad_idot.png"))[1])["png_bad_idot.png"]
        self.assertIn("[!] made-up chunk iDOT (10 bytes)", block)


if __name__ == "__main__":
    unittest.main()
