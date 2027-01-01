"""Step 44: UTF-16 text, where a letter in the ASCII range is its byte and a zero (73 00 for s).

A decoder's result that is UTF-16 text (the hex of a PDF's text string, the base64 of PowerShell's
-EncodedCommand) is read as text too, one step further on ("utf-16" in the chain): searched for flags,
shown when it reads like a message, and decoded further. And Flag search reads a UTF-16 text file as
text. Before, both were searched as raw bytes only, and a result that is half zeros counted as unreadable.
"""
import base64
import random
import unittest

import make_samples
from tests.helpers import blocks, run, sample
from tests.test_progress import outcomes, steps_of
from toolkit.checks import load_checks
from toolkit.checks.flag_search import flag_pattern
from toolkit.config import load_config
from toolkit.decoding import DEFAULT_CHAIN, known_starts, search
from toolkit.filetype import UTF16_MARKS, read_utf16
from toolkit.model import Context, Kind, Target

PREFIX = make_samples.PREFIX
PATTERN = flag_pattern(PREFIX)
STARTS = known_starts(PREFIX)
CHECKS = load_checks()
HEX_OF_UTF16 = "FEFF" + "sample{hex_then_utf16}".encode("utf-16-be").hex().upper()   # as a PDF stores text
ENCODED_COMMAND = make_samples.powershell_encoded("Write-Output 'sample{an_encoded_command}'")
MESSAGE = "the password is hidden under the door"


def b64(data):
    return base64.b64encode(data).decode()


def found(text, max_chain=DEFAULT_CHAIN):
    """[(flag, its chain)] the decoder search finds in a piece of text."""
    return [(flag, " -> ".join(path)) for flag, path in search(text.encode(), PATTERN, max_chain, STARTS)]


def flags_of(findings):
    return [(finding.message, finding.where, finding.how) for finding in findings if finding.kind is Kind.FLAG]


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


class ReadUtf16(unittest.TestCase):
    def test_with_a_mark_either_way_round(self):
        for flavour, mark in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            with self.subTest(flavour=flavour):
                self.assertEqual(read_utf16(mark + "a flag: sample{x}".encode(flavour)), b"a flag: sample{x}")

    def test_without_a_mark_either_way_round(self):
        for flavour in ("utf-16-le", "utf-16-be"):
            with self.subTest(flavour=flavour):
                self.assertEqual(read_utf16("Write-Output 'hello'".encode(flavour)), b"Write-Output 'hello'")

    def test_text_in_another_language_with_a_mark(self):
        self.assertEqual(read_utf16(b"\xff\xfe" + "旗幟藏在這裏".encode("utf-16-le")), "旗幟藏在這裏".encode())

    def test_an_odd_byte_at_the_end_is_left_out(self):
        self.assertEqual(read_utf16("hello world".encode("utf-16-le")[:-1]), b"hello worl")

    def test_what_isnt_utf16_text(self):
        for data in (b"", b"ab\x00", b"plain text, no zeros at all", "中文 in UTF-8".encode(), bytes(range(256)),
                     b"\x00" * 64, bytes([1, 0] * 32), bytes([0x41, 0, 0, 0x42] * 16)):
            with self.subTest(data=data[:16]):
                self.assertIsNone(read_utf16(data))

    def test_random_bytes_are_not(self):
        generator = random.Random(44)
        for _ in range(300):
            data = bytes(generator.randrange(256) for _ in range(generator.randrange(4, 400)))
            if data[:2] not in UTF16_MARKS:
                self.assertIsNone(read_utf16(data))


class TheSearch(unittest.TestCase):
    def test_hex_of_utf16_with_a_mark(self):
        self.assertEqual(found(HEX_OF_UTF16), [("sample{hex_then_utf16}", "hex -> utf-16")])

    def test_base64_of_utf16_as_powershell_takes_it(self):
        self.assertEqual(found(ENCODED_COMMAND), [("sample{an_encoded_command}", "base64 -> utf-16")])

    def test_decoding_goes_on_after_it(self):
        text = b64(b64(b"sample{utf16_in_the_middle}").encode("utf-16-le"))
        self.assertEqual(found(text), [("sample{utf16_in_the_middle}", "base64 -> utf-16 -> base64")])

    def test_a_message_in_it_reads_like_one(self):
        readable = []
        search(b64(MESSAGE.encode("utf-16-le")).encode(), PATTERN, DEFAULT_CHAIN, STARTS, readable)
        self.assertIn((MESSAGE.encode(), ["base64", "utf-16"]), [(text, path) for _, text, path in readable])

    def test_it_is_a_step_of_the_chain(self):
        self.assertEqual(found(HEX_OF_UTF16, max_chain=1), [])
        self.assertEqual(found(HEX_OF_UTF16, max_chain=2), [("sample{hex_then_utf16}", "hex -> utf-16")])

    def test_a_result_that_isnt_utf16_is_as_before(self):
        self.assertEqual(found(b64(b"sample{one_layer}")), [("sample{one_layer}", "base64")])

    def test_strings_reads_it_in_a_binary_file(self):
        data = make_samples.binary_with(HEX_OF_UTF16.encode())
        findings = CHECKS["strings"].run(Target("program.bin", data), Context(PREFIX, load_config()))
        self.assertEqual([(flag, how) for flag, _, how in flags_of(findings)], [("sample{hex_then_utf16}", "hex -> utf-16")])


class TheReport(unittest.TestCase):
    """The decode check's line for it comes after the XOR line (Isaac's choice)."""

    def typed(self, text):
        _, out, _ = run(PREFIX, "--no-tools", "--text=" + text)
        return blocks(out)["text you typed"]

    def test_its_line_comes_after_xor(self):
        block = self.typed(b64(b"sample{one_layer}"))
        titles = [line.split(": ", 1)[0] for line in steps_of(block)]
        self.assertEqual(titles[titles.index("XOR (on decoded bytes)") + 1], "UTF-16 (on decoded bytes)")
        self.assertEqual(outcomes(block)["UTF-16 (on decoded bytes)"], "no decoded result was UTF-16")

    def test_a_flag(self):
        block = self.typed(ENCODED_COMMAND)
        said = outcomes(block)
        self.assertEqual((said["Base64 Decode"], said["UTF-16 (on decoded bytes)"]), ("flag found", "flag found"))
        self.assertIn("found in: the whole text, via base64 -> utf-16", block)

    def test_a_message(self):
        block = self.typed(b64(MESSAGE.encode("utf-16-le")))
        self.assertEqual(outcomes(block)["UTF-16 (on decoded bytes)"], "readable text found (see below)")
        self.assertIn("[*] readable: " + MESSAGE, block)

    def test_read_with_nothing_in_it(self):
        said = outcomes(self.typed(b64("zq9-xv7_kw3".encode("utf-16-le"))))
        self.assertEqual(said["UTF-16 (on decoded bytes)"], "read 1 decoded result as UTF-16, nothing spotted")


class PlainFlagInAUtf16File(unittest.TestCase):
    """Flag search reads a UTF-16 text file as text, and gives each flag's offset in the file."""

    def flags(self, data):
        return flags_of(CHECKS["flag_search"].run(Target("notes.txt", data), Context(PREFIX, load_config())))

    def test_with_a_mark_either_way_round(self):
        for flavour, mark in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
            with self.subTest(flavour=flavour):
                self.assertEqual(self.flags(mark + "a note: sample{plain_in_utf16}\n".encode(flavour)),
                                 [("sample{plain_in_utf16}", "offset 0x12", "utf-16")])

    def test_without_a_mark(self):
        self.assertEqual(self.flags("a note: sample{plain_in_utf16}\r\n".encode("utf-16-le")),
                         [("sample{plain_in_utf16}", "offset 0x10", "utf-16")])

    def test_a_character_outside_the_bmp_takes_four_bytes(self):
        data = b"\xff\xfe" + "\U0001f642 é sample{after_a_smile}".encode("utf-16-le")
        self.assertEqual(self.flags(data), [("sample{after_a_smile}", "offset 0xc", "utf-16")])

    def test_other_files_as_before(self):
        self.assertEqual(self.flags(b"a note: sample{plain}\n"), [("sample{plain}", "offset 0x8", "plain sight")])
        # UTF-16 inside a program is left to Strings, which reads it already
        self.assertEqual(self.flags(make_samples.binary_with("sample{wide_text}".encode("utf-16-le"))), [])


class TheSamples(unittest.TestCase):
    NAMES = ("powershell_encoded.txt", "hex_utf16.txt", "utf16_plain_flag.txt", "pdf_author.pdf")

    def test_they_give_their_flags_with_no_outside_program(self):
        _, out, _ = run(PREFIX, "--no-tools", *(sample(name) for name in self.NAMES))
        report = blocks(out)
        for s in make_samples.SAMPLES:
            if s.name in self.NAMES:
                with self.subTest(sample=s.name):
                    self.assertEqual(flags_in(report[s.name]), s.flags)
                    self.assertIn(f"via {s.how}\n", report[s.name] + "\n")

    def test_a_brief_scan_finds_the_pdfs_author(self):
        _, out, _ = run(PREFIX, "--brief", sample("pdf_author.pdf"))
        self.assertEqual(flags_in(blocks(out)["pdf_author.pdf"]), ["sample{pdf_author_field}"])


if __name__ == "__main__":
    unittest.main()
