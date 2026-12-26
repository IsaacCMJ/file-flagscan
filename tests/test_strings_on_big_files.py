"""Step 48: the Strings check on a big file does only the work it needs, with the same findings.

On the 210 MB test disk image, Strings took 13 seconds, most of it in three places that change nothing:
- every one of its 1.9 million strings was searched for the interesting words, though only the first 8 are
  listed: now the strings are read until those are found;
- the pattern for UTF-16 text was tried at every readable byte, 3.8 s for 52 strings: now each byte's class
  is found in one pass, and the runs with a plain search;
- the place of every string was written out, though only the first 500 different ones are decoded.
These tests keep the old ways as the reference: the new ones give the same, and take less time.
"""
import random
import re
import unittest
from unittest import mock

import make_samples
from tests.test_faster_decode import PROSE, best_time, sample_data
from toolkit.checks import strings as strings_module
from toolkit.config import load_config
from toolkit.model import Context, Kind, Target

OLD_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % strings_module.SHORTEST)   # the pattern before Step 48


def old_utf16_strings(data):
    return [(match.start(), match.group()[::2]) for match in OLD_UTF16.finditer(data)]


def old_extract_strings(data):
    """extract_strings before Step 48."""
    found = [(match.start(), match.group(), False) for match in strings_module._PLAIN.finditer(data)]
    found += [(match.start(), match.group()[::2], True) for match in OLD_UTF16.finditer(data)]
    return sorted(found)


GAP = b"\xff\x01\xfe\x02"   # between made-up strings: enough unreadable bytes that the file isn't taken for text


def wide(text):
    return text.encode("utf-16-le")


def strings_of(data):
    return strings_module.strings(Target("big.bin", data), Context(make_samples.PREFIX, load_config()))


class Utf16Strings(unittest.TestCase):

    def test_the_same_on_random_bytes(self):
        generator = random.Random(48)
        for alphabet in (b"ab\x00\x00 ~\x7f\x1f\xff", bytes(range(256)), b"\x00a", b"a\x00\x00\x01 "):
            for _ in range(1500):
                data = bytes(generator.choice(alphabet) for _ in range(generator.randint(0, 300)))
                self.assertEqual(strings_module._utf16_strings(data), old_utf16_strings(data), data)

    def test_the_same_on_runs_of_pairs(self):
        generator = random.Random(4848)
        pieces = [b"a\x00", b"~\x00", b" \x00", b"\x00", b"b", b"\x00\x00", b"z\x00" * 6, b"\x7f\x00", b"\x1f\x00",
                  b"\xff\x00", wide("hello"), wide("sample{wide}")]
        for _ in range(4000):
            data = b"".join(generator.choice(pieces) for _ in range(generator.randint(0, 60)))
            self.assertEqual(strings_module._utf16_strings(data), old_utf16_strings(data), data)

    def test_the_edges(self):
        shortest = strings_module.SHORTEST
        for data in (b"", b"a\x00" * (shortest - 1), b"a\x00" * shortest, b"a\x00" * shortest + b"a",
                     b"x" + b"a\x00" * shortest, b"aa\x00" * shortest, b"\x00" + b"a\x00" * shortest,
                     b"a\x00" * shortest + b"\x00" + b"b\x00" * shortest, b"a\x00" * shortest + b"b\x00" * shortest,
                     b"a\x00" * (shortest - 1) + b"\x7f\x00" + b"a\x00" * shortest, b"\x20\x00\x7e\x00" * shortest):
            self.assertEqual(strings_module._utf16_strings(data), old_utf16_strings(data), data)

    def test_the_same_on_every_sample(self):
        for name, data in sample_data():
            with self.subTest(sample=name):
                self.assertEqual(strings_module.extract_strings(data), old_extract_strings(data))

    def test_less_time_on_a_big_file_of_text(self):
        data = (PROSE + b"\x00\xff" + wide("a wide string") + b"\x01") * 2000   # about 7 MB, nearly all readable
        self.assertEqual(strings_module._utf16_strings(data), old_utf16_strings(data))
        old = best_time(lambda: old_utf16_strings(data), times=3)
        new = best_time(lambda: strings_module._utf16_strings(data), times=3)
        self.assertLess(new, old * 0.5, f"old {old:.3f} s, new {new:.3f} s")


class Interesting(unittest.TestCase):
    """Only the first few interesting strings are listed, so the strings are read until they are found."""

    def check(self, data):
        searched, real = [], strings_module.INTERESTING

        class Counting:
            def search(self, text):
                searched.append(text)
                return real.search(text)

        with mock.patch.object(strings_module, "INTERESTING", Counting()):
            findings = strings_of(data)
        return findings, searched

    def listed(self, findings):
        return [(finding.where, finding.message) for finding in findings
                if finding.kind is Kind.NOTE and finding.message.startswith("string: ")]

    def test_reading_stops_at_the_last_one_listed(self):
        words = [f"the {word} is here {number}".encode() for number in range(3) for word in
                 ("flag", "password", "secret", "hidden", "hint", "clue", "key", "passphrase")]
        others = [f"nothing to see {number:05}".encode() for number in range(3000)]
        data = GAP.join(words + others) + GAP
        findings, searched = self.check(data)
        self.assertEqual(len(searched), strings_module.MAX_INTERESTING)
        old_listed = [item for item in old_extract_strings(data) if strings_module.INTERESTING.search(item[1])][:8]
        self.assertEqual(self.listed(findings), [(f"offset 0x{offset:x}", "string: " + strings_module._preview(text))
                                                 for offset, text, _ in old_listed])

    def test_with_fewer_than_that_every_string_is_read(self):
        data = GAP.join([b"one secret here"] + [f"plain words {number:04}".encode() for number in range(50)])
        findings, searched = self.check(data + GAP)
        self.assertEqual(len(searched), 51)
        self.assertEqual(self.listed(findings), [("offset 0x0", "string: one secret here")])


class StillFound(unittest.TestCase):

    def test_a_utf16_flag_in_a_big_file_with_more_strings_than_are_decoded(self):
        many = GAP.join(f"filler string number {number:05}".encode() for number in range(2000))
        data = many + b"\xff\x00" + wide("sample{wide_and_late}") + b"\x00\xff" + many
        findings = strings_of(data)
        flags = [(finding.message, finding.where, finding.how) for finding in findings if finding.kind is Kind.FLAG]
        self.assertEqual(flags, [("sample{wide_and_late}", f"string at offset 0x{len(many) + 2:x}", "utf-16")])
        self.assertIn("only the first 500 of 2,001 different strings",
                      " ".join(finding.message for finding in findings if finding.kind is Kind.WARNING))


if __name__ == "__main__":
    unittest.main()
