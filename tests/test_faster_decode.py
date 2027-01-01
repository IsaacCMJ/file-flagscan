"""Step 43: decode reads look-alikes and picks one-byte XOR keys faster, with the same results.

On ordinary text, decode spent much of its time in two places: reading look-alike digits and symbols as
letters (f1@g as flag), where every word was handed to a Python function, and choosing which one-byte XOR
keys to try, where the data was searched twice for each of 255 keys. Both are now done another way.
These tests keep the old ways as the reference: the new ones give the same, and take less time.
"""
import random
import re
import time
import unittest
from pathlib import Path

import make_samples
from tests.helpers import SAMPLES
from toolkit import decoding

_OLD_WORD = re.compile(rb"[A-Za-z0-9@$!]+")


def old_read_look_alikes(data, reading):
    """The look-alike reading before Step 43."""
    def swap(match):
        word = match.group()
        return word.translate(reading) if len(word) >= 3 and decoding._HAS_LETTERS.search(word) else word
    return _OLD_WORD.sub(swap, data)


def old_single_byte_keys(data):
    """The one-byte keys tried before Step 43."""
    return [key for key in range(1, 256) if bytes([0x7B ^ key]) in data and bytes([0x7D ^ key]) in data]


def best_time(function, times=5):
    best = None
    for _ in range(times):
        start = time.perf_counter()
        function()
        seconds = time.perf_counter() - start
        best = seconds if best is None else min(best, seconds)
    return best


def sample_data():
    for sample in make_samples.SAMPLES:   # the samples themselves, not what other tests save beside them
        yield sample.name, (Path(SAMPLES) / sample.name).read_bytes()


# Prose like a decoded result: words, years, an address, a version, some look-alike words
PROSE = (b"Copyright (C) 1987-2022 Free Software Foundation, Inc. <bug-bash@gnu.org> version 5.2.21 "
         b"the p@ssw0rd is h1dd3n in the f1le, 4 more 2 go; read README and NEWS for 3 details!\n") * 20


class LookAlikes(unittest.TestCase):

    def test_the_same_readings_on_random_data(self):
        alphabet = b"abcdeEFGHxyz0123456789@$!_- .,{}\n\t\x00\xff\xc3\xa9"
        generator = random.Random(43)
        for size in (0, 1, 2, 3, 4, 5, 10, 50, 300, 2000):
            for _ in range(1000 if size < 50 else 100):
                data = bytes(generator.choice(alphabet) for _ in range(size))
                for reading in decoding.LEET_READINGS:
                    self.assertEqual(decoding._read_look_alikes(data, reading), old_read_look_alikes(data, reading),
                                     data)

    def test_the_same_readings_on_every_sample(self):
        for name, data in sample_data():
            with self.subTest(sample=name):
                for line in data.splitlines()[:2000]:
                    for reading in decoding.LEET_READINGS:
                        self.assertEqual(decoding._read_look_alikes(line[:2000], reading),
                                         old_read_look_alikes(line[:2000], reading))

    def test_what_a_reading_does(self):
        reading = decoding.LEET_READINGS[0]
        self.assertEqual(decoding._read_look_alikes(b"the p@ssw0rd is h1dd3n: 73 61 6e, 4u", reading),
                         b"the password is hidden: 73 61 6e, 4u")
        self.assertEqual(decoding.english_score(b"the p@ssw0rd is h1dd3n in the f1le"),
                         decoding.english_score(b"the password is hidden in the file"))

    def test_less_time_on_prose(self):
        text = PROSE[:2000]
        reading = decoding.LEET_READINGS[0]
        old = best_time(lambda: [old_read_look_alikes(text, reading) for _ in range(200)])
        new = best_time(lambda: [decoding._read_look_alikes(text, reading) for _ in range(200)])
        self.assertLess(new, old * 0.7, f"old {old:.3f} s, new {new:.3f} s")


class SingleByteKeys(unittest.TestCase):

    def test_the_same_keys_on_random_data(self):
        generator = random.Random(4343)
        for size in (0, 1, 2, 5, 20, 100, 1000):
            for alphabet in (bytes(range(256)), b"abc{}", b"etaoin shrdlu,.\n", bytes(range(0x30, 0x80))):
                for _ in range(40):
                    data = bytes(generator.choice(alphabet) for _ in range(size))
                    self.assertEqual(decoding.single_byte_keys(data), old_single_byte_keys(data), data)

    def test_the_same_keys_on_every_sample(self):
        for name, data in sample_data():
            with self.subTest(sample=name):
                data = data[:decoding.XOR_MAX_LENGTH]
                self.assertEqual(decoding.single_byte_keys(data), old_single_byte_keys(data))

    def test_a_flag_xored_with_one_byte_is_still_found(self):
        pattern = re.compile(rb"sample\{[^}]*\}")
        for key in (0x01, 0x42, 0x7B, 0x7D, 0xFF):
            data = make_samples.xor(b"junk sample{one_byte} junk", bytes([key]))
            self.assertIn(("xor key 0x%02x" % key, "sample{one_byte}"),
                          list(decoding.xor_attacks(data, pattern, decoding.known_starts("sample"))))

    def test_less_time_on_text(self):
        text = PROSE * 15   # about 52 KB, under XOR_MAX_LENGTH
        self.assertLess(len(text), decoding.XOR_MAX_LENGTH)
        old = best_time(lambda: [old_single_byte_keys(text) for _ in range(20)])
        new = best_time(lambda: [decoding.single_byte_keys(text) for _ in range(20)])
        self.assertLess(new, old * 0.7, f"old {old:.3f} s, new {new:.3f} s")


if __name__ == "__main__":
    unittest.main()
