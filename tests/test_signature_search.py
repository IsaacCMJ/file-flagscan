"""Tests for Step 40: hidden files looks for each signature by its first bytes, with bytes.find.

One pattern for every signature read about 7 MB a second (a 210 MB disk: 32 seconds). Each
signature's fixed first bytes are now found with bytes.find, and the rest of its pattern is checked
where they are: 1.2 seconds for the same disk, and the same signatures found.
"""
import os
import random
import re
import time
import unittest
from pathlib import Path

import make_samples
from tests.helpers import SAMPLES
from toolkit.checks import hidden_files
from toolkit.checks.hidden_files import INSIDE_SIGNATURES, SIGNATURE_STARTS, signature_hits

# the one pattern hidden files used before, for every signature at once
ONE_PATTERN = re.compile(b"|".join(b"(" + pattern + b")" for pattern, _, _ in INSIDE_SIGNATURES), re.DOTALL)

# a real start for every signature, each variant of its last byte included
PLANTED = [b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff\xdb", b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xee",
           b"GIF87a", b"GIF89a", b"%PDF-1.7", b"PK\x03\x04", b"\x1f\x8b\x08\x00", b"\x1f\x8b\x08\x1f",
           b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07\x00", b"\x7fELF", b"SQLite format 3\x00"]
# and some that are nearly signatures
NEAR = [b"\x89PNG\r\n\x1a", b"\xff\xd8\xff\xd8", b"\xff\xd8\xff\xff", b"GIF88a", b"GIF8", b"%PDF", b"PK\x03\x05",
        b"\x1f\x8b\x08\x20", b"\x1f\x8b\x09\x00", b"7z\xbc\xaf\x27", b"Rar!\x1a", b"\x7fEL", b"SQLite format 3 "]


def old_hits(data):
    return [(match.start(), match.lastindex) for match in ONE_PATTERN.finditer(data)]


def new_hits(data):
    return [(hit.start(), hit.lastindex) for hit in signature_hits(data)]


def mixed(size, seed):
    """Unreadable bytes and text, with every signature and near miss planted all through it."""
    chance = random.Random(seed)
    parts, total = [], 0
    while total < size:
        roll = chance.random()
        part = (chance.choice(PLANTED) if roll < 0.2 else chance.choice(NEAR) if roll < 0.4
                else chance.randbytes(chance.randint(0, 40)) if roll < 0.7
                else b"Pretty Simple Grey Rabbits %d, 7 of them " % chance.randint(0, 99))
        parts.append(part)
        total += len(part)
    return b"".join(parts)


class TheStarts(unittest.TestCase):
    def test_every_signature_has_its_start(self):
        self.assertEqual(set(SIGNATURE_STARTS), {extension for _, extension, _ in INSIDE_SIGNATURES})

    def test_each_start_is_where_its_pattern_starts(self):
        for pattern, extension, _ in INSIDE_SIGNATURES:
            with self.subTest(signature=extension):
                start = SIGNATURE_STARTS[extension]
                found = [planted for planted in PLANTED if re.match(pattern, planted, re.DOTALL)]
                self.assertTrue(found, "a planted start for every signature")
                self.assertTrue(all(planted.startswith(start) for planted in found))
                for place in range(len(start)):   # and every byte of the start is needed
                    changed = bytearray(found[0])
                    changed[place] ^= 0x01
                    self.assertIsNone(re.match(pattern, bytes(changed), re.DOTALL))


class TheSameHits(unittest.TestCase):
    def test_on_every_sample(self):
        for sample in make_samples.SAMPLES:   # not what other tests save beside them (bit-plane folders)
            with self.subTest(sample=sample.name):
                data = (Path(SAMPLES) / sample.name).read_bytes()
                self.assertEqual(new_hits(data), old_hits(data))

    def test_on_mixed_data(self):
        for seed in range(20):
            with self.subTest(seed=seed):
                data = mixed(20_000, seed)
                self.assertEqual(new_hits(data), old_hits(data))
                self.assertGreater(len(new_hits(data)), 50)

    def test_one_inside_another(self):
        # a gzip's fourth byte can start another gzip: only the first counts, as with the one pattern
        data = b"\x1f\x8b\x08\x1f\x8b\x08\x00"
        self.assertEqual(new_hits(data), old_hits(data))
        self.assertEqual(new_hits(data), [(0, 6)])
        self.assertEqual(new_hits(b"\xff\xd8\xff\xd8\xff\xe0"), [(2, 2)], "a JPEG start that fails, then one that holds")

    def test_none(self):
        self.assertEqual(signature_hits(b""), [])
        self.assertEqual(signature_hits(os.urandom(0) + b"plain words only"), [])

    def test_the_check_reads_hits_as_it_read_matches(self):
        hit = signature_hits(b"xx" + PLANTED[0])[0]
        self.assertEqual((hit.start(), INSIDE_SIGNATURES[hit.lastindex - 1][1]), (2, "png"))
        self.assertFalse(hasattr(hidden_files, "_INSIDE"), "the one pattern is gone")


class Faster(unittest.TestCase):
    def test_ten_megabytes(self):
        data = mixed(10_000_000, 99)
        started = time.perf_counter()
        signature_hits(data)
        self.assertLess(time.perf_counter() - started, 2, "the one pattern took about 1.5 seconds for 10 MB")


if __name__ == "__main__":
    unittest.main()
