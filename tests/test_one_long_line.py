"""Tests for Step 39: a text written on one long line is split into lines in a moment.

Decode splits a big text (1 MB or more) into lines one at a time (decoding._lines). It matched a
whole line with a pattern, and on a line with no break the pattern read the rest of the text again
from every place in it: a 40 KB line took 12 seconds on Windows, and a 1.6 MB log written on one
line took 5.7 hours. It now looks for each line break instead.
"""
import base64
import tempfile
import time
import unittest
from pathlib import Path

from tests.helpers import run
from toolkit.decoding import _lines, first_pieces, ordered_pieces

# about 1.1 MB of log lines with a flag at the end, written out as base64 on one line (1.4 MB)
BLOB = base64.b64encode(b"".join(b"log entry %d: nothing to see here\n" % number for number in range(30000))
                        + b"the end: sample{one_long_line}\n")


def quick_enough(test):
    """Fails at once where the old pattern is back, before a test on a big text would take hours."""
    started = time.perf_counter()
    test.assertEqual(list(_lines(b"A" * 40_000)), [b"A" * 40_000])
    test.assertLess(time.perf_counter() - started, 0.5, "the old pattern took 12 seconds on Windows")


class SplitLikeSplitlines(unittest.TestCase):
    def test_the_same_lines(self):
        for data in (b"", b"a", b"one line", b"a\n", b"a\r\nb\rc\nd", b"\n\n", b"a\r\n\r\nb\r", b"x\ry\n",
                     b"\r\n", b"\r\r\n", b"\n\r", b"a\n\nb"):
            with self.subTest(data=data):
                self.assertEqual(list(_lines(data)), data.splitlines())


class OneLongLine(unittest.TestCase):
    def test_a_line_with_no_break_is_split_at_once(self):
        quick_enough(self)

    def test_a_big_text_on_one_line_gives_the_same_pieces(self):
        quick_enough(self)
        self.assertEqual(BLOB.count(b"\n"), 0)
        started = time.perf_counter()
        self.assertEqual(first_pieces(BLOB, 500), (ordered_pieces(BLOB)[:500], 1, True))
        self.assertLess(time.perf_counter() - started, 5)

    def test_the_flag_inside_is_found(self):
        quick_enough(self)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "blob.txt"
            path.write_bytes(BLOB)
            code, out, _ = run("sample", path, "--no-tools")
        self.assertEqual(code, 0)
        self.assertIn("  Base64 Decode: flag found", out)
        self.assertIn("[+] sample{one_long_line}", out)


if __name__ == "__main__":
    unittest.main()
