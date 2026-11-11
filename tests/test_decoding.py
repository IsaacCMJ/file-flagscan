"""Tests for Phase 2: decoding text. The samples themselves are checked by test_flagscan
(every sample must give exactly its flags); these tests cover how the flag was reached and
the decoders' strictness.
"""
import unittest

import make_samples
from tests.helpers import blocks, run, sample
from toolkit import decoding
from toolkit.checks.flag_search import flag_pattern

PATTERN = flag_pattern("sample")


def decode_with(name, text):
    """What one named decoder makes of a piece of text: a list of decoded results."""
    item = next(d for d in decoding.DECODERS if d.name == name)
    return [decoded for _, decoded in item.decode(text)]


class HowTheFlagWasReached(unittest.TestCase):
    def test_report_says_which_decoding_led_to_the_flag(self):
        with_how = [s for s in make_samples.SAMPLES if s.how]
        self.assertTrue(with_how)
        _, out, _ = run("sample", *(sample(s.name) for s in with_how))
        report = blocks(out)
        for s in with_how:
            with self.subTest(sample=s.name, why=s.about):
                self.assertIn(f"via {s.how}\n", report[s.name] + "\n")

    def test_where_names_the_line(self):
        _, out, _ = run("sample", sample("hex_line.txt"))
        self.assertIn("found in: line 2, via hex", out)


class Strictness(unittest.TestCase):
    """Each decoder must refuse input that isn't its kind, instead of producing rubbish."""

    def test_base64_refuses_short_or_wrong_text(self):
        self.assertEqual(decode_with("base64", b"hello"), [])
        self.assertEqual(decode_with("base64", b"not base64 at all!"), [])
        self.assertEqual(decode_with("base64", b"c2FtcGxle2hpfQ=="), [b"sample{hi}"])
        self.assertEqual(decode_with("base64", b"c2FtcGxle2hpfQ"), [b"sample{hi}"], "padding may be missing")

    def test_hex_needs_whole_pairs(self):
        self.assertEqual(decode_with("hex", b"73616d706c65"), [b"sample"])
        self.assertEqual(decode_with("hex", b"73 61 6d 70 6c 65"), [b"sample"])
        self.assertEqual(decode_with("hex", b"73616d706c6"), [], "an odd number of digits is not hex")
        self.assertEqual(decode_with("hex", b"zz616d706c65"), [])

    def test_binary_needs_groups_of_eight(self):
        self.assertEqual(decode_with("binary", b"01110011 01100001"), [b"sa"])
        self.assertEqual(decode_with("binary", b"0111 0011"), [])

    def test_numbers_reads_decimal_and_octal(self):
        self.assertEqual(decode_with("numbers", b"115 97 109 112"), [b"samp"], "97 can't be octal, so decimal only")
        self.assertEqual(decode_with("numbers", b"163 141 155 160")[-1], b"samp", "octal reading")
        self.assertEqual(decode_with("numbers", b"300 400 500 600"), [])

    def test_morse(self):
        self.assertEqual(decode_with("morse", b".... . .-.. .-.. --- / .-- --- .-. .-.. -.."), [b"HELLO WORLD"])
        self.assertEqual(decode_with("morse", b"..-.-.-.-.-.-. nonsense"), [])

    def test_base32_and_url(self):
        self.assertEqual(decode_with("base32", b"ONQW24DMMU======"), [b"sample"])
        self.assertEqual(decode_with("url", b"%73%61mple"), [b"sample"])
        self.assertEqual(decode_with("url", b"100% sure"), [])


class Chains(unittest.TestCase):
    """Step 10: stacked layers are followed, shortest chain first, up to a limit."""

    def test_chain_limit_decides_how_deep_it_goes(self):
        eight = make_samples.layers(b"sample{eight_times}", 8)
        self.assertEqual(decoding.search(eight, PATTERN, max_chain=6), [])
        self.assertEqual(decoding.search(eight, PATTERN, max_chain=8), [("sample{eight_times}", ["base64"] * 8)])

    def test_garbage_is_a_dead_end(self):
        # this is valid base64, but it decodes to unreadable bytes, so nothing is built on top of it
        rubbish = make_samples.layers(bytes(range(200, 256)) * 3, 1)
        self.assertEqual(decoding.search(rubbish, PATTERN), [])

    def test_same_flag_reached_two_ways_is_reported_once_with_the_shorter_way(self):
        hits = decoding.search(b"sample{x}".hex().encode(), PATTERN)
        self.assertEqual(hits, [("sample{x}", ["hex"])])

    def test_ordinary_writing_makes_few_results(self):
        # strict decoders refuse plain English, so the tree stays tiny
        self.assertEqual(decoding.search(b"The quick brown fox jumps over the lazy dog", PATTERN), [])


class Pieces(unittest.TestCase):
    def test_whole_text_lines_and_long_words_are_all_tried(self):
        text = b"first line here\nsecond aGVsbG8gd29ybGQh end\n"
        where = dict(decoding.pieces(text))
        self.assertIn("the whole text", where)
        self.assertEqual(where["line 2"], b"second aGVsbG8gd29ybGQh end")
        self.assertIn(b"aGVsbG8gd29ybGQh", where.values())

    def test_short_pieces_are_skipped(self):
        self.assertEqual(decoding.pieces(b"tiny"), [])


class TypedText(unittest.TestCase):
    def test_text_option_scans_without_a_file(self):
        code, out, _ = run("sample", "--text", "c2FtcGxle3R5cGVkX2lufQ==")
        self.assertEqual(code, 0)
        self.assertIn("[text you typed]", out)
        self.assertIn("[+] sample{typed_in}", out)
        self.assertIn("via base64", out)

    def test_text_and_files_together(self):
        _, out, _ = run("sample", sample("base64.txt"), "--text", "nothing to see")
        self.assertEqual(list(blocks(out)), ["base64.txt", "text you typed"])

    def test_empty_text_is_an_error(self):
        code, _, err = run("sample", "--text", "   ")
        self.assertEqual(code, 2)
        self.assertIn("--text was given nothing", err)


if __name__ == "__main__":
    unittest.main()
