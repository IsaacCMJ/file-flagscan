"""Tests for Phase 2: decoding text. The samples themselves are checked by test_flagscan
(every sample must give exactly its flags); these tests cover how the flag was reached and
the decoders' strictness.
"""
import unittest

import make_samples
from tests.helpers import FEW_TRIES, blocks, run, sample, usable
from toolkit import decoding
from toolkit.checks.flag_search import flag_pattern

PATTERN = flag_pattern("sample")


def decode_with(name, text):
    """What one named decoder makes of a piece of text: a list of decoded results."""
    item = next(d for d in decoding.DECODERS if d.name == name)
    return [decoded for _, decoded in item.decode(text)]


class HowTheFlagWasReached(unittest.TestCase):
    def test_report_says_which_decoding_led_to_the_flag(self):
        # samples whose flag only --profile full finds are checked in test_wide_pixels
        with_how = [s for s in usable(make_samples.SAMPLES) if s.how and s.profile == "quick"]
        self.assertTrue(with_how)
        _, out, _ = run("sample", *(sample(s.name) for s in with_how), clue_tries=FEW_TRIES)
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


class BruteDecoders(unittest.TestCase):
    """Step 11: caesar, rot47, atbash and reverse work on anything, so the search must rein them in."""

    def test_two_rotations_in_a_row_are_never_tried(self):
        # rot5 of rot8 text is only reachable as the single step rot13
        text = make_samples.caesar(make_samples.caesar(b"sample{twice_rotated}", 5), 8)
        self.assertEqual(decoding.search(text, PATTERN), [("sample{twice_rotated}", ["rot13"])])
        # atbash then rot13 really does need two rotations in a row, so it is deliberately not found
        text = make_samples.caesar(make_samples.atbash(b"sample{two_kinds}"), 13)
        self.assertEqual(decoding.search(text, PATTERN), [])

    def test_a_rotation_may_follow_a_strict_decoder_or_reverse(self):
        text = make_samples.caesar(b"sample{backwards_and_rotated}", 13)[::-1]
        (flag, steps), = decoding.search(text, PATTERN)
        self.assertEqual(flag, "sample{backwards_and_rotated}")
        self.assertEqual(sorted(steps), ["reverse", "rot13"])

    def test_plain_writing_and_noise_give_no_flag(self):
        for name in ("ordinary_writing.txt", "noise.dat", "almost_flags.txt"):
            _, out, _ = run("sample", sample(name))
            self.assertNotIn("[+]", out, name)

    def test_brute_decoders_stay_fast_on_a_long_text(self):
        import time
        text = (b"The quick brown fox jumps over the lazy dog. " * 40)
        started = time.perf_counter()
        decoding.search(text, PATTERN)
        self.assertLess(time.perf_counter() - started, 2.0)


class Xor(unittest.TestCase):
    """Step 12: single-byte keys are all tried; a repeating key is worked out from the flag's known start."""

    STARTS = decoding.known_starts("sample")

    def attack(self, data):
        return list(decoding.xor_attacks(data, PATTERN, self.STARTS))

    def test_single_byte_key(self):
        self.assertEqual(self.attack(make_samples.xor(b"junk sample{one} junk", b"\x42")), [("xor key 0x42", "sample{one}")])

    def test_repeating_key_needs_the_flag_at_the_start(self):
        self.assertEqual(self.attack(make_samples.xor(b"sample{at_the_start}", b"KEY")), [("xor key 'KEY'", "sample{at_the_start}")])
        self.assertEqual(self.attack(make_samples.xor(b"junk sample{later}", b"KEY")), [])

    def test_key_length_limit_is_one_byte_of_proof(self):
        # "sample{" is 7 known bytes; with 1 byte of proof the longest provable key is 6
        self.assertEqual(len(self.attack(make_samples.xor(b"sample{six}", b"ABCDEF"))), 1)
        self.assertEqual(self.attack(make_samples.xor(b"sample{seven}", b"ABCDEFG")), [])

    def test_plain_data_is_not_reported_as_xor_with_a_zero_key(self):
        self.assertEqual(self.attack(b"sample{already_plain}"), [])

    def test_long_data_is_skipped(self):
        self.assertEqual(self.attack(make_samples.xor(b"sample{big}", b"\x42") + bytes(decoding.XOR_MAX_LENGTH)), [])

    def test_noise_gives_no_flag(self):
        self.assertEqual(self.attack(make_samples.noise(20000)), [])

    def test_xor_is_allowed_after_a_rotation_step(self):
        # Isaac's choice in Step 12: rot13 of a hex string, then hex, then XOR is a chain the search follows
        hidden = make_samples.caesar(make_samples.xor(b"sample{rot_then_xor}", b"\x05").hex().encode(), 13)
        hits = decoding.search(hidden, PATTERN, starts=self.STARTS)
        self.assertEqual(hits, [("sample{rot_then_xor}", ["rot13", "hex", "xor key 0x05"])])


class ReadableResults(unittest.TestCase):
    """Step 13: decoded results that read like language are shown, best first, even beside a flag."""

    def readable_in(self, block):
        marker = "[*] readable: "
        return [line.strip()[len(marker):] for line in block.splitlines() if line.strip().startswith(marker)]

    def test_every_sample_shows_exactly_its_readable_messages(self):
        _, out, _ = run("sample", *(sample(s.name) for s in usable(make_samples.SAMPLES)), clue_tries=FEW_TRIES)
        report = blocks(out)
        for s in usable(make_samples.SAMPLES):
            with self.subTest(sample=s.name, why=s.about):
                self.assertEqual(self.readable_in(report[s.name]), s.readable)

    def test_path_is_shown_under_the_message(self):
        _, out, _ = run("sample", sample("base64_hint.txt"))
        self.assertIn("[*] readable: look inside the second file for the key\n      found in: line 2, via base64", out)

    def test_scoring_tells_language_from_gibberish(self):
        score = decoding.english_score
        self.assertGreater(score(b"The secret meeting is at noon by the old bridge"), decoding.READABLE_ENOUGH)
        self.assertGreater(score(b"MAKE IT WORK"), decoding.READABLE_ENOUGH)
        self.assertEqual(score(b"PDNH LW ZRUN"), 0.0, "a wrong caesar shift")
        self.assertEqual(score(b"egdirb dlo eht yb noon ta si gniteem terces ehT"), 0.0, "English backwards")
        self.assertEqual(score(b"c2FtcGxle29uZV9sYXllcl9iYXNlNjR9"), 0.0, "base64 is not language")
        self.assertEqual(score(b"tiny"), 0.0)

    def test_ctf_words_count_as_real_words(self):
        # every word here comes from CTF_WORDS, none from the everyday list
        hint = b"decrypt cipher xor key extract hidden flag"
        self.assertFalse(set(hint.decode().split()) & decoding.COMMON_WORDS)
        self.assertGreater(decoding.english_score(hint), decoding.READABLE_ENOUGH)

    def test_look_alike_symbols_are_read_as_letters(self):
        score = decoding.english_score
        self.assertGreater(score(b"th3 p@ssw0rd 1s h1dd3n"), decoding.READABLE_ENOUGH)
        self.assertGreater(score(b"th3 f1@g 1s 1n th3 f1l3"), decoding.READABLE_ENOUGH, "1 read as l in f1@g and f1l3")
        self.assertGreater(score(b"7h3 k3y 15 x0r"), decoding.READABLE_ENOUGH, "7 as t, 5 as s")
        self.assertEqual(score(b"93 41 07 55 18 26 30"), 0.0, "plain numbers are not words")
        self.assertEqual(score(b"c2FtcGxle29uZV9sYXllcl9iYXNlNjR9"), 0.0, "base64 still isn't language")

    def test_the_two_word_lists_do_not_overlap(self):
        self.assertEqual(decoding.COMMON_WORDS & decoding.CTF_WORDS, frozenset())

    def test_at_most_five_are_shown(self):
        import base64
        sentences = [f"this is message number {word} and it is the one".encode()
                     for word in ("one", "two", "three", "four", "five", "six", "seven")]
        text = "\n".join(base64.b64encode(s).decode() for s in sentences)
        _, out, _ = run("sample", "--text", text)
        self.assertEqual(out.count("[*] readable: "), 5)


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
