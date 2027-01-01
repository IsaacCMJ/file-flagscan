"""Step 47: the decoder search does less repeated work, with the same results.

On the text files of a disk image, decode spent its time on each decoded result: scoring it as English, trying
it as XORed data, and asking the hex decoder about it. Four things are now done once, or not at all:
- the English score finds the words that its two look-alike readings change once, not once for each, scores
  a reading only when it differs from the text and from the other reading, finds the words in the bytes
  themselves, and weighs all the letters in one pass;
- the hex decoder refuses a text holding a character that is neither a hex digit nor part of a separator before
  taking the separators out of all of it;
- XOR tries a one-byte key only when it turns two bytes in a row into the end of a flag's start, such as "e{";
- the search finds whether a result is text enough for the brute decoders once, not once for each.
These tests keep the old ways as the reference: the new ones give the same, and take less time.
"""
import random
import re
import unittest

from tests.test_faster_decode import PROSE, best_time, sample_data
from toolkit import decoding
from toolkit.checks.flag_search import flag_pattern


def old_score(data):
    """_score before Step 47."""
    if len(data) < 8 or 1 - len(data.translate(None, decoding._LETTERS_AND_SPACES)) / len(data) < 0.8:
        return 0.0
    words = re.findall(r"[a-z]+", data.decode("latin-1").lower())
    known = [word for word in words if word in decoding.KNOWN_WORDS]
    if len(known) < 2:
        return 0.0
    letter_count = sum(len(word) for word in words)
    word_share = sum(len(word) for word in known) / letter_count
    if word_share < decoding.ENOUGH_KNOWN_WORDS:
        return 0.0
    letter_score = (sum(decoding._LETTER_WEIGHT[char] for word in words for char in word) / letter_count + 1.75) / 0.5
    return letter_score + word_share


def old_english_score(data):
    """english_score before Step 47."""
    data = data[:2000]
    plain = old_score(data)
    if not decoding._HAS_LOOK_ALIKES.search(data):
        return plain
    return max(plain, *(old_score(decoding._read_look_alikes(data, reading)) for reading in decoding.LEET_READINGS))


def old_hex_decode(data):
    """The hex decoder before Step 47."""
    text = decoding._text(data)
    if not text:
        return
    text = re.sub(r"0x|\\x|[\s:,]", "", text, flags=re.IGNORECASE)
    if len(text) >= 8 and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
        yield "hex", bytes.fromhex(text)


def old_xor_attacks(data, pattern, starts):
    """xor_attacks before Step 47: every one-byte key that makes a { and a } is tried."""
    if not data or len(data) > decoding.XOR_MAX_LENGTH:
        return
    found = set()
    for key in decoding.single_byte_keys(data):
        for match in pattern.finditer(data.translate(decoding._XOR_TABLES[key])):
            flag = match.group().decode("ascii")
            if flag not in found:
                found.add(flag)
                yield decoding._show_key(bytes([key])), flag
    for start in starts:
        if len(data) < len(start):
            continue
        stream = bytes(a ^ b for a, b in zip(data, start))
        for length in range(2, len(start) - decoding.XOR_PROOF + 1):
            if stream[length:] != stream[:-length]:
                continue
            key = stream[:length]
            if not any(key):
                continue
            plain = bytes(byte ^ key[i % length] for i, byte in enumerate(data))
            for match in pattern.finditer(plain):
                flag = match.group().decode("ascii")
                if flag not in found:
                    found.add(flag)
                    yield decoding._show_key(key), flag


def rotations(text):
    """The text and what the brute decoders make of it, as the search scores them."""
    yield text
    yield text[::-1]
    yield text.translate(decoding.ROT47)
    yield text.translate(decoding.ATBASH)
    for shift in range(1, 26):
        yield text.translate(decoding.CAESAR[shift])


def lines_of_every_sample():
    for name, data in sample_data():
        for line in data.splitlines()[:2000]:
            yield name, line


class EnglishScore(unittest.TestCase):

    def test_the_same_score_on_random_data(self):
        alphabet = b"abcdeEFGHxyz theandofTHE0123456789@$!_- .,{}\n\t\x00\xff\xc3\xa9\xc0\xdf"
        generator = random.Random(47)
        for size in (0, 7, 8, 9, 12, 40, 300, 2500):
            for _ in range(600 if size < 300 else 60):
                data = bytes(generator.choice(alphabet) for _ in range(size))
                self.assertEqual(decoding.english_score(data), old_english_score(data), data)

    def test_the_same_score_on_words_with_look_alikes(self):
        words = [b"the", b"flag", b"is", b"hidden", b"h1dd3n", b"p@ssw0rd", b"f1le", b"1n", b"s3cr3t", b"4u", b"73",
                 b"md5", b"x86", b"2nd", b"the1", b"!!", b"$ecret", b"k3y", b"lo0k", b"inside", b"of", b"and"]
        generator = random.Random(4747)
        for _ in range(3000):
            data = b" ".join(generator.choice(words) for _ in range(generator.randint(1, 30)))
            for text in (data, data.upper(), data.title()):
                self.assertEqual(decoding.english_score(text), old_english_score(text), text)

    def test_the_same_score_on_every_sample_and_what_the_brute_decoders_make_of_it(self):
        for name, line in lines_of_every_sample():
            with self.subTest(sample=name):
                for text in rotations(line[:2000]):
                    self.assertEqual(decoding.english_score(text), old_english_score(text), text)

    def test_bytes_lower_makes_the_same_letters_as_latin_1_lowered(self):
        letters = "abcdefghijklmnopqrstuvwxyz"
        for value in range(256):
            lowered = bytes([value]).decode("latin-1").lower()
            if value < 128:
                self.assertEqual(lowered, bytes([value]).lower().decode("latin-1"))
            else:
                self.assertFalse(set(lowered) & set(letters), value)

    def test_less_time_on_prose_and_its_rotations(self):
        texts = list(rotations(PROSE[:2000]))
        old = best_time(lambda: [old_english_score(text) for text in texts * 4])
        new = best_time(lambda: [decoding.english_score(text) for text in texts * 4])
        self.assertLess(new, old * 0.8, f"old {old:.3f} s, new {new:.3f} s")


class Hex(unittest.TestCase):

    def test_the_same_on_random_text(self):
        alphabets = (b"0123456789abcdefABCDEF", b"0123456789abcdef xX\\:,\n\t", b"0123456789abcdefg xX\\:,\x1c\x0b",
                     b"41 42 0x43 \\x44 ,:", b"hex 41 the 0X \\X")
        generator = random.Random(4700)
        for alphabet in alphabets:
            for size in (0, 1, 7, 8, 9, 16, 33, 200):
                for _ in range(300):
                    data = bytes(generator.choice(alphabet) for _ in range(size))
                    self.assertEqual(list(decoding.hex_decode(data)), list(old_hex_decode(data)), data)

    def test_the_same_on_every_sample_line(self):
        for name, line in lines_of_every_sample():
            with self.subTest(sample=name):
                self.assertEqual(list(decoding.hex_decode(line)), list(old_hex_decode(line)), line)

    def test_what_it_still_reads(self):
        for text in (b"73616d706c65", b"0x73 0x61 0x6d 0x70", b"\\x73\\x61\\x6d\\x70", b"73:61:6d:70", b"73,61,6d,70",
                     b"73 61\n6d 70", b"0X73 0X61 \\X6D 0x70"):
            self.assertEqual(list(decoding.hex_decode(text)), list(old_hex_decode(text)), text)
            self.assertTrue(list(decoding.hex_decode(text)), text)

    def test_less_time_on_prose(self):
        old = best_time(lambda: [list(old_hex_decode(PROSE)) for _ in range(200)])
        new = best_time(lambda: [list(decoding.hex_decode(PROSE)) for _ in range(200)])
        self.assertLess(new, old * 0.5, f"old {old:.3f} s, new {new:.3f} s")


class XorKeys(unittest.TestCase):
    """A one-byte key is left out only when the flag pattern finds nothing with it."""

    PREFIXES = ("sample", "picoCTF", "flag_", "CTF", "x", "", "é", "Key9")   # a flag of "é" can't be shown as text

    def keys_leave_out_only_keys_that_find_nothing(self, data, prefix):
        pattern, starts = flag_pattern(prefix), decoding.known_starts(prefix)
        old, new = decoding.single_byte_keys(data), decoding.single_byte_keys(data, starts)
        self.assertEqual(new, sorted(new))
        self.assertLessEqual(set(new), set(old))
        for key in sorted(set(old) - set(new)):
            self.assertIsNone(pattern.search(data.translate(decoding._XOR_TABLES[key])), (prefix, key, data))
        return old, new

    def planted(self, generator, prefix, size, alphabet):
        """Data holding a flag in any case the pattern accepts, XORed with a key, among other bytes."""
        cased = "".join(generator.choice((char.lower(), char.upper())) if char.isascii() else char for char in prefix)
        body = bytes(generator.choice(b"abcXYZ019_!-|~") for _ in range(generator.randint(1, 12)))
        flag = cased.encode() + b"{" + body + b"}"
        noise = bytes(generator.choice(alphabet) for _ in range(size))
        cut = generator.randint(0, size)
        key = generator.randint(1, 255)
        return (noise[:cut] + flag + noise[cut:]).translate(decoding._XOR_TABLES[key]), key

    def test_a_flag_in_any_case_is_still_found_with_its_key(self):
        generator = random.Random(470)
        for prefix in self.PREFIXES:
            for size in (0, 5, 40, 300):
                for alphabet in (bytes(range(256)), b"etaoin shrdlu,.\n{}", bytes(range(0x30, 0x80))):
                    for _ in range(25):
                        data, key = self.planted(generator, prefix, size, alphabet)
                        old, new = self.keys_leave_out_only_keys_that_find_nothing(data, prefix)
                        self.assertIn(key, new, (prefix, data))
                        if prefix.isascii():
                            pattern, starts = flag_pattern(prefix), decoding.known_starts(prefix)
                            self.assertEqual(list(decoding.xor_attacks(data, pattern, starts)),
                                             list(old_xor_attacks(data, pattern, starts)), (prefix, data))

    def test_random_data_with_no_flag(self):
        generator = random.Random(471)
        for prefix in self.PREFIXES:
            for size in (1, 2, 30, 500, 3000):
                for alphabet in (bytes(range(256)), b"abc{}eE", b"e{E}" + bytes(range(0x30, 0x40))):
                    for _ in range(10):
                        data = bytes(generator.choice(alphabet) for _ in range(size))
                        self.keys_leave_out_only_keys_that_find_nothing(data, prefix)

    def test_the_same_attacks_on_every_sample(self):
        pattern, starts = flag_pattern("sample"), decoding.known_starts("sample")
        for name, data in sample_data():
            with self.subTest(sample=name):
                self.keys_leave_out_only_keys_that_find_nothing(data[:decoding.XOR_MAX_LENGTH], "sample")
                self.assertEqual(list(decoding.xor_attacks(data, pattern, starts)),
                                 list(old_xor_attacks(data, pattern, starts)))

    def test_the_keys_that_turn_two_bytes_in_a_row_into_a_pair(self):
        generator = random.Random(473)
        pairs = {b"e{", b"E{", b"\x00\xff"}
        for size in (0, 1, 2, 3, 10, 100, 1000):
            for alphabet in (bytes(range(256)), b"\x00\x00\x01eE{\xff", b"ab"):
                for _ in range(30):
                    data = bytes(generator.choice(alphabet) for _ in range(size))
                    expected = {key for key in range(256)
                                if any(pair.translate(decoding._XOR_TABLES[key]) in data for pair in pairs)}
                    self.assertEqual(decoding._keys_making(data, pairs), expected, data)

    def test_with_no_prefix_every_key_that_makes_braces_is_tried(self):
        data = bytes(range(256))
        self.assertEqual(decoding.single_byte_keys(data, decoding.known_starts("")), decoding.single_byte_keys(data))

    def test_fewer_keys_and_less_time_on_bytes_out_of_base64(self):
        generator = random.Random(472)
        pieces = [bytes(generator.randrange(256) for _ in range(generator.randint(20, 200))) for _ in range(200)]
        pattern, starts = flag_pattern("sample"), decoding.known_starts("sample")
        tried = sum(len(decoding.single_byte_keys(piece)) for piece in pieces)
        kept = sum(len(decoding.single_byte_keys(piece, starts)) for piece in pieces)
        self.assertLess(kept, tried / 5, (kept, tried))

        old = best_time(lambda: [list(old_xor_attacks(piece, pattern, starts)) for piece in pieces])
        new = best_time(lambda: [list(decoding.xor_attacks(piece, pattern, starts)) for piece in pieces])
        self.assertLess(new, old * 0.7, f"old {old:.3f} s, new {new:.3f} s")


if __name__ == "__main__":
    unittest.main()
