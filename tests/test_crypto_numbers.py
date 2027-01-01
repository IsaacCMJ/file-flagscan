"""Tests for Step 56: the crypto_numbers check, which names a file of numbers as Diffie-Hellman or RSA.

Where the advice gives a formula, the test runs that formula on the sample and must get the flag: advice that
doesn't work would be worse than none.
"""
import hashlib
import unittest

import make_samples
from make_samples import P_521, P_607, xored
from tests.helpers import blocks, run, sample
from toolkit import checks
from toolkit.checks.crypto_numbers import MAX_LENGTH, numbers_in
from toolkit.config import load_config
from toolkit.model import Context, Kind, Target

CHECK = checks.load_checks()["crypto_numbers"]
PREFIX = make_samples.PREFIX
N = P_521 * P_607


def look(text):
    """Run the check on a text (or bytes). Returns (its progress line, notes, warnings, next actions)."""
    data = text if isinstance(text, bytes) else text.encode()
    found = CHECK.run(Target("numbers.txt", data), Context(prefix=PREFIX, config={}))
    steps, *rest = [[f.message for f in found if f.kind is kind]
                    for kind in (Kind.STEP, Kind.NOTE, Kind.WARNING, Kind.NEXT)]
    assert len(steps) == 1, steps
    return (steps[0].removeprefix("Crypto numbers: "), *rest)


def lines(**numbers):
    return "".join(f"{name} = {value}\n" for name, value in numbers.items())


def sample_numbers(name):
    with open(sample(name), encoding="ascii") as file:
        return numbers_in(file.read())


def as_text(number):
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


class ReadingNumbers(unittest.TestCase):
    def test_the_ways_a_number_is_written(self):
        text = "n = 15\ne: 3\n  c=0xFF,\nA = 7;\r\nb =\t9\n"
        self.assertEqual(numbers_in(text), {"n": 15, "e": 3, "c": 255, "A": 7, "b": 9})

    def test_lines_that_are_not_one_number(self):
        for line in ("n = 15 apples", "p = getPrime(1048)", "the n = 15", "enc = d2d0", "n = -5", "n = 1.5", "n == 5"):
            with self.subTest(line=line):
                self.assertEqual(numbers_in(line), {})

    def test_the_first_of_two_counts(self):
        self.assertEqual(numbers_in("n = 1\nn = 2\n"), {"n": 1})

    def test_a_number_python_refuses_to_read_is_left_out(self):
        self.assertEqual(numbers_in("n = " + "9" * 5000 + "\ne = 3\n"), {"e": 3})


class DiffieHellman(unittest.TestCase):
    def test_a_leaked_private_key(self):
        outcome, notes, warnings, advice = look(lines(g=2, p=P_521, A=12345, b=678))
        self.assertEqual(outcome, "looks like Diffie-Hellman (see below)")
        self.assertEqual(notes, ["looks like Diffie-Hellman: g (2 bits), p (521 bits), A (14 bits), b (10 bits)"])
        self.assertEqual(warnings, ["the private key b is in the file, and should have stayed secret"])
        self.assertEqual(len(advice), 1)
        self.assertIn("pow(A, b, p)", advice[0])

    def test_the_private_key_goes_with_the_other_sides_public_value(self):
        self.assertIn("pow(B, a, p)", look(lines(g=2, p=P_521, A=5, B=6, a=7))[3][0])
        self.assertIn("pow(A, b, p)", look(lines(g=2, p=P_521, A=5, B=6, a=7, b=8))[3][0])

    def test_a_private_key_with_only_its_own_public_value(self):
        advice = look(lines(g=2, p=P_521, B=6, b=8))[3]
        self.assertIn("Find the other side's public value, A", advice[0])

    def test_nothing_wrong_to_see(self):
        outcome, _, warnings, advice = look(lines(g=2, p=P_521, A=5, B=6))
        self.assertEqual(outcome, "looks like Diffie-Hellman (see below)")
        self.assertEqual(warnings, [])
        self.assertIn("Look for a private key", advice[0])

    def test_a_small_p(self):
        _, _, warnings, advice = look(lines(g=2, p=2**64 - 59, A=5))
        self.assertEqual(warnings, ["p is only 64 bits, which is small enough to break"])
        self.assertIn("discrete_log(p, A, g)", advice[0])

    def test_the_advice_gives_the_samples_flag(self):
        v = sample_numbers("dh_private_key.txt")
        with open(sample("dh_private_key.txt"), encoding="ascii") as file:
            hidden = bytes.fromhex(file.read().split("enc = ")[1])
        shared = pow(v["A"], v["b"], v["p"])
        self.assertEqual(xored(hidden, hashlib.sha256(as_text(shared)).digest()), b"sample{the_private_key_was_there}")


class Rsa(unittest.TestCase):
    def test_both_factors(self):
        outcome, notes, warnings, advice = look(lines(n=N, e=65537, c=99, p=P_521, q=P_607))
        self.assertEqual(outcome, "looks like RSA (see below)")
        self.assertTrue(notes[0].startswith("looks like RSA: n (1,128 bits), e (17 bits), c (7 bits), p"), notes)
        self.assertEqual(warnings, ["p and q, the secret factors of n, are in the file"])
        self.assertIn("d = pow(e, -1, (p - 1) * (q - 1)); m = pow(c, d, n)", advice[0])

    def test_one_factor(self):
        _, _, warnings, advice = look(lines(n=N, e=65537, c=99, q=P_607))
        self.assertEqual(warnings, ["q, a secret factor of n, is in the file"])
        self.assertIn("p = n // q; d = ", advice[0])

    def test_factors_and_no_n(self):
        self.assertIn("n = p * q; d = ", look(lines(p=P_521, q=P_607, e=65537, c=99))[3][0])

    def test_a_p_that_does_not_divide_n_is_no_factor(self):
        _, _, warnings, advice = look(lines(n=N, e=65537, c=99, p=12345, q=6789))
        self.assertEqual(warnings, [])
        self.assertIn("factordb.com", advice[0])

    def test_the_private_key_and_phi(self):
        _, _, warnings, advice = look(lines(n=N, d=77, c=99))
        self.assertEqual(warnings, ["the private key d is in the file, and should have stayed secret"])
        self.assertIn("m = pow(c, d, n)", advice[0])
        self.assertIn("d = pow(e, -1, phi)", look(lines(n=N, e=65537, c=99, phi=N - 5))[3][0])

    def test_a_small_e(self):
        _, _, warnings, advice = look(lines(n=N, e=3, c=99))
        self.assertEqual(warnings, ["e is only 3, which leaves a short message unprotected"])
        self.assertIn("integer_nthroot(c, 3)", advice[0])
        self.assertIn("c is the message", look(lines(n=N, e=1, c=99))[2][0])

    def test_a_small_n(self):
        _, _, warnings, advice = look(lines(n=2**200 + 1, e=65537, c=99))
        self.assertEqual(warnings, ["n is only 201 bits, which is small enough to factor"])
        self.assertIn("Factor n", advice[0])

    def test_capitals_and_longer_names(self):
        for text in (lines(N=N, E=65537, C=99), lines(modulus=N, e=65537, ciphertext=99), lines(n=hex(N), e="0x10001", ct=99)):
            with self.subTest(text=text[:20]):
                self.assertEqual(look(text)[0], "looks like RSA (see below)")

    def test_the_advice_gives_the_samples_flag(self):
        v = sample_numbers("rsa_factors.txt")
        d = pow(v["e"], -1, (v["p"] - 1) * (v["q"] - 1))
        self.assertEqual(as_text(pow(v["c"], d, v["n"])), b"sample{the_factors_were_there}")

    def test_the_small_e_advice_works(self):
        message = int.from_bytes(b"sample{short}", "big")
        c = pow(message, 3, N)
        self.assertEqual(c, message ** 3, "the message is short enough that n never comes into it")


class LeftAlone(unittest.TestCase):
    """What must not be called crypto."""

    def test_small_numbers_and_half_a_set(self):
        for text in (lines(n=5, e=3, c=7), lines(g=2, p=23, A=8, b=15), lines(n=N, e=65537), lines(g=2, p=P_521),
                     lines(g=2, p=P_521, a=5, b=6), lines(n=0, e=3, c=7), lines(p=0, q=P_521, e=3, c=7),
                     "", "just a sentence\n", lines(width=1920, height=1080)):
            with self.subTest(text=text[:30]):
                self.assertEqual(look(text), ("not Diffie-Hellman or RSA numbers", [], [], []))

    def test_a_long_text_is_skipped(self):
        self.assertEqual(look(b"a" * (MAX_LENGTH + 1))[0], "skipped: the text is over 1 MB")


class OtherText(unittest.TestCase):
    def test_utf16_windows_line_ends_and_a_byte_order_mark(self):
        text = lines(n=N, e=65537, c=99).replace("\n", "\r\n")
        for data in (text.encode("utf-16"), text.encode("utf-8-sig"), text.encode()):
            with self.subTest(start=data[:4]):
                self.assertEqual(look(data)[0], "looks like RSA (see below)")

    def test_both_systems_in_one_file(self):
        outcome, notes, _, _ = look(lines(g=2, p=P_521, A=5, n=N, e=65537, c=99))
        self.assertEqual(outcome, "looks like Diffie-Hellman and RSA (see below)")
        self.assertEqual(len(notes), 2)


class InAScan(unittest.TestCase):
    def test_it_is_in_every_profile(self):
        for profile, sequence in load_config()["sequence"]["default"].items():
            self.assertIn("crypto_numbers", sequence, profile)

    def test_the_advice_comes_before_the_general_list(self):
        _, out, _ = run(PREFIX, sample("dh_private_key.txt"), "--brief")
        block = blocks(out)["dh_private_key.txt"]
        self.assertIn("Crypto numbers: looks like Diffie-Hellman (see below)", block)
        self.assertIn("1. Work out the shared key in Python: pow(A, b, p)", block)

    def test_rsa_with_nothing_wrong_to_see(self):
        _, out, _ = run(PREFIX, sample("rsa_public.txt"), "--brief")
        block = blocks(out)["rsa_public.txt"]
        self.assertNotIn("[!]", block)
        self.assertIn("1. Look n up on factordb.com", block)


if __name__ == "__main__":
    unittest.main()
