"""Tests for Step 15: strings inside binary files.

The flags and readable messages of the strings samples are checked with every other sample in
test_flagscan and test_decoding; these tests cover what is specific to strings.
"""
import time
import unittest

import make_samples
from tests.helpers import blocks, run, sample
from toolkit import advisor
from toolkit.checks.strings import extract_strings
from toolkit.model import Context, Finding, Kind, Target


class Extracting(unittest.TestCase):
    def test_plain_and_utf16_strings_with_their_offsets(self):
        data = b"\xff\xfe" + b"hello world" + b"\x00\xff" + "wide text".encode("utf-16-le") + b"\xff"
        self.assertEqual(extract_strings(data), [(2, b"hello world", False), (15, b"wide text", True)])

    def test_runs_shorter_than_six_are_not_strings(self):
        self.assertEqual(extract_strings(b"\xffabcde\xff"), [])
        self.assertEqual(extract_strings(b"\xffabcdef\xff"), [(1, b"abcdef", False)])


class InTheReport(unittest.TestCase):
    def test_count_line(self):
        _, out, _ = run("sample", sample("strings_keywords.dat"), sample("strings_utf16.dat"))
        report = blocks(out)
        self.assertIn("[*] 3 readable strings\n", report["strings_keywords.dat"] + "\n")
        self.assertIn("[*] 1 readable string, 1 of them UTF-16", report["strings_utf16.dat"])

    def test_interesting_strings_are_listed_with_their_position(self):
        _, out, _ = run("sample", sample("strings_keywords.dat"))
        block = blocks(out)["strings_keywords.dat"]
        self.assertIn("[*] string: password=hunter2\n      found in: offset 0x12c", block)
        self.assertIn("[*] string: hint: look at the pixels", block)
        self.assertNotIn("libc.so.6", block, "a string with no CTF word in it is counted but not listed")

    def test_key_must_be_a_word_of_its_own(self):
        with_key = make_samples.binary_with(b"the key=1234", b"monkey business", b"keyboard layout")
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "keys.dat"
            path.write_bytes(with_key)
            _, out, _ = run("sample", path)
        self.assertIn("string: the key=1234", out)
        self.assertNotIn("monkey", out)
        self.assertNotIn("keyboard", out)

    def test_where_the_flag_was_found(self):
        _, out, _ = run("sample", sample("strings_base64.dat"))
        self.assertRegex(out, r"\[\+\] sample\{base64_in_a_binary\}\n      found in: string at offset 0x[0-9a-f]+, via base64")

    def test_text_files_are_left_to_the_decode_check(self):
        _, out, _ = run("sample", sample("base64.txt"))
        self.assertNotIn("readable string", out)

    def test_a_binary_with_no_strings_says_so_in_its_step_only(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "blank.dat"
            path.write_bytes(make_samples.unreadable(500))
            _, out, _ = run("sample", path)
        self.assertIn("  Strings: no readable strings (6 or more readable characters in a row)\n", out)
        self.assertNotIn("[*] 0 readable strings", out)


class DecodeLimit(unittest.TestCase):
    def test_warning_when_a_file_has_more_strings_than_the_limit(self):
        from toolkit.checks import load_checks
        data = make_samples.binary_with(*(f"string number {i:04d}".encode() for i in range(30)))
        context = Context(prefix="sample", config={"limits": {"strings": 10}})
        findings = load_checks()["strings"].run(Target("many.dat", data), context)
        warnings = [f.message for f in findings if f.kind is Kind.WARNING]
        self.assertEqual(len(warnings), 1)
        self.assertIn("only the first 10 of 30 different strings", warnings[0])

    def test_a_few_hundred_strings_stay_quick(self):
        data = make_samples.binary_with(*(f"library_function_name_{i}".encode() for i in range(300)))
        from toolkit.checks import load_checks
        started = time.perf_counter()
        load_checks()["strings"].run(Target("lib.dat", data), Context(prefix="sample", config={}))
        self.assertLess(time.perf_counter() - started, 10.0)


class AlreadyDoneRule(unittest.TestCase):
    """The next-move rule that came with this step: advice the tool carried out itself is dropped."""

    ADVICE = [Finding(Kind.NEXT, "Pull out readable text: strings f.dat", check="file_type"),
              Finding(Kind.NEXT, "Look for known files inside: binwalk f.dat", check="file_type")]
    CONTEXT = Context(prefix="sample", config={})

    def test_strings_advice_is_dropped_when_the_strings_check_ran(self):
        target = Target("f.dat", b"x", checks_run=("file_type", "strings"))
        kept = advisor.already_done(target, list(self.ADVICE), self.CONTEXT)
        self.assertEqual([f.message for f in kept], ["Look for known files inside: binwalk f.dat"])

    def test_it_stays_when_the_strings_check_did_not_run(self):
        target = Target("f.dat", b"x", checks_run=("file_type",))
        self.assertEqual(advisor.already_done(target, list(self.ADVICE), self.CONTEXT), self.ADVICE)

    def test_in_the_real_tool(self):
        _, out, _ = run("sample", sample("noise.dat"), sample("program.elf"))
        self.assertNotIn(": strings ", out)
        self.assertIn("binwalk", out)


if __name__ == "__main__":
    unittest.main()
