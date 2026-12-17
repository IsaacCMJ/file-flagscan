"""Tests for Step 17: opening archives in memory and scanning what is inside."""
import gzip
import tempfile
import unittest
from pathlib import Path

import make_samples
from tests.helpers import blocks, run, sample, usable
from toolkit.checks import load_checks
from toolkit.model import Context, Kind, Target

ARCHIVES = load_checks()["archives"]
PLAIN = Context(prefix="sample", config={})


def flags_in(block):
    return [line.strip()[4:] for line in block.splitlines() if line.strip().startswith("[+] ")]


def scan_bytes(name, data, *extra):
    """Write the bytes to a temporary file of that name and run the tool on it."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.write_bytes(data)
        _, out, _ = run("sample", path, *extra)
    return out


class WhatIsInside(unittest.TestCase):
    def test_every_sample_shows_the_right_flags_in_the_files_inside_it(self):
        with_inside = [s for s in usable(make_samples.SAMPLES) if s.inside]
        self.assertTrue(with_inside)
        for s in with_inside:
            _, out, _ = run("sample", sample(s.name), "--profile", s.profile)   # zsteg's finds need full (Step 27b)
            report = blocks(out)
            for inner_name, flags in s.inside.items():
                with self.subTest(sample=s.name, inside=inner_name, why=s.about):
                    self.assertIn(inner_name, report)
                    self.assertEqual(flags_in(report[inner_name]), flags)

    def test_a_zip_stuck_on_a_png_gives_its_flag(self):
        # the "done when" of Step 16, which needed this step to open the zip
        _, out, _ = run("sample", sample("zip_after_png.png"))
        self.assertEqual(list(blocks(out)), ["zip_after_png.png", "zip_after_png_after_end.zip", "inside.txt"])
        self.assertIn("1 file scanned, 1 flag", out.splitlines())   # not the last line since Step 34

    def test_three_layers_are_opened_one_after_another(self):
        _, out, _ = run("sample", sample("doll.tar.gz"))
        self.assertEqual(list(blocks(out)), ["doll.tar.gz", "doll.tar", "layer.zip", "flag.txt"])
        self.assertIn("found inside: layer.zip, inside the zip", out)

    def test_the_archive_lists_its_files(self):
        _, out, _ = run("sample", sample("flag_in.zip"))
        self.assertIn("[*] 2 files inside: readme.txt, secret/flag.txt", out)

    def test_zip_comment_is_shown(self):
        _, out, _ = run("sample", sample("commented.zip"))
        self.assertIn("[*] zip comment: the password is hidden in the picture", out)

    def test_names_of_the_unpacked_file(self):
        gz = gzip.compress(b"some text here", mtime=0)
        for name, expected in (("notes.txt.gz", "notes.txt"), ("bundle.tgz", "bundle.tar"), ("mystery", "mystery_unpacked")):
            finding, = ARCHIVES.run(Target(name, gz), PLAIN)
            self.assertEqual(finding.data.name, expected)


class PasswordProtected(unittest.TestCase):
    def test_names_are_listed_and_nothing_is_opened(self):
        _, out, _ = run("sample", sample("locked.zip"))
        self.assertEqual(list(blocks(out)), ["locked.zip"], "no file inside may get a block")
        self.assertIn("[!] password-protected, not opened: flag.txt, hint_is_in_the_name.txt", out)
        self.assertIn("1. Look for the zip's password elsewhere in the challenge", out)
        self.assertNotIn("[~]", out)
        # (the sample only has the "encrypted" mark set; its bytes are not really scrambled,
        # so the strings check can still see them. A real protected zip would be unreadable.)


class Limits(unittest.TestCase):
    def test_a_file_over_the_size_cap_is_not_unpacked(self):
        tiny_cap = Context(prefix="sample", config={"limits": {"unpack_mb": 0.0001}})   # about 100 bytes
        archive = make_samples.zip_bytes({"small.txt": b"ok", "big.bin": b"x" * 5000})
        findings = ARCHIVES.run(Target("a.zip", archive), tiny_cap)
        self.assertEqual([f.data.name for f in findings if f.kind is Kind.DATA], ["small.txt"])
        self.assertIn("not unpacked: big.bin is larger than", [f.message for f in findings if f.kind is Kind.WARNING][0])

    def test_gzip_over_the_cap(self):
        tiny_cap = Context(prefix="sample", config={"limits": {"unpack_mb": 0.0001}})
        findings = ARCHIVES.run(Target("big.gz", gzip.compress(b"x" * 100_000)), tiny_cap)
        self.assertEqual([f.kind for f in findings], [Kind.WARNING])

    def test_nesting_stops_at_ten_levels(self):
        out = scan_bytes("twelve.zip", make_samples.nested_zip(12, b"sample{too_deep_to_reach}"))
        self.assertIn("is nested deeper than the limit of 10", out)
        self.assertNotIn("[+]", out)
        self.assertEqual(len(blocks(out)), 11, "the file itself plus ten levels inside it")

    def test_five_levels_is_fine(self):
        _, out, _ = run("sample", sample("five_deep.zip"))
        self.assertNotIn("nested deeper", out)


class DamagedArchives(unittest.TestCase):
    def test_a_broken_zip_is_a_warning_not_a_crash(self):
        out = scan_bytes("broken.zip", b"PK\x03\x04" + make_samples.unreadable(300))
        self.assertIn("[!] this zip can't be opened", out)
        self.assertNotIn("crashed", out)

    def test_a_broken_gzip(self):
        out = scan_bytes("broken.gz", b"\x1f\x8b\x08\x00" + make_samples.unreadable(300))
        self.assertIn("[!] could not unpack", out)
        self.assertNotIn("crashed", out)


class Advice(unittest.TestCase):
    def test_listing_advice_is_dropped_once_the_tool_has_listed_it(self):
        _, out, _ = run("sample", sample("flag_in.zip"), sample("flag_in.tar"))
        self.assertNotIn("unzip -l", out)
        self.assertNotIn("tar -tf", out)
        self.assertIn("unzip -z", out, "advice the tool has not carried out stays")

    def test_a_7zip_keeps_its_advice_because_the_tool_cannot_open_it(self):
        _, out, _ = run("sample", sample("pack.7z"))
        self.assertIn("7z l", out)


if __name__ == "__main__":
    unittest.main()
