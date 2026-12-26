"""Tests for Step 45: binwalk reads the files waiting in a scan together, one start for many.

binwalk takes about 0.6 seconds to start in WSL and 1.5 from Windows, and reads ten small files in one
run as fast as one. When it is about to read a file, the files waiting in the same scan that it will
read too share the run, and each one's part of the answer waits on it: exactly what a run on that file
alone prints. The engine tells each check which waiting targets it will run on (Context.waiting).

Most tests stand in a fake binwalk that answers the way the real one does. RealBinwalk runs the real
program and is skipped where it isn't installed.
"""
import bz2
import unittest
from unittest import mock

import make_samples
from tests.helpers import INSTALLED
from toolkit import engine, tools
from toolkit.checks import Check, load_checks
from toolkit.checks import binwalk as binwalk_module
from toolkit.config import load_config
from toolkit.engine import scan
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
PNG = make_samples.png_bytes()
HEAD = "DECIMAL       HEXADECIMAL     DESCRIPTION\n" + "-" * 80 + "\n"
FOLDER = "/tmp/flagscan-tool-abc123"
LZMA = "LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: -1 bytes"
ROWS = {b"the second child": [(4, LZMA)]}   # what the fake binwalk finds, by the file's bytes
CHILDREN = [("one.bin", b"the first child"), ("two.bin", b"the second child"), ("three.bin", b"the third child")]


def rows_text(rows):
    return "".join(f"{offset:<14}0x{offset:<14X}{what}\n" for offset, what in rows)


def alone(*rows):
    """What binwalk prints for a file it reads alone."""
    return "\n" + HEAD + rows_text(rows) + "\n"


def together(names, rows=None, folder=FOLDER):
    """What binwalk prints for several files read in one run: for each, the lines naming it, then its table."""
    return "".join(f"\nScan Time:     2026-12-26 03:04:27\nTarget File:   {folder}/{name}\n"
                   f"MD5 Checksum:  5d41402abc4b2a76b9719d911017c592\nSignatures:    436\n\n"
                   + HEAD + rows_text((rows or {}).get(name, ())) + "\n" for name in names)


def ran(output, code=0, error=""):
    """A run of binwalk that printed `output`, and `error` as its error output."""
    return Result("binwalk", ran=True, code=code, output=output + error, where="WSL", stdout=output.encode())


def binwalk_answer(args, files):
    """A fake binwalk: it finds ROWS in the files it is given, alone or several at once."""
    if len(args) == 1:
        return ran(alone(*ROWS.get(files[args[0]], ())))
    return ran(together(args, {name: ROWS.get(files[name], ()) for name in args}))


def made(*children):
    """A check that finds `children` (name, data, skip_checks) inside the first target, and nothing in others."""
    def spawn(target, context):
        if target.depth:
            return []
        return [Finding(Kind.DATA, f"inside: {name}", check="spawn", data=Target(name, data, skip_checks=skip))
                for name, data, skip in children]
    return Check("spawn", "finds files inside", (), "fast", (), spawn)


class Parts(unittest.TestCase):
    """One run on several files, cut into what a run on each alone prints."""

    def test_each_part_is_what_a_run_on_that_file_alone_prints(self):
        names = ["in.bin", "1.bin", "2.bin"]
        bzip2 = [(3000, "bzip2 compressed data, block size = 900k")]
        parts = binwalk_module._parts(ran(together(names, {"1.bin": bzip2})), names)
        self.assertEqual({name: part.output for name, part in parts.items()},
                         {"in.bin": alone(), "1.bin": alone(*bzip2), "2.bin": alone()})
        self.assertEqual({(part.ran, part.code, part.timed_out, part.where, part.stdout == part.output.encode())
                          for part in parts.values()}, {(True, 0, False, "WSL", True)})

    def test_a_part_is_known_by_the_file_it_names_in_any_order_and_any_folder(self):
        png = [(0x10, "PNG image, 16 x 16, 8-bit/color RGB, non-interlaced")]
        output = together(["1.bin", "in.bin"], {"in.bin": png}, folder="/mnt/c/Users/A B/AppData/Local/Temp/flagscan-tool-x")
        parts = binwalk_module._parts(ran(output), ["in.bin", "1.bin"])
        self.assertEqual((parts["in.bin"].output, parts["1.bin"].output), (alone(*png), alone()))

    def test_a_run_that_cant_stand_for_a_run_on_each_file(self):
        names = ["in.bin", "1.bin"]
        good = together(names)
        self.assertIsNotNone(binwalk_module._parts(ran(good), names))
        for why, result in [("it ended badly", ran(good, code=1)),
                            ("it wrote an error", ran(good, error="Traceback (most recent call last):\n")),
                            ("it was stopped", Result("binwalk", ran=True, timed_out=True)),
                            ("it isn't installed", Result("binwalk")),
                            ("a part is missing", ran(together(["in.bin"]))),
                            ("a file has two parts", ran(together(["in.bin", "in.bin"]))),
                            ("a part for a file it wasn't given", ran(together(["in.bin", "3.bin"]))),
                            ("something before the first part", ran("WARNING: something\n" + good)),
                            ("no lines naming the files", ran(alone() + alone()))]:
            with self.subTest(why):
                self.assertIsNone(binwalk_module._parts(result, names))


class Sharing(unittest.TestCase):
    """Which of the files waiting in the scan share a file's run."""

    def told(self, *waiting):
        return Context(PREFIX, load_config(), waiting=lambda: tuple(waiting))

    def test_the_files_binwalk_will_read_too_oldest_first(self):
        first, second = Target("a.bin", b"one"), Target("b.bin", b"two")
        self.assertEqual(binwalk_module._sharing(Target("x.bin", b"x"), self.told(first, second)), [first, second])

    def test_not_a_piece_binwalk_leaves_alone_nor_a_file_something_waits_on(self):
        piece = Target("x_0x10.png", PNG, skip_checks=("hidden_files",))
        ready, told_alone, new = Target("r.bin", b"ready"), Target("t.bin", b"told"), Target("n.bin", b"new")
        ready.prepared["binwalk"] = ran(alone())
        told_alone.prepared["binwalk"] = binwalk_module.ALONE
        self.assertEqual(binwalk_module._sharing(Target("x.bin", b"x"), self.told(piece, ready, told_alone, new)), [new])

    def test_at_most_so_many_files_and_bytes(self):
        small = [Target(f"{n}.bin", bytes([n]) * 2) for n in range(5)]
        with mock.patch.object(binwalk_module, "TOGETHER_MOST", 3), mock.patch.object(binwalk_module, "TOGETHER_BYTES", 100):
            self.assertEqual(binwalk_module._sharing(Target("x.bin", b"xx"), self.told(*small)), small[:2])
            too_big = Target("big.bin", bytes(99))   # 2 and 99 bytes: over 100
            self.assertEqual(binwalk_module._sharing(Target("x.bin", b"xx"), self.told(too_big, small[0])), [small[0]])
            self.assertEqual(binwalk_module._sharing(Target("huge.bin", bytes(101)), self.told(*small)), [])

    def test_outside_a_scan_a_file_runs_alone(self):
        self.assertIsNone(Context(PREFIX, load_config()).waiting)
        self.assertEqual(binwalk_module._sharing(Target("x.bin", b"x"), Context(PREFIX, load_config())), [])


class TheScansQueue(unittest.TestCase):
    """The engine tells each check which targets waiting in its queue it will run on too."""

    def asked(self, children, sequences, probe_types=()):
        """{target name: what waited when a check that asks ran on it} over a scan of a file holding `children`."""
        asked = {}

        def probe(target, context):
            asked[target.name] = [other.name for other in context.waiting()]
            return []

        checks = {"spawn": made(*children), "probe": Check("probe", "asks what waits", probe_types, "fast", (), probe)}
        list(scan(Target("first.txt", b"the first file\n"), Context(PREFIX, {"sequence": sequences}), checks, "quick"))
        return asked

    def test_those_the_check_will_run_on_too_by_their_types_list_and_skip_checks_oldest_first(self):
        children = [("a.txt", b"some text\n", ()), ("b.png", PNG, ()), ("c.txt", b"more text\n", ("probe",)),
                    ("d.txt", b"text again\n", ())]
        sequences = {"default": {"quick": ["spawn", "probe"]}, "png": {"quick": ["spawn"]}}
        self.assertEqual(self.asked(children, sequences), {"first.txt": [], "a.txt": ["d.txt"], "d.txt": []})

    def test_and_only_those_of_the_file_types_it_takes(self):
        children = [("a.txt", b"some text\n", ()), ("b.png", PNG, ()), ("c.txt", b"more text\n", ())]
        self.assertEqual(self.asked(children, {"default": {"quick": ["spawn", "probe"]}}, probe_types=("text",)),
                         {"first.txt": [], "a.txt": ["c.txt"], "c.txt": []})

    def test_each_targets_type_is_worked_out_once(self):
        children = [(f"{n}.txt", f"text number {n}\n".encode(), ()) for n in range(5)]
        counted, real = [], engine.identify

        def counting(data):
            counted.append(data)
            return real(data)

        with mock.patch.object(engine, "identify", counting):
            asked = self.asked(children, {"default": {"quick": ["spawn", "probe"]}})
        self.assertEqual(asked["0.txt"], ["1.txt", "2.txt", "3.txt", "4.txt"])
        self.assertEqual(sorted(counted), sorted([b"the first file\n"] + [data for _, data, _ in children]))


class InAScan(unittest.TestCase):
    """The binwalk check in a scan, with a fake binwalk."""

    def scan_with(self, answer, children=CHILDREN):
        """Scan a file holding `children` (name, data) with the binwalk check and one that finds them, `answer(args,
        files)` standing in for binwalk. Gives (each run's arguments, {target name: its findings})."""
        runs = []

        def fake(name, args, files=None, seconds=tools.DEFAULT_SECONDS, place=None):
            runs.append(list(args))
            return answer(args, files)

        checks = {"spawn": made(*[(name, data, ()) for name, data in children]), "binwalk": load_checks()["binwalk"]}
        config = {**load_config(), "sequence": {"default": {"quick": ["spawn", "binwalk"]}}}
        with mock.patch.object(tools, "run", fake):
            found = {target.name: [(finding.kind, finding.message) for finding in findings] for target, findings
                     in scan(Target("first.bin", b"the first file"), Context(PREFIX, config), checks, "quick")}
        return runs, found

    def each_alone(self):
        with mock.patch.object(binwalk_module, "TOGETHER_MOST", 1):
            return self.scan_with(binwalk_answer)

    def test_the_files_waiting_share_one_run_and_each_gets_what_a_run_alone_gives(self):
        runs, found = self.scan_with(binwalk_answer)
        self.assertEqual(runs, [["in.bin"], ["in.bin", "1.bin", "2.bin"]])
        alone_runs, alone_found = self.each_alone()
        self.assertEqual(alone_runs, [["in.bin"]] * 4)
        self.assertEqual(found, alone_found)
        self.assertIn((Kind.NOTE, f"binwalk: {LZMA} (at 0x4)"), found["two.bin"])

    def test_when_a_shared_run_goes_wrong_its_files_run_alone_and_arent_tried_together_again(self):
        def failing(args, files):
            if len(args) > 1:
                return ran("", code=1, error="Traceback (most recent call last):\n")
            return binwalk_answer(args, files)

        runs, found = self.scan_with(failing)
        self.assertEqual(runs, [["in.bin"], ["in.bin", "1.bin", "2.bin"], ["in.bin"], ["in.bin"], ["in.bin"]])
        self.assertEqual(found, self.each_alone()[1])

    def test_a_file_too_big_to_share_runs_alone_and_the_others_still_share(self):
        children = [("one.bin", b"the first child"), ("big.bin", b"b" * 40), ("two.bin", b"the second child")]
        with mock.patch.object(binwalk_module, "TOGETHER_BYTES", 32):
            runs, _ = self.scan_with(binwalk_answer, children)
        self.assertEqual(runs, [["in.bin"], ["in.bin", "1.bin"], ["in.bin"]])   # one.bin with two.bin, then big.bin


@unittest.skipUnless(INSTALLED["binwalk"], "binwalk isn't installed")
class RealBinwalk(unittest.TestCase):
    def test_a_run_on_several_files_gives_each_exactly_what_a_run_on_it_alone_prints(self):
        files = {"in.bin": b"hello", "1.bin": make_samples.unreadable(3000) + bz2.compress(b"a note squeezed with bzip2\n"),
                 "2.bin": b"", "3.bin": PNG + make_samples.unreadable(50), "4.bin": make_samples.unreadable(5000)}
        parts = binwalk_module._parts(tools.run("binwalk", list(files), files), files)
        self.assertIsNotNone(parts)
        for name, data in files.items():
            with self.subTest(name):
                self.assertEqual(parts[name].output, tools.run("binwalk", ["in.bin"], {"in.bin": data}).output)


if __name__ == "__main__":
    unittest.main()
