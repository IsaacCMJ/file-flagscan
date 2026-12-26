"""Tests for Step 46: exiftool reads the files waiting in a scan together, as binwalk does (Step 45), and
the rule both use for which files share a run, which moved to the tool adapter (tools.shared).

exiftool takes about a tenth of a second to start in WSL, and a third more from Windows, where each run
also starts wsl.exe. Given several files, it answers with one JSON object for each, the same as a run on
that file alone gives but for the copy's name, which is put back.

Most tests stand in a fake exiftool that answers the way the real one does. RealExiftool runs the real
program and is skipped where it isn't installed.
"""
import json
import unittest
from unittest import mock

import make_samples
from tests.helpers import INSTALLED
from toolkit import tools
from toolkit.checks import Check, load_checks
from toolkit.checks import exiftool as exiftool_module
from toolkit.config import load_config
from toolkit.engine import scan
from toolkit.model import Context, Finding, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
PNG = make_samples.png_bytes()
FIELDS = {b"the second child": {"PDF:Author": "sample{in_a_field}"}}   # what the fake exiftool reads, by the bytes
CHILDREN = [("one.bin", b"the first child"), ("two.bin", b"the second child"), ("three.bin", b"the third child")]
DATES = ("System:FileModifyDate", "System:FileAccessDate", "System:FileInodeChangeDate")   # the copy's, not the file's


def answer(objects, code=0, error="", before="", after=""):
    """A run of exiftool that answered with these objects, as -j prints them."""
    output = before + json.dumps(objects, indent=2) + "\n" + after
    return Result("exiftool", ran=True, code=code, output=output + error, where="WSL", stdout=output.encode())


def entry(name, fields=None):
    """exiftool's object for one file, named as it was given."""
    return {"SourceFile": name, "ExifTool:ExifToolVersion": 13.5, "System:FileName": name, "System:Directory": ".",
            **(fields or {})}


def exiftool_answer(args, files):
    """A fake exiftool: it reads FIELDS in the files it is given, alone or several at once."""
    return answer([entry(name, FIELDS.get(files[name])) for name in args if not name.startswith("-")])


def made(*children):
    """A check that finds `children` (name, data) inside the first target, and nothing in others."""
    def spawn(target, context):
        if target.depth:
            return []
        return [Finding(Kind.DATA, f"inside: {name}", check="spawn", data=Target(name, data)) for name, data in children]
    return Check("spawn", "finds files inside", (), "fast", (), spawn)


class Sharing(unittest.TestCase):
    """Which of the files waiting in the scan share a run (the tool adapter's rule since Step 46)."""

    def told(self, *waiting):
        return Context(PREFIX, load_config(), waiting=lambda: tuple(waiting))

    def test_the_files_the_check_will_run_on_too_oldest_first(self):
        first, second = Target("a.bin", b"one"), Target("b.bin", b"two")
        self.assertEqual(tools.sharing("exiftool", Target("x.bin", b"x"), self.told(first, second)), [first, second])

    def test_not_one_the_check_leaves_alone_nor_one_something_waits_on(self):
        piece = Target("x_0x10.png", PNG, skip_checks=("hidden_files",))
        ready, told_alone, other_check, new = (Target(name, name.encode()) for name in ("r.bin", "t.bin", "o.bin", "n.bin"))
        ready.prepared["binwalk"] = Result("binwalk", ran=True, code=0)
        told_alone.prepared["binwalk"] = tools.ALONE
        other_check.prepared["exiftool"] = Result("exiftool", ran=True, code=0)   # waits for another check: no matter
        waiting = self.told(piece, ready, told_alone, other_check, new)
        self.assertEqual(tools.sharing("binwalk", Target("x.bin", b"x"), waiting, leave=("hidden_files",)),
                         [other_check, new])
        self.assertEqual(tools.sharing("exiftool", Target("x.bin", b"x"), waiting), [piece, ready, told_alone, new])

    def test_at_most_so_many_files_and_bytes(self):
        small = [Target(f"{n}.bin", bytes([n]) * 2) for n in range(5)]
        with mock.patch.object(tools, "SHARE_MOST", 3), mock.patch.object(tools, "SHARE_BYTES", 100):
            self.assertEqual(tools.sharing("exiftool", Target("x.bin", b"xx"), self.told(*small)), small[:2])
            too_big = Target("big.bin", bytes(99))   # 2 and 99 bytes: over 100
            self.assertEqual(tools.sharing("exiftool", Target("x.bin", b"xx"), self.told(too_big, small[0])), [small[0]])
            self.assertEqual(tools.sharing("exiftool", Target("huge.bin", bytes(101)), self.told(*small)), [])

    def test_outside_a_scan_none(self):
        self.assertEqual(tools.sharing("exiftool", Target("x.bin", b"x"), Context(PREFIX, load_config())), [])

    def test_the_copies_in_a_shared_run(self):
        targets = [Target(name, name.encode()) for name in ("a", "b", "c")]
        self.assertEqual(tools.copies(targets), {"in.bin": b"a", "1.bin": b"b", "2.bin": b"c"})
        self.assertEqual(list(tools.copies(targets, "copy.bin")), ["copy.bin", "1.bin", "2.bin"])


class Shared(unittest.TestCase):
    """tools.shared: a part waiting is used, a shared run's parts wait on its other files, and a shared run that
    can't stand for a run on each leaves its files to run alone."""

    def setUp(self):
        self.runs = []
        self.others = [Target("b.bin", b"b"), Target("c.bin", b"c")]

    def alone(self, target):
        self.runs.append([target.name])
        return Result("program", ran=True, code=0, output=f"{target.name} alone")

    def together(self, targets):
        self.runs.append([target.name for target in targets])
        return [Result("program", ran=True, code=0, output=f"{target.name} shared") for target in targets]

    def failing(self, targets):
        self.runs.append([target.name for target in targets])
        return None

    def answers(self, together):
        """Each target's answer, taken in turn from a queue as the engine does: what waits is the rest of it."""
        queue, got = [Target("a.bin", b"a"), *self.others], []
        context = Context(PREFIX, load_config(), waiting=lambda: tuple(queue))
        while queue:
            got.append(tools.shared("program", queue.pop(0), context, self.alone, together).output)
        return got

    def test_one_run_for_all_and_each_part_waits_on_its_file(self):
        self.assertEqual(self.answers(self.together), ["a.bin shared", "b.bin shared", "c.bin shared"])
        self.assertEqual(self.runs, [["a.bin", "b.bin", "c.bin"]])
        self.assertEqual([other.prepared for other in self.others], [{}, {}])   # each part was taken when used

    def test_a_shared_run_that_cant_stand_for_runs_on_each_leaves_them_to_run_alone_and_isnt_tried_again(self):
        self.assertEqual(self.answers(self.failing), ["a.bin alone", "b.bin alone", "c.bin alone"])
        self.assertEqual(self.runs, [["a.bin", "b.bin", "c.bin"], ["a.bin"], ["b.bin"], ["c.bin"]])

    def test_with_nothing_waiting_a_run_of_its_own(self):
        self.others = []
        self.assertEqual(self.answers(self.together), ["a.bin alone"])
        self.assertEqual(self.runs, [["a.bin"]])


class Parts(unittest.TestCase):
    """One run of exiftool on several files, cut into what a run on each alone gives."""

    def test_each_object_is_its_files_answer_with_the_copys_name_put_back(self):
        names = ["in.bin", "1.bin", "2.bin"]
        read = [{"PDF:Author": "someone"}, {"ExifTool:Error": "File is empty"}, {"ExifTool:Warning": "Invalid xref table"}]
        parts = exiftool_module._parts(answer([entry(name, fields) for name, fields in zip(names, read)], code=1), names)
        self.assertEqual({name: exiftool_module._answer(part.output) for name, part in parts.items()},
                         {name: entry("in.bin", fields) for name, fields in zip(names, read)})
        self.assertEqual({name: part.code for name, part in parts.items()}, {"in.bin": 0, "1.bin": 1, "2.bin": 0})
        self.assertEqual({(part.ran, part.timed_out, part.where, part.stdout == part.output.encode())
                          for part in parts.values()}, {(True, False, "WSL", True)})

    def test_known_by_the_file_each_names_in_any_order(self):
        parts = exiftool_module._parts(answer([entry("1.bin"), entry("in.bin", {"PDF:Title": "notes"})]),
                                       ["in.bin", "1.bin"])
        self.assertEqual(exiftool_module._answer(parts["in.bin"].output)["PDF:Title"], "notes")

    def test_a_run_that_cant_stand_for_a_run_on_each_file(self):
        names = ["in.bin", "1.bin"]
        good = [entry("in.bin"), entry("1.bin")]
        self.assertIsNotNone(exiftool_module._parts(answer(good), names))
        for why, result in [("it was stopped", Result("exiftool", ran=True, timed_out=True)),
                            ("it isn't installed", Result("exiftool")),
                            ("it couldn't start", Result("exiftool", ran=True, output="could not start it")),
                            ("it ended with 2", answer(good, code=2)),
                            ("it wrote an error", answer(good, error="Error: something - 1.bin\n")),
                            ("no JSON", Result("exiftool", ran=True, code=0, output="nothing\n", stdout=b"nothing\n")),
                            ("an object is missing", answer(good[:1])),
                            ("a file has two objects", answer([entry("in.bin"), entry("in.bin")])),
                            ("an object for a file it wasn't given", answer([entry("in.bin"), entry("3.bin")])),
                            ("an object with no name", answer([entry("in.bin"), {"File:FileType": "TXT"}])),
                            ("something before", answer(good, before="Warning: something\n")),
                            ("something after", answer(good, after="1 image files read\n"))]:
            with self.subTest(why):
                self.assertIsNone(exiftool_module._parts(result, names))


class InAScan(unittest.TestCase):
    """The exiftool check in a scan, with a fake exiftool."""

    def scan_with(self, answer_for):
        runs = []

        def fake(name, args, files=None, seconds=tools.DEFAULT_SECONDS, place=None):
            runs.append(list(args))
            return answer_for(args, files)

        checks = {"spawn": made(*CHILDREN), "exiftool": load_checks()["exiftool"]}
        config = {**load_config(), "sequence": {"default": {"quick": ["spawn", "exiftool"]}}}
        with mock.patch.object(tools, "run", fake):
            found = {target.name: [(finding.kind, finding.message) for finding in findings] for target, findings
                     in scan(Target("first.bin", b"the first file"), Context(PREFIX, config), checks, "quick")}
        return runs, found

    def test_the_files_waiting_share_one_run_and_each_gets_what_a_run_alone_gives(self):
        runs, found = self.scan_with(exiftool_answer)
        self.assertEqual(runs, [exiftool_module.ARGUMENTS, exiftool_module.OPTIONS + ["in.bin", "1.bin", "2.bin"]])
        with mock.patch.object(tools, "SHARE_MOST", 1):
            alone_runs, alone_found = self.scan_with(exiftool_answer)
        self.assertEqual(alone_runs, [exiftool_module.ARGUMENTS] * 4)
        self.assertEqual(found, alone_found)
        self.assertIn((Kind.FLAG, "sample{in_a_field}"), found["two.bin"])


@unittest.skipUnless(INSTALLED["exiftool"], "exiftool isn't installed")
class RealExiftool(unittest.TestCase):
    def test_a_run_on_several_files_gives_each_what_a_run_on_it_alone_gives(self):
        pdf = (b"%PDF-1.4\n1 0 obj\n<< /Author (someone) /Title <FEFF00680069> >>\nendobj\ntrailer\n"
               b"<< /Info 1 0 R >>\n%%EOF\n")
        files = {"in.bin": b"hello there\n", "1.bin": b"", "2.bin": make_samples.unreadable(3000), "3.bin": pdf,
                 "4.bin": PNG}
        shared = tools.run("exiftool", exiftool_module.OPTIONS + list(files), files)
        parts = exiftool_module._parts(shared, files)
        self.assertIsNotNone(parts)
        for name, data in files.items():
            with self.subTest(name):
                alone = tools.run("exiftool", exiftool_module.ARGUMENTS, {exiftool_module.COPY: data})
                fields = [{key: value for key, value in exiftool_module._answer(result.output).items() if key not in DATES}
                          for result in (parts[name], alone)]
                self.assertEqual(fields[0], fields[1])
                self.assertEqual(parts[name].code, alone.code)


if __name__ == "__main__":
    unittest.main()
