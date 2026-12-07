"""Tests for the "saved file" kind of Finding (added in Step 21): written to disk, never scanned,
and summed up as one report line per folder."""
import io
import os
import tempfile
import unittest
from pathlib import Path

from toolkit import engine
from toolkit.checks import Check
from toolkit.cli import save_found_files
from toolkit.model import Context, Finding, Kind, Target
from toolkit.report import TerminalReporter


def saved(name, data=b"x"):
    return Finding(Kind.SAVED, name, check="test", data=Target(os.path.basename(name), data), save_as=name)


class Writing(unittest.TestCase):
    def test_files_go_into_their_folder_with_one_line_for_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            findings = [Finding(Kind.NOTE, "something else"),
                        saved("pic_planes/red_bit0.png", b"one"), saved("pic_planes/red_bit1.png", b"two")]
            result = save_found_files(findings, folder)
            planes = Path(folder) / "pic_planes"
            self.assertEqual((planes / "red_bit0.png").read_bytes(), b"one")
            self.assertEqual((planes / "red_bit1.png").read_bytes(), b"two")
        self.assertEqual([f.message for f in result], ["something else", f"saved 2 pictures in {planes}"])

    def test_other_kinds_of_file_are_called_files(self):
        with tempfile.TemporaryDirectory() as folder:
            result = save_found_files([saved("out/a.bin"), saved("out/b.png")], folder)
        self.assertTrue(result[0].message.startswith("saved 2 files in"))

    def test_one_file_is_one_file(self):
        with tempfile.TemporaryDirectory() as folder:
            result = save_found_files([saved("disk_deleted/notes.txt")], folder)
        self.assertEqual(result[0].message, f"saved 1 file in {Path(folder) / 'disk_deleted'}")

    def test_folders_inside_folders_are_made_each_with_its_own_line(self):   # a disk image's deleted files (Step 28)
        with tempfile.TemporaryDirectory() as folder:
            result = save_found_files([saved("disk_deleted/home/kim/a.txt", b"a"), saved("disk_deleted/b.txt", b"b"),
                                       saved("disk_deleted/home/kim/c.txt", b"c")], folder)
            deleted = Path(folder) / "disk_deleted"
            self.assertEqual((deleted / "home" / "kim" / "a.txt").read_bytes(), b"a")
            self.assertEqual((deleted / "b.txt").read_bytes(), b"b")
        self.assertEqual([f.message for f in result],
                         [f"saved 2 files in {deleted / 'home' / 'kim'}", f"saved 1 file in {deleted}"])

    def test_a_name_that_leads_outside_the_folder_is_refused(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = Path(parent) / "scan"
            folder.mkdir()
            result = save_found_files([saved("../escaped.png")], str(folder))
            self.assertFalse((Path(parent) / "escaped.png").exists())
        self.assertEqual(result[0].kind, Kind.WARNING)
        self.assertIn("would land outside the folder", result[0].message)

    def test_new_data_marked_for_saving_still_gets_its_own_line(self):
        with tempfile.TemporaryDirectory() as folder:
            data = Finding(Kind.DATA, "repaired copy", data=Target("x.png", b"png"), save_as="x.fixed.png")
            result = save_found_files([data], folder)
            self.assertTrue((Path(folder) / "x.fixed.png").exists())
        self.assertEqual(result[1].message, f"saved: {os.path.join(folder, 'x.fixed.png')}")


class NotScannedNotListed(unittest.TestCase):
    def test_the_engine_does_not_scan_a_saved_file(self):
        def hands_back_a_picture(target, context):
            return [saved("p_planes/red_bit0.png", b"\x89PNG\r\n\x1a\n...")]

        check = Check("planes", "test", (), "fast", (), hands_back_a_picture)
        context = Context(prefix="sample", config={"sequence": {"default": {"quick": ["planes"]}}})
        results = list(engine.scan(Target("p.png", b"anything"), context, {"planes": check}))
        self.assertEqual(len(results), 1, "only the file itself is examined")

    def test_the_reporter_does_not_list_saved_files_one_by_one(self):
        stream = io.StringIO()
        TerminalReporter(stream).file(Target("p.png", b""), [Finding(Kind.NOTE, "visible"), saved("p_planes/a.png")])
        self.assertIn("visible", stream.getvalue())
        self.assertNotIn("p_planes", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
