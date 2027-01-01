"""Tests for the "saved file" kind of Finding (added in Step 21): written to disk, never scanned,
and summed up as one report line per folder; and for saving never replacing a file (Step 52)."""
import hashlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import HAS_PILLOW, INSTALLED, blocks, run, sample
from toolkit import cli, engine
from toolkit.checks import Check
from toolkit.cli import save_found_files
from toolkit.footprint import Footprints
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


def copy_of(name, data=b"repaired"):
    """What a check hands back for a repaired copy: the copy, and the next action that names it."""
    return [Finding(Kind.DATA, f"repaired copy: {name}", check="test", data=Target(name, data), save_as=name),
            Finding(Kind.NEXT, f"Open the repaired copy and look at it: {name}", check="test")]


class _InAFolder(unittest.TestCase):
    """A folder of its own for each test, and what is in it."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def write(self, name, data):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def files(self):
        return {path.relative_to(self.folder).as_posix(): path.read_bytes()
                for path in self.folder.rglob("*") if path.is_file()}

    def save(self, findings, written=None):
        """What the report says of these findings, with the folder's own path left out."""
        said = save_found_files(findings, str(self.folder), written)
        return [finding.message.replace(f"{self.folder}{os.sep}", "").replace(os.sep, "/") for finding in said]

    def link(self, name, to):
        try:
            os.symlink(to, self.folder / name)
        except OSError:
            self.skipTest("this account can't make links")


class NothingIsReplaced(_InAFolder):
    """Step 52: a name that is taken gets a number, and the same bytes aren't written twice."""

    def test_your_own_file_stays_and_the_copy_gets_a_number(self):
        self.write("pic.fixed.png", b"my own notes")
        said = self.save(copy_of("pic.fixed.png"))
        self.assertEqual(self.files(), {"pic.fixed.png": b"my own notes", "pic.fixed (1).png": b"repaired"})
        self.assertEqual(said, ["repaired copy: pic.fixed (1).png", "saved: pic.fixed (1).png (pic.fixed.png is another file)",
                                "Open the repaired copy and look at it: pic.fixed (1).png"])

    def test_the_same_bytes_are_left_as_they_are(self):
        self.save(copy_of("pic.fixed.png"))
        os.utime(self.folder / "pic.fixed.png", (1_000_000_000, 1_000_000_000))
        said = self.save(copy_of("pic.fixed.png"))
        self.assertEqual(said[1], "saved: pic.fixed.png (there already)")
        self.assertEqual(self.files(), {"pic.fixed.png": b"repaired"})
        self.assertEqual((self.folder / "pic.fixed.png").stat().st_mtime, 1_000_000_000, "not written again")

    def test_ten_scans_leave_one_copy(self):
        self.write("pic.fixed.png", b"my own notes")
        for _ in range(10):
            said = self.save(copy_of("pic.fixed.png"))
        self.assertEqual(said[1], "saved: pic.fixed (1).png (there already; pic.fixed.png is another file)")
        self.assertEqual(sorted(self.files()), ["pic.fixed (1).png", "pic.fixed.png"])

    def test_two_results_with_one_name_are_both_kept(self):
        self.save(copy_of("pic.fixed.png", b"of a/pic.png"))
        self.save(copy_of("pic.fixed.png", b"of b/pic.png"))
        self.save(copy_of("pic.fixed.png", b"of c/pic.png"))
        self.assertEqual(self.files(), {"pic.fixed.png": b"of a/pic.png", "pic.fixed (1).png": b"of b/pic.png",
                                        "pic.fixed (2).png": b"of c/pic.png"})

    def test_a_file_of_the_same_size_is_compared_to_the_last_byte(self):
        self.write("pic.fixed.png", b"repaireD")
        self.save(copy_of("pic.fixed.png", b"repaired"))
        self.assertEqual(self.files(), {"pic.fixed.png": b"repaireD", "pic.fixed (1).png": b"repaired"})

    def test_a_folder_with_the_name(self):
        (self.folder / "pic.fixed.png").mkdir()
        self.assertEqual(self.save(copy_of("pic.fixed.png"))[1], "saved: pic.fixed (1).png (pic.fixed.png is a folder)")

    def test_a_link_with_the_name_is_not_written_through(self):   # a challenge's archive can hold links
        self.write("yours.txt", b"my own notes")
        self.link("pic.fixed.png", "yours.txt")
        self.link("x.fixed.png", "nowhere.txt")
        self.save(copy_of("pic.fixed.png"))
        self.save(copy_of("x.fixed.png"))
        self.assertEqual((self.folder / "yours.txt").read_bytes(), b"my own notes")
        self.assertFalse((self.folder / "nowhere.txt").exists())
        self.assertEqual((self.folder / "pic.fixed (1).png").read_bytes(), b"repaired")
        self.assertEqual((self.folder / "x.fixed (1).png").read_bytes(), b"repaired", "a link to nothing has the name too")

    def test_when_every_number_is_taken_it_says_so(self):
        for name in ("pic.fixed.png", "pic.fixed (1).png", "pic.fixed (2).png"):
            self.write(name, b"another")
        before = self.files()
        with mock.patch.object(cli, "MOST_NAMES", 3):
            said = self.save(copy_of("pic.fixed.png"))
        self.assertRegex(said[1], r"^could not save pic\.fixed\.png: .")
        self.assertEqual(self.files(), before)

    def test_what_is_said_elsewhere_keeps_its_words(self):
        self.write("pic.fixed.png", b"my own notes")
        said = self.save([Finding(Kind.NOTE, "a comment: see pic.fixed.png", check="png_chunks"),
                          *copy_of("pic.fixed.png"),
                          Finding(Kind.NEXT, "Open my pic.fixed.png.bak", check="test"),
                          Finding(Kind.WARNING, "not followed: pic.fixed.png is over the limit of 200 items per scan",
                                  check="engine")])
        self.assertEqual(said[0], "a comment: see pic.fixed.png", "the file's own text")
        self.assertEqual(said[-2], "Open my pic.fixed.png.bak", "another name that starts the same")
        self.assertEqual(said[-1], "not followed: pic.fixed (1).png is over the limit of 200 items per scan")

    def test_the_copy_is_called_by_its_new_name_from_there_on(self):
        self.write("pic.fixed.png", b"my own notes")
        findings, run_ = copy_of("pic.fixed.png"), Footprints()
        given = Target("pic.png", b"broken")
        run_.given(given)
        run_.found(findings[0].data, given, "test")
        self.save(findings)
        self.assertEqual(findings[0].data.name, "pic.fixed (1).png")
        self.assertEqual([footprint["name"] for footprint in run_.data()], ["pic.png", "pic.fixed (1).png"])

    def test_the_command_line_hears_where_each_file_is(self):   # so --save doesn't save it a second time
        self.write("pic.fixed.png", b"my own notes")
        for _ in range(2):   # written the first time, there already the second
            written = {}
            self.save(copy_of("pic.fixed.png"), written)
            self.assertEqual(written, {hashlib.sha1(b"repaired").digest(): str(self.folder / "pic.fixed (1).png")})


class FoldersAreNumberedWhole(_InAFolder):
    """Step 52: what goes into a folder (bit planes, a disk's deleted files) stays together, and apart from others'."""

    def planes(self, *names, of):
        return [Finding(Kind.NEXT, "Open the red bit 0 plane and look at it: red_bit0.png in pic_planes", check="test"),
                *(saved(f"pic_planes/{name}.png", f"{name} of {of}".encode()) for name in names)]

    def test_the_planes_of_two_pictures(self):
        self.save(self.planes("red_bit0", "red_bit1", of="pic.png"))
        before = self.files()
        said = self.save(self.planes("red_bit0", "red_bit1", of="pic.bmp"))
        self.assertEqual(said, ["Open the red bit 0 plane and look at it: red_bit0.png in pic_planes (1)",
                                "saved 2 pictures in pic_planes (1) (pic_planes holds other files)"])
        self.assertEqual(self.files(), {**before, "pic_planes (1)/red_bit0.png": b"red_bit0 of pic.bmp",
                                        "pic_planes (1)/red_bit1.png": b"red_bit1 of pic.bmp"})

    def test_planes_with_other_names_do_not_join_them(self):   # a grey picture's, after a colour one's
        self.save(self.planes("red_bit0", "alpha_bit0", of="pic.png"))
        self.save([saved("pic_planes/grey_bit0.png", b"grey"), saved("pic_planes/alpha_bit0.png", b"alpha_bit0 of pic.png")])
        self.assertEqual(sorted(self.files()), ["pic_planes (1)/alpha_bit0.png", "pic_planes (1)/grey_bit0.png",
                                                "pic_planes/alpha_bit0.png", "pic_planes/red_bit0.png"])

    def test_a_second_scan_adds_nothing(self):
        for of in ("pic.png", "pic.bmp"):
            self.save(self.planes("red_bit0", "red_bit1", of=of))
        before = self.files()
        for of, line in (("pic.png", "saved 2 pictures in pic_planes (there already)"),
                         ("pic.bmp", "saved 2 pictures in pic_planes (1) (there already; pic_planes holds other files)")):
            self.assertEqual(self.save(self.planes("red_bit0", "red_bit1", of=of))[1], line)
        self.assertEqual(self.files(), before)

    def test_one_you_deleted_comes_back(self):
        self.save(self.planes("red_bit0", "red_bit1", "red_bit2", of="pic.png"))
        before = self.files()
        (self.folder / "pic_planes" / "red_bit1.png").unlink()
        self.assertEqual(self.save(self.planes("red_bit0", "red_bit1", "red_bit2", of="pic.png"))[1],
                         "saved 3 pictures in pic_planes (2 there already)")
        self.assertEqual(self.files(), before)

    def test_one_you_deleted_comes_back_in_its_own_folder(self):
        disk = [saved("disk_deleted/home/kim/a.txt", b"a"), saved("disk_deleted/b.txt", b"b")]
        self.save(disk)
        before = self.files()
        (self.folder / "disk_deleted" / "home" / "kim" / "a.txt").unlink()   # its folders stay, empty
        self.assertEqual(self.save(disk), ["saved 1 file in disk_deleted/home/kim",
                                           "saved 1 file in disk_deleted (there already)"])
        self.assertEqual(self.files(), before)

    def test_a_file_of_yours_among_them(self):
        self.save(self.planes("red_bit0", "red_bit1", of="pic.png"))
        self.write("pic_planes/notes.txt", b"look at red_bit0")
        self.assertEqual(self.save(self.planes("red_bit0", "red_bit1", of="pic.png"))[1],
                         "saved 2 pictures in pic_planes (there already)")
        (self.folder / "pic_planes" / "red_bit1.png").unlink()   # now it isn't a whole set, and not only flagscan's
        self.assertEqual(self.save(self.planes("red_bit0", "red_bit1", of="pic.png"))[1],
                         "saved 2 pictures in pic_planes (1) (pic_planes holds other files)")

    def test_an_empty_folder_is_used_and_a_file_is_not_a_folder(self):
        (self.folder / "pic_planes").mkdir()
        self.assertEqual(self.save(self.planes("red_bit0", of="pic.png"))[1], "saved 1 picture in pic_planes")
        self.write("disk_deleted", b"my own notes")
        self.assertEqual(self.save([saved("disk_deleted/home/a.txt"), saved("disk_deleted/b.txt")]),
                         ["saved 1 file in disk_deleted (1)/home (disk_deleted is another file)",
                          "saved 1 file in disk_deleted (1)"])

    def test_names_that_are_one_on_windows(self):   # a Linux disk can hold both
        disk = [saved("disk_deleted/Flag.txt", b"first"), saved("disk_deleted/flag.txt", b"second")]
        self.assertEqual(self.save(disk), ["saved 2 files in disk_deleted"])
        self.assertEqual(self.files(), {"disk_deleted/Flag.txt": b"first", "disk_deleted/flag (1).txt": b"second"})
        self.assertEqual(self.save(disk), ["saved 2 files in disk_deleted (there already)"])

    def test_a_file_and_a_folder_with_one_name(self):   # a deleted file, and later a folder called the same
        notes, inside = saved("disk_deleted/home/notes", b"a file"), saved("disk_deleted/home/notes/a.txt", b"inside")
        for disk in ([notes, inside], [inside, notes]):
            with self.subTest(first=disk[0].save_as):
                self.save(disk)
                self.assertEqual(self.files(), {"disk_deleted/home/notes (1)": b"a file",
                                                "disk_deleted/home/notes/a.txt": b"inside"})

    def test_one_file_found_twice_is_saved_once(self):
        self.assertEqual(self.save([saved("disk_deleted/a.txt", b"a"), saved("disk_deleted/a.txt", b"a")]),
                         ["saved 1 file in disk_deleted"])

    def test_a_linked_folder_is_not_used(self):   # nor one inside it: the files would land somewhere else
        (self.folder / "elsewhere").mkdir()
        self.link("disk_deleted", "elsewhere")
        (self.folder / "disk_deleted (1)").mkdir()
        self.link("disk_deleted (1)/home", "../elsewhere")
        self.save([saved("disk_deleted/home/a.txt", b"a")])
        self.assertEqual(self.files(), {"disk_deleted (2)/home/a.txt": b"a"})


class InAScan(_InAFolder):
    """Step 52, from the command line."""

    def scan(self, *names, more=("--no-tools",)):
        """Scan files of the folder. Returns the report, with the folder's own path left out, and its JSON."""
        for old in self.folder.glob("report*.json"):
            old.unlink()
        code, out, err = run("sample", *(self.folder / name for name in names), *more, "--json", self.folder / "report.json")
        self.assertEqual((code, err), (0, ""))
        report = json.loads((self.folder / "report.json").read_text(encoding="utf-8"))
        (self.folder / "report.json").unlink()
        return out.replace(f"{self.folder}{os.sep}", ""), report

    @unittest.skipUnless(HAS_PILLOW, "needs Pillow")
    def test_two_pictures_with_one_name_in_a_zip(self):
        first = make_samples.png_with_edited_height()
        second = make_samples.png_with_edited_height(real_height=40)
        self.write("two.zip", make_samples.zip_bytes({"a/pic.png": first, "b/pic.png": second}))
        out, report = self.scan("two.zip")
        block = out.partition("\n[b/pic.png] ")[2].partition("\n[")[0]
        self.assertIn("[*] saved: pic.fixed_size (1).png (pic.fixed_size.png is another file)\n", block)
        self.assertIn("part that was hidden: pic.fixed_size (1).png\n", block)
        self.assertIn("found inside: b/pic.png, real size 16 x 40 put back", blocks(out)["pic.fixed_size (1).png"])
        heights = {name: int.from_bytes(data[20:24], "big") for name, data in self.files().items() if "/" not in name}
        self.assertEqual({name: height for name, height in heights.items() if name.endswith(".png")},
                         {"pic.fixed_size.png": 32, "pic.fixed_size (1).png": 40})
        for made in ("pic.fixed_size.png", "pic.fixed_size (1).png"):
            block, = (file for file in report["files"] if file["name"] == made)
            self.assertEqual(Path(block["saved_as"]).name, made)
            self.assertEqual(report["footprints"][block["number"] - 1]["name"], made)

    @unittest.skipUnless(HAS_PILLOW, "needs Pillow")
    def test_a_second_scan_leaves_the_folder_as_it_was(self):
        names = ("png_edited_height.png", "broken_header.png", "photo_with_thumb.jpg", "plane_drawing.png")
        for name in names:
            self.write(name, Path(sample(name)).read_bytes())
        first, _ = self.scan(*names)
        before = self.files()
        second, _ = self.scan(*names)
        self.assertEqual(self.files(), before)
        lines = [re.findall(r"\[\*\] (saved\b.*)", out) for out in (first, second)]
        self.assertEqual(len(lines[0]), 5, "two repaired copies, a thumbnail, and two folders of bit planes")
        self.assertEqual(lines[1], [f"{line} (there already)" for line in lines[0]])

    @unittest.skipUnless(INSTALLED["sleuthkit"], "needs Sleuth Kit")
    def test_a_disk_scanned_twice(self):   # its deleted files and its timeline
        self.write("disk.img", Path(sample("disk_activity.img")).read_bytes())
        self.scan("disk.img", more=("--sleuthkit",))
        before = self.files()
        self.assertIn("disk_timeline.csv", before)
        self.assertTrue(any(name.startswith("disk_deleted/") for name in before))
        self.scan("disk.img", more=("--sleuthkit",))
        self.assertEqual(self.files(), before)

    @unittest.skipUnless(INSTALLED["steghide"], "needs steghide")
    def test_a_hidden_file_the_clue_round_gets_out(self):
        self.write("hint.txt", Path(sample("steghide_hint.txt")).read_bytes())
        self.write("photo.jpg", Path(sample("steghide_passphrase.jpg")).read_bytes())
        self.write("photo.steghide.flag.txt", b"my own notes")
        out, report = self.scan("hint.txt", "photo.jpg", more=("--steghide",))
        made = "photo.steghide.flag (1).txt"
        self.assertEqual(self.files()["photo.steghide.flag.txt"], b"my own notes")
        self.assertIn(f"[~] the hidden file: {made}\n", out)
        self.assertIn(f"\n[{made}] 34 bytes\n", out)
        self.assertEqual([link["hidden_file"] for link in report["links"]], [made])
        self.assertIn(made, [footprint["name"] for footprint in report["footprints"]])


if __name__ == "__main__":
    unittest.main()
