"""Step 34: --save keeps the files a scan found inside, and --json writes the report as data."""
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

import make_samples
from tests.helpers import INSTALLED, run, sample
from toolkit import export

ZIP_FLAG = "sample{inside_a_zip}"   # flag_in.zip's flag, in secret/flag.txt
SYMBOLS = ("[+] ", "[!] ", "[*] ", "[~] ")


def in_order(output):
    """The report's blocks in the order shown: [(the name in its [brackets], its lines)]."""
    found = []
    for line in output.splitlines():
        if line.startswith("[") and "] " in line and line.endswith(" bytes"):
            found.append((line[1:line.rindex("] ")], []))
        elif found and line.startswith(" "):
            found[-1][1].append(line)
        elif found and line and not line.startswith(" "):
            break   # the summary
    return found


class Folder(unittest.TestCase):
    """Each test works on copies in a folder of its own, since --save writes beside the files scanned."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)

    def copy(self, *names):
        for name in names:
            shutil.copy(sample(name), self.folder / name)
        return [str(self.folder / name) for name in names]

    def files_in(self, name):
        """{path inside the folder, with /: its bytes} for every file in the folder called `name`."""
        top = self.folder / name
        return {path.relative_to(top).as_posix(): path.read_bytes() for path in top.rglob("*") if path.is_file()}

    def last_lines(self, out, count):
        return [line.replace(str(self.folder), "F") for line in out.strip().splitlines()[-count:]]


class DoneWhen(Folder):
    def test_the_option_produces_the_files(self):
        code, out, err = run("sample", *self.copy("flag_in.zip", "dump_xxd.txt"), "--save")
        self.assertEqual(code, 0, err)
        with zipfile.ZipFile(sample("flag_in.zip")) as archive:
            members = {name: archive.read(name) for name in archive.namelist()}
        self.assertEqual(self.files_in("flag_in_extracted"), members)
        self.assertIn(ZIP_FLAG.encode(), members["secret/flag.txt"])
        rebuilt = self.files_in("dump_xxd_extracted")
        self.assertEqual(sorted(rebuilt), ["blank.bin", "dump_xxd.zip", "flag.txt"])
        self.assertEqual(rebuilt["dump_xxd.zip"], make_samples.stored("dumped.zip"), "the zip the dump was made from")
        self.assertIn(make_samples.DUMPED_FLAG, rebuilt["flag.txt"])
        self.assertEqual(self.last_lines(out, 3), ["2 files scanned, 2 flags",
                                                   f"saved 2 files in F{os.sep}flag_in_extracted{os.sep}",
                                                   f"saved 3 files in F{os.sep}dump_xxd_extracted{os.sep}"])

    def test_the_json_lists_every_finding(self):
        files = self.copy("flag_in.zip", "dump_xxd.txt", "photo_with_thumb.jpg", "base64.txt")
        report = self.folder / "report.json"
        code, out, err = run("sample", *files, "--json", report)
        self.assertEqual(code, 0, err)
        written = json.loads(report.read_text(encoding="utf-8"))
        shown = in_order(out)
        self.assertEqual([name for name, _ in shown], [entry["name"] for entry in written["files"]])
        for (name, lines), entry in zip(shown, written["files"]):
            with self.subTest(block=name):
                texts = [finding["text"].split("\n")[0] for finding in entry["findings"]]
                listed = [line.strip()[4:] for line in lines if line.strip().startswith(SYMBOLS)]
                self.assertEqual(listed, texts, "every finding on screen, in the same order, and no other")
                steps = [line.strip() for line in lines if not line.strip().startswith(SYMBOLS)
                         and ": " in line and not line.startswith(("      ", "  found inside: "))]
                self.assertEqual(steps, [f"{step['step']}: {step['outcome']}" for step in entry["steps"]])
                actions = [line.strip().split(". ", 1)[1] for line in lines if line.startswith("      ")
                           and line.strip()[:1].isdigit() and ". " in line]
                self.assertEqual(actions, entry["next_actions"])
        flags_shown = {line.strip()[4:] for _, lines in shown for line in lines if line.strip().startswith("[+] ")}
        self.assertEqual({flag["flag"] for flag in written["flags"]}, flags_shown)
        self.assertIn({"flag": ZIP_FLAG, "file": "secret/flag.txt"}, written["flags"])
        self.assertEqual(self.last_lines(out, 1), [f"report written to F{os.sep}report.json"])


class Saving(Folder):
    def test_what_a_check_saves_beside_the_file_is_not_saved_twice(self):
        photo, = self.copy("photo_with_thumb.jpg")
        code, out, _ = run("sample", photo, "--save", "--json", self.folder / "r.json")
        thumbnail = self.folder / "photo_with_thumb.thumbnail.jpg"
        self.assertTrue(thumbnail.is_file(), "saved beside it, as since Step 16")
        self.assertFalse((self.folder / "photo_with_thumb_extracted").exists())
        self.assertIn("nothing more saved: the files found inside are saved beside the files scanned already", out)
        entry = next(item for item in json.loads((self.folder / "r.json").read_text(encoding="utf-8"))["files"]
                     if item["depth"] == 1)
        self.assertEqual(Path(entry["saved_as"]), thumbnail)

    @unittest.skipUnless(INSTALLED["sleuthkit"], "needs Sleuth Kit")
    def test_a_disks_folders_are_kept_and_its_deleted_files_stay_where_they_are(self):
        code, out, _ = run("sample", *self.copy("disk_fat.img"), "--save")
        self.assertEqual(sorted(self.files_in("disk_fat_extracted")),
                         ["notes.txt", "photos/cat.txt", "sample{in_a_long_name}.txt"])
        self.assertEqual(sorted(self.files_in("disk_fat_deleted")), ["photos/secret.txt"], "Step 28's copy")

    def test_nothing_is_written_over(self):
        zipped, = self.copy("flag_in.zip")
        report = self.folder / "report.json"
        run("sample", zipped, "--save", "--json", report)
        code, out, _ = run("sample", zipped, "--save", "--json", report)
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()),
                         ["flag_in.zip", "flag_in_extracted", "flag_in_extracted (1)", "report (1).json", "report.json"])
        self.assertEqual(self.files_in("flag_in_extracted (1)"), self.files_in("flag_in_extracted"))
        self.assertEqual(self.last_lines(out, 2), [f"saved 2 files in F{os.sep}flag_in_extracted (1){os.sep}",
                                                   f"report written to F{os.sep}report (1).json"])

    def zip_of(self, members):
        path = self.folder / "names.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data)
        return str(path)

    def test_names_are_made_safe_and_kept_inside_the_folder(self):
        names = self.zip_of({"../../climbing.txt": b"one\n", "a:b?.txt": b"two\n", "CON.txt": b"three\n",
                             "docs/notes.txt": b"four\n", "dots. ": b"five\n", ".hidden": b"six\n"})
        code, out, _ = run("sample", names, "--save")
        self.assertEqual(code, 0)
        self.assertEqual(self.files_in("names_extracted"), {"a_b_.txt": b"two\n", "_CON.txt": b"three\n",
                                                            "docs/notes.txt": b"four\n", "dots": b"five\n",
                                                            ".hidden": b"six\n"})
        self.assertIn("[!] not saved: ../../climbing.txt would land outside the folder", out)
        self.assertEqual([path.name for path in self.folder.parent.glob("climbing.txt")], [])
        self.assertIn(f"saved 5 files in F{os.sep}names_extracted{os.sep}", self.last_lines(out, 1))

    def test_a_name_used_twice_gets_a_number(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as archive:
            archive.writestr("flag.txt", b"the inner one\n")
        names = self.zip_of({"flag.txt": b"the outer one\n", "FLAG.TXT": b"in capitals\n", "inner.zip": inner.getvalue()})
        run("sample", names, "--save")
        self.assertEqual(self.files_in("names_extracted"), {"flag.txt": b"the outer one\n",
                                                            "FLAG (1).TXT": b"in capitals\n",
                                                            "inner.zip": inner.getvalue(),
                                                            "flag (2).txt": b"the inner one\n"})

    def test_text_typed_goes_in_text_extracted_here(self):
        here = os.getcwd()
        os.chdir(self.folder)
        self.addCleanup(os.chdir, here)
        zipped = Path(sample("flag_in.zip")).read_bytes()
        code, out, _ = run("sample", "--text", zipped.hex(), "--save")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(self.files_in("text_extracted")),
                         ["readme.txt", "secret/flag.txt", "text you typed.zip"])

    def test_without_save_the_last_line_says_what_stayed_in_memory(self):
        code, out, _ = run("sample", *self.copy("flag_in.zip"))
        self.assertEqual(self.last_lines(out, 2), ["1 file scanned, 1 flag",
                                                   "2 files found inside: add --save to keep them"])
        self.assertEqual(sorted(path.name for path in self.folder.iterdir()), ["flag_in.zip"], "nothing written")
        code, out, _ = run("sample", *self.copy("base64.txt"))
        self.assertEqual(self.last_lines(out, 1), ["1 file scanned, 1 flag"], "nothing found inside: no line")

    def test_save_with_nothing_found_inside(self):
        code, out, _ = run("sample", *self.copy("base64.txt"), "--save")
        self.assertEqual(code, 0)
        self.assertEqual(self.last_lines(out, 1), ["nothing saved: no file was found inside"])
        self.assertFalse((self.folder / "base64_extracted").exists())

    def test_quiet_still_saves(self):
        code, out, _ = run("sample", *self.copy("flag_in.zip"), "--save", "--quiet")
        self.assertEqual(len(self.files_in("flag_in_extracted")), 2)
        self.assertEqual(self.last_lines(out, 1), [f"saved 2 files in F{os.sep}flag_in_extracted{os.sep}"])


class Report(Folder):
    def test_the_runs_facts(self):
        zipped, = self.copy("flag_in.zip")
        report = self.folder / "r.json"
        code, out, _ = run("sample", zipped, "--json", report, "--save")
        written = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual((written["prefix"], written["profile"], written["files_scanned"]), ("sample", "quick", 1))
        self.assertTrue(written["tools"].startswith("tools: "))
        self.assertEqual(written["summary"], out.strip().splitlines()[-3:-1], "the lines above 'report written to'")
        given, *inside = written["files"]
        self.assertEqual((given["name"], given["type"], given["depth"], given["found_inside"], given["saved_as"]),
                         (zipped, "ZIP archive", 0, None, None))
        self.assertEqual(given["sha256"], hashlib.sha256(Path(zipped).read_bytes()).hexdigest())
        self.assertEqual(given["size"], Path(zipped).stat().st_size)
        flag = next(item for item in inside if item["name"] == "secret/flag.txt")
        self.assertEqual(flag["found_inside"], f"{zipped}, inside the zip")
        self.assertEqual(Path(flag["saved_as"]), self.folder / "flag_in_extracted" / "secret" / "flag.txt")
        self.assertEqual(flag["findings"][0], {"kind": "flag", "text": ZIP_FLAG, "check": "flag_search",
                                               "where": "offset 0x0", "how": "plain sight"})
        self.assertEqual(flag["steps"][0], {"step": "File type", "outcome": "text", "check": "file_type"})

    def test_json_is_added_to_the_name(self):
        run("sample", *self.copy("base64.txt"), "--json", self.folder / "notes")
        self.assertTrue((self.folder / "notes.json").is_file())

    def test_the_name_is_checked_before_the_scan(self):
        missing = self.folder / "no_such_folder" / "r.json"
        code, out, err = run("sample", *self.copy("base64.txt"), "--json", missing)
        self.assertEqual((code, out), (2, ""))
        self.assertIn(f"error: --json: no such folder: {missing.parent}", err)
        text, = self.copy("base64.txt")
        code, _, err = run("sample", "--json", text, text)
        self.assertEqual(code, 2)
        self.assertIn(f"--json takes the report's name first, and {text} is a file", err)

    def test_the_converters_refuse_both(self):
        for options, word in ((["--rebuild", "x.txt", "--save"], "--save"), (["--encode", "abc", "--json", "r.json"], "--json")):
            code, _, err = run(*options)
            self.assertEqual(code, 2)
            self.assertIn(f"error: {word} is for scanning: the converters write files of their own", err)


class Names(unittest.TestCase):
    def test_safe_parts(self):
        self.assertEqual(export.safe_parts("/photos/secret.txt"), ["photos", "secret.txt"])
        self.assertEqual(export.safe_parts("docs\\notes.txt"), ["docs", "notes.txt"])
        self.assertEqual(export.safe_parts("./a//b"), ["a", "b"])
        self.assertEqual(export.safe_parts('a:b?"<>|*.txt'), ["a_b______.txt"])
        self.assertEqual(export.safe_parts("nul"), ["_nul"])
        self.assertEqual(export.safe_parts("com1.log"), ["_com1.log"])
        self.assertEqual(export.safe_parts(".bash_history"), [".bash_history"], "a leading dot is fine on Windows")
        self.assertEqual(export.safe_parts("x" * 300), ["x" * export.PART_LENGTH])
        self.assertEqual(export.safe_parts(""), ["_"])
        for climbing in ("../x", "a/../../b", "..\\..\\x", "a/.. /b"):
            self.assertIsNone(export.safe_parts(climbing), climbing)

    def test_folder_for(self):
        self.assertEqual(export.folder_for(os.path.join("dir", "chall.zip")), os.path.join("dir", "chall_extracted"))
        self.assertEqual(export.folder_for("chall.tar.gz"), "chall.tar_extracted")
        self.assertEqual(export.folder_for("chall"), "chall_extracted")
        self.assertEqual(export.folder_for(".bashrc"), ".bashrc_extracted")


if __name__ == "__main__":
    unittest.main()
