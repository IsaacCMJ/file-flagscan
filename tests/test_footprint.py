"""Tests for Step 50: footprints, the traces each file of a run carries (toolkit/footprint.py).

Most tests run flagscan through the command line, without outside tools, and read the footprints out of
the --json report, the only place they are shown. The name matcher has a table of its own. The clue round
is run with the fake steghide of test_links.py; RealSleuthKit reads two disk samples with the real
programs, and is skipped where Sleuth Kit isn't installed.
"""
import base64
import gzip
import io
import itertools
import json
import os
import shutil
import struct
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, run, sample, usable
from tests.test_links import FLAG, HIDDEN, HINT, PHOTO, SECOND, Steghide
from tests.test_network_capture import FakeTshark, REAL_ANSWER, REAL_REQUEST, listing, packet
from toolkit import cli, footprint, tools
from toolkit.checks.archives import _gzip_header
from toolkit.checks.disk_image import Entry, _kept
from toolkit.footprint import MOST_MENTIONS, MOST_TEXT, SHORT_TEXT, Footprints
from toolkit.model import Finding, Kind, Target, Time

PREFIX = make_samples.PREFIX
WHEN = datetime(2026, 12, 1, 14, 2, tzinfo=timezone.utc)
SECONDS = int(WHEN.timestamp())
LOCAL = (2026, 12, 1, 14, 2, 0)          # the same numbers on a local clock, as a zip keeps them
AT = "2026-12-01 14:02:00"
WORDS = "Nothing much to say here, only a few plain words. "   # 50 characters
EXIFTOOLS = ("PDF ", "XML ", "QuickTime ", "RIFF ", "GZIP ", "EXE ", "IFD0 ")   # the fields below that only exiftool lists


def zip_of(members, when=LOCAL, extra=b""):
    """A zip holding {name: bytes}, each last changed at `when` (local), with this extra field."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, when)
            info.extra = extra
            archive.writestr(info, data)
    return buffer.getvalue()


def locked_zip(*names):
    """A zip whose files need a password: only its list of names can be read."""
    data = bytearray(zip_of({name: b"locked away" for name in names}))
    at = 0
    while (at := data.find(b"PK", at)) >= 0:   # the lowest bit of the flags says a file is locked
        if data[at:at + 4] in (b"PK\x03\x04", b"PK\x01\x02"):
            data[at + (6 if data[at + 2] == 3 else 8)] |= 1
        at += 2
    return bytes(data)


def gz_of(data, name=b"", when=0, extra=None):
    """A gzip whose header holds this name and time, written by hand: gzip.compress stores no name."""
    raw = gzip.compress(data, mtime=0)
    flags = (0x08 if name else 0) | (0x04 if extra is not None else 0)
    return (raw[:3] + bytes([flags]) + struct.pack("<I", when) + raw[8:10]
            + (struct.pack("<H", len(extra)) + extra if extra is not None else b"") + (name + b"\x00" if name else b"")
            + raw[10:])


def note(message):
    return Finding(Kind.NOTE, message, check="exiftool" if message.startswith(EXIFTOOLS) else "a_check")


def time(when, source, clock, what="modified"):
    return {"what": what, "when": when, "source": source, "clock": clock}


class Folder(unittest.TestCase):
    """Runs flagscan in a folder of its own."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.reports = itertools.count(1)

    def put(self, name, data):
        path = self.folder / name
        path.write_bytes(data)
        return str(path)

    def footprints(self, *args, options=("--no-tools",)):
        """The footprints of one run, in the order of their numbers. The whole report stays in self.report,
        what the screen showed in self.out."""
        path = self.folder / f"report{next(self.reports)}.json"
        code, self.out, err = run(PREFIX, *args, *options, "--json", path)
        self.assertEqual(code, 0, err)
        self.text = path.read_text(encoding="utf-8")
        self.report = json.loads(self.text)
        return self.report["footprints"]

    def only_child(self, name, data):
        """The footprint of the one file inside this one."""
        found = self.footprints(self.put(name, data))
        self.assertEqual(len(found), 2, [one["name"] for one in found])
        return found[1]


class DoneWhen(Folder):
    def test_a_zip_its_hint_and_its_photo(self):
        whole, hint, photo = self.footprints(sample("footprints.zip"), options=())   # with every tool there is
        self.assertEqual([one["number"] for one in (whole, hint, photo)], [1, 2, 3])
        self.assertEqual((whole["places"][0]["inside"], whole["places"][0]["how"], whole["places"][0]["name"]),
                         (None, "given", "footprints.zip"))
        self.assertEqual(hint["places"], [{"inside": 1, "how": "zip", "name": "hint.txt",
                                           "times": [time("2026-12-01 14:02:00", "zip", "local")]}])
        self.assertEqual(photo["places"], [{"inside": 1, "how": "zip", "name": "photo.jpg",
                                            "times": [time("2026-12-01 14:05:00", "zip", "local")]}])
        self.assertEqual(hint["mentions"], [{"name": "photo.jpg", "whole": True, "files": [3], "locked_in": [],
                                             "where": "its text"}])
        self.assertEqual(photo["made_by"], {"camera": ["Canon EOS 80D"], "author": [], "program": []})
        self.assertEqual(photo["times"], [time("2026-12-01 13:58:00", "camera", "local", "taken")])

    def test_two_files_with_the_same_name_can_be_told_apart(self):
        first, second = (zip_of({"inner.zip": zip_of({"hint.txt": text})}) for text in (b"the first hint\n", b"the other hint\n"))
        found = self.footprints(self.put("a.zip", first), self.put("b.zip", second))
        self.assertEqual([(one["number"], Path(one["name"]).name, one["places"][0]["inside"]) for one in found],
                         [(1, "a.zip", None), (2, "inner.zip", 1), (3, "hint.txt", 2),
                          (4, "b.zip", None), (5, "inner.zip", 4), (6, "hint.txt", 5)])

    def test_the_screen_says_nothing_about_them(self):
        self.footprints(sample("footprints.zip"))
        with_json = self.out.splitlines()
        self.assertEqual(with_json[-1].split(" to ")[0], "report written")
        _, out, _ = run(PREFIX, sample("footprints.zip"), "--no-tools")
        self.assertEqual(with_json[:-1], out.splitlines())


class Report(Folder):
    def test_a_footprint_for_every_block_in_the_order_examined(self):
        """Every sample in one run, the brief kind: footprints are made there too."""
        folder = self.folder / "samples"   # copies: some checks save files beside what they scan
        folder.mkdir()
        paths = [shutil.copy(sample(one.name), folder) for one in usable(make_samples.SAMPLES)]
        found = self.footprints(*paths, options=("--brief", "--quiet"))
        self.assertEqual([one["number"] for one in found], list(range(1, len(found) + 1)))
        self.assertEqual([one["problem"] for one in found if one["problem"]], [])
        self.assertEqual([one["name"] for one in found if one["places"][0]["how"] == "given"], paths)
        by_number = {one["number"]: one["name"] for one in found}
        self.assertEqual([by_number[one["number"]] for one in self.report["files"]], [one["name"] for one in self.report["files"]])
        for one in found:
            self.assertEqual(list(one), ["number", "name", "places", "made_by", "times", "mentions", "more_mentions",
                                         "locked", "late", "problem"])
            for place in one["places"]:   # found in a file examined before it
                self.assertTrue(place["inside"] is None or place["inside"] < one["number"])

    def test_a_line_each(self):
        found = self.footprints(sample("footprints.zip"))
        lines = self.text.splitlines()
        start = lines.index('  "footprints": [')
        self.assertEqual([json.loads(line.strip().rstrip(",")) for line in lines[start + 1:start + 4]], found)
        self.assertEqual(lines[start + 4:], ["  ]", "}"])

    def test_a_file_that_cant_be_read_and_text_typed_have_one_too(self):
        closed = self.put("closed.txt", b"no one may read this\n")

        def refuse(path, *args, **more):
            if path == closed:
                raise PermissionError(13, "Permission denied")
            return open(path, *args, **more)

        with mock.patch.object(cli, "open", refuse, create=True):
            unread, typed = self.footprints(closed, "--text", "Look in closed.txt")
        self.assertIn("could not read the file", self.out)
        self.assertEqual(unread["places"], [{"inside": None, "how": "given", "name": "closed.txt", "times": []}])
        self.assertEqual(typed["places"], [{"inside": None, "how": "typed", "name": None, "times": []}])
        self.assertEqual([one["files"] for one in typed["mentions"]], [[1]])

    def test_nothing_from_a_photos_position(self):
        photo, = self.footprints(self.put("photo.jpg", Path(sample("exif_gps.jpg")).read_bytes()))
        self.assertIn("GPS position", self.out)
        self.assertEqual(photo["made_by"]["camera"], ["Apple iPhone 15"])
        self.assertNotRegex(json.dumps(photo), "(?i)gps|position|latitude|51\\.")


class Places(Folder):
    def test_the_same_bytes_twice_in_one_file_get_one_footprint_with_both_places(self):
        _, hint = self.footprints(self.put("a.zip", zip_of({"hint.txt": b"the same\n", "copy/again.txt": b"the same\n"})))
        self.assertEqual([(place["inside"], place["name"]) for place in hint["places"]],
                         [(1, "hint.txt"), (1, "copy/again.txt")])

    def test_two_files_given_with_the_same_bytes_keep_their_own(self):
        found = self.footprints(self.put("a.txt", b"the same\n"), self.put("b.txt", b"the same\n"))
        self.assertEqual([[place["name"] for place in one["places"]] for one in found], [["a.txt"], ["b.txt"]])

    def test_a_name_flagscan_made_up_is_no_name(self):
        after = self.only_child("photo.jpg", PHOTO + b"\nmore words after the end of the picture\n")
        self.assertTrue(after["name"].startswith("photo_after_end"))
        self.assertEqual([place["name"] for place in after["places"]], [None])
        self.assertTrue(after["places"][0]["how"].startswith("after the end"), after["places"])

    def test_two_checks_that_find_one_thing_dont_make_two_places(self):
        run_ = Footprints()
        whole = Target("a.bin", b"", own_name="a.bin")
        run_.given(whole)
        first = run_.found(Target("a_0x20.zip", b"", origin="a.bin, offset 0x20"), whole, "hidden_files")
        run_.again(first, Target("a_binwalk_0x20.zip", b"", origin="a.bin, binwalk at offset 0x20"), whole, "binwalk")
        self.assertEqual([place.how for place in first.places], ["offset 0x20"])

    def test_a_zip_that_holds_itself_isnt_inside_itself(self):
        run_ = Footprints()
        whole = Target("a.zip", b"", own_name="a.zip")
        inner = Target("b.zip", b"", origin="a.zip, inside the zip", own_name="b.zip")
        top, below = run_.given(whole), run_.found(inner, whole, "archives")
        again = Target("again.zip", b"", origin="b.zip, inside the zip", own_name="again.zip")
        run_.again(top, again, inner, "archives")      # a.zip's own bytes, found inside b.zip
        run_.again(below, again, inner, "archives")    # and b.zip's, inside itself
        self.assertEqual([[place.name for place in one.places] for one in (top, below)], [["a.zip"], ["b.zip"]])

    def test_a_file_from_a_capture_has_the_name_it_was_asked_for_by(self):
        """tshark numbers a name it has used before, and writes a / as %2f."""
        ends = ("10.0.0.2:51007", "10.0.0.7:80")
        again = [packet(30, ("TCP", 2), ends, 40, "eth:ethertype:ip:tcp:http", method="GET", uri="/b/my%20secret.txt"),
                 packet(31, ("TCP", 2), ends[::-1], 40, "eth:ethertype:ip:tcp:http", uri="/b/my%20secret.txt", request_in=30, body=5),
                 packet(32, ("TCP", 2), ends, 40, "eth:ethertype:ip:tcp:http", method="GET", uri="/c/secret.txt"),
                 packet(33, ("TCP", 2), ends[::-1], 40, "eth:ethertype:ip:tcp:http", uri="/c/secret.txt", request_in=32, body=5)]
        sent = {"http/secret.txt": b"one\n", "http/my%20secret.txt": b"two\n", "http/secret(1).txt": b"three\n",
                "ftp/notes%2fplan.txt": b"four\n"}
        with mock.patch.object(tools, "run", FakeTshark(listing(REAL_REQUEST, REAL_ANSWER, *again), {}, sent)):
            found = self.footprints(sample("capture_traffic.pcapng"), options=())
        self.assertEqual([one["places"][0]["name"] for one in found if one["places"][0]["how"].startswith("sent ")],
                         ["secret.txt", "my secret.txt", "secret.txt", "notes/plan.txt"])

    def test_the_names_locked_in_a_zip(self):
        locked, hint = self.footprints(self.put("a.zip", locked_zip("docs/secret.txt", "photo.jpg")),
                                       self.put("hint.txt", b"Everything is in secret.txt, and the photo is only for show.\n"))
        self.assertEqual(locked["locked"], ["docs/secret.txt", "photo.jpg"])
        self.assertEqual([(one["name"], one["whole"], one["files"], one["locked_in"]) for one in hint["mentions"]],
                         [("secret.txt", True, [], [1]), ("photo", False, [], [1])])


class Times(Folder):
    """Each time is kept as it was written, with what kept it and which clock that is."""

    def test_a_zip_keeps_the_local_time_and_often_the_exact_one_too(self):
        local = time(AT, "zip", "local")
        windows = [(SECONDS + 11644473600) * 10_000_000 + 5, 0, (SECONDS + 11644473600 - 60) * 10_000_000]
        for what, extra, exact in (
                ("no extra field", b"", []),
                ("Linux's zip", struct.pack("<HHBi", 0x5455, 5, 1, SECONDS + 1), [time("2026-12-01 14:02:01", "zip", "UTC")]),
                ("only the time it was read", struct.pack("<HHBi", 0x5455, 5, 2, SECONDS), []),
                ("too short", struct.pack("<HHB", 0x5455, 1, 1), []),
                ("an older zip", struct.pack("<HHii", 0x5855, 8, SECONDS + 60, SECONDS),
                 [time("2026-12-01 14:03:00", "zip", "UTC", "accessed"), time(AT, "zip", "UTC")]),
                ("7-Zip", struct.pack("<HHIHHQQQ", 0x000A, 32, 0, 1, 24, *windows),
                 [time(AT, "zip", "UTC"), time("2026-12-01 14:01:00", "zip", "UTC", "created")]),
                ("another field first", struct.pack("<HHI", 0x7875, 4, 0) + struct.pack("<HHBi", 0x5455, 5, 1, SECONDS),
                 [time(AT, "zip", "UTC")])):
            with self.subTest(what):
                hint = self.only_child("a.zip", zip_of({"hint.txt": b"a hint\n"}, extra=extra))
                self.assertEqual(hint["places"][0]["times"], [local, *exact])

    def test_no_time_and_a_time_no_calendar_has(self):
        for when in ((1980, 1, 1, 0, 0, 0), (2026, 2, 31, 0, 0, 0)):
            with self.subTest(when=when):
                self.assertEqual(self.only_child("a.zip", zip_of({"hint.txt": b"a hint\n"}, when))["places"][0]["times"], [])

    def test_a_tar_keeps_utc(self):
        for mtime, times in ((SECONDS, [time(AT, "tar", "UTC")]), (0, []), (10 ** 15, [])):
            with self.subTest(mtime=mtime):
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode="w") as archive:
                    info = tarfile.TarInfo("docs/hint.txt")
                    info.size, info.mtime = 7, mtime
                    archive.addfile(info, io.BytesIO(b"a hint\n"))
                place = self.only_child("a.tar", buffer.getvalue())["places"][0]
                self.assertEqual(place, {"inside": 1, "how": "tar", "name": "docs/hint.txt", "times": times})

    def test_a_gzip_keeps_the_name_and_the_time_of_the_file_it_was_made_from(self):
        when = [time(AT, "gzip", "UTC")]
        for what, name, data, place in (
                ("both", "a.gz", gz_of(b"a hint\n", b"hint.txt", SECONDS), ("hint.txt", when)),
                ("a name in Chinese, as Linux writes it", "a.gz", gz_of(b"a hint\n", "提示.txt".encode()), ("提示.txt", [])),
                ("a name as the standard says", "a.gz", gz_of(b"a hint\n", "caf\u00e9.txt".encode("latin-1")), ("caf\u00e9.txt", [])),
                ("a field before the name", "a.gz", gz_of(b"a hint\n", b"hint.txt", SECONDS, b"\x08\x00more"), ("hint.txt", when)),
                ("no name: the gzip's own, without .gz", "notes.txt.gz", gz_of(b"a hint\n"), ("notes.txt", [])),
                ("no name at all", "notes.bin", gz_of(b"a hint\n"), (None, []))):
            with self.subTest(what):
                found = self.only_child(name, data)["places"][0]
                self.assertEqual((found["how"], found["name"], found["times"]), ("gzip", *place))

    def test_a_gzip_that_has_no_name_gives_its_file_none(self):
        found = self.footprints(self.put("photo.jpg", PHOTO + b"\n" + gz_of(b"a hint\n" * 9)))
        gz, hint = found[-2:]
        self.assertTrue(gz["name"].endswith(".gz"), gz["name"])   # flagscan's own name for it
        self.assertEqual([(place["inside"], place["how"], place["name"]) for place in hint["places"]], [(gz["number"], "gzip", None)])

    def test_a_gzip_header_cut_short(self):
        whole = gz_of(b"a hint\n", b"hint.txt", SECONDS, b"more")
        for length in range(len(whole)):
            _gzip_header(whole[:length])   # says something, whatever is missing

    def test_a_file_given_has_the_time_your_disk_keeps(self):
        path = self.put("hint.txt", b"a hint\n")
        os.utime(path, (SECONDS, SECONDS))
        self.assertEqual(self.footprints(path)[0]["places"][0]["times"], [time(AT, "your disk", "UTC")])

    def test_which_disks_keep_the_local_time(self):
        at = Entry("a.txt", "r", False, False, 5, times=(SECONDS, SECONDS, None, SECONDS))
        for kind, clock in (("ext4 file system", "UTC"), ("NTFS file system", "UTC"), ("HFS+ file system", "UTC"),
                            ("exFAT file system", "local"), ("ISO 9660 CD image", "local"), ("FAT32 file system", "local")):
            with self.subTest(kind):
                read = (2026, 12, 1) if kind.startswith("FAT") else SECONDS   # FAT: only the day it was last read
                self.assertEqual(_kept(at, kind), (Time("modified", SECONDS, "disk", clock), Time("accessed", read, "disk", clock),
                                                   Time("created", SECONDS, "disk", clock)))


class Fields(unittest.TestCase):
    """What made a file, and the times inside it, from the fields the checks list."""

    def read(self, *messages, data=b"x"):
        run_ = Footprints()
        target = Target("a.bin", data)
        run_.given(target)
        run_.read(target, [note(message) for message in messages])
        run_.close()
        found, = run_.data()
        self.assertIsNone(found["problem"])
        return {**found["made_by"], "times": found["times"]}

    def test_the_camera(self):
        for make, model, camera in (("Canon", "Canon EOS 80D", "Canon EOS 80D"), ("Apple", "iPhone 15", "Apple iPhone 15"),
                                    ("NIKON CORPORATION", "NIKON D90", "NIKON D90"), ("Canon", "", "Canon"), ("", "X100", "X100")):
            with self.subTest(camera):
                fields = [f"EXIF Make: {make}"] * bool(make) + [f"EXIF Model: {model}"] * bool(model)
                self.assertEqual(self.read(*fields)["camera"], [camera])

    def test_the_author_and_the_program(self):
        found = self.read("EXIF Artist: Kim", "XMP dc:creator: Kim", "XMP xmp:CreatorTool: GIMP 2.10", "PDF Creator: Writer",
                          "PDF Author: Lee; Kim", "text chunk Author: Mo", "text chunk Software: paint 2.0", "XML Application: Word",
                          "comment: Author: nobody", "XMP dc:title: Kim's photo", "string: Software: none")
        self.assertEqual(found["author"], ["Kim", "Lee", "Mo"])
        self.assertEqual(found["program"], ["GIMP 2.10", "Writer", "paint 2.0", "Word"])

    def test_the_times_inside_a_file(self):
        for field, *expected in (
                ("EXIF DateTimeOriginal: 2026:12:01 14:02:00", AT, "camera", "local", "taken"),
                ("EXIF DateTime: 2026:12:01 14:02:00", AT, "EXIF", "local", "modified"),
                ("XMP xmp:CreateDate: 2026-12-01T14:02:00+08:00", AT, "XMP", "+08:00", "created"),
                ("XMP xmp:ModifyDate: 2026-12-01T14:02:00.25Z", AT, "XMP", "UTC", "modified"),
                ("PDF CreateDate: 2026:12:01 14:02:00-05:00", AT, "PDF", "-05:00", "created"),
                ("QuickTime CreateDate: 2026:12:01 14:02:00", AT, "QuickTime", "UTC", "created"),
                ("RIFF DateCreated: 2026:12:01", "2026-12-01", "RIFF", "local", "created"),
                ("text chunk Creation Time: Tue, 1 Dec 2026 14:02:00 +0800", AT, "PNG", "+08:00", "created"),
                ("text chunk date:modify: 2026-12-01T14:02:00+00:00", AT, "PNG", "UTC", "modified")):
            with self.subTest(field):
                self.assertEqual(self.read(field)["times"], [time(*expected)])

    def test_a_time_two_checks_list_is_kept_once(self):
        self.assertEqual(self.read("EXIF DateTime: 2026:12:01 14:02:00", "IFD0 ModifyDate: 2026:12:01 14:02:00")["times"],
                         [time(AT, "EXIF", "local")])

    def test_the_time_zone_a_camera_says(self):
        found = self.read("EXIF DateTimeOriginal: 2026:12:01 14:02:00", "EXIF OffsetTimeOriginal: +08:00", "EXIF OffsetTime: -05:00")
        self.assertEqual(found["times"], [time(AT, "camera", "+08:00", "taken")])

    def test_what_is_no_time(self):
        self.assertEqual(self.read("EXIF DateTimeOriginal: 0000:00:00 00:00:00", "EXIF DateTime: a while ago",
                                   "XMP xmp:CreateDate: 2026-02-31", "text chunk Creation Time: well, long ago",
                                   "GZIP ModifyDate: 2026:12:01 09:02:00-05:00",      # exiftool writes these two
                                   "EXE TimeStamp: 2026:12:01 09:02:00-05:00")["times"], [])   # in this computer's time zone

    def test_the_time_a_png_keeps(self):
        chunk = make_samples._png_chunk(b"tIME", struct.pack(">HBBBBB", *LOCAL))
        self.assertEqual(self.read(data=make_samples.png_bytes(extra=chunk))["times"], [time(AT, "PNG", "UTC")])


class Mentions(unittest.TestCase):
    """Which names a text mentions, and which it doesn't."""

    def mentioned(self, text, *names, where="its text", short=True):
        """The names found in a text, the weaker sign (without the ending) marked with ~."""
        run_ = Footprints()
        for name in names:
            run_.given(Target(name, b"", own_name=name))
        found = footprint._Names(run_.all).mentions(0, [(where, text, short)])
        return [("" if one["whole"] else "~") + one["name"] for one in found]

    def test_where_a_name_starts_and_ends(self):
        for text, found in (
                ("look at photo.jpg", ["photo.jpg"]), ("PHOTO.JPG!", ["photo.jpg"]), ("(photo.jpg)", ["photo.jpg"]),
                ("it is in photo.jpg.", ["photo.jpg"]), ("photo.jpg... or so", ["photo.jpg"]), ("photo.jpg's last byte", ["photo.jpg"]),
                ("C:\\home\\photo.jpg", ["photo.jpg"]), ("https://a.com/photo.jpg?x=1", ["photo.jpg"]), ('"photo.jpg"', ["photo.jpg"]),
                ("看photo.jpg吧", ["photo.jpg"]), ("the photo, of course", ["~photo"]), ("photo.", ["~photo"]), ("photo", ["~photo"]),
                ("myphoto.jpg", []), ("my-photo.jpg", []), ("my_photo.jpg", []), ("a.photo.jpg", []), ("photo.jpg.enc", []),
                ("photo.jpgs", []), ("photo.jpg-old", []), ("photo.png", []), ("photos", []), ("photo-shop", []), ("telephoto", []),
                ("photo. jpg", ["~photo"]), ("the photo is photo.jpg", ["photo.jpg"])):
            with self.subTest(text):
                self.assertEqual(self.mentioned(text, "photo.jpg"), found)

    def test_names_of_every_kind(self):
        for text, name, found in (
                ("open my  holiday\nphoto.jpg now", "My Holiday Photo.jpg", ["My Holiday Photo.jpg"]),   # spaces and line breaks
                ("cafe\u0301.txt", "caf\u00e9.txt", ["caf\u00e9.txt"]), ("CAF\u00c9.TXT", "cafe\u0301.txt", ["cafe\u0301.txt"]),
                ("答案在照片.jpg裡", "照片.jpg", ["照片.jpg"]), ("看照片就知道", "照片.jpg", ["~照片"]), ("看相就知道", "相.jpg", []),
                ("the backup.tar.gz file", "backup.tar.gz", ["backup.tar.gz"]), ("the backup", "backup.tar.gz", ["~backup"]),
                ("the backup.tar", "backup.tar.gz", []), ("see docs/a/key.txt", "b/key.txt", ["key.txt"]),
                ("read the README first", "README", ["~README"]), ("cat .bashrc", ".bashrc", [".bashrc"]), ("bashrc", ".bashrc", []),
                ("it is at a.b", "a.b", ["a.b"]), ("at first", "at.txt", []), ("100 of them", "100.png", ["~100"])):
            with self.subTest(text, name=name):
                self.assertEqual(self.mentioned(text, name), found)

    def test_a_name_that_is_part_of_a_longer_one_isnt_mentioned(self):
        names = ("photo.jpg", "my photo.jpg", "photo.jpg.enc", "holiday.txt", "holiday song.mp3", "album.png", "photo album.png")
        for text, where, found in (
                ("my photo.jpg", "its text", ["my photo.jpg"]), ("photo.jpg.enc", "the comment", ["photo.jpg.enc"]),
                ("the photo album", "its text", ["~photo album"]), ("a holiday song.mp3", "its text", ["holiday song.mp3"]),
                ("a photo and an album", "its text", ["~photo", "~album"]),
                ("my photo.jpg, not photo.jpg", "its text", ["my photo.jpg", "photo.jpg"])):
            with self.subTest(text):
                self.assertEqual(self.mentioned(text, *names, where=where), found)

    def test_a_name_without_its_ending_only_in_a_short_text(self):
        self.assertEqual(self.mentioned("the photo and key.txt", "photo.jpg", "key.txt", short=False), ["key.txt"])

    def test_a_dot_in_a_note_may_be_a_line_break(self):
        """The report shows the line breaks of a comment or a decoded text as dots."""
        text = "the key is in.photo.jpg.and nowhere else"
        self.assertEqual(self.mentioned(text, "photo.jpg", where="decoded text (base64)"), ["photo.jpg"])
        self.assertEqual(self.mentioned(text, "photo.jpg"), [])
        self.assertEqual(self.mentioned("photo.png", "photo.jpg", where="the comment"), [])

    def test_a_name_that_several_files_have(self):
        run_ = Footprints()
        for name in ("a/hint.txt", "b/hint.txt", "photo.jpg"):
            run_.given(Target(name, b"", own_name=name))
        run_.all[2].locked = ("hint.txt",)
        found, = footprint._Names(run_.all).mentions(1, [("its text", "see hint.txt", True)])
        self.assertEqual((found["files"], found["locked_in"]), ([2], [3]), "not itself: a/hint.txt is number 1")


class Texts(Folder):
    """Which texts of a file are looked through, and how much of them."""

    def named_in(self, name, data, *others):
        """[(the name mentioned, where)] for a file given, beside empty-handed files with these names."""
        paths = [self.put(name, data)] + [self.put(other, f"file {number}\n".encode()) for number, other in enumerate(others)]
        self.found = self.footprints(*paths)[0]
        return [(one["name"], one["where"]) for one in self.found["mentions"]]

    def test_a_comment_a_field_and_a_decoded_text(self):
        self.assertEqual(self.named_in("a.jpg", make_samples.jpeg_parts(make_samples.jpeg_segment(0xFE, b"the key: b.txt")), "b.txt"),
                         [("b.txt", "the comment")])
        photo = make_samples.jpeg_with_exif(make_samples.exif_bytes([(0x013B, 2, "see b.txt")]))
        self.assertEqual(self.named_in("a.jpg", photo, "b.txt"), [("b.txt", "EXIF Artist")])
        hint = base64.b64encode(b"The next one is\nnotes.txt\nand then nothing more.\n")
        self.assertEqual(self.named_in("a.txt", hint + b"\n", "notes.txt"), [("notes.txt", "decoded text (base64)")])
        hint = base64.b64encode(b"Come to the old harbour at night.")   # and without its ending
        self.assertEqual(self.named_in("a.txt", hint + b"\n", "harbour.txt"), [("harbour", "decoded text (base64)")])

    def test_text_in_utf16(self):
        self.assertEqual(self.named_in("a.txt", "Look at notes.txt\r\n".encode("utf-16"), "notes.txt"), [("notes.txt", "its text")])

    def test_what_a_program_fills_in_gives_no_weaker_sign(self):
        xmp = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
               b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" dc:format="image/jpeg" dc:title="the old harbour"/>'
               b'</rdf:RDF></x:xmpmeta>')
        self.assertEqual(self.named_in("a.jpg", make_samples.jpeg_with_exif(xmp=xmp), "image.png", "harbour.txt"),
                         [("harbour", "XMP dc:title")])
        self.assertIn("XMP dc:format: image/jpeg", self.out)

    def test_a_string_picked_out_of_a_files_bytes_is_left_out(self):
        """Or every zip would mention the files it holds, by the names in its own bytes."""
        data = make_samples.noise(300) + b"\x00the password is in photo.jpg\x00" + make_samples.noise(300)
        self.assertEqual(self.named_in("a.bin", data, "photo.jpg"), [])
        self.assertIn("string: the password is in photo.jpg", self.out)

    def test_how_long_a_short_text_is(self):
        text = "the photo " + "." * (SHORT_TEXT - 11) + "\n"
        self.assertEqual(self.named_in("a.txt", text.encode(), "photo.jpg"), [("photo", "its text")])
        self.assertEqual(self.named_in("a.txt", b"." + text.encode(), "photo.jpg"), [])

    def test_only_the_first_megabyte_and_no_half_name_at_its_end(self):
        before = (WORDS * (MOST_TEXT // len(WORDS) + 1)).encode()[:MOST_TEXT - 11]
        for text, found in ((b"\nphoto.jpg\n", ["photo.jpg"]), (b"\n\nphoto.jpg", []),    # cut right after it: does it go on?
                            (b"\n\n\nphoto.jpg", []), (b"\n" * 11 + b"photo.jpg", [])):   # cut in it, and before it
            with self.subTest(text):
                self.assertEqual([name for name, _ in self.named_in("a.txt", before + text + b"\n", "photo.jpg", "photo.jp")], found)
                self.assertTrue(self.found["more_mentions"], "there may be more after it")

    def test_a_comment_the_report_cuts_short(self):
        comment = ("x" * 90 + " photo.jpg and more besides").encode()   # it shows the first 100 characters
        self.assertEqual(self.named_in("a.jpg", make_samples.jpeg_parts(make_samples.jpeg_segment(0xFE, comment)),
                                       "photo.jpg", "photo.jp"), [])
        self.assertTrue(self.found["more_mentions"])

    def test_the_most_names_kept(self):
        run_ = Footprints()
        for number in range(MOST_MENTIONS + 5):
            run_.given(Target(f"n{number}.txt", b"", own_name=f"n{number}.txt"))
        hint = Target("hint", " ".join(f"n{number}.txt" for number in range(MOST_MENTIONS + 5)).encode())
        run_.given(hint)
        run_.read(hint, [])
        run_.close()
        self.assertEqual((len(run_.all[-1].mentions), run_.all[-1].more_mentions), (MOST_MENTIONS, True))


class BeforeTheAnswer(Folder):
    """A footprint holds only what was known before a clue was tried."""

    def scan(self, fake, *args):
        with mock.patch.object(tools, "run", fake):
            return self.footprints(*args, options=())

    def test_the_files_given_have_the_same_footprints_whether_or_not_the_picture_opens(self):
        paths = [self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO), self.put("where.txt", b"It all ends in flag.txt\n")]
        opened = self.scan(Steghide({PHOTO: ("old pier", "flag.txt", HIDDEN)}), *paths)
        self.assertIn(FLAG, self.out)
        closed = self.scan(Steghide(), *paths)
        self.assertNotIn(FLAG, self.out)
        self.assertEqual(opened[:3], closed)
        self.assertEqual(opened[2]["mentions"], [], "flag.txt was still hidden in the picture")

    def test_a_file_the_round_gets_out_comes_after_them(self):
        hidden = b"And the other half is in photo.jpg\n"
        found = self.scan(Steghide({PHOTO: ("old pier", "half.txt", hidden)}), self.put("hint.txt", HINT), self.put("photo.jpg", PHOTO))
        self.assertEqual([one["late"] for one in found], [False, False, True])
        self.assertEqual(found[2]["places"], [{"inside": 2, "how": "steghide", "name": "half.txt", "times": []}])
        self.assertEqual([one["files"] for one in found[2]["mentions"]], [[2]])
        self.assertEqual([(one["name"].split(".")[-1], one["number"]) for one in self.report["files"]][-2:], [("jpg", 2), ("txt", 3)])

    def test_no_footprint_says_what_opened_a_picture(self):
        """Not one opened with its own comment, nor one opened with a clue from another file."""
        own = make_samples.jpeg_parts(make_samples.jpeg_segment(0xFE, b"the key: blue door"), width=300)
        fake = Steghide({own: ("blue door", "a.txt", b"nothing here\n"), SECOND: ("red gate", "b.txt", b"nor here\n")})
        found = self.scan(fake, self.put("own.jpg", own), self.put("second.jpg", SECOND), self.put("hint.txt", b"the key: red gate\n"))
        self.assertEqual([one["places"][0]["how"] for one in found], ["given", "steghide", "given", "given", "steghide"])
        self.assertIn("red gate", self.out)
        self.assertNotRegex(json.dumps(found), "blue door|red gate")


class OddFiles(Folder):
    def test_a_crash_is_kept_in_the_footprint_and_the_run_goes_on(self):
        path = self.put("hint.txt", b"see photo.jpg\n")
        for broken in ("_made_by", "_texts", "_Names", "_plain"):
            with self.subTest(broken), mock.patch.object(footprint, broken, side_effect=KeyError("oh no")):
                found, = self.footprints(path)
                self.assertEqual(found["problem"], "KeyError: 'oh no'")
                self.assertEqual(found["places"][0]["name"], "hint.txt")
                self.assertIn("1 file scanned", self.out)


@unittest.skipUnless(INSTALLED["sleuthkit"], "Sleuth Kit isn't installed")
class RealSleuthKit(Folder):
    """What the real programs give for two disks: FAT writes the local time, ext4 UTC."""

    def test_a_fat_disk(self):
        found = self.footprints(self.put("usb.img", Path(sample("disk_fat.img")).read_bytes()), options=("--sleuthkit",))
        secret, = [one for one in found if one["name"] == "/photos/secret.txt"]
        self.assertEqual(secret["places"], [{"inside": 1, "how": "disk, deleted", "name": "photos/secret.txt", "times": [
            time("2026-12-07 10:30:00", "disk", "local"), time("2026-12-07", "disk", "local", "accessed"),
            time("2026-12-07 10:30:00", "disk", "local", "created")]}])

    def test_an_ext4_disk(self):
        found = self.footprints(self.put("usb.img", Path(sample("disk_activity.img")).read_bytes()), options=("--sleuthkit",))
        places = {one["name"]: one["places"][0] for one in found}
        self.assertEqual([(kept["what"], kept["source"], kept["clock"]) for kept in places["/root/notes.txt"]["times"]],
                         [(what, "disk", "UTC") for what in ("modified", "accessed", "changed", "created")])
        lost = [place["name"] for name, place in places.items() if "OrphanFile" in name]
        self.assertEqual(lost, [None], "a deleted file whose name is gone: Sleuth Kit made one up")


if __name__ == "__main__":
    unittest.main()
