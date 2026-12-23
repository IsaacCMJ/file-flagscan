"""Tests for Step 28: disk images, read with Sleuth Kit (mmls, fls, icat; tsk_recover up to Step 36).

The partition tables below are what the real mmls said (Sleuth Kit 4.12.1). Most tests stand in a
fake Sleuth Kit (FakeSleuthKit below), so they give the same answer on any machine. RealSleuthKit
runs the real programs on the samples and is skipped where Sleuth Kit isn't installed.
"""
import contextlib
import shutil
import struct
import tempfile
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import make_samples
from tests.helpers import INSTALLED, blocks, run, sample
from toolkit import checks, tools
from toolkit.checks import disk_image
from toolkit.checks.disk_image import Entry, Part, read_listing, read_partitions
from toolkit.config import load_config
from toolkit.filetype import identify
from toolkit.model import Context, Kind, Target
from toolkit.tools import Result

PREFIX = make_samples.PREFIX
CHECK = checks.load_checks()["disk_image"]
SLEUTH_KIT = ("mmls", "fls", "icat")
MISSING = {name: Result(name) for name in SLEUTH_KIT}
WHEN = "2026-12-07 10:30:00 (UTC)"   # fls -z UTC (Step 28b)
NO_TIME = "0000-00-00 00:00:00 (UTC)"   # how fls shows a time the file system doesn't keep

DOS_TABLE = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000000062   0000000063   Unallocated
002:  000:000   0000000063   0000002110   0000002048   Linux (0x83)
"""
GPT_TABLE = """GUID Partition Table (EFI)
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Safety Table
001:  -------   0000000000   0000000033   0000000034   Unallocated
002:  Meta      0000000001   0000000001   0000000001   GPT Header
003:  Meta      0000000002   0000000033   0000000032   Partition Table
004:  000       0000000034   0000000753   0000000720   SAMPLES
005:  -------   0000000754   0000000787   0000000034   Unallocated
"""
# a disk made with sfdisk: one partition, then an extended one holding a second (logical) partition
EXTENDED_TABLE = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000004095   0000002048   Linux (0x83)
003:  Meta      0000004096   0000008191   0000004096   DOS Extended (0x05)
004:  Meta      0000004096   0000004096   0000000001   Extended Table (#1)
005:  -------   0000004096   0000006143   0000002048   Unallocated
006:  001:000   0000006144   0000007167   0000001024   Linux (0x83)
007:  -------   0000007168   0000008191   0000001024   Unallocated
"""
FOURK_TABLE = """GUID Partition Table (EFI)
Offset Sector: 0
Units are in 4096-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Safety Table
001:  -------   0000000000   0000000033   0000000034   Unallocated
002:  Meta      0000000001   0000000001   0000000001   GPT Header
003:  Meta      0000000002   0000000005   0000000004   Partition Table
004:  000       0000000034   0000000123   0000000090   FOURK
005:  -------   0000000124   0000000157   0000000034   Unallocated
"""
# a line exactly as fls -z UTC wrote it for the FAT sample's deleted file (FAT keeps no changed time)
REAL_LINE = ("r/r * 152:\tphotos/secret.txt\t2026-12-07 10:30:00 (UTC)\t2026-12-07 00:00:00 (UTC)\t"
             "0000-00-00 00:00:00 (UTC)\t2026-12-07 10:30:00 (UTC)\t29\t0\t0")
REAL_TIMES = (datetime(2026, 12, 7, 10, 30, tzinfo=timezone.utc).timestamp(),
              datetime(2026, 12, 7, tzinfo=timezone.utc).timestamp(), None,
              datetime(2026, 12, 7, 10, 30, tzinfo=timezone.utc).timestamp())


def number_for(path):
    """A record number of its own for a path, for a listing line that doesn't give one: icat copies a
    file by its number (Step 36), so the fake below finds a file's path by it."""
    return str(1000 + zlib.crc32(path.encode("utf-8")) % 900000)


def line(path, size=5, deleted=False, kind="r", number=None, realloc=False, when=WHEN):
    """One line of `fls -z UTC -r -p -l`, the way Sleuth Kit 4.12 writes it, all four times `when`."""
    head = f"{kind}/{kind} {'* ' if deleted else ''}{number or number_for(path)}{'(realloc)' if realloc else ''}"
    return f"{head}:\t{path}\t{when}\t{when}\t{when}\t{when}\t{size}\t0\t0"


def listing(*lines):
    return "\n".join(lines) + "\n"


# what fls and icat gave for the FAT sample (disk_fat.img)
FAT_LISTING = listing(line("notes.txt", 28, number="4"), line("photos", 1024, kind="d", number="6"),
                      line("photos/cat.txt", 33, number="150"), line("photos/secret.txt", 29, deleted=True, number="152"),
                      line("sample{in_a_long_name}.txt", 21, number="10"), line("$MBR", 512, kind="v", number="11443"),
                      line("$FAT1", 1024, kind="v", number="11444"), line("$FAT2", 1024, kind="v", number="11445"),
                      line("$OrphanFiles", 0, kind="V", number="11446"))
FAT_COPIED = {"notes.txt": b"shopping: milk, eggs, bread\n", "sample{in_a_long_name}.txt": b"the name is the clue\n",
              "photos/cat.txt": b"a picture of a cat would go here\n", "photos/secret.txt": b"sample{deleted_but_not_gone}\n"}
# ...and for the ext4 partition of disk_mbr_ext4.img, where Linux deleted tmp/gone.txt
EXT4_LISTING = listing(line("home", 1024, kind="d", number="14"), line("home/kim", 1024, kind="d", number="15"),
                       line("home/kim/.ash_history", 43, number="16"), line("home/kim/notes.txt", 52, number="17"),
                       line("lost+found", 12288, kind="d", number="11"), line("etc", 1024, kind="d", number="12"),
                       line("etc/hostname", 11, number="13"), line("tmp", 1024, kind="d", number="18"),
                       line("tmp/gone.txt", 0, deleted=True, number="19"), line("$OrphanFiles", 0, kind="V", number="129"))
EXT4_COPIED = {"etc/hostname": b"sample-box\n", "home/kim/.ash_history": b"ls /tmp\ncat /tmp/gone.txt\nrm /tmp/gone.txt\n",
               "home/kim/notes.txt": b"Reminder for later: sample{read_from_the_partition}\n"}

FAT = make_samples.fat12_image({"a.txt": b"hello\n"})
DISK = make_samples.mbr_disk([(63, make_samples.stored("ext4_files.img"), 0x83)], 63 + 2048)   # as disk_mbr_ext4.img
EXTENDED = make_samples.mbr_disk([(2048, bytes(2048 * 512), 0x83), (4096, bytes(4096 * 512), 0x05)], 8192)
FOURK_TEXT = b"sample{four_k_sectors}\n"
FOURK = make_samples.gpt_disk([(34, make_samples.fat12_image({"readme.txt": FOURK_TEXT}, hidden_sectors=34 * 8),
                                make_samples.BASIC_DATA, "FOURK")], 34 + 90 + 34, sector_size=4096)


class FakeSleuthKit:
    """Stands in for tools.run and tools.run_each. mmls answers `table`. fls answers with the listing
    in `listings` for the -o it was given (None: no -o, a file system on its own), or says it can't
    read one that isn't there. icat, run once for many files (Step 36), copies out what `copied` holds
    for the same -o, by path or by record number (the listing says which path a number is); a file
    not there doesn't come out, as when icat fails. `answers` gives a program a fixed Result instead.
    It remembers every command, an icat run with all its numbers after the arguments. Any other
    outside program looks missing, so a whole scan stays about the disk check."""

    def __init__(self, table="", listings=None, copied=None, answers=None):
        self.table, self.listings, self.copied, self.answers = table, listings or {}, copied or {}, answers or {}
        self.commands = []

    def __call__(self, name, args, files=None, seconds=tools.DEFAULT_SECONDS, place=None):
        if name not in SLEUTH_KIT:
            return Result(name)
        self.commands.append([name, *args])
        if name in self.answers:
            return self.answers[name]
        at = args[args.index("-o") + 1] if "-o" in args else None
        if name == "mmls":
            return Result(name, ran=True, code=0 if self.table else 1, output=self.table)
        if name == "fls":
            if at not in self.listings:
                return Result(name, ran=True, code=1, output="Cannot determine file system type\n")
            return Result(name, ran=True, code=0, output=self.listings[at])
        raise AssertionError(f"{name} is only run through run_each")

    def each(self, name, args, items, place, seconds=tools.DEFAULT_SECONDS):
        if name not in SLEUTH_KIT:
            return Result(name)
        self.commands.append([name, *args, *items])
        if name in self.answers:
            return self.answers[name]
        at = args[args.index("-o") + 1] if "-o" in args else None
        paths = {entry.number: entry.path for entry in read_listing(self.listings.get(at, ""))}
        written = self.copied.get(at, {})
        found = {item: written[item] if item in written else written[paths.get(item)]
                 for item in items if item in written or paths.get(item) in written}
        return Result(name, ran=True, code=0, files=found)


@contextlib.contextmanager
def faking(fake):
    """The fake in place of tools.run and tools.run_each."""
    with mock.patch.object(tools, "run", fake), mock.patch.object(tools, "run_each", fake.each):
        yield


def check_with(fake, data=FAT, name="evidence/usb.dd", **limits):
    """Run the disk check alone on one target, with the fake in place of Sleuth Kit. `limits` change
    the ones under [limits] in flagscan.toml."""
    config = load_config()
    config = {**config, "limits": {**config.get("limits", {}), **limits}}
    with faking(fake):
        return CHECK.run(Target(name, data), Context(PREFIX, config))


def scan_with(fake, *args):
    """Scan through the command line with the fake in place of the real programs."""
    with faking(fake):
        _, out, _ = run(PREFIX, *args)
    return out


def of_kind(findings, kind):
    return [finding.message for finding in findings if finding.kind is kind]


def flags_in(block):
    return [text.strip()[4:] for text in block.splitlines() if text.strip().startswith("[+] ")]


class ReadPartitions(unittest.TestCase):
    def test_a_dos_table(self):
        self.assertEqual(read_partitions(DOS_TABLE), (512, [Part(1, 63, 2048, "Linux (0x83)")]))

    def test_a_gpt_partition_is_known_by_its_name(self):
        self.assertEqual(read_partitions(GPT_TABLE), (512, [Part(1, 34, 720, "SAMPLES")]))

    def test_a_partition_inside_an_extended_one(self):
        self.assertEqual(read_partitions(EXTENDED_TABLE)[1],
                         [Part(1, 2048, 2048, "Linux (0x83)"), Part(2, 6144, 1024, "Linux (0x83)")],
                         "the extended partition itself is only a container (a Meta row), like the tables")

    def test_4096_byte_sectors(self):
        self.assertEqual(read_partitions(FOURK_TABLE), (4096, [Part(1, 34, 90, "FOURK")]))

    def test_nothing_to_read(self):
        self.assertEqual(read_partitions(""), (512, []))


class ReadListing(unittest.TestCase):
    def test_a_line_as_fls_writes_it(self):
        self.assertEqual(read_listing(REAL_LINE), [Entry("photos/secret.txt", "r", True, False, 29, "152", times=REAL_TIMES)])

    def test_files_folders_and_the_file_systems_own_entries(self):
        entries = read_listing(FAT_LISTING)
        self.assertEqual([(entry.path, entry.kind, entry.deleted) for entry in entries][:5],
                         [("notes.txt", "r", False), ("photos", "d", False), ("photos/cat.txt", "r", False),
                          ("photos/secret.txt", "r", True), ("sample{in_a_long_name}.txt", "r", False)])
        self.assertEqual({entry.kind for entry in entries[5:]}, {"v", "V"}, "$MBR, $FAT1... are not files")

    def test_a_deleted_name_whose_record_now_belongs_to_another_file(self):
        entry, = read_listing(line("old.txt", 10, deleted=True, number="20", realloc=True))
        self.assertEqual((entry.deleted, entry.reused, entry.number), (True, True, "20"))

    def test_ntfs_record_numbers_and_unknown_types(self):
        entries = read_listing(listing(line("Users/kim/a.txt", number="64-128-2"),
                                       line("$OrphanFiles/OrphanFile-70", kind="-", deleted=True, number="70")))
        self.assertEqual([(entry.path, entry.number) for entry in entries],
                         [("Users/kim/a.txt", "64-128-2"), ("$OrphanFiles/OrphanFile-70", "70")])

    def test_a_name_with_a_tab_in_it(self):
        self.assertEqual(read_listing(line("two\tparts.txt"))[0].path, "two\tparts.txt")

    def test_lines_that_are_not_entries(self):
        self.assertEqual(read_listing("Cannot determine file system type\n\nr/r 5:\tshort\t1\t2\nnot a line:\tx\n"), [])


def boot_sector(total, per_cluster, per_fat, fat32=False, named=True):
    """The first sector of a FAT16 or FAT32 file system."""
    sector = bytearray(512)
    sector[0:3] = b"\xeb\x3c\x90"
    struct.pack_into("<HBHBHHBH", sector, 11, 512, per_cluster, 32 if fat32 else 1, 2, 0 if fat32 else 512, 0, 0xF8,
                     0 if fat32 else per_fat)
    struct.pack_into("<I", sector, 32, total)
    if fat32:
        struct.pack_into("<I", sector, 36, per_fat)
    if named:   # the name sits after the rest of the table, which is longer on FAT32
        at = 82 if fat32 else 54
        sector[at:at + 8] = b"FAT32   " if fat32 else b"FAT16   "
    sector[510:512] = b"\x55\xaa"
    return bytes(sector)


def ext_with(compat, incompat):
    """The stored ext4 file system, with other feature bits."""
    data = bytearray(make_samples.stored("ext4_files.img"))
    struct.pack_into("<II", data, 1116, compat, incompat)
    return bytes(data)


def with_bytes(size, *pieces):
    data = bytearray(size)
    for at, piece in pieces:
        data[at:at + len(piece)] = piece
    return bytes(data)


class Recognised(unittest.TestCase):
    """The file type check knows disk images and file systems by their first bytes."""

    def test_the_samples(self):
        self.assertEqual(identify(Path(sample("disk_fat.img")).read_bytes()), ("disk", "FAT12 file system"))
        self.assertEqual(identify(Path(sample("disk_gpt.img")).read_bytes()), ("disk", "disk image (GPT partition table)"))
        self.assertEqual(identify(DISK), ("disk", "disk image (DOS partition table)"))
        self.assertEqual(identify(make_samples.stored("ext4_files.img")), ("disk", "ext4 file system"))
        self.assertEqual(identify(FOURK), ("disk", "disk image (GPT partition table)"))

    def test_fat16_and_fat32_go_by_their_number_of_clusters(self):
        self.assertEqual(identify(boot_sector(100_000, 4, 100))[1], "FAT16 file system")
        self.assertEqual(identify(boot_sector(1_000_000, 8, 1000, fat32=True))[1], "FAT32 file system")

    def test_ext2_and_ext3(self):
        self.assertEqual(identify(ext_with(0, 0))[1], "ext2 file system")
        self.assertEqual(identify(ext_with(0x4, 0))[1], "ext3 file system", "ext3 is ext2 with a journal")

    def test_other_file_systems(self):
        boot = (510, b"\x55\xaa")
        self.assertEqual(identify(with_bytes(512, (3, b"NTFS    "), boot))[1], "NTFS file system")
        self.assertEqual(identify(with_bytes(512, (3, b"EXFAT   "), boot))[1], "exFAT file system")
        self.assertEqual(identify(with_bytes(2048, (1024, b"H+\x00\x04")))[1], "HFS+ file system")
        self.assertEqual(identify(with_bytes(34816, (32768, b"\x01CD001")))[1], "ISO 9660 CD image")

    def test_what_only_looks_like_one(self):
        noise = bytearray(make_samples.noise(4096))
        noise[510:512] = b"\x55\xaa"
        self.assertNotEqual(identify(bytes(noise))[0], "disk", "a boot signature alone isn't enough")
        self.assertNotEqual(identify(boot_sector(100_000, 4, 100, named=False))[0], "disk",
                            "a FAT boot sector must name itself")

    def test_dd_and_iso_are_names_for_disk_images(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("usb.dd", "usb.img"):
                (Path(folder) / name).write_bytes(FAT)
            out = scan_with(FakeSleuthKit(answers=MISSING), Path(folder) / "usb.dd", Path(folder) / "usb.img")
        report = blocks(out)
        self.assertIn("Extension check: the name matches the content", report["usb.dd"])
        self.assertIn("Extension check: skipped: the name has no extension it knows", report["usb.img"],
                      ".img also names firmware and phone images, so it isn't taken to mean a disk")


class OnItsOwn(unittest.TestCase):
    """A file system with no partition table: the image of a USB stick, or of one partition."""

    def test_every_file_comes_out_and_is_scanned_deleted_ones_first(self):
        fake = FakeSleuthKit(listings={None: FAT_LISTING}, copied={None: FAT_COPIED})
        findings = check_with(fake)
        # one icat run copies every file out: the deleted one first, then the rest in the scanning order (Step 36)
        self.assertEqual(fake.commands, [["fls", "-z", "UTC", "-r", "-p", "-l", "in.bin"], ["icat", "in.bin", "152", "4", "150", "10"]])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 4 files, 1 deleted, 4 scanned; its timeline shown in full"])
        self.assertEqual(of_kind(findings, Kind.NOTE)[0], "FAT12 file system, 4 files in 2 folders")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["deleted, came back: /photos/secret.txt (29 bytes)"])
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /photos/secret.txt (deleted)", "inside: /notes.txt",
                                                        "inside: /photos/cat.txt", "inside: /sample{in_a_long_name}.txt"])
        deleted = next(finding.data for finding in findings if finding.kind is Kind.DATA)
        self.assertEqual((deleted.name, deleted.data, deleted.origin),
                         ("/photos/secret.txt", b"sample{deleted_but_not_gone}\n", "evidence/usb.dd, deleted"))
        self.assertEqual(of_kind(findings, Kind.NEXT), [], "its timeline is shown, so no advice to make one")

    def test_a_flag_in_a_name(self):
        flag, = [finding for finding in check_with(FakeSleuthKit(listings={None: FAT_LISTING})) if finding.kind is Kind.FLAG]
        self.assertEqual((flag.message, flag.where, flag.how),
                         ("sample{in_a_long_name}", "the name /sample{in_a_long_name}.txt", "plain sight"))

    def test_only_deleted_files_that_came_back_are_saved_keeping_their_folders(self):
        findings = check_with(FakeSleuthKit(listings={None: FAT_LISTING}, copied={None: FAT_COPIED}))
        saved = [(finding.save_as, finding.data.data) for finding in findings if finding.kind is Kind.SAVED]
        self.assertEqual(saved, [("usb_deleted/photos/secret.txt", b"sample{deleted_but_not_gone}\n")])

    def test_saved_beside_the_image(self):
        out = scan_with(FakeSleuthKit(listings={None: FAT_LISTING}, copied={None: FAT_COPIED}), sample("disk_fat.img"))
        folder = Path(sample("disk_fat_deleted"))
        try:
            self.assertEqual([path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file()],
                             ["photos/secret.txt"])
            self.assertEqual((folder / "photos" / "secret.txt").read_bytes(), b"sample{deleted_but_not_gone}\n")
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        report = blocks(out)
        self.assertIn(f"saved 1 file in {folder / 'photos'}", report["disk_fat.img"])
        self.assertEqual(flags_in(report["secret.txt"]), ["sample{deleted_but_not_gone}"])

    def test_names_windows_refuses_are_saved_safely(self):
        fake = FakeSleuthKit(listings={None: listing(line("notes:old?.txt", 3, deleted=True))},
                             copied={None: {"notes:old?.txt": b"abc"}})
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.WARNING), ["deleted, came back: /notes:old?.txt (3 bytes)"])
        self.assertEqual([finding.save_as for finding in findings if finding.kind is Kind.SAVED], ["usb_deleted/notes_old_.txt"])

    def test_a_file_system_sleuth_kit_cannot_read(self):
        findings = check_with(FakeSleuthKit())
        self.assertEqual([(finding.kind, finding.message) for finding in findings],
                         [(Kind.STEP, "Disk image: couldn't read the file system (see below)"),
                          (Kind.NOTE, "Sleuth Kit couldn't read the file system: Cannot determine file system type")])


class Partitions(unittest.TestCase):
    def test_each_partition_is_read_from_where_it_starts(self):
        fake = FakeSleuthKit(DOS_TABLE, {"63": EXT4_LISTING}, {"63": EXT4_COPIED})
        findings = check_with(fake, DISK, "disk.dd")
        # the shell history and the deleted file first, whatever the limit, then the others (Step 36)
        self.assertEqual(fake.commands, [["mmls", "in.bin"], ["fls", "-o", "63", "-z", "UTC", "-r", "-p", "-l", "in.bin"],
                                         ["icat", "-o", "63", "in.bin", "16", "19", "17", "13"]])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 1 partition, 4 files, 1 deleted, 3 scanned; its timeline shown in full"])
        notes = of_kind(findings, Kind.NOTE)
        self.assertEqual(notes[0], "partition 1 (Linux (0x83), from sector 63, 1 MB): ext4 file system, 4 files in 3 folders")
        self.assertIn("timeline of partition 1 (UTC): 4 files in 1 group of activity, none with more than 20 files, "
                      "so each is shown", notes)
        self.assertIn("deleted, contents gone: /tmp/gone.txt (partition 1)", notes)
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /home/kim/.ash_history (partition 1)",
                                                        "inside: /home/kim/notes.txt (partition 1)",
                                                        "inside: /etc/hostname (partition 1)"])
        self.assertEqual(next(finding.data.origin for finding in findings if finding.kind is Kind.DATA), "disk.dd, partition 1")
        self.assertEqual(of_kind(findings, Kind.NEXT), [], "its timeline is shown, so no advice to make one")
        self.assertEqual(of_kind(findings, Kind.SAVED), [], "nothing came back")

    def test_a_partition_that_cant_be_read_is_noted_and_the_others_still_are(self):
        fake = FakeSleuthKit(EXTENDED_TABLE, {"6144": listing(line("a.txt", 3))}, {"6144": {"a.txt": b"abc"}})
        findings = check_with(fake, EXTENDED, "disk.dd")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 2 partitions, 1 file, 0 deleted, 1 scanned; its timeline shown in full"])
        self.assertEqual(of_kind(findings, Kind.NOTE)[:3],
                         ["partition 1 (Linux (0x83), from sector 2,048, 1 MB): no file system Sleuth Kit can read "
                          "(Cannot determine file system type)",
                          "partition 2 (Linux (0x83), from sector 6,144, 512 KB): a file system, 1 file in 1 folder",
                          "timeline of partition 2 (UTC): 1 file in 1 group of activity, none with more than 20 files, "
                          "so each is shown"])
        self.assertEqual(of_kind(findings, Kind.NEXT), [], "partition 2's timeline is shown; partition 1 has none")
        self.assertEqual([command[:3] for command in fake.commands if command[0] == "icat"], [["icat", "-o", "6144"]])

    def test_when_no_partition_can_be_read(self):
        findings = check_with(FakeSleuthKit(EXTENDED_TABLE), EXTENDED, "disk.dd")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 2 partitions, 0 files, 0 deleted, 0 scanned"])
        self.assertEqual(len(of_kind(findings, Kind.NOTE)), 2)
        self.assertEqual(of_kind(findings, Kind.NEXT), [])

    def test_sectors_of_4096_bytes(self):
        # no times to show, so the advice to make a timeline stays, with the sector size in it
        fake = FakeSleuthKit(FOURK_TABLE, {"34": listing(line("readme.txt", 23, when=NO_TIME))},
                             {"34": {"readme.txt": FOURK_TEXT}})
        findings = check_with(fake, FOURK, "fourk.dd")
        self.assertEqual(fake.commands[1:], [["fls", "-o", "34", "-b", "4096", "-z", "UTC", "-r", "-p", "-l", "in.bin"],
                                             ["icat", "-o", "34", "-b", "4096", "in.bin", number_for("readme.txt")]])
        self.assertIn("partition 1 (FOURK, from sector 34, 360 KB): FAT12 file system, 1 file in 1 folder",
                      of_kind(findings, Kind.NOTE), "the file system is looked for 34 x 4,096 bytes in")
        self.assertEqual(of_kind(findings, Kind.NEXT), ["Make a timeline of partition 1: fls -o 34 -b 4096 -r -m / fourk.dd "
                                                        "> body.txt, then mactime -b body.txt -d"])

    def test_names_saved_and_flags_found_per_partition(self):
        fake = FakeSleuthKit(DOS_TABLE, {"63": listing(line("sample{in_a_folder_name}", 1024, kind="d"),
                                                       line("sample{in_a_folder_name}/x.txt", 3, deleted=True))},
                             {"63": {"sample{in_a_folder_name}/x.txt": b"abc"}})
        findings = check_with(fake, DISK, "disk.dd")
        flag, = [finding for finding in findings if finding.kind is Kind.FLAG]
        self.assertEqual((flag.message, flag.where), ("sample{in_a_folder_name}", "the name /sample{in_a_folder_name} in partition 1"))
        self.assertEqual([finding.save_as for finding in findings if finding.kind is Kind.SAVED],
                         ["disk_deleted/partition1/sample{in_a_folder_name}/x.txt"])

    def test_a_partition_table_mmls_cannot_read(self):
        findings = check_with(FakeSleuthKit(), DISK, "disk.dd")
        self.assertEqual([(finding.kind, finding.message) for finding in findings],
                         [(Kind.STEP, "Disk image: couldn't read the partition table (see below)"),
                          (Kind.NOTE, "Sleuth Kit couldn't read the partition table: no reason given")])


class WhichFiles(unittest.TestCase):
    """Which files are scanned, and what is said about the rest."""

    def test_deleted_files_first_then_files_outside_the_system_folders(self):
        names = ["usr/bin/tool", "home/kim/a.txt", "bin/sh", "$MFT", "var/old.txt", "notes.txt", "usr/lib/b.so"]
        fake = FakeSleuthKit(listings={None: listing(*(line(name, deleted=name == "var/old.txt") for name in names))},
                             copied={None: {name: b"12345" for name in names}})
        findings = check_with(fake, disk_files=3)
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /var/old.txt (deleted)", "inside: /home/kim/a.txt",
                                                        "inside: /notes.txt"])
        self.assertIn("3 more files not scanned (the limit is 3: 'disk_files' under [limits] in flagscan.toml): "
                      "/usr 2, /bin 1", of_kind(findings, Kind.NOTE), "$MFT is the file system's own: never copied out")
        icat, = [command for command in fake.commands if command[0] == "icat"]
        self.assertEqual(icat[2:], [number_for(name) for name in ("var/old.txt", "home/kim/a.txt", "notes.txt", "usr/bin/tool")],
                         "only the files worth having: the deleted one, then the first 3 in the scanning order (Step 36)")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 7 files, 1 deleted, 3 scanned; its timeline shown in full"])

    def test_after_six_folders_the_rest_are_counted(self):
        names = [f"{folder}/x" for folder in "abcdefgh"]
        fake = FakeSleuthKit(listings={None: listing(*map(line, names))}, copied={None: {name: b"12345" for name in names}})
        self.assertIn("8 more files not scanned (the limit is 0: 'disk_files' under [limits] in flagscan.toml): "
                      "/a 1, /b 1, /c 1, /d 1, /e 1, /f 1 and 2 more folders", of_kind(check_with(fake, disk_files=0), Kind.NOTE))

    def test_files_over_the_size_limit_are_listed_not_scanned(self):
        fake = FakeSleuthKit(listings={None: listing(line("big.bin", 1536 * 1024), line("small.txt", 3))},
                             copied={None: {"big.bin": bytes(1536 * 1024), "small.txt": b"abc"}})
        findings = check_with(fake, unpack_mb=1)
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /small.txt"])
        self.assertIn("1 file over 1 MB not scanned ('unpack_mb' under [limits] in flagscan.toml): /big.bin (1.5 MB)",
                      of_kind(findings, Kind.NOTE))

    def test_empty_files_are_named_not_scanned(self):
        fake = FakeSleuthKit(listings={None: listing(line("a.txt", 0), line("b.txt", 0), line("c.txt", 3))},
                             copied={None: {"a.txt": b"", "b.txt": b"", "c.txt": b"abc"}})
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /c.txt"])
        self.assertIn("2 empty files, nothing to scan: /a.txt, /b.txt", of_kind(findings, Kind.NOTE))

    def test_a_file_icat_cannot_copy_is_named(self):
        fake = FakeSleuthKit(listings={None: listing(line("$MFT", number="0-128-1"), line("notes.txt", number="64-128-2"),
                                                     line("notes.txt:secret", number="64-128-4"))},
                             copied={None: {"notes.txt": b"12345"}})
        self.assertIn("1 file not copied out by icat, so not scanned: /notes.txt:secret",
                      of_kind(check_with(fake), Kind.NOTE), "an NTFS stream, say; $MFT is the file system's own")

    def test_a_deleted_name_whose_record_now_belongs_to_another_file_gets_no_copy(self):
        fake = FakeSleuthKit(listings={None: listing(line("old.txt", 10, deleted=True, number="20", realloc=True),
                                                     line("new.txt", 3, number="20"))},
                             copied={None: {"old.txt": b"new", "new.txt": b"new"}})
        findings = check_with(fake)
        self.assertIn("deleted, contents gone: /old.txt", of_kind(findings, Kind.NOTE))
        self.assertEqual(of_kind(findings, Kind.WARNING), [], "not 'came back': those bytes are new.txt's")
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /new.txt"])

    def test_a_deleted_file_with_the_same_name_as_another_comes_back_too(self):
        # icat copies by number, so both come back (Step 36; tsk_recover wrote one file per name)
        fake = FakeSleuthKit(DOS_TABLE, {"63": listing(line("flag.txt", 6, number="30"),
                                                       line("flag.txt", 30, deleted=True, number="31"))},
                             {"63": {"30": b"decoy\n", "31": b"sample{the_one_deleted}\n"}})
        findings = check_with(fake, DISK, "disk.dd")
        self.assertEqual(of_kind(findings, Kind.WARNING), ["deleted, came back: /flag.txt (partition 1, 24 bytes)"])
        self.assertEqual([finding.data.data for finding in findings if finding.kind is Kind.DATA],
                         [b"sample{the_one_deleted}\n", b"decoy\n"])
        self.assertEqual([finding.save_as for finding in findings if finding.kind is Kind.SAVED],
                         ["disk_deleted/partition1/flag.txt"])

    def test_deleted_files_with_the_same_name_are_saved_apart(self):
        fake = FakeSleuthKit(listings={None: listing(line("flag.txt", 3, deleted=True, number="31"),
                                                     line("flag.txt", 3, deleted=True, number="32"),
                                                     line("README", 3, deleted=True, number="33"),
                                                     line("README", 3, deleted=True, number="34"))},
                             copied={None: {"31": b"one", "32": b"two", "33": b"aaa", "34": b"bbb"}})
        saved = [finding.save_as for finding in check_with(fake) if finding.kind is Kind.SAVED]
        self.assertEqual(saved, ["usb_deleted/flag_31.txt", "usb_deleted/flag_32.txt", "usb_deleted/README_33",
                                 "usb_deleted/README_34"], "each with its record's number")

    def test_a_deleted_file_over_the_size_limit_gets_the_command_that_copies_it(self):
        fake = FakeSleuthKit(DOS_TABLE, {"63": listing(line("big.bin", 1536 * 1024, deleted=True, number="40"))},
                             {"63": {"big.bin": bytes(1536 * 1024)}})
        findings = check_with(fake, DISK, "disk.dd", unpack_mb=1)
        self.assertIn("deleted, not copied out: /big.bin (partition 1, 1.5 MB, over the 1 MB limit: icat -o 63 disk.dd 40 "
                      "copies it)", of_kind(findings, Kind.NOTE))
        self.assertEqual([command for command in fake.commands if command[0] == "icat"], [], "nothing else to copy")

    def test_shell_histories_and_logs_are_copied_whatever_the_limit(self):
        names = ["a.txt", "b.txt", "root/.bash_history", "var/log/auth.log"]
        fake = FakeSleuthKit(listings={None: listing(*map(line, names))}, copied={None: {name: b"12345" for name in names}})
        check_with(fake, disk_files=0)
        icat, = [command for command in fake.commands if command[0] == "icat"]
        self.assertEqual(icat[2:], [number_for("root/.bash_history"), number_for("var/log/auth.log")])


class CannotRun(unittest.TestCase):
    def test_not_installed(self):
        findings = check_with(FakeSleuthKit(answers=MISSING))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: skipped: Sleuth Kit isn't installed"])
        self.assertEqual(of_kind(findings, Kind.NOTE), ["disk_image skipped: fls isn't installed. "
                                                        "To install it in Ubuntu: sudo apt install sleuthkit"])
        self.assertEqual(of_kind(findings, Kind.NEXT),
                         ["List every file, deleted ones too: fls -r -p evidence/usb.dd",
                          "Copy one file out by its number: icat evidence/usb.dd <number>",
                          "Make a timeline: fls -r -m / evidence/usb.dd > body.txt, then mactime -b body.txt -d"])

    def test_not_installed_with_a_partition_table_the_advice_starts_with_mmls(self):
        findings = check_with(FakeSleuthKit(answers=MISSING), DISK, "disk.dd")
        self.assertEqual(of_kind(findings, Kind.NOTE), ["disk_image skipped: mmls isn't installed. "
                                                        "To install it in Ubuntu: sudo apt install sleuthkit"])
        self.assertEqual(of_kind(findings, Kind.NEXT),
                         ["List the partitions and where each starts: mmls disk.dd",
                          "List every file, deleted ones too: fls -o <start> -r -p disk.dd",
                          "Copy one file out by its number: icat -o <start> disk.dd <number>",
                          "Make a timeline: fls -o <start> -r -m / disk.dd > body.txt, then mactime -b body.txt -d"])

    def test_not_installed_the_advice_is_given_once(self):
        out = scan_with(FakeSleuthKit(answers=MISSING), sample("disk_fat.img"))
        self.assertEqual(out.count("fls -r -p"), 1)
        self.assertEqual(out.count("icat "), 1)
        self.assertEqual(out.count("Make a timeline"), 1)

    def test_installed_the_general_advice_goes(self):
        out = scan_with(FakeSleuthKit(listings={None: FAT_LISTING}, copied={None: FAT_COPIED}), sample("disk_fat.img"))
        self.assertNotIn("fls -r -p", out, "every file was listed already")
        self.assertNotIn("icat ", out, "and copied out")
        self.assertNotIn("Make a timeline", out, "and its timeline shown")

    def test_fls_stopped(self):
        fake = FakeSleuthKit(answers={"fls": Result("fls", ran=True, timed_out=True, where="WSL")})
        findings = check_with(fake)
        self.assertEqual([(finding.kind, finding.message) for finding in findings],
                         [(Kind.STEP, "Disk image: stopped after 120 seconds (see below)"),
                          (Kind.WARNING, tools.stopped("fls", "disk_image", 120).message)])

    def test_icat_stopped_the_listing_and_the_files_copied_before_still_count(self):
        stopped = Result("icat", ran=True, timed_out=True, where="WSL", files={"4": FAT_COPIED["notes.txt"]})
        fake = FakeSleuthKit(listings={None: FAT_LISTING}, answers={"icat": stopped})
        findings = check_with(fake)
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 4 files, 1 deleted, 1 scanned; its timeline shown in full"])
        self.assertEqual(of_kind(findings, Kind.WARNING), [tools.stopped("icat", "disk_image", 120).message])
        self.assertIn("deleted, not copied out: /photos/secret.txt (icat was stopped)", of_kind(findings, Kind.NOTE))
        self.assertEqual([note for note in of_kind(findings, Kind.NOTE) if "by icat" in note], [],
                         "the warning already says why the other files weren't copied out")
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /notes.txt"])
        self.assertEqual(of_kind(findings, Kind.FLAG), ["sample{in_a_long_name}"])

    def test_cannot_be_started(self):
        fake = FakeSleuthKit(answers={"fls": Result("fls", ran=True, output="could not start it: no such program")})
        findings = check_with(fake)
        self.assertEqual([(finding.kind, finding.message) for finding in findings],
                         [(Kind.STEP, "Disk image: skipped: fls couldn't be started (see below)"),
                          (Kind.WARNING, "fls couldn't be started: could not start it: no such program")])


class SavedNames(unittest.TestCase):
    def test_characters_windows_refuses(self):
        self.assertEqual(disk_image._safe_path('a:b/c?.txt'), "a_b/c_.txt")

    def test_never_a_dot_folder_or_a_device_name(self):
        self.assertEqual(disk_image._safe_path("../x/./nul.txt"), "_/x/_/_nul.txt")
        self.assertEqual(disk_image._safe_path("COM1/aux/console.txt"), "_COM1/_aux/console.txt")

    def test_very_long_names_are_cut(self):
        self.assertEqual(disk_image._safe_path("a" * 300 + "/b"), "a" * 100 + "/b")


class WhereItRuns(unittest.TestCase):
    def test_disk_images_and_file_systems_only(self):
        self.assertEqual(CHECK.types, ("disk",))
        fake = FakeSleuthKit()
        scan_with(fake, sample("whole.png"), sample("plain_flag.txt"))
        self.assertEqual(fake.commands, [])

    def test_in_both_profiles_right_before_hidden_files(self):
        # hidden files and binwalk leave alone the files this check scans, so it runs first (Step 36)
        sequences = load_config()["sequence"]["default"]
        for profile in ("quick", "full"):
            order = sequences[profile]
            self.assertEqual(order.index("disk_image") + 1, order.index("hidden_files"))
            self.assertLess(order.index("disk_image"), order.index("binwalk"))

    def test_listed_with_what_it_needs(self):
        _, out, _ = run("--list")
        self.assertRegex(out, r"disk_image +fast +disk +Partitions and files in a disk image.*\(needs mmls, fls, icat\)")


@unittest.skipUnless(INSTALLED["sleuthkit"], "needs Sleuth Kit installed (here or in WSL)")
class RealSleuthKit(unittest.TestCase):
    """The real programs on the samples."""

    def test_a_deleted_file_comes_back_is_scanned_and_saved(self):   # Step 28's done-when
        _, out, _ = run(PREFIX, sample("disk_fat.img"))
        folder = Path(sample("disk_fat_deleted"))
        try:
            self.assertEqual((folder / "photos" / "secret.txt").read_bytes(), b"sample{deleted_but_not_gone}\n")
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        report = blocks(out)
        disk = report["disk_fat.img"]
        self.assertIn("Disk image: 4 files, 1 deleted, 4 scanned", disk)
        self.assertIn("deleted, came back: /photos/secret.txt (29 bytes)", disk)
        self.assertIn("found in: the name /sample{in_a_long_name}.txt, via plain sight", disk)
        self.assertEqual(flags_in(report["secret.txt"]), ["sample{deleted_but_not_gone}"])
        self.assertIn(f"found inside: {sample('disk_fat.img')}, deleted", report["secret.txt"])

    def test_each_file_on_a_disk_is_scanned_once(self):   # Step 36's done-when, on a small disk
        _, out, _ = run(PREFIX, sample("disk_carving.img"))
        shutil.rmtree(sample("disk_carving_deleted"), ignore_errors=True)
        report = blocks(out)
        disk = report["disk_carving.img"]
        self.assertIn("Hidden files: 2 files inside, 3 skipped (see below)", disk)
        self.assertIn("3 files inside are files the disk image check scans itself, so they aren't cut out again: "
                      "/photos/cat.png (offset 0x1c00), /photos/old.png (offset 0x2000), /docs/notes.zip (offset 0x2800)", disk)
        self.assertEqual(sorted(report), ["cat.png", "disk_carving.img", "disk_carving_0x20000.png", "disk_carving_0x30000.zip",
                                          "flag.txt", "notes.zip", "old.png", "todo.txt"],
                         "each file on the disk once; only what is in free space is cut out")
        for name, data in (("disk_carving_0x20000.png", make_samples.CARVING_PNG),
                           ("disk_carving_0x30000.zip", make_samples.CARVING_ZIP)):
            self.assertTrue(report[name].startswith(f"[{name}] {len(data):,} bytes"), "cut where it ends")
        self.assertEqual(flags_in(report["flag.txt"]), ["sample{a_zip_in_free_space}"], "the zip could be opened")

    @unittest.skipUnless(INSTALLED["binwalk"], "needs binwalk installed (here or in WSL)")
    def test_binwalk_leaves_the_files_on_a_disk_alone_too(self):
        _, out, _ = run(PREFIX, sample("disk_carving.img"))
        shutil.rmtree(sample("disk_carving_deleted"), ignore_errors=True)
        disk = blocks(out)["disk_carving.img"]
        self.assertRegex(disk, r"Binwalk: nothing new in its \d+ finds, 6 skipped \(see below\)")
        self.assertIn("binwalk: 6 finds are in files the disk image check scans itself, so they aren't cut out again: "
                      "/photos/cat.png (2 finds, the first at 0x1c00), /photos/old.png (2 finds, the first at 0x2000), "
                      "/docs/notes.zip (2 finds, the first at 0x2800)", disk)

    def test_a_gpt_disk(self):
        _, out, _ = run(PREFIX, sample("disk_gpt.img"))
        report = blocks(out)
        self.assertIn("partition 1 (SAMPLES, from sector 34, 360 KB): FAT12 file system, 1 file in 1 folder",
                      report["disk_gpt.img"])
        self.assertIn("timeline of partition 1 (UTC): 1 file in 1 group of activity, none with more than 20 files, "
                      "so each is shown", report["disk_gpt.img"])
        self.assertEqual(flags_in(report["readme.txt"]), ["sample{found_through_the_gpt}"])

    def test_a_file_deleted_by_linux_leaves_only_its_name(self):
        _, out, _ = run(PREFIX, sample("disk_mbr_ext4.img"))
        report = blocks(out)
        disk = report["disk_mbr_ext4.img"]
        self.assertIn("Disk image: 1 partition, 4 files, 1 deleted, 3 scanned", disk)
        self.assertIn("deleted, contents gone: /tmp/gone.txt (partition 1)", disk)
        self.assertIn("sample{wiped_by_linux}", flags_in(disk), "its bytes are still in a free block of the image")
        self.assertEqual(flags_in(report["notes.txt"]), ["sample{read_from_the_partition}"])
        self.assertEqual(sorted(report), [".ash_history", "disk_mbr_ext4.img", "hostname", "notes.txt"],
                         "nothing else: binwalk doesn't cut the partition out to be read a second time")

    def test_sectors_of_4096_bytes(self):
        findings = CHECK.run(Target("fourk.dd", FOURK), Context(PREFIX, load_config()))
        self.assertIn("partition 1 (FOURK, from sector 34, 360 KB): FAT12 file system, 1 file in 1 folder",
                      of_kind(findings, Kind.NOTE))
        self.assertEqual([finding.data.data for finding in findings if finding.kind is Kind.DATA], [FOURK_TEXT])

    @unittest.skipUnless(INSTALLED["binwalk"], "needs binwalk installed (here or in WSL)")
    def test_a_file_system_inside_other_data_is_cut_out_then_read(self):
        data = make_samples.noise(4096) + make_samples.stored("ext4_files.img") + make_samples.noise(512)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "blob.bin"
            path.write_bytes(data)
            _, out, _ = run(PREFIX, path)
        report = blocks(out)
        self.assertIn("Disk image: 4 files, 1 deleted, 3 scanned", report["blob_binwalk_0x1000.disk"])
        self.assertEqual(flags_in(report["notes.txt"]), ["sample{read_from_the_partition}"])


if __name__ == "__main__":
    unittest.main()
