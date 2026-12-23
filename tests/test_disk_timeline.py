"""Tests for Step 28b: a disk image's timeline, and the shell histories and system logs on it.

The timeline's rules (which times count, the hour that splits the groups, which groups stand apart)
are in toolkit/timeline.py; which files are histories and logs, and what of them is shown, in
toolkit/history.py. Most tests stand in the fake Sleuth Kit of test_disk_image.py, with listings
whose times are written out, so they give the same answer on any machine. RealSleuthKit runs the
real programs on disk_activity.img and is skipped where Sleuth Kit isn't installed.
"""
import gzip
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.helpers import INSTALLED, blocks, run, sample
from tests.test_disk_image import (DISK, DOS_TABLE, NO_TIME, PREFIX, FakeSleuthKit, check_with, line, listing, number_for,
                                   of_kind, scan_with)
from toolkit import history, timeline
from toolkit.checks.disk_image import read_listing
from toolkit.model import Kind

INSTALLED_AT = "2026-11-30 09:12:03"
BUILT = "2026-03-30 12:50:24"   # the day a package was built, which its files keep as their modified time
BY_HAND = "2026-12-02 22:41:07"


def later(text, seconds):
    """The time `seconds` after `text`, both written "2026-12-02 22:41:07"."""
    return (datetime.strptime(text, "%Y-%m-%d %H:%M:%S") + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def utc(text):
    """Seconds since 1970 for a time in UTC written "2026-12-02 22:41:07"."""
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


def timed(path, created=None, changed=None, modified=None, size=5, deleted=False, kind="r", number=None, head=None):
    """One line of `fls -z UTC -r -p -l` with times of its own (None: a time the file system doesn't
    keep). fls writes them modified, accessed, changed, created; here modified is the changed time
    unless given, and accessed is the modified time (as on a disk mounted with noatime)."""
    modified = modified or changed
    head = head or f"{kind}/{kind} {'* ' if deleted else ''}{number or number_for(path)}"
    times = "\t".join(f"{time} (UTC)" if time else NO_TIME for time in (modified, modified, changed, created))
    return f"{head}:\t{path}\t{times}\t{size}\t0\t0"


def orphan(number, created=None, changed=None, modified=None, size=38):
    """How fls lists a deleted file whose name is gone too: in its made-up folder, $OrphanFiles."""
    return timed(f"$OrphanFiles/OrphanFile-{number}", created, changed, modified, size, head=f"-/r * {number}")


def entries(*lines):
    return read_listing(listing(*lines))


def check_listing(*lines, copied=None, **limits):
    """The disk check's findings for a file system on its own listed as `lines`. Every file comes out
    holding b"x", unless `copied` says what comes out instead."""
    every = {entry.path: b"x" for entry in entries(*lines) if entry.kind == "r"}
    fake = FakeSleuthKit(listings={None: listing(*lines)}, copied={None: every if copied is None else copied})
    return check_with(fake, **limits)


# a small system: 25 programs installed within half a minute (modified the day their package was
# built), the password file with them; two days later the password is changed by hand, a note written
PROGRAMS = [f"usr/bin/program{number:02}" for number in range(25)]
INSTALL = [timed(path, later(INSTALLED_AT, number), later(INSTALLED_AT, number), BUILT, number=str(100 + number))
           for number, path in enumerate(PROGRAMS)]
SHADOW = timed("etc/shadow", INSTALLED_AT, "2026-12-02 22:41:30", number="20")
NOTES = timed("root/notes.txt", BY_HAND, BY_HAND, number="29")
# a log as Ubuntu's auth.log might have it: the lines about logins and accounts are the 1st, 3rd,
# 4th, 6th to 11th
AUTH_LOG = """Dec  2 22:40:58 box login[2071]: root login on 'tty1'
Dec  2 22:41:00 box kernel: eth0: link up
Dec  2 22:41:30 box passwd[2301]: password for root changed by root
Dec  2 22:44:03 box sshd[2310]: Accepted password for root from 10.0.2.2 port 51644 ssh2
Dec  2 22:44:03 box sshd[2310]: pam_unix(sshd:session): session opened for user root
Dec  2 22:46:10 box sshd[2320]: Failed password for invalid user admin from 10.0.2.2 port 51650 ssh2
Dec  2 22:46:11 box sshd[2320]: Invalid user test from 10.0.2.2 port 51651
Dec  2 22:46:30 box sudo:      kim : TTY=pts/0 ; PWD=/home/kim ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
Dec  2 22:46:40 box su[2400]: (to root) kim on pts/0
Dec  2 22:47:00 box useradd[2410]: new user: name=backup, UID=1001, GID=1001, home=/home/backup, shell=/bin/sh
Dec  2 22:47:05 box systemd-logind[400]: New session 5 of user kim.
Dec  2 22:48:10 box sshd[2310]: Disconnected from user root 10.0.2.2 port 51644
Dec  2 22:50:00 box CRON[2500]: pam_unix(cron:session): session opened for user root
Dec  2 22:50:01 box sshd[2105]: Server listening on 0.0.0.0 port 22.
"""
ABOUT_ACCOUNTS = [AUTH_LOG.splitlines()[number] for number in (0, 2, 3, 5, 6, 7, 8, 9, 10)]


class ReadTime(unittest.TestCase):
    def test_a_time_as_fls_writes_it(self):
        self.assertEqual(timeline.read_time("2026-12-02 22:41:07 (UTC)"), utc(BY_HAND))

    def test_a_fraction_of_a_second_is_left_out(self):
        self.assertEqual(timeline.read_time("2026-12-02 22:41:07.123456789 (UTC)"), utc(BY_HAND))

    def test_a_time_the_file_system_doesnt_keep(self):
        self.assertIsNone(timeline.read_time(NO_TIME), "FAT's changed time, ext3's created time")

    def test_what_isnt_a_time(self):
        for text in ("", "yesterday", "2026-13-45 99:99:99 (UTC)", "2026-12-02 22:41:07"):
            with self.subTest(text=text):
                self.assertIsNone(timeline.read_time(text))

    def test_a_time_before_1970_is_shown_too(self):
        when = timeline.read_time("1965-03-01 08:00:00 (UTC)")
        self.assertLess(when, 0)
        self.assertEqual(timeline.stamp(when), "1965-03-01 08:00:00", "Windows refuses such times to fromtimestamp")


class Events(unittest.TestCase):
    def test_when_a_file_was_created_and_when_it_last_changed(self):
        self.assertEqual([(event.when, event.what) for event in timeline.events(entries(SHADOW))],
                         [(utc(INSTALLED_AT), "created"), (utc("2026-12-02 22:41:30"), "changed")])

    def test_created_and_changed_in_the_same_second_is_one_event(self):
        self.assertEqual([event.what for event in timeline.events(entries(NOTES))], ["created"])

    def test_the_modified_time_doesnt_count_where_there_is_a_changed_time(self):
        self.assertEqual([(event.when, event.what) for event in timeline.events(entries(INSTALL[0]))],
                         [(utc(INSTALLED_AT), "created")], "a package's files keep the day it was built")

    def test_on_fat_the_modified_time_stands_in_for_the_changed_time(self):
        fat = timed("a.txt", created="2026-12-07 10:30:00", modified="2026-12-07 11:00:00")
        self.assertEqual([(event.when, event.what) for event in timeline.events(entries(fat))],
                         [(utc("2026-12-07 10:30:00"), "created"), (utc("2026-12-07 11:00:00"), "modified")])

    def test_unless_it_is_from_before_the_file_was_created(self):
        copied = timed("a.txt", created="2026-12-07 10:30:00", modified="2025-01-01 00:00:00")
        self.assertEqual([event.what for event in timeline.events(entries(copied))], ["created"],
                         "a copied file keeps the modified time it had elsewhere")

    def test_without_a_created_time_the_changed_time_still_counts(self):   # ext2 and ext3
        self.assertEqual([event.what for event in timeline.events(entries(timed("a.txt", changed=BY_HAND)))],
                         ["changed"])

    def test_folders_and_records_that_now_belong_to_another_file_are_left_out(self):
        self.assertEqual(timeline.events(entries(timed("etc", INSTALLED_AT, BY_HAND, kind="d"),
                                                 line("old.txt", deleted=True, number="20", realloc=True))), [])

    def test_oldest_first(self):
        self.assertEqual([event.entry.path for event in timeline.events(entries(NOTES, SHADOW, INSTALL[1], INSTALL[0]))],
                         ["etc/shadow", "usr/bin/program00", "usr/bin/program01", "root/notes.txt", "etc/shadow"])


class Groups(unittest.TestCase):
    def test_events_less_than_an_hour_apart_are_one_group(self):
        found = timeline.events(entries(timed("a", "2026-12-07 10:00:00", "2026-12-07 10:59:59"),   # 59:59 later
                                        timed("b", "2026-12-07 11:59:59", "2026-12-07 11:59:59")))  # an hour after
        self.assertEqual([[event.entry.path for event in group] for group in timeline.groups(found)], [["a", "a"], ["b"]])

    def test_a_group_counts_each_file_once(self):
        found = timeline.events(entries(SHADOW, NOTES))
        self.assertEqual([timeline.files_in(group) for group in timeline.groups(found)], [1, 2])


class Shown(unittest.TestCase):
    def test_when_a_group_happened(self):
        self.assertEqual(timeline.span(timeline.events(entries(NOTES))), "2026-12-02 22:41")
        self.assertEqual(timeline.span(timeline.events(entries(NOTES, timed("b", "2026-12-02 22:47:55",
                                                                             "2026-12-02 22:47:55")))),
                         "2026-12-02 22:41 to 22:47")
        self.assertEqual(timeline.span(timeline.events(entries(timed("a", "2026-12-02 23:50:00", "2026-12-03 00:20:00")))),
                         "2026-12-02 23:50 to 2026-12-03 00:20")

    def test_a_group_on_one_day_shows_the_time_alone(self):
        found = timeline.events(entries(NOTES, timed("tmp/key.bin", "2026-12-02 22:43:20", "2026-12-02 22:47:51",
                                                     deleted=True)))
        self.assertEqual(timeline.lines(found), ["  22:41:07  created   /root/notes.txt",
                                                 "  22:43:20  created   /tmp/key.bin (deleted)",
                                                 "  22:47:51  changed   /tmp/key.bin (deleted)"])

    def test_across_midnight_the_date_too(self):
        found = timeline.events(entries(timed("a", "2026-12-02 23:50:00", "2026-12-03 00:20:00")))
        self.assertEqual(timeline.lines(found), ["  2026-12-02 23:50:00  created   /a", "  2026-12-03 00:20:00  changed   /a"])

    def test_on_fat_what_happened_is_modified(self):
        found = timeline.events(entries(timed("a.txt", created="2026-12-07 10:30:00", modified="2026-12-07 10:31:00")))
        self.assertEqual(timeline.lines(found)[1], "  10:31:00  modified  /a.txt")


class SavedTimeline(unittest.TestCase):
    def test_every_time_of_every_file_and_folder(self):
        table, rows = timeline.csv_bytes(entries(
            timed("etc", INSTALLED_AT, INSTALLED_AT, kind="d", number="12", size=1024),
            timed("etc/shadow", INSTALLED_AT, "2026-12-02 22:41:30", number="20", size=49),
            timed("tmp/key.bin", "2026-12-02 22:43:20", "2026-12-02 22:47:51", "2026-12-02 22:43:20", size=32,
                  deleted=True, number="34")))
        self.assertTrue(table.startswith(b"\xef\xbb\xbf"), "a byte-order mark, so Excel reads the names as UTF-8")
        self.assertEqual(table.decode("utf-8-sig").splitlines(), [
            "time (UTC),what happened,path,type,size,record,deleted",
            "2026-11-30 09:12:03,modified accessed changed created,/etc,folder,1024,12,",
            "2026-11-30 09:12:03,created,/etc/shadow,file,49,20,",
            "2026-12-02 22:41:30,modified accessed changed,/etc/shadow,file,49,20,",
            "2026-12-02 22:43:20,modified accessed created,/tmp/key.bin,file,32,34,yes",
            "2026-12-02 22:47:51,changed,/tmp/key.bin,file,32,34,yes"])
        self.assertEqual(rows, 5)

    def test_a_name_never_passes_for_a_spreadsheet_formula(self):
        self.assertIn(",/=1+1,", timeline.csv_bytes(entries(timed("=1+1", BY_HAND, BY_HAND)))[0].decode("utf-8-sig"))

    def test_a_record_that_now_belongs_to_another_file_has_no_rows(self):
        self.assertEqual(timeline.csv_bytes(entries(line("old.txt", deleted=True, number="20", realloc=True)))[1], 0)


class Histories(unittest.TestCase):
    def test_which_files_are_shell_histories(self):
        for path in (".bash_history", "home/kim/.ash_history", "root/.zsh_history", "home/kim/.sh_history",
                     "home/kim/.local/share/fish/fish_history",
                     "Users/kim/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"):
            with self.subTest(path=path):
                self.assertTrue(history.is_history(path))
        for path in ("home/kim/bash_history.txt", "home/kim/.bash_history.bak", "home/kim/.bashrc"):
            with self.subTest(path=path):
                self.assertFalse(history.is_history(path))

    def test_whose_history_it_is(self):
        self.assertEqual(history.owner("root/.ash_history"), "root")
        self.assertEqual(history.owner("home/kim/.bash_history"), "kim")
        self.assertEqual(history.owner("Users/kim/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/"
                                       "ConsoleHost_history.txt"), "kim")
        self.assertEqual(history.owner(".bash_history"), "", "the path doesn't say")

    def test_a_history_without_times(self):
        self.assertEqual(history.read_history(b"ls /tmp\n\ncat /tmp/gone.txt\n", ".ash_history"),
                         [(None, "ls /tmp"), (None, "cat /tmp/gone.txt")])

    def test_bash_writes_the_time_before_a_command(self):
        self.assertEqual(history.read_history(b"#1796251267\nvi notes.txt\npasswd\n#1796251300\nexit\n", ".bash_history"),
                         [(1796251267, "vi notes.txt"), (None, "passwd"), (1796251300, "exit")])

    def test_zsh_writes_it_on_the_same_line(self):
        self.assertEqual(history.read_history(b": 1796251267:0;vi notes.txt\nls\n", ".zsh_history"),
                         [(1796251267, "vi notes.txt"), (None, "ls")])

    def test_fish_writes_it_after(self):
        data = b"- cmd: vi notes.txt\n  when: 1796251267\n- cmd: exit\n  when: 1796251300\n  paths:\n    - notes.txt\n"
        self.assertEqual(history.read_history(data, "fish_history"), [(1796251267, "vi notes.txt"), (1796251300, "exit")])

    def test_powershell_with_a_byte_order_mark(self):
        data = "﻿Get-ChildItem\r\nRemove-Item secret.txt\r\n".encode("utf-8")
        self.assertEqual(history.read_history(data, "ConsoleHost_history.txt"),
                         [(None, "Get-ChildItem"), (None, "Remove-Item secret.txt")])

    def test_a_line_is_shown_safely(self):
        self.assertEqual(history.clean("echo \x1b[31mred\tdone"), "echo \\x1b[31mred    done")
        self.assertEqual(history.clean("x" * 300), "x" * 197 + "...")


class Logs(unittest.TestCase):
    def test_which_files_are_system_logs(self):
        for path in ("var/log/messages", "var/log/syslog", "var/log/auth.log", "var/log/secure", "var/log/messages.0",
                     "var/log/syslog.1", "var/log/auth.log.2.gz", "var/log/secure-20261130", "VAR/LOG/MESSAGES"):
            with self.subTest(path=path):
                self.assertTrue(history.is_log(path))
        for path in ("var/log/kern.log", "var/log/auth.log.bak", "home/kim/messages", "var/log/apt/history.log"):
            with self.subTest(path=path):
                self.assertFalse(history.is_log(path))

    def test_only_the_lines_about_logins_and_accounts(self):
        self.assertEqual(history.account_lines(AUTH_LOG), ABOUT_ACCOUNTS)

    def test_an_older_copy_packed_with_gzip(self):
        self.assertEqual(history.read_log(gzip.compress(AUTH_LOG.encode()), 10 ** 6), AUTH_LOG)

    def test_unpacked_up_to_the_limit(self):
        self.assertEqual(len(history.read_log(gzip.compress(b"x" * 5000), 1000)), 1000)

    def test_one_that_cant_be_unpacked(self):
        self.assertIsNone(history.read_log(b"\x1f\x8b not really gzip", 1000))


class Timeline(unittest.TestCase):
    """The timeline in the disk image's report."""

    def test_a_group_apart_from_the_rest_is_shown_in_full(self):
        findings = check_listing(*INSTALL, SHADOW, NOTES)
        self.assertIn("timeline (UTC): 27 files in 2 groups of activity; 1 has 20 files or fewer",
                      of_kind(findings, Kind.NOTE))
        self.assertEqual(of_kind(findings, Kind.WARNING), ["apart from the rest: 2026-12-02 22:41, 2 files\n"
                                                           "  22:41:07  created   /root/notes.txt\n"
                                                           "  22:41:30  changed   /etc/shadow"])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 27 files, 0 deleted, 27 scanned; "
                                                        "1 group apart from the rest"])
        self.assertEqual(of_kind(findings, Kind.NEXT), [], "the timeline is shown, so no advice to make one")

    def test_nothing_apart_from_the_rest(self):
        findings = check_listing(*INSTALL)
        self.assertIn("timeline (UTC): 25 files in 1 group of activity, each with more than 20 files: "
                      "nothing apart from the rest", of_kind(findings, Kind.NOTE))
        self.assertEqual(of_kind(findings, Kind.WARNING), [])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 25 files, 0 deleted, 25 scanned; "
                                                        "nothing apart from the rest"])

    def test_on_a_small_disk_every_group_is_shown(self):
        findings = check_listing(timed("a.txt", "2026-12-07 10:30:00", "2026-12-07 10:30:00"),
                                 timed("b.txt", "2026-12-07 10:31:00", "2026-12-07 10:31:00", number="5"),
                                 timed("c.txt", "2026-12-09 08:00:00", "2026-12-09 08:00:00", number="6"))
        notes = of_kind(findings, Kind.NOTE)
        self.assertIn("timeline (UTC): 3 files in 2 groups of activity, none with more than 20 files, so each is shown",
                      notes)
        self.assertIn("activity: 2026-12-07 10:30 to 10:31, 2 files\n  10:30:00  created   /a.txt\n"
                      "  10:31:00  created   /b.txt", notes)
        self.assertIn("activity: 2026-12-09 08:00, 1 file\n  08:00:00  created   /c.txt", notes)
        self.assertEqual(of_kind(findings, Kind.WARNING), [], "no bigger group for them to stand apart from")
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 3 files, 0 deleted, 3 scanned; "
                                                        "its timeline shown in full"])

    def test_how_many_files_make_a_small_group_is_a_setting(self):
        self.assertIn("timeline (UTC): 27 files in 2 groups of activity, none with more than 30 files, so each is shown",
                      of_kind(check_listing(*INSTALL, SHADOW, NOTES, apart_files=30), Kind.NOTE))

    def test_the_latest_groups_are_shown_and_the_earlier_ones_counted(self):
        days = [timed(f"root/day{day}.txt", f"2026-12-0{day} 12:00:00", f"2026-12-0{day} 12:00:00", number=str(day))
                for day in (2, 3, 4)]
        findings = check_listing(*INSTALL, *days, apart_groups=2)
        self.assertEqual([warning.split(",")[0] for warning in of_kind(findings, Kind.WARNING)],
                         ["apart from the rest: 2026-12-03 12:00", "apart from the rest: 2026-12-04 12:00"])
        self.assertIn("1 earlier group of 20 files or fewer only in the saved timeline (the limit is 2: 'apart_groups' "
                      "under [limits] in flagscan.toml)", of_kind(findings, Kind.NOTE))
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 28 files, 0 deleted, 28 scanned; "
                                                        "3 groups apart from the rest"])

    def test_a_limit_of_0_groups_shows_none(self):
        days = [timed(f"root/day{day}.txt", f"2026-12-0{day} 12:00:00", f"2026-12-0{day} 12:00:00", number=str(day))
                for day in (2, 3)]
        findings = check_listing(*INSTALL, *days, apart_groups=0)
        self.assertEqual(of_kind(findings, Kind.WARNING), [])
        self.assertIn("2 earlier groups of 20 files or fewer only in the saved timeline (the limit is 0: 'apart_groups' "
                      "under [limits] in flagscan.toml)", of_kind(findings, Kind.NOTE))

    def test_each_partition_has_a_timeline_of_its_own(self):
        every = {entry.path: b"x" for entry in entries(*INSTALL, SHADOW, NOTES)}
        fake = FakeSleuthKit(DOS_TABLE, {"63": listing(*INSTALL, SHADOW, NOTES)}, {"63": every})
        findings = check_with(fake, DISK, "disk.dd")
        self.assertIn("timeline of partition 1 (UTC): 27 files in 2 groups of activity; 1 has 20 files or fewer",
                      of_kind(findings, Kind.NOTE))
        self.assertEqual([warning.split("\n")[0] for warning in of_kind(findings, Kind.WARNING)],
                         ["apart from the rest in partition 1: 2026-12-02 22:41, 2 files"])
        table = next(finding.data.data for finding in findings if finding.save_as == "disk_timeline.csv")
        self.assertEqual(table.decode("utf-8-sig").splitlines()[:2],
                         ["time (UTC),what happened,path,type,size,record,deleted,partition",
                          "2026-03-30 12:50:24,modified accessed,/usr/bin/program00,file,5,100,,1"])

    def test_a_file_system_whose_times_cant_be_read_keeps_the_advice(self):
        findings = check_listing(line("a.txt", when=NO_TIME))
        self.assertEqual([note for note in of_kind(findings, Kind.NOTE) if "timeline" in note], [])
        self.assertEqual(of_kind(findings, Kind.NEXT),
                         ["Make a timeline: fls -r -m / evidence/usb.dd > body.txt, then mactime -b body.txt -d"])
        self.assertEqual(of_kind(findings, Kind.STEP), ["Disk image: 1 file, 0 deleted, 1 scanned"])


class SavedBesideTheImage(unittest.TestCase):
    def test_the_whole_timeline_is_handed_back_to_be_saved(self):
        saved, = [finding for finding in check_listing(*INSTALL, SHADOW, NOTES) if finding.save_as]
        self.assertEqual((saved.kind, saved.message, saved.save_as),
                         (Kind.NOTE, "the whole timeline: 53 rows, every time of every file and folder, to open as a "
                                     "spreadsheet", "usb_timeline.csv"))
        self.assertEqual(saved.data.data.decode("utf-8-sig").splitlines()[0],
                         "time (UTC),what happened,path,type,size,record,deleted")

    def test_the_command_line_saves_it_and_says_where(self):
        every = {entry.path: b"x" for entry in entries(*INSTALL, SHADOW, NOTES)}
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "usb.img"
            image.write_bytes(Path(sample("disk_fat.img")).read_bytes())
            out = scan_with(FakeSleuthKit(listings={None: listing(*INSTALL, SHADOW, NOTES)}, copied={None: every}), image)
            saved = Path(folder) / "usb_timeline.csv"
            self.assertIn(f"[*] saved: {saved}", out)
            self.assertEqual(len(saved.read_bytes().decode("utf-8-sig").splitlines()), 54, "the header and 53 rows")


class HistoriesAndLogsInTheReport(unittest.TestCase):
    def test_a_shell_history_is_shown_whole(self):
        findings = check_listing(timed("home/kim/.bash_history", BY_HAND, BY_HAND),
                                 copied={"home/kim/.bash_history": b"#1796251267\nvi notes.txt\npasswd\nexit\n"})
        self.assertIn("shell history of kim, /home/kim/.bash_history (3 commands):\n"
                      "  2026-12-02 22:41:07  vi notes.txt\n  passwd\n  exit", of_kind(findings, Kind.NOTE))

    def test_a_long_one_its_last_50_commands(self):
        commands = b"".join(b"echo %d\n" % number for number in range(1, 61))
        findings = check_listing(timed("root/.ash_history", BY_HAND, BY_HAND), copied={"root/.ash_history": commands})
        shown, = [note for note in of_kind(findings, Kind.NOTE) if note.startswith("shell history")]
        self.assertEqual(shown.splitlines()[0], "shell history of root, /root/.ash_history (the last 50 of 60 commands):")
        self.assertEqual(shown.splitlines()[1:], [f"  echo {number}" for number in range(11, 61)])

    def test_an_empty_one(self):
        findings = check_listing(timed("root/.ash_history", BY_HAND, BY_HAND), copied={"root/.ash_history": b""})
        self.assertIn("shell history of root, /root/.ash_history: no commands", of_kind(findings, Kind.NOTE))

    def test_a_deleted_one_that_came_back_in_a_partition(self):
        fake = FakeSleuthKit(DOS_TABLE, {"63": listing(timed("home/kim/.ash_history", BY_HAND, BY_HAND, deleted=True))},
                             {"63": {"home/kim/.ash_history": b"rm notes.txt\n"}})
        self.assertIn("shell history of kim, /home/kim/.ash_history (partition 1, deleted, 1 command):\n  rm notes.txt",
                      of_kind(check_with(fake, DISK, "disk.dd"), Kind.NOTE))

    def test_a_log_shows_its_lines_about_logins_and_accounts(self):
        findings = check_listing(timed("var/log/auth.log", BY_HAND, BY_HAND), copied={"var/log/auth.log": AUTH_LOG.encode()})
        self.assertIn("\n".join(["/var/log/auth.log: 14 lines, 9 about logins and accounts:"]
                                + [f"  {text}" for text in ABOUT_ACCOUNTS]), of_kind(findings, Kind.NOTE))

    def test_a_log_with_none(self):
        findings = check_listing(timed("var/log/messages", BY_HAND, BY_HAND), copied={"var/log/messages": b"a\nb\nc\n"})
        self.assertIn("/var/log/messages: 3 lines, none about logins and accounts", of_kind(findings, Kind.NOTE))

    def test_a_long_log_its_last_20(self):
        text = "".join(f"Dec  2 22:{minute:02}:00 box su[{minute}]: (to root) kim on pts/0\n" for minute in range(25))
        findings = check_listing(timed("var/log/messages", BY_HAND, BY_HAND), copied={"var/log/messages": text.encode()})
        shown, = [note for note in of_kind(findings, Kind.NOTE) if note.startswith("/var/log/messages")]
        self.assertEqual(shown.splitlines()[:2], ["/var/log/messages: 25 lines, 25 about logins and accounts; the last 20:",
                                                  "  Dec  2 22:05:00 box su[5]: (to root) kim on pts/0"])
        self.assertEqual(len(shown.splitlines()), 21)

    def test_an_older_copy_packed_with_gzip(self):
        findings = check_listing(timed("var/log/auth.log.2.gz", BY_HAND, BY_HAND),
                                 copied={"var/log/auth.log.2.gz": gzip.compress(AUTH_LOG.encode())})
        self.assertTrue([note for note in of_kind(findings, Kind.NOTE)
                         if note.startswith("/var/log/auth.log.2.gz: 14 lines, 9 about logins and accounts:\n")])

    def test_one_that_cant_be_unpacked(self):
        findings = check_listing(timed("var/log/auth.log.2.gz", BY_HAND, BY_HAND),
                                 copied={"var/log/auth.log.2.gz": b"\x1f\x8b not really gzip"})
        self.assertIn("/var/log/auth.log.2.gz: an older copy packed with gzip, which couldn't be unpacked",
                      of_kind(findings, Kind.NOTE))

    def test_histories_and_logs_are_scanned_right_after_deleted_files(self):
        findings = check_listing(timed("usr/bin/tool", BY_HAND, BY_HAND), timed("home/kim/notes.txt", BY_HAND, BY_HAND),
                                 timed("var/log/messages", BY_HAND, BY_HAND), timed("root/.bash_history", BY_HAND, BY_HAND),
                                 timed("tmp/x.txt", BY_HAND, BY_HAND, deleted=True), disk_files=3)
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /tmp/x.txt (deleted)", "inside: /var/log/messages",
                                                        "inside: /root/.bash_history"])


class NameGoneToo(unittest.TestCase):
    """A deleted file whose name is gone too: Sleuth Kit lists its record in $OrphanFiles."""

    def test_it_is_named_by_its_record_and_when_it_last_changed(self):
        findings = check_listing(orphan(36, "2026-12-02 22:44:05", "2026-12-02 22:46:30"),
                                 copied={"$OrphanFiles/OrphanFile-36": b"First draft: sample{its_name_is_gone}\n"})
        self.assertEqual(of_kind(findings, Kind.WARNING), ["deleted, came back: record 36 in $OrphanFiles, its name gone "
                                                           "too (38 bytes, last changed 2026-12-02 22:46:30 UTC)"])
        self.assertEqual(of_kind(findings, Kind.DATA), ["inside: /$OrphanFiles/OrphanFile-36 (deleted)"])

    def test_its_contents_gone_too(self):
        findings = check_listing(orphan(37, "2026-12-02 22:43:20", "2026-12-02 22:47:51", size=0), copied={})
        self.assertIn("deleted, contents gone: record 37 in $OrphanFiles, its name gone too (last changed "
                      "2026-12-02 22:47:51 UTC)", of_kind(findings, Kind.NOTE))

    def test_on_fat_the_modified_time_says_when(self):
        findings = check_listing(orphan(9, "2026-12-07 10:30:00", modified="2026-12-07 11:00:00"), copied={})
        self.assertIn("deleted, contents gone: record 9 in $OrphanFiles, its name gone too (last changed "
                      "2026-12-07 11:00:00 UTC)", of_kind(findings, Kind.NOTE))


@unittest.skipUnless(INSTALLED["sleuthkit"], "needs Sleuth Kit installed (here or in WSL)")
class RealSleuthKit(unittest.TestCase):
    """The real programs on disk_activity.img: a system installed on 2026-11-30, worked on by hand on
    2026-12-02 (make_samples.py says what was done), started again on 2026-12-04."""

    def test_the_history_is_shown_and_the_file_changed_apart_is_pointed_out(self):   # Step 28b's done-when
        saved = Path(sample("disk_activity_timeline.csv"))
        saved.unlink(missing_ok=True)   # another test's scan may have saved it already
        try:
            _, out, _ = run(PREFIX, sample("disk_activity.img"))
            table = saved.read_bytes().decode("utf-8-sig").splitlines()
        finally:
            saved.unlink(missing_ok=True)
            shutil.rmtree(sample("disk_activity_deleted"), ignore_errors=True)
        disk = blocks(out)["disk_activity.img"]
        shown = disk.splitlines()
        self.assertIn("Disk image: 34 files, 2 deleted, 33 scanned; 2 groups apart from the rest", disk)
        self.assertIn("  [*] timeline (UTC): 34 files in 3 groups of activity; 2 have 20 files or fewer", shown)
        self.assertIn("  [!] apart from the rest: 2026-12-02 22:41 to 22:47, 5 files", shown)
        self.assertIn("        22:41:30  changed   /etc/shadow", shown)
        self.assertIn("  [!] apart from the rest: 2026-12-04 07:12, 2 files", shown)
        self.assertIn("  [*] shell history of root, /root/.ash_history (8 commands):", shown)
        self.assertIn("        head -c 32 /dev/urandom > /tmp/key.bin", shown)
        self.assertIn("  [*] /var/log/messages: 14 lines, 4 about logins and accounts:", shown)
        self.assertIn("  [!] deleted, came back: record 36 in $OrphanFiles, its name gone too (38 bytes, last changed "
                      "2026-12-02 22:46:30 UTC)", shown)
        self.assertIn("  [*] deleted, contents gone: /tmp/key.bin", shown)
        self.assertNotIn("Make a timeline", disk)
        self.assertEqual(table[0], "time (UTC),what happened,path,type,size,record,deleted")
        self.assertEqual(len(table), 94, "the header and a row for every moment of every file and folder")
        self.assertIn("2026-12-02 22:41:30,modified accessed changed,/etc/shadow,file,49,20,", table)


if __name__ == "__main__":
    unittest.main()
