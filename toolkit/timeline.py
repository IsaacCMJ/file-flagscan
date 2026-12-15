"""The timeline of a disk image (Step 28b): when each file was created and changed on the disk, the
groups of activity those times make, and the small groups that stand apart from the rest.

The four times
--------------
A file system keeps up to four times in each file's record, known as MACB:
  m  modified   the contents were last written
  a  accessed   the file was last read (many systems skip this, to save writing to the disk)
  c  changed    the record itself last changed: the contents, the name, the owner or the permissions
  b  created    the file first appeared on this disk ("born")
ext4 and NTFS keep all four, ext2 and ext3 have no created time, FAT has no changed time. A deleted
file's record usually keeps its times, and on ext4 deleting a file sets its changed time. Sleuth
Kit's fls prints all four (`fls -l`), in the time zone it is given (`-z UTC`).

Which times make the groups
---------------------------
A package keeps each file's modified time from the day the package was built: on an Ubuntu system,
/usr/bin/ls was modified 2026-03-30 and created 2026-11-11, the day it was installed. Across the
1,554 files in its /usr/bin and /etc, modified times fell on 180 different days, changed times on 9.
So the groups are made of the times that say when something happened on this disk: when each file
was created, and when it last changed. FAT keeps no changed time, so there it is the modified time,
unless that is before the file was created (a copied file keeps the modified time it had elsewhere).
Accessed times are left out (reading changes nothing, and a start-up reads hundreds of files), and
so are folders (adding or deleting a file changes its folder's times too, so they only repeat the
files'). The saved timeline has every time of every file and folder.

Groups that stand apart
-----------------------
Sorted by time, events less than an hour apart make one group. Installing a system writes thousands
of files within minutes: one big group. Someone working by hand afterwards changes a handful: a small
group, apart from the rest. Every group of 'apart_files' (20) files or fewer is shown in full, when
the disk has a bigger group for it to stand apart from; on a small disk where no group is that big,
every group is shown. On the Ubuntu system above, a package install of 24 files was just over the
line, and WSL rewriting 6 of its files at start-up was under it: a start-up makes a small group too.
"""
import csv
import io
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

GAP = 3600                 # seconds: events less than an hour apart are one group
DEFAULT_APART_FILES = 20   # a group of this many files or fewer is shown in full ('apart_files' under [limits])
DEFAULT_APART_GROUPS = 10  # the most groups shown for one file system, the latest ('apart_groups')
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# a time as `fls -l -z UTC` writes it: "2026-12-07 10:30:00 (UTC)", seconds sometimes with a fraction
TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)? \([^)]*\)")
NAMES = ("modified", "accessed", "changed", "created")   # the order fls -l gives them in
KINDS = {"r": "file", "d": "folder", "l": "link"}


@dataclass(frozen=True)
class Event:
    when: int      # seconds since 1970, UTC
    what: str      # "created", "changed", or "modified" where the file system keeps no changed time
    entry: object  # the fls entry it belongs to (a disk_image.Entry)


def read_time(text):
    """Seconds since 1970 (UTC) from a time as `fls -l -z UTC` writes it; None for
    "0000-00-00 00:00:00", a file system's way of saying it keeps no such time."""
    match = TIME.fullmatch(text.strip())
    if not match or match.group(1) == "0000":
        return None
    try:
        return int((datetime(*map(int, match.groups()), tzinfo=timezone.utc) - EPOCH).total_seconds())
    except (ValueError, OverflowError):
        return None


def stamp(when, seconds=True):
    """A time as the report shows it, in UTC: "2026-12-02 22:41:07", or without the seconds."""
    moment = EPOCH + timedelta(seconds=when)   # not fromtimestamp: Windows refuses times before 1970
    return moment.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")


def events(entries):
    """The events the groups are made of, oldest first: each file's created time, and its changed
    time when that is a different second (on FAT its modified time; see the top of this file).
    Folders, and deleted names whose record now belongs to another file, are left out."""
    found = []
    for entry in entries:
        if entry.kind != "r" or entry.reused:
            continue
        modified, _, changed, created = entry.times
        what = "changed"
        if changed is None and modified is not None and (created is None or modified >= created):
            changed, what = modified, "modified"
        if created is not None:
            found.append(Event(created, "created", entry))
        if changed is not None and changed != created:
            found.append(Event(changed, what, entry))
    return sorted(found, key=lambda event: (event.when, event.entry.path))


def groups(found):
    """The events, oldest first, in groups: a new group starts wherever an hour or more passes."""
    result = []
    for event in found:
        if result and event.when - result[-1][-1].when < GAP:
            result[-1].append(event)
        else:
            result.append([event])
    return result


def files_in(events_):
    """How many different files some events belong to."""
    return len({id(event.entry) for event in events_})


def span(group):
    """When a group happened: "2026-12-02 22:41 to 22:47", "2026-12-02 22:41" when all in one
    minute, or "2026-12-02 23:50 to 2026-12-03 00:20" across midnight."""
    first, last = stamp(group[0].when, seconds=False), stamp(group[-1].when, seconds=False)
    if first == last:
        return first
    return f"{first} to {last[11:] if first[:10] == last[:10] else last}"


def lines(group):
    """A group's events, one per line ("  22:41:07  created   /root/notes.txt"), the date left out
    when the whole group is on one day."""
    one_day = stamp(group[0].when)[:10] == stamp(group[-1].when)[:10]
    shown = []
    for event in group:
        when = stamp(event.when)[11:] if one_day else stamp(event.when)
        deleted = " (deleted)" if event.entry.deleted else ""
        shown.append(f"  {when}  {event.what:<8}  /{event.entry.path}{deleted}")
    return shown


def csv_bytes(entries, partitions=False):
    """(the whole timeline as a CSV file, its number of rows). A row for every moment a file or folder
    was modified, accessed, changed or created (what happened in the same second shares a row),
    oldest first, for a spreadsheet. UTF-8 with a byte-order mark, so Excel reads the names right.
    Every path starts with "/", so no name from the disk can pass for a spreadsheet formula."""
    rows = []
    for entry in entries:
        if entry.reused:   # its times are the other file's, which has a row of its own
            continue
        moments = {}
        for name, when in zip(NAMES, entry.times):
            if when is not None:
                moments.setdefault(when, []).append(name)
        rows += [(when, entry, " ".join(names)) for when, names in moments.items()]
    rows.sort(key=lambda row: (row[0], row[1].path))
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["time (UTC)", "what happened", "path", "type", "size", "record", "deleted"]
                    + (["partition"] if partitions else []))
    for when, entry, what in rows:
        writer.writerow([stamp(when), what, "/" + entry.path, KINDS.get(entry.kind, entry.kind), entry.size,
                         entry.number, "yes" if entry.deleted else ""] + ([entry.partition] if partitions else []))
    return out.getvalue().encode("utf-8-sig"), len(rows)
