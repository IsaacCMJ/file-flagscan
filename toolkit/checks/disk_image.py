"""Check: reads a disk image with Sleuth Kit: its partitions, its files, deleted ones too, and hands
the files over to be scanned (Step 28).

How a disk image is built
-------------------------
A disk image is a byte-for-byte copy of a disk, or of one partition. It has three layers:
  1. A partition table at the very start (MBR on older disks, GPT on newer ones) says where each
     partition starts and how long it is. An image of a single partition has no table.
  2. Each partition holds a file system (ext4 on Linux, FAT on USB sticks, NTFS on Windows): the
     disk's index, from folder to file name to the file's record (size, times) to the list of
     blocks that hold its bytes.
  3. The files' bytes, in those blocks.
Deleting a file usually only marks its name and its blocks as free. The bytes stay until something
new is written over them, so a deleted file can often be read back. How much comes back depends on
the file system: FAT, NTFS and ext2 keep the list of blocks, so the file comes back (on FAT only if
it was stored in one piece). ext3 and ext4 wipe that list, so only the name is left; the bytes
themselves may still be on the disk, where the whole-image checks (flag search, strings) find them.

What the check does
-------------------
Sleuth Kit reads the layers, each program through the tool adapter:
  * mmls lists the partitions, when the image starts with a partition table;
  * fls lists every file of each file system, with its size, and a * for a deleted one;
  * tsk_recover copies every file out, deleted ones too when the disk still says where their bytes are.
Each file that came out goes back to the engine as new data, so it gets its own block and every
check, like a file from a zip. A big image can hold thousands of files, so at most 'disk_files'
(100) are scanned: deleted files first, then shell histories and system logs, then files outside
the system's own folders (/bin, /lib, /usr, Windows, Program Files), then the rest. A file over
'unpack_mb' (50 MB) is listed, not scanned. Deleted files that came back are also saved beside the
image, in <image>_deleted, keeping their folders. Every name in the listing, folders and deleted
files included, goes through the flag search: a FAT long name or an NTFS name is stored as UTF-16,
where the search of the raw bytes can't see it.

Without the manual work (Step 28b)
----------------------------------
What a person would otherwise do by hand with fls, icat and mactime:
  * the timeline: fls's listing has each file's four times (modified, accessed, changed, created),
    in UTC with -z UTC. Each file system's times are put in groups of activity, and every group of
    20 files or fewer is shown in full: as standing apart from the rest when the file system has a
    bigger group, as plain activity when it hasn't (toolkit/timeline.py says which times count, and
    why). The whole timeline, every time of every file and folder, is saved beside the image as
    <image>_timeline.csv for a spreadsheet;
  * shell histories are shown, and from system logs the lines about logins and accounts
    (toolkit/history.py says which files and which lines);
  * a deleted file whose name is gone too is listed in $OrphanFiles: only its record is left, so the
    report says so, with its record's number and when it last changed (when it was deleted, on ext4).

The report keeps to what matters: one line per file system (or partition); then the timeline's
groups, the histories and the logs' lines; then one line per deleted file, one per file scanned,
and the files that weren't scanned counted by folder on one line.
"""
import os
import re
from collections import Counter
from dataclasses import dataclass

from .. import history, timeline, tools
from ..filetype import identify
from ..model import Finding, Kind, Target
from . import check, step
from .archives import DEFAULT_UNPACK_MB
from .flag_search import flag_pattern

DEFAULT_DISK_FILES = 100
IMAGE = "in.bin"
OUT = "out"
# a partition in mmls's table: "002:  000:000   0000002048   0000016383   0000014336   Linux (0x83)".
# "Meta" rows (the table itself) and "-------" rows (unused space) have no number and are left out.
PARTITION = re.compile(r"^\d+:\s+(\d+(?::\d+)*)\s+(\d+)\s+(\d+)\s+(\d+)\s*(.*?)\s*$", re.MULTILINE)
UNITS = re.compile(r"Units are in (\d+)-byte sectors")
# the start of an fls line: name type / record type, a * when deleted, the record's number
# ("20", "64-128-2" on NTFS), and "(realloc)" when the deleted name's record now belongs to another file
HEAD = re.compile(r"(\S)/(\S)\s+(\*\s+)?([0-9][0-9-]*)(\(realloc\))?")
SYSTEM_FOLDERS = {"bin", "sbin", "lib", "lib32", "lib64", "libx32", "usr", "boot", "windows", "program files",
                  "program files (x86)"}
ORPHANS = "$OrphanFiles/"   # Sleuth Kit's made-up folder for deleted files whose name is gone too (Step 28b)
UNSAFE = re.compile(r'[\x00-\x1f\x7f<>:"|?*\\]')   # characters Windows refuses in a file or folder name
# names Windows keeps for devices: a file called nul.txt would be written to nowhere
DEVICE = re.compile(r"(con|prn|aux|nul|com\d|lpt\d)(\..*)?", re.IGNORECASE)
# WSL's names for those characters when a Linux program writes them onto a Windows drive
FROM_WSL = {0xF000 + ord(char): char for char in '\\:*?"<>|'}
# The advice the file_type check gives for disk images, which this check carries out (see
# ALREADY_DONE_BY in advisor.py). Given here too, as this check's own, for when Sleuth Kit is missing;
# a disk with a partition table needs mmls first, then each partition's start (-o) for fls and icat.
PARTITIONS = "List the partitions and where each starts: mmls {file}"
LIST_THEM = "List every file, deleted ones too: fls{offset} -r -p {file}"
COPY_ONE = "Copy one file out by its number: icat{offset} {file} <number>"
TIMELINE = "Make a timeline{of}: fls{offset} -r -m / {file} > body.txt, then mactime -b body.txt -d"


@dataclass
class Entry:
    """One line of fls's listing."""
    path: str          # as fls gives it, without the leading "/": "home/kim/notes.txt"
    kind: str          # the record's type: "r" for a file, "d" for a folder...
    deleted: bool
    reused: bool       # a deleted name whose record now belongs to another file ("(realloc)")
    size: int
    number: str = ""   # its record's number, which icat takes ("20", "64-128-2" on NTFS)
    data: bytes | None = None   # what tsk_recover copied out, if anything
    partition: int = 0          # which partition it is in (1, 2...); 0 for an image without a table
    why: str = ""      # why it wasn't copied out, when its contents may still be there
    # modified, accessed, changed and created, in seconds since 1970 (UTC); None where the file
    # system keeps no such time (FAT has no changed time)
    times: tuple = (None, None, None, None)


@dataclass
class Part:
    """A file system to read: the whole image, or one partition of it."""
    number: int        # 0 for the whole image, else 1, 2...
    start: int         # its first sector
    sectors: int
    label: str         # mmls's description: "Linux (0x83)", or a GPT partition's name
    kind: str = ""     # what it holds, e.g. "ext4 file system"


def read_partitions(output):
    """(sector size, [Part]) from mmls's answer."""
    units = UNITS.search(output)
    parts = [Part(number, int(start), int(length), label)
             for number, (_, start, _, length, label) in enumerate(PARTITION.findall(output), 1)]
    return int(units.group(1)) if units else 512, parts


def read_listing(output):
    """The entries of `fls -r -p -l`. Each line ends with eight tab-separated fields (four times,
    the size, the owner and the group), so the name is whatever comes before them, tabs and all."""
    entries = []
    for line in output.splitlines():
        head, tab, rest = line.partition(":\t")
        match = HEAD.fullmatch(head)
        fields = rest.rsplit("\t", 7)
        if not tab or not match or len(fields) != 8:
            continue
        size = int(fields[5]) if fields[5].isdigit() else 0
        entries.append(Entry(fields[0], match.group(2), bool(match.group(3)), bool(match.group(5)), size,
                             match.group(4), times=tuple(timeline.read_time(text) for text in fields[1:5])))
    return entries


def _plural(count, word):
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def _size(count):
    if count < 1024:
        return _plural(count, "byte")
    for unit in ("KB", "MB", "GB"):
        count /= 1024
        if count < 1024 or unit == "GB":
            return f"{count:.1f} {unit}".replace(".0 ", " ") if count < 10 else f"{count:,.0f} {unit}"


def _group(entry):
    """The scanning order: 0 for a deleted file, 1 for a shell history or system log (Step 28b), 2 for
    an ordinary file, 3 for the system's own files."""
    if entry.deleted:
        return 0
    if history.is_history(entry.path) or history.is_log(entry.path):
        return 1
    top = entry.path.split("/", 1)[0]
    if top.lower() in SYSTEM_FOLDERS or ("/" not in entry.path and top.startswith("$")):   # NTFS's $MFT and the like
        return 3
    return 2


def _folder(entry):
    """The top folder a file is in, as the report counts them: "/usr", or "/" for the top level."""
    return "/" + entry.path.split("/", 1)[0] if "/" in entry.path else "/"


def _safe_path(path):
    """A path from inside the image made safe to save on Windows: each part without the characters
    Windows refuses, never "." or ".." (fls lists neither, but a made-up image could)."""
    parts = []
    for part in path.split("/"):
        part = UNSAFE.sub("_", part).strip(" .")[:100] or "_"
        parts.append("_" + part if DEVICE.fullmatch(part) else part)
    return "/".join(parts)


def _offset_args(part, unit):
    if part.number == 0:
        return []
    return ["-o", str(part.start)] + (["-b", str(unit)] if unit != 512 else [])


def _said(result):
    lines = [line.strip() for line in result.output.splitlines() if line.strip()]
    return lines[-1][:200] if lines else "no reason given"


def _stopped(name, seconds):
    return [step("disk_image", f"stopped after {seconds} seconds (see below)"),
            tools.stopped(name, "disk_image", seconds)]


def _trouble(result, seconds):
    """The findings for a run that didn't happen or didn't finish, or None when it ran."""
    if not result.ran:
        return ([step("disk_image", "skipped: Sleuth Kit isn't installed"), tools.skipped(result.tool, "disk_image")])
    if result.timed_out:
        return _stopped(result.tool, seconds)
    if result.code is None:   # it couldn't be started at all
        return [step("disk_image", f"skipped: {result.tool} couldn't be started (see below)"),
                Finding(Kind.WARNING, f"{result.tool} couldn't be started: {result.output}", check="disk_image")]
    return None


def _own_advice(target, has_table):
    lines = ([PARTITIONS] if has_table else []) + [LIST_THEM, COPY_ONE, TIMELINE]
    offset = " -o <start>" if has_table else ""
    return [Finding(Kind.NEXT, line.format(of="", offset=offset, file=target.name), check="disk_image") for line in lines]


def _read_part(part, unit, files, seconds):
    """(entries, findings) for one file system: its listing, then the files copied out. The entries
    are None when nothing could be listed; the findings then say why (a step line first when the tool
    itself is missing, stuck or broken)."""
    args = _offset_args(part, unit)
    # -z UTC: the times in UTC, not in the time zone of the machine fls runs on (Step 28b)
    listing = tools.run("fls", [*args, "-z", "UTC", "-r", "-p", "-l", IMAGE], files, seconds)
    trouble = _trouble(listing, seconds)
    if trouble:
        return None, trouble
    entries = read_listing(listing.output)
    if not entries:
        return None, [Finding(Kind.NOTE, _unreadable(part, unit, _said(listing)), check="disk_image")]
    findings = []
    if any(entry.kind == "r" for entry in entries):
        copied = tools.run("tsk_recover", ["-e", *args, IMAGE, OUT], files, seconds)
        if copied.timed_out:   # the listing still counts: the names and the deleted files are worth showing
            findings.append(tools.stopped("tsk_recover", "disk_image", seconds))
            for entry in entries:
                entry.why = "tsk_recover was stopped"
        else:
            trouble = _trouble(copied, seconds)
            if trouble:
                return None, trouble
            _match(entries, copied.files, args)
    for entry in entries:
        entry.partition = part.number
    return entries, findings


def _match(entries, written, args):
    """Give each file what tsk_recover copied out for it. tsk_recover writes a file under its path;
    when two files share a path (a deleted one and a new one of the same name), the copy can't be
    told apart, so it goes to the file that isn't deleted, and the deleted one is left to icat."""
    copies = {name.translate(FROM_WSL).removeprefix(OUT + "/"): data for name, data in written.items()}
    shared = Counter(entry.path for entry in entries if entry.kind == "r")
    for entry in entries:
        if entry.kind != "r" or entry.reused:
            continue
        if shared[entry.path] > 1 and entry.deleted:
            command = " ".join(["icat", *args, "{file}", entry.number])   # {file}: the image's name, put in later
            entry.why = f"a file of the same name was copied instead; {command} copies this one"
            continue
        entry.data = copies.get(entry.path)


def _about(part, unit):
    """How a partition is named in the report: "partition 1 (Linux (0x83), from sector 2,048, 7 MB)"."""
    bits = [bit for bit in (part.label, f"from sector {part.start:,}", _size(part.sectors * unit)) if bit]
    return f"partition {part.number} ({', '.join(bits)})"


def _unreadable(part, unit, said):
    if part.number == 0:
        return f"Sleuth Kit couldn't read the file system: {said}"
    return f"{_about(part, unit)}: no file system Sleuth Kit can read ({said})"


def _holds(part, entries, unit):
    files = [entry for entry in entries if entry.kind == "r"]
    folders = {entry.path.rpartition("/")[0] for entry in files}
    what = part.kind or "a file system"
    holds = f"{what}, {_plural(len(files), 'file')} in {_plural(len(folders), 'folder')}" if files else f"{what}, no files"
    return holds if part.number == 0 else f"{_about(part, unit)}: {holds}"


def _names(entries):
    """Up to 10 paths, then how many more."""
    listed = ", ".join(f"/{entry.path}" for entry in entries[:10])
    return listed + (f" and {len(entries) - 10:,} more" if len(entries) > 10 else "")


def _name_flags(entries, prefix, has_table):
    """Flags in the names themselves, folders and deleted files included."""
    pattern = flag_pattern(prefix)
    findings, seen = [], set()
    for entry in entries:
        for match in pattern.finditer(entry.path.encode("utf-8", "replace")):
            flag = match.group().decode("ascii")
            if flag not in seen:
                seen.add(flag)
                where = f"the name /{entry.path}" + (f" in partition {entry.partition}" if has_table else "")
                findings.append(Finding(Kind.FLAG, flag, check="disk_image", where=where, how="plain sight"))
    return findings


@check("disk_image", about="Partitions and files in a disk image, deleted ones too, each scanned (needs Sleuth Kit)",
       types=("disk",), needs=("mmls", "fls", "tsk_recover"), title="Disk image")
def disk_image(target, context):
    _, description = identify(target.data)
    seconds = tools.seconds_from(context)
    files = {IMAGE: target.data}
    unit, has_table = 512, description.startswith("disk image")
    if has_table:   # a partition table: mmls says where each partition starts
        table = tools.run("mmls", [IMAGE], files, seconds)
        trouble = _trouble(table, seconds)
        if trouble:
            return trouble + (_own_advice(target, has_table) if not table.ran else [])
        unit, parts = read_partitions(table.output)
        if not parts:
            return [step("disk_image", "couldn't read the partition table (see below)"),
                    Finding(Kind.NOTE, f"Sleuth Kit couldn't read the partition table: {_said(table)}", check="disk_image")]
        for part in parts:
            kind = identify(target.data[part.start * unit:part.start * unit + 65536])[1]
            part.kind = kind if kind.endswith(("file system", "CD image")) else ""
    else:
        parts = [Part(0, 0, len(target.data) // 512, "", description)]

    entries, notes = [], []
    for part in parts:
        found, said = _read_part(part, unit, files, seconds)
        if found is None and said[0].kind is Kind.STEP:   # the tool is missing, stuck or broken
            return said + (_own_advice(target, has_table) if "isn't installed" in said[0].message else [])
        if found is None and not has_table:
            return [step("disk_image", "couldn't read the file system (see below)")] + said
        if found is None:
            notes += said
            continue
        entries += found
        notes.append(Finding(Kind.NOTE, _holds(part, found, unit), check="disk_image"))
        notes += said
    return _report(target, context, parts, entries, notes, unit, has_table)


def _report(target, context, parts, entries, notes, unit, has_table):
    limits = context.config.get("limits", {})
    cap = int(limits.get("unpack_mb", DEFAULT_UNPACK_MB) * 1024 * 1024)
    most = int(limits.get("disk_files", DEFAULT_DISK_FILES))
    files = [entry for entry in entries if entry.kind == "r"]
    deleted = [entry for entry in files if entry.deleted]
    ordered = sorted((entry for entry in files if entry.data and len(entry.data) <= cap), key=_group)   # stable:
    chosen, left_out = ordered[:most], ordered[most:]                                                  # fls's order
    too_big = [entry for entry in files if entry.data and len(entry.data) > cap]
    empty = [entry for entry in files if entry.data == b""]
    # a file tsk_recover left out with no reason given: an NTFS stream, say. The file system's own
    # files at the top ($MFT and the like) are left out on purpose, so they aren't listed
    missed = [entry for entry in files if entry.data is None and not entry.deleted and not entry.why
              and not (entry.path.startswith("$") and "/" not in entry.path)]

    def name(entry):
        return f"/{entry.path}"

    def about(entry, *more):
        bits = ([f"partition {entry.partition}"] if has_table else []) + [bit for bit in more if bit]
        return f" ({', '.join(bits)})" if bits else ""

    def gone(entry):
        """How a deleted file is named: its path; or, when its name is gone too (Sleuth Kit lists it in
        $OrphanFiles), its record's number, and when it last changed: on ext4, when it was deleted."""
        if not entry.path.startswith(ORPHANS):
            return name(entry), ()
        changed = entry.times[2] if entry.times[2] is not None else entry.times[0]
        return (f"record {entry.number} in $OrphanFiles, its name gone too",
                (f"last changed {timeline.stamp(changed)} UTC",) if changed is not None else ())

    shown_times, apart, busy, timed = _timeline(parts, entries, has_table, limits)
    findings = notes + _name_flags(entries, context.prefix, has_table) + shown_times + _texts(files, has_table, cap)
    for entry in deleted:
        label, when = gone(entry)
        if entry.data:
            findings.append(Finding(Kind.WARNING, f"deleted, came back: {label}{about(entry, _size(len(entry.data)), *when)}",
                                    check="disk_image"))
        elif entry.why:
            why = entry.why.replace("{file}", target.name)
            findings.append(Finding(Kind.NOTE, f"deleted, not copied out: {label}{about(entry, *when, why)}",
                                    check="disk_image"))
        else:
            findings.append(Finding(Kind.NOTE, f"deleted, contents gone: {label}{about(entry, *when)}", check="disk_image"))
    for entry in chosen:
        origin = target.name + (f", partition {entry.partition}" if has_table else "") + (", deleted" if entry.deleted else "")
        findings.append(Finding(Kind.DATA, f"inside: {name(entry)}{about(entry, 'deleted' if entry.deleted else '')}",
                                check="disk_image", data=Target(name=name(entry), data=entry.data, origin=origin)))
    stem = os.path.basename(target.name).rsplit(".", 1)[0]
    for entry in deleted:
        if entry.data:   # saved beside the image, keeping its folders
            folder = f"{stem}_deleted" + (f"/partition{entry.partition}" if has_table else "")
            findings.append(Finding(Kind.SAVED, f"deleted file {name(entry)}", check="disk_image",
                                    save_as=f"{folder}/{_safe_path(entry.path)}",
                                    data=Target(name=name(entry), data=entry.data)))
    if left_out:
        counts = Counter(_folder(entry) for entry in left_out).most_common()
        shown = ", ".join(f"{folder} {count:,}" for folder, count in counts[:6])
        shown += f" and {_plural(len(counts) - 6, 'more folder')}" if len(counts) > 6 else ""
        findings.append(Finding(Kind.NOTE, f"{_plural(len(left_out), 'more file')} not scanned (the limit is {most}: "
                                f"'disk_files' under [limits] in flagscan.toml): {shown}", check="disk_image"))
    if too_big:
        listed = ", ".join(f"{name(entry)} ({_size(len(entry.data))})" for entry in too_big[:10])
        listed += f" and {len(too_big) - 10:,} more" if len(too_big) > 10 else ""
        findings.append(Finding(Kind.NOTE, f"{_plural(len(too_big), 'file')} over {_size(cap)} not scanned "
                                f"('unpack_mb' under [limits] in flagscan.toml): {listed}", check="disk_image"))
    if empty:
        findings.append(Finding(Kind.NOTE, f"{_plural(len(empty), 'empty file')}, nothing to scan: {_names(empty)}",
                                check="disk_image"))
    if missed:
        findings.append(Finding(Kind.NOTE, f"{_plural(len(missed), 'file')} not copied out by tsk_recover, so not scanned: "
                                f"{_names(missed)}", check="disk_image"))
    table, rows = timeline.csv_bytes(entries, has_table)
    if rows:   # written beside the image by the command line, which then says where (a "saved:" note)
        findings.append(Finding(Kind.NOTE, f"the whole timeline: {_plural(rows, 'row')}, every time of every file and "
                                "folder, to open as a spreadsheet", check="disk_image", save_as=f"{stem}_timeline.csv",
                                data=Target(name=f"{stem}_timeline.csv", data=table)))
    for part in parts:
        if part.number in timed:   # its timeline is shown above
            continue
        if part.number == 0 or any(entry.partition == part.number for entry in entries):
            offset = "" if part.number == 0 else f" -o {part.start}" + (f" -b {unit}" if unit != 512 else "")
            of = "" if part.number == 0 else f" of partition {part.number}"
            findings.append(Finding(Kind.NEXT, TIMELINE.format(of=of, offset=offset, file=target.name), check="disk_image"))
    partitions = f"{_plural(len(parts), 'partition')}, " if has_table else ""
    outcome = f"{partitions}{_plural(len(files), 'file')}, {len(deleted):,} deleted, {len(chosen):,} scanned"
    if busy:
        outcome += f"; {_plural(apart, 'group')} apart from the rest" if apart else "; nothing apart from the rest"
    elif timed:
        outcome += "; its timeline shown in full"
    return [step("disk_image", outcome)] + findings


def _timeline(parts, entries, has_table, limits):
    """(findings, groups that stood apart, whether any file system had a group to stand apart from,
    the numbers of the file systems that had times). For each file system: a note on its groups of
    activity, then each group of 'apart_files' files or fewer in full, the latest 'apart_groups' of
    them (toolkit/timeline.py says which times count, and why)."""
    most_files = int(limits.get("apart_files", timeline.DEFAULT_APART_FILES))
    most_groups = int(limits.get("apart_groups", timeline.DEFAULT_APART_GROUPS))
    findings, apart, busy_anywhere, timed = [], 0, False, set()
    for part in parts:
        found = timeline.events([entry for entry in entries if entry.partition == part.number])
        if not found:
            continue
        timed.add(part.number)
        split = timeline.groups(found)
        small = [group for group in split if timeline.files_in(group) <= most_files]
        busy = len(small) < len(split)   # a bigger group, for the small ones to stand apart from
        busy_anywhere |= busy
        of = f" of partition {part.number}" if part.number else ""
        summary = (f"timeline{of} (UTC): {_plural(timeline.files_in(found), 'file')} in "
                   f"{_plural(len(split), 'group')} of activity")
        if not busy:
            summary += f", none with more than {most_files} files, so each is shown"
        elif small:
            summary += f"; {len(small):,} {'has' if len(small) == 1 else 'have'} {most_files} files or fewer"
        else:
            summary += f", each with more than {most_files} files: nothing apart from the rest"
        findings.append(Finding(Kind.NOTE, summary, check="disk_image"))
        where = f" in partition {part.number}" if has_table else ""
        shown = small[max(len(small) - most_groups, 0):]   # not small[-most_groups:], which is all of them for 0
        for group in shown:
            head = (f"{'apart from the rest' if busy else 'activity'}{where}: {timeline.span(group)}, "
                    f"{_plural(timeline.files_in(group), 'file')}")
            findings.append(Finding(Kind.WARNING if busy else Kind.NOTE, "\n".join([head] + timeline.lines(group)),
                                    check="disk_image"))
        if len(small) > len(shown):
            findings.append(Finding(Kind.NOTE, f"{_plural(len(small) - len(shown), 'earlier group')} of {most_files} files "
                                    f"or fewer only in the saved timeline (the limit is {most_groups}: 'apart_groups' "
                                    "under [limits] in flagscan.toml)", check="disk_image"))
        apart += len(small) if busy else 0
    return findings, apart, busy_anywhere, timed


def _texts(files, has_table, cap):
    """A note showing each shell history, and for each system log its lines about logins and
    accounts (toolkit/history.py says which files, and which lines)."""
    findings = []
    for entry in files:
        if entry.reused or entry.data is None:
            continue
        bits = ([f"partition {entry.partition}"] if has_table else []) + (["deleted"] if entry.deleted else [])
        if history.is_history(entry.path):
            found = history.read_history(entry.data, entry.path.rsplit("/", 1)[-1])
            whose = history.owner(entry.path)
            head = f"shell history of {whose}, /{entry.path}" if whose else f"shell history /{entry.path}"
            if not found:
                findings.append(Finding(Kind.NOTE, f"{head}{_bits(bits)}: no commands", check="disk_image"))
                continue
            most = history.HISTORY_LINES
            count = _plural(len(found), "command") if len(found) <= most else f"the last {most} of {len(found):,} commands"
            shown = [f"  {timeline.stamp(when)}  {history.clean(command)}" if when is not None
                     else f"  {history.clean(command)}" for when, command in found[-most:]]
            findings.append(Finding(Kind.NOTE, "\n".join([f"{head}{_bits(bits + [count])}:"] + shown), check="disk_image"))
        elif history.is_log(entry.path):
            text = history.read_log(entry.data, cap)
            if text is None:
                findings.append(Finding(Kind.NOTE, f"/{entry.path}{_bits(bits)}: an older copy packed with gzip, which "
                                        "couldn't be unpacked", check="disk_image"))
                continue
            picked, most = history.account_lines(text), history.LOG_LINES
            head = f"/{entry.path}{_bits(bits)}: {_plural(len(text.splitlines()), 'line')}, "
            if not picked:
                findings.append(Finding(Kind.NOTE, head + "none about logins and accounts", check="disk_image"))
                continue
            head += (f"{len(picked)} about logins and accounts:" if len(picked) <= most
                     else f"{len(picked):,} about logins and accounts; the last {most}:")
            shown = [f"  {history.clean(line)}" for line in picked[-most:]]
            findings.append(Finding(Kind.NOTE, "\n".join([head] + shown), check="disk_image"))
    return findings


def _bits(bits):
    return f" ({', '.join(bits)})" if bits else ""
