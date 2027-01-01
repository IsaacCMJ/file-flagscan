"""The tool adapter: the one place that finds and runs outside programs (steghide, zsteg, binwalk...).

Checks never start a program themselves. They ask this module, which:
  1. finds the program: on this system first, then, on Windows, inside WSL (Ubuntu). Only the folders
     on the PATH count, never the current one, where a challenge's own exiftool.exe may lie (Step 53);
  2. writes the data to examine into a fresh temporary folder, because outside programs can only
     read real files while flagscan keeps everything in memory;
  3. runs the program inside that folder with a list of arguments, never through a shell, so a
     strange file name or passphrase can never turn into a command; and with a time limit;
  4. collects what it printed and every new file it wrote in the folder, or in folders it made
     there; what it printed is kept as bytes too, for a program that writes data rather than text
     (zsteg -E);
  5. deletes the folder again, even after an error, and even when that takes a few tries (Step 25b).
Programs that read the same file can share one folder, a Place, so the file is written once (Sleuth
Kit on a disk image, Step 36). For a program in WSL, a place is a folder inside WSL itself: WSL reads
a file in a Windows folder through its file sharing, about 30 times slower (fls on a 210 MB disk:
3.9 seconds there, 0.13 in WSL's own /tmp). run_each runs one program once for each of many items
(icat for each file to copy out of a disk image) as one command, since from Windows each start of a
program in WSL costs about 0.3 seconds. That command is a fixed shell script, and the items are
checked to be plain words before it runs, so nothing given to it can become a command either.
A program that isn't installed gives a result saying so, and the check reports "skipped" with the
install command. A missing, failing or hanging program never stops a scan.
A scan can be told to use none of them (--no-tools) or only some (--binwalk --zsteg): CHOICES below
names the programs each option stands for, and the engine leaves the other checks out (Step 34b).
Files that share a run (Steps 45 and 46): binwalk and exiftool take longer to start than to read a
small file, so a check can read the files waiting in its scan in one run of its program (shared below),
and each one's part of the answer waits on it until the check runs on it.
"""
import functools
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import PurePath

from .model import Finding, Kind

DEFAULT_SECONDS = 120   # the longest one program may run ('tool_seconds' under [limits] in flagscan.toml)
REMOVE_SECONDS = 2      # the longest to keep trying to delete a program's folder


@dataclass(frozen=True)
class Tool:
    name: str      # the command
    about: str     # what it is for, shown by --tools
    install: str   # how to install it in Ubuntu (WSL), shown when it is missing


TOOLS = [
    Tool("steghide", "hides and extracts files in JPEG, BMP, WAV and AU pictures and sounds (Step 26)",
         "sudo apt install steghide"),
    Tool("stegseek", "cracks steghide passphrases with a word list, very fast (Step 26)", "sudo apt install stegseek"),
    Tool("zsteg", "tries many pixel-bit readings in PNG and BMP (Step 27b)",
         "sudo apt install ruby, then: sudo gem install zsteg"),
    Tool("pngcheck", "checks every chunk of a PNG and unpacks its pixels (Step 27b)", "sudo apt install pngcheck"),
    Tool("exiftool", "reads the metadata of almost any file (Step 27)", "sudo apt install libimage-exiftool-perl"),
    Tool("binwalk", "finds and extracts files hidden inside files (Step 27)", "sudo apt install binwalk"),
    Tool("mmls", "Sleuth Kit: lists the partitions of a disk image (Step 28)", "sudo apt install sleuthkit"),
    Tool("fls", "Sleuth Kit: lists every file in a disk image, deleted ones too (Step 28)",
         "sudo apt install sleuthkit"),
    Tool("icat", "Sleuth Kit: copies a file out of a disk image by its number, deleted ones too (Step 36)",
         "sudo apt install sleuthkit"),
    Tool("tshark", "Wireshark's command-line tool, for network captures (Step 29)", "sudo apt install tshark"),
    Tool("node", "runs CyberChef; needs Node.js 24 or newer (Step 30)",
         "get Node.js 24 from nodejs.org or with nvm (Ubuntu's own package is version 22, too old)"),
]
TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}

# The outside tools a scan can be told to use (Step 34b): an option named after each (--binwalk) picks it,
# with the programs it stands for, and --no-tools picks none. stegseek and node are never run by a scan.
CHOICES = {"steghide": ("steghide",), "zsteg": ("zsteg",), "pngcheck": ("pngcheck",), "exiftool": ("exiftool",),
           "binwalk": ("binwalk",), "sleuthkit": ("mmls", "fls", "icat"), "tshark": ("tshark",)}


@dataclass(frozen=True)
class Location:
    where: str   # "this system" or "WSL"
    path: str    # where the program is, on that system


@dataclass
class Result:
    """What happened when a tool was asked to run."""
    tool: str
    ran: bool = False          # False when the tool isn't installed, so nothing was run
    code: int | None = None    # the program's exit code (0 usually means it worked)
    output: str = ""           # what it printed: its normal output, then its error output
    files: dict = field(default_factory=dict)   # new files it wrote in its folder: {name: bytes}; a file in a
                                                # folder it made keeps that folder, with "/" (out/home/notes.txt).
                                                # From run_each: what each run printed, by item (Step 36)
    timed_out: bool = False    # it was stopped for running past the time limit
    where: str = ""            # "this system" or "WSL"
    stdout: bytes = b""        # its normal output exactly as written, for a program that writes data there
                               # rather than text (zsteg -E, Step 27b); `output` is that and its error
                               # output, read as text


# Only programs from the PATH (Step 53). For a program's bare name, Windows looks in the current folder before
# those on the PATH, and so does Python's shutil.which. In a challenge's folder that starts the challenge's own
# exiftool.exe. So programs are looked up here, and started by their full path.

def ignore_current_folder():
    """Windows' own switch for the same, in this run and in what it starts. It is for programs this module doesn't
    start: Pillow looks for Ghostscript (gswin64c) by its bare name when a converter is given an EPS picture."""
    if os.name == "nt":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"   # what counts is that it is set


def _path_folders():
    """The folders on the PATH that are written in full. A "." or an empty entry means the current folder."""
    return [folder for folder in os.environ.get("PATH", os.defpath).split(os.pathsep) if PurePath(folder).is_absolute()]


def _endings():
    """What a program's file name can end with, in the order Windows tries them; nothing on other systems."""
    if os.name != "nt":
        return [""]
    return [ending for ending in (os.environ.get("PATHEXT") or ".com;.exe;.bat;.cmd").lower().split(";") if ending]


def _on_path(name):
    """The full path of the program `name` in the first folder on the PATH that has it, or None."""
    endings = _endings()
    if name.lower().endswith(tuple(endings)):   # wsl.exe: the name has its ending already
        endings = [""]
    for folder in _path_folders():
        for ending in endings:
            path = os.path.join(folder, name + ending)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def left_alone():
    """The files in the current folder that Windows would start in place of a program flagscan uses: a tool that
    a scan runs, wsl, or python. They are never run. None when the PATH has that folder written in full: then its
    programs count like any others."""
    if os.name != "nt":
        return []   # other systems don't look there
    programs = {"wsl", "python"}.union(*CHOICES.values())   # not node: a web challenge may well have a node.js
    names = {program + ending for program in programs for ending in _endings()}
    try:
        here = sorted(name for name in os.listdir() if name.lower() in names and os.path.isfile(name))
        if here and any(os.path.isdir(folder) and os.path.samefile(folder, os.curdir) for folder in _path_folders()):
            return []
    except OSError:
        return []   # the current folder can't be read
    return here


@functools.lru_cache(maxsize=None)
def _wsl():
    """The full path of wsl.exe, which starts every program inside WSL; None on a system without it."""
    return _on_path("wsl.exe") if os.name == "nt" else None


def _look_in_wsl(names):
    """{name: path inside WSL} for those of the names installed there. One call for all of them,
    because each call into WSL costs about 0.3 seconds."""
    script = 'for t in "$@"; do printf "%s=%s\\n" "$t" "$(command -v "$t")"; done'
    try:
        answer = subprocess.run([_wsl(), "-e", "sh", "-c", script, "sh", *names], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return {}   # WSL isn't usable right now: those tools count as missing
    paths = {}
    for line in answer.stdout.decode("utf-8", "replace").splitlines():
        name, _, path = line.partition("=")
        if name in names and path.strip():
            paths[name] = path.strip()
    return paths


@functools.lru_cache(maxsize=None)
def locate_all():
    """{tool name: Location, or None when it's missing}, worked out once per run:
    on this system first, then, on Windows, inside WSL."""
    found = {tool.name: None for tool in TOOLS}
    for name in found:
        path = _on_path(name)
        if path:
            found[name] = Location("this system", path)
    missing = [name for name, location in found.items() if location is None]
    if missing and _wsl():
        for name, path in _look_in_wsl(missing).items():
            found[name] = Location("WSL", path)
    return found


def run(name, args, files=None, seconds=DEFAULT_SECONDS, place=None):
    """Run an outside tool with `args` inside a fresh folder that holds `files` ({name: bytes}), or
    inside `place` (a Place: one folder for several runs on the same files, Step 36).

    The program runs inside that folder, so arguments name its files exactly as they are given in
    `files` (for example "in.jpg"), whether it runs here or in WSL. Never raises for a missing,
    failing or hanging program: the Result says what happened. A run in a place doesn't collect
    the files it writes (the place may be inside WSL, out of Windows' reach): what it prints is
    the way back.
    """
    location = locate_all().get(name)
    if location is None:
        return Result(name)
    if place is not None:
        folder, in_wsl = place.folder(location.where, seconds)
        return _run_in(name, location, args, folder, in_wsl, seconds, collect=None)
    files = files or {}
    folder = tempfile.mkdtemp(prefix="flagscan-tool-")
    try:
        _write(folder, files)
        return _run_in(name, location, args, folder, False, seconds, collect=files)
    finally:
        _remove(folder)


def _remove(folder):
    """Delete a program's folder and everything in it. After a program in WSL has ended, WSL holds on to the
    Windows folder it ran in for some milliseconds more (4 to 15 were measured), and until then Windows doesn't
    delete it. So this tries again until the folder is gone, for REMOVE_SECONDS at most; one that is still in use
    then stays, since a scan shouldn't stop over it."""
    until = time.monotonic() + REMOVE_SECONDS
    while True:
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.lexists(folder) or time.monotonic() > until:
            return
        time.sleep(0.002)


def _write(folder, files):
    for file_name, data in files.items():
        with open(os.path.join(folder, file_name), "wb") as handle:
            handle.write(data)


def _command(location, argv, folder, in_wsl, seconds):
    """(the command, the folder to start it from on this side, Python's time limit) for running
    `argv` inside `folder`, which is inside WSL when `in_wsl`."""
    if location.where == "WSL":
        # Linux's own "timeout" stops the program inside WSL: stopping wsl.exe alone might
        # leave it running there. Python's limit is a backstop a little later.
        return ([_wsl(), "--cd", folder, "-e", "timeout", "--kill-after=5", str(seconds), *argv],
                None if in_wsl else folder, seconds + 15)
    return argv, folder, seconds


def _run_in(name, location, args, folder, in_wsl, seconds, collect):
    """Run the program inside `folder`. `collect`: the files put there for it, so that every other
    file in the folder afterwards comes back; None to collect nothing."""
    program = name if location.where == "WSL" else location.path
    command, start_in, limit = _command(location, [program, *args], folder, in_wsl, seconds)
    try:
        done = subprocess.run(command, cwd=start_in, capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired:
        return Result(name, ran=True, timed_out=True, where=location.where)
    except OSError as problem:
        return Result(name, ran=True, output=f"could not start it: {problem}", where=location.where)
    written = {} if collect is None else _collect(folder, collect)
    output = (done.stdout + done.stderr).decode("utf-8", "replace")
    stopped = location.where == "WSL" and done.returncode in (124, 137)   # what "timeout" returns
    return Result(name, ran=True, code=done.returncode, output=output, files=written, timed_out=stopped,
                  where=location.where, stdout=done.stdout)


def _collect(folder, given):
    """{name: bytes} for every file in the folder but the ones `given`, in folders too ("out/home/notes.txt")."""
    written = {}
    for root, folders, names in os.walk(folder):
        # a link could lead out of the folder (a file made to trick the tool), so links are never followed
        folders[:] = sorted(name for name in folders if not os.path.islink(os.path.join(root, name)))
        for file_name in sorted(names):
            path = os.path.join(root, file_name)
            relative = os.path.relpath(path, folder).replace(os.sep, "/")
            if relative not in given and not os.path.islink(path) and os.path.isfile(path):
                with open(path, "rb") as handle:
                    written[relative] = handle.read()
    return written


# Files that share one run (Steps 45 and 46)
SHARE_MOST = 100                 # the most files one shared run reads
SHARE_BYTES = 16 * 1024 * 1024   # and the most bytes in all: a bigger file runs alone
ALONE = "run alone"              # what waits on a target whose shared run wasn't used: a run of its own


def shared(name, target, context, alone, together, leave=()):
    """The answer of the program behind the check `name` for `target`, read along with the files waiting in its
    scan where they can share one run (Steps 45 and 46). Its part of an earlier shared run, if one waits on it
    (target.prepared); else one run on it and the targets waiting in the scan that the same check will run on too
    (context.waiting), whose parts then wait on them; else a run of its own.
      alone(target): the program's Result for that target alone.
      together(targets): one run on all of them, as a Result for each, in order, each just what a run on that
        target alone gives; or None when the run can't stand for a run on each. Its targets then run alone, and
        aren't shared again.
      leave: skip_checks marking a target the check won't run its program on (binwalk on a piece of a file it
        has already read)."""
    ready = target.prepared.pop(name, None)
    if isinstance(ready, Result):
        return ready
    others = [] if ready == ALONE else sharing(name, target, context, leave)
    if others:
        parts = together([target, *others])
        for number, other in enumerate(others, 1):
            other.prepared[name] = parts[number] if parts else ALONE
        if parts:
            return parts[0]
    return alone(target)


def sharing(name, target, context, leave=()):
    """The targets waiting in the scan that can share `target`'s run, oldest first: those the check `name` will run
    its program on too with nothing waiting on them, while the run holds at most SHARE_MOST files and SHARE_BYTES
    in all. Outside a scan, or for a target bigger than that, none."""
    if context.waiting is None or len(target.data) > SHARE_BYTES:
        return []
    others, total = [], len(target.data)
    for other in context.waiting():
        if len(others) + 1 >= SHARE_MOST:
            break
        if (name in other.prepared or any(skip in other.skip_checks for skip in leave)
                or total + len(other.data) > SHARE_BYTES):
            continue   # one with an answer waiting, one the check won't run its program on, or too big to fit
        others.append(other)
        total += len(other.data)
    return others


def copies(targets, first="in.bin"):
    """{file name: bytes} for a shared run: the first target as `first`, the name a run on it alone gives its copy,
    then 1.bin, 2.bin... Every name ends in .bin, as exiftool takes a name's ending as a hint of what the file is."""
    return {first if number == 0 else f"{number}.bin": target.data for number, target in enumerate(targets)}


WSL_SPARE = 64 * 1024 * 1024   # room to leave free in WSL's /tmp (which WSL keeps in memory) beside a place
WSL_FOLDER = re.compile(r"/tmp/flagscan-[A-Za-z0-9]{6}")   # a place inside WSL: the only kind ever removed there
NAME = re.compile(r"[A-Za-z0-9_.-]+")   # a file name a place can hold ("in.bin")
# Makes a place inside WSL: checks /tmp has room for $1 bytes, makes the folder, prints its path, then
# writes what comes in on standard input into the file $2 there.
MAKE_IN_WSL = ('room=$(df -Pk /tmp | awk \'NR == 2 {print $4}\') && [ "$((room * 1024))" -ge "$1" ] || exit 3; '
               'folder=$(mktemp -d /tmp/flagscan-XXXXXX) || exit 1; printf "%s\\n" "$folder"; cat > "$folder/$2"')


class Place:
    """One folder holding `files` ({name: bytes}) for several program runs (Step 36), so they are
    written once, not once a run; removed when the place is closed (it works with `with`).

    For a program in WSL the folder is inside WSL, in /tmp, and the files are sent there through
    standard input: a Windows folder would be read through WSL's file sharing, about 30 times slower.
    When WSL's /tmp hasn't room for them (WSL keeps it in memory), a folder on this side is used
    instead. Nothing is made until a program first runs in the place.
    """

    def __init__(self, files):
        self.files = dict(files)
        self._made = {}   # {"WSL": the folder inside WSL, or None when it couldn't be made; "here": one on this side}

    @functools.cached_property
    def fingerprint(self):
        """The files' names and contents in short (the tests remember answers by it)."""
        return tuple(sorted((name, hashlib.sha1(data).digest()) for name, data in self.files.items()))

    def __enter__(self):
        return self

    def __exit__(self, *problem):
        self.close()

    def folder(self, where, seconds=DEFAULT_SECONDS):
        """(the folder, whether it is inside WSL) for a program found at `where`."""
        if where == "WSL":
            if "WSL" not in self._made:
                self._made["WSL"] = _make_in_wsl(self.files, seconds)
            if self._made["WSL"]:
                return self._made["WSL"], True
        if "here" not in self._made:
            self._made["here"] = tempfile.mkdtemp(prefix="flagscan-tool-")
            _write(self._made["here"], self.files)
        return self._made["here"], False

    def close(self):
        inside, here = self._made.pop("WSL", None), self._made.pop("here", None)
        if inside:
            _remove_in_wsl(inside)
        if here:
            _remove(here)


def _make_in_wsl(files, seconds):
    """A new folder in WSL's /tmp holding `files`, or None when /tmp hasn't room for them (with
    WSL_SPARE to spare), or WSL fails."""
    if not files or not all(NAME.fullmatch(file_name) for file_name in files):
        return None
    need = sum(len(data) for data in files.values()) + WSL_SPARE
    (first, data), *rest = files.items()
    folder = ""
    try:
        made = subprocess.run([_wsl(), "-e", "sh", "-c", MAKE_IN_WSL, "sh", str(need), first], input=data,
                              capture_output=True, timeout=seconds + 15)
        folder = made.stdout.decode("utf-8", "replace").strip()
        if not WSL_FOLDER.fullmatch(folder):
            return None   # no room, or no folder: nothing was left behind
        if made.returncode != 0:
            raise OSError(made.returncode)
        for file_name, data in rest:
            sent = subprocess.run([_wsl(), "-e", "sh", "-c", 'cat > "$1"', "sh", f"{folder}/{file_name}"],
                                  input=data, capture_output=True, timeout=seconds + 15)
            if sent.returncode != 0:
                raise OSError(sent.returncode)
        return folder
    except subprocess.TimeoutExpired as stopped:
        folder = folder or (stopped.stdout or b"").decode("utf-8", "replace").strip()
    except OSError:
        pass
    _remove_in_wsl(folder)
    return None


def _remove_in_wsl(folder):
    if not WSL_FOLDER.fullmatch(folder):   # never anything but a place
        return
    try:
        subprocess.run([_wsl(), "-e", "rm", "-rf", "--", folder], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        pass   # WSL empties /tmp when it next starts


ITEM = re.compile(r"[A-Za-z0-9_.:-]+")   # what run_each hands on: a plain word, such as a record's number (64-128-2)
# run_each's script. Its arguments: the items, apart by spaces; the program; then the program's own
# arguments, each run getting one item after them. For each item it writes a line "<item> <exit code>
# <bytes>", then those bytes: what that run wrote to its standard output, kept in a file in the place
# meanwhile (removed with the place, should the time limit stop the script). set -f: no item is ever
# taken for a wildcard.
EACH = ('set -f; items=$1; program=$2; shift 2; out=./flagscan-each.out; '
        'for item in $items; do '
        'if "$program" "$@" "$item" > "$out" 2> /dev/null; then code=0; else code=$?; fi; '
        'printf "%s %s %s\\n" "$item" "$code" "$(wc -c < "$out")"; cat "$out"; '
        'done; rm -f "$out"')


def run_each(name, args, items, place, seconds=DEFAULT_SECONDS):
    """Run `name` once for each of `items` inside `place`, with `args` and then the item (Step 36:
    icat -o 63 in.bin 12, then icat -o 63 in.bin 13...). The Result's `files` holds what each run
    that ended well (exit code 0) wrote to its standard output, by item.

    All the runs are one command (EACH, above), as from Windows each start of a program in WSL
    costs about 0.3 seconds: 100 files one by one would take half a minute. Windows itself has no
    shell for it, so a program found on Windows runs one item after another. One time limit covers
    them all; when it stops them, the runs that ended before still count. Each item must be a plain
    word (ITEM): never a space or a wildcard.
    """
    for item in items:
        if not ITEM.fullmatch(item):
            raise ValueError(f"run_each takes plain words, not {item!r}")
    location = locate_all().get(name)
    if location is None:
        return Result(name)
    if not items:
        return Result(name, ran=True, code=0, where=location.where)
    folder, in_wsl = place.folder(location.where, seconds)
    if location.where == "this system" and os.name == "nt":
        return _one_by_one(name, location, args, items, folder, seconds)
    program = name if location.where == "WSL" else location.path
    command, start_in, limit = _command(location, ["sh", "-c", EACH, "sh", " ".join(items), program, *args],
                                        folder, in_wsl, seconds)
    try:
        done = subprocess.run(command, cwd=start_in, capture_output=True, timeout=limit)
    except subprocess.TimeoutExpired as stopped:   # what came out before the stop is kept with it
        return Result(name, ran=True, files=_read_each(stopped.stdout or b""), timed_out=True, where=location.where)
    except OSError as problem:
        return Result(name, ran=True, output=f"could not start it: {problem}", where=location.where)
    stopped = location.where == "WSL" and done.returncode in (124, 137)
    return Result(name, ran=True, code=done.returncode, output=done.stderr.decode("utf-8", "replace"),
                  files=_read_each(done.stdout), timed_out=stopped, where=location.where)


def _read_each(out):
    """{item: bytes} from what EACH wrote, for each run that ended well; a run the time limit cut off
    part way through is left out."""
    found, at = {}, 0
    while at < len(out):
        end = out.find(b"\n", at)
        head = out[at:end].split() if end != -1 else []
        if len(head) != 3 or not (head[1].isdigit() and head[2].isdigit()):
            break
        body_end = end + 1 + int(head[2])
        if body_end > len(out):
            break
        if head[1] == b"0":
            found[head[0].decode("ascii", "replace")] = out[end + 1:body_end]
        at = body_end
    return found


def _one_by_one(name, location, args, items, folder, seconds):
    """run_each for a program on Windows itself: one run after another, within one time limit."""
    found, end = {}, time.monotonic() + seconds
    for item in items:
        try:
            left = end - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(name, seconds)
            done = subprocess.run([location.path, *args, item], cwd=folder, capture_output=True, timeout=left)
        except subprocess.TimeoutExpired:
            return Result(name, ran=True, files=found, timed_out=True, where=location.where)
        except OSError as problem:
            return Result(name, ran=True, output=f"could not start it: {problem}", files=found, where=location.where)
        if done.returncode == 0:
            found[item] = done.stdout
    return Result(name, ran=True, code=0, files=found, where=location.where)


def seconds_from(context):
    return context.config.get("limits", {}).get("tool_seconds", DEFAULT_SECONDS)


def skipped(name, check):
    """The note a check gives when the tool it needs isn't installed."""
    return Finding(Kind.NOTE, f"{check} skipped: {name} isn't installed. To install it in Ubuntu: "
                   f"{TOOLS_BY_NAME[name].install}", check=check)


def stopped(name, check, seconds):
    """The warning a check gives when its tool ran past the time limit."""
    return Finding(Kind.WARNING, f"{name} was stopped after {seconds} seconds: raise 'tool_seconds' under "
                   "[limits] in flagscan.toml to give it longer", check=check)
